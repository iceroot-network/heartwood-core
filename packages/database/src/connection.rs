//! The writer connection, the schema, and chunks.
//!
//! A node has one [`Database`], which owns the one writer connection to its file, opened in WAL
//! mode with `synchronous = FULL` (a committed chunk survives a power loss), `foreign_keys = ON`,
//! `busy_timeout = 5000`, `mmap_size = 0`, an 8 MB page cache, an automatic checkpoint once the
//! log holds [`CHECKPOINT_PAGES`] pages and a 16 MB limit on the WAL file kept after a checkpoint;
//! the writer checkpoints the log into the file when it closes, even while read-only connections
//! stay open. Besides SQLite's passive automatic checkpoints, a writer that starts a chunk while
//! the log file is over [`LogPolicy::limit_bytes`] runs one `TRUNCATE` checkpoint, which resets
//! the log to nothing once no reader uses it: it waits for the readers at most
//! [`LogPolicy::wait`] (never unbounded), and a pass that could not finish is not tried again for
//! [`LogPolicy::retry_after_chunks`] chunks. Each pass is logged with the log's size before and
//! after, and [`Database::log_bytes`] reports the size at any time. SQLite's defensive mode is on and the schema is not
//! trusted, so neither a changed schema nor an SQL function can reach outside the tables;
//! extensions are never loaded. An empty file gets the current schema version ([`SCHEMA`]); a file of any
//! other version, or a file that is not a node's database, is refused. The one exception is the
//! step from version 3 to version 4, which only adds tables (the asset release): a file of version
//! 3 is stepped when it is opened, in the one transaction `check_schema` opens.
//!
//! Everything a chunk of blocks changes is written in one SQLite transaction, a [`Chunk`]: its
//! rows are all stored, or, after a crash or when the chunk is dropped, none. Each block of the
//! chunk has its own [`Savepoint`], so that a block refused halfway leaves the chunk's other
//! blocks.

use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::time::Duration;

use heartwood_kernel::{info, warning};
use rusqlite::config::DbConfig;
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, TransactionBehavior};

use crate::errors::DatabaseError;

/// The schema version this build creates and reads. Version 2 adds the `round_keys` table;
/// version 3 adds the tails that end the validator and key-index records of a chain that enforces
/// finality (bytes of their records, written by `heartwood-state`; every record of any other chain
/// is byte for byte as in version 2), and it is the one step that also holds the tables of a later
/// part of the finality release. Version 4 adds the tables of the asset release (state rows of the
/// asset and escrow records and of the layers' markers, and the derived index rows); a file of version 3
/// is stepped to it when it is opened ([`step_statements`]), and a file of version 2 or earlier is
/// refused, not upgraded (a network of the finality release starts from a genesis block).
pub const SCHEMA_VERSION: u32 = 4;

/// Schema version 4: every table and index, as SQL statements.
pub const SCHEMA: &str = include_str!("schema.sql");

/// The line of `schema.sql` that opens the statements of version 4. What stands before it is
/// version 3; what stands after it is the step.
const STEP_MARK: &str = "-- @@ version 4 @@";

/// The statements that step a file of version 3 to version 4: the tables that version adds, and
/// nothing that changes an existing table, column, index or row.
pub fn step_statements() -> &'static str {
    SCHEMA.split_once(STEP_MARK).map_or("", |(_, step)| step)
}

/// The prepared statements the connection keeps.
const STATEMENTS: usize = 64;

/// How long a statement of the writer waits for a lock another connection holds.
pub(crate) const WRITER_WAIT: Duration = Duration::from_millis(5000);

/// The log's pages (about 41 MB) above which a commit copies them into the database file. Each
/// commit writes every page it changed to the log; a checkpoint copies each page once, however
/// many commits changed it since the last one, so a longer interval copies the pages that every
/// block changes less often: about 5 % fewer bytes written a block for empty blocks, 9 % with
/// one transaction and 28 % with 150 than SQLite's 1,000 pages.
pub const CHECKPOINT_PAGES: u32 = 10_000;

/// When the writer resets the write-ahead log, and how long it waits for readers to let it. The
/// defaults are [`LogPolicy::default`]; the log is only a file beside the database, so no value
/// changes a stored byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogPolicy {
    /// The size of the log file above which a chunk's start runs a `TRUNCATE` checkpoint.
    /// Default 128 MiB: above the 16 MiB the file keeps after a reset and about three times what
    /// SQLite's own automatic checkpoint ([`CHECKPOINT_PAGES`]) lets it reach in a quiet store.
    pub limit_bytes: u64,
    /// The longest the writer waits for readers while it checkpoints, once per pass. Default
    /// 250 ms.
    pub wait: Duration,
    /// After a pass that did not finish (a reader was still in the log), the number of chunks
    /// that start before the next pass, so that a long read cannot cost the writer the wait at
    /// every chunk. Default 4.
    pub retry_after_chunks: u32,
}

impl Default for LogPolicy {
    fn default() -> LogPolicy {
        LogPolicy {
            limit_bytes: 128 * 1024 * 1024,
            wait: Duration::from_millis(250),
            retry_after_chunks: 4,
        }
    }
}

/// What one checkpoint pass of the log did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogCheckpoint {
    /// The size of the log file before the pass, in bytes.
    pub bytes_before: u64,
    /// The size of the log file after it.
    pub bytes_after: u64,
    /// Whether the whole log was copied into the database file and reset; false when a reader
    /// still used it after the wait.
    pub completed: bool,
}

/// Where a node's database is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The database file.
    pub path: PathBuf,
}

impl Settings {
    /// The database of a node whose data directory is `data`: `database/blockchain.db` in it.
    pub fn in_data_dir(data: &Path) -> Settings {
        Settings {
            path: data.join("database").join("blockchain.db"),
        }
    }
}

/// A node's database, with its one writer connection.
///
/// The reads here run on the writer connection, so they see every committed chunk. The readers
/// of later components (the API) open their own read-only connections.
#[derive(Debug)]
pub struct Database {
    pub(crate) connection: Connection,
    pub(crate) activation: Option<u32>,
    policy: LogPolicy,
    /// Chunks that may still start before the next checkpoint pass is tried.
    cooldown: u32,
}

impl Database {
    /// Open the database of `settings`, creating the file, its directory and the schema when the
    /// file does not exist or is empty. A file of another schema version is refused ([`DatabaseError::SchemaVersion`]).
    pub fn open(settings: &Settings) -> Result<Database, DatabaseError> {
        Database::open_with(settings, LogPolicy::default())
    }

    /// [`Database::open`] with a log policy other than the default.
    pub fn open_with(settings: &Settings, policy: LogPolicy) -> Result<Database, DatabaseError> {
        Self::open_mode(
            settings,
            policy,
            heartwood_crypto::managers::config::SEALING_HEIGHT,
        )
    }

    /// Open a specifically configured history store. Refuses unconverted v4 files.
    pub fn open_sealing(settings: &Settings, height: u32) -> Result<Self, DatabaseError> {
        Self::open_mode(settings, LogPolicy::default(), Some(height))
    }

    fn open_mode(
        settings: &Settings,
        policy: LogPolicy,
        activation: Option<u32>,
    ) -> Result<Self, DatabaseError> {
        if let Some(dir) = settings
            .path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
        {
            std::fs::create_dir_all(dir).map_err(|error| DatabaseError::Directory {
                path: dir.to_path_buf(),
                detail: error.to_string(),
            })?;
        }
        // No URI file names: the path is a path.
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let connection = Connection::open_with_flags(&settings.path, flags).map_err(open_error)?;
        if activation.is_some()
            && connection.query_row("SELECT COUNT(*) FROM sqlite_schema", [], |r| {
                r.get::<_, u32>(0)
            })? == 0
        {
            connection.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
        }
        let mode = configure(&connection).map_err(open_error)?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(DatabaseError::Sqlite(format!(
                "the file cannot use WAL mode (journal mode {mode})"
            )));
        }
        // Every statement of the store stays prepared: they are fewer than this.
        connection.set_prepared_statement_cache_capacity(STATEMENTS);
        let mut database = Database {
            connection,
            activation,
            policy,
            cooldown: 0,
        };
        if let Some(height) = activation {
            crate::sealing::open(&mut database.connection, height)?;
        } else {
            database.check_schema()?;
        }
        Ok(database)
    }

    /// Create the schema in an empty file, or check the version of a file that has the current
    /// one.
    fn check_schema(&mut self) -> Result<(), DatabaseError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 =
            transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
        let objects: i64 =
            transaction.query_row("SELECT COUNT(*) FROM sqlite_schema", [], |row| row.get(0))?;
        match (version, objects) {
            (0, 0) => {
                transaction.execute_batch(SCHEMA)?;
                transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            }
            (0, _) => {
                return Err(DatabaseError::SchemaVersion {
                    found: "none (the file holds tables of another program)".to_owned(),
                    expected: SCHEMA_VERSION,
                });
            }
            (3, _) => {
                // The one in-place step of the store: version 3 to version 4, tables added only.
                let stored: Option<String> = transaction
                    .query_row(
                        "SELECT value FROM meta WHERE key = 'schema_version'",
                        [],
                        |row| row.get(0),
                    )
                    .optional()?;
                if let Some(stored) = stored.filter(|stored| stored != "3") {
                    return Err(DatabaseError::SchemaVersion {
                        found: stored,
                        expected: SCHEMA_VERSION,
                    });
                }
                // A file of version 3 that an earlier build made without one of the tables that were
                // appended to that version is refused as it is at the current version: no step adds
                // it. The version named is the file's own.
                if let Some(table) = missing_table(&transaction)? {
                    return Err(DatabaseError::MissingTable { table, version: 3 });
                }
                transaction.execute_batch(step_statements())?;
                // The stored identity names the version too, and a restart compares it whole.
                transaction.execute(
                    "UPDATE meta SET value = ?1 WHERE key = 'schema_version'",
                    [SCHEMA_VERSION.to_string()],
                )?;
                transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            }
            (version, _) if version == i64::from(SCHEMA_VERSION) => {
                let stored: Option<String> = transaction
                    .query_row(
                        "SELECT value FROM meta WHERE key = 'schema_version'",
                        [],
                        |row| row.get(0),
                    )
                    .optional()?;
                if let Some(stored) = stored.filter(|stored| *stored != SCHEMA_VERSION.to_string())
                {
                    return Err(DatabaseError::SchemaVersion {
                        found: stored,
                        expected: SCHEMA_VERSION,
                    });
                }
                // An earlier build of this version made the file without one of the tables that were
                // appended to it; no step adds it.
                if let Some(table) = missing_table(&transaction)? {
                    return Err(DatabaseError::MissingTable {
                        table,
                        version: SCHEMA_VERSION,
                    });
                }
            }
            (version, _) => {
                return Err(DatabaseError::SchemaVersion {
                    found: version.to_string(),
                    expected: SCHEMA_VERSION,
                });
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// Start a chunk: one SQLite transaction for everything the chunk's blocks change. Dropping
    /// the chunk without [`Chunk::commit`] rolls every change back.
    pub fn begin(&mut self) -> Result<Chunk<'_>, DatabaseError> {
        self.maintain_log();
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Ok(Chunk {
            transaction,
            activation: self.activation,
        })
    }

    /// The size of the write-ahead log file now, in bytes (0 when there is none).
    pub fn log_bytes(&self) -> u64 {
        self.connection.path().map_or(0, |path| {
            std::fs::metadata(format!("{path}-wal")).map_or(0, |meta| meta.len())
        })
    }

    /// Run one `TRUNCATE` checkpoint of the log now, waiting for readers at most
    /// [`LogPolicy::wait`]: the log's pages are copied into the database file and, once no reader
    /// uses the log, the file is reset to nothing. Writers never wait for more than the wait; a
    /// reader that is still in the log after it makes the pass incomplete, not an error.
    pub fn checkpoint_log(&self) -> Result<LogCheckpoint, DatabaseError> {
        let bytes_before = self.log_bytes();
        self.connection.busy_timeout(self.policy.wait)?;
        let busy = self
            .connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                row.get::<_, i64>(0)
            });
        // The writer's own wait is the one every other statement uses, whatever the pass did.
        self.connection.busy_timeout(WRITER_WAIT)?;
        let completed = busy? == 0;
        Ok(LogCheckpoint {
            bytes_before,
            bytes_after: self.log_bytes(),
            completed,
        })
    }

    /// The size-triggered pass: when the log is over the limit and the last unfinished pass is
    /// far enough back, run one and log it. A failure is logged, not returned: the chunk that
    /// follows does not depend on it, and the next passive checkpoint still runs.
    fn maintain_log(&mut self) {
        if self.cooldown > 0 {
            self.cooldown -= 1;
            return;
        }
        let bytes = self.log_bytes();
        if bytes <= self.policy.limit_bytes {
            return;
        }
        match self.checkpoint_log() {
            Ok(pass) if pass.completed => info!(
                bytes_before = pass.bytes_before,
                bytes_after = pass.bytes_after,
                limit = self.policy.limit_bytes,
                "The write-ahead log was reset"
            ),
            Ok(pass) => {
                self.cooldown = self.policy.retry_after_chunks;
                warning!(
                    bytes_before = pass.bytes_before,
                    bytes_after = pass.bytes_after,
                    limit = self.policy.limit_bytes,
                    "The write-ahead log is over its limit and a reader still uses it"
                );
            }
            Err(error) => {
                self.cooldown = self.policy.retry_after_chunks;
                warning!(
                    bytes,
                    "The write-ahead log could not be checkpointed: {error}"
                );
            }
        }
    }

    /// Delete every row of every table, in one transaction: the store of a node that starts again
    /// from its genesis block, whose first start writes every table again, `meta` included.
    pub fn reset(&mut self) -> Result<(), DatabaseError> {
        if self.activation.is_some() {
            return Err(crate::values::invalid(
                "blocks",
                "cannot reset a configured history store",
            ));
        }
        let chunk = self.begin()?;
        chunk.transaction.execute_batch(
            "DELETE FROM undo; DELETE FROM transactions; DELETE FROM blocks; DELETE FROM rounds;
             DELETE FROM round_keys; DELETE FROM missed_blocks; DELETE FROM balances; DELETE FROM accounts;
             DELETE FROM names; DELETE FROM validators; DELETE FROM key_index; DELETE FROM supply;
             DELETE FROM round_state; DELETE FROM chain_state; DELETE FROM milestone_entries;
             DELETE FROM asset_exits; DELETE FROM asset_index; DELETE FROM asset_records; DELETE FROM asset_layer;
             DELETE FROM escrow_index; DELETE FROM escrow_entries;
             DELETE FROM recovery_decisions; DELETE FROM finality_changes; DELETE FROM meta;
             DELETE FROM validator_versions;",
        )?;
        chunk.commit()
    }
}

impl Drop for Database {
    /// Copy the log's committed pages into the database file as the writer closes: SQLite does
    /// so only when the last connection closes, and read-only connections may outlive the writer.
    /// A passive checkpoint never waits for a reader; what it leaves, the next open replays.
    fn drop(&mut self) {
        let _ = (self.connection).query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()));
    }
}

/// The tables appended to the schema of version 3 after builds of it were made, in the order the
/// check names the first one that is missing: the decided recovery records, then the set changes
/// that took effect.
const APPENDED_TABLES: [&str; 2] = ["recovery_decisions", "finality_changes"];

/// The first of the appended tables that `connection`'s file lacks, if any.
pub(crate) fn missing_table(connection: &Connection) -> rusqlite::Result<Option<&'static str>> {
    for table in APPENDED_TABLES {
        let held: i64 = connection.query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name = ?1",
            [table],
            |row| row.get(0),
        )?;
        if held == 0 {
            return Ok(Some(table));
        }
    }
    Ok(None)
}

/// Set the connection's options; the journal mode it then has.
pub(crate) fn configure(connection: &Connection) -> rusqlite::Result<String> {
    connection.busy_timeout(WRITER_WAIT)?;
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    let mode = connection.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
    connection.pragma_update(None, "synchronous", "FULL")?;
    connection.pragma_update(None, "foreign_keys", "ON")?;
    connection.pragma_update(None, "mmap_size", 0)?;
    connection.pragma_update(None, "cache_size", -8000)?;
    connection.pragma_update(None, "wal_autocheckpoint", CHECKPOINT_PAGES)?;
    connection.pragma_update(None, "journal_size_limit", 16 * 1024 * 1024)?;
    Ok(mode)
}

/// An error of opening the file: a file that is not an SQLite database is not a node's database
/// either.
fn open_error(error: rusqlite::Error) -> DatabaseError {
    if error.sqlite_error_code() == Some(ErrorCode::NotADatabase) {
        DatabaseError::SchemaVersion {
            found: "none (the file is not an SQLite database)".to_owned(),
            expected: SCHEMA_VERSION,
        }
    } else {
        DatabaseError::from(error)
    }
}

/// One chunk of blocks: a transaction on the writer connection. Its rows become visible, all at
/// once, when it is committed; dropping it rolls them back.
#[derive(Debug)]
pub struct Chunk<'d> {
    pub(crate) activation: Option<u32>,
    pub(crate) transaction: rusqlite::Transaction<'d>,
}

impl<'d> Chunk<'d> {
    /// Start one block's savepoint. The block's writes go through it; committing it keeps them in
    /// the chunk, and dropping it (a refused block) rolls back to the state of the chunk before
    /// the block.
    pub fn savepoint(&mut self) -> Result<Savepoint<'_, 'd>, DatabaseError> {
        self.transaction.execute_batch("SAVEPOINT block")?;
        Ok(Savepoint {
            chunk: self,
            open: true,
        })
    }

    /// Commit the chunk: every row it wrote is stored, durably, before this returns.
    pub fn commit(self) -> Result<(), DatabaseError> {
        self.transaction.commit()?;
        Ok(())
    }
}

/// One block's savepoint inside a [`Chunk`]. It gives access to the chunk's writes; dropping it
/// without [`Savepoint::commit`] rolls back what was written since it started.
///
/// Savepoints nest (a savepoint derefs to its chunk), and the borrows make them end in the
/// reverse order of their starts, which is the order SQLite requires.
#[derive(Debug)]
pub struct Savepoint<'c, 'd> {
    chunk: &'c mut Chunk<'d>,
    open: bool,
}

impl Savepoint<'_, '_> {
    /// Keep the block's writes in the chunk.
    pub fn commit(mut self) -> Result<(), DatabaseError> {
        self.open = false;
        self.chunk.transaction.execute_batch("RELEASE block")?;
        Ok(())
    }

    /// Roll back what was written since the savepoint started.
    pub fn rollback(mut self) -> Result<(), DatabaseError> {
        self.open = false;
        self.chunk
            .transaction
            .execute_batch("ROLLBACK TO block; RELEASE block")?;
        Ok(())
    }
}

impl Drop for Savepoint<'_, '_> {
    fn drop(&mut self) {
        if self.open {
            // Nothing can report an error from here. If the rollback fails, SQLite has already
            // rolled back the whole chunk, whose commit then fails.
            let _ = self
                .chunk
                .transaction
                .execute_batch("ROLLBACK TO block; RELEASE block");
        }
    }
}

impl<'d> Deref for Savepoint<'_, 'd> {
    type Target = Chunk<'d>;

    fn deref(&self) -> &Chunk<'d> {
        self.chunk
    }
}

impl<'d> DerefMut for Savepoint<'_, 'd> {
    fn deref_mut(&mut self) -> &mut Chunk<'d> {
        self.chunk
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A method of the same name as rusqlite's `Connection::load_extension_enable`, which exists
    /// only with rusqlite's `load_extension` feature. While the feature is off, a call resolves
    /// to this method; with the feature on it resolves to rusqlite's inherent (and `unsafe`)
    /// method, and the test below no longer compiles.
    trait NoExtensions {
        fn load_extension_enable(&self) -> &'static str;
    }

    impl NoExtensions for Connection {
        fn load_extension_enable(&self) -> &'static str {
            "rusqlite is built without extension loading"
        }
    }

    /// A new database in the system's temporary directory; removed when the test ends.
    struct Scratch {
        database: Option<Database>,
        dir: PathBuf,
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            drop(self.database.take());
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn scratch(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!(
            "heartwood-database-unit-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let database = Database::open(&Settings::in_data_dir(&dir)).unwrap();
        Scratch {
            database: Some(database),
            dir,
        }
    }

    #[test]
    fn the_writer_connection_has_the_documented_options() {
        let scratch = scratch("options");
        let database = scratch.database.as_ref().unwrap();
        let pragma = |name: &str| -> String {
            database
                .connection
                .pragma_query_value(None, name, |row| row.get::<_, rusqlite::types::Value>(0))
                .map(|value| format!("{value:?}"))
                .unwrap()
        };
        assert_eq!(pragma("journal_mode"), r#"Text("wal")"#);
        assert_eq!(pragma("synchronous"), "Integer(2)");
        assert_eq!(pragma("foreign_keys"), "Integer(1)");
        assert_eq!(pragma("busy_timeout"), "Integer(5000)");
        assert_eq!(pragma("mmap_size"), "Integer(0)");
        assert_eq!(pragma("cache_size"), "Integer(-8000)");
        assert_eq!(pragma("journal_size_limit"), "Integer(16777216)");
        assert_eq!(pragma("wal_autocheckpoint"), "Integer(10000)");
        assert_eq!(pragma("trusted_schema"), "Integer(0)");
        assert!(
            database
                .connection
                .db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE)
                .unwrap()
        );
    }

    #[test]
    fn an_empty_file_gets_the_current_schema() {
        let scratch = scratch("schema");
        let database = scratch.database.as_ref().unwrap();
        let version: i64 = database
            .connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, i64::from(SCHEMA_VERSION));
        let mut statement = database
            .connection
            .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
            .unwrap();
        let tables: Vec<String> = statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            tables,
            [
                "accounts",
                "asset_exits",
                "asset_index",
                "asset_layer",
                "asset_records",
                "balances",
                "blocks",
                "chain_state",
                "escrow_entries",
                "escrow_index",
                "finality_changes",
                "key_index",
                "meta",
                "milestone_entries",
                "missed_blocks",
                "names",
                "recovery_decisions",
                "round_keys",
                "round_state",
                "rounds",
                "supply",
                "transactions",
                "undo",
                "validator_versions",
                "validators",
            ]
        );
    }

    #[test]
    fn extensions_cannot_be_loaded() {
        // At build time: rusqlite's extension API is absent.
        let scratch = scratch("extensions");
        let database = scratch.database.as_ref().unwrap();
        assert_eq!(
            database.connection.load_extension_enable(),
            "rusqlite is built without extension loading"
        );
        // At run time: SQL's load_extension() is refused.
        let error = database
            .connection
            .query_row("SELECT load_extension('libnothing')", [], |row| {
                row.get::<_, rusqlite::types::Value>(0)
            })
            .unwrap_err();
        assert!(error.to_string().contains("not authorized"), "{error}");
    }
}
