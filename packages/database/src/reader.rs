//! Read-only connections for the readers of the committed chain (the node API, the peer-to-peer
//! server), so that a read never waits for the writer and never writes.
//!
//! A [`Reader`] is a connection opened read-only on the node's file: SQLite refuses any write on
//! it (`query_only` is on besides), the schema is not trusted and extensions are never loaded, as
//! on the writer. Its reads see the rows committed so far. A [`Snapshot`] is one read transaction
//! on a reader: every read through it sees the same commit, however many chunks the writer
//! commits meanwhile (WAL mode), so a tip read first and a record read after it belong together.
//!
//! A read transaction keeps the write-ahead log from being reset for as long as it is open, and
//! one that is replaced by the next before the log is free keeps it for good. So a snapshot has a
//! lifetime cap ([`SnapshotPolicy::max_age`]): a read through one that is older (and each step of
//! an account walk) answers [`DatabaseError::Busy`], and the caller drops it. And while the log
//! file is over [`SnapshotPolicy::gate_log_bytes`] (the writer's pass is due), a new snapshot waits
//! up to [`SnapshotPolicy::gate_wait`] for the writer to reset it, so that the pass finds a gap;
//! after the wait it starts anyway, so a read is never held back for long.
//!
//! A [`ReaderPool`] holds a fixed number of readers, so the memory and the file handles the
//! serving side takes are bounded; a caller waits for a free reader for a bounded time and
//! otherwise hears [`DatabaseError::Busy`].

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use self::age::Started;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior};

use crate::connection::{SCHEMA_VERSION, Settings};
use crate::errors::DatabaseError;

/// How long a [`Snapshot`] lives, and when a new one waits for the writer's checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotPolicy {
    /// The longest a snapshot answers reads. Default 60 s: twice the longest budget a caller gives
    /// a walk through one (30 s), so that no read that is within its own budget meets the cap.
    pub max_age: Duration,
    /// The size of the log file above which a new snapshot waits for the writer to reset it.
    /// Default 128 MiB, the writer's own limit ([`crate::LogPolicy::limit_bytes`]).
    pub gate_log_bytes: u64,
    /// The longest a new snapshot waits at that gate. Default 1 s.
    pub gate_wait: Duration,
}

impl Default for SnapshotPolicy {
    fn default() -> SnapshotPolicy {
        SnapshotPolicy {
            max_age: Duration::from_secs(60),
            gate_log_bytes: 128 * 1024 * 1024,
            gate_wait: Duration::from_secs(1),
        }
    }
}

/// How many steps of SQLite's virtual machine pass between two looks at a snapshot's age.
const INTERRUPT_LOOK_STEPS: i32 = 10_000;

/// How often a snapshot at the gate looks at the log again.
const GATE_POLL: Duration = Duration::from_millis(10);

/// The one place the crate reads a clock: how long a snapshot has been open. It serves reads only
/// and never reaches a stored row or a block's result.
#[allow(
    clippy::disallowed_types,
    reason = "a snapshot's age is the one wall-clock reading of the store; no row or consensus result depends on it"
)]
mod age {
    use std::time::{Duration, Instant};

    /// When a snapshot started.
    #[derive(Debug, Clone, Copy)]
    pub(super) struct Started(Instant);

    impl Started {
        /// Now.
        pub(super) fn now() -> Started {
            Started(Instant::now())
        }

        /// Whether more than `max` has passed.
        pub(super) fn older_than(self, max: Duration) -> bool {
            self.0.elapsed() > max
        }

        /// Sleep in steps of `poll` while `held` says so, for `max` at most.
        pub(super) fn pause_while(max: Duration, poll: Duration, mut held: impl FnMut() -> bool) {
            let started = Instant::now();
            while held() && started.elapsed() < max {
                std::thread::sleep(poll);
            }
        }
    }
}

/// The pages each reader's cache holds, as SQLite's negative size in kibibytes (4 MB).
const READER_CACHE_KIB: i64 = -4000;

/// A read-only connection to the node's file.
#[derive(Debug)]
pub struct Reader {
    pub(crate) activation: Option<u32>,
    connection: Connection,
    policy: SnapshotPolicy,
    /// When the snapshot that is open on the connection started, for the interrupt of a statement
    /// that outlasts it.
    deadline: Arc<Mutex<Option<Started>>>,
}

impl Reader {
    /// Open the file of `settings` read-only. The file must exist and hold the current schema
    /// version (the writer creates it): a missing file, a file of another version and a file that
    /// is not a node's database are errors; nothing is created.
    pub fn open(settings: &Settings) -> Result<Reader, DatabaseError> {
        Reader::open_with(settings, SnapshotPolicy::default())
    }

    /// Read the committed SQLite schema number, including any frames still in the WAL.
    /// Unlike opening a reader for chain queries, this also works for a different schema. A
    /// rollback journal that an interrupted write left (a first start stopped while SQLite made
    /// the file) is rolled back first, which only a connection that may write can do; where none
    /// may, the read-only read says why.
    pub fn store_version(settings: &Settings) -> Result<i64, DatabaseError> {
        let mut journal = settings.path.as_os_str().to_owned();
        journal.push("-journal");
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        if std::path::Path::new(&journal).is_file()
            && let Ok(writer) = Connection::open_with_flags(&settings.path, flags)
        {
            let _ = writer.busy_timeout(Duration::from_millis(5000));
            let _ = writer.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0));
        }
        Self::read_only(settings).map(|(_, version)| version)
    }

    fn read_only(settings: &Settings) -> Result<(Connection, i64), DatabaseError> {
        // No URI file names: the path is a path.
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let named = |error| match settings.path.is_file() {
            true => crate::connection::open_error(&settings.path, error),
            false => DatabaseError::from(error),
        };
        let connection = Connection::open_with_flags(&settings.path, flags).map_err(named)?;
        Self::configure(&connection)?;
        let version: i64 = connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(named)?;
        Ok((connection, version))
    }

    fn configure(connection: &Connection) -> rusqlite::Result<()> {
        connection.busy_timeout(Duration::from_millis(5000))?;
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
        connection.pragma_update(None, "query_only", true)?;
        connection.pragma_update(None, "mmap_size", 0)?;
        connection.pragma_update(None, "cache_size", READER_CACHE_KIB)
    }

    /// [`Reader::open`] whose snapshots follow `policy`.
    pub fn open_with(settings: &Settings, policy: SnapshotPolicy) -> Result<Reader, DatabaseError> {
        Self::open_schema(
            settings,
            policy,
            false,
            heartwood_crypto::managers::config::SEALING_HEIGHT,
        )
    }

    /// Read the chain identity, blocks and milestone entries before a possible upgrade. These
    /// reads use tables shared by versions 3 and 4. Serving readers still require version 4.
    pub fn for_recovery(settings: &Settings) -> Result<Reader, DatabaseError> {
        Self::open_schema(
            settings,
            SnapshotPolicy::default(),
            true,
            heartwood_crypto::managers::config::SEALING_HEIGHT,
        )
    }

    /// Open only a v5 file configured for this activation.
    pub fn open_sealing(settings: &Settings, height: u32) -> Result<Self, DatabaseError> {
        Self::open_schema(settings, SnapshotPolicy::default(), false, Some(height))
    }

    fn open_schema(
        settings: &Settings,
        policy: SnapshotPolicy,
        recovery: bool,
        activation: Option<u32>,
    ) -> Result<Reader, DatabaseError> {
        let (connection, version) = Self::read_only(settings)?;
        Self::from_connection(connection, version, policy, recovery, activation)
    }

    // Preserve the read-only, no-follow handle inspected with the index.
    pub(crate) fn inspected(
        connection: Connection,
        activation: Option<u32>,
    ) -> Result<Self, DatabaseError> {
        Self::configure(&connection)?;
        let version = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        Self::from_connection(
            connection,
            version,
            SnapshotPolicy::default(),
            false,
            activation,
        )
    }

    fn from_connection(
        mut connection: Connection,
        version: i64,
        policy: SnapshotPolicy,
        recovery: bool,
        activation: Option<u32>,
    ) -> Result<Self, DatabaseError> {
        let expected = if let Some(height) = activation {
            crate::sealing::check_schema(&connection, height)?;
            crate::sealing::PRIMARY_VERSION
        } else {
            SCHEMA_VERSION
        };
        let current = version == i64::from(expected);
        if current || version == 3 {
            let node: Option<i64> = connection
                .query_row(
                    "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'chain_state'",
                    [],
                    |row| row.get(0),
                )
                .optional()?;
            if node.is_some() {
                if let Some(table) = crate::connection::missing_table(&connection)? {
                    return Err(DatabaseError::MissingTable {
                        table,
                        version: if current { SCHEMA_VERSION } else { 3 },
                    });
                }
            } else if current || recovery {
                return Err(DatabaseError::SchemaVersion {
                    found: "none (the file holds tables of another program)".to_owned(),
                    expected: SCHEMA_VERSION,
                });
            }
        }
        if !(current || recovery && version == 3) {
            return Err(DatabaseError::SchemaVersion {
                found: version.to_string(),
                expected: SCHEMA_VERSION,
            });
        }
        // A statement that runs past the lifetime cap of the snapshot it belongs to is interrupted
        // (it fails as `Busy`), so that a read nobody waits for any more cannot hold its reader for
        // as long as one statement lasts. With no snapshot there is no deadline.
        let deadline: Arc<Mutex<Option<Started>>> = Arc::default();
        let (watched, max_age) = (Arc::clone(&deadline), policy.max_age);
        connection.progress_handler(
            INTERRUPT_LOOK_STEPS,
            Some(move || {
                let started = *watched.lock().unwrap_or_else(PoisonError::into_inner);
                started.is_some_and(|started| started.older_than(max_age))
            }),
        )?;
        Ok(Reader {
            activation,
            connection,
            policy,
            deadline,
        })
    }

    pub(crate) fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Start a read transaction: every read through the [`Snapshot`] sees the same commit. The
    /// snapshot is taken now, not at the first read of the caller's.
    pub fn snapshot(&mut self) -> Result<Snapshot<'_>, DatabaseError> {
        let policy = self.policy;
        if let Some(path) = self.connection.path().map(|path| format!("{path}-wal")) {
            Started::pause_while(policy.gate_wait, GATE_POLL, || {
                std::fs::metadata(&path).is_ok_and(|log| log.len() > policy.gate_log_bytes)
            });
        }
        // The snapshot's clock starts before its first read; a statement that runs past the
        // lifetime cap is interrupted (see `Reader::open_with`).
        let started = Started::now();
        *self.deadline.lock().unwrap_or_else(PoisonError::into_inner) = Some(started);
        let deadline = Arc::clone(&self.deadline);
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)?;
        let snapshot = Snapshot {
            activation: self.activation,
            transaction,
            started,
            max_age: policy.max_age,
            deadline,
        };
        // A deferred transaction takes its snapshot at its first read.
        snapshot
            .transaction
            .query_row("SELECT COUNT(*) FROM chain_state", [], |row| {
                row.get::<_, i64>(0)
            })?;
        Ok(snapshot)
    }
}

/// One read transaction on a [`Reader`]: the rows of one commit. Dropping it ends the
/// transaction.
#[derive(Debug)]
pub struct Snapshot<'r> {
    pub(crate) activation: Option<u32>,
    transaction: rusqlite::Transaction<'r>,
    started: Started,
    max_age: Duration,
    deadline: Arc<Mutex<Option<Started>>>,
}

impl Drop for Snapshot<'_> {
    fn drop(&mut self) {
        // The reader keeps no deadline of a snapshot that is gone.
        *self.deadline.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

impl Snapshot<'_> {
    /// The connection, while the snapshot is within its lifetime cap; after it
    /// [`DatabaseError::Busy`], and the caller lets the snapshot go.
    pub(crate) fn connection(&self) -> Result<&Connection, DatabaseError> {
        if self.expired() {
            return Err(DatabaseError::Busy);
        }
        Ok(&self.transaction)
    }

    /// Whether the snapshot is past its lifetime cap.
    pub(crate) fn expired(&self) -> bool {
        self.started.older_than(self.max_age)
    }
}

/// A fixed number of [`Reader`]s shared by the threads that serve reads.
#[derive(Debug)]
pub struct ReaderPool {
    free: Mutex<Vec<Reader>>,
    available: Condvar,
    size: usize,
}

impl ReaderPool {
    /// `size` readers (at least one) opened on the file of `settings`. The file must exist.
    pub fn open(settings: &Settings, size: usize) -> Result<ReaderPool, DatabaseError> {
        ReaderPool::open_with(settings, size, SnapshotPolicy::default())
    }

    /// [`ReaderPool::open`] whose readers' snapshots follow `policy`.
    pub fn open_with(
        settings: &Settings,
        size: usize,
        policy: SnapshotPolicy,
    ) -> Result<ReaderPool, DatabaseError> {
        let size = size.max(1);
        let readers = (0..size)
            .map(|_| Reader::open_with(settings, policy))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ReaderPool {
            free: Mutex::new(readers),
            available: Condvar::new(),
            size,
        })
    }

    /// The number of readers the pool holds.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Run `read` on a free reader, waiting at most `wait` for one; the reader goes back when
    /// `read` returns. This blocks the calling thread: an async caller uses a blocking task.
    pub fn with<T>(
        &self,
        wait: Duration,
        read: impl FnOnce(&mut Reader) -> Result<T, DatabaseError>,
    ) -> Result<T, DatabaseError> {
        let reader = {
            let free = self.free.lock().unwrap_or_else(PoisonError::into_inner);
            let (mut free, _) = self
                .available
                .wait_timeout_while(free, wait, |free| free.is_empty())
                .unwrap_or_else(PoisonError::into_inner);
            free.pop().ok_or(DatabaseError::Busy)?
        };
        // The lease gives the reader back when it ends, a panic of `read` included.
        let mut lease = Lease {
            pool: self,
            reader: Some(reader),
        };
        match lease.reader.as_mut() {
            Some(reader) => read(reader),
            None => Err(DatabaseError::Busy),
        }
    }
}

/// A reader on loan from a pool.
struct Lease<'p> {
    pool: &'p ReaderPool,
    reader: Option<Reader>,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if let Some(reader) = self.reader.take() {
            self.pool
                .free
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(reader);
            self.pool.available.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::Database;

    #[test]
    fn a_reader_cannot_write_even_when_asked_to() {
        let dir =
            std::env::temp_dir().join(format!("heartwood-reader-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let settings = Settings::in_data_dir(&dir);
        let database = Database::open(&settings).unwrap();
        let reader = Reader::open(&settings).unwrap();
        let refused = reader.connection().execute_batch("DELETE FROM blocks");
        assert!(refused.is_err());
        let refused = reader
            .connection()
            .execute_batch("CREATE TABLE intruder (x INTEGER)");
        assert!(refused.is_err());
        drop((reader, database));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_abandoned_read_stops_within_its_budget_and_frees_its_reader() {
        let dir =
            std::env::temp_dir().join(format!("heartwood-reader-budget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let settings = Settings::in_data_dir(&dir);
        let database = Database::open(&settings).unwrap();
        let policy = SnapshotPolicy {
            max_age: Duration::from_millis(300),
            ..SnapshotPolicy::default()
        };
        let pool = ReaderPool::open_with(&settings, 1, policy).unwrap();
        // One statement that counts to a number that takes seconds: the reader that runs it stops
        // at the snapshot's budget (the statement is interrupted, not left to end), and answers
        // `Busy`.
        let started = Started::now();
        let read = pool.with(Duration::from_secs(1), |reader| {
            let snapshot = reader.snapshot()?;
            let count: i64 = snapshot.connection()?.query_row(
                "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 400000000) \
                 SELECT COUNT(*) FROM c",
                [],
                |row| row.get(0),
            )?;
            Ok(count)
        });
        assert!(matches!(read, Err(DatabaseError::Busy)), "{read:?}");
        assert!(!started.older_than(Duration::from_secs(5)));
        // The reader went back to the pool, and the next snapshot has a budget of its own.
        let again = pool.with(Duration::from_millis(100), |reader| {
            let snapshot = reader.snapshot()?;
            Ok(snapshot
                .connection()?
                .query_row("SELECT 7", [], |row| row.get::<_, i64>(0))?)
        });
        assert_eq!(again.unwrap(), 7);
        drop((pool, database));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
