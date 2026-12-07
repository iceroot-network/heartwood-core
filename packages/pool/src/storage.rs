//! `pool.sqlite`: the admitted transactions, so that a restarted node
//! adds them again.
//!
//! The table is `pool_transactions (n INTEGER PRIMARY KEY AUTOINCREMENT, height, id UNIQUE,
//! recipientId, senderId, serialised)` in WAL mode, with `synchronous = NORMAL`. A row is written
//! only once its transaction has been admitted. When the clear marker exists at open, the file and
//! its `-shm` and `-wal` files are removed, and then the marker, and the pool starts empty; a file
//! that cannot be removed stops the open with an error that names it, and the marker stays.

use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use heartwood_crypto::transactions::TransactionId;
use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags, params};

use crate::errors::StorageError;

/// The name of the table.
pub const TABLE: &str = "pool_transactions";

/// The file name of the clear marker, in the node's temp directory.
pub const CLEAR_MARKER: &str = "clear-pool.lock";

/// The schema: the table and its two indexes.
const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS pool_transactions (
        n                  INTEGER      PRIMARY KEY AUTOINCREMENT,
        height             INTEGER      NOT NULL,
        id                 VARCHAR(64)  NOT NULL,
        recipientId        TEXT         NOT NULL,
        senderId           VARCHAR(34)  NOT NULL,
        serialised         BLOB         NOT NULL
    );
    CREATE UNIQUE INDEX IF NOT EXISTS pool_id ON pool_transactions (id);
    CREATE INDEX IF NOT EXISTS pool_height ON pool_transactions (height);
";

/// A row of the pool's table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTransaction {
    /// The tip's height when the transaction was admitted.
    pub height: u32,
    /// The transaction id.
    pub id: TransactionId,
    /// The recipients' addresses joined by commas; empty for a type without recipients.
    pub recipient_id: String,
    /// The sender's address.
    pub sender_id: String,
    /// The transaction's bytes.
    pub serialised: Vec<u8>,
}

/// A row's place in the order the rows were stored (the table's `n`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct StoredAt(i64);

impl StoredAt {
    /// The place before the first row.
    pub(crate) const FIRST: StoredAt = StoredAt(0);
}

/// The open `pool.sqlite`.
#[derive(Debug)]
pub struct Storage {
    connection: Connection,
    path: PathBuf,
}

impl Storage {
    /// Open the file at `path`, creating it, its directory and the table when needed. When
    /// `clear_marker` names a file that exists, the pool's file and its `-shm` and `-wal` files are
    /// removed first, in that order (one that does not exist is already gone), and the marker last;
    /// a file that cannot be removed ends the open with an error that names it and leaves the
    /// marker in place, so that the next start clears again. A file SQLite does not accept ends it
    /// with an error that names the file and what to do.
    pub fn open(path: &Path, clear_marker: Option<&Path>) -> Result<Storage, StorageError> {
        if let Some(marker) = clear_marker.filter(|marker| marker.exists()) {
            for file in [
                path.to_path_buf(),
                suffixed(path, "-shm"),
                suffixed(path, "-wal"),
            ] {
                if let Err(error) = fs::remove_file(&file)
                    && error.kind() != ErrorKind::NotFound
                {
                    return Err(StorageError::File {
                        path: file,
                        detail: format!(
                            "{error}; the clearing marker {} stays and the next start tries again: remove the file by hand or fix its permissions",
                            marker.display()
                        ),
                    });
                }
            }
            if let Err(error) = fs::remove_file(marker)
                && error.kind() != ErrorKind::NotFound
            {
                return Err(StorageError::File {
                    path: marker.to_path_buf(),
                    detail: format!(
                        "{error}; the pool files are cleared, remove this marker by hand or the next start clears the pool again"
                    ),
                });
            }
        }
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(|error| StorageError::File {
                path: parent.to_path_buf(),
                detail: error.to_string(),
            })?;
        }
        // As the store opens its file: no URI file names (the path is a path), and a schema that
        // is only this file's.
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let connection = Self::connect(path, flags).map_err(|error| StorageError::File {
            path: path.to_path_buf(),
            detail: format!("SQLite does not accept it: {error}; {}", remedy()),
        })?;
        Ok(Storage {
            connection,
            path: path.to_path_buf(),
        })
    }

    /// The connection to `path`, set up as the store sets up its own.
    fn connect(path: &Path, flags: OpenFlags) -> Result<Connection, rusqlite::Error> {
        let connection = Connection::open_with_flags(path, flags)?;
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
        // `journal_mode` answers with the mode it set, so it is read as a query.
        connection.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))?;
        connection.execute_batch("PRAGMA synchronous = NORMAL;")?;
        connection.execute_batch(SCHEMA)?;
        Ok(connection)
    }

    /// A row error with the file it was read from and what to do about it.
    fn named(&self, error: StorageError) -> StorageError {
        match error {
            StorageError::CorruptRow(row) => {
                StorageError::CorruptRow(format!("{row} in {}; {}", self.path.display(), remedy()))
            }
            other => other,
        }
    }

    /// Store an admitted transaction.
    pub fn add(&mut self, row: &StoredTransaction) -> Result<(), StorageError> {
        self.connection
            .prepare_cached(
                "INSERT INTO pool_transactions (height, id, recipientId, senderId, serialised) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?
            .execute(params![
                row.height,
                row.id.to_hex(),
                row.recipient_id,
                row.sender_id,
                row.serialised
            ])?;
        Ok(())
    }

    /// Whether the transaction `id` is stored.
    pub fn has(&self, id: &TransactionId) -> Result<bool, StorageError> {
        let count: i64 = self
            .connection
            .prepare_cached("SELECT COUNT(*) FROM pool_transactions WHERE id = ?1")?
            .query_row([id.to_hex()], |row| row.get(0))?;
        Ok(count > 0)
    }

    /// Every row, in the order they were stored.
    pub fn all(&self) -> Result<Vec<StoredTransaction>, StorageError> {
        let page = self.page(StoredAt::FIRST, i64::MAX)?;
        Ok(page.into_iter().map(|(_, row)| row).collect())
    }

    /// The next rows in the order they were stored after the row at `after`
    /// ([`StoredAt::FIRST`]: from the first), at most `limit` of them, each with its place.
    pub(crate) fn page(
        &self,
        after: StoredAt,
        limit: i64,
    ) -> Result<Vec<(StoredAt, StoredTransaction)>, StorageError> {
        let mut statement = self.connection.prepare_cached(
            "SELECT n, height, id, recipientId, senderId, serialised FROM pool_transactions \
             WHERE n > ?1 ORDER BY n LIMIT ?2",
        )?;
        let rows = statement.query_map([after.0, limit], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Vec<u8>>(5)?,
            ))
        })?;
        let mut stored = Vec::new();
        for row in rows {
            let (n, height, id, recipient_id, sender_id, serialised) = row?;
            let row = StoredTransaction {
                height: u32::try_from(height).map_err(|_| {
                    self.named(StorageError::CorruptRow(format!("height {height} of {id}")))
                })?,
                id: parse_id(&id).map_err(|error| self.named(error))?,
                recipient_id,
                sender_id,
                serialised,
            };
            stored.push((StoredAt(n), row));
        }
        Ok(stored)
    }

    /// The id and sender of every row whose height is at most `height`, the newest first.
    pub fn old(&self, height: i64) -> Result<Vec<(TransactionId, String)>, StorageError> {
        let mut statement = self.connection.prepare_cached(
            "SELECT id, senderId FROM pool_transactions WHERE height <= ?1 ORDER BY n DESC",
        )?;
        let rows = statement.query_map([height], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut old = Vec::new();
        for row in rows {
            let (id, sender) = row?;
            old.push((parse_id(&id).map_err(|error| self.named(error))?, sender));
        }
        Ok(old)
    }

    /// Remove the row of transaction `id`, if there is one.
    pub fn remove(&mut self, id: &TransactionId) -> Result<(), StorageError> {
        self.connection
            .prepare_cached("DELETE FROM pool_transactions WHERE id = ?1")?
            .execute([id.to_hex()])?;
        Ok(())
    }

    /// Remove every row.
    pub fn flush(&mut self) -> Result<(), StorageError> {
        self.connection
            .execute("DELETE FROM pool_transactions", [])?;
        Ok(())
    }

    /// Hold the changes from here in one transaction, which [`Storage::commit`] writes and
    /// [`Storage::roll_back`] discards.
    pub fn begin(&mut self) -> Result<(), StorageError> {
        self.connection.execute_batch("BEGIN")?;
        Ok(())
    }

    /// Write the changes held since [`Storage::begin`].
    pub fn commit(&mut self) -> Result<(), StorageError> {
        self.connection.execute_batch("COMMIT")?;
        Ok(())
    }

    /// Discard the changes held since [`Storage::begin`].
    pub fn roll_back(&mut self) -> Result<(), StorageError> {
        self.connection.execute_batch("ROLLBACK")?;
        Ok(())
    }
}

/// What to do about a pool file that cannot be used: it only mirrors the pool, so it may be
/// cleared.
fn remedy() -> String {
    format!(
        "the file only mirrors the pool: stop the node and clear it (`heartwood pool clear`, which creates the {CLEAR_MARKER} marker in the node's temporary directory) or delete it with its -shm and -wal files, then start the node again"
    )
}

/// `path` with `suffix` added to its file name.
fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(path.as_os_str());
    name.push(suffix);
    PathBuf::from(name)
}

/// A stored id, which the pool wrote as 64 hex digits.
fn parse_id(id: &str) -> Result<TransactionId, StorageError> {
    let bad = || StorageError::CorruptRow(format!("id {id:?}"));
    if id.len() != 64 || !id.is_ascii() {
        return Err(bad());
    }
    let mut bytes = [0u8; 32];
    for (index, pair) in id.as_bytes().chunks(2).enumerate() {
        let text = std::str::from_utf8(pair).map_err(|_| bad())?;
        let byte = u8::from_str_radix(text, 16).map_err(|_| bad())?;
        *bytes.get_mut(index).ok_or_else(bad)? = byte;
    }
    Ok(TransactionId(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(n: u8, height: u32) -> StoredTransaction {
        StoredTransaction {
            height,
            id: TransactionId([n; 32]),
            recipient_id: if n.is_multiple_of(2) {
                String::new()
            } else {
                format!("r{n},s{n}")
            },
            sender_id: format!("sender{n}"),
            serialised: vec![n; usize::from(n) + 1],
        }
    }

    #[test]
    fn the_file_is_opened_as_the_store_opens_its_own() {
        let dir = tempdir("flags");
        let storage = Storage::open(&dir.join("pool.sqlite"), None).unwrap();
        let config = |flag| storage.connection.db_config(flag).unwrap();
        assert!(config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE));
        assert!(!config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA));
    }

    #[test]
    fn rows_round_trip_in_storage_order() {
        let dir = tempdir("round-trip");
        let path = dir.join("pool").join("pool.sqlite");
        let mut storage = Storage::open(&path, None).unwrap();
        for (n, height) in [(3, 10), (1, 12), (2, 11)] {
            storage.add(&row(n, height)).unwrap();
        }
        assert_eq!(
            storage.all().unwrap(),
            vec![row(3, 10), row(1, 12), row(2, 11)]
        );
        assert!(storage.has(&row(1, 0).id).unwrap());
        assert!(!storage.has(&row(4, 0).id).unwrap());
        // Rows at or below a height, the newest first.
        let old = storage.old(11).unwrap();
        assert_eq!(
            old,
            vec![
                (row(2, 0).id, "sender2".into()),
                (row(3, 0).id, "sender3".into())
            ]
        );
        // The id is unique.
        assert!(matches!(
            storage.add(&row(3, 99)),
            Err(StorageError::Sqlite(_))
        ));
        storage.remove(&row(3, 0).id).unwrap();
        storage.remove(&row(9, 0).id).unwrap();
        drop(storage);
        let mut storage = Storage::open(&path, None).unwrap();
        assert_eq!(storage.all().unwrap(), vec![row(1, 12), row(2, 11)]);
        storage.flush().unwrap();
        assert!(storage.all().unwrap().is_empty());
        let mode: String = storage
            .connection
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
    }

    #[test]
    fn the_clear_marker_empties_the_storage() {
        let dir = tempdir("clear");
        let path = dir.join("pool.sqlite");
        let marker = dir.join(CLEAR_MARKER);
        let mut storage = Storage::open(&path, Some(&marker)).unwrap();
        storage.add(&row(1, 1)).unwrap();
        drop(storage);
        // No marker: the rows stay.
        assert_eq!(
            Storage::open(&path, Some(&marker))
                .unwrap()
                .all()
                .unwrap()
                .len(),
            1
        );
        fs::write(&marker, b"").unwrap();
        let storage = Storage::open(&path, Some(&marker)).unwrap();
        assert!(storage.all().unwrap().is_empty());
        assert!(!marker.exists());
        // A marker without a pool file: nothing to remove, an empty pool.
        drop(storage);
        fs::remove_file(&path).unwrap();
        fs::write(&marker, b"").unwrap();
        assert!(
            Storage::open(&path, Some(&marker))
                .unwrap()
                .all()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn corrupt_rows_are_typed_errors() {
        let dir = tempdir("corrupt");
        let storage = Storage::open(&dir.join("pool.sqlite"), None).unwrap();
        storage
            .connection
            .execute(
                "INSERT INTO pool_transactions (height, id, recipientId, senderId, serialised) \
                 VALUES (1, 'not hex', '', 's', x'00')",
                [],
            )
            .unwrap();
        assert!(matches!(storage.all(), Err(StorageError::CorruptRow(_))));
        assert!(matches!(storage.old(5), Err(StorageError::CorruptRow(_))));
    }

    #[test]
    fn a_corrupt_row_names_the_file_the_row_and_the_remedy() {
        let dir = tempdir("corrupt-text");
        let path = dir.join("pool.sqlite");
        let storage = Storage::open(&path, None).unwrap();
        storage
            .connection
            .execute(
                "INSERT INTO pool_transactions (height, id, recipientId, senderId, serialised) \
                 VALUES (1, 'not hex', '', 's', x'00')",
                [],
            )
            .unwrap();
        let text = storage.all().unwrap_err().to_string();
        assert!(text.contains("not hex"), "{text}");
        assert!(text.contains(&path.display().to_string()), "{text}");
        assert!(text.contains(CLEAR_MARKER), "{text}");
        assert!(text.contains("pool clear"), "{text}");
    }

    #[test]
    fn a_file_sqlite_does_not_accept_is_named_with_the_remedy() {
        let dir = tempdir("not-a-database");
        let path = dir.join("pool.sqlite");
        fs::write(&path, vec![0x5a; 4096]).unwrap();
        let text = Storage::open(&path, None).unwrap_err().to_string();
        assert!(text.contains(&path.display().to_string()), "{text}");
        assert!(text.contains(CLEAR_MARKER), "{text}");
    }

    #[test]
    fn the_marker_goes_only_after_the_files_are_gone() {
        let dir = tempdir("marker-last");
        let path = dir.join("pool.sqlite");
        let marker = dir.join(CLEAR_MARKER);
        let mut storage = Storage::open(&path, None).unwrap();
        storage.add(&row(1, 1)).unwrap();
        drop(storage);
        // A -wal that cannot be removed (a directory with something in it).
        let wal = suffixed(&path, "-wal");
        let _ = fs::remove_file(&wal);
        fs::create_dir(&wal).unwrap();
        fs::write(wal.join("held"), b"x").unwrap();
        fs::write(&marker, b"").unwrap();
        let text = Storage::open(&path, Some(&marker)).unwrap_err().to_string();
        assert!(text.contains(&wal.display().to_string()), "{text}");
        assert!(text.contains(&marker.display().to_string()), "{text}");
        assert!(marker.exists(), "the marker stays while a file is left");
        // Once the file is out of the way the next start clears and takes the marker.
        fs::remove_dir_all(&wal).unwrap();
        let storage = Storage::open(&path, Some(&marker)).unwrap();
        assert!(storage.all().unwrap().is_empty());
        assert!(!marker.exists());
    }

    #[test]
    fn a_missing_pool_file_does_not_keep_the_others_from_being_cleared() {
        let dir = tempdir("clear-past-missing");
        let path = dir.join("pool.sqlite");
        let marker = dir.join(CLEAR_MARKER);
        let shm = suffixed(&path, "-shm");
        fs::write(&shm, b"stale").unwrap();
        fs::write(&marker, b"").unwrap();
        let storage = Storage::open(&path, Some(&marker)).unwrap();
        assert!(storage.all().unwrap().is_empty());
        assert!(!marker.exists());
        assert!(!shm.exists() || fs::read(&shm).unwrap() != b"stale");
    }

    fn tempdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "heartwood-pool-storage-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }
}
