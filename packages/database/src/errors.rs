//! Error types of the crate.

use std::path::PathBuf;

use thiserror::Error;

/// A read or a write of the database failed.
///
/// Every one is fatal for a node: after a failed commit the state in memory is ahead of the
/// store, so the node stops, and its next start restores from the store.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DatabaseError {
    /// SQLite could not open the file or refused a statement.
    #[error("SQLite: {0}")]
    Sqlite(String),
    /// The directory of the database file could not be created.
    #[error("cannot create {}: {detail}", path.display())]
    Directory {
        /// The directory.
        path: PathBuf,
        /// Why.
        detail: String,
    },
    /// A stored row cannot be read back: a value has the wrong type or is out of its range, or an
    /// id, key, hash or amount does not have its length.
    #[error("{table}: a stored row cannot be read: {detail}")]
    CorruptRow {
        /// The table.
        table: &'static str,
        /// What is wrong.
        detail: String,
    },
    /// A row is refused for writing: its columns contradict each other.
    #[error("{table}: a row cannot be stored: {detail}")]
    InvalidRow {
        /// The table.
        table: &'static str,
        /// What is wrong.
        detail: String,
    },
    /// The file holds another schema version than this build reads, or is not a database of a
    /// node. The text of a file of an earlier version says what the operator does.
    #[error("the database has schema version {found}; this node reads version {expected}{}", way_out(.found, *.expected))]
    SchemaVersion {
        /// The version the file names, or a description of what was found instead.
        found: String,
        /// The version this build reads.
        expected: u32,
    },
    /// The file holds the schema version this build reads but not one of its tables: an earlier
    /// build of the same version made it. It is not completed; the text says what the operator
    /// does.
    #[error(
        "the database has schema version {version} but no table {table}: the store was written by an \
         earlier build of this release, which did not create the table, and this release does not \
         add it; {}",
        REMEDY
    )]
    MissingTable {
        /// The table that is missing.
        table: &'static str,
        /// The version the file names, which is the one this build reads.
        version: u32,
    },
    /// Every reader of a [`crate::ReaderPool`] stayed in use for the time the caller would wait,
    /// or a [`crate::Snapshot`] is past its lifetime cap (the caller drops it and asks again).
    #[error("every reader of the pool is in use, or the snapshot was open too long")]
    Busy,
}

/// What an operator does with a store this build does not read: delete the store and let the node
/// sync the chain again. One literal, which both texts below take.
macro_rules! remedy {
    () => {
        "delete the `database` directory of the node's data directory (`heartwood env paths` \
         prints the data directory) and nothing else there (the forger's signing record is kept \
         in it), then start the node again: it syncs the chain again from the network"
    };
}

/// The text of `remedy!`, for the store that misses a table.
const REMEDY: &str = remedy!();

/// What an operator does with a store of another schema version. A store of version 3 is changed
/// to version 4 in place by the node's own open at its next start (`Database::open`), so a reader
/// that opens it first (such as `checkpoint verify`) tells the operator to keep it and start the
/// node once. A store of another earlier release is not upgraded: the node syncs the chain again
/// from the network into an empty `database` directory. The data directory also holds the
/// forger's signing record, which stays, so the text names that one directory and nothing else. A
/// file of a later version was written by a newer release; a file with no version number gets no
/// advice.
fn way_out(found: &str, expected: u32) -> &'static str {
    match found.parse::<u32>() {
        Ok(3) if expected == 4 => {
            ": the node changes a store of schema version 3 to version 4 in place at its next \
             start; do not delete it: keep a copy of the `database` directory of the node's data \
             directory (`heartwood env paths` prints the data directory), start the node once, \
             then run the command again"
        }
        Ok(version) if (1..expected).contains(&version) => concat!(
            ": the store was written by an earlier release, and this release does not upgrade it; ",
            remedy!()
        ),
        Ok(version) if version > expected => ": the store was written by a newer release",
        _ => "",
    }
}

impl From<rusqlite::Error> for DatabaseError {
    fn from(error: rusqlite::Error) -> DatabaseError {
        // A statement the reader's time cap interrupted is a read that could not finish in time.
        if let rusqlite::Error::SqliteFailure(failure, _) = &error
            && failure.code == rusqlite::ErrorCode::OperationInterrupted
        {
            return DatabaseError::Busy;
        }
        DatabaseError::Sqlite(error.to_string())
    }
}
