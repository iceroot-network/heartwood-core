//! Versioned history storage. A full read always requires the original witnesses.
mod codec;
mod sizes;
pub use codec::{Split, Tx, authority, decode_row, join, project, split};
pub use sizes::signed_sizes;

/// A historical read. Sealed rows carry the original unsigned bytes, witness leaf and
/// any first key. Authority transactions always retain their original signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryBlock {
    /// The original header and ordered historical rows.
    pub stored: crate::StoredBlock,
    /// Whether removable witnesses have been discarded.
    pub sealed: bool,
}

/// Rolling finalized history that must remain full.
pub const MARGIN: u32 = 32_400;
/// Storage schema with a durable seal cursor.
pub const PRIMARY_VERSION: u32 = 5;
/// The `user_version` of an index without sealed history: the indexer's schema version. The
/// indexer and the stopped upgrade both read the two index versions from here.
pub const INDEX_VERSION: u32 = 8;
/// The `user_version` of an index with sealed history: an index of [`INDEX_VERSION`] with
/// [`INDEX_SCHEMA_STEP`] applied. 7 marked an index of version 6 with sealed history.
pub const SEALED_INDEX_VERSION: u32 = 9;
/// Extension shared by new and explicitly upgraded indexes.
pub const INDEX_SCHEMA_STEP: &str = concat!(
    include_str!("history.sql"),
    "ALTER TABLE transactions ADD COLUMN size_known INTEGER NOT NULL DEFAULT 1;"
);

mod rows;
mod schema;
pub(crate) use rows::{history, materialize, put, transaction, transactions};
pub use rows::{read_vector, storage_rules};
pub(crate) use schema::{check_schema, cursor, guard_rollback, open, validate};

/// Schema selected by the network build.
pub const fn version(activation: Option<u32>) -> u32 {
    if activation.is_some() {
        PRIMARY_VERSION
    } else {
        crate::SCHEMA_VERSION
    }
}

impl HistoryBlock {
    pub(crate) fn full(stored: crate::StoredBlock) -> Self {
        Self {
            stored,
            sealed: false,
        }
    }

    pub(crate) fn require_full(self) -> Result<crate::StoredBlock, crate::DatabaseError> {
        if self.sealed {
            return Err(crate::values::invalid(
                "blocks",
                "original witnesses unavailable for sealed history",
            ));
        }
        Ok(self.stored)
    }
}

impl crate::Database {
    /// The configured height of the opened store, or none for the original layout.
    pub fn activation(&self) -> Option<u32> {
        self.activation
    }

    /// Connection-local change counter. Compare only on the same open
    /// writer. SQLite advances it on commits from other connections.
    pub fn data_version(&self) -> Result<i64, crate::DatabaseError> {
        Ok(self
            .connection
            .query_row("PRAGMA data_version", [], |row| row.get(0))?)
    }

    /// File path for volume accounting.
    pub fn store_path(&self) -> Option<&std::path::Path> {
        self.connection.path().map(std::path::Path::new)
    }
}

mod reclaim;
pub use reclaim::Reclaim;

mod advance;
mod import;
pub use advance::{CommitTimes, Coverage, Prepared};

mod upgrade;
pub use upgrade::{Upgrade, require_ready};
