//! `heartwood-database`: the store of Heartwood Core, one SQLite file per node.
//!
//! The file is `<data>/database/blockchain.db`. Schema version 4 ([`connection::SCHEMA`]) is the
//! IceRoot schema, built up from version 1: `blocks` (the header's columns), `transactions`, `accounts`, `balances`,
//! `names`, `validators`, `key_index`, `supply`, `round_state`, `chain_state`, `rounds`,
//! `missed_blocks`, `undo`, `meta`, the digests of the applied milestone entries
//! (`milestone_entries`) and the node-local `validator_versions`; version 3 adds the recovery
//! records the chain decided (`recovery_decisions`) and the node-local set changes that took effect
//! (`finality_changes`); version 4 adds the tables of the asset release. A file of version 3 is
//! stepped to version 4 when it is opened; a file of version 2 or earlier is refused, not upgraded.
//! Amounts are 16-byte big-endian BLOBs.
//!
//! - [`connection`]: [`Database`], the one writer connection, and [`Chunk`], one SQLite
//!   transaction per chunk of blocks with a [`Savepoint`] per block.
//! - [`records`]: the rows, in the shapes the processor writes and reads.
//! - [`reader`]: [`Reader`], a read-only connection, [`Snapshot`], one read transaction on it, and
//!   [`ReaderPool`], a fixed number of readers for the node's serving side.
//! - [`store`]: [`ChainRead`] (on [`Database`], [`Chunk`], [`Reader`] and [`Snapshot`]), [`StateRead`] (the state's point reads)
//!   and [`ChainWrite`] (on [`Chunk`]),
//!   the reads and writes as traits. The SQL is in the private modules `read`, `write` and
//!   `integrity`.
//! - [`errors`]: the crate's error type, [`DatabaseError`].
//!
//! Rules: the crate stores rows, never state types: it does not depend on `heartwood-state`, and
//! `heartwood-blockchain` maps the state to rows. A state record is a byte string the store keeps
//! whole. SQLite extensions are never loaded. The history readers of the earlier schema belong to
//! the indexer.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod connection;
pub mod errors;
pub mod reader;
pub mod records;
pub mod sealing;
pub mod store;

mod integrity;
mod read;
mod values;
mod write;

pub use crate::connection::{
    Chunk, Database, LogCheckpoint, LogPolicy, SCHEMA_VERSION, Savepoint, Settings,
};
pub use crate::errors::DatabaseError;
pub use crate::reader::{Reader, ReaderPool, Snapshot, SnapshotPolicy};
pub use crate::records::{
    AssetExitRow, AssetFilter, AssetIndexRow, BalanceRow, BlockRow, ChainMeta, ChainRow,
    ESCROW_CLAIMED, ESCROW_HTLC, ESCROW_OPEN, ESCROW_REFUNDED, ESCROW_TIME_LOCK, EscrowClose,
    EscrowFilter, EscrowIndexRow, EscrowRole, FinalityChangeRow, IntegrityReport, KeyedRecords,
    MilestoneEntryRow, MissedRow, ProducerRow, RecordWrite, RecoveryRow, RoundKeyRow, RoundRow,
    StateWrite, StoredBlock, StoredState, TransactionRow, UndoRow, ValidatorVersionRow,
};
pub use crate::store::{BLOCKS_PER_READ, ChainRead, ChainWrite, StateRead};
