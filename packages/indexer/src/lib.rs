//! `heartwood-indexer`: the indexer of Heartwood Core.
//!
//! The indexer is a separate role that follows one relay as a validating, non-forging peer,
//! applies every block with the state rules and keeps its own history database (`indexer.md`).
//! It never takes part in consensus: the relay and the forger never read it, and a fault in it
//! stays in it.
//!
//! - [`follower`]: how the history follows the node thread of an indexer process. The process
//!   reuses the follower and the processor of `heartwood-blockchain`; [`follower::IndexerObserver`]
//!   saves each applied block, [`follower::IndexerSink`] stops the indexer on a block the state
//!   rules refuse.
//! - [`effects`]: a block's operations, rows of the received table, votes and sharing terms,
//!   derived from the decoded transactions.
//! - [`writer`]: the SQLite file, one writer, a block's data in one commit, reverts, the event
//!   logs and the status.
//! - [`received`]: the received table as a function of plain values.
//! - [`reader`] and [`routes`]: the read side: read-only connections on the index and the routes
//!   of `indexer.md` over them.
//! - [`server`]: the HTTP server of the routes and of the event stream; [`edge`]: its cap on
//!   connections, its idle time, its request time and the life of a connection; [`clients`]: the
//!   share of each client; [`budget`]: the bytes of request bodies it buffers at once.
//! - [`schema`]: the file's tables.
//! - The measurements of `indexer.md` sections 5 to 8, computed from the rows when asked
//!   ([`source`] reads them, the rest are functions of plain values): [`declarations`] (the memo),
//!   [`terms`] (the timeline and the intervals), [`measure`] (pool, owed, expected shares, credit,
//!   shortfall, the window figures), [`ratio`] (the exact floors they need) and [`reliability`].
//! - [`sse`]: the event stream of `indexer.md` section 4, read from the saved log.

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
#![deny(
    clippy::arithmetic_side_effects,
    clippy::float_arithmetic,
    clippy::cast_possible_truncation
)]

#[cfg(test)]
extern crate self as heartwood_indexer;

pub mod assets;
pub mod budget;
pub mod clients;
pub mod declarations;
pub mod edge;
pub mod effects;
pub mod finality;
pub mod follower;
pub mod measure;
pub mod ratio;
pub mod reader;
pub mod received;
pub mod reliability;
pub mod routes;
pub mod schema;
mod sealing;
pub mod server;
mod snapshots;
pub mod source;
pub mod sse;
pub mod terms;
pub mod writer;

pub use crate::follower::{FromRelay, Health, IndexerObserver, IndexerSink, Ingest};
pub use crate::writer::{
    Balance, BlockRecord, ChainPin, EVENT_RETENTION, Halt, Index, IndexError, IndexState, RelayTip,
    Shared, Status, Tip, TxRecord,
};
