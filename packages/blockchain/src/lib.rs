//! `heartwood-blockchain`: the blockchain component of Heartwood Core.
//!
//! It stores the chain and restores the state from it and processes blocks for header version 1.
//! The node thread owns the state, the store and the pool: [`node`] starts it and holds its handle.
//!
//! - [`processor`]: the block processor, its checks in the order of `blocks.md` and its outcomes,
//!   behind the [`BlockProcess`] seam.
//! - [`apply`]: applying a block to the state, and the conservation stop.
//! - [`commit`]: [`ChainStore`] and [`ChunkWriter`]: a block's rows, the records it changed, its
//!   undo record, the round and missed rows, all in the chunk's one transaction.
//! - [`genesis`]: the genesis path (the pinned hash, the ceremony id, height 1's rules).
//! - [`restore`](mod@restore): a node's start, from the store's records or by replay.
//! - [`milestones`]: the digests of the applied milestone entries.
//! - [`chain_state`]: how the chain counts its rounds: the round rules at a height and the values
//!   of the state the processor reads for them.
//! - [`rules`]: [`ChainRules`], what a start and the processor read of the network.
//! - [`rollback`]: `snapshot rollback`, and the clear of the state records.
//! - [`node`]: the node thread, its handle and its start.
//! - the thread's body (jobs of queued blocks, commit, removal of blocks) and its inbox are private
//!   modules of this crate.
//! - [`queue`]: the block queue, its bounds and the blocks held for a later slot.
//! - [`committed`]: the view readers use without asking the thread.
//! - [`pool_steps`]: the pool as the thread drives it; the candidate list of the next block is
//!   built ahead of the forger's request by a private module.
//! - [`follower`]: the sync: downloads blocks, hands them to the node, and keeps the node at the tip.
//! - [`finality_anchor`]: the persisted finality anchor, the file a relay keeps of its finalized
//!   height and the start's judgement of the stored chain against it.
//! - [`checkpoint`]: the release checkpoint at the start and before a block is written.
//! - [`fork_choice`]: the fork choice on the node's side: the candidates among the tips the peers
//!   name, the local finalized height no choice goes below, the receipt flags.
//! - [`shadow`]: the recorder of what the rules of finality would have decided, before they are
//!   enforced.
//! - [`sink`]: who hears of refused blocks.
//! - [`stored_sets`]: the seated set at a height, read from the stored rounds and their key tables.
//! - [`finality_proof`]: the builder of finality proofs over the store.
//! - [`events`]: the node's events and listeners.
//! - [`options`]: the blockchain options.
//! - [`errors`]: the error types.
//!
//! A [`StoreError`] is fatal: the state in memory is then ahead of the store, so the node stops,
//! and its next start restores the state from the store.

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

pub mod activation_hold;
pub mod apply;
mod branch;
pub mod chain_state;
pub mod checkpoint;
pub mod commit;
pub mod committed;
mod demotion;
mod dropped;
pub mod errors;
pub mod events;
mod evidence_observer;
pub mod finality_anchor;
pub mod finality_proof;
pub mod follower;
pub mod fork_choice;
pub mod fork_round;
pub mod genesis;
mod inbox;
pub mod milestones;
pub mod node;
pub mod options;
pub mod pool_steps;
mod prebuild;
pub mod processor;
pub mod queue;
pub mod recovery_start;
pub mod restore;
pub mod rollback;
pub mod rules;
mod runtime;
pub mod sealing;
pub mod shadow;
pub mod sink;
pub mod stored_sets;

pub use crate::activation_hold::{ActivationHold, activation_quorum};
pub use crate::apply::{
    AppliedBlock, ApplyStop, ConservationStop, check_conservation, check_supply,
};
pub use crate::commit::{ChainStore, ChunkWriter, stored_block};
pub use crate::committed::{Committed, StartRanking};
pub use crate::errors::{NodeError, NodeFatal, NodeStopped, RevertRefusal, StartError, StoreError};
pub use crate::events::{CommitObserver, NoListener, NoObserver, NodeEvent, NodeListener};
pub use crate::fork_round::{Asker, RoundAfter, RoundAfterError};
pub use crate::genesis::{Genesis, PinnedGenesis, check_pin, state_from_genesis};
pub use crate::node::{
    Candidates, ChainStatus, Node, NodeConfig, NodeHandle, NodeParts, POOL_PAGE_MAX,
};
pub use crate::options::{BlockchainOptions, DatabaseRollback};
pub use crate::pool_steps::PoolSteps;
pub use crate::processor::{
    BAD_BLOCK_SIGNATURE, BlockProcess, BlockProcessor, IncomingBlock, ProcessContext, ProcessError,
    Processed, Verdict,
};
pub use crate::queue::{BlockQueue, Busy, QueueLimits, QueueStatus, QueuedBlock};
pub use crate::restore::{ReplayReason, RestorePath, Restored, restore};
pub use crate::rollback::{RollbackPlan, RollbackRefusal, Rolled};
pub use crate::rules::ChainRules;
pub use crate::runtime::{READD_BYTES, post_to_pool};
pub use crate::shadow::{Ancestor, NodeOutcome, Shadow, ShadowCounters, ShadowReader, ancestor_at};
pub use crate::sink::{
    BlockSink, FAULT_IDS, FAULT_KEEP_MS, FAULT_SENDERS, NoSink, PendingFaults, Refused,
};
