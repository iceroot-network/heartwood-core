//! The error types of the crate.
//!
//! A [`StoreError`] is fatal: the state in memory is then ahead of the store, so the node stops,
//! and its next start restores the state from the store. A [`ConservationStop`] ends the node with
//! exit status 70 and commits nothing. [`NodeFatal`] is what ends the node thread; [`NodeError`]
//! is what one call to the node's handle can answer.

use heartwood_database::DatabaseError;
use heartwood_pool::{AddError, StorageError};
use heartwood_state::StateError;
use heartwood_state::persist::PersistError;
use thiserror::Error;

use crate::apply::ConservationStop;
use crate::milestones::FirstEntry;

/// A write or a read of the store failed, or the records read back are not a state.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StoreError {
    /// The database failed.
    #[error(transparent)]
    Database(#[from] DatabaseError),
    /// The state records read back are not a sound state.
    #[error(transparent)]
    Records(#[from] PersistError),
    /// The state could not be changed while committing.
    #[error(transparent)]
    State(#[from] StateError),
    /// A block or an undo record the store holds cannot be used: it does not decode, or it
    /// disagrees with the rows beside it.
    #[error("the store holds an unusable row: {0}")]
    Corrupt(String),
}

/// The node could not start.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StartError {
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The pool's storage failed.
    #[error(transparent)]
    Pool(#[from] StorageError),
    /// The transactions the pool's storage holds could not be put back.
    #[error("the pool could not be restored: {0}")]
    PoolRestore(String),
    /// The genesis block the store holds, or the one given, is not the one the network pins, or
    /// it is refused by the rules of height 1.
    #[error("genesis: {0}")]
    Genesis(String),
    /// The store belongs to another chain.
    #[error("the store belongs to another chain: {0}")]
    Identity(String),
    /// The store's own checks found problems.
    #[error("the store failed its checks: {}", .0.join("; "))]
    Integrity(Vec<String>),
    /// A recovery record the node decided (applied or void) is not the release's: the release no
    /// longer holds it, or holds it with another hash (`docs/finality.md` section 14.2).
    #[error(
        "the recovery record for round {round} (set {set_id}) decided at height {height} is not the release's: roll back below height {height} or resync"
    )]
    RecoveryChanged {
        /// The record's round.
        round: u32,
        /// The record's set id.
        set_id: u32,
        /// The height of the block that decided it.
        height: u32,
    },
    /// A recovery record of the release whose round is at or below the stored tip's round was never
    /// decided by this node: the chain crossed it under a release without it.
    #[error(
        "the recovery record for round {round} (set {set_id}) lies at or below the stored tip's round and was never decided here: roll back below height {height} or resync"
    )]
    RecoveryNotDecided {
        /// The record's round.
        round: u32,
        /// The record's set id.
        set_id: u32,
        /// The height of the first stored block at or past its round.
        height: u32,
    },
    /// A recovery record of the release fails an installation check.
    #[error("the recovery record for round {round} (set {set_id}) cannot be installed: {check}")]
    RecoveryInstall {
        /// The record's round.
        round: u32,
        /// The record's set id.
        set_id: u32,
        /// The check that failed, by its name.
        check: &'static str,
    },
    /// An applied milestone entry differs from the configuration, or is missing from the store:
    /// the configuration changed under a chain that already applied it.
    #[error("the milestone entry at height {height} differs from the one this chain applied. {}",
        if *.height == 1 {
            "Verify the network and genesis. A rollback cannot change the first entry.".to_owned()
        } else {
            format!("Stop the node, back up the store and run `heartwood snapshot rollback --network <network> --height {height}` with the correct release. If refused, resync.")
        }
    )]
    Milestones {
        /// The lowest height at which the check failed.
        height: u32,
    },
    /// A name list that a milestone entry names does not load from this build: the file the build
    /// read it from was changed (a checkout that rewrote its line ends does that). The start stops
    /// here rather than at the first name registration a block brings.
    #[error(
        "this build is damaged: the name list of version {version}, which the milestone entry at height {height} names, does not load (its file was changed, for example by a checkout that rewrote its line ends): the start stops. Build the release again from an unchanged checkout, or install a published release"
    )]
    DamagedBuild {
        /// The list version.
        version: u16,
        /// The height of the entry that names it.
        height: u32,
    },
    /// A milestone entry names a name list version this release does not know.
    #[error(
        "the milestone entry at height {height} names list version {version}, which this release does not know: the start stops. Install a release that knows it"
    )]
    UnknownNameList {
        /// The list version.
        version: u16,
        /// The height of the entry that names it.
        height: u32,
    },
    /// The store holds blocks and no applied milestone entry at height 1, on any chain: it cannot
    /// show what its blocks were applied under, and is not replayed.
    #[error("{}", FirstEntry::Missing)]
    NoFirstEntry,
    /// A stored block was refused when the state was replayed from the genesis block.
    #[error("replay stopped at height {height}: {detail}")]
    Replay {
        /// The stored block's height.
        height: u32,
        /// Why.
        detail: String,
    },
    /// The supply counters do not balance in the state a start produced.
    #[error(transparent)]
    Conservation(#[from] ConservationStop),
    /// The finality anchor file is of another format, chain or genesis, or cannot be read.
    #[error("{}: {reason}: the start stops", path.display())]
    AnchorFile {
        /// The file.
        path: std::path::PathBuf,
        /// Why it is refused.
        reason: String,
    },
    /// A marker of an owed finality anchor write is there and cannot be read: the height it
    /// holds, which may be a finalized height the relay served, is not known.
    #[error(
        "The marker {} of an owed finality anchor write cannot be read ({reason}): the start stops until it can be read or is deleted by hand",
        path.display()
    )]
    AnchorMarker {
        /// The marker.
        path: std::path::PathBuf,
        /// The system's error.
        reason: String,
    },
    /// The start's finalized height is above the finality anchor file's, and neither the file
    /// nor a marker of the owed write could be written.
    #[error(transparent)]
    AnchorUnrecorded(#[from] crate::finality_anchor::Unrecorded),
    /// The stored block at the finality anchor's height is not the anchored block.
    #[error(
        "The block at height {height} is not the finality anchor's block {id}: the start stops. The store left the chain this relay finalized, and a rollback below the anchor is refused: stop the relay, move <data>/database aside (keep finality-anchor.json) and start it again to sync from its peers, or put back a copy of the store that holds that block"
    )]
    AnchorBlock {
        /// The anchor's height.
        height: u32,
        /// The anchored block's id, in hexadecimal digits.
        id: String,
    },
    /// The stored block at the release checkpoint's height is not the checkpoint's block.
    #[error(
        "the stored chain differs from the release checkpoint at height {height}: the start stops. Roll back below height {height} (`heartwood snapshot rollback --height {height}`) or resync: move <data>/database aside and start again"
    )]
    CheckpointMismatch {
        /// The checkpoint's height.
        height: u32,
        /// The stored block's id, in hexadecimal digits.
        stored: String,
        /// The checkpoint's block id, in hexadecimal digits.
        expected: String,
    },
}

/// The node thread could not do what was asked.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NodeError {
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The node has stopped.
    #[error(transparent)]
    Stopped(#[from] NodeStopped),
    /// The block queue or the node's inbox is full: nobody is blamed, ask again later.
    #[error("the node is busy: {0}")]
    Busy(&'static str),
    /// The pool refused the call as a whole (a post with more transactions than one request may
    /// carry, or its storage failed).
    #[error(transparent)]
    Pool(#[from] AddError),
    /// The node runs without a pool.
    #[error("the pool is disabled")]
    PoolDisabled,
    /// Blocks cannot be removed.
    #[error(transparent)]
    Revert(#[from] RevertRefusal),
    /// The round is not one the node holds in memory (the current round, the next, and the last
    /// few); older rounds are in the store.
    #[error("round {0} is not held in memory")]
    UnknownRound(u32),
}

/// Why `remove_blocks` removed fewer blocks than asked, or none.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RevertRefusal {
    /// The tip is the genesis block, which is never removed.
    #[error("nothing to remove: the tip is the genesis block")]
    NothingToRemove,
    /// The undo record of the block at `height` is neither in memory nor in the store (it is
    /// older than the store keeps): use `snapshot rollback`.
    #[error("the undo record of the block at height {height} is not kept; use snapshot rollback")]
    NotKept {
        /// The block's height.
        height: u32,
    },
    /// The transactions of the blocks to take back would pass what one removal keeps in memory
    /// for the pool: the call stopped before the block at `height`.
    #[error(
        "the transactions of the block at height {height} would pass the budget of one removal"
    )]
    ReaddBudget {
        /// The height of the block that was not removed.
        height: u32,
    },
    /// The removal would take the tip below the local finalized height `floor` on a network that
    /// enforces finality: nothing was removed (a finalized block is never reverted there).
    #[error("the removal would take the tip below the finalized height {floor}")]
    BelowFinalized {
        /// The local finalized height.
        floor: u32,
    },
    /// `count` blocks were asked for and `removed` were removed before the call stopped.
    #[error("removed {removed} of {count} blocks: {why}")]
    Partial {
        /// How many were asked.
        count: u32,
        /// How many were removed.
        removed: u32,
        /// Why the call stopped.
        why: String,
    },
}

/// The node stopped, so it answers no more work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the node has stopped")]
pub struct NodeStopped;

/// What ends the node thread. The state in memory is then ahead of the store, or cannot be
/// trusted; the next start restores the state from the store.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NodeFatal {
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The supply counters do not balance after a block: nothing was committed.
    #[error(transparent)]
    Conservation(#[from] ConservationStop),
    /// The pool's storage failed.
    #[error(transparent)]
    Pool(#[from] StorageError),
    /// The state broke an invariant, or the stored tip is not the state's.
    #[error("internal error: {0}")]
    Internal(String),
    /// A finalized height above the finality anchor file's could be recorded nowhere (neither
    /// the file nor a marker of the owed write was written): the node ends before it serves it.
    #[error(transparent)]
    AnchorUnrecorded(#[from] crate::finality_anchor::Unrecorded),
    /// The chain's finalized block at `floor` is not on the release checkpoint's chain, which a
    /// peer's blocks linked by their hashes to the checkpoint's block at `height` showed: no fork
    /// choice can take the node there.
    #[error(
        "the release checkpoint at height {height} cannot be reached: the finalized block at height {floor} is not on its chain"
    )]
    CheckpointUnreachable {
        /// The checkpoint's height.
        height: u32,
        /// The height of the finalized block the checkpoint's chain does not hold.
        floor: u32,
    },
}

impl NodeFatal {
    /// The exit status of a process that stops on this: [`ConservationStop::EXIT_CODE`] for a
    /// conservation stop, 1 for every other failure.
    pub fn exit_code(&self) -> u8 {
        match self {
            NodeFatal::Conservation(_) => ConservationStop::EXIT_CODE,
            _ => 1,
        }
    }
}
