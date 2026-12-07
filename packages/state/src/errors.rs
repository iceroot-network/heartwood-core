//! The crate's error types.
//!
//! - [`NotYetBuilt`]: what a signature written ahead of its code returns. It is a typed value, not a
//!   panic: the file's group removes it with the code it stands for.
//! - [`StateError`]: a change to the state that cannot be made (a balance that would leave its
//!   range, a rule's refusal, a record that breaks an invariant).
//! - [`ConservationError`]: the supply counters do not balance (`conservation_violation`).
//! - [`ApplyError`], [`RevertError`], [`GenesisError`]: applying and reverting a block, and building
//!   the state of the genesis block.

use heartwood_primitives::errors::AmountError;
use heartwood_primitives::{Amount, AssetId};
use thiserror::Error;

use crate::assets::refusal::AssetRefusal;
use crate::refusal::Refusal;

/// A function whose body is written by a later group of the milestone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("not yet built: {what}")]
pub struct NotYetBuilt {
    /// The path of the unbuilt function.
    pub what: &'static str,
}

impl NotYetBuilt {
    /// The marker for `what`.
    pub const fn new(what: &'static str) -> NotYetBuilt {
        NotYetBuilt { what }
    }
}

/// A change to the state that cannot be made.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StateError {
    /// The code for this change is not written yet.
    #[error(transparent)]
    NotYetBuilt(#[from] NotYetBuilt),
    /// A sum or a product does not fit 128 bits (`amount_overflow`).
    #[error("amount_overflow")]
    AmountOverflow,
    /// A debit larger than the balance (`insufficient_balance`).
    #[error("insufficient_balance: asset {asset:?}")]
    InsufficientBalance {
        /// The asset whose balance is too small.
        asset: AssetId,
    },
    /// A rule of the state refused (a key that is in use, a name that is taken, ...).
    #[error("{0}")]
    Refused(#[from] Refusal),
    /// The asset layer's registry or an authority slot refused (`assets.md` section 15).
    #[error("{0}")]
    Asset(#[from] AssetRefusal),
    /// The supply counters do not balance.
    #[error(transparent)]
    Conservation(#[from] ConservationError),
    /// A record breaks an invariant of the state: a stored state that cannot be right, or a caller
    /// that broke a documented precondition. The text names the invariant.
    #[error("state invariant broken: {0}")]
    Invariant(&'static str),
}

impl StateError {
    /// The stable refusal code, when the error is a refusal of the rules; `None` for a missing
    /// implementation and for a broken invariant.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            StateError::AmountOverflow => Some(Refusal::AmountOverflow.code()),
            StateError::InsufficientBalance { .. } => Some(Refusal::InsufficientBalance.code()),
            StateError::Refused(refusal) => Some(refusal.code()),
            StateError::Asset(refusal) => Some(refusal.code()),
            StateError::Conservation(_) => Some(Refusal::ConservationViolation.code()),
            StateError::NotYetBuilt(_) | StateError::Invariant(_) => None,
        }
    }
}

impl From<heartwood_crypto::blocks::FigureOverflow> for StateError {
    fn from(_: heartwood_crypto::blocks::FigureOverflow) -> StateError {
        StateError::AmountOverflow
    }
}

impl From<AmountError> for StateError {
    fn from(_: AmountError) -> StateError {
        StateError::AmountOverflow
    }
}

/// After a block, `hosted` differs from `issued − burned − migrated_out` for an asset: the node
/// stops, naming the asset and the height (`conservation_violation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("conservation_violation: asset {asset:?} at height {height}")]
pub struct ConservationError {
    /// The asset whose counters do not balance.
    pub asset: AssetId,
    /// The height of the block after which the check failed.
    pub height: u32,
    /// The `hosted` counter.
    pub hosted: Amount,
    /// `issued − burned − migrated_out`, or `None` when that does not fit (burned or exited more
    /// than was issued).
    pub expected: Option<Amount>,
}

/// A block that cannot be applied.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ApplyError<E: std::error::Error + 'static> {
    /// A rule of the block refused (`blocks.md`, Validity, rows 1, 2, 4, 5, 9, 10).
    #[error("{0}")]
    Refused(Refusal),
    /// The transaction at `index` of the block was refused.
    #[error("transaction {index}: {error}")]
    Transaction {
        /// Its position in the block, from 0.
        index: usize,
        /// Why.
        error: E,
    },
    /// A change to the state could not be made.
    #[error(transparent)]
    State(#[from] StateError),
}

impl<E: std::error::Error + 'static> ApplyError<E> {
    /// The block-level refusal, when there is one; a conservation violation (a guard that stops
    /// the node and names the asset and the height) is `conservation_violation` here too.
    pub fn refusal(&self) -> Option<Refusal> {
        match self {
            ApplyError::Refused(refusal) => Some(*refusal),
            ApplyError::State(StateError::Conservation(_)) => Some(Refusal::ConservationViolation),
            _ => None,
        }
    }
}

/// A block that cannot be reverted.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RevertError {
    /// The undo record of the block is not in memory (`Journal`); restore it from the store or by
    /// a replay.
    #[error("the undo record of height {height} is not in memory")]
    NotInMemory {
        /// The height whose record is missing.
        height: u32,
    },
    /// The state holds no block to revert (it is at the genesis block or before).
    #[error("there is no block to revert")]
    NothingToRevert,
    /// A change to the state could not be taken back.
    #[error(transparent)]
    State(#[from] StateError),
}

/// A genesis block that cannot be turned into a state.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GenesisError<E: std::error::Error + 'static> {
    /// A rule of the genesis block refused (`genesis.md`).
    #[error("{0}")]
    Refused(Refusal),
    /// The transaction at `index` of the block was refused.
    #[error("transaction {index}: {error}")]
    Transaction {
        /// Its position in the block, from 0.
        index: usize,
        /// Why.
        error: E,
    },
    /// A change to the state could not be made.
    #[error(transparent)]
    State(#[from] StateError),
}

/// The result of a function whose body is not written yet: [`NotYetBuilt`] naming `what`. A group
/// that builds the function deletes the call and, when its file no longer has one, the
/// `unused_variables` allowance at the top of the file.
pub fn not_yet_built<T>(what: &'static str) -> Result<T, StateError> {
    Err(StateError::NotYetBuilt(NotYetBuilt::new(what)))
}
