//! `heartwood-finality`: the finality rules of Heartwood Core without I/O (docs/finality.md).
//!
//! - [`params`]: the parameters and [`threshold`].
//! - [`tally`]: the implied-vote tally of one chain (section 6): apply a header, revert it from its
//!   undo record ([`undo`]), the finalized height and the expected prevoted height, which is sticky.
//! - [`record`], [`block_undo`]: the tally in the bytes of the consensus state
//!   (`docs/spec/state.md`): the tally record of the finality section and of the tip's chain
//!   record, and the tally part of a block's undo record, each with its reader's checks.
//! - [`rules_record`]: the rules of enforced finality in the bytes of the consensus state: the
//!   rules record of the finality-rules section and the rules parts of the tip's chain record and
//!   of a block's undo record, each with its reader's checks.
//! - [`evidence_predicate`]: whether two headers of one producer contradict (section 8).
//! - [`evidence`]: the evidence object of section 9.1, its codec, its structure and its witnesses
//!   under keys the caller supplies.
//! - [`fork_choice`]: the comparison of two tips (section 7) in the form of a network that enforces
//!   finality and of one that does not, the order of the claims a node fetches and the slot rule
//!   of the receipt flag.
//! - [`demotion`]: demotion (section 7) on plain values: the decision, the re-selection of the tip
//!   among the eligible leaves a node holds, its candidates over a held tree, and the book of the
//!   blocks a node holds by slot and producer.
//! - [`cross_slot`]: the signed headers a node remembers by producer, and the header of another
//!   slot that a new one contradicts (section 8).
//! - [`set_change`]: the finality-gated set change (section 11) on plain values: the election
//!   check, the effect when final, the set sequence, and the jail end of section 9.3.
//! - [`penalty`]: the penalties of evidence (section 9.3) on plain values: the bounds, the rules
//!   they decide, the withheld block and its split, and the book a state keeps of them.
//! - [`stall`]: the stall rule (section 13): the rounds since the last advance of the finalized
//!   height, their level, the record of the last advance and the pause filter.
//! - [`proof`]: finality proofs (section 15): the bytes of a proof and of a trusted point.
//! - [`quorum`]: the quorum helper of section 15: the distinct seated validators with a valid
//!   signature of one message, against the threshold of the set.
//! - [`recovery`]: the recovery record's rules (section 14.2) on plain values: when a record is
//!   due, its decision (void, not applicable or applied, several in order), the installation and
//!   restart checks and the anchor bound; [`Tally::reanchored`] is its re-anchor.
//!
//! A validator is identified by its account ([`Address`]), never by a key: keys rotate, accounts do
//! not. Heights are `u32`. Nothing here reads a clock, a file or the network, and no input makes
//! any function panic: every refusal is a value.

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

/// An enum of unit variants, each named by a code string: the enum and the `const fn` that answers
/// the code, written once.
macro_rules! coded_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident;
        $fvis:vis const fn $fn:ident = $fdoc:literal;
        $($(#[$vmeta:meta])* $variant:ident = $code:literal,)*
    ) => {
        $(#[$meta])*
        $vis enum $name {
            $($(#[$vmeta])* $variant,)*
        }

        impl $name {
            #[doc = $fdoc]
            $fvis const fn $fn(self) -> &'static str {
                match self {
                    $($name::$variant => $code,)*
                }
            }
        }
    };
}

pub mod block_undo;
pub mod cross_slot;
pub mod demotion;
pub mod evidence;
pub mod evidence_predicate;
pub mod fork_choice;
pub mod params;
pub mod penalty;
pub mod proof;
pub mod quorum;
pub mod record;
pub mod recovery;
pub mod rules_record;
pub mod set_change;
pub mod stall;
pub mod tally;
pub mod undo;

use heartwood_crypto::blocks::BlockId;
use heartwood_primitives::{Address, KeyId};

pub use crate::block_undo::BlockTallyUndo;
pub use crate::evidence::{Evidence, EvidenceError, HeaderKeys, SignedHeader};
pub use crate::evidence_predicate::{Contradiction, contradicting};
pub use crate::params::{Params, threshold};
pub use crate::record::Malformed;
pub use crate::tally::Tally;
pub use crate::undo::Applied;

/// What the tally and the predicate read from a header (finality.md section 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderVotes {
    /// The block's height.
    pub height: u32,
    /// The validator account that produced the block (the header's `producer`).
    pub producer: Address,
    /// `MHPF`: the height of the previous block this validator signed on any chain, 0 for a first.
    pub max_height_previously_forged: u32,
    /// `MHP`: the chain's expected prevoted height for the parent chain.
    pub max_height_prevoted: u32,
    /// The block id: the tie-break of the evidence order. The tally does not read it.
    pub block_id: BlockId,
}

/// A seat: a validator account and the consensus key it holds for the round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Seat {
    /// The validator account.
    pub validator: Address,
    /// The id of its consensus key in the round's key table.
    pub consensus_key: KeyId,
}

impl Seat {
    /// The seat of the account `validator` with the consensus key id `consensus_key`, as a store
    /// keeps them: 32 bytes each.
    pub const fn from_bytes(validator: [u8; 32], consensus_key: [u8; 32]) -> Seat {
        Seat {
            validator: Address::from_bytes(validator),
            consensus_key: KeyId(consensus_key),
        }
    }
}

/// The seated set of a round (finality.md section 4): the validators that hold seats, each with its
/// consensus key, sorted bytewise by account, each account once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatedSet {
    sequence: u32,
    first_height: u32,
    members: Vec<Seat>,
}

impl SeatedSet {
    /// The set of `seats` at sequence `sequence`, in force from height `first_height`. The seats
    /// are sorted by account; an account named twice is refused.
    pub fn new(
        sequence: u32,
        first_height: u32,
        mut seats: Vec<Seat>,
    ) -> Result<SeatedSet, TallyError> {
        seats.sort();
        if seats
            .windows(2)
            .any(|w| matches!(w, [a, b] if a.validator == b.validator))
        {
            return Err(TallyError::DuplicateMember);
        }
        Ok(SeatedSet {
            sequence,
            first_height,
            members: seats,
        })
    }

    /// The sequence number (0 until enforcement; from then on one more at each gated change, and
    /// the record's set id at a recovery, which may skip).
    pub fn sequence(&self) -> u32 {
        self.sequence
    }

    /// The first height at which the set holds.
    pub fn first_height(&self) -> u32 {
        self.first_height
    }

    /// The seats, sorted bytewise by account.
    pub fn members(&self) -> &[Seat] {
        &self.members
    }

    /// The accounts, in the order of [`SeatedSet::members`].
    pub fn validators(&self) -> impl Iterator<Item = Address> + '_ {
        self.members.iter().map(|s| s.validator)
    }

    /// The consensus key of `validator` when it holds a seat.
    pub fn key_of(&self, validator: &Address) -> Option<KeyId> {
        self.members
            .binary_search_by(|s| s.validator.cmp(validator))
            .ok()
            .and_then(|i| self.members.get(i))
            .map(|s| s.consensus_key)
    }

    /// Whether `validator` holds a seat.
    pub fn contains(&self, validator: &Address) -> bool {
        self.key_of(validator).is_some()
    }
}

/// Which validators were seated at a height, and with which consensus key (finality.md section 4).
pub trait SetAtHeight {
    /// The seated set in force at `height`, when the lookup knows it.
    fn set_at(&self, height: u32) -> Option<SeatedSet>;
}

/// Why the tally refused an operation. Every refusal leaves the tally as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TallyError {
    /// A height, or the first height above the anchor, would leave the u32 range.
    #[error("a height would leave the u32 range")]
    Overflow,
    /// The header's height is not the tip's height plus 1.
    #[error("the header's height {got} is not the next height {expected}")]
    NotContiguous {
        /// The next height.
        expected: u32,
        /// The header's height.
        got: u32,
    },
    /// The header's previous forged height is not below its height (rule 1).
    #[error("the previous forged height is not below the header's height")]
    PreviousForgedNotBelowHeight,
    /// The producer holds no seat in the tally.
    #[error("the producer is not seated")]
    NotSeated,
    /// An account is named twice among the members.
    #[error("an account is named twice among the members")]
    DuplicateMember,
    /// A seat change whose leaving validator is not seated, whose entering one already is, or
    /// whose first height is 0.
    #[error("the seat change does not apply to the seated members")]
    BadSeatChange,
    /// An undo record that is not the last operation's.
    #[error("the undo record is not the last operation's")]
    RevertOutOfOrder,
    /// The threshold of the parameters is not the threshold of their seats.
    #[error("the threshold is not the threshold of the seats")]
    Params,
    /// A re-anchor at a height below the finalized height or above the tip.
    #[error("the anchor is below the finalized height or above the tip")]
    AnchorOutOfRange,
}
