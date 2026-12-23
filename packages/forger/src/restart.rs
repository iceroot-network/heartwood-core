//! The forger's rules of the finality release that decide whether a block is signed, and what a
//! confirmation writes (`docs/finality.md` section 12; `FIN-PLAN` section 3.9): the previous
//! forged height taken live, the skip, the check of the view the relay gives, the restart rule and
//! the values of `heartwood forger confirm-record`.
//!
//! Every function here is pure: it reads values and returns a verdict. The files are
//! [`crate::signing_record_by_validator`]'s and the calls to the relay are the service's. The
//! verdicts equal the reference's (`recovery.py`: `live_prev`, `forge_decision`,
//! `confirm_record_values`), with two readings written down where the specification is short:
//!
//! - **The height bound.** The specification gives `prev = max(record.height, ownLatest)` and says
//!   a confirmation rewrites the record "so that the height bound that `prev` reads is
//!   `max(ownLatest, tip)`". A confirmed record keeps its block and holds the bound in
//!   `maxHeightPreviouslyForged`, above its `height`; so `prev` reads the larger of the two
//!   ([`crate::signing_record_by_validator::SigningRecordByValidator::height_bound`]). Of a record
//!   that was never confirmed, `maxHeightPreviouslyForged` is not above `height` (the reader
//!   refuses one that is), so the two readings agree on every record the signing writes.
//! - **The consistent view.** The forger treats the relay's view as consistent: a view whose
//!   `MHP` is at or above the height of the block it is about to sign is refused
//!   ([`view_is_consistent`]), and a confirmation reads an expected `MHP` that is not above the
//!   tip ([`confirm_record`]). The reference's `forge_decision` takes any view; none of its vector
//!   rows has a view at or above the height.

use heartwood_finality::{Contradiction, HeaderVotes, contradicting};
use thiserror::Error;

use crate::signing_record_by_validator::{RecordRefusal, SigningRecordByValidator};

/// What a confirmation tells the operator about the values it writes (`FIN-PLAN` section 3.9).
/// The command prints it before it writes, and with the values.
pub const RISK: &str = "The values written are bounds, not heights of blocks this validator signed. \
A block the validator signed on a branch the node later left, above today's tip, or a higher \
prevoted height it signed there, can still make the first header after this confirmation \
contradict it, and a contradiction is evidence against the validator. The confirmation covers \
every lost signature only if its values do: when the relay's log shows a reorganisation, a resync \
or a relay failover since this validator's last block on the chain, supply higher values.";

/// The values a confirmation writes: the height bound that the next previous forged height reads
/// and the previously prevoted height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmValues {
    /// `maxHeightPreviouslyForged`.
    pub height: u32,
    /// `maxHeightPrevoted`.
    pub prevoted: u32,
}

/// `max(ownLatest, tip)` and the current expected `MHP`, or the operator's higher values (the
/// reference's `confirm_record_values`: an operator value below the chain's is not used).
pub fn confirm_values(
    own_latest: u32,
    tip: u32,
    expected_mhp: u32,
    operator_height: Option<u32>,
    operator_mhp: Option<u32>,
) -> ConfirmValues {
    ConfirmValues {
        height: own_latest.max(tip).max(operator_height.unwrap_or(0)),
        prevoted: expected_mhp.max(operator_mhp.unwrap_or(0)),
    }
}

/// The previous forged height of the next header: the higher of the record's height bound and the
/// validator's latest block on the relay's chain (the reference's `live_prev`).
///
/// Where the service signs, [`restart_check`] has refused any `own_latest` above the bound before
/// this is read, so the result equals the bound there; the `own_latest` term keeps the rule whole
/// for a caller that reads it without the restart check, and for the height a refusal of this
/// process remembers (`ValidatorRecords::seen_above`).
pub fn live_prev(record: Option<&SigningRecordByValidator>, own_latest: u32) -> u32 {
    record
        .map_or(0, SigningRecordByValidator::height_bound)
        .max(own_latest)
}

/// Why a slot is skipped before a block is made: the reference's decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Skip {
    /// The previous forged height is not below the height of the block: the relay has switched to
    /// a shorter branch after the forger signed on a longer one.
    #[error("the previous forged height {prev} is not below the height {height} of the block")]
    PreviousForgedNotBelowHeight {
        /// The previous forged height.
        prev: u32,
        /// The height of the block.
        height: u32,
    },
    /// The relay's view says a previously prevoted height below the one on record: the header
    /// would contradict the recorded one (condition 3), as when the relay lags or was resynced
    /// onto another branch. It clears once the relay's chain reaches the recorded height again.
    #[error("the relay's view says {view}, below the prevoted height {recorded} on record")]
    PrevotedDecreased {
        /// The view's expected `MHP`.
        view: u32,
        /// The record's `maxHeightPrevoted`.
        recorded: u32,
    },
}

impl Skip {
    /// The reference's `detail` of the decision.
    pub fn detail(self) -> &'static str {
        match self {
            Skip::PreviousForgedNotBelowHeight { .. } => "previous_forged_height_not_below_height",
            Skip::PrevotedDecreased { .. } => "would_contradict_PrevotedDecreased",
        }
    }
}

/// The two heights the next header carries: what the forger decided on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decided {
    /// The previous forged height (`MHPF`).
    pub prev: u32,
    /// The previously prevoted height (`MHP`), the view's.
    pub prevoted: u32,
}

/// The reference's `forge_decision` for a block of `height`: skip when the previous forged height
/// is not below it, skip when the view's `MHP` is below the record's (the header would
/// contradict the recorded one), else the two heights. Against the record of the same validator
/// the other two conditions of contradiction cannot arise once the first has passed: the previous
/// forged height is at least the record's height, so it is not below it, and the block is above
/// the record's, so it is not a double forge. One case differs in the detail only: for a record
/// whose `maxHeightPreviouslyForged` equals its height (a record converted from the earlier
/// layout; no conversion is built) or is above it (a confirmed record), a `prev` equal to that
/// bound, and a view below the recorded prevoted height, the reference names
/// `would_contradict_OverlappingVotes` and this names `would_contradict_PrevotedDecreased`. Both
/// skip the slot, and no stored row is of that kind (the stored rows with confirmed records skip
/// for the previous forged height, or sign). The reference reads the same height bound as
/// [`live_prev`].
pub fn forge_decision(
    record: Option<&SigningRecordByValidator>,
    own_latest: u32,
    height: u32,
    view_mhp: u32,
) -> Result<Decided, Skip> {
    let prev = live_prev(record, own_latest);
    if prev >= height {
        return Err(Skip::PreviousForgedNotBelowHeight { prev, height });
    }
    if let Some(record) = record.filter(|record| view_mhp < record.max_height_prevoted) {
        return Err(Skip::PrevotedDecreased {
            view: view_mhp,
            recorded: record.max_height_prevoted,
        });
    }
    Ok(Decided {
        prev,
        prevoted: view_mhp,
    })
}

/// The check before signing (`docs/finality.md` section 12, "Never contradict, checked before
/// signing"): the contradiction predicate of section 8 between the header about to be signed and
/// the last one the validator signed, as its record holds it: the height and id of the recorded
/// block with the record's `maxHeightPreviouslyForged` and `maxHeightPrevoted`, which are the
/// header's own values for a record written by signing and the bounds of a confirmation otherwise.
/// `Some` names the condition that holds, and the forger signs nothing. A validator with no record
/// has nothing to contradict.
///
/// Where the service signs, [`forge_decision`] has already passed, and against the record of the
/// same validator its result cannot contradict (see there): the check stands on its own so that
/// no header leaves the forger without the predicate having been run on it.
pub fn would_contradict(
    record: Option<&SigningRecordByValidator>,
    candidate: &HeaderVotes,
) -> Option<Contradiction> {
    let record = record?;
    let signed = HeaderVotes {
        height: record.last.height,
        producer: record.validator,
        max_height_previously_forged: record.max_height_previously_forged,
        max_height_prevoted: record.max_height_prevoted,
        block_id: record.last.id,
    };
    contradicting(&signed, candidate)
}

/// Whether the relay's view is consistent with the block about to be signed: its `MHP` is below
/// the block's height. A view at or above the height is not an expected prevoted height of the
/// parent chain, and the forger signs nothing on it (`docs/finality.md` section 12).
pub fn view_is_consistent(height: u32, view_mhp: u32) -> bool {
    view_mhp < height
}

/// Why a validator's signing record prevents forging at a start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RestartRefusal {
    /// The validator has no record.
    #[error("the validator has no signing record{}. {RECOVERY}", earlier_files(*.earlier_layout))]
    Missing {
        /// Whether files of the earlier layout (by key) are on disk; nothing converts them.
        earlier_layout: bool,
    },
    /// The record's height bound is below the validator's latest block on the relay's chain: the
    /// record is older than the chain.
    #[error(
        "the record's height bound {bound} is below the validator's latest block {own_latest} on the relay's chain. Stop the forger and review the bounds with `heartwood forger confirm-record` before confirming this record"
    )]
    BelowChain {
        /// The record's height bound.
        bound: u32,
        /// The validator's latest block on the relay's chain.
        own_latest: u32,
    },
    /// The block's height is further above the record's last block than the slots since it and
    /// [`FORK_MARGIN_BLOCKS`] allow ([`check_rise`]): the relay's chain has more blocks than any
    /// chain this validator could have been part of since its last signature, so what the relay
    /// shows is not trusted.
    #[error(
        "the block's height {height} is above {allowed}, the most the signing record's last block, the slots since it and the fork margin allow"
    )]
    FarAboveRecord {
        /// The height of the block that would be signed.
        height: u32,
        /// The most the record allows at this slot.
        allowed: u32,
    },
}

/// The blocks of a heavier branch that the forger accepts above what the slots since its record's
/// last block allow: two full rounds of the largest set (2 x 53), so that a reorganisation to a
/// longer branch, as deep as finality lets one be, does not stop an honest validator. A relay
/// that shows more than this is wrong or lying, and nothing is signed on it.
pub const FORK_MARGIN_BLOCKS: u32 = 106;

/// The most the height of the next block may be, given the record's last block and the slot of
/// the forger's own clock: the record's height, plus the slots that have passed on the wall clock
/// since the record's last signed slot (a chain makes at most one block a slot), plus
/// [`FORK_MARGIN_BLOCKS`]. A clock behind the record's slot counts no slots.
pub fn height_allowed(record: &SigningRecordByValidator, own_slot: i64) -> u32 {
    let elapsed = u64::try_from(own_slot.saturating_sub(record.last.slot)).unwrap_or(0);
    let elapsed = u32::try_from(elapsed).unwrap_or(u32::MAX);
    (record.last.height)
        .saturating_add(elapsed)
        .saturating_add(FORK_MARGIN_BLOCKS)
}

/// The rise rule before every signature under a record: the block's `height` is at most
/// [`height_allowed`]. It reads stored fields only and never lets the forger sign more.
pub fn check_rise(
    record: &SigningRecordByValidator,
    height: u32,
    own_slot: i64,
) -> Result<(), RestartRefusal> {
    let allowed = height_allowed(record, own_slot);
    match height > allowed {
        true => Err(RestartRefusal::FarAboveRecord { height, allowed }),
        false => Ok(()),
    }
}

const RECOVERY: &str = "Stop the forger, check its data directory and follow the signing record recovery procedure at https://docs.iceroot.com/network/finality/#restart-rules";

fn earlier_files(earlier_layout: bool) -> &'static str {
    match earlier_layout {
        true => ", and files of the earlier per-key layout are on disk (nothing converts them)",
        false => "",
    }
}

/// The restart rule, once the relay reports synced. A missing record requires an explicit first
/// start or recovery. An existing record whose bound is below `own_latest` requires confirmation.
pub fn restart_check(
    record: Option<&SigningRecordByValidator>,
    own_latest: u32,
    earlier_layout: bool,
) -> Result<(), RestartRefusal> {
    let Some(record) = record else {
        return Err(RestartRefusal::Missing { earlier_layout });
    };
    match record.height_bound() < own_latest {
        true => Err(RestartRefusal::BelowChain {
            bound: record.height_bound(),
            own_latest,
        }),
        false => Ok(()),
    }
}

/// What the chain shows, read from the relay once it is synced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainFacts {
    /// The validator's latest block on the relay's current chain (0 when it has none).
    pub own_latest: u32,
    /// The height of the tip.
    pub tip: u32,
    /// The current expected prevoted height of the relay's finality view.
    pub expected_mhp: u32,
}

/// Why a record cannot be confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ConfirmError {
    /// A confirmation raises bounds on an existing record. It cannot create one.
    #[error("the validator has no signing record to confirm. {RECOVERY}")]
    NothingToConfirm,
    /// The view's expected `MHP` is above the tip: the relay's view is not consistent.
    #[error("the relay's expected prevoted height {expected_mhp} is above its tip {tip}")]
    ViewAboveTip {
        /// The expected `MHP`.
        expected_mhp: u32,
        /// The tip's height.
        tip: u32,
    },
    /// The record that would be written is refused by the record check.
    #[error("the confirmed record is refused: {0}")]
    Refused(RecordRefusal),
}

/// The record after the operator's confirmation: the stored block as it was, the bounds of
/// [`confirm_values`] and `confirmedAt` the tip.
pub fn confirm_record(
    record: Option<&SigningRecordByValidator>,
    facts: ChainFacts,
    operator_height: Option<u32>,
    operator_mhp: Option<u32>,
) -> Result<SigningRecordByValidator, ConfirmError> {
    let record = record.ok_or(ConfirmError::NothingToConfirm)?;
    if facts.expected_mhp > facts.tip {
        return Err(ConfirmError::ViewAboveTip {
            expected_mhp: facts.expected_mhp,
            tip: facts.tip,
        });
    }
    let values = confirm_values(
        facts.own_latest,
        facts.tip,
        facts.expected_mhp,
        operator_height,
        operator_mhp,
    );
    record
        .confirmed(values, facts.tip)
        .map_err(ConfirmError::Refused)
}

#[cfg(test)]
mod tests;
