//! The state of the rules of enforced finality (`docs/finality.md` sections 9.3, 11 and 13), on a
//! chain whose first milestone entry sets `finality.rulesFrom`.
//!
//! [`RulesState`] holds the parts the rules keep between blocks: the set change's part
//! ([`set_change`]: the set sequence and the pending change), the record of the last advance of the
//! finalized height ([`stall`]: the stall rule, the pause of a block and the kinds a paused block
//! may carry) and the book of the penalties ([`penalties`]: the jail table, the withheld bounds,
//! the recorded pairs and the key history of every registered validator).
//!
//! They are the finality-rules section of the digest (`docs/spec/state.md`): [`RulesState::record`]
//! is its rules record. Every block of an enforced chain keeps what it changed in the rules part of
//! its undo record ([`RulesUndoPart`], the form the store writes), and a revert checks the part
//! against the state before it changes anything.

pub mod penalties;
pub mod recovery;
pub mod set_change;
pub mod stall;

use heartwood_crypto::Params;
use heartwood_crypto::transactions::types::EvidenceBody;
pub use heartwood_finality::rules_record::{RevertedBlock, RulesRecord, RulesUndoPart};
use heartwood_primitives::Address;

pub use self::penalties::{EvidenceScope, PenaltyBook, PenaltyRecord, PenaltyUndo};
pub use self::set_change::{SetChangeOutcome, SetChangeState};
use self::stall::{LastAdvance, StallState};
use crate::errors::StateError;

/// The state of the rules of enforced finality after a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesState {
    set_change: SetChangeState,
    stall: StallState,
    penalties: PenaltyBook,
}

impl RulesState {
    /// The state after the genesis block of round `round`, judged by the stall thresholds of
    /// `params`: the genesis set is sequence 0, nothing is pending, the record of the last advance
    /// is the genesis block's, and each of the genesis block's `validators` has its key in force
    /// from `round`.
    pub fn fresh<'a>(
        params: penalties::FinalityParams,
        round: u32,
        validators: impl Iterator<Item = &'a Address>,
    ) -> RulesState {
        let mut delta = penalties::PenaltyDelta::default();
        for account in validators {
            let history = penalties::KeyHistory {
                since_round: round,
                entries: Vec::new(),
            };
            delta.set_history(*account, history);
        }
        let mut penalties = PenaltyBook::default();
        penalties.apply(delta);
        RulesState {
            set_change: SetChangeState::default(),
            stall: StallState::anchored(params, round, 1),
            penalties,
        }
    }

    /// The state a start reads back from the store's records: the set change's part and the record
    /// of the last advance `last` of the chain record, judged by the stall thresholds of `params`,
    /// and the book that the tails of the validator and key-index records hold.
    pub(crate) fn from_parts(
        params: penalties::FinalityParams,
        set_change: SetChangeState,
        last: LastAdvance,
        penalties: PenaltyBook,
    ) -> RulesState {
        RulesState {
            set_change,
            stall: StallState::anchored(params, last.round, last.height),
            penalties,
        }
    }

    /// The set change's part: the set sequence and the pending change.
    pub fn set_change(&self) -> &SetChangeState {
        &self.set_change
    }

    /// The record of the last advance of the finalized height, with the stall thresholds.
    pub fn stall(&self) -> &StallState {
        &self.stall
    }

    /// The book of the penalties.
    pub fn penalties(&self) -> &PenaltyBook {
        &self.penalties
    }

    /// The last penalty recorded against `account`: its bounds, the evidence height and its round.
    pub fn penalty(&self, account: &Address) -> Option<&PenaltyRecord> {
        self.penalties.record_of(account)
    }

    /// The rules record of the finality-rules section.
    pub fn record(&self) -> RulesRecord {
        RulesRecord::of(self.set_change, self.stall.last, &self.penalties)
    }

    /// The state after a block's set change `set_change` (when it opened a round), its changes to
    /// the book and, when it advanced the finalized height, the record `advance`; the answer is
    /// the rules part of the block's undo record.
    pub(crate) fn commit(
        &mut self,
        set_change: Option<SetChangeState>,
        penalties: penalties::PenaltyDelta,
        advance: Option<LastAdvance>,
    ) -> RulesUndoPart {
        let set_change = (set_change.filter(|next| *next != self.set_change))
            .map(|next| std::mem::replace(&mut self.set_change, next));
        let stall = (advance.filter(|next| *next != self.stall.last))
            .map(|next| std::mem::replace(&mut self.stall.last, next));
        RulesUndoPart {
            set_change,
            stall,
            penalties: self.penalties.apply(penalties),
        }
    }

    /// Whether `part`, the rules part of the tip's block `block`, fits the state (state.md, the
    /// revert of the rules part); a recovery block's set change may move the sequence by any step.
    pub(crate) fn check_revert(
        &self,
        part: &RulesUndoPart,
        block: &RevertedBlock,
    ) -> Result<(), StateError> {
        let now = (self.set_change.sequence, self.stall.last, &self.penalties);
        (part.check_revert(now, block))
            .map_err(|_| StateError::Invariant("the undo record's rules part does not fit"))
    }

    /// Take the tip's block `block` back through its rules part `part`, after the checks of
    /// [`RulesState::check_revert`]; refused, with the state unchanged, when they fail.
    pub(crate) fn revert(
        &mut self,
        part: &RulesUndoPart,
        block: &RevertedBlock,
    ) -> Result<(), StateError> {
        self.check_revert(part, block)?;
        (self.penalties.revert(&part.penalties))
            .map_err(|_| StateError::Invariant("the undo record's rules part does not fit"))?;
        self.stall.last = part.stall.unwrap_or(self.stall.last);
        self.set_change = part.set_change.unwrap_or(self.set_change);
        Ok(())
    }
}

/// The jail of section 9.3 as the election check reads it: a validator is jailed exactly while the
/// round is below its `jail_end`, and a seated one must leave while its last evidence is at or
/// above its seat start (`heartwood_finality::set_change::must_leave`).
pub trait JailView {
    /// The first round at which `account` is eligible again after its last evidence, if any.
    fn jail_end(&self, account: &Address) -> Option<u32>;

    /// The height of the block that recorded the last evidence against `account`, if any.
    fn evidence_height(&self, account: &Address) -> Option<u32>;

    /// Whether `account` is jailed in round `round`.
    fn is_jailed(&self, account: &Address, round: u32) -> bool {
        self.jail_end(account).is_some_and(|end| round < end)
    }
}

impl JailView for RulesState {
    /// The jail end of the last evidence recorded against `account`.
    fn jail_end(&self, account: &Address) -> Option<u32> {
        self.penalties
            .record_of(account)
            .map(|record| record.jail_end)
    }

    /// The evidence height of the last evidence recorded against `account`.
    fn evidence_height(&self, account: &Address) -> Option<u32> {
        self.penalties
            .record_of(account)
            .map(|record| record.evidence_height)
    }
}

/// The name of the contradiction the two headers of `evidence` make (`docs/finality.md` section 8):
/// `DoubleForge`, `OverlappingVotes` or `PrevotedDecreased`; `None` when they make none.
pub fn contradiction_name(evidence: &EvidenceBody) -> Option<&'static str> {
    heartwood_finality::evidence::contradiction_of(evidence.object()).map(|kind| kind.name())
}

/// Whether the milestone values `params` enforce finality (`finality.rulesFrom` set to `true`; the
/// loader accepts it in the first entry only, so the merged values of every height carry it).
pub fn enforces(params: &Params) -> bool {
    params.rules_from == Some(true)
}

/// The cadence of the election check (`finality.electionCheckRounds`, written by the first entry
/// only), at its default when unset.
pub fn election_check_rounds(params: &Params) -> u32 {
    penalties::penalty_params(params).election_check_rounds
}

/// The rules state after the genesis block whose milestone values are `params`, which registered
/// the validators of `ledger` in round `round`: `Some` on a chain that enforces finality.
pub(crate) fn initial(
    params: &Params,
    round: u32,
    ledger: &crate::ledger::Ledger,
) -> Option<RulesState> {
    let validators = ledger.validators().iter().map(|record| &record.account);
    stall::stall_params(params).map(|p| RulesState::fresh(p, round, validators))
}
