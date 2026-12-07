//! The penalties of evidence inside the state (`docs/finality.md` sections 9.1 and 9.3;
//! `operations.md`, `EVIDENCE`; the rules on plain values are `heartwood_finality::penalty`'s).
//!
//! The book of the penalties is a part of the rules state of an enforced chain. A block writes its
//! changes in a [`PenaltyDelta`] while it runs (the key replaced by a round start, the validators
//! it registers, the evidence it carries), the transaction rules read the book through it
//! ([`EvidenceScope`]), and the state applies it when the block is accepted.
//!
//! The finality types the transaction rule of `EVIDENCE` reads are re-exported here, so that the
//! transaction rules reach them through this crate.

pub use heartwood_finality::evidence::{
    Evidence, EvidenceError, HeaderKeys, Side, SignedHeader, StructureError, WitnessError,
    structure,
};
pub use heartwood_finality::penalty::{
    Barred, KeyAt, KeyHistory, PenaltyBook, PenaltyDelta, PenaltyRecord, PenaltyUndo, PenaltyView,
    already_penalized, barred, block_withheld, penalty, withheld_split,
};
pub use heartwood_finality::{Contradiction, HeaderVotes, Params as FinalityParams};

use heartwood_crypto::Params;
use heartwood_crypto::blocks::BlockHeader;
use heartwood_crypto::managers::FinalityParameters;
use heartwood_primitives::{Address, AnyPublicKey};

use crate::errors::StateError;
use crate::ledger::Ledger;
use crate::slot_rounds::{RoundRules, slot_of};
use crate::undo::TxUndo;

/// The parameters of the rules of enforced finality on a network under `params`: `C`, `J`, `R` and
/// the stall thresholds of the first entry, or their defaults.
pub fn penalty_params(params: &Params) -> FinalityParams {
    let values = FinalityParameters::of(params);
    FinalityParams {
        election_check_rounds: values.election_check_rounds,
        jail_election_checks: values.jail_election_checks,
        withheld_rounds: values.withheld_rounds,
        stall_alert_rounds: values.stall_alert_rounds,
        stall_pause_rounds: values.stall_pause_rounds,
        ..FinalityParams::iceroot()
    }
}

/// The round of `header` by its timestamp (`docs/finality.md` 3.2); `None` when its slot has no
/// round.
pub fn header_round(rounds: &RoundRules, block_time: u16, header: &BlockHeader) -> Option<u32> {
    let slot = slot_of(header.timestamp, block_time).ok()?;
    rounds.round_of_block(header.height, slot).ok()
}

/// What an `EVIDENCE` of a block reads and writes besides the ledger: the book after the parent,
/// the block's changes so far, the block's round and height, and how a header's round is read.
#[derive(Debug)]
pub struct EvidenceScope<'a> {
    /// The book after the parent.
    pub base: &'a PenaltyBook,
    /// The block's changes so far.
    pub delta: &'a mut PenaltyDelta,
    /// `r`: the round of the block (in the pool, of the next block).
    pub round: u32,
    /// The height of the block (in the pool, of the next block).
    pub height: u32,
    /// The rounds of the chain.
    pub rounds: &'a RoundRules,
    /// `blockTime`, which gives a header's slot.
    pub block_time: u16,
    /// `C`, `J` and `R`.
    pub params: FinalityParams,
}

impl EvidenceScope<'_> {
    /// The book as the block sees it now.
    pub fn view(&self) -> PenaltyView<'_> {
        self.base.view(self.delta)
    }

    /// The round of `header` (`None`: its slot has no round).
    pub fn round_of(&self, header: &BlockHeader) -> Option<u32> {
        header_round(self.rounds, self.block_time, header)
    }
}

/// The consensus keys in force for a validator in each round (`docs/finality.md` 9.1): its
/// current key from the first round of that key, each key it replaced in the rounds that key was
/// in force, and no key for a header below its registration or in a round no key covers.
pub struct KeysInForce<'a> {
    /// The validator records.
    pub ledger: &'a Ledger,
    /// The book with the block's changes.
    pub view: PenaltyView<'a>,
    /// The rounds of the chain.
    pub rounds: &'a RoundRules,
    /// `blockTime`.
    pub block_time: u16,
}

impl HeaderKeys for KeysInForce<'_> {
    fn consensus_key(&self, producer: &Address, header: &BlockHeader) -> Option<AnyPublicKey> {
        let record = self.ledger.validators().get(producer)?;
        if header.height < record.registered {
            return None;
        }
        let round = header_round(self.rounds, self.block_time, header)?;
        let current = || record.keys.consensus.key.clone();
        match self.view.history_of(producer) {
            None => Some(current()),
            Some(history) => match history.key_at(round) {
                KeyAt::Current => Some(current()),
                KeyAt::Replaced(key) => Some(key.clone()),
                KeyAt::None => None,
            },
        }
    }
}

/// Record in `delta` the consensus keys the start of round `number` replaced: each `(account, old
/// key)` kept with the rounds it was in force, the new key in force from `number`. Every registered
/// validator has a history, from the genesis block or the block that registered it.
pub fn record_enacted(
    base: &PenaltyBook,
    delta: &mut PenaltyDelta,
    enacted: Vec<(Address, AnyPublicKey)>,
    number: u32,
) -> Result<(), StateError> {
    for (account, old) in enacted {
        let view = base.view(delta);
        let history = (view.history_of(&account))
            .ok_or(StateError::Invariant("a validator has no key history"))?;
        let next = (history.replaced(old, number))
            .map_err(|_| StateError::Invariant("a key is enacted at round 0"))?;
        delta.set_history(account, next);
    }
    Ok(())
}

/// Record in `delta` the validators the block's transactions registered (their undo logs hold no
/// record before them): their key is in force from the block's round `round`.
pub(crate) fn note_registrations(delta: &mut PenaltyDelta, logs: &[TxUndo], round: u32) {
    for log in logs {
        for (account, before) in log.validator_images() {
            if before.is_none() {
                delta.set_history(
                    *account,
                    KeyHistory {
                        since_round: round,
                        entries: Vec::new(),
                    },
                );
            }
        }
    }
}
