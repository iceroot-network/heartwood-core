//! The state machine: whole blocks applied and reverted in the order of `blocks.md`, Validity.
//!
//! Integrator-owned glue. [`State`] holds the [`Ledger`], the round, the missed slots, the tip and
//! the journal of undo records. Applying a block above height 1 runs the rows that read the state:
//! `bad_height` and `bad_previous` (rows 1 and 2), `bad_slot` (4), `wrong_producer` (5), the
//! transactions in order (8), `bad_reward` and `bad_economics` (9), the payout, the missed slots,
//! `conservation_violation` (10) and then the round start when the block ends a round. Rows 0, 3, 6
//! and 7 (the decoding, the version and finality fields, the payload and roots, the block
//! signature) are judged by the codec and the block processor before a block reaches the state. A
//! refused block leaves the state exactly as it was; an accepted one keeps the undo record that
//! [`State::revert_last_block`] takes back, the round start first, then the payout, then the
//! transactions from the last.
//!
//! After the genesis block of a network of one seat the next block is the first of the next round
//! (`h mod activeValidators = 0` holds for the genesis block): its snapshot is the state after the
//! genesis block, taken when that block is applied, as the model does. Nothing is due for
//! enactment there; the start is made without a record of its own and a pending key found would
//! be an invariant error.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::Params;
use heartwood_crypto::blocks::economics::economics_hash;
use heartwood_crypto::blocks::{BlockHeader, BlockId};
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_finality::recovery::{NotApplicable, RecordId};
use heartwood_primitives::mldsa::CrossCheckPolicy;
use heartwood_primitives::{Address, Amount, AnyPublicKey, AssetId, KeyId, SigningScope};

use crate::accounts::AuthRecord;
use crate::block_state::{apply_payout, apply_transactions};
use crate::economics::{BlockEconomics, EconomicsRules, block_economics};
use crate::errors::{ApplyError, GenesisError, RevertError, StateError};
use crate::finality::penalties::{
    EvidenceScope, PenaltyDelta, block_withheld, note_registrations, penalty_params,
};
use crate::finality::recovery::{self, Crossing, DecidedRecord, StepZero};
use crate::finality::set_change::{Gate, open_gated, plan_gated};
use crate::finality::stall::{LastAdvance, Pause, StallStatus};
use crate::finality::{
    self as rules_of, RevertedBlock, RulesState, SetChangeOutcome, SetChangeState,
};
use crate::handlers::{ApplyContext, BlockScope, TransactionHandlers};
use crate::journal::Journal;
use crate::key_index::{Membership, MembershipRole};
use crate::ledger::Ledger;
use crate::refusal::Refusal;
use crate::round_keys::RoundKeyTable;
use crate::round_state::{
    MissedSlot, RewardRules, RoundState, active_validators_of, missed_slots, plan_round_with,
    round_of, start_round, starts_round,
};
use crate::slot_rounds::{
    OpenedRound, Parent, RoundAfter, RoundRules, SlotEntry, consensus_key_for, key_table_of,
    missed_slots_between, open_round, reward_for_in, round_after_planned, slot_of, slot_record,
};
use crate::supply::{
    check_conservation, check_hosted_matches_balances, check_supply, check_supply_touched,
};
use crate::tally_glue::{self, Tally};
use crate::undo::{BlockUndo, UndoLog};

/// The undo records a state keeps in memory unless told otherwise: the deepest rollback a node
/// makes on its own, with a round and a margin.
pub const JOURNAL_RECORDS: usize = 5_300;

/// The last applied block (`state.md`, the `blocks` section of the digest).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tip {
    /// The block's height; 0 before the genesis block.
    pub height: u32,
    /// The block's id; zero before the genesis block.
    pub id: BlockId,
    /// The block's timestamp.
    pub timestamp: u32,
}

/// A block as the state takes it: the header, its id and the decoded transactions in block order.
#[derive(Debug, Clone, Copy)]
pub struct BlockInput<'a> {
    /// The decoded header.
    pub header: &'a BlockHeader,
    /// The block id.
    pub id: BlockId,
    /// The transactions, decoded.
    pub transactions: &'a [Transaction<Operation>],
}

/// What applying a block found and changed besides the ledger's records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    /// The economics of the block (its reward, donations, burned fees and the producer's payout).
    pub economics: BlockEconomics,
    /// The slots missed before the block, in slot order.
    pub missed: Vec<MissedSlot>,
    /// The round the block started. By height, the round that the block's end started when the
    /// block was the last of its round (the new round, which the next block is in). By slot, the
    /// round that the block itself opened as its first block (the round the block is in).
    pub round_started: Option<RoundState>,
    /// By slot only: the key table of [`Applied::round_started`], the consensus key of each of its
    /// seated validators after the pending keys that the round start enacted; `Some` exactly when
    /// the block opened a round. `None` by height, where no key table is kept per round.
    pub round_keys: Option<RoundKeyTable>,
    /// On a chain that enforces finality, what the round start of a block that opened a round did
    /// to the seated set: the change that took effect and the election check. `None` otherwise.
    pub set_change: Option<SetChangeOutcome>,
    /// The validators the block's `EVIDENCE` jailed and withheld, ascending.
    pub penalized: Vec<Address>,
    /// On a chain that enforces finality, the recovery records the round start of the block
    /// decided (applied or void), in ascending `(round, set_id)`; empty for every other block.
    pub recovery: Vec<DecidedRecord>,
    /// The assets the block's transactions registered, each with the index of its transaction, in
    /// block order.
    pub created_assets: Vec<(usize, AssetId)>,
}

/// What reverting the last block did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reverted {
    /// The height of the reverted block.
    pub height: u32,
    /// The number of the round the block started, which the revert took back: by height the round
    /// started at the block's end, by slot the round the block opened. The start of the second
    /// round of a network of one seat by height, made before the first block after the genesis
    /// block, is not in the undo record and not reported here (`Applied::round_started` does not
    /// report it either); the state is restored exactly all the same.
    pub round_reverted: Option<u32>,
}

/// A planned round start: the round, the set sequence of its set hash and what step 0 decided.
type PlannedOpening = (RoundState, u32, StepZero);

/// The rounds that a block after one tip would open, each planned once for the judgement of one
/// block: the header rows, the validator set of its header and the expected prevoted height all
/// read the same round start, which ranks every registered validator. A value is for one state,
/// one set of recovery-record ids ([`Crossing`]) and one set of milestone values: a caller that
/// changes any of them makes a new one.
#[derive(Debug, Default)]
pub struct OpeningPlans {
    planned: RefCell<Vec<(u32, PlannedOpening)>>,
    computed: Cell<u32>,
}

impl OpeningPlans {
    /// No round planned yet.
    pub fn new() -> OpeningPlans {
        OpeningPlans::default()
    }

    /// How many rounds were planned (not read again) through this value.
    pub fn computed(&self) -> u32 {
        self.computed.get()
    }
}

/// The consensus state after the last applied block. Two states are equal when their records, round,
/// missed slots, tip and finality tally are; the journal of undo records is bookkeeping and does not
/// count.
#[derive(Debug, Clone)]
pub struct State {
    ledger: Ledger,
    round: RoundState,
    missed: Vec<MissedSlot>,
    tip: Tip,
    /// The implied-vote tally, on a chain whose milestone values set `finality.fieldsFrom`
    /// ([`crate::tally_glue`]); `None` on every other chain.
    tally: Option<Tally>,
    /// The state of the rules of enforced finality, with the record of the last advance of the
    /// finalized height, on a chain whose first milestone entry sets `finality.rulesFrom`
    /// ([`crate::finality`]); `None` on every other chain.
    rules: Option<RulesState>,
    journal: Journal,
}

impl PartialEq for State {
    fn eq(&self, other: &State) -> bool {
        self.ledger == other.ledger
            && self.round == other.round
            && self.missed == other.missed
            && self.tip == other.tip
            && self.tally == other.tally
            && self.rules == other.rules
    }
}

impl Eq for State {}

impl State {
    /// The state before the genesis block.
    pub fn new() -> State {
        State {
            ledger: Ledger::new(),
            round: RoundState::new(),
            missed: Vec::new(),
            tip: Tip {
                height: 0,
                id: BlockId::from_bytes([0; 32]),
                timestamp: 0,
            },
            tally: None,
            rules: None,
            journal: Journal::new(JOURNAL_RECORDS),
        }
    }

    /// The state after the genesis block `block`, built by the ordinary path (`genesis::build`).
    pub fn from_genesis<H: TransactionHandlers>(
        handlers: &H,
        ctx: &ApplyContext<'_>,
        block: &BlockInput<'_>,
    ) -> Result<State, GenesisError<H::Error>> {
        crate::genesis::build(handlers, ctx, block)
    }

    /// A state made of its parts, with an empty journal: what the records' import builds.
    pub(crate) fn from_parts(
        ledger: Ledger,
        round: RoundState,
        missed: Vec<MissedSlot>,
        tip: Tip,
        tally: Option<Tally>,
    ) -> State {
        State {
            ledger,
            round,
            missed,
            tip,
            tally,
            rules: None,
            journal: Journal::new(JOURNAL_RECORDS),
        }
    }

    /// The state with the rules state of enforced finality `rules`.
    pub(crate) fn with_rules(mut self, rules: Option<RulesState>) -> State {
        self.rules = rules;
        self
    }

    /// The records.
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// The round the state is in.
    pub fn round(&self) -> &RoundState {
        &self.round
    }

    /// The slots missed before the last block.
    pub fn missed(&self) -> &[MissedSlot] {
        &self.missed
    }

    /// The last applied block.
    pub fn tip(&self) -> &Tip {
        &self.tip
    }

    /// The implied-vote tally after the last applied block, on a chain whose milestone values set
    /// `finality.fieldsFrom`; `None` on every other chain.
    pub fn tally(&self) -> Option<&Tally> {
        self.tally.as_ref()
    }

    /// The finalized height of the tally, on a chain that keeps one.
    pub fn finalized_height(&self) -> Option<u32> {
        self.tally.as_ref().map(Tally::finalized_height)
    }

    /// The state of the rules of enforced finality after the last applied block, on a chain whose
    /// first milestone entry sets `finality.rulesFrom`; `None` on every other chain.
    pub fn rules(&self) -> Option<&RulesState> {
        self.rules.as_ref()
    }

    /// The set sequence of the round the state is in, which the set hash of every header of the
    /// round carries on a chain that enforces finality (one more at each gated change, the record's
    /// set id at a recovery), 0 elsewhere.
    pub fn set_sequence(&self) -> u32 {
        self.rules
            .as_ref()
            .map_or(0, |rules| rules.set_change().sequence)
    }

    /// The finalized height a round start of an enforced chain reads: the tally's after the tip.
    fn finalized_for_rules(&self) -> Result<u32, StateError> {
        self.finalized_height().ok_or(StateError::Invariant(
            "a chain that enforces finality keeps no tally",
        ))
    }

    /// The round `number` that a block after the tip opens, planned without changing anything,
    /// with the set sequence of its set hash. On a chain that enforces finality the seated set is
    /// the tip round's with the effect that is due applied, ranked among themselves (section 11 of
    /// `docs/finality.md`); elsewhere the top `N` of the ranking with sequence 0.
    pub fn plan_opening(
        &self,
        rules: &RoundRules,
        number: u32,
        params: &Params,
    ) -> Result<(RoundState, u32), StateError> {
        self.plan_opening_at(rules, &Crossing::none(), number, params)
    }

    /// [`State::plan_opening`] of a block that extends a chain whose ids at the anchors of the
    /// recovery records due at its round start are `crossing` (`docs/finality.md` section 14.2).
    /// A due record that is not applicable is `recovery_not_applicable`.
    pub fn plan_opening_at(
        &self,
        rules: &RoundRules,
        crossing: &Crossing,
        number: u32,
        params: &Params,
    ) -> Result<(RoundState, u32), StateError> {
        self.plan_step_zero(rules, crossing, number, params)
            .map(|(round, sequence, _)| (round, sequence))
    }

    /// [`State::plan_step_zero`] through `plans`: the round `number` is planned the first time
    /// it is asked for and read from `plans` after.
    fn plan_step_zero_in(
        &self,
        plans: &OpeningPlans,
        rules: &RoundRules,
        crossing: &Crossing,
        number: u32,
        params: &Params,
    ) -> Result<PlannedOpening, StateError> {
        let held = (plans.planned.borrow().iter())
            .find(|(held, _)| *held == number)
            .map(|(_, planned)| planned.clone());
        if let Some(planned) = held {
            return Ok(planned);
        }
        let planned = self.plan_step_zero(rules, crossing, number, params)?;
        plans.computed.set(plans.computed.get().saturating_add(1));
        plans.planned.borrow_mut().push((number, planned.clone()));
        Ok(planned)
    }

    /// The planned round with what its step 0 decided.
    fn plan_step_zero(
        &self,
        rules: &RoundRules,
        crossing: &Crossing,
        number: u32,
        params: &Params,
    ) -> Result<(RoundState, u32, StepZero), StateError> {
        match &self.rules {
            None => Ok((
                plan_round_with(&self.ledger, number, rules.seats(), params)?,
                0,
                StepZero::default(),
            )),
            Some(state) => plan_gated(
                &self.ledger,
                state,
                self.finalized_for_rules()?,
                (
                    Parent {
                        height: self.tip.height,
                        round: self.round.number(),
                    },
                    number,
                ),
                self.round.seated(),
                (rules.recoveries(), crossing),
                params,
            ),
        }
    }

    /// The recovery record due at the round start of a block of round `number` after the tip that
    /// is not applicable, with the reason (`docs/finality.md` section 14.2), for the node's log of
    /// a block refused `recovery_not_applicable`; `None` when no due record is refused, and on a
    /// chain that does not enforce finality. `crossing` as for [`State::plan_opening_at`].
    pub fn recovery_not_applicable_at(
        &self,
        rules: &RoundRules,
        crossing: &Crossing,
        number: u32,
    ) -> Result<Option<(RecordId, NotApplicable)>, StateError> {
        let Some(state) = &self.rules else {
            return Ok(None);
        };
        let parent = Parent {
            height: self.tip.height,
            round: self.round.number(),
        };
        recovery::not_applicable(
            &self.ledger,
            (state.set_change(), self.finalized_for_rules()?),
            rules.recoveries(),
            (parent, number),
            crossing,
        )
    }

    /// The expected prevoted height that header rule 2 (`docs/finality.md` section 5) compares the
    /// `MHP` of the block after the tip with, for a block of round `number` that extends a chain
    /// whose ids at the anchors of the due recovery records are `crossing`: the tally's after the
    /// tip, or, at a block whose round start applies a recovery record, the anchor height of the
    /// last record it applies (the re-anchored value). `None` on a chain that keeps no tally.
    pub fn expected_prevoted_at(
        &self,
        rules: &RoundRules,
        crossing: &Crossing,
        number: u32,
        params: &Params,
    ) -> Result<Option<u32>, StateError> {
        self.expected_prevoted_planned(rules, crossing, number, params, &OpeningPlans::new())
    }

    /// [`State::expected_prevoted_at`] reading the round start from `plans`.
    pub fn expected_prevoted_planned(
        &self,
        rules: &RoundRules,
        crossing: &Crossing,
        number: u32,
        params: &Params,
        plans: &OpeningPlans,
    ) -> Result<Option<u32>, StateError> {
        let Some(tally) = &self.tally else {
            return Ok(None);
        };
        let due = !(rules.recoveries().is_empty() || number <= self.round.number());
        let anchor = match (&self.rules, due) {
            (Some(_), true) => self
                .plan_step_zero_in(plans, rules, crossing, number, params)?
                .2
                .anchor(),
            _ => None,
        };
        Ok(Some(
            anchor.unwrap_or_else(|| tally.expected_max_height_prevoted()),
        ))
    }

    /// Whether the round start of a block of round `number` after the tip applies a recovery record
    /// (`docs/finality.md` section 14.2), the ids of the chain at the anchors of the due records
    /// being `crossing`: such a block is judged after the record, free of the pause (section 13).
    /// `false` on a chain that does not enforce finality and where no record is due.
    pub fn recovery_applies_at(
        &self,
        rules: &RoundRules,
        crossing: &Crossing,
        number: u32,
        params: &Params,
    ) -> Result<bool, StateError> {
        if self.rules.is_none() || rules.recoveries().is_empty() || number <= self.round.number() {
            return Ok(false);
        }
        let (_, _, step) = self.plan_step_zero(rules, crossing, number, params)?;
        Ok(step.applied())
    }

    /// The round `number` that a block after the tip opens, read without changing anything: its
    /// forging order and the keys of its seated validators after the enactment, with the set
    /// sequence of its set hash. The block extends a chain whose ids at the anchors of the
    /// recovery records due at its round start are `crossing`.
    pub fn round_after_tip_at(
        &self,
        rules: &RoundRules,
        crossing: &Crossing,
        number: u32,
        params: &Params,
    ) -> Result<(RoundAfter, u32), StateError> {
        self.round_after_tip_planned(rules, crossing, number, params, &OpeningPlans::new())
    }

    /// [`State::round_after_tip_at`] reading the round start from `plans`.
    pub fn round_after_tip_planned(
        &self,
        rules: &RoundRules,
        crossing: &Crossing,
        number: u32,
        params: &Params,
        plans: &OpeningPlans,
    ) -> Result<(RoundAfter, u32), StateError> {
        let parent = Parent {
            height: self.tip.height,
            round: self.round.number(),
        };
        let (planned, sequence, _) =
            self.plan_step_zero_in(plans, rules, crossing, number, params)?;
        let after = round_after_planned(rules, &self.ledger, &parent, &planned)?;
        Ok((after, sequence))
    }

    /// The record of the last advance of the finalized height after the last applied block, on a
    /// chain whose milestone values set `finality.rulesFrom`; `None` on every other chain.
    pub fn last_advance(&self) -> Option<LastAdvance> {
        self.rules.as_ref().map(|rules| rules.stall().last())
    }

    /// The level of the stall rule at the tip, with the rounds since the last advance and its
    /// height, on a chain whose milestone values set `finality.rulesFrom`.
    pub fn stall_status(&self) -> Option<StallStatus> {
        (self.rules.as_ref()).map(|rules| rules.stall().status(self.round.number()))
    }

    /// The pause of a block of `round` after the tip: [`Pause::Free`] on a chain that does not
    /// enforce finality.
    pub fn pause_at(&self, round: u32) -> Pause {
        (self.rules.as_ref()).map_or(Pause::Free, |rules| rules.stall().pause_at(round))
    }

    /// The undo records of the last blocks.
    pub fn journal(&self) -> &Journal {
        &self.journal
    }

    /// The height of the last applied block; 0 before the genesis block.
    pub fn height(&self) -> u32 {
        self.tip.height
    }

    /// Rows 1, 2, 4 and 5 of `blocks.md`, Validity, for `header` as the block after the tip, in
    /// that order, without changing anything: the height, the parent, the slot above the parent's
    /// and the producer scheduled for the slot. [`State::apply_block`] runs the same rows first, so
    /// a caller that has other rows to judge between row 5 and the transactions (the payload and
    /// the block signature) can run these ahead and keep the order of the specification. By slot
    /// the block may open a round: the producer is then judged against the order that the round
    /// start would give (the ranking of the state after the parent, shuffled for the opened
    /// round), which is computed without changing the state, so the producer of an opening block
    /// can be judged before the block is applied.
    pub fn judge_header_in(
        &self,
        rules: &RoundRules,
        params: &Params,
        header: &BlockHeader,
    ) -> Result<(), StateError> {
        self.judge_header_at(rules, &Crossing::none(), params, header)
    }

    /// [`State::judge_header_in`] of a block that extends a chain whose ids at the anchors of the
    /// recovery records due at its round start are `crossing`: a due record that is not applicable
    /// refuses the block `recovery_not_applicable` before its producer is judged.
    pub fn judge_header_at(
        &self,
        rules: &RoundRules,
        crossing: &Crossing,
        params: &Params,
        header: &BlockHeader,
    ) -> Result<(), StateError> {
        self.judge_header_planned(rules, crossing, params, header, &OpeningPlans::new())
    }

    /// [`State::judge_header_at`] reading the round start from `plans`.
    pub fn judge_header_planned(
        &self,
        rules: &RoundRules,
        crossing: &Crossing,
        params: &Params,
        header: &BlockHeader,
        plans: &OpeningPlans,
    ) -> Result<(), StateError> {
        if self.tip.height == 0 {
            return Err(StateError::Invariant(
                "a block above height 1 follows the genesis block, which State::from_genesis builds",
            ));
        }
        let rewards = RewardRules::from_params_in(rules, params)?;
        let slot = chain_rows(&self.tip, header, rewards.block_time)?;
        let producer = Address::from_bytes(header.producer);
        if rules.is_by_slot() {
            let facts = self.slot_facts(rules, slot, header.height, rewards.block_time)?;
            if facts.opens() {
                let (planned, _, _) =
                    self.plan_step_zero_in(plans, rules, crossing, facts.round, params)?;
                return check_producer(rules, &planned, &self.ledger, slot, &producer);
            }
            return check_producer(rules, &self.round, &self.ledger, slot, &producer);
        }
        // After the genesis block of a network of one seat the block is the first of the next
        // round, whose snapshot is the genesis state's: the one seat schedules every slot.
        let wanted = round_of(header.height, rewards.active_validators)?;
        if self.round.number() != wanted
            && !(rewards.active_validators == 1
                && self.round.number().checked_add(1) == Some(wanted))
        {
            return Err(StateError::Invariant(
                "the round of the state is not the round before the block's",
            ));
        }
        check_producer(rules, &self.round, &self.ledger, slot, &producer)
    }

    /// What the tip and the block's slot say about the round of the block after the tip, under
    /// rounds by slot: the parent, and the round of the block.
    fn slot_facts(
        &self,
        rules: &RoundRules,
        slot: u32,
        height: u32,
        block_time: u16,
    ) -> Result<SlotFacts, StateError> {
        slot_facts(&self.tip, &self.round, rules, slot, height, block_time)
    }

    /// The key table of the round the state is in: the consensus key of each seated validator.
    /// It is a function of the state (a key is enacted only at a round start), so it is the same
    /// after a replay, a restart or a revert; a header at a height of this round is verified
    /// against it. The table of an earlier round is the store's (`round_keys`), written when the
    /// round started.
    pub fn round_keys(&self) -> Result<RoundKeyTable, StateError> {
        key_table_of(&self.ledger, &self.round)
    }

    /// The consensus key that the block after the tip, produced by `producer` in the slot of
    /// `timestamp`, is verified against, under `rules`. By slot, a block that opens a round is
    /// verified against the pending key its producer has when the round start enacts it. `None`
    /// when `producer` is not a registered validator. Changes nothing.
    pub fn consensus_key_for_next(
        &self,
        rules: &RoundRules,
        block_time: u16,
        timestamp: u32,
        producer: &Address,
    ) -> Result<Option<AnyPublicKey>, StateError> {
        let slot = slot_of(timestamp, block_time)?;
        let parent = Parent {
            height: self.tip.height,
            round: self.round.number(),
        };
        consensus_key_for(rules, &self.ledger, &parent, slot, producer)
    }

    /// The slots of the round the state is in, by seat, with their outcome as of the tip (empty
    /// by height). See [`slot_record`].
    pub fn slot_record(
        &self,
        rules: &RoundRules,
        block_time: u16,
    ) -> Result<Vec<SlotEntry>, StateError> {
        slot_record(rules, &self.round, slot_of(self.tip.timestamp, block_time)?)
    }

    /// The undo record of the newest applied block held in memory, with its height.
    pub fn newest_undo(&self) -> Option<(u32, &BlockUndo)> {
        self.journal.newest()
    }

    /// The undo record of the block at `height`, if the journal holds it.
    pub fn undo_at(&self, height: u32) -> Option<&BlockUndo> {
        self.journal.get(height)
    }

    /// A copy of the state that leaves the undo records behind: the ledger, the round, the missed
    /// slots and the tip, and an empty journal with the same limits. Its cost does not grow with
    /// the records the journal holds; a copy that is taken back puts the records it needs back
    /// with [`State::push_undo`].
    pub fn clone_without_journal(&self) -> State {
        State {
            ledger: self.ledger.clone(),
            round: self.round.clone(),
            missed: self.missed.clone(),
            tip: self.tip,
            tally: self.tally.clone(),
            rules: self.rules.clone(),
            journal: self.journal.emptied(),
        }
    }

    /// Set the journal's byte budget (the default is [`crate::journal::JOURNAL_BYTES`]); records
    /// beyond it go at once, oldest first, the newest kept.
    pub fn set_journal_budget(&mut self, budget: usize) {
        self.journal.set_budget(budget);
    }

    /// Run `work` on the records inside an undo scope and restore them afterwards, so that the
    /// state is exactly what it was whatever `work` did: a view of the confirmed state that costs
    /// no copy of the ledger. The scope encloses any scope `work` opens, so a restore that one of
    /// them failed is made good by this one; the state is then unchanged and `work`'s result is
    /// returned. A restore of this scope that fails leaves the records in an unknown state: the
    /// error is fatal for the holder of the state.
    pub fn with_scratch<R>(
        &mut self,
        work: impl FnOnce(&mut Ledger) -> R,
    ) -> Result<R, StateError> {
        self.with_scratch_rules(|ledger, _| work(ledger))
    }

    /// Lend the ledger with the next opener's automatic departures applied.
    /// Like the pool pause preview, assume the configured anchors on a
    /// recovery crossing. A mismatching anchor forbids the opener itself.
    pub fn with_round_preview<R>(
        &mut self,
        rules: &RoundRules,
        params: &Params,
        number: u32,
        work: impl FnOnce(&mut Ledger, Option<&RulesState>) -> Result<R, StateError>,
    ) -> Result<R, StateError> {
        if params.inactivity_rounds.is_none() || number <= self.round.number() {
            return self.with_scratch_rules(work)?;
        }
        let records = rules.recoveries();
        let held = |at| {
            Ok::<_, StateError>(
                records
                    .iter()
                    .find(|r| r.anchor_height() == at)
                    .map(heartwood_crypto::managers::Recovery::anchor_id),
            )
        };
        let crossing = Crossing::gather(records, self.round.number(), number, held)?;
        // Only membership matters here. Pool requests do not need to rank
        // every registered account or shuffle the next slot schedule.
        let parent = Parent {
            height: self.tip.height,
            round: self.round.number(),
        };
        let finalized = self.finalized_for_rules()?;
        let (zero, seated, _, _) = match rules_of::set_change::recover_then_effect(
            &self.ledger,
            self.rules.as_ref().ok_or(StateError::Invariant(
                "inactivity requires enforced finality",
            ))?,
            finalized,
            (records, &crossing),
            (parent, number),
            self.round.seated(),
        ) {
            Ok(plan) => plan,
            Err(StateError::Refused(Refusal::RecoveryNotApplicable)) => {
                return self.with_scratch_rules(work)?;
            }
            Err(error) => return Err(error),
        };
        let observation = rules_of::inactivity::Observation {
            tip: &self.tip,
            previous: &self.round,
            number,
            seated: &seated,
            recovery: zero.applied(),
            finalized,
        };
        self.ledger.begin_scope();
        let result = observation
            .apply(&mut self.ledger, params)
            .and_then(|_| work(&mut self.ledger, self.rules.as_ref()));
        let log = self.ledger.end_scope();
        self.ledger.restore(&log)?;
        result
    }

    /// [`State::with_scratch`] that also reads the rules state of enforced finality (`None` on a
    /// chain that does not enforce it), which `work` cannot change.
    pub fn with_scratch_rules<R>(
        &mut self,
        work: impl FnOnce(&mut Ledger, Option<&RulesState>) -> R,
    ) -> Result<R, StateError> {
        self.ledger.begin_scope();
        let result = work(&mut self.ledger, self.rules.as_ref());
        let log = self.ledger.end_scope();
        self.ledger.restore(&log)?;
        Ok(result)
    }

    /// Put back the undo record of the block at `height`, read from a store, behind the records
    /// held: records are put back from the oldest to the newest, and the newest is the tip's.
    pub fn push_undo(&mut self, height: u32, undo: BlockUndo) -> Result<(), StateError> {
        if height > self.tip.height
            || self
                .journal
                .newest()
                .is_some_and(|(newest, _)| newest >= height)
        {
            return Err(StateError::Invariant(
                "an undo record is put back out of order or above the tip",
            ));
        }
        self.journal.push(height, undo);
        Ok(())
    }

    /// Apply the block above height 1 `block` (see the module documentation). `params` is the
    /// milestone at the block's height. A refused block leaves the state exactly as it was; an
    /// accepted one is kept in the journal so that [`State::revert_last_block`] can take it back.
    /// Rounds are counted by height, with the round length of `params`; [`State::apply_block_in`]
    /// is the one that takes the scheme.
    pub fn apply_block<H: TransactionHandlers>(
        &mut self,
        handlers: &H,
        params: &Params,
        scope: &SigningScope,
        policy: &CrossCheckPolicy,
        block: &BlockInput<'_>,
    ) -> Result<Applied, ApplyError<H::Error>> {
        let rules =
            RoundRules::by_height(active_validators_of(params).map_err(lift)?).map_err(lift)?;
        self.apply_block_in(&rules, handlers, params, scope, policy, block)
    }

    /// [`State::apply_block`] under `rules`: the scheme in force at the block and the chain's
    /// round length. By slot the block that opens a round does the round start first (rank, seat,
    /// enact the pending keys that are due, shuffle, take the key table), on the state after its
    /// parent, then is judged and applied in the new round; its undo record holds the round
    /// start's log as the first of its logs, so the revert takes it back last, and
    /// [`Applied::round_started`] is the round the block opened. A refused block leaves the state
    /// exactly as it was.
    pub fn apply_block_in<H: TransactionHandlers>(
        &mut self,
        rules: &RoundRules,
        handlers: &H,
        params: &Params,
        scope: &SigningScope,
        policy: &CrossCheckPolicy,
        block: &BlockInput<'_>,
    ) -> Result<Applied, ApplyError<H::Error>> {
        self.apply_block_at(
            rules,
            &Crossing::none(),
            handlers,
            params,
            scope,
            policy,
            block,
        )
    }

    /// [`State::apply_block_in`] of a block that extends a chain whose ids at the anchors of the
    /// recovery records due at its round start are `crossing` (`docs/finality.md` section 14.2):
    /// the round start decides them first (step 0); a record that is not applicable refuses the
    /// block `recovery_not_applicable`; an applied one re-anchors the tally before the block's
    /// header is counted, writes the tally part of form 2, and frees the block of the pause.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_block_at<H: TransactionHandlers>(
        &mut self,
        rules: &RoundRules,
        crossing: &Crossing,
        handlers: &H,
        params: &Params,
        scope: &SigningScope,
        policy: &CrossCheckPolicy,
        block: &BlockInput<'_>,
    ) -> Result<Applied, ApplyError<H::Error>> {
        let header = block.header;
        if self.tip.height == 0 {
            return Err(ApplyError::State(StateError::Invariant(
                "a block above height 1 follows the genesis block, which State::from_genesis builds",
            )));
        }
        let rewards = RewardRules::from_params_in(rules, params).map_err(lift)?;
        let economics = EconomicsRules::from_params(params).map_err(lift)?;
        let finalized_before = self.finalized_height();
        // Rows 1, 2 and 4.
        let slot = chain_rows(&self.tip, header, rewards.block_time).map_err(lift)?;
        let ctx = ApplyContext {
            height: header.height,
            params,
            scope,
            policy,
            slot,
            finalized_height: finalized_before,
        };
        let gate = match (&self.rules, rules_of::enforces(params)) {
            (None, false) => None,
            (Some(state), true) => Some((
                state,
                Gate {
                    finalized_at_parent: self.finalized_for_rules().map_err(lift)?,
                    election_check_rounds: rules_of::election_check_rounds(params),
                    seats: rules.seats(),
                },
            )),
            _ => {
                return Err(ApplyError::State(StateError::Invariant(
                    "the block's milestone values and the state disagree on the finality rules",
                )));
            }
        };
        let before = Before {
            round: &self.round,
            tip: &self.tip,
            missed: &self.missed,
            gate,
            tally: self.tally.as_ref(),
            crossing,
        };
        // Everything the block does to the records is journaled in one scope: a refusal anywhere
        // puts all of it back, and the round, the missed slots and the tip are only replaced when
        // the whole block has been accepted.
        self.ledger.begin_scope();
        let outcome = run_block(
            handlers,
            &ctx,
            &mut self.ledger,
            &before,
            rules,
            &rewards,
            &economics,
            block,
            slot,
        );
        let block_log = self.ledger.end_scope();
        // From the lift the tally takes the block too, last: a refusal of it puts the records back.
        let outcome = outcome.and_then(|mut done| {
            done.undo.tally =
                self.tally_step(params, block, &done.round, &done.recovery.reanchors)?;
            Ok(done)
        });
        let mut done = match outcome {
            Ok(done) => done,
            Err(error) => {
                if !block_log.is_empty() {
                    self.ledger.restore(&block_log)?;
                }
                return Err(error);
            }
        };
        let penalized: Vec<Address> = done.penalties.accused().copied().collect();
        // Every block of an enforced chain keeps what it changed in the rules state, the record of
        // the last advance among it, once the tally has counted the block's votes. A block that
        // applied a recovery record sets the record to its own round and height whether or not the
        // finalized height moved (`docs/finality.md` section 13, at every re-anchor).
        let advance = (done.recovery.applied() || self.finalized_height() > finalized_before)
            .then_some(LastAdvance {
                round: done.block_round,
                height: header.height,
            });
        if let Some(state) = &mut self.rules {
            let delta = std::mem::take(&mut done.penalties);
            done.undo.rules = Some(state.commit(done.gated.take(), delta, advance));
        }
        self.round = done.round;
        self.missed = done.missed.clone();
        self.tip = Tip {
            height: header.height,
            id: block.id,
            timestamp: header.timestamp,
        };
        self.journal.push(header.height, done.undo);
        Ok(Applied {
            economics: done.economics,
            missed: done.missed,
            round_started: done.round_started,
            round_keys: done.round_keys,
            set_change: done.set_change,
            penalized,
            recovery: (done.recovery.decided.into_iter())
                .map(|decided| DecidedRecord {
                    hash: (decided.record).hash(scope.chain.chain_id, &scope.chain.genesis_hash),
                    ..decided
                })
                .collect(),
            created_assets: done.created_assets,
        })
    }

    /// The block's step of the tally, on a chain that keeps one: its part of the undo record. The
    /// milestone values of the block and the state agree on whether the chain keeps a tally.
    fn tally_step<E: std::error::Error + 'static>(
        &mut self,
        params: &Params,
        block: &BlockInput<'_>,
        round: &RoundState,
        reanchors: &[(u32, Vec<Address>)],
    ) -> Result<Option<tally_glue::BlockTallyUndo>, ApplyError<E>> {
        match (&mut self.tally, params.lifts_finality_fields()) {
            (None, false) => Ok(None),
            (Some(tally), true) => {
                tally_glue::apply_block(tally, round, (block.header, block.id), reanchors)
                    .map(Some)
                    .map_err(ApplyError::State)
            }
            _ => Err(ApplyError::State(StateError::Invariant(
                "the block's milestone values and the state disagree on the finality tally",
            ))),
        }
    }

    /// Revert the last applied block with its undo record from the journal: the round start the
    /// block caused, its payout and then its transactions from the last, and the round, the missed
    /// slots and the tip as they were. The genesis block is not reverted. A restore that fails
    /// leaves the ledger broken (the node stops); a record that is not in memory changes nothing.
    pub fn revert_last_block(&mut self) -> Result<Reverted, RevertError> {
        let height = self.tip.height;
        if height <= 1 {
            return Err(RevertError::NothingToRevert);
        }
        let undo = self
            .journal
            .pop(height)
            .ok_or(RevertError::NotInMemory { height })?;
        if undo.block != self.tip.id {
            self.journal.push(height, undo);
            return Err(RevertError::State(StateError::Invariant(
                "the undo record at the tip belongs to another block",
            )));
        }
        // The rules state of enforced finality: every block of an enforced chain may change it, and
        // its undo record holds what it changed, in memory and in the store alike. The part is
        // checked before anything changes.
        let block = RevertedBlock {
            height,
            round: self.round.number(),
            opened_round: undo.round.number() != self.round.number(),
            recovery: recovery_block(&undo),
        };
        let checked = match (&self.rules, &undo.rules) {
            (None, None) => Ok(()),
            (Some(state), Some(part)) => {
                state.check_revert(part, &block).map_err(RevertError::State)
            }
            _ => Err(RevertError::State(StateError::Invariant(
                "the undo record's rules part and the state's rules disagree",
            ))),
        };
        // A tally part of form 2 belongs to a block that opened a round.
        let checked = match block.recovery && !block.opened_round {
            true => Err(RevertError::State(StateError::Invariant(
                "the undo record of a block that opened no round re-anchors the tally",
            ))),
            false => checked,
        };
        if let Err(error) = checked {
            self.journal.push(height, undo);
            return Err(error);
        }
        // The tally first: its part is checked before it changes anything, so a refusal leaves the
        // state as it was.
        let tally_back = match (&mut self.tally, &undo.tally) {
            (Some(tally), Some(part)) => tally_glue::revert_block(tally, part, height),
            (None, None) => Ok(()),
            _ => Err(StateError::Invariant(
                "the undo record's tally part and the state's tally disagree",
            )),
        };
        if let Err(error) = tally_back {
            self.journal.push(height, undo);
            return Err(RevertError::State(error));
        }
        // By height a block that ended a round has a round-start log; by slot the block that opened
        // a round changed the round number and its round-start log is the first of its logs.
        let round_reverted =
            (undo.round_start.is_some() || block.opened_round).then(|| self.round.number());
        if let Some(log) = &undo.round_start {
            self.ledger.restore(log)?;
        }
        self.ledger.restore(&undo.payout)?;
        for log in undo.transactions.iter().rev() {
            self.ledger.restore(log)?;
        }
        self.round = undo.round;
        self.missed = undo.missed;
        self.tip = undo.tip;
        if let (Some(state), Some(part)) = (&mut self.rules, &undo.rules) {
            state.revert(part, &block)?;
        }
        Ok(Reverted {
            height,
            round_reverted,
        })
    }

    /// Check every invariant of the state at once: the accounts and their indexes, the names, the
    /// validators, the key index against the records, the conservation rule and the independent
    /// `hosted` accounting. Tests and the records' import run it.
    ///
    /// Besides what the parts check on their own: the incremental vote weights equal their rebuild
    /// from the accounts; the key index holds an account-side membership for each key an account
    /// record carries, and no other (`account`, `second` and `member` memberships are current ones);
    /// ROOT's informational subtotals are in order; the seats are validators, the forging order a
    /// permutation of the seats and only seated validators have produced; the missed slots ascend;
    /// each validator's account exists, carries the validator flag and holds the validator's name,
    /// and each flagged account has a validator record (`names.md`, section 7).
    pub fn check(&self) -> Result<(), StateError> {
        let ledger = &self.ledger;
        ledger.accounts().check()?;
        ledger.names().check(ledger.accounts())?;
        self.check_round()?;
        ledger.key_index().check_validators(ledger.validators())?;
        check_account_keys(ledger)?;
        check_validator_accounts(ledger)?;
        ledger
            .vote_weights()
            .check(ledger.accounts().iter().map(|(_, account)| account))?;
        let supply = ledger.supply();
        check_conservation(supply, self.tip.height)?;
        supply.check_subtotals()?;
        if let Some(tally) = &self.tally {
            tally_glue::check_members(tally, &self.round)?;
        }
        self.check_rules()?;
        if let Some(last) = self.last_advance()
            && (last.height == 0
                || last.height > self.tip.height
                || last.round > self.round.number()
                || self.tally.is_none())
        {
            return Err(StateError::Invariant(
                "the record of the last advance is not at or below the tip",
            ));
        }
        check_assets(ledger)?;
        match ledger.assets() {
            None => check_hosted_matches_balances(ledger.accounts(), supply)?,
            Some(_) => check_supply(ledger, self.tip.height)?,
        }
        let mut previous = None;
        for slot in &self.missed {
            if previous.is_some_and(|last| slot.start_time <= last) {
                return Err(StateError::Invariant("the missed slots do not ascend"));
            }
            previous = Some(slot.start_time);
        }
        Ok(())
    }

    /// The rules state of enforced finality against the round and the key index: it is kept beside
    /// a tally, a pending change replaces a seated validator by one that is not seated, and each
    /// validator's consensus memberships are exactly its current, pending and replaced keys.
    fn check_rules(&self) -> Result<(), StateError> {
        let Some(rules) = &self.rules else {
            return Ok(());
        };
        if self.tally.is_none() {
            return Err(StateError::Invariant(
                "a chain that enforces finality keeps no tally",
            ));
        }
        let seated = self.round.seated();
        if let Some(pending) = &rules.set_change().pending
            && (!seated.contains(&pending.leaving) || seated.contains(&pending.entering))
        {
            return Err(StateError::Invariant(
                "the pending change does not apply to the seated set",
            ));
        }
        // Every registered validator has a key history, and no other account; each replaced key
        // is still a consensus key of its validator in the key index.
        let validators = self
            .ledger
            .validators()
            .iter()
            .map(|record| &record.account);
        if !(rules.penalties().histories().map(|(account, _)| account)).eq(validators) {
            return Err(StateError::Invariant(
                "the key histories are not those of the validators",
            ));
        }
        let index = self.ledger.key_index();
        for (account, history) in rules.penalties().histories() {
            let membership = Membership::new(MembershipRole::Consensus, *account);
            if !(history.entries.iter()).all(|entry| index.has(&entry.key.key_id(), &membership)) {
                return Err(StateError::Invariant(
                    "a replaced key is not a consensus key of its validator",
                ));
            }
        }
        // And a validator's consensus memberships are exactly its current key, its pending key and
        // its history's key ids (the first two are checked the other way by `check_validators`).
        let mut kept = BTreeMap::new();
        for record in self.ledger.validators().iter() {
            let keys = &record.keys;
            let pending = (keys.pending_consensus.iter()).map(|(key, _)| key.key_id());
            let history = rules.penalties().history_of(&record.account).into_iter();
            let replaced = history.flat_map(|h| h.entries.iter().map(|e| e.key.key_id()));
            let ids = std::iter::once(keys.consensus.key_id())
                .chain(pending)
                .chain(replaced);
            kept.insert(record.account, ids.collect::<BTreeSet<KeyId>>());
        }
        index.check_consensus_kept(&kept)
    }

    /// The round against the validators: with no round yet there are no validators either.
    fn check_round(&self) -> Result<(), StateError> {
        let validators = self.ledger.validators();
        if self.round.number() == 0 {
            if !validators.is_empty() || !self.round.seated().is_empty() {
                return Err(StateError::Invariant(
                    "validators exist before the first round",
                ));
            }
            return Ok(());
        }
        let seats = u8::try_from(self.round.seated().len())
            .map_err(|_| StateError::Invariant("a round seats more than 255 validators"))?;
        validators.check(seats)?;
        let seated: BTreeSet<&Address> = self.round.seated().iter().collect();
        if seated.len() != self.round.seated().len() {
            return Err(StateError::Invariant("a validator is seated twice"));
        }
        if seated.is_empty() && !validators.is_empty() {
            return Err(StateError::Invariant(
                "a round seats nobody although validators are registered",
            ));
        }
        if seated
            .iter()
            .any(|account| validators.get(account).is_none())
        {
            return Err(StateError::Invariant(
                "a seat is not a registered validator",
            ));
        }
        let order: BTreeSet<&Address> = self.round.order().iter().collect();
        if order != seated || order.len() != self.round.order().len() {
            return Err(StateError::Invariant(
                "the forging order is not a permutation of the seats",
            ));
        }
        if self
            .round
            .produced()
            .keys()
            .any(|account| !seated.contains(account))
        {
            return Err(StateError::Invariant(
                "a validator that is not seated has produced",
            ));
        }
        // Every seat has a consensus key, and no key is seated twice.
        self.round_keys()?;
        Ok(())
    }
}

/// Whether the block of `undo` is a recovery block (`docs/finality.md` section 14.2), whose round
/// start may move the set sequence by more than one, so that the revert's check of its rules part
/// accepts any step of the sequence: the block whose tally part has form 2.
fn recovery_block(undo: &BlockUndo) -> bool {
    (undo.tally.as_ref()).is_some_and(tally_glue::BlockTallyUndo::is_reanchor)
}

/// The state before a block, borrowed while the block runs.
struct Before<'a> {
    round: &'a RoundState,
    tip: &'a Tip,
    missed: &'a [MissedSlot],
    /// On a chain that enforces finality: the rules state and what its round start reads.
    gate: Option<(&'a RulesState, Gate)>,
    /// The tally after the parent, on a chain that keeps one: the seat starts the election check
    /// reads (section 9.3 of `docs/finality.md`, the seated validators that must leave).
    tally: Option<&'a Tally>,
    /// The ids of the chain at the anchors of the recovery records due at the block's round start.
    crossing: &'a Crossing,
}

/// What a block that was accepted leaves to be committed.
struct Done {
    /// The number of the round the block is in.
    block_round: u32,
    round: RoundState,
    missed: Vec<MissedSlot>,
    economics: BlockEconomics,
    round_started: Option<RoundState>,
    round_keys: Option<RoundKeyTable>,
    /// The set change's part of the rules state after a block that opened a round of an enforced
    /// chain.
    gated: Option<SetChangeState>,
    /// The block's changes to the book of the penalties, on an enforced chain.
    penalties: PenaltyDelta,
    set_change: Option<SetChangeOutcome>,
    /// Step 0 of the round start the block opened: the recovery records it decided.
    recovery: StepZero,
    created_assets: Vec<(usize, AssetId)>,
    undo: BlockUndo,
}

/// The round of a block under rounds by slot, against the round of its parent.
struct SlotFacts {
    /// The parent: the tip's height and the round it was in.
    parent: Parent,
    /// The round of the block, from its slot.
    round: u32,
}

impl SlotFacts {
    /// Whether the block opens its round: the round of its slot is past its parent's.
    fn opens(&self) -> bool {
        self.round > self.parent.round
    }
}

/// The parent and the round of the block at `height` in `slot`, by slot. The round the state is in
/// must be the round of the tip's slot, since the round start is made by the block that opens a
/// round; a block cannot be in an earlier round than its parent.
fn slot_facts(
    tip: &Tip,
    state_round: &RoundState,
    rules: &RoundRules,
    slot: u32,
    height: u32,
    block_time: u16,
) -> Result<SlotFacts, StateError> {
    let parent_round = rules.round_of_block(tip.height, slot_of(tip.timestamp, block_time)?)?;
    if state_round.number() != parent_round {
        return Err(StateError::Invariant(
            "the round of the state is not the round of the tip's slot",
        ));
    }
    let round = rules.round_of_block(height, slot)?;
    if round < parent_round {
        return Err(StateError::Invariant(
            "a block is in a round before its parent's",
        ));
    }
    Ok(SlotFacts {
        parent: Parent {
            height: tip.height,
            round: parent_round,
        },
        round,
    })
}

/// A refusal of the state's own rules keeps its code at the block level; so does an overflow of a
/// sum (`amount_overflow`). Anything else stays a state error.
fn lift<E: std::error::Error + 'static>(error: StateError) -> ApplyError<E> {
    match error {
        StateError::Refused(refusal) => ApplyError::Refused(refusal),
        StateError::AmountOverflow => ApplyError::Refused(Refusal::AmountOverflow),
        other => ApplyError::State(other),
    }
}

/// Rows 1, 2 and 4 of `blocks.md`, Validity: the height follows the tip's, the block names the tip
/// as its parent, and its slot is above the tip's. Answers the block's slot.
fn chain_rows(tip: &Tip, header: &BlockHeader, block_time: u16) -> Result<u32, StateError> {
    if tip.height.checked_add(1) != Some(header.height) {
        return Err(Refusal::BadHeight.into());
    }
    if header.previous_block != *tip.id.as_bytes() {
        return Err(Refusal::BadPrevious.into());
    }
    let slot = slot_of(header.timestamp, block_time)?;
    if slot <= slot_of(tip.timestamp, block_time)? {
        return Err(Refusal::BadSlot.into());
    }
    Ok(slot)
}

/// Row 5: `producer` is a registered validator and the one the round schedules for `slot` under
/// the scheme of `rules`.
fn check_producer(
    rules: &RoundRules,
    round: &RoundState,
    ledger: &Ledger,
    slot: u32,
    producer: &Address,
) -> Result<(), StateError> {
    if round.scheduled_in(rules.scheme(), u64::from(slot)) != Some(producer)
        || ledger.validators().get(producer).is_none()
    {
        return Err(Refusal::WrongProducer.into());
    }
    Ok(())
}

/// Rows 5, 8, 9 and 10 of the validity table and the block's effects, in the order of `blocks.md`.
/// Runs inside the block's scope on `ledger` and leaves the commit of the round, the missed slots,
/// the tip and the journal to the caller. By slot, a block that opens a round starts with the round
/// start; by height the round start of the next round is made after the block's payout.
#[allow(clippy::too_many_arguments)]
fn run_block<H: TransactionHandlers>(
    handlers: &H,
    ctx: &ApplyContext<'_>,
    ledger: &mut Ledger,
    before: &Before<'_>,
    rules: &RoundRules,
    rewards: &RewardRules,
    economics: &EconomicsRules,
    block: &BlockInput<'_>,
    slot: u32,
) -> Result<Done, ApplyError<H::Error>> {
    let header = block.header;
    let seats = rewards.active_validators;
    let producer = Address::from_bytes(header.producer);

    // The round of the block. By height, after the genesis block of a network of one seat the next
    // block is the first of round 2, whose snapshot is the state after the genesis block
    // (`blocks.md`, Round start); no pending key can be due in a state that has had no
    // transaction but the genesis block's, so the start changes no record. By slot, the block that
    // opens a round starts it here, on the state after its parent.
    let mut round = before.round.clone();
    let mut opened: Option<(UndoLog, RoundKeyTable)> = None;
    let mut gated: Option<(SetChangeState, SetChangeOutcome)> = None;
    let mut delta = PenaltyDelta::default();
    let mut between: Option<Vec<Address>> = None;
    let mut recovery = StepZero::default();
    if before.gate.is_some() && !rules.is_by_slot() {
        return Err(ApplyError::State(StateError::Invariant(
            "finality is enforced on a chain whose rounds are counted by height",
        )));
    }
    if rules.is_by_slot() {
        let facts = slot_facts(
            before.tip,
            before.round,
            rules,
            slot,
            header.height,
            rewards.block_time,
        )
        .map_err(lift)?;
        if facts.opens() {
            ledger.begin_scope();
            let started = match &before.gate {
                None => open_round(ledger, facts.round, &facts.parent, seats, ctx.params)
                    .map(|opened| (opened, None)),
                Some((state, values)) => (before.tally)
                    .ok_or(StateError::Invariant(
                        "a chain that enforces finality keeps no tally",
                    ))
                    .and_then(|tally| {
                        open_gated(
                            ledger,
                            state,
                            &mut delta,
                            values,
                            (facts.round, header.height),
                            &facts.parent,
                            (
                                before.round,
                                before.tip,
                                (rules.recoveries(), before.crossing),
                            ),
                            ctx.params,
                            tally,
                        )
                    })
                    .map(|open| {
                        (
                            open.opened,
                            Some((open.set_change, open.outcome, open.between, open.recovery)),
                        )
                    }),
            };
            let log = ledger.end_scope();
            let (started, set_change): (OpenedRound, _) = started.map_err(lift)?;
            round = started.round;
            opened = Some((log, started.keys));
            if let Some((next, outcome, list, zero)) = set_change {
                gated = Some((next, outcome));
                between = Some(list);
                recovery = zero;
            }
        }
    } else {
        let wanted = round_of(header.height, seats).map_err(lift)?;
        if round.number() != wanted {
            if round.number().checked_add(1) != Some(wanted) {
                return Err(ApplyError::State(StateError::Invariant(
                    "the round of the state is not the round before the block's",
                )));
            }
            ledger.begin_scope();
            let started = start_round(ledger, wanted, ctx.params);
            let log = ledger.end_scope();
            round = started.map_err(lift)?;
            if !log.is_empty() {
                return Err(ApplyError::State(StateError::Invariant(
                    "a round that follows the genesis block enacted a key",
                )));
            }
        }
    }

    // Row 5.
    check_producer(rules, &round, ledger, slot, &producer).map_err(lift)?;
    // The pause of the stall rule: the block's own round against the record after its parent. A
    // block whose round start applied a recovery record is judged after it: free.
    let pause = match recovery.applied() {
        true => Pause::Free,
        false => (before.gate.as_ref()).map_or(Pause::Free, |(rules, _)| {
            rules.stall().pause_at(round.number())
        }),
    };

    // The migration drill (test feature): the block that a `drill.migration` milestone activates
    // runs the one-shot migration of the name records first, in a scope of its own whose undo is
    // the first of the block's logs, so the revert puts it back last.
    #[cfg(feature = "migration-drill")]
    let migration = {
        let by_slot = rules.is_by_slot().then(|| {
            let before = crate::slot_rounds::opened_at(before.round, before.tip.height, rules);
            crate::drill::is_due_by_slot(ctx.params, opened.is_some(), before)
        });
        crate::drill::run_if_due(ledger, ctx.params, header.height, by_slot).map_err(lift)?
    };

    // Row 8. On an enforced chain an `EVIDENCE` reads the book after the parent with the block's
    // changes and records into them; the validators the block registers are noted after it.
    let mut scope = BlockScope {
        pause,
        evidence: before.gate.as_ref().map(|(state, _)| EvidenceScope {
            base: state.penalties(),
            delta: &mut delta,
            round: round.number(),
            height: header.height,
            rounds: rules,
            block_time: rewards.block_time,
            params: penalty_params(ctx.params),
        }),
    };
    // The migrations of the asset release that are due at this block (`seedbed.assets` and
    // `seedbed.timeLocks` take effect under the block's params), once, before the first
    // transaction, in a scope of their own whose undo is one more log, placed first.
    let migrated =
        crate::migrations::run_scoped(ledger, ctx.params, header.height).map_err(lift)?;
    let transactions = apply_transactions(handlers, ctx, ledger, block.transactions, &mut scope)?;
    if before.gate.is_some() {
        note_registrations(&mut delta, &transactions, round.number());
    }
    // The commit's index of the assets needs to know which transaction created which; the undo
    // needs of each record the oldest image alone, so the block keeps one log of its transactions.
    let created_assets = (0_usize..)
        .zip(&transactions)
        .flat_map(|(index, log)| log.created_assets().map(move |id| (index, id)))
        .collect();
    let transactions = match transactions.is_empty() {
        true => transactions,
        false => vec![UndoLog::joined(transactions)],
    };
    #[cfg(feature = "migration-drill")]
    let transactions = crate::drill::migration_first(migration, transactions);
    // The round start of a block that opens a round was made before everything else, so its log
    // is the first: the revert restores the logs from the last and takes it back last.
    let mut transactions = transactions;
    if let Some(log) = migrated {
        transactions.insert(0, log);
    }
    let mut opened_keys = None;
    if let Some((log, keys)) = opened {
        transactions.insert(0, log);
        opened_keys = Some(keys);
    }

    // Row 9.
    let reward = reward_for_in(rules, &round, &producer, rewards).map_err(lift)?;
    let fees: Vec<Amount> = block
        .transactions
        .iter()
        .map(|transaction| Amount::new(transaction.unsigned().fee))
        .collect();
    let results = block_economics(economics, producer, reward, &fees).map_err(lift)?;
    // A withheld producer (the book after the parent, `docs/finality.md` 9.3): its share of the
    // reward is burned; the header hashes the smaller payout.
    let withheld = (before.gate.as_ref()).is_some_and(|(state, _)| {
        (state.penalty(&producer))
            .is_some_and(|record| block_withheld(record, header.height, round.number()))
    });
    let results = match withheld {
        true => results.withhold().map_err(lift)?,
        false => results,
    };
    if Amount::new(header.reward) != reward {
        return Err(ApplyError::Refused(Refusal::BadReward));
    }
    let expected = economics_hash(&results.results()).map_err(|_| {
        ApplyError::State(StateError::Invariant(
            "the economic results cannot be hashed",
        ))
    })?;
    if header.economics_hash != expected {
        return Err(ApplyError::Refused(Refusal::BadEconomics));
    }

    // The effects of the block: the payout and the counters, then the round's count and the
    // slots missed before the block.
    ledger.begin_scope();
    let paid = apply_payout(ledger, &results, &block.id);
    let payout = ledger.end_scope();
    paid.map_err(lift)?;
    let mut next = round.clone();
    next.record_block(producer).map_err(lift)?;
    let missed = if rules.is_by_slot() {
        missed_slots_between(
            rules,
            before.round,
            &round,
            between.as_deref().unwrap_or(round.seated()),
            (before.tip.timestamp, header.timestamp, rewards.block_time),
        )
    } else {
        missed_slots(
            &round,
            before.tip.timestamp,
            header.timestamp,
            rewards.block_time,
        )
    }
    .map_err(lift)?;

    // Row 10.
    check_supply_touched(ledger, header.height).map_err(lift)?;

    // By slot the round start was made above, by the block that opened the round; the block that
    // ends a round starts nothing. By height, the round start of the block that ends a round. The
    // block at height 2^32 - 1 is the last there can be (`blocks.md`, Heights): no block follows
    // it, so it starts no round.
    let mut round_start = None;
    let mut round_started = None;
    let mut round_keys = None;
    if rules.is_by_slot() {
        if let Some(keys) = opened_keys {
            round_started = Some(round.clone());
            round_keys = Some(keys);
        }
    } else if let Some(number) = round_started_after(header.height, seats).map_err(lift)? {
        ledger.begin_scope();
        let started = start_round(ledger, number, ctx.params);
        let log = ledger.end_scope();
        let started = started.map_err(lift)?;
        round_start = Some(log);
        next = started.clone();
        round_started = Some(started);
    }

    let (gated, set_change) =
        gated.map_or((None, None), |(next, outcome)| (Some(next), Some(outcome)));
    Ok(Done {
        block_round: round.number(),
        round: next,
        missed: missed.clone(),
        economics: results,
        round_started,
        round_keys,
        gated,
        penalties: delta,
        set_change,
        recovery,
        created_assets,
        undo: BlockUndo {
            transactions,
            payout,
            round_start,
            round: before.round.clone(),
            missed: before.missed.to_vec(),
            tip: *before.tip,
            block: block.id,
            tally: None,
            rules: None,
            layers: ledger.assets().is_some(),
        },
    })
}

/// The number of the round that the block at `height` starts when it is the last of a round, and
/// `None` when it is not or when it is the last block there can be (height 2^32 - 1).
pub(crate) fn round_started_after(height: u32, seats: u8) -> Result<Option<u32>, StateError> {
    let Some(following) = height.checked_add(1) else {
        return Ok(None);
    };
    if starts_round(following, seats)? {
        Ok(Some(round_of(following, seats)?))
    } else {
        Ok(None)
    }
}

/// The asset layer's own checks, once the layer exists: the registry and the supply counters name
/// the same native assets, and no record is under another key, is ROOT's or holds the protocol's
/// slot. A state without the layer is not asked (the identity layer's states hold other assets in
/// their counters for the sake of their byte layouts).
fn check_assets(ledger: &Ledger) -> Result<(), StateError> {
    let Some(registry) = ledger.assets() else {
        return check_escrow(ledger);
    };
    let counted = (ledger.supply().iter())
        .map(|(asset, _)| asset)
        .filter(|asset| !asset.is_root());
    if !registry.iter().map(|(id, _)| id).eq(counted) {
        return Err(StateError::Invariant(
            "the asset records and the asset counters name different assets",
        ));
    }
    for (id, record) in registry.iter() {
        if record.id != *id
            || id.is_root()
            || matches!(
                record.authorities.asset,
                crate::assets::record::AuthoritySlot::Protocol
            )
        {
            return Err(StateError::Invariant(
                "a native asset record is under another key, is ROOT's or holds the protocol's slot",
            ));
        }
    }
    check_escrow(ledger)
}

/// The escrow's own checks, once it exists: it needs the asset layer, every entry's asset is
/// registered, and the totals are the sums of the entries (`assets.md` 9.2, 3).
fn check_escrow(ledger: &Ledger) -> Result<(), StateError> {
    let Some(escrow) = ledger.escrow() else {
        return Ok(());
    };
    let registered = |asset: &heartwood_primitives::AssetId| {
        asset.is_root()
            || ledger
                .assets()
                .is_some_and(|registry| registry.get(asset).is_some())
    };
    if ledger.assets().is_none() || !escrow.iter().all(|(_, entry)| registered(&entry.asset)) {
        return Err(StateError::Invariant(
            "the escrow exists without the asset layer, or holds an entry of an asset that is not registered",
        ));
    }
    escrow.check_totals()
}

/// The memberships the account records imply, role by role.
fn account_memberships(ledger: &Ledger) -> BTreeSet<(KeyId, Membership)> {
    let mut expected = BTreeSet::new();
    for (address, account) in ledger.accounts().iter() {
        let mut add = |key: KeyId, role: MembershipRole| {
            expected.insert((key, Membership::new(role, *address)));
        };
        match account.auth() {
            AuthRecord::None => {}
            AuthRecord::Key(key) => add(key.key_id(), MembershipRole::Account),
            AuthRecord::KeyAndSecond { account, second } => {
                add(account.key_id(), MembershipRole::Account);
                add(second.key_id(), MembershipRole::Second);
            }
            AuthRecord::Multisig { members, .. } => {
                for member in members {
                    add(member.key_id(), MembershipRole::Member);
                }
            }
        }
    }
    expected
}

/// The key index against the account records: each key an account record carries has its
/// `account`, `second` or `member` membership, and no such membership names a key the holder
/// does not carry now. The other roles (`consensus`, `node`, `proven`) are not tied to the
/// account's current record.
fn check_account_keys(ledger: &Ledger) -> Result<(), StateError> {
    let expected = account_memberships(ledger);
    for (key, membership) in &expected {
        if !ledger.key_index().has(key, membership) {
            return Err(StateError::Invariant(
                "an account's key has no membership in the key index",
            ));
        }
    }
    for (key, set) in ledger.key_index().iter() {
        for membership in set {
            let current = matches!(
                membership.role,
                MembershipRole::Account | MembershipRole::Second | MembershipRole::Member
            );
            if current && !expected.contains(&(*key, *membership)) {
                return Err(StateError::Invariant(
                    "the key index holds a current membership that no account record carries",
                ));
            }
        }
    }
    Ok(())
}

/// The links between the validators and their accounts (`names.md`, section 7, item 3): a
/// validator's account exists, is flagged as a validator that is or was, and holds the validator's
/// name; and every flagged account has a validator record (the flag never clears, and the record
/// stays after a resignation).
fn check_validator_accounts(ledger: &Ledger) -> Result<(), StateError> {
    for record in ledger.validators().iter() {
        let account = ledger
            .account(&record.account)
            .ok_or(StateError::Invariant("a validator has no account"))?;
        if !account.ever_validator() {
            return Err(StateError::Invariant(
                "a validator's account does not carry the validator flag",
            ));
        }
        if account.name() != Some(&record.name) {
            return Err(StateError::Invariant(
                "a validator's name is not its account's name",
            ));
        }
    }
    for (address, account) in ledger.accounts().iter() {
        if account.ever_validator() && ledger.validators().get(address).is_none() {
            return Err(StateError::Invariant(
                "an account carries the validator flag but has no validator record",
            ));
        }
    }
    Ok(())
}

impl Default for State {
    fn default() -> State {
        State::new()
    }
}

#[cfg(test)]
mod tests {
    use super::{State, round_started_after};
    use heartwood_primitives::{Address, Amount, AssetId};

    #[test]
    fn a_scratch_view_changes_the_records_and_leaves_the_state_as_it_was() {
        let mut state = State::new();
        let before = state.clone();
        let who = Address::from_bytes([7; 32]);
        let seen = state
            .with_scratch(|ledger| {
                // An inner scope that is closed and restored, and one that is closed and not.
                ledger.begin_scope();
                ledger.credit(who, AssetId::ROOT, Amount::new(5)).unwrap();
                let inner = ledger.end_scope();
                ledger.restore(&inner).unwrap();
                ledger.begin_scope();
                ledger.credit(who, AssetId::ROOT, Amount::new(9)).unwrap();
                let _left = ledger.end_scope();
                ledger.record_issued(AssetId::ROOT, Amount::new(9)).unwrap();
                ledger.account(&who).is_some()
            })
            .unwrap();
        assert!(seen);
        assert_eq!(state, before);
        assert!(state.ledger().account(&who).is_none());
        // The state is as usable as before: a second view starts from the same records.
        let again = state.with_scratch(|ledger| ledger.account(&who).is_some());
        assert!(!again.unwrap());
    }

    #[test]
    fn the_last_block_there_can_be_starts_no_round() {
        // Three seats: blocks 3, 6, ... end a round; the block before the limit is not one.
        assert_eq!(round_started_after(3, 3).unwrap(), Some(2));
        assert_eq!(round_started_after(2, 3).unwrap(), None);
        assert_eq!(
            round_started_after(u32::MAX - 1, 1).unwrap(),
            Some(u32::MAX)
        );
        // 2^32 - 1 is a multiple of 3 and of 5: it ends a round, and no block follows it.
        assert_eq!(round_started_after(u32::MAX, 3).unwrap(), None);
        assert_eq!(round_started_after(u32::MAX, 1).unwrap(), None);
        assert_eq!(round_started_after(u32::MAX, 53).unwrap(), None);
        assert!(round_started_after(3, 0).is_err());
    }
}
