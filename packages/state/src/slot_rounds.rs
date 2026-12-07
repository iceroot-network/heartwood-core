//! Rounds by slot in the state: the round start of the block that opens a round, the seated rank
//! and its reward, the slots a round misses, and the consensus key a pending update gives.
//!
//! Group 1.2 of the finality release (`docs/finality.md` sections 3.2 and 4). The state keeps two
//! readings of a round side by side, chosen by a [`RoundRules`] that the caller passes with every
//! block:
//!
//! * by height, the rule of the interim round (`round_state`): the round start is made at the end
//!   of the block that ends a round, and every function here that is not about slots answers as
//!   `round_state` does;
//! * by slot, the round of a block is a function of its slot, the first block whose slot lies at
//!   or past the next round's first slot OPENS that round, and the round start is made at the
//!   beginning of that block, on the state after its parent, before the producer is judged. It is
//!   the same ranking, seating, enactment and shuffle as the round start by height, taken on the
//!   same state (the state after the last block of the previous round).
//!
//! The round length `N` is the `activeValidators` of the first milestone entry
//! (`Milestones::seats()`); `RoundRules` carries it, so that no rule here reads the value merged
//! into the milestone at some later height.
//!
//! PROVISIONAL (stored `at_round`): a pending consensus key carries, besides the key, the round
//! the interim rule enacts it at (`enactment_round`, computed by the transaction rule from the
//! carrying block's height). Under rounds by slot that number is read by no rule: whether a
//! pending key is due is decided at the round start from the carrying block's height
//! ([`pending_key_due`]), the stored number stays what the transaction rule wrote, and the
//! invariant `ValidatorSet::check` keeps (`at_round = enactment_round(since)`) still holds.

use std::sync::Arc;

use heartwood_crypto::Params;
use heartwood_crypto::managers::Recovery;
use heartwood_kernel::{RoundScheme, SlotOrigin};
use heartwood_primitives::{Address, Amount, AnyPublicKey};

use crate::dpos::{RankedValidator, forging_order};
use crate::errors::StateError;
use crate::ledger::Ledger;
use crate::refusal::Refusal;
use crate::round_keys::{RoundKeyTable, SeatedKey};
use crate::round_state::{
    MissedSlot, RewardRules, RoundState, check_seats, plan_round_with, reward_for, round_of,
};

/// How the rounds of a chain are counted, with the round length: the scheme in force at the
/// block (`RoundScheme::in_force`) and the first entry's `activeValidators`
/// (`Milestones::seats()`), 1 to 53; with the recovery records of the chain's milestone file
/// (`docs/finality.md` section 14.2), which every round start of a chain that enforces finality
/// decides when they are due. A chain whose file names no record carries none, and its round starts
/// are what they were before the records existed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundRules {
    scheme: RoundScheme,
    seats: u8,
    recoveries: Arc<[Recovery]>,
}

impl RoundRules {
    /// The rules of `scheme` with `seats` validators; `seats` is `Milestones::seats()`, 1 to 53.
    /// No recovery record.
    pub fn new(scheme: RoundScheme, seats: u32) -> Result<RoundRules, StateError> {
        let seats = u8::try_from(seats)
            .map_err(|_| StateError::Invariant("activeValidators is not 1 to 53"))?;
        check_seats(seats)?;
        Ok(RoundRules {
            scheme,
            seats,
            recoveries: Arc::from(Vec::new()),
        })
    }

    /// The rules of the interim rounds by height with `seats` validators.
    pub fn by_height(seats: u8) -> Result<RoundRules, StateError> {
        check_seats(seats)?;
        Ok(RoundRules {
            scheme: RoundScheme::ByHeight,
            seats,
            recoveries: Arc::from(Vec::new()),
        })
    }

    /// These rules with the recovery records `records` of the chain's milestone file, in file
    /// order (`Milestones::recoveries`: ascending `(round, set_id)`).
    pub fn with_recoveries(self, records: impl IntoIterator<Item = Recovery>) -> RoundRules {
        RoundRules {
            recoveries: records.into_iter().collect(),
            ..self
        }
    }

    /// The recovery records of the chain, in file order.
    pub fn recoveries(&self) -> &[Recovery] {
        &self.recoveries
    }

    /// The scheme.
    pub fn scheme(&self) -> &RoundScheme {
        &self.scheme
    }

    /// The round length `N`: the seats of the chain.
    pub fn seats(&self) -> u8 {
        self.seats
    }

    /// Whether rounds are counted by slot.
    pub fn is_by_slot(&self) -> bool {
        matches!(self.scheme, RoundScheme::BySlot { .. })
    }

    /// The round of the block at `height` in `slot`: by height `floor((height - 1) / N) + 1`, by
    /// slot `origin_round + (slot - origin_slot) / N`.
    pub fn round_of_block(&self, height: u32, slot: u32) -> Result<u32, StateError> {
        match self.scheme {
            RoundScheme::ByHeight => round_of(height, self.seats),
            // PROVISIONAL (a slot with no round): the round of a slot is a `u32`, so a slot so late
            // that its round does not fit is a block no chain can hold; it is judged `bad_slot`
            // (the slot is the block's own claim), not an invariant of the local state.
            RoundScheme::BySlot { .. } => self
                .scheme
                .round_of_slot(slot, u32::from(self.seats))
                .ok_or(StateError::Refused(Refusal::BadSlot)),
        }
    }
}

/// The height of the block that opened `round`, the round a chain with its tip at `tip` is in. By
/// slot a round is opened by its first block, which the round counts as the first of its blocks, so
/// the height is the tip's less the blocks counted in the round, plus one; the first round is
/// opened by the genesis block (height 1), which is counted in no round. By height a round starts
/// after the block that ends the one before it, so the question has no answer there and the answer
/// is `None`.
pub fn opened_at(round: &RoundState, tip: u32, rules: &RoundRules) -> Option<u32> {
    let origin = rules.scheme().origin()?;
    if round.number() == origin.round {
        return Some(1);
    }
    let counted = round
        .produced()
        .values()
        .try_fold(0_u32, |sum, count| sum.checked_add(*count))?;
    tip.checked_add(1)?.checked_sub(counted)
}

/// The slot of a timestamp: `floor(timestamp / blockTime)`.
pub fn slot_of(timestamp: u32, block_time: u16) -> Result<u32, StateError> {
    timestamp
        .checked_div(u32::from(block_time))
        .ok_or(StateError::Invariant("blockTime is 0"))
}

/// The parent of a block that is being applied: the height of the last block and the round it was
/// in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parent {
    /// The parent's height.
    pub height: u32,
    /// The parent's round.
    pub round: u32,
}

/// Whether the pending consensus key carried by the block at height `since` is enacted at the
/// start of the round `opened`, which the block after the `parent` opens (`docs/finality.md`
/// section 4: "a key update takes effect from the first block of the next round, or of the round
/// after it when the update's block is the last of its round"; `FIN-PLAN` section 3.2: the
/// last-block exception is decided at the round start).
///
/// A key carried before the parent is due at the first round start after its carrying block. A key
/// carried by the parent itself is carried by the last block of the parent's round (the parent is
/// the block before the one that opens a round): it is due only when `opened` is at least two
/// rounds after the parent's, that is, when a whole round stayed empty in between; otherwise it
/// waits for the next round start. By height the round after the parent's is always the one
/// opened, so the rule gives exactly `enactment_round`.
pub fn pending_key_due(since: u32, parent: &Parent, opened: u32) -> bool {
    if since == parent.height {
        opened
            .checked_sub(parent.round)
            .is_some_and(|distance| distance >= 2)
    } else {
        true
    }
}

/// The key table of `round` from the ledger as it stands: the consensus key of each seated
/// validator. Inside a round the consensus key a validator record holds is the key in force for
/// the whole round, since keys are enacted only at a round start, so the table is a function of
/// the state and need not be kept in it.
pub fn key_table_of(ledger: &Ledger, round: &RoundState) -> Result<RoundKeyTable, StateError> {
    let seats = round
        .seated()
        .iter()
        .map(|account| {
            let record = ledger
                .validators()
                .get(account)
                .ok_or(StateError::Invariant(
                    "a seat is not a registered validator",
                ))?;
            Ok(SeatedKey {
                validator: *account,
                consensus_key: record.keys.consensus.key_id(),
            })
        })
        .collect::<Result<Vec<_>, StateError>>()?;
    RoundKeyTable::from_seats(round.number(), seats)
}

/// A round that a block opened, with its key table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedRound {
    /// The new round: its seated validators in seated-rank order, its forging order, no block yet.
    pub round: RoundState,
    /// The consensus key of each seated validator for the round, after the enactment.
    pub keys: RoundKeyTable,
}

/// The round start of a round by slot: rank the validators on the ledger as it stands (the state
/// after `parent`), seat the first `seats`, enact the pending consensus keys that are due
/// ([`pending_key_due`], journaled in the ledger's open scope), shuffle for round `number`, and
/// take the key table. The ranking is taken before the keys are enacted, as in the round start by
/// height; the enactment changes no weight, status or address.
pub fn open_round(
    ledger: &mut Ledger,
    number: u32,
    parent: &Parent,
    seats: u8,
    params: &Params,
) -> Result<OpenedRound, StateError> {
    let round = plan_round_with(ledger, number, seats, params)?;
    enact_due_keys(ledger, parent, number)?;
    let keys = key_table_of(ledger, &round)?;
    Ok(OpenedRound { round, keys })
}

/// Enact the pending consensus keys that the start of round `number`, opened by the block after
/// `parent`, makes due ([`pending_key_due`]), journaled in the ledger's open scope. Answers each
/// validator whose key was replaced with the key it replaced. The pool reads the block after the
/// tip with the keys this enacts (`docs/spec/api.md` section 3).
pub fn enact_due_keys(
    ledger: &mut Ledger,
    parent: &Parent,
    number: u32,
) -> Result<Vec<(Address, AnyPublicKey)>, StateError> {
    let due = ledger.pending_keys_where(|record| {
        record
            .keys
            .pending_consensus
            .as_ref()
            .is_some_and(|(key, _)| pending_key_due(key.since, parent, number))
    });
    let replaced = (due.iter())
        .filter_map(|account| {
            let record = ledger.validators().get(account)?;
            Some((*account, record.keys.consensus.key.clone()))
        })
        .collect();
    ledger.enact_pending_keys_of(&due)?;
    Ok(replaced)
}

/// A round as the state after a given block would open it, for the judgement of a block that has
/// not been applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundAfter {
    /// The seated validators in the round's forging order.
    pub order: Vec<Address>,
    /// The consensus key each seated validator signs the blocks of the round with after the
    /// round start's enactment.
    pub keys: Vec<(Address, AnyPublicKey)>,
}

/// The round already planned that a block opens on `ledger`, the state after `parent`: its
/// forging order and the keys of its seated validators for a block in its first slot. The round
/// must be later than the parent's.
pub fn round_after_planned(
    rules: &RoundRules,
    ledger: &Ledger,
    parent: &Parent,
    planned: &RoundState,
) -> Result<RoundAfter, StateError> {
    let number = planned.number();
    let slot = rules
        .scheme()
        .first_slot_of_round(number, u32::from(rules.seats()))
        .filter(|_| number > parent.round)
        .ok_or(StateError::Invariant(
            "the round is not a later round of a chain by slot",
        ))?;
    let mut keys = Vec::with_capacity(planned.order().len());
    for validator in planned.order() {
        let key = consensus_key_for(rules, ledger, parent, slot, validator)?.ok_or(
            StateError::Invariant("a seated validator is not a registered validator"),
        )?;
        keys.push((*validator, key));
    }
    Ok(RoundAfter {
        order: planned.order().to_vec(),
        keys,
    })
}

/// The members of `seated` in the order of `ranked`, rank 1 first: the seated rank. A member the
/// ranking does not list, or a member listed twice in `seated`, is `round_start_failed`.
pub fn rank_seated(
    ranked: &[RankedValidator],
    seated: &[Address],
) -> Result<Vec<Address>, StateError> {
    let order: Vec<Address> = ranked
        .iter()
        .map(|entry| entry.account)
        .filter(|account| seated.contains(account))
        .collect();
    if order.len() != seated.len() {
        return Err(Refusal::RoundStartFailed.into());
    }
    Ok(order)
}

/// The reward of a block produced by `producer` in `round`: by height as `reward_for` (the
/// secondary reward for a second block of the round), by slot always the tier of the producer's
/// seated rank, since a validator has one slot in a round and `reward.secondary` is read by no
/// block. A producer that is not seated is [`Refusal::WrongProducer`].
pub fn reward_for_in(
    rules: &RoundRules,
    round: &RoundState,
    producer: &Address,
    rewards: &RewardRules,
) -> Result<Amount, StateError> {
    match rules.scheme() {
        RoundScheme::ByHeight => reward_for(round, producer, rewards),
        RoundScheme::BySlot { .. } => {
            let rank = round
                .rank_of(producer)
                .ok_or(StateError::Refused(Refusal::WrongProducer))?;
            rewards.tier_amount(rank)
        }
    }
}

/// The slots strictly between the parent's slot and the block's slot, each with the validator
/// assigned to it, under rounds by slot. A slot is assigned by its own round: the validator at the
/// producer index of the slot in the forging order of the round the slot lies in. That round is
/// the parent's (`before`), the block's (`current`), or a round between them that no block
/// opened; the order of an empty round is the shuffle of the block's seated validators for that
/// round number (nothing changed between the parent and the block, so the ranking is the same).
/// Every seated validator is assigned exactly one slot of each complete round. A block whose slot
/// does not follow its parent's is `bad_slot`.
pub fn missed_slots_by_slot(
    rules: &RoundRules,
    before: &RoundState,
    current: &RoundState,
    parent_timestamp: u32,
    timestamp: u32,
    block_time: u16,
) -> Result<Vec<MissedSlot>, StateError> {
    let times = (parent_timestamp, timestamp, block_time);
    missed_slots_between(rules, before, current, current.seated(), times)
}

/// [`missed_slots_by_slot`] with the seated list that a round with no block between the parent's
/// round and the block's is shuffled from: on a chain that enforces finality the seated set of the
/// parent's round (no effect is applied in a round that has no opening block), in the rank order
/// of the block's round start; elsewhere the block's own seated list.
pub(crate) fn missed_slots_between(
    rules: &RoundRules,
    before: &RoundState,
    current: &RoundState,
    between: &[Address],
    (parent_timestamp, timestamp, block_time): (u32, u32, u16),
) -> Result<Vec<MissedSlot>, StateError> {
    let overflow = StateError::Invariant("a slot start overflows");
    let parent_slot = slot_of(parent_timestamp, block_time)?;
    let slot = slot_of(timestamp, block_time)?;
    if slot <= parent_slot {
        return Err(Refusal::BadSlot.into());
    }
    let seats = u32::from(rules.seats());
    let mut cached: Option<(u32, Vec<Address>)> = None;
    let first = parent_slot.checked_add(1).ok_or_else(|| overflow.clone())?;
    let mut out = Vec::new();
    for missed in first..slot {
        let round = rules
            .scheme()
            .round_of_slot(missed, seats)
            .ok_or(StateError::Invariant("a missed slot has no round"))?;
        let index = rules
            .scheme()
            .producer_index(missed, seats)
            .and_then(|index| usize::try_from(index).ok())
            .ok_or(StateError::Invariant("a missed slot has no producer index"))?;
        let order: &[Address] = if round == current.number() {
            current.order()
        } else if round == before.number() {
            before.order()
        } else {
            if cached.as_ref().is_none_or(|(number, _)| *number != round) {
                cached = Some((round, forging_order(round, between)?));
            }
            cached
                .as_ref()
                .map_or(&[][..], |(_, order)| order.as_slice())
        };
        let account = *order.get(index).ok_or(StateError::Invariant(
            "the round has no forging order to assign a slot",
        ))?;
        let start_time = missed
            .checked_mul(u32::from(block_time))
            .ok_or_else(|| overflow.clone())?;
        out.push(MissedSlot {
            start_time,
            account,
        });
    }
    Ok(out)
}

/// What became of the slot of one seat of a round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotOutcome {
    /// The slot of the genesis block (slot 0 of a fresh genesis, in the first round): no validator
    /// is assigned to forge in it and none missed it.
    Genesis,
    /// The slot has not passed: the tip is before it.
    Open,
    /// The validator forged the block of its slot.
    Forged,
    /// The slot passed and the validator did not forge in it.
    Missed,
}

/// The entry of one seat in the record of a round's slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotEntry {
    /// The seat's position in the forging order, which is the slot's position in the round.
    pub position: u32,
    /// The slot assigned to the seat.
    pub slot: u32,
    /// The validator assigned to the slot.
    pub validator: Address,
    /// Whether it forged, missed or has still to forge.
    pub outcome: SlotOutcome,
}

/// The record of the slots of `round` under rounds by slot: one entry per seat, in forging order,
/// each with its slot, its validator and whether the validator forged, missed or has still to
/// forge, as of the tip in `tip_slot` (the slot of the last block, which is in this round); the
/// slot of the genesis block of a fresh genesis is the genesis block's. It is a function of the round (which counts the blocks each validator forged in it) and the tip,
/// so a state read back from its records, replayed or reverted has the same record. Empty by
/// height, which has no slot per seat. A round that a block closes is complete from the block that
/// opens the next one: this record is of the round the state is in.
pub fn slot_record(
    rules: &RoundRules,
    round: &RoundState,
    tip_slot: u32,
) -> Result<Vec<SlotEntry>, StateError> {
    if !rules.is_by_slot() {
        return Ok(Vec::new());
    }
    let first = rules
        .scheme()
        .first_slot_of_round(round.number(), u32::from(rules.seats()))
        .ok_or(StateError::Invariant("the round has no first slot"))?;
    let mut entries = Vec::with_capacity(round.order().len());
    for (position, validator) in (0u32..).zip(round.order()) {
        let slot = first
            .checked_add(position)
            .ok_or(StateError::Invariant("a slot overflows"))?;
        let forged = round.produced().get(validator).copied().unwrap_or(0) > 0;
        let outcome = if rules.scheme().origin() == Some(SlotOrigin::FRESH_GENESIS)
            && round.number() == SlotOrigin::FRESH_GENESIS.round
            && slot == SlotOrigin::FRESH_GENESIS.slot
        {
            SlotOutcome::Genesis
        } else if forged {
            SlotOutcome::Forged
        } else if slot < tip_slot {
            SlotOutcome::Missed
        } else {
            SlotOutcome::Open
        };
        entries.push(SlotEntry {
            position,
            slot,
            validator: *validator,
            outcome,
        });
    }
    Ok(entries)
}

/// The consensus key that the block by `producer` in `slot` is verified against, for the block
/// after the tip. By height the state started the round at the end of the last block, so the
/// record's key is the key of the round. By slot the key is the record's, unless the block opens a
/// round and `producer` has a pending key that the round start enacts ([`pending_key_due`]), in
/// which case it is the pending key. `None` when `producer` is not a registered validator.
pub fn consensus_key_for(
    rules: &RoundRules,
    ledger: &Ledger,
    parent: &Parent,
    slot: u32,
    producer: &Address,
) -> Result<Option<AnyPublicKey>, StateError> {
    let Some(record) = ledger.validators().get(producer) else {
        return Ok(None);
    };
    if !rules.is_by_slot() {
        return Ok(Some(record.keys.consensus.key.clone()));
    }
    let wanted = rules.round_of_block(parent.height.saturating_add(1), slot)?;
    if wanted > parent.round
        && let Some((pending, _)) = &record.keys.pending_consensus
        && pending_key_due(pending.since, parent, wanted)
    {
        return Ok(Some(pending.key.clone()));
    }
    Ok(Some(record.keys.consensus.key.clone()))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::accounts::VoteWeightRules;
    use crate::dpos::rank_all_validators;
    use crate::validators::{KeyRecord, ValidatorKeys, ValidatorRecord, ValidatorStatus};
    use heartwood_crypto::Milestones;
    use heartwood_primitives::{AnyPublicKey, Hrp, Name, SchemeId};
    use std::collections::BTreeMap;

    /// The round `number` that a block after `parent` opens, read without changing the ledger.
    fn round_after(
        rules: &RoundRules,
        ledger: &Ledger,
        parent: &Parent,
        number: u32,
        params: &Params,
    ) -> Result<RoundAfter, StateError> {
        round_after_planned(
            rules,
            ledger,
            parent,
            &plan_round_with(ledger, number, rules.seats(), params)?,
        )
    }

    /// The round `number` seated by the given set instead of the top of the ranking.
    fn plan_round_seated(
        ledger: &Ledger,
        number: u32,
        seated: &[Address],
        params: &Params,
    ) -> Result<RoundState, StateError> {
        if number == 0 {
            return Err(StateError::Invariant("rounds are numbered from 1"));
        }
        let rules = VoteWeightRules::from_params(params)?;
        let ranked = rank_all_validators(ledger, &rules)?;
        let order = rank_seated(&ranked, seated)?;
        let forging = forging_order(number, &order)?;
        Ok(RoundState::from_parts(
            number,
            order,
            forging,
            BTreeMap::new(),
        ))
    }

    fn address(byte: u8) -> Address {
        Address::from_bytes([byte; 32])
    }

    fn params() -> Params {
        params_with("")
    }

    /// The milestone of four seats, with `extra` (a JSON member with its comma) added.
    fn params_with(extra: &str) -> Params {
        let file = format!(
            "{{\"milestones\":[{{\"height\":1,\"activeValidators\":4,\"blockTime\":8,{extra}\
            \"reward.tiers\":[\"1\",\"2\",\"3\",\"4\",\"5\"],\
            \"voteWeight.supplyThresholdBasisPoints\":500}}]}}"
        );
        Milestones::load(&file, Hrp::Tice).unwrap().at(1).clone()
    }

    /// Six validators with no votes, whose accounts ascend with their index: the ranking is by
    /// account.
    fn ledger_of_six() -> Ledger {
        let mut ledger = Ledger::new();
        for i in 0..6u8 {
            let mut bytes = vec![i; 1952];
            bytes[40] = 1;
            let key = |byte: u8| {
                let mut bytes = vec![byte; 1952];
                bytes[40] = 1;
                KeyRecord {
                    key: AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).unwrap(),
                    since: 1,
                }
            };
            ledger.parts_mut().validators.put(ValidatorRecord {
                account: address(10 + i),
                name: Name::from_bytes(&[b'v', b'a', b'a' + i]).unwrap(),
                keys: ValidatorKeys {
                    consensus: key(i),
                    node: key(i + 100),
                    pending_consensus: None,
                },
                status: ValidatorStatus::Active,
                resigned: 0,
                terms: None,
                registered: 1,
                production: Default::default(),
            });
        }
        ledger
    }

    /// The rule for a key update that is pending: carried before the parent it is due at the first
    /// round start; carried by the parent it waits one round start unless a round lay empty.
    #[test]
    fn a_pending_key_carried_by_the_parent_waits_for_the_next_round_start() {
        let parent = Parent {
            height: 9,
            round: 2,
        };
        // Carried before the parent: due at the round the next block opens, whichever it is.
        assert!(pending_key_due(8, &parent, 3));
        assert!(pending_key_due(1, &parent, 3));
        assert!(pending_key_due(8, &parent, 9));
        // Carried by the parent, which is the last block of its round: the round after it (3) is
        // too soon; the round after that (4), or any later one, is not.
        assert!(!pending_key_due(9, &parent, 3));
        assert!(pending_key_due(9, &parent, 4));
        assert!(pending_key_due(9, &parent, 7));
        // A round before the parent's cannot be opened by the next block.
        assert!(!pending_key_due(9, &parent, 1));
    }

    /// The round a block opens after a parent, read without changing the ledger, is the round the
    /// round start opens: the same seated list and shuffle, and the keys it enacts, for a key
    /// carried before the parent, one carried by the parent and one not yet due.
    #[test]
    fn the_round_after_a_parent_is_what_the_round_start_opens_and_changes_nothing() {
        let mut ledger = ledger_of_six();
        let pending = |byte: u8, since: u32| {
            let mut bytes = vec![byte; 1952];
            bytes[40] = 1;
            let key = AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).unwrap();
            Some((KeyRecord { key, since }, 2))
        };
        // Validator 11 carried its update at height 3, validator 12 at the parent's height 9.
        for (account, byte, since) in [(11, 211, 3), (12, 212, 9)] {
            let mut record = ledger.validators().get(&address(account)).unwrap().clone();
            record.keys.pending_consensus = pending(byte, since);
            ledger.parts_mut().validators.put(record);
        }
        let rules = RoundRules::new(RoundScheme::fresh_genesis(), 4).unwrap();
        let parent = Parent {
            height: 9,
            round: 2,
        };
        let before = ledger.clone();
        for number in [3, 4, 9] {
            let read = round_after(&rules, &ledger, &parent, number, &params()).unwrap();
            assert_eq!(ledger, before, "the ledger is not changed");
            let mut opening = ledger.clone();
            let opened = open_round(&mut opening, number, &parent, 4, &params()).unwrap();
            assert_eq!(read.order, opened.round.order(), "round {number}");
            for (validator, key) in &read.keys {
                let enacted = &opening
                    .validators()
                    .get(validator)
                    .unwrap()
                    .keys
                    .consensus
                    .key;
                assert_eq!(key, enacted, "key of {validator:?} for round {number}");
            }
        }
        // Validator 12's update is carried by the parent: due only two rounds on.
        let keys = |number| {
            round_after(&rules, &ledger, &parent, number, &params())
                .unwrap()
                .keys
        };
        let of = |keys: &[(Address, AnyPublicKey)], account: u8| {
            keys.iter()
                .find(|(a, _)| *a == address(account))
                .unwrap()
                .1
                .clone()
        };
        let current = ledger
            .validators()
            .get(&address(12))
            .unwrap()
            .keys
            .consensus
            .key
            .clone();
        assert_eq!(of(&keys(3), 12), current);
        assert_ne!(of(&keys(4), 12), current);
        // A round that is not later than the parent's is not one a block opens.
        assert!(round_after(&rules, &ledger, &parent, 2, &params()).is_err());
    }

    #[test]
    fn rules_name_a_scheme_and_a_round_length_of_one_to_53() {
        assert!(RoundRules::new(RoundScheme::fresh_genesis(), 0).is_err());
        assert!(RoundRules::new(RoundScheme::fresh_genesis(), 54).is_err());
        assert!(RoundRules::new(RoundScheme::fresh_genesis(), 300).is_err());
        assert!(RoundRules::by_height(0).is_err());
        let by_slot = RoundRules::new(RoundScheme::fresh_genesis(), 53).unwrap();
        assert!(by_slot.is_by_slot());
        assert_eq!(by_slot.seats(), 53);
        assert_eq!(by_slot.round_of_block(70, 52).unwrap(), 1);
        assert_eq!(by_slot.round_of_block(70, 53).unwrap(), 2);
        // A slot so late that its round does not fit a u32 is a bad slot (one seat: round = slot + 1).
        let one_seat = RoundRules::new(RoundScheme::fresh_genesis(), 1).unwrap();
        assert_eq!(one_seat.round_of_block(5, u32::MAX - 1), Ok(u32::MAX));
        assert_eq!(
            one_seat.round_of_block(5, u32::MAX),
            Err(StateError::Refused(Refusal::BadSlot))
        );
        let by_height = RoundRules::by_height(53).unwrap();
        assert!(!by_height.is_by_slot());
        assert_eq!(by_height.round_of_block(54, 9_999).unwrap(), 2);
    }

    /// A seated validator that has fallen out of the top `seats` keeps its seat and its rank among
    /// the seated; a validator outside the set is not seated.
    #[test]
    fn a_seated_validator_that_fell_out_of_the_top_keeps_its_seated_rank() {
        let ledger = ledger_of_six();
        let params = params();
        // With no votes the ranking is by account: 10, 11, 12, 13, 14, 15. The top four.
        let top = plan_round_with(&ledger, 7, 4, &params).unwrap();
        assert_eq!(
            top.seated(),
            [address(10), address(11), address(12), address(13)]
        );
        // Validator 15 holds a seat from an earlier set and 12 has been removed from it: the
        // seated four are ranked among themselves, in the order of the ranking.
        let kept = [address(10), address(11), address(13), address(15)];
        let round = plan_round_seated(&ledger, 7, &kept, &params).unwrap();
        assert_eq!(round.seated(), kept);
        assert_eq!(round.rank_of(&address(15)), Some(4));
        assert_eq!(round.rank_of(&address(12)), None);
        // The order of the forging is the shuffle of the seated list for the round.
        assert_eq!(round.order(), forging_order(7, &kept).unwrap().as_slice());
        // The fallen-out validator earns the tier of its seated rank; the one outside earns nothing.
        let rules = RoundRules::new(RoundScheme::fresh_genesis(), 4).unwrap();
        let rewards = RewardRules {
            tiers: [1, 2, 3, 4, 5].map(Amount::new),
            secondary: Amount::new(9),
            active_validators: 4,
            block_time: 8,
        };
        assert_eq!(
            reward_for_in(&rules, &round, &address(15), &rewards),
            Ok(Amount::new(1))
        );
        assert_eq!(
            reward_for_in(&rules, &round, &address(12), &rewards),
            Err(StateError::Refused(Refusal::WrongProducer))
        );
        // A seat that the ranking no longer lists is a failed round start.
        assert_eq!(
            plan_round_seated(&ledger, 7, &[address(10), address(99)], &params),
            Err(StateError::Refused(Refusal::RoundStartFailed))
        );
        assert_eq!(
            plan_round_seated(&ledger, 0, &kept, &params),
            Err(StateError::Invariant("rounds are numbered from 1"))
        );
    }

    /// By slot a second block of a validator in a round (which a round of one slot each cannot
    /// have) still pays its rank; by height it pays the secondary reward.
    #[test]
    fn the_secondary_reward_is_read_by_height_and_by_no_block_by_slot() {
        let rewards = RewardRules {
            tiers: [10, 20, 30, 40, 50].map(Amount::new),
            secondary: Amount::new(7),
            active_validators: 4,
            block_time: 8,
        };
        let seated = vec![address(1), address(2), address(3), address(4)];
        let mut produced = BTreeMap::new();
        produced.insert(address(2), 1);
        let round = RoundState::from_parts(3, seated.clone(), seated, produced);
        let by_height = RoundRules::by_height(4).unwrap();
        let by_slot = RoundRules::new(RoundScheme::fresh_genesis(), 4).unwrap();
        assert_eq!(
            reward_for_in(&by_height, &round, &address(2), &rewards),
            Ok(Amount::new(7))
        );
        assert_eq!(
            reward_for_in(&by_slot, &round, &address(2), &rewards),
            Ok(Amount::new(10))
        );
        assert_eq!(
            reward_for_in(&by_height, &round, &address(1), &rewards),
            Ok(Amount::new(10))
        );
        // The rules of the milestone: by slot `reward.secondary` is neither required nor kept.
        let milestone = params();
        assert!(RewardRules::from_params_in(&by_height, &milestone).is_err());
        let by_slot_rules = RewardRules::from_params_in(&by_slot, &milestone).unwrap();
        assert_eq!(by_slot_rules.secondary, Amount::ZERO);
        assert_eq!(by_slot_rules.active_validators, 4);
        let with_key = params_with("\"reward.secondary\":\"55\",");
        assert_eq!(
            RewardRules::from_params_in(&by_height, &with_key)
                .unwrap()
                .secondary,
            Amount::new(55)
        );
        let still = RewardRules::from_params_in(&by_slot, &with_key).unwrap();
        assert_eq!(still.secondary, Amount::ZERO, "the key is read by no block");
    }

    /// Missed slots are assigned by the round the slot lies in: the tail of the parent's round,
    /// a whole round with no block, and the head of the block's own round.
    #[test]
    fn missed_slots_are_assigned_by_their_own_round_even_across_an_empty_round() {
        let rules = RoundRules::new(RoundScheme::fresh_genesis(), 3).unwrap();
        let seated = vec![address(1), address(2), address(3)];
        // Round 1 (slots 0 to 2) in the order 2, 3, 1; round 3 (slots 6 to 8) in the order 3, 1, 2.
        let before = RoundState::from_parts(
            1,
            seated.clone(),
            vec![address(2), address(3), address(1)],
            BTreeMap::new(),
        );
        let current = RoundState::from_parts(
            3,
            seated.clone(),
            vec![address(3), address(1), address(2)],
            BTreeMap::new(),
        );
        // The parent is in slot 1 and the block in slot 7: slot 2 (round 1, index 2), slots 3, 4
        // and 5 (the empty round 2, shuffled for round number 2) and slot 6 (round 3, index 0).
        let missed = missed_slots_by_slot(&rules, &before, &current, 8, 56, 8).unwrap();
        let empty = forging_order(2, &seated).unwrap();
        let got: Vec<(u32, Address)> = missed.iter().map(|m| (m.start_time, m.account)).collect();
        assert_eq!(
            got,
            vec![
                (16, address(1)),
                (24, empty[0]),
                (32, empty[1]),
                (40, empty[2]),
                (48, address(3)),
            ]
        );
        // The three slots of the empty round are three different validators.
        let assignees: std::collections::BTreeSet<_> = got[1..4].iter().map(|m| m.1).collect();
        assert_eq!(assignees.len(), 3);
        // A block whose slot does not follow its parent's is a bad slot.
        assert_eq!(
            missed_slots_by_slot(&rules, &before, &current, 56, 56, 8),
            Err(StateError::Refused(Refusal::BadSlot))
        );
        // No slot is missed between neighbours.
        assert!(
            missed_slots_by_slot(&rules, &before, &current, 48, 56, 8)
                .unwrap()
                .is_empty()
        );
    }
}
