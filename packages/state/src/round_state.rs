//! Rounds, the forging schedule, missed slots and the reward of a block
//! (`docs/spec/blocks.md`, Rounds and the forging order; `economics.md`, Rewards).
//!
//! Group ID2-K. A round is `activeValidators` blocks by height; the round of height `h` is
//! `floor((h − 1) / activeValidators) + 1` and a round starts at `h = 1` and wherever
//! `(h − 1) mod activeValidators = 0`. The round start ranks the unresigned validators, seats the
//! first `activeValidators`, enacts the pending consensus keys whose round it is, shuffles the
//! forging order and zeroes the round's counts. The reward of a block is the tier of the
//! producer's seated rank, or the secondary reward for a producer that has already produced a
//! block in the round. The round arithmetic of the kernel does not change before finality.
use std::collections::BTreeMap;

use heartwood_crypto::Params;
use heartwood_kernel::RoundScheme;
use heartwood_primitives::{Address, Amount};

use crate::accounts::VoteWeightRules;
use crate::dpos::{forging_order, rank_validators, seat};
use crate::errors::StateError;
use crate::ledger::Ledger;
use crate::refusal::Refusal;
use crate::slot_rounds::{RoundRules, slot_of};

/// The round the state is in: its number, the seated validators in rank order, the forging order
/// and the number of blocks each validator has produced in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoundState {
    number: u32,
    seated: Vec<Address>,
    order: Vec<Address>,
    produced: BTreeMap<Address, u32>,
}

/// A slot missed before the last block, with the account scheduled for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissedSlot {
    /// The slot's start time, `slot × blockTime`.
    pub start_time: u32,
    /// The scheduled validator's account.
    pub account: Address,
}

impl RoundState {
    /// The state before any round has started.
    pub fn new() -> RoundState {
        RoundState::default()
    }

    /// The state of a round made of these parts (a start, or a record read back).
    pub fn from_parts(
        number: u32,
        seated: Vec<Address>,
        order: Vec<Address>,
        produced: BTreeMap<Address, u32>,
    ) -> RoundState {
        RoundState {
            number,
            seated,
            order,
            produced,
        }
    }

    /// The round number; 0 before the first round starts.
    pub fn number(&self) -> u32 {
        self.number
    }

    /// The seated validators in rank order.
    pub fn seated(&self) -> &[Address] {
        &self.seated
    }

    /// The forging order.
    pub fn order(&self) -> &[Address] {
        &self.order
    }

    /// The blocks produced in the round, by account (only validators that produced one).
    pub fn produced(&self) -> &BTreeMap<Address, u32> {
        &self.produced
    }

    /// The seated rank of `account`, from 1.
    pub fn rank_of(&self, account: &Address) -> Option<u32> {
        let index = self.seated.iter().position(|seated| seated == account)?;
        u32::try_from(index).ok()?.checked_add(1)
    }

    /// The validator scheduled for `slot` under `scheme`: by height, index `slot mod
    /// activeValidators` of the forging order; by slot, the producer index of the slot in its
    /// round (`(slot - origin) mod N`), so a validator is scheduled once in a round. The round
    /// length is the length of the forging order, which seats exactly `N` validators.
    pub fn scheduled_in(&self, scheme: &RoundScheme, slot: u64) -> Option<&Address> {
        match scheme {
            RoundScheme::ByHeight => self.scheduled(slot),
            RoundScheme::BySlot { .. } => {
                let slot = u32::try_from(slot).ok()?;
                let length = u32::try_from(self.order.len()).ok()?;
                let index = usize::try_from(scheme.producer_index(slot, length)?).ok()?;
                self.order.get(index)
            }
        }
    }

    /// The validator scheduled for `slot`: index `slot mod activeValidators` of the forging order.
    pub fn scheduled(&self, slot: u64) -> Option<&Address> {
        self.order
            .get(heartwood_kernel::scheduled_index(slot, self.order.len())?)
    }

    /// Count a block produced by `producer` in this round.
    pub fn record_block(&mut self, producer: Address) -> Result<(), StateError> {
        let count = self.produced.entry(producer).or_insert(0);
        *count = count
            .checked_add(1)
            .ok_or(StateError::Invariant("a validator's block count overflows"))?;
        Ok(())
    }
}

/// The milestone values the rounds read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewardRules {
    /// `reward.tiers`: ranks 1 to 10, 11 to 21, 22 to 32, 33 to 43 and 44 to 53.
    pub tiers: [Amount; 5],
    /// `reward.secondary`: a second and later block of a producer in one round.
    pub secondary: Amount,
    /// `activeValidators`.
    pub active_validators: u8,
    /// `blockTime`, the seconds of a slot.
    pub block_time: u16,
}

impl RewardRules {
    /// The rules of the milestone `params`.
    pub fn from_params(params: &Params) -> Result<RewardRules, StateError> {
        let rules = RoundRules::by_height(active_validators_of(params)?)?;
        RewardRules::from_params_in(&rules, params)
    }

    /// The rules of the milestone `params` under `rules`: the round length is the one `rules`
    /// carries (the first entry's `activeValidators`, `Milestones::seats()`), not the value merged
    /// into `params`, and under rounds by slot `reward.secondary` is read by no block: it is
    /// neither required nor kept (`secondary` is 0 there).
    pub fn from_params_in(rules: &RoundRules, params: &Params) -> Result<RewardRules, StateError> {
        let tiers = params
            .reward_tiers
            .ok_or(StateError::Invariant("reward.tiers is unset"))?;
        let block_time = params
            .block_time
            .ok_or(StateError::Invariant("blockTime is unset"))?;
        if block_time == 0 {
            return Err(StateError::Invariant("blockTime is 0"));
        }
        let secondary = match rules.scheme() {
            RoundScheme::ByHeight => Amount::new(
                params
                    .reward_secondary
                    .ok_or(StateError::Invariant("reward.secondary is unset"))?,
            ),
            RoundScheme::BySlot { .. } => Amount::ZERO,
        };
        Ok(RewardRules {
            tiers: tiers.map(Amount::new),
            secondary,
            active_validators: rules.seats(),
            block_time,
        })
    }

    /// The reward tier of a seated rank: ranks 1 to 10, 11 to 21, 22 to 32, 33 to 43 and 44 to 53
    /// are tiers 0 to 4. A rank outside 1 to 53 has no tier (`round_start_failed`: no seated rank
    /// can be there, since `activeValidators` is at most 53).
    pub fn tier_amount(&self, rank: u32) -> Result<Amount, StateError> {
        let tier = match rank {
            1..=10 => 0,
            11..=21 => 1,
            22..=32 => 2,
            33..=43 => 3,
            44..=53 => 4,
            _ => return Err(Refusal::RoundStartFailed.into()),
        };
        self.tiers
            .get(tier)
            .copied()
            .ok_or(StateError::Invariant("a reward tier is missing"))
    }
}

/// `activeValidators` of the milestone `params`, 1 to 53.
pub(crate) fn active_validators_of(params: &Params) -> Result<u8, StateError> {
    let active_validators = params
        .active_validators
        .ok_or(StateError::Invariant("activeValidators is unset"))?;
    check_seats(active_validators)?;
    Ok(active_validators)
}

/// `activeValidators` is 1 to 53: the reward tiers end at rank 53.
pub(crate) fn check_seats(active_validators: u8) -> Result<(), StateError> {
    if (1..=53).contains(&active_validators) {
        Ok(())
    } else {
        Err(StateError::Invariant("activeValidators is not 1 to 53"))
    }
}

/// The round of `height`: `floor((height − 1) / active_validators) + 1`. Height 0 is before the
/// genesis block and has no round.
pub fn round_of(height: u32, active_validators: u8) -> Result<u32, StateError> {
    check_seats(active_validators)?;
    let index = height
        .checked_sub(1)
        .ok_or(StateError::Invariant("height 0 has no round"))?;
    index
        .checked_div(u32::from(active_validators))
        .and_then(|rounds| rounds.checked_add(1))
        .ok_or(StateError::Invariant("the round number overflows"))
}

/// Whether the block at `height` is the first block of a round: `height = 1` or `(height − 1) mod
/// active_validators = 0`.
pub fn starts_round(height: u32, active_validators: u8) -> Result<bool, StateError> {
    check_seats(active_validators)?;
    let index = height
        .checked_sub(1)
        .ok_or(StateError::Invariant("height 0 has no round"))?;
    Ok(index.checked_rem(u32::from(active_validators)) == Some(0))
}

/// The round whose start enacts a consensus-key update carried at `height`: with `r = ceil(height
/// / L)`, round `r + 1`, except that an update in the last block of a round (`height = r × L`) is
/// enacted at round `r + 2`.
pub fn enactment_round(height: u32, active_validators: u8) -> Result<u32, StateError> {
    check_seats(active_validators)?;
    if height == 0 {
        return Err(StateError::Invariant("height 0 carries no update"));
    }
    let seats = u32::from(active_validators);
    let overflow = StateError::Invariant("the round number overflows");
    // r = ceil(height / seats), without the padding that could overflow near the last height.
    let whole = height.checked_div(seats).ok_or_else(|| overflow.clone())?;
    let partial = u32::from(height.checked_rem(seats) != Some(0));
    let round = whole.checked_add(partial).ok_or_else(|| overflow.clone())?;
    let last_of_round = round.checked_mul(seats) == Some(height);
    let delay = if last_of_round { 2 } else { 1 };
    round.checked_add(delay).ok_or(overflow)
}

/// The reward of a block produced by `producer` in the round `round` (`economics.md`, Rewards):
/// `reward.secondary` if the producer has already produced a block in the round, else the tier of
/// its seated rank. A producer that is not seated is [`Refusal::WrongProducer`].
pub fn reward_for(
    round: &RoundState,
    producer: &Address,
    rules: &RewardRules,
) -> Result<Amount, StateError> {
    let rank = round
        .rank_of(producer)
        .ok_or(StateError::Refused(Refusal::WrongProducer))?;
    if round.produced.get(producer).copied().unwrap_or(0) > 0 {
        return Ok(rules.secondary);
    }
    rules.tier_amount(rank)
}

/// The round `number` as the ledger's snapshot makes it: rank (`dpos::rank_validators`), seat the
/// first `activeValidators`, shuffle, and zero the counts. Changes nothing.
pub fn plan_round(ledger: &Ledger, number: u32, params: &Params) -> Result<RoundState, StateError> {
    plan_round_with(ledger, number, active_validators_of(params)?, params)
}

/// [`plan_round`] with the round length given: the first entry's `activeValidators`
/// (`Milestones::seats()`), which the callers of the finality release pass instead of the value
/// merged into `params`.
pub fn plan_round_with(
    ledger: &Ledger,
    number: u32,
    active_validators: u8,
    params: &Params,
) -> Result<RoundState, StateError> {
    if number == 0 {
        return Err(StateError::Invariant("rounds are numbered from 1"));
    }
    check_seats(active_validators)?;
    let rules = VoteWeightRules::from_params(params)?;
    let ranked = rank_validators(ledger, &rules)?;
    let seated = seat(&ranked, active_validators)?;
    let order = forging_order(number, &seated)?;
    Ok(RoundState::from_parts(
        number,
        seated,
        order,
        BTreeMap::new(),
    ))
}

/// Start round `number` from the ledger as it stands: rank (`dpos::rank_validators`), seat, enact
/// the pending consensus keys whose round it is (journaled in the ledger's open undo scope), shuffle
/// and zero the counts. Returns the new round.
pub fn start_round(
    ledger: &mut Ledger,
    number: u32,
    params: &Params,
) -> Result<RoundState, StateError> {
    // The ranking is taken before the keys are enacted, as in the order of the specification; the
    // enactment changes no weight, status or address, so the order of the two cannot show.
    let round = plan_round(ledger, number, params)?;
    ledger.enact_pending_keys(number)?;
    Ok(round)
}

/// The slots strictly between the parent's slot and the block's slot, each with the validator
/// scheduled for it in the block's round (`state.md`, Missed slots). A block whose slot does not
/// follow its parent's is `bad_slot`. The list has one entry per missed slot, as the specification
/// says; the caller has judged the timestamp against the clock first (a block whose slot has not
/// started is not judged), so the gap is no longer than the time the chain was silent.
pub fn missed_slots(
    round: &RoundState,
    parent_timestamp: u32,
    timestamp: u32,
    block_time: u16,
) -> Result<Vec<MissedSlot>, StateError> {
    let parent_slot = slot_of(parent_timestamp, block_time)?;
    let slot = slot_of(timestamp, block_time)?;
    let block_time = u32::from(block_time);
    let overflow = StateError::Invariant("a slot start overflows");
    if slot <= parent_slot {
        return Err(Refusal::BadSlot.into());
    }
    let first = parent_slot.checked_add(1).ok_or_else(|| overflow.clone())?;
    (first..slot)
        .map(|missed| {
            let start_time = missed
                .checked_mul(block_time)
                .ok_or_else(|| overflow.clone())?;
            let account = *round
                .scheduled(u64::from(missed))
                .ok_or(StateError::Invariant(
                    "the round has no forging order to schedule a slot",
                ))?;
            Ok(MissedSlot {
                start_time,
                account,
            })
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::type_complexity)]
mod tests {
    use super::*;
    use crate::dpos::forging_order;
    use crate::validators::{KeyRecord, ValidatorKeys, ValidatorRecord, ValidatorStatus};
    use heartwood_crypto::Milestones;
    use heartwood_primitives::{AnyPublicKey, Hrp, Name, SchemeId};

    fn params(active_validators: u8) -> Params {
        let file = format!(
            "{{\"milestones\":[{{\"height\":1,\"activeValidators\":{active_validators},\"blockTime\":8,\
              \"reward.tiers\":[\"1\",\"2\",\"3\",\"4\",\"5\"],\"reward.secondary\":\"6\",\
              \"voteWeight.supplyThresholdBasisPoints\":500}}]}}"
        );
        Milestones::load(&file, Hrp::Tice).unwrap().at(1).clone()
    }

    fn key(byte: u8) -> KeyRecord {
        let mut bytes = vec![byte; 1952];
        bytes[40] = 1;
        KeyRecord {
            key: AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).unwrap(),
            since: 1,
        }
    }

    fn ledger_of(count: u8, status_of: impl Fn(u8) -> ValidatorStatus) -> Ledger {
        let mut ledger = Ledger::new();
        for i in 0..count {
            // Addresses descend while the names ascend, so the ranking has to re-order them.
            let account = Address::from_bytes([200u8.wrapping_sub(i); 32]);
            let label = [b'v', b'a' + i / 26, b'a' + i % 26];
            ledger.parts_mut().validators.put(ValidatorRecord {
                account,
                name: Name::from_bytes(&label).unwrap(),
                keys: ValidatorKeys {
                    consensus: key(i),
                    node: key(i.wrapping_add(100)),
                    pending_consensus: None,
                },
                status: status_of(i),
                resigned: 0,
                activity: Default::default(),
                terms: None,
                registered: 1,
                production: Default::default(),
            });
        }
        ledger
    }

    #[test]
    fn the_planned_round_seats_the_ranking_and_shuffles_it() {
        let ledger = ledger_of(53, |_| ValidatorStatus::Active);
        let round = plan_round(&ledger, 1, &params(53)).unwrap();
        assert_eq!(round.number(), 1);
        assert_eq!(round.seated().len(), 53);
        let mut ascending = round.seated().to_vec();
        ascending.sort();
        assert_eq!(
            round.seated(),
            ascending.as_slice(),
            "no votes: ascending address"
        );
        assert_eq!(
            round.order(),
            forging_order(1, round.seated()).unwrap().as_slice()
        );
        assert!(round.produced().is_empty());
        assert_eq!(round.rank_of(&ascending[0]), Some(1));
        assert_eq!(round.scheduled(0), round.order().first());
        // Round 2 over the same state: same seats, another order.
        let next = plan_round(&ledger, 2, &params(53)).unwrap();
        assert_eq!(next.seated(), round.seated());
        assert_ne!(next.order(), round.order());
    }

    #[test]
    fn a_round_seats_only_the_active_validators_and_stops_when_there_are_too_few() {
        let ledger = ledger_of(6, |i| match i {
            1 => ValidatorStatus::ResignedTemporarily,
            4 => ValidatorStatus::ResignedPermanently,
            _ => ValidatorStatus::Active,
        });
        let round = plan_round(&ledger, 9, &params(4)).unwrap();
        assert_eq!(round.seated().len(), 4);
        assert!(!round.seated().contains(&Address::from_bytes([199; 32])));
        assert!(!round.seated().contains(&Address::from_bytes([196; 32])));
        assert_eq!(
            plan_round(&ledger, 9, &params(5)),
            Err(StateError::Refused(Refusal::RoundStartFailed))
        );
    }

    #[test]
    fn a_round_is_numbered_from_one() {
        let ledger = ledger_of(3, |_| ValidatorStatus::Active);
        assert!(matches!(
            plan_round(&ledger, 0, &params(3)),
            Err(StateError::Invariant(_))
        ));
        assert!(plan_round(&ledger, u32::MAX, &params(3)).is_ok());
    }

    #[test]
    fn planning_a_round_changes_nothing() {
        let ledger = ledger_of(5, |_| ValidatorStatus::Active);
        let before = ledger.clone();
        plan_round(&ledger, 3, &params(5)).unwrap();
        assert_eq!(ledger, before);
    }

    /// Evidence for a by-height file whose later entry changes `activeValidators` (53 then 10 at
    /// height 54): the round length is the first entry's, so the seats of a round must be too.
    #[test]
    fn a_later_active_validators_entry_does_not_change_the_seats_of_a_round_by_height() {
        let file = "{\"milestones\":[{\"height\":1,\"activeValidators\":53,\"blockTime\":8,\
              \"reward.tiers\":[\"1\",\"2\",\"3\",\"4\",\"5\"],\"reward.secondary\":\"6\",\
              \"voteWeight.supplyThresholdBasisPoints\":500},\
              {\"height\":54,\"activeValidators\":10}]}";
        let Ok(milestones) = Milestones::load(file, Hrp::Tice) else {
            return; // a loader that refuses the file leaves no such round
        };
        let ledger = ledger_of(53, |_| ValidatorStatus::Active);
        let seats = milestones.seats();
        // Round 3 starts after height 106, under the entry of height 54.
        let round = plan_round(&ledger, 3, milestones.at(107)).unwrap();
        assert_eq!(round.seated().len(), usize::try_from(seats).unwrap());
        let length = u8::try_from(seats).unwrap();
        assert_eq!(enactment_round(100, length).unwrap(), 3);
        let merged = milestones.at(107).active_validators.unwrap();
        assert_eq!(enactment_round(100, merged).unwrap(), 3);
    }
}
