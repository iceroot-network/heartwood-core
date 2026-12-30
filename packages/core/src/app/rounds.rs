//! The round and the slots as the forger's internal routes answer them, read from the committed
//! view the node last published (no copy of the ledger is made for a request).
//!
//! - [`active_validators_next_round`] is the roster of the block after the tip, in forging order.
//!   When that block opens a round it is the round the state would plan from the ledger as it
//!   stands when it was committed (`plan_round`: rank, seat, shuffle), otherwise the round the
//!   chain is in. The network
//!   state's forging gate counts the validators online against this roster
//!   (`heartwood_p2p::network_state::analyze`), so a roster that cannot be named is an error: the
//!   gate answers nothing and the forger does not forge on a guess (fail-closed).
//! - [`current_round`] answers `getCurrentRound`: the roster with each validator's key in force,
//!   the current and the next forger of the slot of `now`, the reward and the tip's data. The
//!   forger of a slot is the entry at [`scheduled_index`]`(slot, seats)`, the one function the
//!   state's producer check and the peer verifier read.
//! - [`slot_number`] answers `getSlotNumber`.

use heartwood_blockchain::Committed;
use heartwood_blockchain::chain_state::{opened_at, params_of_round, round_rules};
use heartwood_crypto::crypto::slots;
use heartwood_crypto::{Milestones, Network};
use heartwood_kernel::scheduled_index;
use heartwood_p2p::chain::ChainBlock;
use heartwood_p2p::errors::LookupError;
use heartwood_p2p_wire::internal::{
    CurrentRound, LastBlockData, ValidatorWallet, WALLET_ADDRESS, WALLET_CONSENSUS_KEY_ID,
};
use heartwood_primitives::{Address, hex};
use heartwood_state::round_state::{RewardRules, RoundState, round_of};
use heartwood_state::slot_rounds::reward_for_in;
use heartwood_state::validators::ValidatorRecord;
use serde_json::{Map, Value, json};

use super::chain::{key_in_force, key_in_force_by_slot};

fn failed(why: impl std::fmt::Display) -> LookupError {
    LookupError(why.to_string())
}

/// The seats of the chain: the first milestone entry's `activeValidators`, the round length at
/// every height.
fn seats(milestones: &Milestones, _height: u32) -> Result<u8, LookupError> {
    u8::try_from(milestones.seats()).map_err(|_| failed("activeValidators is not 1 to 53"))
}

/// The seated rank of the validator named `name` in the round the state is in, or, without a seat
/// there, in the roster of `slot` ([`roster_round`]): a validator seated from the round that a
/// block in the slot opens is ranked in that round.
pub fn rank_of_name(
    chain: &Committed,
    milestones: &Milestones,
    slot: i64,
    name: &str,
) -> Option<u32> {
    let account = by_name(chain, name)?.account;
    let roster = || roster_round(chain, milestones, slot).ok();
    (chain.round.rank_of(&account)).or_else(|| roster()?.rank_of(&account))
}

fn by_name<'a>(chain: &'a Committed, name: &str) -> Option<&'a ValidatorRecord> {
    (chain.validators.iter()).find(|record| record.name.as_str() == name)
}

/// Whether the validator named `name` has produced a block in the round that `height` is in, for
/// the reduced reward line of postBlock. A round the node has not started has no block; a round
/// the state has left is not kept, and is an error.
pub fn already_forged(
    chain: &Committed,
    milestones: &Milestones,
    height: u32,
    name: &str,
) -> Result<bool, LookupError> {
    let record =
        by_name(chain, name).ok_or_else(|| failed(format!("no validator named {name}")))?;
    // By slot a validator has one slot in a round and no block pays a secondary reward, so the
    // reduced reward line never applies.
    if by_slot(chain, milestones) {
        return Ok(false);
    }
    let round = round_of(height, seats(milestones, height)?).map_err(failed)?;
    let current = chain.round.number();
    if round == current {
        let produced = chain.round.produced().get(&record.account);
        return Ok(produced.is_some_and(|count| *count > 0));
    }
    if Some(round) == current.checked_add(1) {
        return Ok(false);
    }
    Err(failed(format!(
        "round {round} is not the current round or the next"
    )))
}

/// The round that the block after the tip is in: the round it opens (planned from the ledger when
/// it was committed) or else the round the chain is in. A round with no seat is an error.
pub fn round_for_next_block<'a>(
    chain: &'a Committed,
    milestones: &Milestones,
) -> Result<&'a RoundState, LookupError> {
    let tip = chain.tip.height;
    if tip == 0 {
        return Err(failed("the chain has no block yet"));
    }
    let height = tip
        .checked_add(1)
        .ok_or_else(|| failed("the tip is the last height"))?;
    seats(milestones, height)?;
    let round = chain.round_of_next_block();
    match round.order().is_empty() {
        true => Err(failed("no validators are seated for the next block")),
        false => Ok(round),
    }
}

/// The validators of the round of the block after the tip, in forging order: what the network
/// state's forging gate counts against. By slot the round of the block depends on its slot, so
/// this is the roster for the slot `slot` ([`roster_round`]); by height `slot` is not read.
pub fn active_validators_next_round(
    chain: &Committed,
    milestones: &Milestones,
    slot: i64,
) -> Result<Vec<Address>, LookupError> {
    roster_round(chain, milestones, slot).map(|round| round.order().to_vec())
}

/// Whether the chain counts its rounds by slot.
pub fn by_slot(chain: &Committed, milestones: &Milestones) -> bool {
    round_rules(milestones, chain.tip.height.saturating_add(1))
        .is_ok_and(|rules| rules.is_by_slot())
}

/// The number of the round that a block at `height` in `slot` is in: of the slot by slot, of the
/// height by height.
pub fn round_of_block(
    chain: &Committed,
    milestones: &Milestones,
    height: u32,
    slot: u32,
) -> Option<u32> {
    if !by_slot(chain, milestones) {
        return round_of(height, seats(milestones, height).ok()?).ok();
    }
    let rules = round_rules(milestones, height).ok()?;
    (rules.scheme()).round_of_slot(slot, u32::from(rules.seats()))
}

/// The round that a block in `slot` would be in, with its forging order: by height the round of
/// the block after the tip ([`round_for_next_block`]); by slot the round of the slot, which is the
/// state's round, or a later one that a block in the slot would open (planned from the ranking at
/// the tip and shuffled for its number, also when rounds between stayed empty). A slot before the
/// network's first one reads the state's round.
pub fn roster_round(
    chain: &Committed,
    milestones: &Milestones,
    slot: i64,
) -> Result<RoundState, LookupError> {
    if !by_slot(chain, milestones) {
        return round_for_next_block(chain, milestones).cloned();
    }
    let tip = chain.tip.height;
    if tip == 0 {
        return Err(failed("the chain has no block yet"));
    }
    let rules = round_rules(milestones, tip.saturating_add(1)).map_err(failed)?;
    let number = u32::try_from(slot)
        .ok()
        .and_then(|slot| rules.scheme().round_of_slot(slot, u32::from(rules.seats())))
        .unwrap_or_else(|| chain.round.number());
    if number <= chain.round.number() {
        return Ok(chain.round.clone());
    }
    chain
        .round_for_slot(number)
        .ok_or_else(|| failed(format!("round {number} cannot be planned from the tip")))
}

/// The block time (seconds) at the height after the tip and the epoch in milliseconds.
pub fn slot_times(milestones: &Milestones, network: &Network, tip: u32) -> (u64, i64) {
    let block_time = milestones
        .at(tip.saturating_add(1))
        .block_time
        .map_or(1, u64::from);
    let epoch_ms = i64::from(network.epoch_seconds).saturating_mul(1000);
    (block_time.max(1), epoch_ms)
}

/// getSlotNumber's answer: the slot of `timestamp` (seconds after the epoch), or of `now_ms` when
/// there is none, at the block time of the tip `tip` plus one.
pub fn slot_number(
    milestones: &Milestones,
    network: &Network,
    tip: u32,
    timestamp: Option<i64>,
    now_ms: i64,
) -> i64 {
    let (block_time, epoch_ms) = slot_times(milestones, network, tip);
    let timestamp = timestamp.unwrap_or_else(|| slots::epoch_time(now_ms, epoch_ms));
    slots::slot_number(timestamp, block_time)
}

/// A validator as the round lists it: its public key (the consensus key in force), its address,
/// its name and the id of that key.
fn wallet(
    record: &ValidatorRecord,
    key: &heartwood_primitives::AnyPublicKey,
    network: &Network,
) -> Result<ValidatorWallet, LookupError> {
    let mut fields = Map::new();
    fields.insert("publicKey".into(), hex::encode(key.as_bytes()).into());
    fields.insert(
        WALLET_ADDRESS.into(),
        record.account.to_text(network.hrp).into(),
    );
    // The name of the internal record's field, kept: a round answer names the validator under it.
    fields.insert(
        "delegate".into(),
        json!({ "username": record.name.as_str() }),
    );
    fields.insert(
        WALLET_CONSENSUS_KEY_ID.into(),
        hex::encode(&key.key_id().0).into(),
    );
    ValidatorWallet::new(fields).map_err(failed)
}

/// getCurrentRound's answer at `now_ms` (milliseconds since the Unix epoch).
pub fn current_round(
    chain: &Committed,
    tip_block: &ChainBlock,
    milestones: &Milestones,
    network: &Network,
    now_ms: i64,
) -> Result<CurrentRound, LookupError> {
    let tip = chain.tip.height;
    let height = tip
        .checked_add(1)
        .ok_or_else(|| failed("the tip is the last height"))?;
    let (block_time, epoch_ms) = slot_times(milestones, network, tip);
    let info = slots::slot_info(slots::epoch_time(now_ms, epoch_ms), block_time);
    let round = roster_round(chain, milestones, info.slot_number)?;
    if round.order().is_empty() {
        return Err(failed("no validators are seated for the next block"));
    }
    let round = &round;
    let current = chain.round.number();
    let number = round.number();
    let seats_here = seats(milestones, height)?;
    let by_slot = by_slot(chain, milestones);
    let validators_of = |accounts: &[Address]| -> Result<Vec<ValidatorWallet>, LookupError> {
        accounts
            .iter()
            .map(|account| {
                let record = chain.validators.get(account);
                let record = record.ok_or_else(|| failed("a seated validator has no record"))?;
                let key = if by_slot {
                    key_in_force_by_slot(chain, record, number)
                } else {
                    key_in_force(record, current, number, true, seats_here)
                }
                .unwrap_or_else(|| record.keys.consensus.key.clone());
                wallet(record, &key, network)
            })
            .collect()
    };
    let active = validators_of(round.order())?;
    let mut registered: Vec<&ValidatorRecord> = chain.validators.iter().collect();
    registered.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
    let all_validators = registered
        .into_iter()
        .map(|record| wallet(record, &record.keys.consensus.key, network))
        .collect::<Result<Vec<_>, _>>()?;

    let slot = u64::try_from(info.slot_number).ok();
    let seats = round.order().len();
    let index = |slot: Option<u64>| slot.and_then(|slot| scheduled_index(slot, seats));
    let at = |index: Option<usize>| index.and_then(|index| active.get(index)).cloned();
    let current_index = index(slot);
    let next_index = index(slot.and_then(|slot| slot.checked_add(1)));
    let round_rules = round_rules(milestones, height).map_err(failed)?;
    // The values in force for the round: by height those of the next block's height; by slot those
    // of the entries at or below the height that opened it.
    let params = if round_rules.is_by_slot() {
        let opened = if number > current {
            Some(height)
        } else {
            opened_at(&chain.round, tip, &round_rules)
        };
        opened.map_or_else(
            || milestones.at(height),
            |at| params_of_round(milestones, at),
        )
    } else {
        milestones.at(height)
    };
    let rules = RewardRules::from_params_in(&round_rules, params).map_err(failed)?;
    let producer = current_index.and_then(|index| round.order().get(index));
    let reward = match producer {
        Some(producer) => reward_for_in(&round_rules, round, producer, &rules).map_err(failed)?,
        // No forger is scheduled (the slot is before the epoch): the first tier is the reward a
        // block of the round would carry at the top rank.
        None => rules.tier_amount(1).map_err(failed)?,
    };

    let last_block = tip_data(chain, tip_block, network)?;
    Ok(CurrentRound {
        all_validators,
        can_forge: info.forging_status,
        current: u64::from(number),
        current_forger: at(current_index),
        validators: active.clone(),
        last_block,
        next_forger: at(next_index),
        reward: reward.units().to_string(),
        timestamp: info.start_time,
    })
}

/// The tip's data as the round answer carries it: the header's fields (amounts as decimal text),
/// the producer's address and, above the first block, the producer's name.
fn tip_data(
    chain: &Committed,
    tip: &ChainBlock,
    network: &Network,
) -> Result<LastBlockData, LookupError> {
    let header = &tip.header;
    let mut fields = Map::new();
    fields.insert("height".into(), Value::from(header.height));
    fields.insert("id".into(), hex::encode(tip.id.as_bytes()).into());
    fields.insert("version".into(), Value::from(header.version));
    fields.insert("timestamp".into(), Value::from(header.timestamp));
    fields.insert(
        "previousBlock".into(),
        hex::encode(&header.previous_block).into(),
    );
    fields.insert(
        "numberOfTransactions".into(),
        Value::from(header.number_of_transactions),
    );
    fields.insert("totalFee".into(), header.total_fee.to_string().into());
    fields.insert("reward".into(), header.reward.to_string().into());
    fields.insert("payloadLength".into(), Value::from(header.payload_length));
    fields.insert(
        "payloadRoot".into(),
        hex::encode(&header.payload_root).into(),
    );
    fields.insert(
        "witnessRoot".into(),
        hex::encode(&header.witness_root).into(),
    );
    fields.insert(
        "economicsHash".into(),
        hex::encode(&header.economics_hash).into(),
    );
    let producer = Address::from_bytes(header.producer);
    fields.insert("producer".into(), producer.to_text(network.hrp).into());
    let name = (chain.validators.get(&producer)).map(|record| record.name.as_str());
    if let Some(name) = name.filter(|_| header.height > 1) {
        fields.insert("username".into(), name.into());
    }
    LastBlockData::new(fields).map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::testing::{address, genesis};
    use heartwood_kernel::scheduled_index;
    use heartwood_p2p::chain::ChainBlock;
    use heartwood_state::round_state::reward_for;
    use std::sync::Arc;

    /// 2026-01-01T00:00:00Z, the devnet's epoch, in milliseconds since the Unix epoch.
    const EPOCH_MS: i64 = 1_767_225_600_000;

    #[test]
    fn the_roster_of_the_next_block_is_the_states_forging_order_inside_a_round() {
        let genesis = genesis(53);
        let roster =
            active_validators_next_round(&genesis.committed, &genesis.milestones, 0).unwrap();
        assert_eq!(roster, genesis.committed.round.order());
        assert_ne!(roster, genesis.committed.round.seated());
        assert_eq!(roster.len(), 53);
    }

    #[test]
    fn the_roster_of_a_block_that_opens_a_round_is_the_round_the_ledger_plans() {
        // One seat: every block opens a round, so the block after the genesis block opens round 2.
        let genesis = genesis(1);
        let params = genesis.milestones.at(2);
        let planned =
            heartwood_state::round_state::plan_round(genesis.state.ledger(), 2, params).unwrap();
        let round = round_for_next_block(&genesis.committed, &genesis.milestones).unwrap();
        assert_eq!(round.number(), 2);
        assert_eq!(*round, planned);
        assert_eq!(
            active_validators_next_round(&genesis.committed, &genesis.milestones, 0).unwrap(),
            planned.order()
        );
    }

    #[test]
    fn under_rounds_by_slot_the_roster_is_the_round_of_the_slot() {
        use crate::app::testing::genesis_by_slot;
        // Five seats, rounds of five slots: slot 0 is the genesis block's, round 1.
        let genesis = genesis_by_slot(5, "2026-01-01T00:00:00Z");
        let (chain, milestones) = (&genesis.committed, &genesis.milestones);
        let state_round = chain.round.clone();
        // A slot in the state's round reads the state's forging order; no block of it pays a
        // secondary reward, so none counts as already forged.
        let same = roster_round(chain, milestones, 3).unwrap();
        assert_eq!(same, state_round);
        assert_eq!(
            already_forged(chain, milestones, 2, &name_of(chain)),
            Ok(false)
        );
        // A slot of the next round reads the round a block there would open, and a slot of the
        // round after (round 2 stayed empty) the same seated validators in the order of round 3.
        let next = roster_round(chain, milestones, 5).unwrap();
        assert_eq!(next.number(), 2);
        let later = roster_round(chain, milestones, 10).unwrap();
        assert_eq!(later.number(), 3);
        let sorted = |round: &RoundState| {
            let mut seated = round.order().to_vec();
            seated.sort();
            seated
        };
        assert_eq!(sorted(&next), sorted(&state_round));
        assert_eq!(sorted(&later), sorted(&state_round));
        assert_eq!(
            active_validators_next_round(chain, milestones, 10).unwrap(),
            later.order()
        );
        // getCurrentRound names the round of the slot of the clock, and needs no secondary reward.
        let answer = |slot: i64| {
            let now = EPOCH_MS + slot * 8 * 1000;
            current_round(chain, &genesis.block, milestones, &genesis.network, now).unwrap()
        };
        assert_eq!((answer(3).current, answer(3).validators.len()), (1, 5));
        assert_eq!(answer(5).current, 2);
        assert_eq!(answer(10).current, 3);
    }

    fn name_of(chain: &Committed) -> String {
        chain
            .validators
            .iter()
            .next()
            .unwrap()
            .name
            .as_str()
            .to_owned()
    }

    #[test]
    fn a_roster_that_cannot_be_named_is_an_error_so_the_gate_answers_nothing() {
        let genesis = genesis(5);
        let mut empty = (*genesis.committed).clone();
        empty.tip.height = 0;
        let error = active_validators_next_round(&empty, &genesis.milestones, 0).unwrap_err();
        assert!(error.0.contains("no block yet"), "{error}");
        assert!(
            current_round(
                &empty,
                &crate::app::testing::plain_block(1, address(0)),
                &genesis.milestones,
                &genesis.network,
                EPOCH_MS
            )
            .is_err()
        );
    }

    #[test]
    fn who_has_forged_in_the_round_is_read_from_the_round_the_state_is_in() {
        let genesis = genesis(53);
        let state = &*genesis.committed;
        let name = state
            .validators
            .iter()
            .next()
            .unwrap()
            .name
            .as_str()
            .to_owned();
        let m = &genesis.milestones;
        // Nobody has produced a block after the genesis block.
        assert_eq!(already_forged(state, m, 2, &name), Ok(false));
        // The next round has no block yet; two rounds on is a round the node does not know.
        assert_eq!(already_forged(state, m, 54, &name), Ok(false));
        assert!(already_forged(state, m, 107, &name).is_err());
        assert!(already_forged(state, m, 2, "nobody").is_err());
        assert_eq!(rank_of_name(state, m, 0, "nobody"), None);
        assert!(rank_of_name(state, m, 0, &name).is_some());
    }

    #[test]
    fn the_current_round_names_the_forger_of_the_slot_by_the_one_scheduling_function() {
        let genesis = genesis(53);
        let state = &*genesis.committed;
        let order = state.round.order().to_vec();
        // Slot 10 of 8-second blocks: 80 seconds after the epoch, in its first half.
        let now = EPOCH_MS + 80_000 + 1_000;
        let answer = current_round(
            state,
            &genesis.block,
            &genesis.milestones,
            &genesis.network,
            now,
        )
        .unwrap();
        assert_eq!(answer.current, 1);
        assert!(answer.can_forge);
        assert_eq!(answer.timestamp, 80);
        assert_eq!(answer.validators.len(), 53);
        assert_eq!(answer.all_validators.len(), 53);
        let seat = |slot: u64| scheduled_index(slot, order.len()).unwrap();
        let name_at = |index: usize| {
            let record = state.validators.get(order.get(index).unwrap()).unwrap();
            record.name.as_str().to_owned()
        };
        assert_eq!(
            answer.current_forger.as_ref().unwrap().name,
            name_at(seat(10))
        );
        assert_eq!(answer.next_forger.as_ref().unwrap().name, name_at(seat(11)));
        // The roster is listed in forging order, each with the id of its key in force.
        let names: Vec<_> = answer.validators.iter().map(|w| w.name.clone()).collect();
        assert_eq!(names, (0..53).map(name_at).collect::<Vec<_>>());
        let first = state.validators.get(order.first().unwrap()).unwrap();
        let wallet = answer.validators.first().unwrap();
        let id = hex::encode(&first.keys.consensus.key.key_id().0);
        assert_eq!(
            wallet
                .fields
                .get(WALLET_CONSENSUS_KEY_ID)
                .and_then(Value::as_str),
            Some(id.as_str())
        );
        assert_eq!(
            wallet.public_key,
            hex::encode(first.keys.consensus.key.as_bytes())
        );
        // Every registered validator is listed, in name order.
        let all: Vec<_> = answer
            .all_validators
            .iter()
            .map(|w| w.name.clone())
            .collect();
        let mut sorted = all.clone();
        sorted.sort();
        assert_eq!(all, sorted);
        // The tip's data: the genesis block.
        assert_eq!(answer.last_block.height, 1);
        assert!(answer.last_block.fields.get("username").is_none());
        // The reward is the forger's tier in the round.
        let rules = RewardRules::from_params(genesis.milestones.at(2)).unwrap();
        let producer = order.get(seat(10)).unwrap();
        let expected = reward_for(&state.round, producer, &rules)
            .unwrap()
            .units()
            .to_string();
        assert_eq!(answer.reward, expected);
    }

    #[test]
    fn before_the_epoch_no_forger_is_scheduled() {
        let genesis = genesis(5);
        let answer = current_round(
            &genesis.committed,
            &genesis.block,
            &genesis.milestones,
            &genesis.network,
            EPOCH_MS - 20_000,
        )
        .unwrap();
        assert!(answer.current_forger.is_none() && answer.next_forger.is_none());
        assert_eq!(answer.validators.len(), 5);
    }

    #[test]
    fn the_slot_number_is_of_the_timestamp_given_or_of_now() {
        let genesis = genesis(5);
        let (m, n) = (&genesis.milestones, &genesis.network);
        assert_eq!(slot_number(m, n, 1, Some(17), 0), 2);
        assert_eq!(slot_number(m, n, 1, Some(16), 0), 2);
        assert_eq!(slot_number(m, n, 1, Some(15), 0), 1);
        assert_eq!(slot_number(m, n, 1, None, EPOCH_MS + 33_000), 4);
    }

    /// A copy of the by-slot genesis chain whose tip is at `height` and whose state is in `round`
    /// (a round of the genesis chain's own planning, or the genesis round) with `blocks` blocks
    /// in it; the round after it is planned as the state plans it.
    fn by_slot_chain(
        genesis: &crate::app::testing::Genesis,
        height: u32,
        number: u32,
        blocks: usize,
    ) -> (Committed, Arc<ChainBlock>) {
        let base = &*genesis.committed;
        let mut chain = base.clone();
        let tip = crate::app::testing::plain_block(height, address(0));
        chain.tip = heartwood_state::machine::Tip {
            height,
            id: tip.id,
            timestamp: tip.header.timestamp,
        };
        if number > 1 {
            let planned = base.round_for_slot(number).unwrap();
            let produced = planned
                .order()
                .iter()
                .take(blocks)
                .map(|a| (*a, 1))
                .collect();
            chain.round = RoundState::from_parts(
                number,
                planned.seated().to_vec(),
                planned.order().to_vec(),
                produced,
            );
            chain.next_round = base.round_for_slot(number + 1);
        }
        (chain, tip)
    }

    #[test]
    fn under_rounds_by_slot_the_round_after_missed_slots_is_the_round_of_the_clock_s_slot() {
        use crate::app::testing::genesis_by_slot;
        use heartwood_state::dpos::forging_order;
        // Five seats of 8 seconds: round r holds slots 5(r-1) to 5r-1, the genesis block is slot 0.
        let genesis = genesis_by_slot(5, "2026-01-01T00:00:00Z");
        let (milestones, network) = (&genesis.milestones, &genesis.network);
        let scheme = *round_rules(milestones, 2).unwrap().scheme();
        let slot_round = |slot: i64| {
            scheme
                .round_of_slot(u32::try_from(slot).unwrap(), 5)
                .unwrap()
        };
        let seated = genesis
            .committed
            .round_for_slot(2)
            .unwrap()
            .seated()
            .to_vec();
        let order_of = |round: u32| match round {
            1 => genesis.committed.round.order().to_vec(),
            _ => forging_order(round, &seated).unwrap(),
        };
        // Scenes are states, not forged chains. Round 1 holds slots 1 and 3 (slots 2 and 4 stayed
        // empty): tip height 3, 3 of 5 blocks counting the genesis seat. Round 2 with one block
        // follows the same chain: its block is height 3 after the two blocks of round 1.
        let scenes = [(3_u32, 1_u32, 3_usize), (3, 2, 1)];
        for (height, number, blocks) in scenes {
            let (chain, tip) = by_slot_chain(&genesis, height, number, blocks);
            if number > 1 {
                assert_eq!(chain.round.produced().len(), blocks);
            }
            for slot in [4_i64, 5, 7, 9, 10, 12, 14, 15, 24] {
                let now = EPOCH_MS + slot * 8_000 + 500;
                let answer = current_round(&chain, &tip, milestones, network, now).unwrap();
                let round = slot_round(slot).max(number);
                // (a) the round of the clock's slot.
                assert_eq!(
                    answer.current,
                    u64::from(round),
                    "slot {slot} from round {number}"
                );
                // (b) the roster, the forgers and the keys are those of that round.
                let order = order_of(round);
                let names = |accounts: &[Address]| -> Vec<String> {
                    accounts
                        .iter()
                        .map(|a| chain.validators.get(a).unwrap().name.as_str().to_owned())
                        .collect()
                };
                let listed: Vec<_> = answer.validators.iter().map(|w| w.name.clone()).collect();
                assert_eq!(listed, names(&order), "slot {slot}");
                let at = |slot: i64| {
                    let seat = scheduled_index(u64::try_from(slot).unwrap(), 5).unwrap();
                    names(&order[seat..=seat])[0].clone()
                };
                assert_eq!(answer.current_forger.as_ref().unwrap().name, at(slot));
                assert_eq!(answer.next_forger.as_ref().unwrap().name, at(slot + 1));
                for (wallet, account) in answer.validators.iter().zip(&order) {
                    let key = &chain.validators.get(account).unwrap().keys.consensus.key;
                    assert_eq!(wallet.public_key, hex::encode(key.as_bytes()));
                }
                // The round by height of the block after the tip, the unmodified forger's number.
                let by_height = round_of(height + 1, 5).unwrap();
                if slot_round(slot) > by_height {
                    assert_ne!(answer.current, u64::from(by_height), "slot {slot}");
                }
            }
        }
        // The scenes differ from the by-height formula where it matters: at the start of round 2
        // (slot 5) with a missed slot before it, and three rounds on.
        let (chain, tip) = by_slot_chain(&genesis, 3, 1, 3);
        let answer = |slot: i64| {
            let now = EPOCH_MS + slot * 8_000;
            current_round(&chain, &tip, milestones, network, now)
                .unwrap()
                .current
        };
        assert_eq!((round_of(4, 5).unwrap(), answer(5)), (1, 2));
        assert_eq!((round_of(4, 5).unwrap(), answer(12)), (1, 3));
        assert_eq!(answer(4), 1);
    }

    #[test]
    fn under_rounds_by_height_the_round_is_that_of_the_block_after_the_tip_at_every_clock() {
        for seats in [5_u8, 1] {
            let genesis = genesis(seats);
            let state = &*genesis.committed;
            let expected = u64::from(round_of(2, seats).unwrap());
            for slot in [0_i64, 3, 5, 12, 100] {
                let now = EPOCH_MS + slot * 8_000;
                let answer = current_round(
                    state,
                    &genesis.block,
                    &genesis.milestones,
                    &genesis.network,
                    now,
                )
                .unwrap();
                assert_eq!(answer.current, expected, "{seats} seats, slot {slot}");
                let order = state.round_of_next_block().order();
                let listed: Vec<_> = answer.validators.iter().map(|w| w.name.clone()).collect();
                let names: Vec<_> = order
                    .iter()
                    .map(|a| state.validators.get(a).unwrap().name.as_str().to_owned())
                    .collect();
                assert_eq!(listed, names);
            }
        }
    }
}
