//! Group ID2-K: rounds, the forging order, the reward of a block and the missed slots, against the
//! specification's worked values and the vector records I05 and I12 (read-only; no crafted input).

use heartwood_crypto::Milestones;
use heartwood_crypto::Params;
use heartwood_primitives::{Address, Amount, Hrp};
use heartwood_state::Refusal;
use heartwood_state::dpos::{forging_order, shuffle_indices};
use heartwood_state::errors::StateError;
use heartwood_state::round_state::{
    MissedSlot, RewardRules, RoundState, enactment_round, missed_slots, reward_for, round_of,
    starts_round,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const IDS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/id");

fn records(class: &str, op: &str) -> Vec<Value> {
    let path = format!("{IDS}/{class}.jsonl");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .filter(|record| record["op"] == op)
        .collect()
}

fn address(n: u16) -> Address {
    let mut bytes = [0u8; 32];
    bytes[..2].copy_from_slice(&n.to_be_bytes());
    Address::from_bytes(bytes)
}

fn params(active_validators: u8) -> Params {
    let file = json!({"milestones": [{
        "height": 1, "activeValidators": active_validators, "blockTime": 8,
        "reward.tiers": ["1800000000000000000", "1900000000000000000", "2000000000000000000",
                         "2100000000000000000", "2200000000000000000"],
        "reward.secondary": "1800000000000000000",
        "voteWeight.supplyThresholdBasisPoints": 500,
    }]});
    Milestones::load(&file.to_string(), Hrp::Tice)
        .expect("a milestone file")
        .at(1)
        .clone()
}

fn rules(active_validators: u8) -> RewardRules {
    RewardRules::from_params(&params(active_validators)).expect("the rules")
}

fn round_of_seats(seats: u16) -> RoundState {
    let seated: Vec<Address> = (1..=seats).map(address).collect();
    RoundState::from_parts(5, seated.clone(), seated, BTreeMap::new())
}

// ---- the forging order ------------------------------------------------------------------------

#[test]
fn the_forging_orders_of_blocks_md_are_reproduced() {
    let cases: [(u32, usize, &str); 4] = [
        (
            1,
            53,
            "8,15,41,21,36,47,40,50,38,10,35,16,20,31,4,48,1,18,34,0,25,46,42,9,3,22,17,13,39,28,45,33,30,6,44,7,26,51,24,43,19,37,12,29,32,49,14,2,23,5,11,52,27",
        ),
        (7, 3, "1,0,2"),
        (7, 2, "0,1"),
        (
            1_054_879,
            53,
            "17,7,10,1,12,14,35,11,8,40,26,20,3,28,18,16,4,43,5,27,31,48,29,15,39,34,42,32,49,44,41,38,45,24,13,46,50,33,37,51,21,2,25,47,30,9,0,36,19,52,6,22,23",
        ),
    ];
    for (round, seats, text) in cases {
        let want: Vec<usize> = text.split(',').map(|n| n.parse().unwrap()).collect();
        let got = shuffle_indices(round, seats).unwrap();
        assert_eq!(got.order, want, "round {round} of {seats}");
        // The round 1,054,879 draw rejects exactly one word (blocks.md).
        let rejected = u64::from(round == 1_054_879);
        assert_eq!(got.rejected_draws, rejected, "round {round}");
    }
}

#[test]
fn the_forging_order_equals_the_i12_records() {
    let records = records("I12", "forging_order");
    assert!(records.len() >= 20, "{} records", records.len());
    for record in records {
        let round = u32::try_from(record["input"]["round"].as_u64().unwrap()).unwrap();
        let seats = usize::try_from(record["input"]["seats"].as_u64().unwrap()).unwrap();
        let want: Vec<usize> = record["output"]["order"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| usize::try_from(n.as_u64().unwrap()).unwrap())
            .collect();
        let got = shuffle_indices(round, seats).unwrap();
        assert_eq!(got.order, want, "{}", record["note"]);
        assert_eq!(
            got.rejected_draws,
            record["output"]["rejected_draws"].as_u64().unwrap(),
            "{}",
            record["note"]
        );
    }
}

#[test]
fn the_order_of_accounts_is_the_order_of_indices() {
    for (round, seats) in [(1u32, 53u16), (9, 7), (400, 1), (401, 2), (0xFFFF, 53)] {
        let seated: Vec<Address> = (1..=seats).map(address).collect();
        let by_index = shuffle_indices(round, usize::from(seats)).unwrap().order;
        let want: Vec<Address> = by_index.iter().map(|i| seated[*i]).collect();
        assert_eq!(forging_order(round, &seated).unwrap(), want);
        let mut sorted = want.clone();
        sorted.sort();
        assert_eq!(sorted, seated, "a permutation of the seated validators");
    }
    assert_eq!(forging_order(3, &[]).unwrap(), Vec::<Address>::new());
    assert_eq!(forging_order(3, &[address(9)]).unwrap(), vec![address(9)]);
}

#[test]
fn the_shuffle_is_a_function_of_the_round_and_the_seats_alone() {
    // 2,000 rounds of every seat count that a network may use: always a permutation, always the same.
    let mut rounds = 0u32;
    for seats in 1..=53usize {
        for round in (1..=40u32).map(|k| k.wrapping_mul(2_654_435_761).max(1)) {
            let first = shuffle_indices(round, seats).unwrap();
            let mut seen = first.order.clone();
            seen.sort_unstable();
            assert_eq!(seen, (0..seats).collect::<Vec<_>>());
            assert_eq!(first, shuffle_indices(round, seats).unwrap());
            rounds += 1;
        }
    }
    assert_eq!(rounds, 2_120);
}

// ---- rounds -----------------------------------------------------------------------------------

#[test]
fn the_round_of_a_height_follows_blocks_md() {
    // blocks.md: heights 1, 2, 53, 54, 106, 107 are in rounds 1, 1, 1, 2, 2, 3.
    for (height, round) in [(1, 1), (2, 1), (53, 1), (54, 2), (106, 2), (107, 3)] {
        assert_eq!(round_of(height, 53).unwrap(), round, "height {height}");
    }
    assert!(starts_round(1, 53).unwrap());
    assert!(!starts_round(2, 53).unwrap());
    assert!(starts_round(54, 53).unwrap());
    assert!(!starts_round(106, 53).unwrap());
    assert!(starts_round(107, 53).unwrap());
    // One seat: every height starts a round, and the genesis block is round 1 alone.
    assert_eq!(round_of(1, 1).unwrap(), 1);
    assert_eq!(round_of(2, 1).unwrap(), 2);
    assert!(starts_round(2, 1).unwrap());
    // The last block there can be.
    assert_eq!(round_of(u32::MAX, 53).unwrap(), 81_037_119);
    assert!(round_of(0, 53).is_err());
    assert!(round_of(5, 0).is_err());
    assert!(round_of(5, 54).is_err());
}

#[test]
fn the_round_arithmetic_is_consistent_for_every_seat_count() {
    for seats in 1..=53u8 {
        let mut expected_round = 1u32;
        let mut produced_in_round = 0u32;
        for height in 1..=(u32::from(seats) * 5 + 3) {
            // A round is `seats` heights, and a new one starts after each full round.
            if produced_in_round == u32::from(seats) {
                expected_round += 1;
                produced_in_round = 0;
            }
            produced_in_round += 1;
            assert_eq!(
                round_of(height, seats).unwrap(),
                expected_round,
                "L {seats} h {height}"
            );
            assert_eq!(starts_round(height, seats).unwrap(), produced_in_round == 1);
        }
    }
}

#[test]
fn the_enactment_round_follows_the_table_of_operations_md() {
    // (height carried, height the new key takes effect from), on 53 seats.
    let table = [
        (2u32, 54u32),
        (52, 54),
        (53, 107),
        (54, 107),
        (105, 107),
        (106, 160),
        (107, 160),
        (159, 213),
        (160, 213),
    ];
    for (carried, effective) in table {
        let round = enactment_round(carried, 53).unwrap();
        let first_height = (round - 1) * 53 + 1;
        assert_eq!(first_height, effective, "carried at {carried}");
        assert_eq!(round_of(effective, 53).unwrap(), round);
    }
}

#[test]
fn an_update_is_never_in_force_in_the_next_block_and_waits_no_longer_than_it_must() {
    for seats in 1..=53u8 {
        let length = u32::from(seats);
        for height in 1..=(length * 6) {
            let round = enactment_round(height, seats).unwrap();
            let first_height = (round - 1) * length + 1;
            assert!(
                first_height >= height + 2,
                "L {seats} h {height}: in force at {first_height}"
            );
            // The earliest round whose first block is at least two heights after the update.
            let earlier = round - 1;
            let earlier_first = (earlier - 1) * length + 1;
            assert!(
                earlier == 0 || earlier_first < height + 2,
                "L {seats} h {height}: round {earlier} would have been early enough"
            );
        }
    }
    assert!(enactment_round(0, 53).is_err());
    // Near the last height the ceiling does not overflow: ceil((2^32 - 11) / 53) = 81,037,119.
    assert_eq!(enactment_round(u32::MAX - 10, 53).unwrap(), 81_037_119 + 1);
    assert_eq!(enactment_round(u32::MAX - 1, 53).unwrap(), 81_037_119 + 1);
    assert!(enactment_round(u32::MAX, 1).is_err());
}

// ---- rewards ----------------------------------------------------------------------------------

#[test]
fn the_rules_come_from_the_milestone() {
    let rules = rules(53);
    assert_eq!(rules.active_validators, 53);
    assert_eq!(rules.block_time, 8);
    assert_eq!(rules.secondary, Amount::new(1_800_000_000_000_000_000));
    assert_eq!(rules.tiers[4], Amount::new(2_200_000_000_000_000_000));
    // A milestone without the values is an invariant error, not a default.
    let bare = Milestones::load(
        &json!({"milestones": [{"height": 1, "activeValidators": 53}]}).to_string(),
        Hrp::Tice,
    )
    .unwrap();
    assert!(matches!(
        RewardRules::from_params(bare.at(1)),
        Err(StateError::Invariant(_))
    ));
}

#[test]
fn the_reward_equals_the_i05_records() {
    let rules = rules(53);
    let records = records("I05", "reward_tier");
    assert!(records.len() >= 20, "{} records", records.len());
    for record in records {
        let rank = u16::try_from(record["input"]["rank"].as_u64().unwrap()).unwrap();
        let produced_before =
            u32::try_from(record["input"]["produced_before"].as_u64().unwrap()).unwrap();
        let mut round = round_of_seats(53);
        let producer = address(rank);
        for _ in 0..produced_before {
            round.record_block(producer).unwrap();
        }
        let want = Amount::parse(record["output"]["reward"].as_str().unwrap()).unwrap();
        assert_eq!(
            reward_for(&round, &producer, &rules).unwrap(),
            want,
            "{}",
            record["note"]
        );
    }
}

#[test]
fn the_tier_edges_are_ranks_10_11_21_22_32_33_43_44_and_53() {
    let rules = rules(53);
    let round = round_of_seats(53);
    let tier = |rank: u16| reward_for(&round, &address(rank), &rules).unwrap().units();
    for (rank, want) in [
        (1, 18),
        (10, 18),
        (11, 19),
        (21, 19),
        (22, 20),
        (32, 20),
        (33, 21),
        (43, 21),
        (44, 22),
        (53, 22),
    ] {
        assert_eq!(tier(rank), want * 100_000_000_000_000_000, "rank {rank}");
    }
    // A full round of 53 distinct producers pays 106 ROOT.
    let total: u128 = (1..=53).map(tier).sum();
    assert_eq!(total, 106_000_000_000_000_000_000);
}

#[test]
fn a_second_block_in_a_round_pays_the_secondary_reward() {
    let mut rules = rules(53);
    rules.secondary = Amount::new(7); // a value no tier has
    let mut round = round_of_seats(53);
    let producer = address(30);
    assert_eq!(
        reward_for(&round, &producer, &rules).unwrap().units(),
        2_000_000_000_000_000_000
    );
    round.record_block(producer).unwrap();
    assert_eq!(
        reward_for(&round, &producer, &rules).unwrap(),
        Amount::new(7)
    );
    round.record_block(producer).unwrap();
    assert_eq!(
        reward_for(&round, &producer, &rules).unwrap(),
        Amount::new(7)
    );
    // Another validator in the same round is not affected.
    assert_eq!(
        reward_for(&round, &address(31), &rules).unwrap().units(),
        2_000_000_000_000_000_000
    );
    assert_eq!(round.produced().get(&producer), Some(&2));
    // economics.md: a fresh round zeroes the counts.
    let fresh = RoundState::from_parts(
        6,
        round.seated().to_vec(),
        round.order().to_vec(),
        BTreeMap::new(),
    );
    assert_eq!(
        reward_for(&fresh, &producer, &rules).unwrap().units(),
        2_000_000_000_000_000_000
    );
}

#[test]
fn a_producer_that_is_not_seated_is_wrong_producer_even_after_a_block() {
    let rules = rules(53);
    let mut round = round_of_seats(53);
    let stranger = address(900);
    assert_eq!(
        reward_for(&round, &stranger, &rules),
        Err(StateError::Refused(Refusal::WrongProducer))
    );
    round.record_block(stranger).unwrap();
    assert_eq!(
        reward_for(&round, &stranger, &rules),
        Err(StateError::Refused(Refusal::WrongProducer))
    );
}

#[test]
fn a_test_network_with_fewer_seats_uses_the_first_tiers() {
    // Three seats: ranks 1 to 3 are all in the first tier.
    let rules = rules(3);
    let round = round_of_seats(3);
    for rank in 1..=3u16 {
        assert_eq!(
            reward_for(&round, &address(rank), &rules).unwrap().units(),
            1_800_000_000_000_000_000
        );
    }
}

#[test]
fn a_rank_without_a_tier_is_round_start_failed() {
    let rules = rules(53);
    for rank in [0u32, 54, 1_000] {
        assert_eq!(
            rules.tier_amount(rank),
            Err(StateError::Refused(Refusal::RoundStartFailed))
        );
    }
}

// ---- missed slots -----------------------------------------------------------------------------

#[test]
fn missed_slots_are_the_slots_between_the_parent_and_the_block() {
    let round = round_of_seats(5);
    // blocks.md: a block of height 2 in slot 3 misses slots 1 and 2; one in slot 1 misses none.
    let missed = missed_slots(&round, 0, 3 * 8, 8).unwrap();
    assert_eq!(
        missed,
        vec![
            MissedSlot {
                start_time: 8,
                account: address(2)
            },
            MissedSlot {
                start_time: 16,
                account: address(3)
            },
        ]
    );
    assert!(missed_slots(&round, 0, 8, 8).unwrap().is_empty());
    // A block anywhere inside its slot counts for that slot.
    assert!(missed_slots(&round, 0, 15, 8).unwrap().is_empty());
    assert_eq!(missed_slots(&round, 0, 24 + 7, 8).unwrap().len(), 2);
    // The schedule wraps over the forging order.
    let long = missed_slots(&round, 8, 8 * 13, 8).unwrap();
    assert_eq!(long.len(), 11);
    let accounts: Vec<u16> = long
        .iter()
        .map(|m| u16::from_be_bytes([m.account.as_bytes()[0], m.account.as_bytes()[1]]))
        .collect();
    assert_eq!(accounts, vec![3, 4, 5, 1, 2, 3, 4, 5, 1, 2, 3]);
    assert_eq!(long.first().map(|m| m.start_time), Some(16));
    assert_eq!(long.last().map(|m| m.start_time), Some(96));
}

#[test]
fn a_slot_that_does_not_follow_the_parents_is_bad_slot() {
    let round = round_of_seats(5);
    for (parent, timestamp) in [(16, 16), (16, 23), (16, 8), (16, 0)] {
        assert_eq!(
            missed_slots(&round, parent, timestamp, 8),
            Err(StateError::Refused(Refusal::BadSlot)),
            "{parent} {timestamp}"
        );
    }
    // A round without a forging order cannot schedule a slot.
    assert!(matches!(
        missed_slots(&RoundState::new(), 0, 40, 8),
        Err(StateError::Invariant(_))
    ));
    assert!(
        missed_slots(&RoundState::new(), 0, 8, 8)
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        missed_slots(&round, 0, 40, 0),
        Err(StateError::Invariant(_))
    ));
}

#[test]
fn a_long_silence_lists_every_slot_in_order() {
    let round = round_of_seats(53);
    let slots = 20_000u32;
    let missed = missed_slots(&round, 0, (slots + 1) * 8, 8).unwrap();
    assert_eq!(missed.len(), usize::try_from(slots).unwrap());
    assert!(
        missed
            .windows(2)
            .all(|pair| pair[0].start_time + 8 == pair[1].start_time)
    );
    assert_eq!(missed.first().map(|m| m.start_time), Some(8));
}

/// The shuffle against the independent reference on a larger sample than the vector records:
/// `data/shuffle-cases.json` (made by `data/make-cases.py` with `idref.vecref.forging_order_ref`) is
/// a JSON list of `{seats, round, order, rejected}` for every seat count from 1 to 53, rounds small
/// and large.
#[test]
fn the_shuffle_equals_the_reference_on_a_wide_sample() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("data/shuffle-cases.json")).expect("a JSON list");
    assert!(cases.len() >= 2_000, "{} cases", cases.len());
    for case in &cases {
        let seats = usize::try_from(case["seats"].as_u64().unwrap()).unwrap();
        let round = u32::try_from(case["round"].as_u64().unwrap()).unwrap();
        let want: Vec<usize> = case["order"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| usize::try_from(n.as_u64().unwrap()).unwrap())
            .collect();
        let got = shuffle_indices(round, seats).unwrap();
        assert_eq!(got.order, want, "seats {seats} round {round}");
        assert_eq!(got.rejected_draws, case["rejected"].as_u64().unwrap());
    }
}
