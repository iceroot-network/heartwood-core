//! The milestone values a reader gets for a chain by slot when an entry lies above height 1 and
//! slots were missed: the values of the effective block of the entry, not those of its position by
//! height.
//!
//! The chains here are written as the records a reader holds of them (the tip, the round the
//! state is in with the blocks it counts, the rounds of the stored blocks); the chains that a
//! processor builds and that agree with these records are in `fin_rdr_readers.rs`.
//!
//! Four seats make a round of four slots. The late chain: round 1 holds heights 1 to 4, round 2
//! holds heights 5 to 7 (its last slot is missed), round 3 holds heights 8 to 11 and round 4 opens
//! at height 12. An entry at height 9 takes effect by height at height 9 (`(9 - 1) mod 4 = 0`) and
//! by slot at height 12, the first block at or after height 9 that opens a round. The early chain:
//! rounds 1 and 2 as before, but the entry at height 6 takes effect by slot at height 8, the
//! opener of round 3, and by height at height 9.

mod common;

use std::collections::BTreeMap;

use common::{BURN_MINIMUM, SECONDARY, TIERS};
use heartwood_blockchain::chain_state::{
    params_after_tip, params_after_tip_at, params_at_tip, params_next_either, params_of_block,
    params_of_header, round_of_timestamp, rounds_needed,
};
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::{Address, Hrp};
use heartwood_state::round_state::RoundState;

const SEATS: u32 = 4;
const BLOCK_TIME: u32 = 8;

/// The first tier of the entry that follows the first.
const NEW_TIER: u128 = 1_500_000_000_000_000_000;

/// A file by slot with an entry at `height` that changes the first tier.
fn milestones_with_entry_at(height: u32) -> Milestones {
    let text = format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {SEATS}, "blockTime": {BLOCK_TIME},
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85, "validatorUpdate": 98}}, "names.listVersion": 1,
        "burn.minimumAmount": "{BURN_MINIMUM}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500, "finality.roundsBySlot": true,
        "donations": [{{"address": "{}", "basisPoints": 500}}, {{"address": "{}", "basisPoints": 250}}]}},
        {{"height": {height}, "reward.tiers": ["{NEW_TIER}", "{}", "{}", "{}", "{}"]}}]}}"#,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
        Address::from_bytes([0x61; 32]).to_text(Hrp::Tice),
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
    );
    Milestones::load(&text, Hrp::Tice).expect("the milestones by slot")
}

fn first_tier(params: &Params) -> u128 {
    params.reward_tiers.expect("tiers")[0]
}

fn is_new(params: &Params) -> bool {
    first_tier(params) == NEW_TIER
}

/// The round a state is in after `blocks` blocks of round `number`.
fn round_of(number: u32, blocks: u32) -> RoundState {
    let seated: Vec<Address> = (1..=4).map(|n| Address::from_bytes([n; 32])).collect();
    let mut produced = BTreeMap::new();
    for n in 0..blocks {
        *produced
            .entry(Address::from_bytes(
                [u8::try_from(n % SEATS).expect("small") + 1; 32],
            ))
            .or_insert(0) += 1;
    }
    RoundState::from_parts(number, seated.clone(), seated, produced)
}

/// The timestamp of the first second of `slot`.
fn at_slot(slot: u32) -> u32 {
    slot * BLOCK_TIME
}

/// The round of the stored block at `height` of the late chain.
fn late_round(height: u32) -> Option<u32> {
    Some(match height {
        1..=4 => 1,
        5..=7 => 2,
        8..=11 => 3,
        12 => 4,
        _ => return None,
    })
}

/// The round of the stored block at `height` of the early chain.
fn early_round(height: u32) -> Option<u32> {
    Some(match height {
        1..=4 => 1,
        5..=7 => 2,
        8..=11 => 3,
        _ => return None,
    })
}

#[test]
fn the_tip_reads_the_entry_from_the_block_that_opened_a_round_at_or_after_its_height() {
    let milestones = milestones_with_entry_at(9);
    // By height the entry is in force from height 9.
    assert!(!is_new(milestones.at(8)));
    assert!(is_new(milestones.at(9)));
    // Tip 8 opened round 3, which is not under the entry: heights 9 to 11 pay the old values
    // although height 9 is the entry's position by height.
    assert!(!is_new(params_at_tip(&milestones, &round_of(3, 1), 8)));
    assert!(!is_new(params_at_tip(&milestones, &round_of(3, 4), 11)));
    // Tip 12 opened round 4, the first round that opens at or after height 9.
    assert!(is_new(params_at_tip(&milestones, &round_of(4, 1), 12)));
    // Before the opener the blocks of round 2 are old.
    assert!(!is_new(params_at_tip(&milestones, &round_of(2, 3), 7)));
}

#[test]
fn the_block_after_the_tip_reads_the_entry_by_the_round_its_slot_is_in() {
    let milestones = milestones_with_entry_at(9);
    // Tip 8, in round 3: the next block is in round 3 until slot 12.
    let round = round_of(3, 1);
    for slot in [9, 10, 11] {
        let params = params_after_tip(&milestones, &round, 8, Some(at_slot(slot)));
        assert!(
            !is_new(params),
            "the block in slot {slot} is under the old values"
        );
    }
    // By height the block at height 9 would be under the entry.
    assert!(is_new(milestones.at(9)));
    // Without a reading of the clock the round the tip is in decides.
    assert!(!is_new(params_after_tip(&milestones, &round, 8, None)));
    // Tip 11 is the last block of round 3; a block in slot 12 opens round 4 at height 12 and takes
    // the entry; a block still in slot 11's round does not.
    let round = round_of(3, 4);
    assert!(is_new(params_after_tip(
        &milestones,
        &round,
        11,
        Some(at_slot(12))
    )));
    assert!(!is_new(params_after_tip(
        &milestones,
        &round,
        11,
        Some(at_slot(11))
    )));
    assert!(!is_new(params_after_tip(&milestones, &round, 11, None)));
    // A round that no block opened in between: the next block in slot 20 opens round 6.
    assert!(is_new(params_after_tip(
        &milestones,
        &round,
        11,
        Some(at_slot(20))
    )));
}

#[test]
fn an_entry_that_takes_effect_before_its_position_by_height_is_read_from_its_opener() {
    let milestones = milestones_with_entry_at(6);
    // Round 2 holds heights 5 to 7 and is not under the entry; height 8 opens round 3 and is.
    assert!(!is_new(params_at_tip(&milestones, &round_of(2, 2), 6)));
    assert!(!is_new(params_after_tip(
        &milestones,
        &round_of(2, 2),
        6,
        Some(at_slot(6))
    )));
    assert!(is_new(params_after_tip(
        &milestones,
        &round_of(2, 3),
        7,
        Some(at_slot(8))
    )));
    assert!(is_new(params_at_tip(&milestones, &round_of(3, 1), 8)));
    // By height the entry would be in force from height 9 only.
    assert!(!is_new(milestones.at(8)));
}

#[test]
fn a_stored_block_reads_the_entry_by_the_rounds_of_the_blocks() {
    let milestones = milestones_with_entry_at(9);
    let read =
        |height: u32| params_of_block(&milestones, height, late_round).expect("the block's values");
    for height in 1..=11 {
        assert!(
            !is_new(read(height)),
            "height {height} is under the old values"
        );
    }
    assert!(is_new(read(12)));
    let milestones = milestones_with_entry_at(6);
    let read = |height: u32| {
        params_of_block(&milestones, height, early_round).expect("the block's values")
    };
    for height in 1..=7 {
        assert!(
            !is_new(read(height)),
            "height {height} is under the old values"
        );
    }
    for height in 8..=11 {
        assert!(is_new(read(height)), "height {height} is under the entry");
    }
}

#[test]
fn a_stored_block_whose_rounds_cannot_be_read_has_no_values() {
    let milestones = milestones_with_entry_at(9);
    assert!(params_of_block(&milestones, 12, |_| None).is_none());
    // A block before the entry needs no round at all.
    assert!(params_of_block(&milestones, 8, |_| None).is_some());
    assert_eq!(rounds_needed(&milestones, 12), vec![8, 12]);
    assert!(rounds_needed(&milestones, 8).is_empty());
}

#[test]
fn the_round_of_a_timestamp_is_the_round_of_its_slot() {
    let milestones = milestones_with_entry_at(9);
    assert_eq!(round_of_timestamp(&milestones, 0), Some(1));
    assert_eq!(round_of_timestamp(&milestones, at_slot(7)), Some(2));
    assert_eq!(round_of_timestamp(&milestones, at_slot(12) + 3), Some(4));
}

/// A run of the late chain, each block a height and a timestamp.
fn late_run(from: u32, to: u32) -> Vec<(u32, u32)> {
    let slot_of_height = |height: u32| match height {
        1..=4 => height - 1,
        5..=7 => height - 1,
        8..=12 => height,
        _ => 0,
    };
    (from..=to)
        .map(|height| (height, at_slot(slot_of_height(height))))
        .collect()
}

#[test]
fn a_run_is_cut_before_the_block_that_opens_the_first_round_at_or_after_an_entry() {
    use heartwood_blockchain::QueueLimits;
    use heartwood_blockchain::follower::FollowerOptions;

    let options = FollowerOptions::new(&milestones_with_entry_at(9), 0, QueueLimits::default());
    // The entry at height 9 takes effect at height 12; the blocks 9 to 11 are in the round that
    // began at height 8, so they stay with the blocks before them.
    let run = late_run(8, 12);
    assert_eq!(options.pieces(&run), vec![0..4, 4..5]);
    // A run that begins at the opener and one that ends before it are not cut.
    assert_eq!(options.pieces(&late_run(12, 12)), vec![0..1]);
    assert_eq!(options.pieces(&late_run(5, 11)), vec![0..7]);
    // The entry at height 6 takes effect at height 8.
    let options = FollowerOptions::new(&milestones_with_entry_at(6), 0, QueueLimits::default());
    assert_eq!(options.pieces(&late_run(5, 11)), vec![0..3, 3..7]);
}

#[test]
fn the_clock_of_a_reader_is_read_in_seconds_after_the_epoch() {
    let milestones = milestones_with_entry_at(9);
    let round = round_of(3, 4);
    // The network began at second 1,000; the clock reads 1,000 + the start of slot 12.
    let epoch = 1_000;
    let at = |slot: u32| (epoch + i64::from(at_slot(slot))) * 1_000;
    assert!(!is_new(params_after_tip_at(
        &milestones,
        &round,
        11,
        at(11),
        epoch
    )));
    assert!(is_new(params_after_tip_at(
        &milestones,
        &round,
        11,
        at(12),
        epoch
    )));
    // A clock before the epoch is second 0, in the first round.
    assert!(!is_new(params_after_tip_at(
        &milestones,
        &round,
        11,
        0,
        epoch
    )));
}

#[test]
fn a_block_that_is_not_the_next_has_no_exact_values_on_a_chain_by_slot() {
    let milestones = milestones_with_entry_at(9);
    let round = round_of(3, 4);
    // The block after the tip is placed by its slot; any other height is not placed.
    let next = |slot| params_of_header(&milestones, &round, 11, 12, at_slot(slot));
    assert!(!is_new(next(11).expect("the next block")));
    assert!(is_new(next(12).expect("the next block")));
    assert!(params_of_header(&milestones, &round, 11, 13, at_slot(12)).is_none());
    assert!(params_of_header(&milestones, &round, 11, 11, at_slot(11)).is_none());
    // The two sets the next block can be under are the round's and the round it would open.
    let both = params_next_either(&milestones, &round, 11);
    assert_eq!([is_new(both[0]), is_new(both[1])], [false, true]);
    let both = params_next_either(&milestones, &round_of(4, 1), 12);
    assert_eq!([is_new(both[0]), is_new(both[1])], [true, true]);
}
