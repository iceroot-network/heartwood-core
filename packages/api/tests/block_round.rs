//! The round the API names for a block (`docs/spec/api.md`, "the block's round"): by height it is
//! a function of the height alone, and on a network that counts its rounds by slot
//! (`finality.roundsBySlot` at height 1) it is a function of the block's slot, however many slots
//! stayed empty before the block. Plain heights and timestamps; no chain is built.

use heartwood_api::render::round_of_block;
use heartwood_crypto::{Hrp, Milestones};
use heartwood_primitives::Address;

const SEATS: u32 = 6;
const BLOCK_TIME: u32 = 8;

fn milestones(by_slot: bool) -> Milestones {
    let key = if by_slot {
        r#""finality.roundsBySlot": true,"#
    } else {
        ""
    };
    let file = format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {SEATS}, "blockTime": {BLOCK_TIME},
        {key}
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85}}, "names.listVersion": 1,
        "burn.minimumAmount": "20000000000000000",
        "reward.tiers": ["1800000000000000000", "1900000000000000000", "2000000000000000000",
        "2100000000000000000", "2200000000000000000"], "reward.secondary": "1700000000000000000",
        "voteWeight.supplyThresholdBasisPoints": 500,
        "vote": {{"minEntries": 1, "maxEntries": 53, "maxBasisPointsPerValidator": 10000,
        "maxContentBytes": 1280}}, "multisig.maxKeys": 5,
        "donations": [{{"address": "{}", "basisPoints": 500}}, {{"address": "{}", "basisPoints": 250}}]}}]}}"#,
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
        Address::from_bytes([0x61; 32]).to_text(Hrp::Tice),
    );
    Milestones::load(&file, Hrp::Tice).expect("the test milestones")
}

fn round(milestones: &Milestones, height: u32, slot: u32) -> u32 {
    round_of_block(milestones, height, slot * BLOCK_TIME)
        .unwrap_or_else(|_| panic!("a round for height {height} slot {slot}"))
}

#[test]
fn by_height_the_round_is_the_height_s_and_the_slot_does_not_matter() {
    let by_height = milestones(false);
    for (height, expected) in [(1, 1), (6, 1), (7, 2), (12, 2), (13, 3), (100, 17)] {
        // the same height at a late slot and at its own
        assert_eq!(
            round(&by_height, height, height),
            expected,
            "height {height}"
        );
        assert_eq!(
            round(&by_height, height, height + 500),
            expected,
            "height {height}"
        );
    }
}

#[test]
fn by_slot_the_round_is_the_slot_s_and_empty_slots_before_the_block_count() {
    let by_slot = milestones(true);
    // the genesis block is in slot 0 and round 1; a round is six slots
    for (height, slot, expected) in [
        (1, 0, 1),
        (2, 1, 1),
        (6, 5, 1),
        (7, 6, 2),
        (8, 11, 2),
        // two slots of round 2 and all of round 3 stayed empty: height 9 is in round 4
        (9, 18, 4),
        (10, 19, 4),
        // heights past the old round of the same count are still in the round of their slot
        (13, 30, 6),
    ] {
        assert_eq!(
            round(&by_slot, height, slot),
            expected,
            "height {height} slot {slot}"
        );
    }
}

#[test]
fn a_height_that_is_late_by_height_is_early_by_slot_on_the_same_slots() {
    // height 9 in slot 20, after empty slots: by height it is in round 2, by slot in round 4
    let (by_height, by_slot) = (milestones(false), milestones(true));
    assert_eq!(round(&by_height, 9, 20), 2);
    assert_eq!(round(&by_slot, 9, 20), 4);
}
