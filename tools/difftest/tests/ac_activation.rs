//! The block at which a milestone entry takes effect.
//!
//! - `effective_block` against its independent witness, the stored records of the finality
//!   reference (`tools/finality-ref/vectors/vf1.jsonl`, `activation_effective` and
//!   `activation_effective_gap`).
//! - The milestone member of a `replay` record: the file built with a first entry for a node, or
//!   given whole, loads through the production loader, and the node itself says which entries are
//!   in force for each block. The members below are written from the plain values the vectors'
//!   README states for its activation records (an entry at a height that does not open a round, a
//!   file without a validator count); they hold no transaction.

use std::path::Path;

use heartwood_difftest::activation::{effective_block, file_of_entries};
use heartwood_difftest::subjects::assets_apply::first_entry;
use heartwood_difftest::subjects::assets_replay::schedule_of;
use heartwood_kernel::RoundScheme;
use heartwood_state::slot_rounds::RoundRules;
use serde_json::{Value, json};

#[test]
fn the_effective_block_agrees_with_every_stored_record_of_the_finality_reference() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../finality-ref/vectors/vf1.jsonl");
    let text = std::fs::read_to_string(&path).expect("the stored records");
    let (mut plain, mut gaps) = (0, 0);
    for line in text.lines() {
        let record: Value = serde_json::from_str(line).expect("a JSON line");
        match record["op"].as_str() {
            Some("activation_effective") => plain += 1,
            Some("activation_effective_gap") => gaps += 1,
            _ => continue,
        }
        let input = &record["input"];
        let number =
            |key: &str| u32::try_from(input[key].as_u64().expect("a number")).expect("u32");
        assert_eq!(input["fresh_genesis"], true, "{record}");
        let scheme = RoundScheme::BySlot {
            origin_slot: 0,
            origin_round: number("origin_round"),
        };
        let rules = RoundRules::new(scheme, number("n")).expect("round rules");
        let chain: Vec<(u32, u32)> = (input["chain"].as_array().expect("a chain").iter())
            .map(|block| {
                let part = |i: usize| u32::try_from(block[i].as_u64().expect("a number"));
                (part(0).expect("a height"), part(1).expect("a slot"))
            })
            .collect();
        let found = effective_block(&rules, number("parent_round"), &chain, number("activation"));
        assert_eq!(
            json!({ "effective_height": found.expect("a round for every block") }),
            record["output"],
            "{}",
            record["input"]
        );
    }
    assert_eq!((plain, gaps), (400, 49));
}

/// The entry that turns the asset operations on at `height`, in the model's flat form.
fn assets_at(height: u32) -> Value {
    json!({ "height": height, "set": {
        "dynamicFees.addonBytes.assetCreate": 2_400_000, "dynamicFees.addonBytes.assetExit": 0,
        "dynamicFees.addonBytes.assetMetadataUpdate": 32_000,
        "dynamicFees.addonBytes.authorityAccept": 32_000,
        "dynamicFees.addonBytes.authorityCancel": 32_000,
        "dynamicFees.addonBytes.authorityPropose": 32_000,
        "dynamicFees.addonBytes.authorityRenounce": 32_000,
        "seedbed.assets": true,
    }})
}

/// Whether the node has the asset operations in force for each block of `blocks` (height, slot)
/// under the member `member`.
fn in_force(member: &Value, blocks: &[(u32, u32)]) -> Vec<bool> {
    let mut schedule = schedule_of(member).unwrap_or_else(|e| panic!("the member: {e:?}"));
    (blocks.iter())
        .map(|(height, slot)| {
            let params = schedule.enter(*height, *slot).expect("the next block");
            params.seedbed_features().assets
        })
        .collect()
}

#[test]
fn an_entry_whose_height_opens_no_round_takes_effect_at_the_next_block_that_opens_one() {
    // Four validators, rounds by slot, the parent at height 20 in slot 20 (round 6). The entry is
    // at height 22; blocks 22 and 23 are still in round 6, block 24 in slot 25 opens round 7.
    let member = json!({
        "active_validators": 4, "rounds": "slot",
        "entries": [{ "height": 1, "set": {} }, assets_at(22)],
        "parent": { "height": 20, "slot": 20, "entries_in_force": 1 },
    });
    let blocks = [(21, 21), (22, 22), (23, 23), (24, 25), (25, 26)];
    assert_eq!(
        in_force(&member, &blocks),
        [false, false, false, true, true]
    );
    // The same network as a whole file: the text goes to the loader as it is.
    let text = file_of_entries(
        first_entry(4, true).expect("a first entry"),
        &member["entries"],
    );
    let file: Value = serde_json::from_str(&text.expect("a file")).expect("JSON");
    assert_eq!(file["milestones"][0]["activeValidators"], 4);
    assert_eq!(file["milestones"][0]["finality.roundsBySlot"], true);
    assert_eq!(
        file["milestones"][1]["dynamicFees.addonBytes"]["assetCreate"],
        2_400_000
    );
    assert!(
        file["milestones"][1]
            .get("dynamicFees.addonBytes.assetCreate")
            .is_none()
    );
    let whole = json!({ "file": file, "parent": member["parent"] });
    assert_eq!(in_force(&whole, &blocks), [false, false, false, true, true]);
}

#[test]
fn without_a_validator_count_every_block_opens_a_round() {
    // The parent is the genesis block; the round length is 1, so the entry at height 4 takes
    // effect at block 4 itself, and block 3 is below it.
    let member = json!({
        "rounds": "slot",
        "entries": [{ "height": 1, "set": {} }, assets_at(4)],
        "parent": { "height": 1, "slot": 0, "entries_in_force": 1 },
    });
    assert_eq!(
        in_force(&member, &[(2, 1), (3, 2), (4, 3)]),
        [false, false, true]
    );
}

#[test]
fn a_member_whose_count_of_entries_in_force_differs_from_the_nodes_is_a_fault() {
    let member = json!({
        "active_validators": 4, "rounds": "slot",
        "entries": [{ "height": 1, "set": {} }, assets_at(22)],
        "parent": { "height": 20, "slot": 20, "entries_in_force": 2 },
    });
    let error = schedule_of(&member).expect_err("the node has one entry in force");
    assert!(
        format!("{error:?}").contains("1 entries in force"),
        "{error:?}"
    );
}
