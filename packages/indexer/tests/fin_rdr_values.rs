//! The indexer over a chain by slot with a milestone entry above height 1 and a missed slot: the
//! fee floor it answers with, the entries it lists as applied and the transactions of a stored
//! block are read from the entry in force for the block's round, not from the entry's position by
//! height.
//!
//! Four seats make a round of four slots. Slots 1 to 6 make heights 2 to 7, slot 7 is missed (all
//! four validators are down for it), slots 8 to 12 make heights 8 to 12. Round 3 opens at height 8
//! and round 4 at height 12. The entry at height 9 doubles the minimum fee and caps a transaction
//! at 100 bytes; by height it would be in force from height 9, by slot from height 12. A transfer in
//! the block at height 10 is longer than 100 bytes and was valid under the first entry. Every block
//! is built by the rules and signed by its producer; nothing here changes a byte.

mod measure_chain;

use std::path::{Path, PathBuf};

use heartwood_blockchain::CommitObserver;
use heartwood_primitives::Hrp;
use measure_chain::{Node, Run, Script, World};
use serde_json::{Value, json};

const BLOCK_TIME: u64 = 8;
const NEW_FEE: &str = "62500000000000";

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/id")
}

/// The script, ending after the block of slot `last`.
fn script(last: u64) -> Script {
    let funded = "400000000000000000000";
    let down =
        |who: &str| json!({ "validator": who, "from": 7 * BLOCK_TIME, "to": 8 * BLOCK_TIME });
    Script::read(&json!({
        "name": "entry-above-one",
        "seats": 4,
        "block_time": BLOCK_TIME,
        "rounds_by_slot": true,
        "accounts": { "v0": funded, "v1": funded, "v2": funded, "v3": funded,
            "a": "10000000000000000000000", "pool": "1000000000000000000000000" },
        "events": [{ "at": 10 * BLOCK_TIME, "kind": "transfer", "from": "a",
            "outputs": [["pool", "1000000000000000000"]], "memo": "" }],
        "down": [down("v0"), down("v1"), down("v2"), down("v3")],
        "later": [{ "height": 9, "dynamicFees.minFee": NEW_FEE, "block.maxTransactionBytes": 100 }],
        "end": last * BLOCK_TIME,
    }))
}

/// The chain through the block of slot `last`, indexed through the node's observer.
fn indexed(tag: &str, last: u64) -> (Node, u32) {
    indexed_script(tag, script(last))
}

fn indexed_script(tag: &str, script: Script) -> (Node, u32) {
    let mut world = World::new(script, &vectors());
    let mut node = Node::new(&world, tag);
    let mut run = Run::new(&world);
    node.observer.restarted(&run.state);
    while let Some(made) = run.step(&mut world) {
        node.saved(&run.state, &made.bytes, &made.processed);
    }
    let tip = run.state.height();
    (node, tip)
}

fn min_fee(node: &Node) -> String {
    let fees = node.ask("/network/fees", json!({}));
    fees["fees"]["min_fee"]
        .as_str()
        .expect("a minimum fee")
        .to_owned()
}

#[test]
fn the_fee_floor_is_that_of_the_round_of_the_indexed_tip() {
    // The tip at height 8 (slot 8) is in round 3, before the entry takes effect.
    let (before, tip) = indexed("rdr-fees-8", 8);
    assert_eq!(tip, 8);
    let first = min_fee(&before);
    assert_ne!(first, NEW_FEE);
    // The tip at height 10 is still in round 3: by height the block after it would be under the
    // entry, by slot it is not.
    let (middle, tip) = indexed("rdr-fees-10", 10);
    assert_eq!(tip, 10);
    assert_eq!(min_fee(&middle), first);
    // Round 4 opens at height 12 and takes the entry.
    let (after, tip) = indexed("rdr-fees-12", 12);
    assert_eq!(tip, 12);
    assert_eq!(min_fee(&after), NEW_FEE);
}

#[test]
fn the_entries_applied_and_the_values_at_the_tip_follow_the_round_of_the_tip() {
    let (node, _) = indexed("rdr-config-10", 10);
    let configuration = node.ask("/network/configuration", json!({}));
    assert_eq!(
        configuration["milestones"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(configuration["next_milestone"]["height"], 9);
    let (node, _) = indexed("rdr-config-12", 12);
    let configuration = node.ask("/network/configuration", json!({}));
    assert_eq!(
        configuration["milestones"].as_array().map(Vec::len),
        Some(2)
    );
    assert_eq!(configuration["milestone"]["dynamicFees.minFee"], NEW_FEE);
}

#[test]
fn a_stored_block_is_read_under_the_entry_of_its_round() {
    let (node, _) = indexed("rdr-block-12", 12);
    // The block at height 10 holds a transfer longer than the new cap, in round 3.
    let block = node.ask("/block", json!({ "block_identifier": { "index": 10 } }));
    let transactions = block["block"]["transactions"]
        .as_array()
        .expect("transactions");
    assert!(
        transactions
            .iter()
            .any(|each| each["metadata"]["type_name"] == "TRANSFER"),
        "{block}"
    );
    let _: Value = node.ask("/block", json!({ "block_identifier": { "index": 12 } }));
}

/// The chain by height of four seats without a missed slot, through the block of slot `last`,
/// with an entry at height 9 that doubles the minimum fee (with four seats it takes effect at
/// height 9).
fn by_height(last: u64) -> Script {
    let funded = "400000000000000000000";
    Script::read(&json!({
        "name": "entry-above-one-by-height",
        "seats": 4,
        "block_time": BLOCK_TIME,
        "accounts": { "v0": funded, "v1": funded, "v2": funded, "v3": funded },
        "events": [],
        "down": [],
        "later": [{ "height": 9, "dynamicFees.minFee": NEW_FEE }],
        "end": last * BLOCK_TIME,
    }))
}

#[test]
fn on_a_chain_by_height_the_fee_floor_is_that_of_the_next_height() {
    // The tip at height 7: the block after it is at height 8, under the first entry.
    let (before, tip) = indexed_script("rdr-height-7", by_height(6));
    assert_eq!(tip, 7);
    let first = min_fee(&before);
    assert_ne!(first, NEW_FEE);
    // The tip at height 8: the block after it is at height 9, which the entry reaches, though the
    // tip itself was judged under the first.
    let (after, tip) = indexed_script("rdr-height-8", by_height(7));
    assert_eq!(tip, 8);
    assert_eq!(min_fee(&after), NEW_FEE);
}

/// The chain through the block of slot 12 with a vote of the holder `a` for the validator `v0` in
/// slot 2, and an entry at height 7 that lowers the supply threshold above which a vote carries
/// no weight from 5 % to 0.5 % (`a` holds 1 % of the 100 million ROOT supply). With four seats the
/// entry takes effect, by height, at height 9; by slot at height 8, the block that opens round 3
/// after the missed slot 7. Returns the weights `v0` is shown with in each round, by round.
fn weights_of_v0(tag: &str) -> std::collections::BTreeMap<u64, String> {
    let funded = "400000000000000000000";
    let down =
        |who: &str| json!({ "validator": who, "from": 7 * BLOCK_TIME, "to": 8 * BLOCK_TIME });
    let script = Script::read(&json!({
        "name": "entry-above-one-votes",
        "seats": 4,
        "block_time": BLOCK_TIME,
        "rounds_by_slot": true,
        "accounts": { "v0": funded, "v1": funded, "v2": funded, "v3": funded,
            "a": "1000000000000000000000000" },
        "events": [{ "at": 2 * BLOCK_TIME, "kind": "vote", "who": "a",
            "entries": [["v0", 10000]], "memo": "" }],
        "down": [down("v0"), down("v1"), down("v2"), down("v3")],
        "later": [{ "height": 7, "voteWeight.supplyThresholdBasisPoints": 50 }],
        "end": 12 * BLOCK_TIME,
    }));
    let mut world = World::new(script, &vectors());
    let mut node = Node::new(&world, tag);
    let mut run = Run::new(&world);
    node.observer.restarted(&run.state);
    while let Some(made) = run.step(&mut world) {
        node.saved(&run.state, &made.bytes, &made.processed);
    }
    assert_eq!(run.state.height(), 12);
    let v0 = run.state.round().seated()[0];
    let rounds = node.ask(
        "/validator/rounds",
        json!({ "validator_identifier": { "address": v0.to_text(Hrp::Tice) }, "limit": 100 }),
    );
    rounds["rounds"]
        .as_array()
        .expect("rounds")
        .iter()
        .map(|row| {
            (
                row["round"].as_u64().expect("a round"),
                row["vote_weight"].as_str().expect("a weight").to_owned(),
            )
        })
        .collect()
}

#[test]
fn a_round_is_ranked_under_the_entry_in_force_at_its_opener() {
    let weights = weights_of_v0("rdr-ranking");
    let weight = |round: u64| weights.get(&round).map(String::as_str);
    // Round 2 opened at height 5, before the entry; the vote carries its weight.
    assert_ne!(weight(2), Some("0"), "{weights:?}");
    // Round 3 opened at height 8, which the entry at height 7 has reached by slot (by height it
    // takes effect at height 9): `a` is over the lowered threshold and carries none.
    assert_eq!(weight(3), Some("0"), "{weights:?}");
    assert_eq!(weight(4), Some("0"), "{weights:?}");
}
