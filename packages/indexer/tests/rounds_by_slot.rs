//! The indexer over a chain whose rounds are counted by slot, through the node's observer.
//!
//! A scripted chain (3 seats, rounds of 3 slots, the genesis block in slot 0 of round 1) in which
//! the three validators are all down for five slots (a round that no block opens, and the rest of
//! the round before and the start of the round after it) and one validator is down for a later
//! stretch. Every block is built by the rules and signed by its producer; nothing here changes a
//! byte. The index is read through the routes.
//!
//! What a chain by slot must show: a block carries the round of its slot, also the block that
//! opens a round; a missed slot is assigned to the validator at the producer index of the slot in
//! the forging order of the round the slot lies in, also when no block opened that round; and
//! every seated validator is assigned exactly one slot in every complete round, so the reliability
//! figure counts one assigned slot per validator and round.

mod measure_chain;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use heartwood_primitives::{Address, Hrp};
use heartwood_state::dpos::forging_order;
use measure_chain::{EPOCH, Node, Run, Script, World};
use serde_json::{Value, json};

const SEATS: u64 = 3;
const BLOCK_TIME: u64 = 8;

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/id")
}

/// The script: the three validators are down from slot 4 to the slot before `back_at`, and a
/// voter votes for `v0` at the time of the slot `vote_at`, when there is one.
fn script(back_at: u64, vote_at: Option<u64>) -> Script {
    script_with(back_at, vote_at, false)
}

/// The same, with a fourth validator, `v3`, that registers in slot 2 and nobody votes for: it
/// ranks behind the three seats.
fn script_with(back_at: u64, vote_at: Option<u64>, standby: bool) -> Script {
    let funded = "400000000000000000000";
    let mut events = Vec::new();
    let mut accounts = json!({ "v0": funded, "v1": funded, "v2": funded,
        "a": "10000000000000000000000", "pool": "1000000000000000000000000" });
    if standby {
        accounts["v3"] = json!(funded);
        events.push(json!({ "at": 2 * BLOCK_TIME, "kind": "register", "validator": "v3" }));
    }
    if let Some(slot) = vote_at {
        events.push(json!({ "at": slot * BLOCK_TIME, "kind": "vote", "who": "a",
            "entries": [["v0", 10000]], "memo": "" }));
    }
    let down = |who: &str, from: u64, to: u64| json!({ "validator": who, "from": from, "to": to });
    Script::read(&json!({
        "name": "rounds-by-slot",
        "seats": SEATS,
        "block_time": BLOCK_TIME,
        "rounds_by_slot": true,
        // a holds 1 % of the supply, which is below the threshold above which a vote carries none
        "accounts": accounts,
        "events": events,
        "down": [
            down("v0", 4 * BLOCK_TIME, back_at * BLOCK_TIME),
            down("v1", 4 * BLOCK_TIME, back_at * BLOCK_TIME),
            down("v2", 4 * BLOCK_TIME, back_at * BLOCK_TIME),
            down("v0", 160, 200),
        ],
        "end": 8 * 40,
    }))
}

/// The slot of a timestamp in milliseconds since 1970.
fn slot_of(time_ms: u64) -> u64 {
    (time_ms / 1000 - EPOCH) / BLOCK_TIME
}

/// The round of a slot of this chain: rounds of three slots from slot 0, numbered from 1.
fn round_of_slot(slot: u64) -> u64 {
    1 + slot / SEATS
}

struct Indexed {
    node: Node,
    seated: Vec<Address>,
    /// (slot, round, producer) of every block above the genesis block.
    blocks: Vec<(u64, u64, String)>,
    /// (slot, validator) of every missed slot.
    missed: Vec<(u64, String)>,
    /// The id (hexadecimal) of the consensus key each validator registered, by address text.
    keys: BTreeMap<String, String>,
    /// The id (hexadecimal) of the key of each seat in the key table of the round the final tip
    /// is in: the table the relay's `/round/validators` answers from, by address text.
    table: BTreeMap<String, String>,
}

fn indexed(tag: &str) -> Indexed {
    indexed_with(tag, script(9, None))
}

fn indexed_with(tag: &str, script: Script) -> Indexed {
    let mut world = World::new(script, &vectors());
    let node_world = &world;
    let mut node = Node::new(node_world, tag);
    let mut run = Run::new(&world);
    node.observer.restarted(&run.state);
    use heartwood_blockchain::CommitObserver;
    while let Some(made) = run.step(&mut world) {
        node.saved(&run.state, &made.bytes, &made.processed);
    }
    let blocks = node.ask("/search/blocks", json!({ "limit": 100 }));
    let mut blocks: Vec<(u64, u64, String)> = blocks["blocks"]
        .as_array()
        .expect("blocks")
        .iter()
        .map(|block| {
            (
                slot_of(block["timestamp"].as_u64().expect("a time")),
                block["round"].as_u64().expect("a round"),
                block["producer"].as_str().expect("a producer").to_owned(),
            )
        })
        .collect();
    blocks.sort();
    let missed = node.ask("/search/missed-slots", json!({ "limit": 100 }));
    let mut missed: Vec<(u64, String)> = missed["missed_slots"]
        .as_array()
        .expect("missed slots")
        .iter()
        .map(|slot| {
            (
                slot["slot"].as_u64().expect("a slot"),
                slot["validator"]["address"]
                    .as_str()
                    .expect("an address")
                    .to_owned(),
            )
        })
        .collect();
    missed.sort();
    let seated = run.state.round().seated().to_vec();
    let keys = (world.consensus_key_ids().into_iter())
        .map(|(address, id)| {
            let hex = id.iter().map(|b| format!("{b:02x}")).collect();
            (text(&Address::from_bytes(address)), hex)
        })
        .collect();
    let table_of_tip = run.state.round_keys().expect("the key table of the tip");
    let table = (seated.iter())
        .map(|address| {
            let id = table_of_tip.key_of(address).expect("a seat has a key");
            (
                text(address),
                id.0.iter().map(|b| format!("{b:02x}")).collect(),
            )
        })
        .collect();
    Indexed {
        node,
        table,
        seated,
        blocks,
        missed,
        keys,
    }
}

fn text(address: &Address) -> String {
    address.to_text(Hrp::Tice)
}

#[test]
fn a_block_carries_the_round_of_its_slot_also_when_it_opens_the_round() {
    let chain = indexed("rounds");
    // the genesis block (slot 0) is not listed as a produced block of this script's validators
    assert!(chain.blocks.len() > 20, "{}", chain.blocks.len());
    for (slot, round, _) in &chain.blocks {
        assert_eq!(*round, round_of_slot(*slot), "the block of slot {slot}");
    }
    // the block of slot 9 opens round 4 after two rounds with no block
    assert!(chain.blocks.iter().any(|b| b.0 == 9 && b.1 == 4));
}

#[test]
fn a_missed_slot_belongs_to_the_validator_the_rounds_own_order_gives_it() {
    let chain = indexed("missed");
    assert!(chain.missed.len() >= 5, "{:?}", chain.missed);
    for (slot, validator) in &chain.missed {
        // an empty round has the shuffle of the seated validators for its number, like any other
        let order = forging_order(
            u32::try_from(round_of_slot(*slot)).expect("a round"),
            &chain.seated,
        )
        .expect("an order");
        let index = usize::try_from(slot % SEATS).expect("an index");
        assert_eq!(*validator, text(&order[index]), "the slot {slot}");
    }
}

#[test]
fn every_seated_validator_is_assigned_one_slot_in_every_complete_round() {
    let chain = indexed("assigned");
    let last = chain.blocks.iter().map(|b| b.0).max().expect("a block");
    // rounds 2 to the one before the round of the last block are complete; round 1 has the genesis
    // block's slot, which no validator is assigned
    for round in 2..round_of_slot(last) {
        let mut assigned: BTreeMap<String, u32> = BTreeMap::new();
        let forged = chain.blocks.iter().filter(|b| b.1 == round).map(|b| &b.2);
        let missed = chain
            .missed
            .iter()
            .filter(|m| round_of_slot(m.0) == round)
            .map(|m| &m.1);
        for who in forged.chain(missed) {
            *assigned.entry(who.clone()).or_default() += 1;
        }
        let expected: Vec<(String, u32)> = chain
            .seated
            .iter()
            .map(|validator| (text(validator), 1))
            .collect::<BTreeMap<_, _>>()
            .into_iter()
            .collect();
        assert_eq!(
            assigned.into_iter().collect::<Vec<_>>(),
            expected,
            "round {round}"
        );
    }
}

#[test]
fn the_reliability_counts_are_the_slots_assigned_by_slot() {
    let chain = indexed("figure");
    for validator in &chain.seated {
        let address = text(validator);
        let figure: Value = chain.node.ask(
            "/validator/reliability",
            json!({ "validator_identifier": { "address": address }, "windows": [30] }),
        );
        let window = &figure["windows"][0];
        let produced = chain.blocks.iter().filter(|b| b.2 == address).count();
        let missed = chain.missed.iter().filter(|m| m.1 == address).count();
        assert_eq!(window["produced"], produced, "{address}");
        assert_eq!(window["missed"], missed, "{address}");
        // the script is far short of seven days: there is no figure, and the counts stand
        assert_eq!(window["reason"], "insufficient_history");
    }
}

/// The weight `v0` is shown with in each round the index holds, by round.
fn weights_of_v0(chain: &Indexed) -> BTreeMap<u64, String> {
    let rounds = chain.node.ask(
        "/validator/rounds",
        json!({ "validator_identifier": { "address": text(&chain.seated[0]) }, "limit": 100 }),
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
fn a_round_takes_its_ranking_on_the_state_before_the_block_that_opened_it() {
    // The vote of `a` is in the block of slot 9, which opens round 4; round 5 opens at slot 12.
    let chain = indexed_with("ranking", script(9, Some(9)));
    let weights = weights_of_v0(&chain);
    assert_eq!(
        weights.get(&4).map(String::as_str),
        Some("0"),
        "{weights:?}"
    );
    assert_ne!(
        weights.get(&5).map(String::as_str),
        Some("0"),
        "{weights:?}"
    );
    assert!(weights.contains_key(&5));
}

#[test]
fn a_stop_of_many_rounds_leaves_no_snapshot_for_the_rounds_no_block_opened() {
    // All three are down for slots 4 to 20 (five rounds with no block); the block of slot 21 opens
    // round 8 and the index goes on following.
    let chain = indexed_with("outage", script(21, None));
    let weights = weights_of_v0(&chain);
    let rounds: Vec<u64> = weights.keys().copied().collect();
    assert!(rounds.starts_with(&[1, 2]), "{rounds:?}");
    assert!(rounds.contains(&8) && rounds.contains(&9), "{rounds:?}");
    for empty in 3..8 {
        assert!(!rounds.contains(&empty), "round {empty} had no block");
    }
}

/// The index of the snapshot block each round row of `v0` names, by round.
fn snapshot_blocks_of_v0(chain: &Indexed) -> BTreeMap<u64, u64> {
    let rounds = chain.node.ask(
        "/validator/rounds",
        json!({ "validator_identifier": { "address": text(&chain.seated[0]) }, "limit": 100 }),
    );
    rounds["rounds"]
        .as_array()
        .expect("rounds")
        .iter()
        .map(|row| {
            (
                row["round"].as_u64().expect("a round"),
                row["snapshot_block_identifier"]["index"]
                    .as_u64()
                    .expect("a block index"),
            )
        })
        .collect()
}

#[test]
fn the_snapshot_of_a_round_names_the_parent_of_the_block_that_opened_it() {
    // The listed blocks have consecutive heights; the genesis block (height 1) is the one in slot 0
    // when it is listed. The first block of a round opens it. The rows are stored with the opener, and the route names its parent: the
    // last block of the round before, which is what the table means on a chain by height too.
    let chain = indexed_with("snapshot-parent", script(21, None));
    let named = snapshot_blocks_of_v0(&chain);
    assert!(named.len() > 3, "{named:?}");
    for (round, index) in &named {
        let opener = chain
            .blocks
            .iter()
            .position(|(_, of, _)| of == round)
            .unwrap_or_else(|| panic!("no block opened round {round}"));
        let first_height = if chain.blocks[0].0 == 0 { 1 } else { 2 };
        let opener_height = u64::try_from(opener).expect("a position") + first_height;
        // The first round is opened by the genesis block, which has no parent: it names itself.
        assert_eq!(
            *index,
            opener_height.saturating_sub(1).max(1),
            "round {round}"
        );
    }
}

/// The rounds `address` is listed in, newest first, as the route answers them.
fn rounds_of(chain: &Indexed, address: &str) -> Vec<Value> {
    let answer = chain.node.ask(
        "/validator/rounds",
        json!({ "validator_identifier": { "address": address }, "limit": 100 }),
    );
    answer["rounds"].as_array().expect("rounds").clone()
}

#[test]
fn the_rounds_of_a_seat_carry_the_key_it_registered_and_the_ranking_rank() {
    let chain = indexed_with("round-keys", script(21, None));
    for validator in &chain.seated {
        let address = text(validator);
        let rows = rounds_of(&chain, &address);
        assert!(rows.len() > 3, "{address}: {}", rows.len());
        // the newest row is the key the relay's round answer gives the seat at the final tip
        assert_eq!(rows[0]["consensus_key_id"], chain.table[&address].as_str());
        for row in &rows {
            assert_eq!(
                row["consensus_key_id"],
                chain.keys[&address].as_str(),
                "{row}"
            );
            assert_eq!(row["ranking_rank"], row["rank"], "{row}");
        }
    }
}

#[test]
fn a_validator_without_a_seat_has_a_ranking_rank_and_no_key_id() {
    let chain = indexed_with("standby", script_with(9, None, true));
    let seated: Vec<String> = chain.seated.iter().map(text).collect();
    let standby = (chain.keys.keys())
        .find(|address| !seated.contains(address))
        .expect("a validator without a seat")
        .clone();
    let rows = rounds_of(&chain, &standby);
    assert!(!rows.is_empty());
    for row in &rows {
        assert_eq!(row["seated"], false, "{row}");
        assert_eq!(row["ranking_rank"], 4, "{row}");
        assert!(row.get("consensus_key_id").is_none(), "{row}");
    }
}

#[test]
fn a_seat_change_carries_the_key_of_the_new_round_and_none_for_the_seat_lost() {
    // v3 registers in slot 2 and a vote in slot 7 puts it among the seats at a later round
    // start, where it displaces another validator: the table of the round that starts is the
    // one that counts, not the table of the round before it.
    let funded = "400000000000000000000";
    let chain = indexed_with(
        "seat-change",
        Script::read(&json!({
            "name": "seat-change", "seats": SEATS, "block_time": BLOCK_TIME,
            "rounds_by_slot": true,
            "accounts": { "v0": funded, "v1": funded, "v2": funded, "v3": funded,
                "a": "10000000000000000000000", "pool": "1000000000000000000000000" },
            "events": [
                { "at": 2 * BLOCK_TIME, "kind": "register", "validator": "v3" },
                { "at": 7 * BLOCK_TIME, "kind": "vote", "who": "a",
                  "entries": [["v3", 10000]], "memo": "" } ],
            "down": [], "end": 8 * 40 })),
    );
    let (mut seated_rows, mut standby_rows, mut changed) = (0, 0, 0);
    for (address, key) in &chain.keys {
        let rows = rounds_of(&chain, address);
        let (mut seated, mut standby) = (0, 0);
        for row in &rows {
            assert_eq!(row["ranking_rank"], row["rank"], "{row}");
            if row["seated"] == true {
                assert_eq!(row["consensus_key_id"], key.as_str(), "{address}: {row}");
                seated += 1;
            } else {
                assert!(row.get("consensus_key_id").is_none(), "{address}: {row}");
                standby += 1;
            }
        }
        (seated_rows, standby_rows) = (seated_rows + seated, standby_rows + standby);
        changed += usize::from(seated > 0 && standby > 0);
    }
    assert!(
        seated_rows > 0 && standby_rows > 0,
        "{seated_rows} {standby_rows}"
    );
    // at least one validator was seated in some rounds and not in others: the set did change
    assert!(changed > 0, "no seat changed");
}

/// The field names of the entry of the `nth` JSON example of section 2.9 of `indexer.md`.
fn example_fields(nth: usize) -> Vec<String> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/spec/indexer.md");
    let text = std::fs::read_to_string(path).expect("docs/spec/indexer.md");
    let section = text.split("### 2.9 ").nth(1).expect("section 2.9");
    let section = section.split("\n### 2.10").next().expect("its end");
    let block = section.split("```json\n").nth(nth + 1).expect("an example");
    let json: Value = serde_json::from_str(block.split("\n```").next().expect("closed")).unwrap();
    let mut names: Vec<String> = (json["rounds"][0].as_object().expect("an entry"))
        .keys()
        .cloned()
        .collect();
    names.sort();
    names
}

fn fields_of(row: &Value) -> Vec<String> {
    let mut names: Vec<String> = row.as_object().expect("an entry").keys().cloned().collect();
    names.sort();
    names
}

#[test]
fn an_entry_of_a_chain_by_slot_has_the_fields_of_the_specification_s_example() {
    let chain = indexed_with("example", script(21, None));
    let rows = rounds_of(&chain, &text(&chain.seated[0]));
    assert_eq!(fields_of(&rows[0]), example_fields(1));
    // the example's key id is written as the route writes it
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/spec/indexer.md");
    let spec = std::fs::read_to_string(path).unwrap();
    let key = spec.split("\"consensus_key_id\": \"").nth(1).unwrap();
    assert_eq!(
        key.split('"').next().unwrap().len(),
        rows[0]["consensus_key_id"].as_str().unwrap().len()
    );
}

/// A by-slot chain of one-hour slots: a round of three slots opens at every day's start, so the
/// snapshot of the round that opens day 3 (round 25, slot 72) is taken after the last block of
/// day 2 (slot 71). `a` votes for `v0` early; `b`, with three times `a`'s balance, votes for it
/// in that last block of day 2. `v0` shares all of its daily rewards.
fn boundary_script() -> Script {
    let funded = "400000000000000000000";
    Script::read(&json!({
        "name": "snapshot-at-day-boundary",
        "seats": 3,
        "block_time": 3600,
        "rounds_by_slot": true,
        "accounts": { "v0": funded, "v1": funded, "v2": funded, "p0": funded,
            "a": "1000000000000000000000000", "b": "3000000000000000000000000",
            "c": "6000000000000000000000000" },
        "events": [
            { "at": 3600, "kind": "vote", "who": "a", "entries": [["v0", 10000]], "memo": "" },
            { "at": 10800, "kind": "declare", "validator": "v0", "bp": 10000, "days": 1,
              "payout": "p0", "memo": "" },
            { "at": 255_600, "kind": "vote", "who": "b", "entries": [["v0", 10000]], "memo": "" },
        ],
        "down": [],
        "end": 270_000,
    }))
}

#[test]
fn reward_sharing_puts_a_round_snapshot_in_the_interval_of_its_parent_block() {
    let mut world = World::new(boundary_script(), &vectors());
    let mut node = Node::new(&world, "snapshot-boundary");
    let mut run = Run::new(&world);
    node.observer.restarted(&run.state);
    use heartwood_blockchain::CommitObserver;
    while let Some(made) = run.step(&mut world) {
        node.saved(&run.state, &made.bytes, &made.processed);
    }
    let v0 = world.name_of("v0");
    let b = text(&Address::from_bytes(*world.account("b").address.as_bytes()));
    // The round history names the parent of the block that opened round 25: the last of day 2.
    let rounds = node.ask(
        "/validator/rounds",
        json!({ "validator_identifier": { "name": v0 }, "limit": 100 }),
    );
    let round_25 = (rounds["rounds"].as_array().expect("rounds").iter())
        .find(|row| row["round"] == 25)
        .expect("round 25")
        .clone();
    assert_eq!(round_25["snapshot_time_seconds"], 255_600, "{round_25}");
    // The measurement counts that snapshot in day 2 too, so `b` has a share of day 2: one
    // snapshot of eight, in which it carries three quarters of the weight.
    let sharing = node.ask(
        "/validator/sharing",
        json!({ "validator_identifier": { "name": v0 }, "voter": b, "limit": 100 }),
    );
    let day_2 = (sharing["intervals"].as_array().expect("intervals").iter())
        .find(|interval| interval["start_seconds"] == 172_800)
        .expect("the interval of day 2")
        .clone();
    assert_eq!(day_2["snapshots"], 8, "{day_2}");
    let owed: u128 = day_2["owed"]
        .as_str()
        .expect("owed")
        .parse()
        .expect("a number");
    let expected: u128 = day_2["voter"]["expected"]
        .as_str()
        .expect("expected")
        .parse()
        .expect("a number");
    assert!(owed > 0, "{day_2}");
    // About three quarters: both votes paid a fee, so the weights are not exactly one to three.
    let share = owed * 3 / 32;
    assert!(
        expected > share - share / 1000 && expected < share + share / 1000,
        "{day_2}"
    );
}
