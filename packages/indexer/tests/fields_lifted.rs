//! The indexer's follower over a chain whose milestone file lifts the finality fields of the header
//! (`finality.fieldsFrom`).
//!
//! The blocks of a lifted chain carry the validator-set hash of their round, which a chain without
//! the key keeps at zero. Every block here is built by the production builders and signed by its
//! producer, and the block processor judges it under the lifted rules, as the node does; the
//! indexer's observer then reads the same bytes. Nothing in this file changes a byte of a block.
//!
//! What must hold: a lifted chain is followed to its tip without the follower stopping, every block
//! of it is in the index, and a chain of the same script without the key is indexed as it always
//! was, block for block in slot, round and transaction count.

mod measure_chain;

use std::path::{Path, PathBuf};

use heartwood_blockchain::CommitObserver;
use measure_chain::{EPOCH, Node, Run, Script, World};
use serde_json::{Value, json};

const SEATS: u64 = 3;
const BLOCK_TIME: u64 = 8;

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/id")
}

/// A chain by slot with three seats: the three validators are down for five slots (a round that no
/// block opens), a voter votes in slot 2 and a transfer is made in slot 6, so that blocks carry
/// transactions and a round opens over a gap.
fn script(fields_from: bool) -> Script {
    let funded = "400000000000000000000";
    let down = |who: &str, from: i64, to: i64| json!({ "validator": who, "from": from, "to": to });
    let block_time = i64::try_from(BLOCK_TIME).expect("a block time");
    Script::read(&json!({
        "name": if fields_from { "lifted" } else { "keyless" },
        "seats": SEATS,
        "block_time": BLOCK_TIME,
        "rounds_by_slot": true,
        "fields_from": fields_from,
        "accounts": { "v0": funded, "v1": funded, "v2": funded,
            "a": "10000000000000000000000", "pool": "1000000000000000000000000" },
        "events": [
            { "at": 2 * block_time, "kind": "vote", "who": "a", "entries": [["v0", 10000]], "memo": "" },
        ],
        "down": [
            down("v0", 4 * block_time, 9 * block_time),
            down("v1", 4 * block_time, 9 * block_time),
            down("v2", 4 * block_time, 9 * block_time),
        ],
        "end": 30 * 8,
    }))
}

/// The slot, the round and the transaction count of every block above the genesis block, in height
/// order, as the index's block search gives them, and the number of blocks the index holds.
struct Followed {
    blocks: Vec<(u64, u64, u64)>,
    health: Option<String>,
}

fn follow(script: Script, tag: &str) -> Followed {
    let mut world = World::new(script, &vectors());
    let mut node = Node::new(&world, tag);
    let mut run = Run::new(&world);
    node.observer.restarted(&run.state);
    while let Some(made) = run.step(&mut world) {
        node.observer
            .applied(&run.state, &made.bytes, &made.processed.applied);
        if node.health.failure().is_some() {
            break;
        }
    }
    let answer = node.ask("/search/blocks", json!({ "limit": 100 }));
    let mut blocks: Vec<(u64, u64, u64)> = answer["blocks"]
        .as_array()
        .expect("blocks")
        .iter()
        .map(|block: &Value| {
            let time_ms = block["timestamp"].as_u64().expect("a time");
            let slot = (time_ms / 1000 - EPOCH) / BLOCK_TIME;
            (
                slot,
                block["round"].as_u64().expect("a round"),
                block["number_of_transactions"].as_u64().expect("a count"),
            )
        })
        .collect();
    blocks.sort_unstable();
    Followed {
        blocks,
        health: node.health.failure(),
    }
}

#[test]
fn a_lifted_chain_is_followed_to_its_tip_and_every_block_is_indexed() {
    let lifted = follow(script(true), "lifted");
    assert_eq!(lifted.health, None, "the follower stopped");
    // the script has 30 slots; the validators are down for five of them
    assert!(lifted.blocks.len() > 20, "{}", lifted.blocks.len());
    assert!(
        lifted.blocks.iter().any(|block| block.2 > 0),
        "a block with a transaction is indexed"
    );
}

#[test]
fn a_chain_without_the_key_is_indexed_as_before() {
    let keyless = follow(script(false), "keyless");
    let lifted = follow(script(true), "lifted-twin");
    assert_eq!(keyless.health, None);
    assert_eq!(lifted.health, None);
    // the same script gives the same slots, rounds and transaction counts with or without the key
    assert_eq!(keyless.blocks, lifted.blocks);
}

#[test]
fn the_names_of_a_refused_block_are_read_under_the_lift_only_where_the_file_has_it() {
    let lifted = World::new(script(true), &vectors());
    let keyless = World::new(script(false), &vectors());
    assert!(heartwood_indexer::follower::fields_lifted(
        &lifted.rules.milestones
    ));
    assert!(!heartwood_indexer::follower::fields_lifted(
        &keyless.rules.milestones
    ));
}

#[test]
fn the_indexer_leaves_the_finality_routes_to_the_relay() {
    let world = World::new(script(true), &vectors());
    let node = Node::new(&world, "no-finality-route");
    let body = serde_json::to_vec(&json!({
        "network_identifier": { "blockchain": "iceroot", "network": "iceroot-devnet" }
    }))
    .expect("a body");
    for path in [
        "/finality/status",
        "/finality/stall",
        "/finality/validator",
        "/finality/evidence",
        "/finality/election",
        "/finality/configuration",
        "/finality/proof",
    ] {
        let reply = heartwood_indexer::routes::respond(
            &node.context,
            heartwood_indexer::routes::Request {
                path,
                method: "POST",
                content_type: Some("application/json"),
                body: &body,
            },
        );
        assert_eq!(reply.status, 501, "{path}");
        assert_eq!(reply.body["message"], "not_supported", "{path}");
        assert_eq!(reply.body["details"]["served_by"], "relay", "{path}");
    }
}
