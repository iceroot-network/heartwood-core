//! A reorganisation of measured intervals: the measurements are computed from the rows at the
//! moment they are asked for, so a block taken back takes every figure that depended on it, and
//! the figures after the replacing blocks are those of the new chain.
//!
//! A scripted chain (the corpus's `daily-basic`) is replayed into an index. The state and the index
//! are taken back to a block inside a measured interval: every route answers as it did when that
//! block was the tip. Another continuation is then built and applied; the routes must answer
//! exactly as an index that was given the replacing chain from the start. One continuation holds a
//! payment from the payout address the first chain did not have; the other a vote of a voter who
//! had none and, a round later, a declaration with other terms. A last test closes the index and
//! opens it again in the middle of the chain. Every block is built by the rules and signed by its
//! producer; nothing here changes a byte.

mod measure_chain;

use std::path::{Path, PathBuf};

use heartwood_blockchain::CommitObserver;
use heartwood_primitives::Address;
use measure_chain::{Event, HRP, Kind, Node, Run, Script, World};
use serde_json::{Value, json};

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/id")
}

fn script() -> Script {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/measure/daily-basic.jsonl"),
    )
    .expect("the corpus file");
    let line = text.lines().nth(1).expect("the script line");
    let value: Value = serde_json::from_str(line).expect("JSON");
    Script::read(&value["script"])
}

/// Everything the measurement routes answer for the first validator, as one value.
fn answers(node: &Node, world: &World) -> Value {
    let name = world.name_of("v0");
    let validator = json!({ "name": name });
    let mut out = serde_json::Map::new();
    for path in ["terms", "declarations", "funding", "reliability"] {
        out.insert(
            path.into(),
            node.ask(
                &format!("/validator/{path}"),
                json!({ "validator_identifier": validator }),
            ),
        );
    }
    out.insert(
        "sharing".into(),
        node.ask(
            "/validator/sharing",
            json!({ "validator_identifier": validator, "limit": 100 }),
        ),
    );
    for voter in ["a", "b", "c", "d"] {
        let address = Address::from_bytes(*world.actors[voter].address.as_bytes()).to_text(HRP);
        out.insert(
            format!("sharing of {voter}"),
            node.ask(
                "/validator/sharing",
                json!({ "validator_identifier": validator, "voter": address, "limit": 100 }),
            ),
        );
    }
    out.insert(
        "snapshot".into(),
        node.ask("/validator/snapshot", json!({})),
    );
    Value::Object(out)
}

/// What the routes say about the intervals of the first validator, per interval, in `field`.
fn field(answer: &Value, field: &str) -> Vec<Value> {
    answer["sharing"]["intervals"]
        .as_array()
        .expect("intervals")
        .iter()
        .map(|interval| interval[field].clone())
        .collect()
}

const MID: u32 = 150;

/// What a reorganisation showed: the answers when the middle block was the tip, at the old tip,
/// after the replacing blocks, and those of an index given the replacing chain from the start.
struct Reorganised {
    at_mid: Value,
    at_tip: Value,
    after: Value,
    fresh: Value,
}

/// Replay the chain, take it back to `MID`, build one block for each entry of `replacing` (with the
/// event in it, when there is one) and compare with an index fed the replacing chain from the start.
fn reorganise(tag: &str, replacing: &[Option<Event>]) -> Reorganised {
    let mut world = World::new(script(), &vectors());
    let mut node = Node::new(&world, &format!("{tag}-a"));
    let mut run = Run::new(&world);
    node.observer.restarted(&run.state);
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    let mut at_mid = Value::Null;
    while let Some(made) = run.step(&mut world) {
        node.saved(&run.state, &made.bytes, &made.processed);
        blocks.push(made.bytes);
        if run.state.height() == MID {
            at_mid = answers(&node, &world);
        }
    }
    assert!(!at_mid.is_null());
    let at_tip = answers(&node, &world);
    assert_ne!(at_mid, at_tip);
    // a measured interval ends inside the blocks that are taken back
    assert!(
        field(&at_mid, "state").contains(&json!("settling"))
            || field(&at_mid, "state").contains(&json!("closed"))
    );

    // taken back to the middle: every route answers as it did when that block was the tip
    while run.state.height() > MID {
        run.state.revert_last_block().expect("a revert");
        node.observer.reverted(&run.state);
    }
    assert_eq!(node.health.failure(), None);
    assert_eq!(answers(&node, &world), at_mid);

    // another continuation
    let mut made: Vec<Vec<u8>> = Vec::new();
    for event in replacing {
        let slot = u64::from(run.state.tip().timestamp) / 3_600 + 1;
        let txs = match event {
            Some(event) => {
                vec![world.transaction(&run.state, event, &mut std::collections::BTreeMap::new())]
            }
            None => Vec::new(),
        };
        let bytes = world.forge(&run.state, &txs, slot);
        let processed = world.process(&mut run.state, bytes.clone());
        node.saved(&run.state, &bytes, &processed);
        made.push(bytes);
    }
    let after = answers(&node, &world);

    // an index given the replacing chain from the start answers the same
    let mut fresh = Node::new(&world, &format!("{tag}-b"));
    let mut state = world.genesis_state();
    fresh.observer.restarted(&state);
    let prefix = usize::try_from(MID).expect("a height") - 1;
    for bytes in blocks.iter().take(prefix).chain(made.iter()) {
        let processed = world.process(&mut state, bytes.clone());
        fresh.saved(&state, bytes, &processed);
    }
    assert_eq!(state.height(), run.state.height());
    Reorganised {
        at_mid,
        at_tip,
        after,
        fresh: answers(&fresh, &world),
    }
}

fn event(kind: Kind) -> Option<Event> {
    Some(Event {
        at: 0,
        memo: String::new(),
        kind,
    })
}

#[test]
fn a_reorganisation_of_a_measured_interval_measures_the_new_chain() {
    // a payment from the payout address, then three blocks with none
    let payment = event(Kind::Transfer {
        from: "p0".into(),
        outputs: vec![("a".into(), 12_345)],
    });
    let shown = reorganise("payment", &[payment, None, None, None]);
    assert_ne!(shown.after["sharing"], shown.at_mid["sharing"]);
    // the payment is in the receipt window of the intervals it falls in
    assert_ne!(
        field(&shown.after, "paid_total"),
        field(&shown.at_mid, "paid_total")
    );
    assert_ne!(shown.after, shown.at_tip);
    assert_eq!(shown.fresh, shown.after);
}

#[test]
fn a_replacing_chain_with_a_vote_and_a_declaration_leaves_nothing_of_the_old_weights_and_terms() {
    // d, who held nothing against the first validator, votes for it; two blocks and a round
    // later the validator declares other terms; then two more blocks
    let vote = event(Kind::Vote {
        who: "d".into(),
        entries: vec![("v0".into(), 10_000)],
    });
    let declare = event(Kind::Declare {
        validator: "v0".into(),
        bp: 1_500,
        days: 1,
        payout: "p1".into(),
    });
    let shown = reorganise("vote", &[vote, None, None, None, declare, None, None, None]);
    assert_eq!(shown.fresh, shown.after);
    assert_ne!(shown.after, shown.at_mid);
    assert_ne!(shown.after, shown.at_tip);
    // the vote is measured: the weight toward the validator moved
    assert_ne!(
        shown.after["funding"]["funding"]["vote_weight"],
        shown.at_mid["funding"]["funding"]["vote_weight"]
    );
    // the declaration is in the timeline of the replacing chain and not the old chain's
    let count = |answers: &Value| answers["terms"]["terms"].as_array().expect("terms").len();
    assert_eq!(count(&shown.after), count(&shown.at_mid) + 1);
    assert_ne!(count(&shown.after), count(&shown.at_tip));
}

#[test]
fn an_index_closed_and_opened_again_in_the_middle_of_a_chain_answers_as_one_that_never_stopped() {
    let mut world = World::new(script(), &vectors());
    let mut straight = Node::new(&world, "restart-a");
    let mut restarted = Node::new(&world, "restart-b");
    let mut run = Run::new(&world);
    straight.observer.restarted(&run.state);
    restarted.observer.restarted(&run.state);
    // 100 is inside a round, 120 is the block that ends one (3 seats): the next round's ranking
    // is saved with it
    let stops = [100_u32, 120];
    let mut seen = 0;
    while let Some(made) = run.step(&mut world) {
        straight.saved(&run.state, &made.bytes, &made.processed);
        restarted.saved(&run.state, &made.bytes, &made.processed);
        if stops.contains(&run.state.height()) {
            let before = answers(&restarted, &world);
            restarted.reopen(&world, &run.state);
            assert_eq!(answers(&restarted, &world), before);
            assert_eq!(before, answers(&straight, &world));
            seen += 1;
        }
    }
    assert_eq!(seen, stops.len());
    assert_eq!(answers(&restarted, &world), answers(&straight, &world));
}
