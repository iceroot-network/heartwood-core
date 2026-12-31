//! The measurement routes keep what is over: the answer at a new block reads and measures only what
//! came after the answer before it, however many closed intervals lie behind it. The work is
//! counted ([`heartwood_indexer::measure::work`]: rows read, runs of snapshots, stretches of
//! weight and payments gone through), not timed.
//!
//! Two chains of the same daily pattern, one of five days and one of fourteen, are replayed into
//! an index. The routes answer at the block before the last; the last block ends an interval, and
//! the work of the answers at it must not grow by as much as one unit per closed interval.

mod measure_chain;

use std::path::{Path, PathBuf};

use heartwood_blockchain::CommitObserver;
use heartwood_indexer::measure;
use measure_chain::{Node, Run, Script, World};
use serde_json::{Value, json};

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/id")
}

const DAY: i64 = 86_400;

/// The corpus's `daily-basic` with a payment of the payout address to each voter every day, for
/// `days` days.
fn script(days: i64) -> Script {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/measure/daily-basic.jsonl"),
    )
    .expect("the corpus file");
    let line = text.lines().nth(1).expect("the script line");
    let mut value: Value = serde_json::from_str(line).expect("JSON");
    let script = &mut value["script"];
    let mut events: Vec<Value> = script["events"]
        .as_array()
        .expect("events")
        .iter()
        .filter(|event| event["kind"] != "transfer")
        .cloned()
        .collect();
    for day in 3..days {
        let pay = |to: &str| json!([to, "100000000000000000"]);
        events.push(json!({
            "at": day * DAY + 7_200, "from": "p0", "kind": "transfer", "memo": "",
            "outputs": [pay("a"), pay("b"), pay("c")],
        }));
    }
    script["events"] = Value::Array(events);
    script["end"] = json!(days * DAY);
    script["name"] = json!(format!("work-{days}"));
    Script::read(script)
}

/// The answers whose work is counted.
fn ask(node: &Node, world: &World) -> Vec<Value> {
    let validator = json!({ "name": world.name_of("v0") });
    vec![
        node.ask(
            "/validator/sharing",
            json!({ "validator_identifier": validator, "limit": 100 }),
        ),
        node.ask("/validator/snapshot", json!({})),
    ]
}

/// The work of the answers at the last block of a chain of `days` days, after answers at the block
/// before it, and the number of closed intervals the sharing answer shows.
fn work_at_the_last_block(days: i64) -> (u64, usize) {
    let mut world = World::new(script(days), &vectors());
    let mut node = Node::new(&world, "work");
    let mut run = Run::new(&world);
    node.observer.restarted(&run.state);
    while let Some(made) = run.step(&mut world) {
        if made.time == days * DAY {
            ask(&node, &world);
            node.saved(&run.state, &made.bytes, &made.processed);
            let before = measure::work();
            let answers = ask(&node, &world);
            let work = measure::work().saturating_sub(before);
            let intervals = answers[0]["intervals"].as_array().expect("intervals");
            let closed = intervals
                .iter()
                .filter(|item| item["state"] == "closed")
                .count();
            return (work, closed);
        }
        node.saved(&run.state, &made.bytes, &made.processed);
    }
    panic!("the chain has no block at its end");
}

#[test]
fn the_work_of_an_answer_at_a_new_block_does_not_grow_with_the_closed_intervals() {
    let (short, closed_short) = work_at_the_last_block(5);
    let (long, closed_long) = work_at_the_last_block(14);
    assert!(
        closed_long >= closed_short + 9,
        "{closed_short} {closed_long}"
    );
    assert!(short > 0);
    // the days differ by a row here and there; a measurement of every closed interval again would
    // add the work of a whole interval for each
    let more = u64::try_from(closed_long - closed_short).expect("a count");
    assert!(
        long < short + more,
        "work {short} and {long} at {closed_short} and {closed_long} closed intervals"
    );
}
