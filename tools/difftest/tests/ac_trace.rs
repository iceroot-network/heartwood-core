//! The escrow model's traces through the production hash-lock handlers: the trace readers, the
//! replay with its specification oracle, the negative case, and the replay's own power to fail.
//!
//! The traces here are legal: the hand-written trace is in the encoding of Quint's trace format,
//! the others are written by the model's own Python exporter. Every transaction is made by the
//! production builders and signed with its sender's key; nothing is altered after signing.

use std::path::Path;
use std::process::Command;

use heartwood_difftest::ac_trace::{self, Block, Trace, load, negative_case, parse_trace, replay};
use heartwood_difftest::ac_trace_900::abstract_chains;
use heartwood_difftest::ac_trace_plan::{Plan, plan_dir, run_bound900, run_fork, run_pause};
use heartwood_difftest::scratch::ScratchDir;
use heartwood_difftest::subjects::escrow_trace::{Act, Fixture, Model, spec_code};
use serde_json::{Value, json};

/// A number as Quint's trace format writes every integer.
fn big(n: u64) -> Value {
    json!({ "#bigint": n.to_string() })
}

fn block(id: u64, chain: &[u64], act: Value, fin: u64, paused: bool) -> Value {
    let chain: Vec<Value> = chain.iter().map(|n| big(*n)).collect();
    json!({ "id": big(id), "chain": chain, "height": big(chain.len() as u64), "act": act, "fin": big(fin), "paused": paused })
}

fn none() -> Value {
    json!({ "tag": "NoAction", "value": { "#tup": [] } })
}

fn claim(submitter: &str, secret_ok: bool) -> Value {
    json!({ "tag": "Claim", "value": { "lock": big(0), "submitter": submitter, "secretOk": secret_ok } })
}

fn refund(submitter: &str) -> Value {
    json!({ "tag": "Refund", "value": { "lock": big(0), "submitter": submitter } })
}

/// A trace in Quint's encoding: the states each hold the blocks added so far.
fn itf(blocks: &[Value]) -> Value {
    let mut states = vec![json!({
        "#meta": { "index": 0 }, "blocks": { "#map": [] }, "finalized": [], "nextId": big(1)
    })];
    for count in 1..=blocks.len() {
        let pairs: Vec<Value> = blocks[..count]
            .iter()
            .map(|b| json!([b["id"].clone(), b]))
            .collect();
        states.push(json!({
            "#meta": { "index": count },
            "blocks": { "#map": pairs },
            "finalized": [],
            "nextId": { "#bigint": (count + 1).to_string() },
        }));
    }
    json!({ "#meta": { "format": "ITF" }, "vars": ["blocks", "finalized", "nextId"], "states": states })
}

fn model() -> Model {
    Model::from_text("A:B:2").expect("the model's lock")
}

fn sample() -> Value {
    itf(&[
        // a claim in a paused block: includable, as in a free one
        block(1, &[1], claim("C", true), 0, true),
        block(2, &[2], none(), 0, false),
        block(3, &[2, 3], none(), 1, false),
        // the expiry (2) is final at the parent: the sender refunds
        block(4, &[2, 3, 4], refund("A"), 2, false),
        // the expiry is not final at this parent: the recipient claims above the expiry height
        block(5, &[2, 3, 5], claim("B", true), 1, false),
        // the lock was claimed on this chain: a second action finds no entry; the model never
        // adds such a block, so none is in the trace, and the alternatives of block 6 try it
        block(6, &[1, 6], none(), 0, true),
    ])
}

#[test]
fn a_trace_in_the_encoding_of_quint_is_read_block_by_block() {
    let trace = parse_trace("sample", &sample()).expect("the trace reads");
    assert_eq!(trace.blocks.len(), 6);
    assert_eq!(
        trace.blocks[3],
        Block {
            id: 4,
            parent: 3,
            height: 3,
            act: Some(Act::Refund {
                lock: 0,
                submitter: "A".to_owned()
            }),
            fin: 2,
            paused: false
        }
    );
    assert_eq!(trace.blocks[0].parent, 0);
    assert!(trace.blocks[0].paused && trace.blocks[1].act.is_none());
}

#[test]
fn the_model_constants_are_read_from_the_text_of_the_model() {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../models/escrow/escrow.qnt"),
    )
    .expect("the model's text");
    let model = Model::parse(&text).expect("the constants");
    assert_eq!(model.locks.len(), 1);
    assert_eq!(
        (
            model.locks[0].sender.as_str(),
            model.locks[0].recipient.as_str(),
            model.locks[0].expiry
        ),
        ("A", "B", 2)
    );
    assert_eq!(model.accounts, ["A", "B", "C"]);
}

#[test]
fn the_specification_oracle_states_the_rules_of_section_11() {
    let lock = &model().locks[0];
    let claim = |secret_ok| Act::Claim {
        lock: 0,
        submitter: "C".to_owned(),
        secret_ok,
    };
    let refund = |who: &str| Act::Refund {
        lock: 0,
        submitter: who.to_owned(),
    };
    assert_eq!(spec_code(lock, true, &claim(true), 1), None);
    assert_eq!(spec_code(lock, true, &claim(true), 2), Some("htlc_expired"));
    assert_eq!(
        spec_code(lock, true, &claim(false), 5),
        Some("htlc_secret_mismatch")
    );
    assert_eq!(
        spec_code(lock, false, &claim(true), 0),
        Some("escrow_entry_not_found")
    );
    assert_eq!(spec_code(lock, true, &refund("A"), 2), None);
    assert_eq!(
        spec_code(lock, true, &refund("A"), 1),
        Some("htlc_not_expired")
    );
    assert_eq!(
        spec_code(lock, true, &refund("B"), 2),
        Some("not_lock_sender")
    );
    assert_eq!(
        spec_code(lock, false, &refund("A"), 2),
        Some("escrow_entry_not_found")
    );
}

#[test]
fn a_trace_replays_through_the_production_handlers_with_no_verdict_difference() {
    let model = model();
    let fixture = Fixture::new(&model).expect("the lock is made");
    let trace = parse_trace("sample", &sample()).expect("the trace reads");
    let report = replay(&model, &trace, &fixture).expect("the replay runs");
    assert_eq!(report.differences, Vec::<String>::new());
    assert_eq!(report.traces, 1);
    // Both ends of the rules were reached: accepted claims and refunds, and every refusal of 11.
    assert!(report.accepted >= 4, "{report:?}");
    for code in [
        "htlc_expired",
        "htlc_not_expired",
        "htlc_secret_mismatch",
        "not_lock_sender",
    ] {
        assert!(report.refused.contains_key(code), "no {code} in {report:?}");
    }
    assert!(report.flipped >= 3);
}

#[test]
fn the_unauthorized_refund_is_refused_and_changes_nothing() {
    let model = model();
    let fixture = Fixture::new(&model).expect("the lock is made");
    let line = negative_case(&model, &fixture).expect("the negative case holds");
    assert!(line.contains("not_lock_sender"));
}

#[test]
fn a_wrong_expectation_is_a_difference() {
    // The handlers hold the lock at expiry 2; an oracle that reads the expiry as 3 must differ
    // wherever the finalized height is 2.
    let real = model();
    let fixture = Fixture::new(&real).expect("the lock is made");
    let mut wrong = real.clone();
    wrong.locks[0].expiry = 3;
    let trace = parse_trace("sample", &sample()).expect("the trace reads");
    let report = replay(&wrong, &trace, &fixture).expect("the replay runs");
    assert!(report.difference_count > 0, "{report:?}");
}

#[test]
fn a_block_whose_parent_is_missing_is_a_fault_of_the_trace() {
    let model = model();
    let fixture = Fixture::new(&model).expect("the lock is made");
    let trace = Trace {
        name: "orphan".to_owned(),
        blocks: vec![Block {
            id: 2,
            parent: 1,
            height: 2,
            act: None,
            fin: 0,
            paused: false,
        }],
    };
    assert!(replay(&model, &trace, &fixture).is_err());
}

#[test]
fn the_traces_of_the_models_own_exporter_replay_with_no_difference() {
    let scratch = ScratchDir::new("ac-trace").expect("a scratch directory");
    let out = scratch.path().join("traces.jsonl");
    let models = Path::new(env!("CARGO_MANIFEST_DIR")).join("../models/escrow");
    let status = Command::new("python3")
        .args(["-B", "export.py", "--traces", "40", "--seed", "7", "--out"])
        .arg(&out)
        .current_dir(&models)
        .output();
    let Ok(done) = status else {
        eprintln!("python3 is not on this machine: the exporter's traces are not replayed");
        return;
    };
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
    let traces = load(&out).expect("the exporter's traces read");
    assert_eq!(traces.len(), 41);
    // The exporter walks two locks.
    let model = Model::from_text("A:B:2,B:A:3").expect("the exporter's locks");
    let report = ac_trace::run(&model, &traces, 2).expect("the replay runs");
    assert_eq!(report.differences, Vec::<String>::new());
    assert!(report.calls > 500 && report.accepted > 50, "{report:?}");
}

fn plan(name: &str) -> Plan {
    Plan::load(&plan_dir().join(name)).expect("the plan reads")
}

#[test]
fn the_fork_twin_ends_the_lock_on_each_branch_and_keeps_one_end() {
    let report = run_fork(&plan("fork-twin.json")).expect("the twin runs");
    assert_eq!(report.failures, Vec::<String>::new());
    // The claim above the expiry on the losing branch and the refund on the winning one.
    assert!(
        report.accepted >= 3 && report.refused.contains_key("htlc_expired"),
        "{report:?}"
    );
    assert!(
        report.refused.contains_key("escrow_entry_not_found"),
        "{report:?}"
    );
}

#[test]
fn a_fork_plan_with_a_wrong_expectation_fails() {
    let mut twin = plan("fork-twin.json");
    twin.winner[2].expect = "htlc_not_expired".to_owned();
    let report = run_fork(&twin).expect("the twin runs");
    assert!(!report.passed(), "{report:?}");
}

#[test]
fn the_pause_twin_pauses_admits_the_hash_lock_claim_and_lifts() {
    let report = run_pause(&plan("pause-twin.json")).expect("the twin runs");
    assert_eq!(report.failures, Vec::<String>::new());
    assert!(
        report.paused_blocks > 0 && report.final_height > 33,
        "{report:?}"
    );
    // The transfer and the time-lock claim of the paused block were refused for the pause, the
    // refund because the expiry is not final.
    assert_eq!(report.refused.get("paused"), Some(&2), "{report:?}");
    assert_eq!(
        report.refused.get("htlc_not_expired"),
        Some(&1),
        "{report:?}"
    );
}

#[test]
fn the_900_bound_plan_holds_on_chains_and_on_abstract_chains() {
    let bound = plan("htlc-900.json");
    let reports = run_bound900(&bound, 2, 1).expect("the chains run");
    assert_eq!(reports.len(), 2);
    for report in &reports {
        assert_eq!(report.failures, Vec::<String>::new(), "{}", report.id);
        assert_eq!(report.refused.get("htlc_expiry_too_soon"), Some(&1));
        assert!(report.accepted >= 8, "{report:?}");
    }
    let abstract_report = abstract_chains(240, 1, 2).expect("the abstract cases run");
    assert_eq!(abstract_report.differences, Vec::<String>::new());
    assert!(abstract_report.locks_at_900 > 0 && abstract_report.locks_at_899 > 0);
}

#[test]
fn a_trace_reads_the_same_with_qualified_variables_plain_numbers_and_the_older_variants() {
    let quint = sample();
    let mut other = quint.clone();
    for state in other["states"].as_array_mut().expect("states") {
        let object = state.as_object_mut().expect("a state");
        for name in ["blocks", "finalized", "nextId"] {
            if let Some(value) = object.remove(name) {
                object.insert(format!("escrow::{name}"), value);
            }
        }
    }
    // Plain numbers, and the action as {"Claim": {...}}.
    let text = other
        .to_string()
        .replace("{\"#bigint\":\"1\"}", "1")
        .replace("{\"#bigint\":\"2\"}", "2")
        .replace("{\"#bigint\":\"3\"}", "3")
        .replace("{\"#bigint\":\"0\"}", "0");
    let other: Value = serde_json::from_str(&text).expect("JSON");
    let (a, b) = (
        parse_trace("a", &quint).expect("the first reads"),
        parse_trace("a", &other).expect("the second reads"),
    );
    assert_eq!(a.blocks.len(), 6);
    // Block 4 is in chain [2, 3, 4]: the numbers 4 and 5 stayed as bigints, which read alike.
    assert_eq!(a, b);
    let old = json!({ "act": { "Refund": { "lock": 0, "submitter": "A" } }, "id": 1, "chain": [1], "height": 1, "fin": 2, "paused": false });
    let document = json!({ "states": [{ "blocks": { "#map": [[1, old]] } }] });
    let trace = parse_trace("old", &document).expect("the older form reads");
    assert_eq!(
        trace.blocks[0].act,
        Some(Act::Refund {
            lock: 0,
            submitter: "A".to_owned()
        })
    );
}
