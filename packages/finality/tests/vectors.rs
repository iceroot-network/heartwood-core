//! The finality reference's vectors against the crate: every record of V-F3 (`vf3.jsonl`: the
//! tallies, the bounds of a header's apply, the own-prevote floor, the best case and the fork-choice
//! comparison), the predicate records of V-F4 (`vf4.jsonl`, operation `contradicting`) and its
//! evidence objects (operations `evidence_decode` and `evidence_structure`), and the stall records
//! and penalty records of V-F5 (`vf5.jsonl`, operations `stall_level`, `pause_filter`,
//! `penalty_rounds`, `penalty_overflow`, `block_withheld` and `withheld_split`).
//!
//! The vectors are written by `tools/finality-ref` from `docs/finality.md`; they are read here as
//! data and never rewritten. A validator in the vectors is a small integer standing for an account
//! (finality.md section 6.1); here it is the address whose last four bytes hold the integer
//! big-endian and whose other bytes are zero, so that the byte order of the addresses is the order
//! of the integers.
//!
//! V-F3's `demotion` and `demotion_reselect` records are run against the crate's demotion and
//! re-selection on plain values (`heartwood_finality::demotion`).
//! V-F4's `evidence_decode` records of a 217-byte header are counted and not run (see
//! `LAYOUT_217`).

use std::fs;
use std::path::{Path, PathBuf};

use heartwood_crypto::blocks::BlockId;
use heartwood_finality::demotion::{
    Action, HeldLeaf, Place, TipState, demotion, demotion_reselect,
};
use heartwood_finality::evidence::{Evidence, EvidenceError, StructureError};
use heartwood_finality::fork_choice::{Mode, Preference, TipView, prefer, prefer_in};
use heartwood_finality::penalty::{self, PenaltyRecord};
use heartwood_finality::stall;
use heartwood_finality::tally::{OwnBlock, precommit_floor};
use heartwood_finality::{
    Applied, Contradiction, HeaderVotes, Params, Tally, TallyError, contradicting, threshold,
};
use heartwood_primitives::{Address, ChainIdentity, Hrp};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The records of V-F3 by operation, as the stored file holds them.
const VF3_OPS: &[(&str, usize)] = &[
    ("apply_bounds", 13),
    ("best_case", 5),
    ("csd2_height", 29),
    ("demotion", 17),
    ("demotion_reselect", 110),
    ("finality_written", 7),
    ("fork_choice", 498),
    ("csd2_height_rules", 24),
    ("precommit_floor", 12),
    ("rules_chain_part", 15),
    ("rules_section", 27),
    ("rules_undo", 15),
    ("rules_undo_bound", 5),
    ("rules_written", 8),
    ("tally", 560),
    ("tally_section", 19),
    ("tally_undo", 18),
    ("tally_undo_bound", 6),
    ("tally_undo_recovery", 37),
];
/// V-F3's state records (docs/spec/state.md: the finality section of the state digest and the tally
/// part of a block's undo record; the finality-rules section and the rules parts of the undo record and
/// the chain record): counted, not run here; the state integration runs them.
const STATE_OPS: &[&str] = &[
    "csd2_height",
    "csd2_height_rules",
    "finality_written",
    "rules_chain_part",
    "rules_section",
    "rules_undo",
    "rules_undo_bound",
    "rules_written",
    "tally_section",
    "tally_undo",
    "tally_undo_bound",
    "tally_undo_recovery",
];
/// V-F3's demotion records and re-selection records.
const DEMOTION: usize = 17;
const DEMOTION_RESELECT: usize = 110;
/// V-F4's predicate records.
const VF4_PREDICATE: usize = 300;
/// V-F4's evidence objects: the records of `evidence_decode` with the 249-byte header (12
/// canonical objects and 20 changes of 4 of them), its records with the 217-byte header and the
/// records of `evidence_structure`.
const VF4_DECODE: usize = 32;
const VF4_DECODE_217: usize = 8;
const VF4_STRUCTURE: usize = 3;
/// Why the records of a 217-byte header are counted and not run.
const LAYOUT_217: &str = "a header without the set hash (217 bytes): a layout docs/finality.md section 5 does not \
     use, read by the reference's test-only length parameter; the object's decoder has no such parameter \
     and refuses the length field";
/// V-F5's level records (`stall_level`).
const VF5_STALL_LEVEL: usize = 33;
/// V-F5's filter records (`pause_filter`).
const VF5_PAUSE_FILTER: usize = 55;
/// V-F5's penalty records, by operation.
const VF5_PENALTY_OPS: &[(&str, usize)] = &[
    ("block_withheld", 9),
    ("penalty_overflow", 7),
    ("penalty_rounds", 45),
    ("withheld_split", 33),
];
/// The kinds V-F5's filter records name that are not on the pause list.
const OFF_THE_LIST: &[&str] = &["transfer", "vote", "name_claim", "asset_create"];

fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/finality-ref/vectors")
}

/// The records of `file`, after checking the file against the manifest's length and SHA-256.
fn records(file: &str) -> Vec<Value> {
    let dir = vectors_dir();
    let manifest: Value =
        serde_json::from_slice(&fs::read(dir.join("manifest.json")).expect("the manifest"))
            .expect("the manifest is JSON");
    let bytes = fs::read(dir.join(file)).expect("the vector file");
    let entry = &manifest["files"][file];
    assert_eq!(
        entry["bytes"].as_u64(),
        Some(bytes.len() as u64),
        "{file}: length"
    );
    let sum: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        entry["sha256"].as_str(),
        Some(sum.as_str()),
        "{file}: SHA-256"
    );
    let text = String::from_utf8(bytes).expect("UTF-8");
    let out: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).expect("a JSON record"))
        .collect();
    assert_eq!(
        entry["records"].as_u64(),
        Some(out.len() as u64),
        "{file}: records"
    );
    out
}

/// The account standing for the vectors' validator `id`.
fn account(id: u32) -> Address {
    let mut bytes = [0u8; 32];
    bytes[28..].copy_from_slice(&id.to_be_bytes());
    Address::from_bytes(bytes)
}

/// The vectors' integer of an account made by [`account`].
fn id_of(address: &Address) -> Option<u32> {
    let bytes = address.as_bytes();
    if bytes[..28].iter().any(|b| *b != 0) {
        return None;
    }
    Some(u32::from_be_bytes(bytes[28..].try_into().ok()?))
}

fn u32_of(v: &Value) -> u32 {
    u32::try_from(v.as_u64().expect("an unsigned integer")).expect("a u32")
}

fn params_of(p: &Value) -> Params {
    let seats = u8::try_from(p["seats"].as_u64().expect("seats")).expect("seats fit a u8");
    Params {
        seats,
        threshold: threshold(seats),
        reach: u32_of(&p["reach"]),
        round_slots: u32_of(&p["round_slots"]),
        election_check_rounds: u32_of(&p["election_check_rounds"]),
        seats_per_change: 1,
        stall_alert_rounds: u32_of(&p["stall_alert_rounds"]),
        stall_pause_rounds: u32_of(&p["stall_pause_rounds"]),
        jail_election_checks: u32_of(&p["jail_election_checks"]),
        withheld_rounds: u32_of(&p["withheld_rounds"]),
    }
}

fn members_of(v: &Value) -> Vec<Address> {
    v.as_array()
        .expect("members")
        .iter()
        .map(|m| account(u32_of(m)))
        .collect()
}

/// The header the tally reads: the next height, the producer and its previous forged height.
fn votes(tally: &Tally, producer: u32, mhpf: u32, mhp: u32) -> HeaderVotes {
    HeaderVotes {
        height: tally.tip().wrapping_add(1),
        producer: account(producer),
        max_height_previously_forged: mhpf,
        max_height_prevoted: mhp,
        block_id: BlockId::from_bytes([0; 32]),
    }
}

/// The first 8 bytes of the vectors' state digest, in hex.
fn short_digest(tally: &Tally) -> String {
    let d = tally
        .vector_digest(id_of)
        .expect("every account stands for an integer");
    d[..8].iter().map(|b| format!("{b:02x}")).collect()
}

fn headers_of(v: &Value) -> Vec<(u32, u32, u32)> {
    v.as_array()
        .expect("headers")
        .iter()
        .map(|h| (u32_of(&h[0]), u32_of(&h[1]), u32_of(&h[2])))
        .collect()
}

fn window_json(tally: &Tally) -> Value {
    let mut prevotes = Vec::new();
    let mut precommits = Vec::new();
    for (height, pv, pc) in tally.window() {
        if pv != 0 {
            prevotes.push(serde_json::json!([height, pv]));
        }
        if pc != 0 {
            precommits.push(serde_json::json!([height, pc]));
        }
    }
    serde_json::json!({"prevotes": prevotes, "precommits": precommits})
}

/// One `tally` record: the per-header finalized and expected heights, the headers whose
/// prevoted height is not the expected one, the digests and windows at the listed indexes and the
/// revert plans.
fn run_tally(rec: &Value, index: usize) {
    let input = &rec["input"];
    let output = &rec["output"];
    let params = params_of(&input["params"]);
    let anchor = u32_of(&input["anchor"]);
    let members = members_of(&input["members"]);
    let headers = headers_of(&input["headers"]);
    let mut t = Tally::anchored(&params, anchor, &members).expect("an anchored tally");
    let digests = output["digests"].as_object().expect("digests");
    let windows = output["windows"].as_object().expect("windows");
    if let Some(d) = digests.get("-1") {
        assert_eq!(
            Some(short_digest(&t).as_str()),
            d.as_str(),
            "record {index}: digest -1"
        );
    }
    let (mut fin, mut exp, mut bad) = (Vec::new(), Vec::new(), Vec::new());
    for (i, &(v, mhpf, mhp)) in headers.iter().enumerate() {
        if mhp != t.expected_max_height_prevoted() {
            bad.push(i as u64);
        }
        assert_eq!(
            t.mhp_is_expected(mhp),
            mhp == t.expected_max_height_prevoted(),
            "record {index} header {i}: the rule-2 reading"
        );
        t.apply(&votes(&t, v, mhpf, mhp))
            .unwrap_or_else(|e| panic!("record {index} header {i}: {e}"));
        fin.push(u64::from(t.finalized_height()));
        exp.push(u64::from(t.expected_max_height_prevoted()));
        if let Some(d) = digests.get(&i.to_string()) {
            assert_eq!(
                Some(short_digest(&t).as_str()),
                d.as_str(),
                "record {index}: digest after header {i}"
            );
        }
        if let Some(w) = windows.get(&i.to_string()) {
            assert_eq!(
                &window_json(&t),
                w,
                "record {index}: window after header {i}"
            );
        }
    }
    let as_u64 = |v: &Value| -> Vec<u64> {
        v.as_array()
            .expect("a list")
            .iter()
            .map(|x| x.as_u64().expect("an integer"))
            .collect()
    };
    assert_eq!(
        fin,
        as_u64(&output["finalized"]),
        "record {index}: finalized"
    );
    assert_eq!(exp, as_u64(&output["expected"]), "record {index}: expected");
    assert_eq!(
        bad,
        as_u64(&output["mhp_invalid"]),
        "record {index}: mhp_invalid"
    );
    // every listed digest index was reached
    for key in digests.keys() {
        let i: i64 = key.parse().expect("an index");
        assert!(
            i >= -1 && i < headers.len() as i64,
            "record {index}: digest {key}"
        );
    }

    // The revert plans, as the reference's `revert_run`: apply headers 0..=at, revert the last k,
    // record the digest, apply them again, record the digest.
    let reverts: Vec<(usize, usize)> = input["reverts"]
        .as_array()
        .expect("reverts")
        .iter()
        .map(|r| {
            (
                r[0].as_u64().unwrap() as usize,
                r[1].as_u64().unwrap() as usize,
            )
        })
        .collect();
    let mut got = Vec::new();
    if let Some(last) = reverts.iter().map(|r| r.0).max() {
        let mut t = Tally::anchored(&params, anchor, &members).expect("an anchored tally");
        let mut undos: Vec<Applied> = Vec::new();
        for (i, &(v, mhpf, mhp)) in headers.iter().enumerate() {
            if i > last {
                break;
            }
            undos.push(t.apply(&votes(&t, v, mhpf, mhp)).expect("apply"));
            for &(at, k) in reverts.iter().filter(|r| r.0 == i) {
                for _ in 0..k {
                    t.revert(undos.pop().expect("an undo record"))
                        .expect("revert in order");
                }
                let after_revert = short_digest(&t);
                for &(v2, m2, p2) in &headers[i + 1 - k..=i] {
                    undos.push(t.apply(&votes(&t, v2, m2, p2)).expect("reapply"));
                }
                got.push(serde_json::json!([at, k, after_revert, short_digest(&t)]));
            }
        }
    }
    // the reference lists the plans in the order it ran them
    assert_eq!(
        Value::Array(got),
        output["revert_digests"],
        "record {index}: revert digests"
    );
}

/// One `apply_bounds` record. The reference's integers that a `u32` cannot hold are judged where
/// they enter the crate's types: an anchor above the u32 maximum is the reference's overflow, a
/// negative previous forged height its refusal.
fn run_apply_bounds(rec: &Value, index: usize) {
    let input = &rec["input"];
    let output = &rec["output"];
    let params = params_of(&input["params"]);
    let members = members_of(&input["members"]);
    let (mut result, mut applied) = ("ok", 0u64);
    let mut end: Option<Tally> = None;
    match u32::try_from(input["anchor"].as_u64().expect("an anchor")) {
        Err(_) => result = "overflow",
        Ok(anchor) => match Tally::anchored(&params, anchor, &members) {
            Err(TallyError::Overflow) => result = "overflow",
            Err(e) => panic!("record {index}: anchored: {e}"),
            Ok(mut t) => {
                for h in input["headers"].as_array().expect("headers") {
                    let v = u32_of(&h[0]);
                    let Some(m) = h[1].as_u64().and_then(|m| u32::try_from(m).ok()) else {
                        result = "refused";
                        break;
                    };
                    // at the u32 maximum the reference asks for the height above it; `votes`
                    // wraps to 0 there and the crate must answer overflow before reading it
                    match t.apply(&votes(&t, v, m, 0)) {
                        Ok(_) => applied += 1,
                        Err(TallyError::Overflow) => {
                            result = "overflow";
                            break;
                        }
                        Err(_) => {
                            result = "refused";
                            break;
                        }
                    }
                }
                end = Some(t);
            }
        },
    }
    assert_eq!(
        output["result"].as_str(),
        Some(result),
        "record {index}: result"
    );
    assert_eq!(
        output["applied"].as_u64(),
        Some(applied),
        "record {index}: applied"
    );
    match (result, end) {
        ("ok", Some(t)) => {
            assert_eq!(
                output["tip"].as_u64(),
                Some(u64::from(t.tip())),
                "record {index}: tip"
            );
            assert_eq!(
                output["finalized"].as_u64(),
                Some(u64::from(t.finalized_height())),
                "record {index}: finalized"
            );
            assert_eq!(
                output["digest"].as_str(),
                Some(short_digest(&t).as_str()),
                "record {index}: digest"
            );
        }
        _ => {
            assert!(
                output["tip"].is_null() && output["digest"].is_null(),
                "record {index}"
            );
        }
    }
}

/// One `best_case` record: an honest rotation of `seats` validators on the scaled parameters.
fn run_best_case(rec: &Value, index: usize) {
    let seats = u8::try_from(rec["input"]["seats"].as_u64().unwrap()).unwrap();
    let params = Params::scaled(seats);
    assert_eq!(
        rec["input"]["threshold"].as_u64(),
        Some(u64::from(params.threshold)),
        "record {index}: threshold"
    );
    let members: Vec<Address> = (0..u32::from(seats)).map(account).collect();
    let mut t = Tally::anchored(&params, 0, &members).unwrap();
    let mut last = vec![0u32; usize::from(seats)];
    let mut first = None;
    for h in 1..=5 * u32::from(seats) {
        let v = (h - 1) % u32::from(seats);
        t.apply(&votes(&t, v, last[v as usize], 0)).unwrap();
        last[v as usize] = h;
        if first.is_none() && t.finalized_height() >= 1 {
            first = Some(h);
        }
    }
    let first = first.expect("block 1 is final within five rounds");
    let out = &rec["output"];
    assert_eq!(
        out["first_block_final_at_height"].as_u64(),
        Some(u64::from(first))
    );
    assert_eq!(out["lag"].as_u64(), Some(u64::from(first - 1)));
    assert_eq!(
        out["expected_lag"].as_u64(),
        Some(2 * u64::from(params.threshold) - 1),
        "record {index}"
    );
    assert_eq!(u64::from(first - 1), 2 * u64::from(params.threshold) - 1);
}

fn run_precommit_floor(rec: &Value, index: usize) {
    let input = &rec["input"];
    let own: Vec<OwnBlock> = input["own_blocks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| OwnBlock {
            height: u32_of(&b[0]),
            previously_forged: u32_of(&b[1]),
        })
        .collect();
    let floor = precommit_floor(
        &own,
        u32_of(&input["mhpf"]),
        u32_of(&input["finalized"]),
        u32_of(&input["lo_reach"]),
    );
    assert_eq!(
        rec["output"]["floor"].as_u64(),
        Some(u64::from(floor)),
        "record {index}: {}",
        rec["note"]
    );
}

fn tip_view(v: &Value) -> TipView {
    TipView {
        max_height_prevoted: u32_of(&v["max_height_prevoted"]),
        height: u32_of(&v["height"]),
        received_in_slot: v["received_in_slot"].as_bool().unwrap(),
        contains_finalized: v["contains_finalized"].as_bool().unwrap(),
    }
}

fn verdict_name(verdict: Preference) -> &'static str {
    match verdict {
        Preference::KeepCurrent => "KeepCurrent",
        Preference::TakeCandidate => "TakeCandidate",
        Preference::RefuseConflictsWithFinality => "RefuseConflictsWithFinality",
    }
}

/// The comparison of a `fork_choice` record. The earlier records have no `mode` member and are the
/// enforced comparison. A record of mode `NotEnforced` skips the comparison of the prevoted height: it is
/// answered by the comparison of that mode, which is also the enforced comparison with both prevoted
/// heights set to zero.
fn run_fork_choice(rec: &Value, index: usize) {
    let (current, candidate) = (
        tip_view(&rec["input"]["current"]),
        tip_view(&rec["input"]["candidate"]),
    );
    let verdict = match rec["input"]["mode"].as_str() {
        None | Some("Enforced") => {
            let verdict = prefer_in(Mode::Enforced, &current, &candidate);
            assert_eq!(verdict, prefer(&current, &candidate), "record {index}");
            verdict
        }
        Some("NotEnforced") => {
            let flat = |view: TipView| TipView {
                max_height_prevoted: 0,
                ..view
            };
            let verdict = prefer_in(Mode::NotEnforced, &current, &candidate);
            assert_eq!(
                verdict,
                prefer(&flat(current), &flat(candidate)),
                "record {index}"
            );
            verdict
        }
        Some(other) => panic!("record {index}: a mode this test does not know: {other}"),
    };
    assert_eq!(
        rec["output"]["verdict"].as_str(),
        Some(verdict_name(verdict)),
        "record {index}"
    );
}

/// The `fork_choice` records of V-F3, in file order.
fn fork_choice_records() -> Vec<Value> {
    let recs: Vec<Value> = records("vf3.jsonl")
        .into_iter()
        .filter(|rec| rec["op"].as_str() == Some("fork_choice"))
        .collect();
    assert_eq!(recs.len(), 498, "V-F3's fork_choice records");
    recs
}

#[test]
fn every_fork_choice_record_of_v_f3_is_answered_by_the_comparison_of_its_mode() {
    for (index, rec) in fork_choice_records().iter().enumerate() {
        run_fork_choice(rec, index);
    }
}

/// The comparison of a network that does not enforce finality skips step 2: on every record it
/// answers what the enforced comparison answers on the same views with both `MHP` set to 0. This
/// replay is derived from the views of all 498 records, whatever their mode.
#[test]
fn the_not_enforced_comparison_answers_each_record_as_the_enforced_one_with_equal_prevoted_heights()
{
    let mut differ = 0_usize;
    for (index, rec) in fork_choice_records().iter().enumerate() {
        let (current, candidate) = (
            tip_view(&rec["input"]["current"]),
            tip_view(&rec["input"]["candidate"]),
        );
        let flat = |view: TipView| TipView {
            max_height_prevoted: 0,
            ..view
        };
        let got = prefer_in(Mode::NotEnforced, &current, &candidate);
        assert_eq!(
            got,
            prefer(&flat(current), &flat(candidate)),
            "record {index}"
        );
        if got != prefer(&current, &candidate) {
            differ += 1;
        }
    }
    // Some records turn on step 2, so the two forms are not the same function on them.
    assert!(differ > 0, "no record turns on the prevoted height");
}

#[test]
fn every_record_of_v_f3_is_answered_by_the_crate_as_the_reference_answers_it() {
    let recs = records("vf3.jsonl");
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for (index, rec) in recs.iter().enumerate() {
        assert_eq!(rec["class"].as_str(), Some("V-F3"));
        let op = rec["op"].as_str().expect("an operation");
        *counts.entry(op.to_owned()).or_default() += 1;
        match op {
            "tally" => run_tally(rec, index),
            "apply_bounds" => run_apply_bounds(rec, index),
            "best_case" => run_best_case(rec, index),
            "precommit_floor" => run_precommit_floor(rec, index),
            "fork_choice" => run_fork_choice(rec, index),
            "demotion" => run_demotion(rec, index),
            "demotion_reselect" => run_reselect(rec, index, Mode::Enforced),
            op if STATE_OPS.contains(&op) => {}
            other => panic!("record {index}: an operation this test does not know: {other}"),
        }
    }
    let expected: std::collections::BTreeMap<String, usize> =
        VF3_OPS.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect();
    assert_eq!(counts, expected, "V-F3's records by operation");
    let state: usize = STATE_OPS.iter().map(|op| counts[*op]).sum();
    assert_eq!(counts["demotion"], DEMOTION);
    assert_eq!(counts["demotion_reselect"], DEMOTION_RESELECT);
    eprintln!(
        "V-F3: {} records, {} run ({DEMOTION} demotion and {DEMOTION_RESELECT} re-selection records \
         among them); {state} state records not run here (the state integration's)",
        recs.len(),
        recs.len() - state,
    );
}

/// The tip of a `demotion` or `demotion_reselect` record.
fn tip_state(input: &Value) -> (TipState, u32) {
    let tip = TipState {
        in_pair: input["tip_is_one_of_pair"].as_bool().unwrap(),
        has_child: input["tip_has_child"].as_bool().unwrap(),
        height: u32_of(&input["tip_height"]),
    };
    (tip, u32_of(&input["finalized_height"]))
}

fn action_name(action: Action) -> &'static str {
    match action {
        Action::RevertTip => "RevertTip",
        Action::Keep => "Keep",
    }
}

fn run_demotion(rec: &Value, index: usize) {
    let (tip, finalized) = tip_state(&rec["input"]);
    assert_eq!(
        rec["output"]["action"].as_str(),
        Some(action_name(demotion(&tip, finalized))),
        "record {index}"
    );
}

fn held_leaf(v: &Value) -> HeldLeaf {
    let bytes = heartwood_primitives::hex::decode(v["block_id"].as_str().unwrap()).unwrap();
    HeldLeaf {
        id: BlockId::from_bytes(bytes.try_into().expect("32 bytes")),
        view: tip_view(v),
        chain_valid: v["chain_valid"].as_bool().unwrap(),
        in_pair: v["in_pair"].as_bool().unwrap(),
    }
}

/// The re-selection of a `demotion_reselect` record under `mode`: its action, and where the node
/// stands (`current`, `parent` or the leaf's id in hexadecimal).
fn reselect_of(input: &Value, mode: Mode) -> (Action, String) {
    let (tip, finalized) = tip_state(input);
    let leaves: Vec<HeldLeaf> = (input["leaves"].as_array().unwrap().iter())
        .map(held_leaf)
        .collect();
    let got = demotion_reselect(mode, &tip, finalized, &tip_view(&input["parent"]), &leaves)
        .expect("a record a node can hold");
    let place = match got.place() {
        Place::Current => "current".to_owned(),
        Place::Parent => "parent".to_owned(),
        Place::Leaf(id) => heartwood_primitives::hex::encode(id.as_bytes()),
    };
    (got.action, place)
}

fn run_reselect(rec: &Value, index: usize, mode: Mode) {
    let (action, place) = reselect_of(&rec["input"], mode);
    assert_eq!(
        rec["output"]["action"].as_str(),
        Some(action_name(action)),
        "record {index}"
    );
    assert_eq!(
        rec["output"]["tip"].as_str(),
        Some(place.as_str()),
        "record {index}"
    );
}

/// The re-selection of a network that does not enforce finality skips step 2 of the comparison:
/// on every `demotion_reselect` record whose parent and leaves are given one prevoted height, it
/// answers what the record answers with the same views under the enforced form. Derived from the
/// 110 records; the record's own answer is read under the enforced form with the same flattening.
#[test]
fn the_not_enforced_reselection_answers_each_record_as_the_enforced_one_with_equal_prevoted_heights()
 {
    let recs: Vec<Value> = records("vf3.jsonl")
        .into_iter()
        .filter(|rec| rec["op"].as_str() == Some("demotion_reselect"))
        .collect();
    assert_eq!(recs.len(), DEMOTION_RESELECT);
    let mut differ = 0_usize;
    for (index, rec) in recs.iter().enumerate() {
        let mut flat = rec["input"].clone();
        flat["parent"]["max_height_prevoted"] = Value::from(0);
        for leaf in flat["leaves"].as_array_mut().unwrap() {
            leaf["max_height_prevoted"] = Value::from(0);
        }
        let not_enforced = reselect_of(&rec["input"], Mode::NotEnforced);
        assert_eq!(
            not_enforced,
            reselect_of(&flat, Mode::Enforced),
            "record {index}"
        );
        assert_eq!(
            not_enforced,
            reselect_of(&flat, Mode::NotEnforced),
            "record {index}"
        );
        if not_enforced != reselect_of(&rec["input"], Mode::Enforced) {
            differ += 1;
        }
    }
    assert!(differ > 0, "no record turns on the prevoted height");
}

/// What the predicate reads from a header of the vectors: the version 1 offsets (finality.md
/// section 5) of the height, the producer and the two finality fields, and the block id over the
/// stored bytes (the 249-byte chain form, or the 217-byte comparison form some records use).
fn header_votes(hex: &str) -> HeaderVotes {
    let bytes = heartwood_primitives::hex::decode(hex).expect("hex");
    assert!(
        bytes.len() == 249 || bytes.len() == 217,
        "a header of {} bytes",
        bytes.len()
    );
    assert_eq!(bytes[0], 1, "header version 1");
    let u32_at = |o: usize| u32::from_le_bytes(bytes[o..o + 4].try_into().unwrap());
    HeaderVotes {
        height: u32_at(5),
        producer: Address::from_bytes(bytes[177..209].try_into().unwrap()),
        max_height_previously_forged: u32_at(209),
        max_height_prevoted: u32_at(213),
        block_id: BlockId::of_header_bytes(&bytes),
    }
}

fn kind_name(c: Option<Contradiction>) -> Value {
    match c {
        None => Value::Null,
        Some(Contradiction::DoubleForge) => "DoubleForge".into(),
        Some(Contradiction::OverlappingVotes) => "OverlappingVotes".into(),
        Some(Contradiction::PrevotedDecreased) => "PrevotedDecreased".into(),
    }
}

#[test]
fn every_predicate_record_of_v_f4_is_answered_by_the_crate_as_the_reference_answers_it() {
    let recs = records("vf4.jsonl");
    let mut run = 0;
    let mut kinds = std::collections::BTreeMap::<String, usize>::new();
    for (index, rec) in recs.iter().enumerate() {
        if rec["op"].as_str() != Some("contradicting") {
            continue;
        }
        let a = header_votes(rec["input"]["a"].as_str().unwrap());
        let b = header_votes(rec["input"]["b"].as_str().unwrap());
        let ab = contradicting(&a, &b);
        let ba = contradicting(&b, &a);
        assert_eq!(
            kind_name(ab),
            rec["output"]["kind"],
            "record {index}: {}",
            rec["note"]
        );
        assert_eq!(
            Value::Bool(ab == ba),
            rec["output"]["symmetric"],
            "record {index}: symmetric"
        );
        *kinds.entry(kind_name(ab).to_string()).or_default() += 1;
        run += 1;
    }
    assert_eq!(run, VF4_PREDICATE, "V-F4's predicate records");
    eprintln!("V-F4: {run} predicate records run, by verdict {kinds:?}");
}

/// The refusal the reference's generator made each stored change for, by its note.
fn change_refusal(note: &str) -> EvidenceError {
    match note {
        "mutation swapped" => EvidenceError::Order,
        "mutation trailing" => EvidenceError::TrailingBytes,
        "mutation short" => EvidenceError::Truncated,
        "mutation kind" => EvidenceError::Kind,
        "mutation len_field" => EvidenceError::HeaderLength,
        other => panic!("a change nobody classified: {other}"),
    }
}

/// The reference's text of a structure verdict.
fn structure_text(verdict: Result<Contradiction, StructureError>) -> String {
    match verdict {
        Ok(kind) => kind_name(Some(kind)).as_str().unwrap().to_owned(),
        Err(StructureError::DifferentProducers) => "refused: different producers".to_owned(),
        Err(StructureError::BelowFirstHeight) => {
            "refused: height below the first evidence height".to_owned()
        }
        Err(StructureError::NotContradicting) => "refused: headers do not contradict".to_owned(),
    }
}

fn hex_bytes(v: &Value) -> Vec<u8> {
    heartwood_primitives::hex::decode(v.as_str().expect("hex")).expect("hex")
}

/// Every evidence object of V-F4, read by the crate's decoder as the reference reads it: a
/// canonical object reads, writes back to its bytes and has the reference's length, id and
/// structure (at the first enforced height 2); each stored change is refused with the code of
/// the change it is; the structure records give the reference's verdict at their first height.
/// The witnesses are opaque here, as in the reference.
#[test]
fn every_evidence_object_of_v_f4_is_read_by_the_crate_as_the_reference_reads_it() {
    let recs = records("vf4.jsonl");
    let (mut decoded, mut not_run, mut structure) = (0, 0, 0);
    let mut codes = std::collections::BTreeMap::<&str, usize>::new();
    for (index, rec) in recs.iter().enumerate() {
        let (input, output) = (&rec["input"], &rec["output"]);
        let note = rec["note"].as_str().unwrap_or("");
        match rec["op"].as_str() {
            Some("evidence_decode") if input["header_len"] == 217 => not_run += 1,
            Some("evidence_decode") => {
                assert_eq!(input["header_len"], 249, "record {index}");
                let bytes = hex_bytes(&input["bytes"]);
                if output["result"] == "ok" {
                    let e = Evidence::decode(&bytes)
                        .unwrap_or_else(|err| panic!("record {index}: {err:?}"));
                    assert_eq!(e.encode(), bytes, "record {index}");
                    assert_eq!(output["length"].as_u64(), Some(bytes.len() as u64));
                    let chain = ChainIdentity {
                        chain_id: input["chain_id"].as_u64().unwrap(),
                        genesis_hash: hex_bytes(&input["genesis_hash"]).try_into().unwrap(),
                        hrp: Hrp::Tice,
                    };
                    let id: String = e.id(&chain).iter().map(|b| format!("{b:02x}")).collect();
                    assert_eq!(output["id"].as_str(), Some(id.as_str()), "record {index}");
                    assert_eq!(
                        output["structure"].as_str(),
                        Some(structure_text(e.check_structure(2)).as_str()),
                        "record {index}"
                    );
                    let (read, rest) = Evidence::read(&bytes).unwrap();
                    assert_eq!((read, rest.len()), (e, 0), "record {index}");
                } else {
                    assert_eq!(output["result"], "refused", "record {index}");
                    let want = change_refusal(note);
                    assert_eq!(
                        Evidence::decode(&bytes),
                        Err(want),
                        "record {index}: {note}"
                    );
                    // inside a longer input the byte after the object is the next field's
                    if want == EvidenceError::TrailingBytes {
                        let (e, rest) = Evidence::read(&bytes).unwrap();
                        assert_eq!(rest, [0u8]);
                        assert_eq!(e.encode().len(), bytes.len() - 1);
                    } else {
                        assert_eq!(Evidence::read(&bytes).err(), Some(want), "record {index}");
                    }
                    *codes.entry(want.code()).or_default() += 1;
                }
                decoded += 1;
            }
            Some("evidence_structure") => {
                let e = Evidence::decode(&hex_bytes(&input["bytes"])).unwrap();
                let first = u32_of(&input["first_evidence_height"]);
                assert_eq!(
                    output["result"].as_str(),
                    Some(structure_text(e.check_structure(first)).as_str()),
                    "record {index}"
                );
                structure += 1;
            }
            _ => {}
        }
    }
    assert_eq!(decoded, VF4_DECODE, "V-F4's evidence_decode records run");
    assert_eq!(
        not_run, VF4_DECODE_217,
        "V-F4's 217-byte records: {LAYOUT_217}"
    );
    assert_eq!(
        structure, VF4_STRUCTURE,
        "V-F4's evidence_structure records"
    );
    assert_eq!(
        codes.values().sum::<usize>(),
        20,
        "V-F4's changed objects, by code {codes:?}"
    );
    eprintln!(
        "V-F4: {decoded} evidence_decode records run (refusals by code {codes:?}), {structure} \
         evidence_structure records run, {not_run} records of a 217-byte header counted, not run"
    );
}

#[test]
fn every_stall_level_record_of_v_f5_is_answered_by_the_crate_as_the_reference_answers_it() {
    let recs = records("vf5.jsonl");
    let mut run = 0;
    let mut levels = std::collections::BTreeMap::<&str, usize>::new();
    for (index, rec) in recs.iter().enumerate() {
        if rec["op"].as_str() != Some("stall_level") {
            continue;
        }
        let params = params_of(&rec["input"]["params"]);
        let rounds = u32_of(&rec["input"]["rounds_since_progress"]);
        let level = stall::level(rounds, &params).name();
        assert_eq!(
            Some(level),
            rec["output"]["level"].as_str(),
            "record {index}: {rounds} rounds"
        );
        *levels.entry(level).or_default() += 1;
        run += 1;
    }
    assert_eq!(run, VF5_STALL_LEVEL, "V-F5's stall_level records");
    eprintln!("V-F5: {run} stall_level records run, by level {levels:?}");
}

#[test]
fn every_pause_filter_record_of_v_f5_is_answered_by_the_crate_as_the_reference_answers_it() {
    let recs = records("vf5.jsonl");
    let mut run = 0;
    let mut verdicts = std::collections::BTreeMap::<bool, usize>::new();
    for (index, rec) in recs.iter().enumerate() {
        if rec["op"].as_str() != Some("pause_filter") {
            continue;
        }
        let params = params_of(&rec["input"]["params"]);
        let rounds = u32_of(&rec["input"]["rounds_since_progress"]);
        let kinds: Vec<Option<stall::PauseKind>> = rec["input"]["kinds"]
            .as_array()
            .expect("kinds")
            .iter()
            .map(|name| {
                let name = name.as_str().expect("a kind's name");
                let kind = stall::PauseKind::from_name(name);
                assert!(
                    kind.is_some() || OFF_THE_LIST.contains(&name),
                    "record {index}: a kind this test does not know: {name}"
                );
                kind
            })
            .collect();
        let valid = stall::block_allowed(kinds, rounds, &params);
        assert_eq!(
            Some(valid),
            rec["output"]["valid"].as_bool(),
            "record {index}: {rounds} rounds"
        );
        *verdicts.entry(valid).or_default() += 1;
        run += 1;
    }
    assert_eq!(run, VF5_PAUSE_FILTER, "V-F5's pause_filter records");
    eprintln!("V-F5: {run} pause_filter records run, by verdict {verdicts:?}");
}

fn u128_of(v: &Value) -> u128 {
    v.as_str().expect("an amount").parse().expect("a u128")
}

/// The penalty operations of V-F5 against `heartwood_finality::penalty`: the two bounds and the
/// verdict of a later round (`penalty_rounds`, the pair recorded or not), the bounds at the u32
/// limit (`penalty_overflow`), whether a block is withheld (`block_withheld`) and the split of a
/// withheld reward (`withheld_split`).
#[test]
fn every_penalty_record_of_v_f5_is_answered_by_the_crate_as_the_reference_answers_it() {
    let recs = records("vf5.jsonl");
    let mut run = std::collections::BTreeMap::<&str, usize>::new();
    for (index, rec) in recs.iter().enumerate() {
        let op = rec["op"].as_str().expect("op");
        let (input, output) = (&rec["input"], &rec["output"]);
        match op {
            "penalty_rounds" => {
                let p = params_of(&input["params"]);
                let r = u32_of(&input["evidence_round"]);
                let record = penalty::penalty(r, 1, &p).expect("bounds in range");
                assert_eq!(
                    record.jail_end,
                    u32_of(&output["jail_end"]),
                    "record {index}"
                );
                assert_eq!(
                    record.withheld_until,
                    u32_of(&output["withheld_until"]),
                    "record {index}"
                );
                let probe = u32_of(&input["probe_round"]);
                let recorded = input["pair_recorded"].as_bool().expect("pair_recorded");
                let admissible = !recorded && penalty::barred(probe, &record).is_none();
                assert_eq!(
                    Some(admissible),
                    output["admissible"].as_bool(),
                    "record {index}"
                );
            }
            "penalty_overflow" => {
                let p = params_of(&input["params"]);
                let Ok(r) = u32::try_from(input["evidence_round"].as_u64().expect("a round"))
                else {
                    assert_eq!(output["result"], "overflow", "record {index}");
                    *run.entry(op).or_default() += 1;
                    continue;
                };
                match penalty::penalty(r, 1, &p) {
                    Ok(record) => {
                        assert_eq!(output["result"], "ok", "record {index}");
                        assert_eq!(
                            record.jail_end,
                            u32_of(&output["jail_end"]),
                            "record {index}"
                        );
                        assert_eq!(
                            record.withheld_until,
                            u32_of(&output["withheld_until"]),
                            "record {index}"
                        );
                    }
                    Err(_) => assert_eq!(output["result"], "overflow", "record {index}"),
                }
            }
            "block_withheld" => {
                let record = PenaltyRecord {
                    jail_end: 0,
                    withheld_until: u32_of(&input["withheld_until"]),
                    evidence_height: u32_of(&input["evidence_height"]),
                    last_round: 0,
                };
                let withheld = penalty::block_withheld(
                    &record,
                    u32_of(&input["height"]),
                    u32_of(&input["round"]),
                );
                assert_eq!(
                    Some(withheld),
                    output["withheld"].as_bool(),
                    "record {index}"
                );
            }
            "withheld_split" => {
                let donations: Vec<u128> = (input["donations"].as_array().expect("donations"))
                    .iter()
                    .map(u128_of)
                    .collect();
                let (burned, paid) = penalty::withheld_split(u128_of(&input["reward"]), &donations)
                    .expect("the donations fit the reward");
                assert_eq!(burned, u128_of(&output["burned_share"]), "record {index}");
                assert_eq!(paid, u128_of(&output["donations_paid"]), "record {index}");
            }
            _ => continue,
        }
        *run.entry(op).or_default() += 1;
    }
    let want: std::collections::BTreeMap<&str, usize> = VF5_PENALTY_OPS.iter().copied().collect();
    assert_eq!(run, want, "V-F5's penalty records");
    eprintln!("V-F5: penalty records run {run:?}");
}

/// The codec's reader of the object and the crate's typed object agree on every stored
/// `evidence_decode` record of V-F4, the 217-byte ones included: the same refusal, or the same two
/// headers and the same bytes left after the object. The records are read as stored (format only).
#[test]
fn the_reader_and_the_object_agree_on_every_stored_record() {
    use heartwood_crypto::blocks::evidence_object::read_object;
    use heartwood_crypto::utils::bytes::Reader;
    let recs = records("vf4.jsonl");
    let mut run = 0;
    for (index, rec) in recs.iter().enumerate() {
        if rec["op"].as_str() != Some("evidence_decode") {
            continue;
        }
        let bytes = hex_bytes(&rec["input"]["bytes"]);
        let mut r = Reader::new(&bytes);
        let codec = read_object(&mut r).map(|parts| (parts, r.rest().len()));
        match (codec, Evidence::read(&bytes)) {
            (Ok((parts, left)), Ok((object, rest))) => {
                assert_eq!(left, rest.len(), "record {index}");
                assert_eq!(parts.a.bytes, object.first().bytes(), "record {index}");
                assert_eq!(parts.b.bytes, object.second().bytes(), "record {index}");
                assert_eq!(parts.a.witness, object.first().witness(), "record {index}");
                assert_eq!(parts.b.id, object.second().id(), "record {index}");
            }
            (Err(codec), Err(typed)) => {
                assert_eq!(codec.code(), typed.code(), "record {index}")
            }
            (codec, typed) => panic!("record {index}: {codec:?} against {typed:?}"),
        }
        run += 1;
    }
    assert_eq!(
        run,
        VF4_DECODE + VF4_DECODE_217,
        "V-F4's evidence_decode records"
    );
}
