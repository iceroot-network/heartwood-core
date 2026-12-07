//! The set-change records of V-F5 (`tools/finality-ref/vectors/vf5.jsonl`) against
//! `heartwood_finality::set_change`: every `election_check`, `one_seat`, `takes_effect` and
//! `sequence_next` record is answered as the reference answers it, and their counts are asserted.
//!
//! The file is read as data, after the manifest's length and SHA-256, and never rewritten. A
//! validator in the vectors is a small integer; here it is the address whose last four bytes hold
//! the integer big-endian and whose other bytes are zero, so the byte order of the addresses is the
//! order of the integers and the reference's tie key `(position, id)` is `(position, address)`.
//!
//! The `election_check` records at round 0 test the function, not a chain: the caller excludes the
//! round the genesis block opens. The other operations of V-F5 are counted here and run by the
//! groups that own them (the penalty bounds, the withheld share, the stall rule) or by the world
//! driver of `tools/difftest` (`set_world`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use heartwood_finality::set_change::{
    Pending, election_check, next_sequence, one_seat_ok, takes_effect,
};
use heartwood_finality::{Params, threshold};
use heartwood_primitives::Address;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The records of V-F5 by operation, as the stored file holds them.
const VF5_OPS: &[(&str, usize)] = &[
    ("already_penalized", 85),
    ("block_withheld", 9),
    ("election_check", 54),
    ("one_seat", 8),
    ("pause_filter", 55),
    ("penalty_overflow", 7),
    ("penalty_rounds", 45),
    ("sequence_next", 4),
    ("set_world", 239),
    ("stall_level", 33),
    ("takes_effect", 39),
    ("withheld_split", 33),
];

fn records(file: &str) -> Vec<Value> {
    let dir: PathBuf =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/finality-ref/vectors");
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

fn account(id: u32) -> Address {
    let mut bytes = [0u8; 32];
    bytes[28..].copy_from_slice(&id.to_be_bytes());
    Address::from_bytes(bytes)
}

fn u32_of(v: &Value) -> u32 {
    u32::try_from(v.as_u64().expect("an unsigned integer")).expect("a u32")
}

fn ids(v: &Value) -> Vec<Address> {
    v.as_array()
        .expect("a list of ids")
        .iter()
        .map(|id| account(u32_of(id)))
        .collect()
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

fn of_op<'a>(all: &'a [Value], op: &str) -> Vec<&'a Value> {
    all.iter().filter(|r| r["op"] == op).collect()
}

#[test]
fn the_operations_of_v_f5_and_their_counts() {
    let all = records("vf5.jsonl");
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for r in &all {
        assert_eq!(r["class"], "V-F5");
        *counts
            .entry(r["op"].as_str().expect("op").to_owned())
            .or_default() += 1;
    }
    let want: BTreeMap<String, usize> = VF5_OPS
        .iter()
        .map(|(op, n)| ((*op).to_owned(), *n))
        .collect();
    assert_eq!(counts, want);
}

#[test]
fn every_election_check_record() {
    let all = records("vf5.jsonl");
    let ops = of_op(&all, "election_check");
    assert_eq!(ops.len(), 54);
    for r in ops {
        let i = &r["input"];
        let p = params_of(&i["params"]);
        let pending = i["pending"].as_bool().expect("pending").then_some(Pending {
            election_height: 1,
            leaving: account(u32::MAX),
            entering: account(u32::MAX - 1),
        });
        let jailed: BTreeSet<Address> = ids(&i["jailed"]).into_iter().collect();
        let eligible: BTreeSet<Address> = ids(&i["eligible"]).into_iter().collect();
        let got = election_check(
            u32_of(&i["round"]),
            &p,
            &ids(&i["ranking"]),
            &ids(&i["seated"]),
            &jailed,
            &eligible,
            pending.as_ref(),
        )
        .change();
        let want = match &r["output"]["change"] {
            Value::Null => None,
            pair => {
                let pair = ids(pair);
                assert_eq!(pair.len(), 2);
                Some((pair[0], pair[1]))
            }
        };
        assert_eq!(got, want, "{}", r["note"]);
    }
}

#[test]
fn every_one_seat_record() {
    let all = records("vf5.jsonl");
    let ops = of_op(&all, "one_seat");
    assert_eq!(ops.len(), 8);
    for r in ops {
        let i = &r["input"];
        let per = u8::try_from(u32_of(&i["seats_per_change"])).expect("a u8");
        let got = one_seat_ok(&ids(&i["old"]), &ids(&i["new"]), per);
        assert_eq!(Some(got), r["output"]["ok"].as_bool(), "{}", r["note"]);
    }
}

#[test]
fn every_takes_effect_record() {
    let all = records("vf5.jsonl");
    let ops = of_op(&all, "takes_effect");
    assert_eq!(ops.len(), 39);
    for r in ops {
        let i = &r["input"];
        let pending = Pending {
            election_height: u32_of(&i["election_height"]),
            leaving: account(1),
            entering: account(2),
        };
        let got = takes_effect(
            &pending,
            u32_of(&i["finalized_at_parent"]),
            i["at_round_start"].as_bool().expect("at_round_start"),
        );
        assert_eq!(Some(got), r["output"]["effect"].as_bool(), "{}", r["note"]);
    }
}

#[test]
fn every_sequence_next_record() {
    let all = records("vf5.jsonl");
    let ops = of_op(&all, "sequence_next");
    assert_eq!(ops.len(), 4);
    for r in ops {
        let sequence = r["input"]["sequence"].as_u64().expect("a sequence");
        let got = u32::try_from(sequence)
            .ok()
            .and_then(|s| next_sequence(s).ok());
        match r["output"]["result"].as_str() {
            Some("ok") => assert_eq!(
                got.map(u64::from),
                r["output"]["next"].as_u64(),
                "{}",
                r["note"]
            ),
            _ => assert_eq!(got, None, "{}", r["note"]),
        }
    }
}
