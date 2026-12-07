//! The V-F5 `set_world` records (`tools/finality-ref/vectors/vf5.jsonl`) against the set-change
//! world driver built on `heartwood-finality` (`lockstep/gate_world.rs`).
//!
//! Both apply the evidence of a round after that round's effect and check, as the specification
//! says (`docs/finality.md` sections 9.3 and 11: a check reads the state before its round's opening
//! block). Every record is replayed, output for output.

use std::fs;
use std::path::Path;

use heartwood_difftest::lockstep::gate_world::{Gate, run_world, world_of};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The `set_world` records of the file.
const SET_WORLD: usize = 239;

fn set_world_records() -> Vec<Value> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../finality-ref/vectors");
    let manifest: Value =
        serde_json::from_slice(&fs::read(dir.join("manifest.json")).expect("the manifest"))
            .expect("JSON");
    let bytes = fs::read(dir.join("vf5.jsonl")).expect("vf5");
    let sum: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        manifest["files"]["vf5.jsonl"]["sha256"].as_str(),
        Some(sum.as_str())
    );
    String::from_utf8(bytes)
        .expect("UTF-8")
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("a record"))
        .filter(|r| r["op"] == "set_world")
        .collect()
}

#[test]
fn every_set_world_record_is_replayed_output_for_output() {
    let records = set_world_records();
    assert_eq!(records.len(), SET_WORLD);
    for (index, record) in records.iter().enumerate() {
        let world = world_of(&record["input"]).expect("a world");
        let got = run_world(&world, Gate::Final).expect("the world runs");
        assert_eq!(got, record["output"], "set_world record {index}");
    }
}
