//! The finality vector classes V-F1 to V-F7 (`tools/finality-ref/vectors`, written by the Python
//! reference from `docs/finality.md`): the loader of the stage's first gate.
//!
//! The classes are read here as data. The files must be those the manifest names, with the byte
//! length and SHA-256 it records; every line is one JSON record `{class, op, input, output, note}`
//! of the class its file names; and the count of records of every operation is the one written
//! down below, so that a class cannot lose or gain a record without this file changing. The Rust
//! side of the finality rules does not exist yet; each class is run against it at the milestone
//! that brings the code (V-F1 at the first activation, V-F2 to V-F4 at the second, V-F5 at the
//! third, V-F6 and V-F7 at the hardening step).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};

const FORMAT: &str = "heartwood-vectors/2";

/// The records of each operation of each class, as the stored files hold them today.
const EXPECTED: &[(&str, &[(&str, usize)])] = &[
    (
        "V-F1",
        &[
            ("activation_effective", 400),
            ("activation_effective_gap", 49),
            ("attestation_valid", 400),
            ("block_round", 400),
            ("opens_round", 400),
            ("opens_round_gap", 42),
            ("reliability_across_a1", 60),
            ("round_first_slot", 37),
            ("round_of_slot", 400),
            ("round_of_slot_edge", 28),
        ],
    ),
    (
        "V-F2",
        &[
            ("fields_zero", 10),
            ("header_decode", 20),
            ("header_encode", 200),
            ("header_validity", 84),
            ("set_hash_trace", 3),
            ("validator_set_hash", 10),
        ],
    ),
    (
        "V-F3",
        &[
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
        ],
    ),
    (
        "V-F4",
        &[
            ("contradicting", 300),
            ("evidence_decode", 40),
            ("evidence_structure", 3),
            ("forge_decision", 91),
        ],
    ),
    (
        "V-F5",
        &[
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
        ],
    ),
    ("V-F6", &[("proof_size", 3), ("verify_proof", 574)]),
    (
        "V-F7",
        &[
            ("anchor_bound", 26),
            ("application_decision", 52),
            ("checkpoint", 24),
            ("confirm_record", 20),
            ("convert_format_2", 9),
            ("crossing", 32),
            ("due_records", 36),
            ("install_listed", 16),
            ("install_refusals", 24),
            ("reanchor", 6),
            ("record_check", 20),
            ("recovery_chain", 37),
            ("recovery_decide", 48),
            ("recovery_hash", 24),
            ("recovery_shape", 24),
            ("recovery_world", 52),
            ("restart_check", 152),
        ],
    ),
];

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../finality-ref/vectors")
}

fn hex_sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// One loaded class: its records in file order.
struct Class {
    name: String,
    records: Vec<Value>,
}

fn manifest() -> Value {
    let bytes = fs::read(dir().join("manifest.json")).expect("the manifest is there");
    serde_json::from_slice(&bytes).expect("the manifest is JSON")
}

fn load() -> BTreeMap<String, Class> {
    let manifest = manifest();
    assert_eq!(manifest["format"], FORMAT);
    let files = manifest["files"]
        .as_object()
        .expect("the manifest lists files");
    let mut out = BTreeMap::new();
    for (name, entry) in files {
        assert!(
            Path::new(name)
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_))),
            "{name}: a name outside the directory"
        );
        let bytes = fs::read(dir().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            entry["bytes"].as_u64(),
            Some(bytes.len() as u64),
            "{name}: the length differs from the manifest's"
        );
        assert_eq!(
            entry["sha256"].as_str(),
            Some(hex_sha256(&bytes).as_str()),
            "{name}: the SHA-256 differs from the manifest's"
        );
        let text = String::from_utf8(bytes).unwrap_or_else(|_| panic!("{name}: not UTF-8"));
        let stem = name.strip_suffix(".jsonl").expect("a class file is .jsonl");
        let n: usize = stem
            .strip_prefix("vf")
            .and_then(|d| d.parse().ok())
            .unwrap_or_else(|| panic!("{name}: not a class file name"));
        let class = format!("V-F{n}");
        let mut records = Vec::new();
        for (i, line) in text.lines().enumerate() {
            let record: Value =
                serde_json::from_str(line).unwrap_or_else(|e| panic!("{name}:{}: {e}", i + 1));
            assert_eq!(record["class"], class.as_str(), "{name}:{}", i + 1);
            assert!(record["op"].is_string(), "{name}:{}: no op", i + 1);
            assert!(record["input"].is_object(), "{name}:{}: no input", i + 1);
            assert!(record["output"].is_object(), "{name}:{}: no output", i + 1);
            assert!(record["note"].is_string(), "{name}:{}: no note", i + 1);
            assert_eq!(
                record.as_object().map(|o| o.len()),
                Some(5),
                "{name}:{}",
                i + 1
            );
            records.push(record);
        }
        assert_eq!(
            entry["records"].as_u64(),
            Some(records.len() as u64),
            "{name}: the record count differs from the manifest's"
        );
        out.insert(
            class.clone(),
            Class {
                name: class,
                records,
            },
        );
    }
    out
}

#[test]
fn the_manifest_lists_the_seven_classes_and_every_file_in_the_directory() {
    let manifest = manifest();
    let listed: Vec<&str> = manifest["files"]
        .as_object()
        .expect("files")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        listed,
        [
            "vf1.jsonl",
            "vf2.jsonl",
            "vf3.jsonl",
            "vf4.jsonl",
            "vf5.jsonl",
            "vf6.jsonl",
            "vf7.jsonl"
        ]
    );
    // A vector file the manifest does not list is a file nobody checked.
    for entry in fs::read_dir(dir()).expect("the directory").flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(
            name == "manifest.json" || listed.contains(&name.as_str()),
            "{name}: not in the manifest"
        );
    }
    // The notes on provisional content name listed files.
    for name in manifest["provisional"]
        .as_object()
        .expect("provisional")
        .keys()
    {
        assert!(listed.contains(&name.as_str()), "{name}: not a listed file");
    }
}

#[test]
fn every_record_of_every_class_loads_and_the_counts_per_operation_are_the_written_ones() {
    let classes = load();
    assert_eq!(classes.len(), EXPECTED.len());
    let mut total = 0;
    for (name, ops) in EXPECTED {
        let class = &classes[*name];
        assert_eq!(class.name, *name);
        let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
        for record in &class.records {
            *seen.entry(record["op"].as_str().expect("op")).or_default() += 1;
        }
        let want: BTreeMap<&str, usize> = ops.iter().copied().collect();
        assert_eq!(seen, want, "{name}");
        total += class.records.len();
    }
    assert_eq!(total, 6192);
}

// ---------------------------------------------------------------------------------------------
// The forger's record and rules against the stored vectors.
//
// Every `record_check` and `confirm_record` row of V-F7 and every `forge_decision` row of V-F4 is
// run through the forger's own code (`heartwood_forger::signing_record_by_validator` and
// `heartwood_forger::restart`), as stored, and every `checkpoint` row of V-F7 through the release
// checkpoint's reader and check (`heartwood_crypto::Checkpoint`). The recovery record's rows run
// through its reader and its hash (`heartwood_crypto::managers::Recovery`) and through its rules on
// plain values (`heartwood_finality::recovery`, `heartwood_finality::Tally::reanchored`): the
// functions at the end of this file; the two operations of whole worlds with a recovery record run
// through the world driver `lockstep/recovery_world.rs`. The conversion of the earlier files is not
// built on a fresh genesis (the restart rule is the conversion): `V_F7_NOT_RUN` counts and names it.
// ---------------------------------------------------------------------------------------------

use heartwood_crypto::blocks::BlockId;
use heartwood_forger::restart::{
    Decided, Skip, confirm_values, forge_decision, view_is_consistent,
};
use heartwood_forger::seams::Signed;
use heartwood_forger::signing_record_by_validator::SigningRecordByValidator;
use heartwood_primitives::{Address, KeyId};

/// The rows of V-F7 that are not run here, by operation: how many and why.
const V_F7_NOT_RUN: &[(&str, usize, &str)] = &[(
    "convert_format_2",
    9,
    "fresh genesis: no file of the earlier layout is converted, the restart rule is the conversion",
)];

/// A `checkpoint` row: the file of the row's height and block id (its finalized height the same
/// height), read by the production reader, then the verdict on a chain whose block at that height
/// has the row's id, or that has none there yet.
fn run_checkpoint(record: &Value) {
    let input = &record["input"];
    let text = serde_json::json!({
        "height": input["height"],
        "blockId": input["block_id"],
        "finalizedHeight": input["height"],
    })
    .to_string();
    let checkpoint = heartwood_crypto::Checkpoint::load(&text).expect("the row's checkpoint reads");
    let at_height = input["chain_block_id"]
        .as_str()
        .map(|id| BlockId::from_bytes(hex_array(id)));
    assert_eq!(
        checkpoint.check(at_height),
        record["output"]["result"].as_bool(),
        "{input}"
    );
}

fn run_record_check(record: &Value) {
    let input = &record["input"]["record"];
    let output = &record["output"];
    let read = SigningRecordByValidator::from_value(input);
    match (output["ok"].as_bool(), read) {
        (Some(true), Ok(rec)) => {
            // The text of a record that is read is the text the reference writes.
            assert_eq!(
                Some(rec.to_text().as_str()),
                output["text"].as_str(),
                "{input}"
            );
            assert_eq!(rec.check(), Ok(()), "{input}");
        }
        (Some(false), Err(refusal)) => {
            assert_eq!(Some(refusal.reason()), output["reason"].as_str(), "{input}");
        }
        (want, got) => panic!("{input}: the stored verdict {want:?}, the reader {got:?}"),
    }
}

fn optional(value: &Value, what: &str) -> Option<u32> {
    (!value.is_null()).then(|| small(value, what))
}

fn run_confirm_record(record: &Value) {
    let input = &record["input"];
    let values = confirm_values(
        small(&input["own_latest"], "own_latest"),
        small(&input["tip"], "tip"),
        small(&input["expected_mhp"], "expected_mhp"),
        optional(&input["operator_height"], "operator_height"),
        optional(&input["operator_mhp"], "operator_mhp"),
    );
    assert_eq!(
        (values.height, values.prevoted),
        (
            small(&record["output"]["height"], "height"),
            small(&record["output"]["mhp"], "mhp")
        ),
        "{input}"
    );
}

fn run_forge_decision(record: &Value) {
    let input = &record["input"];
    let held = match &input["record"] {
        Value::Null => None,
        row => {
            let id = hex_array(row["block_id"].as_str().expect("block_id"));
            Some(SigningRecordByValidator {
                chain_id: 7,
                genesis_hash: [1; 32],
                validator: Address::from_bytes([2; 32]),
                key_id: KeyId([3; 32]),
                last: Signed {
                    height: small(&row["height"], "height"),
                    slot: 0,
                    id: BlockId::from_bytes(id),
                    bytes: vec![1],
                },
                max_height_previously_forged: small(&row["mhpf"], "mhpf"),
                max_height_prevoted: small(&row["mhp"], "mhp"),
                // A record whose bound is above its block's height is a confirmed one.
                confirmed_at: (small(&row["mhpf"], "mhpf") > small(&row["height"], "height"))
                    .then(|| small(&row["height"], "height")),
            })
        }
    };
    let (height, view) = (
        small(&input["height"], "height"),
        small(&input["view_mhp"], "view_mhp"),
    );
    // No stored view is at or above its block: the reading of a consistent view holds for them all.
    assert!(view_is_consistent(height, view), "{input}");
    let decided = forge_decision(
        held.as_ref(),
        small(&input["own_latest"], "own_latest"),
        height,
        view,
    );
    let output = &record["output"];
    match (output["decision"].as_str(), decided) {
        (Some("sign"), Ok(Decided { prev, prevoted })) => {
            let want = output["detail"].as_array().expect("the two heights");
            assert_eq!(
                (prev, prevoted),
                (small(&want[0], "prev"), small(&want[1], "mhp")),
                "{input}"
            );
        }
        (Some("skip"), Err(skip)) => {
            assert_eq!(Some(skip.detail()), output["detail"].as_str(), "{input}");
            assert!(matches!(
                skip,
                Skip::PreviousForgedNotBelowHeight { .. } | Skip::PrevotedDecreased { .. }
            ));
        }
        (want, got) => panic!("{input}: the stored decision {want:?}, the forger {got:?}"),
    }
}

fn hex_array(text: &str) -> [u8; 32] {
    heartwood_primitives::hex::decode_array::<32>(text).expect("64 hexadecimal digits")
}

#[test]
fn the_v_f7_record_rows_and_the_v_f4_forge_decision_rows_equal_the_forgers_rules() {
    let classes = load();
    let mut ran: BTreeMap<String, usize> = BTreeMap::new();
    let mut not_run: BTreeMap<String, usize> = BTreeMap::new();
    for record in &classes["V-F7"].records {
        let op = record["op"].as_str().expect("op").to_string();
        match op.as_str() {
            "record_check" => run_record_check(record),
            "confirm_record" => run_confirm_record(record),
            "checkpoint" => run_checkpoint(record),
            "recovery_hash" => run_recovery_hash(record),
            "recovery_shape" => run_recovery_shape(record),
            "install_refusals" => run_install_refusals(record),
            "anchor_bound" => run_anchor_bound(record),
            "reanchor" => run_reanchor(record),
            "application_decision" => run_application_decision(record),
            "due_records" => run_due_records(record),
            "crossing" => run_crossing(record),
            "recovery_decide" => run_recovery_decide(record),
            "restart_check" => run_restart_check(record),
            "install_listed" => run_install_listed(record),
            "recovery_world" => run_recovery_world(record),
            "recovery_chain" => run_recovery_chain(record),
            other => {
                assert!(
                    V_F7_NOT_RUN.iter().any(|(name, ..)| *name == other),
                    "V-F7: an operation nobody classified: {other}"
                );
                *not_run.entry(op).or_default() += 1;
                continue;
            }
        }
        *ran.entry(op).or_default() += 1;
    }
    for record in &classes["V-F4"].records {
        if record["op"] == "forge_decision" {
            run_forge_decision(record);
            *ran.entry("V-F4 forge_decision".to_owned()).or_default() += 1;
        }
    }
    let want_ran: BTreeMap<String, usize> = [
        ("V-F4 forge_decision", 91),
        ("checkpoint", 24),
        ("confirm_record", 20),
        ("record_check", 20),
        ("recovery_hash", 24),
        ("recovery_shape", 24),
        ("install_refusals", 24),
        ("anchor_bound", 26),
        ("reanchor", 6),
        ("application_decision", 52),
        ("due_records", 36),
        ("crossing", 32),
        ("recovery_decide", 48),
        ("restart_check", 152),
        ("install_listed", 16),
        ("recovery_world", 52),
        ("recovery_chain", 37),
    ]
    .into_iter()
    .map(|(name, count)| (name.to_owned(), count))
    .collect();
    assert_eq!(ran, want_ran);
    let want_not_run: BTreeMap<String, usize> = V_F7_NOT_RUN
        .iter()
        .map(|(name, count, _)| ((*name).to_owned(), *count))
        .collect();
    assert_eq!(not_run, want_not_run);
}

// ---------------------------------------------------------------------------------------------
// V-F1 against the Rust slot scheme (`heartwood_kernel::RoundScheme`).
//
// The rows that describe a chain on the fresh-genesis path are run. The rows that describe the
// in-place transition (heights before the first activation counted by height, the activation
// block's slot as the origin) and the rows of rules that belong to a later group are counted and
// named, never skipped without a count: `V_F1_NOT_RUN` lists them with the reason.
// ---------------------------------------------------------------------------------------------

use heartwood_kernel::{RoundScheme, SlotOrigin};

/// The rows of V-F1 that are not run here, by operation: how many and why. The in-place
/// transition is not built (the fresh genesis is the first shape); the reliability figures run in
/// the indexer's tests. The attestation rows run against the node's round by slot.
const V_F1_NOT_RUN: &[(&str, usize, &str)] = &[
    (
        "block_round",
        398,
        "in-place transition: a1_height above 1, the heights before it are counted by height",
    ),
    (
        "opens_round",
        395,
        "in-place transition: a1_height above 1, the heights before it are counted by height",
    ),
    (
        "reliability_across_a1",
        60,
        "the reliability figures run in the indexer's tests (reliability_a1_vectors: 49 of the 60; the 11 with a gap of empty slots before the activation block need the in-place transition rule)",
    ),
];

fn number(value: &Value, what: &str) -> u64 {
    value
        .as_u64()
        .unwrap_or_else(|| panic!("{what}: not an unsigned number: {value}"))
}

fn small(value: &Value, what: &str) -> u32 {
    u32::try_from(number(value, what)).unwrap_or_else(|_| panic!("{what}: not a u32: {value}"))
}

fn pairs(value: &Value, what: &str) -> Vec<(u32, u32)> {
    value
        .as_array()
        .unwrap_or_else(|| panic!("{what}: not a list"))
        .iter()
        .map(|pair| {
            (
                small(&pair[0], "chain height"),
                small(&pair[1], "chain slot"),
            )
        })
        .collect()
}

/// The reason the reference gives for a refusal, from the slot or round and the origin.
fn refusal_reason(below: bool) -> &'static str {
    if below { "before_origin" } else { "overflow" }
}

fn scheme_of(input: &Value) -> (RoundScheme, u32) {
    let scheme = RoundScheme::by_slot(SlotOrigin {
        slot: small(&input["origin"], "origin"),
        round: small(&input["first_round"], "first_round"),
    });
    (scheme, small(&input["n"], "n"))
}

fn run_round_of_slot(record: &Value, edge: bool) {
    let input = &record["input"];
    let (scheme, n) = scheme_of(input);
    let origin = number(&input["origin"], "origin");
    let slot = number(&input["slot"], "slot");
    let output = &record["output"];
    // A slot outside the u32 range is not a slot of this tree: the reference refuses it as an
    // overflow, and the Rust side has no value to give it. The edge row with slot 2^32 + 1 is
    // the one such row: it is counted as run, and only the reference's reason is checked for it.
    let rust_slot = u32::try_from(slot).ok();
    match output.get("refused").and_then(Value::as_str) {
        Some(reason) => {
            assert!(edge, "{input}: a refusal outside the edge rows");
            let Some(rust_slot) = rust_slot else {
                assert_eq!(reason, "overflow", "{input}");
                return;
            };
            assert_eq!(scheme.round_of_slot(rust_slot, n), None, "{input}");
            assert_eq!(reason, refusal_reason(slot < origin), "{input}");
            if slot < origin {
                assert_eq!(scheme.producer_index(rust_slot, n), None, "{input}");
            }
        }
        None => {
            let rust_slot = rust_slot.unwrap_or_else(|| panic!("{input}: slot above u32"));
            assert_eq!(
                scheme.round_of_slot(rust_slot, n),
                Some(small(&output["round"], "round")),
                "{input}"
            );
            assert_eq!(
                scheme.producer_index(rust_slot, n),
                Some(small(&output["producer_index"], "producer_index")),
                "{input}"
            );
            // The first slot of the round plus the index is the slot itself.
            let round = small(&output["round"], "round");
            let first = scheme.first_slot_of_round(round, n).expect("a first slot");
            assert_eq!(
                u64::from(first) + number(&output["producer_index"], "producer_index"),
                slot,
                "{input}"
            );
        }
    }
}

fn run_round_first_slot(record: &Value) {
    let input = &record["input"];
    let (scheme, n) = scheme_of(input);
    let round = small(&input["round"], "round");
    let got = scheme.first_slot_of_round(round, n);
    let output = &record["output"];
    match output.get("refused").and_then(Value::as_str) {
        Some(reason) => {
            assert_eq!(got, None, "{input}");
            assert_eq!(
                reason,
                if round < small(&input["first_round"], "first_round") {
                    "before_first_round"
                } else {
                    "overflow"
                },
                "{input}"
            );
        }
        None => assert_eq!(
            got,
            Some(small(&output["first_slot"], "first_slot")),
            "{input}"
        ),
    }
}

/// A chain of `(height, slot)` on a fresh genesis (origin slot 0, the first round as the row
/// says): the flags that say which block opens a round, and the round of each block.
fn flags_and_rounds(scheme: &RoundScheme, n: u32, chain: &[(u32, u32)]) -> (Vec<u8>, Vec<u32>) {
    let mut parent = None;
    let (mut flags, mut rounds) = (Vec::new(), Vec::new());
    for &(_, slot) in chain {
        flags.push(u8::from(
            scheme.opens_round(n, parent, slot).expect("a round"),
        ));
        rounds.push(scheme.round_of_slot(slot, n).expect("a round"));
        parent = Some(slot);
    }
    (flags, rounds)
}

fn fresh_scheme(input: &Value) -> RoundScheme {
    assert_eq!(input["fresh_genesis"], Value::Bool(true), "{input}");
    assert_eq!(number(&input["parent_round"], "parent_round"), 0, "{input}");
    RoundScheme::by_slot(SlotOrigin {
        slot: 0,
        round: small(&input["origin_round"], "origin_round"),
    })
}

fn run_activation(record: &Value) {
    let input = &record["input"];
    let scheme = fresh_scheme(input);
    let chain = pairs(&input["chain"], "chain");
    let got = scheme
        .activation_effective_height(
            small(&input["n"], "n"),
            small(&input["activation"], "activation"),
            None,
            chain,
        )
        .expect("a round for every slot");
    let want = record["output"]["effective_height"].as_u64().map(|h| {
        u32::try_from(h).unwrap_or_else(|_| panic!("{input}: an effective height above u32"))
    });
    assert_eq!(got, want, "{input}");
}

fn run_opens_round_gap(record: &Value) {
    let input = &record["input"];
    let scheme = fresh_scheme(input);
    let chain = pairs(&input["chain"], "chain");
    let (flags, rounds) = flags_and_rounds(&scheme, small(&input["n"], "n"), &chain);
    let want_flags: Vec<u8> = record["output"]["opens"]
        .as_array()
        .expect("opens")
        .iter()
        .map(|flag| u8::try_from(number(flag, "flag")).expect("a flag"))
        .collect();
    let want_rounds: Vec<u32> = record["output"]["rounds"]
        .as_array()
        .expect("rounds")
        .iter()
        .map(|round| small(round, "round"))
        .collect();
    assert_eq!((flags, rounds), (want_flags, want_rounds), "{input}");
}

/// A row of `attestation_valid`: an attestation of `attested_round` is valid while the node is in
/// `current_round` exactly when the node's round is the named round or the next. The node is a
/// chain by slot from the genesis block (53 seats): its tip is a block of the slot `current_round`
/// starts in, at a position in the round that the row's index chooses, and the node's round is
/// read from that tip (`node_round`), so the rule is run through the round of the tip's slot and
/// not through a number given to it.
fn run_attestation_valid(record: &Value, index: usize) {
    use heartwood_crypto::{Milestones, Network};
    use heartwood_p2p::attestation::{in_window, node_round};
    use heartwood_p2p::testing::server::FakeChain;
    let input = &record["input"];
    let (attested, current) = (
        small(&input["attested_round"], "attested_round"),
        small(&input["current_round"], "current_round"),
    );
    let network = Network::load(
        &serde_json::json!({
            "name": "devnet", "chainId": 27_668, "hrp": "tice",
            "genesisHash": "ab".repeat(32), "epoch": "2026-01-01T00:00:00Z",
        })
        .to_string(),
    )
    .expect("a network");
    let milestones = Milestones::load(
        &serde_json::json!({"milestones": [{
            "height": 1, "activeValidators": 53, "blockTime": 8, "finality.roundsBySlot": true,
        }]})
        .to_string(),
        network.hrp,
    )
    .expect("milestones by slot");
    // The fake chain's tip is in the slot equal to its height: an offset of 1 to 52 slots past
    // the first slot of the round.
    let offset = u32::try_from(1 + index % 52).expect("an offset");
    let height = (current - 1) * 53 + offset;
    let chain = FakeChain::at(height, milestones, network).expect("a chain");
    assert_eq!(node_round(&chain), u64::from(current), "{input}");
    assert_eq!(
        in_window(node_round(&chain), attested),
        record["output"]["valid"] == Value::Bool(true),
        "{input}"
    );
}

/// The rows of `block_round` and `opens_round` with `a1_height` 1 are rounds by slot from the
/// first block: the origin is the activation block's slot and the first round is 1.
fn one_height_scheme(input: &Value) -> Option<RoundScheme> {
    (number(&input["a1_height"], "a1_height") == 1).then(|| {
        RoundScheme::by_slot(SlotOrigin {
            slot: small(&input["a1_slot"], "a1_slot"),
            round: 1,
        })
    })
}

fn run_block_round(record: &Value) -> bool {
    let input = &record["input"];
    let Some(scheme) = one_height_scheme(input) else {
        return false;
    };
    assert_eq!(
        scheme.round_of_slot(small(&input["slot"], "slot"), small(&input["n"], "n")),
        Some(small(&record["output"]["round"], "round")),
        "{input}"
    );
    true
}

fn run_opens_round(record: &Value) -> bool {
    let input = &record["input"];
    let Some(scheme) = one_height_scheme(input) else {
        return false;
    };
    assert_eq!(number(&input["parent_round"], "parent_round"), 0, "{input}");
    let chain = pairs(&input["chain"], "chain");
    let (flags, _) = flags_and_rounds(&scheme, small(&input["n"], "n"), &chain);
    let want: Vec<u8> = record["output"]["opens"]
        .as_array()
        .expect("opens")
        .iter()
        .map(|flag| u8::try_from(number(flag, "flag")).expect("a flag"))
        .collect();
    assert_eq!(flags, want, "{input}");
    true
}

#[test]
fn the_v_f1_rows_of_the_fresh_genesis_path_equal_the_rust_slot_scheme_and_the_rest_are_counted() {
    let classes = load();
    let mut ran: BTreeMap<String, usize> = BTreeMap::new();
    let mut not_run: BTreeMap<String, usize> = BTreeMap::new();
    for (index, record) in classes["V-F1"].records.iter().enumerate() {
        let op = record["op"].as_str().expect("op").to_string();
        let did = match op.as_str() {
            "round_of_slot" => {
                run_round_of_slot(record, false);
                true
            }
            "round_of_slot_edge" => {
                run_round_of_slot(record, true);
                true
            }
            "round_first_slot" => {
                run_round_first_slot(record);
                true
            }
            "activation_effective" | "activation_effective_gap" => {
                run_activation(record);
                true
            }
            "opens_round_gap" => {
                run_opens_round_gap(record);
                true
            }
            "block_round" => run_block_round(record),
            "opens_round" => run_opens_round(record),
            "attestation_valid" => {
                run_attestation_valid(record, index);
                true
            }
            "reliability_across_a1" => false,
            other => panic!("V-F1: an operation nobody classified: {other}"),
        };
        let counts = if did { &mut ran } else { &mut not_run };
        *counts.entry(op).or_default() += 1;
    }
    let mut report = String::from("V-F1 against RoundScheme\n");
    for (op, count) in &ran {
        let _ = writeln!(report, "  run     {op:26} {count}");
    }
    for (op, count) in &not_run {
        let _ = writeln!(report, "  NOT RUN {op:26} {count}");
    }
    println!("{report}");
    let want_ran: BTreeMap<String, usize> = [
        ("activation_effective", 400),
        ("activation_effective_gap", 49),
        ("attestation_valid", 400),
        ("block_round", 2),
        ("opens_round", 5),
        ("opens_round_gap", 42),
        ("round_first_slot", 37),
        ("round_of_slot", 400),
        ("round_of_slot_edge", 28),
    ]
    .iter()
    .map(|(op, count)| (op.to_string(), *count))
    .collect();
    assert_eq!(ran, want_ran, "{report}");
    let want_not_run: BTreeMap<String, usize> = V_F1_NOT_RUN
        .iter()
        .map(|(op, count, _)| (op.to_string(), *count))
        .collect();
    assert_eq!(not_run, want_not_run, "{report}");
    let total: usize = ran.values().chain(not_run.values()).sum();
    assert_eq!(total, classes["V-F1"].records.len());
}

// ---------------------------------------------------------------------------------------------
// V-F4's evidence objects against `heartwood_finality::evidence`: each canonical object of a
// 249-byte header reads, writes back to its bytes and has the reference's id and structure; each
// stored change of one is refused with the code of that change; each structure record gives the
// reference's verdict. The records of a 217-byte header are counted and not run: the object's
// decoder has no header-length parameter and refuses that length field.
// ---------------------------------------------------------------------------------------------

use heartwood_finality::evidence::{Evidence, EvidenceError, StructureError};
use heartwood_primitives::{ChainIdentity, Hrp};

/// The code each stored change of a canonical object is refused with, by its note.
const V_F4_CHANGES: &[(&str, &str)] = &[
    ("mutation swapped", "evidence_order"),
    ("mutation trailing", "trailing_bytes"),
    ("mutation short", "truncated"),
    ("mutation kind", "evidence_kind"),
    ("mutation len_field", "evidence_header_length"),
];

fn evidence_of(record: &Value) -> Result<Evidence, EvidenceError> {
    let text = record["input"]["bytes"].as_str().expect("bytes");
    Evidence::decode(&heartwood_primitives::hex::decode(text).expect("hex"))
}

#[test]
fn the_v_f4_evidence_objects_are_read_by_the_finality_crate_as_the_reference_reads_them() {
    let classes = load();
    let mut ran: BTreeMap<&str, usize> = BTreeMap::new();
    for record in &classes["V-F4"].records {
        let (input, output) = (&record["input"], &record["output"]);
        let op = record["op"].as_str().expect("op");
        let name = match op {
            "evidence_decode" if input["header_len"] == 217 => "evidence_decode 217 (not run)",
            "evidence_decode" if output["result"] == "ok" => {
                let e = evidence_of(record).expect("a canonical object");
                let chain = ChainIdentity {
                    chain_id: input["chain_id"].as_u64().expect("chain id"),
                    genesis_hash: hex_array(input["genesis_hash"].as_str().expect("genesis")),
                    hrp: Hrp::Tice,
                };
                assert_eq!(hex_of(&e.id(&chain)), output["id"], "{input}");
                assert_eq!(
                    e.encode().len() as u64,
                    output["length"].as_u64().expect("length")
                );
                let kind = e.check_structure(2).expect("the stored objects contradict");
                assert_eq!(format!("{kind:?}"), output["structure"]);
                "evidence_decode ok"
            }
            "evidence_decode" => {
                let note = record["note"].as_str().expect("note");
                let code = V_F4_CHANGES
                    .iter()
                    .find(|(n, _)| *n == note)
                    .map(|(_, c)| *c)
                    .unwrap_or_else(|| panic!("a change nobody classified: {note}"));
                assert_eq!(output["result"], "refused");
                assert_eq!(
                    evidence_of(record).map(|_| ()).map_err(EvidenceError::code),
                    Err(code)
                );
                "evidence_decode refused"
            }
            "evidence_structure" => {
                let e = evidence_of(record).expect("a canonical object");
                let first = u32::try_from(input["first_evidence_height"].as_u64().expect("height"))
                    .expect("a u32");
                let verdict = match e.check_structure(first) {
                    Ok(kind) => format!("{kind:?}"),
                    Err(StructureError::BelowFirstHeight) => {
                        "refused: height below the first evidence height".to_owned()
                    }
                    Err(other) => panic!("{input}: {other:?}"),
                };
                assert_eq!(output["result"], verdict.as_str());
                "evidence_structure"
            }
            _ => continue,
        };
        *ran.entry(name).or_default() += 1;
    }
    let want: BTreeMap<&str, usize> = [
        ("evidence_decode ok", 12),
        ("evidence_decode refused", 20),
        ("evidence_decode 217 (not run)", 8),
        ("evidence_structure", 3),
    ]
    .into_iter()
    .collect();
    assert_eq!(ran, want);
}

fn hex_of(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------------------------
// The recovery record's rows of V-F7 (`docs/finality.md` section 14.2).
// ---------------------------------------------------------------------------------------------

/// The seats of every recovery record of V-F7 (the public networks' `N`).
const RECOVERY_SEATS: u32 = 53;

/// A row's validators as read by the record's reader: `None` when one of them is not 32 bytes of
/// hexadecimal text (the reader refuses such a record).
fn recovery_validators(input: &Value) -> Option<Vec<Address>> {
    (input["validators"].as_array().expect("validators").iter())
        .map(|v| {
            heartwood_primitives::hex::decode_array::<32>(v.as_str().expect("hex"))
                .ok()
                .map(Address::from_bytes)
        })
        .collect()
}

/// A `recovery_hash` row: the record built by the production constructor and its hash.
fn run_recovery_hash(record: &Value) {
    use heartwood_crypto::managers::Recovery;
    let input = &record["input"];
    let output = &record["output"];
    let validators = recovery_validators(input).expect("every validator is 32 bytes");
    let built = Recovery::new(
        small(&input["round"], "round"),
        small(&input["set_id"], "set_id"),
        small(&input["anchor_height"], "anchor_height"),
        BlockId::from_bytes(hex_array(input["anchor_id"].as_str().expect("anchor id"))),
        validators,
        RECOVERY_SEATS,
    );
    assert_eq!(Some(built.is_ok()), output["shape_ok"].as_bool(), "{input}");
    let built = built.expect("a record in shape");
    let genesis = hex_array(input["genesis_hash"].as_str().expect("genesis hash"));
    let chain_id = input["chain_id"].as_u64().expect("chain id");
    assert_eq!(
        Some(hex_of(&built.hash(chain_id, &genesis)).as_str()),
        output["hash"].as_str(),
        "{input}"
    );
    // Its canonical text reads back to the same record.
    assert_eq!(
        Recovery::decode(built.encode().as_bytes(), RECOVERY_SEATS).as_ref(),
        Ok(&built)
    );
}

/// A `recovery_shape` row: the verdict of the shape for 53 seats; a validator that is not 32
/// bytes is refused by the reader before the shape is judged.
fn run_recovery_shape(record: &Value) {
    use heartwood_crypto::managers::recovery::validators_in_shape;
    let input = &record["input"];
    let shape_ok = recovery_validators(input)
        .is_some_and(|validators| validators_in_shape(&validators, RECOVERY_SEATS));
    assert_eq!(
        Some(shape_ok),
        record["output"]["shape_ok"].as_bool(),
        "{input}"
    );
    // The reader judges the same list the same way inside a record.
    let value = serde_json::json!({
        "round": 100, "setId": 1, "anchor": {"height": 1000, "blockId": hex_of(&[0; 32])},
        "validators": input["validators"],
    });
    assert_eq!(
        heartwood_crypto::managers::Recovery::from_value(&value, RECOVERY_SEATS).is_ok(),
        shape_ok,
        "{input}"
    );
}

/// A row's list of `[round, set_id]` pairs.
fn record_ids(value: &Value) -> Vec<heartwood_finality::recovery::RecordId> {
    (value.as_array().expect("a list of records").iter())
        .map(|pair| heartwood_finality::recovery::RecordId {
            round: small(&pair[0], "round"),
            set_id: small(&pair[1], "set_id"),
        })
        .collect()
}

/// An `install_refusals` row: the record built by the production constructor, the facts as
/// stored, the refusals in their order.
fn run_install_refusals(record: &Value) {
    // The reference's records have no accounts and no registration check: every listed account
    // is registered.
    run_install(record, RECOVERY_SEATS, true);
}

/// An `install_listed` row: the installation checks with the check of the listed accounts (the
/// last, on a synced node only), on a chain of the row's seats.
fn run_install_listed(record: &Value) {
    let input = &record["input"];
    let listed = input["listed_registered"].as_bool().expect("listed");
    run_install(record, small(&input["seats"], "seats"), listed);
}

fn run_install(record: &Value, seats: u32, listed_registered: bool) {
    use heartwood_finality::recovery::{InstallFacts, install_refusals};
    let input = &record["input"];
    let built = heartwood_crypto::managers::Recovery::new(
        small(&input["round"], "round"),
        small(&input["set_id"], "set_id"),
        small(&input["anchor_height"], "anchor_height"),
        BlockId::from_bytes(hex_array(input["anchor_id"].as_str().expect("anchor id"))),
        recovery_validators(input).expect("every validator is 32 bytes"),
        seats,
    )
    .expect("a record in shape");
    let facts = InstallFacts {
        synced: input["synced"].as_bool().expect("synced"),
        current_sequence: small(&input["current_sequence"], "current_sequence"),
        finalized_round: small(&input["finalized_round"], "finalized_round"),
        release_finalized_height: small(&input["release_finalized_height"], "release height"),
        local_finalized_height: small(&input["local_finalized_height"], "local height"),
        anchor_id_at_height: (input["anchor_id_at_height"].as_str())
            .map(|id| BlockId::from_bytes(hex_array(id))),
        conflicting_finalized: input["conflicting_finalized"]
            .as_bool()
            .expect("conflicting"),
        release_round: small(&input["release_round"], "release_round"),
        listed_registered,
    };
    let got: Vec<&str> = install_refusals(&built, seats, &facts)
        .into_iter()
        .map(|refusal| refusal.code())
        .collect();
    let want: Vec<&str> = (record["output"]["refusals"]
        .as_array()
        .expect("refusals")
        .iter())
    .map(|code| code.as_str().expect("a code"))
    .collect();
    assert_eq!(got, want, "{input}");
}

/// An `anchor_bound` row.
fn run_anchor_bound(record: &Value) {
    let input = &record["input"];
    let mhps: Vec<u32> = (input["survivor_mhps"].as_array().expect("MHPs").iter())
        .map(|mhp| small(mhp, "mhp"))
        .collect();
    assert_eq!(
        Some(heartwood_finality::recovery::anchor_bound_ok(
            small(&input["anchor_height"], "anchor_height"),
            &mhps
        )),
        record["output"]["ok"].as_bool(),
        "{input}"
    );
}

/// The account standing for a vector's validator integer: the integer big-endian in the last
/// four bytes (the finality vectors' convention).
fn vector_account(id: u32) -> Address {
    let mut bytes = [0u8; 32];
    bytes[28..].copy_from_slice(&id.to_be_bytes());
    Address::from_bytes(bytes)
}

fn vector_id(address: &Address) -> Option<u32> {
    let bytes = address.as_bytes();
    if bytes[..28].iter().any(|b| *b != 0) {
        return None;
    }
    Some(u32::from_be_bytes(bytes[28..].try_into().ok()?))
}

fn vector_members(value: &Value) -> Vec<Address> {
    (value.as_array().expect("members").iter())
        .map(|m| vector_account(small(m, "member")))
        .collect()
}

/// A `reanchor` row: a tally anchored at the old finalized height with its tip at the old tip,
/// re-anchored at the row's anchor for the new members; the heights and the state digest of the
/// result, or the refusal.
fn run_reanchor(record: &Value) {
    use heartwood_finality::{Params, Tally, threshold};
    let input = &record["input"];
    let output = &record["output"];
    let p = &input["params"];
    let seats = u8::try_from(small(&p["seats"], "seats")).expect("seats fit a u8");
    let params = Params {
        seats,
        threshold: threshold(seats),
        reach: small(&p["reach"], "reach"),
        round_slots: small(&p["round_slots"], "round_slots"),
        election_check_rounds: small(&p["election_check_rounds"], "election_check_rounds"),
        seats_per_change: 1,
        stall_alert_rounds: small(&p["stall_alert_rounds"], "stall_alert_rounds"),
        stall_pause_rounds: small(&p["stall_pause_rounds"], "stall_pause_rounds"),
        jail_election_checks: small(&p["jail_election_checks"], "jail_election_checks"),
        withheld_rounds: small(&p["withheld_rounds"], "withheld_rounds"),
    };
    let finalized = small(&input["old_finalized"], "old_finalized");
    let tip = small(&input["old_tip"], "old_tip");
    // The old tally: anchored at the finalized height with its tip at the old tip and no header
    // applied (the reference's `Tally.anchored(..., tip=tip)`).
    let old =
        Tally::anchored_below_tip(&params, finalized, &vector_members(&input["members"]), tip)
            .expect("the old tally");
    let anchor = small(&input["anchor_height"], "anchor_height");
    match (
        output["result"].as_str(),
        old.reanchored(anchor, &vector_members(&input["new_members"])),
    ) {
        (Some("ok"), Ok(new)) => {
            assert_eq!(
                (
                    new.finalized_height(),
                    new.expected_max_height_prevoted(),
                    new.tip()
                ),
                (
                    small(&output["finalized"], "finalized"),
                    small(&output["expected"], "expected"),
                    small(&output["tip"], "tip")
                ),
                "{input}"
            );
            let digest = new
                .vector_digest(vector_id)
                .expect("every account an integer");
            assert_eq!(
                Some(&hex_of(&digest)[..16]),
                output["digest"].as_str(),
                "{input}"
            );
        }
        (Some("refused"), Err(error)) => {
            assert_eq!(
                error,
                heartwood_finality::TallyError::AnchorOutOfRange,
                "{input}"
            );
        }
        (want, got) => panic!("{input}: the stored result {want:?}, the tally {got:?}"),
    }
}

/// An `application_decision` row: the decision with every listed account registered (the
/// reference's record names no account).
fn run_application_decision(record: &Value) {
    use heartwood_finality::recovery::{Decision, DueRecord, decide};
    let input = &record["input"];
    let due = DueRecord {
        set_id: small(&input["set_id"], "set_id"),
        anchor_height: small(&input["anchor_height"], "anchor_height"),
        anchor_is_ancestor: input["anchor_is_ancestor"].as_bool().expect("ancestry"),
        listed_registered: true,
    };
    let decision = decide(
        &due,
        small(&input["parent_finalized"], "parent_finalized"),
        small(&input["parent_sequence"], "parent_sequence"),
    );
    let name = match decision {
        Decision::Apply => "apply",
        Decision::Void => "void",
        Decision::Reject(_) => "reject",
    };
    assert_eq!(Some(name), record["output"]["decision"].as_str(), "{input}");
}

/// A `due_records` row: the due records in their order, in the reference's form and, where the
/// row's decided records are exactly those at or below some parent round, by the chain.
fn run_due_records(record: &Value) {
    use heartwood_finality::recovery::{due_at, due_records};
    let input = &record["input"];
    let records = record_ids(&input["records"]);
    let applied = record_ids(&input["applied"]);
    let block_round = small(&input["block_round"], "block_round");
    let due = due_records(&records, block_round, &applied);
    assert_eq!(due, record_ids(&record["output"]["due"]), "{input}");
    if applied.is_empty() {
        // Nothing decided: a parent of round 0 (no record lies at or below it).
        assert_eq!(due_at(&records, 0, block_round), due, "{input}");
    }
}

/// A `crossing` row: the records due at a block of the row's round on a parent of the row's round.
fn run_crossing(record: &Value) {
    use heartwood_finality::recovery::due_at;
    let input = &record["input"];
    let due = due_at(
        &record_ids(&input["records"]),
        small(&input["parent_round"], "parent_round"),
        small(&input["block_round"], "block_round"),
    );
    assert_eq!(due, record_ids(&record["output"]["due"]), "{input}");
}

/// A `recovery_decide` row: the decisions of the records due at one block, in order, each on the
/// state the earlier ones left; the list ends with the first record that is not applicable. The
/// caller's fact of the ancestry is the row's with the bound of the parent's height (an anchor
/// above the parent is never an ancestor), as the state gives it to the rule.
fn run_recovery_decide(record: &Value) {
    use heartwood_finality::recovery::{Decision, DueRecord, NotApplicable, decide_in_order};
    let input = &record["input"];
    let parent_height = small(&input["parent_height"], "parent_height");
    let due: Vec<DueRecord> = (input["due"].as_array().expect("due").iter())
        .map(|row| {
            let anchor_height = small(&row["anchor_height"], "anchor_height");
            DueRecord {
                set_id: small(&row["set_id"], "set_id"),
                anchor_height,
                anchor_is_ancestor: row["anchor_is_ancestor"].as_bool().expect("ancestor")
                    && anchor_height <= parent_height,
                listed_registered: row["listed_registered"].as_bool().expect("listed"),
            }
        })
        .collect();
    let decided = decide_in_order(
        &due,
        small(&input["parent_finalized"], "parent_finalized"),
        small(&input["parent_sequence"], "parent_sequence"),
    );
    let name = |decision: &Decision| match decision {
        Decision::Apply => ("apply", None),
        Decision::Void => ("void", None),
        Decision::Reject(_) => unreachable!("a reject ends the list"),
    };
    let reason = |why: NotApplicable| match why {
        NotApplicable::SequenceNotAbove => "sequence_not_above",
        NotApplicable::AnchorNotAncestor => "anchor_not_ancestor",
        NotApplicable::ListedNotRegistered => "listed_not_registered",
    };
    let want: Vec<(&str, Option<&str>)> = (record["output"]["decisions"]
        .as_array()
        .expect("decisions")
        .iter())
    .map(|row| (row[0].as_str().expect("a decision"), row[1].as_str()))
    .collect();
    let (rejected, got): (bool, Vec<(&str, Option<&str>)>) = match &decided {
        Ok(all) => (false, all.iter().map(name).collect()),
        Err((index, why)) => {
            // The records before the refused one were decided on the same states.
            let before = decide_in_order(
                due.get(..*index).expect("the records before it"),
                small(&input["parent_finalized"], "parent_finalized"),
                small(&input["parent_sequence"], "parent_sequence"),
            )
            .expect("the records before a refused one are decided");
            let mut rows: Vec<(&str, Option<&str>)> = before.iter().map(name).collect();
            rows.push(("reject", Some(reason(*why))));
            (true, rows)
        }
    };
    assert_eq!(got, want, "{input}");
    assert_eq!(rejected, want.last().is_some_and(|row| row.0 == "reject"));
}

/// A `restart_check` row: the decided rows of a store against the records of a release. The row
/// lists every refusal in order; the start answers the first.
fn run_restart_check(record: &Value) {
    use heartwood_finality::recovery::{
        Configured, Decided, RecordId, RestartRefusal, restart_refusal,
    };
    let input = &record["input"];
    let id = |row: &Value| RecordId {
        round: small(&row[0], "round"),
        set_id: small(&row[1], "set_id"),
    };
    let decided: Vec<Decided> = (input["rows"].as_array().expect("rows").iter())
        .map(|row| {
            // The outcome member (1 applied, 2 void) is not read by the comparison.
            assert!(matches!(row[3].as_u64(), Some(1 | 2)), "{row}");
            Decided {
                id: id(row),
                hash: hex_array(row[2].as_str().expect("a hash")),
                height: small(&row[4], "height"),
            }
        })
        .collect();
    let configured: Vec<Configured> = (input["configured"].as_array().expect("configured").iter())
        .map(|row| Configured {
            id: id(row),
            hash: hex_array(row[2].as_str().expect("a hash")),
        })
        .collect();
    let heights: Vec<(u32, Option<u32>)> = (input["first_height_at"].as_array().expect("heights"))
        .iter()
        .map(|row| (small(&row[0], "round"), optional(&row[1], "height")))
        .collect();
    let first_height_at = |round: u32| {
        (heights.iter())
            .find(|(at, _)| *at == round)
            .and_then(|(_, height)| *height)
    };
    let got = restart_refusal(
        &decided,
        &configured,
        small(&input["tip_round"], "tip_round"),
        first_height_at,
    )
    .map(|refusal| match refusal {
        RestartRefusal::Changed { id, height } => ("changed", id, Some(height)),
        RestartRefusal::NotDecided { id, height } => ("not_decided", id, height),
    });
    let want = (record["output"]["refusals"].as_array().expect("refusals"))
        .first()
        .map(|row| {
            let name = row[0].as_str().expect("a name");
            let at = RecordId {
                round: small(&row[1], "round"),
                set_id: small(&row[2], "set_id"),
            };
            (name, at, optional(&row[3], "height"))
        });
    assert_eq!(got, want, "{input}");
}

/// A `recovery_world` row: the world run by the driver on the node's rules (`lockstep/
/// recovery_world.rs`), its rows, log, refusal and final seated set equal to the row's, and the
/// hash of every record, built by the node's constructor, equal to the row's.
fn run_recovery_world(record: &Value) {
    use heartwood_difftest::lockstep::recovery_world::{run_world, world_of};
    let (input, output) = (&record["input"], &record["output"]);
    let world = world_of(input).expect("a world");
    let run = run_world(&world).expect("the world runs");
    assert_eq!(run.log, output["log"], "{input}: the log");
    assert_eq!(run.refused, output["refused"], "{input}: the refusal");
    let (got, want) = (
        run.rows.as_array().expect("rows"),
        output["rows"].as_array().expect("rows"),
    );
    for (index, (got, want)) in got.iter().zip(want).enumerate() {
        assert_eq!(got, want, "{input}: row {index}");
    }
    assert_eq!(got.len(), want.len(), "{input}: the rows");
    assert_eq!(run.final_seated, output["final_seated"], "{input}");
    let hashes = output["record_hashes"].as_array().expect("hashes");
    assert_eq!(hashes.len(), run.record_hashes.len(), "{input}");
    assert_eq!(hashes.len(), world.records.len(), "{input}");
    for (got, want) in run.record_hashes.iter().zip(hashes) {
        assert_eq!(Some(got.as_str()), want.as_str(), "{input}");
    }
}

/// A `recovery_chain` row: the same world as a chain. The tally record and the rules record after
/// every block, the crossing heights, the tally parts of form 2 (their heights, sizes and
/// hashes: the node's encoding), and the chain taken back through the stored parts by the node's
/// readers to below the first crossing and applied again.
fn run_recovery_chain(record: &Value) {
    use heartwood_difftest::lockstep::recovery_world::{chain_output, run_world, world_of};
    let (input, output) = (&record["input"], &record["output"]);
    let world = world_of(input).expect("a world");
    let run = run_world(&world).expect("the world runs");
    let got = chain_output(&run, &world.params, small(&input["down_to"], "down_to"))
        .expect("the chain reverts and replays");
    for key in [
        "after",
        "crossings",
        "forms",
        "form2_bytes",
        "reverted_to",
        "revert_ok",
        "replay_ok",
    ] {
        assert_eq!(got[key], output[key], "{input}: {key}");
    }
    assert_eq!(&got, output, "{input}");
    assert_eq!(output["revert_ok"], true, "{input}");
    assert_eq!(output["replay_ok"], true, "{input}");
}
