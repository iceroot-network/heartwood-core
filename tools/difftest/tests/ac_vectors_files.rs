//! The candidate vectors of the asset layer (`vectors/ac`) as stored files: the loader's checks and
//! the counts written down.
//!
//! The loader compares every file with the manifest (SHA-256, record count, the minimum of the
//! class, the records of each operation) and the manifest with the specification of the tree. The
//! counts below are those of the stored set, so that a class cannot lose or gain a record, and the
//! records that are never run or run through one entry point only cannot change in number, without
//! this file changing.

use std::collections::BTreeMap;

use heartwood_difftest::scratch::ScratchDir;

use heartwood_difftest::ac_vectors::{
    self, Milestone, Vectors, default_dir, injected, milestone, standin_reason,
};

/// The records of each operation of each class.
const EXPECTED: &[(&str, &[(&str, usize)])] = &[
    (
        "ac-fields",
        &[
            ("fee.addon_bytes", 6),
            ("field.amount_text", 15),
            ("field.decimals", 6),
            ("field.distribution_count", 7),
            ("field.distribution_entry", 17),
            ("field.entry_minimum", 20),
            ("field.exit_amount", 4),
            ("field.flag", 4),
            ("field.name", 185),
            ("field.role", 4),
            ("field.supply", 7),
            ("field.symbol", 26),
            ("field.unlock_slot", 9),
            ("field.unlock_time", 4),
            ("field.uri", 23),
            ("milestone.check", 164),
            ("milestone.params_at", 2),
        ],
    ),
    (
        "ac-bodies",
        &[
            ("body.decode", 1084),
            ("body.encode", 37),
            ("exit.read", 16),
            ("tx.decode", 126),
        ],
    ),
    (
        "ac-ids",
        &[
            ("hash_lock", 6),
            ("id.asset", 45),
            ("id.entry", 48),
            ("id.htlc", 6),
            ("id.offer", 28),
            ("id.offer_change", 8),
            ("id.tx", 12),
            ("id.tx_fee_change", 12),
            ("sm.offer", 56),
            ("tags.registry", 1),
            ("tags.signing_prefix", 1),
        ],
    ),
    (
        "ac-fees",
        &[
            ("fee.allowance", 4),
            ("fee.floor", 74),
            ("fee.surcharge", 39),
            ("fee.swap", 5),
            ("fee.tx", 78),
            ("fee.units", 6),
        ],
    ),
    ("ac-rules", &[("apply", 794), ("replay", 14)]),
    (
        "ac-swap",
        &[
            ("apply", 128),
            ("offer.file", 3),
            ("offer.file_parse", 70),
            ("replay", 4),
        ],
    ),
    (
        "ac-docs",
        &[
            ("list.badge", 5),
            ("list.check", 63),
            ("metadata.check", 122),
            ("metadata.fetch", 4),
        ],
    ),
];

fn stored() -> Vectors {
    Vectors::stored().expect("the stored vectors load and match their manifest")
}

#[test]
fn the_stored_files_match_the_manifest_and_the_counts_written_down() {
    let vectors = stored();
    let found: Vec<(&str, Vec<(&str, usize)>)> = (vectors.classes.iter())
        .map(|class| {
            let ops = class.operations.iter().map(|(op, n)| (op.as_str(), *n));
            (class.name.as_str(), ops.collect())
        })
        .collect();
    let expected: Vec<(&str, Vec<(&str, usize)>)> = (EXPECTED.iter())
        .map(|(class, ops)| (*class, ops.to_vec()))
        .collect();
    assert_eq!(found, expected);
    assert_eq!(vectors.records().count(), 3_402);
    assert_eq!(vectors.setups.len(), 67);
    for class in &vectors.classes {
        assert!(class.records.len() >= class.minimum, "{}", class.name);
    }
}

#[test]
fn a_specification_the_vectors_were_not_generated_from_ends_the_load() {
    // Any other file in the place of the specification: the README of the vectors.
    let error = Vectors::load(&default_dir(), &default_dir().join("README.md"))
        .expect_err("the SHA-256 of the specification differs");
    assert!(error.contains("spec_sha256"), "{error}");
}

#[test]
fn a_directory_named_to_the_runner_is_read_and_a_changed_copy_of_it_is_refused() {
    // The tree's own set read through the named directory is the stored set.
    let named = Vectors::stored_in(&default_dir()).expect("the tree's set");
    assert_eq!(named.signed.is_some(), stored().signed.is_some());
    // A copy with one record's bytes changed fails the manifest's SHA-256 of that file.
    let scratch = ScratchDir::new("ac-vectors-dir").expect("a scratch directory");
    for entry in std::fs::read_dir(default_dir()).expect("the set") {
        let entry = entry.expect("an entry");
        if entry.file_type().expect("a type").is_file() {
            std::fs::copy(entry.path(), scratch.path().join(entry.file_name())).expect("a copy");
        }
    }
    let copy = Vectors::stored_in(scratch.path()).expect("an exact copy is read");
    assert!(
        copy.signed.is_none(),
        "the signed twins are those of the tree only"
    );
    let path = scratch.path().join("ac-fields.jsonl");
    let mut bytes = std::fs::read(&path).expect("a file");
    bytes.push(b'\n');
    std::fs::write(&path, bytes).expect("a change");
    let error = Vectors::stored_in(scratch.path()).expect_err("the changed copy is refused");
    assert!(error.contains("ac-fields.jsonl"), "{error}");
}

#[test]
fn the_stand_in_signature_records_are_forty_six() {
    let vectors = stored();
    let mut held: BTreeMap<&str, usize> = BTreeMap::new();
    for (class, record) in vectors.records() {
        if standin_reason(record).is_some() {
            *held.entry(class).or_default() += 1;
        }
    }
    assert_eq!(held, BTreeMap::from([("ac-rules", 25), ("ac-swap", 21)]));
}

#[test]
fn the_injected_contexts_are_twenty_nine_hash_lock_records_and_no_replay_block_has_one() {
    let vectors = stored();
    let mut ids = Vec::new();
    for (_, record) in vectors.records() {
        let input = &record["input"];
        match record["op"].as_str() {
            Some("apply") if injected(&input["context"]) => {
                let kind = input["transaction"]["kind"].as_str().expect("a kind");
                assert!(matches!(kind, "htlc_claim" | "htlc_refund"), "{kind}");
                ids.push(record["id"].as_str().expect("an id"));
            }
            Some("replay") => {
                for block in input["blocks"].as_array().expect("blocks") {
                    assert!(!injected(block), "{}", record["id"]);
                }
            }
            _ => {}
        }
    }
    assert_eq!(ids.len(), 29);
    assert_eq!(
        (ids.first(), ids.last()),
        (Some(&"ac-rules:215"), Some(&"ac-rules:589"))
    );
}

#[test]
fn the_rule_records_by_milestone_and_the_records_with_a_milestones_member() {
    let vectors = stored();
    let mut by: BTreeMap<(&str, &str, Milestone), usize> = BTreeMap::new();
    let mut with_member = 0;
    for (class, record) in vectors.records() {
        let op = record["op"].as_str().expect("an op");
        let milestone = milestone(class, record, &vectors.setups).expect("a milestone");
        if matches!(op, "apply" | "replay") {
            *by.entry((class, op, milestone)).or_default() += 1;
        }
        with_member += usize::from(record["input"].get("milestones").is_some());
    }
    let ac = Milestone::Ac;
    assert_eq!(
        by,
        BTreeMap::from([
            (("ac-rules", "apply", ac(1)), 300),
            (("ac-rules", "apply", ac(2)), 106),
            (("ac-rules", "apply", ac(3)), 367),
            (("ac-rules", "apply", ac(4)), 21),
            (("ac-rules", "replay", ac(1)), 8),
            (("ac-rules", "replay", ac(2)), 3),
            (("ac-rules", "replay", ac(3)), 3),
            (("ac-swap", "apply", ac(4)), 128),
            (("ac-swap", "replay", ac(4)), 4),
        ])
    );
    // Three records carry a `milestones` member (the activation records 805 to 807): the runner
    // reads the member, in both of its forms, when a record has one.
    assert_eq!(with_member, 3);
}

#[test]
fn every_stored_transaction_of_a_rule_record_and_of_a_setup_is_there_as_bytes() {
    let vectors = stored();
    for (_, record) in vectors.records() {
        let output = &record["output"];
        match record["op"].as_str() {
            Some("apply") => assert!(output["tx_hex"].is_string(), "{}", record["id"]),
            Some("replay") => {
                for block in output["blocks"].as_array().expect("blocks") {
                    for result in block["results"].as_array().expect("results") {
                        assert!(result["tx_hex"].is_string(), "{}", record["id"]);
                    }
                }
            }
            _ => {}
        }
    }
    for (id, setup) in &vectors.setups {
        let blocks: usize = (setup["steps"].as_array().expect("steps").iter())
            .filter_map(|step| step["block"]["txs"].as_array())
            .map(Vec::len)
            .sum();
        let stored = setup["transactions_hex"].as_array().expect("bytes").len();
        assert_eq!(blocks, stored, "{id}");
    }
    assert_eq!(ac_vectors::FORMAT, "heartwood-vectors/2");
}
