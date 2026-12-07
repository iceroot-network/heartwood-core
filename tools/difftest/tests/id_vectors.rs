//! The specification vectors against Heartwood's code: the rows of gate G-VEC.
//!
//! The run is the fast check of the formats (it is not the gate): it must not fail, and every
//! record of the rows must be a full pass, so a row cannot slip from "full pass" to "partial" or
//! "not implemented" without this test changing.

use heartwood_difftest::id_vectors::{self, Selection, Vectors};
use serde_json::Value;

/// The counts of the G-VEC rows today. A change in any of them is a decision to take and to
/// write down, not a side effect: the records held back in particular grow only by
/// a recorded decision.
const PASS: usize = 1073;
const PARTIAL: usize = 0;
const FAIL: usize = 0;
const NOT_IMPLEMENTED: usize = 0;
const HELD_BACK: usize = 0;
/// The `network_load` records of I16 and the `genesis_header` records of I10.
const NETWORK_LOAD: usize = 14;
const GENESIS_HEADERS: usize = 7;

fn vectors() -> Vectors {
    Vectors::load(&id_vectors::default_dir()).expect("the stored vectors load")
}

#[test]
fn no_record_of_the_g_vec_rows_fails() {
    let report = id_vectors::run(
        &vectors(),
        &Selection {
            gate: Some("G-VEC".into()),
            classes: vec![],
        },
    );
    println!("{}", report.render());
    assert_eq!(report.failures.len(), FAIL, "{:#?}", report.failures);
    // Every record of the gate's rows took part, and the full passes are those counted today.
    let totals = report.totals();
    assert_eq!(totals.total(), 1073);
    assert_eq!(
        (
            totals.pass,
            totals.partial,
            totals.fail,
            totals.not_implemented,
            totals.held_back
        ),
        (PASS, PARTIAL, FAIL, NOT_IMPLEMENTED, HELD_BACK)
    );
}

#[test]
fn every_record_of_the_g_vec_rows_is_a_full_pass() {
    let report = id_vectors::run(
        &vectors(),
        &Selection {
            gate: Some("G-VEC".into()),
            classes: vec![],
        },
    );
    let open: Vec<String> = report
        .ops
        .iter()
        .filter(|(_, c)| c.partial + c.not_implemented + c.held_back + c.judged_in > 0)
        .map(|((class, op), _)| format!("{class} {op}"))
        .collect();
    assert!(open.is_empty(), "{open:?}");
    assert!(
        report.partial_reasons.is_empty(),
        "{:?}",
        report.partial_reasons
    );
    assert!(!report.fails(true));
}

#[test]
fn the_epoch_and_nonce_limits_are_judged_by_the_readers_that_take_them() {
    let report = id_vectors::run(
        &vectors(),
        &Selection {
            gate: Some("G-VEC".into()),
            classes: vec!["I10".into(), "I16".into()],
        },
    );
    let ops = |class: &str, op: &str| &report.ops[&(class.to_string(), op.to_string())];
    // An epoch above 32 bits goes to the network.json reader and a nonce of the wrong length to the
    // genesis commands' flag: each record is a full pass, none is a refusal given by the harness.
    let network = ops("I16", "network_load");
    assert_eq!(
        (network.pass, network.total()),
        (NETWORK_LOAD, NETWORK_LOAD)
    );
    let nonce = ops("I10", "genesis_nonce_parse");
    assert_eq!((nonce.pass, nonce.total()), (3, 3));
    let ceremony = ops("I10", "ceremony_id");
    assert_eq!(ceremony.pass, ceremony.total());
    let stored = vectors();
    let refusals = |class: &str, op: &str, code: &str| {
        stored.classes[class]
            .iter()
            .filter(|r| r["op"] == op && r["output"]["refusal"] == code)
            .count()
    };
    assert_eq!(refusals("I16", "network_load", "bad_value"), 9);
    assert_eq!(refusals("I10", "genesis_nonce_parse", "bad_input"), 2);
    // `signing::ceremony_id` is not asked about an epoch or a nonce its types cannot take.
    assert!(stored.classes["I10"].iter().all(|r| {
        r["op"] != "ceremony_id" || r["input"]["epoch"].as_u64().is_some_and(|e| e < 1 << 32)
    }));
}

#[test]
fn a_genesis_header_record_carries_the_whole_list_of_its_block() {
    let stored = vectors();
    let records = &stored.classes["I10"];
    let blocks: Vec<&Value> = records
        .iter()
        .filter(|r| r["op"] == "genesis_build" && r["input"].get("transactions").is_some())
        .map(|r| &r["input"]["transactions"])
        .collect();
    let headers: Vec<&Value> = records
        .iter()
        .filter(|r| r["op"] == "genesis_header")
        .collect();
    assert_eq!(headers.len(), GENESIS_HEADERS);
    for header in headers {
        let listed = &header["input"]["transactions"];
        assert!(
            listed.as_array().is_some_and(|list| list.len() >= 2),
            "{}",
            header["note"]
        );
        // The list is the block's own: an inline genesis_build record lists the same transactions.
        assert!(
            blocks.contains(&listed),
            "no genesis_build record lists the transactions of {}",
            header["note"]
        );
    }
}

#[test]
fn an_ignored_attestation_record_states_the_reason_the_store_gives() {
    let stored = vectors();
    let mut reasons = std::collections::BTreeSet::new();
    let mut counted = 0;
    for record in stored.classes["I11"]
        .iter()
        .filter(|r| r["op"] == "attestation_accept")
    {
        let output = &record["output"];
        match output["outcome"].as_str() {
            Some("counted") => {
                assert!(output.get("reason").is_none(), "{}", record["note"]);
                counted += 1;
            }
            Some("ignored") => {
                let reason = output["reason"].as_str().expect("a reason of silence");
                reasons.insert(reason.to_owned());
            }
            other => panic!("an outcome that is neither counted nor ignored: {other:?}"),
        }
    }
    assert!(counted >= 3, "{counted} counted records");
    let expected: std::collections::BTreeSet<String> =
        ["bad_signature", "no_key", "outside_window"]
            .iter()
            .map(|r| (*r).to_owned())
            .collect();
    assert_eq!(reasons, expected, "every reason a record can hold appears");
}

#[test]
fn rows_of_other_gates_are_not_taken_by_g_vec() {
    let report = id_vectors::run(
        &vectors(),
        &Selection {
            gate: Some("G-VEC".into()),
            classes: vec!["I08".into()],
        },
    );
    assert_eq!(report.totals().total(), 0, "I08 has no G-VEC row");
}

#[test]
fn a_misspelt_class_is_reported() {
    let selection = Selection {
        gate: None,
        classes: vec!["I01".into(), "I1".into()],
    };
    assert_eq!(vectors().unknown_classes(&selection), ["I1"]);
}

// ---- the loader's checks, on a small vector set written for each test (ordinary data: no
// signature, key or frame in it) ----

mod loader {
    use std::fmt::Write as _;
    use std::fs;
    use std::path::PathBuf;

    use heartwood_difftest::id_vectors::Vectors;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    fn sha(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .fold(String::new(), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            })
    }

    fn record(class: &str) -> String {
        json!({"class": class, "op": "root_constants", "input": {}, "output": {}, "note": "n"})
            .to_string()
    }

    /// A directory with one class file of two records and a manifest that lists it; `edit` may
    /// change the file text, the meta line or the manifest before the hashes are taken.
    struct Set {
        dir: PathBuf,
        file: String,
        manifest: Value,
    }

    fn set(name: &str) -> Set {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join("loader")
            .join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("a directory");
        let file = format!(
            "{}\n{}\n{}\n",
            json!({"meta": {"class": "I14", "records": 2}}),
            record("I14"),
            record("I14")
        );
        let manifest = json!({
            "format": "heartwood-vectors/2",
            "files": {},
            "operations": [{"class": "I14", "gate": "G-VEC", "milestone": "ID-1",
                            "op": "root_constants", "records": 2}],
        });
        Set {
            dir,
            file,
            manifest,
        }
    }

    impl Set {
        fn write(mut self) -> Result<Vectors, String> {
            fs::write(self.dir.join("I14.jsonl"), &self.file).expect("a file");
            self.manifest["files"]["I14.jsonl"] = json!({"sha256": sha(self.file.as_bytes())});
            fs::write(self.dir.join("manifest.json"), self.manifest.to_string()).expect("a file");
            Vectors::load(&self.dir)
        }
    }

    #[test]
    fn a_consistent_set_loads() {
        let vectors = set("good").write().expect("loads");
        assert_eq!(vectors.classes["I14"].len(), 2);
    }

    #[test]
    fn a_changed_file_fails_its_hash() {
        let s = set("hash");
        let dir = s.dir.clone();
        let _ = s.write().expect("loads");
        fs::write(dir.join("I14.jsonl"), "changed").expect("a file");
        let error = Vectors::load(&dir).expect_err("a changed file");
        assert!(error.contains("SHA-256"), "{error}");
    }

    #[test]
    fn a_record_that_no_row_counts_is_refused() {
        let mut s = set("extra");
        s.file.push_str(&format!("{}\n", record("I14")));
        s.file = s.file.replace("\"records\":2", "\"records\":3");
        let error = s.write().expect_err("three records, two counted");
        assert!(error.contains("manifest"), "{error}");
    }

    #[test]
    fn a_record_of_another_class_is_refused() {
        let mut s = set("class");
        s.file = s
            .file
            .replacen("\"class\":\"I14\",\"op\"", "\"class\":\"I13\",\"op\"", 1);
        let error = s.write().expect_err("another class");
        assert!(error.contains("class"), "{error}");
    }

    #[test]
    fn a_meta_line_that_disagrees_is_refused() {
        let mut s = set("meta");
        s.file = s.file.replace("\"records\":2", "\"records\":9");
        let error = s.write().expect_err("a wrong meta count");
        assert!(error.contains("meta"), "{error}");
    }

    #[test]
    fn a_file_outside_the_directory_is_refused() {
        let mut s = set("outside");
        s.manifest["files"]["../escape.jsonl"] = json!({"sha256": "00"});
        let error = s.write().expect_err("a name with ..");
        assert!(error.contains("outside"), "{error}");
    }

    #[test]
    fn a_vector_file_the_manifest_does_not_list_is_refused() {
        let s = set("unlisted");
        fs::write(s.dir.join("I99.jsonl"), "").expect("a file");
        let error = s.write().expect_err("an unlisted file");
        assert!(error.contains("does not list"), "{error}");
    }

    #[test]
    fn an_operation_other_than_the_four_cannot_be_judged_elsewhere() {
        let mut s = set("judged");
        s.manifest["operations"][0]["judged_in"] =
            json!("packages/indexer/tests/measure_vectors.rs");
        let error = s.write().expect_err("a judged_in on another operation");
        assert!(error.contains("may not carry judged_in"), "{error}");
    }

    #[test]
    fn one_of_the_four_operations_cannot_be_judged_in_another_file() {
        let mut s = set("judged-other-file");
        s.manifest["operations"][0]["class"] = json!("I19");
        s.manifest["operations"][0]["op"] = json!("reliability");
        s.manifest["operations"][0]["judged_in"] =
            json!("packages/indexer/tests/received_vectors.rs");
        let error = s.write().expect_err("a judged_in with another file");
        assert!(error.contains("may not carry judged_in"), "{error}");
    }

    #[test]
    fn a_row_that_repeats_is_refused() {
        let mut s = set("repeat");
        let row = s.manifest["operations"][0].clone();
        s.manifest["operations"]
            .as_array_mut()
            .expect("rows")
            .push(row);
        let error = s.write().expect_err("two equal rows");
        assert!(error.contains("two rows"), "{error}");
    }
}
