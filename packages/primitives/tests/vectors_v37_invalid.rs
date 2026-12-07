//! The invalid-verdict part of the frozen ML-DSA-65 vector class
//! (`tests/vectors/V37-mldsa-invalid.jsonl`): every verification record of the class whose expected
//! verdict is invalid, kept byte for byte from the class the patched reference made, in its order.
//! 135 of them are published verification vectors; the others are the reference's own: boundary
//! values of the response, changed hint encodings, a signature over another message or under
//! another key, and keys and signatures of the wrong length or of degenerate content.
//!
//! The records are stored test data: nothing in this file makes, changes or signs a signature. Each
//! is read as the node reads a key and a signature (the types refuse some as they read them) and,
//! when both read, judged by the product dispatch, which must refuse it. The valid half of the
//! class is `vectors_v37_valid.rs`; the counts of both halves are pinned here, so a record that is
//! dropped from either file is seen. It needs no feature: it runs in the plain test run of the
//! crate and with every feature.

use heartwood_primitives::hash::sha256;
use heartwood_primitives::hex;
use heartwood_primitives::mldsa::{self, AfterAccept, CrossCheckPolicy, InputKind, Sampling};
use heartwood_primitives::{AnyPublicKey, AnySignature, SchemeId};
use serde_json::Value;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors");

/// The verification records of the frozen class that expect an invalid signature.
const INVALID: usize = 430;
/// Of them, the published verification vectors (named "published verification vector N").
const PUBLISHED: usize = 135;
/// Of them, the records whose key or signature the types refuse as they read it: 15 of a wrong
/// length, and 55 whose key is weak (its `t1` all zero). Where a refusal falls is pinned too:
/// moving a check from the reading to the verification is a change to look at.
const REFUSED_BY_TYPES: usize = 70;
/// The verification records of the valid half (`V37-mldsa-valid.jsonl`).
const VALID: usize = 79;
/// The verification records of the frozen class: the two halves together.
const CLASS_VERIFY: usize = 509;

const EVERY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 1 },
    consensus_objects: AfterAccept,
};

struct Class {
    meta: Value,
    records: Vec<Value>,
    text: String,
}

fn load(name: &str) -> Class {
    let text = std::fs::read_to_string(format!("{DIR}/{name}")).expect("the class file");
    let mut lines = text.lines();
    let meta: Value = serde_json::from_str(lines.next().expect("a meta line")).unwrap();
    let records = lines.map(|l| serde_json::from_str(l).unwrap()).collect();
    Class {
        meta,
        records,
        text,
    }
}

fn field(value: &Value, name: &str) -> Vec<u8> {
    hex::decode(
        value[name]
            .as_str()
            .unwrap_or_else(|| panic!("{name} is not text")),
    )
    .unwrap_or_else(|_| panic!("{name} is not hex"))
}

/// The start-up self-test, once: the dispatch decides nothing before it has passed.
fn ready() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        mldsa::selftest::run().expect("the start-up self-test passes");
    });
}

/// How the node refused one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// The key or the signature does not read as one of the scheme (a wrong length, a weak key).
    Types,
    /// Both read, and the dispatch refused the signature, as a transaction's and as a consensus
    /// object's.
    Verification,
}

/// Judge one record as the node would; `Err` names a record the node does not refuse.
fn judge(record: &Value) -> Result<Refusal, String> {
    ready();
    if record["op"] != "crypto.mldsa.verify" {
        return Err(format!("operation {}", record["op"]));
    }
    if record["output"]["valid"] != false {
        return Err("the record does not expect an invalid signature".to_owned());
    }
    let input = &record["input"];
    let key = AnyPublicKey::from_bytes(SchemeId::MlDsa65, &field(input, "publicKey"));
    let signature = AnySignature::from_bytes(SchemeId::MlDsa65, &field(input, "signature"));
    let (Ok(key), Ok(signature)) = (key, signature) else {
        return Ok(Refusal::Types);
    };
    let message = field(input, "message");
    for kind in [InputKind::Transaction, InputKind::ConsensusObject] {
        if mldsa::verify(&EVERY, kind, &key, &message, &signature) {
            return Err(format!("accepted as {kind:?}"));
        }
    }
    Ok(Refusal::Verification)
}

fn manifest_line(class: &Class, file: &str) {
    let manifest = std::fs::read_to_string(format!("{DIR}/MANIFEST.sha256")).unwrap();
    let digest = hex::encode(&sha256(class.text.as_bytes()));
    let line = manifest
        .lines()
        .find(|line| line.ends_with(&format!("  {file}")))
        .expect("the manifest names the class file");
    assert_eq!(
        line,
        format!("{digest}  {file}"),
        "{file} does not match its manifest"
    );
}

fn verify_records(class: &Class, valid: bool) -> usize {
    (class.records.iter())
        .filter(|r| r["op"] == "crypto.mldsa.verify" && r["output"]["valid"] == valid)
        .count()
}

#[test]
fn the_file_is_the_one_its_manifest_names_and_both_halves_hold_their_pinned_counts() {
    let invalid = load("V37-mldsa-invalid.jsonl");
    let valid = load("V37-mldsa-valid.jsonl");
    manifest_line(&invalid, "V37-mldsa-invalid.jsonl");
    assert_eq!(invalid.meta["class"], "V37-mldsa-invalid");
    assert_eq!(
        invalid.meta["records"].as_u64().unwrap() as usize,
        invalid.records.len()
    );
    // Both halves come from the one frozen class.
    assert_eq!(invalid.meta["derivedFrom"], valid.meta["derivedFrom"]);
    assert_eq!(invalid.records.len(), INVALID, "every record is invalid");
    assert_eq!(verify_records(&invalid, false), INVALID);
    assert_eq!(verify_records(&valid, true), VALID);
    assert_eq!(verify_records(&valid, false), 0);
    assert_eq!(INVALID + VALID, CLASS_VERIFY);
    let published = (invalid.records.iter())
        .filter(|r| (r["name"].as_str()).is_some_and(|n| n.starts_with("published")))
        .count();
    assert_eq!(published, PUBLISHED);
}

#[test]
fn every_invalid_record_is_refused_by_the_types_or_by_the_dispatch() {
    let class = load("V37-mldsa-invalid.jsonl");
    ready();
    let disagreed = mldsa::disagreements();
    let mut refused = (0, 0);
    let mut failed = Vec::new();
    for record in &class.records {
        match judge(record) {
            Ok(Refusal::Types) => refused.0 += 1,
            Ok(Refusal::Verification) => refused.1 += 1,
            Err(why) => failed.push(format!("{}: {why}", record["name"].as_str().unwrap_or("?"))),
        }
    }
    assert!(
        failed.is_empty(),
        "{} of {} records are not refused; first: {:?}",
        failed.len(),
        class.records.len(),
        &failed[..failed.len().min(5)]
    );
    assert_eq!(
        refused,
        (REFUSED_BY_TYPES, INVALID - REFUSED_BY_TYPES),
        "(by the types, by the dispatch)"
    );
    // The second library is asked only about what the first accepted, and the first accepted none.
    assert_eq!(
        mldsa::disagreements(),
        disagreed,
        "the cross-check disagreed"
    );
}
