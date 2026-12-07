//! The valid-only part of the frozen ML-DSA-65 vector class (`tests/vectors/V37-mldsa-valid.jsonl`,
//! made by the patched reference), checked record by record against this crate's own code: key
//! generation from a seed, deterministic signing under a context, verification of published valid
//! signatures through the product dispatch (with the cross-check on every accepted input) and key
//! ids of scheme 2.
//!
//! Every verification record in the file expects a valid signature. The file holds no altered,
//! truncated or missing signature and no key that must be refused; the one refused record is a
//! signing context of more than 255 bytes. Needs the signing seam: run with
//! `--features mldsa-deterministic` (or `--all-features`).
#![cfg(feature = "mldsa-deterministic")]

use heartwood_primitives::hash::sha256;
use heartwood_primitives::hex;
use heartwood_primitives::mldsa::{
    self, AfterAccept, CrossCheckPolicy, InputKind, Sampling, sign_deterministic,
};
use heartwood_primitives::{AnyPublicKey, AnySignature, KeyId, MlDsaSeed, SchemeId};
use serde_json::Value;
use zeroize::Zeroizing;

const FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/V37-mldsa-valid.jsonl"
);
const MANIFEST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/MANIFEST.sha256");

/// The least number of records of each operation the file must hold.
const MINIMUMS: [(&str, usize); 4] = [
    ("crypto.mldsa.keygen", 45),
    ("crypto.mldsa.sign", 126),
    ("crypto.mldsa.verify", 79),
    ("crypto.mldsa.keyId", 4),
];

const EVERY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 1 },
    consensus_objects: AfterAccept,
};

struct Class {
    meta: Value,
    records: Vec<Value>,
    text: String,
}

fn load() -> Class {
    let text = std::fs::read_to_string(FILE).expect("the class file");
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

fn seed_of(input: &Value) -> MlDsaSeed {
    let bytes: [u8; 32] = field(input, "seed").try_into().expect("a 32-byte seed");
    MlDsaSeed::from_bytes(Zeroizing::new(bytes))
}

/// The start-up self-test, once: the dispatch decides nothing before it has passed.
fn ready() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        mldsa::selftest::run().expect("the start-up self-test passes");
    });
}

/// Check one record; `Err` names what differs.
fn check(record: &Value) -> Result<(), String> {
    ready();
    let input = &record["input"];
    let op = record["op"].as_str().unwrap_or("");
    match op {
        "crypto.mldsa.keygen" => {
            let key = seed_of(input).public_key().as_bytes().to_vec();
            same(&key, &field(&record["output"], "publicKey"))
        }
        "crypto.mldsa.sign" => {
            let seed = seed_of(input);
            let context = match input.get("context") {
                Some(_) => field(input, "context"),
                None => Vec::new(),
            };
            let message = field(input, "message");
            let made = sign_deterministic(&seed, &context, &message);
            if record.get("error").is_some() {
                // The one refused case: a context of more than 255 bytes.
                return match made {
                    Err(_) => Ok(()),
                    Ok(_) => Err("a refused signing was signed".to_owned()),
                };
            }
            let signature = made.map_err(|e| format!("signing failed: {e:?}"))?;
            same(signature.as_bytes(), &field(&record["output"], "signature"))?;
            // A signature under the empty context is also a signature the dispatch accepts, and
            // a hedged one over the same input verifies as well.
            if input.get("context").is_none_or(|c| c == "") {
                let key = seed.public_key();
                if !mldsa::verify(&EVERY, InputKind::Transaction, &key, &message, &signature) {
                    return Err("the dispatch refuses the published signature".to_owned());
                }
                let hedged = mldsa::sign_hedged(&seed, &message).map_err(|e| format!("{e:?}"))?;
                if !mldsa::verify(&EVERY, InputKind::Transaction, &key, &message, &hedged) {
                    return Err("the dispatch refuses a hedged signature".to_owned());
                }
            }
            Ok(())
        }
        "crypto.mldsa.verify" => {
            let expected = record["output"]["valid"].as_bool().expect("a verdict");
            if !expected {
                return Err("the file holds a record that expects an invalid signature".to_owned());
            }
            let key = AnyPublicKey::from_bytes(SchemeId::MlDsa65, &field(input, "publicKey"))
                .map_err(|e| format!("the key is refused: {e:?}"))?;
            let signature = AnySignature::from_bytes(SchemeId::MlDsa65, &field(input, "signature"))
                .map_err(|e| format!("the signature is refused: {e:?}"))?;
            let message = field(input, "message");
            if mldsa::verify(&EVERY, InputKind::Transaction, &key, &message, &signature) {
                Ok(())
            } else {
                Err("a published valid signature is refused".to_owned())
            }
        }
        "crypto.mldsa.keyId" => {
            let scheme = match input["scheme"].as_u64() {
                Some(2) => SchemeId::MlDsa65,
                other => return Err(format!("scheme {other:?}")),
            };
            same(
                &KeyId::of(scheme, &field(input, "key")).0,
                &field(&record["output"], "keyId"),
            )
        }
        other => Err(format!("unknown operation {other}")),
    }
}

fn same(got: &[u8], expected: &[u8]) -> Result<(), String> {
    if got == expected {
        Ok(())
    } else {
        Err(format!(
            "{} bytes differ from the vector's {} bytes (first difference at {:?})",
            got.len(),
            expected.len(),
            got.iter().zip(expected).position(|(a, b)| a != b)
        ))
    }
}

#[test]
fn the_file_is_the_one_its_manifest_names_and_holds_what_its_meta_says() {
    let class = load();
    let manifest = std::fs::read_to_string(MANIFEST).unwrap();
    let digest = hex::encode(&sha256(class.text.as_bytes()));
    let line = manifest
        .lines()
        .find(|line| line.ends_with("  V37-mldsa-valid.jsonl"))
        .expect("the manifest names the class file");
    assert_eq!(
        line,
        format!("{digest}  V37-mldsa-valid.jsonl"),
        "the class file does not match its manifest"
    );
    assert_eq!(class.meta["class"], "V37-mldsa-valid");
    assert_eq!(
        class.meta["records"].as_u64().unwrap() as usize,
        class.records.len()
    );
    for (op, least) in MINIMUMS {
        let count = class.records.iter().filter(|r| r["op"] == op).count();
        assert!(count >= least, "{op}: {count} records, at least {least}");
    }
    let total: usize = MINIMUMS
        .iter()
        .map(|(op, _)| class.records.iter().filter(|r| r["op"] == *op).count())
        .sum();
    assert_eq!(total, class.records.len(), "a record of another operation");
}

#[test]
fn every_verification_record_of_the_file_expects_a_valid_signature() {
    let class = load();
    let verdicts: Vec<bool> = class
        .records
        .iter()
        .filter(|r| r["op"] == "crypto.mldsa.verify")
        .map(|r| r["output"]["valid"].as_bool().unwrap())
        .collect();
    assert!(!verdicts.is_empty() && verdicts.iter().all(|v| *v));
}

#[test]
fn every_record_of_the_file_holds_against_the_rust_code() {
    let class = load();
    ready();
    let disagreed = mldsa::disagreements();
    let failed: Vec<String> = class
        .records
        .iter()
        .filter_map(|record| {
            check(record)
                .err()
                .map(|why| format!("{}: {why}", record["name"].as_str().unwrap_or("?")))
        })
        .collect();
    assert!(
        failed.is_empty(),
        "{} of {} records fail; first: {:?}",
        failed.len(),
        class.records.len(),
        &failed[..failed.len().min(5)]
    );
    // The second library agreed with the first on every input the first accepted.
    assert_eq!(
        mldsa::disagreements(),
        disagreed,
        "the cross-check disagreed"
    );
}

#[test]
fn a_changed_expected_answer_in_a_record_is_reported() {
    let class = load();
    for record in &class.records {
        // A verification record's only answer is the verdict; the others carry a hexadecimal answer.
        if record["op"] == "crypto.mldsa.verify" {
            continue;
        }
        let mut changed = record.clone();
        let Some(output) = changed.get_mut("output").and_then(Value::as_object_mut) else {
            continue;
        };
        // Only the expected answer is changed; the inputs stay as published.
        for value in output.values_mut() {
            if let Value::String(s) = value {
                let mut chars: Vec<char> = s.chars().collect();
                let last = chars.len() - 1;
                chars[last] = if chars[last] == '0' { '1' } else { '0' };
                *value = Value::String(chars.into_iter().collect());
            }
        }
        assert!(
            check(&changed).is_err(),
            "{}: a changed answer passed",
            record["name"]
        );
    }
}
