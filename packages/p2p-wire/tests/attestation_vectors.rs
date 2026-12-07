//! The specification vectors of class I11 for the attestation object (`vectors/id/I11.jsonl`):
//! the body, digest and signing message of every `attestation_message` record, and the object of
//! every `attestation_object` record read back, re-encoded and verified with its public key.
//!
//! Only valid records run: the vectors hold no altered signature, and no test here makes or
//! checks one that is not valid. `attestation_accept` records are scenario records of the node
//! (heartwood-p2p).

use std::fs;
use std::path::PathBuf;

use heartwood_p2p_wire::attestation::{
    Attestation, AttestationBody, BadAttestation, decode, encode,
};
use heartwood_primitives::mldsa::{
    self, AfterAccept, AnyPublicKey, AnySignature, CrossCheckPolicy, InputKind, Sampling,
};
use heartwood_primitives::signing::verify;
use heartwood_primitives::{ChainIdentity, Hrp, SchemeId, hex};
use serde_json::Value;

fn records() -> Vec<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/id/I11.jsonl");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .filter(|record| record.get("meta").is_none())
        .collect()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value
        .get(key)
        .and_then(Value::as_str)
        .expect("a text field")
}

fn bytes(value: &Value, key: &str) -> Vec<u8> {
    hex::decode(text(value, key)).expect("hexadecimal")
}

fn chain_of(input: &Value) -> ChainIdentity {
    ChainIdentity {
        chain_id: text(input, "chain_id").parse().expect("a decimal chain id"),
        genesis_hash: <[u8; 32]>::try_from(bytes(input, "context").as_slice()).expect("32 bytes"),
        hrp: Hrp::Tice,
    }
}

fn body_of(input: &Value) -> AttestationBody {
    AttestationBody {
        validator: <[u8; 32]>::try_from(bytes(input, "validator").as_slice()).expect("32 bytes"),
        round: input.get("round").and_then(Value::as_u64).expect("a round") as u32,
        version: text(input, "version").to_owned(),
    }
}

#[test]
fn messages_equal_the_vectors() {
    let mut run = 0;
    for record in records() {
        if text(&record, "op") != "attestation_message" {
            continue;
        }
        let (input, output) = (&record["input"], &record["output"]);
        let body = body_of(input);
        if let Some(refusal) = output.get("refusal") {
            assert_eq!(refusal, "bad_attestation");
            assert_eq!(body.to_bytes(), Err(BadAttestation), "{}", record["note"]);
        } else {
            assert_eq!(hex::encode(&body.to_bytes().unwrap()), text(output, "body"));
            assert_eq!(hex::encode(&body.digest().unwrap()), text(output, "digest"));
            let message = body.signing_message(&chain_of(input)).unwrap();
            assert_eq!(hex::encode(message.as_bytes()), text(output, "message"));
        }
        run += 1;
    }
    assert!(run >= 15, "{run} attestation_message records");
}

#[test]
fn objects_equal_the_vectors_and_verify() {
    mldsa::selftest::run().expect("the start-up self-test passes");
    let policy = CrossCheckPolicy {
        transactions: Sampling { every: 0 },
        consensus_objects: AfterAccept,
    };
    let mut run = 0;
    for record in records() {
        if text(&record, "op") != "attestation_object" {
            continue;
        }
        let (input, output) = (&record["input"], &record["output"]);
        let object = bytes(output, "object");
        assert_eq!(object.len() as u64, output["length"].as_u64().unwrap());
        let attestation = decode(&object).expect("a valid object");
        assert_eq!(attestation.body, body_of(input));
        assert_eq!(encode(&attestation).as_deref(), Ok(object.as_slice()));
        let key = AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes(input, "public_key")).unwrap();
        let signature =
            AnySignature::from_bytes(SchemeId::MlDsa65, &attestation.signature).unwrap();
        let message = attestation.body.signing_message(&chain_of(input)).unwrap();
        assert!(
            verify(&policy, InputKind::Transaction, &key, &message, &signature),
            "{}",
            record["note"]
        );
        assert_eq!(output["signature_valid"], true);
        run += 1;
    }
    assert!(run >= 8, "{run} attestation_object records");
}

#[test]
fn the_scenario_objects_of_the_vectors_are_well_formed() {
    // The acceptance records judge the signer and the round against a chain (heartwood-p2p); here
    // only the format of each object, which every one of them has.
    let mut run = 0;
    for record in records() {
        if text(&record, "op") != "attestation_accept" {
            continue;
        }
        let object = bytes(&record["input"], "object");
        let Attestation { body, signature } = decode(&object).expect("a well-formed object");
        assert_eq!(body.version, "0.4.2");
        assert_eq!(signature.len(), 3_309);
        run += 1;
    }
    assert!(run >= 8, "{run} attestation_accept records");
}
