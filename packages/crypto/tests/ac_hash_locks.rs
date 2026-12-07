//! The bodies of the hash time-locked transfer (lock, claim, refund), the hash-locked entry id and
//! the hash lock against the candidate vectors of the reference model (`vectors/ac`, written by
//! `tools/seedbed-model`): every `body.encode` and `body.decode` record of `htlc_lock`,
//! `htlc_claim` and `htlc_refund` (`ac-bodies`) and every `id.htlc` and `hash_lock` record
//! (`ac-ids`), compared record by record. The stored records only: no byte of them is changed here.

use std::path::PathBuf;

use heartwood_crypto::assets::{EscrowId, HtlcClaim, HtlcLock, HtlcRefund, hash_lock};
use heartwood_crypto::transactions::codec::TransactionId;
use heartwood_primitives::hex;
use heartwood_primitives::{Address, AssetId};
use serde_json::{Value, json};

fn records(class: &str) -> Vec<Value> {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "..",
        "vectors",
        "ac",
        &format!("{class}.jsonl"),
    ]
    .iter()
    .collect();
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    text.lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .filter(|record| record["op"] != "meta")
        .collect()
}

fn of_kind<'a>(all: &'a [Value], op: &str, kind: &str) -> Vec<&'a Value> {
    (all.iter())
        .filter(|record| record["op"] == op && record["input"]["kind"] == kind)
        .collect()
}

fn of_op<'a>(all: &'a [Value], op: &str) -> Vec<&'a Value> {
    all.iter().filter(|record| record["op"] == op).collect()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex text")).expect("hex")
}

fn bytes32(value: &Value) -> [u8; 32] {
    bytes(value).try_into().expect("32 bytes")
}

fn amount(value: &Value) -> u128 {
    value
        .as_str()
        .expect("a decimal string")
        .parse()
        .expect("u128")
}

fn asset_of(value: &Value) -> AssetId {
    AssetId::from_bytes(bytes32(value))
}

fn encode(kind: &str, body: &Value) -> Vec<u8> {
    match kind {
        "htlc_lock" => {
            let expiry = u32::try_from(body["expiry_height"].as_u64().expect("an integer"));
            HtlcLock::new(
                asset_of(&body["asset"]),
                Address::from_bytes(bytes32(&body["recipient"])),
                amount(&body["amount"]),
                bytes32(&body["hash_lock"]),
                expiry.expect("a u32"),
            )
            .expect("a lock")
            .to_bytes()
        }
        "htlc_claim" => HtlcClaim {
            asset: asset_of(&body["asset"]),
            escrow: EscrowId::from_bytes(bytes32(&body["escrow_id"])),
            secret: bytes32(&body["secret"]),
        }
        .to_bytes(),
        "htlc_refund" => HtlcRefund {
            asset: asset_of(&body["asset"]),
            escrow: EscrowId::from_bytes(bytes32(&body["escrow_id"])),
        }
        .to_bytes(),
        other => panic!("not a hash-lock body: {other}"),
    }
}

fn decode(kind: &str, raw: &[u8]) -> Value {
    let body = match kind {
        "htlc_lock" => HtlcLock::from_bytes(raw).map(|b| {
            json!({
                "amount": b.amount().to_string(),
                "asset": b.asset.to_hex(),
                "expiry_height": b.expiry_height,
                "hash_lock": hex::encode(&b.hash_lock),
                "recipient": hex::encode(b.recipient.as_bytes()),
            })
        }),
        "htlc_claim" => HtlcClaim::from_bytes(raw).map(|b| {
            json!({
                "asset": b.asset.to_hex(),
                "escrow_id": hex::encode(b.escrow.as_bytes()),
                "secret": hex::encode(&b.secret),
            })
        }),
        "htlc_refund" => HtlcRefund::from_bytes(raw).map(|b| {
            json!({
                "asset": b.asset.to_hex(),
                "escrow_id": hex::encode(b.escrow.as_bytes()),
            })
        }),
        other => panic!("not a hash-lock body: {other}"),
    };
    body.map_or_else(
        |error| json!({ "error": error.code() }),
        |body| json!({ "body": body }),
    )
}

fn re_encode(kind: &str, raw: &[u8]) -> Option<Vec<u8>> {
    match kind {
        "htlc_lock" => HtlcLock::from_bytes(raw).ok().map(|b| b.to_bytes()),
        "htlc_claim" => HtlcClaim::from_bytes(raw).ok().map(|b| b.to_bytes()),
        "htlc_refund" => HtlcRefund::from_bytes(raw).ok().map(|b| b.to_bytes()),
        other => panic!("not a hash-lock body: {other}"),
    }
}

/// The three kinds and how many records of each op the class holds.
const KINDS: [(&str, usize, usize); 3] = [
    ("htlc_lock", 3, 36),
    ("htlc_claim", 1, 11),
    ("htlc_refund", 1, 66),
];

/// `ac-bodies` `body.encode` and `body.decode` of the three kinds.
#[test]
fn hash_lock_bodies_answer_every_record() {
    let all = records("ac-bodies");
    for (kind, encoded, decoded) in KINDS {
        let encodes = of_kind(&all, "body.encode", kind);
        assert_eq!(encodes.len(), encoded, "{kind}: encode records");
        judged("body.encode", encoded);
        for record in encodes {
            let raw = encode(kind, &record["input"]["body"]);
            let answer = json!({ "hex": hex::encode(&raw), "length": raw.len() });
            assert_eq!(answer, record["output"], "{}", record["id"]);
        }
        let decodes = of_kind(&all, "body.decode", kind);
        assert_eq!(decodes.len(), decoded, "{kind}: decode records");
        judged("body.decode", decoded);
        for record in decodes {
            let answer = decode(kind, &bytes(&record["input"]["hex"]));
            assert_eq!(answer, record["output"], "{}", record["id"]);
        }
    }
}

/// One encoding per value: every accepted `body.decode` record and every `body.encode` output is
/// written back to exactly its own bytes.
#[test]
fn accepted_hash_lock_bodies_are_written_back_to_their_own_bytes() {
    let all = records("ac-bodies");
    let (mut decoded, mut encoded) = (0, 0);
    for (kind, _, _) in KINDS {
        for record in of_kind(&all, "body.decode", kind) {
            if record["output"].get("body").is_none() {
                continue;
            }
            let raw = bytes(&record["input"]["hex"]);
            assert_eq!(re_encode(kind, &raw), Some(raw), "{}", record["id"]);
            decoded += 1;
        }
        for record in of_kind(&all, "body.encode", kind) {
            let raw = bytes(&record["output"]["hex"]);
            assert_eq!(re_encode(kind, &raw), Some(raw), "{}", record["id"]);
            encoded += 1;
        }
    }
    assert!(decoded >= 5, "accepted decode records: {decoded}");
    assert_eq!(encoded, 5);
}

/// `ac-ids` `id.htlc` (a hash-locked entry's id is its lock transaction's id) and `hash_lock` (the
/// plain SHA-256 of the secret, no tag).
#[test]
fn hash_lock_ids_answer_every_record() {
    let all = records("ac-ids");
    let ids = of_op(&all, "id.htlc");
    assert_eq!(ids.len(), 6);
    judged("id.htlc", 6);
    for record in ids {
        let txid = TransactionId(bytes32(&record["input"]["txid"]));
        let answer = json!({ "escrow_id": hex::encode(EscrowId::htlc(&txid).as_bytes()) });
        assert_eq!(answer, record["output"], "{}", record["id"]);
    }
    let locks = of_op(&all, "hash_lock");
    assert_eq!(locks.len(), 6);
    judged("hash_lock", 6);
    for record in locks {
        let lock = hex::encode(&hash_lock(&bytes32(&record["input"]["secret"])));
        let answer = json!({ "hash_lock": lock, "plain_sha256": lock });
        assert_eq!(answer, record["output"], "{}", record["id"]);
    }
}

/// The count line the vector runner of the test harness reads: this file compared every one of
/// the `records` records of `op` it names. A record that differs fails its test, and the lines of
/// a file with a failed test do not count.
fn judged(op: &str, records: usize) {
    println!("vector records judged: {op} {records}");
}
