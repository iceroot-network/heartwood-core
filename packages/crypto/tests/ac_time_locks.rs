//! The bodies of the time-locked transfer and its claim, the time-locked entry id and the unlock
//! slot rule against the candidate vectors of the reference model (`vectors/ac`, written by
//! `tools/seedbed-model`): every `body.encode` and `body.decode` record of `time_lock_transfer`
//! and `time_lock_claim` (`ac-bodies`), every `id.entry` record (`ac-ids`) and every
//! `field.unlock_slot` record (`ac-fields`), compared record by record. The stored records only:
//! no byte of them is changed here.

use std::path::PathBuf;

use heartwood_crypto::assets::fields::{check_unlock_slot, last_slot};
use heartwood_crypto::assets::{
    EscrowId, TimeLockBounds, TimeLockClaim, TimeLockEntry, TimeLockTransfer,
};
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

fn small(value: &Value) -> u64 {
    value.as_u64().expect("an integer")
}

/// The block time of every network of this release, the one the records are written for.
const BLOCK_TIME: u16 = 8;

/// The bounds a record is read under: its `max_entries` when it names one, otherwise 256, the entry
/// limit of the networks of this release, which the record form leaves unwritten.
fn bounds_of(input: &Value) -> TimeLockBounds {
    let max_entries = input
        .get("max_entries")
        .map_or(256, |limit| u16::try_from(small(limit)).expect("a u16"));
    TimeLockBounds {
        max_entries,
        last_slot: last_slot(BLOCK_TIME),
    }
}

fn transfer_json(body: &TimeLockTransfer) -> Value {
    let entries: Vec<Value> = (body.entries().iter())
        .map(|entry| {
            json!({
                "amount": entry.amount().to_string(),
                "recipient": hex::encode(entry.recipient().as_bytes()),
                "unlock_slot": entry.unlock_slot(),
            })
        })
        .collect();
    json!({ "asset": body.asset.to_hex(), "entries": entries })
}

fn claim_json(body: &TimeLockClaim) -> Value {
    let ids: Vec<Value> = (body.ids().iter())
        .map(|id| json!(hex::encode(id.as_bytes())))
        .collect();
    json!({ "asset": body.asset.to_hex(), "ids": ids })
}

fn encode(kind: &str, body: &Value, bounds: TimeLockBounds) -> Vec<u8> {
    let asset = AssetId::from_bytes(bytes32(&body["asset"]));
    match kind {
        "time_lock_transfer" => {
            let entries = (body["entries"].as_array().expect("a list").iter())
                .map(|entry| {
                    let slot = u32::try_from(small(&entry["unlock_slot"])).expect("a u32");
                    let recipient = Address::from_bytes(bytes32(&entry["recipient"]));
                    TimeLockEntry::new(amount(&entry["amount"]), recipient, slot, bounds)
                        .expect("an entry")
                })
                .collect();
            let transfer = TimeLockTransfer::new(asset, entries, bounds).expect("a transfer");
            transfer.to_bytes()
        }
        "time_lock_claim" => {
            let ids = (body["ids"].as_array().expect("a list").iter())
                .map(|id| EscrowId::from_bytes(bytes32(id)))
                .collect();
            TimeLockClaim::new(asset, ids).expect("a claim").to_bytes()
        }
        other => panic!("not a time-lock body: {other}"),
    }
}

fn decode(kind: &str, raw: &[u8], bounds: TimeLockBounds) -> Value {
    let body = match kind {
        "time_lock_transfer" => {
            TimeLockTransfer::from_bytes(raw, bounds).map(|b| transfer_json(&b))
        }
        "time_lock_claim" => TimeLockClaim::from_bytes(raw).map(|b| claim_json(&b)),
        other => panic!("not a time-lock body: {other}"),
    };
    body.map_or_else(
        |error| json!({ "error": error.code() }),
        |body| json!({ "body": body }),
    )
}

fn re_encode(kind: &str, raw: &[u8], bounds: TimeLockBounds) -> Option<Vec<u8>> {
    match kind {
        "time_lock_transfer" => TimeLockTransfer::from_bytes(raw, bounds)
            .ok()
            .map(|b| b.to_bytes()),
        "time_lock_claim" => TimeLockClaim::from_bytes(raw).ok().map(|b| b.to_bytes()),
        other => panic!("not a time-lock body: {other}"),
    }
}

/// The two kinds and how many records of each op the class holds.
const KINDS: [(&str, usize, usize); 2] =
    [("time_lock_transfer", 4, 62), ("time_lock_claim", 3, 98)];

/// `ac-bodies` `body.encode` and `body.decode` of the two kinds: the production encoder writes
/// every encoded record's bytes, and the strict reader answers every decoded record.
#[test]
fn time_lock_bodies_answer_every_record() {
    let all = records("ac-bodies");
    for (kind, encoded, decoded) in KINDS {
        let encodes = of_kind(&all, "body.encode", kind);
        assert_eq!(encodes.len(), encoded, "{kind}: encode records");
        judged("body.encode", encoded);
        for record in encodes {
            let raw = encode(kind, &record["input"]["body"], bounds_of(&record["input"]));
            let answer = json!({ "hex": hex::encode(&raw), "length": raw.len() });
            assert_eq!(answer, record["output"], "{}", record["id"]);
        }
        let decodes = of_kind(&all, "body.decode", kind);
        assert_eq!(decodes.len(), decoded, "{kind}: decode records");
        judged("body.decode", decoded);
        for record in decodes {
            let raw = bytes(&record["input"]["hex"]);
            let answer = decode(kind, &raw, bounds_of(&record["input"]));
            assert_eq!(answer, record["output"], "{}", record["id"]);
        }
    }
}

/// One encoding per value: every accepted `body.decode` record and every `body.encode` output is
/// written back to exactly its own bytes.
#[test]
fn accepted_time_lock_bodies_are_written_back_to_their_own_bytes() {
    let all = records("ac-bodies");
    let (mut decoded, mut encoded) = (0, 0);
    for (kind, _, _) in KINDS {
        for record in of_kind(&all, "body.decode", kind) {
            if record["output"].get("body").is_none() {
                continue;
            }
            let raw = bytes(&record["input"]["hex"]);
            let bounds = bounds_of(&record["input"]);
            assert_eq!(re_encode(kind, &raw, bounds), Some(raw), "{}", record["id"]);
            decoded += 1;
        }
        for record in of_kind(&all, "body.encode", kind) {
            let raw = bytes(&record["output"]["hex"]);
            let bounds = bounds_of(&record["input"]);
            assert_eq!(re_encode(kind, &raw, bounds), Some(raw), "{}", record["id"]);
            encoded += 1;
        }
    }
    assert!(decoded >= 10, "accepted decode records: {decoded}");
    assert_eq!(encoded, 7);
}

/// `ac-ids` `id.entry`: `TH("heartwood/escrow/time-lock/v1", txid || u16 index)`.
#[test]
fn time_locked_entry_ids_answer_every_record() {
    let all = records("ac-ids");
    let chosen: Vec<&Value> = all.iter().filter(|r| r["op"] == "id.entry").collect();
    assert_eq!(chosen.len(), 48);
    judged("id.entry", 48);
    for record in chosen {
        let txid = TransactionId(bytes32(&record["input"]["txid"]));
        let index = u16::try_from(small(&record["input"]["index"])).expect("a u16");
        let id = EscrowId::time_lock(&txid, index);
        let answer = json!({ "escrow_id": hex::encode(id.as_bytes()) });
        assert_eq!(answer, record["output"], "{}", record["id"]);
    }
}

/// `ac-fields` `field.unlock_slot`: at most the last slot a header can express at a block time
/// of 8 seconds (`invalid_unlock_slot`).
#[test]
fn unlock_slots_answer_every_record() {
    let all = records("ac-fields");
    let chosen: Vec<&Value> = (all.iter())
        .filter(|r| r["op"] == "field.unlock_slot")
        .collect();
    assert_eq!(chosen.len(), 9);
    judged("field.unlock_slot", 9);
    for record in chosen {
        let value = u32::try_from(small(&record["input"]["value"])).expect("a u32");
        let answer = check_unlock_slot(value, last_slot(BLOCK_TIME)).map_or_else(
            |error| json!({ "error": error.code() }),
            |slot| json!({ "ok": slot }),
        );
        assert_eq!(answer, record["output"], "{}", record["id"]);
    }
}

/// The count line the vector runner of the test harness reads: this file compared every one of
/// the `records` records of `op` it names. A record that differs fails its test, and the lines of
/// a file with a failed test do not count.
fn judged(op: &str, records: usize) {
    println!("vector records judged: {op} {records}");
}
