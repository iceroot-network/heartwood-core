//! The specification vectors of class I20 (`vectors/id/I20.jsonl`): the rows of the received table
//! of a block, from plain values. The records are stored; nothing here makes or changes a byte.

use std::path::PathBuf;

use heartwood_indexer::received::{Row, TxCredits, rows};
use serde_json::Value;

fn hex32(value: &Value) -> [u8; 32] {
    let text = value.as_str().expect("a text");
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect();
    bytes.try_into().expect("32 bytes")
}

fn amount(value: &Value) -> u128 {
    value
        .as_str()
        .expect("a decimal string")
        .parse()
        .expect("a u128")
}

fn hex(bytes: &[u8]) -> String {
    heartwood_indexer::writer::hex(bytes)
}

fn input_rows(input: &Value) -> Vec<Row> {
    let transactions: Vec<TxCredits> = input["transactions"]
        .as_array()
        .expect("transactions")
        .iter()
        .map(|t| TxCredits {
            id: hex32(&t["txid"]),
            kind: t["kind"].as_str().expect("kind").to_owned(),
            sender: hex32(&t["sender"]),
            asset: hex32(&t["asset_id"]),
            outputs: t["outputs"]
                .as_array()
                .expect("outputs")
                .iter()
                .map(|o| (hex32(&o["recipient"]), amount(&o["amount"])))
                .collect(),
        })
        .collect();
    let donations: Vec<([u8; 32], u128)> = input["donations"]
        .as_array()
        .expect("donations")
        .iter()
        .map(|d| (hex32(&d["address"]), amount(&d["amount"])))
        .collect();
    rows(
        u32::try_from(input["height"].as_u64().expect("height")).expect("u32"),
        u32::try_from(input["timestamp"].as_u64().expect("timestamp")).expect("u32"),
        &transactions,
        &donations,
        hex32(&input["producer"]),
        amount(&input["forger_payout"]),
    )
}

/// A row in the form of the vector's `rows`.
fn as_record(row: &Row) -> Value {
    let mut object = serde_json::Map::new();
    object.insert("height".into(), Value::from(row.height));
    object.insert("timestamp".into(), Value::from(row.timestamp));
    object.insert(
        "transaction".into(),
        row.transaction
            .map_or(Value::Null, |id| Value::from(hex(&id))),
    );
    object.insert("index".into(), Value::from(row.index));
    object.insert("kind".into(), Value::from(row.kind));
    object.insert("address".into(), Value::from(hex(&row.address)));
    if let Some(sender) = row.sender {
        object.insert("sender".into(), Value::from(hex(&sender)));
    }
    object.insert("amount".into(), Value::from(row.amount.to_string()));
    object.insert("currency".into(), Value::from(hex(&row.currency)));
    Value::Object(object)
}

#[test]
fn every_record_of_class_i20_is_answered_by_the_rows_function() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/id/I20.jsonl");
    let text = std::fs::read_to_string(path).expect("the stored vectors");
    let mut checked = 0_usize;
    for (number, line) in text.lines().enumerate().skip(1) {
        let record: Value = serde_json::from_str(line).expect("a JSON line");
        assert_eq!(record["op"], "received_rows");
        let got: Vec<Value> = input_rows(&record["input"]).iter().map(as_record).collect();
        let want = record["output"]["rows"].as_array().expect("rows").clone();
        assert_eq!(got, want, "record {number}: {}", record["note"]);
        checked += 1;
    }
    assert!(checked >= 45, "the class has {checked} records");
    // The line the vector runner (`difftest id-vec`) reads: the records judged, printed last.
    println!("vector records judged: received_rows {checked}");
}
