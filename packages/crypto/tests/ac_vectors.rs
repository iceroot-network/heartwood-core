//! The asset layer's codecs, fields, ids, loader keys and fee units against the candidate vectors
//! of the reference model (`vectors/ac`, written by `tools/seedbed-model`).
//!
//! Every record of an operation this crate implements is compared, record by record, and each
//! test counts the records it compared so that a class that silently loses its records fails.
//! The records that need a whole transaction of an asset type (`tx.decode`, `exit.read`,
//! `id.tx_fee_change`) wait for the operation type to know the asset operations.

use std::path::PathBuf;

use heartwood_crypto::assets::fields::{
    check_distribution_count, check_distribution_entry, check_exit_amount, check_flag, check_supply,
};
use heartwood_crypto::assets::{
    AssetName, AssetSymbol, AuthorityRole, Decimals, DistributionEntry, MetadataUri,
    native_asset_id,
};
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

fn small(value: &Value) -> u64 {
    value.as_u64().expect("an integer")
}

fn refusal<T>(result: Result<T, heartwood_crypto::assets::AssetBodyError>) -> Value {
    match result {
        Ok(_) => Value::Null,
        Err(error) => json!({ "error": error.code() }),
    }
}

/// The answer of a field record: `{"ok": ...}` as the record writes it, or the refusal.
fn field_answer(record: &Value) -> Value {
    let input = &record["input"];
    let ok = |value: Value| json!({ "ok": value });
    let answer = |result: Result<Value, _>| result.map_or_else(|e| refusal::<()>(Err(e)), ok);
    match record["op"].as_str().expect("op") {
        "field.name" => answer(AssetName::parse(&bytes(&input["hex"])).map(|_| json!(true))),
        "field.symbol" => answer(AssetSymbol::parse(&bytes(&input["hex"])).map(|_| json!(true))),
        "field.uri" => answer(MetadataUri::parse(&bytes(&input["hex"])).map(|_| json!(true))),
        "field.decimals" => {
            let value = u8::try_from(small(&input["value"])).expect("a byte");
            answer(Decimals::new(value).map(|d| json!(d.get())))
        }
        "field.flag" => {
            let value = u8::try_from(small(&input["value"])).expect("a byte");
            answer(check_flag(value).map(|flag| json!(u8::from(flag))))
        }
        "field.role" => {
            let value = u8::try_from(small(&input["value"])).expect("a byte");
            answer(AuthorityRole::from_byte(value).map(|role| json!(role.wire_value())))
        }
        "field.supply" => {
            answer(check_supply(amount(&input["value"])).map(|s| json!(s.to_string())))
        }
        "field.exit_amount" => {
            answer(check_exit_amount(amount(&input["value"])).map(|a| json!(a.to_string())))
        }
        "field.distribution_count" => {
            let value = u16::try_from(small(&input["value"])).expect("a u16");
            answer(check_distribution_count(value).map(|count| json!(count)))
        }
        "field.distribution_entry" => {
            let entry = DistributionEntry {
                recipient: Address::from_bytes(bytes32(&input["recipient_hex"])),
                amount: amount(&input["amount"]),
            };
            let previous = (!input["previous_hex"].is_null())
                .then(|| Address::from_bytes(bytes32(&input["previous_hex"])));
            let result = check_distribution_entry(
                &entry,
                previous.as_ref(),
                amount(&input["running_sum"]),
                amount(&input["supply"]),
            );
            result.map_or_else(
                |e| refusal::<()>(Err(e)),
                |sum| json!({ "running_sum": sum.to_string() }),
            )
        }
        other => panic!("not a field record: {other}"),
    }
}

/// The field records of `ac-fields` that belong to the asset operations. The unlock slot,
/// the unlock time and the amount text are the time locks' and the SDK's.
#[test]
fn field_rules_answer_every_record() {
    let all = records("ac-fields");
    let ops = [
        ("field.name", 185),
        ("field.symbol", 26),
        ("field.uri", 23),
        ("field.decimals", 6),
        ("field.supply", 7),
        ("field.flag", 4),
        ("field.role", 4),
        ("field.distribution_count", 7),
        ("field.distribution_entry", 17),
        ("field.exit_amount", 4),
    ];
    for (op, count) in ops {
        let chosen = of_op(&all, op);
        assert_eq!(chosen.len(), count, "{op}: records");
        judged(op, count);
        for record in chosen {
            assert_eq!(field_answer(record), record["output"], "{}", record["id"]);
        }
    }
}

/// `ac-ids` `id.asset`: the native AssetID of every record.
#[test]
fn native_asset_ids_answer_every_record() {
    let all = records("ac-ids");
    let chosen = of_op(&all, "id.asset");
    assert_eq!(chosen.len(), 45);
    judged("id.asset", 45);
    for record in chosen {
        let input = &record["input"];
        let id: AssetId = native_asset_id(
            small(&input["chain_id"]),
            &bytes32(&input["genesis_hash"]),
            &Address::from_bytes(bytes32(&input["creator"])),
            small(&input["nonce"]),
        );
        assert_eq!(
            json!({ "asset_id": id.to_hex() }),
            record["output"],
            "{}",
            record["id"]
        );
    }
}

/// The count line the vector runner of the test harness reads: this file compared every one of
/// the `records` records of `op` it names. A record that differs fails its test, and the lines of
/// a file with a failed test do not count.
fn judged(op: &str, records: usize) {
    println!("vector records judged: {op} {records}");
}
