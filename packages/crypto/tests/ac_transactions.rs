//! The thirteen operations of the asset group read and written through the transaction codec,
//! against the records of the reference model that need a whole transaction (`vectors/ac`):
//! `ac-bodies` `tx.decode` and `exit.read`, `ac-ids` `id.tx` and `id.tx_fee_change`.
//!
//! The records are the stored ones, compared record by record; each test counts the records it
//! compared, so that a class that silently loses its records fails. A transaction that decodes is
//! written again from its parts and must give the same bytes. With every feature switch off, as
//! on every network of this release, each asset transaction of the records answers
//! `reserved_type`, the identity layer's answer for the pairs 3/0 to 3/12.
//!
//! Four records are of the rule that `seedbed.assets` changes in two operations of the identity
//! layer: a `TRANSFER` or a `BURN` of an asset other than ROOT, which the decoder takes where the
//! switch is on and refuses elsewhere (`asset_not_accepted`, `docs/spec/assets.md` section 2).
//! They are compared like the others, and with the switch off they answer the identity layer's
//! refusal.

use std::path::PathBuf;

use heartwood_crypto::assets::exit_read::read_exit;
use heartwood_crypto::assets::{TimeLockBounds, fields::last_slot};
use heartwood_crypto::managers::SeedbedFeatures;
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::{BodyLimits, Operation};
use heartwood_crypto::transactions::{
    Memo, Transaction, TxRules, UnsignedTransaction, encode_unsigned, transaction_id,
};
use heartwood_crypto::utils::bytes::Reader;
use heartwood_primitives::hex;
use serde_json::{Value, json};

type Tx = Transaction<Operation>;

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

/// The time-lock bounds of the records' network: `timeLocks.maxEntries` 256 at a block time of 8.
fn bounds() -> TimeLockBounds {
    TimeLockBounds {
        max_entries: 256,
        last_slot: last_slot(8),
    }
}

/// The records' switches: all four on unless the record names them.
fn features_of(input: &Value) -> SeedbedFeatures {
    let Some(named) = input.get("features") else {
        return SeedbedFeatures {
            assets: true,
            time_locks: true,
            htlc: true,
            swaps: true,
        };
    };
    let on = |name: &str| named[name].as_bool().expect("a switch");
    SeedbedFeatures {
        assets: on("assets"),
        time_locks: on("timeLocks"),
        htlc: on("htlc"),
        swaps: on("swaps"),
    }
}

/// The decoder's rules of a record: the default limits (32,768 bytes, 5 witness entries), the
/// record's switches and the genesis block's rules at height 1.
fn rules_of(input: &Value) -> TxRules {
    let rules = TxRules {
        seedbed: features_of(input),
        time_locks: Some(bounds()),
        ..TxRules::default()
    };
    match input.get("height").and_then(Value::as_u64) {
        Some(1) => rules.for_genesis(),
        _ => rules,
    }
}

/// The record's transaction bytes.
fn transaction_bytes(input: &Value) -> Vec<u8> {
    match input.get("zero_filled_length") {
        Some(length) => vec![0; usize::try_from(length.as_u64().expect("a length")).unwrap()],
        None => bytes(&input["hex"]),
    }
}

/// Whether the record's transaction is a `TRANSFER` or a `BURN` of an asset other than ROOT: its
/// type pair, then its body's first 32 bytes after the header and the memo.
fn moves_another_asset_by_an_identity_operation(input: &Value) -> bool {
    let Some(text) = input.get("hex") else {
        return false;
    };
    let bytes = bytes(text);
    let mut reader = Reader::new(&bytes);
    let mut header = || -> Option<bool> {
        reader.u8().ok()?;
        let pair = (reader.u32_le().ok()?, reader.u16_le().ok()?);
        if pair != (1, 6) && pair != (2, 0) {
            return Some(false);
        }
        reader.bytes(8 + 32 + 16).ok()?;
        let memo = usize::from(reader.u8().ok()?);
        reader.bytes(memo).ok()?;
        Some(reader.array::<32>().ok()? != [0; 32])
    };
    header().unwrap_or(false)
}

/// The kind of a transaction as the records write it: the type name in lower case.
fn kind_name(kind: OperationKind) -> String {
    kind.name().to_lowercase()
}

/// A decoded transaction is written again from its parts, to the same bytes.
fn written_again(tx: &Tx, rules: &TxRules, bytes: &[u8]) {
    let again = Tx::from_parts(tx.unsigned(), tx.witnesses(), rules).expect("written again");
    assert_eq!(again.bytes(), bytes);
    assert_eq!(again, *tx);
}

fn tx_decode_answer(input: &Value) -> Value {
    let rules = rules_of(input);
    let bytes = transaction_bytes(input);
    match Tx::decode(&bytes, &rules) {
        Ok(tx) => {
            written_again(&tx, &rules, &bytes);
            json!({
                "kind": kind_name(tx.unsigned().operation.kind()),
                "length": tx.len(),
                "txid": tx.id().to_hex(),
                "signatures": tx.signature_count(),
            })
        }
        Err(error) => json!({ "error": error.code() }),
    }
}

#[test]
fn the_transactions_of_the_asset_group_answer_every_tx_decode_record() {
    let all = records("ac-bodies");
    let chosen = of_op(&all, "tx.decode");
    assert_eq!(chosen.len(), 126);
    let mut kinds = std::collections::BTreeSet::new();
    for record in &chosen {
        let answer = tx_decode_answer(&record["input"]);
        assert_eq!(answer, record["output"], "{}", record["id"]);
        if let Some(kind) = answer["kind"].as_str() {
            kinds.insert(kind.to_owned());
        }
    }
    // Every operation of the group is read and written at least once, and the two of the
    // identity layer whose asset rule the release changes.
    let mut want: Vec<String> = OperationKind::ASSETS.into_iter().map(kind_name).collect();
    want.extend(["transfer".to_owned()]);
    for kind in want {
        assert!(kinds.contains(&kind), "{kind} is not read by any record");
    }
    judged("tx.decode", 126);
}

#[test]
fn with_every_feature_switch_off_each_asset_transaction_is_reserved_as_before() {
    let all = records("ac-bodies");
    let mut compared = 0;
    for record in of_op(&all, "tx.decode") {
        let input = &record["input"];
        let Some(kind) = record["output"]["kind"].as_str() else {
            continue;
        };
        let bytes = transaction_bytes(input);
        let off = match input.get("height").and_then(Value::as_u64) {
            Some(1) => TxRules::default().for_genesis(),
            _ => TxRules::default(),
        };
        let answer = Tx::decode(&bytes, &off).map(|tx| tx.unsigned().operation.kind());
        if OperationKind::ASSETS
            .iter()
            .any(|asset| kind_name(*asset) == kind)
        {
            assert_eq!(
                answer.map_err(|error| error.code()),
                Err("reserved_type"),
                "{}",
                record["id"]
            );
            compared += 1;
        } else if moves_another_asset_by_an_identity_operation(input) {
            // The identity layer's refusal, as before the release.
            let refused = answer.map_err(|error| error.code());
            assert_eq!(refused, Err("asset_not_accepted"), "{}", record["id"]);
        } else {
            assert!(answer.is_ok(), "{}", record["id"]);
        }
    }
    assert_eq!(compared, 41);
}

fn exit_read_answer(input: &Value) -> Value {
    let rules = rules_of(input);
    let bytes = transaction_bytes(input);
    let tx = match Tx::decode(&bytes, &rules) {
        Ok(tx) => tx,
        Err(error) => return json!({ "error": error.code() }),
    };
    written_again(&tx, &rules, &bytes);
    // The answer is the production reader's: no test computes the label.
    let Some(exit) = read_exit(&tx) else {
        return json!({ "exit": false, "kind": kind_name(tx.unsigned().operation.kind()) });
    };
    json!({
        "exit": true,
        "transaction_id": exit.transaction_id,
        "sender": hex::encode(exit.sender.as_bytes()),
        "asset": exit.asset.to_hex(),
        "asset_is_root": exit.asset_is_root,
        "amount": exit.amount.to_string(),
        "memo": { "text": exit.memo, "hex": hex::encode(exit.memo.as_bytes()) },
        "memo_empty": exit.memo.is_empty(),
        "counted_as": exit.counted_as,
    })
}

#[test]
fn an_exit_is_read_from_the_transaction_bytes_alone_as_every_exit_read_record_says() {
    let all = records("ac-bodies");
    let chosen = of_op(&all, "exit.read");
    assert_eq!(chosen.len(), 16);
    for record in chosen {
        let answer = exit_read_answer(&record["input"]);
        assert_eq!(answer, record["output"], "{}", record["id"]);
    }
    judged("exit.read", 16);
}

/// The unsigned transaction of the bytes `U`, read field by field in the order of
/// `transactions.md` and its body by the operation's reader, under the records' limits.
fn unsigned_of(bytes: &[u8]) -> UnsignedTransaction<Operation> {
    let mut reader = Reader::new(bytes);
    assert_eq!(reader.u8().expect("format"), 1);
    let group = reader.u32_le().expect("group");
    let ty = reader.u16_le().expect("type");
    let kind = OperationKind::from_pair(group, ty).expect("a defined pair");
    let nonce = reader.u64_le().expect("nonce");
    let sender: [u8; 32] = reader.array().expect("sender");
    let fee = u128::from_le_bytes(reader.array().expect("fee"));
    let memo_len = usize::from(reader.u8().expect("memo length"));
    let memo = Memo::from_bytes(reader.bytes(memo_len).expect("memo")).expect("a memo");
    let limits = BodyLimits {
        time_locks: Some(bounds()),
        ..BodyLimits::fresh()
    };
    let operation = Operation::read(kind, &mut reader, fee, &limits).expect("a body");
    assert!(reader.is_empty(), "bytes after the body");
    UnsignedTransaction {
        nonce,
        sender,
        fee,
        memo,
        operation,
    }
}

/// The id of the unsigned bytes, after they are read and written again to the same bytes.
fn id_of(unsigned_hex: &Value) -> String {
    let bytes = bytes(unsigned_hex);
    let unsigned = unsigned_of(&bytes);
    assert_eq!(encode_unsigned(&unsigned).expect("written"), bytes);
    let id = transaction_id(&bytes);
    assert_eq!(unsigned.id().expect("an id"), id);
    id.to_hex()
}

#[test]
fn the_transaction_ids_of_the_asset_group_answer_every_id_tx_record() {
    let all = records("ac-ids");
    let chosen = of_op(&all, "id.tx");
    assert_eq!(chosen.len(), 12);
    judged("id.tx", 12);
    for record in chosen {
        let input = &record["input"];
        let answer = json!({
            "txid": id_of(&input["unsigned_hex"]),
            "unsigned_length": bytes(&input["unsigned_hex"]).len(),
        });
        assert_eq!(answer, record["output"], "{}", record["id"]);
    }
}

#[test]
fn a_changed_fee_changes_the_transaction_id_as_every_id_tx_fee_change_record_says() {
    let all = records("ac-ids");
    let chosen = of_op(&all, "id.tx_fee_change");
    assert_eq!(chosen.len(), 12);
    judged("id.tx_fee_change", 12);
    for record in chosen {
        let input = &record["input"];
        let (a, b) = (
            id_of(&input["unsigned_hex_a"]),
            id_of(&input["unsigned_hex_b"]),
        );
        let kind = unsigned_of(&bytes(&input["unsigned_hex_a"]))
            .operation
            .kind();
        assert_eq!(kind_name(kind), input["kind"], "{}", record["id"]);
        let answer = json!({ "txid_a": a, "txid_b": b, "differs": a != b });
        assert_eq!(answer, record["output"], "{}", record["id"]);
    }
}

/// The count line the vector runner of the test harness reads: this file compared every one of
/// the `records` records of `op` it names. A record that differs fails its test, and the lines of
/// a file with a failed test do not count.
fn judged(op: &str, records: usize) {
    println!("vector records judged: {op} {records}");
}
