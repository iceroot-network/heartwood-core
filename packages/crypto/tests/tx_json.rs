//! The JSON form of transactions against the stored records `vectors/id/I15`: every transaction
//! the vectors hold written as JSON equals the stored object, every stored object reads back to the
//! stored bytes and id, and the ordinary refusals (a wrong type, an out-of-range value, a field in
//! the wrong shape) carry the stored code. The refusals that need a cut or tampered key, signature
//! or frame are not written here.

use heartwood_crypto::transactions::codec::{Transaction, TxRules};
use heartwood_crypto::transactions::json::{
    from_submit_json, to_submit_json, to_view_body, to_view_witness,
};
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::{Hrp, hex};
use serde_json::{Value, json};

type Tx = Transaction<Operation>;

fn records() -> Vec<Value> {
    let path = format!("{}/../../vectors/id/I15.jsonl", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|record| record.get("meta").is_none())
        .collect()
}

fn str_of<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_else(|| panic!("no {key}"))
}

fn hrp_of(record: &Value) -> Hrp {
    Hrp::from_text(str_of(&record["input"], "network_prefix")).expect("prefix")
}

/// The decoder's rules for the record: the genesis block's for the transactions of the genesis.
fn rules_of(record: &Value) -> TxRules {
    if str_of(record, "note").starts_with("genesis") {
        TxRules::default().for_genesis()
    } else {
        TxRules::default()
    }
}

#[test]
fn a_transaction_written_as_json_is_the_stored_object() {
    let mut count = 0;
    for record in records().iter().filter(|r| r["op"] == "tx_to_json") {
        let note = str_of(record, "note");
        let bytes = hex::decode(str_of(&record["input"], "t")).unwrap();
        let tx = Tx::decode(&bytes, &rules_of(record)).unwrap_or_else(|e| panic!("{note}: {e}"));
        assert_eq!(
            to_submit_json(&tx, hrp_of(record)),
            record["output"]["json"],
            "{note}"
        );
        count += 1;
    }
    assert_eq!(count, 25);
}

#[test]
fn stored_objects_read_back_to_the_stored_bytes_and_ids() {
    let (mut accepted, mut refused) = (0, 0);
    for record in records().iter().filter(|r| r["op"] == "tx_from_json") {
        let note = str_of(record, "note");
        let result = from_submit_json(&record["input"]["json"], hrp_of(record), &rules_of(record));
        match record["output"].get("refusal").and_then(Value::as_str) {
            Some(code) => {
                let error = result.expect_err(note);
                assert_eq!(error.code(), code, "{note}");
                refused += 1;
            }
            None => {
                let tx = result.unwrap_or_else(|e| panic!("{note}: {e}"));
                assert_eq!(
                    hex::encode(tx.bytes()),
                    str_of(&record["output"], "t"),
                    "{note}"
                );
                assert_eq!(
                    hex::encode(&tx.id().0),
                    str_of(&record["output"], "txid"),
                    "{note}"
                );
                accepted += 1;
            }
        }
    }
    eprintln!("I15 tx_from_json: {accepted} accepted, {refused} refused");
    assert_eq!((accepted, refused), (29, 39));
}

#[test]
fn the_fields_of_a_refusal_are_named() {
    let record = records()
        .into_iter()
        .find(|r| r["op"] == "tx_from_json" && str_of(r, "note") == "TRANSFER, two outputs")
        .expect("record");
    let (hrp, rules) = (hrp_of(&record), TxRules::default());
    let good = record["input"]["json"].clone();
    let refused = |mutate: &dyn Fn(&mut Value)| {
        let mut object = good.clone();
        mutate(&mut object);
        from_submit_json(&object, hrp, &rules).expect_err("refused")
    };
    let error = refused(&|o| o["fee"] = json!("1.5"));
    assert_eq!((error.code(), error.field()), ("bad_amount_text", "fee"));
    let error = refused(&|o| o["body"]["outputs"][0]["amount"] = json!(5));
    assert_eq!((error.code(), error.field()), ("bad_amount_text", "amount"));
    let error = refused(&|o| o["body"]["asset_id"] = json!("00".repeat(31)));
    assert_eq!((error.code(), error.field()), ("bad_length", "asset_id"));
    let error = refused(&|o| o["body"]["asset_id"] = json!("0".repeat(63)));
    assert_eq!((error.code(), error.field()), ("bad_length", "asset_id"));
    let error = refused(&|o| o["body"]["asset_id"] = json!(""));
    assert_eq!((error.code(), error.field()), ("bad_length", "asset_id"));
    let error = refused(&|o| o["body"]["asset_id"] = json!("zz".repeat(32)));
    assert_eq!((error.code(), error.field()), ("bad_hex", "asset_id"));
    let error = refused(&|o| {
        o.as_object_mut().unwrap().remove("memo");
    });
    assert_eq!((error.code(), error.field()), ("missing_field", "memo"));
    assert_eq!(error.to_string(), "missing_field (memo)");
}

#[test]
fn the_first_refusal_is_the_one_in_the_order_of_the_specification() {
    let record = records()
        .into_iter()
        .find(|r| r["op"] == "tx_from_json" && str_of(r, "note") == "TRANSFER, two outputs")
        .expect("record");
    let (hrp, rules) = (hrp_of(&record), TxRules::default());
    let mut object = record["input"]["json"].clone();
    // a bad type, a bad body, a bad memo and a bad format: the type is judged first, then the body,
    // then the memo, and the format only after the witness
    object["format"] = json!(256);
    object["memo"] = json!(5);
    object["body"]["asset_id"] = json!("zz");
    object["type"] = json!(9);
    let code = |object: &Value| from_submit_json(object, hrp, &rules).unwrap_err().code();
    assert_eq!(code(&object), "unknown_type");
    object["type"] = json!(6);
    assert_eq!(code(&object), "bad_hex");
    object["body"]["asset_id"] = json!("00".repeat(32));
    assert_eq!(code(&object), "bad_memo");
    object["memo"] = json!("");
    assert_eq!(code(&object), "bad_number");
    object["format"] = json!(1);
    assert!(from_submit_json(&object, hrp, &rules).is_ok());
}

#[test]
fn the_view_form_has_key_ids_and_signature_lengths_and_no_keys_or_proofs() {
    let mut seen = 0;
    for record in records().iter().filter(|r| r["op"] == "tx_to_json") {
        let note = str_of(record, "note");
        let bytes = hex::decode(str_of(&record["input"], "t")).unwrap();
        let tx = Tx::decode(&bytes, &rules_of(record)).unwrap();
        let hrp = hrp_of(record);
        let view = to_view_body(&tx.unsigned().operation, hrp);
        let submit = &record["output"]["json"]["body"];
        // the same field names, except that a key becomes its id and a proof is left out
        let text = view.to_string();
        assert!(
            !text.contains("public_key") && !text.contains("proof"),
            "{note}"
        );
        for (name, value) in submit.as_object().unwrap() {
            if !matches!(
                name.as_str(),
                "public_key" | "proof" | "keys" | "members" | "authorization"
            ) {
                assert_eq!(&view[name], value, "{note}: {name}");
            }
        }
        let witness = to_view_witness(tx.witnesses());
        for (shown, entry) in witness.as_array().unwrap().iter().zip(tx.witnesses()) {
            assert_eq!(shown["member"], json!(entry.member), "{note}");
            assert_eq!(shown["signature_length"], json!(3309), "{note}");
            assert_eq!(
                shown.get("key_id").is_some(),
                entry.public_key.is_some(),
                "{note}"
            );
        }
        seen += 1;
    }
    assert_eq!(seen, 25);
}

#[test]
fn a_key_is_shown_by_its_id_in_the_view_form() {
    let record = records()
        .into_iter()
        .find(|r| r["op"] == "tx_to_json" && str_of(r, "note") == "SECOND_KEY_REGISTER")
        .expect("record");
    let bytes = hex::decode(str_of(&record["input"], "t")).unwrap();
    let tx = Tx::decode(&bytes, &TxRules::default()).unwrap();
    let view = to_view_body(&tx.unsigned().operation, hrp_of(&record));
    let Operation::SecondKeyRegister(body) = &tx.unsigned().operation else {
        panic!("a second key registration");
    };
    assert_eq!(
        view,
        json!({ "scheme": 2, "key_id": hex::encode(&body.key.key.key_id().0) })
    );
}
