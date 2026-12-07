//! The typed forms of the thirteen operations of the asset group (`docs/spec/api.md` sections 6.1
//! and 6.2): the submit form is a lossless text form of the bytes, the view form a compact one.
//!
//! The stored transactions of `vectors/ac` (the `tx.decode` records of `ac-bodies`) and of
//! `vectors/ac-signed` (the `apply` records of `ac-rules` and `ac-swap`, with real signatures) are
//! written as the submit form and read back, and the bytes must equal the stored ones. A form test
//! verifies no signature, so the transactions with a signature the rules refuse are read as well;
//! each test prints the number of records it read.

use std::path::PathBuf;

use heartwood_crypto::assets::{TimeLockBounds, fields::last_slot};
use heartwood_crypto::managers::SeedbedFeatures;
use heartwood_crypto::transactions::json::{from_submit_json, to_submit_json, to_view_body};
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_primitives::{Hrp, hex};
use serde_json::{Value, json};

const HRP: Hrp = Hrp::Tice;

fn records(directory: &str, class: &str) -> Vec<Value> {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "..",
        "vectors",
        directory,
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

fn on() -> SeedbedFeatures {
    SeedbedFeatures {
        assets: true,
        time_locks: true,
        htlc: true,
        swaps: true,
    }
}

fn rules(features: SeedbedFeatures) -> TxRules {
    TxRules {
        seedbed: features,
        time_locks: Some(TimeLockBounds {
            max_entries: 256,
            last_slot: last_slot(8),
        }),
        ..TxRules::default()
    }
}

fn decode(bytes: &[u8]) -> Option<Transaction<Operation>> {
    Transaction::<Operation>::decode(bytes, &rules(on())).ok()
}

/// The submit form of `bytes` read back is the same bytes. Returns whether the transaction was one
/// of the asset group.
fn round_trip(bytes: &[u8], id: &str) -> Option<bool> {
    let transaction = decode(bytes)?;
    let form = to_submit_json(&transaction, HRP);
    let back = from_submit_json(&form, HRP, &rules(on()))
        .unwrap_or_else(|error| panic!("{id}: the submit form is refused: {error}"));
    assert_eq!(back.bytes(), bytes, "{id}: the bytes differ");
    // With the id member the answer is the same, and the form is stable.
    let mut with_id = form.clone();
    with_id["id"] = json!(hex::encode(&transaction.id().0));
    assert!(
        from_submit_json(&with_id, HRP, &rules(on())).is_ok(),
        "{id}"
    );
    assert_eq!(to_submit_json(&back, HRP), form, "{id}");
    // The view body of the same operation is an object, whatever its kind.
    let view = to_view_body(&transaction.unsigned().operation, HRP);
    assert!(view.is_object(), "{id}: the view body is not an object");
    Some(transaction.unsigned().operation.kind().feature().is_some())
}

fn counted(text: &str, count: usize) {
    println!("json form records read: {text} {count}");
}

/// Every stored transaction of `ac-bodies` that decodes under the switches on is written and read
/// again.
#[test]
fn the_stored_transactions_of_the_bodies_round_trip() {
    let all = records("ac", "ac-bodies");
    let mut read = 0;
    let mut asset_kinds = std::collections::BTreeSet::new();
    for record in all.iter().filter(|record| record["op"] == "tx.decode") {
        if record["output"].get("error").is_some() {
            continue;
        }
        let bytes = hex::decode(record["input"]["hex"].as_str().expect("hex")).expect("hex");
        let id = record["id"].as_str().expect("an id");
        if let Some(is_asset) = round_trip(&bytes, id) {
            read += 1;
            if is_asset {
                asset_kinds.insert(record["output"]["kind"].to_string());
            }
        }
    }
    assert!(read >= 40, "only {read} stored transactions were read");
    assert!(
        asset_kinds.len() >= 10,
        "only {} kinds of the asset group: {asset_kinds:?}",
        asset_kinds.len()
    );
    counted("ac-bodies tx.decode", read);
}

/// The signed twins: the transaction of every `apply` record with real signatures is written and
/// read again, accepted by the rules or not.
#[test]
fn the_signed_transactions_round_trip() {
    let mut read = 0;
    let mut skipped = 0;
    for class in ["ac-rules", "ac-swap"] {
        for record in records("ac-signed", class)
            .iter()
            .filter(|record| record["op"] == "apply")
        {
            let Some(text) = record["output"]["tx_hex"].as_str() else {
                continue;
            };
            let bytes = hex::decode(text).expect("hex");
            match round_trip(&bytes, record["id"].as_str().expect("an id")) {
                Some(_) => read += 1,
                None => skipped += 1,
            }
        }
    }
    assert!(
        read >= 300,
        "only {read} signed transactions were read ({skipped} not decodable)"
    );
    counted("ac-signed apply", read);
}

/// Where the switches are off the typed form of every asset type is `unknown_type`, as it was
/// before the forms existed, and the pairs of the other types are unchanged.
#[test]
fn the_forms_of_the_asset_group_are_unknown_where_the_switches_are_off() {
    let all = records("ac", "ac-bodies");
    let mut seen = std::collections::BTreeSet::new();
    let mut count = 0;
    for record in all.iter().filter(|record| record["op"] == "tx.decode") {
        if record["output"].get("error").is_some() {
            continue;
        }
        let bytes = hex::decode(record["input"]["hex"].as_str().expect("hex")).expect("hex");
        let Some(transaction) = decode(&bytes) else {
            continue;
        };
        let kind = transaction.unsigned().operation.kind();
        if kind.feature().is_none() {
            continue;
        }
        let form = to_submit_json(&transaction, HRP);
        let error = from_submit_json(&form, HRP, &rules(SeedbedFeatures::default()))
            .expect_err("a form of the asset group is refused with every switch off");
        assert_eq!(error.code(), "unknown_type", "{}", record["id"]);
        // Each switch alone takes only the kinds of its own.
        for (features, switch) in [
            (
                SeedbedFeatures {
                    assets: true,
                    ..SeedbedFeatures::default()
                },
                "assets",
            ),
            (
                SeedbedFeatures {
                    time_locks: true,
                    ..SeedbedFeatures::default()
                },
                "timeLocks",
            ),
            (
                SeedbedFeatures {
                    htlc: true,
                    ..SeedbedFeatures::default()
                },
                "htlc",
            ),
            (
                SeedbedFeatures {
                    swaps: true,
                    ..SeedbedFeatures::default()
                },
                "swaps",
            ),
        ] {
            let taken = kind
                .feature()
                .is_some_and(|feature| feature.is_on(&features));
            let answer = from_submit_json(&form, HRP, &rules(features));
            assert_eq!(answer.is_ok(), taken, "{} under {switch}", record["id"]);
        }
        seen.insert(kind.name());
        count += 1;
    }
    assert_eq!(seen.len(), OperationKind::ASSETS.len(), "{seen:?}");
    counted("ac-bodies switches", count);
}

/// The reader's own refusals, on plain objects: no byte and no signature is involved.
#[test]
fn the_reader_refuses_a_malformed_asset_object_with_the_codes_of_the_specification() {
    let all = records("ac", "ac-bodies");
    let record = all
        .iter()
        .find(|record| {
            record["op"] == "tx.decode"
                && record["output"]["kind"] == "asset_exit"
                && record["output"].get("error").is_none()
        })
        .expect("an exit record");
    let bytes = hex::decode(record["input"]["hex"].as_str().expect("hex")).expect("hex");
    let transaction = decode(&bytes).expect("decodes");
    let good = to_submit_json(&transaction, HRP);
    let refused = |form: &Value| {
        from_submit_json(form, HRP, &rules(on()))
            .expect_err("refused")
            .code()
    };
    let mut form = good.clone();
    form["body"].as_object_mut().unwrap().remove("amount");
    assert_eq!(refused(&form), "missing_field");
    let mut form = good.clone();
    form["body"]["extra"] = json!(1);
    assert_eq!(refused(&form), "unknown_field");
    let mut form = good.clone();
    form["type_name"] = json!("ASSET_CREATE");
    assert_eq!(refused(&form), "type_name_mismatch");
    let mut form = good.clone();
    form["body"]["amount"] = json!(5);
    assert_eq!(refused(&form), "bad_amount_text");
    let mut form = good.clone();
    form["body"]["amount"] = json!("-5");
    assert_eq!(refused(&form), "bad_amount_text");
    let mut form = good.clone();
    form["body"]["asset_id"] = json!("ab");
    assert_eq!(refused(&form), "bad_length");
    let mut form = good.clone();
    form["body"]["asset_id"] = json!("AB".repeat(32));
    assert_eq!(refused(&form), "bad_hex");
    let mut form = good.clone();
    form["body"]["amount"] = json!("0");
    assert_eq!(refused(&form), "invalid_exit_amount");
    let mut form = good;
    form["body"]["amount"] = json!("340282366920938463463374607431768211456");
    assert_eq!(refused(&form), "amount_overflow");
}

/// The view body of each kind has the members of `api.md` 6.2 and none of the keys or proofs.
#[test]
fn the_view_body_of_each_kind_has_its_members() {
    let want: [(&str, &[&str]); 13] = [
        (
            "asset_create",
            &[
                "name",
                "symbol",
                "decimals",
                "supply",
                "metadata",
                "distribution",
            ],
        ),
        ("asset_metadata_update", &["asset_id", "metadata"]),
        ("authority_propose", &["asset_id", "role", "holder"]),
        ("authority_accept", &["asset_id", "role"]),
        ("authority_cancel", &["asset_id", "role"]),
        ("authority_renounce", &["asset_id", "role"]),
        ("time_lock_transfer", &["asset_id", "entries"]),
        ("time_lock_claim", &["asset_id", "lock_ids"]),
        (
            "htlc_lock",
            &[
                "asset_id",
                "recipient",
                "amount",
                "hash_lock",
                "expiry_height",
            ],
        ),
        ("htlc_claim", &["asset_id", "lock_id", "secret"]),
        ("htlc_refund", &["asset_id", "lock_id"]),
        (
            "swap",
            &[
                "offer_version",
                "maker",
                "give_asset",
                "give_amount",
                "want_asset",
                "want_amount",
                "expiry_height",
                "maker_nonce",
                "offer_id",
                "offer_witness",
            ],
        ),
        ("asset_exit", &["asset_id", "amount"]),
    ];
    let mut found = std::collections::BTreeSet::new();
    for class in ["ac-rules", "ac-swap"] {
        for record in records("ac-signed", class)
            .iter()
            .filter(|record| record["op"] == "apply")
        {
            let Some(text) = record["output"]["tx_hex"].as_str() else {
                continue;
            };
            let Some(transaction) = decode(&hex::decode(text).expect("hex")) else {
                continue;
            };
            let operation = &transaction.unsigned().operation;
            if operation.kind().feature().is_none() {
                continue;
            }
            let name = operation.kind().name().to_lowercase();
            let (_, members) = want
                .iter()
                .find(|(kind, _)| *kind == name)
                .unwrap_or_else(|| panic!("no members for {name}"));
            let view = to_view_body(operation, HRP);
            let mut have: Vec<&str> = view
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            have.sort_unstable();
            let mut expected = members.to_vec();
            expected.sort_unstable();
            assert_eq!(have, expected, "{name}");
            found.insert(name);
        }
    }
    assert_eq!(found.len(), 13, "{found:?}");
    counted("ac-signed view kinds", found.len());
}
