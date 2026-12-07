//! The body of the swap (the maker's signed offer) and the offer id against the candidate vectors
//! of the reference model (`vectors/ac`, written by `tools/seedbed-model`): every `body.encode` and
//! `body.decode` record of `swap` (`ac-bodies`), every `id.offer` record and the `id.offer_change`
//! records whose two offers are offers (`ac-ids`), compared record by record. The stored records
//! only: no byte of them is changed here, and no signature is made or checked (the offer's signing
//! message and the check of its witness are not part of the body codec).

use std::path::PathBuf;

use heartwood_crypto::assets::{Swap, SwapOffer};
use heartwood_crypto::transactions::codec::Witness;
use heartwood_primitives::hex;
use heartwood_primitives::{Address, AnyPublicKey, AnySignature, AssetId, SchemeId};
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

/// `multisig.maxKeys` of every network of this release, the witness limit the records are read
/// under.
const MAX_WITNESS_ENTRIES: u8 = 5;

/// The offer a record describes, or `None` when its fields break a rule of the offer (only version
/// 1 exists, the assets differ, both amounts are at least 1).
fn offer_of(value: &Value) -> Option<SwapOffer> {
    if small(&value["version"]) != 1 {
        return None;
    }
    SwapOffer::new(
        Address::from_bytes(bytes32(&value["maker"])),
        AssetId::from_bytes(bytes32(&value["give_asset"])),
        amount(&value["give_amount"]),
        AssetId::from_bytes(bytes32(&value["want_asset"])),
        amount(&value["want_amount"]),
        u32::try_from(small(&value["expiry_height"])).expect("a u32"),
        small(&value["maker_nonce"]),
    )
    .ok()
}

fn witness_of(value: &Value) -> Witness {
    assert_eq!(
        small(&value["scheme"]),
        u64::from(SchemeId::MlDsa65.wire_value())
    );
    let key = bytes(&value["key_hex"]);
    Witness {
        scheme: SchemeId::MlDsa65,
        member: u8::try_from(small(&value["member"])).expect("a byte"),
        public_key: (!key.is_empty())
            .then(|| AnyPublicKey::from_bytes(SchemeId::MlDsa65, &key).expect("a key")),
        signature: AnySignature::from_bytes(SchemeId::MlDsa65, &bytes(&value["signature_hex"]))
            .expect("a signature"),
    }
}

fn offer_json(offer: &SwapOffer) -> Value {
    json!({
        "expiry_height": offer.expiry_height(),
        "give_amount": offer.give_amount().to_string(),
        "give_asset": offer.give_asset().to_hex(),
        "maker": hex::encode(offer.maker().as_bytes()),
        "maker_nonce": offer.maker_nonce(),
        "version": 1,
        "want_amount": offer.want_amount().to_string(),
        "want_asset": offer.want_asset().to_hex(),
    })
}

fn swap_json(swap: &Swap) -> Value {
    let mut offer = offer_json(swap.offer());
    let witness: Vec<Value> = (swap.witness().iter())
        .map(|entry| {
            json!({
                "key_hex": entry.public_key.as_ref().map_or_else(String::new, |k| hex::encode(k.as_bytes())),
                "member": entry.member,
                "scheme": entry.scheme.wire_value(),
                "signature_hex": hex::encode(entry.signature.as_bytes()),
            })
        })
        .collect();
    offer["witness"] = json!(witness);
    json!({ "offer": offer })
}

/// `ac-bodies` `body.encode` and `body.decode` of `swap`: the production encoder writes every
/// encoded record's bytes, and the strict reader answers every decoded record.
#[test]
fn swap_bodies_answer_every_record() {
    let all = records("ac-bodies");
    let of_kind = |op: &str| -> Vec<&Value> {
        (of_op(&all, op).into_iter())
            .filter(|record| record["input"]["kind"] == "swap")
            .collect()
    };
    let encodes = of_kind("body.encode");
    assert_eq!(encodes.len(), 4);
    judged("body.encode", 4);
    for record in encodes {
        let body = &record["input"]["body"]["offer"];
        let offer = offer_of(body).expect("an offer");
        let witness = body["witness"].as_array().expect("a list");
        let witness = witness.iter().map(witness_of).collect();
        let swap = Swap::new(offer, witness, MAX_WITNESS_ENTRIES).expect("a swap");
        let raw = swap.to_bytes();
        let answer = json!({ "hex": hex::encode(&raw), "length": raw.len() });
        assert_eq!(answer, record["output"], "{}", record["id"]);
    }
    let decodes = of_kind("body.decode");
    assert_eq!(decodes.len(), 75);
    judged("body.decode", 75);
    for record in decodes {
        let raw = bytes(&record["input"]["hex"]);
        let answer = Swap::from_bytes(&raw, MAX_WITNESS_ENTRIES).map_or_else(
            |error| json!({ "error": error.code() }),
            |swap| json!({ "body": swap_json(&swap) }),
        );
        assert_eq!(answer, record["output"], "{}", record["id"]);
    }
}

/// One encoding per value: every accepted `body.decode` record and every `body.encode` output is
/// written back to exactly its own bytes.
#[test]
fn accepted_swap_bodies_are_written_back_to_their_own_bytes() {
    let all = records("ac-bodies");
    let swaps = (all.iter()).filter(|record| record["input"]["kind"] == "swap");
    let (mut decoded, mut encoded) = (0, 0);
    for record in swaps {
        let raw = match record["op"].as_str() {
            Some("body.decode") if record["output"].get("body").is_some() => {
                decoded += 1;
                bytes(&record["input"]["hex"])
            }
            Some("body.encode") => {
                encoded += 1;
                bytes(&record["output"]["hex"])
            }
            _ => continue,
        };
        let again = Swap::from_bytes(&raw, MAX_WITNESS_ENTRIES).map(|swap| swap.to_bytes());
        assert_eq!(again, Ok(raw), "{}", record["id"]);
    }
    assert_eq!((decoded, encoded), (8, 4));
}

/// `ac-ids` `id.offer`: `TH("heartwood/offer-id/v1", the 141 unsigned bytes)`, with the unsigned
/// bytes themselves.
#[test]
fn offer_ids_answer_every_record() {
    let all = records("ac-ids");
    let chosen = of_op(&all, "id.offer");
    assert_eq!(chosen.len(), 28);
    judged("id.offer", 28);
    for record in chosen {
        let offer = offer_of(&record["input"]["offer"]).expect("an offer");
        let unsigned = offer.unsigned_bytes();
        let answer = json!({
            "offer_id": hex::encode(offer.id().as_bytes()),
            "unsigned_hex": hex::encode(&unsigned),
            "unsigned_length": unsigned.len(),
        });
        assert_eq!(answer, record["output"], "{}", record["id"]);
    }
}

/// `ac-ids` `id.offer_change`: the id moves with every field. The records whose changed offer
/// breaks a rule of the offer (a version other than 1) describe no offer this type can hold and
/// are counted apart.
#[test]
fn offer_ids_change_with_every_field() {
    let all = records("ac-ids");
    let chosen = of_op(&all, "id.offer_change");
    assert_eq!(chosen.len(), 8);
    let mut compared = 0;
    let mut not_offers = Vec::new();
    for record in chosen {
        let base = offer_of(&record["input"]["base"]).expect("an offer");
        let Some(changed) = offer_of(&record["input"]["changed"]) else {
            not_offers.push(record["input"]["field"].as_str().expect("a field"));
            continue;
        };
        let answer = json!({
            "base_offer_id": hex::encode(base.id().as_bytes()),
            "changed_offer_id": hex::encode(changed.id().as_bytes()),
            "differs": base.id() != changed.id(),
        });
        assert_eq!(answer, record["output"], "{}", record["id"]);
        compared += 1;
    }
    assert_eq!((compared, not_offers), (7, vec!["version"]));
    judged("id.offer_change", compared);
}

/// The count line the vector runner of the test harness reads: this file compared every one of
/// the `records` records of `op` it names. A record that differs fails its test, and the lines of
/// a file with a failed test do not count.
fn judged(op: &str, records: usize) {
    println!("vector records judged: {op} {records}");
}
