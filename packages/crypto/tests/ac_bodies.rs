//! The bodies of the asset operations against the candidate vectors of the reference model
//! (`vectors/ac/ac-bodies.jsonl`, written by `tools/seedbed-model`): every `body.encode` and
//! `body.decode` record of the seven kinds, compared record by record. The `tx.decode` and
//! `exit.read` records need a whole transaction of an asset type and wait for the operation type to
//! know the asset operations.

use std::path::PathBuf;

use heartwood_crypto::assets::fields::MetadataRef;
use heartwood_crypto::assets::{
    AssetCreate, AssetExit, AssetMetadataUpdate, AssetName, AssetSymbol, AuthorityPropose,
    AuthorityRole, AuthorityTarget, Decimals, DistributionEntry, MetadataUri,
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

/// The seven asset operation kinds and how many records of each op the class holds.
const KINDS: [(&str, usize, usize); 7] = [
    ("asset_create", 7, 148),
    ("asset_metadata_update", 3, 65),
    ("authority_propose", 2, 140),
    ("authority_accept", 2, 74),
    ("authority_cancel", 1, 39),
    ("authority_renounce", 1, 39),
    ("asset_exit", 3, 159),
];

fn metadata_json(metadata: Option<&MetadataRef>) -> Value {
    metadata.map_or(Value::Null, |m| {
        json!({
            "content_hash": hex::encode(&m.content_hash),
            "uri_hex": hex::encode(m.uri.as_str().as_bytes()),
        })
    })
}

fn metadata_of(value: &Value) -> Option<MetadataRef> {
    (!value.is_null()).then(|| MetadataRef {
        uri: MetadataUri::parse(&bytes(&value["uri_hex"])).expect("a URI"),
        content_hash: bytes32(&value["content_hash"]),
    })
}

fn asset_of(value: &Value) -> AssetId {
    AssetId::from_bytes(bytes32(value))
}

fn role_of(value: &Value) -> AuthorityRole {
    AuthorityRole::from_byte(u8::try_from(small(value)).expect("a byte")).expect("a role")
}

/// The bytes the production encoder writes for the body a record describes.
fn encode(kind: &str, body: &Value) -> Vec<u8> {
    match kind {
        "asset_create" => {
            let list = (body["distribution"].as_array().expect("a list").iter())
                .map(|entry| DistributionEntry {
                    recipient: Address::from_bytes(bytes32(&entry["recipient"])),
                    amount: amount(&entry["amount"]),
                })
                .collect();
            AssetCreate::new(
                AssetName::parse(&bytes(&body["name_hex"])).expect("a name"),
                AssetSymbol::parse(&bytes(&body["symbol_hex"])).expect("a symbol"),
                Decimals::new(u8::try_from(small(&body["decimals"])).expect("a byte"))
                    .expect("decimals"),
                amount(&body["supply"]),
                metadata_of(&body["metadata"]),
                list,
            )
            .expect("a creation")
            .to_bytes()
        }
        "asset_metadata_update" => AssetMetadataUpdate {
            asset: asset_of(&body["asset"]),
            metadata: metadata_of(&body["metadata"]),
        }
        .to_bytes(),
        "authority_propose" => AuthorityPropose {
            asset: asset_of(&body["asset"]),
            role: role_of(&body["role"]),
            holder: Address::from_bytes(bytes32(&body["holder"])),
        }
        .to_bytes(),
        "authority_accept" | "authority_cancel" | "authority_renounce" => AuthorityTarget {
            asset: asset_of(&body["asset"]),
            role: role_of(&body["role"]),
        }
        .to_bytes(),
        "asset_exit" => AssetExit::new(asset_of(&body["asset"]), amount(&body["amount"]))
            .expect("an exit")
            .to_bytes(),
        other => panic!("not an asset body: {other}"),
    }
}

/// The answer of a `body.decode` record: the body as the record writes it, or the refusal.
fn decode(kind: &str, raw: &[u8]) -> Value {
    let body = match kind {
        "asset_create" => AssetCreate::from_bytes(raw).map(|b| {
            let list: Vec<Value> = (b.distribution().iter())
                .map(|entry| {
                    json!({
                        "amount": entry.amount.to_string(),
                        "recipient": hex::encode(entry.recipient.as_bytes()),
                    })
                })
                .collect();
            json!({
                "decimals": b.decimals.get(),
                "distribution": list,
                "metadata": metadata_json(b.metadata.as_ref()),
                "name_hex": hex::encode(b.name.as_str().as_bytes()),
                "supply": b.supply().to_string(),
                "symbol_hex": hex::encode(b.symbol.as_str().as_bytes()),
            })
        }),
        "asset_metadata_update" => AssetMetadataUpdate::from_bytes(raw).map(|b| {
            json!({ "asset": b.asset.to_hex(), "metadata": metadata_json(b.metadata.as_ref()) })
        }),
        "authority_propose" => AuthorityPropose::from_bytes(raw).map(|b| {
            json!({
                "asset": b.asset.to_hex(),
                "holder": hex::encode(b.holder.as_bytes()),
                "role": b.role.wire_value(),
            })
        }),
        "authority_accept" | "authority_cancel" | "authority_renounce" => {
            AuthorityTarget::from_bytes(raw)
                .map(|b| json!({ "asset": b.asset.to_hex(), "role": b.role.wire_value() }))
        }
        "asset_exit" => AssetExit::from_bytes(raw).map(|b| {
            json!({ "amount": b.amount().to_string(), "asset": b.asset.to_hex() })
        }),
        other => panic!("not an asset body: {other}"),
    };
    body.map_or_else(
        |error| json!({ "error": error.code() }),
        |body| json!({ "body": body }),
    )
}

/// `ac-bodies` `body.encode` and `body.decode` of the seven asset operation kinds: the production
/// encoder writes every encoded record's bytes, and the strict reader answers every decoded
/// record (the stored records only: no byte of them is changed here).
#[test]
fn asset_bodies_answer_every_record() {
    let all = records("ac-bodies");
    for (kind, encoded, decoded) in KINDS {
        let of_kind = |op: &str| -> Vec<&Value> {
            of_op(&all, op)
                .into_iter()
                .filter(|record| record["input"]["kind"] == kind)
                .collect()
        };
        let encodes = of_kind("body.encode");
        assert_eq!(encodes.len(), encoded, "{kind}: encode records");
        judged("body.encode", encoded);
        for record in encodes {
            let raw = encode(kind, &record["input"]["body"]);
            let answer = json!({ "hex": hex::encode(&raw), "length": raw.len() });
            assert_eq!(answer, record["output"], "{}", record["id"]);
        }
        let decodes = of_kind("body.decode");
        assert_eq!(decodes.len(), decoded, "{kind}: decode records");
        judged("body.decode", decoded);
        for record in decodes {
            let answer = decode(kind, &bytes(&record["input"]["hex"]));
            assert_eq!(answer, record["output"], "{}", record["id"]);
        }
    }
}

/// The bytes a body is written to again after the strict reader accepts `raw`, or `None` where it
/// refuses them.
fn re_encode(kind: &str, raw: &[u8]) -> Option<Vec<u8>> {
    match kind {
        "asset_create" => AssetCreate::from_bytes(raw).ok().map(|b| b.to_bytes()),
        "asset_metadata_update" => AssetMetadataUpdate::from_bytes(raw)
            .ok()
            .map(|b| b.to_bytes()),
        "authority_propose" => AuthorityPropose::from_bytes(raw).ok().map(|b| b.to_bytes()),
        "authority_accept" | "authority_cancel" | "authority_renounce" => {
            AuthorityTarget::from_bytes(raw).ok().map(|b| b.to_bytes())
        }
        "asset_exit" => AssetExit::from_bytes(raw).ok().map(|b| b.to_bytes()),
        other => panic!("not an asset body: {other}"),
    }
}

/// One encoding per value: every stored `body.decode` record that the reader accepts is written
/// back to exactly its own bytes, and every stored `body.encode` output reads and is written back
/// to itself (the stored records only: no byte of them is changed here).
#[test]
fn accepted_bodies_are_written_back_to_their_own_bytes() {
    let all = records("ac-bodies");
    let (mut decoded, mut encoded) = (0, 0);
    for (kind, _, _) in KINDS {
        for record in of_op(&all, "body.decode") {
            if record["input"]["kind"] != kind || record["output"].get("body").is_none() {
                continue;
            }
            let raw = bytes(&record["input"]["hex"]);
            assert_eq!(re_encode(kind, &raw), Some(raw), "{}", record["id"]);
            decoded += 1;
        }
        for record in of_op(&all, "body.encode") {
            if record["input"]["kind"] != kind {
                continue;
            }
            let raw = bytes(&record["output"]["hex"]);
            assert_eq!(re_encode(kind, &raw), Some(raw), "{}", record["id"]);
            encoded += 1;
        }
    }
    assert!(decoded > 0, "accepted decode records");
    assert_eq!(encoded, KINDS.iter().map(|(_, e, _)| e).sum::<usize>());
}

/// The count line the vector runner of the test harness reads: this file compared every one of
/// the `records` records of `op` it names. A record that differs fails its test, and the lines of
/// a file with a failed test do not count.
fn judged(op: &str, records: usize) {
    println!("vector records judged: {op} {records}");
}
