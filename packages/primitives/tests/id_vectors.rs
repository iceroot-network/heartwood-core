//! The specification vectors (`vectors/id`, format `heartwood-vectors/2`) for the operations that
//! this crate delivers, checked against the stored expected values.
//!
//! This is the crate's own stand-in for the vector runner of the test harness: it runs the
//! positive records and the ordinary refusals only (no patched or cut bytes). Every record of
//! the operations below must be run, and the number run must equal the number in the file, so a
//! record cannot be skipped silently.
//!
//! Operations: I01 `bech32m_decode`, `address_from_key`, `address_text_encode`,
//! `address_text_parse`; I03 `signing_message`, `pop_signing_message`,
//! `name_transfer_signing_message`, `message_signing_message`, `signature_verify`; I07
//! `name_syntax`; I10 `ceremony_id`; I14 `amount_text_parse`, `amount_text_format`,
//! `asset_id_parse`, `root_constants`. The transaction operations of I03 (`tx_signing_message`,
//! `witness_encode`) belong to the transaction codec.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use heartwood_primitives::address::{Address, Hrp};
use heartwood_primitives::amount::Amount;
use heartwood_primitives::asset::{AssetId, ONE_ROOT, ROOT_DECIMALS, ROOT_GENESIS_SUPPLY};
use heartwood_primitives::keyid::node_id;
use heartwood_primitives::mldsa::{
    self, AfterAccept, AnyPublicKey, AnySignature, CrossCheckPolicy, InputKind, Sampling,
};
use heartwood_primitives::name::Name;
use heartwood_primitives::role::KeyRole;
use heartwood_primitives::signing::{
    self, ChainIdentity, SigningContext, SigningMessage, SigningTag,
};
use heartwood_primitives::{SchemeId, bech32m, hex};
use serde_json::Value;

fn records(class: &str) -> Vec<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/id")
        .join(format!("{class}.jsonl"));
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
        .unwrap_or_else(|| panic!("no text field {key} in {value}"))
}

fn bytes(value: &Value, key: &str) -> Vec<u8> {
    hex::decode(text(value, key)).expect("hexadecimal")
}

fn array32(value: &Value, key: &str) -> [u8; 32] {
    <[u8; 32]>::try_from(bytes(value, key).as_slice()).expect("32 bytes")
}

fn number(value: &Value, key: &str) -> u64 {
    let field = value.get(key).expect("a field");
    match field {
        Value::String(s) => s.parse().expect("a decimal"),
        other => other.as_u64().expect("a number"),
    }
}

fn hrp_of(prefix: &str) -> Hrp {
    Hrp::from_text(prefix).expect("ice or tice")
}

/// The counts of the records run, per `(class, operation)`.
#[derive(Default)]
struct Run {
    run: BTreeMap<(String, String), usize>,
    failures: Vec<String>,
}

impl Run {
    fn check(&mut self, record: &Value, actual: Value) {
        let class = text(record, "class").to_owned();
        let op = text(record, "op").to_owned();
        *self.run.entry((class, op.clone())).or_default() += 1;
        let expected = record.get("output").expect("an output");
        if &actual != expected {
            self.failures.push(format!(
                "{op} ({}): expected {expected}, got {actual}",
                text(record, "note")
            ));
        }
    }
}

fn refusal(code: &str) -> Value {
    serde_json::json!({ "refusal": code })
}

fn chain_of(input: &Value) -> ChainIdentity {
    ChainIdentity {
        chain_id: number(input, "chain_id"),
        genesis_hash: array32(input, "context"),
        hrp: Hrp::Tice,
    }
}

fn signing_tag(tag: &str) -> SigningTag {
    SigningTag::ALL
        .into_iter()
        .find(|candidate| candidate.domain_tag().as_str() == tag)
        .unwrap_or_else(|| panic!("no signing tag {tag}"))
}

fn public_key(bytes: &[u8]) -> AnyPublicKey {
    AnyPublicKey::from_bytes(SchemeId::MlDsa65, bytes).expect("a well-formed key")
}

#[test]
fn i01_addresses_and_bech32m_text() {
    let mut run = Run::default();
    for record in records("I01") {
        let input = record.get("input").expect("an input");
        match text(&record, "op") {
            "bech32m_decode" => {
                let actual = match bech32m::decode(text(input, "text")) {
                    Ok((hrp, data)) => serde_json::json!({ "hrp": hrp, "data": data }),
                    Err(error) => refusal(error.code()),
                };
                run.check(&record, actual);
            }
            "address_from_key" => {
                let key = bytes(input, "public_key");
                let scheme = SchemeId::MlDsa65;
                let address = Address::from_key_bytes(scheme, &key);
                let key_id = heartwood_primitives::KeyId::of(scheme, &key);
                let actual = serde_json::json!({
                    "address": hex::encode(address.as_bytes()),
                    "key_id": hex::encode(&key_id.0),
                    "node_id": hex::encode(&node_id(scheme, &key)),
                    "text_mainnet": address.to_text(Hrp::Ice),
                    "text_other": address.to_text(Hrp::Tice),
                });
                run.check(&record, actual);
                // The typed key gives the same address.
                assert_eq!(
                    Address::from_public_key(&public_key(&key)),
                    address,
                    "{}",
                    text(&record, "note")
                );
            }
            "address_text_encode" => {
                let address = Address::from_bytes(array32(input, "address"));
                let actual = serde_json::json!({
                    "text": address.to_text(hrp_of(text(input, "prefix")))
                });
                run.check(&record, actual);
            }
            "address_text_parse" => {
                let actual = match Address::parse(
                    text(input, "text"),
                    hrp_of(text(input, "network_prefix")),
                ) {
                    Ok(address) => {
                        serde_json::json!({ "address": hex::encode(address.as_bytes()) })
                    }
                    Err(error) => refusal(error.code()),
                };
                run.check(&record, actual);
            }
            other => panic!("unexpected I01 operation {other}"),
        }
    }
    finish("I01", run);
}

#[test]
fn i03_signing_messages_and_signatures() {
    mldsa::selftest::run().expect("the start-up self-test passes");
    let policy = CrossCheckPolicy {
        transactions: Sampling { every: 1 },
        consensus_objects: AfterAccept,
    };
    let mut run = Run::default();
    for record in records("I03") {
        let input = record.get("input").expect("an input");
        match text(&record, "op") {
            "signing_message" => {
                let message = SigningMessage::new(
                    signing_tag(text(input, "tag")),
                    &chain_of(input),
                    SigningContext::Chain,
                    &array32(input, "digest"),
                );
                let actual = serde_json::json!({ "message": hex::encode(message.as_bytes()) });
                run.check(&record, actual);
            }
            "pop_signing_message" => {
                let role = KeyRole::from_wire(u8::try_from(number(input, "role")).unwrap())
                    .expect("a role of 0 to 3");
                let account = Address::from_bytes(array32(input, "account"));
                let key = public_key(&bytes(input, "public_key"));
                let nonce = number(input, "nonce");
                let chain = chain_of(input);
                let message = signing::pop_message(
                    role,
                    &account,
                    nonce,
                    &key,
                    &chain,
                    SigningContext::Chain,
                );
                let actual = serde_json::json!({
                    "digest": hex::encode(&signing::pop_digest(role, &account, nonce, &key)),
                    "message": hex::encode(message.as_bytes()),
                });
                run.check(&record, actual);
            }
            "name_transfer_signing_message" => {
                let name = Name::new(text(input, "name")).expect("a name");
                let holder = Address::from_bytes(array32(input, "holder"));
                let recipient = Address::from_bytes(array32(input, "recipient"));
                let nonce = number(input, "holder_nonce");
                let expiry = u32::try_from(number(input, "expiry")).unwrap();
                let message = signing::name_transfer_message(
                    &name,
                    &holder,
                    &recipient,
                    nonce,
                    expiry,
                    &chain_of(input),
                    SigningContext::Chain,
                );
                let digest =
                    signing::name_transfer_digest(&name, &holder, &recipient, nonce, expiry);
                let actual = serde_json::json!({
                    "digest": hex::encode(&digest),
                    "message": hex::encode(message.as_bytes()),
                });
                run.check(&record, actual);
            }
            "message_signing_message" => {
                let message = signing::offchain_message(
                    &chain_of(input),
                    SigningContext::Chain,
                    text(input, "text"),
                );
                let digest = heartwood_primitives::hash::sha256(text(input, "text").as_bytes());
                let actual = serde_json::json!({
                    "digest": hex::encode(&digest),
                    "message": hex::encode(message.as_bytes()),
                });
                run.check(&record, actual);
            }
            "signature_verify" => {
                let key = public_key(&bytes(input, "public_key"));
                let signature =
                    AnySignature::from_bytes(SchemeId::MlDsa65, &bytes(input, "signature"))
                        .expect("a signature of the right length");
                let valid = mldsa::verify(
                    &policy,
                    InputKind::Transaction,
                    &key,
                    &bytes(input, "message"),
                    &signature,
                );
                run.check(&record, serde_json::json!({ "valid": valid }));
            }
            // The transaction codec's operations.
            "tx_signing_message" | "witness_encode" => {}
            other => panic!("unexpected I03 operation {other}"),
        }
    }
    finish("I03", run);
}

#[test]
fn i07_name_syntax() {
    let mut run = Run::default();
    for record in records("I07") {
        if text(&record, "op") != "name_syntax" {
            continue;
        }
        let input = record.get("input").expect("an input");
        let actual = match Name::from_bytes(&bytes(input, "name")) {
            Ok(_) => serde_json::json!({ "accepted": true }),
            Err(error) => refusal(error.code()),
        };
        run.check(&record, actual);
    }
    finish("I07", run);
}

#[test]
fn i10_ceremony_id() {
    let mut run = Run::default();
    for record in records("I10") {
        if text(&record, "op") != "ceremony_id" {
            continue;
        }
        let input = record.get("input").expect("an input");
        let nonce = bytes(input, "nonce");
        let epoch = number(input, "epoch");
        // An epoch above u32 and a nonce that is not 32 bytes cannot be written in the function's
        // types: they are refused before the call, with the codes the vectors name.
        let actual = if u32::try_from(epoch).is_err() {
            refusal("bad_epoch")
        } else if nonce.len() != 32 {
            refusal("bad_length")
        } else {
            let result = signing::ceremony_id(
                number(input, "chain_id"),
                text(input, "network_name"),
                u32::try_from(epoch).unwrap(),
                <&[u8; 32]>::try_from(nonce.as_slice()).unwrap(),
            );
            match result {
                Ok(id) => {
                    // The preimage is the vector's other field: check the hash of it.
                    let preimage = bytes(&record["output"], "preimage");
                    let expected = heartwood_primitives::domain::tagged_hash(
                        heartwood_primitives::domain::DomainTag::GenesisCeremony,
                        &[&preimage],
                    );
                    assert_eq!(id, expected, "{}", text(&record, "note"));
                    serde_json::json!({
                        "ceremony_id": hex::encode(&id),
                        "preimage": hex::encode(&preimage),
                    })
                }
                Err(error) => refusal(error.code()),
            }
        };
        run.check(&record, actual);
    }
    finish("I10", run);
}

#[test]
fn i14_amounts_and_asset_ids() {
    let mut run = Run::default();
    for record in records("I14") {
        let input = record.get("input").expect("an input");
        match text(&record, "op") {
            "amount_text_parse" => {
                let actual = match Amount::parse(text(input, "text")) {
                    Ok(amount) => serde_json::json!({ "amount": amount.to_string() }),
                    Err(error) => refusal(error.code()),
                };
                run.check(&record, actual);
            }
            "amount_text_format" => {
                let amount = Amount::new(text(input, "amount").parse().expect("a u128"));
                let actual = serde_json::json!({
                    "text": amount.to_string(),
                    "le16": hex::encode(&amount.to_le_bytes()),
                });
                run.check(&record, actual);
            }
            "asset_id_parse" => {
                let actual = match AssetId::parse_hex(text(input, "text")) {
                    Ok(id) => serde_json::json!({
                        "asset_id": id.to_hex(),
                        "is_root": id.is_root(),
                    }),
                    Err(error) => refusal(error.code()),
                };
                run.check(&record, actual);
            }
            "root_constants" => {
                let actual = serde_json::json!({
                    "asset_id": AssetId::ROOT.to_hex(),
                    "decimals": ROOT_DECIMALS,
                    "one_root": ONE_ROOT.to_string(),
                    "supply": ROOT_GENESIS_SUPPLY.to_string(),
                    "supply_root": ROOT_GENESIS_SUPPLY
                        .units()
                        .checked_div(ONE_ROOT.units())
                        .map(|v| v.to_string()),
                });
                run.check(&record, actual);
            }
            other => panic!("unexpected I14 operation {other}"),
        }
    }
    finish("I14", run);
}

/// Every record of the class that this crate delivers was run, and none differed.
fn finish(class: &str, run: Run) {
    let delivered: BTreeMap<String, usize> = records(class)
        .iter()
        .map(|record| text(record, "op").to_owned())
        .fold(BTreeMap::new(), |mut counts, op| {
            *counts.entry(op).or_default() += 1;
            counts
        });
    for ((_, op), count) in &run.run {
        assert_eq!(
            delivered.get(op),
            Some(count),
            "{class} {op}: records run against records in the file"
        );
        println!("{class} {op}: {count} records equal the reference");
    }
    assert!(!run.run.is_empty(), "{class}: no record was run");
    assert!(
        run.failures.is_empty(),
        "{class}: {} record(s) differ from the reference:\n{}",
        run.failures.len(),
        run.failures.join("\n")
    );
}
