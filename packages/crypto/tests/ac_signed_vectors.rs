//! The signed asset vectors (`vectors/ac-signed`, the twin of `vectors/ac` with real ML-DSA-65 keys,
//! written by `tools/seedbed-model` and signed by `tools/sign-fixtures`) against the production
//! verifier.
//!
//! Every accepted transaction of the set (an `apply` record that is accepted, an accepted
//! transaction of a `replay` record, every transaction of a setup) is taken apart with the
//! production witness reader, its id is the production id of its unsigned bytes, its signing
//! message is the production one, and every signature of its witness is verified by the production
//! verifier under the fixture's key of the label that the record's description names. A carried key
//! is that key, and the sender is its address. The maker's offer inside an accepted swap is read by
//! the production body reader and its witness is verified the same way.
//!
//! The 22 records refused `bad_signature` hold a genuine signature by the key of another label:
//! each signature verifies under the key that made it, and the production verifier rejects at
//! least one of them under the key the sender's authentication record names for its member.
//!
//! This file signs nothing and imports no signing function. Whether a key is the account's is the
//! question of the transaction rules, not of this test, which reads the authentication record of
//! a setup only for the 22 refusals.
//!
//! The offer's signing message is put together here from the tag `heartwood/sign/offer/v1` and
//! compared with the message the signing module builds under it; the offer's signatures are
//! verified through the scheme's verifier on the message bytes, and the test requires that the
//! fixture holds that very message for the maker's label.

use std::collections::BTreeMap;
use std::path::PathBuf;

use heartwood_crypto::assets::Swap;
use heartwood_crypto::transactions::codec::read_entries;
use heartwood_crypto::transactions::{address_of_key, signing_payload, transaction_id};
use heartwood_crypto::utils::bytes::Reader;
use heartwood_primitives::domain::DomainTag;
use heartwood_primitives::hash::sha256;
use heartwood_primitives::hex;
use heartwood_primitives::mldsa::{self, AfterAccept, CrossCheckPolicy, InputKind, Sampling};
use heartwood_primitives::signing::{self, SigningScope, SigningTag};
use heartwood_primitives::{
    AnyPublicKey, AnySignature, ChainIdentity, Hrp, SchemeId, SigningContext,
};
use serde_json::Value;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};
const CHAIN_ID: u64 = 27_668;
const MAX_WITNESS_ENTRIES: u8 = 5;
const KEY_LEN: usize = 1_952;
/// One witness entry without a key: scheme, member, two lengths and the signature.
const ENTRY_LEN: usize = 1 + 1 + 2 + 2 + 3_309;
/// Where the fields of the unsigned bytes start: the sender, and the length of the memo.
const SENDER_AT: usize = 1 + 4 + 2 + 8;
const MEMO_LEN_AT: usize = SENDER_AT + 32 + 16;
const OFFER_TAG: &str = "heartwood/sign/offer/v1";

fn directory() -> PathBuf {
    [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "..",
        "vectors",
        "ac-signed",
    ]
    .iter()
    .collect()
}

fn read(name: &str) -> Vec<u8> {
    let path = directory().join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn json(name: &str) -> Value {
    serde_json::from_slice(&read(name)).unwrap_or_else(|error| panic!("{name}: {error}"))
}

fn records(name: &str) -> Vec<Value> {
    let text = String::from_utf8(read(name)).expect("text");
    text.lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .filter(|record| record["op"] != "meta")
        .collect()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_else(|| panic!("text: {value}"))
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(text(value)).expect("hex")
}

/// The genesis hash of the vectors: the bytes 0 to 31.
fn scope() -> SigningScope {
    let mut genesis_hash = [0u8; 32];
    for (byte, value) in genesis_hash.iter_mut().zip(0u8..) {
        *byte = value;
    }
    SigningScope {
        chain: ChainIdentity {
            chain_id: CHAIN_ID,
            genesis_hash,
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    }
}

/// The committed fixture: the key of every seed label, and every signature by (label, message).
struct Fixture {
    keys: BTreeMap<String, AnyPublicKey>,
    signatures: BTreeMap<(String, String), String>,
}

impl Fixture {
    fn load() -> Fixture {
        let doc = json("fixtures/signatures.json");
        assert_eq!(doc["format"], "heartwood-sign-fixture/1");
        assert_eq!(doc["scheme"], "ML-DSA-65");
        let keys = (doc["keys"].as_object().expect("keys").iter())
            .map(|(label, key)| {
                let key = AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes(key)).expect("a key");
                (label.clone(), key)
            })
            .collect();
        let signatures = (doc["signatures"].as_array().expect("signatures").iter())
            .map(|s| {
                let at = (text(&s["seed"]).to_owned(), text(&s["message"]).to_owned());
                (at, text(&s["signature"]).to_owned())
            })
            .collect();
        Fixture { keys, signatures }
    }

    /// The key of an account label of a record (`alice` is the seed label `ac/account/alice`).
    fn key(&self, label: &str) -> &AnyPublicKey {
        let seed = format!("ac/account/{label}");
        (self.keys.get(&seed)).unwrap_or_else(|| panic!("no key for {seed}"))
    }

    /// Whether the fixture holds exactly `signature` as the signature of `label` over `message`.
    fn holds(&self, label: &str, message: &[u8], signature: &[u8]) -> bool {
        let at = (format!("ac/account/{label}"), hex::encode(message));
        self.signatures.get(&at).map(String::as_str) == Some(hex::encode(signature).as_str())
    }

    fn has_message(&self, message: &[u8]) -> bool {
        let message = hex::encode(message);
        self.signatures.keys().any(|(_, m)| *m == message)
    }
}

/// One entry of a witness as the production reader gives it.
struct Entry {
    member: u8,
    key: Option<Vec<u8>>,
    signature: Vec<u8>,
}

/// A transaction taken apart: the unsigned bytes, the signing message and the witness entries.
struct Parts {
    unsigned: Vec<u8>,
    message: Vec<u8>,
    payload: signing::SigningMessage,
    entries: Vec<Entry>,
}

/// Split the bytes of a transaction into the unsigned bytes and the witness. The witness is the
/// tail; its length follows from the number of entries and from whether the first carries a key,
/// so each of the ten lengths is tried: the tail must be read to its end by the production reader
/// with that shape, and the message of the head must be one the fixture holds. Exactly one split
/// does both.
fn parts(raw: &[u8], fixture: &Fixture, id: &str) -> Parts {
    let mut found = Vec::new();
    for count in 1..=usize::from(MAX_WITNESS_ENTRIES) {
        for carried in [false, true] {
            let length = 1 + count * ENTRY_LEN + if carried { KEY_LEN } else { 0 };
            let Some(at) = raw.len().checked_sub(length) else {
                continue;
            };
            let (unsigned, witness) = raw.split_at(at);
            let mut reader = Reader::new(witness);
            let Ok(entries) = read_entries(&mut reader, MAX_WITNESS_ENTRIES) else {
                continue;
            };
            let first_has_key = entries.first().is_some_and(|entry| entry.key.is_some());
            if !reader.is_empty() || entries.len() != count || first_has_key != carried {
                continue;
            }
            let payload = signing_payload(&transaction_id(unsigned), &scope());
            if !fixture.has_message(payload.as_bytes()) {
                continue;
            }
            found.push(Parts {
                unsigned: unsigned.to_vec(),
                message: payload.as_bytes().to_vec(),
                payload,
                entries: (entries.iter())
                    .map(|entry| Entry {
                        member: entry.member,
                        key: entry.key.map(<[u8]>::to_vec),
                        signature: entry.signature.to_vec(),
                    })
                    .collect(),
            });
        }
    }
    assert_eq!(found.len(), 1, "{id}: one way to split the transaction");
    found.remove(0)
}

/// The (member, label) of every signer a description names: `signers`, or one signature by the
/// description's own account as member 0.
fn signers(list: &Value, own: &str) -> Vec<(u8, String)> {
    match list.as_array().filter(|list| !list.is_empty()) {
        None => vec![(0, own.to_owned())],
        Some(list) => (list.iter().zip(0u8..))
            .map(|(signer, index)| {
                assert_ne!(signer["valid"], false, "the set holds no such entry");
                let member = signer["member"]
                    .as_u64()
                    .map_or(index, |m| u8::try_from(m).expect("a member is a byte"));
                let label = signer["key"].as_str().unwrap_or(own);
                (member, label.to_owned())
            })
            .collect(),
    }
}

fn signature_of(raw: &[u8]) -> AnySignature {
    AnySignature::from_bytes(SchemeId::MlDsa65, raw).expect("a signature")
}

#[derive(Default)]
struct Counts {
    transactions: usize,
    signatures: usize,
    carried_keys: usize,
    offers: usize,
    offer_signatures: usize,
}

/// Verify the witness of an accepted transaction, and the offer inside it when it is a swap.
fn verify_accepted(
    raw: &[u8],
    description: &Value,
    txid: Option<&str>,
    fixture: &Fixture,
    id: &str,
    counts: &mut Counts,
) {
    let tx = parts(raw, fixture, id);
    if let Some(txid) = txid {
        assert_eq!(transaction_id(&tx.unsigned).to_hex(), txid, "{id}: txid");
    }
    let sender = text(&description["sender"]);
    let named = signers(&description["signers"], sender);
    let members: Vec<u8> = tx.entries.iter().map(|entry| entry.member).collect();
    let wanted: Vec<u8> = named.iter().map(|(member, _)| *member).collect();
    assert_eq!(members, wanted, "{id}: members");
    for (entry, (_, label)) in tx.entries.iter().zip(&named) {
        let key = fixture.key(label);
        if let Some(carried) = &entry.key {
            assert_eq!(carried.as_slice(), key.as_bytes(), "{id}: the carried key");
            let address = address_of_key(key);
            assert_eq!(
                tx.unsigned.get(SENDER_AT..SENDER_AT + 32),
                Some(address.as_slice()),
                "{id}: the sender is the address of the carried key"
            );
            counts.carried_keys += 1;
        }
        assert!(
            fixture.holds(label, &tx.message, &entry.signature),
            "{id}: the signature of {label} is the fixture's"
        );
        let signature = signature_of(&entry.signature);
        assert!(
            signing::verify(
                &POLICY,
                InputKind::Transaction,
                key,
                &tx.payload,
                &signature
            ),
            "{id}: the signature of {label} verifies"
        );
        counts.signatures += 1;
    }
    counts.transactions += 1;
    if description["kind"] == "swap" {
        verify_offer(
            &tx.unsigned,
            &description["body"]["offer"],
            fixture,
            id,
            counts,
        );
    }
}

/// The maker's offer inside the unsigned bytes of an accepted swap: read by the production body
/// reader, and every signature of its witness verified under the key of the label that signed it.
fn verify_offer(unsigned: &[u8], offer: &Value, fixture: &Fixture, id: &str, counts: &mut Counts) {
    let memo = usize::from(*unsigned.get(MEMO_LEN_AT).expect("a memo length"));
    let body = unsigned.get(MEMO_LEN_AT + 1 + memo..).expect("a body");
    let swap = Swap::from_bytes(body, MAX_WITNESS_ENTRIES)
        .unwrap_or_else(|error| panic!("{id}: the swap body: {}", error.code()));
    assert_eq!(DomainTag::SignOffer.as_str(), OFFER_TAG);
    let scope = scope();
    let mut message = vec![u8::try_from(OFFER_TAG.len()).expect("a tag length")];
    message.extend_from_slice(OFFER_TAG.as_bytes());
    message.extend_from_slice(&scope.chain.chain_id.to_le_bytes());
    message.extend_from_slice(&scope.chain.genesis_hash);
    message.extend_from_slice(swap.offer().id().as_bytes());
    // The signing module builds the message under the offer tag: the bytes put together here are
    // its bytes.
    assert_eq!(
        message.as_slice(),
        scope
            .message(SigningTag::Offer, swap.offer().id().as_bytes())
            .as_bytes()
    );
    let maker = offer["maker_label"]
        .as_str()
        .unwrap_or_else(|| text(&offer["maker"]));
    let named = signers(&offer["signers"], maker);
    let members: Vec<u8> = swap.witness().iter().map(|entry| entry.member).collect();
    let wanted: Vec<u8> = named.iter().map(|(member, _)| *member).collect();
    assert_eq!(members, wanted, "{id}: the offer's members");
    for (entry, (_, label)) in swap.witness().iter().zip(&named) {
        let key = fixture.key(label);
        if let Some(carried) = &entry.public_key {
            assert_eq!(carried, key, "{id}: the key the offer carries");
            assert_eq!(
                address_of_key(key).as_slice(),
                swap.offer().maker().as_bytes().as_slice(),
                "{id}: the maker is the address of the carried key"
            );
        }
        assert!(
            fixture.holds(label, &message, entry.signature.as_bytes()),
            "{id}: the offer's signature of {label} is the fixture's"
        );
        assert!(
            mldsa::verify(
                &POLICY,
                InputKind::Transaction,
                key,
                &message,
                &entry.signature
            ),
            "{id}: the offer's signature of {label} verifies"
        );
        counts.offer_signatures += 1;
    }
    counts.offers += 1;
}

fn start() -> Fixture {
    mldsa::selftest::run().expect("the self-test");
    Fixture::load()
}

/// The files are the ones the manifest names, and the set is the size the generator states.
#[test]
fn the_files_are_the_manifest_s() {
    let manifest = json("manifest.json");
    assert_eq!(manifest["format"], "heartwood-vectors/2");
    assert_eq!(manifest["total_records"], 894);
    assert_eq!(manifest["left_out"]["records"], 46);
    assert_eq!(manifest["twin_of"]["directory"], "vectors/ac");
    let mut named = vec![
        (
            text(&manifest["setups"]["file"]).to_owned(),
            &manifest["setups"],
        ),
        (
            text(&manifest["keys"]["file"]).to_owned(),
            &manifest["keys"],
        ),
    ];
    for file in manifest["files"].as_array().expect("files") {
        named.push((text(&file["file"]).to_owned(), file));
    }
    for (name, entry) in manifest["fixtures"].as_object().expect("fixtures") {
        named.push((name.clone(), entry));
    }
    assert_eq!(named.len(), 6);
    for (name, entry) in named {
        let data = read(&name);
        assert_eq!(
            u64::try_from(data.len()).ok(),
            entry["bytes"].as_u64(),
            "{name}"
        );
        assert_eq!(
            hex::encode(&sha256(&data)),
            text(&entry["sha256"]),
            "{name}"
        );
    }
    // the stored twin is the one the set was generated beside
    for (name, hash) in manifest["twin_of"]["files"]
        .as_object()
        .expect("twin files")
    {
        let path: PathBuf = [
            env!("CARGO_MANIFEST_DIR"),
            "..",
            "..",
            "vectors",
            "ac",
            name,
        ]
        .iter()
        .collect();
        let data = std::fs::read(&path).expect("the stored twin");
        assert_eq!(hex::encode(&sha256(&data)), text(hash), "{name}");
    }
}

/// Every signature of the fixture verifies under the fixture's key of its seed label.
#[test]
fn every_signature_of_the_fixture_verifies() {
    let fixture = start();
    assert_eq!(fixture.keys.len(), 535);
    assert_eq!(fixture.signatures.len(), 795);
    for ((seed, message), signature) in &fixture.signatures {
        let key = fixture.keys.get(seed).expect("the key of the seed");
        let message = hex::decode(message).expect("hex");
        let signature = signature_of(&hex::decode(signature).expect("hex"));
        assert!(
            mldsa::verify(&POLICY, InputKind::Transaction, key, &message, &signature),
            "{seed}"
        );
    }
    // the key table names the same keys
    let table = json("ac-keys.json");
    let listed = table["keys"].as_object().expect("keys");
    assert_eq!(listed.len(), fixture.keys.len());
    for (label, entry) in listed {
        let key = fixture.key(label.strip_prefix("account/").expect("an account key"));
        assert_eq!(
            hex::encode(&address_of_key(key)),
            text(&entry["address"]),
            "{label}"
        );
        assert_eq!(
            hex::encode(&sha256(key.as_bytes())),
            text(&entry["key_sha256"]),
            "{label}"
        );
    }
}

/// Every transaction of every setup: the setups are applied by a node before a record is judged.
#[test]
fn every_setup_transaction_verifies() {
    let fixture = start();
    let setups = records("ac-setups.jsonl");
    assert_eq!(setups.len(), 67);
    let mut counts = Counts::default();
    for setup in &setups {
        let id = text(&setup["id"]);
        let described: Vec<&Value> = (setup["steps"].as_array().expect("steps").iter())
            .filter_map(|step| step["block"]["txs"].as_array())
            .flatten()
            .collect();
        let stored = setup["transactions_hex"].as_array().expect("transactions");
        assert_eq!(described.len(), stored.len(), "{id}");
        for (description, raw) in described.into_iter().zip(stored) {
            verify_accepted(&bytes(raw), description, None, &fixture, id, &mut counts);
        }
    }
    assert_eq!(counts.transactions, 189);
    assert_eq!(counts.signatures, 189);
    assert_eq!((counts.offers, counts.offer_signatures), (2, 2));
}

/// Every accepted `apply` record and every accepted transaction of a `replay` record.
#[test]
fn every_accepted_transaction_verifies() {
    let fixture = start();
    let mut all = records("ac-rules.jsonl");
    all.extend(records("ac-swap.jsonl"));
    assert_eq!(all.len(), 894);
    let mut applied = Counts::default();
    let mut replayed = Counts::default();
    let (mut apply, mut replay, mut replay_transactions) = (0, 0, 0);
    for record in &all {
        let id = text(&record["id"]);
        let (input, output) = (&record["input"], &record["output"]);
        match text(&record["op"]) {
            "apply" => {
                apply += 1;
                if output["result"]["ok"] == true {
                    let raw = bytes(&output["tx_hex"]);
                    let txid = Some(text(&output["txid"]));
                    verify_accepted(
                        &raw,
                        &input["transaction"],
                        txid,
                        &fixture,
                        id,
                        &mut applied,
                    );
                }
            }
            "replay" => {
                replay += 1;
                let blocks = input["blocks"].as_array().expect("blocks");
                let answers = output["blocks"].as_array().expect("blocks");
                assert_eq!(blocks.len(), answers.len(), "{id}");
                for (block, answer) in blocks.iter().zip(answers) {
                    let described = block["txs"].as_array().expect("txs");
                    let results = answer["results"].as_array().expect("results");
                    assert_eq!(described.len(), results.len(), "{id}");
                    for (description, result) in described.iter().zip(results) {
                        replay_transactions += 1;
                        if result["ok"] == true {
                            let raw = bytes(&result["tx_hex"]);
                            let txid = Some(text(&result["txid"]));
                            verify_accepted(&raw, description, txid, &fixture, id, &mut replayed);
                        }
                    }
                }
            }
            other => panic!("{id}: operation {other}"),
        }
    }
    assert_eq!((apply, replay, replay_transactions), (876, 18, 84));
    assert_eq!((applied.transactions, applied.signatures), (297, 330));
    assert_eq!((applied.offers, applied.offer_signatures), (44, 56));
    assert_eq!((replayed.transactions, replayed.signatures), (66, 66));
    assert_eq!((replayed.offers, replayed.offer_signatures), (7, 7));
    assert!(applied.carried_keys > 0 && replayed.carried_keys > 0);
}

/// The keys the authentication record of `account` names after the steps of a setup, by member.
fn record_keys(setup: &Value, account: &str) -> Vec<String> {
    let last = (setup["steps"].as_array().expect("steps").iter())
        .filter_map(|step| step.get("auth"))
        .rfind(|auth| auth["account"] == account)
        .unwrap_or_else(|| panic!("no authentication record of {account}"));
    match last["keys"].as_array() {
        Some(keys) => keys.iter().map(|key| text(key).to_owned()).collect(),
        None => vec![account.to_owned()],
    }
}

/// The records refused `bad_signature`: a genuine signature by the key of another label. Each
/// signature verifies under the key that made it, and the production verifier rejects at least one
/// under the key that the sender's authentication record names for its member.
#[test]
fn every_signature_refusal_is_a_genuine_signature_by_another_key() {
    let fixture = start();
    let setups: BTreeMap<String, Value> = (records("ac-setups.jsonl").into_iter())
        .map(|setup| (text(&setup["id"]).to_owned(), setup))
        .collect();
    let mut all = records("ac-rules.jsonl");
    all.extend(records("ac-swap.jsonl"));
    assert!(
        all.iter()
            .all(|record| record["output"]["result"]["error"] != "offer_invalid_signature")
    );
    let refused: Vec<&Value> = (all.iter())
        .filter(|record| record["output"]["result"]["error"] == "bad_signature")
        .collect();
    assert_eq!(refused.len(), 22);
    let mut rejected_signatures = 0;
    for record in refused {
        let id = text(&record["id"]);
        let description = &record["input"]["transaction"];
        let sender = text(&description["sender"]);
        let tx = parts(&bytes(&record["output"]["tx_hex"]), &fixture, id);
        let named = signers(&description["signers"], sender);
        assert_eq!(tx.entries.len(), named.len(), "{id}");
        let setup = setups
            .get(text(&record["input"]["setup"]))
            .expect("the setup");
        let on_record = record_keys(setup, sender);
        let mut rejected = 0;
        for (entry, (member, label)) in tx.entries.iter().zip(&named) {
            assert_eq!(entry.member, *member, "{id}");
            assert!(entry.key.is_none(), "{id}: no carried key");
            let signature = signature_of(&entry.signature);
            let maker = fixture.key(label);
            assert!(fixture.holds(label, &tx.message, &entry.signature), "{id}");
            assert!(
                signing::verify(
                    &POLICY,
                    InputKind::Transaction,
                    maker,
                    &tx.payload,
                    &signature
                ),
                "{id}: the signature verifies under the key of {label}, which made it"
            );
            let right = on_record
                .get(usize::from(entry.member))
                .unwrap_or_else(|| panic!("{id}: the record has no member {}", entry.member));
            let outcome = signing::verify_outcome(
                &POLICY,
                InputKind::Transaction,
                fixture.key(right),
                &tx.payload,
                &signature,
            );
            match outcome {
                mldsa::VerifyOutcome::Accepted => assert_eq!(right, label, "{id}"),
                mldsa::VerifyOutcome::Rejected => {
                    assert_ne!(right, label, "{id}");
                    rejected += 1;
                }
                mldsa::VerifyOutcome::Unavailable => panic!("{id}: the verifier did not judge"),
            }
        }
        assert!(
            rejected > 0,
            "{id}: no signature is rejected under the record's keys"
        );
        rejected_signatures += rejected;
    }
    assert_eq!(rejected_signatures, 22);
}
