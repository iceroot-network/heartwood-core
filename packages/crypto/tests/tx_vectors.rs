//! The transaction envelope against the specification vectors `vectors/id/I02`, `I03` and `I13`.
//!
//! Until the vector runner of the difftest harness is wired to the crates, this test reads the
//! vector files itself and checks the records the transaction codec owns: the positive records and
//! the ordinary refusals. The records whose bytes are cut or patched on purpose are not run here;
//! they are kept for a separate security run.

mod common;

use heartwood_crypto::transactions::codec::{Transaction, TxRules, Witness};
use heartwood_crypto::transactions::{encode_witness, signing_payload, transaction_id};
use heartwood_primitives::signing::SigningScope;
use heartwood_primitives::{AnyPublicKey, AnySignature, SchemeId, hex};
use heartwood_primitives::{ChainIdentity, Hrp, SigningContext};
use serde_json::Value;

use common::TestOp;

type Tx = Transaction<TestOp>;

fn records(class: &str) -> Vec<Value> {
    let path = format!(
        "{}/../../vectors/id/{class}.jsonl",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|v| v.get("meta").is_none())
        .collect()
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("no string {key} in {v}"))
}

fn bytes(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(s(v, key)).unwrap()
}

fn id_hex(tx: &Tx) -> String {
    hex::encode(&tx.id().0)
}

fn decode(t: &[u8]) -> Result<Tx, String> {
    Tx::decode(t, &TxRules::default()).map_err(|e| e.code().to_owned())
}

/// The I02 refusal records whose bytes are cut, appended to or patched to be invalid text. They
/// are kept for a separate security run and are not run here: a trailing byte after the witness, a
/// memo that is not UTF-8 and a memo cut inside a character.
fn is_byte_patched(note: &str) -> bool {
    note.contains("after the end") || note.contains("not UTF-8") || note.contains("cut inside")
}

fn witness_hex(w: &Witness) -> (u8, Option<String>, String) {
    (
        w.member,
        w.public_key.as_ref().map(|k| hex::encode(k.as_bytes())),
        hex::encode(w.signature.as_bytes()),
    )
}

#[test]
fn i02_decode_encode_and_ids_equal_the_reference() {
    let mut counts = (0, 0, 0, 0, 0);
    for rec in records("I02") {
        let input = &rec["input"];
        let output = &rec["output"];
        match s(&rec, "op") {
            "tx_decode" => {
                let t = bytes(input, "t");
                match output.get("refusal").and_then(Value::as_str) {
                    Some(_) if is_byte_patched(s(&rec, "note")) => counts.4 += 1,
                    Some(code) => {
                        assert_eq!(
                            decode(&t).err().as_deref(),
                            Some(code),
                            "{}",
                            s(&rec, "note")
                        );
                        counts.1 += 1;
                    }
                    None => {
                        let tx = decode(&t).unwrap_or_else(|e| panic!("{}: {e}", s(&rec, "note")));
                        let f = &output["fields"];
                        let u = tx.unsigned();
                        assert_eq!(f["format"], 1);
                        assert_eq!(
                            tx.unsigned().operation.group,
                            f["type_group"].as_u64().unwrap() as u32
                        );
                        assert_eq!(u64::from(u.operation.ty), f["type"].as_u64().unwrap());
                        assert_eq!(tx.type_name(), s(f, "type_name"));
                        assert_eq!(u.nonce.to_string(), s(f, "nonce"));
                        assert_eq!(u.fee.to_string(), s(f, "fee"));
                        assert_eq!(hex::encode(&u.sender), s(f, "sender"));
                        assert_eq!(hex::encode(u.memo.as_str().as_bytes()), s(f, "memo_hex"));
                        assert_eq!(id_hex(&tx), s(output, "txid"));
                        let ws: Vec<_> = f["witness"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|e| {
                                (
                                    e["member"].as_u64().unwrap() as u8,
                                    e["public_key"].as_str().map(str::to_owned),
                                    s(e, "signature").to_owned(),
                                )
                            })
                            .collect();
                        let got: Vec<_> = tx.witnesses().iter().map(witness_hex).collect();
                        assert_eq!(got, ws, "{}", s(&rec, "note"));
                        // strict decoding: the fields encode to the bytes read
                        let again =
                            Tx::from_parts(tx.unsigned(), tx.witnesses(), &TxRules::default())
                                .unwrap();
                        assert_eq!(again.bytes(), t.as_slice());
                        counts.0 += 1;
                    }
                }
            }
            "tx_encode" => {
                let tx = decode(&bytes(output, "t")).unwrap();
                assert_eq!(hex::encode(tx.unsigned_bytes()), s(output, "u"));
                assert_eq!(hex::encode(tx.witness_bytes()), s(output, "w"));
                assert_eq!(id_hex(&tx), s(output, "txid"));
                assert_eq!(tx.len() as u64, output["length"].as_u64().unwrap());
                assert_eq!(
                    tx.signature_count() as u64,
                    output["signatures"].as_u64().unwrap()
                );
                let rebuilt =
                    Tx::from_parts(tx.unsigned(), tx.witnesses(), &TxRules::default()).unwrap();
                assert_eq!(rebuilt.bytes(), tx.bytes());
                assert_eq!(
                    hex::encode(&encode_witness(tx.witnesses()).unwrap()),
                    s(output, "w")
                );
                counts.2 += 1;
            }
            "tx_id" => {
                let u = bytes(input, "u");
                assert_eq!(hex::encode(&transaction_id(&u).0), s(output, "txid"));
                counts.3 += 1;
            }
            other => panic!("unexpected op {other}"),
        }
    }
    eprintln!(
        "I02: decode ok {}, refusals {}, encode {}, id {}, left for the security run {}",
        counts.0, counts.1, counts.2, counts.3, counts.4
    );
    assert_eq!(counts, (25, 23, 31, 25, 4));
}

#[test]
fn i03_signing_messages_and_witnesses_equal_the_reference() {
    let mut counts = (0, 0);
    for rec in records("I03") {
        let input = &rec["input"];
        let output = &rec["output"];
        match s(&rec, "op") {
            "tx_signing_message" => {
                let tx = decode(&bytes(input, "t")).unwrap();
                let chain = SigningScope {
                    chain: ChainIdentity {
                        chain_id: s(input, "chain_id").parse().unwrap(),
                        genesis_hash: bytes(input, "context").try_into().unwrap(),
                        hrp: Hrp::Tice,
                    },
                    context: SigningContext::Chain,
                };
                assert_eq!(id_hex(&tx), s(output, "txid"));
                assert_eq!(
                    hex::encode(tx.signing_message(&chain).as_bytes()),
                    s(output, "message")
                );
                assert_eq!(
                    signing_payload(&tx.id(), &chain).as_bytes(),
                    tx.signing_message(&chain).as_bytes()
                );
                counts.0 += 1;
            }
            "witness_encode" => {
                let entries: Vec<Witness> = input["entries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| Witness {
                        scheme: SchemeId::MlDsa65,
                        member: e["member"].as_u64().unwrap() as u8,
                        public_key: e["public_key"].as_str().map(|k| {
                            AnyPublicKey::from_bytes(SchemeId::MlDsa65, &hex::decode(k).unwrap())
                                .unwrap()
                        }),
                        signature: AnySignature::from_bytes(
                            SchemeId::MlDsa65,
                            &bytes(e, "signature"),
                        )
                        .unwrap(),
                    })
                    .collect();
                let w = encode_witness(&entries).unwrap();
                assert_eq!(hex::encode(&w), s(output, "witness"));
                assert_eq!(w.len() as u64, output["length"].as_u64().unwrap());
                counts.1 += 1;
            }
            // Owned by the primitives crate: the generic message, the proof and name-transfer
            // messages, the off-chain message and the signature check.
            "signing_message"
            | "pop_signing_message"
            | "name_transfer_signing_message"
            | "message_signing_message"
            | "signature_verify" => {}
            other => panic!("unexpected op {other}"),
        }
    }
    eprintln!(
        "I03: tx_signing_message {}, witness_encode {}",
        counts.0, counts.1
    );
    assert_eq!(counts, (25, 23));
}

#[test]
fn i13_static_refusals_equal_the_reference() {
    let mut n = 0;
    for rec in records("I13") {
        if s(&rec, "op") != "tx_static_refusal" {
            continue; // block_apply: the state rules
        }
        let t = bytes(&rec["input"], "t");
        let code = s(&rec["output"], "refusal");
        assert_eq!(
            decode(&t).err().as_deref(),
            Some(code),
            "{}",
            s(&rec, "note")
        );
        n += 1;
    }
    eprintln!("I13: tx_static_refusal {n}");
    assert_eq!(n, 75);
}

fn ok_records() -> Vec<(String, Vec<u8>)> {
    records("I02")
        .into_iter()
        .filter(|r| s(r, "op") == "tx_decode" && r["output"].get("refusal").is_none())
        .map(|r| (s(&r, "note").to_owned(), bytes(&r["input"], "t")))
        .collect()
}

#[test]
fn the_genesis_block_admits_four_types_and_the_registry_answers_first() {
    let rules = TxRules::default().for_genesis();
    let (mut admitted, mut refused) = (0, 0);
    for (note, t) in ok_records() {
        let pair = (
            u32::from_le_bytes(t[1..5].try_into().unwrap()),
            u16::from_le_bytes(t[5..7].try_into().unwrap()),
        );
        let result = Tx::decode(&t, &rules).map_err(|e| e.code());
        if heartwood_crypto::transactions::codec::GENESIS_PAIRS.contains(&pair) {
            result.unwrap_or_else(|e| panic!("{note}: {e}"));
            admitted += 1;
        } else {
            assert_eq!(result.err(), Some("genesis_type_not_allowed"), "{note}");
            refused += 1;
        }
    }
    assert_eq!((admitted, refused), (11, 14));
    // a reserved or an unregistered pair keeps the registry's answer in the genesis block
    for rec in records("I02") {
        let note = s(&rec, "note");
        if s(&rec, "op") != "tx_decode"
            || !(note.contains("is reserved") || note.contains("not registered"))
        {
            continue;
        }
        let code = s(&rec["output"], "refusal");
        assert_eq!(
            Tx::decode(&bytes(&rec["input"], "t"), &rules)
                .err()
                .map(|e| e.code()),
            Some(code),
            "{note}"
        );
    }
}

#[test]
fn the_rules_decide_the_format_list_and_the_size_limit() {
    let (_, t) = ok_records()
        .into_iter()
        .find(|(n, _)| n.contains("TRANSFER"))
        .unwrap();
    assert!(Tx::decode(&t, &TxRules::default()).is_ok());
    let none_listed = TxRules {
        listed_formats: vec![],
        ..TxRules::default()
    };
    assert_eq!(
        Tx::decode(&t, &none_listed).err().map(|e| e.code()),
        Some("format_unlisted")
    );
    let small = TxRules {
        max_transaction_bytes: t.len() - 1,
        ..TxRules::default()
    };
    assert_eq!(
        Tx::decode(&t, &small).err().map(|e| e.code()),
        Some("tx_too_large")
    );
    let exact = TxRules {
        max_transaction_bytes: t.len(),
        ..TxRules::default()
    };
    assert!(Tx::decode(&t, &exact).is_ok());
    // a milestone that allows fewer witness entries refuses the member index and the count it
    // no longer has: a burn signed by members 0 and 2 of a multisig account
    let (_, two_members) = ok_records()
        .into_iter()
        .find(|(n, _)| n.contains("BURN signed by two members"))
        .unwrap();
    assert!(Tx::decode(&two_members, &TxRules::default()).is_ok());
    let three = TxRules {
        max_witness_entries: 3,
        ..TxRules::default()
    };
    assert!(Tx::decode(&two_members, &three).is_ok());
    let two = TxRules {
        max_witness_entries: 2,
        ..TxRules::default()
    };
    assert_eq!(
        Tx::decode(&two_members, &two).err().map(|e| e.code()),
        Some("member_out_of_range")
    );
    let one = TxRules {
        max_witness_entries: 1,
        ..TxRules::default()
    };
    assert_eq!(
        Tx::decode(&two_members, &one).err().map(|e| e.code()),
        Some("witness_count_high")
    );
}
