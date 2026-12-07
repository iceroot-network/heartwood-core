//! The `EVIDENCE` transaction (0/1, `operations.md` 7.14) in the transaction codec: a legal object
//! of two headers signed by the production signer goes into the production builder and decodes back
//! to itself, in bytes and in the submit form, on a network that takes it; everywhere else the pair
//! is `reserved_type`, in the genesis block too.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/signed.rs"]
mod signed;

use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_crypto::transactions::json::{
    from_submit_json, to_submit_json, to_view_body, to_view_body_with,
};
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_finality::evidence::OBJECT_LEN;
use heartwood_primitives::{Address, Hrp};
use signed::{double_sign, object};

fn enforcing() -> TxRules {
    TxRules {
        evidence_active: true,
        ..TxRules::default()
    }
}

/// A legal double sign at height 40 by the producer made of the byte 9, both headers signed by
/// the key of the seed 9.
fn legal_object() -> Vec<u8> {
    let (x, y) = double_sign(9, 40, 39, 20);
    object(&x, &y, 9).encode()
}

#[test]
fn evidence_transaction_round_trips() {
    let bytes = legal_object();
    let tx = evidence_transaction(&bytes, &enforcing()).expect("a transaction");
    let unsigned = tx.unsigned();
    assert_eq!(
        (unsigned.nonce, unsigned.sender, unsigned.fee),
        (0, [0u8; 32], 0)
    );
    assert!(unsigned.memo.as_str().is_empty());
    assert!(tx.witnesses().is_empty());
    let Operation::Evidence(body) = &unsigned.operation else {
        panic!("not an evidence transaction");
    };
    assert_eq!(body.object(), bytes.as_slice());
    assert_eq!(body.accused(), [9u8; 32]);
    // 64 bytes of header, the object, the witness count 0: 7,192 bytes (operations.md section 9).
    assert_eq!(tx.len(), 64 + OBJECT_LEN + 1);
    assert_eq!(tx.len(), 7_192);
    let again = Transaction::<Operation>::decode(tx.bytes(), &enforcing()).unwrap();
    assert_eq!(again, tx);
    // The submit form reads back to the same transaction.
    let json = to_submit_json(&tx, Hrp::Tice);
    assert_eq!(json["type_name"], "EVIDENCE");
    assert_eq!(
        json["body"]["object"].as_str().map(str::len),
        Some(2 * OBJECT_LEN)
    );
    let read = from_submit_json(&json, Hrp::Tice, &enforcing()).unwrap();
    assert_eq!(read, tx);
    // The view form: the accused and each header's fields; the kind is the renderer's.
    let view = to_view_body(&unsigned.operation, Hrp::Tice);
    let accused = Address::from_bytes([9; 32]).to_text(Hrp::Tice);
    assert_eq!(view["object"]["accused"], accused.as_str());
    assert_eq!(view["object"]["a"]["height"], 40);
    assert_eq!(view["object"]["b"]["mhp"], 20);
    let named = to_view_body_with(&unsigned.operation, Hrp::Tice, |_| Some("DoubleForge"));
    assert_eq!(named["object"]["kind"], "DoubleForge");
    assert!(view["object"].get("kind").is_none());
}

#[test]
fn evidence_is_reserved_without_the_switch() {
    let tx = evidence_transaction(&legal_object(), &enforcing()).unwrap();
    let refused = Transaction::<Operation>::decode(tx.bytes(), &TxRules::default()).unwrap_err();
    assert_eq!(refused.code(), "reserved_type");
    assert_eq!(
        evidence_transaction(&legal_object(), &TxRules::default())
            .unwrap_err()
            .code(),
        Some("reserved_type")
    );
    // The submit form names the pair as a type the network does not have, as before.
    let json = to_submit_json(&tx, Hrp::Tice);
    let error = from_submit_json(&json, Hrp::Tice, &TxRules::default()).unwrap_err();
    assert_eq!(error.code(), "unknown_type");
}

#[test]
fn evidence_is_reserved_in_the_genesis_block() {
    let tx = evidence_transaction(&legal_object(), &enforcing()).unwrap();
    let genesis = enforcing().for_genesis();
    assert!(!genesis.evidence_active);
    let refused = Transaction::<Operation>::decode(tx.bytes(), &genesis).unwrap_err();
    assert_eq!(refused.code(), "reserved_type");
    assert!(!OperationKind::Evidence.allowed_in_genesis());
}

#[test]
fn the_lists_of_a_network_take_evidence_only_where_it_is_active() {
    assert_eq!(OperationKind::listed(false).len(), 13);
    assert!(!OperationKind::listed(false).contains(&OperationKind::Evidence));
    assert_eq!(OperationKind::listed(true).len(), 14);
    assert_eq!(OperationKind::listed(true)[1], OperationKind::Evidence);
}
