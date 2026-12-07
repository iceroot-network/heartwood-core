//! The transaction operations: decode, id, signing message, witness and the static refusals.
//!
//! They run through the real operation type (`transactions::types::Operation`), the same codec the
//! node uses, under the rules of a block after the first. The JSON form of a transaction (class I15,
//! `tx_to_json` and `tx_from_json`) runs through `transactions::json`. The fields of a record of
//! class I02 are written with raw hexadecimal addresses, not the API's address text: `id_tx_fields`
//! turns them into the typed transaction that the codec writes (`tx_encode`) and a decoded
//! transaction into the same fields (`tx_decode`).

use heartwood_crypto::transactions::codec::{Transaction, TxRules, Witness};
use heartwood_crypto::transactions::json::{from_submit_json, to_submit_json};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{encode_witness, signing_payload, transaction_id};
use heartwood_primitives::SigningContext;
use heartwood_primitives::signing::SigningScope;
use heartwood_primitives::{AnyPublicKey, AnySignature, Hrp, SchemeId, hex};
use serde_json::{Value, json};

use super::id_primitives::chain_of;
use super::id_tx_fields::{body_json, transaction_of};
use super::{Case, Outcome, Verdict, bytes, failed, number, output, refused, text};

/// The transaction type with the real operation.
pub(super) type Tx = Transaction<Operation>;

/// Decode `t` under the default rules of a block after the first.
pub(super) fn decode_any(t: &[u8]) -> Result<Tx, &'static str> {
    Tx::decode(t, &TxRules::default()).map_err(|error| error.code())
}

fn witness_json(w: &Witness) -> Value {
    json!({
        "scheme": w.scheme.wire_value(),
        "member": w.member,
        "public_key": w.public_key.as_ref().map(|k| hex::encode(k.as_bytes())),
        "signature": hex::encode(w.signature.as_bytes()),
    })
}

pub(super) fn tx_decode(case: &Case<'_>) -> Outcome<Verdict> {
    let t = bytes(case.input, "t")?;
    let tx = match decode_any(&t) {
        Ok(tx) => tx,
        Err(code) => return refused(code),
    };
    let u = tx.unsigned();
    let (group, ty) = u.operation.type_pair();
    // The strict decoder: the fields encode to the bytes read.
    let again = Tx::from_parts(u, tx.witnesses(), &TxRules::default())
        .map_err(|_| failed("a decoded transaction does not encode again"))?;
    if again.bytes() != t.as_slice() {
        return Err(failed("a decoded transaction encodes to other bytes"));
    }
    output(json!({
        "fields": {
            "format": tx.bytes().first().copied().unwrap_or_default(),
            "type_group": group,
            "type": ty,
            "type_name": tx.type_name(),
            "nonce": u.nonce.to_string(),
            "fee": u.fee.to_string(),
            "sender": hex::encode(&u.sender),
            "memo_hex": hex::encode(u.memo.as_str().as_bytes()),
            "body": body_json(&u.operation),
            "witness": tx.witnesses().iter().map(witness_json).collect::<Vec<_>>(),
        },
        "txid": hex::encode(&tx.id().0),
    }))
}

/// `tx_encode`: the fields of a transaction written by the codec: the unsigned part, the witness,
/// the whole, the id, the length and the signatures the fee floor counts.
pub(super) fn tx_encode(case: &Case<'_>) -> Outcome<Verdict> {
    let tx = transaction_of(
        case.input
            .get("fields")
            .ok_or_else(|| failed("no fields"))?,
        &TxRules::default(),
    )?;
    output(json!({
        "u": hex::encode(tx.unsigned_bytes()),
        "w": hex::encode(tx.witness_bytes()),
        "t": hex::encode(tx.bytes()),
        "txid": hex::encode(&tx.id().0),
        "length": tx.len(),
        "signatures": tx.signature_count(),
    }))
}

pub(super) fn tx_id(case: &Case<'_>) -> Outcome<Verdict> {
    let u = bytes(case.input, "u")?;
    output(json!({ "txid": hex::encode(&transaction_id(&u).0) }))
}

pub(super) fn tx_signing_message(case: &Case<'_>) -> Outcome<Verdict> {
    let tx =
        decode_any(&bytes(case.input, "t")?).map_err(|code| failed(format!("refused: {code}")))?;
    let scope = SigningScope {
        chain: chain_of(case.input)?,
        context: SigningContext::Chain,
    };
    let message = tx.signing_message(&scope);
    if signing_payload(&tx.id(), &scope).as_bytes() != message.as_bytes() {
        return Err(failed("the two ways to the signing message differ"));
    }
    output(json!({
        "txid": hex::encode(&tx.id().0),
        "message": hex::encode(message.as_bytes()),
    }))
}

pub(super) fn witness_encode(case: &Case<'_>) -> Outcome<Verdict> {
    let entries = case.input["entries"]
        .as_array()
        .ok_or_else(|| failed("no entries"))?;
    let mut witnesses = Vec::new();
    for entry in entries {
        let public_key = match entry.get("public_key").and_then(Value::as_str) {
            Some(k) => Some(
                AnyPublicKey::from_bytes(
                    SchemeId::MlDsa65,
                    &hex::decode(k).map_err(|_| failed("a hex key"))?,
                )
                .map_err(|_| failed("a malformed key"))?,
            ),
            None => None,
        };
        witnesses.push(Witness {
            scheme: SchemeId::MlDsa65,
            member: u8::try_from(number(entry, "member")?).map_err(|_| failed("a member"))?,
            public_key,
            signature: AnySignature::from_bytes(SchemeId::MlDsa65, &bytes(entry, "signature")?)
                .map_err(|_| failed("a signature of the wrong length"))?,
        });
    }
    match encode_witness(&witnesses) {
        Ok(w) => output(json!({ "witness": hex::encode(&w), "length": w.len() })),
        // The encoder's one error is a count of witness entries above the most a transaction holds.
        Err(_) => refused("count_out_of_range"),
    }
}

pub(super) fn tx_static_refusal(case: &Case<'_>) -> Outcome<Verdict> {
    // A transaction with one value out of range, or bytes that are cut, extended or not UTF-8: the
    // decoder judges the format only and verifies no signature.
    match decode_any(&bytes(case.input, "t")?) {
        Ok(_) => output(json!({ "accepted": true })),
        Err(code) => refused(code),
    }
}

/// The rules a record is read under: the genesis block's for the transactions of the genesis.
fn rules_of(case: &Case<'_>) -> TxRules {
    if case.note.starts_with("genesis") {
        TxRules::default().for_genesis()
    } else {
        TxRules::default()
    }
}

fn hrp_of(input: &Value) -> Outcome<Hrp> {
    Hrp::from_text(text(input, "network_prefix")?).ok_or_else(|| failed("a network prefix"))
}

pub(super) fn tx_to_json(case: &Case<'_>) -> Outcome<Verdict> {
    let t = bytes(case.input, "t")?;
    let tx = Tx::decode(&t, &rules_of(case)).map_err(|e| failed(format!("refused: {e}")))?;
    output(json!({ "json": to_submit_json(&tx, hrp_of(case.input)?) }))
}

pub(super) fn tx_from_json(case: &Case<'_>) -> Outcome<Verdict> {
    let hrp = hrp_of(case.input)?;
    match from_submit_json(&case.input["json"], hrp, &rules_of(case)) {
        Ok(tx) => output(json!({
            "t": hex::encode(tx.bytes()),
            "txid": hex::encode(&tx.id().0),
        })),
        Err(error) => refused(error.code()),
    }
}
