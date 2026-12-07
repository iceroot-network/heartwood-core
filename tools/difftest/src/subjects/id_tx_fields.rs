//! The fields of a transaction as the vectors of class I02 write them, and the operation they
//! stand for.
//!
//! A record of `tx_encode` holds the fields of a transaction (the header numbers, the memo as
//! hexadecimal, the body of its type, the witness entries) with addresses written as 32 bytes of
//! hexadecimal, not as the API's address text. [`transaction_of`] turns them into the typed
//! transaction of the production codec, which writes the bytes; [`body_json`] is the other way for
//! the body of a decoded transaction. Neither reads an expected output.

use heartwood_crypto::transactions::codec::{
    FORMAT_V1, Memo, Transaction, TxRules, UnsignedTransaction,
};
use heartwood_crypto::transactions::types::{
    AuthorizationEntry, Burn, EvidenceBody, GenesisIssue, IssueLine, KeyRotation,
    MultisigRegistration, NameClaim, Operation, ProvenKey, ResignKind, RotateTarget, SecondKey,
    ShareTerms, Transfer, TransferLine, ValidatorKeyUpdate, ValidatorRegistration, Vote, VoteEntry,
};
use heartwood_crypto::transactions::{Witness, registry::OperationKind};
use heartwood_primitives::{AnyPublicKey, AnySignature, KeyRole, SchemeId, hex};
use serde_json::{Value, json};

use super::{Outcome, array32, bytes, failed, number, text, wide};

/// The typed transaction of the fields `fields`, written and read again by the codec under
/// `rules`.
pub(super) fn transaction_of(fields: &Value, rules: &TxRules) -> Outcome<Transaction<Operation>> {
    let group = u32::try_from(number(fields, "type_group")?).map_err(|_| failed("type_group"))?;
    let ty = u16::try_from(number(fields, "type")?).map_err(|_| failed("type"))?;
    let kind = OperationKind::from_pair(group, ty).ok_or_else(|| failed("an unknown type"))?;
    if text(fields, "type_name")? != kind.name() {
        return Err(failed("the type name is not the type's"));
    }
    let format = u8::try_from(number(fields, "format")?).map_err(|_| failed("format"))?;
    if format != FORMAT_V1 {
        return Err(failed("a format other than the first"));
    }
    let operation = operation_of(kind, fields.get("body").ok_or_else(|| failed("no body"))?)?;
    let unsigned = UnsignedTransaction {
        nonce: number(fields, "nonce")?,
        sender: array32(fields, "sender")?,
        fee: wide(fields, "fee")?,
        memo: Memo::from_bytes(&bytes(fields, "memo_hex")?)
            .map_err(|_| failed("a memo that is not text"))?,
        operation,
    };
    let witnesses = fields
        .get("witness")
        .and_then(Value::as_array)
        .ok_or_else(|| failed("no witness list"))?
        .iter()
        .map(witness_of)
        .collect::<Outcome<Vec<_>>>()?;
    Transaction::from_parts(&unsigned, &witnesses, rules)
        .map_err(|error| failed(format!("the fields do not encode: {error}")))
}

fn scheme_of(value: &Value) -> Outcome<SchemeId> {
    let byte = u8::try_from(number(value, "scheme")?).map_err(|_| failed("a scheme"))?;
    SchemeId::from_wire(byte).map_err(|_| failed("an unknown scheme"))
}

fn key_of(value: &Value) -> Outcome<AnyPublicKey> {
    AnyPublicKey::from_bytes(scheme_of(value)?, &bytes(value, "public_key")?)
        .map_err(|_| failed("a public key the codec does not take"))
}

fn signature_of(value: &Value, key: &str) -> Outcome<AnySignature> {
    AnySignature::from_bytes(scheme_of(value)?, &bytes(value, key)?)
        .map_err(|_| failed("a signature of the wrong length"))
}

fn proven_of(value: &Value) -> Outcome<ProvenKey> {
    Ok(ProvenKey {
        key: key_of(value)?,
        proof: signature_of(value, "proof")?,
    })
}

fn witness_of(entry: &Value) -> Outcome<Witness> {
    let public_key = match entry.get("public_key") {
        Some(Value::Null) | None => None,
        Some(_) => Some(key_of(entry)?),
    };
    Ok(Witness {
        scheme: scheme_of(entry)?,
        member: u8::try_from(number(entry, "member")?).map_err(|_| failed("a member"))?,
        public_key,
        signature: signature_of(entry, "signature")?,
    })
}

fn list<'a>(body: &'a Value, key: &str) -> Outcome<&'a Vec<Value>> {
    body.get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| failed(format!("no list {key}")))
}

fn narrow<T: TryFrom<u64>>(value: &Value, key: &str) -> Outcome<T> {
    T::try_from(number(value, key)?).map_err(|_| failed(format!("{key} is too large")))
}

fn operation_of(kind: OperationKind, body: &Value) -> Outcome<Operation> {
    Ok(match kind {
        OperationKind::Evidence => Operation::Evidence(
            EvidenceBody::from_object(&bytes(body, "object")?)
                .map_err(|error| failed(error.code()))?,
        ),
        OperationKind::GenesisIssue => Operation::GenesisIssue(GenesisIssue {
            asset_id: array32(body, "asset_id")?,
            lines: list(body, "records")?
                .iter()
                .map(|line| {
                    Ok(IssueLine {
                        recipient: array32(line, "recipient")?,
                        amount: wide(line, "amount")?,
                    })
                })
                .collect::<Outcome<_>>()?,
        }),
        OperationKind::Transfer => Operation::Transfer(Transfer {
            asset_id: array32(body, "asset_id")?,
            lines: list(body, "outputs")?
                .iter()
                .map(|line| {
                    Ok(TransferLine {
                        amount: wide(line, "amount")?,
                        recipient: array32(line, "recipient")?,
                    })
                })
                .collect::<Outcome<_>>()?,
        }),
        OperationKind::Burn => Operation::Burn(Burn {
            asset_id: array32(body, "asset_id")?,
            amount: wide(body, "amount")?,
        }),
        OperationKind::Vote => Operation::Vote(Vote {
            entries: list(body, "votes")?
                .iter()
                .map(|entry| {
                    Ok(VoteEntry {
                        name: text(entry, "validator")?.to_owned(),
                        basis_points: narrow(entry, "basis_points")?,
                    })
                })
                .collect::<Outcome<_>>()?,
        }),
        OperationKind::ValidatorRegister => {
            let keys = list(body, "keys")?;
            let [consensus, node] = keys.as_slice() else {
                return Err(failed("a registration holds two keys"));
            };
            if number(consensus, "role")? != u64::from(KeyRole::Consensus.wire_value())
                || number(node, "role")? != u64::from(KeyRole::Node.wire_value())
            {
                return Err(failed("the slots of a registration are roles 2 and 3"));
            }
            let name = text(body, "name")?;
            Operation::ValidatorRegister(ValidatorRegistration {
                name: (!name.is_empty()).then(|| name.to_owned()),
                consensus: proven_of(consensus)?,
                node: proven_of(node)?,
            })
        }
        OperationKind::ValidatorResign => Operation::ValidatorResign(
            ResignKind::from_wire(narrow(body, "kind")?).map_err(|_| failed("a resign kind"))?,
        ),
        OperationKind::SecondKeyRegister => Operation::SecondKeyRegister(SecondKey {
            key: proven_of(body)?,
        }),
        OperationKind::KeyRotate => Operation::KeyRotate(KeyRotation {
            target: match number(body, "target")? {
                0 => RotateTarget::Account,
                1 => RotateTarget::Second,
                _ => return Err(failed("a rotation target")),
            },
            key: proven_of(body)?,
        }),
        OperationKind::ValidatorUpdate => Operation::ValidatorUpdate(ValidatorKeyUpdate {
            role: KeyRole::from_wire(narrow(body, "role")?).map_err(|_| failed("a role"))?,
            key: proven_of(body)?,
        }),
        OperationKind::MultisigRegister => Operation::MultisigRegister(MultisigRegistration {
            threshold: narrow(body, "threshold")?,
            members: list(body, "members")?
                .iter()
                .map(key_of)
                .collect::<Outcome<_>>()?,
        }),
        OperationKind::NameRegister => Operation::NameRegister(text(body, "name")?.to_owned()),
        OperationKind::NameClaim => Operation::NameClaim(NameClaim {
            name: text(body, "name")?.to_owned(),
            holder: array32(body, "holder")?,
            holder_nonce: number(body, "holder_nonce")?,
            expiry: narrow(body, "expiry")?,
            authorization: list(body, "authorization")?
                .iter()
                .map(|entry| {
                    Ok(AuthorizationEntry {
                        member: narrow(entry, "member")?,
                        signature: signature_of(entry, "signature")?,
                    })
                })
                .collect::<Outcome<_>>()?,
        }),
        OperationKind::ShareDeclare => Operation::ShareDeclare(ShareTerms {
            share_basis_points: narrow(body, "share_basis_points")?,
            interval_days: narrow(body, "interval_days")?,
            payout: array32(body, "payout")?,
        }),
        // The identity layer's vectors carry no body of the asset group.
        OperationKind::AssetCreate
        | OperationKind::AssetMetadataUpdate
        | OperationKind::AuthorityPropose
        | OperationKind::AuthorityAccept
        | OperationKind::AuthorityCancel
        | OperationKind::AuthorityRenounce
        | OperationKind::TimeLockTransfer
        | OperationKind::TimeLockClaim
        | OperationKind::HtlcLock
        | OperationKind::HtlcClaim
        | OperationKind::HtlcRefund
        | OperationKind::Swap
        | OperationKind::AssetExit => return Err(failed("a body of the asset group")),
    })
}

fn proven_json(proven: &ProvenKey) -> Value {
    json!({
        "scheme": proven.key.scheme().wire_value(),
        "public_key": hex::encode(proven.key.as_bytes()),
        "proof": hex::encode(proven.proof.as_bytes()),
    })
}

fn slot_json(role: u8, proven: &ProvenKey) -> Value {
    let mut value = proven_json(proven);
    value["role"] = json!(role);
    value
}

/// The body of `operation` as the vectors write it, addresses as hexadecimal.
pub(super) fn body_json(operation: &Operation) -> Value {
    match operation {
        Operation::Evidence(body) => json!({ "object": hex::encode(body.object()) }),
        Operation::GenesisIssue(body) => json!({
            "asset_id": hex::encode(&body.asset_id),
            "records": body.lines.iter().map(|line| json!({
                "recipient": hex::encode(&line.recipient),
                "amount": line.amount.to_string(),
            })).collect::<Vec<_>>(),
        }),
        Operation::Transfer(body) => json!({
            "asset_id": hex::encode(&body.asset_id),
            "outputs": body.lines.iter().map(|line| json!({
                "amount": line.amount.to_string(),
                "recipient": hex::encode(&line.recipient),
            })).collect::<Vec<_>>(),
        }),
        Operation::Burn(body) => json!({
            "asset_id": hex::encode(&body.asset_id),
            "amount": body.amount.to_string(),
        }),
        Operation::Vote(body) => json!({
            "votes": body.entries.iter().map(|entry| json!({
                "validator": entry.name,
                "basis_points": entry.basis_points,
            })).collect::<Vec<_>>(),
        }),
        Operation::ValidatorRegister(body) => json!({
            "name": body.name.as_deref().unwrap_or(""),
            "keys": [
                slot_json(KeyRole::Consensus.wire_value(), &body.consensus),
                slot_json(KeyRole::Node.wire_value(), &body.node),
            ],
        }),
        Operation::ValidatorResign(kind) => json!({ "kind": kind.wire_value() }),
        Operation::SecondKeyRegister(body) => proven_json(&body.key),
        Operation::KeyRotate(body) => {
            let mut value = proven_json(&body.key);
            value["target"] = json!(match body.target {
                RotateTarget::Account => 0,
                RotateTarget::Second => 1,
            });
            value
        }
        Operation::ValidatorUpdate(body) => slot_json(body.role.wire_value(), &body.key),
        Operation::MultisigRegister(body) => json!({
            "threshold": body.threshold,
            "members": body.members.iter().map(|member| json!({
                "scheme": member.scheme().wire_value(),
                "public_key": hex::encode(member.as_bytes()),
            })).collect::<Vec<_>>(),
        }),
        Operation::NameRegister(name) => json!({ "name": name }),
        Operation::NameClaim(body) => json!({
            "name": body.name,
            "holder": hex::encode(&body.holder),
            "holder_nonce": body.holder_nonce.to_string(),
            "expiry": body.expiry,
            "authorization": body.authorization.iter().map(|entry| json!({
                "member": entry.member,
                "scheme": entry.signature.scheme().wire_value(),
                "signature": hex::encode(entry.signature.as_bytes()),
            })).collect::<Vec<_>>(),
        }),
        Operation::ShareDeclare(body) => json!({
            "share_basis_points": body.share_basis_points,
            "interval_days": body.interval_days,
            "payout": hex::encode(&body.payout),
        }),
        // The identity layer's vectors carry no body of the asset group.
        Operation::AssetCreate(_)
        | Operation::AssetMetadataUpdate(_)
        | Operation::AuthorityPropose(_)
        | Operation::AuthorityAccept(_)
        | Operation::AuthorityCancel(_)
        | Operation::AuthorityRenounce(_)
        | Operation::TimeLockTransfer(_)
        | Operation::TimeLockClaim(_)
        | Operation::HtlcLock(_)
        | Operation::HtlcClaim(_)
        | Operation::HtlcRefund(_)
        | Operation::Swap(_)
        | Operation::AssetExit(_) => Value::Null,
    }
}
