//! The JSON form of a transaction (`docs/spec/api.md` section 6): the submit form, which is a
//! lossless text form of the bytes, and the view form, which leaves out keys and proofs.
//!
//! [`to_submit_json`] writes the submit form of a transaction. [`from_submit_json`] reads it in
//! the order of section 6.1: the shape of the object, the type, the body, the memo, the header
//! numbers, the witness entries and the format are judged on the JSON values, then the fields are
//! written as the bytes of `docs/spec/transactions.md` and read again by the strict decoder, so
//! every byte-level rule applies and its refusal is the answer. A value is never repaired: a
//! scheme number that is not ML-DSA-65's, a name of the wrong shape or a key of the wrong length
//! is refused by that decoder, at the place where the bytes would be refused.
//!
//! Numbers: a JSON number carries only values below 2^53 (small enumerations, counts, basis
//! points, the expiry height); `u64` and `u128` values are decimal strings with the digit rules of
//! `Amount::parse`. Hexadecimal is lowercase only.

use core::fmt;

use heartwood_primitives::errors::AmountError;
use heartwood_primitives::hex::encode as hex;
use heartwood_primitives::{Address, Amount, Hrp};
use serde_json::{Map, Value, json};

use super::codec::{Transaction, TxRules, Witness};
use super::registry::OperationKind;
use super::types::{
    AuthorizationEntry, EvidenceBody, KeyRotation, NameClaim, Operation, ProvenKey, ResignKind,
    RotateTarget,
};
use crate::assets::{MetadataRef, Swap};
use crate::blocks::evidence_object::ObjectHeader;
use crate::utils::bytes::Writer;

/// The fields of the submit form, in the order the specification lists them; `id` is optional.
const SUBMIT_FIELDS: [&str; 10] = [
    "format",
    "type_group",
    "type",
    "type_name",
    "nonce",
    "sender",
    "fee",
    "memo",
    "body",
    "witness",
];

/// The most bytes of a memo (`bad_memo` above it).
const MEMO_MAX: usize = super::codec::MEMO_MAX_BYTES;

/// A typed transaction was refused: the stable code of `api.md` section 6.1 and the field it
/// concerns (the name of the object field, empty when the refusal comes from the byte-level
/// decoder or concerns the whole object).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonError {
    code: &'static str,
    field: &'static str,
}

impl JsonError {
    fn new(code: &'static str, field: &'static str) -> JsonError {
        JsonError { code, field }
    }

    /// The refusal code: `bad_json`, `unknown_field`, `missing_field`, `unknown_type`,
    /// `type_name_mismatch`, `bad_amount_text`, `amount_overflow`, `bad_number`, `bad_hex`,
    /// `bad_length`, `bad_memo`, `bad_flag`, `id_mismatch`, an address code, or a code of the
    /// byte-level decoder.
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// The object field the refusal concerns; empty for a byte-level refusal.
    pub const fn field(&self) -> &'static str {
        self.field
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.field.is_empty() {
            f.write_str(self.code)
        } else {
            write!(f, "{} ({})", self.code, self.field)
        }
    }
}

impl std::error::Error for JsonError {}

type Res<T> = Result<T, JsonError>;

static NULL: Value = Value::Null;

// ---- the submit form, written -------------------------------------------------------------------

/// The submit form of `transaction` with addresses as Bech32m text of the network `hrp`.
pub fn to_submit_json(transaction: &Transaction<Operation>, hrp: Hrp) -> Value {
    let unsigned = transaction.unsigned();
    let (group, ty) = unsigned.operation.type_pair();
    json!({
        "format": super::codec::FORMAT_V1,
        "type_group": group,
        "type": ty,
        "type_name": unsigned.operation.type_name(),
        "nonce": unsigned.nonce.to_string(),
        "sender": address_text(&unsigned.sender, hrp),
        "fee": unsigned.fee.to_string(),
        "memo": unsigned.memo.as_str(),
        "body": body_value(&unsigned.operation, hrp, false),
        "witness": submit_witness(transaction.witnesses()),
    })
}

/// The witness entries in the submit form: `{ scheme, member, public_key, signature }`.
fn submit_witness(witnesses: &[Witness]) -> Vec<Value> {
    witnesses
        .iter()
        .map(|entry| {
            json!({
                "scheme": entry.scheme.wire_value(),
                "member": entry.member,
                "public_key": entry.public_key.as_ref().map(|key| hex(key.as_bytes())),
                "signature": hex(entry.signature.as_bytes()),
            })
        })
        .collect()
}

/// The view form of the body of an operation (`api.md` section 6.2): the same fields as the
/// submit form, a key given as its `key_id`, a proof left out and the authorization entries of a
/// name claim with the length of their signature.
pub fn to_view_body(operation: &Operation, hrp: Hrp) -> Value {
    body_value(operation, hrp, true)
}

/// [`to_view_body`] with an `EVIDENCE` object's `kind`: the name `kind_of` gives of the
/// contradiction its two headers make (`docs/finality.md` section 8), which this crate does not
/// judge.
pub fn to_view_body_with(
    operation: &Operation,
    hrp: Hrp,
    kind_of: impl Fn(&EvidenceBody) -> Option<&'static str>,
) -> Value {
    let mut body = body_value(operation, hrp, true);
    if let (Operation::Evidence(evidence), Some(Value::Object(object))) =
        (operation, body.get_mut("object"))
    {
        object.insert(
            "kind".into(),
            kind_of(evidence).map_or(Value::Null, Value::from),
        );
    }
    body
}

/// The view form of the witness of a transaction: `{ member, scheme, signature_length }` and, for
/// an entry that carries the account key, `key_id`.
pub fn to_view_witness(witnesses: &[Witness]) -> Value {
    Value::Array(
        witnesses
            .iter()
            .map(|entry| {
                let mut object = Map::new();
                object.insert("member".into(), json!(entry.member));
                object.insert("scheme".into(), json!(entry.scheme.wire_value()));
                object.insert(
                    "signature_length".into(),
                    json!(entry.signature.as_bytes().len()),
                );
                if let Some(key) = &entry.public_key {
                    object.insert("key_id".into(), json!(hex(&key.key_id().0)));
                }
                Value::Object(object)
            })
            .collect(),
    )
}

fn address_text(bytes: &[u8; 32], hrp: Hrp) -> String {
    Address::from_bytes(*bytes).to_text(hrp)
}

/// A key and its proof as the fields of an object: the scheme, then the key and the proof (submit
/// form) or the key id (view form).
fn put_key(object: &mut Map<String, Value>, proven: &ProvenKey, view: bool) {
    object.insert("scheme".into(), json!(proven.key.scheme().wire_value()));
    if view {
        object.insert("key_id".into(), json!(hex(&proven.key.key_id().0)));
    } else {
        object.insert("public_key".into(), json!(hex(proven.key.as_bytes())));
        object.insert("proof".into(), json!(hex(proven.proof.as_bytes())));
    }
}

fn keyed(role: Option<u8>, proven: &ProvenKey, view: bool) -> Map<String, Value> {
    let mut object = Map::new();
    if let Some(role) = role {
        object.insert("role".into(), json!(role));
    }
    put_key(&mut object, proven, view);
    object
}

fn authorization_value(entry: &AuthorizationEntry, view: bool) -> Value {
    let mut object = Map::new();
    object.insert(
        "scheme".into(),
        json!(entry.signature.scheme().wire_value()),
    );
    object.insert("member".into(), json!(entry.member));
    if view {
        object.insert(
            "signature_length".into(),
            json!(entry.signature.as_bytes().len()),
        );
    } else {
        object.insert("public_key".into(), Value::Null);
        object.insert("signature".into(), json!(hex(entry.signature.as_bytes())));
    }
    Value::Object(object)
}

/// The view form of an evidence object (`api.md` 6.2): the accused and each header's height,
/// `MHPF`, `MHP` and block id. The kind of the contradiction is the renderer's, which reads the
/// predicate of `docs/finality.md` section 8.
fn evidence_view(body: &EvidenceBody, hrp: Hrp) -> Value {
    let header = |part: &ObjectHeader| {
        json!({
            "height": part.header.height,
            "mhpf": part.header.max_height_previously_forged,
            "mhp": part.header.max_height_prevoted,
            "block_id": hex(part.id.as_bytes()),
        })
    };
    match body.parts() {
        Ok(parts) => json!({
            "accused": address_text(&body.accused(), hrp),
            "a": header(&parts.a),
            "b": header(&parts.b),
        }),
        // A body that was decoded always reads again.
        Err(_) => Value::Null,
    }
}

fn body_value(operation: &Operation, hrp: Hrp, view: bool) -> Value {
    match operation {
        Operation::Evidence(body) if view => json!({ "object": evidence_view(body, hrp) }),
        Operation::Evidence(body) => json!({ "object": hex(body.object()) }),
        Operation::GenesisIssue(body) => json!({
            "asset_id": hex(&body.asset_id),
            "records": body.lines.iter().map(|line| json!({
                "recipient": address_text(&line.recipient, hrp),
                "amount": line.amount.to_string(),
            })).collect::<Vec<_>>(),
        }),
        Operation::Transfer(body) => json!({
            "asset_id": hex(&body.asset_id),
            "outputs": body.lines.iter().map(|line| json!({
                "amount": line.amount.to_string(),
                "recipient": address_text(&line.recipient, hrp),
            })).collect::<Vec<_>>(),
        }),
        Operation::Burn(body) => json!({
            "asset_id": hex(&body.asset_id),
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
                Value::Object(keyed(Some(2), &body.consensus, view)),
                Value::Object(keyed(Some(3), &body.node, view)),
            ],
        }),
        Operation::ValidatorResign(kind) => json!({ "kind": resign_word(*kind) }),
        Operation::SecondKeyRegister(body) => Value::Object(keyed(None, &body.key, view)),
        Operation::KeyRotate(KeyRotation { target, key }) => {
            let mut object = Map::new();
            object.insert("target".into(), json!(target_word(*target)));
            object.extend(keyed(None, key, view));
            Value::Object(object)
        }
        Operation::ValidatorUpdate(body) => {
            Value::Object(keyed(Some(body.role.wire_value()), &body.key, view))
        }
        Operation::MultisigRegister(body) => json!({
            "threshold": body.threshold,
            "members": body.members.iter().map(|member| {
                let mut object = Map::new();
                object.insert("scheme".into(), json!(member.scheme().wire_value()));
                if view {
                    object.insert("key_id".into(), json!(hex(&member.key_id().0)));
                } else {
                    object.insert("public_key".into(), json!(hex(member.as_bytes())));
                }
                Value::Object(object)
            }).collect::<Vec<_>>(),
        }),
        Operation::NameRegister(name) => json!({ "name": name }),
        Operation::NameClaim(NameClaim {
            name,
            holder,
            holder_nonce,
            expiry,
            authorization,
        }) => json!({
            "name": name,
            "holder": address_text(holder, hrp),
            "holder_nonce": holder_nonce.to_string(),
            "expiry": expiry,
            "authorization": authorization.iter()
                .map(|entry| authorization_value(entry, view)).collect::<Vec<_>>(),
        }),
        Operation::ShareDeclare(body) => json!({
            "share_basis_points": body.share_basis_points,
            "interval_days": body.interval_days,
            "payout": address_text(&body.payout, hrp),
        }),
        Operation::AssetCreate(body) => json!({
            "name": body.name.as_str(),
            "symbol": body.symbol.as_str(),
            "decimals": body.decimals.get(),
            "supply": body.supply().to_string(),
            "metadata": metadata_value(body.metadata.as_ref()),
            "distribution": body.distribution().iter().map(|entry| json!({
                "recipient": address_text(entry.recipient.as_bytes(), hrp),
                "amount": entry.amount.to_string(),
            })).collect::<Vec<_>>(),
        }),
        Operation::AssetMetadataUpdate(body) => json!({
            "asset_id": hex(body.asset.as_bytes()),
            "metadata": metadata_value(body.metadata.as_ref()),
        }),
        Operation::AuthorityPropose(body) => json!({
            "asset_id": hex(body.asset.as_bytes()),
            "role": body.role.wire_value(),
            "holder": address_text(body.holder.as_bytes(), hrp),
        }),
        Operation::AuthorityAccept(body)
        | Operation::AuthorityCancel(body)
        | Operation::AuthorityRenounce(body) => json!({
            "asset_id": hex(body.asset.as_bytes()),
            "role": body.role.wire_value(),
        }),
        Operation::AssetExit(body) => json!({
            "asset_id": hex(body.asset.as_bytes()),
            "amount": body.amount().to_string(),
        }),
        Operation::TimeLockTransfer(body) => json!({
            "asset_id": hex(body.asset.as_bytes()),
            "entries": body.entries().iter().map(|entry| json!({
                "amount": entry.amount().to_string(),
                "recipient": address_text(entry.recipient().as_bytes(), hrp),
                "unlock_slot": entry.unlock_slot(),
            })).collect::<Vec<_>>(),
        }),
        Operation::TimeLockClaim(body) => json!({
            "asset_id": hex(body.asset.as_bytes()),
            "lock_ids": body.ids().iter().map(|id| hex(id.as_bytes())).collect::<Vec<_>>(),
        }),
        Operation::HtlcLock(body) => json!({
            "asset_id": hex(body.asset.as_bytes()),
            "recipient": address_text(body.recipient.as_bytes(), hrp),
            "amount": body.amount().to_string(),
            "hash_lock": hex(&body.hash_lock),
            "expiry_height": body.expiry_height,
        }),
        Operation::HtlcClaim(body) => json!({
            "asset_id": hex(body.asset.as_bytes()),
            "lock_id": hex(body.escrow.as_bytes()),
            "secret": hex(&body.secret),
        }),
        Operation::HtlcRefund(body) => json!({
            "asset_id": hex(body.asset.as_bytes()),
            "lock_id": hex(body.escrow.as_bytes()),
        }),
        Operation::Swap(body) => swap_value(body, hrp, view),
    }
}

/// `{ "uri", "content_hash" }`, or `null` for no pointer.
fn metadata_value(metadata: Option<&MetadataRef>) -> Value {
    metadata.map_or(Value::Null, |pointer| {
        json!({ "uri": pointer.uri.as_str(), "content_hash": hex(&pointer.content_hash) })
    })
}

/// A swap's body: the signed offer's fields and its witness, with the offer's id in the view form.
fn swap_value(body: &Swap, hrp: Hrp, view: bool) -> Value {
    let offer = body.offer();
    let mut object = Map::new();
    object.insert(
        "offer_version".into(),
        json!(crate::assets::swap::OFFER_VERSION),
    );
    object.insert(
        "maker".into(),
        json!(address_text(offer.maker().as_bytes(), hrp)),
    );
    object.insert(
        "give_asset".into(),
        json!(hex(offer.give_asset().as_bytes())),
    );
    object.insert("give_amount".into(), json!(offer.give_amount().to_string()));
    object.insert(
        "want_asset".into(),
        json!(hex(offer.want_asset().as_bytes())),
    );
    object.insert("want_amount".into(), json!(offer.want_amount().to_string()));
    object.insert("expiry_height".into(), json!(offer.expiry_height()));
    object.insert("maker_nonce".into(), json!(offer.maker_nonce().to_string()));
    if view {
        object.insert("offer_id".into(), json!(offer.id().to_hex()));
        object.insert("offer_witness".into(), to_view_witness(body.witness()));
    } else {
        object.insert(
            "offer_witness".into(),
            Value::Array(submit_witness(body.witness())),
        );
    }
    Value::Object(object)
}

const fn resign_word(kind: ResignKind) -> &'static str {
    match kind {
        ResignKind::Temporary => "temporary",
        ResignKind::Permanent => "permanent",
        ResignKind::Revoke => "revoke",
    }
}

const fn target_word(target: RotateTarget) -> &'static str {
    match target {
        RotateTarget::Account => "account",
        RotateTarget::Second => "second",
    }
}

// ---- the submit form, read ----------------------------------------------------------------------

/// Read the submit form of a transaction for the network `hrp`. `rules` are the decoder's: the
/// formats the height lists, its limits, and whether the transaction is inside the genesis block.
/// The first refusal in the order of `api.md` section 6.1 is the answer; a transaction that is
/// returned has been decoded from its bytes, so it is the transaction those bytes are.
pub fn from_submit_json(
    value: &Value,
    hrp: Hrp,
    rules: &TxRules,
) -> Result<Transaction<Operation>, JsonError> {
    let object = value.as_object().ok_or(JsonError::new("bad_json", ""))?;
    if object
        .keys()
        .any(|key| key != "id" && !SUBMIT_FIELDS.contains(&key.as_str()))
    {
        return Err(JsonError::new("unknown_field", ""));
    }
    if let Some(missing) = SUBMIT_FIELDS.iter().find(|key| !object.contains_key(**key)) {
        return Err(JsonError::new("missing_field", missing));
    }
    let field = |name: &str| -> &Value { object.get(name).unwrap_or(&NULL) };

    // 2. the type
    let group: u32 = small(field("type_group"), "type_group")?;
    let ty: u16 = small(field("type"), "type")?;
    let kind = OperationKind::from_pair(group, ty)
        // The evidence transaction is not a type of a network that does not take it.
        .filter(|kind| *kind != OperationKind::Evidence || rules.evidence_active)
        // A pair of the asset group is taken by its typed form only where its feature switch is
        // on; elsewhere it answers `unknown_type`, as before.
        .filter(|kind| {
            kind.feature().is_none() || rules.takes_asset_pair(kind.group(), kind.type_id())
        })
        .ok_or(JsonError::new("unknown_type", "type"))?;
    if field("type_name").as_str() != Some(kind.name()) {
        return Err(JsonError::new("type_name_mismatch", "type_name"));
    }
    // 3. the body
    let mut bytes = Writer::new();
    let mut body = Writer::new();
    write_body(kind, field("body"), hrp, &mut body)?;
    // 4. the memo, the nonce, the sender and the fee
    let memo = field("memo")
        .as_str()
        .filter(|text| text.len() <= MEMO_MAX)
        .ok_or(JsonError::new("bad_memo", "memo"))?;
    let nonce = decimal_u64(field("nonce"), "nonce")?;
    let sender = address(field("sender"), hrp, "sender")?;
    let fee = decimal_u128(field("fee"), "fee")?;
    // 5. the witness entries
    let mut witness = Writer::new();
    let entries = list(field("witness"), "witness")?;
    witness.u8(count_u8(entries.len(), "witness_count_high")?);
    for entry in entries {
        write_entry(entry, "witness", &mut witness)?;
    }
    // 6. the format
    let format: u8 = small(field("format"), "format")?;
    // 7. the bytes of `T`, read again by the strict decoder
    bytes.u8(format);
    bytes.u32_le(group);
    bytes.u16_le(ty);
    bytes.u64_le(nonce);
    bytes.bytes(&sender);
    bytes.bytes(&fee.to_le_bytes());
    bytes.u8(u8::try_from(memo.len()).map_err(|_| JsonError::new("bad_memo", "memo"))?);
    bytes.bytes(memo.as_bytes());
    bytes.bytes(body.as_slice());
    bytes.bytes(witness.as_slice());
    let transaction = Transaction::<Operation>::decode(bytes.as_slice(), rules)
        .map_err(|error| JsonError::new(error.code(), ""))?;
    // 8. the id
    if let Some(id) = object.get("id") {
        let want = hex_fixed::<32>(id, "id")?;
        if want != transaction.id().0 {
            return Err(JsonError::new("id_mismatch", "id"));
        }
    }
    Ok(transaction)
}

/// An integer JSON number that fits `T`; anything else (text, a fraction, a negative, a boolean,
/// a number above the width) is `bad_number`.
fn small<T: TryFrom<u64>>(value: &Value, field: &'static str) -> Res<T> {
    value
        .as_u64()
        .and_then(|number| T::try_from(number).ok())
        .ok_or(JsonError::new("bad_number", field))
}

/// A decimal string of base units that fits 128 bits.
fn decimal_u128(value: &Value, field: &'static str) -> Res<u128> {
    let text = value
        .as_str()
        .ok_or(JsonError::new("bad_amount_text", field))?;
    Amount::parse(text)
        .map(Amount::units)
        .map_err(|error: AmountError| JsonError::new(error.code(), field))
}

fn decimal_u64(value: &Value, field: &'static str) -> Res<u64> {
    u64::try_from(decimal_u128(value, field)?).map_err(|_| JsonError::new("amount_overflow", field))
}

fn address(value: &Value, hrp: Hrp, field: &'static str) -> Res<[u8; 32]> {
    let text = value.as_str().ok_or(JsonError::new("bad_json", field))?;
    Address::parse(text, hrp)
        .map(|parsed| *parsed.as_bytes())
        .map_err(|error| JsonError::new(error.code(), field))
}

fn text<'a>(value: &'a Value, field: &'static str) -> Res<&'a str> {
    value.as_str().ok_or(JsonError::new("bad_json", field))
}

fn list<'a>(value: &'a Value, field: &'static str) -> Res<&'a [Value]> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or(JsonError::new("bad_json", field))
}

/// An object with exactly `fields`: an unknown field is `unknown_field`, then a missing one is
/// `missing_field`; the fields come back in the order of `fields`.
fn exact<'a, const N: usize>(
    value: &'a Value,
    fields: [&'static str; N],
    field: &'static str,
) -> Res<[&'a Value; N]> {
    let object = value.as_object().ok_or(JsonError::new("bad_json", field))?;
    if object.keys().any(|key| !fields.contains(&key.as_str())) {
        return Err(JsonError::new("unknown_field", field));
    }
    let mut found = [&NULL; N];
    for (slot, name) in found.iter_mut().zip(fields) {
        *slot = object
            .get(name)
            .ok_or(JsonError::new("missing_field", name))?;
    }
    Ok(found)
}

/// Lowercase hexadecimal of any length: an odd length or a character outside `0-9a-f` is
/// `bad_hex`; text that is not a string is `bad_json`.
fn hex_bytes(value: &Value, field: &'static str) -> Res<Vec<u8>> {
    let digits = value.as_str().ok_or(JsonError::new("bad_json", field))?;
    if !(digits.bytes()).all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(JsonError::new("bad_hex", field));
    }
    heartwood_primitives::hex::decode(digits).map_err(|_| JsonError::new("bad_hex", field))
}

/// Lowercase hexadecimal of exactly `N` bytes: a character outside `0-9a-f` is `bad_hex`, then any
/// text length other than `2 * N` (odd and empty included) is `bad_length`; text that is not a
/// string is `bad_json`.
fn hex_fixed<const N: usize>(value: &Value, field: &'static str) -> Res<[u8; N]> {
    let digits = value.as_str().ok_or(JsonError::new("bad_json", field))?;
    if !digits
        .bytes()
        .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(JsonError::new("bad_hex", field));
    }
    if digits.len() != 2 * N {
        return Err(JsonError::new("bad_length", field));
    }
    let bytes =
        heartwood_primitives::hex::decode(digits).map_err(|_| JsonError::new("bad_hex", field))?;
    <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| JsonError::new("bad_length", field))
}

fn count_u8(len: usize, code: &'static str) -> Res<u8> {
    u8::try_from(len).map_err(|_| JsonError::new(code, ""))
}

fn count_u16(len: usize) -> Res<u16> {
    u16::try_from(len).map_err(|_| JsonError::new("count_out_of_range", ""))
}

/// A text of an asset body as `u8 len ‖ bytes`; more than 255 bytes cannot be written and is refused
/// with `code` (the code its decoder gives for a text that long).
fn put_short_text(out: &mut Writer, text: &str, code: &'static str) -> Res<()> {
    out.u8(u8::try_from(text.len()).map_err(|_| JsonError::new(code, ""))?);
    out.bytes(text.as_bytes());
    Ok(())
}

/// A metadata pointer as `has_metadata ‖ [u16 uri_len ‖ uri ‖ content_hash]`: `null` is no pointer.
fn put_metadata(out: &mut Writer, value: &Value) -> Res<()> {
    if value.is_null() {
        out.u8(0);
        return Ok(());
    }
    let [uri, content_hash] = exact(value, ["uri", "content_hash"], "metadata")?;
    let uri = text(uri, "uri")?;
    out.u8(1);
    out.u16_le(u16::try_from(uri.len()).map_err(|_| JsonError::new("invalid_metadata_uri", ""))?);
    out.bytes(uri.as_bytes());
    out.bytes(&hex_fixed::<32>(content_hash, "content_hash")?);
    Ok(())
}

/// A key as `u8 scheme ‖ u16 len ‖ key`, the scheme number as the object gives it.
fn put_key_fields(out: &mut Writer, scheme: u8, key: &[u8]) -> Res<()> {
    out.u8(scheme);
    out.u16_le(u16::try_from(key.len()).map_err(|_| JsonError::new("bad_key_length", ""))?);
    out.bytes(key);
    Ok(())
}

fn put_proof(out: &mut Writer, proof: &[u8]) -> Res<()> {
    out.u16_le(u16::try_from(proof.len()).map_err(|_| JsonError::new("bad_signature_length", ""))?);
    out.bytes(proof);
    Ok(())
}

/// A key with its scheme and proof, as the fields `scheme`, `public_key` and `proof` give them.
fn put_proven(out: &mut Writer, scheme: &Value, key: &Value, proof: &Value) -> Res<()> {
    let scheme = small::<u8>(scheme, "scheme")?;
    let key = hex_bytes(key, "public_key")?;
    let proof = hex_bytes(proof, "proof")?;
    put_key_fields(out, scheme, &key)?;
    put_proof(out, &proof)
}

/// One witness entry (or one authorization entry) as `u8 scheme ‖ u8 member ‖ u16 key_len ‖ key ‖
/// u16 sig_len ‖ signature`. The key is `null` or hexadecimal.
fn write_entry(entry: &Value, field: &'static str, out: &mut Writer) -> Res<()> {
    let [scheme, member, key, signature] = exact(
        entry,
        ["scheme", "member", "public_key", "signature"],
        field,
    )?;
    let scheme = small::<u8>(scheme, "scheme")?;
    let member = small::<u8>(member, "member")?;
    let key = if key.is_null() {
        Vec::new()
    } else {
        hex_bytes(key, "public_key")?
    };
    let signature = hex_bytes(signature, "signature")?;
    out.u8(scheme);
    out.u8(member);
    out.u16_le(u16::try_from(key.len()).map_err(|_| JsonError::new("bad_key_length", ""))?);
    out.bytes(&key);
    put_proof(out, &signature)
}

/// Write the body of `kind` from its object, in the order of the fields of `api.md` section 6.1;
/// each field is judged completely before the next.
fn write_body(kind: OperationKind, body: &Value, hrp: Hrp, out: &mut Writer) -> Res<()> {
    match kind {
        OperationKind::GenesisIssue => {
            let [asset, records] = exact(body, ["asset_id", "records"], "body")?;
            out.bytes(&hex_fixed::<32>(asset, "asset_id")?);
            let records = list(records, "records")?;
            out.u32_le(
                u32::try_from(records.len())
                    .map_err(|_| JsonError::new("count_out_of_range", ""))?,
            );
            for record in records {
                let [recipient, value] = exact(record, ["recipient", "amount"], "records")?;
                out.bytes(&address(recipient, hrp, "recipient")?);
                out.bytes(&decimal_u128(value, "amount")?.to_le_bytes());
            }
        }
        OperationKind::Evidence => {
            let [object] = exact(body, ["object"], "body")?;
            out.bytes(&hex_bytes(object, "object")?);
        }
        OperationKind::Transfer => {
            let [asset, outputs] = exact(body, ["asset_id", "outputs"], "body")?;
            out.bytes(&hex_fixed::<32>(asset, "asset_id")?);
            let outputs = list(outputs, "outputs")?;
            out.u16_le(count_u16(outputs.len())?);
            for output in outputs {
                let [value, recipient] = exact(output, ["amount", "recipient"], "outputs")?;
                out.bytes(&decimal_u128(value, "amount")?.to_le_bytes());
                out.bytes(&address(recipient, hrp, "recipient")?);
            }
        }
        OperationKind::Burn => {
            let [asset, value] = exact(body, ["asset_id", "amount"], "body")?;
            out.bytes(&hex_fixed::<32>(asset, "asset_id")?);
            out.bytes(&decimal_u128(value, "amount")?.to_le_bytes());
        }
        OperationKind::Vote => {
            let [votes] = exact(body, ["votes"], "body")?;
            let votes = list(votes, "votes")?;
            out.u8(count_u8(votes.len(), "count_out_of_range")?);
            for vote in votes {
                let [validator, basis_points] =
                    exact(vote, ["validator", "basis_points"], "votes")?;
                put_short_text(out, text(validator, "validator")?, "bad_name")?;
                out.u16_le(small(basis_points, "basis_points")?);
            }
        }
        OperationKind::ValidatorRegister => {
            let [name, keys] = exact(body, ["name", "keys"], "body")?;
            put_short_text(out, text(name, "name")?, "bad_name")?;
            let keys = list(keys, "keys")?;
            // Read both entries completely, then count them: an entry that is wrong is refused
            // before the count is.
            let mut slots = Vec::with_capacity(keys.len());
            for entry in keys {
                let [role, scheme, key, proof] =
                    exact(entry, ["role", "scheme", "public_key", "proof"], "keys")?;
                let mut slot = Writer::new();
                slot.u8(small::<u8>(role, "role")?);
                put_proven(&mut slot, scheme, key, proof)?;
                slots.push(slot);
            }
            if slots.len() != 2 {
                return Err(JsonError::new("count_out_of_range", "keys"));
            }
            for slot in &slots {
                out.bytes(slot.as_slice());
            }
        }
        OperationKind::ValidatorResign => {
            let [kind] = exact(body, ["kind"], "body")?;
            let word = kind.as_str().ok_or(JsonError::new("bad_json", "kind"))?;
            let number = [
                ResignKind::Temporary,
                ResignKind::Permanent,
                ResignKind::Revoke,
            ]
            .into_iter()
            .find(|candidate| resign_word(*candidate) == word)
            .ok_or(JsonError::new("bad_flag", "kind"))?;
            out.u8(number.wire_value());
        }
        OperationKind::SecondKeyRegister => {
            let [scheme, key, proof] = exact(body, ["scheme", "public_key", "proof"], "body")?;
            put_proven(out, scheme, key, proof)?;
        }
        OperationKind::KeyRotate => {
            let [target, scheme, key, proof] =
                exact(body, ["target", "scheme", "public_key", "proof"], "body")?;
            let word = target
                .as_str()
                .ok_or(JsonError::new("bad_json", "target"))?;
            let number = [RotateTarget::Account, RotateTarget::Second]
                .into_iter()
                .find(|candidate| target_word(*candidate) == word)
                .ok_or(JsonError::new("bad_flag", "target"))?;
            out.u8(number.proof_role().wire_value());
            put_proven(out, scheme, key, proof)?;
        }
        OperationKind::ValidatorUpdate => {
            let [role, scheme, key, proof] =
                exact(body, ["role", "scheme", "public_key", "proof"], "body")?;
            out.u8(small::<u8>(role, "role")?);
            put_proven(out, scheme, key, proof)?;
        }
        OperationKind::MultisigRegister => {
            let [threshold, members] = exact(body, ["threshold", "members"], "body")?;
            out.u8(small::<u8>(threshold, "threshold")?);
            let members = list(members, "members")?;
            let mut keys = Writer::new();
            for member in members {
                let [scheme, key] = exact(member, ["scheme", "public_key"], "members")?;
                let scheme = small::<u8>(scheme, "scheme")?;
                put_key_fields(&mut keys, scheme, &hex_bytes(key, "public_key")?)?;
            }
            out.u8(count_u8(members.len(), "count_out_of_range")?);
            out.bytes(keys.as_slice());
        }
        OperationKind::NameRegister => {
            let [name] = exact(body, ["name"], "body")?;
            put_short_text(out, text(name, "name")?, "bad_name")?;
        }
        OperationKind::NameClaim => {
            let [name, holder, holder_nonce, expiry, authorization] = exact(
                body,
                ["name", "holder", "holder_nonce", "expiry", "authorization"],
                "body",
            )?;
            put_short_text(out, text(name, "name")?, "bad_name")?;
            out.bytes(&address(holder, hrp, "holder")?);
            out.u64_le(decimal_u64(holder_nonce, "holder_nonce")?);
            out.u32_le(small(expiry, "expiry")?);
            let entries = list(authorization, "authorization")?;
            let mut written = Writer::new();
            for entry in entries {
                write_entry(entry, "authorization", &mut written)?;
            }
            out.u8(count_u8(entries.len(), "witness_count_high")?);
            out.bytes(written.as_slice());
        }
        OperationKind::ShareDeclare => {
            let [basis_points, days, payout] = exact(
                body,
                ["share_basis_points", "interval_days", "payout"],
                "body",
            )?;
            out.u16_le(small(basis_points, "share_basis_points")?);
            out.u8(small::<u8>(days, "interval_days")?);
            out.bytes(&address(payout, hrp, "payout")?);
        }
        OperationKind::AssetCreate => {
            let [name, symbol, decimals, supply, metadata, distribution] = exact(
                body,
                [
                    "name",
                    "symbol",
                    "decimals",
                    "supply",
                    "metadata",
                    "distribution",
                ],
                "body",
            )?;
            put_short_text(out, text(name, "name")?, "invalid_asset_name")?;
            put_short_text(out, text(symbol, "symbol")?, "invalid_asset_symbol")?;
            out.u8(small::<u8>(decimals, "decimals")?);
            out.bytes(&decimal_u128(supply, "supply")?.to_le_bytes());
            put_metadata(out, metadata)?;
            let entries = list(distribution, "distribution")?;
            out.u16_le(count_u16(entries.len())?);
            for entry in entries {
                let [recipient, amount] = exact(entry, ["recipient", "amount"], "distribution")?;
                out.bytes(&address(recipient, hrp, "recipient")?);
                out.bytes(&decimal_u128(amount, "amount")?.to_le_bytes());
            }
        }
        OperationKind::AssetMetadataUpdate => {
            let [asset, metadata] = exact(body, ["asset_id", "metadata"], "body")?;
            out.bytes(&hex_fixed::<32>(asset, "asset_id")?);
            put_metadata(out, metadata)?;
        }
        OperationKind::AuthorityPropose => {
            let [asset, role, holder] = exact(body, ["asset_id", "role", "holder"], "body")?;
            out.bytes(&hex_fixed::<32>(asset, "asset_id")?);
            out.u8(small::<u8>(role, "role")?);
            out.bytes(&address(holder, hrp, "holder")?);
        }
        OperationKind::AuthorityAccept
        | OperationKind::AuthorityCancel
        | OperationKind::AuthorityRenounce => {
            let [asset, role] = exact(body, ["asset_id", "role"], "body")?;
            out.bytes(&hex_fixed::<32>(asset, "asset_id")?);
            out.u8(small::<u8>(role, "role")?);
        }
        OperationKind::AssetExit => {
            let [asset, amount] = exact(body, ["asset_id", "amount"], "body")?;
            out.bytes(&hex_fixed::<32>(asset, "asset_id")?);
            out.bytes(&decimal_u128(amount, "amount")?.to_le_bytes());
        }
        OperationKind::TimeLockTransfer => {
            let [asset, entries] = exact(body, ["asset_id", "entries"], "body")?;
            out.bytes(&hex_fixed::<32>(asset, "asset_id")?);
            let entries = list(entries, "entries")?;
            out.u16_le(count_u16(entries.len())?);
            for entry in entries {
                let [amount, recipient, slot] =
                    exact(entry, ["amount", "recipient", "unlock_slot"], "entries")?;
                out.bytes(&decimal_u128(amount, "amount")?.to_le_bytes());
                out.bytes(&address(recipient, hrp, "recipient")?);
                out.u32_le(small(slot, "unlock_slot")?);
            }
        }
        OperationKind::TimeLockClaim => {
            let [asset, ids] = exact(body, ["asset_id", "lock_ids"], "body")?;
            out.bytes(&hex_fixed::<32>(asset, "asset_id")?);
            let ids = list(ids, "lock_ids")?;
            out.u16_le(count_u16(ids.len())?);
            for id in ids {
                out.bytes(&hex_fixed::<32>(id, "lock_ids")?);
            }
        }
        OperationKind::HtlcLock => {
            let [asset, recipient, amount, hash_lock, expiry] = exact(
                body,
                [
                    "asset_id",
                    "recipient",
                    "amount",
                    "hash_lock",
                    "expiry_height",
                ],
                "body",
            )?;
            out.bytes(&hex_fixed::<32>(asset, "asset_id")?);
            out.bytes(&address(recipient, hrp, "recipient")?);
            out.bytes(&decimal_u128(amount, "amount")?.to_le_bytes());
            out.bytes(&hex_fixed::<32>(hash_lock, "hash_lock")?);
            out.u32_le(small(expiry, "expiry_height")?);
        }
        OperationKind::HtlcClaim => {
            let [asset, lock, secret] = exact(body, ["asset_id", "lock_id", "secret"], "body")?;
            out.bytes(&hex_fixed::<32>(asset, "asset_id")?);
            out.bytes(&hex_fixed::<32>(lock, "lock_id")?);
            out.bytes(&hex_fixed::<32>(secret, "secret")?);
        }
        OperationKind::HtlcRefund => {
            let [asset, lock] = exact(body, ["asset_id", "lock_id"], "body")?;
            out.bytes(&hex_fixed::<32>(asset, "asset_id")?);
            out.bytes(&hex_fixed::<32>(lock, "lock_id")?);
        }
        OperationKind::Swap => {
            let [
                version,
                maker,
                give_asset,
                give_amount,
                want_asset,
                want_amount,
                expiry,
                nonce,
                witness,
            ] = exact(
                body,
                [
                    "offer_version",
                    "maker",
                    "give_asset",
                    "give_amount",
                    "want_asset",
                    "want_amount",
                    "expiry_height",
                    "maker_nonce",
                    "offer_witness",
                ],
                "body",
            )?;
            out.u8(small::<u8>(version, "offer_version")?);
            out.bytes(&address(maker, hrp, "maker")?);
            out.bytes(&hex_fixed::<32>(give_asset, "give_asset")?);
            out.bytes(&decimal_u128(give_amount, "give_amount")?.to_le_bytes());
            out.bytes(&hex_fixed::<32>(want_asset, "want_asset")?);
            out.bytes(&decimal_u128(want_amount, "want_amount")?.to_le_bytes());
            out.u32_le(small(expiry, "expiry_height")?);
            out.u64_le(decimal_u64(nonce, "maker_nonce")?);
            let entries = list(witness, "offer_witness")?;
            let mut written = Writer::new();
            for entry in entries {
                write_entry(entry, "offer_witness", &mut written)?;
            }
            out.u8(count_u8(entries.len(), "witness_count_high")?);
            out.bytes(written.as_slice());
        }
    }
    Ok(())
}
