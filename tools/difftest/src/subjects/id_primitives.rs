//! The operations of `heartwood-primitives`: address and Bech32m text, signing messages, the
//! signature check, name syntax, the ceremony id, amount text and the asset id.
//!
//! Every signature these records hold is a valid ML-DSA-65 signature from the fixtures; none is
//! altered, cut or missing, so every record of these operations is run.

use std::sync::OnceLock;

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
use heartwood_primitives::{KeyId, SchemeId, bech32m, hex};
use serde_json::{Value, json};

use super::{Case, Outcome, Verdict, array32, bytes, failed, number, output, refused, small, text};

fn hrp_of(prefix: &str) -> Outcome<Hrp> {
    Hrp::from_text(prefix).ok_or_else(|| failed(format!("{prefix} is not a prefix")))
}

/// The chain identity of a record: its id, the context as the genesis hash, the test prefix.
pub(super) fn chain_of(input: &Value) -> Outcome<ChainIdentity> {
    Ok(ChainIdentity {
        chain_id: number(input, "chain_id")?,
        genesis_hash: array32(input, "context")?,
        hrp: Hrp::Tice,
    })
}

fn signing_tag(tag: &str) -> Outcome<SigningTag> {
    SigningTag::ALL
        .into_iter()
        .find(|candidate| candidate.domain_tag().as_str() == tag)
        .ok_or_else(|| failed(format!("no signing tag {tag}")))
}

fn public_key(bytes: &[u8]) -> Outcome<AnyPublicKey> {
    AnyPublicKey::from_bytes(SchemeId::MlDsa65, bytes).map_err(|_| failed("a malformed key"))
}

pub(super) fn address_from_key(case: &Case<'_>) -> Outcome<Verdict> {
    let key = bytes(case.input, "public_key")?;
    let scheme = SchemeId::MlDsa65;
    let address = Address::from_key_bytes(scheme, &key);
    let key_id = KeyId::of(scheme, &key);
    output(json!({
        "address": hex::encode(address.as_bytes()),
        "key_id": hex::encode(&key_id.0),
        "node_id": hex::encode(&node_id(scheme, &key)),
        "text_mainnet": address.to_text(Hrp::Ice),
        "text_other": address.to_text(Hrp::Tice),
    }))
}

pub(super) fn address_text_encode(case: &Case<'_>) -> Outcome<Verdict> {
    let address = Address::from_bytes(array32(case.input, "address")?);
    let hrp = hrp_of(text(case.input, "prefix")?)?;
    output(json!({ "text": address.to_text(hrp) }))
}

pub(super) fn address_text_parse(case: &Case<'_>) -> Outcome<Verdict> {
    let hrp = hrp_of(text(case.input, "network_prefix")?)?;
    match Address::parse(text(case.input, "text")?, hrp) {
        Ok(address) => output(json!({ "address": hex::encode(address.as_bytes()) })),
        Err(error) => refused(error.code()),
    }
}

pub(super) fn bech32m_decode(case: &Case<'_>) -> Outcome<Verdict> {
    match bech32m::decode(text(case.input, "text")?) {
        Ok((hrp, data)) => output(json!({ "hrp": hrp, "data": data })),
        Err(error) => refused(error.code()),
    }
}

pub(super) fn signing_message(case: &Case<'_>) -> Outcome<Verdict> {
    let input = case.input;
    let message = SigningMessage::new(
        signing_tag(text(input, "tag")?)?,
        &chain_of(input)?,
        SigningContext::Chain,
        &array32(input, "digest")?,
    );
    output(json!({ "message": hex::encode(message.as_bytes()) }))
}

pub(super) fn pop_signing_message(case: &Case<'_>) -> Outcome<Verdict> {
    let input = case.input;
    let role = u8::try_from(number(input, "role")?)
        .map_err(|_| failed("a role of 0 to 3"))
        .and_then(|n| KeyRole::from_wire(n).map_err(|_| failed("a role of 0 to 3")))?;
    let account = Address::from_bytes(array32(input, "account")?);
    let key = public_key(&bytes(input, "public_key")?)?;
    let nonce = number(input, "nonce")?;
    let message = signing::pop_message(
        role,
        &account,
        nonce,
        &key,
        &chain_of(input)?,
        SigningContext::Chain,
    );
    output(json!({
        "digest": hex::encode(&signing::pop_digest(role, &account, nonce, &key)),
        "message": hex::encode(message.as_bytes()),
    }))
}

pub(super) fn name_transfer_signing_message(case: &Case<'_>) -> Outcome<Verdict> {
    let input = case.input;
    let name = Name::new(text(input, "name")?).map_err(|_| failed("a name"))?;
    let holder = Address::from_bytes(array32(input, "holder")?);
    let recipient = Address::from_bytes(array32(input, "recipient")?);
    let nonce = number(input, "holder_nonce")?;
    let expiry = small(input, "expiry")?;
    let message = signing::name_transfer_message(
        &name,
        &holder,
        &recipient,
        nonce,
        expiry,
        &chain_of(input)?,
        SigningContext::Chain,
    );
    let digest = signing::name_transfer_digest(&name, &holder, &recipient, nonce, expiry);
    output(json!({
        "digest": hex::encode(&digest),
        "message": hex::encode(message.as_bytes()),
    }))
}

pub(super) fn message_signing_message(case: &Case<'_>) -> Outcome<Verdict> {
    let input = case.input;
    let message = signing::offchain_message(
        &chain_of(input)?,
        SigningContext::Chain,
        text(input, "text")?,
    );
    let digest = heartwood_primitives::hash::sha256(text(input, "text")?.as_bytes());
    output(json!({
        "digest": hex::encode(&digest),
        "message": hex::encode(message.as_bytes()),
    }))
}

/// The start-up self-test of the verifier, run once for the process.
fn selftest() -> bool {
    static PASSED: OnceLock<bool> = OnceLock::new();
    *PASSED.get_or_init(|| mldsa::selftest::run().is_ok())
}

pub(super) fn signature_verify(case: &Case<'_>) -> Outcome<Verdict> {
    if !selftest() {
        return Err(failed("the verifier's self-test did not pass"));
    }
    let policy = CrossCheckPolicy {
        transactions: Sampling { every: 1 },
        consensus_objects: AfterAccept,
    };
    let key = public_key(&bytes(case.input, "public_key")?)?;
    let signature = AnySignature::from_bytes(SchemeId::MlDsa65, &bytes(case.input, "signature")?)
        .map_err(|_| failed("a signature of the wrong length"))?;
    let valid = mldsa::verify(
        &policy,
        InputKind::Transaction,
        &key,
        &bytes(case.input, "message")?,
        &signature,
    );
    output(json!({ "valid": valid }))
}

pub(super) fn name_syntax(case: &Case<'_>) -> Outcome<Verdict> {
    match Name::from_bytes(&bytes(case.input, "name")?) {
        Ok(_) => output(json!({ "accepted": true })),
        Err(error) => refused(error.code()),
    }
}

/// A refusal that the harness makes itself because the function under test cannot take the input
/// in its types: the verdict is partial, since the code under test did not answer.
fn refused_before_the_call(code: &str) -> Verdict {
    Verdict::Partial {
        value: json!({ "refusal": code }),
        left_out: &[],
        reason: "refused by the harness: the function's types cannot take the input, so the code under test did not answer",
    }
}

pub(super) fn ceremony_id(case: &Case<'_>) -> Outcome<Verdict> {
    let input = case.input;
    let nonce = bytes(input, "nonce")?;
    let epoch = number(input, "epoch")?;
    // An epoch above 32 bits and a nonce that is not 32 bytes cannot be written in the function's
    // types: the harness refuses them before the call, with the codes the vectors name, and the
    // verdict is partial because the code under test did not answer (no production code emits
    // `bad_epoch`, nor `bad_length` for a nonce). A nonce that is not hexadecimal is a fault of the
    // record, not a refusal.
    let Ok(epoch) = u32::try_from(epoch) else {
        return Ok(refused_before_the_call("bad_epoch"));
    };
    let Ok(nonce) = <[u8; 32]>::try_from(nonce.as_slice()) else {
        return Ok(refused_before_the_call("bad_length"));
    };
    let chain_id = number(input, "chain_id")?;
    let network = text(input, "network_name")?;
    let id = match signing::ceremony_id(chain_id, network, epoch, &nonce) {
        Ok(id) => id,
        Err(error) => return refused(error.code()),
    };
    // The preimage as the specification writes it, built here and not by the code under test:
    // u64 chain id || u8 length || network name || u32 epoch || nonce, all little-endian. The id
    // must be its tagged hash.
    let name = network.as_bytes();
    let length = u8::try_from(name.len()).map_err(|_| failed("a long network name"))?;
    let mut preimage = chain_id.to_le_bytes().to_vec();
    preimage.push(length);
    preimage.extend_from_slice(name);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&nonce);
    let again = heartwood_primitives::domain::tagged_hash(
        heartwood_primitives::domain::DomainTag::GenesisCeremony,
        &[&preimage],
    );
    if again != id {
        return Err(failed(
            "the ceremony id is not the tagged hash of the specified preimage",
        ));
    }
    output(json!({
        "ceremony_id": hex::encode(&id),
        "preimage": hex::encode(&preimage),
    }))
}

pub(super) fn amount_text_parse(case: &Case<'_>) -> Outcome<Verdict> {
    match Amount::parse(text(case.input, "text")?) {
        Ok(amount) => output(json!({ "amount": amount.to_string() })),
        Err(error) => refused(error.code()),
    }
}

pub(super) fn amount_text_format(case: &Case<'_>) -> Outcome<Verdict> {
    let units = super::wide(case.input, "amount")?;
    let amount = Amount::new(units);
    output(json!({
        "text": amount.to_string(),
        "le16": hex::encode(&amount.to_le_bytes()),
    }))
}

pub(super) fn asset_id_parse(case: &Case<'_>) -> Outcome<Verdict> {
    match AssetId::parse_hex(text(case.input, "text")?) {
        Ok(id) => output(json!({ "asset_id": id.to_hex(), "is_root": id.is_root() })),
        Err(error) => refused(error.code()),
    }
}

pub(super) fn root_constants(_: &Case<'_>) -> Outcome<Verdict> {
    output(json!({
        "asset_id": AssetId::ROOT.to_hex(),
        "decimals": ROOT_DECIMALS,
        "one_root": ONE_ROOT.to_string(),
        "supply": ROOT_GENESIS_SUPPLY.to_string(),
        "supply_root": ROOT_GENESIS_SUPPLY
            .units()
            .checked_div(ONE_ROOT.units())
            .map(|v| v.to_string()),
    }))
}
