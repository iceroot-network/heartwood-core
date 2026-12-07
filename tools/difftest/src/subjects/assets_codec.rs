//! The operations of the asset vectors on fields, ids and tags that no test of `heartwood-crypto`
//! compares record by record: the unlock time of a slot, the amount text, the offer's signing
//! message and the two operations on the tag registry.
//!
//! Each answers with production code: the slot arithmetic of the consensus crate, the amount
//! parser, the signing message type and the registry of domain tags of `heartwood-primitives`.

use heartwood_crypto::assets::{Swap, SwapOffer};
use heartwood_crypto::crypto::slots::slot_time;
use heartwood_crypto::transactions::codec::{Memo, UnsignedTransaction, Witness};
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::types::{BodyError, Burn, Transfer, TransferLine};
use heartwood_crypto::transactions::{encode_unsigned, encode_witness};
use heartwood_crypto::utils::bytes::{Reader, Writer};
use heartwood_crypto::utils::fee_floor::{fee_floor_times, minimum_fee, minimum_fee_of};
use heartwood_primitives::domain::DomainTag;
use heartwood_primitives::signing::tls::{TlsRole, tls13_input};
use heartwood_primitives::{Address, AnySignature, AssetId, SchemeId};
use heartwood_primitives::{
    Amount, ChainIdentity, Hrp, SigningContext, SigningMessage, SigningScope, SigningTag, hex,
};
use serde_json::{Map, Value, json};

use super::assets::Ctx;
use super::assets_apply::rules_of;
use super::{Outcome, Verdict, array32, bytes, failed, number, output, refused, text, wide};
use heartwood_state::milestone_values::params_of_round;

/// `field.unlock_time`: the first second of the slot, after the network's epoch.
pub(super) fn unlock_time(ctx: &Ctx<'_>) -> Outcome<Verdict> {
    let slot = i64::try_from(number(ctx.input, "slot")?).map_err(|_| failed("slot"))?;
    let seconds = slot_time(slot, number(ctx.input, "block_time")?);
    output(json!({ "seconds_after_epoch": seconds }))
}

/// `field.amount_text`: the amount a decimal string names.
pub(super) fn amount_text(ctx: &Ctx<'_>) -> Outcome<Verdict> {
    match Amount::parse(text(ctx.input, "text")?) {
        Ok(amount) => output(json!({ "ok": amount.units().to_string() })),
        Err(error) => refused(error.code()),
    }
}

/// The message under `tag` over `digest` on the chain `chain_id` with the genesis hash `genesis`.
fn message(tag: SigningTag, chain_id: u64, genesis: [u8; 32], digest: &[u8; 32]) -> SigningMessage {
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id,
            genesis_hash: genesis,
            // The prefix of the address text is no part of a signing message.
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    };
    scope.message(tag, digest)
}

/// `sm.offer`: the signing message of an offer id.
pub(super) fn offer_message(ctx: &Ctx<'_>) -> Outcome<Verdict> {
    let message = message(
        SigningTag::Offer,
        number(ctx.input, "chain_id")?,
        array32(ctx.input, "genesis_hash")?,
        &array32(ctx.input, "offer_id")?,
    );
    let bytes = message.as_bytes();
    output(json!({ "length": bytes.len(), "message_hex": hex::encode(bytes) }))
}

/// The registry's tag with the text `name`.
fn registry_tag(name: &str) -> Outcome<DomainTag> {
    (DomainTag::ALL.into_iter())
        .find(|tag| tag.as_str() == name)
        .ok_or_else(|| failed(format!("{name} is not a tag of the registry")))
}

/// `tags.registry`: the properties of the registry rules over the tags the record names, each read
/// from the registry.
pub(super) fn tags_registry(ctx: &Ctx<'_>) -> Outcome<Verdict> {
    let names = ctx.input["tags"]
        .as_array()
        .ok_or_else(|| failed("no tags"))?;
    let mut tags = Vec::new();
    for name in names {
        let name = name.as_str().ok_or_else(|| failed("a tag is not text"))?;
        tags.push(registry_tag(name)?.as_str());
    }
    let lengths: Map<String, Value> = (tags.iter())
        .map(|tag| ((*tag).to_owned(), json!(tag.len())))
        .collect();
    let pairs = || {
        (tags.iter().enumerate())
            .flat_map(|(i, a)| tags.iter().enumerate().map(move |(j, b)| (i, *a, j, *b)))
            .filter(|(i, _, j, _)| i != j)
    };
    output(json!({
        "ascii": tags.iter().all(|tag| tag.is_ascii()),
        "distinct": pairs().all(|(_, a, _, b)| a != b),
        "lengths": lengths,
        "max_length": tags.iter().map(|tag| tag.len()).max().unwrap_or(0),
        "none_a_prefix_of_another": pairs().all(|(_, a, _, b)| !b.starts_with(a)),
    }))
}

/// `tags.signing_prefix`: how a message under the signing tag begins, against the input of a
/// TLS 1.3 CertificateVerify signature.
pub(super) fn tags_signing_prefix(ctx: &Ctx<'_>) -> Outcome<Verdict> {
    let name = text(ctx.input, "tag")?;
    let tag = (SigningTag::ALL.into_iter())
        .find(|tag| tag.domain_tag().as_str() == name)
        .ok_or_else(|| failed(format!("{name} is not a signing tag of the registry")))?;
    let message = message(tag, 0, [0; 32], &[0; 32]);
    let bytes = message.as_bytes();
    let tls = tls13_input(TlsRole::Server, &[0; 48]);
    let spaces: Vec<u8> = (tls.as_bytes().iter().copied())
        .take_while(|byte| *byte == 0x20)
        .collect();
    let first_two = bytes
        .get(..2)
        .ok_or_else(|| failed("a message of one byte"))?;
    output(json!({
        "can_equal_tls_input": spaces.starts_with(first_two),
        "first_two_bytes": hex::encode(first_two),
        "starts_with_heartwood_sign": bytes.get(1..).is_some_and(|rest| rest.starts_with(b"heartwood/sign/")),
        "tls_input_starts_with": hex::encode(&spaces),
    }))
}

/// `body.decode` of `TRANSFER` and `BURN` under the asset rule: the body in the records' form, or
/// the refusal; bytes left after the body are `trailing_bytes`. The bodies of the seven kinds of
/// the milestone and of the later ones are judged in the tests of `heartwood-crypto`.
pub(super) fn identity_body_decode(ctx: &Ctx<'_>) -> Outcome<Verdict> {
    let raw = bytes(ctx.input, "hex")?;
    let mut reader = Reader::new(&raw);
    // A record before the activation of the assets names it: another asset is then refused.
    let others = ctx.input["assets_active"].as_bool().unwrap_or(true);
    let body: Result<Value, BodyError> = match text(ctx.input, "kind")? {
        "transfer" => Transfer::read(&mut reader, 0, others).map(|body| {
            let items: Vec<Value> = (body.lines.iter())
                .map(|line| {
                    json!({
                        "amount": line.amount.to_string(),
                        "recipient": hex::encode(&line.recipient),
                    })
                })
                .collect();
            json!({ "asset": hex::encode(&body.asset_id), "items": items })
        }),
        "burn" => Burn::read(&mut reader, others).map(|body| {
            json!({ "amount": body.amount.to_string(), "asset": hex::encode(&body.asset_id) })
        }),
        other => return Err(failed(format!("{other} is no kind of this subject"))),
    };
    match body {
        Err(error) => refused(error.code()),
        Ok(_) if !reader.is_empty() => refused("trailing_bytes"),
        Ok(body) => output(json!({ "body": body })),
    }
}

/// `body.encode` of `TRANSFER` and `BURN`: the bytes the production writer gives the body the
/// record describes, and their length.
pub(super) fn identity_body_encode(ctx: &Ctx<'_>) -> Outcome<Verdict> {
    let body = &ctx.input["body"];
    let asset: [u8; 32] = array32(body, "asset")?;
    let mut writer = Writer::new();
    let written = match text(ctx.input, "kind")? {
        "transfer" => {
            let lines = (body["items"]
                .as_array()
                .ok_or_else(|| failed("items"))?
                .iter())
            .map(|item| {
                Ok(TransferLine {
                    amount: wide(item, "amount")?,
                    recipient: array32(item, "recipient")?,
                })
            })
            .collect::<Outcome<Vec<_>>>()?;
            Transfer {
                asset_id: asset,
                lines,
            }
            .write(&mut writer)
        }
        "burn" => Burn {
            asset_id: asset,
            amount: wide(body, "amount")?,
        }
        .write(&mut writer),
        other => return Err(failed(format!("{other} is no kind of this subject"))),
    };
    match written {
        Err(error) => refused(error.code()),
        Ok(()) => {
            let raw = writer.into_vec();
            output(json!({ "hex": hex::encode(&raw), "length": raw.len() }))
        }
    }
}

/// `fee.tx` of `TRANSFER` and `BURN`: the floor from the record's length and signature count at
/// height 2 under the records' network. A transfer pays its own surcharge; a burn of another
/// asset pays the size term alone.
pub(super) fn identity_fee_tx(ctx: &Ctx<'_>) -> Outcome<Verdict> {
    let rules = rules_of(None)?;
    let params = params_of_round(&rules.milestones, 1);
    let length = usize::try_from(number(ctx.input, "length")?).map_err(|_| failed("length"))?;
    let signatures =
        usize::try_from(number(ctx.input, "signatures")?).map_err(|_| failed("signatures"))?;
    let floor = match text(ctx.input, "kind")? {
        "transfer" => minimum_fee(OperationKind::Transfer, length, signatures, 2, params),
        "burn" => {
            let (min_fee, allowance) = params
                .min_fee
                .zip(params.witness_allowance)
                .ok_or_else(|| failed("the network has no fee base"))?;
            fee_floor_times(
                u64::try_from(length).map_err(|_| failed("length"))?,
                u64::try_from(signatures).map_err(|_| failed("signatures"))?,
                u64::from(allowance),
                0,
                1,
                min_fee,
            )
        }
        other => return Err(failed(format!("{other} is no kind of this subject"))),
    }
    .map_err(|e| failed(format!("the floor: {e:?}")))?;
    let (min_fee, basis_points) = params
        .min_fee
        .zip(params.fee_basis_points)
        .ok_or_else(|| failed("the network has no fee base"))?;
    output(json!({
        "burned_part": (floor * u128::from(basis_points) / 10_000).to_string(),
        "fee_units": (floor / min_fee).to_string(),
        "floor": floor.to_string(),
    }))
}

/// `fee.swap`: a `SWAP` at nonce 2 with `maker_signatures` entries in the offer's witness and
/// `taker_signatures` in the transaction's, every signature zero-filled (nothing is signed, the
/// length is all that matters), no memo and no carried key. Its length is that of the unsigned
/// bytes and the witness the production writers produce; its floor is the production floor of the
/// operation at height 2 under the records' network.
pub(super) fn swap_length(ctx: &Ctx<'_>) -> Outcome<Verdict> {
    let count = |name: &str| -> Outcome<u8> {
        u8::try_from(number(ctx.input, name)?).map_err(|_| failed(format!("{name} above 255")))
    };
    let (maker, taker) = (count("maker_signatures")?, count("taker_signatures")?);
    let scheme = SchemeId::MlDsa65;
    let entries = |n: u8| -> Outcome<Vec<Witness>> {
        (0..n)
            .map(|member| {
                Ok(Witness {
                    scheme,
                    member,
                    public_key: None,
                    signature: AnySignature::from_bytes(scheme, &vec![0; scheme.signature_len()])
                        .map_err(|e| failed(format!("a zero-filled signature: {e}")))?,
                })
            })
            .collect()
    };
    let name = |text: &str| failed(format!("the swap's {text}"));
    let offer = SwapOffer::new(
        Address::from_bytes([1; 32]),
        AssetId::ROOT,
        1,
        AssetId::from_bytes([2; 32]),
        1,
        100,
        1,
    )
    .map_err(|_| name("offer"))?;
    let body = Swap::new(offer, entries(maker)?, u8::MAX).map_err(|_| name("body"))?;
    let operation = Operation::Swap(body);
    let signatures = usize::from(maker) + usize::from(taker);
    let unsigned = UnsignedTransaction {
        nonce: 2,
        sender: *Address::from_bytes([3; 32]).as_bytes(),
        fee: 0,
        memo: Memo::default(),
        operation,
    };
    let length = encode_unsigned(&unsigned)
        .map_err(|_| name("unsigned bytes"))?
        .len()
        + encode_witness(&entries(taker)?)
            .map_err(|_| name("witness"))?
            .len();
    let rules = rules_of(None)?;
    let params = params_of_round(&rules.milestones, 1);
    let floor = minimum_fee_of(&unsigned.operation, length, signatures, 2, params)
        .map_err(|e| failed(format!("the floor: {e:?}")))?;
    let min_fee = params
        .min_fee
        .ok_or_else(|| failed("the network has no base rate"))?;
    output(json!({
        "fee_units": (floor / min_fee).to_string(),
        "floor": floor.to_string(),
        "length": length,
        "within_limit": length <= 32_768,
    }))
}
