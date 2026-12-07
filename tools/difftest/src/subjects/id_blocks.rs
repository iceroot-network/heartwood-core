//! The block operations: headers, blocks, roots, the economic-results hash, the Merkle tree and the
//! genesis header.

use heartwood_crypto::blocks::merkle::{self, ProofStep, Side};
use heartwood_crypto::blocks::{
    Block, BlockHeader, BlockId, BlockWitness, BodyEntry, EconomicResults, decode_block,
    decode_header, economics_hash, encode_header, summarise_body,
};
use heartwood_primitives::hex;
use serde_json::{Value, json};

use super::id_transactions::decode_any;
use super::{
    Case, Outcome, Verdict, array32, bytes, failed, output, refused, small, version_list, wide,
};

fn header_from_fields(fields: &Value) -> Outcome<BlockHeader> {
    let version =
        u8::try_from(small(fields, "header_version")?).map_err(|_| failed("a version"))?;
    Ok(BlockHeader {
        version,
        timestamp: small(fields, "timestamp")?,
        height: small(fields, "height")?,
        previous_block: array32(fields, "previous_block")?,
        number_of_transactions: small(fields, "number_of_transactions")?,
        total_fee: wide(fields, "total_fee")?,
        reward: wide(fields, "reward")?,
        payload_length: small(fields, "payload_length")?,
        payload_root: array32(fields, "payload_root")?,
        witness_root: array32(fields, "witness_root")?,
        economics_hash: array32(fields, "economics_hash")?,
        producer: array32(fields, "producer")?,
        max_height_previously_forged: small(fields, "max_height_previously_forged")?,
        max_height_prevoted: small(fields, "max_height_prevoted")?,
        validator_set_hash: array32(fields, "validator_set_hash")?,
    })
}

pub(super) fn header_json(h: &BlockHeader) -> Value {
    json!({
        "header_version": h.version,
        "timestamp": h.timestamp,
        "height": h.height,
        "previous_block": hex::encode(&h.previous_block),
        "number_of_transactions": h.number_of_transactions,
        "total_fee": h.total_fee.to_string(),
        "reward": h.reward.to_string(),
        "payload_length": h.payload_length,
        "payload_root": hex::encode(&h.payload_root),
        "witness_root": hex::encode(&h.witness_root),
        "economics_hash": hex::encode(&h.economics_hash),
        "producer": hex::encode(&h.producer),
        "max_height_previously_forged": h.max_height_previously_forged,
        "max_height_prevoted": h.max_height_prevoted,
        "validator_set_hash": hex::encode(&h.validator_set_hash),
    })
}

/// A transaction of a block body: its id, bytes and witness bytes, from the transaction codec.
type Parts = (
    heartwood_crypto::transactions::TransactionId,
    Vec<u8>,
    Vec<u8>,
);

/// The transactions of a JSON array of hex strings, each decoded by the transaction codec.
fn transactions_of(input: &Value) -> Outcome<Vec<Parts>> {
    let mut parts = Vec::new();
    for t in input["transactions"]
        .as_array()
        .ok_or_else(|| failed("no transactions"))?
    {
        let t = hex::decode(t.as_str().ok_or_else(|| failed("a hex transaction"))?)
            .map_err(|_| failed("a hex transaction"))?;
        let tx =
            decode_any(&t).map_err(|code| failed(format!("a transaction is refused: {code}")))?;
        parts.push((tx.id(), t, tx.witness_bytes().to_vec()));
    }
    Ok(parts)
}

fn body_entries(parts: &[Parts]) -> Vec<BodyEntry<'_>> {
    parts
        .iter()
        .map(|(id, t, w)| BodyEntry {
            id: id.0,
            transaction: t,
            witness: w,
        })
        .collect()
}

pub(super) fn header_encode(case: &Case<'_>) -> Outcome<Verdict> {
    let header = header_from_fields(&case.input["fields"])?;
    match encode_header(&header) {
        Ok(wire) => output(json!({
            "header": hex::encode(&wire),
            "length": wire.len(),
            "block_id": hex::encode(BlockId::of_header_bytes(&wire).as_bytes()),
        })),
        Err(error) => Err(failed(error.to_string())),
    }
}

pub(super) fn header_decode(case: &Case<'_>) -> Outcome<Verdict> {
    let wire = bytes(case.input, "header")?;
    let versions = version_list(&case.input["listed_versions"])?;
    match decode_header(&wire, |v, _| versions.contains(&v), false) {
        Ok(header) => output(json!({
            "fields": header_json(&header),
            "block_id": hex::encode(BlockId::of_header_bytes(&wire).as_bytes()),
        })),
        Err(error) => refused(error.code()),
    }
}

pub(super) fn block_decode(case: &Case<'_>) -> Outcome<Verdict> {
    let wire = bytes(case.input, "block")?;
    match decode_block(&wire, |v, _| v == 1, false) {
        Ok(block) => output(block_json(&block)?),
        Err(error) => refused(error.code()),
    }
}

fn block_json(block: &Block<'_>) -> Outcome<Value> {
    let witness_length = match &block.witness {
        BlockWitness::Genesis => 3,
        BlockWitness::Signature(signature) => 3 + signature.as_bytes().len(),
    };
    let mut ids = Vec::new();
    for t in &block.transactions {
        let tx = decode_any(t)
            .map_err(|code| failed(format!("a block transaction is refused: {code}")))?;
        ids.push(hex::encode(&tx.id().0));
    }
    Ok(json!({
        "header": header_json(&block.header),
        "block_id": hex::encode(block.id.as_bytes()),
        "transactions": ids,
        "witness_length": witness_length,
    }))
}

pub(super) fn block_roots(case: &Case<'_>) -> Outcome<Verdict> {
    let parts = transactions_of(case.input)?;
    match summarise_body(&body_entries(&parts)) {
        Ok(summary) => output(json!({
            "payload_length": summary.payload_length,
            "payload_root": hex::encode(&summary.payload_root),
            "witness_root": hex::encode(&summary.witness_root),
        })),
        Err(error) => Err(failed(error.to_string())),
    }
}

pub(super) fn economics_hash_op(case: &Case<'_>) -> Outcome<Verdict> {
    let input = case.input;
    let mut donations = Vec::new();
    for d in input["donations"]
        .as_array()
        .ok_or_else(|| failed("no donations"))?
    {
        donations.push((array32(d, "address")?, wide(d, "amount")?));
    }
    let results = EconomicResults {
        burned_fees: wide(input, "burned_fees")?,
        donations,
        producer: array32(input, "producer")?,
        forger_payout: wide(input, "forger_payout")?,
    };
    match economics_hash(&results) {
        Ok(hash) => output(json!({ "hash": hex::encode(&hash) })),
        Err(error) => Err(failed(error.to_string())),
    }
}

fn items(input: &Value, key: &str) -> Outcome<Vec<Vec<u8>>> {
    input[key]
        .as_array()
        .ok_or_else(|| failed("no items"))?
        .iter()
        .map(|item| {
            hex::decode(item.as_str().ok_or_else(|| failed("a hex item"))?)
                .map_err(|_| failed("a hex item"))
        })
        .collect()
}

fn steps(value: &Value) -> Outcome<Vec<ProofStep>> {
    value
        .as_array()
        .ok_or_else(|| failed("no proof"))?
        .iter()
        .map(|pair| {
            let side = match pair[0].as_str() {
                Some("L") => Side::Left,
                Some("R") => Side::Right,
                _ => return Err(failed("a side")),
            };
            let hash = hex::decode_array::<32>(pair[1].as_str().ok_or_else(|| failed("a hash"))?)
                .map_err(|_| failed("a hash"))?;
            Ok(ProofStep { side, hash })
        })
        .collect()
}

pub(super) fn merkle_root(case: &Case<'_>) -> Outcome<Verdict> {
    output(json!({ "root": hex::encode(&merkle::root(&items(case.input, "items")?)) }))
}

pub(super) fn merkle_proof(case: &Case<'_>) -> Outcome<Verdict> {
    let items = items(case.input, "items")?;
    let index = usize::try_from(small(case.input, "index")?).map_err(|_| failed("an index"))?;
    let Some(proof) = merkle::inclusion_proof(&items, index) else {
        return refused("index_out_of_range");
    };
    output(json!({
        "root": hex::encode(&merkle::root(&items)),
        "proof": proof
            .iter()
            .map(|step| json!([
                match step.side { Side::Left => "L", Side::Right => "R" },
                hex::encode(&step.hash),
            ]))
            .collect::<Vec<_>>(),
    }))
}

pub(super) fn merkle_verify(case: &Case<'_>) -> Outcome<Verdict> {
    let input = case.input;
    let valid = merkle::verify_inclusion(
        &bytes(input, "item")?,
        &steps(&input["proof"])?,
        &array32(input, "root")?,
    );
    output(json!({ "valid": valid }))
}

pub(super) fn genesis_header(case: &Case<'_>) -> Outcome<Verdict> {
    // The header is built by the codec from the ceremony id and the roots of the whole block, and
    // the record lists the whole block in order. The record's epoch is not an input of the
    // production header (its timestamp is 0 under any epoch), so the header the codec builds is
    // the answer for every epoch.
    let ceremony = array32(case.input, "ceremony_id")?;
    let listed = case.input["transactions"]
        .as_array()
        .ok_or_else(|| failed("no transactions"))?;
    if listed.is_empty() {
        return Err(failed("the record lists no transaction"));
    }
    let whole_bytes = listed
        .iter()
        .map(|item| {
            hex::decode(item.as_str().ok_or_else(|| failed("a hex transaction"))?)
                .map_err(|_| failed("a hex transaction"))
        })
        .collect::<Outcome<Vec<_>>>()?;
    // The transactions of the block of height 1 are read under the genesis rules.
    let mut parts = Vec::new();
    for t in &whole_bytes {
        let tx = super::id_genesis_build::decode_genesis_tx(t)
            .map_err(|code| failed(format!("a transaction is refused: {code}")))?;
        parts.push((tx.id(), t.clone(), tx.witness_bytes().to_vec()));
    }
    let summary = summarise_body(&body_entries(&parts)).map_err(|e| failed(e.to_string()))?;
    let header = BlockHeader::genesis(ceremony, &summary);
    if header.check_genesis(&ceremony).is_err() {
        return Err(failed("the built genesis header fails its own check"));
    }
    let wire = encode_header(&header).map_err(|e| failed(e.to_string()))?;
    output(json!({
        "header": hex::encode(&wire),
        "block_id": hex::encode(BlockId::of_header_bytes(&wire).as_bytes()),
    }))
}
