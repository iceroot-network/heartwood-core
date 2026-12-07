//! V-F2, the header fields of finality (`tools/finality-ref/vectors/vf2.jsonl`, written by the
//! Python reference from `docs/finality.md` section 5), replayed record by record through the
//! node's code: the header codec of `heartwood-crypto` for the encoding, decoding and zero
//! records, its validator-set hash for the set-hash records, and the block processor's rules of
//! the finality fields (`heartwood_blockchain::processor::header_fields`) for the validity records.
//!
//! The file must be the one the manifest names, with its byte length and SHA-256, and every one of
//! its records is replayed: the count of records replayed per operation is written down below, so
//! that a record cannot be skipped without this file changing. The records are stored values; the
//! decoder is given the stored bytes of the `header_decode` records as they are (a format-only
//! run), and nothing here makes or changes a byte of a signed object.
//!
//! The reference can also write a 217-byte header without the set hash, a comparison form that no
//! network uses (`set_hash_in_header: false`). The node has no such layout: those records are
//! replayed as the node's 249-byte header with a zero set hash, whose first 217 bytes must be the
//! record's bytes, and the record's 217 bytes must be refused as a header (`truncated`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use heartwood_blockchain::processor::header_fields::{
    PREVIOUS_FORGED_HEIGHT_NOT_BELOW_HEIGHT, SET_HASH_MISMATCH, check_fields,
};
use heartwood_crypto::blocks::validator_set::Seat;
use heartwood_crypto::blocks::{
    BlockError, BlockHeader, BlockId, HEADER_V1_LEN, decode_header, encode_header, header_id,
    validator_set_hash,
};
use heartwood_primitives::signing::SigningMessage;
use heartwood_primitives::{Address, ChainIdentity, Hrp, KeyId, SigningContext, SigningTag, hex};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The records replayed per operation. The class has 327 records.
const REPLAYED: [(&str, usize); 6] = [
    ("fields_zero", 10),
    ("header_decode", 20),
    ("header_encode", 200),
    ("header_validity", 84),
    ("set_hash_trace", 3),
    ("validator_set_hash", 10),
];

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../finality-ref/vectors")
}

/// The records of V-F2, after the manifest's length, hash and count are checked.
fn records() -> Vec<Value> {
    let manifest: Value =
        serde_json::from_slice(&fs::read(dir().join("manifest.json")).expect("the manifest"))
            .expect("the manifest is JSON");
    let entry = &manifest["files"]["vf2.jsonl"];
    let bytes = fs::read(dir().join("vf2.jsonl")).expect("the V-F2 file");
    assert_eq!(entry["bytes"].as_u64(), u64::try_from(bytes.len()).ok());
    assert_eq!(
        entry["sha256"].as_str(),
        Some(hex::encode(&Sha256::digest(&bytes)).as_str())
    );
    let text = String::from_utf8(bytes).expect("UTF-8");
    let records: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("a JSON record"))
        .collect();
    assert_eq!(entry["records"].as_u64(), u64::try_from(records.len()).ok());
    for record in &records {
        assert_eq!(record["class"], "V-F2");
    }
    records
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_else(|| panic!("{key}: text"))
}

fn whole(value: &Value, key: &str) -> u64 {
    value[key]
        .as_u64()
        .unwrap_or_else(|| panic!("{key}: a number"))
}

fn small(value: &Value, key: &str) -> u32 {
    u32::try_from(whole(value, key)).unwrap_or_else(|_| panic!("{key}: a u32"))
}

fn flag(value: &Value, key: &str) -> bool {
    value[key]
        .as_bool()
        .unwrap_or_else(|| panic!("{key}: a boolean"))
}

fn hash32(value: &Value, key: &str) -> [u8; 32] {
    hex::decode_array::<32>(text(value, key)).unwrap_or_else(|_| panic!("{key}: 32 bytes"))
}

/// A set hash as a record writes it: 32 bytes, or `null` for none (the comparison form), which
/// counts as zero.
fn set_hash_of(value: &Value) -> [u8; 32] {
    match value {
        Value::Null => [0; 32],
        Value::String(text) => hex::decode_array::<32>(text).expect("a set hash"),
        other => panic!("a set hash: {other}"),
    }
}

/// The header a `header_encode` record names.
fn header_of(fields: &Value) -> BlockHeader {
    let wide = |key: &str| -> u128 { text(fields, key).parse().expect("a decimal amount") };
    BlockHeader {
        version: 1,
        timestamp: small(fields, "timestamp"),
        height: small(fields, "height"),
        previous_block: hash32(fields, "previous_block"),
        number_of_transactions: small(fields, "number_of_transactions"),
        total_fee: wide("total_fee"),
        reward: wide("reward"),
        payload_length: small(fields, "payload_length"),
        payload_root: hash32(fields, "payload_root"),
        witness_root: hash32(fields, "witness_root"),
        economics_hash: hash32(fields, "economics_hash"),
        producer: hash32(fields, "producer"),
        max_height_previously_forged: small(fields, "mhpf"),
        max_height_prevoted: small(fields, "mhp"),
        validator_set_hash: set_hash_of(&fields["set_hash"]),
    }
}

/// The chain id and genesis hash a `header_encode` record's note names.
fn binding(note: &str) -> ChainIdentity {
    let mut chain_id = None;
    let mut genesis = None;
    for part in note.split_whitespace() {
        if let Some(value) = part.strip_prefix("chain_id=") {
            chain_id = value.parse::<u64>().ok();
        } else if let Some(value) = part.strip_prefix("genesis=") {
            genesis = hex::decode_array::<32>(value).ok();
        }
    }
    ChainIdentity {
        chain_id: chain_id.expect("the note names the chain id"),
        genesis_hash: genesis.expect("the note names the genesis hash"),
        hrp: Hrp::Tice,
    }
}

fn run_header_encode(record: &Value) {
    let input = &record["input"];
    let output = &record["output"];
    let header = header_of(&input["fields"]);
    let wire = encode_header(&header).expect("a header");
    assert_eq!(wire.len(), HEADER_V1_LEN);
    let expected = hex::decode(text(output, "bytes")).expect("hex");
    assert_eq!(
        usize::try_from(whole(output, "length")).ok(),
        Some(expected.len())
    );
    assert_eq!(
        header.finality_fields_are_zero(),
        flag(output, "fields_zero"),
        "the zero rule"
    );
    assert_eq!(
        header.max_height_previously_forged < header.height,
        flag(output, "rule1_mhpf_below_height")
    );
    let expected_id = hash32(output, "block_id");
    if flag(input, "set_hash_in_header") {
        assert_eq!(wire, expected, "the 249 bytes");
        let id = header_id(&header).expect("an id");
        assert_eq!(*id.as_bytes(), expected_id, "the block id");
        let message = SigningMessage::new(
            SigningTag::Block,
            &binding(text(record, "note")),
            SigningContext::Chain,
            id.as_bytes(),
        );
        assert_eq!(
            hex::encode(message.as_bytes()),
            text(output, "signing_message"),
            "the signing message"
        );
        // Lifted, the header reads back as it was written; not lifted, a header with a non-zero
        // finality value is refused at its decoding.
        assert_eq!(decode_header(&wire, |v, _| v == 1, true), Ok(header));
        let unlifted = decode_header(&wire, |v, _| v == 1, false);
        if header.finality_fields_are_zero() {
            assert_eq!(unlifted, Ok(header));
        } else {
            assert_eq!(unlifted, Err(BlockError::ReservedFieldNonzero));
        }
    } else {
        // The comparison form: the node's header with a zero set hash, cut at 217 bytes.
        assert_eq!(header.validator_set_hash, [0; 32]);
        assert_eq!(wire.get(..expected.len()), Some(expected.as_slice()));
        assert_eq!(
            *BlockId::of_header_bytes(&expected).as_bytes(),
            expected_id,
            "the reference's id of its 217 bytes"
        );
        assert_eq!(
            decode_header(&expected, |v, _| v == 1, true),
            Err(BlockError::Truncated),
            "the node has no 217-byte header"
        );
    }
}

fn run_header_decode(record: &Value) {
    let bytes = hex::decode(text(&record["input"], "bytes")).expect("hex");
    let verdict = match decode_header(&bytes, |v, _| v == 1, true) {
        Ok(_) => "ok",
        Err(_) => "refused",
    };
    assert_eq!(verdict, text(&record["output"], "result"), "{bytes:02x?}");
}

fn run_fields_zero(record: &Value) {
    let input = &record["input"];
    let header = BlockHeader {
        max_height_previously_forged: small(input, "mhpf"),
        max_height_prevoted: small(input, "mhp"),
        validator_set_hash: set_hash_of(&input["set_hash"]),
        ..BlockHeader::genesis([0; 32], &zero_body())
    };
    assert_eq!(
        header.finality_fields_are_zero(),
        flag(&record["output"], "fields_zero")
    );
}

/// The seats of a record: `[validator, consensus key id]` pairs in the record's order.
fn seats_of(value: &Value) -> Vec<Seat> {
    value
        .as_array()
        .expect("the seats")
        .iter()
        .map(|pair| {
            let pair = pair.as_array().expect("a seat");
            let half = |index: usize| {
                hex::decode_array::<32>(pair.get(index).and_then(Value::as_str).expect("hex"))
                    .expect("32 bytes")
            };
            (Address::from_bytes(half(0)), KeyId(half(1)))
        })
        .collect()
}

fn run_validator_set_hash(record: &Value) {
    let input = &record["input"];
    let hash = validator_set_hash(
        whole(input, "chain_id"),
        &hash32(input, "genesis_hash"),
        small(input, "sequence"),
        &seats_of(&input["seats"]),
    );
    assert_eq!(hex::encode(&hash), text(&record["output"], "hash"));
}

/// The sequence inside the hash is 0 until enforcement, whatever the count of gated changes is in
/// the period before it (`docs/finality.md` section 5). The node's code of this step has no
/// enforcement: the steps before it must carry sequence 0 here, and the steps from enforcement on
/// are replayed with the record's sequence (the count of gated changes is the set change's).
fn run_set_hash_trace(record: &Value) {
    let input = &record["input"];
    let output = &record["output"];
    let steps = input["steps"].as_array().expect("the steps");
    let sequences = output["sequences"].as_array().expect("the sequences");
    let hashes = output["hashes"].as_array().expect("the hashes");
    assert_eq!(steps.len(), sequences.len());
    assert_eq!(steps.len(), hashes.len());
    for ((step, sequence), hash) in steps.iter().zip(sequences).zip(hashes) {
        let sequence = u32::try_from(sequence.as_u64().expect("a sequence")).expect("a u32");
        match text(step, "phase") {
            "pre_lift" | "shadow" => assert_eq!(sequence, 0, "0 before enforcement"),
            "enforced" => assert_eq!(sequence, small(step, "gated_sequence")),
            other => panic!("{other}: a phase"),
        }
        let ours = validator_set_hash(
            whole(input, "chain_id"),
            &hash32(input, "genesis_hash"),
            sequence,
            &seats_of(&step["seats"]),
        );
        assert_eq!(Some(hex::encode(&ours).as_str()), hash.as_str());
    }
}

fn zero_body() -> heartwood_crypto::blocks::BodySummary {
    heartwood_crypto::blocks::BodySummary {
        count: 0,
        payload_length: 0,
        payload_root: [0; 32],
        witness_root: [0; 32],
    }
}

/// The refusal code of each rule of the reference's verdict that the node judges in this step
/// (rules 0, 1 and 4); rules 2 and 3 are the tally's.
fn code_of_rule(rule: u64) -> Option<&'static str> {
    match rule {
        0 => Some("reserved_field_nonzero"),
        1 => Some(PREVIOUS_FORGED_HEIGHT_NOT_BELOW_HEIGHT),
        4 => Some(SET_HASH_MISMATCH),
        _ => None,
    }
}

/// Rules 0, 1 and 4 of a validity record, on its plain values, through the processor's rule
/// function: the node's first refusal must be the reference's first refused rule among those
/// three, and no refusal when the reference refuses none of them. Before the lift (`pre_lift`) the
/// fields are not lifted; from it (`shadow`, and `enforced`, which adds rules 2 and 3 only) they
/// are. The records without a set hash in the header (`set_hash_kept: false`, the comparison
/// form) do not apply rule 4 in the reference; the node has no such header, so for them rule 4 is
/// given the header's own (zero) value and only rules 0 and 1 are compared.
fn run_header_validity(record: &Value) {
    let input = &record["input"];
    let lifted = match text(input, "phase") {
        "pre_lift" => false,
        "shadow" | "enforced" => true,
        other => panic!("{other}: a phase"),
    };
    let set_hash = set_hash_of(&input["set_hash"]);
    let kept = flag(input, "set_hash_kept");
    let expected = if kept {
        set_hash_of(&input["expected_set_hash"])
    } else {
        set_hash
    };
    let header = BlockHeader {
        height: small(input, "height"),
        max_height_previously_forged: small(input, "mhpf"),
        max_height_prevoted: small(input, "mhp"),
        validator_set_hash: set_hash,
        ..BlockHeader::genesis([0; 32], &zero_body())
    };
    let theirs = record["output"]["invalid"]
        .as_array()
        .expect("the refused rules")
        .iter()
        .filter_map(|rule| code_of_rule(rule.as_u64().expect("a rule")))
        .next();
    let ours = check_fields(lifted, &header, &expected).err();
    assert_eq!(ours, theirs, "{}", text(record, "note"));
}

#[test]
fn every_v_f2_record_is_replayed_through_the_nodes_code() {
    let records = records();
    let mut replayed: BTreeMap<String, usize> = BTreeMap::new();
    for record in &records {
        let op = text(record, "op");
        match op {
            "header_encode" => run_header_encode(record),
            "header_decode" => run_header_decode(record),
            "fields_zero" => run_fields_zero(record),
            "validator_set_hash" => run_validator_set_hash(record),
            "set_hash_trace" => run_set_hash_trace(record),
            "header_validity" => run_header_validity(record),
            other => panic!("{other}: an operation nobody replays"),
        }
        *replayed.entry(op.to_owned()).or_default() += 1;
    }
    let written: BTreeMap<String, usize> = REPLAYED
        .iter()
        .map(|(op, count)| ((*op).to_owned(), *count))
        .collect();
    assert_eq!(replayed, written, "the records replayed per operation");
    assert_eq!(replayed.values().sum::<usize>(), 327);
}
