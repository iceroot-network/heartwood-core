//! The block codecs against the specification vectors `vectors/id` I04, I05, I06 and I10 and the
//! chains of the vector set: every positive record must equal the stored expected output.
//!
//! This stands in for the vector runner of the difftest tool until it returns; it reads only the
//! records that need no cut, patched or otherwise crafted bytes. The records that do (a header or
//! block cut short, with a byte after the end, or with its version byte changed) are not run here.
//! Transactions are bytes here: a small splitter in this file finds where
//! the witness of a stored (valid) transaction starts, because the transaction codecs are another
//! group's.

use heartwood_crypto::blocks::merkle::{self, ProofStep, Side};
use heartwood_crypto::blocks::{
    BLOCK_WITNESS_LEN, Block, BlockHeader, BlockId, BlockWitness, BodyEntry, EconomicResults,
    build_genesis_block, decode_block, decode_genesis_block, decode_header, economics_hash,
    encode_block, encode_block_witness, encode_header, summarise_body,
};
use heartwood_primitives::domain::{DomainTag, tagged_hash};
use serde_json::Value;
use std::collections::BTreeMap;

const IDS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/id");

fn records(class: &str) -> Vec<Value> {
    let path = format!("{IDS}/{class}.jsonl");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .filter(|record| record.get("meta").is_none())
        .collect()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("a hex string")).expect("hex")
}

fn array32(value: &Value) -> [u8; 32] {
    bytes(value).try_into().expect("32 bytes")
}

fn u128_of(value: &Value) -> u128 {
    value
        .as_str()
        .expect("a decimal string")
        .parse()
        .expect("u128")
}

fn num(value: &Value) -> u32 {
    u32::try_from(value.as_u64().expect("a number")).expect("u32")
}

fn header_from_fields(fields: &Value) -> BlockHeader {
    BlockHeader {
        version: u8::try_from(num(&fields["header_version"])).expect("u8"),
        timestamp: num(&fields["timestamp"]),
        height: num(&fields["height"]),
        previous_block: array32(&fields["previous_block"]),
        number_of_transactions: num(&fields["number_of_transactions"]),
        total_fee: u128_of(&fields["total_fee"]),
        reward: u128_of(&fields["reward"]),
        payload_length: num(&fields["payload_length"]),
        payload_root: array32(&fields["payload_root"]),
        witness_root: array32(&fields["witness_root"]),
        economics_hash: array32(&fields["economics_hash"]),
        producer: array32(&fields["producer"]),
        max_height_previously_forged: num(&fields["max_height_previously_forged"]),
        max_height_prevoted: num(&fields["max_height_prevoted"]),
        validator_set_hash: array32(&fields["validator_set_hash"]),
    }
}

fn listed(versions: &Value) -> Vec<u8> {
    versions
        .as_array()
        .expect("a list")
        .iter()
        .map(|v| u8::try_from(v.as_u64().expect("number")).expect("u8"))
        .collect()
}

/// Where the witness `W` of a stored transaction `T = U || W` starts. `W` is a count byte and then
/// `count` entries of scheme `02`, member, a key length of 0 or 1,952 with the key, the signature
/// length 3,309 and the signature; the first position from which the rest parses exactly is it.
fn witness_start(t: &[u8]) -> usize {
    fn parses(w: &[u8]) -> bool {
        let Some((&count, mut rest)) = w.split_first() else {
            return false;
        };
        if count > 5 {
            return false;
        }
        for _ in 0..count {
            let [scheme, _member, k0, k1, tail @ ..] = rest else {
                return false;
            };
            let key_len = usize::from(u16::from_le_bytes([*k0, *k1]));
            if *scheme != 2 || (key_len != 0 && key_len != 1952) || tail.len() < key_len + 2 {
                return false;
            }
            let after_key = &tail[key_len..];
            if u16::from_le_bytes([after_key[0], after_key[1]]) != 3309
                || after_key.len() < 2 + 3309
            {
                return false;
            }
            rest = &after_key[2 + 3309..];
        }
        rest.is_empty()
    }
    (0..t.len())
        .find(|&p| parses(&t[p..]))
        .expect("a stored transaction has a witness")
}

fn txid(t: &[u8]) -> [u8; 32] {
    tagged_hash(DomainTag::TxId, &[&t[..witness_start(t)]])
}

fn entries(ts: &[Vec<u8>]) -> Vec<BodyEntry<'_>> {
    ts.iter()
        .map(|t| BodyEntry {
            id: txid(t),
            transaction: t,
            witness: &t[witness_start(t)..],
        })
        .collect()
}

#[test]
fn i04_header_encode_and_decode_equal_the_reference() {
    let (mut encoded, mut decoded, mut refused) = (0, 0, 0);
    let mut not_run = 0;
    for record in records("I04") {
        let (input, output) = (&record["input"], &record["output"]);
        match record["op"].as_str().expect("op") {
            "header_encode" => {
                let header = header_from_fields(&input["fields"]);
                let wire = encode_header(&header).expect("version 1");
                assert_eq!(wire, bytes(&output["header"]), "{}", record["note"]);
                assert_eq!(wire.len(), usize::try_from(num(&output["length"])).unwrap());
                assert_eq!(
                    *BlockId::of_header_bytes(&wire).as_bytes(),
                    array32(&output["block_id"])
                );
                encoded += 1;
            }
            "header_decode" => {
                let wire = bytes(&input["header"]);
                let versions = listed(&input["listed_versions"]);
                let list = |v: u8, _h: u32| versions.contains(&v);
                match output.get("refusal").and_then(Value::as_str) {
                    None => {
                        let header = decode_header(&wire, list, false).expect("a stored header");
                        assert_eq!(header, header_from_fields(&output["fields"]));
                        assert_eq!(
                            *BlockId::of_header_bytes(&wire).as_bytes(),
                            array32(&output["block_id"])
                        );
                        decoded += 1;
                    }
                    // Only the refusals that need no cut, extended or patched bytes: a valid
                    // header whose version is not on the list, and the reserved fields.
                    Some(code @ ("header_version_unlisted" | "reserved_field_nonzero"))
                        if wire.len() == 249
                            && (code == "reserved_field_nonzero" || wire[0] == 1) =>
                    {
                        let error = decode_header(&wire, list, false).expect_err(code);
                        assert_eq!(error.code(), code, "{}", record["note"]);
                        refused += 1;
                    }
                    Some(_) => not_run += 1,
                }
            }
            _ => {}
        }
    }
    println!(
        "I04 header: {encoded} encoded, {decoded} decoded, {refused} refused, {not_run} not run"
    );
    assert_eq!((encoded, decoded, refused, not_run), (26, 25, 3, 13));
}

#[test]
fn i04_block_decode_and_roots_equal_the_reference() {
    let (mut blocks, mut roots, mut not_run) = (0, 0, 0);
    for record in records("I04") {
        let (input, output) = (&record["input"], &record["output"]);
        match record["op"].as_str().expect("op") {
            "block_decode" if output.get("refusal").is_none() => {
                let wire = bytes(&input["block"]);
                let block = decode_block(&wire, |v, _| v == 1, false).expect("a stored block");
                check_block(&block, output, &wire);
                blocks += 1;
            }
            "block_decode" => not_run += 1,
            "block_roots" => {
                let ts: Vec<Vec<u8>> = input["transactions"]
                    .as_array()
                    .expect("list")
                    .iter()
                    .map(bytes)
                    .collect();
                let summary = summarise_body(&entries(&ts)).expect("sizes");
                assert_eq!(summary.payload_length, num(&output["payload_length"]));
                assert_eq!(summary.payload_root, array32(&output["payload_root"]));
                assert_eq!(summary.witness_root, array32(&output["witness_root"]));
                assert_eq!(usize::try_from(summary.count).unwrap(), ts.len());
                roots += 1;
            }
            _ => {}
        }
    }
    println!("I04 block: {blocks} decoded, {roots} roots, {not_run} not run");
    assert_eq!((blocks, roots, not_run), (13, 14, 3));
}

fn check_block(block: &Block<'_>, output: &Value, wire: &[u8]) {
    assert_eq!(block.header, header_from_fields(&output["header"]));
    assert_eq!(*block.id.as_bytes(), array32(&output["block_id"]));
    let witness_length = match &block.witness {
        BlockWitness::Genesis => 3,
        BlockWitness::Signature(signature) => 3 + signature.as_bytes().len(),
    };
    assert_eq!(
        witness_length,
        usize::try_from(num(&output["witness_length"])).unwrap()
    );
    let ids: Vec<[u8; 32]> = output["transactions"]
        .as_array()
        .expect("list")
        .iter()
        .map(array32)
        .collect();
    let got: Vec<[u8; 32]> = block.transactions.iter().map(|t| txid(t)).collect();
    assert_eq!(got, ids);
    // The body, the roots and the bytes all agree with the header, and the block writes back to
    // the very bytes it was read from.
    let ts: Vec<Vec<u8>> = block.transactions.iter().map(|t| t.to_vec()).collect();
    let summary = summarise_body(&entries(&ts)).expect("sizes");
    assert_eq!(summary.count, block.header.number_of_transactions);
    assert_eq!(summary.payload_length, block.header.payload_length);
    assert_eq!(summary.payload_root, block.header.payload_root);
    assert_eq!(summary.witness_root, block.header.witness_root);
    assert_eq!(
        encode_block(&block.header, &block.witness, &block.transactions).expect("encodes"),
        wire
    );
}

#[test]
fn i05_economics_hash_equals_the_reference() {
    let mut n = 0;
    for record in records("I05") {
        if record["op"] != "economics_hash" {
            continue;
        }
        let input = &record["input"];
        let results = EconomicResults {
            burned_fees: u128_of(&input["burned_fees"]),
            donations: input["donations"]
                .as_array()
                .expect("list")
                .iter()
                .map(|d| (array32(&d["address"]), u128_of(&d["amount"])))
                .collect(),
            producer: array32(&input["producer"]),
            forger_payout: u128_of(&input["forger_payout"]),
        };
        assert_eq!(
            economics_hash(&results).expect("at most 255"),
            array32(&record["output"]["hash"]),
            "{}",
            record["note"]
        );
        n += 1;
    }
    println!("I05 economics_hash: {n}");
    assert_eq!(n, 23);
}

fn steps(value: &Value) -> Vec<ProofStep> {
    value
        .as_array()
        .expect("list")
        .iter()
        .map(|pair| ProofStep {
            side: match pair[0].as_str().expect("side") {
                "L" => Side::Left,
                "R" => Side::Right,
                other => panic!("side {other}"),
            },
            hash: array32(&pair[1]),
        })
        .collect()
}

#[test]
fn i06_merkle_roots_and_proofs_equal_the_reference() {
    let (mut roots, mut proofs, mut verifies) = (0, 0, 0);
    for record in records("I06") {
        let (input, output) = (&record["input"], &record["output"]);
        match record["op"].as_str().expect("op") {
            "merkle_root" => {
                let items: Vec<Vec<u8>> = input["items"]
                    .as_array()
                    .expect("l")
                    .iter()
                    .map(bytes)
                    .collect();
                assert_eq!(
                    merkle::root(&items),
                    array32(&output["root"]),
                    "{}",
                    record["note"]
                );
                roots += 1;
            }
            "merkle_proof" => {
                let items: Vec<Vec<u8>> = input["items"]
                    .as_array()
                    .expect("l")
                    .iter()
                    .map(bytes)
                    .collect();
                let index = usize::try_from(num(&input["index"])).unwrap();
                assert_eq!(merkle::root(&items), array32(&output["root"]));
                assert_eq!(
                    merkle::inclusion_proof(&items, index).expect("in range"),
                    steps(&output["proof"]),
                    "{}",
                    record["note"]
                );
                proofs += 1;
            }
            "merkle_verify" => {
                let valid = merkle::verify_inclusion(
                    &bytes(&input["item"]),
                    &steps(&input["proof"]),
                    &array32(&input["root"]),
                );
                assert_eq!(
                    valid,
                    output["valid"].as_bool().expect("bool"),
                    "{}",
                    record["note"]
                );
                verifies += 1;
            }
            _ => {}
        }
    }
    println!("I06: {roots} roots, {proofs} proofs, {verifies} verifications");
    assert_eq!((roots, proofs, verifies), (52, 13, 38));
}

#[test]
fn i10_genesis_headers_equal_the_reference() {
    let mut n = 0;
    for record in records("I10") {
        if record["op"] != "genesis_header" {
            continue;
        }
        // The record lists the whole block (the vectors say so in their README), so the count, the
        // payload length and the roots are built from the list and must equal the expected header's.
        let expected = bytes(&record["output"]["header"]);
        let theirs = decode_header(&expected, |v, _| v == 1, false).expect("a stored header");
        let ceremony = array32(&record["input"]["ceremony_id"]);
        let ts: Vec<Vec<u8>> = record["input"]["transactions"]
            .as_array()
            .expect("list")
            .iter()
            .map(bytes)
            .collect();
        let summary = summarise_body(&entries(&ts)).expect("sizes");
        assert_eq!(
            ts.len(),
            usize::try_from(theirs.number_of_transactions).unwrap(),
            "{}",
            record["note"]
        );
        assert_eq!(summary.count, theirs.number_of_transactions);
        assert_eq!(summary.payload_length, theirs.payload_length);
        assert_eq!(summary.payload_root, theirs.payload_root);
        assert_eq!(summary.witness_root, theirs.witness_root);
        let header = BlockHeader::genesis(ceremony, &summary);
        assert_eq!(
            encode_header(&header).expect("v1"),
            expected,
            "{}",
            record["note"]
        );
        assert_eq!(
            *BlockId::of_header_bytes(&expected).as_bytes(),
            array32(&record["output"]["block_id"])
        );
        assert_eq!(header.check_genesis(&ceremony), Ok(()));
        n += 1;
    }
    println!("I10 genesis_header: {n}");
    assert_eq!(n, 7);
}

#[test]
fn the_genesis_blocks_and_chains_of_the_vector_set_read_and_write_back() {
    let mut files: BTreeMap<String, Value> = BTreeMap::new();
    for name in ["tour", "donations", "gaps", "devnet-53"] {
        for dir in ["genesis", "chains"] {
            let path = format!("{IDS}/{dir}/{name}.json");
            let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
            files.insert(
                format!("{dir}/{name}"),
                serde_json::from_str(&text).expect("json"),
            );
        }
    }
    let mut total = 0;
    for name in ["tour", "donations", "gaps", "devnet-53"] {
        let genesis = &files[&format!("genesis/{name}")];
        let wire = bytes(&genesis["block"]);
        let ceremony = array32(&genesis["ceremony_id"]);
        let block = decode_block(&wire, |v, _| v == 1, false).expect("genesis block");
        assert_eq!(
            decode_genesis_block(&wire, |v, _| v == 1),
            Ok(block.clone())
        );
        assert_eq!(block.header.check_genesis(&ceremony), Ok(()));
        assert_eq!(block.witness, BlockWitness::Genesis);
        // Built again from its transactions, the genesis block is the same bytes and id.
        let ts: Vec<Vec<u8>> = block.transactions.iter().map(|t| t.to_vec()).collect();
        let rebuilt = build_genesis_block(ceremony, &entries(&ts)).expect("builds");
        assert_eq!(rebuilt.bytes, wire, "{name}");
        assert_eq!(rebuilt.id, block.id);
        total += 1;

        let mut parent = block.id;
        for (i, hex_block) in files[&format!("chains/{name}")]["blocks"]
            .as_array()
            .expect("blocks")
            .iter()
            .enumerate()
        {
            let wire = bytes(hex_block);
            let block = decode_block(&wire, |v, _| v == 1, false).expect("a chain block");
            assert_eq!(block.header.height, u32::try_from(i + 2).unwrap(), "{name}");
            assert_eq!(
                block.header.previous_block,
                *parent.as_bytes(),
                "{name} {}",
                i + 2
            );
            assert!(matches!(block.witness, BlockWitness::Signature(_)));
            assert_eq!(
                encode_block_witness(&block.witness).len(),
                BLOCK_WITNESS_LEN
            );
            let ts: Vec<Vec<u8>> = block.transactions.iter().map(|t| t.to_vec()).collect();
            let summary = summarise_body(&entries(&ts)).expect("sizes");
            assert_eq!(
                summary.payload_root,
                block.header.payload_root,
                "{name} {}",
                i + 2
            );
            assert_eq!(
                summary.witness_root,
                block.header.witness_root,
                "{name} {}",
                i + 2
            );
            assert_eq!(summary.payload_length, block.header.payload_length);
            assert_eq!(
                encode_block(&block.header, &block.witness, &block.transactions).expect("encodes"),
                wire
            );
            parent = block.id;
            total += 1;
        }
    }
    println!("chain blocks read and written back: {total}");
}
