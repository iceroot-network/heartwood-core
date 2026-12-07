//! The tally in the bytes of the consensus state against the finality reference: the V-F3 state
//! records `tally_section` (the tally record, the finality section's payload and its section hash
//! after the blocks of a chain), `tally_undo` (the tally part of every block's undo record, its
//! length, the bound, and reverts through the decoded parts), `tally_undo_bound` and
//! `tally_undo_recovery` (the tally part of form 2 of a block that applied a recovery record), and
//! the worked example of `docs/spec/state.md` ("a tally of four seats").
//!
//! The vectors are written by `tools/finality-ref` (`vectors_state.py`); they are read here as data
//! and never rewritten. A validator in the vectors is a small integer; here it is the address whose
//! last four bytes hold the integer big-endian and whose other bytes are zero. A chain is anchored on
//! the genesis block (height 1) and every block applies first the seat changes of its round start
//! (`seat_change(leaving, entering, height)`), then its header. The records hold no signature.

use std::fs;
use std::path::{Path, PathBuf};

use heartwood_crypto::blocks::BlockId;
use heartwood_finality::block_undo::size_bound;
use heartwood_finality::record::chain_record_bound;
use heartwood_finality::{Applied, BlockTallyUndo, HeaderVotes, Params, Tally, threshold};
use heartwood_primitives::Address;
use heartwood_primitives::domain::{DomainTag, tagged_hash};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/finality-ref/vectors")
}

/// The records of V-F3 of operation `op`, after checking the file against the manifest.
fn records(op: &str) -> Vec<Value> {
    let dir = vectors_dir();
    let manifest: Value =
        serde_json::from_slice(&fs::read(dir.join("manifest.json")).expect("the manifest"))
            .expect("the manifest is JSON");
    let bytes = fs::read(dir.join("vf3.jsonl")).expect("the vector file");
    let entry = &manifest["files"]["vf3.jsonl"];
    let sum: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(entry["sha256"].as_str(), Some(sum.as_str()), "vf3: SHA-256");
    String::from_utf8(bytes)
        .expect("UTF-8")
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("a JSON record"))
        .filter(|r| r["op"] == op)
        .collect()
}

fn account(id: u32) -> Address {
    let mut bytes = [0u8; 32];
    bytes[28..].copy_from_slice(&id.to_be_bytes());
    Address::from_bytes(bytes)
}

fn u32_of(v: &Value) -> u32 {
    u32::try_from(v.as_u64().expect("an unsigned integer")).expect("a u32")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn params_of(p: &Value) -> Params {
    let seats = u8::try_from(u32_of(&p["seats"])).expect("seats fit a u8");
    let params = Params {
        seats,
        threshold: threshold(seats),
        reach: u32_of(&p["reach"]),
        round_slots: u32::from(seats),
        ..Params::iceroot()
    };
    assert_eq!(u32::from(params.threshold), u32_of(&p["threshold"]));
    params
}

/// A block of a chain: its seat changes (leaving, entering), then its header (producer, MHPF).
struct Block {
    seat: Vec<(u32, u32)>,
    header: (u32, u32),
}

fn blocks_of(v: &Value) -> Vec<Block> {
    v.as_array()
        .expect("blocks")
        .iter()
        .map(|b| Block {
            seat: b["seat"]
                .as_array()
                .expect("seat changes")
                .iter()
                .map(|p| (u32_of(&p[0]), u32_of(&p[1])))
                .collect(),
            header: (u32_of(&b["header"][0]), u32_of(&b["header"][1])),
        })
        .collect()
}

fn header(t: &Tally, producer: u32, mhpf: u32) -> HeaderVotes {
    HeaderVotes {
        height: t.tip() + 1,
        producer: account(producer),
        max_height_previously_forged: mhpf,
        max_height_prevoted: 0,
        block_id: BlockId::from_bytes([0; 32]),
    }
}

/// Apply one block; its undo records, in the order of its operations.
fn apply(t: &mut Tally, b: &Block) -> Vec<Applied> {
    let h = t.tip() + 1;
    let mut ops: Vec<Applied> = (b.seat.iter())
        .map(|(x, y)| {
            t.seat_change(account(*x), account(*y), h)
                .expect("a seat change")
        })
        .collect();
    ops.push(
        t.apply(&header(t, b.header.0, b.header.1))
            .expect("a header"),
    );
    ops
}

/// The tally after every block (the anchor first) and the bytes of each block's tally part.
fn run(params: &Params, members: &[Address], blocks: &[Block]) -> (Vec<Tally>, Vec<Vec<u8>>) {
    let mut t = Tally::anchored(params, 1, members).expect("an anchored tally");
    let mut states = vec![t.clone()];
    let mut parts = Vec::new();
    for b in blocks {
        let part = BlockTallyUndo::from_ops(&apply(&mut t, b)).expect("a block's part");
        let mut bytes = Vec::new();
        part.encode(&mut bytes);
        assert_eq!(part.encoded_len(), bytes.len(), "the part's length");
        parts.push(bytes);
        states.push(t.clone());
    }
    (states, parts)
}

fn section_hash(payload: &[u8; 32]) -> [u8; 32] {
    tagged_hash(
        DomainTag::StateDigestSection,
        &[&[8u8], b"finality", payload],
    )
}

fn members_of(input: &Value) -> Vec<Address> {
    (input["members"].as_array().expect("members").iter())
        .map(|m| account(u32_of(m)))
        .collect()
}

#[test]
fn the_tally_record_and_the_finality_section_after_every_block() {
    let all = records("tally_section");
    assert_eq!(all.len(), 19);
    for (index, rec) in all.iter().enumerate() {
        let input = &rec["input"];
        let params = params_of(&input["params"]);
        assert_eq!(u32_of(&input["anchor"]), 1);
        let blocks = blocks_of(&input["blocks"]);
        let (states, _) = run(&params, &members_of(input), &blocks);
        let steps = rec["output"]["steps"].as_object().expect("steps");
        for (at, step) in steps {
            let i: i64 = at.parse().expect("a block index");
            let t = &states[usize::try_from(i + 1).expect("an index")];
            let record = t.record();
            assert_eq!(hex(&record), step["record"], "record {index}: block {at}");
            assert_eq!(
                hex(&t.section_payload()),
                step["payload"],
                "record {index}: block {at}"
            );
            assert_eq!(
                hex(&section_hash(&t.section_payload())),
                step["section_hash"],
                "record {index}: block {at}"
            );
        }
        let payloads: Vec<String> = (states[1..].iter())
            .map(|t| hex(&t.section_payload()[..8]))
            .collect();
        let want: Vec<String> = (rec["output"]["payloads"].as_array().expect("payloads"))
            .iter()
            .map(|p| p.as_str().expect("hex").to_owned())
            .collect();
        assert_eq!(
            payloads, want,
            "record {index}: the payload after every block"
        );
        // The chain record's tally part reads back to the same tally, after every block.
        for t in &states {
            let read = Tally::from_chain_part(&params, &t.chain_part(), t.tip())
                .expect("a chain part that reads back");
            assert_eq!(&read, t, "record {index}: the chain part at {}", t.tip());
            assert!(
                t.record().len() as u64 <= chain_record_bound(params.seats, params.reach),
                "record {index}: the record's bound"
            );
        }
    }
}

#[test]
fn the_tally_part_of_every_block_and_reverts_through_the_decoded_parts() {
    let all = records("tally_undo");
    assert_eq!(all.len(), 18);
    for (index, rec) in all.iter().enumerate() {
        let input = &rec["input"];
        let output = &rec["output"];
        let params = params_of(&input["params"]);
        let blocks = blocks_of(&input["blocks"]);
        let members = members_of(input);
        let (states, parts) = run(&params, &members, &blocks);
        for (at, want) in output["parts"].as_object().expect("parts") {
            let i: usize = at.parse().expect("a block index");
            assert_eq!(
                &hex(&parts[i]),
                want,
                "record {index}: the part of block {i}"
            );
        }
        let lengths: Vec<u64> = parts.iter().map(|p| p.len() as u64).collect();
        let want: Vec<u64> = (output["lengths"].as_array().expect("lengths"))
            .iter()
            .map(|l| l.as_u64().expect("a length"))
            .collect();
        assert_eq!(lengths, want, "record {index}: the lengths");
        let bound = size_bound(params.seats, params.reach);
        assert_eq!(Some(bound), output["bound"].as_u64(), "record {index}");
        for (i, part) in parts.iter().enumerate() {
            let height = 2 + i as u32;
            let read = BlockTallyUndo::decode(part, height, &params).expect("a part that reads");
            let mut again = Vec::new();
            read.encode(&mut again);
            assert_eq!(
                &again, part,
                "record {index}: block {i} reads back to its bytes"
            );
            assert!(
                part.len() as u64 <= bound,
                "record {index}: block {i} bound"
            );
        }
        // Each plan [at, k]: apply blocks 0..=at, take the last k back through their decoded
        // parts, then apply them again; the reverts are matched by their (at, k) pair.
        let plans: Vec<(usize, usize)> = (input["reverts"].as_array().expect("reverts"))
            .iter()
            .map(|p| (u32_of(&p[0]) as usize, u32_of(&p[1]) as usize))
            .collect();
        let digests = output["revert_digests"].as_array().expect("revert digests");
        assert_eq!(digests.len(), plans.len(), "record {index}");
        for (at, k) in plans {
            let row = (digests.iter())
                .find(|d| u32_of(&d[0]) as usize == at && u32_of(&d[1]) as usize == k)
                .expect("the plan's row");
            let mut t = states[at + 1].clone();
            for j in (at + 1 - k..=at).rev() {
                let height = 2 + j as u32;
                let part = BlockTallyUndo::decode(&parts[j], height, &params).expect("a part");
                part.revert(&mut t, height).expect("a revert");
                assert_eq!(t, states[j], "record {index}: revert of block {j}");
            }
            assert_eq!(hex(&t.section_payload()[..8]), row[2], "record {index}");
            for b in &blocks[at + 1 - k..=at] {
                apply(&mut t, b);
            }
            assert_eq!(t, states[at + 1], "record {index}: the reapply");
            assert_eq!(hex(&t.section_payload()[..8]), row[3], "record {index}");
        }
    }
}

fn unhex(v: &Value) -> Vec<u8> {
    let text = v.as_str().expect("hexadecimal text");
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("a hexadecimal byte"))
        .collect()
}

fn address_of(v: &Value) -> Address {
    Address::from_bytes(unhex(v).try_into().expect("32 bytes"))
}

/// The tally part of form 2 of a block whose round start applied a recovery record: the tally
/// before the block from its record, the re-anchors in order, then the header; the part's bytes,
/// the tally after the block, the finalized height before it, the tally the revert gives, and the
/// same bytes read by the reader in the three contexts of the record (a block that opened no
/// round, a chain that does not enforce finality, the next height).
#[test]
fn the_tally_part_of_form_2_of_every_block_that_applied_a_recovery_record() {
    let all = records("tally_undo_recovery");
    assert_eq!(all.len(), 37);
    for (index, rec) in all.iter().enumerate() {
        let (input, output) = (&rec["input"], &rec["output"]);
        let seats = u8::try_from(u32_of(&input["params"]["seats"])).expect("seats fit a u8");
        let params = Params {
            seats,
            threshold: threshold(seats),
            reach: u32_of(&input["params"]["reach"]),
            round_slots: u32_of(&input["params"]["round_slots"]),
            ..Params::iceroot()
        };
        let height = u32_of(&input["height"]);
        let before = unhex(&input["before"]);
        // The record is read as the chain record's tally part: the form byte 1, then the record.
        let chain_part = [&[1u8][..], &before].concat();
        let parent =
            Tally::from_chain_part(&params, &chain_part, height - 1).expect("the tally before");
        assert_eq!(parent.record(), before, "record {index}");
        let mut tally = parent.clone();
        for reanchor in input["reanchors"].as_array().expect("re-anchors") {
            let members: Vec<Address> = (reanchor[1].as_array().expect("members").iter())
                .map(address_of)
                .collect();
            tally = tally
                .reanchored(u32_of(&reanchor[0]), &members)
                .expect("a record that applies");
        }
        let head = tally
            .apply(&HeaderVotes {
                height,
                producer: address_of(&input["producer"]),
                max_height_previously_forged: u32_of(&input["mhpf"]),
                max_height_prevoted: 0,
                block_id: BlockId::from_bytes([0; 32]),
            })
            .expect("the header of the block");
        assert_eq!(hex(&tally.record()), output["after"], "record {index}");
        let part = BlockTallyUndo::from_ops(&[head])
            .expect("one header")
            .with_reanchor(parent.clone(), height)
            .expect("form 2");
        let mut bytes = Vec::new();
        part.encode(&mut bytes);
        assert_eq!(hex(&bytes), output["part"], "record {index}: the part");
        assert_eq!(
            Some(u64::from(part.finalized())),
            output["finalized_before"].as_u64(),
            "record {index}"
        );
        // The reader, told that the chain enforces finality and that the block opened a round.
        let (read, rest) = BlockTallyUndo::decode_prefix_in(&bytes, height, &params, true, true)
            .expect("a part that reads");
        assert!(rest.is_empty(), "record {index}");
        assert_eq!(read, part, "record {index}");
        let mut back = tally.clone();
        read.revert(&mut back, height).expect("a revert");
        assert_eq!(hex(&back.record()), output["reverted"], "record {index}");
        assert_eq!(back, parent, "record {index}");
        // The contexts in which the reader refuses the same bytes.
        let contexts = [
            ("no_round", height, true, false),
            ("no_rules", height, false, true),
            ("next_height", height + 1, true, true),
        ];
        assert_eq!(output["contexts"].as_object().map(|map| map.len()), Some(3));
        for (name, at, rules, opened) in contexts {
            let read = BlockTallyUndo::decode_prefix_in(&bytes, at, &params, rules, opened);
            let got = if read.is_ok() { "read" } else { "refused" };
            assert_eq!(output["contexts"][name], got, "record {index}: {name}");
        }
    }
}

#[test]
fn the_bound_of_the_tally_part() {
    let all = records("tally_undo_bound");
    assert_eq!(all.len(), 6);
    for rec in all {
        let seats = u8::try_from(u32_of(&rec["input"]["seats"])).expect("seats");
        let reach = u32_of(&rec["input"]["reach"]);
        let (n, w) = (u64::from(seats), u64::from(reach));
        assert_eq!(
            Some(size_bound(seats, reach)),
            rec["output"]["bound"].as_u64()
        );
        // With no seat change: 73 + 13 (W + 2) + 8 (W + 1) + 36 (N - 1).
        assert_eq!(
            Some(73 + 13 * (w + 2) + 8 * (w + 1) + 36 * (n - 1)),
            rec["output"]["no_seat_change"].as_u64()
        );
    }
}

/// state.md, "Example: a tally of four seats", and the bounds it names.
#[test]
fn the_worked_example_of_the_specification() {
    let params = Params::scaled(4);
    assert_eq!((params.reach, params.threshold), (11, 3));
    let members: Vec<Address> = (1..=4).map(account).collect();
    let blocks = [
        Block {
            seat: vec![],
            header: (1, 0),
        },
        Block {
            seat: vec![],
            header: (2, 0),
        },
        Block {
            seat: vec![],
            header: (3, 0),
        },
        Block {
            seat: vec![],
            header: (4, 0),
        },
        Block {
            seat: vec![(4, 5)],
            header: (5, 0),
        },
        Block {
            seat: vec![],
            header: (1, 2),
        },
    ];
    let (states, parts) = run(&params, &members, &blocks);
    let t = states.last().expect("the tally after height 7");
    assert_eq!(
        (t.finalized_height(), t.expected_max_height_prevoted()),
        (1, 4)
    );
    let record = t.record();
    assert_eq!(record.len(), 344);
    assert_eq!(
        hex(&record),
        "0100000001000000040000000700000006000000020000000400000002000000030000000400000001000000040000000300000000000000050000000200000000000000060000000200000000000000070000000100000000000000040000000000000000000000000000000000000000000000000000000000000000000001070000000300000002000000070000000200000002000000000000000700000002000000000000000000000000000000000000000000000000000000000000000000000203000000000000000200000003000000010000000300000000000000000000000000000000000000000000000000000000000000000000000000000304000000000000000200000004000000010000000400000000000000000000000000000000000000000000000000000000000000000000000000000506000000000000000600000006000000010000000600000000000000"
    );
    assert_eq!(
        hex(&t.section_payload()),
        "d7094d9b467b044360cabe3d5ae204adf38b354ab6b2760644c7295852606d16"
    );
    assert_eq!(
        hex(&section_hash(&t.section_payload())),
        "f3620d35afe2473ac571f77b4c3e687d5707d3ddff42b0a941f4e85f4e664461"
    );
    assert_eq!(parts[4].len(), 170);
    assert_eq!(
        hex(&parts[4]),
        "0101000000030000000100000000000000000000000000000000000000000000000000000000000000000000040500000002000000020000000500000001000000050000000000000000000000000000000000000000000000000000000000000000000000000000050100000006000000000000000000000000000000000000000000000000000000000000000000000005000000000000000006000000000000000000000000000000"
    );
    assert_eq!(parts[5].len(), 151);
    assert_eq!(
        hex(&parts[5]),
        "01010000000300000000000000060000000200000001040000000100000003000000010300000000000000040000000102000000000000000500000001010000000000000006000000010100000000000000070000000000000000000000000000000000000000000000000000000000000000000000010200000000000000020000000200000001000000020000000000000000000000"
    );
    assert_eq!(size_bound(4, 11), 674);
    assert_eq!(size_bound(53, 158), 7_877);
    assert_eq!(chain_record_bound(53, 158), 5_972);
}

/// On a chain that enforces finality the rules part follows the tally part: the prefix readers
/// read the tally part of every block and of every tip and answer the bytes after it, here the
/// rules parts of the lift (the chain record's of worked example A, and an undo part that changed
/// nothing).
#[test]
fn the_prefix_readers_answer_the_bytes_after_the_tally_part() {
    let chain_rules = [1u8, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0];
    let undo_rules = [1u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for rec in records("tally_undo") {
        let input = &rec["input"];
        let params = params_of(&input["params"]);
        let (states, parts) = run(&params, &members_of(input), &blocks_of(&input["blocks"]));
        for (i, part) in parts.iter().enumerate() {
            let height = 2 + i as u32;
            let joined = [part.as_slice(), &undo_rules].concat();
            let (read, rest) = BlockTallyUndo::decode_prefix(&joined, height, &params)
                .expect("a part followed by a rules part");
            assert_eq!(rest, undo_rules);
            assert_eq!(Ok(read), BlockTallyUndo::decode(part, height, &params));
        }
        for t in &states[1..] {
            let joined = [t.chain_part().as_slice(), &chain_rules].concat();
            let (read, rest) = Tally::from_chain_part_prefix(&params, &joined, t.tip())
                .expect("a tally part followed by a rules part");
            assert_eq!((&read, rest), (t, chain_rules.as_slice()));
        }
    }
}
