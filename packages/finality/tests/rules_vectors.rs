//! The rules of enforced finality in the bytes of the consensus state against the finality
//! reference: the V-F3 records `rules_section` (the rules record, the payload of the finality-rules
//! section and its section hash; the worked examples A and B of `docs/spec/state.md` among them),
//! `rules_chain_part` (the rules part of the tip's chain record), `rules_undo` (the rules part of
//! every block's undo record, against the rules before each block and through reverts) and
//! `rules_undo_bound`.
//!
//! The vectors are written by `tools/finality-ref` (`vectors_rules.py`) and read here as data. The
//! rules states and the block effects are plain values: accounts, key ids and block ids are 32-byte
//! values written in hex, and no record holds a key, a signature or a block. The effects of a
//! block are applied here to a plain rules record by the rules of state.md, to know the rules
//! before every block; the codecs under test are the crate's.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use heartwood_finality::Params;
use heartwood_finality::penalty::{PenaltyRecord, penalty};
use heartwood_finality::rules_record::{
    IdHistory, RulesRecord, RulesUndoPart, SetChangePart, decode_chain_part, encode_chain_part,
    undo_part_bound,
};
use heartwood_finality::set_change::Pending;
use heartwood_finality::stall::LastAdvance;
use heartwood_primitives::domain::{DomainTag, tagged_hash};
use heartwood_primitives::{Address, KeyId};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn records(op: &str) -> Vec<Value> {
    let dir: PathBuf =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/finality-ref/vectors");
    let manifest: Value =
        serde_json::from_slice(&fs::read(dir.join("manifest.json")).expect("the manifest"))
            .expect("the manifest is JSON");
    let bytes = fs::read(dir.join("vf3.jsonl")).expect("the vector file");
    let sum: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        manifest["files"]["vf3.jsonl"]["sha256"].as_str(),
        Some(sum.as_str()),
        "vf3: SHA-256"
    );
    String::from_utf8(bytes)
        .expect("UTF-8")
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("a JSON record"))
        .filter(|r| r["op"] == op)
        .collect()
}

fn u32_of(v: &Value) -> u32 {
    u32::try_from(v.as_u64().expect("an unsigned integer")).expect("a u32")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn bytes_of(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("a hex string");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn b32(v: &Value) -> [u8; 32] {
    bytes_of(v).try_into().expect("32 bytes")
}

fn account(v: &Value) -> Address {
    Address::from_bytes(b32(v))
}

fn params_of(p: &Value) -> Params {
    Params {
        election_check_rounds: u32_of(&p["election_check_rounds"]),
        jail_election_checks: u32_of(&p["jail_election_checks"]),
        withheld_rounds: u32_of(&p["withheld_rounds"]),
        ..Params::iceroot()
    }
}

fn pending_of(v: &Value) -> Option<Pending> {
    (!v.is_null()).then(|| Pending {
        election_height: u32_of(&v[0]),
        leaving: account(&v[1]),
        entering: account(&v[2]),
    })
}

/// A rules state of the vectors' JSON form.
fn state_of(v: &Value) -> RulesRecord {
    let list = |key: &str| v[key].as_array().expect("a list").clone();
    RulesRecord {
        set_change: SetChangePart {
            sequence: u32_of(&v["sequence"]),
            pending: pending_of(&v["pending"]),
        },
        stall: LastAdvance {
            round: u32_of(&v["stall"][0]),
            height: u32_of(&v["stall"][1]),
        },
        penalties: (list("penalties").iter())
            .map(|p| {
                let r = PenaltyRecord {
                    jail_end: u32_of(&p[1]),
                    withheld_until: u32_of(&p[2]),
                    evidence_height: u32_of(&p[3]),
                    last_round: u32_of(&p[4]),
                };
                (account(&p[0]), r)
            })
            .collect(),
        pairs: (list("pairs").iter())
            .map(|p| (account(&p[0]), b32(&p[1]), b32(&p[2])))
            .collect(),
        history: (list("history").iter())
            .map(|h| {
                let entries = (h[2].as_array().expect("entries").iter())
                    .map(|e| (KeyId(b32(&e[0])), u32_of(&e[1]), u32_of(&e[2])))
                    .collect();
                let since_round = u32_of(&h[1]);
                (
                    account(&h[0]),
                    IdHistory {
                        since_round,
                        entries,
                    },
                )
            })
            .collect(),
    }
}

fn section_hash(payload: &[u8; 32]) -> [u8; 32] {
    let name = b"finality-rules";
    let length = [u8::try_from(name.len()).expect("a short name")];
    tagged_hash(DomainTag::StateDigestSection, &[&length, name, payload])
}

#[test]
fn the_rules_record_and_the_finality_rules_section() {
    let all = records("rules_section");
    assert_eq!(all.len(), 27);
    for (index, rec) in all.iter().enumerate() {
        let params = params_of(&rec["input"]["params"]);
        let state = state_of(&rec["input"]["state"]);
        let out = &rec["output"];
        let bytes = state.encode();
        assert_eq!(
            hex(&bytes),
            out["record"].as_str().unwrap(),
            "record {index}"
        );
        assert_eq!(Some(bytes.len() as u64), out["length"].as_u64());
        let payload = state.payload();
        assert_eq!(hex(&payload), out["payload"].as_str().unwrap());
        assert_eq!(
            hex(&section_hash(&payload)),
            out["section_hash"].as_str().unwrap()
        );
        assert_eq!(
            RulesRecord::decode(&bytes, &params),
            Ok(state),
            "record {index}"
        );
    }
}

/// The worked examples of state.md ("Example: the rules record at the lift" and "Example: a rules
/// record with a set change, a penalty and a key history").
#[test]
fn the_worked_examples_of_the_specification() {
    let all = records("rules_section");
    for (rec, payload, section) in [
        (
            &all[0],
            "8e018a8738e42b83ba2e26a75837d33219adbcffc1915e2d8e244099e11ef4cb",
            "70496235b8b33ec483af472312650eaa4b51a444ddb8832f8585a9e2cb4ac983",
        ),
        (
            &all[1],
            "bbb97689390527e56c017ad93ccd222e3032ffdcdadc782a19b22714a1a42752",
            "a68904b352a0bc4b33bca40bbcd366cf4b3a65b2d921bee82aa95c1cabd4b80f",
        ),
    ] {
        let state = state_of(&rec["input"]["state"]);
        assert_eq!(hex(&state.payload()), payload);
        assert_eq!(hex(&section_hash(&state.payload())), section);
    }
    let a = state_of(&all[0]["input"]["state"]);
    assert_eq!(
        hex(&encode_chain_part(&a.set_change, a.stall)),
        "0100000000000100000001000000"
    );
    let b = state_of(&all[1]["input"]["state"]);
    assert_eq!(encode_chain_part(&b.set_change, b.stall).len(), 82);
}

#[test]
fn the_rules_part_of_the_chain_record() {
    let all = records("rules_chain_part");
    assert_eq!(all.len(), 15);
    for (index, rec) in all.iter().enumerate() {
        let state = state_of(&rec["input"]["state"]);
        let tip = u32_of(&rec["input"]["tip"]);
        let part = encode_chain_part(&state.set_change, state.stall);
        assert_eq!(
            hex(&part),
            rec["output"]["part"].as_str().unwrap(),
            "record {index}"
        );
        assert_eq!(Some(part.len() as u64), rec["output"]["length"].as_u64());
        assert_eq!(
            decode_chain_part(&part, tip),
            Ok((state.set_change, state.stall)),
            "record {index}"
        );
    }
}

#[test]
fn the_bound_of_the_rules_part() {
    let all = records("rules_undo_bound");
    assert_eq!(all.len(), 5);
    for rec in all {
        let i = &rec["input"];
        let bound = undo_part_bound(
            u32_of(&i["records"]),
            u32_of(&i["pairs"]),
            u32_of(&i["histories"]),
        );
        assert_eq!(Some(bound), rec["output"]["bound"].as_u64());
    }
}

/// One block's effect of the vectors: its round, whether it opened one, the set change after its
/// round start, whether it advanced the finalized height, the pairs it recorded, the accounts it
/// registered and the keys its round start replaced.
struct Effect {
    round: u32,
    opens: bool,
    set_change: Option<SetChangePart>,
    advance: bool,
    evidence: Vec<(Address, [u8; 32], [u8; 32])>,
    registered: Vec<Address>,
    enacted: Vec<(Address, KeyId)>,
}

fn effect_of(v: &Value) -> Effect {
    let sc = &v["set_change"];
    Effect {
        round: u32_of(&v["round"]),
        opens: v["opens"].as_bool().expect("a flag"),
        set_change: (!sc.is_null()).then(|| SetChangePart {
            sequence: u32_of(&sc["sequence"]),
            pending: pending_of(&sc["pending"]),
        }),
        advance: v["advance"].as_bool().expect("a flag"),
        evidence: (v["evidence"].as_array().expect("evidence").iter())
            .map(|e| (account(&e[0]), b32(&e[1]), b32(&e[2])))
            .collect(),
        registered: (v["registered"].as_array().expect("registered").iter())
            .map(account)
            .collect(),
        enacted: (v["enacted"].as_array().expect("enacted").iter())
            .map(|e| (account(&e[0]), KeyId(b32(&e[1]))))
            .collect(),
    }
}

/// The rules record after the block at `height` with the effect `e`, by the rules of state.md, and
/// the before-images the block's part must hold: (set change, stall, records, histories).
type Before = (
    Option<SetChangePart>,
    Option<LastAdvance>,
    Vec<(Address, Option<PenaltyRecord>)>,
    Vec<(Address, Option<(u32, u32)>)>,
);

fn apply(s: &mut RulesRecord, e: &Effect, height: u32, params: &Params) -> Before {
    let mut before: Before = Default::default();
    assert!(e.opens || (e.set_change.is_none() && e.enacted.is_empty()));
    if let Some(next) = e.set_change
        && next != s.set_change
    {
        before.0 = Some(std::mem::replace(&mut s.set_change, next));
    }
    let mut histories = BTreeMap::new();
    for (a, kid) in &e.enacted {
        let h = s.history.get_mut(a).expect("an enacted key's validator");
        histories.insert(*a, Some((h.since_round, h.entries.len() as u32)));
        h.entries.push((*kid, h.since_round, e.round - 1));
        h.since_round = e.round;
    }
    for a in &e.registered {
        histories.insert(*a, None);
        let history = IdHistory {
            since_round: e.round,
            entries: Vec::new(),
        };
        assert!(s.history.insert(*a, history).is_none());
    }
    before.3 = histories.into_iter().collect();
    let mut records = BTreeMap::new();
    for (accused, a, b) in &e.evidence {
        records.insert(*accused, s.penalties.get(accused).copied());
        let record = penalty(e.round, height, params).expect("a penalty in range");
        s.penalties.insert(*accused, record);
        s.pairs.insert((*accused, *a, *b));
    }
    before.2 = records.into_iter().collect();
    let advanced = LastAdvance {
        round: e.round,
        height,
    };
    if e.advance && s.stall != advanced {
        before.1 = Some(std::mem::replace(&mut s.stall, advanced));
    }
    before
}

fn records_of(part: &RulesUndoPart) -> Vec<(Address, Option<PenaltyRecord>)> {
    part.penalties.records().map(|(a, r)| (*a, *r)).collect()
}

fn histories_of(part: &RulesUndoPart) -> Vec<(Address, Option<(u32, u32)>)> {
    part.penalties.histories().map(|(a, h)| (*a, *h)).collect()
}

/// Take the block back from a plain record through its decoded part, in the order of state.md.
fn revert(s: &mut RulesRecord, part: &RulesUndoPart) {
    for (a, before) in histories_of(part) {
        match before {
            None => {
                s.history.remove(&a);
            }
            Some((since, n)) => {
                let h = s.history.get_mut(&a).expect("a listed history");
                h.since_round = since;
                h.entries.truncate(n as usize);
            }
        }
    }
    for pair in part.penalties.pairs() {
        assert!(s.pairs.remove(pair));
    }
    for (a, before) in records_of(part) {
        match before {
            None => s.penalties.remove(&a),
            Some(r) => s.penalties.insert(a, r),
        };
    }
    if let Some(stall) = part.stall {
        s.stall = stall;
    }
    if let Some(set_change) = part.set_change {
        s.set_change = set_change;
    }
}

#[test]
fn the_rules_part_of_every_block_and_reverts_through_the_decoded_parts() {
    let all = records("rules_undo");
    assert_eq!(all.len(), 15);
    for (index, rec) in all.iter().enumerate() {
        let input = &rec["input"];
        let output = &rec["output"];
        let params = params_of(&input["params"]);
        let effects: Vec<Effect> = (input["blocks"].as_array().expect("blocks").iter())
            .map(effect_of)
            .collect();
        let mut s = RulesRecord {
            set_change: SetChangePart::default(),
            stall: LastAdvance::at_anchor(1, 1),
            penalties: BTreeMap::new(),
            pairs: Default::default(),
            history: (input["validators"].as_array().expect("validators").iter())
                .map(|v| {
                    (
                        account(v),
                        IdHistory {
                            since_round: 1,
                            entries: Vec::new(),
                        },
                    )
                })
                .collect(),
        };
        let payloads = output["payloads"].as_array().expect("payloads");
        let parts = output["parts"].as_array().expect("parts");
        assert_eq!(hex(&s.payload()[..8]), payloads[0].as_str().unwrap());
        let mut states = vec![s.clone()];
        for (j, e) in effects.iter().enumerate() {
            let height = 2 + j as u32;
            let before = apply(&mut s, e, height, &params);
            states.push(s.clone());
            assert_eq!(hex(&s.payload()[..8]), payloads[j + 1].as_str().unwrap());
            let bytes = bytes_of(&parts[j]);
            let part = RulesUndoPart::decode(&bytes, height, &params)
                .unwrap_or_else(|e| panic!("record {index}, block {j}: {e}"));
            let mut again = Vec::new();
            part.encode(&mut again);
            assert_eq!(
                again, bytes,
                "record {index}: block {j} reads back to its bytes"
            );
            assert_eq!(
                (part.set_change, part.stall),
                (before.0, before.1),
                "record {index}: block {j}"
            );
            assert_eq!(records_of(&part), before.2, "record {index}: block {j}");
            assert_eq!(histories_of(&part), before.3, "record {index}: block {j}");
            let pairs: Vec<_> = e
                .evidence
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            assert_eq!(
                part.penalties.pairs(),
                pairs.as_slice(),
                "record {index}: block {j}"
            );
            let (r, q, g) = (
                before.2.len() as u32,
                e.evidence.len() as u32,
                before.3.len() as u32,
            );
            assert!(bytes.len() as u64 <= undo_part_bound(r, q, g));
            assert_eq!(RulesRecord::decode(&s.encode(), &params), Ok(s.clone()));
        }
        let plans = input["reverts"].as_array().expect("reverts");
        let digests = output["revert_digests"].as_array().expect("revert digests");
        assert_eq!(digests.len(), plans.len());
        for plan in plans {
            let (at, k) = (u32_of(&plan[0]) as usize, u32_of(&plan[1]) as usize);
            let row = (digests.iter())
                .find(|d| u32_of(&d[0]) as usize == at && u32_of(&d[1]) as usize == k)
                .expect("the plan's row");
            let mut t = states[at + 1].clone();
            for j in (at + 1 - k..=at).rev() {
                let part = RulesUndoPart::decode(&bytes_of(&parts[j]), 2 + j as u32, &params)
                    .expect("a part");
                revert(&mut t, &part);
                assert_eq!(t, states[j], "record {index}: revert of block {j}");
            }
            assert_eq!(hex(&t.payload()[..8]), row[2].as_str().unwrap());
        }
    }
}
