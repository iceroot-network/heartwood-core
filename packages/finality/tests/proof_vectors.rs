//! The `verify_proof` records of V-F6 (`vf6.jsonl`) replayed through the proof rules on plain values
//! (`heartwood_finality::proof::rules`): for each record the verdict, the reason, the cause of an
//! unauthorized event, the finalizing height and, where the record asks for one, the successor point
//! are the reference's.
//!
//! The records are abstract (docs/finality.md section 15, `finality_ref.proofchain`): a validator is a
//! small integer, standing here for the account whose last four bytes hold it big-endian; a key is a
//! name, standing for the key id that is the SHA-256 of the name; a header's identifier is the hash of
//! its fields. The two oracles of the rules are answered from the record: a header is signed by the
//! table's key when the key it names is that key; an event is authorized by its flags, and under a
//! record by the keys it names as its signers (`judge` of the reference). The rules themselves are the
//! crate's: the same code judges the bytes of a real proof.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use heartwood_crypto::blocks::BlockId;
use heartwood_finality::proof::rules::{
    Chain, Election, Oracles, PlainEvent, PlainHeader, Replayed, State, Unavailable, replay,
};
use heartwood_finality::proof::{Cause, PendingKey, Record, Refusal, RefusalCode};
use heartwood_finality::{Params, threshold};
use heartwood_primitives::{Address, KeyId};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The records of V-F6 by operation.
const VF6_VERIFY: usize = 574;
const VF6_SIZE: usize = 3;

fn records() -> Vec<Value> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/finality-ref/vectors");
    let manifest: Value =
        serde_json::from_slice(&fs::read(dir.join("manifest.json")).expect("the manifest"))
            .expect("JSON");
    let bytes = fs::read(dir.join("vf6.jsonl")).expect("vf6.jsonl");
    let entry = &manifest["files"]["vf6.jsonl"];
    assert_eq!(entry["bytes"].as_u64(), Some(bytes.len() as u64));
    let sum: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(entry["sha256"].as_str(), Some(sum.as_str()));
    String::from_utf8(bytes)
        .expect("UTF-8")
        .lines()
        .map(|l| serde_json::from_str(l).expect("a JSON record"))
        .collect()
}

fn account(id: u64) -> Address {
    let mut bytes = [0u8; 32];
    bytes[24..].copy_from_slice(&id.to_be_bytes());
    Address::from_bytes(bytes)
}

fn key(name: &str) -> KeyId {
    KeyId(Sha256::digest(name.as_bytes()).into())
}

fn id32(v: &Value) -> BlockId {
    let s = v.as_str().expect("a hex string");
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex");
    }
    BlockId::from_bytes(out)
}

fn u32_of(v: &Value) -> u32 {
    u32::try_from(v.as_u64().expect("an unsigned integer")).expect("a u32")
}

fn params_of(p: &Value) -> Params {
    let seats = u8::try_from(p["seats"].as_u64().expect("seats")).expect("a u8");
    Params {
        seats,
        threshold: threshold(seats),
        reach: u32_of(&p["reach"]),
        round_slots: u32_of(&p["round_slots"]),
        election_check_rounds: u32_of(&p["election_check_rounds"]),
        ..Params::iceroot()
    }
}

/// The reference's record shape: `None` (not recorded), `"unbound"`, or one of three forms.
fn record_of(v: &Value) -> Option<Record> {
    if v.is_null() {
        return Some(Record::Unrecorded);
    }
    if v.as_str() == Some("unbound") {
        return Some(Record::Unbound);
    }
    let keys: Vec<&str> = v["keys"]
        .as_array()?
        .iter()
        .map(Value::as_str)
        .collect::<Option<_>>()?;
    let fields = v.as_object()?.len();
    match (v["form"].as_u64()?, keys.as_slice()) {
        (1, [k]) if fields == 2 => Some(Record::Key(key(k))),
        (2, [k, s]) if fields == 2 => Some(Record::KeyAndSecond(key(k), key(s))),
        (3, members) if fields == 3 => {
            let t = u8::try_from(v["threshold"].as_u64()?).ok()?;
            let distinct = members
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len();
            (t >= 1 && usize::from(t) <= members.len() && distinct == members.len()).then(|| {
                Record::Multisig {
                    threshold: t,
                    members: members.iter().map(|m| key(m)).collect(),
                }
            })
        }
        _ => None,
    }
}

fn election_of(e: &Value) -> Option<Election> {
    if e.is_null() {
        return None;
    }
    Some(Election {
        height: u32_of(&e["height"]),
        leaving: account(e["leaving"].as_u64().expect("leaving")),
        entering: account(e["entering"].as_u64().expect("entering")),
        key: key(e["key"].as_str().expect("key")),
        fin: Some((u32_of(&e["fin_height"]), u32_of(&e["fin_round"]))),
    })
}

/// A trust or a successor of the reference as the rules' state; `id` is the block's.
fn state_of(t: &Value) -> State {
    let table: BTreeMap<Address, KeyId> = t["table"]
        .as_array()
        .expect("table")
        .iter()
        .map(|p| {
            (
                account(p[0].as_u64().expect("a")),
                key(p[1].as_str().expect("k")),
            )
        })
        .collect();
    let records = t.get("records").map(|rs| {
        rs.as_array()
            .expect("records")
            .iter()
            .map(|p| {
                (
                    account(p[0].as_u64().expect("a")),
                    record_of(&p[1]).expect("a record"),
                )
            })
            .collect()
    });
    State {
        table,
        sequence: u32_of(&t["seq"]),
        height: u32_of(&t["height"]),
        round: u32_of(&t["round"]),
        id: id32(&t["id"]),
        pending: t["pending_keys"]
            .as_array()
            .expect("pending")
            .iter()
            .map(|x| PendingKey {
                effect_round: u32_of(&x[0]),
                account: account(x[1].as_u64().expect("a")),
                key: key(x[2].as_str().expect("k")),
            })
            .collect(),
        election: election_of(&t["election"]),
        records,
        records_from: t.get("records_from").map_or(0, u32_of),
    }
}

/// The identifier of an abstract header: the SHA-256 of its fields as compact JSON with sorted keys.
fn header_id(h: &Value) -> String {
    let fields = [
        "height", "round", "producer", "key", "mhpf", "set_hash", "prev", "salt",
    ];
    let body: BTreeMap<&str, &Value> = fields.iter().map(|f| (*f, &h[*f])).collect();
    let text = serde_json::to_string(&body).expect("JSON");
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn event_of(ev: &Value) -> PlainEvent {
    let acct = ev["account"].as_u64().map(account);
    match (ev["t"].as_str(), acct) {
        (Some("rotate"), Some(a)) => PlainEvent::Rotation {
            account: a,
            key: ev["key"].as_str().map(key),
        },
        (Some("record"), Some(a)) => PlainEvent::Record {
            account: a,
            record: if ev["record"].is_null() {
                None
            } else {
                record_of(&ev["record"])
            },
        },
        (Some("elect"), _) => match (
            ev["leaving"].as_u64(),
            ev["entering"].as_u64(),
            ev["key"].as_str(),
        ) {
            (Some(l), Some(e), Some(k)) => PlainEvent::Election {
                leaving: account(l),
                entering: account(e),
                key: key(k),
            },
            _ => PlainEvent::Malformed,
        },
        _ => PlainEvent::Malformed,
    }
}

/// The two oracles, answered from the record.
struct FromRecord<'a> {
    segments: &'a [Value],
    records_mode: bool,
}

impl FromRecord<'_> {
    fn header(&self, s: usize, h: usize) -> &Value {
        &self.segments[s][h]
    }
}

/// The address key of the reference's account `a`.
fn addr_key(a: &Address) -> String {
    let b = a.as_bytes();
    format!(
        "acct{}",
        u64::from_be_bytes(b[24..].try_into().expect("8 bytes"))
    )
}

impl Oracles for FromRecord<'_> {
    fn signed_by(&mut self, s: usize, h: usize, table_key: &KeyId) -> Result<bool, Unavailable> {
        Ok(self.header(s, h)["key"].as_str().map(key) == Some(*table_key))
    }

    fn authorized(
        &mut self,
        s: usize,
        h: usize,
        e: usize,
        record: Option<&Record>,
        account: Option<&Address>,
    ) -> Result<Result<(), Option<Cause>>, Unavailable> {
        let ev = &self.header(s, h)["events"][e];
        let kind = ev["t"].as_str();
        if !(self.records_mode && matches!(kind, Some("rotate" | "record"))) {
            return Ok(if ev["auth"] == Value::Bool(true) {
                Ok(())
            } else {
                Err(None)
            });
        }
        if ev["inclusion"] != Value::Bool(true) {
            return Ok(Err(Some(Cause::Inclusion)));
        }
        if ev["possession"] != Value::Bool(true) {
            return Ok(Err(Some(Cause::Possession)));
        }
        let (Some(record), Some(account)) = (record, account) else {
            return Ok(Ok(()));
        };
        let Some(signers) = ev["signers"]
            .as_array()
            .and_then(|xs| xs.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
        else {
            return Ok(Err(Some(Cause::Authorization)));
        };
        let ids: Vec<KeyId> = signers.iter().map(|x| key(x)).collect();
        let verdict = match record {
            // the rules never judge an unbound record: they pass none
            Record::Unbound => Err(Some(Cause::RecordUnknown)),
            Record::Unrecorded => {
                if signers == [addr_key(account).as_str()] {
                    Ok(())
                } else {
                    Err(Some(Cause::RecordUnknown))
                }
            }
            Record::Key(k) => (ids == [*k])
                .then_some(())
                .ok_or(Some(Cause::Authorization)),
            Record::KeyAndSecond(k, second) => {
                let mut got = ids.clone();
                got.sort();
                let mut want = vec![*k, *second];
                want.sort();
                (got == want)
                    .then_some(())
                    .ok_or(Some(Cause::Authorization))
            }
            Record::Multisig { threshold, members } => {
                let distinct = ids.iter().collect::<std::collections::BTreeSet<_>>().len();
                (distinct == ids.len()
                    && ids.iter().all(|k| members.contains(k))
                    && ids.len() >= usize::from(*threshold))
                .then_some(())
                .ok_or(Some(Cause::Authorization))
            }
        };
        Ok(verdict)
    }
}

/// The reference's verdict of one record by the rules: (ok, reason, cause, finalizing height, the
/// successor when asked).
type Verdict = (
    bool,
    Option<String>,
    Option<String>,
    Option<u32>,
    Option<Option<State>>,
);

fn run(rec: &Value) -> Verdict {
    let input = &rec["input"];
    let proof = &input["proof"];
    let refused = |r: Refusal| -> Verdict {
        (
            false,
            Some(r.code.code().to_owned()),
            r.cause.map(|c| c.code().to_owned()),
            None,
            None,
        )
    };
    if proof["binding"] != input["binding"] {
        return refused(Refusal::of(RefusalCode::Binding));
    }
    let binding = &input["binding"];
    let chain = Chain {
        chain_id: binding["chain_id"].as_u64().expect("chain id"),
        genesis_hash: *id32(&binding["genesis"]).as_bytes(),
    };
    let trust = state_of(&proof["trust"]);
    let segments = proof["segments"].as_array().expect("segments");
    let plain: Vec<Vec<PlainHeader>> = segments
        .iter()
        .map(|seg| {
            seg.as_array()
                .expect("a segment")
                .iter()
                .map(|h| PlainHeader {
                    height: u32_of(&h["height"]),
                    round: u32_of(&h["round"]),
                    producer: account(h["producer"].as_u64().expect("producer")),
                    mhpf: u32_of(&h["mhpf"]),
                    set_hash: *id32(&h["set_hash"]).as_bytes(),
                    prev: id32(&h["prev"]),
                    id: id32(&h["id"]),
                    id_ok: header_id(h) == h["id"].as_str().expect("id"),
                    events: h["events"]
                        .as_array()
                        .expect("events")
                        .iter()
                        .map(event_of)
                        .collect(),
                })
                .collect()
        })
        .collect();
    let mut oracles = FromRecord {
        segments,
        records_mode: proof["trust"].get("records").is_some(),
    };
    let want_successor = proof["successor"] == Value::Bool(true);
    match replay(
        &trust,
        &plain,
        u32_of(&proof["target"]),
        id32(&proof["target_id"]),
        &params_of(&input["params"]),
        &chain,
        want_successor,
        &mut oracles,
    ) {
        Ok(Replayed {
            finalizing_height,
            successor,
        }) => (
            true,
            None,
            None,
            Some(finalizing_height),
            want_successor.then_some(successor),
        ),
        Err(r) => refused(r),
    }
}

#[test]
fn the_operations_of_v_f6_and_their_counts() {
    let all = records();
    let count = |op: &str| all.iter().filter(|r| r["op"] == op).count();
    assert_eq!(count("verify_proof"), VF6_VERIFY);
    assert_eq!(count("proof_size"), VF6_SIZE);
    assert_eq!(all.len(), VF6_VERIFY + VF6_SIZE);
}

#[test]
fn every_v_f6_record_gives_its_reason_and_height() {
    let all = records();
    let mut run_count = 0usize;
    let mut accepted = 0usize;
    let mut refused: BTreeMap<String, usize> = BTreeMap::new();
    for (index, rec) in all.iter().enumerate() {
        if rec["op"] != "verify_proof" {
            continue;
        }
        let out = &rec["output"];
        let (ok, reason, cause, height, successor) = run(rec);
        let note = rec["note"].as_str().unwrap_or("");
        assert_eq!(
            Some(ok),
            out["ok"].as_bool(),
            "record {index}: {note}: {reason:?}"
        );
        assert_eq!(
            reason.as_deref(),
            out["reason"].as_str(),
            "record {index}: {note}"
        );
        assert_eq!(
            cause.as_deref(),
            out["cause"].as_str(),
            "record {index}: {note}"
        );
        assert_eq!(
            height,
            out["finalizing_height"]
                .as_u64()
                .map(|h| u32::try_from(h).expect("u32")),
            "record {index}: {note}"
        );
        if let Some(want) = out.get("successor") {
            let want = (!want.is_null()).then(|| state_of(want));
            assert_eq!(
                successor,
                Some(want),
                "record {index}: {note}: the successor"
            );
        }
        run_count += 1;
        if ok {
            accepted += 1;
        } else {
            *refused.entry(reason.unwrap_or_default()).or_default() += 1;
        }
    }
    assert_eq!(run_count, VF6_VERIFY);
    println!("accepted {accepted}; refused by code {refused:?}");
}

/// The record of a successor proof with an election the chain never recorded on the round-opening
/// header of a check round at or below the target. The proof is accepted (a late effect is not
/// refused) and, the election being still pending at the opener of the round that fixes the state at
/// the target, it gives no successor.
#[test]
fn an_election_still_pending_at_the_opener_gives_no_successor() {
    let all = records();
    let found: Vec<&Value> = all
        .iter()
        .filter(|r| {
            r["note"]
                .as_str()
                .is_some_and(|n| n.starts_with("successor_election_pending_at_the_opener, edited:"))
        })
        .collect();
    assert_eq!(found.len(), 1, "one such record");
    let rec = found[0];
    assert_eq!(rec["output"]["successor"], Value::Null);
    let (ok, _, _, height, successor) = run(rec);
    assert!(ok);
    assert_eq!(
        height.map(u64::from),
        rec["output"]["finalizing_height"].as_u64()
    );
    assert_eq!(successor, Some(None));
}

/// The record of a successor proof with the election of the target left out where the chain recorded
/// it (above the target) and shown on the round-opening header of a check round at or below the
/// target. The honest headers go on naming the table without it until the chain's own effect header
/// (a late effect is not refused), so the proof is accepted; the election does not take effect at its
/// due round start, so it gives no successor.
#[test]
fn an_election_moved_below_the_target_gives_no_successor() {
    let all = records();
    let found: Vec<&Value> = all
        .iter()
        .filter(|r| {
            r["note"].as_str().is_some_and(|n| {
                n.starts_with("successor_election_moved_below_the_target, edited:")
            })
        })
        .collect();
    assert_eq!(found.len(), 1, "one such record");
    let rec = found[0];
    assert_eq!(rec["output"]["successor"], Value::Null);
    let (ok, _, _, height, successor) = run(rec);
    assert!(ok);
    assert_eq!(
        height.map(u64::from),
        rec["output"]["finalizing_height"].as_u64()
    );
    assert_eq!(successor, Some(None));
}

/// The moved-election proofs that the reference before the rule gave a wrong successor for (the
/// search `tools/finality-ref/moved_search.py`, `--dump`, run on the earlier reference), one per
/// line: the verifier must accept the proof as the reference does and give no successor for any.
/// The file is large and not in the repository: set `HW_MOVED_CASES` to it and run with `--ignored`.
#[test]
#[ignore = "needs the dumped cases: HW_MOVED_CASES=<file>"]
fn the_moved_election_cases_all_give_no_successor() {
    const CASES: usize = 2648;
    let path = std::env::var("HW_MOVED_CASES").expect("HW_MOVED_CASES");
    let text = fs::read_to_string(path).expect("the dumped cases");
    let (mut seen, mut with_successor, mut refused) = (0usize, 0usize, 0usize);
    for line in text.lines() {
        let rec: Value = serde_json::from_str(line).expect("a JSON record");
        // the record's output is the earlier reference's: accepted, with a successor
        assert_eq!(rec["output"]["ok"], Value::Bool(true));
        assert!(!rec["output"]["successor"].is_null());
        let (ok, reason, _, height, successor) = run(&rec);
        seen += 1;
        if !ok {
            refused += 1;
            eprintln!("case {seen}: refused {reason:?}");
            continue;
        }
        assert_eq!(
            height.map(u64::from),
            rec["output"]["finalizing_height"].as_u64(),
            "case {seen}: {}",
            rec["note"]
        );
        if successor != Some(None) {
            with_successor += 1;
            eprintln!("case {seen}: a successor is returned: {}", rec["note"]);
        }
    }
    println!("cases {seen}; refused {refused}; still give a successor {with_successor}");
    assert_eq!(seen, CASES);
    assert_eq!(refused, 0, "the proofs are accepted, as the reference does");
    assert_eq!(with_successor, 0);
}

/// A successor proof whose trusted point carries the pending election and its finalizing header from
/// an earlier count that lagged: the due round start lies beyond the end of the shown segment, the
/// chain's own effect is inside it. The due rule has nothing to judge and the check at the opener
/// stands, so the honest successor is returned. The record is the reference's
/// (`finality_ref.proofchain.verify`); no stored V-F6 record has it.
const TRUSTED_ELECTION_FINAL_PAST_THE_SEGMENT: &str = r#"{"class":"V-F6","input":{"binding":{"chain_id":7,"genesis":"1111111111111111111111111111111111111111111111111111111111111111"},"params":{"election_check_rounds":2,"reach":14,"round_slots":5,"seats":5},"proof":{"binding":{"chain_id":7,"genesis":"1111111111111111111111111111111111111111111111111111111111111111"},"segments":[[{"events":[],"height":12,"id":"afb7999e535b2c846a5ed8bcd83e0c2cc03c8d6fec3dde80e226224ce962dd6e","key":"a1.0","mhpf":6,"prev":"9543d524ed3a9ea4f16b0ccade9d686d4cdd9c5b7586b13c2f23281896c861cb","producer":1,"round":3,"salt":0,"set_hash":"fae05f1f6971e633e27f4a4663084ab98b2c9bf1e33899bce21c26d0a7058115"},{"events":[],"height":13,"id":"1e2e9685b42887ca77b7e6f95ccd2ff63d0f6692672259c8556de4f213801500","key":"a4.0","mhpf":10,"prev":"afb7999e535b2c846a5ed8bcd83e0c2cc03c8d6fec3dde80e226224ce962dd6e","producer":4,"round":3,"salt":0,"set_hash":"fae05f1f6971e633e27f4a4663084ab98b2c9bf1e33899bce21c26d0a7058115"},{"events":[],"height":14,"id":"e9a6561cfe3cb81cb7f5297d31403f650c22540082273a38b17d4afb60cb5da6","key":"a2.0","mhpf":9,"prev":"1e2e9685b42887ca77b7e6f95ccd2ff63d0f6692672259c8556de4f213801500","producer":2,"round":3,"salt":0,"set_hash":"fae05f1f6971e633e27f4a4663084ab98b2c9bf1e33899bce21c26d0a7058115"},{"events":[],"height":15,"id":"6795e663ced696a801f545db8d196e51aa6d37a1345e58b8e43ae07430da9acd","key":"a3.0","mhpf":7,"prev":"e9a6561cfe3cb81cb7f5297d31403f650c22540082273a38b17d4afb60cb5da6","producer":3,"round":3,"salt":0,"set_hash":"fae05f1f6971e633e27f4a4663084ab98b2c9bf1e33899bce21c26d0a7058115"},{"events":[],"height":16,"id":"6e071fcf5b958ca1a239a740f86995f26a62f336fd78bc508a6983c82c9b6ddb","key":"a5.0","mhpf":0,"prev":"6795e663ced696a801f545db8d196e51aa6d37a1345e58b8e43ae07430da9acd","producer":5,"round":4,"salt":0,"set_hash":"f250c0c189970f45dc7a9aab7aaf74c5128b7da15c0fd18c35d7cca231211435"},{"events":[],"height":17,"id":"fc7b7df9a0d75707cab3d12ecd4e37992c91629a8f66da4f5be242d6d78ce220","key":"a4.0","mhpf":13,"prev":"6e071fcf5b958ca1a239a740f86995f26a62f336fd78bc508a6983c82c9b6ddb","producer":4,"round":4,"salt":0,"set_hash":"f250c0c189970f45dc7a9aab7aaf74c5128b7da15c0fd18c35d7cca231211435"},{"events":[],"height":18,"id":"929b62f41ed04bbbceed12cbfe5cbc4f5258a305f7a5600e0a4ff6e3f117c80b","key":"a1.0","mhpf":12,"prev":"fc7b7df9a0d75707cab3d12ecd4e37992c91629a8f66da4f5be242d6d78ce220","producer":1,"round":4,"salt":0,"set_hash":"f250c0c189970f45dc7a9aab7aaf74c5128b7da15c0fd18c35d7cca231211435"},{"events":[],"height":19,"id":"48c23b325d3b65ffc942285ab8449cae15ece85605ce14d2b879fa81b334326a","key":"a3.0","mhpf":15,"prev":"929b62f41ed04bbbceed12cbfe5cbc4f5258a305f7a5600e0a4ff6e3f117c80b","producer":3,"round":4,"salt":0,"set_hash":"f250c0c189970f45dc7a9aab7aaf74c5128b7da15c0fd18c35d7cca231211435"},{"events":[],"height":20,"id":"e5b6a91541fbbb6900bdef823ec7551bbc04f1898d77fe12cddc0815d8f99599","key":"a2.0","mhpf":14,"prev":"48c23b325d3b65ffc942285ab8449cae15ece85605ce14d2b879fa81b334326a","producer":2,"round":4,"salt":0,"set_hash":"f250c0c189970f45dc7a9aab7aaf74c5128b7da15c0fd18c35d7cca231211435"},{"events":[],"height":21,"id":"67952db6050d168138263560286aaeaaa66f597331e4964211071525e5549b52","key":"a3.0","mhpf":19,"prev":"e5b6a91541fbbb6900bdef823ec7551bbc04f1898d77fe12cddc0815d8f99599","producer":3,"round":5,"salt":0,"set_hash":"f250c0c189970f45dc7a9aab7aaf74c5128b7da15c0fd18c35d7cca231211435"},{"events":[],"height":22,"id":"0f7c4dddee5053ee7978dc571bc530c7673b3b55b8331ae3d6b90fc31bf50349","key":"a1.0","mhpf":18,"prev":"67952db6050d168138263560286aaeaaa66f597331e4964211071525e5549b52","producer":1,"round":5,"salt":0,"set_hash":"f250c0c189970f45dc7a9aab7aaf74c5128b7da15c0fd18c35d7cca231211435"},{"events":[],"height":23,"id":"a1077f4eab35a4b745269f9c6a33c12b6c175a59e53c1b26f983c93363407ca2","key":"a5.0","mhpf":16,"prev":"0f7c4dddee5053ee7978dc571bc530c7673b3b55b8331ae3d6b90fc31bf50349","producer":5,"round":5,"salt":0,"set_hash":"f250c0c189970f45dc7a9aab7aaf74c5128b7da15c0fd18c35d7cca231211435"},{"events":[],"height":24,"id":"1874799640e8402de6a161b165f86b67837b13a61e5437bf8fdc33a781cda1af","key":"a4.0","mhpf":17,"prev":"a1077f4eab35a4b745269f9c6a33c12b6c175a59e53c1b26f983c93363407ca2","producer":4,"round":5,"salt":0,"set_hash":"f250c0c189970f45dc7a9aab7aaf74c5128b7da15c0fd18c35d7cca231211435"},{"events":[],"height":25,"id":"cb0da1401a2bca766e2b45dfcbfb95e0f30cfd5b6017cf7a9dcb57bea433e71f","key":"a2.0","mhpf":20,"prev":"1874799640e8402de6a161b165f86b67837b13a61e5437bf8fdc33a781cda1af","producer":2,"round":5,"salt":0,"set_hash":"f250c0c189970f45dc7a9aab7aaf74c5128b7da15c0fd18c35d7cca231211435"},{"events":[],"height":26,"id":"8b2909579d9082f7ee6e318cc6b344e5130b468c37bc207dbfff081bac557fa1","key":"a3.0","mhpf":21,"prev":"cb0da1401a2bca766e2b45dfcbfb95e0f30cfd5b6017cf7a9dcb57bea433e71f","producer":3,"round":6,"salt":0,"set_hash":"f250c0c189970f45dc7a9aab7aaf74c5128b7da15c0fd18c35d7cca231211435"},{"events":[],"height":27,"id":"ffa5bb8d6276e9d0d36d4fd5741c08d41f34b1071831c2fe8a8fdb1c9c8891fd","key":"a4.0","mhpf":24,"prev":"8b2909579d9082f7ee6e318cc6b344e5130b468c37bc207dbfff081bac557fa1","producer":4,"round":6,"salt":0,"set_hash":"f250c0c189970f45dc7a9aab7aaf74c5128b7da15c0fd18c35d7cca231211435"},{"events":[],"height":28,"id":"eb5b3c11ae796513d743f47f819dcfba414011605fabd65f2ec6f39bb4cfb51b","key":"a2.0","mhpf":25,"prev":"ffa5bb8d6276e9d0d36d4fd5741c08d41f34b1071831c2fe8a8fdb1c9c8891fd","producer":2,"round":6,"salt":0,"set_hash":"f250c0c189970f45dc7a9aab7aaf74c5128b7da15c0fd18c35d7cca231211435"},{"events":[],"height":29,"id":"0aa3024d07faeac290d45a403835b5b685f8e6eb59c60aa7248e13ebda8049f8","key":"a5.0","mhpf":23,"prev":"eb5b3c11ae796513d743f47f819dcfba414011605fabd65f2ec6f39bb4cfb51b","producer":5,"round":6,"salt":0,"set_hash":"f250c0c189970f45dc7a9aab7aaf74c5128b7da15c0fd18c35d7cca231211435"},{"events":[],"height":30,"id":"270cb11c36e0c2f055eb86db6ce5ecd44dbc82417d57f3568543cd9b05f0e907","key":"a1.0","mhpf":22,"prev":"0aa3024d07faeac290d45a403835b5b685f8e6eb59c60aa7248e13ebda8049f8","producer":1,"round":6,"salt":0,"set_hash":"f250c0c189970f45dc7a9aab7aaf74c5128b7da15c0fd18c35d7cca231211435"}]],"successor":true,"target":12,"target_id":"afb7999e535b2c846a5ed8bcd83e0c2cc03c8d6fec3dde80e226224ce962dd6e","trust":{"election":{"entering":5,"fin_height":40,"fin_round":7,"height":6,"key":"a5.0","leaving":0},"height":9,"id":"3cf1bb6e3dccdabf9463f7e2157de751aff46729ff38c71fb30eab5cd25e321d","pending_keys":[],"records":[[0,{"form":1,"keys":["acct0"]}],[1,{"form":1,"keys":["acct1"]}],[2,{"form":1,"keys":["acct2"]}],[3,{"form":1,"keys":["acct3"]}],[4,{"form":1,"keys":["acct4"]}]],"records_from":0,"round":2,"seq":0,"table":[[0,"a0.0"],[1,"a1.0"],[2,"a2.0"],[3,"a3.0"],[4,"a4.0"]]}}},"op":"verify_proof","output":{"finalizing_height":20,"headers":19,"ok":true,"reason":null,"segments":1,"successor":{"election":{"entering":5,"fin_height":40,"fin_round":7,"height":6,"key":"a5.0","leaving":0},"height":12,"id":"afb7999e535b2c846a5ed8bcd83e0c2cc03c8d6fec3dde80e226224ce962dd6e","pending_keys":[],"records":[[0,{"form":1,"keys":["acct0"]}],[1,{"form":1,"keys":["acct1"]}],[2,{"form":1,"keys":["acct2"]}],[3,{"form":1,"keys":["acct3"]}],[4,{"form":1,"keys":["acct4"]}]],"records_from":0,"round":3,"seq":0,"table":[[0,"a0.0"],[1,"a1.0"],[2,"a2.0"],[3,"a3.0"],[4,"a4.0"]]},"target_id":"afb7999e535b2c846a5ed8bcd83e0c2cc03c8d6fec3dde80e226224ce962dd6e"}}"#;

#[test]
fn a_trusted_election_final_past_the_segment_still_gives_the_successor() {
    let rec: Value =
        serde_json::from_str(TRUSTED_ELECTION_FINAL_PAST_THE_SEGMENT).expect("a JSON record");
    let want = state_of(&rec["output"]["successor"]);
    assert!(
        want.election.is_some(),
        "the successor holds the pending election"
    );
    let (ok, _, _, height, successor) = run(&rec);
    assert!(ok);
    assert_eq!(
        height.map(u64::from),
        rec["output"]["finalizing_height"].as_u64()
    );
    assert_eq!(successor, Some(Some(want)));
}

/// The same moved election in a chain whose finality stalled: the due round start is the round
/// start right after the header that made the election's block final. No successor either.
#[test]
fn an_election_moved_below_the_target_in_a_finality_stall_gives_no_successor() {
    let all = records();
    let found: Vec<&Value> = all
        .iter()
        .filter(|r| {
            r["note"].as_str().is_some_and(|n| {
                n.starts_with(
                    "successor_election_moved_below_the_target_in_a_finality_stall, edited:",
                )
            })
        })
        .collect();
    assert_eq!(found.len(), 1, "one such record");
    let rec = found[0];
    assert_eq!(rec["output"]["successor"], Value::Null);
    let (ok, _, _, height, successor) = run(rec);
    assert!(ok);
    assert_eq!(
        height.map(u64::from),
        rec["output"]["finalizing_height"].as_u64()
    );
    assert_eq!(successor, Some(None));
}

#[test]
fn every_honest_record_equals_the_full_replay() {
    for (index, rec) in records().iter().enumerate() {
        if rec["op"] != "verify_proof" || rec["output"]["ok"] != Value::Bool(true) {
            continue;
        }
        let (_, _, _, height, _) = run(rec);
        assert_eq!(
            height.map(u64::from),
            rec["output"]["full_replay_height"].as_u64(),
            "record {index}"
        );
    }
}

/// Two proofs made from plain values with the reference's header id and set hash (four seats, the
/// target 6 in one segment of the heights 6 to 11, no event): in the second the header at height 9
/// names a round below the round of the header before it. Each record holds the reference's verdict
/// (`finality_ref.proofchain.verify`); no stored V-F6 record refuses `round_order`.
const ROUND_ORDER: &str = r#"{"input":{"binding":{"chain_id":7,"genesis":"1111111111111111111111111111111111111111111111111111111111111111"},"params":{"election_check_rounds":2,"reach":11,"round_slots":4,"seats":4},"proof":{"binding":{"chain_id":7,"genesis":"1111111111111111111111111111111111111111111111111111111111111111"},"segments":[[{"events":[],"height":6,"id":"5b897055e10cd29b73f0f4c7ee7249338bd9986f9886122ec8e167db83c08151","key":"a2.0","mhpf":2,"prev":"6870089a4985e6a1e473739d7f9ae60057a3665b93ed1c02c0d10a6dedd9385e","producer":2,"round":3,"salt":0,"set_hash":"a560c8cfeb846c0b9c22ba4034c6f9c858f3e34628afa1622c928595928f14be"},{"events":[],"height":7,"id":"66b446b3bd8e36a0ae7e6640742be9637f808ffa6c33c4f22f4f28f4e7926e32","key":"a3.0","mhpf":3,"prev":"5b897055e10cd29b73f0f4c7ee7249338bd9986f9886122ec8e167db83c08151","producer":3,"round":3,"salt":0,"set_hash":"a560c8cfeb846c0b9c22ba4034c6f9c858f3e34628afa1622c928595928f14be"},{"events":[],"height":8,"id":"78f066d247d6ce0a75288ed830f7c5636bfc9447f10019a95a58f5775249aee9","key":"a0.0","mhpf":4,"prev":"66b446b3bd8e36a0ae7e6640742be9637f808ffa6c33c4f22f4f28f4e7926e32","producer":0,"round":3,"salt":0,"set_hash":"a560c8cfeb846c0b9c22ba4034c6f9c858f3e34628afa1622c928595928f14be"},{"events":[],"height":9,"id":"912205b69147adbb24910731a8cd447e8dabb5be7a9cb1fb79459e9a1501a31a","key":"a1.0","mhpf":5,"prev":"78f066d247d6ce0a75288ed830f7c5636bfc9447f10019a95a58f5775249aee9","producer":1,"round":4,"salt":0,"set_hash":"a560c8cfeb846c0b9c22ba4034c6f9c858f3e34628afa1622c928595928f14be"},{"events":[],"height":10,"id":"84826040668693705f71f0ee9504425d5ebaa41904776edf32d0d96004987e17","key":"a2.0","mhpf":6,"prev":"912205b69147adbb24910731a8cd447e8dabb5be7a9cb1fb79459e9a1501a31a","producer":2,"round":4,"salt":0,"set_hash":"a560c8cfeb846c0b9c22ba4034c6f9c858f3e34628afa1622c928595928f14be"},{"events":[],"height":11,"id":"5db37660ad65121d105574d4038348064e16f601e362573b39b84494902fa0a4","key":"a3.0","mhpf":7,"prev":"84826040668693705f71f0ee9504425d5ebaa41904776edf32d0d96004987e17","producer":3,"round":4,"salt":0,"set_hash":"a560c8cfeb846c0b9c22ba4034c6f9c858f3e34628afa1622c928595928f14be"}]],"target":6,"target_id":"5b897055e10cd29b73f0f4c7ee7249338bd9986f9886122ec8e167db83c08151","trust":{"election":null,"height":1,"id":"c58a1b36a21382d92f49e9824b3e9a23b5ff310ae1df83fa3e6dd2d918862e79","pending_keys":[],"round":1,"seq":0,"table":[[0,"a0.0"],[1,"a1.0"],[2,"a2.0"],[3,"a3.0"]]}}},"op":"verify_proof","output":{"finalizing_height":11,"ok":true,"reason":null}}
{"input":{"binding":{"chain_id":7,"genesis":"1111111111111111111111111111111111111111111111111111111111111111"},"params":{"election_check_rounds":2,"reach":11,"round_slots":4,"seats":4},"proof":{"binding":{"chain_id":7,"genesis":"1111111111111111111111111111111111111111111111111111111111111111"},"segments":[[{"events":[],"height":6,"id":"5b897055e10cd29b73f0f4c7ee7249338bd9986f9886122ec8e167db83c08151","key":"a2.0","mhpf":2,"prev":"6870089a4985e6a1e473739d7f9ae60057a3665b93ed1c02c0d10a6dedd9385e","producer":2,"round":3,"salt":0,"set_hash":"a560c8cfeb846c0b9c22ba4034c6f9c858f3e34628afa1622c928595928f14be"},{"events":[],"height":7,"id":"66b446b3bd8e36a0ae7e6640742be9637f808ffa6c33c4f22f4f28f4e7926e32","key":"a3.0","mhpf":3,"prev":"5b897055e10cd29b73f0f4c7ee7249338bd9986f9886122ec8e167db83c08151","producer":3,"round":3,"salt":0,"set_hash":"a560c8cfeb846c0b9c22ba4034c6f9c858f3e34628afa1622c928595928f14be"},{"events":[],"height":8,"id":"78f066d247d6ce0a75288ed830f7c5636bfc9447f10019a95a58f5775249aee9","key":"a0.0","mhpf":4,"prev":"66b446b3bd8e36a0ae7e6640742be9637f808ffa6c33c4f22f4f28f4e7926e32","producer":0,"round":3,"salt":0,"set_hash":"a560c8cfeb846c0b9c22ba4034c6f9c858f3e34628afa1622c928595928f14be"},{"events":[],"height":9,"id":"00e7049eb8c0c9be51f361d94707522e6d1731c9d1a7bc5a4c9f80ef0fe0aa36","key":"a1.0","mhpf":5,"prev":"78f066d247d6ce0a75288ed830f7c5636bfc9447f10019a95a58f5775249aee9","producer":1,"round":2,"salt":0,"set_hash":"a560c8cfeb846c0b9c22ba4034c6f9c858f3e34628afa1622c928595928f14be"},{"events":[],"height":10,"id":"0e0ffabeb0216012791373d78dc0248d1a55d8565ede5a2be43fbd1105f7e7a6","key":"a2.0","mhpf":6,"prev":"00e7049eb8c0c9be51f361d94707522e6d1731c9d1a7bc5a4c9f80ef0fe0aa36","producer":2,"round":4,"salt":0,"set_hash":"a560c8cfeb846c0b9c22ba4034c6f9c858f3e34628afa1622c928595928f14be"},{"events":[],"height":11,"id":"2275f87aadfa10dd57c456d197bbc9587e153b1f26a11c441ac1e97ca8516498","key":"a3.0","mhpf":7,"prev":"0e0ffabeb0216012791373d78dc0248d1a55d8565ede5a2be43fbd1105f7e7a6","producer":3,"round":4,"salt":0,"set_hash":"a560c8cfeb846c0b9c22ba4034c6f9c858f3e34628afa1622c928595928f14be"}]],"target":6,"target_id":"5b897055e10cd29b73f0f4c7ee7249338bd9986f9886122ec8e167db83c08151","trust":{"election":null,"height":1,"id":"c58a1b36a21382d92f49e9824b3e9a23b5ff310ae1df83fa3e6dd2d918862e79","pending_keys":[],"round":1,"seq":0,"table":[[0,"a0.0"],[1,"a1.0"],[2,"a2.0"],[3,"a3.0"]]}}},"op":"verify_proof","output":{"finalizing_height":null,"ok":false,"reason":"round_order"}}"#;

#[test]
fn a_header_of_an_earlier_round_than_the_one_before_is_round_order() {
    let mut reasons = Vec::new();
    for line in ROUND_ORDER.lines() {
        let rec: Value = serde_json::from_str(line).expect("a JSON record");
        let (ok, reason, _, height, _) = run(&rec);
        let out = &rec["output"];
        assert_eq!(Some(ok), out["ok"].as_bool());
        assert_eq!(reason.as_deref(), out["reason"].as_str());
        assert_eq!(height.map(u64::from), out["finalizing_height"].as_u64());
        reasons.push(reason);
    }
    assert_eq!(reasons, [None, Some("round_order".to_owned())]);
}
