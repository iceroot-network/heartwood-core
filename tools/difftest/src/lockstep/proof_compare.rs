//! `difftest finality compare proof --count N --seed S`: the abstract half of P-F8. The finality
//! reference draws N worlds (`proof_compare.py`: a chain with rotations, elections, stalls and missed
//! slots, honest proofs of some of its blocks and the edits that must break them) and judges every
//! proof; this side reads each record and judges the same proof through the plain core of the proof
//! rules (`heartwood_finality::proof::rules`, the code that judges a real proof once its signatures,
//! inclusions and authorizations are known). The verdict, the reason, the cause of an unauthorized
//! event, the finalizing height and, where the record asks for one, the successor point must be the
//! reference's, and an honest proof's finalizing height must be the full replay's.
//!
//! The records are abstract (`finality_ref.proofchain`): a validator is a small integer, standing for
//! the account whose last eight bytes hold it big-endian; a key is a name, standing for the key id
//! that is the SHA-256 of the name; a header's identifier is the hash of its fields. The two oracles
//! of the rules are answered from the record: a header is signed by the table's key when the key it
//! names is that key; an event is authorized by its flags, and under a record by the keys it names as
//! its signers. Plain values only: no key, no signature and no wire byte is involved. Nothing here
//! starts a network.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

use heartwood_crypto::blocks::BlockId;
use heartwood_finality::proof::rules::{
    Chain, Election, Oracles, PlainEvent, PlainHeader, Replayed, State, Unavailable, replay,
};
use heartwood_finality::proof::{Cause, PendingKey, Record, Refusal, RefusalCode};
use heartwood_finality::{Params, threshold};
use heartwood_primitives::{Address, KeyId};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::n1::Res;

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

/// The reference's records for `count` worlds of `seed`, from `proof_compare.py`, one at a time.
fn reference_records(count: usize, seed: &str) -> Res<impl Iterator<Item = Res<Value>>> {
    let python = std::env::var("N1_PYTHON")
        .ok()
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "python3".to_owned());
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lockstep/proof_compare.py");
    let mut child = Command::new(&python)
        .args(["-I", "-B"])
        .arg(script)
        .arg(seed)
        .arg(count.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("cannot start {python}: {e}"))?;
    let out = child.stdout.take().ok_or("the reference has no stdout")?;
    let mut lines = BufReader::new(out).lines();
    let mut done = false;
    Ok(std::iter::from_fn(move || {
        if done {
            return None;
        }
        match lines.next() {
            Some(Ok(line)) => Some(
                serde_json::from_str(&line).map_err(|e| format!("a record that is not JSON: {e}")),
            ),
            Some(Err(e)) => {
                done = true;
                Some(Err(format!("cannot read the reference's records: {e}")))
            }
            None => {
                done = true;
                match child.wait() {
                    Ok(status) if status.success() => None,
                    Ok(status) => Some(Err(format!("the reference ended with {status}"))),
                    Err(e) => Some(Err(format!("the reference did not finish: {e}"))),
                }
            }
        }
    }))
}

/// What one record shows: the refusals by code and the accepted count, and the first differences.
#[derive(Default)]
struct Tally {
    records: usize,
    accepted: usize,
    successors: usize,
    refused: BTreeMap<String, usize>,
    differences: Vec<String>,
    total_differences: usize,
}

impl Tally {
    fn note(&mut self, text: String) {
        self.total_differences += 1;
        if self.differences.len() < 5 {
            self.differences.push(text);
        }
    }
}

/// Judge one record through the rules and set it against the reference's verdict.
fn judge(rec: &Value, tally: &mut Tally) {
    let name = rec["name"].as_str().unwrap_or("").to_owned();
    let out = &rec["output"];
    let (ok, reason, cause, height, successor) = run(rec);
    tally.records += 1;
    if ok {
        tally.accepted += 1;
    } else {
        *tally
            .refused
            .entry(reason.clone().unwrap_or_default())
            .or_default() += 1;
    }
    let want_height = out["finalizing_height"]
        .as_u64()
        .and_then(|h| u32::try_from(h).ok());
    if Some(ok) != out["ok"].as_bool()
        || reason.as_deref() != out["reason"].as_str()
        || cause.as_deref() != out["cause"].as_str()
        || height != want_height
    {
        tally.note(format!(
            "{name}: rules give ok {ok} reason {reason:?} cause {cause:?} height {height:?}; reference ok {} reason {} cause {} height {}",
            out["ok"], out["reason"], out["cause"], out["finalizing_height"]
        ));
        return;
    }
    if ok && height.map(u64::from) != out["full_replay_height"].as_u64() {
        tally.note(format!(
            "{name}: the finalizing height {height:?} is not the full replay's {}",
            out["full_replay_height"]
        ));
    }
    if let Some(want) = out.get("successor") {
        let want = (!want.is_null()).then(|| state_of(want));
        tally.successors += usize::from(want.is_some());
        if successor != Some(want) {
            tally.note(format!("{name}: the successor point differs"));
        }
    }
}

/// `compare proof`: `count` worlds drawn from `seed`, every proof of them judged by the reference
/// and by the rules; the note on success, the differences on failure.
pub fn compare(count: usize, seed: &str) -> Res<String> {
    let mut tally = Tally::default();
    for record in reference_records(count, seed)? {
        judge(&record?, &mut tally);
    }
    if tally.records == 0 {
        return Err("the reference drew no proof".into());
    }
    if tally.total_differences > 0 {
        return Err(format!(
            "{} of {} proofs differ: {}",
            tally.total_differences,
            tally.records,
            tally.differences.join(" | ")
        ));
    }
    Ok(format!(
        "{} worlds, {} proofs judged alike ({} accepted, {} with a successor point; refused {:?})",
        count, tally.records, tally.accepted, tally.successors, tally.refused
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The records of one world, honest proofs and edited ones.
    fn world() -> Vec<Value> {
        reference_records(1, "proof-compare-unit")
            .expect("the reference starts")
            .collect::<Res<_>>()
            .expect("the records")
    }

    #[test]
    fn a_record_is_judged_alike_and_a_changed_verdict_is_a_difference() {
        let all = world();
        assert!(all.len() > 20, "{} records", all.len());
        let mut alike = Tally::default();
        for rec in &all {
            judge(rec, &mut alike);
        }
        assert_eq!(alike.total_differences, 0, "{:?}", alike.differences);
        assert!(alike.accepted > 0 && !alike.refused.is_empty());

        // the reference's verdict changed (plain values of the expected output, not of a proof):
        // a comparison that cannot fail would pass these
        let honest = all
            .iter()
            .find(|r| r["output"]["ok"] == Value::Bool(true))
            .expect("an honest proof");
        let refused = all
            .iter()
            .find(|r| r["output"]["ok"] == Value::Bool(false))
            .expect("a refused proof");
        let changes: Vec<Value> = vec![
            {
                let mut r = honest.clone();
                r["output"]["finalizing_height"] =
                    Value::from(r["output"]["finalizing_height"].as_u64().expect("a height") + 1);
                r
            },
            {
                let mut r = honest.clone();
                r["output"]["full_replay_height"] = Value::from(0);
                r
            },
            {
                let mut r = honest.clone();
                r["output"]["ok"] = Value::Bool(false);
                r
            },
            {
                let mut r = refused.clone();
                r["output"]["reason"] = Value::from("tally");
                r["output"]["cause"] = Value::from("authorization");
                r
            },
        ];
        for changed in &changes {
            let mut t = Tally::default();
            judge(changed, &mut t);
            assert_eq!(t.total_differences, 1, "{changed}");
        }
    }
}
