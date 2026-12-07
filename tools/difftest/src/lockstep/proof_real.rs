//! `difftest finality proof-real --dir RUN [--crypto DIR] [--network NAME] [--out FILE]`: the proofs a
//! relay served, judged twice (docs/finality.md section 15).
//!
//! `RUN` is a run directory of the FRESH drill: the fetch saved the relay's answers of
//! `POST /api/finality/proof` as the bytes the relay sent (`evidence/proofs/hHHHHHH-nodeK[-hopN].json`)
//! and its record of them (`evidence/proofs/index.json`: one entry per request, with `file`, `node`,
//! `height`, `hop`, `status`). The network's four crypto files are read from
//! `RUN/devnet/node1/config/crypto` (or `--crypto`): the genesis block makes the trusted point every
//! first-hop answer is asked from, and the milestones make the parameters.
//!
//! For each saved answer the production verifier (`heartwood_finality::proof::verify`) judges the
//! proof's bytes from the genesis point for the target the answer names; and the finality reference
//! (`tools/finality-ref`, its real-header mode through `python3 -m finality_ref real-answer`) judges
//! the same bytes, with the Rust side's verdicts that the mode takes as fields: the key under which
//! each header's witness verifies, and each update's inclusion in the payload root, proof of
//! possession and authorization. The two verdicts, the two finalizing heights, the finalizing height
//! the route itself named and the successor point (when the answer asked for one) are written to the
//! verdict file `RUN/evidence/proofs/verdict.json` (or `--out`):
//!
//! ```text
//! {"format": "heartwood-proof-verdicts/1", "answers": [
//!   {"file", "rust": "ok" | a refusal code | "no_proof" | "trust_mismatch" | ...,
//!    "reference": "ok" | a reference reason | "not_judged", "finalizing_height", "reference_finalizing_height",
//!    "route_finalizing_height", "rust_cause"}, ...]}
//! ```
//!
//! The judge of the drill (`a4tools.py proofs_every_final`) reads the file and the run's replay. The
//! command exits 0 when it wrote the file, whatever the verdicts are; 2 when it could not judge. It
//! changes no byte of an answer, makes no request and starts no network. An answer from a later hop
//! (`complete: false` followed by a request from the block it stopped at) names a trusted point the
//! genesis point does not give, and is `trusted_not_derivable` on both sides: the fetch never asks
//! for the successor extension that would give the point.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use heartwood_blockchain::finality_proof::proof_params;
use heartwood_core::app::network::{POLICY, pinned_genesis};
use heartwood_core::config::load_crypto;
use heartwood_crypto::blocks::BlockId;
use heartwood_crypto::blocks::merkle::verify_payload;
use heartwood_crypto::transactions::types::{Operation, proof_digest};
use heartwood_crypto::transactions::{Authentication, address_of_key};
use heartwood_finality::proof::codec::{Event, Proof};
use heartwood_finality::proof::verify::{ProofParams, Target, Verified, verify};
use heartwood_finality::proof::{Record, TrustedPoint};
use heartwood_primitives::mldsa::{InputKind, VerifyOutcome};
use heartwood_primitives::signing::verify_outcome;
use heartwood_primitives::{
    AnySignature, ChainIdentity, SchemeId, SigningContext, SigningMessage, SigningScope, SigningTag,
};
use serde_json::{Value, json};

use crate::n1::Res;

const USAGE: &str = "usage: difftest finality proof-real --dir RUN [--crypto DIR] [--network NAME] [--out FILE] (RUN holds evidence/proofs/index.json and the answers it names; the verdict file is RUN/evidence/proofs/verdict.json)";

/// What the verdicts are made against: the chain, its parameters and the genesis point.
pub struct Facts {
    /// The chain the answers are for.
    pub chain: ChainIdentity,
    /// The finality parameters and the block time.
    pub params: ProofParams,
    /// The trusted point of the genesis block.
    pub point: TrustedPoint,
}

/// The facts of the crypto files in `dir` (the network `network`, `devnet` for a drill).
pub fn facts_of(network: &str, dir: &Path) -> Res<Facts> {
    let files = load_crypto(network, dir)?;
    let (pinned, genesis) = pinned_genesis(&files)?;
    let chain = ChainIdentity {
        chain_id: files.network.chain_id,
        genesis_hash: pinned.genesis_hash,
        hrp: files.network.hrp,
    };
    let params = proof_params(&files.milestones)
        .ok_or("the milestones keep no finality tally: there is no proof to judge")?;
    let point = TrustedPoint::genesis(&genesis, &chain, &params).map_err(|r| {
        format!(
            "the genesis block gives no trusted point: {}",
            r.code.code()
        )
    })?;
    Ok(Facts {
        chain,
        params,
        point,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

/// A record in the reference's form: null (not recorded), `"unbound"`, or one of the three forms with
/// the key identifiers as the names of the keys.
fn record_of(record: &Record) -> Value {
    match record {
        Record::Unrecorded => Value::Null,
        Record::Unbound => json!("unbound"),
        Record::Key(k) => json!({ "form": 1, "keys": [hex(&k.0)] }),
        Record::KeyAndSecond(k, second) => {
            json!({ "form": 2, "keys": [hex(&k.0), hex(&second.0)] })
        }
        Record::Multisig { threshold, members } => {
            let keys: Vec<String> = members.iter().map(|m| hex(&m.0)).collect();
            json!({ "form": 3, "threshold": threshold, "keys": keys })
        }
    }
}

/// A trusted point in the reference's form, with the account records of its seats (the form of a
/// trust with records: an entrant of an election adds no votes until the header that seats it is
/// final, as the verifier counts them).
pub fn trust_of(point: &TrustedPoint) -> Value {
    let table: Vec<Value> = (point.seats.iter())
        .map(|s| json!([hex(s.account.as_bytes()), hex(&s.consensus_key.0)]))
        .collect();
    let records: Vec<Value> = (point.seats.iter())
        .map(|s| json!([hex(s.account.as_bytes()), record_of(&s.record)]))
        .collect();
    let mut pending: Vec<Value> = (point.pending.iter())
        .map(|p| json!([p.effect_round, hex(p.account.as_bytes()), hex(&p.key.0)]))
        .collect();
    pending.sort_by_key(|p| (p[1].to_string(), p[0].as_u64(), p[2].to_string()));
    let election = point.election.map(|e| {
        json!({ "height": e.height, "leaving": hex(e.leaving.as_bytes()),
            "entering": hex(e.entering.as_bytes()), "key": hex(&e.entrant_key.0),
            "fin_height": e.fin_height, "fin_round": e.fin_round })
    });
    json!({ "id": hex(point.block_id.as_bytes()), "height": point.height, "round": point.round,
        "table": table, "seq": point.sequence, "pending_keys": pending, "election": election,
        "records": records, "records_from": point.records_from })
}

/// The Rust side's verdicts on the proof `bytes`, as the real-header mode takes them: for each
/// header the dictionary key under which its witness verifies (empty when none does); for each
/// update its inclusion in the header's payload root, the proof of possession of its key and its
/// witness under the dictionary key whose address is its sender (the record of every account the
/// genesis point's proofs show).
pub fn verdicts(chain: &ChainIdentity, bytes: &[u8]) -> Option<Value> {
    let proof = Proof::decode(bytes).ok()?;
    let scope = SigningScope {
        chain: *chain,
        context: SigningContext::Chain,
    };
    let (mut signed_by, mut auth) = (Vec::new(), Vec::new());
    for segment in &proof.segments {
        let (mut signers, mut judged) = (Vec::new(), Vec::new());
        for entry in segment {
            let witness = entry.header.witness();
            let signature = witness
                .get(3..)
                .and_then(|raw| AnySignature::from_bytes(SchemeId::MlDsa65, raw).ok());
            let message = SigningMessage::new(
                SigningTag::Block,
                chain,
                SigningContext::Chain,
                entry.header.id().as_bytes(),
            );
            let signer = signature.as_ref().and_then(|signature| {
                proof.keys.iter().find(|key| {
                    verify_outcome(
                        &POLICY,
                        InputKind::ConsensusObject,
                        key,
                        &message,
                        signature,
                    ) == VerifyOutcome::Accepted
                })
            });
            signers.push(signer.map_or_else(String::new, |key| hex(&key.key_id().0)));
            let mut updates = Vec::new();
            for event in &entry.events {
                let Event::Rotation(tx) = event else {
                    continue;
                };
                let unsigned = tx.transaction.unsigned();
                let root = entry.header.header().payload_root;
                let included = verify_payload(&tx.transaction.id().0, &tx.path, &root);
                let possessed = match &unsigned.operation {
                    Operation::ValidatorUpdate(u) => {
                        let digest =
                            proof_digest(u.role, &unsigned.sender, unsigned.nonce, &u.key.key);
                        let message = scope.message(SigningTag::Proof(u.role), &digest);
                        verify_outcome(
                            &POLICY,
                            InputKind::Transaction,
                            &u.key.key,
                            &message,
                            &u.key.proof,
                        ) == VerifyOutcome::Accepted
                    }
                    _ => false,
                };
                let authorized = (proof.keys.iter())
                    .filter(|key| address_of_key(key) == unsigned.sender)
                    .any(|key| {
                        let by = Authentication::Key(key.clone());
                        tx.transaction.verify_witness(&by, &scope, &POLICY).is_ok()
                    });
                updates.push(included && possessed && authorized);
            }
            judged.push(updates);
        }
        signed_by.push(signers);
        auth.push(judged);
    }
    Some(json!({ "signed_by": signed_by, "auth": auth }))
}

/// One saved answer of the fetch's index.
struct Saved {
    file: String,
    height: u32,
    hop: u64,
}

/// One answer's verdicts.
#[derive(Default)]
struct Row {
    file: String,
    rust: String,
    cause: Option<&'static str>,
    reference: String,
    finalizing: Option<u32>,
    reference_finalizing: Option<u64>,
    route: Option<u64>,
}

impl Row {
    fn refused(file: &str, why: &str) -> Row {
        Row {
            file: file.to_owned(),
            rust: why.to_owned(),
            reference: why.to_owned(),
            ..Row::default()
        }
    }

    fn json(&self) -> Value {
        json!({ "file": self.file, "rust": self.rust, "rust_cause": self.cause,
            "reference": self.reference, "finalizing_height": self.finalizing,
            "reference_finalizing_height": self.reference_finalizing,
            "route_finalizing_height": self.route })
    }
}

/// The Rust verdict of the answer saved as `saved`, and the reference's input for it when the
/// proof's bytes could be read.
fn judge_answer(facts: &Facts, saved: &Saved, raw: &[u8]) -> (Row, Option<Value>) {
    let file = saved.file.as_str();
    let Ok(answer) = serde_json::from_slice::<Value>(raw) else {
        return (Row::refused(file, "not_json"), None);
    };
    let Some(proof) = answer["proof"].as_str() else {
        return (Row::refused(file, "no_proof"), None);
    };
    if answer["final"] != json!(true) {
        return (Row::refused(file, "no_proof"), None);
    }
    let genesis =
        json!({ "index": facts.point.height, "hash": hex(facts.point.block_id.as_bytes()) });
    if saved.hop > 0 {
        return (Row::refused(file, "trusted_not_derivable"), None);
    }
    if answer["trusted"] != genesis {
        return (Row::refused(file, "trust_mismatch"), None);
    }
    let named = (
        answer["target"]["index"].as_u64(),
        answer["target"]["hash"].as_str().and_then(unhex),
    );
    let id = match named {
        (Some(index), Some(hash)) if index == u64::from(saved.height) && hash.len() == 32 => {
            let mut id = [0u8; 32];
            id.copy_from_slice(&hash);
            id
        }
        _ => return (Row::refused(file, "target_mismatch"), None),
    };
    let Some(bytes) = unhex(proof) else {
        return (Row::refused(file, "bad_hex"), None);
    };
    let successor = answer["successor"] == json!(true);
    let target = Target {
        height: saved.height,
        id: BlockId::from_bytes(id),
    };
    let route = answer["finalizing_index"].as_u64();
    let checked = verify(
        &bytes,
        &facts.point,
        &facts.chain,
        &facts.params,
        target,
        &POLICY,
        successor,
    );
    let mut row = Row {
        file: file.to_owned(),
        route,
        ..Row::default()
    };
    match checked {
        Err(refusal) => {
            row.rust = refusal.code.code().to_owned();
            row.cause = refusal.cause.map(heartwood_finality::proof::Cause::code);
            "not_judged".clone_into(&mut row.reference);
            (row, None)
        }
        Ok(Verified {
            finalizing_height,
            successor: next,
            ..
        }) => {
            row.finalizing = Some(finalizing_height);
            if route.is_some_and(|r| r != u64::from(finalizing_height)) {
                "finalizing_index_differs".clone_into(&mut row.rust);
            } else if successor && next.is_none() {
                "successor_missing".clone_into(&mut row.rust);
            } else {
                "ok".clone_into(&mut row.rust);
            }
            let input = verdicts(&facts.chain, &bytes).map(|v| {
                json!({
                    "answer": answer, "successor": successor, "verdicts": v,
                    "binding": { "chain_id": facts.chain.chain_id, "genesis": hex(&facts.chain.genesis_hash) },
                    "params": { "seats": facts.params.finality.seats,
                        "threshold": facts.params.finality.threshold,
                        "reach": facts.params.finality.reach,
                        "round_slots": facts.params.finality.round_slots,
                        "election_check_rounds": facts.params.finality.election_check_rounds,
                        "block_time": facts.params.block_time },
                    "trust": trust_of(&facts.point),
                    "rust_successor": next.as_ref().map(trust_of),
                })
            });
            (row, input)
        }
    }
}

/// The reference's verdicts on `inputs`, one per input, from `python3 -m finality_ref real-answer`.
fn judged_by_the_reference(inputs: &[Value]) -> Res<Vec<Value>> {
    let python = std::env::var("N1_PYTHON")
        .ok()
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "python3".to_owned());
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../finality-ref");
    let mut child = Command::new(&python)
        .args(["-B", "-m", "finality_ref", "real-answer"])
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("cannot start {python}: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("the reference has no stdin")?;
    let lines: Vec<String> = inputs.iter().map(Value::to_string).collect();
    let writer = std::thread::spawn(move || {
        for line in lines {
            if writeln!(stdin, "{line}").is_err() {
                break;
            }
        }
    });
    let output = child
        .wait_with_output()
        .map_err(|e| format!("the reference did not finish: {e}"))?;
    writer
        .join()
        .map_err(|_| "the writer to the reference failed".to_owned())?;
    if !output.status.success() {
        return Err(format!("the reference ended with {}", output.status));
    }
    let text =
        String::from_utf8(output.stdout).map_err(|_| "the reference's answer is not text")?;
    let verdicts: Vec<Value> = text
        .lines()
        .map(|line| {
            serde_json::from_str(line).map_err(|e| format!("a verdict that is not JSON: {e}"))
        })
        .collect::<Res<_>>()?;
    if verdicts.len() != inputs.len() {
        return Err(format!(
            "the reference gave {} verdicts for {} answers",
            verdicts.len(),
            inputs.len()
        ));
    }
    Ok(verdicts)
}

/// The saved answers of the fetch's index in `proofs`, in the order of the index.
fn saved_of(proofs: &Path) -> Res<Vec<Saved>> {
    let text = std::fs::read(proofs.join("index.json"))
        .map_err(|e| format!("cannot read {}/index.json: {e}", proofs.display()))?;
    let index: Value = serde_json::from_slice(&text).map_err(|e| format!("index.json: {e}"))?;
    index["entries"]
        .as_array()
        .ok_or("index.json has no entries")?
        .iter()
        .map(|e| {
            Ok(Saved {
                file: e["file"].as_str().ok_or("an entry has no file")?.to_owned(),
                height: e["height"]
                    .as_u64()
                    .and_then(|h| u32::try_from(h).ok())
                    .ok_or("an entry has no height")?,
                hop: e["hop"].as_u64().unwrap_or(0),
            })
        })
        .collect()
}

/// Judge every answer saved in `proofs` against `facts`: the rows, in the order of the index.
pub fn judge_dir(facts: &Facts, proofs: &Path) -> Res<Vec<Value>> {
    heartwood_primitives::mldsa::selftest::run().map_err(|e| format!("the self-test: {e:?}"))?;
    let (mut rows, mut inputs, mut at) = (Vec::new(), Vec::new(), Vec::new());
    for saved in saved_of(proofs)? {
        let raw = std::fs::read(proofs.join(&saved.file));
        let (row, input) = match raw {
            Ok(raw) => judge_answer(facts, &saved, &raw),
            Err(_) => (Row::refused(&saved.file, "unreadable"), None),
        };
        if let Some(input) = input {
            at.push(rows.len());
            inputs.push(input);
        }
        rows.push(row);
    }
    // With `HEARTWOOD_PROOF_REAL_DUMP` naming a file, the reference's inputs are written there, one
    // per line, so that its side can be run by hand (`python3 -m finality_ref real-answer`).
    if let Some(path) = std::env::var_os("HEARTWOOD_PROOF_REAL_DUMP").filter(|p| !p.is_empty()) {
        let text: Vec<String> = inputs.iter().map(Value::to_string).collect();
        std::fs::write(&path, text.join("\n") + "\n")
            .map_err(|e| format!("cannot write {}: {e}", Path::new(&path).display()))?;
    }
    let verdicts = if inputs.is_empty() {
        Vec::new()
    } else {
        judged_by_the_reference(&inputs)?
    };
    for ((slot, verdict), input) in at.into_iter().zip(&verdicts).zip(&inputs) {
        let row = rows.get_mut(slot).ok_or("a verdict without an answer")?;
        let ok = verdict["ok"] == json!(true);
        row.reference = if ok {
            "ok".to_owned()
        } else {
            verdict["reason"].as_str().unwrap_or("refused").to_owned()
        };
        row.reference_finalizing = verdict["finalizing_height"].as_u64();
        // The successor point, when one was asked for, is the one the production verifier gave.
        if ok
            && input["successor"] == json!(true)
            && verdict["successor"] != input["rust_successor"]
        {
            "successor_differs".clone_into(&mut row.reference);
        }
    }
    Ok(rows.iter().map(Row::json).collect())
}

/// The `proof-real` command.
pub fn main(args: &[String]) -> ExitCode {
    match run(args) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("finality proof-real: {message}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[String]) -> Res<ExitCode> {
    let (mut dir, mut crypto, mut out) = (None::<PathBuf>, None::<PathBuf>, None::<PathBuf>);
    let mut network = "devnet".to_owned();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(ExitCode::SUCCESS);
            }
            "--dir" => dir = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--crypto" => crypto = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--network" => network.clone_from(it.next().ok_or(USAGE)?),
            "--out" => out = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            _ => return Err(USAGE.into()),
        }
    }
    let dir = dir.ok_or(USAGE)?;
    let proofs = dir.join("evidence/proofs");
    let crypto = crypto.unwrap_or_else(|| dir.join("devnet/node1/config/crypto"));
    let out = out.unwrap_or_else(|| proofs.join("verdict.json"));
    let facts = facts_of(&network, &crypto)?;
    let rows = judge_dir(&facts, &proofs)?;
    let (mut tally, mut shown): (BTreeMap<String, usize>, usize) = (BTreeMap::new(), 0);
    for row in &rows {
        let (rust, reference) = (row["rust"].as_str(), row["reference"].as_str());
        if (rust, reference) != (Some("ok"), Some("ok")) {
            shown += 1;
            if shown <= 5 {
                println!(
                    "proof-real: {} rust {rust:?} reference {reference:?}",
                    row["file"]
                );
            }
        }
        *tally.entry(rust.unwrap_or("").to_owned()).or_default() += 1;
    }
    let text =
        serde_json::to_string(&json!({ "format": "heartwood-proof-verdicts/1", "answers": rows }))
            .map_err(|e| e.to_string())?;
    std::fs::write(&out, text).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    println!(
        "proof-real: {} answer(s) judged, {} not ok on both sides; Rust verdicts {tally:?}; wrote {}",
        rows.len(),
        shown,
        out.display()
    );
    Ok(ExitCode::SUCCESS)
}
