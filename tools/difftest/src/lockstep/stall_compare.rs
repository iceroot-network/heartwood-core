//! `difftest finality compare stall`: the stall rule of `heartwood-finality` (docs/finality.md
//! section 13) against the finality reference's (`finality_ref.stall` over `finality_ref.tally`) on
//! abstract chains whose stalls pass the pause threshold, at the public thresholds (the alert at 4
//! rounds, the pause at 24).
//!
//! A chain is drawn from a seed: 4, 7, 10 or 53 seats; two to four rounds in which every validator
//! forges; a stall of 26 to 40 rounds in which `N - T + 1` validators forge nothing; four rounds in
//! which every validator forges again. The fields are an honest forger's and each block is in the
//! round of its place in the chain; the anchor (height 0) is in round 1. After every header both
//! sides answer the level the block was judged under (its own round against the record after its
//! parent) and the round and the height of the last advance of the finalized height after it. The
//! draws of `compare abstract` are not touched. Nothing here starts a network or alters a byte.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use heartwood_crypto::blocks::BlockId;
use heartwood_finality::stall::{LastAdvance, level};
use heartwood_finality::{HeaderVotes, Params, Tally, threshold};
use serde_json::{Value, json};

use super::finality_cmd::{Chain, Step, account};
use crate::n1::Res;
use crate::n1::rng::Rng;

/// What one side answers after a header: the level the block was judged under, and the round and
/// the height of the last advance after it.
pub type StallStep = (String, u32, u32);

fn shuffled(rng: &mut Rng, mut v: Vec<u32>) -> Vec<u32> {
    for i in (1..v.len()).rev() {
        let j = rng.below(i as u64 + 1) as usize;
        v.swap(i, j);
    }
    v
}

fn header(t: &Tally, producer: u32, mhpf: u32, mhp: u32) -> HeaderVotes {
    HeaderVotes {
        height: t.tip().wrapping_add(1),
        producer: account(producer),
        max_height_previously_forged: mhpf,
        max_height_prevoted: mhp,
        block_id: BlockId::from_bytes([0; 32]),
    }
}

/// Stall chain `index` of the batch `seed` (see the module documentation).
pub fn stall_chain(seed: &str, index: usize) -> Res<Chain> {
    let mut rng = Rng::new(&format!("finality-compare/{seed}/{index}/stall"));
    let seats: u8 = [4u8, 7, 10, 53][rng.below(4) as usize];
    let params = if seats == 53 {
        Params::iceroot()
    } else {
        Params::scaled(seats)
    };
    let n = u32::from(seats);
    let t = u32::from(threshold(seats));
    let healthy = rng.between(2, 4) as u32;
    let stalled = rng.between(26, 40) as u32;
    let stopped: Vec<u32> = (rng.distinct(u64::from(n), (n - t + 1) as usize))
        .into_iter()
        .map(|v| v as u32)
        .collect();
    let members: Vec<u32> = (0..n).collect();
    let accounts: Vec<_> = members.iter().map(|m| account(*m)).collect();
    let mut tally = Tally::anchored(&params, 0, &accounts).map_err(|e| e.to_string())?;
    let mut last: BTreeMap<u32, u32> = BTreeMap::new();
    let (mut steps, mut rounds) = (Vec::new(), Vec::new());
    for r in 0..healthy + stalled + 4 {
        let in_stall = r >= healthy && r < healthy + stalled;
        for v in shuffled(&mut rng, members.clone()) {
            if in_stall && stopped.contains(&v) {
                continue;
            }
            let h = tally.tip() + 1;
            let mhpf = last.get(&v).copied().unwrap_or(0);
            let mhp = tally.expected_max_height_prevoted();
            tally
                .apply(&header(&tally, v, mhpf, mhp))
                .map_err(|e| format!("stall chain {index}: {e}"))?;
            last.insert(v, h);
            steps.push(Step::Apply {
                producer: v,
                mhpf,
                mhp,
            });
            rounds.push(r + 1);
        }
    }
    Ok(Chain {
        name: format!("stall-{seed}-{index}"),
        params,
        anchor: 0,
        members,
        steps,
        rounds,
    })
}

/// The Rust side: after every header, the level the block was judged under and the record after
/// it, from the crate's tally and the crate's stall rule.
pub fn run_rust_stall(chain: &Chain) -> Res<Vec<StallStep>> {
    let members: Vec<_> = chain.members.iter().map(|m| account(*m)).collect();
    let mut t = Tally::anchored(&chain.params, chain.anchor, &members)
        .map_err(|e| format!("{}: anchored: {e}", chain.name))?;
    let mut record = LastAdvance::at_anchor(1, chain.anchor);
    let mut rounds = chain.rounds.iter();
    let mut out = Vec::new();
    for step in &chain.steps {
        let Step::Apply {
            producer,
            mhpf,
            mhp,
        } = *step
        else {
            return Err(format!("{}: a stall chain has no seat change", chain.name));
        };
        let round = *rounds.next().ok_or("a header without a round")?;
        let judged = level(record.rounds_to(round), &chain.params);
        let before = t.finalized_height();
        let height = t.tip() + 1;
        t.apply(&header(&t, producer, mhpf, mhp))
            .map_err(|e| format!("{}: {e}", chain.name))?;
        record = record.after_block(round, height, t.finalized_height() > before);
        out.push((judged.name().to_owned(), record.round, record.height));
    }
    Ok(out)
}

fn checker() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lockstep/stall_compare.py")
}

/// The request of `chain` for the reference: its parameters, anchor, members, headers and rounds.
pub fn stall_request(chain: &Chain) -> Value {
    let steps: Vec<Value> = (chain.steps.iter())
        .filter_map(|s| match *s {
            Step::Apply {
                producer,
                mhpf,
                mhp,
            } => Some(json!([producer, mhpf, mhp])),
            Step::Seat { .. } => None,
        })
        .collect();
    let p = &chain.params;
    json!({
        "name": chain.name,
        "params": {"seats": p.seats, "reach": p.reach, "round_slots": p.round_slots,
                   "alert": p.stall_alert_rounds, "pause": p.stall_pause_rounds},
        "anchor": chain.anchor,
        "members": chain.members,
        "headers": steps,
        "rounds": chain.rounds,
    })
}

/// The reference's side of `request`.
pub fn run_reference_stall(request: &Value) -> Res<Vec<StallStep>> {
    let python = std::env::var("N1_PYTHON")
        .ok()
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "python3".to_owned());
    let mut child = Command::new(&python)
        .args(["-I", "-B"])
        .arg(checker())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("cannot start {python}: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("the reference has no stdin")?
        .write_all(request.to_string().as_bytes())
        .map_err(|e| format!("cannot write to the reference: {e}"))?;
    let output = child
        .wait_with_output()
        .map_err(|e| format!("the reference did not finish: {e}"))?;
    let answer: Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("the reference's answer is not JSON: {e}"))?;
    if answer["ok"] != json!(true) {
        return Err(format!("the reference failed: {}", answer["errors"]));
    }
    let n = |v: &Value| v.as_u64().and_then(|x| u32::try_from(x).ok());
    (answer["steps"].as_array().ok_or("no steps")?.iter())
        .map(|s| match (s[0].as_str(), n(&s[1]), n(&s[2])) {
            (Some(l), Some(r), Some(h)) => Ok((l.to_owned(), r, h)),
            _ => Err(format!("an answer that is not a step: {s}")),
        })
        .collect()
}

/// The steps where the two sides differ, one line each (at most five, then a count).
pub fn stall_differences(rust: &[StallStep], reference: &[StallStep]) -> Vec<String> {
    let mut out = Vec::new();
    if rust.len() != reference.len() {
        out.push(format!(
            "{} steps on the Rust side, {} on the reference's",
            rust.len(),
            reference.len()
        ));
    }
    let differing: Vec<usize> = (0..rust.len().min(reference.len()))
        .filter(|i| rust[*i] != reference[*i])
        .collect();
    for i in differing.iter().take(5) {
        out.push(format!(
            "header {i}: Rust {:?}, reference {:?}",
            rust[*i], reference[*i]
        ));
    }
    if differing.len() > 5 {
        out.push(format!("{} more", differing.len() - 5));
    }
    out
}

/// Compare `chain` on both sides; `Ok(summary)` when they agree after every header and the chain
/// reached the pause.
pub fn compare_stall(chain: &Chain) -> Res<String> {
    let rust = run_rust_stall(chain)?;
    let reference = run_reference_stall(&stall_request(chain))?;
    let diff = stall_differences(&rust, &reference);
    if !diff.is_empty() {
        return Err(diff.join("; "));
    }
    let count = |name: &str| rust.iter().filter(|s| s.0 == name).count();
    let paused = count("paused");
    if paused == 0 {
        return Err(format!("{}: the chain never reached the pause", chain.name));
    }
    let last = rust.last().ok_or("an empty chain")?;
    Ok(format!(
        "{} seats, {} headers: {} judged ok, {} stalled, {paused} paused; the last advance at height {} in round {}",
        chain.params.seats,
        rust.len(),
        count("ok"),
        count("stalled"),
        last.2,
        last.1
    ))
}
