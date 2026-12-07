//! `difftest finality compare`: the tally of `heartwood-finality` against the finality reference's
//! (`tools/finality-ref`) at every height of a chain.
//!
//! ```text
//! difftest finality compare run      [--file F]... [--dir D] [--fields header|honest|both] [--reach W]
//! difftest finality compare batch    --count N --rounds R --seed S [--fields header|honest|both] [--reach W]
//! difftest finality compare abstract --count N --seed S
//! difftest finality compare gate     --count N --seed S [--cadence C]
//! difftest finality compare stall    --count N --seed S
//! difftest finality compare twotip   [--plan F]... [--dir D]
//! difftest finality compare partition --rounds R --split-rounds S --count N --seed S
//! ```
//!
//! `run` and `batch` make lockstep chains by slot with the producer of `difftest fin-lockstep` (the
//! scenario files of `scenarios/fin`, or `N` chains of `R` rounds drawn from a seed as
//! `fin-lockstep batch` draws them; more than 5 rounds are refused before an engine starts). The
//! genesis block is the anchor and every block after it is a header of the tally, by the producer's
//! genesis position; the seated set of each round is the one the run read at the round's first
//! block, and a change of it is a seat change at that block. `--fields header` (the default) feeds
//! the tally the two finality fields the stored header carries; `--fields honest` feeds it the
//! values an honest forger writes (`MHPF` its previous height on this chain, `MHP` the expected
//! prevoted height), so that the floor walk and rule 2 are exercised before the forger fills the
//! fields; `--fields both` compares the chain both ways. `--reach W` sets the implied-vote reach (a test value, as gate A2's sticky-height chains
//! use 53).
//!
//! `abstract` draws `N` abstract chains (4, 7, 10 or 53 seats; offline and stopped validators,
//! missed slots, branch switches, Byzantine producers, low previous forged heights, stalls longer
//! than the reach, a stall whose end lands on the reach, seat changes at round starts with new
//! accounts and returning ones) without any block.
//!
//! `gate` draws `N` set-change worlds (`gate_world.rs`) with an election check every `C` rounds (24
//! by default) and compares, world by world, the output of the driver built on the crate's tally and
//! set-change functions with the reference's `run_world`; evidence is drawn in any round, both
//! sides applying a round's evidence after its check, as the specification says.
//!
//! `stall` draws `N` abstract chains whose stall passes the pause threshold and compares the stall
//! rule after every header ([`super::stall_compare`]).
//!
//! `twotip` runs the two-tip plans (`scenarios/fin-twotip`, format `heartwood-fin-twotip/1`) at the
//! header level and `partition` draws `N` chains of `R` rounds whose validators are split in two for
//! `S` rounds from round 2, each through a node's view of the held tree on both sides
//! ([`super::tree`]): the tally of each branch, rules 1 to 3, the pairs and the evidence predicate,
//! the fork choice, the demotion and the re-selection, compared record by record.
//!
//! The Rust side applies every step, takes the last steps back and applies them again, and must
//! land on the same state. The reference's side runs `finality_compare.py`. After every step the
//! two must agree on the finalized height, the expected prevoted height, the full state digest of
//! finality.md section 6.1 and whether the header carried the expected prevoted height. Nothing
//! here starts a network, a server or a devnet.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use heartwood_crypto::blocks::BlockId;
use heartwood_finality::{HeaderVotes, Params, Tally, threshold};
use heartwood_primitives::Address;
use serde_json::{Value, json};

use super::fin_cmd::drawn_plan;
use super::fin_scenario::{FinScenario, engines_of, load_dir, scenario_dir};
use super::id::Engine;
use super::slots::{MAX_ROUNDS, SlotRun, run_slots};
use crate::n1::Res;
use crate::n1::bridge::Bridge;
use crate::n1::rng::Rng;

const USAGE: &str = "usage: difftest finality compare run [--file F]... [--dir D] [--fields header|honest|both] [--reach W] | batch --count N --rounds R --seed S [--fields header|honest|both] [--reach W] | abstract --count N --seed S | gate --count N --seed S [--cadence C] | stall --count N --seed S | twotip [--plan F]... [--dir D] | partition --rounds R --split-rounds S --count N --seed S | proof --count N --seed S; difftest finality proof-real --dir RUN [--crypto DIR] [--out FILE] (the proofs a relay served, judged in Rust and by the reference)";

/// The steps of the last part of a chain the Rust side takes back and applies again.
const REVERT_TAIL: usize = 20;

/// Where the tally's two finality fields come from on a lockstep chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fields {
    /// As the stored header carries them.
    Header,
    /// As an honest forger writes them: its previous height on this chain, the expected height.
    Honest,
}

/// One step of a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The header at the next height.
    Apply {
        /// The producer's number.
        producer: u32,
        /// `MHPF`.
        mhpf: u32,
        /// `MHP`.
        mhp: u32,
    },
    /// One seated validator replaced at a round start.
    Seat {
        /// The leaving validator.
        leaving: u32,
        /// The entering validator.
        entering: u32,
        /// The first height the entering one votes from.
        first_height: u32,
    },
}

/// A chain to compare.
#[derive(Debug, Clone)]
pub struct Chain {
    /// The name in the report.
    pub name: String,
    /// The parameters.
    pub params: Params,
    /// The anchor height.
    pub anchor: u32,
    /// The validators seated from the anchor, by number.
    pub members: Vec<u32>,
    /// The steps, in order.
    pub steps: Vec<Step>,
    /// The round of each `Apply` step's block, when the chain has rounds.
    pub rounds: Vec<u32>,
}

/// What one side holds after a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct After {
    /// The finalized height.
    pub finalized: u32,
    /// The expected prevoted height.
    pub expected: u32,
    /// The state digest (finality.md section 6.1), hex.
    pub digest: String,
    /// Whether the step's header carried the expected prevoted height (a seat change: true).
    pub mhp_ok: bool,
}

/// The account that stands for validator `id` in the crate's tally: the last four bytes hold `id`
/// big-endian, so the account order is the order of the numbers.
pub fn account(id: u32) -> Address {
    let mut b = [0u8; 32];
    if let Some(tail) = b.get_mut(28..) {
        tail.copy_from_slice(&id.to_be_bytes());
    }
    Address::from_bytes(b)
}

fn id_of(a: &Address) -> Option<u32> {
    let b = a.as_bytes();
    if b.get(..28)?.iter().any(|x| *x != 0) {
        return None;
    }
    Some(u32::from_be_bytes(b.get(28..)?.try_into().ok()?))
}

fn hex(bytes: &[u8]) -> String {
    heartwood_primitives::hex::encode(bytes)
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

fn after(t: &Tally, mhp_ok: bool) -> Res<After> {
    Ok(After {
        finalized: t.finalized_height(),
        expected: t.expected_max_height_prevoted(),
        digest: hex(&t
            .vector_digest(id_of)
            .ok_or("a validator without a number")?),
        mhp_ok,
    })
}

/// The Rust side: the state after every step, after the last steps were taken back and applied
/// again (which must land on the same states).
pub fn run_rust(chain: &Chain) -> Res<Vec<After>> {
    let members: Vec<Address> = chain.members.iter().map(|m| account(*m)).collect();
    let mut t = Tally::anchored(&chain.params, chain.anchor, &members)
        .map_err(|e| format!("{}: anchored: {e}", chain.name))?;
    let mut states = vec![t.clone()];
    let mut undos = Vec::new();
    let mut out = Vec::new();
    for (i, step) in chain.steps.iter().enumerate() {
        let (undo, ok) = match *step {
            Step::Apply {
                producer,
                mhpf,
                mhp,
            } => {
                let ok = t.mhp_is_expected(mhp);
                (t.apply(&header(&t, producer, mhpf, mhp)), ok)
            }
            Step::Seat {
                leaving,
                entering,
                first_height,
            } => (
                t.seat_change(account(leaving), account(entering), first_height),
                true,
            ),
        };
        undos.push(undo.map_err(|e| format!("{}: step {i}: {e}", chain.name))?);
        out.push(after(&t, ok)?);
        states.push(t.clone());
    }
    let k = REVERT_TAIL.min(undos.len());
    for _ in 0..k {
        let u = undos.pop().ok_or("an undo record")?;
        t.revert(u)
            .map_err(|e| format!("{}: revert: {e}", chain.name))?;
    }
    if states.get(chain.steps.len() - k) != Some(&t) {
        return Err(format!(
            "{}: the state after taking back {k} steps is not the state before them",
            chain.name
        ));
    }
    for step in &chain.steps[chain.steps.len() - k..] {
        match *step {
            Step::Apply {
                producer,
                mhpf,
                mhp,
            } => t.apply(&header(&t, producer, mhpf, mhp)).map(|_| ()),
            Step::Seat {
                leaving,
                entering,
                first_height,
            } => t
                .seat_change(account(leaving), account(entering), first_height)
                .map(|_| ()),
        }
        .map_err(|e| format!("{}: reapply: {e}", chain.name))?;
    }
    if states.last() != Some(&t) {
        return Err(format!(
            "{}: applying the {k} steps again does not give the same state",
            chain.name
        ));
    }
    Ok(out)
}

fn checker() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lockstep/finality_compare.py")
}

/// The request of `chains` for the reference.
pub fn reference_request(chains: &[Chain]) -> Value {
    let chains: Vec<Value> = chains
        .iter()
        .map(|c| {
            let steps: Vec<Value> = c
                .steps
                .iter()
                .map(|s| match *s {
                    Step::Apply {
                        producer,
                        mhpf,
                        mhp,
                    } => json!(["apply", producer, mhpf, mhp]),
                    Step::Seat {
                        leaving,
                        entering,
                        first_height,
                    } => json!(["seat", leaving, entering, first_height]),
                })
                .collect();
            json!({
                "name": c.name,
                "params": {"seats": c.params.seats, "reach": c.params.reach, "round_slots": c.params.round_slots},
                "anchor": c.anchor,
                "members": c.members,
                "steps": steps,
            })
        })
        .collect();
    json!({ "chains": chains })
}

/// The reference's side of `request`: per chain, the state after every step, or the reason it
/// refused a step (which ends that chain).
pub fn run_reference(request: &Value) -> Res<Vec<Vec<Result<After, String>>>> {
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
    let chains = answer["chains"].as_array().ok_or("no chains")?;
    chains
        .iter()
        .map(|c| {
            c["steps"]
                .as_array()
                .ok_or_else(|| "no steps".to_owned())
                .map(|steps| {
                    steps
                        .iter()
                        .map(|s| {
                            if s[0] == json!("refused") {
                                return Err(s[1].as_str().unwrap_or("").to_owned());
                            }
                            let n = |v: &Value| v.as_u64().and_then(|x| u32::try_from(x).ok());
                            match (n(&s[0]), n(&s[1]), s[2].as_str(), s[3].as_bool()) {
                                (Some(f), Some(e), Some(d), Some(ok)) => Ok(After {
                                    finalized: f,
                                    expected: e,
                                    digest: d.to_owned(),
                                    mhp_ok: ok,
                                }),
                                _ => Err(format!("an answer that is not a state: {s}")),
                            }
                        })
                        .collect()
                })
        })
        .collect()
}

/// The differences of the two sides, one line each (at most a few, then a count).
pub fn differences(
    chain: &Chain,
    rust: &[After],
    reference: &[Result<After, String>],
) -> Vec<String> {
    let mut out = Vec::new();
    if rust.len() != reference.len() {
        out.push(format!(
            "{} steps on the Rust side, {} on the reference's",
            rust.len(),
            reference.len()
        ));
    }
    let mut more = 0usize;
    for (i, (r, p)) in rust.iter().zip(reference).enumerate() {
        let line = match p {
            Err(reason) => Some(format!("step {i}: the reference refused it: {reason}")),
            Ok(p) if p != r => Some(format!(
                "step {i} ({}): Rust finalized {} expected {} mhp_ok {} digest {}; reference finalized {} expected {} mhp_ok {} digest {}",
                step_text(chain.steps.get(i)),
                r.finalized,
                r.expected,
                r.mhp_ok,
                r.digest,
                p.finalized,
                p.expected,
                p.mhp_ok,
                p.digest
            )),
            Ok(_) => None,
        };
        if let Some(line) = line {
            if out.len() < 5 {
                out.push(line);
            } else {
                more += 1;
            }
        }
    }
    if more > 0 {
        out.push(format!("and {more} more steps differ"));
    }
    out
}

fn step_text(step: Option<&Step>) -> String {
    match step {
        Some(Step::Apply {
            producer,
            mhpf,
            mhp,
        }) => format!("header by {producer}, MHPF {mhpf}, MHP {mhp}"),
        Some(Step::Seat {
            leaving,
            entering,
            first_height,
        }) => format!("seat change {leaving} to {entering} from {first_height}"),
        None => "no step".to_owned(),
    }
}

/// What a compared chain shows: the heights compared, where the first finalization above the
/// anchor landed, the rounds after it in which the finalized height did not move, and the headers
/// whose MHP was not the expected one.
pub fn summary(chain: &Chain, rust: &[After]) -> String {
    let headers: Vec<&After> = chain
        .steps
        .iter()
        .zip(rust)
        .filter(|(s, _)| matches!(s, Step::Apply { .. }))
        .map(|(_, a)| a)
        .collect();
    let first = headers
        .iter()
        .position(|a| a.finalized > chain.anchor)
        .map(|i| {
            (
                headers.get(i).map_or(0, |a| a.finalized),
                chain.anchor + 1 + i as u32,
            )
        });
    let bad = headers.iter().filter(|a| !a.mhp_ok).count();
    let last = headers.last().map_or(chain.anchor, |a| a.finalized);
    let mut text = format!(
        "{} heights compared, finalized {} at tip {}",
        headers.len(),
        last,
        chain.anchor + headers.len() as u32
    );
    match first {
        Some((f, at)) => text.push_str(&format!(", first finalized height {f} at height {at}")),
        None => text.push_str(", nothing finalized above the anchor"),
    }
    if !chain.rounds.is_empty()
        && let Some((_, at)) = first
    {
        let mut stuck = Vec::new();
        let mut by_round: std::collections::BTreeMap<u32, (u32, u32)> = Default::default();
        for (i, (a, r)) in headers.iter().zip(&chain.rounds).enumerate() {
            if chain.anchor + 1 + i as u32 <= at {
                continue;
            }
            let e = by_round.entry(*r).or_insert((u32::MAX, 0));
            e.0 = e.0.min(a.finalized);
            e.1 = e.1.max(a.finalized);
        }
        let mut prev_max = None;
        for (r, (_, hi)) in &by_round {
            if prev_max.is_some_and(|p| *hi <= p) {
                stuck.push(*r);
            }
            prev_max = Some(*hi);
        }
        if stuck.is_empty() {
            text.push_str(", finalized height advanced in every later round");
        } else {
            text.push_str(&format!(", rounds without an advance {stuck:?}"));
        }
    }
    text.push_str(&format!(", {bad} headers without the expected MHP"));
    text
}

/// The chain of a lockstep run: the genesis block is the anchor, every later block a header.
pub fn chain_of_run(run: &SlotRun, fields: Fields, params: &Params) -> Res<Chain> {
    let first_round = run
        .blocks
        .first()
        .map(|b| b.round)
        .ok_or("a run with no block")?;
    let mut seated: Vec<u32> = run
        .seating
        .get(&first_round)
        .ok_or("the first round's seating")?
        .seated
        .clone();
    seated.sort_unstable();
    let members = seated.clone();
    let mut honest = Tally::anchored(
        params,
        1,
        &members.iter().map(|m| account(*m)).collect::<Vec<_>>(),
    )
    .map_err(|e| e.to_string())?;
    let mut last_own: std::collections::BTreeMap<u32, u32> = Default::default();
    let mut steps = Vec::new();
    let mut rounds = Vec::new();
    for (i, b) in run.blocks.iter().enumerate() {
        if b.opens && b.round != first_round {
            let mut next = run
                .seating
                .get(&b.round)
                .ok_or_else(|| format!("the seating of round {}", b.round))?
                .seated
                .clone();
            next.sort_unstable();
            let leaving: Vec<u32> = seated
                .iter()
                .filter(|v| !next.contains(v))
                .copied()
                .collect();
            let entering: Vec<u32> = next
                .iter()
                .filter(|v| !seated.contains(v))
                .copied()
                .collect();
            if leaving.len() != entering.len() {
                return Err(format!(
                    "round {}: the seated set changed its size",
                    b.round
                ));
            }
            for (l, e) in leaving.into_iter().zip(entering) {
                steps.push(Step::Seat {
                    leaving: l,
                    entering: e,
                    first_height: b.height,
                });
                honest
                    .seat_change(account(l), account(e), b.height)
                    .map_err(|x| x.to_string())?;
            }
            seated = next;
        }
        let bytes = run
            .stored
            .blocks
            .get(i)
            .and_then(|block| block.get(..249))
            .ok_or_else(|| format!("the stored header of height {}", b.height))?;
        let u32_at = |o: usize| -> Res<u32> {
            Ok(u32::from_le_bytes(
                bytes
                    .get(o..o + 4)
                    .and_then(|s| s.try_into().ok())
                    .ok_or("a header field")?,
            ))
        };
        if u32_at(5)? != b.height {
            return Err(format!(
                "the stored header at {} names another height",
                b.height
            ));
        }
        if let Some(address) = run.stored.accounts.get(&format!("v{}", b.producer))
            && hex(bytes.get(177..209).ok_or("the producer field")?) != *address
        {
            return Err(format!(
                "the stored header at {} names another producer than v{}",
                b.height, b.producer
            ));
        }
        let (mhpf, mhp) = match fields {
            Fields::Header => (u32_at(209)?, u32_at(213)?),
            Fields::Honest => (
                last_own.get(&b.producer).copied().unwrap_or(0),
                honest.expected_max_height_prevoted(),
            ),
        };
        honest
            .apply(&header(&honest, b.producer, mhpf, mhp))
            .map_err(|e| format!("height {}: {e}", b.height))?;
        last_own.insert(b.producer, b.height);
        steps.push(Step::Apply {
            producer: b.producer,
            mhpf,
            mhp,
        });
        rounds.push(b.round);
    }
    Ok(Chain {
        name: run.name.clone(),
        params: *params,
        anchor: 1,
        members,
        steps,
        rounds,
    })
}

fn shuffled(rng: &mut Rng, mut v: Vec<u32>) -> Vec<u32> {
    for i in (1..v.len()).rev() {
        let j = rng.below(i as u64 + 1) as usize;
        v.swap(i, j);
    }
    v
}

fn params_of(seats: u8) -> Params {
    if seats == 53 {
        Params::iceroot()
    } else {
        Params::scaled(seats)
    }
}

/// A stall whose end lands on the reach: a set `A` of `N - T + 1` validators stops after the first
/// round; the other `T - 1` forge one to three rounds, one of them (`B`) forges the last block of
/// that phase at height `L`, and the other `T - 2` forge exactly `W` blocks more. A validator of
/// `A` then returns at `L + W + 1`, with its latest block older than the reach: height `L` is the
/// one just below its reach and holds `T - 1` prevotes, the heights above it fewer, so only the
/// reach keeps the returning header's prevote from lifting the expected prevoted height to `L`.
/// Everyone forges two rounds more. Honest fields throughout.
fn return_at_the_reach(seed: &str, index: usize) -> Res<Chain> {
    let mut rng = Rng::new(&format!("finality-compare/{seed}/{index}/reach"));
    let seats: u8 = [4u8, 7, 10, 53][rng.below(4) as usize];
    let params = params_of(seats);
    let n = u32::from(seats);
    let t = u32::from(threshold(seats));
    let members: Vec<u32> = (0..n).collect();
    let order = shuffled(&mut rng, members.clone());
    let (stopped, live) = order.split_at((n - t + 1) as usize);
    let b = live[rng.below(live.len() as u64) as usize];
    let others: Vec<u32> = live.iter().copied().filter(|v| *v != b).collect();
    let mut producers = shuffled(&mut rng, members.clone());
    for _ in 0..rng.between(1, 3) {
        producers.extend(shuffled(&mut rng, live.to_vec()));
    }
    producers.push(b);
    let last_of_phase = producers.len() as u32;
    let end = (last_of_phase + params.reach) as usize;
    while producers.len() < end {
        let round = shuffled(&mut rng, others.clone());
        let room = end - producers.len();
        producers.extend(round.into_iter().take(room));
    }
    let back = shuffled(&mut rng, stopped.to_vec());
    producers.push(back[0]);
    producers.extend(shuffled(
        &mut rng,
        members.iter().copied().filter(|v| *v != back[0]).collect(),
    ));
    for _ in 0..2 {
        producers.extend(shuffled(&mut rng, members.clone()));
    }
    let mut tally = Tally::anchored(
        &params,
        0,
        &members.iter().map(|m| account(*m)).collect::<Vec<_>>(),
    )
    .map_err(|e| e.to_string())?;
    let mut last: std::collections::BTreeMap<u32, u32> = Default::default();
    let mut steps = Vec::new();
    for v in producers {
        let h = tally.tip() + 1;
        let mhpf = last.get(&v).copied().unwrap_or(0);
        let mhp = tally.expected_max_height_prevoted();
        tally
            .apply(&header(&tally, v, mhpf, mhp))
            .map_err(|e| format!("abstract chain {index}: {e}"))?;
        last.insert(v, h);
        steps.push(Step::Apply {
            producer: v,
            mhpf,
            mhp,
        });
    }
    Ok(Chain {
        name: format!("abstract-{seed}-{index}"),
        params,
        anchor: 0,
        members,
        steps,
        rounds: Vec::new(),
    })
}

/// Abstract chain `index` of the batch `seed`. Chains of index 6 modulo 8 are stalls whose end
/// lands on the reach (`return_at_the_reach`); the others draw a profile by index modulo 4.
pub fn abstract_chain(seed: &str, index: usize) -> Res<Chain> {
    if index % 8 == 6 {
        return return_at_the_reach(seed, index);
    }
    let mut rng = Rng::new(&format!("finality-compare/{seed}/{index}"));
    let seats: u8 = [4u8, 7, 10, 53][rng.below(4) as usize];
    let params = params_of(seats);
    let n = u32::from(seats);
    let t = u32::from(threshold(seats));
    let rounds = if seats == 53 {
        rng.between(2, 6) as u32
    } else {
        rng.between(3, 11) as u32
    };
    let offline_count = rng.below(u64::from(n - t) + 1) as usize;
    let offline: Vec<u32> = rng
        .distinct(u64::from(n), offline_count)
        .into_iter()
        .map(|v| v as u32)
        .collect();
    let (mut miss, mut switch, mut byz_count, mut lowball, mut stall) =
        (rng.below(150), 0, 0, 0, None);
    match index % 4 {
        1 => {
            switch = rng.between(100, 400);
            byz_count = rng.below(u64::from(n / 5) + 1);
        }
        2 => {
            let extra = (n - t + 1).saturating_sub(offline.len() as u32) + rng.below(2) as u32;
            let from = 1u32;
            stall = Some((from, from + 3 + rng.below(3) as u32, extra));
        }
        3 => {
            lowball = rng.between(50, 200);
            byz_count = rng.below(3);
            miss = rng.below(60);
        }
        _ => {}
    }
    let rounds = if stall.is_some() {
        rounds.max(8)
    } else {
        rounds
    };
    let live: Vec<u32> = (0..n).filter(|v| !offline.contains(v)).collect();
    let stopped: Vec<u32> = match stall {
        Some((_, _, extra)) => rng
            .distinct(live.len() as u64, (extra as usize).min(live.len()))
            .into_iter()
            .filter_map(|i| live.get(i as usize).copied())
            .collect(),
        None => Vec::new(),
    };
    let byz: Vec<u32> = rng
        .distinct(u64::from(n), byz_count as usize)
        .into_iter()
        .map(|v| v as u32)
        .collect();
    let members: Vec<u32> = (0..n).collect();
    let mut tally = Tally::anchored(
        &params,
        0,
        &members.iter().map(|m| account(*m)).collect::<Vec<_>>(),
    )
    .map_err(|e| e.to_string())?;
    let mut last: std::collections::BTreeMap<u32, u32> = Default::default();
    let mut steps = Vec::new();
    // The plain shape changes seats: at a round start, with even odds, one seated validator leaves
    // and a new account or one that left earlier enters, voting from the next height. Its draws
    // come from a stream of their own, so that the chains of the other shapes stay as they were.
    let mut seat_rng = index
        .is_multiple_of(4)
        .then(|| Rng::new(&format!("finality-compare/{seed}/{index}/seats")));
    let mut seated: Vec<u32> = members.clone();
    let mut left: Vec<u32> = Vec::new();
    let mut fresh = n.max(1000);
    for round in 0..rounds {
        if let Some(sr) = seat_rng.as_mut()
            && round > 0
            && sr.below(2) == 0
        {
            let leaving = seated.remove(sr.below(seated.len() as u64) as usize);
            let entering = if !left.is_empty() && sr.below(2) == 0 {
                left.remove(sr.below(left.len() as u64) as usize)
            } else {
                fresh += 1;
                fresh
            };
            left.push(leaving);
            seated.push(entering);
            let first_height = tally.tip() + 1;
            tally
                .seat_change(account(leaving), account(entering), first_height)
                .map_err(|e| format!("abstract chain {index}: {e}"))?;
            steps.push(Step::Seat {
                leaving,
                entering,
                first_height,
            });
        }
        let stalled = stall.is_some_and(|(a, b, _)| a <= round && round < b);
        let mut order: Vec<u32> = seated.clone();
        for i in (1..order.len()).rev() {
            let j = rng.below(i as u64 + 1) as usize;
            order.swap(i, j);
        }
        for v in order {
            if offline.contains(&v) || (stalled && stopped.contains(&v)) || rng.below(1000) < miss {
                continue;
            }
            let h = tally.tip() + 1;
            let own = last.get(&v).copied().unwrap_or(0);
            let mut mhpf = own;
            if byz.contains(&v) && rng.below(1000) >= 150 {
                mhpf = own + rng.below(u64::from(h - own)) as u32;
            } else if h - 1 > own && rng.below(1000) < switch {
                mhpf = own + 1 + rng.below(u64::from(h - 1 - own)) as u32;
            }
            if own > 0 && rng.below(1000) < lowball {
                mhpf = rng.below(u64::from(own)) as u32;
            }
            let expected = tally.expected_max_height_prevoted();
            let mhp = if byz.contains(&v) && rng.below(1000) < 300 {
                expected + 1
            } else {
                expected
            };
            tally
                .apply(&header(&tally, v, mhpf, mhp))
                .map_err(|e| format!("abstract chain {index}: {e}"))?;
            last.insert(v, h);
            steps.push(Step::Apply {
                producer: v,
                mhpf,
                mhp,
            });
        }
    }
    Ok(Chain {
        name: format!("abstract-{seed}-{index}"),
        params,
        anchor: 0,
        members,
        steps,
        rounds: Vec::new(),
    })
}

/// Compare `chain` on both sides; `Ok(summary)` when they agree at every step.
pub fn compare(chain: &Chain) -> Res<String> {
    let rust = run_rust(chain)?;
    let reference = run_reference(&reference_request(std::slice::from_ref(chain)))?;
    let reference = reference.first().ok_or("the reference answered no chain")?;
    let diff = differences(chain, &rust, reference);
    if diff.is_empty() {
        Ok(summary(chain, &rust))
    } else {
        Err(diff.join("; "))
    }
}

/// Compare a lockstep run with each reading of its fields; the lines joined.
fn compare_run(run: &SlotRun, fields: &[Fields], params: &Params) -> Res<String> {
    let mut notes = Vec::new();
    for f in fields {
        let chain = chain_of_run(run, *f, params)?;
        let name = match f {
            Fields::Header => "header fields",
            Fields::Honest => "honest fields",
        };
        notes.push(format!(
            "{name}: {}",
            compare(&chain).map_err(|e| format!("{name}: {e}"))?
        ));
    }
    Ok(notes.join("; "))
}

fn engines() -> Res<Vec<Box<dyn Engine>>> {
    Ok(vec![
        Box::new(Bridge::start_by_slot()?),
        Box::new(super::id::StateEngine::by_slot()),
    ])
}

/// The entry point of `difftest finality`.
pub fn main(args: Vec<String>) -> ExitCode {
    if args.first().map(String::as_str) == Some("proof-real") {
        return super::proof_real::main(args.get(1..).unwrap_or_default());
    }
    match run_command(args) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("finality: {message}");
            ExitCode::from(2)
        }
    }
}

fn report(name: &str, result: Res<String>, failed: &mut bool) {
    match result {
        Ok(note) => println!("{name}: ok, {note}"),
        Err(message) => {
            *failed = true;
            println!("{name}: FAILED, {message}");
        }
    }
}

fn run_command(args: Vec<String>) -> Res<ExitCode> {
    let mut it = args.into_iter();
    if it.next().as_deref() != Some("compare") {
        return Err(USAGE.into());
    }
    let verb = it.next().ok_or(USAGE)?;
    let (mut files, mut dirs): (Vec<PathBuf>, Vec<PathBuf>) = (Vec::new(), Vec::new());
    let (mut count, mut rounds, mut seed) = (0usize, 0u32, "1".to_owned());
    let (mut fields, mut params) = (vec![Fields::Header], Params::iceroot());
    let mut cadence = 24u32;
    let (mut plans, mut split_rounds) = (Vec::<PathBuf>::new(), 0u32);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--file" => files.push(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--plan" => plans.push(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--split-rounds" => {
                split_rounds = it.next().and_then(|v| v.parse().ok()).ok_or(USAGE)?
            }
            "--dir" => dirs.push(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--count" => count = it.next().and_then(|v| v.parse().ok()).ok_or(USAGE)?,
            "--rounds" => rounds = it.next().and_then(|v| v.parse().ok()).ok_or(USAGE)?,
            "--seed" => seed = it.next().ok_or(USAGE)?,
            "--reach" => params.reach = it.next().and_then(|v| v.parse().ok()).ok_or(USAGE)?,
            "--cadence" => cadence = it.next().and_then(|v| v.parse().ok()).ok_or(USAGE)?,
            "--fields" => {
                fields = match it.next().as_deref() {
                    Some("header") => vec![Fields::Header],
                    Some("honest") => vec![Fields::Honest],
                    Some("both") => vec![Fields::Header, Fields::Honest],
                    _ => return Err(USAGE.into()),
                }
            }
            _ => return Err(USAGE.into()),
        }
    }
    let mut failed = false;
    match verb.as_str() {
        "run" => {
            let mut scenarios = Vec::new();
            for file in &files {
                scenarios.push(FinScenario::load(file)?);
            }
            if scenarios.is_empty() && dirs.is_empty() {
                dirs.push(scenario_dir());
            }
            for dir in &dirs {
                scenarios.extend(load_dir(dir)?);
            }
            for s in &scenarios {
                let mut e = engines_of(s)?;
                let result =
                    run_slots(&mut e, &s.plan).and_then(|run| compare_run(&run, &fields, &params));
                report(&s.id, result, &mut failed);
            }
        }
        "batch" => {
            if count == 0 || rounds == 0 {
                return Err(USAGE.into());
            }
            if rounds > MAX_ROUNDS {
                return Err(format!(
                    "{rounds} rounds are more than a chain built without a network has ({MAX_ROUNDS}): refused"
                ));
            }
            for index in 0..count {
                let plan = drawn_plan(&seed, index, rounds)?;
                let mut e = engines()?;
                let result =
                    run_slots(&mut e, &plan).and_then(|run| compare_run(&run, &fields, &params));
                report(&plan.name, result, &mut failed);
            }
        }
        "abstract" => {
            if count == 0 {
                return Err(USAGE.into());
            }
            for index in 0..count {
                let chain = abstract_chain(&seed, index)?;
                let result = compare(&chain);
                report(&chain.name, result, &mut failed);
            }
        }
        "gate" => {
            if count == 0 {
                return Err(USAGE.into());
            }
            let result = super::gate_world::compare(count, &seed, cadence);
            report(&format!("gate {seed}"), result, &mut failed);
        }
        "twotip" => {
            if !files.is_empty() {
                return Err(USAGE.into());
            }
            let mut list = Vec::new();
            for plan in &plans {
                list.push(super::tree::TwotipPlan::load(plan)?);
            }
            if list.is_empty() && dirs.is_empty() {
                dirs.push(super::tree::plan_dir());
            }
            for dir in &dirs {
                list.extend(super::tree::load_plans(dir)?);
            }
            for plan in &list {
                report(&plan.id, super::tree::compare_twotip(plan), &mut failed);
            }
        }
        "partition" => {
            if count == 0 || rounds == 0 || split_rounds == 0 {
                return Err(USAGE.into());
            }
            if rounds > MAX_ROUNDS {
                return Err(format!(
                    "{rounds} rounds are more than a chain built without a network has ({MAX_ROUNDS}): refused"
                ));
            }
            for index in 0..count {
                match super::tree::compare_partition(&seed, index, rounds, split_rounds) {
                    Ok((name, note)) => report(&name, Ok(note), &mut failed),
                    Err(message) => report(
                        &format!("partition-{seed}-{index}"),
                        Err(message),
                        &mut failed,
                    ),
                }
            }
        }
        "proof" => {
            if count == 0 {
                return Err(USAGE.into());
            }
            let result = super::proof_compare::compare(count, &seed);
            report(&format!("proof {seed}"), result, &mut failed);
        }
        "stall" => {
            if count == 0 {
                return Err(USAGE.into());
            }
            for index in 0..count {
                let chain = super::stall_compare::stall_chain(&seed, index)?;
                let result = super::stall_compare::compare_stall(&chain);
                report(&chain.name, result, &mut failed);
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}
