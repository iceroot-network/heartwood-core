//! The judgement of a finished run and the files it leaves: the artifacts (each node's chain, the
//! steps, the fault windows, the round snapshots) and the record, one verdict line per scenario and
//! per run-wide check. `judge` reads values; the file functions write and read the artifacts, so a
//! run directory can be judged again later without the devnet.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde_json::{Value, json};

use super::api::BlockRecord;
use super::checks::{self, ChainView, Context, RoundSnapshot};
use super::digest::{self, NodeDigests};
use super::exec::{Outcome, StepReport, Verdict, Window};
use super::logs::{self, Line, Marker};
use super::run::{Res, RunSpec, ScenarioId};

/// Everything the judgement reads.
pub struct Inputs<'a> {
    /// The run.
    pub spec: &'a RunSpec,
    /// What the step loop produced.
    pub outcome: &'a Outcome,
    /// Each node's chain.
    pub chains: &'a [ChainView],
    /// The seated validators of each round.
    pub snapshots: &'a BTreeMap<u32, RoundSnapshot>,
    /// The node that hosts each validator account.
    pub hosts: &'a BTreeMap<String, u32>,
    /// What the run could not read at its end (a node that did not answer, a validator list).
    pub missing: &'a [String],
    /// The network epoch in unix milliseconds.
    pub epoch_ms: i64,
    /// Each node's digest lines.
    pub digests: &'a [NodeDigests],
    /// Each node's log lines.
    pub logs: &'a BTreeMap<u32, Vec<Line>>,
}

/// The verdicts of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRecord {
    /// The lines of the record.
    pub lines: Vec<String>,
    /// Whether every scenario and every run-wide check passed.
    pub pass: bool,
}

impl RunRecord {
    /// The record as text.
    pub fn render(&self) -> String {
        self.lines.join("\n") + "\n"
    }
}

fn check_line(
    name: &str,
    problems: &[String],
    ok_detail: &str,
    lines: &mut Vec<String>,
    pass: &mut bool,
) {
    if problems.is_empty() {
        lines.push(format!("check {name}: pass ({ok_detail})"));
    } else {
        *pass = false;
        lines.push(format!("check {name}: fail ({} problems)", problems.len()));
        lines.extend(problems.iter().take(20).map(|p| format!("  {p}")));
    }
}

/// Judge a run.
pub fn judge(inputs: &Inputs<'_>) -> RunRecord {
    let spec = inputs.spec;
    let mut lines = Vec::new();
    let mut pass = true;
    for line in inputs.outcome.verdict_lines(&spec.scenarios) {
        pass &= line.ends_with("pass");
        lines.push(line);
    }
    for step in inputs.outcome.steps.iter().filter(|s| !s.ok()) {
        lines.push(format!(
            "  {} step {}: {}",
            step.scenario.label(),
            step.step,
            step.error
                .clone()
                .or_else(|| step
                    .checks
                    .iter()
                    .find(|(_, v)| !v.ok)
                    .map(|(k, v)| format!("{k}: {}", v.detail)))
                .unwrap_or_default()
        ));
    }
    // What the steps that vote waited for before they posted: a validator is online for the pool
    // only after its first attestation, so a vote that names validators waits for the node to
    // show them.
    for (scenario, step, text) in &inputs.outcome.facts.waits {
        lines.push(format!("  {} step {step} waited: {text}", scenario.label()));
    }
    if let Some(why) = &inputs.outcome.aborted {
        pass = false;
        lines.push(format!("run aborted: {why}"));
    }
    let ctx = Context {
        seats: spec.seats(),
        epoch_ms: inputs.epoch_ms,
        windows: inputs.outcome.windows.clone(),
        hosts: inputs.hosts.clone(),
        snapshots: inputs.snapshots.clone(),
    };
    let tip = inputs
        .chains
        .iter()
        .filter_map(|c| c.blocks.keys().next_back().copied())
        .min()
        .unwrap_or(0);
    let reached: Vec<String> = if tip >= spec.end_height() {
        Vec::new()
    } else {
        vec![format!(
            "the lowest tip is {tip}, the run ends at {}",
            spec.end_height()
        )]
    };
    check_line(
        "everything-read",
        inputs.missing,
        "every node's chain and the validator list were read",
        &mut lines,
        &mut pass,
    );
    check_line(
        "run-length",
        &reached,
        &format!("every node holds {}", spec.end_height()),
        &mut lines,
        &mut pass,
    );
    check_line(
        "one-chain",
        &checks::chains_agree(inputs.chains),
        "equal ids, producers and economic-results hashes",
        &mut lines,
        &mut pass,
    );
    let findings = inputs
        .chains
        .iter()
        .max_by_key(|c| c.blocks.len())
        .map(|c| checks::over_chain(c, &ctx));
    if let Some(f) = &findings {
        check_line(
            "slots-producers-rewards",
            &f.problems,
            &format!(
                "{} missed slots, all scheduled; {} secondary rewards",
                f.missed.len(),
                f.secondary
            ),
            &mut lines,
            &mut pass,
        );
    }
    let mut positions: Vec<String> = inputs
        .snapshots
        .values()
        .flat_map(checks::positions_match)
        .collect();
    // A round with no snapshot had its producers and its rank rewards unchecked: that fails.
    let rounds: std::collections::BTreeSet<u32> = inputs
        .chains
        .iter()
        .flat_map(|c| c.blocks.values().skip(1).map(|b| b.round))
        .collect();
    positions.extend(
        rounds
            .iter()
            .filter(|r| !inputs.snapshots.contains_key(r))
            .map(|r| {
                format!(
                    "round {r} has no snapshot: its producers and rank rewards were not checked"
                )
            }),
    );
    check_line(
        "forging-order",
        &positions,
        &format!(
            "{} rounds' positions equal the shuffle",
            inputs.snapshots.len()
        ),
        &mut lines,
        &mut pass,
    );
    let mut digest_problems = digest::compare(inputs.digests);
    for node in inputs.digests {
        digest_problems.extend(digest::conservation(node));
        digest_problems.extend(digest::sequence(node));
    }
    check_line(
        "csd2-and-conservation",
        &digest_problems,
        "equal CSD-2 at every height, conservation on every line",
        &mut lines,
        &mut pass,
    );
    if let (Some(view), Some(first)) = (
        inputs.chains.iter().max_by_key(|c| c.blocks.len()),
        inputs.digests.first(),
    ) {
        check_line(
            "supply-follows-blocks",
            &checks::supply_follows(view, first),
            "issued and burned follow the rewards, fees and burns",
            &mut lines,
            &mut pass,
        );
    }
    // A flood window excuses the slots the flood is measured on; it does not excuse a ban, a
    // violation or a refused block in a node's log, which the flood is not meant to cause.
    let windows: Vec<(i64, i64)> = inputs
        .outcome
        .windows
        .iter()
        .filter(|w| w.kind != "flood")
        .map(|w| (w.from_ms, w.to_ms))
        .collect();
    let mut log_problems = Vec::new();
    for (node, node_lines) in inputs.logs {
        if let Some(l) = logs::first(node_lines, Marker::ConservationViolation) {
            log_problems.push(format!(
                "node {node} stopped on the conservation rule: {}",
                l.message
            ));
        }
        for l in logs::faults_outside(node_lines, &windows) {
            log_problems.push(format!(
                "node {node}: {}",
                l.message.chars().take(100).collect::<String>()
            ));
        }
    }
    check_line(
        "log-faults",
        &log_problems,
        "no ban, violation or refused block outside a fault window",
        &mut lines,
        &mut pass,
    );
    lines.insert(
        0,
        format!(
            "run {}: {}",
            spec.run.name(),
            if pass { "pass" } else { "fail" }
        ),
    );
    RunRecord { lines, pass }
}

fn block_json(b: &BlockRecord) -> Value {
    json!({ "h": b.height, "id": b.id, "parent": b.parent, "ts": b.timestamp, "producer": b.producer, "round": b.round,
            "reward": b.reward.to_string(), "fee": b.total_fee.to_string(), "burnedFees": b.burned_fees.to_string(),
            "payout": b.forger_payout.to_string(), "econ": b.economics_hash, "types": b.types, "burns": b.burned_by_burns.to_string() })
}

fn block_of_json(v: &Value) -> Res<BlockRecord> {
    let text = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("a stored block has no {k}"))
    };
    let amount = |k: &str| text(k)?.parse::<u128>().map_err(|e| format!("{k}: {e}"));
    let num = |k: &str| {
        v.get(k)
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("a stored block has no {k}"))
    };
    Ok(BlockRecord {
        height: u32::try_from(num("h")?).map_err(|e| e.to_string())?,
        id: text("id")?,
        parent: text("parent")?,
        timestamp: num("ts")?,
        producer: text("producer")?,
        round: u32::try_from(num("round")?).map_err(|e| e.to_string())?,
        reward: amount("reward")?,
        total_fee: amount("fee")?,
        burned_fees: amount("burnedFees")?,
        forger_payout: amount("payout")?,
        economics_hash: text("econ")?,
        types: v
            .get("types")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|t| t.as_str().map(str::to_owned))
            .collect(),
        burned_by_burns: amount("burns")?,
    })
}

/// Write the artifacts of a run under `dir`: each node's chain, the steps, the windows and the
/// round snapshots.
pub fn write_artifacts(
    dir: &Path,
    outcome: &Outcome,
    chains: &[ChainView],
    snapshots: &BTreeMap<u32, RoundSnapshot>,
) -> Res<()> {
    let put = |path: std::path::PathBuf, text: String| {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
    };
    for c in chains {
        let text: String = c
            .blocks
            .values()
            .map(|b| block_json(b).to_string() + "\n")
            .collect();
        put(
            dir.join("chains").join(format!("node{}.jsonl", c.node)),
            text,
        )?;
    }
    let steps: String = outcome
        .steps
        .iter()
        .map(|s| {
            let checks: Vec<Value> = s.checks.iter().map(|(k, v)| json!({ "kind": k, "ok": v.ok, "detail": v.detail })).collect();
            json!({ "scenario": s.scenario.label(), "step": s.step, "firedAt": s.fired_at, "error": s.error, "checks": checks }).to_string() + "\n"
        })
        .collect();
    put(dir.join("steps.jsonl"), steps)?;
    let windows: String = outcome
        .windows
        .iter()
        .map(|w| {
            json!({ "kind": w.kind, "nodes": w.nodes, "from": w.from_ms, "to": w.to_ms })
                .to_string()
                + "\n"
        })
        .collect();
    put(dir.join("windows.jsonl"), windows)?;
    let snaps: Vec<Value> = snapshots
        .values()
        .map(|s| json!({ "round": s.round, "seated": s.seated, "positions": s.positions }))
        .collect();
    put(dir.join("snapshots.json"), Value::Array(snaps).to_string())
}

/// Read the chain files of `dir`.
pub fn read_chains(dir: &Path) -> Res<Vec<ChainView>> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir.join("chains")) else {
        return Ok(out);
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(node) = name
            .strip_prefix("node")
            .and_then(|n| n.strip_suffix(".jsonl"))
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let text = fs::read_to_string(e.path()).map_err(|er| er.to_string())?;
        let mut blocks = BTreeMap::new();
        for line in text.lines() {
            let b =
                block_of_json(&serde_json::from_str::<Value>(line).map_err(|er| er.to_string())?)?;
            blocks.insert(b.height, b);
        }
        out.push(ChainView { node, blocks });
    }
    out.sort_by_key(|c| c.node);
    Ok(out)
}

/// Read the steps and windows of `dir` back into an outcome (without the facts).
pub fn read_outcome(dir: &Path) -> Res<Outcome> {
    let mut out = Outcome::default();
    if let Ok(text) = fs::read_to_string(dir.join("steps.jsonl")) {
        for line in text.lines() {
            let v: Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
            let checks = v
                .get("checks")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|c| {
                    (
                        c.get("kind")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        Verdict {
                            ok: c.get("ok").and_then(Value::as_bool).unwrap_or(false),
                            detail: c
                                .get("detail")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_owned(),
                        },
                    )
                });
            out.steps.push(StepReport {
                scenario: ScenarioId::parse(
                    v.get("scenario").and_then(Value::as_str).unwrap_or(""),
                )?,
                step: v
                    .get("step")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                fired_at: v
                    .get("firedAt")
                    .and_then(Value::as_u64)
                    .and_then(|h| u32::try_from(h).ok()),
                error: v.get("error").and_then(Value::as_str).map(str::to_owned),
                checks: checks.collect(),
            });
        }
    }
    if let Ok(text) = fs::read_to_string(dir.join("windows.jsonl")) {
        for line in text.lines() {
            let v: Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
            out.windows.push(Window {
                kind: v
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                nodes: v
                    .get("nodes")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|n| n.as_u64().and_then(|n| u32::try_from(n).ok()))
                    .collect(),
                from_ms: v.get("from").and_then(Value::as_i64).unwrap_or(0),
                to_ms: v.get("to").and_then(Value::as_i64).unwrap_or(0),
            });
        }
    }
    Ok(out)
}

/// Read the round snapshots of `dir`.
pub fn read_snapshots(dir: &Path) -> Res<BTreeMap<u32, RoundSnapshot>> {
    let Ok(text) = fs::read_to_string(dir.join("snapshots.json")) else {
        return Ok(BTreeMap::new());
    };
    let v: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let mut out = BTreeMap::new();
    for s in v.as_array().into_iter().flatten() {
        let round = s
            .get("round")
            .and_then(Value::as_u64)
            .and_then(|r| u32::try_from(r).ok())
            .ok_or("a snapshot has no round")?;
        out.insert(
            round,
            RoundSnapshot {
                round,
                seated: s
                    .get("seated")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|a| a.as_str().map(str::to_owned))
                    .collect(),
                positions: s
                    .get("positions")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|p| p.as_u64().and_then(|p| u32::try_from(p).ok()))
                    .collect(),
            },
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_id::checks::{GENESIS_SUPPLY, SECONDARY_REWARD};
    use crate::live_id::digest::DigestLine;
    use crate::live_id::run::RunId;

    fn chain(node: u32, last: u32) -> ChainView {
        let mut blocks = BTreeMap::new();
        for h in 1..=last {
            blocks.insert(
                h,
                BlockRecord {
                    height: h,
                    id: format!("b{h}"),
                    parent: format!("b{}", h.saturating_sub(1)),
                    timestamp: u64::from(h - 1) * 8,
                    producer: "p".into(),
                    round: crate::live_id::rules::round_of(h, 53),
                    reward: SECONDARY_REWARD,
                    total_fee: 0,
                    burned_fees: 0,
                    forger_payout: SECONDARY_REWARD,
                    economics_hash: "e".repeat(64),
                    types: Vec::new(),
                    burned_by_burns: 0,
                },
            );
        }
        ChainView { node, blocks }
    }

    fn digests(node: u32, last: u32) -> NodeDigests {
        let mut issued = GENESIS_SUPPLY;
        let lines = (1..=last)
            .map(|h| {
                if h > 1 {
                    issued += SECONDARY_REWARD;
                }
                DigestLine {
                    start: 1,
                    line: h as usize,
                    step: if h == 1 { "genesis" } else { "apply" }.into(),
                    height: h,
                    id: format!("b{h}"),
                    csd: format!("c{h}"),
                    chain: format!("k{h}"),
                    issued: Some(issued),
                    burned: Some(0),
                    hosted: Some(issued),
                }
            })
            .collect();
        NodeDigests {
            node,
            lines,
            torn: Vec::new(),
        }
    }

    fn passing_outcome(spec: &RunSpec) -> Outcome {
        let steps = spec
            .scenarios
            .iter()
            .map(|s| StepReport {
                scenario: *s,
                step: "s".into(),
                fired_at: Some(5),
                error: None,
                checks: vec![("k".into(), Verdict::pass("ok"))],
            })
            .collect();
        Outcome {
            steps,
            ..Outcome::default()
        }
    }

    fn judge_with(outcome: &Outcome, logs: &BTreeMap<u32, Vec<Line>>) -> RunRecord {
        let spec = RunSpec::standard(RunId::IdA);
        let chains = vec![chain(1, 106), chain(2, 106)];
        let digests = vec![digests(1, 106), digests(2, 106)];
        let (hosts, missing) = (BTreeMap::new(), Vec::new());
        // One seated validator stands in for the round: it produces every block.
        let snapshots: BTreeMap<u32, RoundSnapshot> = (1..=2)
            .map(|round| {
                let seated = vec!["p".to_owned()];
                (
                    round,
                    RoundSnapshot {
                        round,
                        seated,
                        positions: vec![0],
                    },
                )
            })
            .collect();
        judge(&Inputs {
            spec: &spec,
            outcome,
            chains: &chains,
            snapshots: &snapshots,
            hosts: &hosts,
            missing: &missing,
            epoch_ms: 0,
            digests: &digests,
            logs,
        })
    }

    #[test]
    fn a_clean_run_passes_every_scenario_and_check() {
        let spec = RunSpec::standard(RunId::IdA);
        let record = judge_with(&passing_outcome(&spec), &BTreeMap::new());
        assert!(record.pass, "{}", record.render());
        assert!(record.lines[0].starts_with("run id-a: pass"));
        assert!(
            record
                .lines
                .iter()
                .any(|l| l.starts_with("scenario S-ID-L14: pass"))
        );
        assert!(
            record
                .lines
                .iter()
                .any(|l| l.starts_with("check csd2-and-conservation: pass"))
        );
    }

    #[test]
    fn what_a_step_waited_for_is_in_the_record_and_does_not_change_the_verdict() {
        let spec = RunSpec::standard(RunId::IdA);
        let mut outcome = passing_outcome(&spec);
        outcome.facts.waits.push((
            ScenarioId(4),
            "votes-edge".to_owned(),
            "votes-edge: 53 validators named, 10 without an attestation at first".to_owned(),
        ));
        let record = judge_with(&outcome, &BTreeMap::new());
        assert!(record.pass, "{}", record.render());
        assert!(record.lines.iter().any(|l| l.starts_with(
            "  S-ID-L04 step votes-edge waited: votes-edge: 53 validators named, 10 without"
        )));
    }

    #[test]
    fn a_fault_window_excuses_a_ban_in_a_log_and_a_flood_window_does_not() {
        let spec = RunSpec::standard(RunId::IdA);
        // 2026-11-01 10:00:05.250 UTC, in unix milliseconds.
        let at = 1_793_527_205_250;
        let ban = logs::lines_of(
            "[2026-11-01 10:00:05.250] INFO: Banning 127.0.0.12 for 10s. Reason: slow",
        );
        let logged = BTreeMap::from([(2u32, ban)]);
        let window = |kind: &str| Window {
            kind: kind.into(),
            nodes: vec![2],
            from_ms: at - 1_000,
            to_ms: at + 1_000,
        };
        let mut outcome = passing_outcome(&spec);
        outcome.windows.push(window("kill"));
        assert!(
            judge_with(&outcome, &logged).pass,
            "a kill window excuses the ban"
        );
        let mut outcome = passing_outcome(&spec);
        outcome.windows.push(window("flood"));
        let record = judge_with(&outcome, &logged);
        assert!(!record.pass, "a flood window does not");
        assert!(record.render().contains("Banning 127.0.0.12"));
    }

    #[test]
    fn a_failed_scenario_a_short_chain_and_a_conservation_stop_each_fail_the_run() {
        let spec = RunSpec::standard(RunId::IdA);
        let mut outcome = passing_outcome(&spec);
        outcome.steps[0].checks[0].1 = Verdict::fail("nope");
        let record = judge_with(&outcome, &BTreeMap::new());
        assert!(!record.pass);
        assert!(
            record
                .lines
                .iter()
                .any(|l| l.contains("scenario S-ID-L01: fail"))
        );

        let stop = logs::lines_of(
            "[2026-11-01 10:00:00.000] ERROR: conservation_violation at height 9: ROOT; stopping the node",
        );
        let logged = BTreeMap::from([(2u32, stop)]);
        let record = judge_with(&passing_outcome(&spec), &logged);
        assert!(!record.pass);
        assert!(
            record
                .render()
                .contains("node 2 stopped on the conservation rule")
        );
    }

    #[test]
    fn an_abort_and_a_node_that_could_not_be_read_fail_the_run_even_when_every_step_passed() {
        let spec = RunSpec::standard(RunId::IdA);
        let mut outcome = passing_outcome(&spec);
        outcome.aborted = Some("the run's time ran out".to_owned());
        let record = judge_with(&outcome, &BTreeMap::new());
        assert!(!record.pass);
        assert!(
            record
                .render()
                .contains("run aborted: the run's time ran out")
        );
        let clean = passing_outcome(&spec);
        let chains = vec![chain(1, 106)];
        let digests = vec![digests(1, 106)];
        let (snapshots, hosts) = (BTreeMap::new(), BTreeMap::new());
        let missing = vec!["node 2: no answer".to_owned()];
        let record = judge(&Inputs {
            spec: &spec,
            outcome: &clean,
            chains: &chains,
            snapshots: &snapshots,
            hosts: &hosts,
            missing: &missing,
            epoch_ms: 0,
            digests: &digests,
            logs: &BTreeMap::new(),
        });
        assert!(!record.pass);
        assert!(record.render().contains("check everything-read: fail"));
        assert!(
            record.render().contains("round 1 has no snapshot"),
            "a round with no snapshot is named"
        );
    }

    #[test]
    fn the_artifacts_of_a_run_are_read_back_as_they_were_written() {
        let spec = RunSpec::standard(RunId::IdA);
        let mut outcome = passing_outcome(&spec);
        outcome.windows.push(Window {
            kind: "kill".into(),
            nodes: vec![3],
            from_ms: 10,
            to_ms: 99,
        });
        let chains = vec![chain(1, 5)];
        let snapshots = BTreeMap::from([(
            1,
            RoundSnapshot {
                round: 1,
                seated: vec!["a".into(), "b".into()],
                positions: vec![1, 0],
            },
        )]);
        let dir = std::env::temp_dir().join(format!("id-record-test-{}", std::process::id()));
        write_artifacts(&dir, &outcome, &chains, &snapshots).unwrap();
        assert_eq!(read_chains(&dir).unwrap(), chains);
        assert_eq!(read_snapshots(&dir).unwrap(), snapshots);
        let back = read_outcome(&dir).unwrap();
        assert_eq!(back.windows, outcome.windows);
        assert_eq!(back.steps.len(), outcome.steps.len());
        assert_eq!(
            back.verdict_lines(&spec.scenarios),
            outcome.verdict_lines(&spec.scenarios)
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
