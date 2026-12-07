//! Scenario pairs in one run (`difftest n1-batch`): each scenario goes through the previous release
//! (the wrapper of `tools/oracle-n1`) and through this release (the lockstep producer with the rules
//! model), is compared, and the SANCTIONED (ID) entries it hits are counted.
//!
//! ```text
//! difftest n1-batch [--count N] [--seed S] [--file F]... [--dir D] [--out FILE] [--state]
//! difftest n1-check F...      parse the scenario files and print the request each would send
//! difftest n1-id [--state] F...  run only this release's chain of each file, funded as the previous
//!                             release's setup prefix funds (no oracle), and print the verdicts
//! difftest n1-draw --seed TAG --out FILE  write the scenario drawn from TAG (a batch of seed S
//!                             names its scenarios `S`, `S-2`, `S-3`, ...) as a scenario file
//! ```
//!
//! `--count` draws N valid scenarios from the seed (`S`, `S-2`, ...); `--file` and `--dir` run
//! scenario files instead. The wrapper's settings come from the environment (see [`super::oracle`]).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use serde_json::json;

use super::Res;
use super::bridge::Bridge;
use super::compare::{self, Pair, Report};
use super::generate;
use super::mapping::pq_height;
use super::oracle::{Oracle, Settings};
use super::pq;
use super::sanctioned::{self, Class, Sanctioned};
use super::scenario::{Kind, Scenario, Tier, validator_position};
use crate::lockstep::id::{self, Engine, Plan, Run};

const USAGE: &str = "usage: difftest n1-batch [--count N] [--seed S] [--file F]... [--dir D] [--out FILE] [--state]\n       difftest n1-check F...\n       difftest n1-id [--state] F...\n       difftest n1-draw --seed TAG --out FILE";

/// The repository's root, from the crate's place in the tree.
pub fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// What one scenario came to.
pub struct Outcome {
    /// The comparison.
    pub report: Report,
    /// Seconds on the previous release.
    pub pq_seconds: u64,
    /// Seconds on this release.
    pub id_seconds: u64,
    /// Transactions the previous chain holds.
    pub pq_transactions: u64,
    /// Blocks on this chain.
    pub id_blocks: usize,
}

/// The ID plan of a scenario given the previous chain.
pub fn id_plan(
    scenario: &Scenario,
    pq_plan: &pq::Plan,
    pq_chain: &super::projection::Chain,
) -> Res<Plan> {
    let ladder = scenario.tier == Tier::Ladder;
    let baseline = pq_chain.heights.get(&pq_plan.baseline).ok_or_else(|| {
        format!(
            "the previous chain has no state at the baseline height {}",
            pq_plan.baseline
        )
    })?;
    let mut funding = BTreeMap::new();
    for role in &scenario.accounts {
        let account = baseline
            .accounts
            .get(role)
            .ok_or_else(|| format!("no balance of {role} at the baseline"))?;
        funding.insert(role.clone(), account.balance);
    }
    // A validator that sends a transaction needs its balance on this side too.
    for role in scenario.senders() {
        if let Some(position) = validator_position(&role) {
            let v = baseline
                .validators
                .get(&position)
                .ok_or_else(|| format!("no validator {position} at the baseline"))?;
            funding.insert(role, v.balance);
        }
    }
    let project_at = scenario.intents.iter().map(|i| i.at).collect();
    let _ = pq_height(2, ladder);
    Ok(Plan {
        scenario: scenario.clone(),
        funding,
        project_at,
    })
}

/// The plan of a scenario run on this release alone: the accounts and the validators that send are
/// funded as the previous release's setup prefix funds them (each account its own amount, each
/// validator the prefix's float for its fees), and every intent height is read.
pub fn standalone_plan(scenario: &Scenario) -> Plan {
    let mut funding = BTreeMap::new();
    for (k, role) in scenario.accounts.iter().enumerate() {
        funding.insert(role.clone(), 1_000_000_000_000 + k as u128);
    }
    for role in scenario.senders() {
        if validator_position(&role).is_some() {
            funding.insert(role, 10_000_000_000);
        }
    }
    Plan {
        scenario: scenario.clone(),
        funding,
        project_at: scenario.intents.iter().map(|i| i.at).collect(),
    }
}

/// Run one scenario on both releases and compare.
pub fn run_scenario(
    oracle: &mut Oracle,
    scenario: &Scenario,
    engines: &mut [Box<dyn Engine>],
) -> Res<(Outcome, Run)> {
    let plan = pq::plan(scenario)?;
    let started = Instant::now();
    let pq_chain = pq::run(oracle, &plan, Duration::from_secs(25 * 60))?;
    let pq_seconds = started.elapsed().as_secs();
    let id_plan = id_plan(scenario, &plan, &pq_chain)?;
    let started = Instant::now();
    let run = id::run(engines, &id_plan)?;
    let id_seconds = started.elapsed().as_secs();
    let report = compare::compare(&Pair {
        scenario,
        pq: &pq_chain,
        plan: &plan,
        id: &run,
    })?;
    Ok((
        Outcome {
            report,
            pq_seconds,
            id_seconds,
            pq_transactions: pq_chain.transactions,
            id_blocks: run.blocks.len(),
        },
        run,
    ))
}

fn print_outcome(o: &Outcome) {
    let r = &o.report;
    let unexplained = r.unexplained();
    println!(
        "{}: {} rows, {} differences ({} unexplained); previous {} s ({} transactions), this {} s ({} blocks)",
        r.scenario,
        r.rows,
        r.findings.len(),
        unexplained.len(),
        o.pq_seconds,
        o.pq_transactions,
        o.id_seconds,
        o.id_blocks
    );
    for f in &r.findings {
        let by: Vec<&str> = f.explained.iter().map(|s| s.id()).collect();
        println!(
            "  {} {}: {}{}",
            if by.is_empty() {
                "UNEXPLAINED"
            } else {
                "explained"
            },
            f.row,
            f.detail,
            if by.is_empty() {
                String::new()
            } else {
                format!(" [{}]", by.join(", "))
            }
        );
    }
    for n in &r.notes {
        println!("  note: {n}");
    }
}

fn load_files(files: &[PathBuf], dirs: &[PathBuf]) -> Res<Vec<Scenario>> {
    let mut paths: Vec<PathBuf> = files.to_vec();
    for dir in dirs {
        let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect();
        found.sort();
        paths.extend(found);
    }
    paths
        .iter()
        .map(|p| {
            let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
            Scenario::parse(&text).map_err(|e| format!("{}: {e}", p.display()))
        })
        .collect()
}

/// The engines of a run: the rules model, and with `--state` the Rust state machine beside it,
/// which applies each block the model applied and must reach the same digest.
fn engines_of(with_state: bool) -> Res<Vec<Box<dyn Engine>>> {
    let mut engines: Vec<Box<dyn Engine>> = vec![Box::new(Bridge::start()?)];
    if with_state {
        engines.push(Box::new(id::StateEngine::default()));
    }
    Ok(engines)
}

/// The entry point of `difftest n1-batch` and `difftest n1-check`.
pub fn main(command: &str, args: Vec<String>) -> ExitCode {
    match run_command(command, args) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("{command}: {message}");
            ExitCode::from(2)
        }
    }
}

fn run_command(command: &str, args: Vec<String>) -> Res<ExitCode> {
    let mut with_state = false;
    let mut count = 0usize;
    let mut seed = "1".to_owned();
    let (mut files, mut dirs, mut out): (Vec<PathBuf>, Vec<PathBuf>, Option<PathBuf>) =
        (Vec::new(), Vec::new(), None);
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match (command, arg.as_str()) {
            (_, "--state") => with_state = true,
            ("n1-check" | "n1-id", file) => files.push(PathBuf::from(file)),
            (_, "--count") => count = it.next().and_then(|v| v.parse().ok()).ok_or(USAGE)?,
            (_, "--seed") => seed = it.next().ok_or(USAGE)?,
            (_, "--file") => files.push(PathBuf::from(it.next().ok_or(USAGE)?)),
            (_, "--dir") => dirs.push(PathBuf::from(it.next().ok_or(USAGE)?)),
            (_, "--out") => out = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            _ => return Err(USAGE.into()),
        }
    }
    if command == "n1-draw" {
        let path = out.ok_or(USAGE)?;
        let scenario = generate::scenario(&seed)?;
        let text = serde_json::to_string_pretty(&scenario.to_value()).map_err(|e| e.to_string())?;
        std::fs::write(&path, text + "\n").map_err(|e| format!("{}: {e}", path.display()))?;
        println!("{}: written to {}", scenario.name, path.display());
        return Ok(ExitCode::SUCCESS);
    }
    let mut scenarios = load_files(&files, &dirs)?;
    if command == "n1-check" {
        for s in &scenarios {
            let plan = pq::plan(s)?;
            println!(
                "{}: {} intents, tip {}, previous baseline {}, {} dumps",
                s.name,
                s.intents.len(),
                s.tip(),
                plan.baseline,
                plan.dumps.len()
            );
            println!("{}", plan.args);
        }
        return Ok(ExitCode::SUCCESS);
    }
    if command == "n1-id" {
        for s in &scenarios {
            let plan = standalone_plan(s);
            let mut engines = engines_of(with_state)?;
            let run = id::run(&mut engines, &plan)?;
            println!(
                "{}: {} blocks, digest {}, engines {}",
                s.name,
                run.blocks.len(),
                run.chain.digest.clone().unwrap_or_default(),
                run.engines.join(" + ")
            );
            for o in &run.outcomes {
                println!(
                    "  intent {} at {}: {:?} (expected {:?})",
                    o.intent, o.height, o.verdict, s.intents[o.intent].id
                );
            }
            for (h, height) in &run.chain.heights {
                let weights: u128 = height.validators.values().map(|v| v.weight).sum();
                println!(
                    "  height {h}: round {:?}, burned {:?}, total weight {weights}, accounts {:?}",
                    height.round,
                    height.burned,
                    height
                        .accounts
                        .iter()
                        .map(|(r, a)| (r.as_str(), a.balance))
                        .collect::<Vec<_>>()
                );
            }
        }
        return Ok(ExitCode::SUCCESS);
    }
    for n in 0..count {
        let tag = if n == 0 {
            seed.clone()
        } else {
            format!("{seed}-{}", n + 1)
        };
        scenarios.push(generate::scenario(&tag)?);
    }
    if scenarios.is_empty() {
        return Err(format!(
            "nothing to run: give --count, --file or --dir\n{USAGE}"
        ));
    }
    let settings = Settings::from_env(&repo())?;
    let mut oracle = Oracle::start(&settings)?;
    let mut hits: BTreeMap<Sanctioned, usize> = BTreeMap::new();
    let mut failures = 0usize;
    let mut summary = Vec::new();
    for scenario in &scenarios {
        let mut engines = engines_of(with_state)?;
        match run_scenario(&mut oracle, scenario, &mut engines) {
            Ok((outcome, _)) => {
                print_outcome(&outcome);
                for (s, n) in &outcome.report.hits {
                    *hits.entry(*s).or_insert(0) += n;
                }
                if !outcome.report.unexplained().is_empty() {
                    failures += 1;
                }
                summary.push(json!({
                    "scenario": outcome.report.scenario, "rows": outcome.report.rows,
                    "differences": outcome.report.findings.len(), "unexplained": outcome.report.unexplained().len(),
                }));
            }
            Err(message) => {
                println!("{}: ERROR {message}", scenario.name);
                failures += 1;
                summary.push(json!({"scenario": scenario.name, "error": message}));
            }
        }
    }
    oracle.stop();
    println!("\nSANCTIONED (ID) entries hit by these pairs:");
    for s in sanctioned::ALL {
        let class = if s.class() == Class::Chain {
            "chain"
        } else {
            "assertion"
        };
        println!(
            "  {} {:<9} {:>4}  {}",
            s.id(),
            class,
            hits.get(&s).copied().unwrap_or(0),
            s.predicate()
        );
    }
    println!(
        "{} scenarios, {} with an unexplained difference or an error",
        scenarios.len(),
        failures
    );
    if let Some(path) = out {
        let text = serde_json::to_string_pretty(&json!({"scenarios": summary, "hits": hits.iter().map(|(s, n)| (s.id(), n)).collect::<BTreeMap<_, _>>()}))
            .map_err(|e| e.to_string())?;
        std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let _ = Kind::Rotate;
    Ok(if failures == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
