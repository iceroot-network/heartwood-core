//! `difftest fin-lockstep`: the headless runs of the finality release's lockstep producer.
//!
//! ```text
//! difftest fin-lockstep run   [--file F]... [--dir D]          the scenario files (default: scenarios/fin)
//! difftest fin-lockstep batch --count N --rounds R --seed S    N drawn chains of R rounds (R at most 5)
//! difftest fin-lockstep write --file F --out DIR               the chain of a scenario as stored files
//! difftest fin-lockstep show  --file F                         one line per round of a scenario's chain, the reference's counts and seat changes
//! difftest fin-lockstep gate  --file F                         judge the summary of an enforced chain with set changes
//! difftest fin-lockstep dump  --file F --out DIR [--no-restart] both engines' states at the round starts (dump.rs)
//! difftest fin-lockstep twotip [--plan F]... [--dir D]          the two-tip plans at the state level (twotip_state.rs; default: scenarios/fin-twotip)
//! ```
//!
//! Every chain is built with its scenario's leader (the rules model unless the file names `rust`) and
//! the state machine following, judged against
//! the finality reference (`ref_check.py`), and its last blocks are reverted and replayed. Nothing
//! here starts a network, a server or a devnet. A chain longer than 5 rounds is refused before an
//! engine starts (plan section 7.0: chains built without a network stay within 5 rounds).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::fin_scenario::{
    FinScenario, engines_of, judge_against_reference, leader_parameter_differences, load_dir,
    revert_and_replay, run_scenario, scenario_dir,
};
use super::id::Engine;
use super::slots::{Down, MAX_ROUNDS, SlotPlan, SlotRun, run_slots};
use crate::n1::Res;
use crate::n1::bridge::Bridge;
use crate::n1::mapping::SEATS;
use crate::n1::rng::Rng;
use crate::n1::scenario::parse_intent;

const USAGE: &str = "usage: difftest fin-lockstep run [--file F]... [--dir D] | batch --count N --rounds R --seed S | write --file F --out DIR | show --file F | gate --file F | dump --file F --out DIR [--no-restart] | twotip [--plan F]... [--dir D]";

fn engines() -> Res<Vec<Box<dyn Engine>>> {
    Ok(vec![
        Box::new(Bridge::start_by_slot()?),
        Box::new(super::id::StateEngine::by_slot()),
    ])
}

/// The entry point of `difftest fin-lockstep`.
pub fn main(args: Vec<String>) -> ExitCode {
    match run_command(args) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("fin-lockstep: {message}");
            ExitCode::from(2)
        }
    }
}

fn run_command(args: Vec<String>) -> Res<ExitCode> {
    let mut it = args.into_iter();
    let verb = it.next().ok_or(USAGE)?;
    let (mut files, mut dirs): (Vec<PathBuf>, Vec<PathBuf>) = (Vec::new(), Vec::new());
    let mut plans: Vec<PathBuf> = Vec::new();
    let (mut count, mut rounds, mut seed, mut out) = (0usize, 0u32, "1".to_owned(), None);
    let mut restart = true;
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--no-restart" => restart = false,
            "--file" => files.push(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--plan" => plans.push(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--dir" => dirs.push(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--count" => count = it.next().and_then(|v| v.parse().ok()).ok_or(USAGE)?,
            "--rounds" => rounds = it.next().and_then(|v| v.parse().ok()).ok_or(USAGE)?,
            "--seed" => seed = it.next().ok_or(USAGE)?,
            "--out" => out = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            _ => return Err(USAGE.into()),
        }
    }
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
            let mut failed = false;
            for s in &scenarios {
                let mut e = engines_of(s)?;
                let (_, verdicts) = run_scenario(s, &mut e)?;
                if verdicts.differences.is_empty() {
                    println!("{}: ok, {} blocks", verdicts.id, verdicts.blocks);
                } else {
                    failed = true;
                    println!("{}: FAILED, {} blocks", verdicts.id, verdicts.blocks);
                    for line in &verdicts.differences {
                        println!("  {line}");
                    }
                }
            }
            Ok(if failed {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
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
            let mut failed = false;
            for index in 0..count {
                let plan = drawn_plan(&seed, index, rounds)?;
                let mut e = engines()?;
                match run_slots(&mut e, &plan).and_then(|run| judged(&mut e, &run)) {
                    Ok(note) => println!("{}: ok, {note}", plan.name),
                    Err(message) => {
                        failed = true;
                        println!("{}: FAILED, {message}", plan.name);
                    }
                }
            }
            Ok(if failed {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        "write" => {
            let file = files.first().ok_or(USAGE)?;
            let out = out.ok_or(USAGE)?;
            let s = FinScenario::load(file)?;
            let mut e = engines_of(&s)?;
            let (run, verdicts) = run_scenario(&s, &mut e)?;
            if !verdicts.differences.is_empty() {
                return Err(format!(
                    "{} does not pass its checks: {}",
                    s.id,
                    verdicts.differences.join("; ")
                ));
            }
            write_stored(&run, &out)?;
            println!(
                "{}: {} blocks written to {}",
                s.id,
                run.blocks.len(),
                out.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        "show" => {
            let s = FinScenario::load(files.first().ok_or(USAGE)?)?;
            let mut e = engines_of(&s)?;
            let (run, verdicts) = run_scenario(&s, &mut e)?;
            for line in round_lines(&run) {
                println!("{line}");
            }
            // the forging order of each round, by role: what a scenario's two-tips name by forging index
            for (round, seats) in &run.seating {
                let roles: Vec<String> = (seats.order.iter())
                    .map(|p| super::fin_scenario::role_of_position(&s.plan, *p))
                    .collect();
                println!("round {round} order: {}", roles.join(" "));
            }
            if let Ok(reference) = judge_against_reference(&run) {
                let counts: Vec<String> = reference
                    .counts
                    .iter()
                    .map(|(name, n)| format!("{name} {n}"))
                    .collect();
                println!("reference counts: {}", counts.join(", "));
                for change in &reference.seat_changes {
                    println!(
                        "seat change: {} enters for {}, elected at height {} (round {}), in effect from {}",
                        super::fin_scenario::role_of_position(&s.plan, change.entering),
                        super::fin_scenario::role_of_position(&s.plan, change.leaving),
                        change.election_height,
                        change.election_round,
                        change
                            .effect_round
                            .map_or_else(|| "no round".to_owned(), |r| format!("round {r}"))
                    );
                }
                for (accused, p) in &reference.penalties {
                    println!(
                        "penalty: {} for the pair of slot {}, recorded at height {} (round {}), jailed until round {}, withheld until round {}",
                        super::fin_scenario::role_of_position(&s.plan, *accused),
                        p.slot,
                        p.height,
                        p.round,
                        p.jail_end,
                        p.withheld_until
                    );
                }
                if let Some(t) = &run.twotip {
                    for e in &t.evidence {
                        println!(
                            "evidence of the pair at slot {}: {} at height {}",
                            t.pairs.get(e.pair).map_or(0, |p| p.slot),
                            e.verdict.as_deref().unwrap_or("carried"),
                            e.height
                        );
                    }
                }
            }
            for line in &verdicts.differences {
                println!("  {line}");
            }
            Ok(if verdicts.differences.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        "dump" => {
            let s = FinScenario::load(files.first().ok_or(USAGE)?)?;
            let out = out.ok_or(USAGE)?;
            let dumped = super::dump::run_dump(&s, &out, restart)?;
            println!(
                "{}: lines in {} and {}",
                s.id,
                dumped.model.display(),
                dumped.state.display()
            );
            match dumped.outcome {
                Ok(blocks) => {
                    println!("{}: the engines agree to the end, {blocks} blocks", s.id);
                    Ok(ExitCode::SUCCESS)
                }
                Err(message) => {
                    println!("{}: {message}", s.id);
                    Ok(ExitCode::FAILURE)
                }
            }
        }
        "gate" => {
            let file = files.first().ok_or(USAGE)?;
            let summary =
                std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
            let answer =
                super::fin_scenario::run_checker(&super::fin_scenario::gate_checker(), &summary)?;
            if answer["ok"] == serde_json::json!(true) {
                println!("{}: ok, {}", file.display(), answer["counts"]);
                Ok(ExitCode::SUCCESS)
            } else {
                println!("{}: FAILED, {}", file.display(), answer["errors"]);
                Ok(ExitCode::FAILURE)
            }
        }
        "twotip" => {
            // a plan named by --plan must run at the state level; a plan of the directory that seats other than
            // 53 is named and not run (the lockstep chain has 53 seats)
            let mut named = Vec::new();
            for file in &plans {
                named.push(super::tree::TwotipPlan::load(file)?);
            }
            let mut listed = Vec::new();
            if plans.is_empty() && dirs.is_empty() {
                dirs.push(super::tree::plan_dir());
            }
            for dir in &dirs {
                listed.extend(super::tree::load_plans(dir)?);
            }
            let mut failed = false;
            for (plan, must) in named
                .iter()
                .map(|p| (p, true))
                .chain(listed.iter().map(|p| (p, false)))
            {
                if !must && u32::from(plan.seats) != SEATS {
                    println!(
                        "{}: not run at the state level ({} seats; the lockstep chain has {SEATS})",
                        plan.id, plan.seats
                    );
                    continue;
                }
                match super::twotip_state::compare_twotip_state(plan) {
                    Ok(line) => println!("{}: ok, {line}", plan.id),
                    Err(message) => {
                        failed = true;
                        println!("{}: FAILED, {message}", plan.id);
                    }
                }
            }
            Ok(if failed {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        _ => Err(USAGE.into()),
    }
}

/// One line per round of a chain: its heights, blocks, the blocks judged paused, the finalized height at its
/// end and the record of the last advance there.
pub fn round_lines(run: &SlotRun) -> Vec<String> {
    let mut lines = Vec::new();
    for round in 1..=run.rounds {
        let blocks: Vec<_> = run.blocks.iter().filter(|b| b.round == round).collect();
        let (Some(first), Some(last)) = (blocks.first(), blocks.last()) else {
            lines.push(format!("round {round}: no block"));
            continue;
        };
        let paused = blocks
            .iter()
            .filter(|b| b.finality.is_some_and(|f| f.paused))
            .count();
        let tail = match last.finality {
            Some(f) => format!(
                ", {paused} paused, finalized {}, last advance {:?}",
                f.finalized, f.last_advance
            ),
            None => String::new(),
        };
        lines.push(format!(
            "round {round}: heights {}..={}, {} blocks{tail}",
            first.height,
            last.height,
            blocks.len()
        ));
    }
    lines
}

/// The reference's judgement and the revert and replay check of a chain; a line to print.
fn judged(engines: &mut [Box<dyn Engine>], run: &SlotRun) -> Res<String> {
    if let Some(refused) = run
        .outcomes
        .iter()
        .find(|o| o.verdict != crate::n1::scenario::Verdict::Accepted)
    {
        return Err(format!(
            "intent {} at height {} was not accepted: {:?}",
            refused.intent, refused.height, refused.verdict
        ));
    }
    let parameters = leader_parameter_differences(run);
    if !parameters.is_empty() {
        return Err(parameters.join("; "));
    }
    let reference = judge_against_reference(run)?;
    let since_restart = run
        .blocks
        .iter()
        .filter(|b| b.height > run.restarted_at)
        .count();
    revert_and_replay(engines, run, since_restart.min(7))?;
    let missed: usize = run.blocks.iter().map(|b| b.missed.len()).sum();
    Ok(format!(
        "{} blocks, {} missed slots, {} empty rounds",
        run.blocks.len(),
        missed,
        reference.empty_rounds.len()
    ))
}

/// Write `genesis/<name>.json` and `chains/<name>.json` of a chain under `dir`.
pub fn write_stored(run: &SlotRun, dir: &Path) -> Res<()> {
    let name = run.name.as_str();
    let put = |sub: &str, value: serde_json::Value| -> Res<()> {
        let path = dir.join(sub).join(format!("{name}.json"));
        std::fs::create_dir_all(path.parent().ok_or("a path")?)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let mut text = serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?;
        text.push('\n');
        std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
    };
    put("genesis", run.genesis_file()?)?;
    put("chains", run.chain_file())
}

/// The plan drawn for chain `index` of the batch `seed`: validators down for stretches of slots,
/// stretches in which nobody forges (now and then a whole round), two voters whose ballots move the
/// ranking and a few consensus-key updates.
pub fn drawn_plan(seed: &str, index: usize, rounds: u32) -> Res<SlotPlan> {
    let name = format!("batch-{seed}-{index}");
    let mut rng = Rng::new(&format!("fin-lockstep/{seed}/{index}"));
    let end = rounds * SEATS;
    let down: Vec<Down> = (0..rng.between(0, 5))
        .map(|_| {
            let from = rng.between(1, u64::from(end) - 2) as u32;
            let to = (from + rng.between(0, u64::from(SEATS) * 2) as u32).min(end - 1);
            Down {
                validator: format!("v{}", rng.between(1, u64::from(SEATS))),
                from,
                to,
            }
        })
        .collect();
    let mut silent: Vec<(u32, u32)> = Vec::new();
    let mut silent_total = 0u32;
    for _ in 0..rng.between(0, 2) {
        let whole_round = rng.below(4) == 0 && rounds >= 3;
        let (from, len) = if whole_round {
            let round = rng.between(2, u64::from(rounds) - 1) as u32;
            ((round - 1) * SEATS, SEATS)
        } else {
            (
                rng.between(1, u64::from(end) - 10) as u32,
                rng.between(1, 20) as u32,
            )
        };
        let from = from.max(1);
        let to = (from + len - 1).min(end - 2);
        if silent_total + (to - from + 1) <= end / 2
            && !silent.iter().any(|(a, b)| from <= *b && *a <= to)
        {
            silent_total += to - from + 1;
            silent.push((from, to));
        }
    }
    let early = (end / 3).max(6);
    let mut intents = Vec::new();
    let mut funding = vec![
        ("a1".to_owned(), 1_000_000_000_000u128),
        ("a2".to_owned(), 2_000_000_000_000),
    ];
    let (first, second) = (rng.between(1, 20) as u32, rng.between(21, 34) as u32);
    for (voter, from, at) in [
        ("a1", first, rng.between(3, u64::from(early))),
        ("a2", second, rng.between(3, u64::from(early))),
    ] {
        let votes: Vec<serde_json::Value> = (from..from + 20)
            .map(|p| serde_json::json!([format!("v{p}"), 5]))
            .collect();
        intents
            .push(serde_json::json!({"at": at, "kind": "vote", "sender": voter, "votes": votes}));
    }
    let mut updaters: Vec<u32> = Vec::new();
    let wanted = rng.between(0, 3) as usize;
    while updaters.len() < wanted {
        let position = rng.between(1, u64::from(SEATS)) as u32;
        if !updaters.contains(&position) {
            updaters.push(position);
        }
    }
    for position in updaters {
        let at = rng.between(3, u64::from(early) + 20);
        funding.push((format!("v{position}"), 100_000_000_000));
        intents.push(serde_json::json!({"at": at, "kind": "update", "sender": format!("v{position}"), "role": "consensus"}));
    }
    // intents in the order of their heights, as a scenario file lists them
    intents.sort_by_key(|i| i["at"].as_u64().unwrap_or(0));
    let intents = intents
        .iter()
        .enumerate()
        .map(|(i, v)| parse_intent(i, v))
        .collect::<Res<Vec<_>>>()?;
    let plan = SlotPlan {
        name,
        seed: format!("fin-{seed}-{index}"),
        rounds,
        accounts: vec!["a1".to_owned(), "a2".to_owned()],
        intents,
        funding: funding.into_iter().collect(),
        down,
        silent,
        twotips: Vec::new(),
        recoveries: Vec::new(),
    };
    plan.check()?;
    Ok(plan)
}
