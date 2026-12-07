//! The scenario files of a run, loaded together and checked as a set before anything starts: every
//! scenario of the run has a file, every check is complete, every node named exists, every fault
//! is undone, and every generator stage the files call is one the generator has or is asked for.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use super::format::{Action, ScenarioFile, Trigger};
use crate::live_id::rules;
use crate::live_id::run::{Res, RunSpec};
use crate::live_id::scenarios::well_formed;

/// The generator commands that exist (`tools/txgen`).
pub const PRESENT_STAGES: [&str; 10] = [
    "fund",
    "traffic",
    "negative",
    "burn-edge",
    "votes-edge",
    "names-edge",
    "registration-edge",
    "wide",
    "weight",
    "offline-vote",
];

/// The generator commands the scenarios call that the generator does not have yet, and what each
/// must do (none now). A stage listed here takes the generator's global options (`--dir`,
/// `--node`, `--seed`) and acts as the cast of its seed after a `fund` with the same seed; it
/// prints one line per posted transaction, and one
/// `index<TAB>operation<TAB>expected ..<TAB>got ..<TAB>ok|MISMATCH` line per refusal it expects
/// (the form of `negative`), and exits 0 only when every expectation held.
pub const REQUESTED_STAGES: [(&str, &str); 0] = [];

/// Whether `stage` is a generator command that exists.
pub fn stage_present(stage: &str) -> bool {
    PRESENT_STAGES.contains(&stage)
}

/// Whether `stage` is one the scenarios may call.
pub fn stage_known(stage: &str) -> bool {
    stage_present(stage) || REQUESTED_STAGES.iter().any(|(name, _)| *name == stage)
}

/// The directory of the stored scenario files.
pub fn default_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/live-id")
}

/// Every scenario file of `dir`, by file name.
pub fn load_dir(dir: &Path) -> Res<Vec<ScenarioFile>> {
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort();
    paths
        .iter()
        .map(|p| {
            let text = fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
            ScenarioFile::parse(&text).map_err(|e| format!("{}: {e}", p.display()))
        })
        .collect()
}

/// The files `spec` runs, in scenario order, checked as a set.
pub fn for_run(all: Vec<ScenarioFile>, spec: &RunSpec) -> Res<Vec<ScenarioFile>> {
    // A scenario may have a file for each run that carries it (S-ID-L16 in `id-b` and again in
    // `id-e`, S-ID-L17 in the two flood arms): the pair of scenario and run is what is unique.
    let mut seen = BTreeSet::new();
    for file in &all {
        if !seen.insert((file.id, file.run)) {
            return Err(format!(
                "{} has two files for {}",
                file.id.label(),
                file.run.name()
            ));
        }
    }
    let mut mine = Vec::new();
    for id in &spec.scenarios {
        let Some(file) = all.iter().find(|f| f.id == *id && f.run == spec.run) else {
            return Err(match all.iter().find(|f| f.id == *id) {
                Some(other) => format!(
                    "{} is a scenario of {}, not of {}",
                    id.label(),
                    other.run.name(),
                    spec.run.name()
                ),
                None => format!("{} has no scenario file", id.label()),
            });
        };
        validate(file, spec)?;
        mine.push(file.clone());
    }
    Ok(mine)
}

/// The nodes a run has to act on: the five validator nodes.
fn node_ok(node: u32) -> bool {
    (1..=5).contains(&node)
}

fn validate(file: &ScenarioFile, spec: &RunSpec) -> Res<()> {
    let label = file.id.label();
    let end = spec.end_height();
    let mut stopped: BTreeSet<u32> = BTreeSet::new();
    let mut cut = false;
    let mut flooding = false;
    // The lowest height each step can fire at: a step relative to the one before it fires that many
    // blocks after it (or later, when the chain is ahead of the wait).
    let mut earliest: Option<u32> = None;
    for step in &file.steps {
        earliest = match step.at {
            Trigger::Height(h) => Some(h),
            Trigger::Round { round, end: false } => Some(rules::first_height(round, spec.seats())),
            Trigger::Round { round, end: true } => Some(rules::last_height(round, spec.seats())),
            Trigger::After(n) => earliest.map(|p| p.saturating_add(n)),
        };
        for check in step.checks.iter().filter(|c| c.kind == "hosted-produced") {
            let to = check.params.get("to").and_then(|v| v.as_u64());
            if let (Some(to), Some(at)) = (to, earliest)
                && to > u64::from(at)
            {
                return Err(format!(
                    "{label}: step {:?} reads the blocks up to {to} when it fires at height {at}: the window does not exist yet",
                    step.name
                ));
            }
        }
        match step.at {
            Trigger::Height(h) if h < 3 || h > end => {
                return Err(format!(
                    "{label}: step {:?} is at height {h}, outside 3..={end}",
                    step.name
                ));
            }
            Trigger::Round { round, .. } if round == 0 || round > spec.rounds => {
                return Err(format!(
                    "{label}: step {:?} is in round {round} of a {}-round run",
                    step.name, spec.rounds
                ));
            }
            _ => {}
        }
        for check in &step.checks {
            well_formed(check).map_err(|e| format!("{label}: step {:?}: {e}", step.name))?;
        }
        let Some(action) = &step.action else { continue };
        match action {
            Action::Txgen { stage, node, .. } => {
                if !stage_known(stage) {
                    return Err(format!(
                        "{label}: step {:?} calls the unknown generator stage {stage:?}",
                        step.name
                    ));
                }
                if !node_ok(*node) {
                    return Err(format!(
                        "{label}: step {:?} posts to node {node}",
                        step.name
                    ));
                }
            }
            Action::Stop { node, .. } => {
                if !node_ok(*node) {
                    return Err(format!("{label}: step {:?} stops node {node}", step.name));
                }
                stopped.insert(*node);
            }
            Action::Start { node, .. } => {
                if !stopped.remove(node) {
                    return Err(format!(
                        "{label}: step {:?} starts node {node}, which no step stopped",
                        step.name
                    ));
                }
            }
            Action::Restart { node, .. } | Action::LocalConnect { node, .. } if !node_ok(*node) => {
                return Err(format!("{label}: step {:?} acts on node {node}", step.name));
            }
            Action::Partition { groups } => {
                let nodes: Vec<u32> = groups.iter().flatten().copied().collect();
                let distinct: BTreeSet<u32> = nodes.iter().copied().collect();
                if groups.len() < 2
                    || distinct.len() != nodes.len()
                    || distinct.iter().any(|n| !(1..=7).contains(n))
                {
                    return Err(format!(
                        "{label}: step {:?}: a partition names two groups or more of distinct nodes 1 to 7",
                        step.name
                    ));
                }
                cut = true;
            }
            Action::Flood { plan } => {
                if plan.blocks > spec.seats() {
                    return Err(format!(
                        "{label}: step {:?} floods for {} blocks, more than a round of {}",
                        step.name,
                        plan.blocks,
                        spec.seats()
                    ));
                }
                // The requests name blocks up to the height flood::MIN_TIP: the flood starts later.
                let starts = match step.at {
                    Trigger::Height(h) => Some(h),
                    Trigger::Round { round, end: false } => {
                        Some(rules::first_height(round, spec.seats()))
                    }
                    _ => None,
                };
                if starts.is_some_and(|h| h < crate::live_id::flood::MIN_TIP) {
                    return Err(format!(
                        "{label}: step {:?} floods before height {}",
                        step.name,
                        crate::live_id::flood::MIN_TIP
                    ));
                }
                if !spec.run.is_flood() {
                    return Err(format!(
                        "{label}: step {:?} floods, which only a flood run does",
                        step.name
                    ));
                }
                if flooding {
                    return Err(format!(
                        "{label}: step {:?} floods while a flood runs",
                        step.name
                    ));
                }
                flooding = true;
            }
            Action::FloodStop => {
                if !flooding {
                    return Err(format!(
                        "{label}: step {:?} stops a flood no step started",
                        step.name
                    ));
                }
                flooding = false;
            }
            Action::Heal => {
                if !cut {
                    return Err(format!(
                        "{label}: step {:?} heals a partition no step made",
                        step.name
                    ));
                }
                cut = false;
            }
            _ => {}
        }
    }
    if !stopped.is_empty() {
        return Err(format!(
            "{label}: node {:?} is stopped and never started",
            stopped
        ));
    }
    if cut {
        return Err(format!("{label}: the partition is never healed"));
    }
    if flooding {
        return Err(format!("{label}: the flood is never stopped"));
    }
    Ok(())
}

/// The generator stages that `files` call and the generator does not have.
pub fn missing_stages(files: &[ScenarioFile]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for file in files {
        for step in &file.steps {
            if let Some(Action::Txgen { stage, .. }) = &step.action
                && !stage_present(stage)
            {
                out.insert(stage.clone());
            }
        }
    }
    out.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_id::run::{RunId, RunSpec, parse_scenarios};

    #[test]
    fn the_stored_files_cover_the_runs_and_pass_the_set_checks() {
        let all = load_dir(&default_dir()).unwrap();
        assert_eq!(
            all.len(),
            15 + 3,
            "15 of id-a, id-b and id-dist, two flood arms, the L16 re-run"
        );
        for run in [
            RunId::IdA,
            RunId::IdB,
            RunId::IdC,
            RunId::IdD,
            RunId::IdE,
            RunId::IdDist,
        ] {
            let spec = RunSpec::standard(run);
            let files = for_run(all.clone(), &spec).unwrap();
            assert_eq!(files.len(), spec.scenarios.len());
        }
    }

    #[test]
    fn the_distribution_scenario_makes_the_genesis_checks_at_both_ends_and_calls_no_generator() {
        let all = load_dir(&default_dir()).unwrap();
        let spec = RunSpec::standard(RunId::IdDist);
        let files = for_run(all, &spec).unwrap();
        assert_eq!(files.len(), 1);
        let file = &files[0];
        assert_eq!(file.id.label(), "S-ID-L15");
        assert_eq!(file.run, RunId::IdDist);
        assert!(
            file.steps
                .iter()
                .all(|s| !matches!(s.action, Some(Action::Txgen { .. }))),
            "the chain has no funded cast: the scenario reads the API only"
        );
        let kinds = |step: &str| -> BTreeSet<String> {
            file.steps
                .iter()
                .filter(|s| s.name == step)
                .flat_map(|s| s.checks.iter().map(|c| c.kind.clone()))
                .collect()
        };
        for step in ["genesis-in-place", "round-2"] {
            for kind in [
                "genesis-block",
                "genesis-supply",
                "pool-authentication",
                "pool-balances",
                "nodes-agree",
            ] {
                assert!(kinds(step).contains(kind), "{step} lacks {kind}");
            }
        }
        // Each of the five nodes forges what it hosts in the second round, exactly.
        let mins: Vec<u64> = file
            .steps
            .iter()
            .filter(|s| s.name == "round-2")
            .flat_map(|s| s.checks.iter())
            .filter(|c| c.kind == "hosted-produced")
            .filter_map(|c| c.params["min"].as_u64())
            .collect();
        assert_eq!(mins, vec![11, 11, 11, 10, 10]);
        assert_eq!(mins.iter().sum::<u64>(), 53);
    }

    #[test]
    fn the_generator_stages_the_files_call_are_those_present_or_requested() {
        let all = load_dir(&default_dir()).unwrap();
        let mut called = BTreeSet::new();
        for file in &all {
            for step in &file.steps {
                if let Some(Action::Txgen { stage, .. }) = &step.action {
                    assert!(stage_known(stage), "{stage}");
                    called.insert(stage.clone());
                }
            }
        }
        for (name, _) in REQUESTED_STAGES {
            assert!(
                called.contains(name),
                "no scenario calls the requested stage {name}"
            );
        }
        for name in PRESENT_STAGES {
            assert!(called.contains(name), "no scenario calls {name}");
        }
        assert_eq!(missing_stages(&all).len(), REQUESTED_STAGES.len());
    }

    #[test]
    fn every_generator_stage_the_files_call_is_present_and_none_is_requested() {
        for name in [
            "burn-edge",
            "votes-edge",
            "names-edge",
            "registration-edge",
            "wide",
            "weight",
            "offline-vote",
        ] {
            assert!(stage_present(name), "{name}");
        }
        assert!(REQUESTED_STAGES.is_empty());
        let all = load_dir(&default_dir()).unwrap();
        assert!(missing_stages(&all).is_empty());
        for run in [RunId::IdA, RunId::IdB] {
            let files = for_run(all.clone(), &RunSpec::standard(run)).unwrap();
            assert!(missing_stages(&files).is_empty(), "{run:?}");
        }
    }

    #[test]
    fn a_subset_of_a_run_takes_its_own_files_only() {
        let all = load_dir(&default_dir()).unwrap();
        let spec = RunSpec::new(RunId::IdA, 5, 53, 2, parse_scenarios("L01,L14").unwrap()).unwrap();
        let files = for_run(all, &spec).unwrap();
        assert_eq!(
            files.iter().map(|f| f.id.0).collect::<Vec<_>>(),
            vec![1, 14]
        );
    }

    fn file(run: &str, steps: &str) -> ScenarioFile {
        ScenarioFile::parse(&format!(
            "{{\"id\":\"S-ID-L01\",\"title\":\"t\",\"run\":\"{run}\",\"steps\":[{steps}]}}"
        ))
        .unwrap()
    }

    #[test]
    fn faults_must_be_undone_and_steps_must_fall_inside_the_run() {
        let spec = RunSpec::new(RunId::IdA, 5, 53, 2, parse_scenarios("L01").unwrap()).unwrap();
        let check = |steps: &str| for_run(vec![file("id-a", steps)], &spec).map(|_| ());
        let stop =
            r#"{"name":"s","at":{"height":10},"do":{"action":"stop","node":2,"role":"forger"}}"#;
        assert!(check(stop).unwrap_err().contains("never started"));
        let start = r#"{"name":"t","at":{"afterBlocks":3},"do":{"action":"start","node":2,"role":"forger"}}"#;
        assert!(check(&format!("{stop},{start}")).is_ok());
        assert!(
            check(start.replace("afterBlocks\":3", "height\":9").as_str())
                .unwrap_err()
                .contains("no step stopped")
        );
        let late =
            r#"{"name":"l","at":{"height":107},"check":[{"kind":"nodes-agree","within":1}]}"#;
        assert!(check(late).unwrap_err().contains("outside"));
        let r3 = r#"{"name":"l","at":{"round":3,"position":"start"},"check":[{"kind":"nodes-agree","within":1}]}"#;
        assert!(check(r3).unwrap_err().contains("round 3"));
        let heal = r#"{"name":"h","at":{"height":10},"do":{"action":"heal"}}"#;
        assert!(check(heal).unwrap_err().contains("no step made"));
        let bad = r#"{"name":"b","at":{"height":10},"check":[{"kind":"nodes-agree"}]}"#;
        assert!(check(bad).unwrap_err().contains("needs"));
        let stage = r#"{"name":"g","at":{"height":10},"do":{"action":"txgen","stage":"explode","node":1,"part":"x"}}"#;
        assert!(
            check(stage)
                .unwrap_err()
                .contains("unknown generator stage")
        );
    }

    #[test]
    fn the_flood_arms_have_a_file_each_and_the_l16_rerun_does_not_clash_with_the_l16_of_id_b() {
        let all = load_dir(&default_dir()).unwrap();
        let arm = |run: RunId| {
            for_run(all.clone(), &RunSpec::standard(run))
                .unwrap()
                .remove(0)
        };
        let (c, d, e) = (arm(RunId::IdC), arm(RunId::IdD), arm(RunId::IdE));
        assert_eq!((c.id.0, d.id.0, e.id.0), (17, 17, 16));
        assert_eq!((c.run, d.run, e.run), (RunId::IdC, RunId::IdD, RunId::IdE));
        // Each flood arm starts a flood, stops it, and checks that it sent; the sentry arm also
        // holds the private relay's validator to the strict form.
        for file in [&c, &d] {
            let starts = file
                .steps
                .iter()
                .filter(|s| matches!(s.action, Some(Action::Flood { .. })))
                .count();
            let stops = file
                .steps
                .iter()
                .filter(|s| matches!(s.action, Some(Action::FloodStop)))
                .count();
            assert_eq!((starts, stops), (1, 1));
            assert!(
                file.steps
                    .iter()
                    .flat_map(|s| &s.checks)
                    .any(|k| k.kind == "flood-delivered")
            );
        }
        let strict = |f: &ScenarioFile| {
            f.steps
                .iter()
                .flat_map(|s| &s.checks)
                .filter(|k| k.kind == "hosted-produced" || k.kind == "counted")
                .count()
        };
        assert!(strict(&c) >= 3 && strict(&d) == 0);
        // The id-b file of L16 is still the id-b run's.
        let b = for_run(all, &RunSpec::standard(RunId::IdB)).unwrap();
        assert!(b.iter().any(|f| f.id.0 == 16 && f.run == RunId::IdB));
    }

    #[test]
    fn the_three_round_form_of_each_flood_arm_floods_the_third_round_and_passes_the_set_checks() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/live-id-flood-3r");
        let all = load_dir(&dir).unwrap();
        assert_eq!(all.len(), 2);
        for run in [RunId::IdC, RunId::IdD] {
            let spec = RunSpec::new(run, 5, 53, 3, parse_scenarios("L17").unwrap()).unwrap();
            let files = for_run(all.clone(), &spec).unwrap();
            let flood = files[0]
                .steps
                .iter()
                .find(|s| matches!(s.action, Some(Action::Flood { .. })))
                .unwrap();
            assert_eq!(
                flood.at,
                Trigger::Round {
                    round: 3,
                    end: false
                }
            );
            // Two rounds are not enough for this form: it floods round 3.
            let two = RunSpec::new(run, 5, 53, 2, parse_scenarios("L17").unwrap()).unwrap();
            assert!(for_run(all.clone(), &two).unwrap_err().contains("round 3"));
        }
    }

    #[test]
    fn a_check_of_who_produced_in_a_range_fires_only_once_the_range_exists() {
        let of = |steps: &str| {
            ScenarioFile::parse(&format!(
                "{{\"id\":\"S-ID-L11\",\"title\":\"t\",\"run\":\"id-b\",\"steps\":[{steps}]}}"
            ))
            .unwrap()
        };
        let spec = RunSpec::standard(RunId::IdB);
        let down = r#"{"name":"down","at":{"height":24},"do":{"action":"stop","node":2,"role":"relay","kill":true}}"#;
        let up =
            r#"{"name":"up","at":{"height":36},"do":{"action":"start","node":2,"role":"relay"}}"#;
        let read = |at: &str| {
            format!(
                r#"{{"name":"read","at":{at},"check":[{{"kind":"hosted-produced","node":2,"from":24,"to":36,"min":1}}]}}"#
            )
        };
        // Read at the last height of the range, or later: the range exists.
        for at in [
            r#"{"height":36}"#,
            r#"{"height":40}"#,
            r#"{"afterBlocks":0}"#,
            r#"{"afterBlocks":4}"#,
            r#"{"afterBlocks":9}"#,
        ] {
            let steps = format!("{down},{up},{}", read(at));
            assert!(validate(&of(&steps), &spec).is_ok(), "{at}");
        }
        // Read before the range ends (or in a round that ends sooner): not yet.
        for early in [
            r#"{"height":32}"#,
            r#"{"height":35}"#,
            r#"{"round":1,"position":"start"}"#,
        ] {
            let steps = format!("{down},{},{up}", read(early));
            let error = validate(&of(&steps), &spec).unwrap_err();
            assert!(
                error.contains("window does not exist yet"),
                "{early}: {error}"
            );
        }
        // A step relative to the one before it counts from there.
        let steps = format!("{down},{}", read(r#"{"afterBlocks":3}"#));
        let error = validate(&of(&steps), &spec).unwrap_err();
        assert!(error.contains("window does not exist yet"), "{error}");
    }

    #[test]
    fn the_failover_scenario_counts_only_the_blocks_forged_while_the_relay_was_down_and_keeps_the_rest_of_its_timeline()
     {
        let all = load_dir(&default_dir()).unwrap();
        let file = all.iter().find(|f| f.id.label() == "S-ID-L11").unwrap();
        let at = |name: &str| file.steps.iter().find(|s| s.name == name).unwrap().at;
        let order: Vec<&str> = file.steps.iter().map(|s| s.name.as_str()).collect();
        // The relay is back at height 36 before the check, the check is at height 40.
        assert_eq!(
            order,
            [
                "links",
                "local-process",
                "relay-down",
                "relay-up",
                "failover-forges",
                "forger-restart",
                "relay-restart",
                "settled"
            ]
        );
        assert_eq!(at("relay-down"), Trigger::Height(24));
        assert_eq!(at("relay-up"), Trigger::Height(36));
        assert_eq!(at("failover-forges"), Trigger::Height(40));
        assert_eq!(at("forger-restart"), Trigger::Height(44));
        assert_eq!(at("relay-restart"), Trigger::After(6));
        assert_eq!(at("settled"), Trigger::After(10));
        // The window ends at the height the relay is up again (a scenario window, not a rule of
        // the product), so only blocks forged while the relay was down count.
        let check = &file
            .steps
            .iter()
            .find(|s| s.name == "failover-forges")
            .unwrap()
            .checks[0];
        assert_eq!(check.kind, "hosted-produced");
        let param = |k: &str| check.params[k].as_u64().unwrap();
        assert_eq!(
            (param("node"), param("from"), param("to"), param("min")),
            (2, 25, 36, 1)
        );
    }

    #[test]
    fn a_flood_must_start_in_a_flood_run_and_be_stopped_once_and_only_once() {
        let flood = r#"{"name":"on","at":{"height":60},"do":{"action":"flood","clients":4,"rate":2,"ahead":2,"blocks":10}}"#;
        let off = r#"{"name":"off","at":{"afterBlocks":10},"do":{"action":"floodStop"}}"#;
        let of = |run: &str, steps: &str| {
            ScenarioFile::parse(&format!(
                "{{\"id\":\"S-ID-L17\",\"title\":\"t\",\"run\":\"{run}\",\"steps\":[{steps}]}}"
            ))
            .unwrap()
        };
        let spec = RunSpec::standard(RunId::IdC);
        let check = |steps: &str| for_run(vec![of("id-c", steps)], &spec).map(|_| ());
        assert!(check(&format!("{flood},{off}")).is_ok());
        assert!(check(flood).unwrap_err().contains("never stopped"));
        let lone = off.replace("{\"afterBlocks\":10}", "{\"height\":70}");
        assert!(check(&lone).unwrap_err().contains("no step started"));
        let second = flood.replace("\"on\"", "\"on2\"");
        assert!(
            check(&format!("{flood},{second},{off}"))
                .unwrap_err()
                .contains("while a flood runs")
        );
        // A flood in a run that is not a flood run is refused.
        let a = RunSpec::new(RunId::IdA, 5, 53, 2, parse_scenarios("L01").unwrap()).unwrap();
        let mut file = of("id-a", &format!("{flood},{off}"));
        file.id = crate::live_id::run::ScenarioId(1);
        assert!(
            for_run(vec![file], &a)
                .unwrap_err()
                .contains("only a flood run does")
        );
        // A flood longer than a round, or one that starts before the chain holds the blocks it asks for.
        let long = flood.replace("\"blocks\":10", "\"blocks\":54");
        assert!(
            check(&format!("{long},{off}"))
                .unwrap_err()
                .contains("more than a round")
        );
        let early = flood.replace("\"height\":60", "\"height\":20");
        assert!(
            check(&format!("{early},{off}"))
                .unwrap_err()
                .contains("floods before height")
        );
        // The plan's bounds are checked when the file is read.
        let wide = flood.replace("\"clients\":4", "\"clients\":500");
        assert!(
            ScenarioFile::parse(&format!(
                "{{\"id\":\"S-ID-L17\",\"title\":\"t\",\"run\":\"id-c\",\"steps\":[{wide},{off}]}}"
            ))
            .unwrap_err()
            .contains("clients")
        );
    }

    #[test]
    fn a_file_of_the_other_run_is_refused() {
        let spec = RunSpec::new(RunId::IdA, 5, 53, 2, parse_scenarios("L01").unwrap()).unwrap();
        let wrong = file(
            "id-b",
            r#"{"name":"c","at":{"height":10},"check":[{"kind":"nodes-agree","within":1}]}"#,
        );
        assert!(
            for_run(vec![wrong], &spec)
                .unwrap_err()
                .contains("not of id-a")
        );
    }
}
