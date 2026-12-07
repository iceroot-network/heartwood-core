//! The scenario files of a live run of the asset release, loaded together and checked as a set
//! before anything starts: every scenario file has a run that may carry it, every check is
//! complete, every placeholder has a form a run can fill, every node named exists, every stopped
//! forger is started again or left stopped on purpose, every generator stage is one the generator
//! has, and every step's trigger lies inside the run.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::ac_format::{AcRun, AcScenario, AcTrigger};
use super::format::Action;
use crate::live_id::ac_checks::{placeholder_syntax, well_formed};
use crate::live_id::rules;
use crate::live_id::run::Res;
use crate::live_id::scenarios::well_formed as id_well_formed;

/// The seats of a round on the runs: 53 validators.
pub const SEATS: u32 = 53;

/// The generator commands of the asset release (`tools/txgen`), by the sequence they belong to.
pub const AC_STAGES: [&str; 43] = [
    "asset-setup",
    "asset-early",
    "asset-create",
    "asset-distribute",
    "asset-burn",
    "asset-metadata",
    "asset-authority",
    "asset-exit",
    "asset-builder-refusals",
    "lock-setup",
    "lock-create",
    "lock-refusals",
    "lock-vote",
    "lock-weight",
    "lock-claim",
    "lock-pause-probe",
    "lock-near",
    "lock-equal",
    "lock-fee",
    "lock-spam",
    "ladder-create",
    "ladder-give",
    "ladder-timelock",
    "ladder-revoke",
    "ladder-claimed-exit",
    "htlc-lock",
    "htlc-claim",
    "htlc-refund",
    "swap-setup",
    "swap-take",
    "swap-repeat",
    "swap-cancelled",
    "swap-expired",
    "swap-carried-key",
    "swap-multisig-maker",
    "swap-other-chain",
    "swap-maker-next",
    "swap-pool-setup",
    "swap-pool-evict",
    "swap-pool-race",
    "swap-pool-replace",
    "swap-pool-flood",
    "swap-pool-griefing",
];

/// Whether `stage` is a generator command a scenario of the asset release may call.
pub fn stage_known(stage: &str) -> bool {
    AC_STAGES.contains(&stage) || crate::scenario_id::catalog::stage_known(stage)
}

/// The directory of the stored scenario files, one directory per milestone.
pub fn default_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios")
}

/// Every scenario file of the milestone directory `ac<n>` under `root` that `run` carries, in the
/// order of their ids.
pub fn load_run(root: &Path, run: AcRun) -> Res<Vec<AcScenario>> {
    let dir = root.join(run.directory());
    let mut paths: Vec<PathBuf> = fs::read_dir(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort();
    let mut all = Vec::new();
    for path in &paths {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file = AcScenario::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if file.run == run {
            all.push(file);
        }
    }
    all.sort_by(|a, b| a.id.cmp(&b.id));
    let mut seen = BTreeSet::new();
    for file in &all {
        if !seen.insert(file.id.clone()) {
            return Err(format!("{} has two files", file.id.label()));
        }
    }
    if all.is_empty() {
        return Err(format!("{} has no scenario file", run.name()));
    }
    validate_after(&all, &every_step(root)?)?;
    for file in &all {
        validate(file)?;
    }
    Ok(all)
}

/// Every step of every scenario file of the asset release's milestones under `root`, as
/// `label/name`: what an `after` may name.
fn every_step(root: &Path) -> Res<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for n in 1..=4 {
        let dir = root.join(format!("ac{n}"));
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for path in entries.flatten().map(|e| e.path()) {
            if path.extension().is_none_or(|x| x != "json") {
                continue;
            }
            let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let file = AcScenario::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
            out.extend(
                file.steps
                    .iter()
                    .map(|s| format!("{}/{}", file.id.label(), s.name)),
            );
        }
    }
    Ok(out)
}

/// The `after` of every step names a step of a scenario file of the milestones (`universe`): an
/// unknown label or an unknown step is a load error, never ignored. A step of a scenario that
/// another milestone's run carries (the ladder carries both) waits for nothing in a run without
/// that scenario. No step waits for itself and the waits make no cycle (the order inside a file
/// counts as a wait too).
fn validate_after(files: &[AcScenario], universe: &BTreeSet<String>) -> Res<()> {
    // The steps by `label/name`, each with what it waits for: the step before it in its file and
    // its `after`.
    let mut waits: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for file in files {
        let mut before: Option<String> = None;
        for step in &file.steps {
            let me = format!("{}/{}", file.id.label(), step.name);
            let mut w = step.after.clone();
            w.extend(before.clone());
            waits.insert(me.clone(), w);
            before = Some(me);
        }
    }
    for (me, list) in &waits {
        for r in list {
            if r == me {
                return Err(format!("{me}: a step cannot wait for itself"));
            }
            if !waits.contains_key(r) && !universe.contains(r) {
                return Err(format!(
                    "{me}: \"after\" names {r}, which is no step of any scenario file (an unknown label or step)"
                ));
            }
        }
    }
    // A cycle: a step that is its own ancestor (waits for steps the run does not carry are left out).
    for start in waits.keys() {
        let mut seen: BTreeSet<&String> = BTreeSet::new();
        let mut stack: Vec<&String> = waits[start]
            .iter()
            .filter(|r| waits.contains_key(*r))
            .collect();
        while let Some(at) = stack.pop() {
            if at == start {
                return Err(format!("{start}: the steps wait for each other in a cycle"));
            }
            if seen.insert(at) {
                stack.extend(waits[at].iter().filter(|r| waits.contains_key(*r)));
            }
        }
    }
    Ok(())
}

/// The last height of `run`.
pub fn end_height(run: AcRun) -> u32 {
    rules::end_height(run.rounds(), SEATS)
}

/// The first block of round `round`, when no slot is missed.
fn nominal_effective(run: AcRun) -> Option<u32> {
    run.activation_round()
        .map(|round| rules::first_height(round, SEATS))
}

fn node_ok(node: u32) -> bool {
    (1..=5).contains(&node)
}

fn validate(file: &AcScenario) -> Res<()> {
    let label = file.id.label();
    let run = file.run;
    let end = end_height(run);
    let mut stopped: BTreeSet<u32> = BTreeSet::new();
    let mut cut = false;
    for step in &file.steps {
        let at = match step.at {
            AcTrigger::Height(h) => {
                if h < 3 || h > end {
                    return Err(format!(
                        "{label}: step {:?} is at height {h}, outside 3..={end}",
                        step.name
                    ));
                }
                Some(h)
            }
            AcTrigger::Round { round, .. } => {
                if round == 0 || round > run.rounds() {
                    return Err(format!(
                        "{label}: step {:?} is in round {round} of a {}-round run",
                        step.name,
                        run.rounds()
                    ));
                }
                None
            }
            AcTrigger::After(_) => None,
            AcTrigger::Activation(offset) => {
                let Some(effective) = nominal_effective(run) else {
                    return Err(format!(
                        "{label}: step {:?} is relative to the activation, which {} does not have (the release is in force from height 1)",
                        step.name,
                        run.name()
                    ));
                };
                let at = i64::from(effective) + i64::from(offset);
                if at < 3 || at > i64::from(end) {
                    return Err(format!(
                        "{label}: step {:?} is {offset} blocks from the activation, outside 3..={end}",
                        step.name
                    ));
                }
                None
            }
        };
        let _ = at;
        for check in &step.checks {
            let judged =
                well_formed(check).and_then(|own| if own { Ok(()) } else { id_well_formed(check) });
            judged.map_err(|e| format!("{label}: step {:?}: {e}", step.name))?;
            for value in check.params.values() {
                placeholders_of(value)
                    .map_err(|e| format!("{label}: step {:?}: {e}", step.name))?;
            }
        }
        let Some(action) = &step.action else { continue };
        match action {
            Action::Txgen {
                stage, node, args, ..
            } => {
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
                for arg in args {
                    placeholder_syntax(arg)
                        .map_err(|e| format!("{label}: step {:?}: {e}", step.name))?;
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
            Action::Partition { .. } => {
                cut = true;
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
            Action::Flood { .. } | Action::FloodStop => {
                return Err(format!(
                    "{label}: step {:?}: the runs of the asset release have no flood",
                    step.name
                ));
            }
            _ => {}
        }
    }
    if cut {
        return Err(format!("{label}: the partition is never healed"));
    }
    Ok(())
}

fn placeholders_of(value: &serde_json::Value) -> Res<()> {
    match value {
        serde_json::Value::String(s) => placeholder_syntax(s),
        serde_json::Value::Array(list) => list.iter().try_for_each(placeholders_of),
        _ => Ok(()),
    }
}

/// The generator stages that the files of `run` call, in the order of the scenarios and steps.
pub fn stages_of(files: &[AcScenario]) -> Vec<String> {
    let mut out = Vec::new();
    for file in files {
        for step in &file.steps {
            if let Some(Action::Txgen { stage, .. }) = &step.action {
                out.push(stage.clone());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> AcScenario {
        AcScenario::parse(text).unwrap()
    }

    const BASE: &str = r#"{
      "id": "S-AC1-01", "title": "t", "run": "ac-1",
      "steps": [
        {"name": "a", "at": {"activation": -2},
         "do": {"action": "txgen", "stage": "asset-early", "node": 1, "part": "assets",
                "args": ["--activation", "@activation"]}}
      ]
    }"#;

    #[test]
    fn a_file_that_is_well_formed_passes_and_each_fault_is_named() {
        assert!(validate(&parse(BASE)).is_ok());
        for (bad, why) in [
            (BASE.replace("asset-early", "made-up"), "unknown generator stage"),
            (BASE.replace("\"node\": 1", "\"node\": 9"), "posts to node 9"),
            (BASE.replace("@activation", "@nothing"), "not a placeholder"),
            (BASE.replace("{\"activation\": -2}", "{\"activation\": -100}"), "outside"),
            (BASE.replace("{\"activation\": -2}", "{\"height\": 2}"), "outside"),
            (BASE.replace("{\"activation\": -2}", "{\"height\": 500}"), "outside"),
            (
                BASE.replace("{\"activation\": -2}", "{\"round\": 3, \"position\": \"start\"}"),
                "2-round run",
            ),
            (
                BASE.replace("\"do\": {", "\"check\": [{\"kind\": \"asset-balances\", \"asset\": \"a\", \"each\": \"1\"}], \"do\": {"),
                "needs",
            ),
            (
                BASE.replace("\"do\": {", "\"check\": [{\"kind\": \"made-up\"}], \"do\": {"),
                "unknown check kind",
            ),
        ] {
            let error = validate(&parse(&bad)).unwrap_err();
            assert!(error.contains(why), "{why}: {error}");
        }
        let pause = BASE
            .replace("S-AC1-01", "S-AC3P-01")
            .replace("ac-1", "ac-3-pause");
        assert!(
            validate(&parse(&pause))
                .unwrap_err()
                .contains("does not have")
        );
    }

    #[test]
    fn a_node_stopped_is_started_again_and_a_partition_is_healed() {
        let steps = |body: &str| {
            format!(r#"{{"id": "S-AC1-02", "title": "t", "run": "ac-1", "steps": [{body}]}}"#)
        };
        let start_without_stop =
            steps(r#"{"name": "a", "at": {"height": 10}, "do": {"action": "start", "node": 2}}"#);
        assert!(
            validate(&parse(&start_without_stop))
                .unwrap_err()
                .contains("no step stopped")
        );
        let cut = steps(
            r#"{"name": "a", "at": {"height": 10}, "do": {"action": "partition", "groups": [[1, 2], [3]]}}"#,
        );
        assert!(validate(&parse(&cut)).unwrap_err().contains("never healed"));
        let flood = steps(
            r#"{"name": "a", "at": {"height": 60}, "do": {"action": "flood", "clients": 2, "rate": 5, "ahead": 5, "blocks": 10}}"#,
        );
        assert!(validate(&parse(&flood)).is_err());
    }

    #[test]
    fn every_stage_the_files_call_is_a_command_of_the_generator() {
        // The commands are in the generator's main and, for the stage runs' own, in its mix commands.
        let read = |file: &str| {
            std::fs::read_to_string(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../txgen/src")
                    .join(file),
            )
            .unwrap()
        };
        let main = read("main.rs") + &read("mixcli.rs");
        for stage in AC_STAGES
            .iter()
            .filter(|s| !crate::scenario_id::catalog::stage_present(s))
        {
            assert!(
                main.contains(&format!("\"{stage}\"")),
                "{stage} is not a command of tools/txgen"
            );
        }
    }

    #[test]
    fn an_after_names_a_step_of_the_run_and_the_waits_make_no_cycle() {
        let two = |a_after: &str, b_after: &str| {
            let one = |id: &str, name: &str, after: &str| {
                parse(&format!(
                    r#"{{"id": "{id}", "title": "t", "run": "ac-1", "steps": [
                      {{"name": "{name}", "at": {{"height": 5}}{after},
                       "check": [{{"kind": "nodes-agree", "within": 1}}]}}]}}"#
                ))
            };
            vec![one("S-AC1-01", "a", a_after), one("S-AC1-02", "b", b_after)]
        };
        // The scenarios of the milestones: the two above and a step of another milestone's.
        let universe: BTreeSet<String> = ["S-AC1-01/a", "S-AC1-02/b", "S-AC2-05/back-5"]
            .map(str::to_owned)
            .into();
        let valid = |files: Vec<AcScenario>| validate_after(&files, &universe);
        assert!(valid(two("", "")).is_ok());
        assert!(valid(two("", r#", "after": ["S-AC1-01/a"]"#)).is_ok());
        // An unknown step of a known scenario, and an unknown label, are load errors.
        let unknown = valid(two("", r#", "after": ["S-AC1-01/zzz"]"#)).unwrap_err();
        assert!(
            unknown.contains("no step of any scenario file"),
            "{unknown}"
        );
        let label = valid(two("", r#", "after": ["S-AC9-01/a"]"#)).unwrap_err();
        assert!(label.contains("unknown label or step"), "{label}");
        // A step of another milestone's scenario is not in this run: nothing to wait for.
        assert!(valid(two("", r#", "after": ["S-AC2-05/back-5"]"#)).is_ok());
        let itself = valid(two(r#", "after": ["S-AC1-01/a"]"#, "")).unwrap_err();
        assert!(itself.contains("cannot wait for itself"), "{itself}");
        let cycle = valid(two(
            r#", "after": ["S-AC1-02/b"]"#,
            r#", "after": ["S-AC1-01/a"]"#,
        ))
        .unwrap_err();
        assert!(cycle.contains("cycle"), "{cycle}");
        // A malformed reference is refused when the file is read.
        assert!(
            AcScenario::parse(
                r#"{"id": "S-AC1-01", "title": "t", "run": "ac-1", "steps": [
               {"name": "a", "at": {"height": 5}, "after": ["nowhere"],
                "check": [{"kind": "nodes-agree", "within": 1}]}]}"#
            )
            .is_err()
        );
    }

    #[test]
    fn a_file_whose_after_names_an_unknown_label_or_step_does_not_load() {
        let dir = crate::scratch::ScratchDir::new("after-load").unwrap();
        let ac1 = dir.path().join("ac1");
        std::fs::create_dir_all(&ac1).unwrap();
        let file = |after: &str| {
            format!(
                r#"{{"id": "S-AC1-01", "title": "t", "run": "ac-1", "steps": [
                  {{"name": "a", "at": {{"height": 5}}, "after": [{after}],
                   "check": [{{"kind": "nodes-agree", "within": 1}}]}}]}}"#
            )
        };
        for (after, loads) in [
            (r#""S-AC9-01/x""#, false),
            (r#""S-AC1-01/nowhere""#, false),
            (r#""S-AC1-01/a""#, false),
        ] {
            std::fs::write(ac1.join("a01.json"), file(after)).unwrap();
            assert_eq!(load_run(dir.path(), AcRun::Ac1).is_ok(), loads, "{after}");
        }
        // A step of a scenario another milestone has is a known step the run does not carry.
        let ac2 = dir.path().join("ac2");
        std::fs::create_dir_all(&ac2).unwrap();
        std::fs::write(
            ac2.join("b01.json"),
            r#"{"id": "S-AC2-01", "title": "t", "run": "ac-2", "steps": [
               {"name": "x", "at": {"height": 5}, "check": [{"kind": "nodes-agree", "within": 1}]}]}"#,
        )
        .unwrap();
        std::fs::write(ac1.join("a01.json"), file(r#""S-AC2-01/x""#)).unwrap();
        assert!(load_run(dir.path(), AcRun::Ac1).is_ok());
    }
}
