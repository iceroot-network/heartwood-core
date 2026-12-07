//! The scenario files and the recipes of the asset release's live runs: every run loads as a set,
//! every file is complete, the stages and facts the steps name are the generator's, and each run
//! prints its plan. Nothing here starts a process.

use std::collections::BTreeSet;

use heartwood_difftest::live_id::ac_plan::{self, Recipe};
use heartwood_difftest::scenario_id::ac_catalog;
use heartwood_difftest::scenario_id::ac_format::{AcRun, AcScenario};
use heartwood_difftest::scenario_id::format::Action;

fn files(run: AcRun) -> Vec<AcScenario> {
    ac_catalog::load_run(&ac_catalog::default_dir(), run)
        .unwrap_or_else(|e| panic!("{}: {e}", run.name()))
}

/// The generator calls of a run, as `(scenario, step, stage, arguments)`, in file and step order.
fn calls(run: AcRun) -> Vec<(String, String, String, Vec<String>)> {
    files(run)
        .iter()
        .flat_map(|f| {
            f.steps.iter().filter_map(|s| match &s.action {
                Some(Action::Txgen { stage, args, .. }) => {
                    Some((f.id.label(), s.name.clone(), stage.clone(), args.clone()))
                }
                _ => None,
            })
        })
        .collect()
}

#[test]
fn each_run_has_the_scenario_files_the_plan_names() {
    let counts: Vec<(&str, usize)> = AcRun::ALL
        .iter()
        .map(|r| (r.name(), files(*r).len()))
        .collect();
    assert_eq!(
        counts,
        [
            ("ac-1", 10),
            ("ac-2", 7),
            ("ac-3", 4),
            ("ac-3-pause", 1),
            ("ac-4", 5)
        ]
    );
    let ids: Vec<String> = files(AcRun::Ac1).iter().map(|f| f.id.label()).collect();
    assert_eq!(ids.first().map(String::as_str), Some("S-AC1-01"));
    assert_eq!(ids.last().map(String::as_str), Some("S-AC1-10"));
}

#[test]
fn every_stage_of_each_milestone_is_called_by_a_scenario() {
    let stages = |run: AcRun| -> BTreeSet<String> { calls(run).into_iter().map(|c| c.2).collect() };
    let want =
        |names: &[&str]| -> BTreeSet<String> { names.iter().map(|s| (*s).to_owned()).collect() };
    assert_eq!(
        stages(AcRun::Ac1),
        want(&[
            "asset-setup",
            "asset-early",
            "asset-create",
            "asset-distribute",
            "asset-burn",
            "asset-metadata",
            "asset-authority",
            "asset-exit",
            "asset-builder-refusals",
        ])
    );
    let locks = stages(AcRun::Ac2);
    for stage in [
        "lock-setup",
        "lock-vote",
        "lock-create",
        "lock-refusals",
        "lock-weight",
        "lock-claim",
        "lock-near",
        "lock-equal",
        "lock-fee",
        "lock-spam",
        "asset-setup",
        "ladder-create",
        "ladder-give",
        "ladder-timelock",
        "ladder-revoke",
        "ladder-claimed-exit",
    ] {
        assert!(locks.contains(stage), "{stage}");
    }
    let hash = stages(AcRun::Ac3);
    for stage in ["htlc-lock", "htlc-claim", "htlc-refund", "lock-setup"] {
        assert!(hash.contains(stage), "{stage}");
    }
    let pause = stages(AcRun::Ac3Pause);
    assert!(pause.contains("lock-pause-probe") && pause.contains("htlc-claim"));
    assert_eq!(
        stages(AcRun::Ac4),
        want(&[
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
        ])
    );
}

#[test]
fn each_refund_case_lock_meets_the_minimum_expiry_at_its_firing_tip() {
    use heartwood_difftest::live_id::ac_checks::{Facts, Moment, resolve};

    let calls = calls(AcRun::Ac3);
    let mut facts = Facts::default();
    // The later lock has its own minimum lifetime even when another step delays it.
    for (step, tip) in [("lock-b", 64), ("lock-d", 67)] {
        let (_, _, _, args) = calls
            .iter()
            .find(|(scenario, name, _, _)| scenario == "S-AC3-03" && name == step)
            .unwrap();
        let moment = Moment {
            tip,
            ..Moment::default()
        };
        let expiry_arg = args
            .windows(2)
            .find(|pair| pair[0] == "--expiry")
            .map(|pair| &pair[1..])
            .unwrap();
        let expiry = resolve(expiry_arg, &moment, &facts).unwrap()[0]
            .parse::<u32>()
            .unwrap();
        let minimum = tip + 1 + 10;
        assert!(
            expiry >= minimum,
            "{step} expires at {expiry}, minimum {minimum} for a lock included at {}",
            tip + 1
        );
        facts.note_output(&format!("fact\texpiry\thtlc-b\t{expiry}"));
    }
}

/// The facts the generator's stages print: `(stage, kind, label)` with `*` for a numbered label.
const FACTS: [(&str, &str, &str); 35] = [
    ("asset-create", "asset", "first"),
    ("asset-create", "asset", "second"),
    ("asset-create", "account", "second-listed-*"),
    ("asset-distribute", "account", "holder"),
    ("asset-exit", "memo", "exit"),
    ("asset-exit", "tx", "exit"),
    ("asset-setup", "account", "multisig"),
    ("lock-create", "lock", "multisig-*"),
    ("lock-create", "lock", "wide-*"),
    ("lock-create", "slot", "multisig-*"),
    ("lock-create", "slot", "wide-*"),
    ("lock-create", "account", "multisig"),
    ("htlc-lock", "lock", "htlc-*"),
    ("htlc-lock", "secret", "htlc-*"),
    ("htlc-lock", "expiry", "htlc-*"),
    ("swap-setup", "asset", "swap"),
    ("swap-setup", "account", "*"),
    ("swap-take", "offer", "take"),
    ("swap-cancelled", "offer", "cancelled"),
    ("swap-carried-key", "offer", "carried-key"),
    ("swap-multisig-maker", "offer", "multisig"),
    ("swap-maker-next", "offer", "maker-next"),
    ("lock-near", "posted", "near"),
    ("lock-equal", "lock", "equal-*"),
    ("ladder-create", "asset", "ladder-token-*"),
    ("ladder-timelock", "lock", "ladder-timelock-*"),
    ("lock-near", "tx", "lock-near"),
    ("swap-pool-setup", "asset", "pool"),
    ("swap-pool-setup", "account", "pool-*"),
    ("swap-pool-evict", "tx", "pool-evict-*"),
    ("swap-pool-race", "tx", "pool-race-*"),
    ("swap-pool-replace", "tx", "pool-replace-*"),
    ("swap-pool-flood", "tx", "pool-flood-first"),
    ("swap-pool-flood", "count", "pool-flood"),
    ("swap-pool-griefing", "tx", "pool-grief-*"),
];

fn produced(stage: &str, kind: &str, label: &str) -> bool {
    FACTS.iter().any(|(s, k, l)| {
        *s == stage
            && *k == kind
            && (l == &label || l.strip_suffix('*').is_some_and(|p| label.starts_with(p)))
    })
}

fn placeholders(value: &serde_json::Value, out: &mut Vec<(String, String)>) {
    match value {
        serde_json::Value::String(s) => {
            if let Some(rest) = s.strip_prefix("@fact:")
                && let Some((kind, label)) = rest.split_once(':')
            {
                out.push((kind.to_owned(), label.to_owned()));
            }
        }
        serde_json::Value::Array(list) => list.iter().for_each(|v| placeholders(v, out)),
        _ => {}
    }
}

#[test]
fn every_fact_a_step_names_is_printed_by_a_stage_that_fired_before_it() {
    for run in AcRun::ALL {
        let mut printed: Vec<String> = Vec::new();
        for file in files(run) {
            for step in &file.steps {
                // The arguments are read when the step fires, before its own action runs; the
                // checks are evaluated after it.
                let mut in_args = Vec::new();
                if let Some(Action::Txgen { args, .. }) = &step.action {
                    for arg in args {
                        placeholders(&serde_json::Value::String(arg.clone()), &mut in_args);
                    }
                }
                for (kind, label) in &in_args {
                    assert!(
                        printed.iter().any(|stage| produced(stage, kind, label)),
                        "{}: {}: @fact:{kind}:{label} is printed by no earlier stage",
                        file.id.label(),
                        step.name
                    );
                }
                if let Some(Action::Txgen { stage, .. }) = &step.action {
                    printed.push(stage.clone());
                }
                let mut in_checks = Vec::new();
                for check in &step.checks {
                    for v in check.params.values() {
                        placeholders(v, &mut in_checks);
                    }
                }
                for (kind, label) in &in_checks {
                    assert!(
                        printed.iter().any(|stage| produced(stage, kind, label)),
                        "{}: {}: @fact:{kind}:{label} is printed by no stage so far",
                        file.id.label(),
                        step.name
                    );
                }
            }
        }
    }
}

#[test]
fn a_check_of_the_generator_names_a_step_of_the_same_file_that_calls_it() {
    for run in AcRun::ALL {
        for file in files(run) {
            let generator_steps: BTreeSet<&str> = file
                .steps
                .iter()
                .filter(|s| matches!(s.action, Some(Action::Txgen { .. })))
                .map(|s| s.name.as_str())
                .collect();
            for step in &file.steps {
                for check in step.checks.iter().filter(|c| c.kind == "txgen-ok") {
                    let named = check.params["step"].as_str().unwrap_or_default();
                    assert!(
                        generator_steps.contains(named),
                        "{}: {named}",
                        file.id.label()
                    );
                }
            }
        }
    }
}

#[test]
fn a_sequence_of_stages_shares_one_part_in_a_run() {
    // The cast of a stage follows from the run and the part, so a sequence must keep its part.
    for run in AcRun::ALL {
        let parts: BTreeSet<String> = files(run)
            .iter()
            .flat_map(|f| {
                f.steps.iter().filter_map(|s| match &s.action {
                    Some(Action::Txgen { part, .. }) => Some(part.clone()),
                    _ => None,
                })
            })
            .collect();
        assert_eq!(parts.len(), 1, "{}: {parts:?}", run.name());
    }
}

#[test]
fn the_activation_relative_steps_of_the_first_run_lie_in_its_two_rounds() {
    let first = files(AcRun::Ac1);
    let early = &first[0].steps[1];
    assert_eq!(early.name, "early");
    assert_eq!(
        early.at,
        heartwood_difftest::scenario_id::ac_format::AcTrigger::Activation(-2)
    );
    // The pause run has the release from height 1, and no step is relative to an activation.
    for file in files(AcRun::Ac3Pause) {
        for step in &file.steps {
            assert!(!matches!(
                step.at,
                heartwood_difftest::scenario_id::ac_format::AcTrigger::Activation(_)
            ));
        }
    }
}

#[test]
fn every_run_prints_a_plan_that_starts_nothing_and_lists_what_it_needs() {
    for (recipe, files) in
        ac_plan::load_all(&ac_plan::default_dir(), &ac_catalog::default_dir()).unwrap()
    {
        let plan = recipe.plan(&files);
        assert!(
            plan.iter().any(|l| l.starts_with("needs\t")),
            "{}",
            recipe.run.name()
        );
        let missing = ac_plan::missing(&recipe, "");
        assert_eq!(missing.len(), recipe.needs.len());
        let every: Vec<String> = recipe.needs.iter().map(|(t, _)| t.clone()).collect();
        assert!(ac_plan::missing(&recipe, &every.join(" ")).is_empty());
    }
    let one: Recipe = Recipe::load(&ac_plan::default_dir(), AcRun::Ac1).unwrap();
    assert_eq!(one.forgers, [1, 2, 3, 4, 5]);
}
