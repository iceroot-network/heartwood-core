//! The recipes of the asset release's live runs and the plan each prints.
//!
//! A recipe (`tools/difftest/recipes/ac/<run>.json`, format `heartwood-ac-recipe/1`) says what a
//! run is: its length, the topology (five nodes with a relay and a forger each, started apart, 53
//! validators split 11/11/11/10/10), the milestone entries of the chain, the forgers that do not
//! start, the driver steps that are not the generator's or the scenarios' (the double-signing
//! forger of the fork drill), and what the run needs before it can start (a token the main
//! session names when the group that makes it is built). The steps themselves are the scenario
//! files of the milestone ([`crate::scenario_id::ac_catalog`]).
//!
//! [`Recipe::plan`] prints the whole plan, every command and step in the order the run fires them,
//! and starts nothing: no node, no devnet, no process, no file. A run that is started follows the
//! plan the driver (`tools/ac-drill.sh`) prints here, one run at a time, with a START row and a
//! STOP row in the log and a spend check against the stop line of all runs of the asset release.
//!
//! The figures of a run are the identity release's: 8 s slots, 53 seats, an epoch 120 s after
//! `devnet init`, a hard stop 300 s after the planned end, 400 s of sync and build in front.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::run::Res;
use crate::scenario_id::ac_catalog::{self, SEATS};
use crate::scenario_id::ac_format::{AcRun, AcScenario, AcTrigger};
use crate::scenario_id::format::Action;

/// The recipe format.
pub const FORMAT: &str = "heartwood-ac-recipe/1";

/// The seats of the five nodes, as `devnet init` spreads them.
pub const SEAT_SPLIT: [u32; 5] = [11, 11, 11, 10, 10];

/// The seconds of a slot.
pub const SLOT_SECONDS: u64 = 8;

/// The seconds from `devnet init` to slot 0.
pub const EPOCH_DELAY: u64 = 120;

/// The seconds of slack between the planned end and the hard stop.
pub const HARD_STOP_SLACK: u64 = 300;

/// The seconds of sync and build that come first inside a run's time.
pub const SYNC_BUILD: u64 = 400;

/// The directory of the stored recipes.
pub fn default_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("recipes/ac")
}

/// A driver step the scenarios do not hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverStep {
    /// When it runs: `before-forgers`, or a trigger in words.
    pub when: String,
    /// What it is called.
    pub name: String,
    /// What it does, in one sentence.
    pub does: String,
    /// The token it needs, if any.
    pub needs: Option<String>,
}

/// A recipe.
#[derive(Debug, Clone, PartialEq)]
pub struct Recipe {
    /// The run.
    pub run: AcRun,
    /// The gate row it serves.
    pub gate: String,
    /// What it shows, in one line.
    pub title: String,
    /// The words of `devnet init` after the seat split: the options and the milestone entries.
    pub init: Vec<String>,
    /// The nodes whose forgers start; the others' relays run and their forgers never start.
    pub forgers: Vec<u32>,
    /// What the run needs before it can start: `(token, what it is)`.
    pub needs: Vec<(String, String)>,
    /// The driver steps beyond the scenarios'.
    pub driver: Vec<DriverStep>,
}

fn text(map: &serde_json::Map<String, Value>, key: &str) -> Res<String> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("the recipe needs a text {key:?}"))
}

fn strings(map: &serde_json::Map<String, Value>, key: &str) -> Res<Vec<String>> {
    map.get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("the recipe needs a list {key:?}"))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("{key:?} holds something that is not text"))
        })
        .collect()
}

impl Recipe {
    /// The recipe in `file_text`.
    pub fn parse(file_text: &str) -> Res<Recipe> {
        let value: Value = serde_json::from_str(file_text).map_err(|e| e.to_string())?;
        let map = value.as_object().ok_or("the recipe is not an object")?;
        let known = [
            "format", "run", "gate", "title", "rounds", "topology", "init", "forgers", "needs",
            "driver",
        ];
        if let Some(key) = map.keys().find(|k| !known.contains(&k.as_str())) {
            return Err(format!("the recipe has an unknown key {key:?}"));
        }
        if text(map, "format")? != FORMAT {
            return Err(format!("the recipe's format is not {FORMAT}"));
        }
        let run = AcRun::parse(&text(map, "run")?)?;
        let rounds = map
            .get("rounds")
            .and_then(Value::as_u64)
            .ok_or("the recipe needs a number \"rounds\"")?;
        if rounds != u64::from(run.rounds()) {
            return Err(format!(
                "{} is {} rounds (the recipe says {rounds})",
                run.name(),
                run.rounds()
            ));
        }
        let topology = map
            .get("topology")
            .and_then(Value::as_object)
            .ok_or("the recipe needs an object \"topology\"")?;
        let split: Vec<u64> = topology
            .get("seatSplit")
            .and_then(Value::as_array)
            .ok_or("the topology needs a list \"seatSplit\"")?
            .iter()
            .filter_map(Value::as_u64)
            .collect();
        if split != [11, 11, 11, 10, 10] || topology.get("nodes").and_then(Value::as_u64) != Some(5)
        {
            return Err(
                "the topology is 5 nodes holding 11, 11, 11, 10 and 10 of the 53 seats".to_owned(),
            );
        }
        if topology.get("separateRelayAndForger") != Some(&Value::Bool(true)) {
            return Err("the relay and the forger of a node are separate processes".to_owned());
        }
        let init = strings(map, "init")?;
        for word in &init {
            if word.contains(['\'', '"', ';', '&', '|', '$', '`']) && !word.contains('{') {
                return Err(format!("the init word {word:?} holds a shell character"));
            }
        }
        let forgers = map
            .get("forgers")
            .and_then(Value::as_object)
            .and_then(|f| f.get("start"))
            .and_then(Value::as_array)
            .ok_or(
                "the recipe needs the nodes whose forgers start (\"forgers\": {\"start\": [..]})",
            )?
            .iter()
            .filter_map(Value::as_u64)
            .filter_map(|n| u32::try_from(n).ok())
            .collect::<Vec<_>>();
        if forgers.is_empty() || forgers.iter().any(|n| !(1..=5).contains(n)) {
            return Err("the forgers that start are among nodes 1 to 5".to_owned());
        }
        let needs = map
            .get("needs")
            .and_then(Value::as_array)
            .ok_or("the recipe needs a list \"needs\"")?
            .iter()
            .map(|n| {
                let n = n.as_object().ok_or("a need is an object")?;
                Ok((text(n, "token")?, text(n, "what")?))
            })
            .collect::<Res<Vec<_>>>()?;
        let driver = match map.get("driver") {
            None => Vec::new(),
            Some(Value::Array(list)) => list
                .iter()
                .map(|d| {
                    let d = d.as_object().ok_or("a driver step is an object")?;
                    Ok(DriverStep {
                        when: text(d, "when")?,
                        name: text(d, "name")?,
                        does: text(d, "does")?,
                        needs: d.get("needs").and_then(Value::as_str).map(str::to_owned),
                    })
                })
                .collect::<Res<Vec<_>>>()?,
            Some(_) => return Err("\"driver\" is a list".to_owned()),
        };
        for step in &driver {
            if let Some(token) = &step.needs
                && !needs.iter().any(|(t, _)| t == token)
            {
                return Err(format!(
                    "the driver step {:?} needs {token:?}, which the recipe does not list",
                    step.name
                ));
            }
        }
        let recipe = Recipe {
            run,
            gate: text(map, "gate")?,
            title: text(map, "title")?,
            init,
            forgers,
            needs,
            driver,
        };
        recipe.check()?;
        Ok(recipe)
    }

    /// The recipe of `run` in the directory `dir`.
    pub fn load(dir: &Path, run: AcRun) -> Res<Recipe> {
        let path = dir.join(format!("{}.json", run.name()));
        let file = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let recipe = Recipe::parse(&file).map_err(|e| format!("{}: {e}", path.display()))?;
        if recipe.run != run {
            return Err(format!(
                "{}: the recipe is of {}",
                path.display(),
                recipe.run.name()
            ));
        }
        Ok(recipe)
    }

    /// The facts of the recipe that must hold whatever the file says: the chain by slot with the
    /// finality fields and rules, the milestone entry of the release at height 2 (it takes effect
    /// at round 2's first block) or at height 1 (a chain that has it from the start), and the
    /// hash-lock parameters of a devnet.
    fn check(&self) -> Res<()> {
        let joined = self.init.join(" ");
        let must = |word: &str| {
            if joined.contains(word) {
                Ok(())
            } else {
                Err(format!("the init words hold no {word:?}"))
            }
        };
        must("--rounds-by-slot")?;
        must("--fields-from")?;
        must("--seat-split 11,11,11,10,10")?;
        must("1:finality.rulesFrom=true")?;
        must("1:finality.electionCheckRounds=1")?;
        let height = if self.run.activation_round().is_some() {
            2
        } else {
            1
        };
        let feature = match self.run.milestone() {
            1 => "seedbed.assets",
            2 => "seedbed.timeLocks",
            3 => "seedbed.htlc",
            _ => "seedbed.swaps",
        };
        must(&format!("{height}:seedbed.assets=true"))?;
        must(&format!("{height}:{feature}=true"))?;
        if self.run.milestone() == 3 {
            must(&format!("{height}:htlc.minLockBlocks=10"))?;
        }
        if self.run == AcRun::Ac3Pause {
            must("1:finality.stallAlertRounds=1")?;
            must("1:finality.stallPauseRounds=2")?;
        }
        if height > 1 && !self.needs.iter().any(|(t, _)| t == "late-entry") {
            return Err(
                "an entry above height 1 on a chain by slot needs the token late-entry".to_owned(),
            );
        }
        Ok(())
    }

    /// The seats of the nodes whose forgers start: the other seats make no block.
    pub fn forging_seats(&self) -> u32 {
        self.forgers
            .iter()
            .filter_map(|n| usize::try_from(*n).ok()?.checked_sub(1))
            .filter_map(|i| SEAT_SPLIT.get(i))
            .sum()
    }

    /// The slots the run takes to make its last height: one block a slot while every seat forges,
    /// else the forging seats' share of the slots (the others' slots stay empty).
    pub fn planned_slots(&self) -> u64 {
        let end = u64::from(ac_catalog::end_height(self.run));
        let seats = u64::from(SEATS);
        let forging = u64::from(self.forging_seats().clamp(1, SEATS));
        (end * seats).div_ceil(forging)
    }

    /// The seconds planned: the epoch delay and the slots the run needs for its last height.
    pub fn planned_seconds(&self) -> u64 {
        EPOCH_DELAY + self.planned_slots() * SLOT_SECONDS
    }

    /// The seconds at which the watchdog stops everything.
    pub fn hard_stop_seconds(&self) -> u64 {
        self.planned_seconds() + HARD_STOP_SLACK
    }

    /// The hours the START row bounds, rounded up to a multiple of 0.05.
    pub fn bound_hours(&self) -> f64 {
        let hours = (self.hard_stop_seconds() + SYNC_BUILD) as f64 / 3600.0;
        (hours * 20.0 - 1e-9).ceil() / 20.0
    }

    /// The plan, one line per command or step. Starts nothing.
    pub fn plan(&self, scenarios: &[AcScenario]) -> Vec<String> {
        let run = self.run;
        let mut out = Vec::new();
        out.push(format!(
            "{}\t{}\t{} rounds\tgate row {}",
            run.name(),
            self.title,
            run.rounds(),
            self.gate
        ));
        if let Some(why) = run.exception() {
            out.push(format!(
                "length\t{} rounds is a named exception: {why}",
                run.rounds()
            ));
        }
        out.push(format!(
            "time\tplanned {} s, hard stop {} s, bound {:.2} h",
            self.planned_seconds(),
            self.hard_stop_seconds(),
            self.bound_hours()
        ));
        out.push("topology\t5 nodes, a relay and a forger each as separate processes, 53 validators split 11/11/11/10/10".to_owned());
        out.push(format!(
            "devnet init\t--validators 5 --relays 0 {} --seed fin-devnet --address-prefix 127.0.0 --epoch-delay {EPOCH_DELAY} --force",
            self.init.join(" ")
        ));
        out.push("start\tdevnet start --role relay (all five)".to_owned());
        let withheld: Vec<u32> = (1..=5).filter(|n| !self.forgers.contains(n)).collect();
        out.push(format!(
            "forgers\tstart on nodes {:?}{}",
            self.forgers,
            if withheld.is_empty() {
                String::new()
            } else {
                format!("; the forgers of nodes {withheld:?} never start, their relays run")
            }
        ));
        for (token, what) in &self.needs {
            out.push(format!("needs\t{token}\t{what}"));
        }
        for step in self.driver.iter().filter(|s| s.when == "before-forgers") {
            out.push(format!("driver\t{}\t{}", step.name, step.does));
        }
        let end = ac_catalog::end_height(run);
        let mut stages = Vec::new();
        for file in scenarios {
            out.push(format!("scenario\t{}\t{}", file.id.label(), file.title));
            for step in &file.steps {
                let at = match step.at {
                    AcTrigger::Height(h) => format!("height {h}"),
                    AcTrigger::Round { round, end } => {
                        format!("round {round} {}", if end { "end" } else { "start" })
                    }
                    AcTrigger::After(n) => format!("{n} blocks after the step before"),
                    AcTrigger::Activation(n) => format!("{n:+} blocks from the activation block"),
                };
                let mut line = format!("step\t{}\t{}\tat {at}", file.id.label(), step.name);
                if !step.after.is_empty() {
                    line.push_str(&format!(" and after {}", step.after.join(", ")));
                }
                match &step.action {
                    Some(Action::Txgen {
                        stage,
                        args,
                        node,
                        part,
                    }) => {
                        line.push_str(&format!(
                            "\ttxgen {stage} {} (node {node}, part {part})",
                            args.join(" ")
                        ));
                        stages.push(stage.clone());
                    }
                    Some(Action::Stop { node, part, kill }) => line.push_str(&format!(
                        "\tstop node {node} {part:?}{}",
                        if *kill { " (kill)" } else { "" }
                    )),
                    Some(Action::Start { node, part }) => {
                        line.push_str(&format!("\tstart node {node} {part:?}"));
                    }
                    Some(Action::Partition { groups }) => {
                        line.push_str(&format!("\tpartition {groups:?}"));
                    }
                    Some(Action::Heal) => line.push_str("\theal"),
                    Some(Action::Record { label, .. }) => {
                        line.push_str(&format!("\trecord {label}"));
                    }
                    Some(other) => line.push_str(&format!("\t{other:?}")),
                    None => {}
                }
                if !step.checks.is_empty() {
                    let kinds: Vec<&str> = step.checks.iter().map(|c| c.kind.as_str()).collect();
                    line.push_str(&format!("\tchecks {}", kinds.join(",")));
                }
                out.push(line);
            }
        }
        for step in self.driver.iter().filter(|s| s.when != "before-forgers") {
            out.push(format!(
                "driver\t{}\tat {}\t{}",
                step.name, step.when, step.does
            ));
        }
        out.push(format!(
            "end\tthe run stops after height {end}: the forgers are stopped, the stores read, everything stopped by its recorded process ids, the watchdog last"
        ));
        stages.sort();
        stages.dedup();
        out.push(format!("stages\t{}", stages.join(" ")));
        out
    }
}

/// The needs of `recipe` that `have` (the tokens the main session names) does not hold.
pub fn missing(recipe: &Recipe, have: &str) -> Vec<(String, String)> {
    let have: Vec<&str> = have.split_whitespace().collect();
    recipe
        .needs
        .iter()
        .filter(|(token, _)| !have.contains(&token.as_str()))
        .cloned()
        .collect()
}

/// `difftest ac-live`: `list`, `plan --run R`, `needs --run R --have "tokens"`, `exec --run R` and
/// `down --run R`. `plan` and `needs` read the recipes and the scenario files and start nothing.
/// `exec` is the executor ([`super::ac_run`]): it starts a devnet only with both words to run, and
/// ends 4 (not runnable) before it starts anything when a word or a binary is missing. Its flags
/// (`--heartwood`, `--txgen`, `--out`, `--malicious`, `--recipes`, `--scenarios`) fall back to the
/// variables the drivers set (`AC_HEARTWOOD`, `AC_TXGEN`, `AC_OUT`, `AC_MALICIOUS_BIN`).
pub fn main(args: Vec<String>) -> std::process::ExitCode {
    use std::process::ExitCode;
    let usage = "usage: difftest ac-live list | plan --run RUN | needs --run RUN --have \"TOKENS\" | exec --run RUN [--heartwood BIN --txgen BIN --out DIR --malicious BIN] | down --run RUN [--heartwood BIN --out DIR]";
    let mut args = args.into_iter();
    let Some(command) = args.next() else {
        eprintln!("{usage}");
        return ExitCode::from(2);
    };
    let (mut run, mut have) = (None, String::new());
    let mut flags = std::collections::BTreeMap::new();
    let runs_things = matches!(command.as_str(), "exec" | "down");
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--run" => run = args.next(),
            "--have" => have = args.next().unwrap_or_default(),
            flag @ ("--heartwood" | "--txgen" | "--out" | "--malicious" | "--recipes"
            | "--scenarios")
                if runs_things =>
            {
                match args.next() {
                    Some(value) => {
                        flags.insert(flag.trim_start_matches("--").to_owned(), value);
                    }
                    None => {
                        eprintln!("{usage}");
                        return ExitCode::from(2);
                    }
                }
            }
            _ => {
                eprintln!("{usage}");
                return ExitCode::from(2);
            }
        }
    }
    let load = |name: &str| -> Res<(Recipe, Vec<AcScenario>)> {
        let run = AcRun::parse(name)?;
        let recipe = Recipe::load(&default_dir(), run)?;
        let files = ac_catalog::load_run(&ac_catalog::default_dir(), run)?;
        Ok((recipe, files))
    };
    match (command.as_str(), run) {
        ("list", _) => {
            for run in AcRun::ALL {
                match load(run.name()) {
                    Ok((recipe, files)) => println!(
                        "{}\t{}\t{} rounds\t{} scenarios\tneeds {}",
                        run.name(),
                        recipe.gate,
                        run.rounds(),
                        files.len(),
                        recipe
                            .needs
                            .iter()
                            .map(|(t, _)| t.as_str())
                            .collect::<Vec<_>>()
                            .join(" ")
                    ),
                    Err(error) => {
                        eprintln!("ac-live: {}: {error}", run.name());
                        return ExitCode::from(2);
                    }
                }
            }
            ExitCode::SUCCESS
        }
        ("plan", Some(name)) => match load(&name) {
            Ok((recipe, files)) => {
                for line in recipe.plan(&files) {
                    println!("{line}");
                }
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("ac-live: {error}");
                ExitCode::from(2)
            }
        },
        ("needs", Some(name)) => match load(&name) {
            Ok((recipe, _)) => {
                let missing = missing(&recipe, &have);
                if missing.is_empty() {
                    println!("RUNNABLE as far as the needs go");
                    ExitCode::SUCCESS
                } else {
                    for (token, what) in &missing {
                        println!("NOT RUNNABLE: needs {token}: {what}");
                    }
                    ExitCode::from(4)
                }
            }
            Err(error) => {
                eprintln!("ac-live: {error}");
                ExitCode::from(2)
            }
        },
        ("exec", Some(name)) => super::ac_run::exec_main(&name, &flags),
        ("down", Some(name)) => super::ac_run::down_main(&name, &flags),
        _ => {
            eprintln!("{usage}");
            ExitCode::from(2)
        }
    }
}

/// Every recipe of the asset release, read and checked against its scenario files.
pub fn load_all(recipes: &Path, scenarios: &Path) -> Res<Vec<(Recipe, Vec<AcScenario>)>> {
    AcRun::ALL
        .iter()
        .map(|run| {
            let recipe = Recipe::load(recipes, *run)?;
            let files = ac_catalog::load_run(scenarios, *run)?;
            Ok((recipe, files))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<(Recipe, Vec<AcScenario>)> {
        load_all(&default_dir(), &ac_catalog::default_dir()).unwrap()
    }

    #[test]
    fn every_run_has_a_recipe_and_scenario_files_and_prints_a_plan() {
        let all = all();
        assert_eq!(all.len(), 5);
        for (recipe, files) in &all {
            let plan = recipe.plan(files);
            assert!(plan.len() > 8, "{}: {plan:?}", recipe.run.name());
            assert!(plan[0].starts_with(recipe.run.name()));
            assert!(plan.iter().any(|l| l.starts_with("devnet init\t")));
            assert!(plan.last().unwrap().starts_with("stages\t"));
            let steps = plan.iter().filter(|l| l.starts_with("step\t")).count();
            assert_eq!(steps, files.iter().map(|f| f.steps.len()).sum::<usize>());
        }
    }

    #[test]
    fn the_bounds_follow_the_figures_of_the_identity_release_and_every_run_fits_the_stop_line() {
        let all = all();
        let by: Vec<(&str, u64, u64, String)> = all
            .iter()
            .map(|(r, _)| {
                (
                    r.run.name(),
                    r.planned_seconds(),
                    r.hard_stop_seconds(),
                    format!("{:.2}", r.bound_hours()),
                )
            })
            .collect();
        assert_eq!(
            by,
            [
                ("ac-1", 968, 1268, "0.50".to_owned()),
                ("ac-2", 1392, 1692, "0.60".to_owned()),
                ("ac-3", 1816, 2116, "0.70".to_owned()),
                ("ac-3-pause", 2168, 2468, "0.80".to_owned()),
                ("ac-4", 968, 1268, "0.50".to_owned()),
            ]
        );
        let total: f64 = all.iter().map(|(r, _)| r.bound_hours()).sum();
        assert!(total > 0.0, "{total}");
    }

    #[test]
    fn the_milestone_entries_of_a_run_turn_on_what_the_run_shows_and_nothing_after_it() {
        for (recipe, _) in all() {
            let joined = recipe.init.join(" ");
            let swaps = joined.contains("seedbed.swaps=true");
            let htlc = joined.contains("seedbed.htlc=true");
            let locks = joined.contains("seedbed.timeLocks=true");
            let (want_locks, want_htlc, want_swaps) = match recipe.run.milestone() {
                1 => (false, false, false),
                2 => (true, false, false),
                3 => (true, true, false),
                _ => (false, false, true),
            };
            assert_eq!(
                (locks, htlc, swaps),
                (want_locks, want_htlc, want_swaps),
                "{}",
                recipe.run.name()
            );
        }
    }

    #[test]
    fn the_pause_drill_stops_two_forgers_and_the_fork_drill_has_its_driver_steps() {
        let all = all();
        let pause = &all
            .iter()
            .find(|(r, _)| r.run == AcRun::Ac3Pause)
            .unwrap()
            .0;
        assert_eq!(pause.forgers, [1, 2, 3]);
        // Three nodes of five forge 33 of the 53 seats: the 159 blocks of the run take 256 slots.
        assert_eq!(pause.forging_seats(), 33);
        assert_eq!(pause.planned_slots(), 256);
        assert!(
            pause
                .init
                .iter()
                .any(|w| w == "1:finality.stallAlertRounds=1")
        );
        let live = &all.iter().find(|(r, _)| r.run == AcRun::Ac3).unwrap().0;
        assert_eq!(live.forgers, [1, 2, 3, 4, 5]);
        let names: Vec<&str> = live.driver.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["double-sign-plan", "fork-claim"]);
        assert!(live.needs.iter().any(|(t, _)| t == "malicious-binary"));
    }

    #[test]
    fn a_recipe_with_a_wrong_length_topology_or_missing_word_is_refused() {
        let ok = std::fs::read_to_string(default_dir().join("ac-1.json")).unwrap();
        for (bad, why) in [
            (ok.replace("\"rounds\": 2", "\"rounds\": 3"), "is 2 rounds"),
            (
                {
                    let mut doc: Value = serde_json::from_str(&ok).unwrap();
                    doc["topology"]["seatSplit"] = serde_json::json!([12, 11, 10, 10, 10]);
                    doc.to_string()
                },
                "holding 11",
            ),
            (
                ok.replace(
                    "\"separateRelayAndForger\": true",
                    "\"separateRelayAndForger\": false",
                ),
                "separate",
            ),
            (
                ok.replace("--rounds-by-slot", "--other"),
                "--rounds-by-slot",
            ),
            (
                ok.replace("2:seedbed.assets=true", "9:seedbed.assets=true"),
                "2:seedbed.assets=true",
            ),
            (
                ok.replace("\"format\": \"heartwood-ac-recipe/1\"", "\"format\": \"x\""),
                "format",
            ),
            (ok.replace("\"gate\"", "\"gates\""), "unknown key"),
        ] {
            let error = Recipe::parse(&bad).unwrap_err();
            assert!(error.contains(why), "{why}: {error}");
        }
    }
}
