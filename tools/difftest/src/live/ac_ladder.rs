//! The stage runs of the asset release and the plan each prints: AC-LADDER, AC-GEN1, AC-UPG and
//! AC-SOAK (the stage gate's live rows).
//!
//! A stage recipe (`tools/difftest/recipes/ac-stage/<run>.json`, format `heartwood-ac-stage/1`)
//! says what a run is: its length, the nodes and their releases, the words of `devnet init`, the
//! rounds at which features take effect, the milestone runs whose scenario files join the mix, the
//! steps of the run beyond those files and what the run needs before it can start (a token the
//! main session names when the group that makes it is built). [`StageRecipe::plan`] prints the whole
//! plan and starts nothing: no node, no devnet, no process, no file.
//!
//! The ladder is the one run that reuses the scenario files of the four milestones
//! ([`ladder_trigger`]): files of the first three milestones fire against the release that takes
//! effect at round 2's first block, files of the swap milestone against the one that takes effect
//! at round 3's, and the heights and rounds they name move by one round. The other three runs are
//! described by their own steps ([`ac_gen1`](super::ac_gen1), [`ac_upg`](super::ac_upg),
//! [`ac_soak`](super::ac_soak) hold their judges).
//!
//! The figures of a run are those of [`ac_plan`](super::ac_plan): 8 s slots, 53 seats, an epoch
//! 120 s after `devnet init`, a hard stop 300 s after the planned end, 400 s of sync and build in
//! front. The executor of a plan is [`ac_stage_exec`](super::ac_stage_exec) (the token `ac-exec`, which
//! runs through the milestone executor's driver): `exec` is exit status 4, a run that is not runnable,
//! when a word to run or a binary is missing.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::Value;

use super::ac_plan::{EPOCH_DELAY, HARD_STOP_SLACK, SLOT_SECONDS, SYNC_BUILD};
use super::rules;
use super::run::Res;
use crate::scenario_id::ac_catalog::{self, SEATS};
use crate::scenario_id::ac_format::{AcRun, AcScenario, AcTrigger};
use crate::scenario_id::format::Action;

/// The recipe format of the stage runs.
pub const FORMAT: &str = "heartwood-ac-stage/1";

/// The height of the asset release's entry in the upgrade run: above the tip at which node 6 is
/// upgraded in place, and below round 2's first block, which is where it takes effect.
pub const UPGRADE_ENTRY_HEIGHT: u32 = 50;

/// The directory of the stored stage recipes.
pub fn default_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("recipes/ac-stage")
}

/// A stage run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StageRun {
    /// `ac-ladder`: 5 rounds, two activations.
    Ladder,
    /// `ac-gen1`: 3 rounds on the distribution genesis, every feature from height 1.
    Gen1,
    /// `ac-upg`: 2 rounds, the upgrade in place.
    Upg,
    /// `ac-soak`: 5 rounds, the stage's one run at the cap.
    Soak,
}

impl StageRun {
    /// Every stage run, in the order of the stage gate's table.
    pub const ALL: [StageRun; 4] = [
        StageRun::Ladder,
        StageRun::Gen1,
        StageRun::Upg,
        StageRun::Soak,
    ];

    /// The name a recipe file and the campaign's `live.sh` spell.
    pub fn name(self) -> &'static str {
        match self {
            StageRun::Ladder => "ac-ladder",
            StageRun::Gen1 => "ac-gen1",
            StageRun::Upg => "ac-upg",
            StageRun::Soak => "ac-soak",
        }
    }

    /// The run named `text`.
    pub fn parse(text: &str) -> Res<StageRun> {
        StageRun::ALL
            .iter()
            .copied()
            .find(|run| run.name() == text)
            .ok_or_else(|| {
                format!("unknown stage run {text:?}: ac-ladder, ac-gen1, ac-upg or ac-soak")
            })
    }

    /// The rounds of the run (the plan's table of run lengths).
    pub fn rounds(self) -> u32 {
        match self {
            StageRun::Ladder => 5,
            StageRun::Gen1 => 3,
            StageRun::Upg => 2,
            StageRun::Soak => 5,
        }
    }

    /// Why the run is longer than 2 rounds, `None` for a run of 2.
    pub fn exception(self) -> Option<&'static str> {
        match self {
            StageRun::Ladder => Some(
                "two activations (rounds 2 and 3) and every scenario of the four milestones on one chain, the hash time-locked refund among them (round 3 or 4), and a fifth round so that the pool stages of the swap milestone (about 115 blocks from round 3 on) end before the run does and the refund and the claims after it still fall inside it",
            ),
            StageRun::Gen1 => Some(
                "the Team account's vote weight after the team lock shows at round 2's snapshot, and a lock made in round 1 of a from-height-1 chain is refundable at about height 91 to 128, in round 2 or 3",
            ),
            StageRun::Upg => None,
            StageRun::Soak => Some(
                "the stage's one run at the cap of 5 rounds: the memory trend of a full mix across three restarts, each followed by a round in which the restarted process's validators attest again",
            ),
        }
    }
}

/// The release a node's process runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Release {
    /// The asset release (this build).
    Ac,
    /// The finality release commit (from `FIN_REL_FILE`).
    Fin,
}

impl Release {
    fn parse(text: &str) -> Res<Release> {
        match text {
            "ac" => Ok(Release::Ac),
            "fin" => Ok(Release::Fin),
            other => Err(format!("a release is ac or fin, not {other:?}")),
        }
    }

    /// The word the plan prints.
    pub fn name(self) -> &'static str {
        match self {
            Release::Ac => "ac",
            Release::Fin => "fin",
        }
    }
}

/// A node of the topology.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeSpec {
    /// The node, from 1.
    pub node: u32,
    /// The seats its forger holds (0 for a follower).
    pub seats: u32,
    /// The release of its relay.
    pub release: Release,
    /// Whether a relay runs.
    pub relay: bool,
    /// Whether a forger runs.
    pub forger: bool,
    /// The release of its forger when that is not the relay's.
    pub forger_release: Option<Release>,
    /// Whether it is a relay-only follower.
    pub follower: bool,
    /// The height at which both processes are restarted on the asset release, if any.
    pub upgrade_at: Option<u32>,
}

/// A rule that takes effect at the first block of a round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Activation {
    /// The round whose first block it takes effect at.
    pub round: u32,
    /// The features, by the names of the release's keys without the prefix.
    pub features: Vec<String>,
}

/// A step the scenario files do not hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// When it runs, in words.
    pub when: String,
    /// What it is called.
    pub name: String,
    /// What it does, in one sentence.
    pub does: String,
    /// The token it needs, if any.
    pub needs: Option<String>,
}

/// A stage recipe.
#[derive(Debug, Clone, PartialEq)]
pub struct StageRecipe {
    /// The run.
    pub run: StageRun,
    /// The gate row it serves.
    pub gate: String,
    /// What it shows, in one line.
    pub title: String,
    /// `development` (the devnet's own genesis) or `distribution` (ID's distribution profile).
    pub genesis: String,
    /// The words of `devnet init` after the node counts: the options and the milestone entries.
    pub init: Vec<String>,
    /// The nodes.
    pub nodes: Vec<NodeSpec>,
    /// The activations by round.
    pub activations: Vec<Activation>,
    /// The runs whose scenario files join the mix.
    pub scenarios: Vec<AcRun>,
    /// The nodes whose forgers start.
    pub forgers: Vec<u32>,
    /// What the run needs before it can start: `(token, what it is)`.
    pub needs: Vec<(String, String)>,
    /// The steps beyond the scenario files'.
    pub steps: Vec<Step>,
    /// The figures the run's judge reads (run specific).
    pub limits: serde_json::Map<String, Value>,
}

fn text(map: &serde_json::Map<String, Value>, key: &str) -> Res<String> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("the recipe needs a text {key:?}"))
}

fn number(map: &serde_json::Map<String, Value>, key: &str) -> Res<u32> {
    map.get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("the recipe needs a number {key:?}"))
}

fn flag(map: &serde_json::Map<String, Value>, key: &str) -> bool {
    map.get(key) == Some(&Value::Bool(true))
}

fn list<'a>(map: &'a serde_json::Map<String, Value>, key: &str) -> Res<&'a Vec<Value>> {
    map.get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("the recipe needs a list {key:?}"))
}

fn strings(map: &serde_json::Map<String, Value>, key: &str) -> Res<Vec<String>> {
    list(map, key)?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("{key:?} holds something that is not text"))
        })
        .collect()
}

fn parse_node(value: &Value) -> Res<NodeSpec> {
    let map = value.as_object().ok_or("a node is an object")?;
    Ok(NodeSpec {
        node: number(map, "node")?,
        seats: number(map, "seats")?,
        release: Release::parse(&text(map, "release")?)?,
        relay: flag(map, "relay"),
        forger: flag(map, "forger"),
        forger_release: match map.get("forgerRelease").and_then(Value::as_str) {
            Some(r) => Some(Release::parse(r)?),
            None => None,
        },
        follower: flag(map, "follower"),
        upgrade_at: map
            .get("upgradeAtHeight")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok()),
    })
}

impl StageRecipe {
    /// The recipe in `file_text`.
    pub fn parse(file_text: &str) -> Res<StageRecipe> {
        let value: Value = serde_json::from_str(file_text).map_err(|e| e.to_string())?;
        let map = value.as_object().ok_or("the recipe is not an object")?;
        let known = [
            "format",
            "run",
            "gate",
            "title",
            "rounds",
            "topology",
            "genesis",
            "init",
            "activations",
            "scenarios",
            "forgers",
            "needs",
            "steps",
            "limits",
        ];
        if let Some(key) = map.keys().find(|k| !known.contains(&k.as_str())) {
            return Err(format!("the recipe has an unknown key {key:?}"));
        }
        if text(map, "format")? != FORMAT {
            return Err(format!("the recipe's format is not {FORMAT}"));
        }
        let run = StageRun::parse(&text(map, "run")?)?;
        if number(map, "rounds")? != run.rounds() {
            return Err(format!("{} is {} rounds", run.name(), run.rounds()));
        }
        let topology = map
            .get("topology")
            .and_then(Value::as_object)
            .ok_or("the recipe needs an object \"topology\"")?;
        if !flag(topology, "separateRelayAndForger") {
            return Err("the relay and the forger of a node are separate processes".to_owned());
        }
        let nodes = list(topology, "nodes")?
            .iter()
            .map(parse_node)
            .collect::<Res<Vec<_>>>()?;
        let genesis = text(map, "genesis")?;
        if genesis != "development" && genesis != "distribution" {
            return Err(format!(
                "the genesis is development or distribution, not {genesis:?}"
            ));
        }
        let init = strings(map, "init")?;
        for word in &init {
            if word.contains(['\'', '"', ';', '&', '|', '$', '`']) && !word.contains('{') {
                return Err(format!("the init word {word:?} holds a shell character"));
            }
        }
        let activations = list(map, "activations")?
            .iter()
            .map(|a| {
                let a = a.as_object().ok_or("an activation is an object")?;
                Ok(Activation {
                    round: number(a, "round")?,
                    features: strings(a, "features")?,
                })
            })
            .collect::<Res<Vec<_>>>()?;
        let scenarios = strings(map, "scenarios")?
            .iter()
            .map(|n| AcRun::parse(n))
            .collect::<Res<Vec<_>>>()?;
        let forgers = map
            .get("forgers")
            .and_then(Value::as_object)
            .and_then(|f| f.get("start"))
            .and_then(Value::as_array)
            .ok_or("the recipe needs the nodes whose forgers start")?
            .iter()
            .filter_map(Value::as_u64)
            .filter_map(|n| u32::try_from(n).ok())
            .collect::<Vec<_>>();
        let needs = list(map, "needs")?
            .iter()
            .map(|n| {
                let n = n.as_object().ok_or("a need is an object")?;
                Ok((text(n, "token")?, text(n, "what")?))
            })
            .collect::<Res<Vec<_>>>()?;
        let steps = list(map, "steps")?
            .iter()
            .map(|s| {
                let s = s.as_object().ok_or("a step is an object")?;
                Ok(Step {
                    when: text(s, "when")?,
                    name: text(s, "name")?,
                    does: text(s, "does")?,
                    needs: s.get("needs").and_then(Value::as_str).map(str::to_owned),
                })
            })
            .collect::<Res<Vec<_>>>()?;
        let limits = map
            .get("limits")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let recipe = StageRecipe {
            run,
            gate: text(map, "gate")?,
            title: text(map, "title")?,
            genesis,
            init,
            nodes,
            activations,
            scenarios,
            forgers,
            needs,
            steps,
            limits,
        };
        recipe.check()?;
        Ok(recipe)
    }

    /// The recipe of `run` in the directory `dir`.
    pub fn load(dir: &Path, run: StageRun) -> Res<StageRecipe> {
        let path = dir.join(format!("{}.json", run.name()));
        let file = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let recipe = StageRecipe::parse(&file).map_err(|e| format!("{}: {e}", path.display()))?;
        if recipe.run != run {
            return Err(format!(
                "{}: the recipe is of {}",
                path.display(),
                recipe.run.name()
            ));
        }
        Ok(recipe)
    }

    /// The facts that must hold whatever the file says: the chain by slot with the finality
    /// fields, the 53 seats over the forging nodes, every need a step names, and the entries
    /// that make each activation (an entry takes effect at the first block at or after its height
    /// that opens a round, so an entry at height 2 is round 2's and one at height 60 is round 3's).
    fn check(&self) -> Res<()> {
        let joined = self.init.join(" ");
        for word in [
            "--rounds-by-slot",
            "--fields-from",
            "1:finality.rulesFrom=true",
            "1:finality.electionCheckRounds=1",
        ] {
            if !joined.contains(word) {
                return Err(format!("the init words hold no {word:?}"));
            }
        }
        let seats: u32 = self.nodes.iter().map(|n| n.seats).sum();
        if seats != SEATS {
            return Err(format!(
                "the seats of the nodes add to {seats}, not {SEATS}"
            ));
        }
        let split: Vec<String> = self
            .nodes
            .iter()
            .filter(|n| n.seats > 0)
            .map(|n| n.seats.to_string())
            .collect();
        if !joined.contains(&format!("--seat-split {}", split.join(","))) {
            return Err(format!(
                "the init words hold no --seat-split {}",
                split.join(",")
            ));
        }
        for (i, n) in self.nodes.iter().enumerate() {
            if n.node != u32::try_from(i + 1).unwrap_or(0) {
                return Err("the nodes are numbered from 1 in order".to_owned());
            }
            if (n.seats > 0) != n.forger && n.forger_release.is_none() && !n.follower {
                return Err(format!("node {}: seats and forger disagree", n.node));
            }
            if n.follower && (n.seats > 0 || n.forger) {
                return Err(format!(
                    "node {}: a follower holds no seats and runs no forger",
                    n.node
                ));
            }
        }
        if self
            .forgers
            .iter()
            .any(|f| !self.nodes.iter().any(|n| n.node == *f && n.seats > 0))
        {
            return Err("a forger that starts is on a node that holds seats".to_owned());
        }
        for step in &self.steps {
            if let Some(token) = &step.needs
                && !self.needs.iter().any(|(t, _)| t == token)
            {
                return Err(format!(
                    "the step {:?} needs {token:?}, which the recipe does not list",
                    step.name
                ));
            }
        }
        for a in &self.activations {
            // The upgrade run's entry is above the tip at which node 6 is upgraded: a node
            // refuses to start when an entry at or below its tip is not one it has stored.
            let height = match (a.round, self.run) {
                (2, StageRun::Upg) => UPGRADE_ENTRY_HEIGHT.to_string(),
                (2, _) => "2".to_owned(),
                _ => "60".to_owned(),
            };
            if a.round != 2 && a.round != 3 {
                return Err(format!("an activation at round {} is not planned", a.round));
            }
            for feature in &a.features {
                let key = format!("{height}:seedbed.{feature}=true");
                if !joined.contains(&key) {
                    return Err(format!("the init words hold no {key:?}"));
                }
            }
        }
        if self.run == StageRun::Upg
            && self
                .nodes
                .iter()
                .filter_map(|n| n.upgrade_at)
                .any(|h| h >= UPGRADE_ENTRY_HEIGHT)
        {
            return Err(format!(
                "a node is upgraded at or above the late entry's height {UPGRADE_ENTRY_HEIGHT}"
            ));
        }
        if !self.activations.is_empty() && !self.needs.iter().any(|(t, _)| t == "late-entry") {
            return Err(
                "an entry above height 1 on a chain by slot needs the token late-entry".to_owned(),
            );
        }
        if self.run == StageRun::Ladder && self.activations.len() != 2 {
            return Err("the ladder has two activations".to_owned());
        }
        if matches!(self.run, StageRun::Gen1 | StageRun::Soak) && !self.activations.is_empty() {
            return Err(format!(
                "{} has every feature from height 1",
                self.run.name()
            ));
        }
        Ok(())
    }

    /// The seconds planned: the epoch delay and the rounds' slots.
    pub fn planned_seconds(&self) -> u64 {
        EPOCH_DELAY + u64::from(self.run.rounds()) * u64::from(SEATS) * SLOT_SECONDS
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

    /// The nodes that hold seats, which `devnet init --validators` counts.
    pub fn forging_nodes(&self) -> usize {
        self.nodes.iter().filter(|n| n.seats > 0).count()
    }

    /// The relay-only followers, which `devnet init --relays` counts.
    pub fn followers(&self) -> usize {
        self.nodes.iter().filter(|n| n.follower).count()
    }

    /// The first block of each activation when no slot is missed.
    pub fn nominal_activations(&self) -> Vec<u32> {
        self.activations
            .iter()
            .map(|a| rules::first_height(a.round, SEATS))
            .collect()
    }

    /// The scenario files that join the mix, in the order of their runs and ids: the files of the
    /// listed runs without the fork and pause drills, which have their own recipes.
    pub fn mix(&self, root: &Path) -> Res<Vec<AcScenario>> {
        let mut out = Vec::new();
        for run in &self.scenarios {
            for file in ac_catalog::load_run(root, *run)? {
                if matches!(file.id.group.as_str(), "1" | "2" | "3" | "4") {
                    out.push(file);
                }
            }
        }
        Ok(out)
    }

    /// The plan, one line per command or step. Starts nothing.
    pub fn plan(&self, mix: &[AcScenario]) -> Vec<String> {
        let run = self.run;
        let mut out = vec![format!(
            "{}\t{}\t{} rounds\tgate row {}",
            run.name(),
            self.title,
            run.rounds(),
            self.gate
        )];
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
        out.push(format!(
            "topology\t{} nodes ({} forging, {} followers), a relay and a forger each as separate processes, {} validator seats split {}",
            self.nodes.len(),
            self.forging_nodes(),
            self.followers(),
            SEATS,
            self.nodes
                .iter()
                .filter(|n| n.seats > 0)
                .map(|n| n.seats.to_string())
                .collect::<Vec<_>>()
                .join("/")
        ));
        for n in &self.nodes {
            let mut line = format!(
                "node\t{}\t{} seats\trelay {}",
                n.node,
                n.seats,
                n.release.name()
            );
            if n.forger {
                line.push_str(&format!(
                    "\tforger {}",
                    n.forger_release.unwrap_or(n.release).name()
                ));
            }
            if n.follower {
                line.push_str("\trelay-only follower");
            }
            if let Some(h) = n.upgrade_at {
                line.push_str(&format!(
                    "\tupgraded in place at height {h}, relay and forger both"
                ));
            }
            out.push(line);
        }
        out.push(format!(
            "devnet init\t--validators {} --relays {} {} --seed fin-devnet --address-prefix 127.0.0 --epoch-delay {EPOCH_DELAY} --force",
            self.forging_nodes(),
            self.followers(),
            self.init.join(" ")
        ));
        if self.genesis == "distribution" {
            out.push("genesis\tthe distribution genesis (live_id::dist::build) replaces the development chain after init".to_owned());
        }
        out.push("start\tdevnet start --role relay (every node)".to_owned());
        out.push(format!("forgers\tstart on nodes {:?}", self.forgers));
        for (a, height) in self.activations.iter().zip(self.nominal_activations()) {
            out.push(format!(
                "activation\tround {}: {} from block {height} (the effective block is computed from the chain)",
                a.round,
                a.features.join(", ")
            ));
        }
        for (token, what) in &self.needs {
            out.push(format!("needs\t{token}\t{what}"));
        }
        for step in self.steps.iter().filter(|s| s.when == "before-forgers") {
            out.push(format!("driver\t{}\t{}", step.name, step.does));
        }
        let mut stages = Vec::new();
        for file in mix {
            out.push(format!("scenario\t{}\t{}", file.id.label(), file.title));
            for step in &file.steps {
                let mut line = format!(
                    "step\t{}\t{}\tat {}",
                    file.id.label(),
                    step.name,
                    ladder_trigger(&file.id.group, step.at, self.run == StageRun::Ladder)
                );
                if let Some(Action::Txgen {
                    stage,
                    args,
                    node,
                    part,
                }) = &step.action
                {
                    line.push_str(&format!(
                        "\ttxgen {stage} {} (node {node}, part {part})",
                        args.join(" ")
                    ));
                    stages.push(stage.clone());
                } else if let Some(other) = &step.action {
                    line.push_str(&format!("\t{other:?}"));
                }
                if !step.checks.is_empty() {
                    let kinds: Vec<&str> = step.checks.iter().map(|c| c.kind.as_str()).collect();
                    line.push_str(&format!("\tchecks {}", kinds.join(",")));
                }
                out.push(line);
            }
        }
        for step in self.steps.iter().filter(|s| s.when != "before-forgers") {
            out.push(format!(
                "driver\t{}\tat {}\t{}",
                step.name, step.when, step.does
            ));
        }
        out.push(format!(
            "end\tthe run stops after height {}: the forgers are stopped, the stores read, everything stopped by its recorded process ids, the watchdog last",
            rules::end_height(run.rounds(), SEATS)
        ));
        stages.sort();
        stages.dedup();
        out.push(format!("stages\t{}", stages.join(" ")));
        out
    }
}

/// The trigger of a step of a scenario file as the run reads it, in words. In the ladder the files
/// of the swap milestone (group 4) fire against the release that takes effect at round 3's first
/// block: a height moves by one round of seats and a round by one; `activation` means that
/// release's block. In every other run, and for the other groups, the trigger is the file's own.
pub fn ladder_trigger(group: &str, at: AcTrigger, ladder: bool) -> String {
    let swaps = ladder && group == "4";
    match at {
        AcTrigger::Height(h) if swaps => {
            format!("height {} (the file's {h} one round later)", h + SEATS)
        }
        AcTrigger::Height(h) => format!("height {h}"),
        AcTrigger::Round { round, end } if swaps => format!(
            "round {} {} (the file's round {round} one round later)",
            round + 1,
            if end { "end" } else { "start" }
        ),
        AcTrigger::Round { round, end } => {
            format!("round {round} {}", if end { "end" } else { "start" })
        }
        AcTrigger::After(n) => format!("{n} blocks after the step before"),
        AcTrigger::Activation(n) if swaps => {
            format!("{n:+} blocks from the swap activation block (round 3)")
        }
        AcTrigger::Activation(n) => format!("{n:+} blocks from the activation block"),
    }
}

/// One judged fact of a stage run: a line `PASS: <name>: <detail>` or `FAILED: <name>: <detail>`,
/// the form the campaign driver's judge reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// What was judged.
    pub name: String,
    /// Whether it held.
    pub ok: bool,
    /// The figures, in one line.
    pub detail: String,
}

impl Finding {
    /// A finding of `name`: it held when `ok`.
    pub fn new(name: &str, ok: bool, detail: String) -> Finding {
        Finding {
            name: name.to_owned(),
            ok,
            detail,
        }
    }

    /// The line the run prints.
    pub fn line(&self) -> String {
        format!(
            "{}: {}: {}",
            if self.ok { "PASS" } else { "FAILED" },
            self.name,
            self.detail
        )
    }
}

/// Whether every finding held (and there is at least one: a judge that found nothing to judge is
/// not a pass).
pub fn all_held(findings: &[Finding]) -> bool {
    !findings.is_empty() && findings.iter().all(|f| f.ok)
}

/// The needs of `recipe` that `have` (the tokens the main session names) does not hold.
pub fn missing(recipe: &StageRecipe, have: &str) -> Vec<(String, String)> {
    let have: Vec<&str> = have.split_whitespace().collect();
    recipe
        .needs
        .iter()
        .filter(|(token, _)| !have.contains(&token.as_str()))
        .cloned()
        .collect()
}

/// Every stage recipe, read and checked, with the scenario files of its mix.
pub fn load_all(recipes: &Path, scenarios: &Path) -> Res<Vec<(StageRecipe, Vec<AcScenario>)>> {
    StageRun::ALL
        .iter()
        .map(|run| {
            let recipe = StageRecipe::load(recipes, *run)?;
            let mix = recipe.mix(scenarios)?;
            Ok((recipe, mix))
        })
        .collect()
}

/// `difftest ac-stage`: `list`, `plan --run R`, `needs --run R --have "tokens"` and `exec --run R`.
/// Nothing here starts a process.
pub fn main(args: Vec<String>) -> ExitCode {
    let usage = "usage: difftest ac-stage list | plan --run RUN | needs --run RUN --have \"TOKENS\" | exec --run RUN [--heartwood BIN --txgen BIN --out DIR --fin-heartwood BIN]";
    let mut args = args.into_iter();
    let Some(command) = args.next() else {
        eprintln!("{usage}");
        return ExitCode::from(2);
    };
    let (mut run, mut have) = (None, String::new());
    let mut flags = std::collections::BTreeMap::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--run" => run = args.next(),
            "--have" => have = args.next().unwrap_or_default(),
            flag @ ("--heartwood" | "--txgen" | "--out" | "--malicious" | "--fin-heartwood"
            | "--scenarios")
                if command == "exec" =>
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
    let load = |name: &str| -> Res<(StageRecipe, Vec<AcScenario>)> {
        let recipe = StageRecipe::load(&default_dir(), StageRun::parse(name)?)?;
        let mix = recipe.mix(&ac_catalog::default_dir())?;
        Ok((recipe, mix))
    };
    match (command.as_str(), run) {
        ("list", _) => {
            for run in StageRun::ALL {
                match load(run.name()) {
                    Ok((recipe, mix)) => println!(
                        "{}\t{}\t{} rounds\t{} scenarios\tneeds {}",
                        run.name(),
                        recipe.gate,
                        run.rounds(),
                        mix.len(),
                        recipe
                            .needs
                            .iter()
                            .map(|(t, _)| t.as_str())
                            .collect::<Vec<_>>()
                            .join(" ")
                    ),
                    Err(error) => {
                        eprintln!("ac-stage: {}: {error}", run.name());
                        return ExitCode::from(2);
                    }
                }
            }
            ExitCode::SUCCESS
        }
        ("plan", Some(name)) => match load(&name) {
            Ok((recipe, mix)) => {
                for line in recipe.plan(&mix) {
                    println!("{line}");
                }
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("ac-stage: {error}");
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
                eprintln!("ac-stage: {error}");
                ExitCode::from(2)
            }
        },
        ("exec", Some(name)) => super::ac_stage_exec::exec_main(&name, &flags),
        _ => {
            eprintln!("{usage}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<(StageRecipe, Vec<AcScenario>)> {
        load_all(&default_dir(), &ac_catalog::default_dir()).unwrap()
    }

    #[test]
    fn every_stage_run_has_a_recipe_and_prints_a_plan() {
        let all = all();
        assert_eq!(all.len(), 4);
        for (recipe, mix) in &all {
            let plan = recipe.plan(mix);
            assert!(plan[0].starts_with(recipe.run.name()), "{plan:?}");
            assert!(plan.iter().any(|l| l.starts_with("devnet init\t")));
            assert!(plan.iter().any(|l| l.starts_with("needs\tac-exec")));
            assert!(plan.last().unwrap().starts_with("stages\t"));
            let steps = plan.iter().filter(|l| l.starts_with("step\t")).count();
            assert_eq!(steps, mix.iter().map(|f| f.steps.len()).sum::<usize>());
        }
    }

    #[test]
    fn the_bounds_are_the_ones_the_campaign_driver_budgets() {
        let by: Vec<(&str, u64, String)> = all()
            .iter()
            .map(|(r, _)| {
                (
                    r.run.name(),
                    r.hard_stop_seconds(),
                    format!("{:.2}", r.bound_hours()),
                )
            })
            .collect();
        assert_eq!(
            by,
            [
                ("ac-ladder", 2540, "0.85".to_owned()),
                ("ac-gen1", 1692, "0.60".to_owned()),
                ("ac-upg", 1268, "0.50".to_owned()),
                ("ac-soak", 2540, "0.85".to_owned()),
            ]
        );
    }

    #[test]
    fn the_ladder_holds_every_scenario_of_the_four_milestones_but_the_two_drills() {
        let all = all();
        let (ladder, mix) = &all[0];
        let labels: Vec<String> = mix.iter().map(|f| f.id.label()).collect();
        assert!(labels.iter().any(|l| l == "S-AC1-01"));
        assert!(labels.iter().any(|l| l == "S-AC4-04"));
        assert!(
            labels
                .iter()
                .all(|l| !l.starts_with("S-AC3F") && !l.starts_with("S-AC3P"))
        );
        assert_eq!(ladder.nominal_activations(), [54, 107]);
        assert_eq!(ladder.activations[1].features, ["swaps"]);
    }

    #[test]
    fn the_swap_files_move_one_round_in_the_ladder_and_only_there() {
        let at = AcTrigger::Height(3);
        assert_eq!(
            ladder_trigger("4", at, true),
            "height 56 (the file's 3 one round later)"
        );
        assert_eq!(ladder_trigger("4", at, false), "height 3");
        assert_eq!(ladder_trigger("2", at, true), "height 3");
        assert!(ladder_trigger("4", AcTrigger::Activation(-2), true).contains("swap activation"));
        assert!(
            ladder_trigger(
                "4",
                AcTrigger::Round {
                    round: 1,
                    end: true
                },
                true
            )
            .starts_with("round 2 end")
        );
    }

    #[test]
    fn the_ladder_plan_names_the_swap_activation_for_its_swap_steps() {
        let all = all();
        let (ladder, mix) = &all[0];
        let plan = ladder.plan(mix);
        let line = plan
            .iter()
            .find(|l| l.starts_with("step\tS-AC4-02\ttake"))
            .expect("the take step");
        assert!(line.contains("swap activation block (round 3)"), "{line}");
        let line = plan
            .iter()
            .find(|l| l.starts_with("step\tS-AC1-02\tcreate"))
            .unwrap();
        assert!(line.contains("from the activation block"), "{line}");
    }

    #[test]
    fn the_upgrade_run_has_six_forging_nodes_two_followers_and_one_fin_forger() {
        let all = all();
        let (upg, _) = &all[2];
        assert_eq!(upg.forging_nodes(), 6);
        assert_eq!(upg.followers(), 2);
        let plan = upg.plan(&[]);
        assert!(plan.iter().any(|l| l.contains("--validators 6 --relays 2")));
        assert!(
            plan.iter().any(|l| l.starts_with("node\t6\t8 seats")
                && l.contains("upgraded in place at height 40"))
        );
        assert!(
            plan.iter()
                .any(|l| l.starts_with("node\t5\t9 seats") && l.contains("forger fin"))
        );
    }

    #[test]
    fn a_recipe_with_a_wrong_seat_count_or_a_missing_entry_is_refused() {
        let ok = fs::read_to_string(default_dir().join("ac-ladder.json")).unwrap();
        for (bad, why) in [
            (ok.replace("\"rounds\": 5", "\"rounds\": 3"), "is 5 rounds"),
            (
                ok.replacen("\"seats\": 11", "\"seats\": 12", 1),
                "add to 54",
            ),
            (
                ok.replace("--rounds-by-slot", "--other"),
                "--rounds-by-slot",
            ),
            (
                ok.replace("2:seedbed.htlc=true", "9:seedbed.htlc=true"),
                "2:seedbed.htlc=true",
            ),
            (
                ok.replace("\"token\": \"late-entry\"", "\"token\": \"other\""),
                "late-entry",
            ),
            (ok.replace("\"gate\"", "\"gates\""), "unknown key"),
            (
                ok.replace("\"genesis\": \"development\"", "\"genesis\": \"x\""),
                "development or distribution",
            ),
        ] {
            let error = StageRecipe::parse(&bad).unwrap_err();
            assert!(error.contains(why), "{why}: {error}");
        }
    }

    #[test]
    fn the_needs_name_what_is_missing_and_a_have_list_clears_them() {
        let all = all();
        let (ladder, _) = &all[0];
        let tokens: Vec<&str> = ladder.needs.iter().map(|(t, _)| t.as_str()).collect();
        assert!(missing(ladder, "").len() == tokens.len());
        assert!(missing(ladder, &tokens.join(" ")).is_empty());
    }
}
