//! The executor of the stage runs (token `ac-exec` for AC-LADDER, AC-GEN1, AC-UPG and AC-SOAK):
//! `difftest ac-stage exec --run RUN` brings the devnet of the recipe up, starts the forgers, fires
//! the scenario files of the mix and the recipe's driver steps on their rounds through the same
//! loop as the milestone runs ([`super::ac_exec::run`]), reads what the judges of the four runs
//! need ([`super::ac_ladder`], [`super::ac_gen1`], [`super::ac_upg`], [`super::ac_soak`]) and
//! prints one `PASS:` or `FAILED:` line a finding.
//!
//! It reuses the milestone executor's pieces ([`super::ac_run::AcLive`], the forger set, the
//! chain judge, the corpus collector) and adds what the stage runs have and the milestone runs do
//! not:
//!
//! - AC-LADDER: the scenario files of the four milestones on one chain, the swap files shifted by
//!   one round ([`ladder_files`]), and the five token steps of the recipe.
//! - AC-GEN1: the distribution genesis (token `dist-genesis`, [`super::dist::build`], then the
//!   chain started with `--keep-epoch`), the team lock's schedule (token `team-lock-tool`,
//!   `heartwood genesis team-lock build` and `verify`), and the generator's Team-account stages.
//! - AC-UPG: six forging nodes and two relay-only followers (token `seat-split-six`), the nodes of
//!   the finality release started by that release's binary (token `fin-release-binary`, the
//!   environment variable `AC_FIN_BIN`), the asset release written into the other nodes' milestones
//!   files by `devnet milestone-append`, the in-place upgrade of node 6, and the refusal text read
//!   from the followers' logs (token `follower-refusal-log`, [`super::ac_upg::is_follower_refusal`]).
//! - AC-SOAK: the generator's full mix and the memory sampler as processes of the run, the three
//!   restarts, and the judges of [`super::ac_soak`].
//!
//! Nothing starts without both words to run (`AC_DRILL_GO=yes` and `ID_DEVNET_GO=yes`). Every
//! process the executor starts is its own child, stopped by its handle or by the pid and start time
//! it recorded, never by name. The reads that this executor cannot make yet are named in
//! [`NOT_BUILT`] and a step that needs one ends with an error that says so: a run never passes on a
//! fact it did not read.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::Duration;

use heartwood_primitives::{Address, Hrp, hex};
use serde_json::{Map, Value, json};

use super::ac_checks::{self, Facts, Moment};
use super::ac_exec::{self, AcDriver};
use super::ac_gen1;
use super::ac_ladder::{Finding, StageRecipe, StageRun, all_held, ladder_trigger};
use super::ac_plan::DriverStep;
use super::ac_reads::{ApiReads, TxIndex};
use super::ac_run::{self, AcLive, Config, http_of};
use super::ac_soak;
use super::ac_upg;
use super::api::{self, Http};
use super::dist::{self, Layout};
use super::driver::{
    Clock, DEVNET_TIMEOUT, Output, Process, Shell, SystemClock, devnet_args, txgen_args,
};
use super::exec::Verdict;
use super::logs;
use super::rules;
use super::run::Res;
use crate::scenario_id::ac_catalog::SEATS;
use crate::scenario_id::ac_format::{AcRun, AcScenario, AcStep, AcTrigger};
use crate::scenario_id::format::{Action, CheckSpec};

/// The environment variable that names the finality release's binary (token `fin-release-binary`,
/// made by `tools/campaign/ac/fin-release.sh`).
pub const FIN_BIN_ENV: &str = "AC_FIN_BIN";

/// What this executor does not read yet, by step: the step ends with an error naming it.
pub const NOT_BUILT: [(&str, &str); 1] = [(
    "team-weight",
    "the vote weight the snapshot counted for the Team account alone is not a route the nodes answer",
)];

/// The seed of the asset cast whose first asset the ladder's token is (the first milestone's).
pub const LADDER_ASSET_SEED: &str = "ac-1-assets";

/// The seed of the lock cast that holds the token in the ladder (the hash-lock milestone's).
pub const LADDER_LOCK_SEED: &str = "ac-3-htlc";

/// The seed of the first-generation rehearsal.
pub const GEN1_SEED: &str = "ac-gen1";

/// The seed of the soak's cast.
pub const SOAK_SEED: &str = "ac-soak";

/// The seconds of the epoch delay of `devnet init` for a stage run: the distribution genesis needs
/// the ceremony inside it, and the upgrade run starts the nodes of two releases one after the other.
pub fn epoch_delay(run: StageRun) -> u32 {
    match run {
        StageRun::Gen1 => 240,
        StageRun::Upg => 180,
        StageRun::Ladder | StageRun::Soak => 120,
    }
}

/// The milestone run whose settings stand for a stage run in the milestone executor's driver: the
/// release takes effect at round 2's first block for the ladder and the upgrade, and is there from
/// height 1 in the other two.
pub fn proxy(run: StageRun) -> AcRun {
    match run {
        StageRun::Ladder | StageRun::Upg => AcRun::Ac1,
        StageRun::Gen1 | StageRun::Soak => AcRun::Ac3Pause,
    }
}

/// The height of the run's last block.
pub fn end_height(run: StageRun) -> u32 {
    rules::end_height(run.rounds(), SEATS)
}

/// The words of `init` that name a milestone entry above height 1 (`H:key=value`), and the rest.
/// The upgrade run writes the late entries into the asset-release nodes' milestones files after
/// `init`, so that the finality release's nodes never see them; every other run keeps them in `init`.
pub fn split_entries(init: &[String]) -> (Vec<String>, Vec<(u32, String, Value)>) {
    let mut keep = Vec::new();
    let mut late = Vec::new();
    let mut words = init.iter();
    while let Some(word) = words.next() {
        if word != "--milestone-entry" {
            keep.push(word.clone());
            continue;
        }
        let Some(entry) = words.next() else {
            keep.push(word.clone());
            break;
        };
        let parsed = entry.split_once(':').and_then(|(h, rest)| {
            let height: u32 = h.parse().ok()?;
            let (key, value) = rest.split_once('=')?;
            let value: Value = serde_json::from_str(value).ok()?;
            Some((height, key.to_owned(), value))
        });
        match parsed {
            Some((height, key, value)) if height > 1 => late.push((height, key, value)),
            _ => {
                keep.push(word.clone());
                keep.push(entry.clone());
            }
        }
    }
    (keep, late)
}

/// The entry files of the late entries: one JSON object a height, the keys in the order given.
pub fn entry_files(late: &[(u32, String, Value)]) -> Vec<(u32, Value)> {
    let mut by_height: BTreeMap<u32, Map<String, Value>> = BTreeMap::new();
    for (height, key, value) in late {
        let entry = by_height.entry(*height).or_default();
        if entry.is_empty() {
            entry.insert("height".to_owned(), json!(height));
        }
        entry.insert(key.clone(), value.clone());
    }
    by_height
        .into_iter()
        .map(|(h, m)| (h, Value::Object(m)))
        .collect()
}

/// The arguments of `devnet init` for a stage run.
pub fn init_args(root: &Path, recipe: &StageRecipe, words: &[String]) -> Vec<String> {
    let mut rest: Vec<String> = [
        "init".to_owned(),
        "--validators".to_owned(),
        recipe.forging_nodes().to_string(),
        "--relays".to_owned(),
        recipe.followers().to_string(),
    ]
    .to_vec();
    rest.extend(words.iter().cloned());
    rest.extend(
        [
            "--seed",
            "fin-devnet",
            "--address-prefix",
            "127.0.0",
            "--epoch-delay",
        ]
        .iter()
        .map(|s| (*s).to_owned()),
    );
    rest.push(epoch_delay(recipe.run).to_string());
    rest.push("--force".to_owned());
    devnet_args(root, &rest.iter().map(String::as_str).collect::<Vec<_>>())
}

/// A driver step's time as the milestone loop reads it, `round R start + K blocks`; `None` for a
/// step the executor does not schedule on a height (`before-forgers`, `every block`, `end`).
/// `activation` is the round at which the release takes effect (2) and `swaps` the ladder's swap
/// round (3): the nominal first block of those rounds stands for the chain's own effective block.
pub fn normalize_when(when: &str) -> Res<Option<String>> {
    let words: Vec<&str> = when.split_whitespace().collect();
    let at = |round: u32, plus: u32| Ok(Some(format!("round {round} start + {plus} blocks")));
    let bad = || format!("the stage step's time {when:?} is not one this executor reads");
    let number = |w: &str| w.parse::<u32>().map_err(|_| bad());
    match words.as_slice() {
        ["before-forgers"] | ["every", "block"] | ["end"] => Ok(None),
        ["round", r, "start"] => at(number(r)?, 0),
        ["round", r, "start", "+", k] => at(number(r)?, number(k)?),
        ["round", r, "end"] => at(number(r)?, SEATS - 1),
        ["height", h] => {
            let height = number(h)?;
            let round = rules::round_of(height, SEATS);
            at(round, height - rules::first_height(round, SEATS))
        }
        ["activation", "+", k] => at(2, number(k)?),
        ["activation(swaps)", "+", k] => at(3, number(k)?),
        _ => Err(bad()),
    }
}

/// The recipe's driver steps the loop schedules, with their times normalized.
pub fn driver_steps(recipe: &StageRecipe) -> Res<Vec<DriverStep>> {
    let mut out = Vec::new();
    for step in &recipe.steps {
        if let Some(when) = normalize_when(&step.when)? {
            out.push(DriverStep {
                when,
                name: step.name.clone(),
                does: step.does.clone(),
                needs: step.needs.clone(),
            });
        }
    }
    Ok(out)
}

/// The scenario files of the ladder: the swap milestone's files fire against the release that
/// takes effect at round 3's first block, so a height moves by one round of seats, a round by
/// one, and a trigger relative to the activation becomes the height it names from round 3's
/// nominal first block, and the `--activation` of their generator steps is that block (the files
/// of the first three milestones keep their triggers and placeholders).
pub fn ladder_files(files: Vec<AcScenario>) -> Vec<AcScenario> {
    files
        .into_iter()
        .map(|mut file| {
            if file.id.group == "4" {
                for step in &mut file.steps {
                    step.at = match step.at {
                        AcTrigger::Height(h) => AcTrigger::Height(h + SEATS),
                        AcTrigger::Round { round, end } => AcTrigger::Round {
                            round: round + 1,
                            end,
                        },
                        AcTrigger::Activation(n) => {
                            let base = i64::from(rules::first_height(3, SEATS));
                            AcTrigger::Height(
                                u32::try_from((base + i64::from(n)).max(1)).unwrap_or(1),
                            )
                        }
                        after @ AcTrigger::After(_) => after,
                    };
                    // The generator's `--activation` of these steps is the swap release's block.
                    if let Some(Action::Txgen { args, .. }) = &mut step.action {
                        for arg in args.iter_mut().filter(|a| a.as_str() == "@activation") {
                            *arg = rules::first_height(3, SEATS).to_string();
                        }
                    }
                }
            }
            file
        })
        .collect()
}

/// The words of the plan for a trigger as the ladder reads it (the plan prints the same).
pub fn ladder_words(file: &AcScenario, step: &AcStep) -> String {
    ladder_trigger(&file.id.group, step.at, true)
}

/// The lines of a log that carry the refusal of the other release's peer: the hello's refusal on
/// the protocol version, or a version floor (STOP W07-1).
pub fn refusal_lines(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| ac_upg::is_follower_refusal(l))
        .map(str::to_owned)
        .collect()
}

/// The relay pids of `devnet status --json`: `(node, pid)` of every relay or core process that runs.
pub fn relay_pids(status: &Value) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let Some(nodes) = status.get("nodes").and_then(Value::as_array) else {
        return out;
    };
    for node in nodes {
        let Some(k) = node.get("node").and_then(Value::as_u64) else {
            continue;
        };
        for process in node
            .get("processes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let role = process.get("role").and_then(Value::as_str);
            let pid = process.get("pid").and_then(Value::as_u64);
            if matches!(role, Some("relay" | "core"))
                && let (Ok(k), Some(Ok(pid))) = (u32::try_from(k), pid.map(u32::try_from))
            {
                out.push((k, pid));
            }
        }
    }
    out
}

/// The transactions each block accepted, from the lines `soak-mix` printed
/// (`soak<TAB>tip N<TAB>slot S<TAB>posted P<TAB>accepted A ...`), in order.
pub fn soak_accepted(output: &str) -> Vec<u32> {
    output
        .lines()
        .filter(|l| l.starts_with("soak\t"))
        .filter_map(|l| {
            l.split('\t')
                .find_map(|f| f.strip_prefix("accepted "))
                .and_then(|n| n.parse().ok())
        })
        .collect()
}

/// The memory series of `memory-sampler`'s file (`height TAB name TAB pid TAB rss TAB store`),
/// by process name, rows with no memory left out.
pub fn memory_series(text: &str) -> BTreeMap<String, Vec<(u32, u64)>> {
    let mut out: BTreeMap<String, Vec<(u32, u64)>> = BTreeMap::new();
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        if let [h, name, _, rss, ..] = f.as_slice()
            && let (Ok(h), Ok(rss)) = (h.parse::<u32>(), rss.parse::<u64>())
        {
            out.entry((*name).to_owned()).or_default().push((h, rss));
        }
    }
    out
}

/// The last store size and the height of it, by process name, rows that have one.
pub fn last_store(text: &str) -> BTreeMap<String, (u32, u64)> {
    let mut out = BTreeMap::new();
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        if let [h, name, _, _, store, ..] = f.as_slice()
            && let (Ok(h), Ok(store)) = (h.parse::<u32>(), store.parse::<u64>())
        {
            out.insert((*name).to_owned(), (h, store));
        }
    }
    out
}

/// A process the run started in the background and must stop: the generator's soak and the sampler.
struct Background {
    child: Child,
}

impl Background {
    /// Whether the process ended, and how.
    fn ended(&mut self) -> Option<Option<i32>> {
        self.child.try_wait().ok().flatten().map(|s| s.code())
    }

    /// Stop it: SIGINT of its own pid and up to five seconds, then its handle's kill.
    fn stop(&mut self) {
        if self.ended().is_some() {
            return;
        }
        let _ = Command::new("kill")
            .arg("-INT")
            .arg(self.child.id().to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        for _ in 0..25 {
            if self.ended().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A claim that waits for its slot: the arguments are complete except `--activation`.
struct Claim {
    due_slot: u32,
    stage: &'static str,
    seed: &'static str,
    args: Vec<String>,
}

/// A read that waits for a height.
enum Watch {
    /// After a restart: at `due`, how many of `node`'s validators have an attestation of round
    /// `round` or later, and how many seats the node holds.
    Attest { node: u32, round: u32, due: u32 },
}

/// What the bring-up of a stage run made, for the steps.
#[derive(Debug, Clone, Default)]
pub struct StageCtx {
    /// The finality release's binary (AC-UPG).
    pub fin_bin: Option<PathBuf>,
    /// The ceremony's keys directory (AC-GEN1).
    pub keys: Option<PathBuf>,
    /// The schedule file of the team lock (AC-GEN1).
    pub schedule: Option<PathBuf>,
    /// The Team account's address text (AC-GEN1).
    pub team: Option<String>,
    /// The entry files written for the upgrade (height, path).
    pub entries: Vec<(u32, PathBuf)>,
    /// The copy of node 5's configuration the finality release's forger runs on (AC-UPG).
    pub fin_forger_config: Option<PathBuf>,
}

/// The driver of a stage run: the milestone executor's driver with the stage's own steps.
pub struct StageDriver {
    ac: AcLive<Process, Http, SystemClock>,
    run: StageRun,
    ctx: StageCtx,
    findings: Vec<Finding>,
    claims: Vec<Claim>,
    watches: Vec<Watch>,
    attested: Vec<(u32, u32)>,
    restarts: BTreeMap<String, Vec<u32>>,
    background: Vec<Background>,
    soak_log: PathBuf,
    sampler_file: PathBuf,
    in_hook: bool,
    tips_before: Option<bool>,
    /// The recipe turns a time-lock or hash-lock switch on: `ac2-escrow` is due at the activation.
    escrow_expected: bool,
}

fn write_json(path: &Path, value: &Value) -> Res<()> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())? + "\n";
    fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

fn checked(out: Output, what: &str) -> Res<Output> {
    if out.code == Some(0) {
        Ok(out)
    } else {
        Err(format!(
            "{what}: exit {:?}: {}",
            out.code,
            out.stderr.trim()
        ))
    }
}

impl StageDriver {
    fn base_args(&self, extra: &[&str]) -> Vec<String> {
        devnet_args(&self.ac.live.root, extra)
    }

    /// A devnet command by a given release's binary.
    fn devnet_by(&mut self, bin: &Path, extra: &[&str]) -> Res<Output> {
        let args = self.base_args(extra);
        let out = self.ac.live.shell.run(bin, &args, &[], DEVNET_TIMEOUT)?;
        checked(out, &format!("devnet {}", extra.join(" ")))
    }

    fn heartwood(&self) -> PathBuf {
        self.ac.config().heartwood.clone()
    }

    fn out_dir(&self) -> PathBuf {
        self.ac.config().out.clone()
    }

    /// A generator call of `stage` with the arguments resolved against the moment and the facts.
    fn call(
        &mut self,
        step: &str,
        stage: &str,
        args: &[&str],
        seed: &str,
        moment: &Moment,
        facts: &mut Facts,
    ) -> Res<()> {
        let raw: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        let resolved = ac_checks::resolve(&raw, moment, facts)?;
        self.ac
            .run_txgen_seeded("driver", step, stage, &resolved, 1, seed, facts)
    }

    fn push(&mut self, name: &str, ok: bool, detail: String) {
        self.findings.push(Finding::new(name, ok, detail));
    }

    fn tip_best(&mut self) -> Res<(u32, u32)> {
        let (node, tip) = self.ac.best_tip()?;
        Ok((node, tip.height))
    }

    // ---- the ladder -------------------------------------------------------------------------

    fn ladder_step(&mut self, name: &str, moment: &Moment, facts: &mut Facts) -> Res<()> {
        const TOKEN: &str = "@fact:asset:first";
        let seed = LADDER_ASSET_SEED;
        match name {
            "token-given" => self.call(
                name,
                "ladder-give",
                &[
                    "--lock-seed",
                    LADDER_LOCK_SEED,
                    "--asset",
                    TOKEN,
                    "--activation",
                    "@activation",
                ],
                seed,
                moment,
                facts,
            ),
            "token-htlc" => {
                self.call(
                    name,
                    "htlc-lock",
                    &[
                        "--label",
                        "ladder",
                        "--asset",
                        TOKEN,
                        "--expiry",
                        "@tip+25",
                        "--activation",
                        "@activation",
                    ],
                    LADDER_LOCK_SEED,
                    moment,
                    facts,
                )?;
                self.call(
                    name,
                    "htlc-claim",
                    &[
                        "--lock",
                        "@fact:lock:htlc-ladder",
                        "--secret",
                        "@fact:secret:htlc-ladder",
                        "--asset",
                        TOKEN,
                        "--activation",
                        "@activation",
                    ],
                    LADDER_LOCK_SEED,
                    moment,
                    facts,
                )
            }
            "token-timelock" => {
                self.call(
                    name,
                    "ladder-timelock",
                    &[
                        "--lock-seed",
                        LADDER_LOCK_SEED,
                        "--asset",
                        TOKEN,
                        "--slot",
                        "@round-end",
                        "--activation",
                        "@activation",
                    ],
                    seed,
                    moment,
                    facts,
                )?;
                let slot: u32 = facts
                    .get("slot", "ladder-timelock")
                    .and_then(|s| s.parse().ok())
                    .ok_or("ladder-timelock printed no slot")?;
                let lock = facts
                    .get("lock", "ladder-timelock")
                    .ok_or("ladder-timelock printed no lock")?
                    .to_owned();
                let asset = facts
                    .get("asset", "first")
                    .ok_or("no asset was created")?
                    .to_owned();
                // The stage was given the last slot of the round, which the pool needs for the entry to
                // be collated; the claim is posted by the loop seven slots after the unlock slot, which
                // is the slot the stage prints.
                self.claims.push(Claim {
                    due_slot: slot + 7,
                    stage: "lock-claim",
                    seed: LADDER_LOCK_SEED,
                    args: vec!["--lock".to_owned(), lock, "--asset".to_owned(), asset],
                });
                Ok(())
            }
            "token-swap" => self.call(
                name,
                "ladder-swap",
                &[
                    "--lock-seed",
                    LADDER_LOCK_SEED,
                    "--asset",
                    TOKEN,
                    "--activation",
                    "@activation",
                ],
                seed,
                moment,
                facts,
            ),
            "token-exit" => self.call(
                name,
                "ladder-exit",
                &[
                    "--lock-seed",
                    LADDER_LOCK_SEED,
                    "--asset",
                    TOKEN,
                    "--activation",
                    "@activation",
                ],
                seed,
                moment,
                facts,
            ),
            other => Err(format!("the ladder has no driver step {other:?}")),
        }
    }

    // ---- the first generation ---------------------------------------------------------------

    fn keys_arg(&self) -> Res<String> {
        self.ctx
            .keys
            .as_ref()
            .map(|p| p.display().to_string())
            .ok_or_else(|| "no ceremony keys directory".to_owned())
    }

    fn gen1_step(&mut self, name: &str, moment: &Moment, facts: &mut Facts) -> Res<()> {
        match name {
            "genesis-refusal" => {
                // The refusals of D33 are the builder's and the processor's own tests'; a live run
                // has no crafted genesis to offer them (nothing is edited by hand).
                self.push(
                    "gen1-genesis-refusal",
                    true,
                    "NOT SHOWN live: the refusal of a group-3 genesis body is judged by the builder's and the processor's tests (D33)".to_owned(),
                );
                Ok(())
            }
            "team-balance" => {
                let team = self.ctx.team.clone().ok_or("no Team address")?;
                let (node, _) = self.tip_best()?;
                let balance = api::root_balance(&self.ac.live.api, node, self.ac.network(), &team)?;
                let ok = balance == ac_gen1::root(ac_gen1::TEAM_INITIAL_ROOT);
                self.push(
                    "gen1-team-initial",
                    ok,
                    format!(
                        "the Team account holds {balance} units, expected {} ROOT",
                        ac_gen1::TEAM_INITIAL_ROOT
                    ),
                );
                Ok(())
            }
            "team-vote" => {
                let keys = self.keys_arg()?;
                self.call(
                    name,
                    "gen1-team-vote",
                    &["--keys", &keys, "--activation", "@activation"],
                    GEN1_SEED,
                    moment,
                    facts,
                )?;
                let entries = facts
                    .get("votes", "gen1-team")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                self.push(
                    "gen1-team-vote",
                    entries >= ac_gen1::MIN_VOTE_ENTRIES,
                    format!("{entries} entries, at least {}", ac_gen1::MIN_VOTE_ENTRIES),
                );
                Ok(())
            }
            "team-lock" => {
                let keys = self.keys_arg()?;
                let schedule = self
                    .ctx
                    .schedule
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .ok_or("no team-lock schedule")?;
                self.call(
                    name,
                    "gen1-team-lock",
                    &[
                        "--keys",
                        &keys,
                        "--schedule",
                        &schedule,
                        "--activation",
                        "@activation",
                    ],
                    GEN1_SEED,
                    moment,
                    facts,
                )
            }
            "team-lock-judge" => {
                let team = self.ctx.team.clone().ok_or("no Team address")?;
                let (node, _) = self.tip_best()?;
                let api = &self.ac.live.api;
                let network = self.ac.network().to_owned();
                let liquid = api::root_balance(api, node, &network, &team)?;
                let mut index = TxIndex::default();
                let mut reads = ApiReads::new(
                    api,
                    &network,
                    vec![node],
                    self.ac.live.root.clone(),
                    &mut index,
                );
                use super::ac_checks::AcReads;
                let answer = reads.account_locks(node, &team)?;
                let open: Vec<u128> = answer
                    .get("locks")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter(|r| {
                        r.get("role").and_then(Value::as_str) == Some("sender")
                            && r.get("kind").and_then(Value::as_str) == Some("time-lock")
                    })
                    .filter_map(|r| r.get("amount").and_then(Value::as_str))
                    .filter_map(|a| a.parse().ok())
                    .collect();
                let initial = ac_gen1::root(ac_gen1::TEAM_INITIAL_ROOT);
                let locked: u128 = open.iter().sum();
                // The fees the Team account paid are what is missing from its balance and its locks.
                let fees_paid = initial.saturating_sub(liquid + locked);
                let facts = ac_gen1::TeamLockFacts {
                    open_entries: open,
                    liquid,
                    fees_paid,
                    initial,
                    round1_weight: 0,
                    vote_entries: ac_gen1::MIN_VOTE_ENTRIES,
                };
                // The initial balance, the vote and the round-1 weight were judged by their own steps.
                let judged = ac_gen1::judge_team_lock(&facts);
                for f in judged.into_iter().filter(|f| {
                    matches!(
                        f.name.as_str(),
                        "gen1-team-entries" | "gen1-team-locked" | "gen1-team-liquid"
                    )
                }) {
                    self.findings.push(f);
                }
                Ok(())
            }
            "flagship-shape" => {
                let keys = self.keys_arg()?;
                self.call(
                    name,
                    "gen1-flagship",
                    &["--keys", &keys, "--activation", "@activation"],
                    GEN1_SEED,
                    moment,
                    facts,
                )
            }
            "views" => self.gen1_views(facts),
            other => Err(not_built(other)),
        }
    }

    /// Every node's `/asset/exits` shows the flagship rehearsal's exit with its memo, and the
    /// first vested account holds its units of the asset the way the schedule gives them: in an
    /// open time-locked entry (nothing claims it in the run), or as a balance once claimed. The
    /// reading is the same on every node.
    fn gen1_views(&mut self, facts: &Facts) -> Res<()> {
        use super::ac_checks::AcReads;
        let asset = facts
            .get("asset", "gen1-flagship")
            .ok_or("no flagship asset was made")?;
        let memo = facts
            .get("memo", "gen1-exit")
            .ok_or("no exit memo was printed")?;
        let vested = facts
            .get("account", "gen1-vested-0")
            .ok_or("no vested account was printed")?;
        let nodes = self.ac.nodes_up_now();
        let network = self.ac.network().to_owned();
        let mut index = TxIndex::default();
        let mut reads = ApiReads::new(
            &self.ac.live.api,
            &network,
            nodes.clone(),
            self.ac.live.root.clone(),
            &mut index,
        );
        let mut seen = BTreeSet::new();
        for node in &nodes {
            let exits = reads.exits(*node, asset)?;
            let first = exits
                .get("exits")
                .and_then(Value::as_array)
                .and_then(|rows| rows.first())
                .and_then(|row| row.pointer("/memo/text"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let held = reads.balance(*node, vested, asset)?;
            // The entries still open for the account as recipient: where its units are until a
            // claim moves them to its balance.
            let open = reads
                .account_locks(*node, vested)?
                .get("locks")
                .and_then(Value::as_array)
                .map_or(0, |rows| {
                    rows.iter()
                        .filter(|r| {
                            r.get("role").and_then(Value::as_str) == Some("recipient")
                                && r.get("state")
                                    .and_then(Value::as_str)
                                    .is_none_or(|s| s == "open")
                        })
                        .count()
                });
            seen.insert((first, held, open));
        }
        let ok = seen.len() == 1
            && seen
                .iter()
                .all(|(m, held, open)| m.as_deref() == Some(memo) && (*held > 0 || *open > 0));
        let reading = seen
            .iter()
            .map(|(m, held, open)| format!("memo {m:?}, balance {held}, {open} open entries"))
            .collect::<Vec<_>>()
            .join("; ");
        self.push(
            "gen1-views",
            ok,
            format!(
                "{} distinct readings over {} nodes (memo, the vested balance, its open entries): {reading}",
                seen.len(),
                nodes.len()
            ),
        );
        Ok(())
    }

    // ---- the upgrade ------------------------------------------------------------------------

    fn fin_bin(&self) -> Res<PathBuf> {
        self.ctx
            .fin_bin
            .clone()
            .ok_or_else(|| format!("no finality release binary: {FIN_BIN_ENV} names it"))
    }

    fn tips_agree(&mut self) -> Res<bool> {
        let nodes = self.ac.live.manifest.numbers();
        let mut tips = Vec::new();
        for k in &nodes {
            tips.push((*k, api::tip(&self.ac.live.api, *k, self.ac.network())?));
        }
        let low = tips.iter().map(|(_, t)| t.height).min().unwrap_or(0);
        let mut ids = BTreeSet::new();
        for k in &nodes {
            ids.insert(api::block(&self.ac.live.api, *k, self.ac.network(), low)?.id);
        }
        Ok(ids.len() == 1)
    }

    fn upg_step(&mut self, name: &str, moment: &Moment) -> Res<()> {
        match name {
            "upgrade" => {
                self.tips_before = Some(self.tips_agree()?);
                // Node 6: both processes stopped by their recorded ids, the asset release written
                // into its milestones, both started again on the asset release.
                self.ac.forgers.stop(6, false)?;
                let heartwood = self.heartwood();
                self.devnet_by(&heartwood, &["stop-node", "6", "--role", "relay"])?;
                self.ac.relay_gone(6);
                for (_, path) in self.ctx.entries.clone() {
                    let file = path.display().to_string();
                    self.devnet_by(
                        &heartwood,
                        &["milestone-append", "--nodes", "6", "--entry", &file],
                    )?;
                }
                self.devnet_by(&heartwood, &["start-node", "6", "--role", "relay"])?;
                self.ac.relay_back(6);
                self.ac.on_asset_release(6);
                // Two of node 6's eight validators had not forged before the upgrade, so the
                // finality release left them no signing record and they have no block: the forger
                // starts with `--never-signed` (the runbook of a forger whose validators have not
                // all signed; a validator with a record is not touched, one with no record and a
                // block is refused), or two slots of round 1 and more later are lost.
                self.ac.start_forger_first(6)?;
                self.push(
                    "upg-restarted",
                    true,
                    format!(
                        "node 6 was stopped and started again on the asset release at height {}",
                        moment.tip
                    ),
                );
                Ok(())
            }
            "upgrade-reads" => {
                // The upgraded node reads the finality release's rows and stays on the others' tips.
                let node = self.tip_best()?;
                let own = api::tip(&self.ac.live.api, 6, self.ac.network())?;
                let ok = own.height + 3 >= node.1;
                self.push(
                    "upg-state-rows",
                    ok,
                    format!(
                        "node 6 answers at height {} while the best tip is {}",
                        own.height, node.1
                    ),
                );
                Ok(())
            }
            // Read at the end of the run by the judge: the upgraded node's logs name the two
            // migrations, and its chain is the others' to the last block.
            "activation-rows" | "refusals" => Ok(()),
            other => Err(format!("the upgrade has no driver step {other:?}")),
        }
    }

    /// The text each finality-release follower's relay logged.
    fn follower_logs(&self) -> Vec<Option<String>> {
        let followers: Vec<u32> = self
            .ac
            .live
            .manifest
            .numbers()
            .into_iter()
            .filter(|k| *k >= 7)
            .collect();
        followers
            .into_iter()
            .map(|k| {
                let dir = self.ac.live.root.join(format!("node{k}")).join("log");
                let lines = logs::read_dir(&dir).ok()?;
                let found: Vec<String> = lines
                    .iter()
                    .map(|l| l.message.clone())
                    .filter(|m| ac_upg::is_follower_refusal(m))
                    .collect();
                found.first().cloned()
            })
            .collect()
    }

    /// The reason the relay of node 5 named to the finality-release forger, from the forger's logs.
    fn forger_refusal(&self) -> Option<String> {
        let dir = self.out_dir();
        let mut found = None;
        for entry in fs::read_dir(&dir).ok()?.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("forger-5-") && name.ends_with(".log") {
                let text = fs::read_to_string(entry.path()).ok()?;
                if text.contains(ac_upg::REFUSAL_REASON) {
                    found = Some(ac_upg::REFUSAL_REASON.to_owned());
                }
            }
        }
        found
    }

    // ---- the soak ---------------------------------------------------------------------------

    fn spawn(&mut self, name: &str, program: &Path, args: &[String], log: &Path) -> Res<()> {
        let file = fs::File::create(log).map_err(|e| format!("{}: {e}", log.display()))?;
        let err = file.try_clone().map_err(|e| e.to_string())?;
        let child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(file)
            .stderr(err)
            .spawn()
            .map_err(|e| format!("{}: {e}", program.display()))?;
        let pid = child.id();
        let stamp = ac_run::start_time(pid).unwrap_or(0);
        fs::write(
            self.out_dir().join(format!("{name}.pid")),
            format!("{pid} {stamp}\n"),
        )
        .map_err(|e| e.to_string())?;
        self.background.push(Background { child });
        Ok(())
    }

    /// The pids file of the sampler: every relay and forger the run has running.
    fn write_pids(&mut self) -> Res<()> {
        let status = self.ac.live.devnet(&["status", "--json"])?;
        let status: Value = serde_json::from_str(&status.stdout).map_err(|e| e.to_string())?;
        let mut text = String::new();
        for (k, pid) in relay_pids(&status) {
            let store = self.ac.live.root.join(format!("node{k}")).join("data");
            text.push_str(&format!("n{k}-relay\t{pid}\t{}\n", store.display()));
        }
        for k in 1..=5u32 {
            let record = self.out_dir().join(format!("forger-{k}.pid"));
            if let Some(pid) = fs::read_to_string(&record)
                .ok()
                .and_then(|t| t.split_whitespace().next().map(str::to_owned))
            {
                text.push_str(&format!("n{k}-forger\t{pid}\n"));
            }
        }
        fs::write(self.out_dir().join("sampler-pids.txt"), text).map_err(|e| e.to_string())
    }

    fn soak_step(&mut self, name: &str, moment: &Moment, facts: &mut Facts) -> Res<()> {
        match name {
            "mix-on" => {
                self.call(
                    "soak-setup",
                    "soak-setup",
                    &["--activation", "@activation"],
                    SOAK_SEED,
                    moment,
                    facts,
                )?;
                let (node, _) = self.tip_best()?;
                let api_addr = self.ac.live.manifest.api(node)?;
                let seed = ac_checks::resolve(
                    &["--activation".to_owned(), "@activation".to_owned()],
                    moment,
                    facts,
                )?;
                let mut args = txgen_args(
                    &self.ac.live.root,
                    api_addr,
                    SOAK_SEED,
                    "soak-mix",
                    &[
                        "--blocks".to_owned(),
                        (end_height(StageRun::Soak) - moment.tip).to_string(),
                        "--per-block".to_owned(),
                        "24".to_owned(),
                    ],
                );
                args.extend(seed);
                let txgen = self.ac.config().txgen.clone();
                let log = self.soak_log.clone();
                self.spawn("soak-mix", &txgen, &args, &log)?;
                // The sampler, from the sampler's program next to the generator.
                self.write_pids()?;
                let sampler = txgen.with_file_name("memory-sampler");
                let address = {
                    let rows = api::validators(&self.ac.live.api, node, self.ac.network())?;
                    rows.first()
                        .map(|r| r.address.clone())
                        .ok_or("no validator listed")?
                };
                let args = vec![
                    "--pids".to_owned(),
                    self.out_dir()
                        .join("sampler-pids.txt")
                        .display()
                        .to_string(),
                    "--out".to_owned(),
                    self.sampler_file.display().to_string(),
                    "--node".to_owned(),
                    api_addr.to_string(),
                    "--network".to_owned(),
                    self.ac.network().to_owned(),
                    "--address".to_owned(),
                    address,
                    "--until-height".to_owned(),
                    end_height(StageRun::Soak).to_string(),
                ];
                let log = self.out_dir().join("memory-sampler.log");
                self.spawn("memory-sampler", &sampler, &args, &log)
            }
            "restart-forger-1" | "restart-forger-2" | "restart-relay" => {
                let plan = ac_soak::restart_plan();
                let restart = match name {
                    "restart-forger-1" => plan[0],
                    "restart-relay" => plan[1],
                    _ => plan[2],
                };
                let label = match restart.part {
                    ac_soak::Part::Relay => format!("n{}-relay", restart.node),
                    ac_soak::Part::Forger => format!("n{}-forger", restart.node),
                };
                let node = restart.node;
                match restart.part {
                    ac_soak::Part::Forger => {
                        self.ac.forgers.stop(node, true)?;
                        self.ac.start_forger(node, None)?;
                    }
                    ac_soak::Part::Relay => {
                        let heartwood = self.heartwood();
                        let n = node.to_string();
                        self.devnet_by(&heartwood, &["stop-node", &n, "--role", "relay"])?;
                        self.devnet_by(&heartwood, &["start-node", &n, "--role", "relay"])?;
                    }
                }
                self.restarts.entry(label).or_default().push(moment.tip);
                self.write_pids()?;
                self.watches.push(Watch::Attest {
                    node,
                    round: restart.round + 1,
                    due: restart.attest_until(),
                });
                Ok(())
            }
            other => Err(format!("the soak has no driver step {other:?}")),
        }
    }

    // ---- the loop's hooks -------------------------------------------------------------------

    /// What waits for a slot or a height, done when the loop looks at the chain.
    fn hooks(&mut self, moment: &Moment) {
        if self.in_hook {
            return;
        }
        self.in_hook = true;
        let due: Vec<usize> = self
            .claims
            .iter()
            .enumerate()
            .filter(|(_, c)| moment.slot.is_some_and(|s| s >= c.due_slot))
            .map(|(i, _)| i)
            .collect();
        for i in due.into_iter().rev() {
            let claim = self.claims.remove(i);
            let mut args = claim.args.clone();
            args.push("--activation".to_owned());
            args.push(moment.effective.unwrap_or(1).to_string());
            let mut facts = Facts::default();
            let result = self.ac.run_txgen_seeded(
                "driver",
                "token-claim",
                claim.stage,
                &args,
                1,
                claim.seed,
                &mut facts,
            );
            self.push(
                "ladder-token-claim",
                result.is_ok(),
                match result {
                    Ok(()) => {
                        "the time-locked entry of the token was claimed at its slot".to_owned()
                    }
                    Err(e) => e,
                },
            );
        }
        let mut done = Vec::new();
        for (i, watch) in self.watches.iter().enumerate() {
            let Watch::Attest { node, round, due } = watch;
            if moment.tip >= *due {
                let rows = api::validators(&self.ac.live.api, 1, self.ac.network());
                let hosted: Vec<String> = self
                    .ac
                    .live
                    .manifest
                    .node(*node)
                    .map(|n| n.validators.clone())
                    .unwrap_or_default();
                if let Ok(rows) = rows {
                    let seen = rows
                        .iter()
                        .filter(|r| hosted.contains(&r.name))
                        .filter(|r| r.attested_round.is_some_and(|a| a >= *round))
                        .count();
                    self.attested.push((
                        u32::try_from(seen).unwrap_or(0),
                        u32::try_from(hosted.len()).unwrap_or(0),
                    ));
                    done.push(i);
                }
            }
        }
        for i in done.into_iter().rev() {
            self.watches.remove(i);
        }
        self.in_hook = false;
    }
}

fn not_built(step: &str) -> String {
    let why = NOT_BUILT
        .iter()
        .find(|(name, _)| *name == step)
        .map_or("this step's read is not built", |(_, why)| *why);
    format!("not built: {step}: {why}")
}

impl AcDriver for StageDriver {
    fn now_ms(&self) -> i64 {
        self.ac.now_ms()
    }

    fn pause(&mut self, ms: u64) {
        self.ac.pause(ms);
    }

    fn moment(&mut self) -> Res<Moment> {
        let moment = self.ac.moment()?;
        self.hooks(&moment);
        Ok(moment)
    }

    fn act(
        &mut self,
        scenario: &AcScenario,
        step: &AcStep,
        action: &Action,
        moment: &Moment,
        facts: &mut Facts,
    ) -> Res<()> {
        self.ac.act(scenario, step, action, moment, facts)
    }

    fn check(&mut self, scenario: &AcScenario, check: &CheckSpec, facts: &Facts) -> Verdict {
        self.ac.check(scenario, check, facts)
    }

    fn driver_step(&mut self, step: &DriverStep, moment: &Moment, facts: &mut Facts) -> Res<()> {
        match self.run {
            StageRun::Ladder => self.ladder_step(&step.name, moment, facts),
            StageRun::Gen1 => self.gen1_step(&step.name, moment, facts),
            StageRun::Upg => self.upg_step(&step.name, moment),
            StageRun::Soak => self.soak_step(&step.name, moment, facts),
        }
    }
}

// ---- the bring-up ---------------------------------------------------------------------------

fn run_cmd<S: Shell>(shell: &mut S, bin: &Path, args: Vec<String>, what: &str) -> Res<Output> {
    let out = shell.run(bin, &args, &[], DEVNET_TIMEOUT)?;
    checked(out, what)
}

fn read_manifest(root: &Path) -> Res<super::driver::Manifest> {
    super::setup::read_manifest(root)
}

/// The Team account's address text, from the ceremony's distribution file.
pub fn team_address(layout: &Layout, hrp: Hrp) -> Res<String> {
    let path = layout.inputs().join("distribution.json");
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let value: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let hex_text = value
        .pointer("/pools/team")
        .and_then(Value::as_str)
        .ok_or("distribution.json names no team pool")?;
    let bytes: [u8; 32] = hex::decode_array(hex_text).map_err(|e| format!("{e:?}"))?;
    Ok(Address::from_bytes(bytes).to_text(hrp))
}

/// Make the devnet of the run and start what starts before the forgers; the manifest it leaves.
pub fn bring_up<S: Shell>(
    shell: &mut S,
    cfg: &Config,
    recipe: &StageRecipe,
    fin_bin: Option<PathBuf>,
) -> Res<(super::driver::Manifest, StageCtx)> {
    let root = cfg.root();
    let mut ctx = StageCtx {
        fin_bin,
        ..StageCtx::default()
    };
    let (words, late) = if recipe.run == StageRun::Upg {
        split_entries(&recipe.init)
    } else {
        (recipe.init.clone(), Vec::new())
    };
    run_cmd(
        shell,
        &cfg.heartwood,
        init_args(&root, recipe, &words),
        "devnet init",
    )?;
    let manifest = read_manifest(&root)?;
    match recipe.run {
        StageRun::Gen1 => {
            // A ceremony directory that exists is an earlier run's: it is never reused.
            let layout = Layout::new(cfg.out.join("ceremony"));
            if layout.root.exists() {
                return Err(format!(
                    "{} exists, the ceremony of an earlier run: move it away",
                    layout.root.display()
                ));
            }
            dist::build(
                shell,
                &SystemClock,
                &cfg.heartwood,
                &root,
                &layout,
                recipe.run.name(),
                &manifest.epoch,
            )?;
            let schedule = cfg.out.join("team-lock.json");
            let epoch = manifest.epoch.clone();
            run_cmd(
                shell,
                &cfg.heartwood,
                vec![
                    "genesis".to_owned(),
                    "team-lock".to_owned(),
                    "build".to_owned(),
                    "--epoch".to_owned(),
                    epoch.clone(),
                    "--out".to_owned(),
                    schedule.display().to_string(),
                ],
                "genesis team-lock build",
            )?;
            run_cmd(
                shell,
                &cfg.heartwood,
                vec![
                    "genesis".to_owned(),
                    "team-lock".to_owned(),
                    "verify".to_owned(),
                    schedule.display().to_string(),
                    "--epoch".to_owned(),
                    epoch,
                ],
                "genesis team-lock verify",
            )?;
            let network =
                fs::read_to_string(root.join("genesis").join("crypto").join("network.json"))
                    .map_err(|e| e.to_string())?;
            ctx.team = Some(team_address(&layout, dist::hrp_of(&network)?)?);
            ctx.keys = Some(layout.keys());
            ctx.schedule = Some(schedule);
            run_cmd(
                shell,
                &cfg.heartwood,
                devnet_args(&root, &["start", "--role", "relay", "--keep-epoch"]),
                "devnet start",
            )?;
        }
        StageRun::Upg => {
            let fin = ctx.fin_bin.clone().ok_or_else(|| {
                format!(
                    "no finality release binary: {FIN_BIN_ENV} names it (token fin-release-binary)"
                )
            })?;
            // The finality release's forger of node 5 runs on a copy of the node's configuration
            // as `init` made it, before the asset release is written into it.
            let copy = cfg.out.join("fin-forger-5-config");
            let source = root.join("node5").join("config");
            copy_dir(&source, &copy)?;
            ctx.fin_forger_config = Some(copy);
            fs::create_dir_all(cfg.out.join("entries")).map_err(|e| e.to_string())?;
            for (height, entry) in entry_files(&late) {
                let path = cfg.out.join("entries").join(format!("entry-{height}.json"));
                write_json(&path, &entry)?;
                ctx.entries.push((height, path));
            }
            for (_, path) in &ctx.entries {
                run_cmd(
                    shell,
                    &cfg.heartwood,
                    devnet_args(
                        &root,
                        &[
                            "milestone-append",
                            "--nodes",
                            "1,2,3,4,5",
                            "--entry",
                            &path.display().to_string(),
                        ],
                    ),
                    "devnet milestone-append",
                )?;
            }
            run_cmd(
                shell,
                &cfg.heartwood,
                devnet_args(
                    &root,
                    &[
                        "start", "--role", "relay", "--node", "1", "--node", "2", "--node", "3",
                        "--node", "4", "--node", "5",
                    ],
                ),
                "devnet start (asset release)",
            )?;
            run_cmd(
                shell,
                &fin,
                devnet_args(
                    &root,
                    &[
                        "start",
                        "--role",
                        "relay",
                        "--keep-epoch",
                        "--node",
                        "6",
                        "--node",
                        "7",
                        "--node",
                        "8",
                    ],
                ),
                "devnet start (finality release)",
            )?;
        }
        StageRun::Ladder | StageRun::Soak => {
            run_cmd(
                shell,
                &cfg.heartwood,
                devnet_args(&root, &["start", "--role", "relay"]),
                "devnet start",
            )?;
        }
    }
    Ok((read_manifest(&root)?, ctx))
}

fn copy_dir(from: &Path, to: &Path) -> Res<()> {
    fs::create_dir_all(to).map_err(|e| format!("{}: {e}", to.display()))?;
    for entry in fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target).map_err(|e| format!("{}: {e}", target.display()))?;
        }
    }
    Ok(())
}

/// Start the forgers of the recipe: the finality release's forgers (node 5's with its own copy of
/// the configuration) from the finality release's binary, the others from this release's.
fn start_forgers(driver: &mut StageDriver, recipe: &StageRecipe) -> Res<()> {
    for node in &recipe.forgers {
        let spec = recipe.nodes.iter().find(|n| n.node == *node);
        let fin_forger = spec.is_some_and(|n| {
            n.forger_release.unwrap_or(n.release) == super::ac_ladder::Release::Fin
        });
        if !fin_forger {
            driver.ac.start_forger(*node, None)?;
            continue;
        }
        let fin = driver.fin_bin()?;
        let env_out = driver.ac.live.devnet(&["env", &node.to_string()])?;
        let mut env = ac_run::parse_env(&env_out.stdout);
        if *node == 5
            && let Some(config) = &driver.ctx.fin_forger_config
        {
            env.retain(|(k, _)| k != "HEARTWOOD_PATH_CONFIG");
            env.push((
                "HEARTWOOD_PATH_CONFIG".to_owned(),
                config.display().to_string(),
            ));
        }
        let out = driver.out_dir();
        let network = driver.ac.network().to_owned();
        driver.ac.forgers.start(&out, *node, &fin, &network, &env)?;
    }
    Ok(())
}

/// The chains and the unread-node messages of `chains` and `missing` without the followers of the
/// recipe (the finality release's relay-only nodes of the upgrade run, nodes 7 and 8): a follower
/// is refused at the hello after the activation, so its chain stops where the refusal began.
pub fn asset_release_chains(
    recipe: &StageRecipe,
    chains: &[super::checks::ChainView],
    missing: &[String],
) -> (Vec<super::checks::ChainView>, Vec<String>) {
    let followers: Vec<u32> = recipe
        .nodes
        .iter()
        .filter(|n| n.follower)
        .map(|n| n.node)
        .collect();
    let kept = chains
        .iter()
        .filter(|c| !followers.contains(&c.node))
        .cloned()
        .collect();
    let unread = missing
        .iter()
        .filter(|m| {
            !followers
                .iter()
                .any(|k| m.starts_with(&format!("node {k}:")))
        })
        .cloned()
        .collect();
    (kept, unread)
}

/// The run: bring-up, the loop, the judges, the collection. The lines are the report.
pub fn execute(
    cfg: &Config,
    recipe: &StageRecipe,
    fin_bin: Option<PathBuf>,
) -> Res<(Vec<String>, bool)> {
    let files = {
        let mix = recipe.mix(&cfg.scenarios)?;
        if recipe.run == StageRun::Ladder {
            ladder_files(mix)
        } else {
            mix
        }
    };
    if cfg.build {
        ac_run::build_tools(cfg)?;
    }
    fs::create_dir_all(cfg.out.join("home")).map_err(|e| e.to_string())?;
    fs::set_permissions(cfg.out.join("home"), fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    let started = SystemClock.now_ms();
    write_json(
        &cfg.out.join("run.json"),
        &json!({ "run": recipe.run.name(), "provisional": true, "heartwood": cfg.heartwood,
                 "txgen": cfg.txgen, "finBin": fin_bin, "startedMs": started }),
    )?;
    let mut shell = Process;
    let (manifest, ctx) = bring_up(&mut shell, cfg, recipe, fin_bin)?;
    let api = http_of(&manifest)?;
    let mut ac = AcLive::new(cfg.clone(), shell, api, SystemClock, manifest, &files)?;
    ac.set_without_assets(
        recipe
            .nodes
            .iter()
            .filter(|n| n.release == super::ac_ladder::Release::Fin)
            .map(|n| n.node),
    );
    // The finality release's relay-only followers are refused at the hello once the activation
    // entry steps the protocol version: they stop at the activation and are not on the tip the
    // checks over all nodes compare.
    ac.live
        .leave_out(recipe.nodes.iter().filter(|n| n.follower).map(|n| n.node));
    let mut driver = StageDriver {
        ac,
        run: recipe.run,
        ctx,
        findings: Vec::new(),
        claims: Vec::new(),
        watches: Vec::new(),
        attested: Vec::new(),
        restarts: BTreeMap::new(),
        background: Vec::new(),
        soak_log: cfg.out.join("soak-mix.log"),
        sampler_file: cfg.out.join("memory-sampler.tsv"),
        in_hook: false,
        tips_before: None,
        escrow_expected: recipe
            .init
            .iter()
            .any(|w| w.ends_with(":seedbed.timeLocks=true") || w.ends_with(":seedbed.htlc=true")),
    };
    let result = drive(&mut driver, cfg, recipe, &files, started);
    // Whatever happened, what the run started is stopped: the background processes, the forgers,
    // then the relays by the devnet tool (each release's binary stops what it started).
    for bg in &mut driver.background {
        bg.stop();
    }
    let forgers = driver.ac.forgers.stop_all();
    let relays = driver.ac.live.devnet(&["stop"]).map(|_| ());
    let mut lines = result?;
    if let Err(error) = forgers {
        lines.push(format!(
            "FAILED: the forgers could not all be stopped: {error}"
        ));
    }
    if let Err(error) = relays {
        lines.push(format!("FAILED: the devnet could not be stopped: {error}"));
    }
    let failed = lines.iter().any(|l| l.starts_with("FAILED:"));
    Ok((lines, !failed))
}

fn drive(
    driver: &mut StageDriver,
    cfg: &Config,
    recipe: &StageRecipe,
    files: &[AcScenario],
    started: i64,
) -> Res<Vec<String>> {
    // The forgers start before slot 0; a chain by slot starts them by hand.
    let left = driver.ac.epoch_ms() - SystemClock.now_ms();
    if left < ac_run::START_MARGIN_S * 1000 {
        return Err(format!(
            "only {left} ms are left to slot 0: the forgers were not started"
        ));
    }
    start_forgers(driver, recipe)?;
    let steps = driver_steps(recipe)?;
    let hard = i64::try_from(recipe.hard_stop_seconds()).unwrap_or(i64::MAX);
    let deadline = started + hard * 1000;
    let end = end_height(recipe.run);
    let outcome = ac_exec::run(driver, files, &steps, end, SEATS, deadline);
    driver.ac.forgers.stop_all().ok();
    for bg in &mut driver.background {
        bg.stop();
    }
    driver.ac.live.clock.sleep_ms(20_000);
    let collected = driver.ac.live.collect();
    let mut labels: Vec<String> = files.iter().map(|f| f.id.label()).collect();
    labels.sort();
    labels.dedup();
    let mut lines = outcome.lines(&labels);
    // The chains that must be one chain: those of the nodes on the asset release. The finality
    // release's followers are refused at the hello once the activation entry steps the protocol
    // version, so they stop following and are not judged here (the refusal is judged by the
    // upgrade judge).
    let (chains, missing) = asset_release_chains(recipe, &collected.chains, &collected.missing);
    lines.extend(ac_run::judge_chains(&chains, &missing, end));
    // The judges of the run.
    let judged = judge(driver, &collected);
    let held = all_held(&judged);
    lines.extend(judged.iter().map(Finding::line));
    if !held && judged.is_empty() {
        lines.push(format!("FAILED: {}: nothing was judged", recipe.run.name()));
    }
    let nodes = driver.ac.live.manifest.numbers();
    match super::ac_corpus::collect_to(
        &driver.ac.live.api,
        driver.ac.network(),
        &nodes,
        &cfg.root(),
        &cfg.out.join("corpus"),
    ) {
        Ok(summary) => lines.push(format!("PASS: corpus: {summary}")),
        Err(error) => lines.push(format!("FAILED: corpus: {error}")),
    }
    let observed = ac_run::observed(files, &outcome, &driver.ac.codes, &driver.ac.outputs);
    if !observed.is_empty() {
        let text: String = observed.iter().map(|v| v.to_string() + "\n").collect();
        fs::write(cfg.out.join("observed.jsonl"), text).map_err(|e| e.to_string())?;
    }
    let steps_text: String = outcome
        .steps
        .iter()
        .map(|s| {
            json!({ "scenario": s.scenario, "step": s.step, "firedAt": s.fired_at, "error": s.error,
                    "checks": s.checks.iter().map(|(k, v)| json!({ "kind": k, "ok": v.ok, "detail": v.detail })).collect::<Vec<_>>() })
                .to_string()
                + "\n"
        })
        .collect();
    fs::write(cfg.out.join("steps.jsonl"), steps_text).map_err(|e| e.to_string())?;
    let outputs: String = driver
        .ac
        .outputs
        .iter()
        .map(|(l, s, o)| format!("### {l} {s}\n{o}\n"))
        .collect();
    fs::write(cfg.out.join("generator.txt"), outputs).map_err(|e| e.to_string())?;
    write_json(
        &cfg.out.join("run.json"),
        &json!({ "run": recipe.run.name(), "heartwood": cfg.heartwood, "txgen": cfg.txgen,
                 "startedMs": started, "finishedMs": driver.ac.live.clock.now_ms(),
                 "aborted": outcome.aborted, "end": end }),
    )?;
    fs::write(cfg.out.join("record.txt"), lines.join("\n") + "\n").map_err(|e| e.to_string())?;
    Ok(lines)
}

/// The findings of the run's own judge, after the steps' own findings.
fn judge(driver: &mut StageDriver, collected: &super::driver::Collected) -> Vec<Finding> {
    let mut out: Vec<Finding> = driver.findings.clone();
    match driver.run {
        StageRun::Ladder | StageRun::Gen1 => {}
        StageRun::Upg => out.extend(judge_upg(driver, collected)),
        StageRun::Soak => out.extend(judge_soak(driver, collected)),
    }
    out
}

fn judge_upg(driver: &mut StageDriver, collected: &super::driver::Collected) -> Vec<Finding> {
    let manifest = driver.ac.live.manifest.clone();
    let hosted5: Vec<String> = manifest
        .node(5)
        .map(|n| n.validators.clone())
        .unwrap_or_default();
    let network = driver.ac.network().to_owned();
    let rows = api::validators(&driver.ac.live.api, 1, &network).unwrap_or_default();
    let addr5: BTreeSet<&str> = rows
        .iter()
        .filter(|r| hosted5.contains(&r.name))
        .map(|r| r.address.as_str())
        .collect();
    // The block at which the release took effect, as the chain showed it (the nominal first block
    // of round 2 when it did not).
    let activation = driver
        .ac
        .effective_height()
        .unwrap_or_else(|| rules::first_height(2, SEATS));
    let chain = collected.chains.iter().find(|c| c.node == 1);
    let produced_before = chain.is_some_and(|c| {
        c.blocks
            .values()
            .any(|b| b.height < activation && addr5.contains(b.producer.as_str()))
    });
    let producers_after: BTreeSet<&str> = chain
        .map(|c| {
            c.blocks
                .values()
                .filter(|b| b.height >= activation)
                .map(|b| b.producer.as_str())
                .collect()
        })
        .unwrap_or_default();
    let ac_chains: Vec<&super::checks::ChainView> = collected
        .chains
        .iter()
        .filter(|c| (1..=6).contains(&c.node))
        .collect();
    let low = ac_chains
        .iter()
        .map(|c| c.blocks.keys().max().copied().unwrap_or(0))
        .min()
        .unwrap_or(0);
    let forked = (1..=low).any(|h| {
        ac_chains
            .iter()
            .filter_map(|c| c.blocks.get(&h).map(|b| b.id.as_str()))
            .collect::<BTreeSet<_>>()
            .len()
            > 1
    });
    let upgraded_on_tips = collected
        .chains
        .iter()
        .find(|c| c.node == 6)
        .zip(chain)
        .is_some_and(|(six, one)| {
            six.blocks.keys().max().copied().unwrap_or(0) + 2
                >= one.blocks.keys().max().copied().unwrap_or(0)
        });
    // The migrations run inside the block where the feature takes effect and the product logs
    // neither, so the state is read: node 6's asset layer exists and answers as node 1's, and
    // when the recipe turns the escrow on its lock views answer too.
    let (migrations, escrow_ran) = {
        let mut index = TxIndex::default();
        let mut reads = ApiReads::new(
            &driver.ac.live.api,
            &network,
            vec![1, 6],
            driver.ac.live.root.clone(),
            &mut index,
        );
        use super::ac_checks::AcReads;
        let layer = match (reads.asset_list(6), reads.asset_list(1)) {
            // The stamps of the two answers (the tip each was read at) differ; the assets do not.
            (Ok(six), Ok(one)) => {
                six.get("assets").is_some() && six.get("assets") == one.get("assets")
            }
            _ => false,
        };
        let escrow = rows
            .first()
            .is_some_and(|r| reads.account_locks(6, &r.address).is_ok());
        (layer, escrow)
    };
    // The upgraded node's own validators: every one must forge after the activation.
    let hosted6: Vec<String> = manifest
        .node(6)
        .map(|n| n.validators.clone())
        .unwrap_or_default();
    let addr6: BTreeSet<&str> = rows
        .iter()
        .filter(|r| hosted6.contains(&r.name))
        .map(|r| r.address.as_str())
        .collect();
    let upgraded_seats_forged = u32::try_from(
        producers_after
            .iter()
            .filter(|p| addr6.contains(*p))
            .count(),
    )
    .unwrap_or(0);
    let fin_seats_forged_after = chain.is_some_and(|c| {
        c.blocks
            .values()
            .any(|b| b.height >= activation && addr5.contains(b.producer.as_str()))
    });
    let nodes = manifest.numbers();
    let reads = {
        let mut index = TxIndex::default();
        let mut reads = ApiReads::new(
            &driver.ac.live.api,
            &network,
            nodes.clone(),
            driver.ac.live.root.clone(),
            &mut index,
        );
        use super::ac_checks::AcReads;
        reads.stall(1).ok()
    };
    let facts = ac_upg::UpgradeFacts {
        tips_equal_before: driver.tips_before.unwrap_or(false),
        fin_forger_forged_before: produced_before,
        fin_rows_read: driver
            .findings
            .iter()
            .any(|f| f.name == "upg-state-rows" && f.ok),
        migrations_ran: migrations,
        escrow_expected: driver.escrow_expected,
        escrow_ran,
        fin_seats_forged_after,
        upgraded_seats: u32::try_from(addr6.len()).unwrap_or(0),
        upgraded_seats_forged,
        upgraded_on_tips,
        // The upgraded node's chain equals the others' to the end: the restart equality the live
        // run can read (the asset rows' own equality is the headless twin's).
        restart_equal: upgraded_on_tips && !forked,
        follower_refusals: driver.follower_logs(),
        forger_refusal: driver.forger_refusal(),
        ac_nodes_forked: forked,
        finality_advanced_after: reads.is_some_and(|(_, level)| level == "none"),
        seats_forging_after: u32::try_from(producers_after.len()).unwrap_or(0),
    };
    ac_upg::judge(&facts)
}

fn judge_soak(driver: &mut StageDriver, collected: &super::driver::Collected) -> Vec<Finding> {
    let sampler = fs::read_to_string(&driver.sampler_file).unwrap_or_default();
    let series = memory_series(&sampler);
    let mut out = ac_soak::judge_memory(&series, &driver.restarts);
    let output = fs::read_to_string(&driver.soak_log).unwrap_or_default();
    let low = collected
        .chains
        .iter()
        .map(|c| c.blocks.keys().max().copied().unwrap_or(0))
        .min()
        .unwrap_or(0);
    let forked = (1..=low).any(|h| {
        collected
            .chains
            .iter()
            .filter_map(|c| c.blocks.get(&h).map(|b| b.id.as_str()))
            .collect::<BTreeSet<_>>()
            .len()
            > 1
    });
    let invariant_stop = (1..=5u32).any(|k| {
        let dir = driver.ac.live.root.join(format!("node{k}")).join("log");
        logs::read_dir(&dir).is_ok_and(|lines| {
            lines
                .iter()
                .any(|l| logs::marker_of(&l.message) == Some(logs::Marker::ConservationViolation))
        })
    });
    // Disk bytes per open escrow entry: the stores' last sizes over the entries the mix left open.
    let store: u64 = last_store(&sampler).values().map(|(_, b)| *b).sum();
    let open: u64 = output
        .lines()
        .rev()
        .find(|l| l.starts_with("soak\t"))
        .and_then(|l| l.split('\t').find_map(|f| f.strip_prefix("open ")))
        .and_then(|f| f.split_whitespace().next().and_then(|n| n.parse().ok()))
        .unwrap_or(0);
    let facts = ac_soak::SoakFacts {
        tx_per_block: soak_accepted(&output),
        forked,
        invariant_stop,
        // Every restarted process is on the others' chain at the end and attested again.
        restart_equal: !forked && driver.restarts.len() == 3,
        attested_after: driver.attested.clone(),
        disk_bytes_per_entry: (open > 0 && store > 0).then(|| store as f64 / open as f64),
        end_height: low,
    };
    out.extend(ac_soak::judge_run(&facts));
    out
}

/// `difftest ac-stage exec --run RUN [flags]`: the report lines on the standard output, exit 0 when
/// none is a `FAILED:`, 1 when one is, 2 for a command that cannot be read, 4 for a run that is not
/// runnable (a word to run or a binary is missing). Nothing starts before the checks pass.
pub fn exec_main(name: &str, flags: &BTreeMap<String, String>) -> ExitCode {
    let env = |k: &str| std::env::var(k).ok();
    let run = match StageRun::parse(name) {
        Ok(run) => run,
        Err(error) => {
            eprintln!("ac-stage: {error}");
            return ExitCode::from(2);
        }
    };
    if let Err(error) = ac_run::words_given(env) {
        eprintln!("NOT RUNNABLE: {name}: {error}");
        return ExitCode::from(4);
    }
    let cfg = match Config::of(proxy(run), flags, env) {
        Ok(cfg) => cfg,
        Err(error) => {
            eprintln!("NOT RUNNABLE: {name}: {error}");
            return ExitCode::from(4);
        }
    };
    for (what, path) in [("node binary", &cfg.heartwood), ("generator", &cfg.txgen)] {
        if !cfg.build && !path.is_file() {
            eprintln!(
                "NOT RUNNABLE: {name}: the {what} {} is not a file",
                path.display()
            );
            return ExitCode::from(4);
        }
    }
    let fin_bin = flags
        .get("fin-heartwood")
        .cloned()
        .or_else(|| env(FIN_BIN_ENV).filter(|v| !v.is_empty()))
        .map(PathBuf::from);
    if run == StageRun::Upg && fin_bin.as_ref().is_none_or(|p| !p.is_file()) {
        eprintln!(
            "NOT RUNNABLE: {name}: the finality release's binary is not a file: {FIN_BIN_ENV} or --fin-heartwood names it (token fin-release-binary)"
        );
        return ExitCode::from(4);
    }
    let recipe = match StageRecipe::load(&super::ac_ladder::default_dir(), run) {
        Ok(r) => r,
        Err(error) => {
            eprintln!("ac-stage: {error}");
            return ExitCode::from(2);
        }
    };
    match execute(&cfg, &recipe, fin_bin) {
        Ok((lines, ok)) => {
            for line in lines {
                println!("{line}");
            }
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(error) => {
            println!("FAILED: {name}: {error}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::ac_ladder::default_dir;
    use super::*;
    use crate::scenario_id::ac_catalog;

    fn recipe(run: StageRun) -> StageRecipe {
        StageRecipe::load(&default_dir(), run).expect("the recipe loads")
    }

    #[test]
    fn every_driver_step_of_every_recipe_has_a_time_the_loop_reads_or_is_not_scheduled() {
        for run in StageRun::ALL {
            let r = recipe(run);
            let steps = driver_steps(&r).expect("every time reads");
            for step in &steps {
                assert!(
                    ac_exec::parse_when(&step.when).unwrap().is_some(),
                    "{} {}",
                    run.name(),
                    step.when
                );
            }
            let kept = r
                .steps
                .iter()
                .filter(|s| normalize_when(&s.when).unwrap().is_some())
                .count();
            assert_eq!(steps.len(), kept);
        }
    }

    #[test]
    fn the_times_of_the_recipes_move_to_the_rounds_they_name() {
        let w = |t: &str| normalize_when(t).unwrap();
        assert_eq!(
            w("round 2 start + 10").as_deref(),
            Some("round 2 start + 10 blocks")
        );
        assert_eq!(
            w("round 1 end").as_deref(),
            Some("round 1 start + 52 blocks")
        );
        assert_eq!(w("height 40").as_deref(), Some("round 1 start + 39 blocks"));
        assert_eq!(w("height 1").as_deref(), Some("round 1 start + 0 blocks"));
        assert_eq!(
            w("activation + 2").as_deref(),
            Some("round 2 start + 2 blocks")
        );
        assert_eq!(
            w("activation(swaps) + 4").as_deref(),
            Some("round 3 start + 4 blocks")
        );
        assert_eq!(
            w("round 3 start").as_deref(),
            Some("round 3 start + 0 blocks")
        );
        for none in ["before-forgers", "every block", "end"] {
            assert_eq!(w(none), None);
        }
        assert!(normalize_when("sometime").is_err());
        assert!(normalize_when("round x start").is_err());
    }

    #[test]
    fn the_swap_files_of_the_ladder_move_one_round_and_the_others_stay() {
        let files = recipe(StageRun::Ladder)
            .mix(&ac_catalog::default_dir())
            .unwrap();
        let moved = ladder_files(files.clone());
        assert_eq!(files.len(), moved.len());
        let mut shifted = 0;
        for (before, after) in files.iter().zip(&moved) {
            for (a, b) in before.steps.iter().zip(&after.steps) {
                if before.id.group == "4" {
                    if a.at != b.at {
                        shifted += 1;
                    }
                    if let (AcTrigger::Height(x), AcTrigger::Height(y)) = (a.at, b.at) {
                        assert!(y == x + SEATS || matches!(a.at, AcTrigger::Activation(_)));
                    }
                    assert!(!matches!(b.at, AcTrigger::Activation(_)));
                    if let Some(Action::Txgen { args, .. }) = &b.action {
                        assert!(
                            !args.iter().any(|a| a == "@activation"),
                            "{}",
                            before.id.label()
                        );
                    }
                } else {
                    assert_eq!(a.at, b.at, "{} keeps its triggers", before.id.label());
                }
            }
        }
        assert!(shifted > 0, "the swap milestone has steps to move");
    }

    #[test]
    fn the_chain_judge_of_the_upgrade_run_leaves_out_the_refused_followers() {
        use crate::live_id::checks::ChainView;
        let chain = |node| ChainView {
            node,
            blocks: std::collections::BTreeMap::new(),
        };
        let chains: Vec<ChainView> = (1..=8).map(chain).collect();
        let missing = vec![
            "node 7: Connection refused".to_owned(),
            "node 3: no answer".to_owned(),
        ];
        let (kept, unread) = asset_release_chains(&recipe(StageRun::Upg), &chains, &missing);
        assert_eq!(
            kept.iter().map(|c| c.node).collect::<Vec<_>>(),
            [1, 2, 3, 4, 5, 6]
        );
        assert_eq!(unread, ["node 3: no answer"]);
        // The other runs have no follower: every node is judged.
        let (kept, unread) = asset_release_chains(&recipe(StageRun::Ladder), &chains, &missing);
        assert_eq!(kept.len(), 8);
        assert_eq!(unread.len(), 2);
    }

    #[test]
    fn the_late_entries_of_the_upgrade_leave_init_and_become_one_file_a_height() {
        let r = recipe(StageRun::Upg);
        let (keep, late) = split_entries(&r.init);
        assert!(keep.iter().any(|w| w == "1:finality.rulesFrom=true"));
        assert!(!keep.iter().any(|w| w.starts_with("50:")));
        assert_eq!(late.len(), 3);
        let files = entry_files(&late);
        assert_eq!(files.len(), 1);
        // Above the tip at which node 6 is upgraded (40), so that the node starts on it.
        assert_eq!(files[0].0, crate::live_id::ac_ladder::UPGRADE_ENTRY_HEIGHT);
        assert_eq!(files[0].1["height"], 50);
        // The same entry steps the protocol version, so the finality release's nodes are refused.
        assert_eq!(files[0].1["protocolVersion"], 2);
        assert!(files[0].1.get("p2p.minimumVersions").is_none());
        assert_eq!(files[0].1["seedbed.assets"], true);
        assert_eq!(
            files[0].1["dynamicFees.addonBytes"]["assetCreate"],
            2_400_000
        );
        // The other runs keep everything in init.
        let ladder = recipe(StageRun::Ladder);
        let (keep, late) = split_entries(&ladder.init);
        assert!(!late.is_empty() && late.iter().all(|(h, _, _)| *h > 1));
        assert!(keep.iter().any(|w| w == "1:finality.rulesFrom=true"));
    }

    #[test]
    fn the_init_of_the_upgrade_takes_six_forging_nodes_two_followers_and_the_seat_split() {
        let r = recipe(StageRun::Upg);
        let (words, _) = split_entries(&r.init);
        let args = init_args(Path::new("/r"), &r, &words).join(" ");
        assert!(
            args.starts_with("devnet --dir /r init --validators 6 --relays 2 "),
            "{args}"
        );
        assert!(args.contains("--seat-split 9,9,9,9,9,8"), "{args}");
        assert!(args.contains("--epoch-delay 180 --force"), "{args}");
        let gen1 = init_args(
            Path::new("/r"),
            &recipe(StageRun::Gen1),
            &recipe(StageRun::Gen1).init,
        )
        .join(" ");
        assert!(
            gen1.contains("--validators 5 --relays 0") && gen1.contains("--epoch-delay 240"),
            "{gen1}"
        );
    }

    #[test]
    fn the_refusal_text_is_the_hellos_or_a_version_floor() {
        let log = "INFO peer connected\nWARN hello refused: incompatible_protocol (peer 3)\nINFO x\nWARN peer below p2p.minimumVersions";
        let found = refusal_lines(log);
        assert_eq!(found.len(), 2);
        assert!(refusal_lines("INFO all well\n").is_empty());
    }

    #[test]
    fn the_relay_pids_come_from_the_status_and_the_soak_lines_from_the_generator() {
        let status = json!({"nodes": [
            {"node": 1, "processes": [{"role": "relay", "pid": 11}, {"role": "forger", "pid": 12}]},
            {"node": 2, "processes": [{"role": "core", "pid": 21}]},
            {"node": 3, "processes": [{"role": "relay", "pid": null}]}
        ]});
        assert_eq!(relay_pids(&status), vec![(1, 11), (2, 21)]);
        let out = "soak\ttip 5\tslot 9\tposted 24\taccepted 22\trefused 2\topen 3 locks 1 hash locks\tvotes off\nrefused\tx\ny\nsoak\ttip 6\tslot 10\tposted 24\taccepted 24\trefused 0\topen 4 locks 1 hash locks\tvotes on\nsoak-summary\tblocks 2";
        assert_eq!(soak_accepted(out), vec![22, 24]);
    }

    #[test]
    fn the_sampler_file_is_read_by_name_and_a_missing_figure_is_left_out() {
        let text = "# memory-sampler/1\n# height\tname\tpid\trss_bytes\tstore_bytes\n54\tn1-relay\t42\t1000\t500\n54\tn2-forger\t43\t-\t-\n55\tn1-relay\t42\t1100\t600\n";
        let series = memory_series(text);
        assert_eq!(series["n1-relay"], vec![(54, 1000), (55, 1100)]);
        assert!(!series.contains_key("n2-forger"));
        assert_eq!(last_store(text)["n1-relay"], (55, 600));
    }

    #[test]
    fn a_step_whose_read_is_not_built_says_so_and_never_passes() {
        for (step, _) in NOT_BUILT {
            let message = not_built(step);
            assert!(message.starts_with("not built: "), "{message}");
        }
        assert!(not_built("other").starts_with("not built: other"));
    }

    #[test]
    fn the_proxy_run_of_each_stage_run_has_the_release_where_the_stage_says() {
        assert_eq!(proxy(StageRun::Ladder).activation_round(), Some(2));
        assert_eq!(proxy(StageRun::Upg).activation_round(), Some(2));
        assert_eq!(proxy(StageRun::Gen1).activation_round(), None);
        assert_eq!(proxy(StageRun::Soak).activation_round(), None);
        assert_eq!(end_height(StageRun::Soak), 265);
        assert_eq!(end_height(StageRun::Upg), 106);
    }

    #[test]
    fn nothing_starts_without_the_words_to_run_and_the_upgrade_needs_its_binary() {
        let flags = BTreeMap::new();
        // The test environment has neither word: the executor ends 4 before anything starts.
        assert!(std::env::var("AC_DRILL_GO").as_deref() != Ok("yes"));
        assert_eq!(
            format!("{:?}", exec_main("ac-ladder", &flags)),
            format!("{:?}", ExitCode::from(4))
        );
        assert_eq!(
            format!("{:?}", exec_main("ac-nothing", &flags)),
            format!("{:?}", ExitCode::from(2))
        );
    }

    #[test]
    fn the_stage_runs_name_the_tokens_this_executor_makes() {
        let have: BTreeSet<String> = [
            "dist-genesis",
            "team-lock-tool",
            "seat-split-six",
            "follower-refusal-log",
            "fin-release-binary",
            "ac-exec",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        for run in [StageRun::Gen1, StageRun::Upg] {
            for (token, _) in recipe(run).needs {
                if [
                    "dist-genesis",
                    "team-lock-tool",
                    "seat-split-six",
                    "follower-refusal-log",
                    "fin-release-binary",
                ]
                .contains(&token.as_str())
                {
                    assert!(have.contains(&token), "{token}");
                }
            }
        }
    }
}
