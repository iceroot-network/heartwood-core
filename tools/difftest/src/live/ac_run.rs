//! The executor of a plan of the asset release's live runs (token `ac-exec`): `difftest ac-live
//! exec --run RUN` brings the devnet up from the recipe's words, starts the five relays and the
//! forgers, fires the steps of the scenario files and the recipe's driver steps on their triggers
//! ([`super::ac_exec`]), reads the nodes through [`super::ac_reads`], collects the route corpus
//! ([`super::ac_corpus`]), stops everything it started, and prints one `PASS:` or `FAILED:` line a
//! scenario.
//!
//! Nothing starts without both words to run (`AC_DRILL_GO=yes` and `ID_DEVNET_GO=yes`, which
//! `tools/ac-drill.sh` and `tools/campaign/ac/live.sh` set after their checks). Every process the
//! executor starts is its own child, stopped by its handle or by the pid and start time it
//! recorded, never by name. The devnet's relays are stopped by the devnet tool, which stops what
//! it recorded.
//!
//! The forgers of a fresh chain by slot are started by hand, as the finality gate runs start
//! them: `heartwood forger run --never-signed --token node<N> --network <name>
//! --skipPrompts` with the node's environment (`heartwood devnet env N`), each as a child of this
//! process with its own log and a record of its pid and start time. The fork drill's node 4 starts
//! its forger from the binary built with the feature `malicious`, on a devnet, with the plan file
//! the driver step wrote; no other process runs that binary.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use heartwood_primitives::{Address, Hrp, hex};
use serde_json::{Value, json};

use super::ac_checks::{self, AcReads, Facts, Moment};
use super::ac_corpus;
use super::ac_exec::{self, AcDriver, Codes, Outcome};
use super::ac_plan::{DriverStep, Recipe};
use super::ac_reads::{ApiReads, TxIndex, effective_block, next_slot};
use super::api::{self, Api, Http};
use super::cmd::epoch_ms;
use super::driver::{
    Clock, DEVNET_TIMEOUT, Live, Manifest, Process, Shell, SystemClock, TXGEN_TIMEOUT, Target,
    Tools, devnet_args, txgen_args,
};
use super::exec::{Driver as IdDriver, Facts as IdFacts, TxgenResult, Verdict};
use super::run::{Res, RunId, RunSpec, ScenarioId};
use super::scenarios;
use super::setup::read_manifest;
use crate::scenario_id::ac_catalog::{self, SEATS};
use crate::scenario_id::ac_format::{AcRun, AcScenario, AcStep};
use crate::scenario_id::format::{Action, CheckSpec, Part};

/// The round the fork drill's double signature falls in.
pub const FORK_ROUND: u32 = 3;

/// The seconds that must be left before slot 0 when the forgers are started.
pub const START_MARGIN_S: i64 = 10;

/// The blocks after the double-signed slot at which the claim is looked for again.
pub const DEMOTION_BLOCKS: u32 = 4;

/// What an executor is given.
#[derive(Debug, Clone)]
pub struct Config {
    /// The run.
    pub run: AcRun,
    /// The node binary.
    pub heartwood: PathBuf,
    /// The transaction generator.
    pub txgen: PathBuf,
    /// The run's directory: the devnet is `out/devnet`.
    pub out: PathBuf,
    /// The forger built with the feature `malicious`, for the one node of the fork drill.
    pub malicious: Option<PathBuf>,
    /// Whether the node binary and the generator are built by the executor, in the repository the
    /// executor was built from, inside the run's time: they were not named.
    pub build: bool,
    /// The recipes' directory.
    pub recipes: PathBuf,
    /// The scenario files' directory.
    pub scenarios: PathBuf,
}

impl Config {
    /// The devnet's directory.
    pub fn root(&self) -> PathBuf {
        self.out.join("devnet")
    }

    /// The configuration of the flags (`--heartwood`, `--txgen`, `--out`, `--malicious`,
    /// `--recipes`, `--scenarios`) and, where a flag is missing, of the variables of the drivers:
    /// `AC_HEARTWOOD` or `ID_HEARTWOOD`, `AC_TXGEN` or `ID_TXGEN`, `AC_OUT`, `AC_MALICIOUS_BIN`.
    pub fn of(
        run: AcRun,
        flags: &BTreeMap<String, String>,
        env: impl Fn(&str) -> Option<String>,
    ) -> Res<Config> {
        let pick = |flag: &str, vars: &[&str]| -> Option<String> {
            flags
                .get(flag)
                .cloned()
                .or_else(|| vars.iter().find_map(|v| env(v).filter(|t| !t.is_empty())))
        };
        let need = |what: &str, got: Option<String>, hint: &str| -> Res<PathBuf> {
            got.map(PathBuf::from)
                .ok_or_else(|| format!("no {what}: give {hint}"))
        };
        let env = &env;
        let named = (
            pick("heartwood", &["AC_HEARTWOOD", "ID_HEARTWOOD"]),
            pick("txgen", &["AC_TXGEN", "ID_TXGEN"]),
        );
        // Binaries that are not named are the ones the executor builds in its own tree, unless
        // AC_NO_BUILD=1 says they must be named (the tests of the executor, and any caller that
        // would rather be refused than build).
        let build = named.0.is_none() && named.1.is_none();
        if build && env("AC_NO_BUILD").as_deref() == Some("1") {
            return Err("no node binary: give --heartwood or AC_HEARTWOOD (AC_NO_BUILD=1 forbids building them)".to_owned());
        }
        let tree = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let heartwood = match named.0 {
            Some(path) => PathBuf::from(path),
            None if build => tree.join("target/debug/heartwood"),
            None => return Err("no node binary: give --heartwood or AC_HEARTWOOD (the generator was named, the node was not)".to_owned()),
        };
        let txgen = match named.1 {
            Some(path) => PathBuf::from(path),
            None if build => tree.join("target/debug/heartwood-txgen"),
            None => return Err("no generator: give --txgen or AC_TXGEN (the node was named, the generator was not)".to_owned()),
        };
        let out = need("run directory", pick("out", &["AC_OUT"]), "--out or AC_OUT")?;
        let malicious = pick("malicious", &["AC_MALICIOUS_BIN"]).map(PathBuf::from);
        if let Some(path) = &malicious
            && path.components().any(|c| c.as_os_str() == "release")
        {
            return Err(format!(
                "{} is in a release build directory: the feature malicious is never in one",
                path.display()
            ));
        }
        Ok(Config {
            run,
            heartwood,
            txgen,
            out,
            malicious,
            build,
            recipes: flags
                .get("recipes")
                .map_or_else(super::ac_plan::default_dir, PathBuf::from),
            scenarios: flags
                .get("scenarios")
                .map_or_else(ac_catalog::default_dir, PathBuf::from),
        })
    }
}

/// The arguments of `devnet init` for a recipe: the plan's words (`ac-live plan` prints them).
pub fn init_args(root: &Path, recipe: &Recipe) -> Vec<String> {
    let mut rest: Vec<String> = ["init", "--validators", "5", "--relays", "0"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    rest.extend(recipe.init.iter().cloned());
    rest.extend(
        [
            "--seed",
            "fin-devnet",
            "--address-prefix",
            "127.0.0",
            "--epoch-delay",
            "120",
            "--force",
        ]
        .iter()
        .map(|s| (*s).to_owned()),
    );
    devnet_args(root, &rest.iter().map(String::as_str).collect::<Vec<_>>())
}

/// The arguments of a hand-started forger of node `node`.
pub fn forger_args(node: u32, network: &str, first: bool) -> Vec<String> {
    let mut args = vec!["forger".to_owned(), "run".to_owned()];
    if first {
        args.push("--never-signed".to_owned());
    }
    args.extend(
        ["--token".to_owned(), format!("node{node}")]
            .into_iter()
            .chain([
                "--network".to_owned(),
                network.to_owned(),
                "--skipPrompts".to_owned(),
            ]),
    );
    args
}

/// The `NAME=value` lines of `heartwood devnet env N`.
pub fn parse_env(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim().strip_prefix("export ").unwrap_or(line.trim());
            let (name, value) = line.split_once('=')?;
            let value = value
                .strip_prefix('\'')
                .and_then(|v| v.strip_suffix('\''))
                .or_else(|| value.strip_prefix('"').and_then(|v| v.strip_suffix('"')))
                .unwrap_or(value);
            (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
                .then(|| (name.to_owned(), value.to_owned()))
        })
        .collect()
}

/// The plan file of the fork drill's forger: in round `round`, the validator with the account
/// `account_hex` signs its slot twice (two legal blocks made by the production builders).
pub fn malicious_plan(round: u32, account_hex: &str) -> Value {
    json!({ "entries": [ {
        "rounds": [round, round],
        "validators": { "keys": [account_hex] },
        "act": { "doubleSign": { "secondTo": "sameHost" } },
    } ] })
}

/// The slot the double signature falls in and the slot before it, from the forging position of
/// the validator in the round (rounds are 53 slots, counted by slot).
pub fn fork_slots(round: u32, position: u32, seats: u32) -> (u32, u32) {
    let double = round.saturating_sub(1) * seats + position;
    (double, double.saturating_sub(1))
}

/// The hand-started forgers of a run: children of this process.
#[derive(Default)]
pub struct ForgerSet {
    children: BTreeMap<u32, Child>,
    started: BTreeSet<u32>,
    logs: usize,
}

/// The start time of a process, field 22 of `/proc/PID/stat`, so that a record of a pid is never
/// taken for a process that reused it.
pub fn start_time(pid: u32) -> Option<u64> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name is in parentheses and may hold spaces: count from its end.
    let after = text.rsplit_once(')')?.1;
    after.split_whitespace().nth(19)?.parse().ok()
}

fn signal(pid: u32, name: &str) {
    // `kill` of one literal pid, the one this process started.
    let _ = Command::new("kill")
        .arg(name)
        .arg(pid.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

impl ForgerSet {
    /// Whether node `node`'s forger is running.
    pub fn alive(&mut self, node: u32) -> bool {
        self.children
            .get_mut(&node)
            .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
    }

    /// Start node `node`'s forger: `program` with the node's environment `env`, its output in
    /// the run directory `out`, its pid and start time in `forger-<node>.pid`. `first` is the
    /// first start of a chain by slot; a forger started before is restarted without the flag.
    pub fn start(
        &mut self,
        out: &Path,
        node: u32,
        program: &Path,
        network: &str,
        env: &[(String, String)],
    ) -> Res<()> {
        self.start_flagged(out, node, program, network, env, false)
    }

    /// [`ForgerSet::start`], with the flag `--never-signed` given also to a forger
    /// that was started before when `force_first` is set: a forger moved to another release whose
    /// validators had not all signed before has no signing record and no block for them, and the
    /// statement that they never signed lets it forge for them in that one run
    /// (`docs/operating.md`). A validator with a record is not touched by it; one with no record
    /// that the relay shows a block for is refused.
    pub fn start_flagged(
        &mut self,
        out: &Path,
        node: u32,
        program: &Path,
        network: &str,
        env: &[(String, String)],
        force_first: bool,
    ) -> Res<()> {
        if self.alive(node) {
            return Err(format!("the forger of node {node} is running already"));
        }
        let first = force_first || !self.started.contains(&node);
        self.logs += 1;
        let log = out.join(format!("forger-{node}-{}.log", self.logs));
        let file = fs::File::create(&log).map_err(|e| format!("{}: {e}", log.display()))?;
        let err = file.try_clone().map_err(|e| e.to_string())?;
        let cmd_line = format!(
            "node={node} | start={} | cmd={} {}\n",
            if first { "first" } else { "plain" },
            program.display(),
            forger_args(node, network, first).join(" ")
        );
        let mut record = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(out.join("forger-start-cmds.txt"))
            .map_err(|e| e.to_string())?;
        record
            .write_all(cmd_line.as_bytes())
            .map_err(|e| e.to_string())?;
        let child = Command::new(program)
            .args(forger_args(node, network, first))
            .envs(env.iter().map(|(k, v)| (k, v)))
            .env("HOME", out.join("home"))
            .stdin(Stdio::null())
            .stdout(file)
            .stderr(err)
            .spawn()
            .map_err(|e| format!("{}: {e}", program.display()))?;
        let pid = child.id();
        let stamp = start_time(pid).unwrap_or(0);
        fs::write(
            out.join(format!("forger-{node}.pid")),
            format!("{pid} {stamp}\n"),
        )
        .map_err(|e| e.to_string())?;
        self.children.insert(node, child);
        self.started.insert(node);
        Ok(())
    }

    /// Stop node `node`'s forger: SIGINT and up to ten seconds, then its handle's kill; at once
    /// with `kill`. Nothing to do for a forger that is not running.
    pub fn stop(&mut self, node: u32, kill: bool) -> Res<()> {
        let Some(mut child) = self.children.remove(&node) else {
            return Ok(());
        };
        if matches!(child.try_wait(), Ok(Some(_))) {
            return Ok(());
        }
        if kill {
            child.kill().map_err(|e| e.to_string())?;
            let _ = child.wait();
            return Ok(());
        }
        signal(child.id(), "-INT");
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(10) {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        child.kill().map_err(|e| e.to_string())?;
        let _ = child.wait();
        Ok(())
    }

    /// Stop every forger, node 5 to 1, each attempted whatever the others do. The error names the
    /// ones that could not be stopped.
    pub fn stop_all(&mut self) -> Res<()> {
        let nodes: Vec<u32> = self.children.keys().copied().rev().collect();
        let failed: Vec<String> = nodes
            .into_iter()
            .filter_map(|n| self.stop(n, false).err().map(|e| format!("node {n}: {e}")))
            .collect();
        if failed.is_empty() {
            Ok(())
        } else {
            Err(failed.join("; "))
        }
    }
}

impl Drop for ForgerSet {
    fn drop(&mut self) {
        let _ = self.stop_all();
    }
}

/// Stop the forgers a run left, by the pid records in `out` (`forger-N.pid`: the pid and the
/// start time): a record is acted on only when the process with that pid started at that time.
/// Gives the number signalled.
pub fn stop_by_records(out: &Path) -> Res<usize> {
    let mut signalled = 0;
    for node in 1..=8u32 {
        let path = out.join(format!("forger-{node}.pid"));
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let mut words = text.split_whitespace();
        let (Some(pid), Some(stamp)) = (
            words.next().and_then(|w| w.parse::<u32>().ok()),
            words.next().and_then(|w| w.parse::<u64>().ok()),
        ) else {
            return Err(format!("{}: not a pid record", path.display()));
        };
        if start_time(pid) == Some(stamp) {
            signal(pid, "-INT");
            signalled += 1;
        }
    }
    Ok(signalled)
}

/// The driver of a live run of the asset release.
pub struct AcLive<S: Shell, A: Api, C: Clock> {
    /// The ID run's driver: the devnet's processes, the tip and the identity checks.
    pub live: Live<S, A, C>,
    /// The hand-started forgers.
    pub forgers: ForgerSet,
    cfg: Config,
    network: String,
    epoch_ms: i64,
    index: TxIndex,
    rounds_seen: Vec<(u32, u32)>,
    effective: Option<u32>,
    id_facts: IdFacts,
    sids: BTreeMap<String, ScenarioId>,
    relay_down: BTreeSet<u32>,
    /// The nodes that run the finality release and so do not serve the asset routes.
    without_assets: BTreeSet<u32>,
    /// The refusal codes each generator step showed.
    pub codes: Codes,
    /// What each generator step printed, by scenario and step.
    pub outputs: Vec<(String, String, String)>,
}

/// The nodes' APIs of a manifest, over plain sockets.
pub fn http_of(manifest: &Manifest) -> Res<Http> {
    let mut nodes = BTreeMap::new();
    for k in manifest.numbers() {
        nodes.insert(k, manifest.api(k)?);
    }
    Ok(Http {
        nodes,
        timeout: Duration::from_secs(5),
    })
}

fn network_json(root: &Path) -> Res<Value> {
    let path = root.join("genesis").join("crypto").join("network.json");
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

impl<S: Shell, A: Api, C: Clock> AcLive<S, A, C> {
    /// A driver over a devnet that is up.
    pub fn new(
        cfg: Config,
        shell: S,
        api: A,
        clock: C,
        manifest: Manifest,
        files: &[AcScenario],
    ) -> Res<Self> {
        let network = network_json(&cfg.root())?
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or("network.json has no name")?;
        let epoch = epoch_ms(&manifest.epoch)?;
        let target = Target {
            tools: Tools {
                heartwood: cfg.heartwood.clone(),
                txgen: cfg.txgen.clone(),
            },
            root: cfg.root(),
            manifest,
            network: network.clone(),
            spec: RunSpec::standard(RunId::IdA),
        };
        let sids = files
            .iter()
            .enumerate()
            .map(|(i, f)| {
                (
                    f.id.label(),
                    ScenarioId(u8::try_from(i + 1).unwrap_or(u8::MAX)),
                )
            })
            .collect();
        Ok(AcLive {
            live: Live::new(shell, api, clock, target),
            forgers: ForgerSet::default(),
            cfg,
            network,
            epoch_ms: epoch,
            index: TxIndex::default(),
            rounds_seen: Vec::new(),
            effective: None,
            id_facts: IdFacts::default(),
            sids,
            relay_down: BTreeSet::new(),
            without_assets: BTreeSet::new(),
            codes: Codes::new(),
            outputs: Vec::new(),
        })
    }

    /// The block at which the release takes effect, as the chain showed it (`None` until it did).
    pub fn effective_height(&self) -> Option<u32> {
        self.effective
    }

    /// The network's name.
    pub fn network(&self) -> &str {
        &self.network
    }

    /// What the executor was given.
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// The network's epoch, Unix milliseconds.
    pub fn epoch_ms(&self) -> i64 {
        self.epoch_ms
    }

    /// The nodes whose relay the run has not stopped.
    pub fn nodes_up_now(&self) -> Vec<u32> {
        self.nodes_up()
    }

    /// The node with the highest tip and that tip.
    pub fn best_tip(&mut self) -> Res<(u32, api::Tip)> {
        self.best()
    }

    /// Forget that node `node`'s relay was stopped (a stage run starts it again by its own means).
    pub fn relay_back(&mut self, node: u32) {
        self.relay_down.remove(&node);
    }

    /// Note that node `node`'s relay was stopped by a stage run.
    pub fn relay_gone(&mut self, node: u32) {
        self.relay_down.insert(node);
    }

    /// Note the nodes that run the finality release: the checks on the asset routes do not read
    /// them (they have no such routes), until [`Self::on_asset_release`] says one was upgraded.
    pub fn set_without_assets(&mut self, nodes: impl IntoIterator<Item = u32>) {
        self.without_assets = nodes.into_iter().collect();
    }

    /// Note that node `node` now runs the asset release.
    pub fn on_asset_release(&mut self, node: u32) {
        self.without_assets.remove(&node);
    }

    /// The nodes the checks on the asset routes read: those up that run the asset release.
    fn asset_nodes(&self) -> Vec<u32> {
        self.nodes_up()
            .into_iter()
            .filter(|k| !self.without_assets.contains(k))
            .collect()
    }

    fn sid(&self, label: &str) -> ScenarioId {
        self.sids.get(label).copied().unwrap_or(ScenarioId(0))
    }

    fn nodes_up(&self) -> Vec<u32> {
        self.live
            .manifest
            .numbers()
            .into_iter()
            .filter(|k| !self.relay_down.contains(k))
            .collect()
    }

    /// The node with the highest tip and that tip.
    fn best(&mut self) -> Res<(u32, api::Tip)> {
        let mut best: Option<(u32, api::Tip)> = None;
        for k in self.nodes_up() {
            if let Ok(t) = api::tip(&self.live.api, k, &self.network)
                && best.as_ref().is_none_or(|(_, b)| t.height > b.height)
            {
                best = Some((k, t));
            }
        }
        best.ok_or_else(|| "no node answered /network/status".to_owned())
    }

    /// The generator's call of `stage`: the facts and posted lines it printed go to `facts`.
    #[allow(clippy::too_many_arguments)]
    fn run_txgen(
        &mut self,
        label: &str,
        step: &str,
        stage: &str,
        args: &[String],
        node: u32,
        part: &str,
        facts: &mut Facts,
    ) -> Res<()> {
        let seed = ac_checks::tx_seed(self.cfg.run, part);
        self.run_txgen_seeded(label, step, stage, args, node, &seed, facts)
    }

    /// `Self::run_txgen` with the seed named, for a step of a stage run whose cast is another
    /// run's (the ladder's token steps act as the casts of two milestones).
    #[allow(clippy::too_many_arguments)]
    pub fn run_txgen_seeded(
        &mut self,
        label: &str,
        step: &str,
        stage: &str,
        args: &[String],
        node: u32,
        seed: &str,
        facts: &mut Facts,
    ) -> Res<()> {
        let argv = txgen_args(
            &self.live.root,
            self.live.manifest.api(node)?,
            seed,
            stage,
            args,
        );
        let out = self
            .live
            .shell
            .run(&self.cfg.txgen, &argv, &[], TXGEN_TIMEOUT)?;
        let ok = out.code == Some(0);
        facts.note_output(&out.stdout);
        let mut lines: Vec<String> = out.stdout.lines().map(str::to_owned).collect();
        if !ok {
            lines.push(out.stderr.trim().to_owned());
        }
        self.codes.insert(
            (label.to_owned(), step.to_owned()),
            ac_exec::refusal_codes(&out.stdout),
        );
        self.outputs
            .push((label.to_owned(), step.to_owned(), out.stdout.clone()));
        if stage.starts_with("swap-pool-") {
            self.trace_swaps(label, step, stage, &out.stdout);
        }
        let sid = self.sid(label);
        self.id_facts
            .txgen
            .insert((sid, step.to_owned()), TxgenResult { ok, lines });
        if ok {
            Ok(())
        } else {
            Err(format!(
                "{stage} exited {:?}: {}",
                out.code,
                out.stderr.trim()
            ))
        }
    }

    /// Append to `swap-trace.txt` where each swap a pool stage printed is, node by node: in a
    /// block (and which), in the node's pool, or in neither. A failed or timed-out swap step is
    /// then traceable: which node held the replaced swap and which forged the other.
    fn trace_swaps(&mut self, label: &str, step: &str, stage: &str, stdout: &str) {
        let swaps = posted_swaps(stdout);
        if swaps.is_empty() {
            return;
        }
        let nodes = self.nodes_up();
        let mut lines = Vec::new();
        for (name, id) in &swaps {
            let places = {
                let mut reads = ApiReads::new(
                    &self.live.api,
                    &self.network,
                    nodes.clone(),
                    self.live.root.clone(),
                    &mut self.index,
                );
                nodes
                    .iter()
                    .map(|k| {
                        (
                            *k,
                            reads
                                .place_of(*k, id)
                                .unwrap_or_else(|e| format!("unread({e})")),
                        )
                    })
                    .collect::<Vec<_>>()
            };
            lines.push(trace_line(
                label,
                step,
                stage,
                name,
                id,
                &places,
                self.live.clock.now_ms(),
            ));
        }
        if let Ok(mut file) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.cfg.out.join("swap-trace.txt"))
        {
            let _ = file.write_all((lines.join("\n") + "\n").as_bytes());
        }
    }

    /// Start the forger of `node` for the first time on a release it has just been moved to: with
    /// the statement (`--never-signed`) that lets a validator with no signing record and no block
    /// forge in this one run.
    pub fn start_forger_first(&mut self, node: u32) -> Res<()> {
        let env_out = self.live.devnet(&["env", &node.to_string()])?;
        let env = parse_env(&env_out.stdout);
        let program = self.cfg.heartwood.clone();
        let out = self.cfg.out.clone();
        let network = self.network.clone();
        self.forgers
            .start_flagged(&out, node, &program, &network, &env, true)
    }

    /// Start the forger of `node`: with the binary built with the feature `malicious` when the
    /// recipe's driver says so for this node.
    pub fn start_forger(&mut self, node: u32, malicious_node: Option<u32>) -> Res<()> {
        let env_out = self.live.devnet(&["env", &node.to_string()])?;
        let env = parse_env(&env_out.stdout);
        let program = match (malicious_node, &self.cfg.malicious) {
            (Some(n), Some(path)) if n == node => path.clone(),
            _ => self.cfg.heartwood.clone(),
        };
        let out = self.cfg.out.clone();
        let network = self.network.clone();
        self.forgers.start(&out, node, &program, &network, &env)
    }

    /// The fork drill's claim: at the slot before the double-signed slot the claim of the lock
    /// made for the fork is posted, and once the pair is demoted it is posted again when it is
    /// not in the chain.
    fn fork_claim(&mut self, moment: &Moment, facts: &mut Facts) -> Res<()> {
        let hosted = self
            .live
            .manifest
            .node(4)?
            .validators
            .first()
            .cloned()
            .ok_or("node 4 hosts no validator")?;
        let (round, rows) = api::round_validators(&self.live.api, 1, &self.network)?;
        if round != FORK_ROUND {
            return Err(format!(
                "the fork claim is made in round {FORK_ROUND}, the chain is in round {round}"
            ));
        }
        let position = rows
            .iter()
            .find(|r| r.name == hosted)
            .map(|r| r.position)
            .ok_or_else(|| format!("{hosted} is not seated in round {round}"))?;
        let (double, before) = fork_slots(FORK_ROUND, position, SEATS);
        loop {
            let slot = u32::try_from((self.live.clock.now_ms() - self.epoch_ms).max(0) / 8_000)
                .unwrap_or(u32::MAX);
            if slot > before {
                return Err(format!(
                    "the slot before the double signature ({before}) has passed: the clock is in slot {slot}"
                ));
            }
            if slot == before {
                break;
            }
            self.live.clock.sleep_ms(300);
        }
        let args = ac_checks::resolve(
            &[
                "--lock".to_owned(),
                "@fact:lock:htlc-fork".to_owned(),
                "--secret".to_owned(),
                "@fact:secret:htlc-fork".to_owned(),
                "--activation".to_owned(),
                "@activation".to_owned(),
            ],
            moment,
            facts,
        )?;
        self.run_txgen(
            "driver",
            "fork-claim",
            "htlc-claim",
            &args,
            1,
            "htlc",
            facts,
        )?;
        // The pair is demoted by every node a few blocks after the double signature.
        let lock = facts
            .get("lock", "htlc-fork")
            .ok_or("no lock was made for the fork")?
            .to_owned();
        let deadline = self.live.clock.now_ms() + 240_000;
        loop {
            let slot = u32::try_from((self.live.clock.now_ms() - self.epoch_ms).max(0) / 8_000)
                .unwrap_or(u32::MAX);
            if slot >= double + DEMOTION_BLOCKS + 2 {
                break;
            }
            if self.live.clock.now_ms() > deadline {
                return Err(
                    "the clock did not pass the demotion of the pair in four minutes".to_owned(),
                );
            }
            self.live.clock.sleep_ms(2_000);
        }
        let state = {
            let nodes = self.nodes_up();
            let mut reads = ApiReads::new(
                &self.live.api,
                &self.network,
                nodes.clone(),
                self.live.root.clone(),
                &mut self.index,
            );
            let node = nodes.first().copied().ok_or("no node answers")?;
            reads
                .lock(node, &lock)?
                .pointer("/lock/state")
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        if state.as_deref() != Some("claimed") {
            // The claim went with the demoted pair: submitted again before the expiry is final.
            self.run_txgen(
                "driver",
                "fork-claim-again",
                "htlc-claim",
                &args,
                1,
                "htlc",
                facts,
            )?;
        }
        Ok(())
    }

    /// Read the rounds of the blocks the run has not read, from `node`, up to `tip`.
    fn read_rounds(&mut self, node: u32, tip: u32) {
        while let Ok(next) = u32::try_from(self.rounds_seen.len() + 1) {
            if next > tip {
                break;
            }
            match api::block(&self.live.api, node, &self.network, next) {
                Ok(block) => self.rounds_seen.push((next, block.round)),
                Err(_) => break,
            }
        }
    }
}

impl<S: Shell, A: Api, C: Clock> AcDriver for AcLive<S, A, C> {
    fn now_ms(&self) -> i64 {
        self.live.clock.now_ms()
    }

    fn pause(&mut self, ms: u64) {
        self.live.clock.sleep_ms(ms);
    }

    fn moment(&mut self) -> Res<Moment> {
        let (node, tip) = self.best()?;
        // The snapshot of the round's seats, as the identity runs keep it.
        let _ = IdDriver::tip(&mut self.live);
        let activation = self.cfg.run.activation_round();
        if self.effective.is_none() && activation.is_some() {
            self.read_rounds(node, tip.height);
            self.effective = effective_block(&self.rounds_seen, 2);
        }
        let effective = match activation {
            None => Some(1),
            Some(round) => self
                .effective
                .or(Some(super::rules::first_height(round, SEATS))),
        };
        let slot = api::block(&self.live.api, node, &self.network, tip.height)
            .ok()
            .map(|b| next_slot(b.timestamp, self.epoch_ms, self.live.clock.now_ms()));
        Ok(Moment {
            effective,
            tip: tip.height,
            slot,
        })
    }

    fn act(
        &mut self,
        scenario: &AcScenario,
        step: &AcStep,
        action: &Action,
        _moment: &Moment,
        facts: &mut Facts,
    ) -> Res<()> {
        let label = scenario.id.label();
        let sid = self.sid(&label);
        // The seeds of the casts are the scenario's own run's (a stage run joins the scenarios of
        // several milestones on one chain; for a milestone's own run this is its run already).
        self.cfg.run = scenario.run;
        match action {
            Action::Txgen {
                stage,
                args,
                node,
                part,
            } => self.run_txgen(&label, &step.name, stage, args, *node, part, facts),
            Action::Stop { node, part, kill } => {
                if matches!(part, Part::Forger | Part::Node) {
                    self.forgers.stop(*node, *kill)?;
                }
                if matches!(part, Part::Relay | Part::Node) {
                    let relay = Action::Stop {
                        node: *node,
                        part: Part::Relay,
                        kill: *kill,
                    };
                    IdDriver::act(&mut self.live, sid, &step.name, &relay, &mut self.id_facts)?;
                    self.relay_down.insert(*node);
                }
                Ok(())
            }
            Action::Start { node, part } | Action::Restart { node, part } => {
                if matches!(action, Action::Restart { .. })
                    && matches!(part, Part::Forger | Part::Node)
                {
                    self.forgers.stop(*node, false)?;
                }
                if matches!(part, Part::Relay | Part::Node) {
                    let relay = match action {
                        Action::Start { .. } => Action::Start {
                            node: *node,
                            part: Part::Relay,
                        },
                        _ => Action::Restart {
                            node: *node,
                            part: Part::Relay,
                        },
                    };
                    IdDriver::act(&mut self.live, sid, &step.name, &relay, &mut self.id_facts)?;
                    self.relay_down.remove(node);
                }
                if matches!(part, Part::Forger | Part::Node) {
                    self.start_forger(*node, None)?;
                }
                Ok(())
            }
            other => IdDriver::act(&mut self.live, sid, &step.name, other, &mut self.id_facts),
        }
    }

    fn check(&mut self, scenario: &AcScenario, check: &CheckSpec, facts: &Facts) -> Verdict {
        match ac_checks::well_formed(check) {
            Ok(true) => {
                let nodes = self.asset_nodes();
                let mut reads = ApiReads::new(
                    &self.live.api,
                    &self.network,
                    nodes,
                    self.live.root.clone(),
                    &mut self.index,
                );
                let verdict = ac_checks::evaluate(&mut reads, check, facts)
                    .unwrap_or_else(|| Verdict::fail("no reader for this check"));
                if check.kind.starts_with("pool-") {
                    // The pools of every node at this moment go into the run's evidence.
                    let line = format!(
                        "{}\t{}\t{}\t{}\t{}\n",
                        self.live.clock.now_ms(),
                        scenario.id.label(),
                        check.kind,
                        if verdict.ok { "ok" } else { "FAILED" },
                        verdict.detail
                    );
                    if let Ok(mut file) = fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(self.cfg.out.join("pool-dumps.txt"))
                    {
                        let _ = file.write_all(line.as_bytes());
                    }
                }
                verdict
            }
            Ok(false) => {
                let sid = self.sid(&scenario.id.label());
                scenarios::evaluate(&mut self.live, sid, check, &self.id_facts)
            }
            Err(error) => Verdict::fail(error),
        }
    }

    fn driver_step(&mut self, step: &DriverStep, moment: &Moment, facts: &mut Facts) -> Res<()> {
        match step.name.as_str() {
            "fork-claim" => self.fork_claim(moment, facts),
            other => Err(format!("the executor has no driver step {other:?}")),
        }
    }
}

// ---- the run ----------------------------------------------------------------------------------

/// Whether both words to run are given.
pub fn words_given(env: impl Fn(&str) -> Option<String>) -> Res<()> {
    for word in ["AC_DRILL_GO", "ID_DEVNET_GO"] {
        if env(word).as_deref() != Some("yes") {
            return Err(format!(
                "{word}=yes is not set (the word to run): nothing was started"
            ));
        }
    }
    Ok(())
}

fn write_json(path: &Path, value: &Value) -> Res<()> {
    fs::write(path, value.to_string() + "\n").map_err(|e| format!("{}: {e}", path.display()))
}

/// The swaps a stage posted, as its `posted TAB SWAP TAB nonce N TAB sender TAB id TAB size` lines
/// show them (printed as each is posted, so a stage that failed shows them too): a label made of the
/// order, the nonce and the sender's end, and the id. A stage that posts many (the flood) is
/// reduced to its first and last three.
pub fn posted_swaps(output: &str) -> Vec<(String, String)> {
    let all: Vec<(String, String)> = output
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                ["posted", "SWAP", nonce, sender, id, ..] => Some((
                    (*nonce).to_owned() + "/" + &sender[sender.len().saturating_sub(6)..],
                    (*id).to_owned(),
                )),
                _ => None,
            }
        })
        .enumerate()
        .map(|(i, (label, id))| (format!("swap{}:{label}", i + 1), id))
        .collect();
    if all.len() <= 24 {
        return all;
    }
    let mut kept = all[..3].to_vec();
    kept.extend_from_slice(&all[all.len() - 3..]);
    kept
}

/// One line of `swap-trace.txt`: the step, the swap and where each node had it.
pub fn trace_line(
    scenario: &str,
    step: &str,
    stage: &str,
    name: &str,
    id: &str,
    places: &[(u32, String)],
    now_ms: i64,
) -> String {
    let nodes: Vec<String> = places.iter().map(|(k, p)| format!("node{k}={p}")).collect();
    format!(
        "{now_ms}\t{scenario}/{step}\t{stage}\t{name}\t{id}\t{}",
        nodes.join(" ")
    )
}

/// The run-wide judgement of the chains the nodes hold at the end: every node answered and all
/// hold one chain up to the lowest tip, which has reached `end`.
pub fn judge_chains(
    chains: &[super::checks::ChainView],
    missing: &[String],
    end: u32,
) -> Vec<String> {
    let mut lines = Vec::new();
    if !missing.is_empty() {
        lines.push(format!("FAILED: chains: {}", missing.join("; ")));
        return lines;
    }
    let Some(low) = chains
        .iter()
        .map(|c| c.blocks.keys().max().copied().unwrap_or(0))
        .min()
    else {
        return vec!["FAILED: chains: no node's chain was read".to_owned()];
    };
    if low < end {
        lines.push(format!(
            "FAILED: chains: the lowest tip is {low}, the run's last height is {end}"
        ));
    }
    for height in 1..=low {
        let ids: BTreeSet<&str> = chains
            .iter()
            .filter_map(|c| c.blocks.get(&height).map(|b| b.id.as_str()))
            .collect();
        if ids.len() > 1 {
            lines.push(format!(
                "FAILED: chains: the nodes hold {} blocks at height {height}",
                ids.len()
            ));
            return lines;
        }
    }
    if lines.is_empty() {
        lines.push(format!(
            "PASS: chains: {} nodes hold one chain to height {low}",
            chains.len()
        ));
    }
    lines
}

/// The figure a numeric bound of the adversarial table asks for, measured from what the generator
/// printed in the steps tagged with `item` (`runs`: step name and output), or `None` when the
/// item's figure is not one the generator's output shows or its step did not run.
///
/// - `ATT-15`, the pool entries held for one maker: the swap the flood admits first, and each
///   swap of the rest that the node admitted where it should have refused.
/// - `ATT-22`, the blocks until the second taker's swap is forged: the awaited phase's measure the
///   griefing step printed (the tip before the wait and after it).
/// - `ATT-16`, the admitted transactions that are neither a valid claim nor a valid refund: the
///   lines of the pause steps' negative sets that the node admitted.
/// - `ATT-17`, the bytes of a transaction per spam entry that the spam step printed (the store
///   bytes per open entry are the headless part's figure).
pub fn measured(item: &str, runs: &[(&str, &str)]) -> Option<u64> {
    match item {
        "ATT-15" => {
            let flood: Vec<&str> = runs
                .iter()
                .filter(|(step, _)| *step == "flood")
                .map(|(_, out)| *out)
                .collect();
            (!flood.is_empty()).then(|| {
                1 + flood
                    .iter()
                    .map(|o| ac_exec::admitted_in_refused_set(o))
                    .sum::<u64>()
            })
        }
        "ATT-22" => runs
            .iter()
            .filter(|(step, _)| *step == "griefing")
            .filter_map(|(_, out)| ac_exec::printed_measure(out, "swap-pool-griefing-second"))
            .max(),
        "ATT-17" => runs
            .iter()
            .filter(|(step, _)| *step == "spam")
            .filter_map(|(_, out)| ac_exec::printed_measure(out, "lock-spam-bytes-per-entry"))
            .max(),
        "ATT-16" => (!runs.is_empty()).then(|| {
            runs.iter()
                .map(|(_, o)| ac_exec::admitted_in_refused_set(o))
                .sum()
        }),
        _ => None,
    }
}

/// The records of `observed.jsonl` (the form `tools/campaign/ac/att.py` reads): one per item the
/// steps are tagged with, `ok` when every step of the item was, with the refusal codes seen and,
/// for an item with a numeric bound, the figure measured from the generator's output.
pub fn observed(
    files: &[AcScenario],
    outcome: &Outcome,
    codes: &Codes,
    outputs: &[(String, String, String)],
) -> Vec<Value> {
    let mut items: BTreeMap<String, (bool, BTreeSet<String>, Vec<String>)> = BTreeMap::new();
    let mut printed: BTreeMap<String, Vec<(&str, &str)>> = BTreeMap::new();
    for file in files {
        let label = file.id.label();
        for step in &file.steps {
            for id in &step.att {
                let report = outcome
                    .steps
                    .iter()
                    .find(|s| s.scenario == label && s.step == step.name);
                let entry = items
                    .entry(id.clone())
                    .or_insert((true, BTreeSet::new(), Vec::new()));
                entry.0 &= report.is_some_and(|r| r.ok());
                if let Some(seen) = codes.get(&(label.clone(), step.name.clone())) {
                    entry.1.extend(seen.iter().cloned());
                }
                entry.2.push(format!("{label}/{}", step.name));
                let runs = printed.entry(id.clone()).or_default();
                for (l, st, out) in outputs {
                    if *l == label && *st == step.name {
                        runs.push((step.name.as_str(), out.as_str()));
                    }
                }
            }
        }
    }
    items
        .into_iter()
        .map(|(id, (ok, seen, steps))| {
            let measured = measured(&id, printed.get(&id).map_or(&[][..], Vec::as_slice));
            json!({ "id": id, "part": "live", "ok": ok, "codes": seen.into_iter().collect::<Vec<_>>(),
                    "measured": measured, "detail": steps.join(", ") })
        })
        .collect()
}

/// The two builds of the run's binaries, in the tree the executor was built from: the node with
/// the devnet commands, and the generator. Both come first, inside the time of the run's START
/// row (`tools/ac-drill.sh` bounds them at 400 s on top of the hard stop).
pub fn build_tools(cfg: &Config) -> Res<()> {
    let tree = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for args in [
        vec![
            "build",
            "--locked",
            "-p",
            "heartwood-core",
            "--bin",
            "heartwood",
            "--features",
            "devnet",
        ],
        vec!["build", "--locked", "-p", "heartwood-txgen"],
    ] {
        let status = Command::new("cargo")
            .args(&args)
            .current_dir(&tree)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .status()
            .map_err(|e| format!("cargo {}: {e}", args.join(" ")))?;
        if !status.success() {
            return Err(format!("cargo {} ended with {status}", args.join(" ")));
        }
    }
    for path in [&cfg.heartwood, &cfg.txgen] {
        if !path.is_file() {
            return Err(format!("the build left no {}", path.display()));
        }
    }
    Ok(())
}

/// Bring the devnet up, run the plan and collect: everything after the words to run are checked.
/// The lines it gives are the report; an error is a run that could not be made.
pub fn execute(cfg: &Config) -> Res<(Vec<String>, bool)> {
    let recipe = Recipe::load(&cfg.recipes, cfg.run)?;
    let files = ac_catalog::load_run(&cfg.scenarios, cfg.run)?;
    if recipe.needs.iter().any(|(t, _)| t == "malicious-binary")
        && cfg.malicious.as_ref().is_none_or(|p| !p.is_file())
    {
        return Err("the recipe needs the forger built with the feature malicious (AC_MALICIOUS_BIN or --malicious names it)".to_owned());
    }
    if cfg.build {
        build_tools(cfg)?;
    }
    fs::create_dir_all(cfg.out.join("home")).map_err(|e| e.to_string())?;
    fs::set_permissions(cfg.out.join("home"), fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    let started = SystemClock.now_ms();
    let mut shell = Process;
    let root = cfg.root();
    let run_shell = |shell: &mut Process, args: Vec<String>| -> Res<()> {
        let out = shell.run(&cfg.heartwood, &args, &[], DEVNET_TIMEOUT)?;
        if out.code == Some(0) {
            Ok(())
        } else {
            Err(format!(
                "{}: exit {:?}: {}",
                args.join(" "),
                out.code,
                out.stderr.trim()
            ))
        }
    };
    write_json(
        &cfg.out.join("run.json"),
        &json!({ "run": cfg.run.name(), "provisional": true, "heartwood": cfg.heartwood, "txgen": cfg.txgen, "startedMs": started }),
    )?;
    run_shell(&mut shell, init_args(&root, &recipe))?;
    run_shell(
        &mut shell,
        devnet_args(&root, &["start", "--role", "relay"]),
    )?;
    let manifest = read_manifest(&root)?;
    let api = http_of(&manifest)?;
    let mut live = AcLive::new(cfg.clone(), shell, api, SystemClock, manifest, &files)?;
    let result = drive(&mut live, cfg, &recipe, &files, started);
    // Whatever happened, what the run started is stopped.
    let forgers = live.forgers.stop_all();
    let relays = live.live.devnet(&["stop"]).map(|_| ());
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

fn drive<S: Shell, A: Api, C: Clock>(
    live: &mut AcLive<S, A, C>,
    cfg: &Config,
    recipe: &Recipe,
    files: &[AcScenario],
    started: i64,
) -> Res<Vec<String>> {
    let hrp = Hrp::from_text(
        network_json(&cfg.root())?
            .get("hrp")
            .and_then(Value::as_str)
            .ok_or("network.json has no hrp")?,
    )
    .ok_or("network.json: the hrp is not ice or tice")?;
    // The fork drill's plan file, before any forger starts.
    let double_node = recipe
        .driver
        .iter()
        .any(|s| s.name == "double-sign-plan")
        .then_some(4);
    if double_node.is_some() {
        let name = live
            .live
            .manifest
            .node(4)?
            .validators
            .first()
            .cloned()
            .ok_or("node 4 hosts no validator")?;
        let rows = api::validators(&live.live.api, 1, live.network())?;
        let row = rows
            .iter()
            .find(|v| v.name == name)
            .ok_or_else(|| format!("{name} is not in the validator list"))?;
        let account =
            Address::parse(&row.address, hrp).map_err(|e| format!("{}: {e:?}", row.address))?;
        let plan = malicious_plan(FORK_ROUND, &hex::encode(account.as_bytes()));
        let dir = cfg.root().join("node4").join("config");
        write_json(&dir.join("malicious.json"), &plan)?;
    }
    let left = live.epoch_ms - live.live.clock.now_ms();
    if left < START_MARGIN_S * 1000 {
        return Err(format!(
            "only {} ms are left to slot 0: the forgers were not started",
            left
        ));
    }
    for node in &recipe.forgers {
        live.start_forger(*node, double_node)?;
    }
    let hard = i64::try_from(recipe.hard_stop_seconds()).unwrap_or(i64::MAX);
    let deadline = started + hard * 1000;
    let end = ac_catalog::end_height(cfg.run);
    let outcome = ac_exec::run(live, files, &recipe.driver, end, SEATS, deadline);
    // The forgers stop so that the chain ends where the run does, and the nodes settle.
    let stopped = live.forgers.stop_all();
    live.live.clock.sleep_ms(20_000);
    let collected = live.live.collect();
    let labels: Vec<String> = files.iter().map(|f| f.id.label()).collect();
    let mut lines = outcome.lines(&labels);
    lines.extend(judge_chains(&collected.chains, &collected.missing, end));
    if let Err(error) = stopped {
        lines.push(format!(
            "FAILED: the forgers could not all be stopped: {error}"
        ));
    }
    // The route corpus, from the first relay that answers.
    let nodes = live.live.manifest.numbers();
    let corpus_dir = cfg.out.join("corpus");
    match ac_corpus::collect_to(
        &live.live.api,
        live.network(),
        &nodes,
        &cfg.root(),
        &corpus_dir,
    ) {
        Ok(summary) => lines.push(format!("PASS: corpus: {summary}")),
        Err(error) => lines.push(format!("FAILED: corpus: {error}")),
    }
    let observed = observed(files, &outcome, &live.codes, &live.outputs);
    if !observed.is_empty() {
        let text: String = observed.iter().map(|v| v.to_string() + "\n").collect();
        fs::write(cfg.out.join("observed.jsonl"), text).map_err(|e| e.to_string())?;
    }
    let steps: String = outcome
        .steps
        .iter()
        .map(|s| {
            json!({ "scenario": s.scenario, "step": s.step, "firedAt": s.fired_at, "error": s.error,
                    "checks": s.checks.iter().map(|(k, v)| json!({ "kind": k, "ok": v.ok, "detail": v.detail })).collect::<Vec<_>>() })
                .to_string()
                + "\n"
        })
        .collect();
    fs::write(cfg.out.join("steps.jsonl"), steps).map_err(|e| e.to_string())?;
    let outputs: String = live
        .outputs
        .iter()
        .map(|(l, s, o)| format!("### {l} {s}\n{o}\n"))
        .collect();
    fs::write(cfg.out.join("generator.txt"), outputs).map_err(|e| e.to_string())?;
    write_json(
        &cfg.out.join("run.json"),
        &json!({
            "run": cfg.run.name(), "heartwood": cfg.heartwood, "txgen": cfg.txgen,
            "startedMs": started, "finishedMs": live.live.clock.now_ms(),
            "aborted": outcome.aborted, "end": end,
        }),
    )?;
    fs::write(cfg.out.join("record.txt"), lines.join("\n") + "\n").map_err(|e| e.to_string())?;
    Ok(lines)
}

/// `difftest ac-live exec --run RUN [flags]`: the report lines on the standard output, exit 0
/// when none is a `FAILED:`, 1 when one is, 2 for a command that cannot be read, 4 for a run that
/// is not runnable (a word to run or a binary is missing). Nothing starts before the checks pass.
pub fn exec_main(name: &str, flags: &BTreeMap<String, String>) -> ExitCode {
    let env = |k: &str| std::env::var(k).ok();
    let run = match AcRun::parse(name) {
        Ok(run) => run,
        Err(error) => {
            eprintln!("ac-live: {error}");
            return ExitCode::from(2);
        }
    };
    if let Err(error) = words_given(env) {
        eprintln!("NOT RUNNABLE: {name}: {error}");
        return ExitCode::from(4);
    }
    let cfg = match Config::of(run, flags, env) {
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
    match execute(&cfg) {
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

/// `difftest ac-live down --run RUN [flags]`: stop what a run left, the forgers by their pid
/// records and the relays by the devnet tool.
pub fn down_main(name: &str, flags: &BTreeMap<String, String>) -> ExitCode {
    let env = |k: &str| std::env::var(k).ok();
    let run = match AcRun::parse(name) {
        Ok(run) => run,
        Err(error) => {
            eprintln!("ac-live: {error}");
            return ExitCode::from(2);
        }
    };
    let cfg = match Config::of(run, flags, env) {
        Ok(cfg) => cfg,
        Err(error) => {
            eprintln!("ac-live: {error}");
            return ExitCode::from(2);
        }
    };
    let mut rc = ExitCode::SUCCESS;
    match stop_by_records(&cfg.out) {
        Ok(n) => println!("ac-live: {n} forgers signalled by their records"),
        Err(error) => {
            eprintln!("ac-live: {error}");
            rc = ExitCode::from(1);
        }
    }
    let mut shell = Process;
    match shell.run(
        &cfg.heartwood,
        &devnet_args(&cfg.root(), &["stop"]),
        &[],
        DEVNET_TIMEOUT,
    ) {
        Ok(out) if out.code == Some(0) => println!("ac-live: the devnet is stopped"),
        Ok(out) => {
            eprintln!(
                "ac-live: devnet stop: exit {:?}: {}",
                out.code,
                out.stderr.trim()
            );
            rc = ExitCode::from(1);
        }
        Err(error) => {
            eprintln!("ac-live: devnet stop: {error}");
            rc = ExitCode::from(1);
        }
    }
    rc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_id::ac_plan::default_dir;

    fn recipe(run: AcRun) -> Recipe {
        Recipe::load(&default_dir(), run).unwrap()
    }

    #[test]
    fn the_init_words_are_the_plans_and_each_word_is_its_own_argument() {
        let args = init_args(Path::new("/r/devnet"), &recipe(AcRun::Ac1));
        assert_eq!(&args[..4], ["devnet", "--dir", "/r/devnet", "init"]);
        assert!(args.windows(2).any(|w| w == ["--validators", "5"]));
        assert!(args.windows(2).any(|w| w == ["--seed", "fin-devnet"]));
        assert!(args.windows(2).any(|w| w == ["--epoch-delay", "120"]));
        assert!(args.contains(&"--force".to_owned()));
        assert!(args.contains(&"2:seedbed.assets=true".to_owned()));
        // The plan prints the same words.
        let plan = recipe(AcRun::Ac1).plan(&[]);
        let line = plan
            .iter()
            .find(|l| l.starts_with("devnet init\t"))
            .unwrap();
        for word in args.iter().skip(4) {
            assert!(line.contains(word.as_str()), "{word}");
        }
    }

    #[test]
    fn a_forgers_first_start_has_the_flag_and_a_restart_has_none() {
        let first = forger_args(3, "devnet", true);
        assert_eq!(
            first,
            [
                "forger",
                "run",
                "--never-signed",
                "--token",
                "node3",
                "--network",
                "devnet",
                "--skipPrompts"
            ]
        );
        assert!(!forger_args(3, "devnet", false).contains(&"--never-signed".to_owned()));
    }

    #[test]
    fn the_swaps_a_pool_stage_posted_are_traced_with_where_each_node_had_them() {
        let out = "posted\tSWAP\tnonce 2\ttice1maker000abcdef\taa\t900 bytes\nposted\tTRANSFER\tnonce 3\ttice1x\tbb\t90 bytes\nposted\tSWAP\tnonce 1\ttice1taker000fedcba\tcc\t900 bytes\n";
        assert_eq!(
            posted_swaps(out),
            [
                ("swap1:nonce 2/abcdef".to_owned(), "aa".to_owned()),
                ("swap2:nonce 1/fedcba".to_owned(), "cc".to_owned())
            ]
        );
        // Many swaps (a flood) are reduced to the first and the last three.
        let many: String = (0..100)
            .map(|i| format!("posted\tSWAP\tnonce 1\ttice1abcdef\t{i:064x}\t9 bytes\n"))
            .collect();
        assert_eq!(posted_swaps(&many).len(), 6);
        let line = trace_line(
            "S-AC4-05",
            "replace",
            "swap-pool-replace",
            "pool-replace-first",
            "aa",
            &[
                (1, "absent".to_owned()),
                (2, "block@142".to_owned()),
                (3, "pool".to_owned()),
            ],
            7,
        );
        assert_eq!(
            line,
            "7\tS-AC4-05/replace\tswap-pool-replace\tpool-replace-first\taa\tnode1=absent node2=block@142 node3=pool"
        );
    }

    #[test]
    fn a_forger_moved_to_another_release_is_started_with_the_flag_when_asked() {
        let dir = crate::scratch::ScratchDir::new("forger-first").unwrap();
        std::fs::create_dir_all(dir.path().join("home")).unwrap();
        let mut set = ForgerSet::default();
        let wait = |set: &mut ForgerSet| {
            while set.alive(6) {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        };
        let program = Path::new("/bin/true");
        set.start(dir.path(), 6, program, "devnet", &[]).unwrap();
        wait(&mut set);
        // A plain restart carries no flag; the restart on the new release asks for it.
        set.start(dir.path(), 6, program, "devnet", &[]).unwrap();
        wait(&mut set);
        set.start_flagged(dir.path(), 6, program, "devnet", &[], true)
            .unwrap();
        wait(&mut set);
        let text = std::fs::read_to_string(dir.path().join("forger-start-cmds.txt")).unwrap();
        let starts: Vec<&str> = text
            .lines()
            .map(|l| l.split(" | ").nth(1).unwrap())
            .collect();
        assert_eq!(starts, ["start=first", "start=plain", "start=first"]);
    }

    #[test]
    fn the_environment_of_a_node_is_read_from_its_lines() {
        let text = "HEARTWOOD_PATH_DATA=/r/devnet/node1/data\nexport A_B='x y'\n\nbad line\nQ=\"z\"\n=nothing\n";
        assert_eq!(
            parse_env(text),
            [
                (
                    "HEARTWOOD_PATH_DATA".to_owned(),
                    "/r/devnet/node1/data".to_owned()
                ),
                ("A_B".to_owned(), "x y".to_owned()),
                ("Q".to_owned(), "z".to_owned()),
            ]
        );
    }

    #[test]
    fn the_double_signature_plan_names_one_round_and_one_validator() {
        let plan = malicious_plan(3, &"ab".repeat(32));
        assert_eq!(plan["entries"][0]["rounds"], json!([3, 3]));
        assert_eq!(plan["entries"][0]["validators"]["keys"][0], "ab".repeat(32));
        assert_eq!(
            plan["entries"][0]["act"]["doubleSign"]["secondTo"],
            "sameHost"
        );
        assert_eq!(plan["entries"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn the_slot_of_the_double_and_the_slot_before_it_follow_the_round_and_the_forging_position() {
        assert_eq!(fork_slots(3, 7, 53), (113, 112));
        assert_eq!(fork_slots(3, 0, 53), (106, 105));
        assert_eq!(fork_slots(1, 0, 53), (0, 0));
    }

    #[test]
    fn a_process_start_time_is_read_and_a_record_of_another_start_is_not_acted_on() {
        let me = std::process::id();
        let stamp = start_time(me).expect("this process has a start time");
        assert!(stamp > 0);
        assert_eq!(start_time(me), Some(stamp));
        let dir = std::env::temp_dir().join(format!("ac-run-records-{me}"));
        fs::create_dir_all(&dir).unwrap();
        // A record whose start time is not the process's: nothing is signalled.
        fs::write(dir.join("forger-1.pid"), format!("{me} {}\n", stamp + 1)).unwrap();
        assert_eq!(stop_by_records(&dir).unwrap(), 0);
        fs::write(dir.join("forger-2.pid"), "not a record\n").unwrap();
        assert!(stop_by_records(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nothing_starts_without_both_words_and_the_recipes_binaries() {
        let none = |_: &str| None;
        assert!(words_given(none).unwrap_err().contains("AC_DRILL_GO"));
        let one = |k: &str| (k == "AC_DRILL_GO").then(|| "yes".to_owned());
        assert!(words_given(one).unwrap_err().contains("ID_DEVNET_GO"));
        let both = |k: &str| matches!(k, "AC_DRILL_GO" | "ID_DEVNET_GO").then(|| "yes".to_owned());
        assert!(words_given(both).is_ok());
        let flags: BTreeMap<String, String> = BTreeMap::new();
        // Binaries that are not named are built, unless the caller forbids it.
        let built = Config::of(AcRun::Ac1, &flags, |k: &str| {
            (k == "AC_OUT").then(|| "/r".to_owned())
        })
        .unwrap();
        assert!(built.build);
        assert!(
            built.heartwood.ends_with("target/debug/heartwood"),
            "{:?}",
            built.heartwood
        );
        let forbidden = |k: &str| match k {
            "AC_NO_BUILD" => Some("1".to_owned()),
            "AC_OUT" => Some("/r".to_owned()),
            _ => None,
        };
        let error = Config::of(AcRun::Ac1, &flags, forbidden).unwrap_err();
        assert!(error.contains("node binary"), "{error}");
        let half = |k: &str| (k == "AC_HEARTWOOD").then(|| "/b/heartwood".to_owned());
        assert!(
            Config::of(AcRun::Ac1, &flags, half)
                .unwrap_err()
                .contains("generator")
        );
        let env = |k: &str| match k {
            "AC_HEARTWOOD" => Some("/b/heartwood".to_owned()),
            "AC_TXGEN" => Some("/b/txgen".to_owned()),
            "AC_OUT" => Some("/r/ac-1".to_owned()),
            "AC_MALICIOUS_BIN" => Some("/b/target/release/heartwood".to_owned()),
            _ => None,
        };
        let error = Config::of(AcRun::Ac3, &flags, env).unwrap_err();
        assert!(error.contains("release build directory"), "{error}");
        let env_ok = |k: &str| {
            if k == "AC_MALICIOUS_BIN" {
                Some("/b/malicious/heartwood".to_owned())
            } else {
                env(k)
            }
        };
        let cfg = Config::of(AcRun::Ac3, &flags, env_ok).unwrap();
        assert_eq!(cfg.root(), Path::new("/r/ac-1/devnet"));
        assert_eq!(
            cfg.malicious.as_deref(),
            Some(Path::new("/b/malicious/heartwood"))
        );
    }

    #[test]
    fn the_chains_are_one_when_every_node_holds_the_same_block_at_every_height_to_the_end() {
        use super::super::api::BlockRecord;
        use super::super::checks::ChainView;
        let block = |height: u32, id: &str| BlockRecord {
            height,
            id: id.to_owned(),
            parent: String::new(),
            timestamp: 0,
            producer: String::new(),
            round: 1,
            reward: 0,
            total_fee: 0,
            burned_fees: 0,
            forger_payout: 0,
            economics_hash: String::new(),
            types: Vec::new(),
            burned_by_burns: 0,
        };
        let chain = |node: u32, ids: &[&str]| ChainView {
            node,
            blocks: ids
                .iter()
                .enumerate()
                .map(|(i, id)| {
                    (
                        u32::try_from(i + 1).unwrap(),
                        block(u32::try_from(i + 1).unwrap(), id),
                    )
                })
                .collect(),
        };
        let same = vec![chain(1, &["a", "b", "c"]), chain(2, &["a", "b", "c"])];
        assert_eq!(
            judge_chains(&same, &[], 3),
            ["PASS: chains: 2 nodes hold one chain to height 3"]
        );
        let forked = vec![chain(1, &["a", "b", "c"]), chain(2, &["a", "x", "c"])];
        assert!(judge_chains(&forked, &[], 3)[0].contains("2 blocks at height 2"));
        assert!(judge_chains(&same, &[], 9)[0].contains("lowest tip is 3"));
        assert!(judge_chains(&same, &["node 3: no answer".to_owned()], 3)[0].contains("node 3"));
        assert!(judge_chains(&[], &[], 3)[0].contains("no node"));
    }

    #[test]
    fn the_figures_of_the_numeric_bounds_are_measured_from_what_the_generator_printed() {
        let held = "0\tSWAP\texpected Some(\"nonce_reserved\")\tgot Some(\"nonce_reserved\")\tok\n";
        let leaked =
            "0\tSWAP\texpected Some(\"nonce_reserved\")\tgot Some(\"accepted\")\tMISMATCH\n";
        // The first swap is the one entry; each admitted beyond it is another.
        assert_eq!(measured("ATT-15", &[("flood", held)]), Some(1));
        assert_eq!(measured("ATT-15", &[("flood", leaked)]), Some(2));
        // Only the flood step shows it, and an item without a figure measures nothing.
        assert_eq!(measured("ATT-15", &[("evict", held)]), None);
        assert_eq!(measured("ATT-16", &[("paused-probe", held)]), Some(0));
        assert_eq!(measured("ATT-16", &[("paused-probe", leaked)]), Some(1));
        assert_eq!(measured("ATT-16", &[]), None);
        assert_eq!(measured("ATT-03", &[("a", leaked)]), None);
        let griefing = "fact\tmeasured\tswap-pool-griefing-second\t2\n";
        assert_eq!(measured("ATT-22", &[("griefing", griefing)]), Some(2));
        assert_eq!(measured("ATT-22", &[("griefing", held)]), None);
        assert_eq!(measured("ATT-22", &[("flood", griefing)]), None);
        let spam = "fact\tmeasured\tlock-spam-bytes-per-entry\t6001\nfact\tmeasured\tlock-spam-fee-per-entry\t90\n";
        assert_eq!(measured("ATT-17", &[("spam", spam)]), Some(6001));
        assert_eq!(measured("ATT-17", &[("spam", held)]), None);
        assert_eq!(measured("ATT-17", &[("equal", spam)]), None);
    }
}
