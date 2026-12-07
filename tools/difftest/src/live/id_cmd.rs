//! `difftest live-id`: the command line of the ID live runs.
//!
//! ```text
//! difftest live-id plan   [--run id-a|id-b|id-c|id-d|id-e|id-dist] [--genesis development|distribution]
//!                         [--rounds N] [--scenarios LIST] [--scenario-dir DIR]
//! difftest live-id run    --run R --results DIR --heartwood BIN --txgen BIN [--nodes 5] [--validators 53]
//!                         [--genesis development|distribution] [--rounds N] [--scenarios LIST]
//!                         [--scenario-dir DIR] [--allow-missing-stages] [--resources]
//! difftest live-id judge  --run R --results DIR
//! difftest live-id sync-measure --name R --results DIR --heartwood BIN --txgen BIN [--node 4] [--timeout 600]
//! difftest live-id crash  --name R --results DIR --heartwood BIN --txgen BIN [--kills 100] [--seed 1] [--node 4]
//! difftest live-id drill  --results DIR --heartwood FAULT_BIN --txgen BIN [--height 20]
//! difftest live-id down   --run R --results DIR [--heartwood BIN] [--txgen BIN]
//! ```
//!
//! `down` takes the binaries the run was started with: from the flags when given, else from the
//! `run.json` that `run` wrote in the results directory, else from the variables `ID_HEARTWOOD` and
//! `ID_TXGEN`.
//!
//! NOT RUN IN THE BUILD. `plan` and `judge` read files and start nothing. `run`, `sync-measure`,
//! `crash`, `drill` and `down` start or stop processes of a devnet and refuse unless the variable
//! `ID_DEVNET_GO` is `yes`, which is set only on the word to bring up the one ID devnet.
//!
//! The runs `id-c` (the flood arm of S-ID-L17 with sentries), `id-d` (the arm without) and `id-e`
//! (S-ID-L16 run again alone) take the same options; `--genesis` names the genesis the chain starts
//! from (the development genesis by default) and `--resources` samples the nodes' memory, descriptors,
//! threads and CPU through any run (the flood arms always do).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use serde_json::{Value, json};

use super::api::{self, Http};
use super::checks;
use super::crash;
use super::digest;
use super::dist;
use super::drill;
use super::driver::{Clock, Collected, Live, Manifest, Process, SystemClock, Target, Tools};
use super::exec::{self, Driver};
use super::flood;
use super::flood_figures;
use super::flood_resources::{self, Procfs, Sampler};
use super::logs;
use super::record::{self, Inputs};
use super::run::{Genesis, Res, RunDir, RunId, RunSpec, ScenarioId, parse_scenarios};
use super::setup::{self, Setup};
use super::sync;
use crate::scenario_id::catalog;

/// The variable that must be `yes` before any command starts a process.
pub const GO_VARIABLE: &str = "ID_DEVNET_GO";

const USAGE: &str = "usage: difftest live-id plan|run|judge|sync-measure|crash|drill|down ... (see tools/difftest/src/live/id_cmd.rs)";

/// The `--key value` options of a command, and its bare flags.
#[derive(Debug, Default)]
pub struct Args {
    values: BTreeMap<String, String>,
    flags: Vec<String>,
}

impl Args {
    /// Parse `args`; `flags` names the options that take no value.
    pub fn parse(args: &[String], flags: &[&str]) -> Res<Args> {
        let mut out = Args::default();
        let mut it = args.iter();
        while let Some(arg) = it.next() {
            let key = arg
                .strip_prefix("--")
                .ok_or_else(|| format!("{arg:?} is not an option"))?;
            if flags.contains(&key) {
                out.flags.push(key.to_owned());
            } else {
                let value = it.next().ok_or_else(|| format!("--{key} needs a value"))?;
                if out.values.insert(key.to_owned(), value.clone()).is_some() {
                    return Err(format!("--{key} is given twice"));
                }
            }
        }
        Ok(out)
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }

    fn need(&self, key: &str) -> Res<&str> {
        self.get(key).ok_or_else(|| format!("--{key} is required"))
    }

    fn number(&self, key: &str, default: u64) -> Res<u64> {
        self.get(key).map_or(Ok(default), |v| {
            v.parse().map_err(|_| format!("--{key} is not a number"))
        })
    }

    fn flag(&self, key: &str) -> bool {
        self.flags.iter().any(|f| f == key)
    }
}

/// The genesis `--genesis` names for `run`. The distribution run takes the distribution genesis
/// and says so on the command line; the other runs take the development genesis, which the option
/// may name but not change. The re-run of S-ID-L16 (`id-e`) is the one run whose genesis the caller
/// chooses: the development genesis by default, the distribution genesis when named.
pub fn genesis_of(args: &Args, run: RunId) -> Res<Genesis> {
    let own = run.genesis();
    match args.get("genesis").map(Genesis::parse).transpose()? {
        Some(named) if run == RunId::IdE => Ok(named),
        Some(named) if named != own => Err(format!(
            "{} starts from the {} genesis, not the {} one",
            run.name(),
            own.name(),
            named.name()
        )),
        None if own == Genesis::Distribution => Err(format!(
            "{} is the distribution run: give --genesis distribution",
            run.name()
        )),
        _ => Ok(own),
    }
}

/// The run an option set names.
pub fn spec_of(args: &Args) -> Res<RunSpec> {
    let run = RunId::parse(args.need("run")?)?;
    let genesis = genesis_of(args, run)?;
    let standard = RunSpec::standard(run);
    let scenarios = match args.get("scenarios") {
        Some(list) => parse_scenarios(list)?,
        None => standard.scenarios.clone(),
    };
    let rounds = u32::try_from(args.number("rounds", u64::from(standard.rounds))?)
        .map_err(|e| e.to_string())?;
    let nodes = u32::try_from(args.number("nodes", u64::from(standard.nodes))?)
        .map_err(|e| e.to_string())?;
    let validators = u32::try_from(args.number("validators", u64::from(standard.validators))?)
        .map_err(|e| e.to_string())?;
    let spec = RunSpec::new(run, nodes, validators, rounds, scenarios)?;
    if genesis == Genesis::Distribution && spec.relay_only_nodes() > 0 {
        // `dist::install` writes the node trees of the validator nodes only; the sentries and the
        // failover relay are relay-only nodes it does not know, so the chain would not come up.
        return Err(format!(
            "{} needs relay-only nodes (the sentries, the failover relay), and the distribution genesis is installed in the validator nodes only: run it on the development genesis",
            run.name()
        ));
    }
    Ok(spec)
}

fn go() -> Res<()> {
    match std::env::var(GO_VARIABLE).as_deref() {
        Ok("yes") => Ok(()),
        _ => Err(format!(
            "this brings up processes of the ID devnet, which is not done in the build: it needs {GO_VARIABLE}=yes, set only on the word to run the one ID devnet"
        )),
    }
}

fn tools_of(args: &Args) -> Res<Tools> {
    Ok(Tools {
        heartwood: PathBuf::from(args.need("heartwood")?),
        txgen: PathBuf::from(args.need("txgen")?),
    })
}

/// The variables that name the binaries when neither a flag nor `run.json` does.
const HEARTWOOD_VARIABLE: &str = "ID_HEARTWOOD";
const TXGEN_VARIABLE: &str = "ID_TXGEN";

/// The binaries a run was started with, as `run.json` records them.
fn tools_json(tools: &Tools) -> Value {
    json!({
        "heartwood": absolute(&tools.heartwood).display().to_string(),
        "txgen": absolute(&tools.txgen).display().to_string(),
    })
}

/// `path` made absolute against the working directory, so that a command run from another
/// directory finds the same file.
fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// The binaries a command that comes back to a run uses: each from its flag, else from the
/// `run.json` of the run (`recorded`), else from its variable (`env`).
fn tools_recorded(
    args: &Args,
    recorded: &Value,
    env: impl Fn(&str) -> Option<String>,
) -> Res<Tools> {
    let one = |flag: &str, variable: &str| -> Res<PathBuf> {
        let named = args.get(flag).map(str::to_owned);
        let in_run = || {
            recorded
                .get(flag)
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        named
            .or_else(in_run)
            .or_else(|| env(variable).filter(|v| !v.is_empty()))
            .map(PathBuf::from)
            .ok_or_else(|| {
                format!("no --{flag}: neither the flag, the run's run.json nor {variable} names it")
            })
    };
    Ok(Tools {
        heartwood: one("heartwood", HEARTWOOD_VARIABLE)?,
        txgen: one("txgen", TXGEN_VARIABLE)?,
    })
}

fn files_for(args: &Args, spec: &RunSpec) -> Res<Vec<crate::scenario_id::format::ScenarioFile>> {
    let dir = args
        .get("scenario-dir")
        .map_or_else(catalog::default_dir, PathBuf::from);
    catalog::for_run(catalog::load_dir(&dir)?, spec)
}

/// The `plan` command: the run checked and described, nothing started.
pub fn plan(args: &Args) -> Res<Vec<String>> {
    let spec = spec_of(args)?;
    let files = files_for(args, &spec)?;
    let mut lines = vec![
        format!(
            "run {}: {} nodes, {} validators, {} rounds, ends at height {} (about {} s with every slot filled)",
            spec.run.name(),
            spec.nodes,
            spec.validators,
            spec.rounds,
            spec.end_height(),
            spec.chain_seconds()
        ),
        format!("  sentry relays added: {}", spec.sentry_relays()),
    ];
    if let Some(host) = spec.failover_host() {
        lines.push(format!(
            "  failover (S-ID-L11): node 2's forger names the relay of node 2 first and the relay of node {host} second; node {host} is a relay-only node that hosts no validator, so its relay admits the key of any validator seated in the current or next round; no validator node's relay is a fallback"
        ));
    }
    if genesis_of(args, spec.run)? == Genesis::Distribution {
        lines.push(format!(
            "  genesis: distribution ({} validator request files and {} conversion and name requests made with `heartwood genesis request`, assembled twice and verified, then installed in the {} node trees; keys and requests are written to <results>/{}/ceremony)",
            dist::VALIDATORS,
            dist::converted_labels().len() + dist::TEAM_NAMES.len(),
            spec.nodes,
            spec.run.name()
        ));
    }
    for f in &files {
        let acts = f.steps.iter().filter(|s| s.action.is_some()).count();
        let checks: usize = f.steps.iter().map(|s| s.checks.len()).sum();
        lines.push(format!(
            "  {}: {} steps, {acts} actions, {checks} checks - {}",
            f.id.label(),
            f.steps.len(),
            f.title
        ));
        let heights: Vec<String> = exec::nominal_heights(f, spec.seats())
            .into_iter()
            .map(|(name, height)| match height {
                Some(h) => format!("{name} {h}"),
                None => format!("{name} -"),
            })
            .collect();
        lines.push(format!("    fires on time at: {}", heights.join(", ")));
    }
    let missing = catalog::missing_stages(&files);
    if missing.is_empty() {
        lines.push("  every generator stage the scenarios call exists".to_owned());
    } else {
        lines.push(format!(
            "  generator stages the scenarios call that the generator does not have yet: {}",
            missing.join(", ")
        ));
        lines.push(
            "  (`run` refuses to start without --allow-missing-stages; their steps then fail)"
                .to_owned(),
        );
    }
    lines.push(format!(
        "  NOT RUN IN THE BUILD: `run` needs {GO_VARIABLE}=yes"
    ));
    Ok(lines)
}

fn network_name(root: &std::path::Path) -> Res<String> {
    let path = root.join("genesis").join("crypto").join("network.json");
    let v: Value = serde_json::from_str(
        &fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?,
    )
    .map_err(|e| e.to_string())?;
    v.get("name")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "network.json has no name".to_owned())
}

/// Unix milliseconds of an epoch written `YYYY-MM-DDTHH:MM:SSZ`.
pub fn epoch_ms(text: &str) -> Res<i64> {
    let stamp = text
        .strip_suffix('Z')
        .ok_or("the epoch is not UTC")?
        .replacen('T', " ", 1)
        + ".000";
    logs::parse_line(&format!("[{stamp}] INFO: x"))
        .and_then(|l| l.at_ms)
        .ok_or_else(|| format!("{text:?} is not an epoch"))
}

fn http_of(manifest: &Manifest) -> Res<Http> {
    let mut nodes = BTreeMap::new();
    for k in manifest.numbers() {
        nodes.insert(k, manifest.api(k)?);
    }
    Ok(Http {
        nodes,
        timeout: Duration::from_secs(5),
    })
}

fn live_of(args: &Args, spec: RunSpec, root: PathBuf) -> Res<Live<Process, Http, SystemClock>> {
    live_with(tools_of(args)?, spec, root)
}

fn live_with(tools: Tools, spec: RunSpec, root: PathBuf) -> Res<Live<Process, Http, SystemClock>> {
    let manifest = setup::read_manifest(&root)?;
    let api = http_of(&manifest)?;
    let network = network_name(&root)?;
    let target = Target {
        tools,
        root,
        manifest,
        network,
        spec,
    };
    Ok(Live::new(Process, api, SystemClock, target))
}

fn wait_for_height<S: super::driver::Shell, A: api::Api, C: Clock>(
    live: &mut Live<S, A, C>,
    height: u32,
    timeout_s: u64,
) -> Res<()> {
    let started = live.now_ms();
    loop {
        if live.tip().is_ok_and(|h| h >= height) {
            return Ok(());
        }
        if u64::try_from(live.now_ms() - started).unwrap_or(0) > timeout_s * 1_000 {
            return Err(format!(
                "no node reached height {height} within {timeout_s} s"
            ));
        }
        live.pause(2_000);
    }
}

/// The run directory's `run.json`.
fn read_run_json(dir: &RunDir) -> Res<Value> {
    let path = dir.run_json();
    serde_json::from_str(
        &fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?,
    )
    .map_err(|e| format!("{}: {e}", path.display()))
}

/// The run `run.json` records: the rounds and the scenarios it ran, not the standard ones.
fn spec_from_dir(dir: &RunDir) -> Res<RunSpec> {
    let v = read_run_json(dir)?;
    let text = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("run.json has no {k}"))
    };
    let number = |k: &str| {
        v.get(k)
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| format!("run.json has no {k}"))
    };
    let labels: Vec<&str> = v
        .get("scenarios")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    RunSpec::new(
        RunId::parse(text("run")?)?,
        number("nodes")?,
        number("validators")?,
        number("rounds")?,
        parse_scenarios(&labels.join(","))?,
    )
}

/// Everything a judgement reads, gathered from a run directory.
fn judge_dir(dir: &RunDir, spec: &RunSpec) -> Res<record::RunRecord> {
    let run_json = read_run_json(dir)?;
    let epoch = run_json
        .get("epochMs")
        .and_then(Value::as_i64)
        .ok_or("run.json has no epochMs")?;
    let hosts: BTreeMap<String, u32> = run_json
        .get("hosts")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| {
            v.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .map(|n| (k.clone(), n))
        })
        .collect();
    let missing: Vec<String> = run_json
        .get("missing")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|m| m.as_str().map(str::to_owned))
        .collect();
    let chains = record::read_chains(&dir.0)?;
    let mut outcome = record::read_outcome(&dir.0)?;
    outcome.aborted = run_json
        .get("aborted")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let snapshots = record::read_snapshots(&dir.0)?;
    let mut digests = Vec::new();
    let mut logs_by_node = BTreeMap::new();
    for c in &chains {
        digests.push(digest::read_node(&dir.digests(c.node), c.node)?);
        logs_by_node.insert(c.node, logs::read_dir(&dir.logs(c.node))?);
    }
    let mut record = record::judge(&Inputs {
        spec,
        outcome: &outcome,
        chains: &chains,
        snapshots: &snapshots,
        hosts: &hosts,
        missing: &missing,
        epoch_ms: epoch,
        digests: &digests,
        logs: &logs_by_node,
    });
    if spec.run.is_flood() {
        let ctx = checks::Context {
            seats: spec.seats(),
            epoch_ms: epoch,
            windows: outcome.windows.clone(),
            hosts: hosts.clone(),
            snapshots: snapshots.clone(),
        };
        // Every node the devnet has, the sentries too: a node that died has no chain to read and
        // still has to have a series.
        let nodes: Vec<u32> = (1..=spec.nodes + spec.relay_only_nodes()).collect();
        let since = run_json
            .get("startedMs")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        flood_record(dir, spec, &ctx, &chains, &nodes, since, &mut record)?;
    }
    Ok(record)
}

/// Add the figures of a flood arm to the record: the flood's requests, the missed slots and the
/// forged blocks per round and node, and the nodes' resource figures. The run fails when the
/// flood or the sampler left nothing to measure.
fn flood_record(
    dir: &RunDir,
    spec: &RunSpec,
    ctx: &checks::Context,
    chains: &[checks::ChainView],
    nodes: &[u32],
    since_ms: i64,
    record: &mut record::RunRecord,
) -> Res<()> {
    let entries = flood::read_reports(&dir.0)?;
    let arm = if spec.sentry_layout() {
        "sentries"
    } else {
        "open"
    };
    // With no chain read there are no chain figures, and the flood's own are still checked.
    let figures = chains
        .iter()
        .max_by_key(|c| c.blocks.len())
        .map(|view| {
            let findings = checks::over_chain(view, ctx);
            flood_figures::of_chain(view, ctx, &findings, &entries)
        })
        .unwrap_or_default();
    let (mut lines, mut problems) = flood_figures::lines(&figures, &entries, arm);
    let (l, p) = flood_resources::record(&dir.0.join("resources"), nodes, since_ms)?;
    lines.extend(l);
    problems.extend(p);
    record.lines.extend(lines);
    if problems.is_empty() {
        record.lines.push(
            "check flood-figures: pass (the flood and the resources were measured)".to_owned(),
        );
    } else {
        record.pass = false;
        record.lines.push(format!(
            "check flood-figures: fail ({} problems)",
            problems.len()
        ));
        record
            .lines
            .extend(problems.iter().map(|p| format!("  {p}")));
        if let Some(first) = record.lines.first_mut()
            && first.starts_with("run ")
        {
            *first = format!("run {}: fail", spec.run.name());
        }
    }
    Ok(())
}

fn run(args: &Args) -> Res<Vec<String>> {
    let spec = spec_of(args)?;
    let files = files_for(args, &spec)?;
    let lacking = catalog::missing_stages(&files);
    if !lacking.is_empty() && !args.flag("allow-missing-stages") {
        return Err(format!(
            "the generator lacks the stages {}; give --allow-missing-stages to run anyway (their steps fail)",
            lacking.join(", ")
        ));
    }
    go()?;
    let genesis = genesis_of(args, spec.run)?;
    let dir = RunDir::of(&PathBuf::from(args.need("results")?), spec.run);
    fs::create_dir_all(&dir.0).map_err(|e| e.to_string())?;
    let mut shell = Process;
    let mut setup = Setup::of(tools_of(args)?, dir.devnet(), spec.clone());
    setup.genesis = genesis;
    let manifest = begin(&mut shell, &dir, &setup, &tools_of(args)?)?;
    let epoch = epoch_ms(&manifest.epoch)?;
    let mut live = live_of(args, spec.clone(), dir.devnet())?;
    let started = live.now_ms();
    let mut run_json = json!({
        "run": spec.run.name(), "genesis": setup.genesis().name(), "nodes": spec.nodes,
        "validators": spec.validators, "rounds": spec.rounds,
        "scenarios": spec.scenarios.iter().map(|s| s.label()).collect::<Vec<_>>(),
        "epochMs": epoch, "genesisHash": manifest.genesis_hash, "startedMs": started,
    });
    // The binaries the run was started with, so that `down` finds them again.
    let started_with = tools_json(&tools_of(args)?);
    if let (Some(map), Some(tools)) = (run_json.as_object_mut(), started_with.as_object()) {
        map.extend(tools.clone());
    }
    write_run_json(&dir, &run_json)?;
    // The resource figures are read through the whole run: from here to the end of the collection.
    let sampler = (spec.run.is_flood() || args.flag("resources")).then(|| {
        Sampler::start(
            Procfs::default(),
            dir.devnet(),
            manifest.numbers(),
            dir.0.join("resources"),
            flood_resources::INTERVAL_MS,
            || SystemClock.now_ms(),
        )
    });
    wait_for_height(&mut live, 2, 600)?;
    let deadline = started + i64::try_from(spec.chain_seconds()).unwrap_or(0) * 1_500 + 600_000;
    let mut outcome = exec::run(&mut live, &spec, &files, deadline);
    let mut missing = Vec::new();
    // A flood no step ended is ended here, so that its report and its windows are kept.
    match live.flood_stop(&mut outcome.facts) {
        Ok(true) => {
            if let Some(entry) = outcome.facts.floods.last().cloned() {
                exec::flood_windows(&entry, &mut outcome);
            }
        }
        Ok(false) => {}
        Err(error) => missing.push(format!("the flood could not be ended: {error}")),
    }
    // What the steps found is written before anything that can fail.
    record::write_artifacts(&dir.0, &outcome, &[], &live.snapshots)?;
    if !outcome.facts.floods.is_empty() {
        flood::write_reports(&dir.0, &outcome.facts.floods)?;
    }
    if let Err(error) = live.stop_forgers() {
        missing.push(format!("the forgers could not be stopped: {error}"));
    }
    live.pause(20_000);
    let Collected {
        chains,
        missing: unread,
    } = live.collect();
    missing.extend(unread);
    let hosts = match hosts_of(&mut live, &manifest) {
        Ok(hosts) => hosts,
        Err(error) => {
            missing.push(format!("the validator list could not be read: {error}"));
            BTreeMap::new()
        }
    };
    record::write_artifacts(&dir.0, &outcome, &chains, &live.snapshots)?;
    if let Some(sampler) = sampler {
        match sampler.stop() {
            Ok(readings) => {
                if let Some(map) = run_json.as_object_mut() {
                    map.insert("resourceReadings".to_owned(), json!(readings));
                }
            }
            Err(error) => missing.push(format!("the resource sampler failed: {error}")),
        }
    }
    if let Some(map) = run_json.as_object_mut() {
        map.insert("hosts".to_owned(), json!(hosts));
        map.insert("aborted".to_owned(), json!(outcome.aborted));
        map.insert("missing".to_owned(), json!(missing));
        map.insert("finishedMs".to_owned(), json!(live.now_ms()));
    }
    write_run_json(&dir, &run_json)?;
    let record = judge_dir(&dir, &spec)?;
    fs::write(dir.record(), record.render()).map_err(|e| e.to_string())?;
    let mut lines = record.lines;
    lines.push(format!(
        "the relays are left up for the sync measurement; `live-id down --run {}` stops them",
        spec.run.name()
    ));
    if record.pass {
        Ok(lines)
    } else {
        Err(lines.join("\n"))
    }
}

/// Start the devnet of a run. The provisional record is written first, so that `down` finds the
/// devnet and the binaries even when the bring-up stops half way; the full record replaces it once
/// the devnet is up.
fn begin<S: super::driver::Shell>(
    shell: &mut S,
    dir: &RunDir,
    setup: &Setup,
    tools: &Tools,
) -> Res<Manifest> {
    write_run_json(
        dir,
        &provisional_record(&setup.spec, setup.genesis().name(), tools),
    )?;
    setup::bring_up(shell, setup)
}

/// The record of a run before it has started anything: what it is and the binaries it uses, marked
/// provisional. The run's full record (`epochMs`, the genesis hash, the hosts and the rest) replaces it
/// once the devnet is up.
fn provisional_record(spec: &RunSpec, genesis: &str, tools: &Tools) -> Value {
    let mut record = json!({
        "run": spec.run.name(), "genesis": genesis, "nodes": spec.nodes,
        "validators": spec.validators, "rounds": spec.rounds,
        "scenarios": spec.scenarios.iter().map(|s| s.label()).collect::<Vec<_>>(),
        "provisional": true,
    });
    if let (Some(map), Some(paths)) = (record.as_object_mut(), tools_json(tools).as_object()) {
        map.extend(paths.clone());
    }
    record
}

fn write_run_json(dir: &RunDir, value: &Value) -> Res<()> {
    fs::write(dir.run_json(), value.to_string() + "\n")
        .map_err(|e| format!("{}: {e}", dir.run_json().display()))
}

/// The node that hosts the account of each validator, from the first node that lists them. An
/// error when none does: a run that cannot tell who hosts whom cannot say a missed slot was
/// scheduled.
fn hosts_of<S: super::driver::Shell, A: api::Api, C: Clock>(
    live: &mut Live<S, A, C>,
    manifest: &Manifest,
) -> Res<BTreeMap<String, u32>> {
    let host = manifest.host_of();
    let mut last = "no node".to_owned();
    for k in manifest.numbers() {
        match api::validators(&live.api, k, &live.network) {
            Ok(rows) => {
                return Ok(rows
                    .iter()
                    .filter_map(|v| host.get(&v.name).map(|n| (v.address.clone(), *n)))
                    .collect());
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn judge_command(args: &Args) -> Res<Vec<String>> {
    let dir = RunDir::of(
        &PathBuf::from(args.need("results")?),
        RunId::parse(args.need("run")?)?,
    );
    let spec = spec_from_dir(&dir)?;
    let record = judge_dir(&dir, &spec)?;
    if record.pass {
        Ok(record.lines)
    } else {
        Err(record.lines.join("\n"))
    }
}

fn sync_command(args: &Args) -> Res<Vec<String>> {
    go()?;
    let dir = RunDir::of(
        &PathBuf::from(args.need("results")?),
        RunId::parse(args.need("name")?)?,
    );
    let spec = spec_from_dir(&dir)?;
    let mut live = live_of(args, spec.clone(), dir.devnet())?;
    let node = u32::try_from(args.number("node", 4)?).map_err(|e| e.to_string())?;
    let m = sync::measure(
        &mut live,
        node,
        spec.end_height(),
        args.number("timeout", 600)?,
    )?;
    let (mut lines, mut pass) = sync::judge(&m, spec.nodes.saturating_sub(1));
    let theirs = api::block(&live.api, 1, &live.network, spec.end_height());
    let mine = api::block(&live.api, node, &live.network, spec.end_height());
    let same = matches!((&theirs, &mine), (Ok(a), Ok(b)) if a.id == b.id);
    lines.push(format!(
        "  the block at {} is the same on node 1 and node {node}: {same}",
        spec.end_height()
    ));
    pass &= same;
    fs::write(dir.0.join("sync.txt"), lines.join("\n") + "\n").map_err(|e| e.to_string())?;
    if pass {
        Ok(lines)
    } else {
        Err(lines.join("\n"))
    }
}

fn crash_command(args: &Args) -> Res<Vec<String>> {
    go()?;
    let dir = RunDir::of(
        &PathBuf::from(args.need("results")?),
        RunId::parse(args.need("name")?)?,
    );
    let spec = spec_from_dir(&dir)?;
    let mut live = live_of(args, spec.clone(), dir.devnet())?;
    let node = u32::try_from(args.number("node", 4)?).map_err(|e| e.to_string())?;
    let kills = u32::try_from(args.number("kills", 100)?).map_err(|e| e.to_string())?;
    let before = digest::read_node(&dir.digests(node), node)?;
    let first_start = before.lines.iter().map(|l| l.start).max().unwrap_or(0) + 1;
    let killed = crash::run_kills(
        &mut live,
        node,
        spec.end_height(),
        kills,
        args.number("seed", 1)?,
        600,
    )?;
    let mine = digest::read_node(&dir.digests(node), node)?;
    let reference = digest::read_node(&dir.digests(1), 1)?;
    let verdicts = crash::judge_kills(
        &mine,
        &reference,
        first_start,
        killed.kills,
        spec.end_height(),
    );
    let (mut lines, mut pass) = crash::summary(&verdicts, kills);
    lines.push(format!(
        "  {} starts reached the end before their kill; the last start reached it: {}",
        killed.reached_end, killed.final_reached
    ));
    pass &= killed.final_reached;
    fs::write(dir.0.join("crash.txt"), lines.join("\n") + "\n").map_err(|e| e.to_string())?;
    if pass {
        Ok(lines)
    } else {
        Err(lines.join("\n"))
    }
}

fn drill_command(args: &Args) -> Res<Vec<String>> {
    go()?;
    let height = u32::try_from(args.number("height", u64::from(drill::DEFAULT_HEIGHT))?)
        .map_err(|e| e.to_string())?;
    let spec = RunSpec::new(RunId::IdA, 5, 53, 2, vec![ScenarioId(1)])?;
    let dir = RunDir::of(&PathBuf::from(args.need("results")?), RunId::IdA);
    let root = dir.0.with_file_name("id-drill").join("devnet");
    let mut setup = Setup::of(tools_of(args)?, root.clone(), spec.clone());
    setup.env = drill::fault_env(height);
    let mut shell = Process;
    let manifest = setup::bring_up(&mut shell, &setup)?;
    let mut live = live_of(args, spec.clone(), root.clone())?;
    // The nodes stop on their own: wait until none answers, or the two rounds are over.
    let started = live.now_ms();
    while live.tip().is_ok()
        && u64::try_from(live.now_ms() - started).unwrap_or(0)
            < spec.chain_seconds() * 1_500 + 300_000
    {
        live.pause(2_000);
    }
    let mut logs_by: Vec<(u32, Vec<logs::Line>)> = Vec::new();
    let mut digests_by: Vec<digest::NodeDigests> = Vec::new();
    for k in manifest.numbers() {
        logs_by.push((
            k,
            logs::read_dir(&root.join(format!("node{k}")).join("log"))?,
        ));
        digests_by.push(digest::read_node(
            &root.join(format!("node{k}")).join("difftest"),
            k,
        )?);
    }
    let left: Vec<drill::Left<'_>> = logs_by
        .iter()
        .zip(&digests_by)
        .map(|((k, l), d)| drill::Left {
            node: *k,
            lines: l,
            digests: d,
        })
        .collect();
    let problems = drill::judge(height, &left);
    let (lines, pass) = drill::summary(height, &problems, left.len());
    fs::write(root.with_file_name("drill.txt"), lines.join("\n") + "\n")
        .map_err(|e| e.to_string())?;
    if pass {
        Ok(lines)
    } else {
        Err(lines.join("\n"))
    }
}

fn down_command(args: &Args) -> Res<Vec<String>> {
    go()?;
    let dir = RunDir::of(
        &PathBuf::from(args.need("results")?),
        RunId::parse(args.need("run")?)?,
    );
    let spec = spec_from_dir(&dir)?;
    let tools = tools_recorded(args, &read_run_json(&dir)?, |name| std::env::var(name).ok())?;
    let mut live = live_with(tools, spec, dir.devnet())?;
    live.devnet(&["stop"])?;
    Ok(vec!["the devnet is stopped".to_owned()])
}

/// The command `difftest live-id ...`.
pub fn main(args: Vec<String>) -> ExitCode {
    let Some((command, rest)) = args.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let flags: &[&str] = &["allow-missing-stages", "resources"];
    let parsed = Args::parse(rest, flags);
    let result = parsed.and_then(|a| match command.as_str() {
        "plan" => plan(&a),
        "run" => run(&a),
        "judge" => judge_command(&a),
        "sync-measure" => sync_command(&a),
        "crash" => crash_command(&a),
        "drill" => drill_command(&a),
        "down" => down_command(&a),
        other => Err(format!("unknown command {other:?}\n{USAGE}")),
    });
    match result {
        Ok(lines) => {
            println!("{}", lines.join("\n"));
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("live-id {command}: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Args {
        Args::parse(
            &list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            &["allow-missing-stages", "resources"],
        )
        .unwrap()
    }

    #[test]
    fn options_flags_and_repeats_are_parsed() {
        let a = args(&["--run", "id-a", "--allow-missing-stages", "--rounds", "2"]);
        assert_eq!(a.get("run"), Some("id-a"));
        assert!(a.flag("allow-missing-stages"));
        assert_eq!(a.number("rounds", 9).unwrap(), 2);
        assert_eq!(a.number("nodes", 5).unwrap(), 5);
        let bad = |l: &[&str]| {
            Args::parse(&l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(), &[]).unwrap_err()
        };
        assert!(bad(&["--run"]).contains("needs a value"));
        assert!(bad(&["--run", "a", "--run", "b"]).contains("twice"));
        assert!(bad(&["run"]).contains("not an option"));
    }

    #[test]
    fn the_plan_describes_both_runs_and_finds_no_missing_generator_stage() {
        for (run, rounds, ends) in [("id-a", 2, 106), ("id-b", 3, 159)] {
            let lines = plan(&args(&["--run", run])).unwrap();
            assert!(
                lines[0].contains(&format!("{rounds} rounds, ends at height {ends}")),
                "{}",
                lines[0]
            );
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("every generator stage the scenarios call exists"))
            );
            assert!(
                !lines
                    .iter()
                    .any(|l| l.contains("do not have yet") || l.contains("--allow-missing-stages"))
            );
            assert!(lines.last().unwrap().contains("ID_DEVNET_GO=yes"));
        }
        let a = plan(&args(&["--run", "id-a"])).unwrap();
        assert_eq!(a.iter().filter(|l| l.contains(" steps, ")).count(), 10);
    }

    /// The heights the 5 % rule scenario fires at, on a chain of 53 seats. A stake funded in a
    /// round counts at the snapshot of the next round, which is taken by the block that ends the
    /// round, so the last tip that still reads round 2's table is 105 and the tip that ends
    /// round 2 (106) reads round 3's. `record-r2b` is a record inside round 2 after the stake has
    /// moved (height 100), and `record-r3` is the record at 111 that reads round 3's table. This is
    /// a scenario timing, not a product rule.
    #[test]
    fn the_weight_scenario_reads_round_two_s_table_inside_round_two_and_round_three_s_after_it() {
        let lines = plan(&args(&["--run", "id-b"])).unwrap();
        let at = lines
            .iter()
            .position(|l| l.starts_with("  S-ID-L05:"))
            .expect("the weight scenario is in id-b");
        assert_eq!(
            lines[at + 1],
            "    fires on time at: fund 6, record-base 7, above 8, record-r1 53, record-r2 58, \
             below 68, record-r2b 100, record-r3 111"
        );
    }

    #[test]
    fn the_plan_of_the_run_with_the_failover_scenario_names_the_relay_only_fallback_and_no_other_run_does()
     {
        let b = plan(&args(&["--run", "id-b"])).unwrap();
        let line = b
            .iter()
            .find(|l| l.contains("failover (S-ID-L11)"))
            .expect("id-b carries S-ID-L11");
        assert!(
            line.contains(
                "node 2's forger names the relay of node 2 first and the relay of node 7 second"
            ) && line.contains("relay-only node that hosts no validator")
                && !line.contains("node 3"),
            "{line}"
        );
        for run in ["id-a", "id-c", "id-d", "id-e"] {
            let lines = plan(&args(&["--run", run])).unwrap();
            assert!(
                !lines.iter().any(|l| l.contains("failover")),
                "{run}: {lines:?}"
            );
        }
    }

    #[test]
    fn the_rerun_takes_the_genesis_the_caller_names_but_not_one_the_sentries_cannot_come_up_on() {
        // The development genesis is the default and may be named.
        assert!(plan(&args(&["--run", "id-e"])).is_ok());
        assert!(plan(&args(&["--run", "id-e", "--genesis", "development"])).is_ok());
        let error = plan(&args(&["--run", "id-e", "--genesis", "distribution"])).unwrap_err();
        assert!(
            error.contains("relay-only nodes") && error.contains("development genesis"),
            "{error}"
        );
        assert!(plan(&args(&["--run", "id-e", "--genesis", "rehearsal"])).is_err());
        // The flood arms and the other development runs do not change genesis.
        for run in ["id-c", "id-d"] {
            let error = plan(&args(&["--run", run, "--genesis", "distribution"])).unwrap_err();
            assert!(
                error.contains("starts from the development genesis"),
                "{error}"
            );
        }
        // The run's own genesis, chosen by the caller, reaches the setup and the stored run file.
        assert_eq!(
            genesis_of(&args(&["--run", "id-e"]), RunId::IdE).unwrap(),
            Genesis::Development
        );
        assert_eq!(
            genesis_of(
                &args(&["--run", "id-e", "--genesis", "distribution"]),
                RunId::IdE
            )
            .unwrap(),
            Genesis::Distribution
        );
    }

    #[test]
    fn the_plan_describes_the_flood_arms_and_the_rerun_and_checks_the_three_round_form() {
        for (run, relays) in [("id-c", 2), ("id-d", 0), ("id-e", 2)] {
            let lines = plan(&args(&["--run", run])).unwrap();
            assert!(
                lines[0].starts_with(&format!(
                    "run {run}: 5 nodes, 53 validators, 2 rounds, ends at height 106"
                )),
                "{}",
                lines[0]
            );
            assert_eq!(lines[1], format!("  sentry relays added: {relays}"));
            assert_eq!(lines.iter().filter(|l| l.contains(" steps, ")).count(), 1);
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("every generator stage the scenarios call exists")),
                "the flood calls only the generator's present stages"
            );
        }
        let three = default_three_round_dir();
        for run in ["id-c", "id-d"] {
            let lines = plan(&args(&[
                "--run",
                run,
                "--rounds",
                "3",
                "--scenario-dir",
                three.to_str().unwrap(),
            ]))
            .unwrap();
            assert!(
                lines[0].contains("3 rounds, ends at height 159"),
                "{}",
                lines[0]
            );
            // The same form on the two-round files is refused: its flood is in round 3.
            assert!(plan(&args(&["--run", run, "--rounds", "3"])).is_ok());
        }
        assert!(
            plan(&args(&[
                "--run",
                "id-c",
                "--scenario-dir",
                three.to_str().unwrap()
            ]))
            .is_err(),
            "the three-round files do not fit two rounds"
        );
    }

    fn default_three_round_dir() -> PathBuf {
        super::catalog::default_dir().with_file_name("live-id-flood-3r")
    }

    #[test]
    fn the_figures_of_a_flood_arm_are_added_to_the_record_and_a_missing_measurement_fails_it() {
        use super::checks::{ChainView, Context};
        use crate::live_id::api::BlockRecord;
        use crate::live_id::flood::{FloodEntry, FloodPlan, FloodReport, NodeStats, Wave};
        let dir = std::env::temp_dir().join(format!("flood-record-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let rd = RunDir(dir.clone());
        let spec = RunSpec::standard(RunId::IdC);
        let block = |h: u32, p: &str| BlockRecord {
            height: h,
            id: format!("b{h}"),
            parent: String::new(),
            timestamp: u64::from(h) * 8,
            producer: p.to_owned(),
            round: 1,
            reward: 0,
            total_fee: 0,
            burned_fees: 0,
            forger_payout: 0,
            economics_hash: String::new(),
            types: Vec::new(),
            burned_by_burns: 0,
        };
        let view = ChainView {
            node: 1,
            blocks: (2..6u32).map(|h| (h, block(h, "va"))).collect(),
        };
        let ctx = Context {
            seats: 53,
            epoch_ms: 0,
            windows: Vec::new(),
            hosts: BTreeMap::from([("va".to_owned(), 1)]),
            snapshots: BTreeMap::new(),
        };
        let fresh = || record::RunRecord {
            lines: vec!["run id-c: pass".to_owned()],
            pass: true,
        };
        // No flood report and no resources: the record fails and says why.
        let mut r = fresh();
        flood_record(
            &rd,
            &spec,
            &ctx,
            std::slice::from_ref(&view),
            &[1],
            0,
            &mut r,
        )
        .unwrap();
        assert!(!r.pass);
        assert_eq!(r.lines[0], "run id-c: fail");
        let text = r.lines.join("\n");
        assert!(
            text.contains("nothing was flooded") && text.contains("node 1 has no relay"),
            "{text}"
        );
        // With a report and three readings it passes and carries the figures.
        let report = FloodReport {
            plan: FloodPlan::new(2, 2, 2, 5).unwrap(),
            sentries: true,
            waves: vec![Wave {
                slot: 1,
                from_ms: 0,
                to_ms: 8_000,
                hosts: vec![1],
                loaded: vec![1],
                answered: 50,
            }],
            stats: BTreeMap::from([(
                1,
                NodeStats {
                    sent: 50,
                    ok: 50,
                    ..NodeStats::default()
                },
            )]),
            started_ms: 0,
            ended_ms: 8_000,
            stopped_early: false,
            panicked: 0,
        };
        flood::write_reports(
            &dir,
            &[FloodEntry {
                scenario: ScenarioId(17),
                step: "flood-on".into(),
                report,
            }],
        )
        .unwrap();
        let samples: Vec<flood_resources::Sample> = (0..3)
            .map(|i| flood_resources::Sample {
                t_ms: i * 10_000,
                node: 1,
                role: "relay".into(),
                pid: 4,
                rss: 40_000_000,
                fds: Some(20),
                fd_table: Some(64),
                threads: 12,
                cpu_ms: 100,
                written: None,
            })
            .collect();
        flood_resources::append(&dir.join("resources"), &samples).unwrap();
        let mut r = fresh();
        flood_record(&rd, &spec, &ctx, &[view], &[1], 0, &mut r).unwrap();
        assert!(r.pass, "{}", r.lines.join("\n"));
        let text = r.lines.join("\n");
        assert!(text.contains("flood arm sentries"), "{text}");
        assert!(
            text.contains("flood requests: 50 sent, 50 answered"),
            "{text}"
        );
        assert!(
            text.contains("resources node 1 relay: 3 readings"),
            "{text}"
        );
        assert!(text.contains("check flood-figures: pass"), "{text}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_run_outside_the_plans_limits_is_refused_by_the_plan() {
        assert!(plan(&args(&["--run", "id-a", "--rounds", "3"])).is_err());
        assert!(plan(&args(&["--run", "id-b", "--scenarios", "L01"])).is_err());
        assert!(plan(&args(&["--run", "id-f"])).is_err());
        assert!(
            plan(&args(&["--run", "id-c", "--scenarios", "L16"])).is_err(),
            "L16 is not a flood scenario"
        );
        assert!(
            plan(&args(&["--run", "id-d", "--rounds", "4"])).is_err(),
            "a flood arm takes 2 rounds or 3, not 4"
        );
    }

    #[test]
    fn nothing_starts_without_the_go_variable() {
        // The tests never set it; a command that would start a process refuses first.
        assert!(std::env::var(GO_VARIABLE).as_deref() != Ok("yes"));
        let error = run(&args(&[
            "--run",
            "id-a",
            "--results",
            "/nonexistent",
            "--heartwood",
            "/x",
            "--txgen",
            "/y",
            "--allow-missing-stages",
        ]))
        .unwrap_err();
        assert!(error.contains(GO_VARIABLE), "{error}");
        let refused = run(&args(&[
            "--run",
            "id-a",
            "--results",
            "/nonexistent",
            "--heartwood",
            "/x",
            "--txgen",
            "/y",
        ]))
        .unwrap_err();
        // No stage is missing now, so the run goes on to the go variable and stops there.
        assert!(refused.contains(GO_VARIABLE), "{refused}");
        for f in [sync_command, crash_command, drill_command, down_command] {
            assert!(
                f(&args(&[
                    "--name",
                    "id-b",
                    "--run",
                    "id-b",
                    "--results",
                    "/nonexistent",
                    "--heartwood",
                    "/x",
                    "--txgen",
                    "/y"
                ]))
                .unwrap_err()
                .contains(GO_VARIABLE)
            );
        }
    }

    #[test]
    fn the_epoch_text_is_read_as_unix_milliseconds() {
        assert_eq!(epoch_ms("2026-11-01T10:00:05Z").unwrap(), 1_793_527_205_000);
        assert!(epoch_ms("2026-11-01 10:00:05").is_err());
    }

    /// A scenario directory holding the one file of the distribution run: written by the test, so
    /// that the plan has the whole run to check.
    fn dist_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("id-cmd-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("l15.json"),
            r#"{"id": "S-ID-L15", "title": "The distribution genesis rehearsal", "run": "id-dist",
                "steps": [{"name": "agree", "at": {"height": 60},
                           "check": [{"kind": "nodes-agree", "within": 2}]}]}"#,
        )
        .unwrap();
        dir
    }

    fn dist_args(dir: &std::path::Path, extra: &[&str]) -> Args {
        let mut list = vec!["--run", "id-dist", "--scenario-dir", dir.to_str().unwrap()];
        list.extend_from_slice(extra);
        args(&list)
    }

    #[test]
    fn the_plan_of_the_distribution_run_checks_the_run_and_its_scenario_file_and_names_the_genesis()
    {
        assert!(std::env::var(GO_VARIABLE).as_deref() != Ok("yes"));
        let dir = dist_dir("plan");
        let lines = plan(&dist_args(&dir, &["--genesis", "distribution"])).unwrap();
        assert!(
            lines[0].contains("run id-dist: 5 nodes, 53 validators, 2 rounds, ends at height 106"),
            "{}",
            lines[0]
        );
        assert!(lines.iter().any(|l| l.contains("genesis: distribution (53 validator request files and 10 conversion and name requests")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("S-ID-L15: 1 steps")));
        assert!(lines.last().unwrap().contains("ID_DEVNET_GO=yes"));
        // The run's own rounds and scenarios only.
        for bad in [
            &["--genesis", "distribution", "--rounds", "3"][..],
            &["--genesis", "distribution", "--rounds", "1"],
            &["--genesis", "distribution", "--scenarios", "L01"],
            &["--genesis", "distribution", "--nodes", "4"],
            &["--genesis", "distribution", "--validators", "52"],
        ] {
            assert!(plan(&dist_args(&dir, bad)).is_err(), "{bad:?}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_distribution_scenario_runs_only_with_the_distribution_genesis_and_in_no_other_run() {
        assert!(
            std::env::var("ID_DEVNET_GO").as_deref() != Ok("yes"),
            "ID_DEVNET_GO is set: these tests must not run with it"
        );
        let dir = dist_dir("genesis");
        let error = plan(&dist_args(&dir, &[])).unwrap_err();
        assert!(error.contains("give --genesis distribution"), "{error}");
        let error = plan(&dist_args(&dir, &["--genesis", "development"])).unwrap_err();
        assert!(
            error.contains("starts from the distribution genesis"),
            "{error}"
        );
        assert!(plan(&dist_args(&dir, &["--genesis", "rehearsal"])).is_err());
        for run in ["id-a", "id-b"] {
            let other = args(&[
                "--run",
                run,
                "--genesis",
                "distribution",
                "--scenario-dir",
                dir.to_str().unwrap(),
            ]);
            let error = plan(&other).unwrap_err();
            assert!(
                error.contains("starts from the development genesis"),
                "{error}"
            );
            let own = args(&[
                "--run",
                run,
                "--scenarios",
                "L15",
                "--scenario-dir",
                dir.to_str().unwrap(),
            ]);
            assert!(
                plan(&own).unwrap_err().contains("is not a scenario of"),
                "{run}"
            );
        }
        // The development runs name their genesis or leave it out.
        assert!(plan(&args(&["--run", "id-a", "--genesis", "development"])).is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_distribution_run_starts_nothing_without_the_go_variable() {
        assert!(std::env::var(GO_VARIABLE).as_deref() != Ok("yes"));
        let dir = dist_dir("go");
        let results =
            std::env::temp_dir().join(format!("id-cmd-{}-go-results", std::process::id()));
        let _ = fs::remove_dir_all(&results);
        let error = run(&dist_args(
            &dir,
            &[
                "--genesis",
                "distribution",
                "--results",
                results.to_str().unwrap(),
                "--heartwood",
                "/x",
                "--txgen",
                "/y",
            ],
        ))
        .unwrap_err();
        assert!(error.contains(GO_VARIABLE), "{error}");
        assert!(!results.exists(), "no directory was made");
        for f in [sync_command, crash_command, drill_command, down_command] {
            assert!(
                f(&args(&[
                    "--name",
                    "id-dist",
                    "--run",
                    "id-dist",
                    "--results",
                    "/nonexistent",
                    "--heartwood",
                    "/x",
                    "--txgen",
                    "/y"
                ]))
                .unwrap_err()
                .contains(GO_VARIABLE)
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_stored_distribution_scenario_is_planned_and_run_only_on_the_go_variable() {
        // The tests abort when the variable is set: they would otherwise bring up a devnet.
        assert!(
            std::env::var(GO_VARIABLE).as_deref() != Ok("yes"),
            "{GO_VARIABLE} is set: these tests must not run with it"
        );
        let on = |extra: &[&str]| {
            let mut list = vec!["--run", "id-dist", "--genesis", "distribution"];
            list.extend_from_slice(extra);
            args(&list)
        };
        let lines = plan(&on(&[])).unwrap();
        assert!(
            lines[0].contains("run id-dist: 5 nodes, 53 validators, 2 rounds, ends at height 106"),
            "{}",
            lines[0]
        );
        let scenario = lines.iter().find(|l| l.contains("S-ID-L15:")).unwrap();
        assert!(
            scenario.contains("3 steps, 0 actions, 26 checks"),
            "{scenario}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("every generator stage the scenarios call exists")),
            "{lines:?}"
        );
        let results =
            std::env::temp_dir().join(format!("id-cmd-{}-stored-results", std::process::id()));
        let _ = fs::remove_dir_all(&results);
        let error = run(&on(&[
            "--results",
            results.to_str().unwrap(),
            "--heartwood",
            "/x",
            "--txgen",
            "/y",
        ]))
        .unwrap_err();
        assert!(error.contains(GO_VARIABLE), "{error}");
        assert!(!results.exists(), "no directory was made");
        // The development runs do not carry the scenario.
        for run in ["id-a", "id-b"] {
            assert!(plan(&args(&["--run", run, "--scenarios", "L15"])).is_err());
        }
    }

    #[test]
    fn the_recorded_distribution_run_is_read_back_for_the_judgement() {
        assert!(
            std::env::var("ID_DEVNET_GO").as_deref() != Ok("yes"),
            "ID_DEVNET_GO is set: these tests must not run with it"
        );
        let dir = std::env::temp_dir().join(format!("id-cmd-{}-json", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let run_dir = RunDir::of(&dir, RunId::IdDist);
        fs::create_dir_all(&run_dir.0).unwrap();
        let spec = RunSpec::standard(RunId::IdDist);
        let recorded = json!({"run": "id-dist", "genesis": "distribution", "nodes": 5, "validators": 53,
            "rounds": 2, "scenarios": ["S-ID-L15"]});
        write_run_json(&run_dir, &recorded).unwrap();
        assert_eq!(spec_from_dir(&run_dir).unwrap(), spec);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_run_directory_without_a_record_is_refused_with_the_path_of_the_missing_file() {
        let dir = std::env::temp_dir().join(format!("id-cmd-{}-norecord", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let run_dir = RunDir::of(&dir, RunId::IdA);
        fs::create_dir_all(&run_dir.0).unwrap();
        let error = spec_from_dir(&run_dir).unwrap_err();
        assert!(error.contains("run.json"), "{error}");
        assert!(error.contains(&run_dir.0.display().to_string()), "{error}");
        assert!(read_run_json(&run_dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn down_takes_the_binaries_from_the_flags_then_the_runs_record_then_the_variables() {
        let recorded = json!({"heartwood": "/run/heartwood", "txgen": "/run/txgen"});
        let none = json!({"run": "id-a"});
        let env = |name: &str| match name {
            "ID_HEARTWOOD" => Some("/env/heartwood".to_owned()),
            "ID_TXGEN" => Some("/env/txgen".to_owned()),
            _ => None,
        };
        let no_env = |_: &str| None;
        let path = |p: &str| PathBuf::from(p);
        // The record of the run, when there are no flags, wins over the variables.
        let tools = tools_recorded(&args(&["--run", "id-a"]), &recorded, env).unwrap();
        assert_eq!(tools.heartwood, path("/run/heartwood"));
        assert_eq!(tools.txgen, path("/run/txgen"));
        // A flag wins over both, for the one binary it names.
        let flagged = args(&["--run", "id-a", "--heartwood", "/flag/heartwood"]);
        let tools = tools_recorded(&flagged, &recorded, env).unwrap();
        assert_eq!(tools.heartwood, path("/flag/heartwood"));
        assert_eq!(tools.txgen, path("/run/txgen"));
        // A run that recorded none takes the variables.
        let tools = tools_recorded(&args(&["--run", "id-a"]), &none, env).unwrap();
        assert_eq!(tools.heartwood, path("/env/heartwood"));
        assert_eq!(tools.txgen, path("/env/txgen"));
        // With nothing, the answer names what to give.
        let error = tools_recorded(&args(&["--run", "id-a"]), &none, no_env).unwrap_err();
        assert!(error.contains("ID_HEARTWOOD"), "{error}");
    }

    /// A shell that starts nothing and fails every call: a bring-up that stops at once.
    struct Failing;

    impl super::super::driver::Shell for Failing {
        fn run(
            &mut self,
            _: &Path,
            _: &[String],
            _: &[(String, String)],
            _: Duration,
        ) -> Res<super::super::driver::Output> {
            Err("the bring-up stops here".to_owned())
        }
    }

    #[test]
    fn a_bring_up_that_stops_leaves_a_record_from_which_down_finds_the_binaries_and_the_run() {
        assert!(
            std::env::var("ID_DEVNET_GO").as_deref() != Ok("yes"),
            "ID_DEVNET_GO is set: these tests must not run with it"
        );
        let dir = std::env::temp_dir().join(format!("id-cmd-{}-provisional", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let run_dir = RunDir::of(&dir, RunId::IdA);
        fs::create_dir_all(&run_dir.0).unwrap();
        let spec = RunSpec::standard(RunId::IdA);
        let tools = Tools {
            heartwood: PathBuf::from("/built/debug/heartwood"),
            txgen: PathBuf::from("/built/debug/heartwood-txgen"),
        };
        let setup = Setup::of(tools.clone(), run_dir.devnet(), spec.clone());
        // The bring-up fails at its first command: only the provisional record can exist.
        let error = begin(&mut Failing, &run_dir, &setup, &tools).unwrap_err();
        assert!(error.contains("stops here"), "{error}");
        let back = read_run_json(&run_dir).unwrap();
        assert_eq!(back["provisional"], true);
        assert!(back.get("epochMs").is_none(), "nothing was started");
        // `down` reads the same run and the same binaries from it, with no flag and no variable.
        assert_eq!(spec_from_dir(&run_dir).unwrap(), spec);
        let found = tools_recorded(&args(&["--run", "id-a"]), &back, |_| None).unwrap();
        assert_eq!(found, tools);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_binaries_a_run_started_with_are_in_its_record_and_read_back_by_down() {
        let dir = std::env::temp_dir().join(format!("id-cmd-{}-tools", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let run_dir = RunDir::of(&dir, RunId::IdA);
        fs::create_dir_all(&run_dir.0).unwrap();
        let started = Tools {
            heartwood: PathBuf::from("/built/debug/heartwood"),
            txgen: PathBuf::from("/built/debug/heartwood-txgen"),
        };
        let mut recorded = json!({"run": "id-a"});
        recorded
            .as_object_mut()
            .unwrap()
            .extend(tools_json(&started).as_object().unwrap().clone());
        write_run_json(&run_dir, &recorded).unwrap();
        let back = read_run_json(&run_dir).unwrap();
        let tools = tools_recorded(&args(&["--run", "id-a"]), &back, |_| None).unwrap();
        assert_eq!(tools, started);
        // A relative path is recorded against the directory the run was started in.
        let relative = tools_json(&Tools {
            heartwood: PathBuf::from("target/debug/heartwood"),
            txgen: PathBuf::from("target/debug/heartwood-txgen"),
        });
        let recorded = relative["heartwood"].as_str().unwrap();
        assert!(Path::new(recorded).is_absolute(), "{recorded}");
        fs::remove_dir_all(dir).unwrap();
    }
}
