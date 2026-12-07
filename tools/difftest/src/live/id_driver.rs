//! The real driver of a live run: the processes it starts (`heartwood devnet ...`, the transaction
//! generator), the sockets it opens, and the files it edits. It implements [`Driver`] for the step
//! loop and [`Reads`] for the checks.
//!
//! BUILT, NOT RUN. Every process goes through [`Shell`] and every node call through [`Api`], so the
//! tests drive the same code with in-memory stand-ins. Nothing here uses a shell: a command is a
//! program and an explicit argument list.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::api::{self, Api, Authentication, BlockRecord, RootSupply, Tip, ValidatorRow};
use super::checks::RoundSnapshot;
use super::exec::{Driver, Facts, Record, TxgenResult, Verdict};
use super::flood::{self, FloodEntry, Layout};
use super::flood_source::{self, SourceBound};
use super::genesis::Distribution;
use super::rules;
use super::run::{CEREMONY, Genesis, Res, RunSpec, ScenarioId};
use super::scenarios::{self, Reads, find_validator};
use super::sentry;
use crate::scenario_id::format::{Action, CheckSpec, Part};

/// The peer-to-peer port of every node.
pub const P2P_PORT: u16 = 27668;
/// The API port of every node.
pub const API_PORT: u16 = 27669;
/// The longest a generator call may take: 15 minutes.
pub const TXGEN_TIMEOUT: Duration = Duration::from_secs(900);
/// The longest a `heartwood devnet` call may take.
pub const DEVNET_TIMEOUT: Duration = Duration::from_secs(300);

/// What a finished process left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// The exit code, `None` when a signal ended it.
    pub code: Option<i32>,
    /// What it wrote on the standard output.
    pub stdout: String,
    /// What it wrote on the standard error.
    pub stderr: String,
}

/// How a program is run.
pub trait Shell {
    /// Run `program` with `args` and the extra environment `envs`, wait at most `timeout`, and
    /// answer what it wrote.
    fn run(
        &mut self,
        program: &Path,
        args: &[String],
        envs: &[(String, String)],
        timeout: Duration,
    ) -> Res<Output>;
}

/// The host's processes.
#[derive(Debug, Default)]
pub struct Process;

impl Shell for Process {
    fn run(
        &mut self,
        program: &Path,
        args: &[String],
        envs: &[(String, String)],
        timeout: Duration,
    ) -> Res<Output> {
        let mut child = Command::new(program)
            .args(args)
            .envs(envs.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{}: {e}", program.display()))?;
        let read = |pipe: Option<Box<dyn Read + Send>>| {
            std::thread::spawn(move || {
                let mut text = String::new();
                if let Some(mut p) = pipe {
                    let mut bytes = Vec::new();
                    let _ = p.read_to_end(&mut bytes);
                    text = String::from_utf8_lossy(&bytes).into_owned();
                }
                text
            })
        };
        let out = read(
            child
                .stdout
                .take()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
        );
        let err = read(
            child
                .stderr
                .take()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
        );
        let started = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                break status;
            }
            if started.elapsed() > timeout {
                // The child is our own: killed by its handle, never by name.
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "{} ran past {} s",
                    program.display(),
                    timeout.as_secs()
                ));
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        Ok(Output {
            code: status.code(),
            stdout: out.join().unwrap_or_default(),
            stderr: err.join().unwrap_or_default(),
        })
    }
}

/// The time, and waiting.
pub trait Clock {
    /// Unix milliseconds.
    fn now_ms(&self) -> i64;
    /// Wait.
    fn sleep_ms(&self, ms: u64);
}

/// The host's clock.
#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
    }

    fn sleep_ms(&self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// The programs a run starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tools {
    /// The node binary, built with the `devnet` and `difftest` features.
    pub heartwood: PathBuf,
    /// The transaction generator.
    pub txgen: PathBuf,
}

/// A node of the devnet, as `devnet.json` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeInfo {
    /// The node's number, from 1.
    pub index: u32,
    /// The relay's address.
    pub address: Ipv4Addr,
    /// The forger's own address, in a failover layout.
    pub forger_address: Option<Ipv4Addr>,
    /// The names of the validators the node's forger holds, in genesis order.
    pub validators: Vec<String>,
    /// The id of the relay's node key.
    pub node_id: String,
}

/// The manifest `devnet.json`, as far as a run reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// The first three bytes of every node address.
    pub prefix: [u8; 3],
    /// The network epoch, `YYYY-MM-DDTHH:MM:SSZ`.
    pub epoch: String,
    /// The genesis hash.
    pub genesis_hash: String,
    /// The nodes.
    pub nodes: Vec<NodeInfo>,
}

impl Manifest {
    /// The manifest in `text`.
    pub fn parse(text: &str) -> Res<Manifest> {
        let v: Value = serde_json::from_str(text).map_err(|e| format!("devnet.json: {e}"))?;
        let get = |key: &str| {
            v.get(key)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| format!("devnet.json has no {key}"))
        };
        let prefix: Vec<u8> = get("addressPrefix")?
            .split('.')
            .map(|p| p.parse().map_err(|_| "addressPrefix".to_owned()))
            .collect::<Res<_>>()?;
        let prefix: [u8; 3] = prefix
            .try_into()
            .map_err(|_| "addressPrefix is not three bytes".to_owned())?;
        let mut nodes = Vec::new();
        for n in v
            .get("nodes")
            .and_then(Value::as_array)
            .ok_or("devnet.json has no nodes")?
        {
            let addr = |key: &str| {
                n.get(key)
                    .and_then(Value::as_str)
                    .and_then(|a| a.parse::<Ipv4Addr>().ok())
            };
            nodes.push(NodeInfo {
                index: n
                    .get("node")
                    .and_then(Value::as_u64)
                    .and_then(|i| u32::try_from(i).ok())
                    .ok_or("a node has no number")?,
                address: addr("address").ok_or("a node has no address")?,
                forger_address: addr("forgerAddress"),
                validators: n
                    .get("validators")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect(),
                node_id: n
                    .get("nodeId")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
            });
        }
        Ok(Manifest {
            prefix,
            epoch: get("epoch")?,
            genesis_hash: get("genesisHash")?,
            nodes,
        })
    }

    /// Node `k`.
    pub fn node(&self, k: u32) -> Res<&NodeInfo> {
        self.nodes
            .iter()
            .find(|n| n.index == k)
            .ok_or_else(|| format!("the devnet has no node {k}"))
    }

    /// Node `k`'s API address.
    pub fn api(&self, k: u32) -> Res<SocketAddr> {
        Ok(SocketAddr::new(self.node(k)?.address.into(), API_PORT))
    }

    /// Node `k`'s peer-to-peer address.
    pub fn p2p(&self, k: u32) -> Res<SocketAddr> {
        Ok(SocketAddr::new(self.node(k)?.address.into(), P2P_PORT))
    }

    /// The number of every node.
    pub fn numbers(&self) -> Vec<u32> {
        self.nodes.iter().map(|n| n.index).collect()
    }

    /// The node that hosts each validator name.
    pub fn host_of(&self) -> BTreeMap<String, u32> {
        self.nodes
            .iter()
            .flat_map(|n| n.validators.iter().map(|v| (v.clone(), n.index)))
            .collect()
    }
}

/// `heartwood devnet --dir ROOT REST...`.
pub fn devnet_args(root: &Path, rest: &[&str]) -> Vec<String> {
    ["devnet", "--dir"]
        .iter()
        .map(|s| (*s).to_owned())
        .chain([root.display().to_string()])
        .chain(rest.iter().map(|s| (*s).to_owned()))
        .collect()
}

/// The generator's arguments: its global options, then its command and the command's arguments.
pub fn txgen_args(
    root: &Path,
    api: SocketAddr,
    seed: &str,
    stage: &str,
    args: &[String],
) -> Vec<String> {
    let mut out = vec![
        "--dir".to_owned(),
        root.display().to_string(),
        "--node".to_owned(),
        api.to_string(),
        "--seed".to_owned(),
        seed.to_owned(),
        stage.to_owned(),
    ];
    out.extend(args.iter().cloned());
    out
}

/// The script that holds one silent connection: bind to the local address, connect, wait.
const HOLD_SCRIPT: &str = "import socket, sys, time\ns = socket.socket()\ns.bind((sys.argv[1], 0))\ns.settimeout(5)\ns.connect((sys.argv[2], int(sys.argv[3])))\ntime.sleep(float(sys.argv[4]))\n";

/// The arguments of `python3` that hold a silent connection from `local` to `relay` for `seconds`.
pub fn hold_args(local: Ipv4Addr, relay: SocketAddr, seconds: u32) -> Vec<String> {
    vec![
        "-I".to_owned(),
        "-c".to_owned(),
        HOLD_SCRIPT.to_owned(),
        local.to_string(),
        relay.ip().to_string(),
        relay.port().to_string(),
        seconds.to_string(),
    ]
}

/// The `--role` flag of a part, none for the whole node.
pub fn part_args(part: Part) -> Vec<String> {
    match part {
        Part::Relay => vec!["--role".to_owned(), "relay".to_owned()],
        Part::Forger => vec!["--role".to_owned(), "forger".to_owned()],
        Part::Node => Vec::new(),
    }
}

/// What each `waited` line of the generator's output says, as text for the run record: a stage
/// that votes waits until the node shows an attestation for every validator its votes name, and
/// tells the stage, how many validators it names, which of them had none at first (and how many),
/// how many times it asked again and how long it waited
/// (`waited<TAB>stage<TAB>N named<TAB>M without an attestation at first<TAB>K asks again<TAB>T ms<TAB>names`).
pub fn parse_waited(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            (f.len() == 7 && f[0] == "waited").then(|| {
                let names = if f[6].is_empty() { "none" } else { f[6] };
                format!(
                    "{}: {} validators named, {}, {}, {}; without an attestation at first: {names}",
                    f[1],
                    f[2].trim_end_matches(" named"),
                    f[3],
                    f[4],
                    f[5]
                )
            })
        })
        .collect()
}

/// The operation and sender of each `posted` line of the generator's output
/// (`posted<TAB>OP<TAB>nonce N<TAB>sender<TAB>id<TAB>size bytes`). A line that ends with an
/// `expects <code>` field is a transaction the node was meant to refuse: it is not one the chain
/// holds, so it is left out.
pub fn parse_posted(stdout: &str) -> Vec<(String, String)> {
    stdout
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            let refused = f.iter().any(|x| x.starts_with("expects "));
            (f.len() >= 4 && f[0] == "posted" && !refused)
                .then(|| (f[1].to_owned(), f[3].to_owned()))
        })
        .collect()
}

/// The established connections in `/proc/net/tcp` from `local` to `remote:port` (the table also
/// lists the other end of each, with the ports the other way round; only the connecting end,
/// whose remote port is `port`, counts).
pub fn parse_proc_tcp(text: &str, local: Ipv4Addr, remote: Ipv4Addr, port: u16) -> usize {
    let address = |field: &str| -> Option<(Ipv4Addr, u16)> {
        let (ip, p) = field.split_once(':')?;
        let bytes: Vec<u8> = (0..4)
            .map(|i| u8::from_str_radix(ip.get(2 * i..2 * i + 2)?, 16).ok())
            .collect::<Option<_>>()?;
        Some((
            Ipv4Addr::new(bytes[3], bytes[2], bytes[1], bytes[0]),
            u16::from_str_radix(p, 16).ok()?,
        ))
    };
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (l, r) = (address(f.get(1)?)?, address(f.get(2)?)?);
            (*f.get(3)? == "01" && l.0 == local && r.0 == remote && r.1 == port && l.1 != port)
                .then_some(())
        })
        .count()
}

/// Everything a run read at its end, for the judgement.
#[derive(Debug, Clone, Default)]
pub struct Collected {
    /// Each node's chain.
    pub chains: Vec<super::checks::ChainView>,
    /// What could not be read, by node: a node that did not answer, a block that was refused.
    pub missing: Vec<String>,
}

/// What a driver acts on: the programs, the devnet, and the run.
#[derive(Debug, Clone)]
pub struct Target {
    /// The programs.
    pub tools: Tools,
    /// The devnet's root.
    pub root: PathBuf,
    /// The devnet's manifest.
    pub manifest: Manifest,
    /// The network's name in the API's network identifier.
    pub network: String,
    /// The run.
    pub spec: RunSpec,
}

/// One call of the transaction generator.
struct Call<'a> {
    scenario: ScenarioId,
    step: &'a str,
    stage: &'a str,
    args: &'a [String],
    node: u32,
    part: &'a str,
}

/// The driver of a live run.
pub struct Live<S: Shell, A: Api, C: Clock> {
    /// How processes run.
    pub shell: S,
    /// The nodes' APIs.
    pub api: A,
    /// The time.
    pub clock: C,
    /// The programs.
    pub tools: Tools,
    /// The devnet's root.
    pub root: PathBuf,
    /// The devnet's manifest.
    pub manifest: Manifest,
    /// The network's name in the API's network identifier.
    pub network: String,
    /// The run.
    pub spec: RunSpec,
    /// The seated validators of each round, read when the round was first seen.
    pub snapshots: BTreeMap<u32, RoundSnapshot>,
    cache: BTreeMap<(u32, u32), BlockRecord>,
    relay_down: BTreeSet<u32>,
    /// Nodes the network-wide reads leave out: followers of another release that stop following
    /// at a protocol step and so are never on the tip the checks compare.
    unjudged: BTreeSet<u32>,
    last_round: u32,
    flood: Option<flood::Running>,
    /// What the ceremony promises, read once (the files do not change during the run).
    distribution: Option<Distribution>,
}

impl<S: Shell, A: Api, C: Clock> Live<S, A, C> {
    /// A driver over a devnet that is up.
    pub fn new(shell: S, api: A, clock: C, target: Target) -> Self {
        let Target {
            tools,
            root,
            manifest,
            network,
            spec,
        } = target;
        Live {
            shell,
            api,
            clock,
            tools,
            root,
            manifest,
            network,
            spec,
            snapshots: BTreeMap::new(),
            cache: BTreeMap::new(),
            relay_down: BTreeSet::new(),
            unjudged: BTreeSet::new(),
            last_round: 0,
            flood: None,
            distribution: None,
        }
    }

    /// `heartwood devnet --dir ROOT REST...`, an error unless it exits 0.
    pub fn devnet(&mut self, rest: &[&str]) -> Res<Output> {
        let out = self.shell.run(
            &self.tools.heartwood,
            &devnet_args(&self.root, rest),
            &[],
            DEVNET_TIMEOUT,
        )?;
        if out.code != Some(0) {
            return Err(format!(
                "devnet {}: exit {:?}: {}",
                rest.join(" "),
                out.code,
                out.stderr.trim()
            ));
        }
        Ok(out)
    }

    fn live_nodes(&self) -> Vec<u32> {
        self.manifest
            .numbers()
            .into_iter()
            .filter(|k| !self.relay_down.contains(k) && !self.unjudged.contains(k))
            .collect()
    }

    /// Leave `nodes` out of the reads over the whole network (the tips, the chains compared).
    pub fn leave_out(&mut self, nodes: impl IntoIterator<Item = u32>) {
        self.unjudged = nodes.into_iter().collect();
    }

    /// The first node that answers `/network/status`, with its tip.
    fn first_tip(&mut self) -> Res<(u32, Tip)> {
        let mut last = "no node is up".to_owned();
        for k in self.live_nodes() {
            match api::tip(&self.api, k, &self.network) {
                Ok(t) => return Ok((k, t)),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Keep the seated validators of the round `tip` is in, once per round.
    fn snapshot(&mut self, node: u32, tip: &Tip) {
        if tip.round == self.last_round {
            return;
        }
        if let Ok((round, rows)) = api::round_validators(&self.api, node, &self.network)
            && round == tip.round
        {
            self.snapshots.insert(
                round,
                RoundSnapshot {
                    round,
                    seated: rows.iter().map(|r| r.address.clone()).collect(),
                    positions: rows.iter().map(|r| r.position).collect(),
                },
            );
            self.last_round = round;
        }
    }

    /// Read every node's chain up to its own tip. A node that does not answer, or a block that
    /// cannot be read, is named in `missing`: a node left out would otherwise count as agreeing.
    pub fn collect(&mut self) -> Collected {
        let mut out = Collected::default();
        for k in self.manifest.numbers() {
            let tip = match api::tip(&self.api, k, &self.network) {
                Ok(tip) => tip,
                Err(error) => {
                    out.missing.push(format!("node {k}: {error}"));
                    continue;
                }
            };
            let mut view = super::checks::ChainView {
                node: k,
                blocks: BTreeMap::new(),
            };
            let mut failed = None;
            for h in 1..=tip.height {
                match api::block(&self.api, k, &self.network, h) {
                    Ok(block) => {
                        view.blocks.insert(h, block);
                    }
                    Err(error) => {
                        failed = Some(format!("node {k}: block {h}: {error}"));
                        break;
                    }
                }
            }
            match failed {
                Some(error) => out.missing.push(error),
                None => out.chains.push(view),
            }
        }
        out
    }

    /// Start the flood of `plan` on a thread of its own, aimed at the nodes that host the next
    /// forgers of the round the chain is in. It needs the round's snapshot, the hosts of the
    /// validators and an API that has sockets.
    fn flood_start(&mut self, scenario: ScenarioId, step: &str, plan: flood::FloodPlan) -> Res<()> {
        if self.flood.is_some() {
            return Err("a flood is already running".to_owned());
        }
        let height = Driver::tip(self)?;
        if height < flood::MIN_TIP {
            return Err(format!(
                "the flood starts at height {} or later, the chain is at {height}",
                flood::MIN_TIP
            ));
        }
        let seats = self.spec.seats();
        if plan.blocks > seats {
            return Err(format!(
                "a flood lasts at most one round ({seats} blocks), not {}",
                plan.blocks
            ));
        }
        let round = rules::round_of(height, seats);
        // The flood reads one round's forging order, so it ends with the round: a trigger that
        // fired a block or two late shortens it by that much, and the report holds the plan used.
        let left = rules::last_height(round, seats).saturating_sub(height);
        if left == 0 {
            return Err(format!(
                "the chain is at the last block of round {round}: no slot of the round is left to flood"
            ));
        }
        let plan = flood::FloodPlan {
            blocks: plan.blocks.min(left),
            ..plan
        };
        let snapshot = self
            .snapshots
            .get(&round)
            .cloned()
            .ok_or_else(|| format!("round {round} has no snapshot of its seated validators"))?;
        let by_name = self.manifest.host_of();
        let rows = Reads::validators(self)?;
        let hosts: BTreeMap<String, u32> = rows
            .iter()
            .filter_map(|r| by_name.get(&r.name).map(|n| (r.address.clone(), *n)))
            .collect();
        if hosts.is_empty() {
            return Err("no validator of the list is hosted by a node of the devnet".to_owned());
        }
        let sockets = self
            .api
            .sockets()
            .ok_or("this API has no sockets to flood")?;
        // The flood sends from addresses of its own, so that the node limits the flood and not the
        // run's reads and its transaction generator, which are another client.
        let sender = SourceBound::new(sockets, flood_source::sources(self.manifest.prefix))?;
        let sentries = self.spec.sentry_layout();
        let job = flood::Job {
            plan,
            network: self.network.clone(),
            epoch_ms: super::cmd::epoch_ms(&self.manifest.epoch)?,
            accounts: snapshot.seated.iter().take(20).cloned().collect(),
            snapshot,
            layout: Layout::of(hosts, sentries),
        };
        self.flood = Some(flood::Running::start(
            sender,
            SystemClock,
            job,
            sentries,
            scenario,
            step,
        ));
        Ok(())
    }

    /// End the flood, if one runs, and add its report to `facts`; whether one ran.
    pub fn flood_stop(&mut self, facts: &mut Facts) -> Res<bool> {
        let Some(running) = self.flood.take() else {
            return Ok(false);
        };
        let (scenario, step) = (running.scenario, running.step.clone());
        let report = running.stop()?;
        facts.floods.push(FloodEntry {
            scenario,
            step,
            report,
        });
        Ok(true)
    }

    /// Stop the forgers (a graceful stop), so that the chain ends where the run does.
    pub fn stop_forgers(&mut self) -> Res<()> {
        self.devnet(&["stop", "--role", "forger"]).map(|_| ())
    }

    fn app_json(&self, k: u32) -> PathBuf {
        self.root
            .join(format!("node{k}"))
            .join("config")
            .join("app.json")
    }

    /// Cut the devnet into `groups` (or join it again with no groups): write each relay's
    /// `blacklist`, then restart the relays so that the links they hold are dropped.
    fn set_partition(&mut self, groups: Option<&[Vec<u32>]>) -> Res<()> {
        let nodes = self.manifest.numbers();
        let edits = match groups {
            Some(groups) => sentry::blacklists(self.manifest.prefix, groups, &nodes)?,
            None => nodes.iter().map(|k| (*k, sentry::heal())).collect(),
        };
        for (k, edit) in &edits {
            let path = self.app_json(*k);
            let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let mut doc: Value =
                serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
            sentry::apply(&mut doc, edit)?;
            fs::write(
                &path,
                serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())? + "\n",
            )
            .map_err(|e| format!("{}: {e}", path.display()))?;
        }
        for k in nodes {
            self.devnet(&["restart-node", &k.to_string(), "--role", "relay"])?;
        }
        Ok(())
    }

    fn txgen(&mut self, call: Call<'_>, facts: &mut Facts) -> Res<()> {
        let Call {
            scenario,
            step,
            stage,
            args,
            node,
            part,
        } = call;
        let seed = self.spec.tx_seed(scenario, part);
        let argv = txgen_args(&self.root, self.manifest.api(node)?, &seed, stage, args);
        let out = self
            .shell
            .run(&self.tools.txgen, &argv, &[], TXGEN_TIMEOUT)?;
        let ok = out.code == Some(0);
        let mut lines: Vec<String> = out.stdout.lines().map(str::to_owned).collect();
        if !ok {
            lines.push(out.stderr.trim().to_owned());
        }
        for (op, sender) in parse_posted(&out.stdout) {
            facts.note_posted(scenario, step, op, sender);
        }
        for text in parse_waited(&out.stdout) {
            facts.waits.push((scenario, step.to_owned(), text));
        }
        facts
            .txgen
            .insert((scenario, step.to_owned()), TxgenResult { ok, lines });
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
}

impl<S: Shell, A: Api, C: Clock> Driver for Live<S, A, C> {
    fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }

    fn tip(&mut self) -> Res<u32> {
        let mut best: Option<(u32, Tip)> = None;
        for k in self.live_nodes() {
            if let Ok(t) = api::tip(&self.api, k, &self.network)
                && best.as_ref().is_none_or(|(_, b)| t.height > b.height)
            {
                best = Some((k, t));
            }
        }
        let (node, tip) = best.ok_or("no node answered /network/status")?;
        self.snapshot(node, &tip);
        Ok(tip.height)
    }

    fn pause(&mut self, ms: u64) {
        self.clock.sleep_ms(ms);
    }

    fn act(
        &mut self,
        scenario: ScenarioId,
        step: &str,
        action: &Action,
        facts: &mut Facts,
    ) -> Res<()> {
        match action {
            Action::Txgen {
                stage,
                args,
                node,
                part,
            } => self.txgen(
                Call {
                    scenario,
                    step,
                    stage,
                    args,
                    node: *node,
                    part,
                },
                facts,
            ),
            Action::Stop { node, part, kill } => {
                let n = node.to_string();
                let mut rest = vec!["stop-node", n.as_str()];
                let role = part_args(*part);
                rest.extend(role.iter().map(String::as_str));
                if *kill {
                    rest.push("--kill");
                }
                self.devnet(&rest)?;
                if matches!(part, Part::Relay | Part::Node) {
                    self.relay_down.insert(*node);
                }
                Ok(())
            }
            Action::Start { node, part } | Action::Restart { node, part } => {
                let verb = if matches!(action, Action::Start { .. }) {
                    "start-node"
                } else {
                    "restart-node"
                };
                let n = node.to_string();
                let mut rest = vec![verb, n.as_str()];
                let role = part_args(*part);
                rest.extend(role.iter().map(String::as_str));
                self.devnet(&rest)?;
                if matches!(part, Part::Relay | Part::Node) {
                    self.relay_down.remove(node);
                }
                Ok(())
            }
            Action::Flood { plan } => self.flood_start(scenario, step, *plan),
            Action::FloodStop => self.flood_stop(facts).and_then(|ran| {
                ran.then_some(())
                    .ok_or_else(|| "no flood was running".to_owned())
            }),
            Action::Partition { groups } => self.set_partition(Some(groups)),
            Action::Heal => self.set_partition(None),
            Action::LocalConnect { node, seconds } => {
                // A connection from the forger's own address, bound before it connects (a plain
                // `connect` on loopback takes 127.0.0.1 as its source), that sends nothing.
                let relay = self.manifest.p2p(*node)?;
                let host = self.manifest.node(*node)?;
                let local = host.forger_address.unwrap_or(host.address);
                let hold = Duration::from_secs(u64::from(*seconds) + 30);
                let out = self.shell.run(
                    Path::new("python3"),
                    &hold_args(local, relay, *seconds),
                    &[],
                    hold,
                )?;
                if out.code == Some(0) {
                    Ok(())
                } else {
                    Err(format!("the held connection failed: {}", out.stderr.trim()))
                }
            }
            Action::Record { label, validator } => {
                let tip = self.tip()?;
                let row = find_validator(self, facts, scenario, validator)?;
                facts.records.insert(
                    label.clone(),
                    Record {
                        height: tip,
                        status: row.status,
                        weight: row.weight,
                        voters: row.voters,
                    },
                );
                Ok(())
            }
        }
    }

    fn check(&mut self, scenario: ScenarioId, check: &CheckSpec, facts: &Facts) -> Verdict {
        scenarios::evaluate(self, scenario, check, facts)
    }
}

impl<S: Shell, A: Api, C: Clock> Reads for Live<S, A, C> {
    fn tips(&mut self) -> Vec<(u32, Res<Tip>)> {
        self.live_nodes()
            .into_iter()
            .map(|k| (k, api::tip(&self.api, k, &self.network)))
            .collect()
    }

    fn block_of(&mut self, node: u32, height: u32) -> Res<BlockRecord> {
        if let Some(b) = self.cache.get(&(node, height)) {
            return Ok(b.clone());
        }
        let b = api::block(&self.api, node, &self.network, height)?;
        self.cache.insert((node, height), b.clone());
        Ok(b)
    }

    fn validators(&mut self) -> Res<Vec<ValidatorRow>> {
        let (node, _) = self.first_tip()?;
        api::validators(&self.api, node, &self.network)
    }

    fn hosted(&self, node: u32) -> Vec<String> {
        self.manifest
            .node(node)
            .map(|n| n.validators.clone())
            .unwrap_or_default()
    }

    fn links(&mut self, forger: u32, relay: u32) -> Res<usize> {
        let f = self.manifest.node(forger)?;
        let local = f.forger_address.unwrap_or(f.address);
        let remote = self.manifest.node(relay)?.address;
        let text =
            fs::read_to_string("/proc/net/tcp").map_err(|e| format!("/proc/net/tcp: {e}"))?;
        Ok(parse_proc_tcp(&text, local, remote, P2P_PORT))
    }

    fn seats(&self) -> u32 {
        self.spec.seats()
    }

    fn distribution(&mut self) -> Res<Distribution> {
        if self.spec.run.genesis() != Genesis::Distribution {
            return Err("the run has no distribution genesis".to_owned());
        }
        if self.distribution.is_none() {
            let ceremony = self.root.with_file_name(CEREMONY);
            self.distribution = Some(Distribution::read(&ceremony, self.spec.run.name())?);
        }
        self.distribution
            .clone()
            .ok_or_else(|| "the distribution genesis was not read".to_owned())
    }

    fn authentication(&mut self, node: u32, address: &str) -> Res<Authentication> {
        api::authentication(&self.api, node, &self.network, address)
    }

    fn balance(&mut self, node: u32, address: &str) -> Res<u128> {
        api::root_balance(&self.api, node, &self.network, address)
    }

    fn genesis_issued(&mut self, node: u32) -> Res<u128> {
        api::genesis_issued(&self.api, node, &self.network)
    }

    fn supply(&mut self, node: u32) -> Res<RootSupply> {
        api::root_supply(&self.api, node, &self.network)
    }

    fn node_count(&self) -> Option<usize> {
        Some(self.manifest.nodes.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_id::api::Reply;
    use crate::live_id::run::{RunId, RunSpec};
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::Arc;

    const MANIFEST: &str = r#"{"format":1,"network":"devnet","seed":"id-a","addressPrefix":"127.0.0","validators":5,"relays":0,
      "failover":[],"epoch":"2026-11-01T10:00:00Z","genesisHash":"ab","nodes":[
      {"node":1,"address":"127.0.0.11","forgerAddress":null,"forgerHosts":["127.0.0.11:27668"],"validators":["va","vb"],"nodeId":"n1"},
      {"node":2,"address":"127.0.0.12","forgerAddress":"127.0.0.112","forgerHosts":[],"validators":["vc"],"nodeId":"n2"}]}"#;

    type Log = Rc<RefCell<Vec<(String, Vec<String>)>>>;

    struct Recorder(Log, Output);

    impl Shell for Recorder {
        fn run(
            &mut self,
            program: &Path,
            args: &[String],
            _: &[(String, String)],
            _: Duration,
        ) -> Res<Output> {
            self.0
                .borrow_mut()
                .push((program.display().to_string(), args.to_vec()));
            Ok(self.1.clone())
        }
    }

    struct Down;
    impl Api for Down {
        fn post(&self, _: u32, _: &str, _: &str) -> Res<Reply> {
            Err("down".into())
        }
    }

    struct Fixed;
    impl Clock for Fixed {
        fn now_ms(&self) -> i64 {
            1_000
        }
        fn sleep_ms(&self, _: u64) {}
    }

    fn live(out: Output) -> (Live<Recorder, Down, Fixed>, Log) {
        let log = Rc::new(RefCell::new(Vec::new()));
        let tools = Tools {
            heartwood: "/bin/heartwood".into(),
            txgen: "/bin/txgen".into(),
        };
        let target = Target {
            tools,
            root: "/run/devnet".into(),
            manifest: Manifest::parse(MANIFEST).unwrap(),
            network: "devnet".into(),
            spec: RunSpec::standard(RunId::IdA),
        };
        let l = Live::new(Recorder(log.clone(), out), Down, Fixed, target);
        (l, log)
    }

    fn ok(stdout: &str) -> Output {
        Output {
            code: Some(0),
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    #[test]
    fn the_manifest_gives_addresses_hosts_and_the_validators_of_each_node() {
        let m = Manifest::parse(MANIFEST).unwrap();
        assert_eq!(m.api(2).unwrap().to_string(), "127.0.0.12:27669");
        assert_eq!(m.p2p(1).unwrap().to_string(), "127.0.0.11:27668");
        assert_eq!(m.host_of()["vc"], 2);
        assert_eq!(
            m.node(2).unwrap().forger_address,
            Some("127.0.0.112".parse().unwrap())
        );
        assert!(m.node(9).is_err());
    }

    #[test]
    fn commands_are_programs_with_explicit_arguments() {
        assert_eq!(
            devnet_args(Path::new("/r"), &["stop-node", "2", "--kill"]),
            ["devnet", "--dir", "/r", "stop-node", "2", "--kill"]
        );
        let api: SocketAddr = "127.0.0.11:27669".parse().unwrap();
        assert_eq!(
            txgen_args(
                Path::new("/r"),
                api,
                "s",
                "traffic",
                &["--rounds".into(), "1".into()]
            ),
            [
                "--dir",
                "/r",
                "--node",
                "127.0.0.11:27669",
                "--seed",
                "s",
                "traffic",
                "--rounds",
                "1"
            ]
        );
        assert_eq!(part_args(Part::Forger), ["--role", "forger"]);
        assert!(part_args(Part::Node).is_empty());
    }

    #[test]
    fn a_held_connection_is_bound_to_the_forgers_address_and_sends_nothing() {
        let (mut l, log) = live(ok(""));
        let mut facts = Facts::default();
        let action = Action::LocalConnect {
            node: 2,
            seconds: 12,
        };
        l.act(ScenarioId(11), "local", &action, &mut facts).unwrap();
        let (program, args) = log.borrow()[0].clone();
        assert_eq!(program, "python3");
        // Node 2 has a failover forger address: the bind is to it, the connect to the relay.
        assert_eq!(args[3..], ["127.0.0.112", "127.0.0.12", "27668", "12"]);
        assert!(args[2].contains("s.bind((sys.argv[1], 0))") && !args[2].contains(".send"));
    }

    #[test]
    fn the_senders_of_posted_lines_are_collected() {
        let out = "posted\tTRANSFER\tnonce 1\ttice1aaa\tid1\t300 bytes\nposted\tVOTE\tnonce 2\ttice1bbb\tid2\t100 bytes\n0\tBURN\texpected x\tgot x\tok\n";
        assert_eq!(
            parse_posted(out),
            vec![
                ("TRANSFER".to_owned(), "tice1aaa".to_owned()),
                ("VOTE".to_owned(), "tice1bbb".to_owned())
            ]
        );
    }

    #[test]
    fn a_wait_line_of_the_generator_is_read_into_text_for_the_record_and_is_not_a_posted_line() {
        let out = "waited\tvotes-edge\t53 named\t10 without an attestation at first\t6 asks again\t12150 ms\tvalidatorbf,validatorbw\nposted\tVOTE\tnonce 1\ttice1bbb\tid2\t100 bytes\nwaited\taccounts\t20 named\t0 without an attestation at first\t0 asks again\t12 ms\t\n";
        assert_eq!(
            parse_waited(out),
            vec![
                "votes-edge: 53 validators named, 10 without an attestation at first, 6 asks again, 12150 ms; without an attestation at first: validatorbf,validatorbw".to_owned(),
                "accounts: 20 validators named, 0 without an attestation at first, 0 asks again, 12 ms; without an attestation at first: none".to_owned(),
            ]
        );
        assert_eq!(parse_posted(out).len(), 1);
        assert!(parse_waited("waited\tonly\tthree\n").is_empty());
    }

    #[test]
    fn a_generator_step_that_waited_keeps_what_it_waited_for_with_the_step() {
        let (mut l, _) = live(ok(
            "waited\tvotes-edge\t53 named\t10 without an attestation at first\t6 asks again\t12150 ms\tvalidatorbf\nposted\tVOTE\tnonce 1\ttice1bbb\tid2\t100 bytes\n",
        ));
        let mut facts = Facts::default();
        let action = Action::Txgen {
            stage: "votes-edge".into(),
            args: Vec::new(),
            node: 1,
            part: "main".into(),
        };
        l.act(ScenarioId(4), "votes-edge", &action, &mut facts)
            .unwrap();
        assert_eq!(facts.waits.len(), 1);
        let (scenario, step, text) = &facts.waits[0];
        assert_eq!((*scenario, step.as_str()), (ScenarioId(4), "votes-edge"));
        assert!(
            text.starts_with("votes-edge: 53 validators named"),
            "{text}"
        );
    }

    #[test]
    fn a_line_the_node_was_meant_to_refuse_is_not_a_posted_transaction() {
        let out = "posted\tVALIDATOR_REGISTER\tnonce 1\ttice1aaa\tid1\t300 bytes\nposted\tVALIDATOR_REGISTER\tnonce 2\ttice1bbb\tid2\t300 bytes\texpects has_active_vote\nposted\tVOTE\tnonce 3\ttice1ccc\tid3\t100 bytes\texpects vote_unchanged\tdeadbeef\n";
        assert_eq!(
            parse_posted(out),
            vec![("VALIDATOR_REGISTER".to_owned(), "tice1aaa".to_owned())]
        );
    }

    #[test]
    fn what_a_generator_step_posts_is_kept_with_the_step_and_without_the_refused_lines() {
        let (mut l, _) = live(ok(
            "posted\tVALIDATOR_REGISTER\tnonce 1\ttice1aaa\tid1\t300 bytes\nposted\tVALIDATOR_REGISTER\tnonce 2\ttice1bbb\tid2\t300 bytes\texpects has_active_vote\n",
        ));
        let mut facts = Facts::default();
        let action = Action::Txgen {
            stage: "registration-edge".into(),
            args: Vec::new(),
            node: 1,
            part: "main".into(),
        };
        l.act(ScenarioId(7), "edge", &action, &mut facts).unwrap();
        assert_eq!(
            facts.posted_by_step,
            vec![(
                ScenarioId(7),
                "edge".to_owned(),
                "VALIDATOR_REGISTER".to_owned(),
                "tice1aaa".to_owned()
            )]
        );
        assert_eq!(facts.posted.len(), 1);
    }

    #[test]
    fn links_are_counted_from_the_connecting_end_only() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue\n\
            0: 0B00007F:C001 0B00007F:6C14 01 00000000:00000000 00:00000000 00000000\n\
            1: 0B00007F:C002 0B00007F:6C14 01 00000000:00000000 00:00000000 00000000\n\
            2: 0B00007F:6C14 0B00007F:C001 01 00000000:00000000 00:00000000 00000000\n\
            3: 0B00007F:C003 0B00007F:6C14 06 00000000:00000000 00:00000000 00000000\n\
            4: 0C00007F:C004 0B00007F:6C14 01 00000000:00000000 00:00000000 00000000\n";
        let a: Ipv4Addr = "127.0.0.11".parse().unwrap();
        // 0x6C14 is port 27668. Two established links from .11 to .11:27668; the mirror entry, the
        // closing one and the one from .12 do not count.
        assert_eq!(parse_proc_tcp(table, a, a, 27668), 2);
        assert_eq!(
            parse_proc_tcp(table, "127.0.0.12".parse().unwrap(), a, 27668),
            1
        );
    }

    #[test]
    fn a_generator_step_runs_the_generator_with_the_steps_seed_and_keeps_what_it_posted() {
        let (mut l, log) = live(ok("posted\tTRANSFER\tnonce 1\ttice1aaa\tid1\t300 bytes\n"));
        let mut facts = Facts::default();
        let action = Action::Txgen {
            stage: "fund".into(),
            args: Vec::new(),
            node: 2,
            part: "main".into(),
        };
        l.act(ScenarioId(2), "fund", &action, &mut facts).unwrap();
        let (program, args) = log.borrow()[0].clone();
        assert_eq!(program, "/bin/txgen");
        assert_eq!(args[3], "127.0.0.12:27669");
        assert_eq!(args[5], "id-a-s-id-l02-main");
        assert!(facts.txgen[&(ScenarioId(2), "fund".to_owned())].ok);
        assert_eq!(
            facts.posted,
            vec![(ScenarioId(2), "TRANSFER".to_owned(), "tice1aaa".to_owned())]
        );
    }

    #[test]
    fn a_flood_needs_a_chain_and_a_flood_that_never_started_cannot_be_stopped() {
        let (mut l, _) = live(ok(""));
        let mut facts = Facts::default();
        let plan = flood::FloodPlan::new(2, 2, 2, 5).unwrap();
        let error = l
            .act(
                ScenarioId(17),
                "flood-on",
                &Action::Flood { plan },
                &mut facts,
            )
            .unwrap_err();
        assert!(error.contains("no node answered"), "{error}");
        let error = l
            .act(ScenarioId(17), "flood-off", &Action::FloodStop, &mut facts)
            .unwrap_err();
        assert_eq!(error, "no flood was running");
        assert!(facts.floods.is_empty());
        assert!(!l.flood_stop(&mut facts).unwrap());
    }

    /// An API whose reads are canned (a chain at height 60 in round 2, three validators) and whose
    /// sockets lead to a local listener, so that the flood can be started on it.
    struct Wire(api::Http);

    impl Api for Wire {
        fn post(&self, _: u32, route: &str, _: &str) -> Res<Reply> {
            let body = match route {
                "/network/status" => serde_json::json!({
                    "current_block_identifier": { "index": 60, "hash": "aa" },
                    "sync_status": { "synced": true },
                    "metadata": { "round": 2, "seats": 53 } }),
                "/round/validators" => serde_json::json!({ "round": 2, "validators": [
                    { "name": "va", "address": "tice1a", "forging_position": 0, "blocks_produced": 0 },
                    { "name": "vb", "address": "tice1b", "forging_position": 1, "blocks_produced": 0 },
                    { "name": "vc", "address": "tice1c", "forging_position": 2, "blocks_produced": 0 } ] }),
                "/validator/list" => serde_json::json!({ "total_count": 3, "validators": [
                    { "name": "va", "address": "tice1a", "status": "active" },
                    { "name": "vb", "address": "tice1b", "status": "active" },
                    { "name": "vc", "address": "tice1c", "status": "active" } ] }),
                other => return Err(format!("no canned answer for {other}")),
            };
            Ok(Reply {
                status: 200,
                body: body.to_string(),
            })
        }

        fn sockets(&self) -> Option<api::Http> {
            Some(self.0.clone())
        }
    }

    /// A listener on loopback that answers every request with an empty object, and how many it saw.
    fn listener() -> (
        SocketAddr,
        Arc<std::sync::atomic::AtomicU64>,
        Arc<std::sync::atomic::AtomicBool>,
    ) {
        use std::io::Write;
        use std::sync::atomic::Ordering;
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let (seen, stop) = (
            Arc::new(std::sync::atomic::AtomicU64::new(0)),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
        let (count, flag) = (Arc::clone(&seen), Arc::clone(&stop));
        std::thread::spawn(move || {
            for stream in socket.incoming() {
                if flag.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut stream) = stream else { continue };
                let count = Arc::clone(&count);
                std::thread::spawn(move || {
                    let mut raw = Vec::new();
                    let mut chunk = [0u8; 1024];
                    let (head_end, length) = loop {
                        let Ok(n) = stream.read(&mut chunk) else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&chunk[..n]);
                        let text = String::from_utf8_lossy(&raw).into_owned();
                        if let Some(at) = text.find("\r\n\r\n") {
                            let length = text
                                .lines()
                                .find_map(|l| l.strip_prefix("Content-Length: "))
                                .and_then(|n| n.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            break (at + 4, length);
                        }
                    };
                    while raw.len() < head_end + length {
                        let Ok(n) = stream.read(&mut chunk) else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&chunk[..n]);
                    }
                    count.fetch_add(1, Ordering::Relaxed);
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    );
                });
            }
        });
        (addr, seen, stop)
    }

    #[test]
    fn a_flood_started_by_a_step_loads_the_hosts_of_the_next_forgers_and_ends_with_a_report() {
        use std::sync::atomic::Ordering;
        let (addr, seen, stop) = listener();
        let http = api::Http {
            nodes: BTreeMap::from([(1, addr), (2, addr)]),
            timeout: Duration::from_secs(5),
        };
        let target = Target {
            tools: Tools {
                heartwood: "/bin/heartwood".into(),
                txgen: "/bin/txgen".into(),
            },
            root: "/run/devnet".into(),
            manifest: Manifest::parse(MANIFEST).unwrap(),
            network: "devnet".into(),
            spec: RunSpec::standard(RunId::IdD),
        };
        let log: Log = Rc::new(RefCell::new(Vec::new()));
        let mut l = Live::new(Recorder(log.clone(), ok("")), Wire(http), Fixed, target);
        let mut facts = Facts::default();
        let plan = flood::FloodPlan::new(2, 4, 2, 5).unwrap();
        l.act(
            ScenarioId(17),
            "flood-on",
            &Action::Flood { plan },
            &mut facts,
        )
        .unwrap();
        // A second flood while one runs is refused.
        let again = l
            .act(ScenarioId(17), "again", &Action::Flood { plan }, &mut facts)
            .unwrap_err();
        assert!(again.contains("already running"), "{again}");
        std::thread::sleep(Duration::from_millis(1_200));
        l.act(ScenarioId(17), "flood-off", &Action::FloodStop, &mut facts)
            .unwrap();
        stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(addr);
        assert_eq!(facts.floods.len(), 1);
        let entry = &facts.floods[0];
        assert_eq!(
            (entry.scenario, entry.step.as_str()),
            (ScenarioId(17), "flood-on")
        );
        let report = &entry.report;
        assert!(!report.sentries, "id-d has no sentries");
        assert!(report.sent() >= 4, "{}", report.sent());
        assert_eq!(
            report.stats.values().map(|s| s.ok).sum::<u64>(),
            report.sent()
        );
        assert_eq!(seen.load(Ordering::Relaxed), report.sent());
        assert!(report.stats.keys().all(|n| *n == 1 || *n == 2));
        assert!(report.stopped_early && !report.waves.is_empty());
        // The generator was not run and no devnet command was given: the flood only sends requests.
        assert!(log.borrow().is_empty());
    }

    #[test]
    fn a_failed_generator_step_is_an_error_and_a_recorded_failure() {
        let (mut l, _) = live(Output {
            code: Some(1),
            stdout: "0\tBURN\texpected a\tgot b\tMISMATCH\n".into(),
            stderr: "boom\n".into(),
        });
        let mut facts = Facts::default();
        let action = Action::Txgen {
            stage: "negative".into(),
            args: Vec::new(),
            node: 1,
            part: "neg".into(),
        };
        assert!(
            l.act(ScenarioId(14), "negative", &action, &mut facts)
                .is_err()
        );
        assert!(!facts.txgen[&(ScenarioId(14), "negative".to_owned())].ok);
    }

    #[test]
    fn stops_starts_and_restarts_become_devnet_commands_and_a_downed_relay_is_not_polled() {
        let (mut l, log) = live(ok(""));
        let mut facts = Facts::default();
        l.act(
            ScenarioId(11),
            "a",
            &Action::Stop {
                node: 2,
                part: Part::Relay,
                kill: true,
            },
            &mut facts,
        )
        .unwrap();
        assert_eq!(l.live_nodes(), vec![1]);
        l.act(
            ScenarioId(11),
            "b",
            &Action::Start {
                node: 2,
                part: Part::Relay,
            },
            &mut facts,
        )
        .unwrap();
        l.act(
            ScenarioId(11),
            "c",
            &Action::Restart {
                node: 1,
                part: Part::Forger,
            },
            &mut facts,
        )
        .unwrap();
        assert_eq!(l.live_nodes(), vec![1, 2]);
        let commands: Vec<String> = log.borrow().iter().map(|(_, a)| a[3..].join(" ")).collect();
        assert_eq!(
            commands,
            [
                "stop-node 2 --role relay --kill",
                "start-node 2 --role relay",
                "restart-node 1 --role forger"
            ]
        );
    }

    #[test]
    fn a_devnet_command_that_exits_non_zero_is_an_error_with_its_message() {
        let (mut l, _) = live(Output {
            code: Some(2),
            stdout: String::new(),
            stderr: "no such node\n".into(),
        });
        let error = l.devnet(&["stop-node", "9"]).unwrap_err();
        assert!(
            error.contains("exit Some(2)") && error.contains("no such node"),
            "{error}"
        );
    }

    #[test]
    fn the_process_runner_gives_the_output_and_stops_a_program_that_runs_too_long() {
        let mut p = Process;
        let out = p
            .run(
                Path::new("/bin/echo"),
                &["hello".into()],
                &[],
                Duration::from_secs(5),
            )
            .unwrap();
        assert_eq!((out.code, out.stdout.as_str()), (Some(0), "hello\n"));
        let slow = p.run(
            Path::new("/bin/sleep"),
            &["5".into()],
            &[],
            Duration::from_millis(300),
        );
        assert!(slow.unwrap_err().contains("ran past"));
    }
}
