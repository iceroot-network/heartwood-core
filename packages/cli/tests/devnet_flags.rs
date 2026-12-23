//! The devnet library's flags against fakes: a core devnet (`init --core`, and `start` through
//! the `core` role), `status --json`, `status --resources`, `logs --follow`, and the `start` flags
//! `--keep-epoch` and `--no-wait`. The devnets use the loopback block `HEARTWOOD_TEST_LOOPBACK`
//! names, else 127.13.0.0/24; the tests that bind its addresses run one at a time.

#![cfg(feature = "devnet")]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use heartwood_cli::devnet::{
    self, Consistency, Failover, InitOptions, LogStream, Manifest, NodeSelection, Resources,
    StartOptions, Tools,
};
use heartwood_cli::errors::{DevnetError, HttpError, ProcessError};
use heartwood_cli::seams::{
    ApiBlock, ApiNodeStatus, ApiPeer, Env, Instance, NodeApi, ProcessOps, Role, StatusRow,
    SupervisedStatus,
};
use heartwood_kernel::ManualClock;
use serde_json::{Value, json};

mod devnet_common;
use devnet_common::FakeChain;

/// The clock at `init`: 2026-09-21T10:13:20.000Z.
const T0: i64 = 1_790_158_400_000;

static SERIAL: Mutex<()> = Mutex::new(());

/// The three octets of the tests' loopback block.
fn prefix() -> [u8; 3] {
    let block = std::env::var("HEARTWOOD_TEST_LOOPBACK").unwrap_or_default();
    let octets: Vec<u8> = block
        .split('.')
        .filter_map(|part| part.parse().ok())
        .collect();
    <[u8; 3]>::try_from(octets).unwrap_or([127, 13, 0])
}

fn ip(k: u8) -> IpAddr {
    let [a, b, c] = prefix();
    IpAddr::from([a, b, c, k])
}

fn api(k: u8) -> SocketAddr {
    SocketAddr::new(ip(10 + k), 27669)
}

/// An empty directory for the test `name`.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("devnet-flags")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Process operations that record their calls, with the statuses and pids they give.
#[derive(Default)]
struct Ops {
    calls: RefCell<Vec<String>>,
    statuses: RefCell<BTreeMap<String, SupervisedStatus>>,
    pids: RefCell<BTreeMap<String, u32>>,
}

impl Ops {
    fn set(&self, name: &str, status: SupervisedStatus) {
        self.statuses.borrow_mut().insert(name.to_owned(), status);
    }

    fn calls(&self) -> Vec<String> {
        self.calls.take()
    }

    fn running(&self, name: &str) -> bool {
        let statuses = self.statuses.borrow();
        statuses.get(name).is_some_and(|status| status.is_running())
    }
}

impl ProcessOps for Ops {
    fn start(&self, instance: &Instance, _: &Env, args: &[OsString]) -> Result<(), ProcessError> {
        let name = instance.name();
        let extra: String = args
            .iter()
            .map(|a| format!(" {}", a.to_string_lossy()))
            .collect();
        self.calls.borrow_mut().push(format!("start {name}{extra}"));
        if self.running(&name) {
            return Err(ProcessError::AlreadyRunning { name });
        }
        self.set(&name, SupervisedStatus::Online);
        Ok(())
    }

    fn stop(&self, instance: &Instance) -> Result<(), ProcessError> {
        let name = instance.name();
        self.calls.borrow_mut().push(format!("stop {name}"));
        self.set(&name, SupervisedStatus::Stopped);
        Ok(())
    }

    fn kill(&self, instance: &Instance) -> Result<(), ProcessError> {
        self.set(&instance.name(), SupervisedStatus::Stopped);
        Ok(())
    }

    fn status(&self, instance: &Instance) -> Result<StatusRow, ProcessError> {
        let name = instance.name();
        let status = self.statuses.borrow().get(&name).copied();
        let status = status.unwrap_or(SupervisedStatus::Stopped);
        let pid = self.pids.borrow().get(&name).copied();
        // A running process has run for 12.5 s.
        let uptime = status.is_running().then_some(Duration::from_millis(12_500));
        Ok(StatusRow {
            pid,
            name,
            version: "0.1.0".to_owned(),
            status,
            uptime,
            restarts: 0,
            cpu_percent: None,
            rss_bytes: None,
        })
    }
}

/// Relay APIs scripted per address: each answering relay's chain of block ids, from height 1. A
/// relay that discloses its peers (`disclose`) lists the others, each by the node id `ids` gives
/// for it, else by an id that is no node's.
#[derive(Default)]
struct Api {
    chains: RefCell<BTreeMap<SocketAddr, Vec<String>>>,
    ids: RefCell<BTreeMap<SocketAddr, String>>,
    disclose: Cell<bool>,
    polls: Cell<u32>,
    /// The first reads of `node_status` per relay that the relay refuses as it does while it
    /// starts (503), and how many blocks the relays are behind their peers.
    unready: RefCell<BTreeMap<SocketAddr, u32>>,
    behind: Cell<i64>,
}

impl Api {
    fn chain(&self, k: u8, ids: &[&str]) {
        let ids = ids.iter().map(|id| (*id).to_owned()).collect();
        self.chains.borrow_mut().insert(api(k), ids);
    }

    fn every(&self, nodes: u8, ids: &[&str]) {
        let ids: Vec<String> = ids.iter().map(|id| (*id).to_owned()).collect();
        (1..=nodes).for_each(|k| drop(self.chains.borrow_mut().insert(api(k), ids.clone())));
    }

    fn down(&self, address: SocketAddr) -> HttpError {
        let message = "Connection refused".to_owned();
        HttpError::Connection {
            address,
            path: "/api".to_owned(),
            message,
        }
    }
}

impl NodeApi for Api {
    fn node_status(&self, address: SocketAddr) -> Result<ApiNodeStatus, HttpError> {
        self.polls.set(self.polls.get() + 1);
        if let Some(left) = self
            .unready
            .borrow_mut()
            .get_mut(&address)
            .filter(|n| **n > 0)
        {
            *left -= 1;
            let path = "/api/network/status".to_owned();
            return Err(HttpError::Status {
                address,
                path,
                status: 503,
            });
        }
        let chains = self.chains.borrow();
        let chain = chains.get(&address).ok_or_else(|| self.down(address))?;
        let now = u32::try_from(chain.len()).unwrap();
        Ok(ApiNodeStatus {
            synced: true,
            now,
            blocks_count: self.behind.get(),
        })
    }

    fn last_block(&self, address: SocketAddr) -> Result<ApiBlock, HttpError> {
        let chains = self.chains.borrow();
        let chain = chains.get(&address).ok_or_else(|| self.down(address))?;
        let height = u32::try_from(chain.len()).unwrap();
        Ok(ApiBlock {
            id: chain.last().unwrap().clone(),
            height,
        })
    }

    fn block_at(&self, address: SocketAddr, height: u32) -> Result<Option<ApiBlock>, HttpError> {
        let chains = self.chains.borrow();
        let chain = chains.get(&address).ok_or_else(|| self.down(address))?;
        let id = chain.get(usize::try_from(height).unwrap() - 1).cloned();
        Ok(id.map(|id| ApiBlock { id, height }))
    }

    fn peers(&self, address: SocketAddr) -> Result<Option<Vec<ApiPeer>>, HttpError> {
        let chains = self.chains.borrow();
        let others = chains.keys().filter(|other| **other != address);
        let ids = self.ids.borrow();
        let peer = |a: &SocketAddr| ApiPeer {
            node_id: ids.get(a).cloned().unwrap_or_else(|| "ff".repeat(32)),
            height: None,
        };
        let listed: Vec<ApiPeer> = others.map(peer).collect();
        Ok(self.disclose.get().then_some(listed))
    }
}

/// A devnet under test: its directory and the fakes it acts through.
struct Bench {
    root: PathBuf,
    ops: Ops,
    api: Api,
    clock: ManualClock,
    pauses: RefCell<Vec<Duration>>,
    chain: FakeChain,
    _serial: MutexGuard<'static, ()>,
}

impl Bench {
    fn new(name: &str) -> Bench {
        let serial = SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Bench {
            root: scratch(name),
            ops: Ops::default(),
            api: Api::default(),
            clock: ManualClock::new(T0),
            pauses: RefCell::new(Vec::new()),
            chain: FakeChain::new("devnet"),
            _serial: serial,
        }
    }

    fn with<T>(&self, run: impl FnOnce(&Tools<'_>) -> T) -> T {
        let pause = |time: Duration| self.pauses.borrow_mut().push(time);
        let (ops, api, clock) = (&self.ops, &self.api, &self.clock);
        run(&Tools {
            ops,
            api,
            clock,
            pause: &pause,
            generator: &self.chain,
            process: &[],
        })
    }

    fn init(&self, options: &InitOptions) -> Result<Manifest, DevnetError> {
        self.with(|tools| devnet::init(&self.root, options, &self.chain, tools))
    }

    fn start(&self, options: &StartOptions) -> Result<(), DevnetError> {
        let all = NodeSelection::default();
        self.with(|tools| devnet::start_with(&self.root, &all, options, tools))
    }

    fn file(&self, path: &str) -> String {
        fs::read_to_string(self.root.join(path)).unwrap()
    }
}

fn options(validators: u32) -> InitOptions {
    InitOptions {
        validators,
        address_prefix: prefix(),
        ..InitOptions::default()
    }
}

fn core(validators: u32, relays: u32) -> InitOptions {
    InitOptions {
        core: true,
        relays,
        ..options(validators)
    }
}

fn packages(app: &str, profile: &str) -> Vec<String> {
    let app: Value = serde_json::from_str(app).unwrap();
    let plugins = app[profile]["plugins"].as_array().unwrap();
    plugins
        .iter()
        .map(|p| {
            let package = p["package"].as_str().unwrap();
            package.strip_prefix("heartwood-").unwrap().to_owned()
        })
        .collect()
}

#[test]
fn init_core_writes_core_nodes_with_the_relay_and_forger_plugins_in_one_profile() {
    let bench = Bench::new("core-init");
    let manifest = bench.init(&core(2, 1)).unwrap();
    let flags: Vec<bool> = manifest.nodes.iter().map(|node| node.core).collect();
    assert_eq!((manifest.core, flags), (true, [true, true, false].to_vec()));
    assert_eq!(Manifest::read(&bench.root).unwrap(), manifest);
    let app = bench.file("node1/config/app.json");
    let (relay, joined) = (packages(&app, "relay"), packages(&app, "core"));
    assert_eq!(
        joined
            .split_last()
            .map(|(last, rest)| (last.as_str(), rest)),
        Some(("forger", relay.as_slice()))
    );
    assert!(packages(&bench.file("node3/config/app.json"), "core").is_empty());
    assert_eq!(manifest.nodes[0].roles(None), [Role::Core]);
    assert_eq!(manifest.nodes[2].roles(None), [Role::Relay]);
    // A split devnet keeps its manifest and roles.
    let split = bench
        .init(&InitOptions {
            force: true,
            ..options(2)
        })
        .unwrap();
    assert!(!split.core && !split.nodes[0].core);
    assert_eq!(split.nodes[0].roles(None), [Role::Relay, Role::Forger]);
    assert!(!bench.file("devnet.json").contains("\"core\": true"));
    let failover = InitOptions {
        failover: vec!["1:1,2".parse::<Failover>().unwrap()],
        ..core(2, 0)
    };
    assert!(matches!(bench.init(&failover), Err(DevnetError::Guard(_))));
}

#[test]
fn start_runs_one_core_process_per_validator_and_stop_ends_them() {
    let bench = Bench::new("core-start");
    bench.init(&core(2, 1)).unwrap();
    bench.api.every(3, &["genesis"]);
    bench.start(&StartOptions::default()).unwrap();
    let started = [
        "start node3-devnet-relay",
        "start node1-devnet-core",
        "start node2-devnet-core",
    ];
    assert_eq!(bench.ops.calls(), started);
    let again = bench.start(&StartOptions::default());
    assert!(matches!(
        again,
        Err(DevnetError::Process(ProcessError::AlreadyRunning { .. }))
    ));
    let stopped = |bench: &Bench| {
        let all = NodeSelection::default();
        bench
            .with(|tools| devnet::stop(&bench.root, &all, false, tools))
            .unwrap();
        bench.ops.calls()
    };
    let calls = stopped(&bench);
    let stops = [
        "stop node1-devnet-core",
        "stop node2-devnet-core",
        "stop node3-devnet-relay",
    ];
    assert_eq!(
        calls
            .iter()
            .filter(|call| call.starts_with("stop"))
            .collect::<Vec<_>>(),
        stops
    );
    // A role that a named core node lacks is refused before any process starts.
    let forgers = NodeSelection {
        nodes: vec![1, 2],
        role: Some(Role::Forger),
    };
    bench
        .with(|tools| devnet::start(&bench.root, &forgers, tools))
        .unwrap_err();
    assert!(bench.ops.calls().is_empty());
    // With no node named, a role selects itself on the nodes that have it.
    let relays = NodeSelection {
        nodes: Vec::new(),
        role: Some(Role::Relay),
    };
    bench
        .with(|tools| devnet::start(&bench.root, &relays, tools))
        .unwrap();
    assert_eq!(bench.ops.calls(), ["start node3-devnet-relay"]);
    bench
        .with(|tools| devnet::stop(&bench.root, &relays, false, tools))
        .unwrap();
    assert_eq!(bench.ops.calls(), ["stop node3-devnet-relay"]);
    let status = bench
        .with(|tools| devnet::status(&bench.root, tools))
        .unwrap();
    assert!(status.nodes[0].core && status.nodes[0].forger.is_none());
    assert_eq!(status.nodes[0].relay.name, "node1-devnet-core");
    bench.ops.set("node1-devnet-core", SupervisedStatus::Online);
    let status = bench
        .with(|tools| devnet::status(&bench.root, tools))
        .unwrap();
    assert_eq!(status.online_validators, status.nodes[0].validators);
    assert!(status.online_validators > 0);
}

#[test]
fn a_core_nodes_listeners_are_read_from_its_core_profile() {
    let bench = Bench::new("core-guard");
    bench.init(&core(1, 0)).unwrap();
    bench.api.every(1, &["genesis"]);
    // Only the core profile, the one a core node loads, binds its P2P server beyond loopback.
    let path = bench.root.join("node1/config/app.json");
    let mut app: Value = serde_json::from_str(&bench.file("node1/config/app.json")).unwrap();
    let plugins = app["core"]["plugins"].as_array_mut().unwrap();
    let p2p = plugins
        .iter_mut()
        .find(|plugin| plugin["package"] == "heartwood-p2p")
        .unwrap();
    p2p["options"]["server"] = json!({ "hostname": "0.0.0.0" });
    fs::write(&path, serde_json::to_string_pretty(&app).unwrap()).unwrap();
    let refused = bench.start(&StartOptions::default());
    assert!(
        matches!(&refused, Err(DevnetError::Guard(text)) if text.contains("0.0.0.0")),
        "{refused:?}"
    );
    assert!(bench.ops.calls().is_empty());
}

#[test]
fn status_json_gives_each_node_its_processes_api_and_whether_its_peers_list_it() {
    let bench = Bench::new("status-json");
    let made = bench
        .init(&InitOptions {
            relays: 1,
            ..options(2)
        })
        .unwrap();
    let json = |bench: &Bench| {
        bench
            .with(|tools| devnet::status_json(&bench.root, tools))
            .unwrap()
    };
    let quiet = json(&bench);
    assert_eq!(quiet["chain"]["consistency"], "unknown");
    assert_eq!(quiet["chain"]["height"], Value::Null);
    assert_eq!(quiet["nodes"][0]["api"], Value::Null);
    assert_eq!(quiet["nodes"][0]["reportedAddress"], Value::Null);
    bench
        .ops
        .set("node1-devnet-relay", SupervisedStatus::Online);
    bench
        .ops
        .set("node1-devnet-forger", SupervisedStatus::Online);
    bench
        .ops
        .pids
        .borrow_mut()
        .insert("node1-devnet-relay".to_owned(), 4242);
    bench.api.every(3, &["genesis", "b2"]);
    // The relays do not disclose their peers by default: no count, and no node is listed.
    let silent = json(&bench);
    assert_eq!(
        silent["nodes"][0]["api"],
        json!({ "height": 2, "lastBlockId": "b2", "synced": true, "peers": null })
    );
    assert_eq!(silent["nodes"][0]["reportedAddress"], Value::Null);
    // Disclosing, the peers of nodes 1 and 3 list them by their node ids; node 2 is listed by an
    // id that is no node's.
    bench.api.disclose.set(true);
    let mut ids = bench.api.ids.borrow_mut();
    ids.insert(api(1), made.nodes[0].node_id.clone());
    ids.insert(api(3), made.nodes[2].node_id.clone());
    drop(ids);
    let full = json(&bench);
    let (a, c) = (ip(11), ip(13));
    let node1 = &full["nodes"][0];
    assert_eq!(node1["node"], 1);
    assert_eq!(node1["address"], a.to_string());
    assert_eq!(node1["core"], false);
    assert_eq!(
        node1["processes"][0],
        json!({ "role": "relay", "status": "online", "pid": 4242, "uptime": 12.5, "restarts": 0 })
    );
    assert_eq!(node1["processes"][1]["role"], "forger");
    assert_eq!(full["nodes"][1]["processes"][0]["uptime"], Value::Null);
    assert_eq!(node1["apiUrl"], format!("http://{a}:27669"));
    assert_eq!(
        node1["api"],
        json!({ "height": 2, "lastBlockId": "b2", "synced": true, "peers": 2 })
    );
    assert_eq!(node1["reportedAddress"], format!("{a}:27668"));
    assert_eq!(full["nodes"][1]["reportedAddress"], Value::Null);
    assert_eq!(full["nodes"][2]["reportedAddress"], format!("{c}:27668"));
    assert_eq!(full["nodes"][2]["processes"].as_array().unwrap().len(), 1);
    assert_eq!(
        full["chain"],
        json!({ "consistency": "consistent", "height": 2, "compared": 3, "relays": 3 })
    );
    assert_eq!(full["validators"]["total"], 53);
    assert_eq!(full["validators"]["online"], 27);
    assert_eq!(full["validators"]["quorum"], 27);
    assert_eq!(full["validators"]["hasQuorum"], true);
    let status = bench
        .with(|tools| devnet::status(&bench.root, tools))
        .unwrap();
    assert_eq!(status.consistency, Consistency::Consistent(2));
    assert_eq!(status.nodes[1].reported, None);
}

/// A `/proc` tree with a process for each of `rows`: (pid, parent, ticks, cutime, rss and pss in
/// KiB, written bytes).
fn fake_proc(name: &str, rows: &[(u32, u32, u64, u64, u64, u64, u64)]) -> PathBuf {
    let proc = scratch(name);
    fs::create_dir_all(proc.join("self")).unwrap();
    for (pid, parent, ticks, reaped, rss, pss, written) in rows {
        let dir = proc.join(pid.to_string());
        fs::create_dir_all(&dir).unwrap();
        // The command name holds a space and a parenthesis, which the parser must get past.
        let stat = format!(
            "{pid} (a b) c) S {parent} 1 1 0 -1 0 0 0 0 0 {ticks} {ticks} {reaped} 0 20 0 1 0 5\n"
        );
        fs::write(dir.join("stat"), stat).unwrap();
        fs::write(
            dir.join("status"),
            format!("Name:\tx\nVmRSS:\t   {rss} kB\nThreads:\t1\n"),
        )
        .unwrap();
        fs::write(
            dir.join("smaps_rollup"),
            format!("Rss:\t{rss} kB\nPss:\t   {pss} kB\n"),
        )
        .unwrap();
        fs::write(
            dir.join("io"),
            format!("rchar: 5\nwrite_bytes: {written}\n"),
        )
        .unwrap();
    }
    proc
}

#[test]
fn resources_sum_a_whole_process_tree_from_a_fake_proc() {
    // 10 has a child 11 and a grandchild 12; 13 is a stranger; 14 is a child of 12 with no io file.
    let rows = [
        (10, 1, 100, 10, 1_000, 800, 4_096),
        (11, 10, 50, 0, 2_000, 1_500, 100),
        (12, 11, 5, 5, 300, 200, 1),
        (13, 1, 900, 900, 9_999, 9_999, 9_999),
        (14, 12, 1, 0, 10, 5, 0),
    ];
    let proc = fake_proc("proc-tree", &rows);
    fs::remove_file(proc.join("14/io")).unwrap();
    let used = devnet::tree_resources(&proc, 10).unwrap();
    // Ticks: user, system and the reaped children's, each 10 ms.
    let ticks = (100 * 2 + 10) + (50 * 2) + (5 * 2 + 5) + 2;
    let expected = Resources {
        rss: (1_000 + 2_000 + 300 + 10) * 1024,
        pss: Some((800 + 1_500 + 200 + 5) * 1024),
        cpu_ms: ticks * 10,
        written: Some(4_096 + 100 + 1),
    };
    assert_eq!(used, expected);
    assert_eq!(devnet::tree_resources(&proc, 12).unwrap().rss, 310 * 1024);
    assert_eq!(devnet::tree_resources(&proc, 99), None);
    // A tree with no smaps_rollup or io reads gives none of those.
    fs::remove_file(proc.join("13/smaps_rollup")).unwrap();
    fs::remove_file(proc.join("13/io")).unwrap();
    let alone = devnet::tree_resources(&proc, 13).unwrap();
    assert_eq!(
        (alone.pss, alone.written, alone.rss),
        (None, None, 9_999 * 1024)
    );
}

#[test]
fn status_resources_lists_the_running_processes_by_node_and_role() {
    let bench = Bench::new("resources");
    bench.init(&core(1, 1)).unwrap();
    let proc = fake_proc("resources-proc", &[(10, 1, 10, 0, 2_048, 1_024, 2_048_000)]);
    let resources = |bench: &Bench| {
        bench
            .with(|tools| devnet::resources_in(&bench.root, tools, &proc))
            .unwrap()
    };
    assert!(resources(&bench).is_empty());
    bench.ops.set("node1-devnet-core", SupervisedStatus::Online);
    bench
        .ops
        .pids
        .borrow_mut()
        .insert("node1-devnet-core".to_owned(), 10);
    bench
        .ops
        .pids
        .borrow_mut()
        .insert("node2-devnet-relay".to_owned(), 77);
    let rows = resources(&bench);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "node1/core");
    assert_eq!(rows[0].1.cpu_ms, 200);
    assert_eq!(
        rows[0].1.to_string(),
        "rss 2 MiB, pss 1 MiB, cpu 200 ms, written 1 MiB"
    );
    let missing =
        bench.with(|tools| devnet::resources_in(&bench.root, tools, &proc.join("nowhere")));
    assert!(matches!(missing, Err(DevnetError::Guard(_))));
}

#[test]
fn status_resources_reads_a_real_process_tree() {
    // A shell with two sleeping children: the tree is three processes.
    let script = "sleep 60 & echo $!; sleep 60 & echo $!; wait";
    let mut shell = Command::new("sh")
        .args(["-c", script])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(shell.stdout.take().unwrap()).lines();
    let children: Vec<u32> = (0..2)
        .map(|_| lines.next().unwrap().unwrap().parse().unwrap())
        .collect();
    let proc = Path::new("/proc");
    let (whole, alone) = (
        devnet::tree_resources(proc, shell.id()),
        devnet::tree_resources(proc, children[0]),
    );
    // The children end before any assertion, so a failure leaves no process behind.
    let down: Vec<_> = children
        .iter()
        .map(|pid| Command::new("kill").arg(pid.to_string()).status())
        .collect();
    shell.wait().unwrap();
    assert!(down.iter().all(|status| status.is_ok()));
    let (whole, alone) = (whole.unwrap(), alone.unwrap());
    assert!(
        alone.rss > 0 && whole.rss > alone.rss,
        "{whole:?} {alone:?}"
    );
    assert!(whole.pss.is_some_and(|pss| pss > 0));
    assert!(whole.written.is_some());
    assert!(whole.pss.unwrap() <= whole.rss);
    assert_eq!(devnet::tree_resources(proc, shell.id()), None);
}

/// A writer the test reads while `follow` writes to it.
#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Vec<u8>>>);

impl Write for Shared {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Shared {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    /// Wait until the text is `want`, at most 10 s.
    fn expect(&self, want: &str) {
        let end = Instant::now() + Duration::from_secs(10);
        while self.text() != want && Instant::now() < end {
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(self.text(), want);
    }
}

#[test]
fn follow_keeps_tailing_the_growing_logs_with_their_prefixes() {
    let bench = Bench::new("follow");
    bench.init(&core(1, 1)).unwrap();
    let log = |name: &str| bench.root.join(name);
    let (core_log, relay_log) = (
        log("node1/log/node1-devnet-core-out.log"),
        log("node2/log/node2-devnet-relay-out.log"),
    );
    fs::create_dir_all(core_log.parent().unwrap()).unwrap();
    fs::write(&core_log, "old 1\nold 2\n").unwrap();
    let append = |path: &Path, text: &str| {
        let mut file = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .unwrap();
        file.write_all(text.as_bytes()).unwrap();
    };
    let (out, stop) = (Shared::default(), AtomicBool::new(false));
    thread::scope(|scope| {
        let mut writer = out.clone();
        let (root, stop) = (&bench.root, &stop);
        let follower = scope.spawn(move || {
            let all = NodeSelection::default();
            let stop = || stop.load(Ordering::SeqCst);
            devnet::follow(root, &all, LogStream::Out, 1, &mut writer, &stop)
        });
        // The last line of the existing log comes first; nothing older.
        out.expect("node1/core: old 2\n");
        append(&core_log, "new 1\nhalf a li");
        out.expect("node1/core: old 2\nnode1/core: new 1\n");
        append(&core_log, "ne\n");
        out.expect("node1/core: old 2\nnode1/core: new 1\nnode1/core: half a line\n");
        // A log that appears later is picked up from its start.
        fs::create_dir_all(relay_log.parent().unwrap()).unwrap();
        append(&relay_log, "relay 1\n");
        let all =
            "node1/core: old 2\nnode1/core: new 1\nnode1/core: half a line\nnode2/relay: relay 1\n";
        out.expect(all);
        // A log that shrinks is read again from its start.
        fs::write(&core_log, "fresh\n").unwrap();
        out.expect(&format!("{all}node1/core: fresh\n"));
        stop.store(true, Ordering::SeqCst);
        follower.join().unwrap().unwrap();
    });
    // One process alone has no prefix.
    let one = NodeSelection {
        nodes: vec![1],
        role: None,
    };
    let (mut writer, stopped) = (Shared::default(), || true);
    devnet::follow(&bench.root, &one, LogStream::Out, 5, &mut writer, &stopped).unwrap();
    assert_eq!(writer.text(), "fresh\n");
}

#[test]
fn keep_epoch_starts_without_the_new_chain_a_near_epoch_would_get() {
    let bench = Bench::new("keep-epoch");
    let before = bench.init(&options(2)).unwrap();
    bench.api.every(2, &["genesis"]);
    let milestones = bench.file("genesis/crypto/milestones.json");
    // 5 s before the epoch, nothing running and no store: a plain start re-stamps.
    bench.clock.set(T0 + 25_000);
    let keep = StartOptions {
        keep_epoch: true,
        ..StartOptions::default()
    };
    bench.start(&keep).unwrap();
    assert_eq!(Manifest::read(&bench.root).unwrap(), before);
    assert_eq!(bench.file("genesis/crypto/milestones.json"), milestones);
    assert_eq!(
        bench.file("node2/config/crypto/milestones.json"),
        milestones
    );
    let all = NodeSelection::default();
    bench
        .with(|tools| devnet::stop(&bench.root, &all, false, tools))
        .unwrap();
    bench.start(&StartOptions::default()).unwrap();
    assert_ne!(Manifest::read(&bench.root).unwrap().epoch, before.epoch);
    // Past the epoch, keep-epoch keeps it too.
    bench
        .with(|tools| devnet::stop(&bench.root, &all, false, tools))
        .unwrap();
    let kept = Manifest::read(&bench.root).unwrap();
    bench.clock.set(T0 + 900_000);
    bench.start(&keep).unwrap();
    assert_eq!(Manifest::read(&bench.root).unwrap(), kept);
}

const FIRST_START: &str = "--never-signed";

fn by_slot(validators: u32) -> InitOptions {
    InitOptions {
        rounds_by_slot: true,
        ..options(validators)
    }
}

/// The calls of a start that begin with `start` and name a forger, with their flags.
fn forger_starts(calls: &[String]) -> Vec<&str> {
    let forger = |call: &&String| call.starts_with("start ") && call.contains("-forger");
    calls.iter().filter(forger).map(String::as_str).collect()
}

#[test]
fn a_fresh_devnet_by_slot_starts_its_forgers_with_the_first_start_flag_and_no_relay_with_it() {
    let bench = Bench::new("first-start");
    bench.init(&by_slot(3)).unwrap();
    bench.api.every(3, &["genesis"]);
    bench.start(&StartOptions::default()).unwrap();
    let calls = bench.ops.calls();
    assert_eq!(
        forger_starts(&calls),
        [
            format!("start node1-devnet-forger {FIRST_START}"),
            format!("start node2-devnet-forger {FIRST_START}"),
            format!("start node3-devnet-forger {FIRST_START}"),
        ]
    );
    let relays: Vec<&String> = calls.iter().filter(|c| c.contains("-relay")).collect();
    assert_eq!(relays.len(), 3);
    assert!(
        relays.iter().all(|call| !call.contains(FIRST_START)),
        "{relays:?}"
    );
}

#[test]
fn the_first_start_flag_is_passed_when_the_relays_and_the_forgers_are_started_in_two_steps() {
    // The gates start the relays first (`--role relay`) and the forgers once the chain is up.
    let bench = Bench::new("first-start-steps");
    bench.init(&by_slot(2)).unwrap();
    bench.api.every(2, &["genesis"]);
    let only = |role| NodeSelection {
        nodes: Vec::new(),
        role: Some(role),
    };
    let start = |role| {
        let run = |tools: &Tools<'_>| devnet::start(&bench.root, &only(role), tools);
        bench.with(run).unwrap();
    };
    start(Role::Relay);
    assert!(bench.ops.calls().iter().all(|c| !c.contains(FIRST_START)));
    start(Role::Forger);
    assert_eq!(
        bench.ops.calls(),
        [
            format!("start node1-devnet-forger {FIRST_START}"),
            format!("start node2-devnet-forger {FIRST_START}"),
        ]
    );
}

#[test]
fn a_devnet_by_height_starts_its_forgers_plain() {
    let bench = Bench::new("first-start-height");
    bench.init(&options(2)).unwrap();
    bench.api.every(2, &["genesis"]);
    bench.start(&StartOptions::default()).unwrap();
    let calls = bench.ops.calls();
    assert_eq!(forger_starts(&calls).len(), 2);
    assert!(
        calls.iter().all(|call| !call.contains(FIRST_START)),
        "{calls:?}"
    );
}

/// The forger starts of a start of every node, each expected with the flag or plain.
fn flagged(forgers: &[(u32, bool)]) -> Vec<String> {
    let start = |(k, flag): &(u32, bool)| match flag {
        true => format!("start node{k}-devnet-forger {FIRST_START}"),
        false => format!("start node{k}-devnet-forger"),
    };
    forgers.iter().map(start).collect()
}

#[test]
fn a_devnet_by_slot_stopped_in_its_first_round_gives_every_forger_the_flag_again() {
    // Some validators forged (the chain moved and their forgers hold records by validator), the
    // others did not yet: every forger gets the flag. The forger ignores it for a validator with a
    // record and refuses it for one that has a block on the chain.
    let bench = Bench::new("first-start-moved");
    bench.init(&by_slot(3)).unwrap();
    bench.api.every(3, &["genesis", "b2", "b3"]);
    let records = bench
        .root
        .join("node2/data/forger/signing-record-by-validator");
    fs::create_dir_all(&records).unwrap();
    fs::write(records.join("aa.json"), "{}").unwrap();
    bench.start(&StartOptions::default()).unwrap();
    let calls = bench.ops.calls();
    assert_eq!(
        forger_starts(&calls),
        flagged(&[(1, true), (2, true), (3, true)])
    );
}

#[test]
fn the_relays_chains_do_not_decide_the_flag() {
    // One relay past its genesis block, one at it: both forgers get the flag.
    let bench = Bench::new("first-start-one-moved");
    bench.init(&by_slot(2)).unwrap();
    bench.api.chain(1, &["genesis"]);
    bench.api.chain(2, &["genesis", "b2"]);
    bench.start(&StartOptions::default()).unwrap();
    assert_eq!(
        forger_starts(&bench.ops.calls()),
        flagged(&[(1, true), (2, true)])
    );
}

#[test]
fn a_relay_that_answers_503_while_it_starts_is_not_asked_again_for_the_flag() {
    let bench = Bench::new("first-start-unready");
    bench.init(&by_slot(2)).unwrap();
    bench.api.every(2, &["genesis"]);
    // The start sees an answer (the 503) and goes on; nothing reads the status again.
    bench.api.unready.borrow_mut().insert(api(1), 3);
    bench.start(&StartOptions::default()).unwrap();
    assert_eq!(
        forger_starts(&bench.ops.calls()),
        flagged(&[(1, true), (2, true)])
    );
    assert!(bench.pauses.borrow().is_empty());
}

#[test]
fn a_relay_that_never_gives_its_status_still_has_its_forger_get_the_flag() {
    let bench = Bench::new("first-start-never");
    bench.init(&by_slot(2)).unwrap();
    bench.api.every(2, &["genesis"]);
    bench.api.unready.borrow_mut().insert(api(1), 1_000);
    bench.start(&StartOptions::default()).unwrap();
    assert_eq!(
        forger_starts(&bench.ops.calls()),
        flagged(&[(1, true), (2, true)])
    );
}

#[test]
fn a_relay_that_is_behind_its_peers_still_has_its_forger_get_the_flag() {
    let bench = Bench::new("first-start-behind");
    bench.init(&by_slot(2)).unwrap();
    bench.api.every(2, &["genesis"]);
    bench.api.behind.set(40);
    bench.start(&StartOptions::default()).unwrap();
    assert_eq!(
        forger_starts(&bench.ops.calls()),
        flagged(&[(1, true), (2, true)])
    );
}

#[test]
fn a_forger_with_records_by_validator_gets_the_flag_and_one_with_a_record_of_another_layout_none() {
    let bench = Bench::new("first-start-record");
    bench.init(&by_slot(3)).unwrap();
    bench.api.every(3, &["genesis"]);
    // A record file of the by-validator layout for node 2, a file of an earlier layout for node 3.
    let forger = bench
        .root
        .join("node2/data/forger/signing-record-by-validator");
    fs::create_dir_all(&forger).unwrap();
    fs::write(forger.join("aa.json"), "{}").unwrap();
    let earlier = bench.root.join("node3/data/forger");
    fs::create_dir_all(&earlier).unwrap();
    fs::write(earlier.join("signing-record.json"), "{}").unwrap();
    bench.start(&StartOptions::default()).unwrap();
    assert_eq!(
        forger_starts(&bench.ops.calls()),
        flagged(&[(1, true), (2, true), (3, false)])
    );
}

#[test]
fn only_files_in_the_directory_of_the_records_by_validator_keep_the_flag() {
    let bench = Bench::new("first-start-empty-record");
    bench.init(&by_slot(5)).unwrap();
    bench.api.every(5, &["genesis"]);
    // The records by validator are files in their directory; the forger judges each of them.
    // Anything else in the forger's directory, or a directory or a link among the records, is not
    // guessed about.
    let forger = |k: u32| bench.root.join(format!("node{k}/data/forger"));
    let records = |k: u32| forger(k).join("signing-record-by-validator");
    for k in 1..=5 {
        fs::create_dir_all(records(k)).unwrap();
    }
    fs::create_dir_all(forger(2).join("other")).unwrap();
    fs::write(records(3).join("aa.json.tmp"), "").unwrap();
    fs::create_dir_all(records(4).join("aa.json")).unwrap();
    std::os::unix::fs::symlink(records(3).join("aa.json.tmp"), records(5).join("aa.json")).unwrap();
    bench.start(&StartOptions::default()).unwrap();
    assert_eq!(
        forger_starts(&bench.ops.calls()),
        flagged(&[(1, true), (2, false), (3, true), (4, false), (5, false)])
    );
}

#[test]
fn a_start_that_does_not_wait_for_the_relays_passes_the_flag_too() {
    let bench = Bench::new("first-start-no-wait");
    bench.init(&by_slot(2)).unwrap();
    bench.api.every(2, &["genesis"]);
    let quick = StartOptions {
        no_wait: true,
        ..StartOptions::default()
    };
    bench.start(&quick).unwrap();
    assert_eq!(
        forger_starts(&bench.ops.calls()),
        flagged(&[(1, true), (2, true)])
    );
}

#[test]
fn a_restarted_forger_of_a_devnet_by_slot_gets_the_flag() {
    let bench = Bench::new("first-start-restart");
    bench.init(&by_slot(2)).unwrap();
    bench.api.every(2, &["genesis", "b2"]);
    bench.start(&StartOptions::default()).unwrap();
    bench.ops.calls();
    bench
        .with(|tools| devnet::restart_node(&bench.root, 2, None, false, tools))
        .unwrap();
    assert_eq!(
        bench.ops.calls(),
        [
            "stop node2-devnet-forger".to_owned(),
            "stop node2-devnet-relay".to_owned(),
            "start node2-devnet-relay".to_owned(),
            format!("start node2-devnet-forger {FIRST_START}"),
        ]
    );
}

#[test]
fn the_one_process_of_a_core_devnet_by_slot_that_never_ran_gets_the_flag() {
    let bench = Bench::new("first-start-core");
    bench
        .init(&InitOptions {
            rounds_by_slot: true,
            ..core(2, 0)
        })
        .unwrap();
    bench.api.every(2, &["genesis"]);
    bench.start(&StartOptions::default()).unwrap();
    assert_eq!(
        bench.ops.calls(),
        [
            format!("start node1-devnet-core {FIRST_START}"),
            format!("start node2-devnet-core {FIRST_START}"),
        ]
    );
}

#[test]
fn a_core_node_gets_the_flag_at_every_start_unless_it_holds_a_record_of_another_layout() {
    let bench = Bench::new("first-start-core-not");
    bench
        .init(&InitOptions {
            rounds_by_slot: true,
            ..core(3, 0)
        })
        .unwrap();
    bench.api.every(3, &["genesis"]);
    // A record file of an earlier layout: that node alone starts plain.
    let record = bench.root.join("node2/data/forger");
    fs::create_dir_all(&record).unwrap();
    fs::write(record.join("signing-record.json"), "{}").unwrap();
    let flags = [
        format!("start node1-devnet-core {FIRST_START}"),
        "start node2-devnet-core".to_owned(),
        format!("start node3-devnet-core {FIRST_START}"),
    ];
    bench.start(&StartOptions::default()).unwrap();
    assert_eq!(bench.ops.calls(), flags);
    let all = NodeSelection::default();
    bench
        .with(|tools| devnet::stop(&bench.root, &all, false, tools))
        .unwrap();
    bench.ops.calls();
    // A devnet that ran (a node has a chain store) is started with the flag again.
    let store = bench.root.join("node1/data/database");
    fs::create_dir_all(&store).unwrap();
    fs::write(store.join("blockchain.db"), "").unwrap();
    bench.start(&StartOptions::default()).unwrap();
    assert_eq!(bench.ops.calls(), flags);
    bench
        .with(|tools| devnet::stop(&bench.root, &all, false, tools))
        .unwrap();
    bench.ops.calls();
    // The nodes started one by one, the first one running when the next starts: each gets it.
    for k in [1, 3] {
        bench
            .with(|tools| devnet::start_node(&bench.root, k, None, tools))
            .unwrap();
    }
    assert_eq!(bench.ops.calls(), [flags[0].clone(), flags[2].clone()]);
}

/// The options of `node`'s p2p entry in its relay profile.
fn p2p_options(bench: &Bench, node: u32) -> Value {
    let app: Value =
        serde_json::from_str(&bench.file(&format!("node{node}/config/app.json"))).unwrap();
    let plugins = app["relay"]["plugins"].as_array().unwrap();
    let p2p = plugins
        .iter()
        .find(|p| p["package"] == "heartwood-p2p")
        .unwrap();
    p2p["options"].clone()
}

fn node_options(texts: &[&str]) -> InitOptions {
    InitOptions {
        node_options: texts.iter().map(|text| text.parse().unwrap()).collect(),
        relays: 1,
        ..options(2)
    }
}

#[test]
fn a_node_option_is_written_into_the_p2p_entry_of_every_node_or_of_the_node_it_names() {
    let bench = Bench::new("node-options");
    let plain = bench
        .init(&InitOptions {
            relays: 1,
            ..options(2)
        })
        .unwrap();
    let before: Vec<Value> = (1..=3).map(|k| p2p_options(&bench, k)).collect();
    assert!(!bench.file("devnet.json").contains("nodeOptions"));
    let named = node_options(&[
        "p2p.minimumNetworkReach=3",
        "3:p2p.rateLimit=7",
        "p2p.server.banSeconds=5",
        "2:p2p.networkStart=true",
    ]);
    let made = bench
        .with(|tools| {
            devnet::init(
                &bench.root,
                &InitOptions {
                    force: true,
                    ..named.clone()
                },
                &bench.chain,
                tools,
            )
        })
        .unwrap();
    assert_eq!(made.node_options, named.node_options);
    for (k, want) in [
        (
            1,
            json!({ "minimumNetworkReach": 3, "server": { "banSeconds": 5 } }),
        ),
        (
            2,
            json!({ "minimumNetworkReach": 3, "server": { "banSeconds": 5 }, "networkStart": true }),
        ),
        (
            3,
            json!({ "minimumNetworkReach": 3, "server": { "banSeconds": 5 }, "rateLimit": 7 }),
        ),
    ] {
        let mut got = p2p_options(&bench, k);
        // What the devnet wrote before is still there, and nothing else is added.
        let own = before[usize::try_from(k).unwrap() - 1].clone();
        for (key, value) in own.as_object().unwrap() {
            assert_eq!(
                got.as_object_mut().unwrap().remove(key).as_ref(),
                Some(value),
                "{key}"
            );
        }
        assert_eq!(got, want, "node {k}");
    }
    // The node's own loader reads the entry, and the manifest records the options.
    let config = made.node(2).unwrap().paths().config;
    let app =
        heartwood_kernel::config::app::load(&config, heartwood_kernel::config::app::Role::Relay)
            .unwrap();
    let p2p = app
        .plugins
        .iter()
        .find(|entry| entry.package == "heartwood-p2p")
        .unwrap();
    assert_eq!(p2p.options.pointer("/networkStart"), Some(&json!(true)));
    assert_eq!(Manifest::read(&bench.root).unwrap(), made);
    let text = bench.file("devnet.json");
    assert!(text.contains("\"nodeOptions\""));
    assert!(text.contains("3:p2p.rateLimit=7"));
    drop(plain);
}

#[test]
fn the_deny_file_option_is_written_into_the_devnet_block() {
    let bench = Bench::new("node-options-deny-file");
    let deny = bench.root.join("node2/partition.deny");
    let text = format!("2:p2p.devnet.denyFile={}", json!(deny.to_str().unwrap()));
    let made = bench.init(&node_options(&[&text])).unwrap();
    let devnet = p2p_options(&bench, 2)["devnet"].clone();
    let address = made.node(2).unwrap().address.to_string();
    assert_eq!(
        devnet,
        json!({ "addressing": "alias", "address": address, "denyFile": deny.to_str().unwrap() })
    );
    // The other nodes have no deny file.
    for k in [1, 3] {
        assert_eq!(
            p2p_options(&bench, k)["devnet"].get("denyFile"),
            None,
            "node {k}"
        );
    }
    assert!(bench.file("devnet.json").contains("2:p2p.devnet.denyFile="));
    // A relative path is refused before anything is written.
    drop(bench);
    let again = Bench::new("node-options-deny-file-relative");
    let refused = again.init(&node_options(&["2:p2p.devnet.denyFile=\"partition.deny\""]));
    assert!(
        matches!(&refused, Err(DevnetError::Guard(_))),
        "{refused:?}"
    );
    assert_eq!(fs::read_dir(&again.root).unwrap().count(), 0);
}

#[test]
fn a_regeneration_and_a_restamp_keep_the_node_options_and_make_the_same_node_files() {
    let bench = Bench::new("node-options-regenerate");
    let named = node_options(&["p2p.minimumNetworkReach=3", "3:p2p.rateLimit=7"]);
    let made = bench.init(&named).unwrap();
    let files = |bench: &Bench| {
        (1..=3)
            .map(|k| bench.file(&format!("node{k}/config/app.json")))
            .collect::<Vec<_>>()
    };
    let first = files(&bench);
    bench.api.every(3, &["genesis"]);
    bench.clock.set(T0 + 25_000);
    bench.start(&StartOptions::default()).unwrap();
    assert_eq!(
        Manifest::read(&bench.root).unwrap().node_options,
        made.node_options
    );
    assert_eq!(files(&bench), first);
    let again = bench
        .with(|tools| devnet::regenerate(&bench.root, None, tools))
        .unwrap();
    assert_eq!(again.node_options, made.node_options);
    assert_eq!(files(&bench), first);
    assert_eq!(Manifest::read(&bench.root).unwrap(), again);
}

#[test]
fn a_key_the_nodes_do_not_know_a_wrong_value_or_a_node_not_in_the_devnet_is_refused_before_anything_is_written()
 {
    let bench = Bench::new("node-options-refused");
    for texts in [
        &["p2p.finalityConflictDisconnect=true"][..],
        &["p2p.noSuchOption=1"],
        &["p2p.noSuchOption=true"],
        &["p2p.minimumNetworkReach=\"3\""],
        &["4:p2p.rateLimit=7"],
        &["p2p.rateLimit=7", "p2p.rateLimit=8"],
        &[
            "p2p.rateLimit=7",
            "p2p.minimumNetworkReach=1",
            "1:p2p.rateLimit=8",
        ],
    ] {
        let result = bench.init(&node_options(texts));
        assert!(
            matches!(&result, Err(DevnetError::Guard(_))),
            "{texts:?}: {result:?}"
        );
        assert_eq!(fs::read_dir(&bench.root).unwrap().count(), 0, "{texts:?}");
    }
    assert!(bench.ops.calls().is_empty());
    // The refusal names the options that are known.
    let text = bench
        .init(&node_options(&["p2p.noSuchOption=1"]))
        .unwrap_err()
        .to_string();
    assert!(
        text.contains("p2p.noSuchOption") && text.contains("p2p.minimumNetworkReach"),
        "{text}"
    );
}

#[test]
fn no_wait_starts_the_forgers_without_waiting_for_the_relays_apis() {
    let bench = Bench::new("no-wait");
    bench.init(&options(2)).unwrap();
    // No relay's API answers.
    let quick = StartOptions {
        no_wait: true,
        ..StartOptions::default()
    };
    bench.start(&quick).unwrap();
    let started = [
        "node1-devnet-relay",
        "node2-devnet-relay",
        "node1-devnet-forger",
        "node2-devnet-forger",
    ];
    let calls: Vec<String> = started.iter().map(|name| format!("start {name}")).collect();
    assert_eq!(bench.ops.calls(), calls);
    assert!(bench.pauses.borrow().is_empty());
    assert_eq!(bench.api.polls.get(), 0);
    // Without the flag, the same devnet waits and gives up.
    let all = NodeSelection::default();
    bench
        .with(|tools| devnet::stop(&bench.root, &all, false, tools))
        .unwrap();
    bench.ops.calls();
    let timeout = bench.start(&StartOptions::default());
    assert!(
        matches!(timeout, Err(DevnetError::Timeout { seconds: 30, .. })),
        "{timeout:?}"
    );
    assert_eq!(
        bench.ops.calls(),
        ["start node1-devnet-relay", "start node2-devnet-relay"]
    );
}

#[test]
fn node_commands_refuse_roles_the_node_does_not_have() {
    let bench = Bench::new("missing-role");
    bench.init(&core(2, 1)).unwrap();
    for (node, role, roles) in [
        (1, Role::Forger, "core"),
        (2, Role::Relay, "core"),
        (3, Role::Core, "relay"),
    ] {
        for verb in ["start", "stop", "restart"] {
            let result = bench.with(|tools| match verb {
                "start" => devnet::start_node(&bench.root, node, Some(role), tools),
                "stop" => devnet::stop_node(&bench.root, node, Some(role), false, tools),
                _ => devnet::restart_node(&bench.root, node, Some(role), false, tools),
            });
            let error = result.unwrap_err().to_string();
            assert_eq!(
                error,
                format!("node {node} has no {role} role; its roles are {roles}")
            );
            assert!(bench.ops.calls().is_empty());
        }
    }
    drop(bench);
    let split = Bench::new("missing-core-role");
    split
        .init(&InitOptions {
            validators: 1,
            relays: 0,
            ..InitOptions::default()
        })
        .unwrap();
    let error = split.with(|tools| devnet::start_node(&split.root, 1, Some(Role::Core), tools));
    assert_eq!(
        error.unwrap_err().to_string(),
        "node 1 has no core role; its roles are relay and forger"
    );
}
