//! The devnet library against fakes: a chain generator that writes small crypto files, process
//! operations that record every call, and relay APIs scripted per address. Every devnet here uses
//! the loopback block 127.13.0.0/24, and the tests that bind its addresses run one at a time.

#![cfg(feature = "devnet")]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use heartwood_cli::devnet::{
    self, Consistency, Failover, InitOptions, LogStream, Manifest, NodeSelection, Tools,
};
use heartwood_cli::errors::{DevnetError, HttpError, ProcessError};
use heartwood_cli::network::NetworkGenerator;
use heartwood_cli::seams::{
    ApiBlock, ApiNodeStatus, ApiPeer, ChainGenerator, Env, Instance, NodeApi, ProcessOps,
    RelayRead, Role, StatusRow, SupervisedStatus,
};
use heartwood_kernel::ManualClock;
use heartwood_kernel::config::app::Role as AppRole;
use heartwood_primitives::hash::sha256;
use heartwood_primitives::hex;
use serde_json::{Value, json};

/// The address block of this file's devnets.
const PREFIX: [u8; 3] = [127, 13, 0];
/// The clock at `init`: 2026-09-21T10:13:20.000Z.
const T0: i64 = 1_790_158_400_000;

mod devnet_common;
use devnet_common::{FakeChain, epoch, seeds};

static SERIAL: Mutex<()> = Mutex::new(());

/// Run one at a time: the devnets bind the same addresses.
fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// An empty directory for the test `name`.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("devnet-tests")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn ip(k: u8) -> IpAddr {
    IpAddr::from([127, 13, 0, k])
}

fn api(k: u8) -> SocketAddr {
    SocketAddr::new(ip(10 + k), 27669)
}

/// Process operations that record their calls, with the statuses they give.
#[derive(Default)]
struct Ops {
    calls: RefCell<Vec<String>>,
    statuses: RefCell<BTreeMap<String, SupervisedStatus>>,
    envs: RefCell<BTreeMap<String, Env>>,
}

impl Ops {
    fn set(&self, name: &str, status: SupervisedStatus) {
        self.statuses.borrow_mut().insert(name.to_owned(), status);
    }

    fn calls(&self) -> Vec<String> {
        self.calls.take()
    }

    fn running(&self, name: &str) -> bool {
        self.statuses
            .borrow()
            .get(name)
            .is_some_and(|status| status.is_running())
    }
}

impl ProcessOps for Ops {
    fn start(&self, instance: &Instance, env: &Env, args: &[OsString]) -> Result<(), ProcessError> {
        let name = instance.name();
        let extra: String = args
            .iter()
            .map(|a| format!(" {}", a.to_string_lossy()))
            .collect();
        self.calls.borrow_mut().push(format!("start {name}{extra}"));
        if self.running(&name) {
            return Err(ProcessError::AlreadyRunning { name });
        }
        self.envs.borrow_mut().insert(name.clone(), env.clone());
        self.set(&name, SupervisedStatus::Online);
        Ok(())
    }

    fn stop(&self, instance: &Instance) -> Result<(), ProcessError> {
        let name = instance.name();
        self.calls.borrow_mut().push(format!("stop {name}"));
        if !self.running(&name) {
            return Err(ProcessError::NotRunning { name });
        }
        self.set(&name, SupervisedStatus::Stopped);
        Ok(())
    }

    fn kill(&self, instance: &Instance) -> Result<(), ProcessError> {
        let name = instance.name();
        self.calls.borrow_mut().push(format!("kill {name}"));
        self.set(&name, SupervisedStatus::Stopped);
        Ok(())
    }

    fn status(&self, instance: &Instance) -> Result<StatusRow, ProcessError> {
        let name = instance.name();
        let status = self.statuses.borrow().get(&name).copied();
        Ok(StatusRow {
            pid: None,
            name,
            version: "0.1.0".to_owned(),
            status: status.unwrap_or(SupervisedStatus::Stopped),
            uptime: None,
            restarts: 0,
            cpu_percent: None,
            rss_bytes: None,
        })
    }
}

/// Relay APIs scripted per address: each answering relay's chain of block ids, from height 1.
#[derive(Default)]
struct Api {
    chains: RefCell<BTreeMap<SocketAddr, Vec<String>>>,
    /// The polls of `node_status` that fail before the APIs answer.
    silent: Cell<u32>,
    /// The reads of a whole relay (`relay_view`), which `status` makes once per relay.
    views: Cell<u32>,
}

impl Api {
    fn chain(&self, k: u8, ids: &[&str]) {
        let ids = ids.iter().map(|id| (*id).to_owned()).collect();
        self.chains.borrow_mut().insert(api(k), ids);
    }

    fn every(&self, nodes: u8, ids: &[&str]) {
        (1..=nodes).for_each(|k| self.chain(k, ids));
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
        if self.silent.get() > 0 {
            self.silent.set(self.silent.get() - 1);
            return Err(self.down(address));
        }
        let chains = self.chains.borrow();
        let chain = chains.get(&address).ok_or_else(|| self.down(address))?;
        let now = u32::try_from(chain.len()).unwrap();
        Ok(ApiNodeStatus {
            synced: true,
            now,
            blocks_count: 0,
        })
    }

    fn relay_view(&self, address: SocketAddr) -> Result<RelayRead, HttpError> {
        self.views.set(self.views.get() + 1);
        Ok((
            self.node_status(address)?,
            self.last_block(address)?,
            self.peers(address)?,
        ))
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
        let peer = |a: &SocketAddr| ApiPeer {
            node_id: format!("{:0>64}", a.ip()),
            height: None,
        };
        Ok(Some(others.map(peer).collect()))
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
        let serial = serial();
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
        self.with_generator(&self.chain, run)
    }

    fn with_generator<T>(
        &self,
        generator: &dyn ChainGenerator,
        run: impl FnOnce(&Tools<'_>) -> T,
    ) -> T {
        let pause = |time: Duration| self.pauses.borrow_mut().push(time);
        run(&Tools {
            ops: &self.ops,
            api: &self.api,
            clock: &self.clock,
            pause: &pause,
            generator,
            process: &[],
        })
    }

    fn init(&self, options: &InitOptions) -> Result<Manifest, DevnetError> {
        self.with(|tools| devnet::init(&self.root, options, &self.chain, tools))
    }

    fn file(&self, path: &str) -> String {
        fs::read_to_string(self.root.join(path)).unwrap()
    }

    fn all(&self) -> NodeSelection {
        NodeSelection::default()
    }
}

fn options(validators: u32) -> InitOptions {
    InitOptions {
        validators,
        address_prefix: PREFIX,
        ..InitOptions::default()
    }
}

fn mode(bench: &Bench, path: &str) -> u32 {
    let meta = fs::metadata(bench.root.join(path)).unwrap();
    meta.permissions().mode() & 0o777
}

fn names(manifest: &Manifest, k: u32) -> Vec<String> {
    manifest.node(k).unwrap().validators.clone()
}

fn span(from: usize, to: usize) -> Vec<String> {
    (from..=to).map(|i| format!("genesis_{i}")).collect()
}

const NODE3_ENV: &str =
    "# A devnet node, written by `heartwood devnet init`. Keep comments on their own lines.
HEARTWOOD_LOG_LEVEL=info
HEARTWOOD_LOG_LEVEL_FILE=info

HEARTWOOD_P2P_HOST=127.13.0.13
HEARTWOOD_P2P_PORT=27668
HEARTWOOD_P2P_MIN_NETWORK_REACH=1
";

/// The node id of node `k` of a five-validator devnet: that of its first validator's node key.
fn node_id_of(k: usize) -> String {
    let first = [1, 12, 23, 34, 44][k - 1];
    seeds()[first - 1].node_id.clone()
}

/// A file of the devnet as JSON.
fn json_file(bench: &Bench, path: &str) -> Value {
    serde_json::from_str(&bench.file(path)).unwrap()
}

/// Node 3's `peers.json` in a five-node devnet: the other four with their node ids.
fn node3_peers() -> Value {
    let peer = |k: usize| {
        json!({ "ip": format!("127.13.0.{}", 10 + k), "port": 27668,
                                  "nodeId": node_id_of(k) })
    };
    json!({ "list": [peer(1), peer(2), peer(4), peer(5)] })
}

/// Node 3's `app.json` in a five-node devnet.
fn node3_app() -> Value {
    let plugin = |name: &str| json!({ "package": format!("heartwood-{name}") });
    let before = ["logger", "state", "database", "transactions", "pool"].map(plugin);
    let api = json!({ "package": "heartwood-api", "options": {
        "server": { "http": { "host": "127.13.0.13", "port": 27669 } } } });
    let after = [plugin("blockchain"), api];
    let p2p = json!({ "package": "heartwood-p2p", "options": {
        "remoteAccess": ["127.13.0.13"],
        "devnet": { "addressing": "alias", "address": "127.13.0.13" } } });
    let forger = json!({ "package": "heartwood-forger", "options": {
        "relays": [{ "address": "127.13.0.13", "port": 27668, "nodeId": node_id_of(3) }],
        "localAddress": "127.13.0.13" } });
    let relay = [before.to_vec(), vec![p2p], after.to_vec()].concat();
    json!({ "core": { "plugins": [] }, "relay": { "plugins": relay }, "forger": {
        "plugins": [plugin("logger"), plugin("transactions"), forger] } })
}

/// The `validators.json` of a node that holds the validators `from` to `to` (1-based).
fn validators_file(from: usize, to: usize) -> Value {
    let entry = |i: usize| {
        let seeds = &seeds()[i - 1];
        (seeds.address.clone(), seeds.consensus.clone())
    };
    let listed: Vec<(String, String)> = (from..=to).map(entry).collect();
    json!(listed)
}

/// What `validators.json` of `path` lists, as (address, consensus seed) pairs.
fn listed_validators(bench: &Bench, path: &str) -> Value {
    let file = json_file(bench, path);
    assert_eq!(file["format"], "heartwood-validator-keys/1");
    let pairs: Vec<(String, String)> = file["validators"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            (
                v["address"].as_str().unwrap().to_owned(),
                v["consensus"]["seed"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    json!(pairs)
}

#[test]
fn init_writes_five_validators_with_the_split_the_files_and_the_manifest() {
    let bench = Bench::new("five");
    let manifest = bench.init(&options(5)).unwrap();
    let sizes: Vec<usize> = manifest
        .nodes
        .iter()
        .map(|node| node.validators.len())
        .collect();
    assert_eq!(sizes, [11, 11, 11, 10, 10]);
    assert_eq!(names(&manifest, 1), span(1, 11));
    assert_eq!(names(&manifest, 3), span(23, 33));
    assert_eq!(names(&manifest, 5), span(44, 53));
    let node3 = manifest.node(3).unwrap();
    assert_eq!(
        (node3.address, node3.forger_address),
        (ip(13), Some(ip(13)))
    );
    assert_eq!(node3.dir, bench.root.join("node3"));
    assert_eq!(bench.file("node3/config/.env"), NODE3_ENV);
    assert_eq!(json_file(&bench, "node3/config/app.json"), node3_app());
    assert_eq!(json_file(&bench, "node3/config/peers.json"), node3_peers());
    let config = "{\n    \"token\": \"node3\",\n    \"network\": \"devnet\"\n}\n";
    assert_eq!(bench.file("node3/config/config.json"), config);
    assert_eq!(
        listed_validators(&bench, "node3/config/validators.json"),
        validators_file(23, 33)
    );
    assert_eq!(mode(&bench, "node3/config/validators.json"), 0o600);
    // The node key is the first hosted validator's node seed, and the manifest names its id.
    let key = json_file(&bench, "node3/config/node-key.json");
    assert_eq!(key["format"], "heartwood-node-key/1");
    assert_eq!(key["seed"], seeds()[22].node);
    assert_eq!(node3.node_id, node_id_of(3));
    assert_eq!(mode(&bench, "node3/config/node-key.json"), 0o600);
    for dir in ["data", "cache", "log", "temp", "config"] {
        assert_eq!(mode(&bench, &format!("node5/{dir}")), 0o700, "{dir}");
    }
    // The crypto files are copies, and the manifest holds their hashes.
    for (name, hash) in &manifest.crypto_hashes {
        let genesis = fs::read(bench.root.join("genesis/crypto").join(name)).unwrap();
        assert_eq!(
            fs::read(bench.root.join("node4/config/crypto").join(name)).unwrap(),
            genesis
        );
        assert_eq!(*hash, hex::encode(&sha256(&genesis)));
    }
    // Every node holds the build's record beside its crypto directory, as the generator wrote it.
    for node in 1..=5 {
        assert_eq!(
            bench.file(&format!("node{node}/config/genesis-manifest.json")),
            bench.file("genesis/genesis-manifest.json"),
            "node {node}"
        );
    }
    let names: Vec<&str> = manifest
        .crypto_hashes
        .iter()
        .map(|(n, _)| n.as_str())
        .collect();
    assert_eq!(names, devnet::CRYPTO_FILES);
    assert_eq!(manifest.epoch, epoch(T0 + 30_000));
    let network = json_file(&bench, "genesis/crypto/network.json");
    assert_eq!(network["genesisHash"], manifest.genesis_hash.as_str());
    assert_eq!(network["epoch"], manifest.epoch.as_str());
    assert_eq!(bench.file("genesis/crypto/exceptions.json"), "{}\n");
    assert_eq!(manifest.log_level, "info");
    assert_eq!(manifest.min_network_reach, 1);
    assert_eq!(Manifest::read(&bench.root).unwrap(), manifest);
    let text = bench.file("devnet.json");
    assert!(text.contains("\"addressPrefix\": \"127.13.0\""), "{text}");
    assert!(!bench.root.join("devnet.json.tmp").exists());
}

#[test]
fn init_gives_one_node_every_validator_and_its_own_address_as_its_peer() {
    let bench = Bench::new("one");
    let manifest = bench.init(&options(1)).unwrap();
    assert_eq!(names(&manifest, 1), span(1, 53));
    assert_eq!(
        listed_validators(&bench, "node1/config/validators.json"),
        validators_file(1, 53)
    );
    let peers =
        json!({ "list": [{ "ip": "127.13.0.11", "port": 27668, "nodeId": node_id_of(1) }] });
    assert_eq!(json_file(&bench, "node1/config/peers.json"), peers);
}

#[test]
fn init_lays_out_relay_only_nodes_and_a_failover_forger() {
    let bench = Bench::new("failover");
    let failover = vec!["1:1,6,7".parse::<Failover>().unwrap()];
    let manifest = bench
        .init(&InitOptions {
            relays: 2,
            failover,
            ..options(5)
        })
        .unwrap();
    assert_eq!(manifest.nodes.len(), 7);
    let node1 = manifest.node(1).unwrap();
    assert_eq!(node1.forger_address, Some(ip(111)));
    let hosts: Vec<SocketAddr> = [11, 16, 17].map(|k| SocketAddr::new(ip(k), 27668)).into();
    assert_eq!(node1.forger_hosts, hosts);
    for k in [6, 7] {
        let node = manifest.node(k).unwrap();
        assert_eq!(
            (node.forger_address, node.roles(None)),
            (None, vec![Role::Relay])
        );
        // A relay with no validator has no validator key file, and a node key of its own.
        assert!(
            !bench
                .root
                .join(format!("node{k}/config/validators.json"))
                .exists()
        );
        let key = json_file(&bench, &format!("node{k}/config/node-key.json"));
        assert_eq!(key["format"], "heartwood-node-key/1");
        assert_eq!(node.node_id.len(), 64);
    }
    let app = |k: u32| -> serde_json::Value {
        serde_json::from_str(&bench.file(&format!("node{k}/config/app.json"))).unwrap()
    };
    let access = |k: u32| app(k)["relay"]["plugins"][5]["options"]["remoteAccess"].clone();
    assert_eq!(
        access(1),
        serde_json::json!(["127.13.0.11", "127.13.0.111"])
    );
    assert_eq!(
        access(6),
        serde_json::json!(["127.13.0.16", "127.13.0.111"])
    );
    assert_eq!(
        access(7),
        serde_json::json!(["127.13.0.17", "127.13.0.111"])
    );
    assert_eq!(access(2), serde_json::json!(["127.13.0.12"]));
    let forger = app(1)["forger"]["plugins"][2]["options"].clone();
    assert_eq!(forger["localAddress"], "127.13.0.111");
    let relays = forger["relays"].as_array().unwrap();
    let hosts: Vec<&str> = relays
        .iter()
        .map(|h| h["address"].as_str().unwrap())
        .collect();
    assert_eq!(hosts, ["127.13.0.11", "127.13.0.16", "127.13.0.17"]);
    // Each relay is pinned to the node id its own node key makes.
    let pinned: Vec<&str> = relays
        .iter()
        .map(|h| h["nodeId"].as_str().unwrap())
        .collect();
    let ids: Vec<&str> = [1, 6, 7]
        .iter()
        .map(|k| manifest.node(*k).unwrap().node_id.as_str())
        .collect();
    assert_eq!(pinned, ids);
    assert_ne!(ids[1], ids[2]);
    assert_eq!(Manifest::read(&bench.root).unwrap(), manifest);
    assert!(bench.file("devnet.json").contains("\"1:1,6,7\""));
}

#[test]
fn init_refuses_an_existing_devnet_unless_forced_and_then_stops_it_first() {
    let bench = Bench::new("force");
    bench.init(&options(2)).unwrap();
    let again = bench.init(&options(2));
    assert!(
        matches!(again, Err(DevnetError::Exists { .. })),
        "{again:?}"
    );
    bench
        .ops
        .set("node2-devnet-relay", SupervisedStatus::Online);
    bench
        .ops
        .set("node1-devnet-forger", SupervisedStatus::Online);
    let manifest = bench
        .init(&InitOptions {
            force: true,
            ..options(1)
        })
        .unwrap();
    assert_eq!(
        bench.ops.calls(),
        ["stop node1-devnet-forger", "stop node2-devnet-relay"]
    );
    assert_eq!(manifest.nodes.len(), 1);
    assert!(!bench.root.join("node2").exists());
}

#[test]
fn a_forced_init_leaves_a_devnet_alone_whose_manifest_is_unreadable_while_it_runs() {
    let bench = Bench::new("force-unreadable");
    bench.init(&options(2)).unwrap();
    let run = bench.root.join("node1/data/run");
    fs::create_dir_all(&run).unwrap();
    let held = heartwood_cli::supervisor::signals::take_lock(&run.join("relay.lock"));
    let _held = held.unwrap().expect("the lock is free");
    fs::write(bench.root.join("devnet.json"), "{ not json").unwrap();
    let forced = InitOptions {
        force: true,
        ..options(1)
    };
    let refused = bench.init(&forced);
    assert!(
        matches!(&refused, Err(DevnetError::Manifest { reason, .. }) if reason.contains("node1")),
        "{refused:?}"
    );
    assert!(bench.root.join("node2").exists());
    assert!(bench.root.join("node1/config").exists());
    drop(_held);
    assert_eq!(bench.init(&forced).unwrap().nodes.len(), 1);
}

#[test]
fn the_manifest_that_holds_the_seed_is_private_like_the_keys() {
    let bench = Bench::new("manifest-mode");
    bench.init(&options(1)).unwrap();
    let mode = |path: &str| {
        let meta = fs::metadata(bench.root.join(path)).unwrap();
        meta.permissions().mode() & 0o777
    };
    assert_eq!(mode("devnet.json"), 0o600);
    assert_eq!(mode("node1/config/validators.json"), 0o600);
}

#[test]
fn init_uses_a_directory_that_holds_other_files_but_no_devnet() {
    let bench = Bench::new("other-files");
    fs::write(bench.root.join("notes.txt"), "keep").unwrap();
    bench.init(&options(1)).unwrap();
    assert_eq!(bench.file("notes.txt"), "keep");
}

#[test]
fn init_guards_its_addresses_its_network_and_its_counts() {
    let bench = Bench::new("guards");
    let refused = |options: &InitOptions| bench.init(options).unwrap_err();
    let lan = InitOptions {
        address_prefix: [10, 0, 0],
        ..options(5)
    };
    assert!(matches!(refused(&lan), DevnetError::Guard(text) if text.contains("10.0.0")));
    let loud = InitOptions {
        log_level: "loud\nHEARTWOOD_P2P_HOST=0.0.0.0".to_owned(),
        ..options(5)
    };
    assert!(matches!(refused(&loud), DevnetError::Guard(_)));
    for (validators, relays) in [(0, 0), (54, 0), (53, 48)] {
        let counts = InitOptions {
            relays,
            ..options(validators)
        };
        assert!(
            matches!(refused(&counts), DevnetError::Counts(_)),
            "{validators} {relays}"
        );
    }
    for text in ["6:6", "1:1,9", "1:1,1", "1:"] {
        let failover = vec![text.parse().unwrap_or(Failover {
            node: 1,
            hosts: Vec::new(),
        })];
        let layout = InitOptions {
            relays: 2,
            failover,
            ..options(5)
        };
        assert!(matches!(refused(&layout), DevnetError::Counts(_)), "{text}");
    }
    let twice = vec![
        Failover {
            node: 1,
            hosts: vec![1],
        },
        Failover {
            node: 1,
            hosts: vec![2],
        },
    ];
    assert!(matches!(
        refused(&InitOptions {
            failover: twice,
            ..options(5)
        }),
        DevnetError::Counts(_)
    ));
    // A listener address another process holds.
    let held = TcpListener::bind(SocketAddr::new(ip(12), 27668)).unwrap();
    let taken = refused(&options(5));
    assert!(
        matches!(taken, DevnetError::Address { address, .. } if address == held.local_addr().unwrap())
    );
    drop(held);
    // A chain whose network is not named devnet: refused, and nothing is left behind.
    let chain = FakeChain::new("testnet");
    let named = bench.with(|tools| devnet::init(&bench.root, &options(5), &chain, tools));
    assert!(matches!(named, Err(DevnetError::Guard(text)) if text.contains("testnet")));
    assert_eq!(fs::read_dir(&bench.root).unwrap().count(), 0);
    assert!(bench.ops.calls().is_empty());
}

#[test]
fn the_chain_options_are_refused_with_nothing_written_when_the_chain_is_no_development_network() {
    // Each option of `init` that shapes the chain, alone and together, over a generator whose
    // chain is named for a public network: refused, and nothing is left behind.
    let bench = Bench::new("options-public");
    let shaped = [
        InitOptions {
            rounds_by_slot: true,
            ..options(5)
        },
        split_options(&[17, 10, 9, 9, 8]),
        InitOptions {
            donation_validators: Some([51, 52]),
            ..options(5)
        },
        InitOptions {
            rounds_by_slot: true,
            donation_validators: Some([51, 52]),
            ..split_options(&[17, 10, 9, 9, 8])
        },
        InitOptions {
            rounds_by_slot: true,
            fields_from: true,
            ..options(5)
        },
        InitOptions {
            rounds_by_slot: true,
            fields_from: true,
            donation_validators: Some([51, 52]),
            ..split_options(&[17, 10, 9, 9, 8])
        },
        InitOptions {
            milestone_entries: vec![step_entry()],
            ..options(5)
        },
        InitOptions {
            milestone_entries: vec![step_entry()],
            donation_validators: Some([51, 52]),
            ..split_options(&[17, 10, 9, 9, 8])
        },
        InitOptions {
            node_options: vec!["p2p.minimumNetworkReach=3".parse().unwrap()],
            ..options(5)
        },
        first_entry_options(),
        InitOptions {
            fields_from: true,
            donation_validators: Some([51, 52]),
            ..first_entry_options()
        },
    ];
    for network in ["mainnet", "testnet", "iceroot-mainnet", "iceroot-testnet"] {
        let chain = FakeChain::new(network);
        for named in &shaped {
            let result = bench.with(|tools| devnet::init(&bench.root, named, &chain, tools));
            assert!(
                matches!(&result, Err(DevnetError::Guard(text)) if text.contains(network)),
                "{network}: {result:?}"
            );
            assert_eq!(fs::read_dir(&bench.root).unwrap().count(), 0, "{network}");
            assert!(bench.ops.calls().is_empty());
        }
    }
}

#[test]
fn start_makes_the_chain_again_for_a_near_epoch_and_removes_the_signing_records() {
    let bench = Bench::new("restamp");
    let before = bench.init(&options(5)).unwrap();
    bench.api.every(5, &["genesis"]);
    let record = bench.root.join("node2/data/forger/signing-record.json");
    let key_file = bench
        .root
        .join("node2/data/forger/signing-record/02aa.json");
    fs::create_dir_all(key_file.parent().unwrap()).unwrap();
    fs::write(&record, "{}").unwrap();
    fs::write(&key_file, "{}").unwrap();
    let node_key = bench.file("node2/config/node-key.json");
    // 25 s before the epoch: kept.
    bench.clock.set(T0 + 5_000);
    bench
        .with(|tools| devnet::start(&bench.root, &bench.all(), tools))
        .unwrap();
    assert_eq!(Manifest::read(&bench.root).unwrap(), before);
    assert!(record.exists() && key_file.exists());
    assert_eq!(bench.chain.calls.borrow().len(), 1);
    bench
        .with(|tools| devnet::stop(&bench.root, &bench.all(), false, tools))
        .unwrap();
    // 5 s before the epoch, nothing running and no store: the chain is made again with an epoch
    // 30 s after now. The epoch is part of the genesis, so the genesis hash changes with it.
    bench.clock.set(T0 + 25_000);
    bench
        .with(|tools| devnet::start(&bench.root, &bench.all(), tools))
        .unwrap();
    let after = Manifest::read(&bench.root).unwrap();
    assert_eq!(after.epoch, epoch(T0 + 55_000));
    assert_ne!(after.genesis_hash, before.genesis_hash);
    let calls = bench.chain.calls.borrow().clone();
    assert_eq!(calls.len(), 2);
    // The second call overwrites the first chain's files, with the seed and the nonce the first
    // call had: the same devnet, another epoch.
    assert_eq!(calls[1], (true, calls[0].1.clone(), calls[0].2.clone()));
    assert!(!record.parent().unwrap().exists());
    let network = bench.file("genesis/crypto/network.json");
    assert!(network.contains(&epoch(T0 + 55_000)));
    assert!(network.contains(&after.genesis_hash));
    for node in 1..=5 {
        // The re-stamp replaces the build's record in every node with the new chain's.
        assert_eq!(
            bench.file(&format!("node{node}/config/genesis-manifest.json")),
            bench.file("genesis/genesis-manifest.json"),
            "{node} genesis-manifest.json"
        );
        assert!(
            bench
                .file(&format!("node{node}/config/genesis-manifest.json"))
                .contains(&after.genesis_hash),
            "{node}"
        );
        for name in devnet::CRYPTO_FILES {
            let own = bench.file(&format!("node{node}/config/crypto/{name}"));
            assert_eq!(
                own,
                bench.file(&format!("genesis/crypto/{name}")),
                "{node} {name}"
            );
        }
    }
    let hashes: Vec<String> = devnet::CRYPTO_FILES
        .iter()
        .map(|name| {
            hex::encode(&sha256(
                bench.file(&format!("genesis/crypto/{name}")).as_bytes(),
            ))
        })
        .collect();
    let recorded: Vec<&str> = after
        .crypto_hashes
        .iter()
        .map(|(_, h)| h.as_str())
        .collect();
    assert_eq!(recorded, hashes);
    // The node keys and the layout stay.
    assert_eq!(bench.file("node2/config/node-key.json"), node_key);
    assert_eq!(after.nodes, before.nodes);
    bench
        .with(|tools| devnet::stop(&bench.root, &bench.all(), false, tools))
        .unwrap();
    // Past the epoch, but a node has a chain store: kept.
    bench.clock.set(T0 + 600_000);
    let store = bench.root.join("node4/data/database/blockchain.db");
    fs::create_dir_all(store.parent().unwrap()).unwrap();
    fs::write(&store, "").unwrap();
    bench
        .with(|tools| devnet::start(&bench.root, &bench.all(), tools))
        .unwrap();
    assert_eq!(Manifest::read(&bench.root).unwrap(), after);
    // Past the epoch, no store, but a node runs: kept.
    fs::remove_file(&store).unwrap();
    bench
        .with(|tools| devnet::stop_node(&bench.root, 3, None, false, tools))
        .unwrap();
    bench
        .with(|tools| devnet::start_node(&bench.root, 3, None, tools))
        .unwrap();
    assert_eq!(Manifest::read(&bench.root).unwrap(), after);
    assert_eq!(bench.chain.calls.borrow().len(), 2);
}

#[test]
fn keep_epoch_never_makes_the_chain_again() {
    let bench = Bench::new("keep-epoch");
    let before = bench.init(&options(2)).unwrap();
    bench.api.every(2, &["genesis"]);
    bench.clock.set(T0 + 600_000);
    let keep = devnet::StartOptions {
        keep_epoch: true,
        no_wait: false,
    };
    bench
        .with(|tools| devnet::start_with(&bench.root, &bench.all(), &keep, tools))
        .unwrap();
    assert_eq!(Manifest::read(&bench.root).unwrap(), before);
    assert_eq!(bench.chain.calls.borrow().len(), 1);
}

#[test]
fn regenerate_stops_the_devnet_and_makes_the_same_layout_with_a_new_chain() {
    let bench = Bench::new("regenerate");
    let failover = vec!["1:1,6".parse::<Failover>().unwrap()];
    let before = bench
        .init(&InitOptions {
            relays: 1,
            failover,
            min_network_reach: 3,
            log_level: "debug".to_owned(),
            core: false,
            ..options(5)
        })
        .unwrap();
    bench
        .ops
        .set("node2-devnet-relay", SupervisedStatus::Online);
    bench
        .ops
        .set("node2-devnet-forger", SupervisedStatus::Online);
    let data = bench.root.join("node2/data/database");
    fs::create_dir_all(&data).unwrap();
    bench.clock.set(T0 + 100_000);
    let after = bench
        .with(|tools| devnet::regenerate(&bench.root, None, tools))
        .unwrap();
    // Stopped first, forgers before relays; nothing of the old devnet is left.
    assert_eq!(
        bench.ops.calls(),
        ["stop node2-devnet-forger", "stop node2-devnet-relay"]
    );
    assert!(!data.exists());
    // The layout and the settings are the manifest's; the chain has its epoch from the clock.
    assert_eq!(after.nodes, before.nodes);
    assert_eq!(after.failover, before.failover);
    assert_eq!(
        (after.min_network_reach, after.log_level.as_str()),
        (3, "debug")
    );
    assert_eq!(after.epoch, epoch(T0 + 130_000));
    assert_ne!(after.genesis_hash, before.genesis_hash);
    assert_eq!(Manifest::read(&bench.root).unwrap(), after);
    assert!(
        bench
            .file("node3/config/.env")
            .contains("HEARTWOOD_P2P_MIN_NETWORK_REACH=3")
    );
    // Another seed names another ceremony.
    let named = bench
        .with(|tools| devnet::regenerate(&bench.root, Some("again"), tools))
        .unwrap();
    assert_eq!(named.seed, "again");
    let calls = bench.chain.calls.borrow().clone();
    assert_eq!(calls.last().unwrap().1, "again");
    assert_ne!(calls[0].2, calls[calls.len() - 1].2);
    assert!(
        matches!(
            bench.with(|tools| devnet::regenerate(&bench.root.join("nowhere"), None, tools)),
            Err(DevnetError::Manifest { .. })
        ),
        "a directory that holds no devnet is refused"
    );
}

#[test]
fn a_default_devnet_records_no_donation_validators() {
    let bench = Bench::new("donations-default");
    let manifest = bench.init(&options(5)).unwrap();
    assert_eq!(manifest.donation_validators, None);
    assert!(!bench.file("devnet.json").contains("donationValidators"));
    assert_eq!(bench.chain.donations.borrow().clone(), [None]);
    assert_eq!(Manifest::read(&bench.root).unwrap(), manifest);
}

#[test]
fn named_donation_validators_reach_the_generator_the_manifest_the_restamp_and_the_regeneration() {
    let bench = Bench::new("donations-named");
    let named = InitOptions {
        donation_validators: Some([51, 52]),
        ..options(5)
    };
    let before = bench.init(&named).unwrap();
    assert_eq!(before.donation_validators, Some([51, 52]));
    assert_eq!(
        json_file(&bench, "devnet.json")["donationValidators"],
        json!([51, 52])
    );
    assert_eq!(Manifest::read(&bench.root).unwrap(), before);
    // A start that makes the chain again keeps the recipients.
    bench.api.every(5, &["genesis"]);
    bench.clock.set(T0 + 25_000);
    bench
        .with(|tools| devnet::start(&bench.root, &bench.all(), tools))
        .unwrap();
    let after = Manifest::read(&bench.root).unwrap();
    assert_ne!(after.genesis_hash, before.genesis_hash);
    assert_eq!(after.donation_validators, Some([51, 52]));
    // So does a regeneration, with another seed too.
    bench.clock.set(T0 + 100_000);
    let again = bench
        .with(|tools| devnet::regenerate(&bench.root, Some("another"), tools))
        .unwrap();
    assert_eq!(again.donation_validators, Some([51, 52]));
    assert_eq!(Manifest::read(&bench.root).unwrap(), again);
    let seen = bench.chain.donations.borrow().clone();
    assert_eq!(seen, vec![Some([51, 52]); 3]);
}

#[test]
fn a_pair_of_donation_validators_that_repeats_or_names_no_validator_is_refused_before_anything_is_written()
 {
    let bench = Bench::new("donations-bad");
    for pair in [[3, 3], [0, 53], [53, 0], [u32::MAX, 1]] {
        let refused = bench.init(&InitOptions {
            donation_validators: Some(pair),
            ..options(5)
        });
        assert!(
            matches!(&refused, Err(DevnetError::Guard(text)) if text.contains("donation validators")),
            "{pair:?}: {refused:?}"
        );
    }
    assert!(bench.chain.donations.borrow().is_empty());
    assert!(!bench.root.join("devnet.json").exists());
    assert!(bench.ops.calls().is_empty());
}

#[test]
fn a_default_devnet_records_no_rounds_by_slot() {
    let bench = Bench::new("by-slot-default");
    let manifest = bench.init(&options(5)).unwrap();
    assert!(!manifest.rounds_by_slot);
    assert!(!bench.file("devnet.json").contains("roundsBySlot"));
    assert_eq!(bench.chain.by_slot.borrow().clone(), [false]);
    assert_eq!(Manifest::read(&bench.root).unwrap(), manifest);
}

#[test]
fn rounds_by_slot_reaches_the_generator_the_manifest_the_restamp_and_the_regeneration() {
    let bench = Bench::new("by-slot-named");
    let named = InitOptions {
        rounds_by_slot: true,
        ..options(5)
    };
    let before = bench.init(&named).unwrap();
    assert!(before.rounds_by_slot);
    assert_eq!(
        json_file(&bench, "devnet.json")["roundsBySlot"],
        json!(true)
    );
    assert_eq!(Manifest::read(&bench.root).unwrap(), before);
    // A start that makes the chain again keeps the switch.
    bench.api.every(5, &["genesis"]);
    bench.clock.set(T0 + 25_000);
    bench
        .with(|tools| devnet::start(&bench.root, &bench.all(), tools))
        .unwrap();
    let after = Manifest::read(&bench.root).unwrap();
    assert_ne!(after.genesis_hash, before.genesis_hash);
    assert!(after.rounds_by_slot);
    // So does a regeneration, with another seed too.
    bench.clock.set(T0 + 100_000);
    let again = bench
        .with(|tools| devnet::regenerate(&bench.root, Some("another"), tools))
        .unwrap();
    assert!(again.rounds_by_slot);
    assert_eq!(Manifest::read(&bench.root).unwrap(), again);
    assert_eq!(bench.chain.by_slot.borrow().clone(), [true, true, true]);
}

fn lifted_options() -> InitOptions {
    InitOptions {
        rounds_by_slot: true,
        fields_from: true,
        ..options(5)
    }
}

#[test]
fn a_devnet_without_the_fields_option_records_none_by_height_or_by_slot() {
    for (name, named) in [
        ("fields-default", options(5)),
        (
            "fields-by-slot",
            InitOptions {
                rounds_by_slot: true,
                ..options(5)
            },
        ),
    ] {
        let bench = Bench::new(name);
        let manifest = bench.init(&named).unwrap();
        assert!(!manifest.fields_from);
        assert!(!bench.file("devnet.json").contains("fieldsFrom"));
        assert_eq!(bench.chain.fields_from.borrow().clone(), [false]);
        assert_eq!(Manifest::read(&bench.root).unwrap(), manifest);
    }
}

#[test]
fn fields_from_reaches_the_generator_the_manifest_the_restamp_and_the_regeneration() {
    let bench = Bench::new("fields-named");
    let before = bench.init(&lifted_options()).unwrap();
    assert!(before.rounds_by_slot && before.fields_from);
    let recorded = json_file(&bench, "devnet.json");
    assert_eq!(recorded["fieldsFrom"], json!(true));
    assert_eq!(recorded["roundsBySlot"], json!(true));
    assert_eq!(Manifest::read(&bench.root).unwrap(), before);
    // A start that makes the chain again keeps the switch.
    bench.api.every(5, &["genesis"]);
    bench.clock.set(T0 + 25_000);
    bench
        .with(|tools| devnet::start(&bench.root, &bench.all(), tools))
        .unwrap();
    let after = Manifest::read(&bench.root).unwrap();
    assert_ne!(after.genesis_hash, before.genesis_hash);
    assert!(after.rounds_by_slot && after.fields_from);
    // So does a regeneration, with another seed too.
    bench.clock.set(T0 + 100_000);
    let again = bench
        .with(|tools| devnet::regenerate(&bench.root, Some("another"), tools))
        .unwrap();
    assert!(again.rounds_by_slot && again.fields_from);
    assert_eq!(Manifest::read(&bench.root).unwrap(), again);
    assert_eq!(bench.chain.fields_from.borrow().clone(), [true, true, true]);
}

#[test]
fn fields_from_without_rounds_by_slot_is_refused_before_anything_is_written() {
    let bench = Bench::new("fields-no-slot");
    let named = InitOptions {
        fields_from: true,
        ..options(5)
    };
    for generator in [
        &FakeChain::new("devnet") as &dyn ChainGenerator,
        &NetworkGenerator,
    ] {
        let result = bench.with_generator(generator, |tools| {
            devnet::init(&bench.root, &named, generator, tools)
        });
        assert!(
            matches!(&result, Err(DevnetError::Guard(text)) if text.contains("--rounds-by-slot")),
            "{result:?}"
        );
        assert_eq!(fs::read_dir(&bench.root).unwrap().count(), 0);
    }
    assert!(bench.ops.calls().is_empty());
}

#[test]
fn a_milestone_entry_with_fields_from_on_a_chain_by_slot_is_written_and_loads() {
    let named = InitOptions {
        milestone_entries: vec![step_entry()],
        ..lifted_options()
    };
    let made = made_over_the_real_generator("fields-entry", &named);
    assert_eq!(made.manifest.milestone_entries, vec![step_entry()]);
    assert!(made.manifest.rounds_by_slot);
    assert!(made.manifest.fields_from);
}

#[test]
fn a_devnet_with_fields_from_over_the_real_generator_loads_and_a_regeneration_makes_the_same_chain()
{
    let bench = Bench::new("fields-real");
    let before = bench
        .with_generator(&NetworkGenerator, |tools| {
            devnet::init(&bench.root, &lifted_options(), &NetworkGenerator, tools)
        })
        .unwrap();
    assert!(before.fields_from);
    // Every tree loads with the node's own loader, and the fields are lifted from the first block
    // above the genesis block.
    for node in &before.nodes {
        let config = node.paths().config;
        let loaded = heartwood_kernel::config::crypto::load(&config.join("crypto")).unwrap();
        let params = loaded.milestones.at(1);
        assert_eq!(params.rounds_by_slot, Some(true));
        assert!(params.lifts_finality_fields());
        assert!(loaded.milestones.at(2).lifts_finality_fields());
    }
    let files = [
        "genesis/crypto/milestones.json",
        "genesis/genesis-manifest.json",
        "node1/config/crypto/milestones.json",
        "node5/config/genesis-manifest.json",
        "devnet.json",
    ];
    let read = |bench: &Bench| files.map(|path| bench.file(path));
    let first = read(&bench);
    assert!(first[0].contains("\"finality.fieldsFrom\": true"));
    assert!(first[0].contains("\"finality.roundsBySlot\": true"));
    // The clock has not moved: the regenerated chain has the epoch of the first, so the same
    // milestone bytes and the same genesis.
    let again = bench
        .with_generator(&NetworkGenerator, |tools| {
            devnet::regenerate(&bench.root, None, tools)
        })
        .unwrap();
    assert!(again.fields_from);
    assert_eq!(again.genesis_hash, before.genesis_hash);
    assert_eq!(again.epoch, before.epoch);
    assert_eq!(again.crypto_hashes, before.crypto_hashes);
    assert_eq!(read(&bench), first);
}

/// What a devnet made over the real generator shows: its manifest, the crypto files and the
/// genesis manifest of the chain and of nodes 1 and 5, as text.
struct Made {
    manifest: Manifest,
    files: BTreeMap<String, String>,
    /// The account addresses each node's `validators.json` lists, by node.
    listed: Vec<Vec<String>>,
}

/// A devnet of five validators over the real network generator in a bench of its own, which is
/// gone when this returns (a bench holds the lock of the loopback block).
fn made_over_the_real_generator(name: &str, named: &InitOptions) -> Made {
    let bench = Bench::new(name);
    let manifest = bench
        .with_generator(&NetworkGenerator, |tools| {
            devnet::init(&bench.root, named, &NetworkGenerator, tools)
        })
        .unwrap();
    let mut files = BTreeMap::new();
    for dir in ["genesis", "node1/config", "node5/config"] {
        for file in [
            "network.json",
            "milestones.json",
            "genesisBlock.json",
            "exceptions.json",
        ] {
            let path = format!("{dir}/crypto/{file}");
            files.insert(path.clone(), bench.file(&path));
        }
        let path = format!("{dir}/genesis-manifest.json");
        files.insert(path.clone(), bench.file(&path));
    }
    // The node's own loaders read every tree, and the milestones show the chain's counting.
    for node in &manifest.nodes {
        let config = node.paths().config;
        let loaded = heartwood_kernel::config::crypto::load(&config.join("crypto")).unwrap();
        assert_eq!(loaded.network.name, "devnet");
        let params = loaded.milestones.at(1);
        assert_eq!(params.rounds_by_slot, named.rounds_by_slot.then_some(true));
    }
    let listed = manifest
        .nodes
        .iter()
        .map(|node| {
            let file = json_file(
                &bench,
                &format!("node{}/config/validators.json", node.index),
            );
            let entries = file["validators"].as_array().unwrap();
            let address = |entry: &Value| entry["address"].as_str().unwrap().to_owned();
            entries.iter().map(address).collect()
        })
        .collect();
    Made {
        manifest,
        files,
        listed,
    }
}

#[test]
fn a_devnet_by_slot_differs_from_the_default_in_the_milestones_and_the_manifest_only() {
    // Two devnets of one clock, one seed and one epoch: the first by height, the second by slot.
    let by_slot = InitOptions {
        rounds_by_slot: true,
        ..options(5)
    };
    let plain = made_over_the_real_generator("real-default", &options(5));
    let slots = made_over_the_real_generator("real-by-slot", &by_slot);
    assert!(!plain.manifest.rounds_by_slot && slots.manifest.rounds_by_slot);
    // The genesis block does not cover the milestones: the same hash, the same epoch.
    assert_eq!(plain.manifest.genesis_hash, slots.manifest.genesis_hash);
    assert_eq!(plain.manifest.epoch, slots.manifest.epoch);
    // Of every file of the chain and of the nodes, the milestones and the genesis manifest that
    // records them differ and nothing else does.
    let differing: Vec<&str> = plain
        .files
        .iter()
        .filter(|(path, text)| slots.files.get(*path) != Some(*text))
        .map(|(path, _)| path.as_str())
        .collect();
    assert_eq!(
        differing,
        [
            "genesis/crypto/milestones.json",
            "genesis/genesis-manifest.json",
            "node1/config/crypto/milestones.json",
            "node1/config/genesis-manifest.json",
            "node5/config/crypto/milestones.json",
            "node5/config/genesis-manifest.json",
        ]
    );
    for (path, text) in &plain.files {
        if path.ends_with("milestones.json") {
            assert!(!text.contains("roundsBySlot"), "{path}");
            assert!(
                slots.files[path].contains("\"finality.roundsBySlot\": true"),
                "{path}"
            );
        }
    }
    // The hashes the devnet's manifest records differ for the milestones file only.
    let hashes: Vec<&str> = plain
        .manifest
        .crypto_hashes
        .iter()
        .zip(&slots.manifest.crypto_hashes)
        .filter(|(a, b)| a != b)
        .map(|(a, _)| a.0.as_str())
        .collect();
    assert_eq!(hashes, ["milestones.json"]);
    // The layout is the default layout: the same nodes with the same validators and node ids.
    let layout = |made: &Made| {
        let nodes = made.manifest.nodes.iter();
        nodes
            .map(|n| (n.index, n.validators.clone(), n.node_id.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(layout(&plain), layout(&slots));
}

#[test]
fn a_default_devnet_records_no_seat_split_and_deals_the_seats_evenly() {
    let bench = Bench::new("split-default");
    let manifest = bench.init(&options(5)).unwrap();
    assert_eq!(manifest.seat_split, None);
    assert!(!bench.file("devnet.json").contains("seatSplit"));
    let sizes: Vec<usize> = manifest.nodes.iter().map(|n| n.validators.len()).collect();
    assert_eq!(sizes, [11, 11, 11, 10, 10]);
    assert_eq!(Manifest::read(&bench.root).unwrap(), manifest);
}

fn split_options(parts: &[u32]) -> InitOptions {
    InitOptions {
        seat_split: Some(parts.to_vec()),
        ..options(u32::try_from(parts.len()).unwrap())
    }
}

#[test]
fn a_seat_split_deals_the_validators_in_the_genesis_order_and_the_manifest_keeps_it() {
    let bench = Bench::new("split-named");
    let before = bench.init(&split_options(&[17, 10, 9, 9, 8])).unwrap();
    assert_eq!(before.seat_split, Some(vec![17, 10, 9, 9, 8]));
    assert_eq!(
        json_file(&bench, "devnet.json")["seatSplit"],
        json!([17, 10, 9, 9, 8])
    );
    assert_eq!(Manifest::read(&bench.root).unwrap(), before);
    let spans = [(1, 17), (18, 27), (28, 36), (37, 45), (46, 53)];
    for (k, (from, to)) in (1..).zip(spans) {
        assert_eq!(names(&before, k), span(from, to), "node {k}");
        let listed = listed_validators(&bench, &format!("node{k}/config/validators.json"));
        assert_eq!(listed, validators_file(from, to), "node {k}");
        // The node's key is the node seed of the first validator it hosts.
        assert_eq!(
            before.node(k).unwrap().node_id,
            seeds()[from - 1].node_id,
            "node {k}"
        );
    }
    // A start that makes the chain again leaves the layout alone.
    bench.api.every(5, &["genesis"]);
    bench.clock.set(T0 + 25_000);
    bench
        .with(|tools| devnet::start(&bench.root, &bench.all(), tools))
        .unwrap();
    let after = Manifest::read(&bench.root).unwrap();
    assert_ne!(after.genesis_hash, before.genesis_hash);
    assert_eq!(after.seat_split, before.seat_split);
    assert_eq!(after.nodes, before.nodes);
    // A regeneration, with another seed too, makes the same layout.
    bench.clock.set(T0 + 100_000);
    let again = bench
        .with(|tools| devnet::regenerate(&bench.root, Some("another"), tools))
        .unwrap();
    assert_eq!(again.seat_split, Some(vec![17, 10, 9, 9, 8]));
    for (k, (from, to)) in (1..).zip(spans) {
        assert_eq!(names(&again, k), span(from, to), "node {k}");
    }
    assert_eq!(Manifest::read(&bench.root).unwrap(), again);
}

#[test]
fn a_seat_split_serves_other_numbers_of_nodes_and_relay_only_nodes_too() {
    let bench = Bench::new("split-shapes");
    let three = bench.init(&split_options(&[20, 17, 16])).unwrap();
    let sizes: Vec<usize> = three.nodes.iter().map(|n| n.validators.len()).collect();
    assert_eq!(sizes, [20, 17, 16]);
    let one = bench
        .init(&InitOptions {
            force: true,
            ..split_options(&[53])
        })
        .unwrap();
    assert_eq!(names(&one, 1), span(1, 53));
    let relays = bench
        .init(&InitOptions {
            relays: 2,
            force: true,
            ..split_options(&[17, 10, 9, 9, 8])
        })
        .unwrap();
    let sizes: Vec<usize> = relays.nodes.iter().map(|n| n.validators.len()).collect();
    assert_eq!(sizes, [17, 10, 9, 9, 8, 0, 0]);
}

#[test]
fn a_seat_split_that_does_not_add_up_is_refused_before_anything_is_written() {
    let bench = Bench::new("split-bad");
    // Five validator nodes, so a split names five numbers that add up to the 53 seats.
    let splits: [(&str, &[u32]); 8] = [
        ("one number too few", &[17, 10, 9, 17]),
        ("one number too many", &[17, 10, 9, 9, 7, 1]),
        ("a sum below 53", &[17, 10, 9, 9, 7]),
        ("a sum above 53", &[17, 10, 9, 9, 9]),
        ("a node with no seat", &[53, 0, 0, 0, 0]),
        ("a part above 53", &[54, 1, 1, 1, 1]),
        ("parts far above 53", &[u32::MAX, u32::MAX, 1, 1, 1]),
        ("no numbers", &[]),
    ];
    for (what, parts) in splits {
        let case = InitOptions {
            seat_split: Some(parts.to_vec()),
            ..options(5)
        };
        let refused = bench.init(&case);
        assert!(
            matches!(&refused, Err(DevnetError::Counts(text)) if text.contains("seat split")),
            "{what}: {refused:?}"
        );
    }
    assert!(bench.chain.calls.borrow().is_empty());
    assert_eq!(
        fs::read_dir(&bench.root).unwrap().count(),
        0,
        "nothing was written"
    );
    assert!(bench.ops.calls().is_empty());
}

#[test]
fn a_seat_split_over_the_real_generator_changes_the_nodes_and_not_the_chain() {
    let plain = made_over_the_real_generator("split-real-default", &options(5));
    let named = split_options(&[17, 10, 9, 9, 8]);
    let split = made_over_the_real_generator("split-real-named", &named);
    // The chain is the default chain, file for file: the split deals the validators and nothing else.
    assert_eq!(plain.files, split.files);
    assert_eq!(plain.manifest.genesis_hash, split.manifest.genesis_hash);
    assert_eq!(plain.manifest.crypto_hashes, split.manifest.crypto_hashes);
    // The nodes host 17, 10, 9, 9 and 8 of the same 53 validators, in the same order.
    let counts = |made: &Made| made.listed.iter().map(Vec::len).collect::<Vec<_>>();
    assert_eq!(counts(&plain), [11, 11, 11, 10, 10]);
    assert_eq!(counts(&split), [17, 10, 9, 9, 8]);
    let all = |made: &Made| made.listed.concat();
    assert_eq!(all(&plain), all(&split));
    assert_eq!(all(&split).len(), 53);
    let sizes: Vec<usize> = split
        .manifest
        .nodes
        .iter()
        .map(|n| n.validators.len())
        .collect();
    assert_eq!(sizes, [17, 10, 9, 9, 8]);
    assert_eq!(split.manifest.seat_split, named.seat_split);
}

#[test]
fn six_forging_nodes_and_two_relay_only_nodes_take_a_split_of_nine_nine_nine_nine_nine_eight() {
    let bench = Bench::new("split-six");
    let parts = [9, 9, 9, 9, 9, 8];
    let six = bench
        .init(&InitOptions {
            relays: 2,
            ..split_options(&parts)
        })
        .unwrap();
    assert_eq!(six.seat_split, Some(parts.to_vec()));
    assert_eq!(six.nodes.len(), 8);
    let sizes: Vec<usize> = six.nodes.iter().map(|n| n.validators.len()).collect();
    assert_eq!(sizes, [9, 9, 9, 9, 9, 8, 0, 0]);
    let spans = [(1, 9), (10, 18), (19, 27), (28, 36), (37, 45), (46, 53)];
    for (k, (from, to)) in (1..).zip(spans) {
        assert_eq!(names(&six, k), span(from, to), "node {k}");
    }
    // The even deal of six forging nodes is the same split, the extra seats on the first nodes.
    let plain = bench
        .init(&InitOptions {
            relays: 2,
            force: true,
            ..options(6)
        })
        .unwrap();
    assert_eq!(plain.seat_split, None);
    let plain_sizes: Vec<usize> = plain.nodes.iter().map(|n| n.validators.len()).collect();
    assert_eq!(plain_sizes, sizes);
    assert_eq!(Manifest::read(&bench.root).unwrap(), plain);
}

#[test]
fn a_six_node_split_over_the_real_generator_changes_the_nodes_and_not_the_chain() {
    let plain = made_over_the_real_generator("split-six-default", &options(6));
    let split =
        made_over_the_real_generator("split-six-named", &split_options(&[9, 9, 9, 9, 9, 8]));
    assert_eq!(plain.files, split.files);
    assert_eq!(plain.manifest.genesis_hash, split.manifest.genesis_hash);
    let counts = |made: &Made| made.listed.iter().map(Vec::len).collect::<Vec<_>>();
    assert_eq!(counts(&plain), [9, 9, 9, 9, 9, 8]);
    assert_eq!(counts(&split), [9, 9, 9, 9, 9, 8]);
    assert_eq!(plain.listed.concat(), split.listed.concat());
    assert_eq!(split.listed.concat().len(), 53);
}

#[test]
fn a_restamp_over_the_real_generator_keeps_the_chain_by_slot() {
    let bench = Bench::new("real-restamp");
    let named = InitOptions {
        rounds_by_slot: true,
        ..options(5)
    };
    let before = bench
        .with_generator(&NetworkGenerator, |tools| {
            devnet::init(&bench.root, &named, &NetworkGenerator, tools)
        })
        .unwrap();
    // A start that makes the chain again keeps the switch in every file it writes.
    bench.api.every(5, &["genesis"]);
    bench.clock.set(T0 + 25_000);
    bench
        .with_generator(&NetworkGenerator, |tools| {
            devnet::start(&bench.root, &bench.all(), tools)
        })
        .unwrap();
    let after = Manifest::read(&bench.root).unwrap();
    assert_ne!(after.epoch, before.epoch);
    assert!(after.rounds_by_slot);
    for path in [
        "genesis/crypto/milestones.json",
        "node3/config/crypto/milestones.json",
    ] {
        assert!(
            bench.file(path).contains("\"finality.roundsBySlot\": true"),
            "{path}"
        );
    }
    // The node's loader still accepts the tree: the genesis manifest and the milestones agree.
    let config = after.node(3).unwrap().paths().config;
    let loaded = heartwood_kernel::config::crypto::load(&config.join("crypto")).unwrap();
    assert_eq!(loaded.milestones.at(1).rounds_by_slot, Some(true));
}

/// Every file of the devnet in `root` as one line, in path order: its path below `root`, its mode,
/// its size and the SHA-256 of its bytes with the text of `root` written as `ROOT`.
fn listing(root: &Path) -> String {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
        let mut names: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        names.sort();
        for path in names {
            let meta = fs::symlink_metadata(&path).unwrap();
            let below = path.strip_prefix(root).unwrap().display().to_string();
            let mode = meta.permissions().mode() & 0o777;
            if meta.is_dir() {
                out.push(format!("{below}/ {mode:o}"));
                walk(&path, root, out);
            } else if meta.is_file() {
                let text = root.display().to_string();
                let mut bytes = fs::read(&path).unwrap();
                if let Ok(utf8) = String::from_utf8(bytes.clone()) {
                    bytes = utf8.replace(&text, "ROOT").into_bytes();
                }
                let sum = hex::encode(&sha256(&bytes));
                out.push(format!("{below} {mode:o} {} {sum}", bytes.len()));
            }
        }
    }
    let mut lines = Vec::new();
    walk(root, root, &mut lines);
    lines.join("\n")
}

/// SHA-256 of the five-validator devnet listing, including the version in `devnet.json`.
/// For 0.2.1 only that manifest field changed in both listings. Restoring its previous value
/// reproduces the two 0.2.0 digests.
const DEFAULT_DEVNET_LISTING_SHA256: &str =
    "9b07ec4c8090e29e80847de4e1d44b52160092704b40f095519e01f209c031e3";

#[test]
fn the_default_devnet_is_byte_for_byte_the_one_it_always_was() {
    let mut listings = Vec::new();
    for name in ["probe-default-a", "probe-default-b"] {
        let bench = Bench::new(name);
        bench
            .with_generator(&NetworkGenerator, |tools| {
                devnet::init(&bench.root, &options(5), &NetworkGenerator, tools)
            })
            .unwrap();
        listings.push(listing(&bench.root));
    }
    assert_eq!(listings[0], listings[1], "the devnet is deterministic");
    let sum = hex::encode(&sha256(listings[0].as_bytes()));
    println!(
        "default devnet: {} files, listing sha256 {sum}",
        listings[0].lines().count()
    );
    assert_eq!(sum, DEFAULT_DEVNET_LISTING_SHA256);
}

/// The same listing with only `--rounds-by-slot` enabled.
const BY_SLOT_DEVNET_LISTING_SHA256: &str =
    "a4ef9c524252dd2e70ba1d4c8de52635923fa8218cb1eefba4c935f1fd46219e";

#[test]
fn the_devnet_by_slot_without_the_fields_option_is_byte_for_byte_the_one_it_was() {
    let by_slot = InitOptions {
        rounds_by_slot: true,
        ..options(5)
    };
    let mut listings = Vec::new();
    for name in ["probe-by-slot-a", "probe-by-slot-b"] {
        let bench = Bench::new(name);
        bench
            .with_generator(&NetworkGenerator, |tools| {
                devnet::init(&bench.root, &by_slot, &NetworkGenerator, tools)
            })
            .unwrap();
        listings.push(listing(&bench.root));
    }
    assert_eq!(listings[0], listings[1], "the devnet is deterministic");
    let sum = hex::encode(&sha256(listings[0].as_bytes()));
    println!(
        "devnet by slot: {} files, listing sha256 {sum}",
        listings[0].lines().count()
    );
    assert_eq!(sum, BY_SLOT_DEVNET_LISTING_SHA256);
}

/// The entry of the upgrade run: protocol version 2 from height 54.
fn step_entry() -> heartwood_crypto::genesis::devnet::EntrySetting {
    "54:protocolVersion=2".parse().expect("a setting")
}

fn entry_options() -> InitOptions {
    InitOptions {
        milestone_entries: vec![step_entry()],
        ..options(5)
    }
}

#[test]
fn a_default_devnet_records_no_milestone_entries() {
    let bench = Bench::new("entry-default");
    let manifest = bench.init(&options(5)).unwrap();
    assert!(manifest.milestone_entries.is_empty());
    assert!(!bench.file("devnet.json").contains("milestoneEntries"));
    assert_eq!(Manifest::read(&bench.root).unwrap(), manifest);
}

#[test]
fn a_milestone_entry_over_the_real_generator_changes_two_files_and_not_the_chain() {
    let plain = made_over_the_real_generator("entry-real-default", &options(5));
    let named = entry_options();
    let made = made_over_the_real_generator("entry-real-named", &named);
    assert_eq!(plain.manifest.genesis_hash, made.manifest.genesis_hash);
    // The block does not cover the milestones: only the milestones file, the genesis manifest
    // that holds its digest, and the devnet's record of the files differ.
    let differing: Vec<&String> = plain
        .files
        .iter()
        .filter(|(name, text)| made.files.get(*name) != Some(*text))
        .map(|(name, _)| name)
        .collect();
    assert_eq!(
        differing,
        [
            "genesis/crypto/milestones.json",
            "genesis/genesis-manifest.json",
            "node1/config/crypto/milestones.json",
            "node1/config/genesis-manifest.json",
            "node5/config/crypto/milestones.json",
            "node5/config/genesis-manifest.json",
        ]
    );
    assert_eq!(made.manifest.milestone_entries, named.milestone_entries);
    assert_ne!(plain.manifest.crypto_hashes, made.manifest.crypto_hashes);
    assert_eq!(plain.listed, made.listed);
}

#[test]
fn a_node_of_a_chain_with_an_entry_passes_the_seal_check_and_a_default_node_does_not_see_it() {
    let bench = Bench::new("entry-seal");
    let manifest = bench
        .with_generator(&NetworkGenerator, |tools| {
            devnet::init(&bench.root, &entry_options(), &NetworkGenerator, tools)
        })
        .unwrap();
    assert!(bench.file("devnet.json").contains("54:protocolVersion=2"));
    assert_eq!(Manifest::read(&bench.root).unwrap(), manifest);
    for node in &manifest.nodes {
        // The node's own start check: the digest in the genesis manifest is the one of the file
        // it loads, and the file has the entry.
        let config = node.paths().config;
        let files = heartwood_kernel::config::crypto::load(&config.join("crypto")).unwrap();
        heartwood_kernel::config::crypto::check_manifest(&config, &files).unwrap();
        assert_eq!(files.milestones.entries().len(), 2);
        assert_eq!(files.milestones.at(53).protocol_version, Some(1));
        assert_eq!(files.milestones.at(54).protocol_version, Some(2));
    }
    // Every file the devnet recorded is the file on disk.
    let on_disk = |name: &str| sha256(bench.file(&format!("genesis/crypto/{name}")).as_bytes());
    let recorded = manifest.crypto_hashes.iter();
    let milestones = recorded.filter(|(name, _)| name == "milestones.json");
    for (name, hash) in milestones {
        assert_eq!(&hex::encode(&on_disk(name)), hash);
    }
}

#[test]
fn a_restamp_and_a_regeneration_keep_the_milestone_entries() {
    let bench = Bench::new("entry-restamp");
    let before = bench
        .with_generator(&NetworkGenerator, |tools| {
            devnet::init(&bench.root, &entry_options(), &NetworkGenerator, tools)
        })
        .unwrap();
    bench.api.every(5, &["genesis"]);
    bench.clock.set(T0 + 25_000);
    bench
        .with_generator(&NetworkGenerator, |tools| {
            devnet::start(&bench.root, &bench.all(), tools)
        })
        .unwrap();
    let restamped = Manifest::read(&bench.root).unwrap();
    assert_ne!(restamped.epoch, before.epoch);
    assert_eq!(restamped.milestone_entries, before.milestone_entries);
    let regenerated = bench
        .with_generator(&NetworkGenerator, |tools| {
            devnet::regenerate(&bench.root, None, tools)
        })
        .unwrap();
    assert_eq!(regenerated.milestone_entries, before.milestone_entries);
    for path in [
        "genesis/crypto/milestones.json",
        "node3/config/crypto/milestones.json",
    ] {
        assert!(
            bench.file(path).contains("\"protocolVersion\": 2"),
            "{path}"
        );
    }
    let config = regenerated.node(3).unwrap().paths().config;
    let files = heartwood_kernel::config::crypto::load(&config.join("crypto")).unwrap();
    heartwood_kernel::config::crypto::check_manifest(&config, &files).unwrap();
    assert_eq!(files.milestones.at(54).protocol_version, Some(2));
}

#[test]
fn a_key_set_twice_at_one_height_is_refused_before_anything_is_written_and_entries_read_back() {
    let bench = Bench::new("entry-twice");
    let twice = InitOptions {
        milestone_entries: vec![step_entry(), "54:protocolVersion=3".parse().unwrap()],
        ..options(5)
    };
    let refused = bench.init(&twice);
    assert!(matches!(&refused, Err(DevnetError::Guard(text)) if text.contains("twice")));
    assert_eq!(fs::read_dir(&bench.root).unwrap().count(), 0);
    // Entries of several heights, values of several kinds, and a number as typed with a leading
    // zero are recorded in one form and read back as the settings they were.
    let several = InitOptions {
        milestone_entries: [
            "054:protocolVersion=2",
            "60:seedbed.htlc=true",
            "60:blockTime=8.0",
        ]
        .map(|text| text.parse().unwrap())
        .to_vec(),
        ..options(5)
    };
    let manifest = bench.init(&several).unwrap();
    assert_eq!(manifest.milestone_entries[0].height, 54);
    assert_eq!(Manifest::read(&bench.root).unwrap(), manifest);
}

#[test]
fn a_milestone_entry_above_height_1_on_a_chain_by_slot_is_written_and_loads() {
    let named = InitOptions {
        rounds_by_slot: true,
        ..entry_options()
    };
    // Also next to a setting at height 1: the first entry takes it and the later one follows.
    let mixed = InitOptions {
        milestone_entries: vec![first_entry(), step_entry()],
        ..named.clone()
    };
    for (name, options) in [("entry-by-slot", &named), ("entry-by-slot-mixed", &mixed)] {
        let made = made_over_the_real_generator(name, options);
        assert_eq!(made.manifest.milestone_entries, options.milestone_entries);
        assert!(made.manifest.rounds_by_slot);
        let milestones = &made.files["genesis/crypto/milestones.json"];
        assert!(milestones.contains("protocolVersion"), "{milestones}");
    }
    // A chain by height is unchanged: the same entry is written there as before.
    let by_height = made_over_the_real_generator("entry-by-height", &entry_options());
    assert_eq!(by_height.manifest.milestone_entries, vec![step_entry()]);
    assert!(!by_height.manifest.rounds_by_slot);
}

/// A setting of the first entry that the milestones loader takes and the first entry does not
/// set: the lift of the finality fields, on a chain by slot. (A feature switch of the asset
/// release alone is refused by the release's loader, which needs its required keys with it.)
fn first_entry() -> heartwood_crypto::genesis::devnet::EntrySetting {
    "1:finality.fieldsFrom=true".parse().expect("a setting")
}

fn first_entry_options() -> InitOptions {
    InitOptions {
        rounds_by_slot: true,
        milestone_entries: vec![first_entry()],
        ..options(5)
    }
}

#[test]
fn a_setting_of_the_first_entry_needs_a_chain_by_slot_and_is_refused_before_anything_is_written() {
    let bench = Bench::new("first-entry-by-height");
    let by_height = InitOptions {
        rounds_by_slot: false,
        ..first_entry_options()
    };
    for generator in [
        &FakeChain::new("devnet") as &dyn ChainGenerator,
        &NetworkGenerator,
    ] {
        let result = bench.with_generator(generator, |tools| {
            devnet::init(&bench.root, &by_height, generator, tools)
        });
        assert!(
            matches!(&result, Err(DevnetError::Guard(text)) if text.contains("chain by slot")),
            "{result:?}"
        );
        assert_eq!(fs::read_dir(&bench.root).unwrap().count(), 0);
    }
    assert!(bench.ops.calls().is_empty());
}

#[test]
fn a_setting_of_the_first_entry_reaches_the_generator_the_manifest_and_a_regeneration() {
    let bench = Bench::new("first-entry-fake");
    let made = bench.init(&first_entry_options()).unwrap();
    assert_eq!(
        made.milestone_entries,
        first_entry_options().milestone_entries
    );
    assert_eq!(Manifest::read(&bench.root).unwrap(), made);
    assert!(bench.file("devnet.json").contains("\"milestoneEntries\""));
    assert!(
        bench
            .file("devnet.json")
            .contains("1:finality.fieldsFrom=true")
    );
    let again = bench.with(|tools| devnet::regenerate(&bench.root, None, tools));
    assert_eq!(again.unwrap().milestone_entries, made.milestone_entries);
    let calls = bench.chain.entries.borrow();
    let one = vec!["1:finality.fieldsFrom=true".to_owned()];
    assert_eq!(*calls, [one.clone(), one]);
}

#[test]
fn a_devnet_by_slot_without_a_setting_of_the_first_entry_records_none() {
    let bench = Bench::new("first-entry-none");
    let made = bench
        .init(&InitOptions {
            rounds_by_slot: true,
            ..options(5)
        })
        .unwrap();
    assert!(made.milestone_entries.is_empty());
    assert!(!bench.file("devnet.json").contains("milestoneEntries"));
}

#[test]
fn a_setting_of_the_first_entry_over_the_real_generator_loads_and_a_regeneration_keeps_it() {
    let bench = Bench::new("first-entry-real");
    let before = bench
        .with_generator(&NetworkGenerator, |tools| {
            devnet::init(
                &bench.root,
                &first_entry_options(),
                &NetworkGenerator,
                tools,
            )
        })
        .unwrap();
    assert_eq!(Manifest::read(&bench.root).unwrap(), before);
    let text = bench.file("genesis/crypto/milestones.json");
    let milestones: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(milestones["milestones"].as_array().unwrap().len(), 1);
    assert_eq!(milestones["milestones"][0]["finality.fieldsFrom"], true);
    assert_eq!(milestones["milestones"][0]["finality.roundsBySlot"], true);
    for node in &before.nodes {
        // The node's own loaders take the file and the seal check holds for it.
        let config = node.paths().config;
        let files = heartwood_kernel::config::crypto::load(&config.join("crypto")).unwrap();
        heartwood_kernel::config::crypto::check_manifest(&config, &files).unwrap();
        assert_eq!(files.milestones.entries().len(), 1);
        assert_eq!(files.milestones.at(1).rounds_by_slot, Some(true));
    }
    // A regeneration at the same clock makes the same chain and the same files.
    let files = |bench: &Bench| {
        [
            "genesis/crypto/milestones.json",
            "genesis/genesis-manifest.json",
            "node3/config/app.json",
        ]
        .map(|path| bench.file(path))
    };
    let first = files(&bench);
    let again = bench
        .with_generator(&NetworkGenerator, |tools| {
            devnet::regenerate(&bench.root, None, tools)
        })
        .unwrap();
    assert_eq!(again.milestone_entries, before.milestone_entries);
    assert_eq!(again.genesis_hash, before.genesis_hash);
    assert_eq!(files(&bench), first);
}

#[test]
fn a_first_entry_key_or_value_the_loader_refuses_refuses_the_command_with_nothing_written() {
    let bench = Bench::new("first-entry-refused");
    for text in [
        "1:noSuchKey=1",
        "1:seedbed.htlc=7",
        // A key the first entry sets already.
        "1:protocolVersion=2",
    ] {
        let named = InitOptions {
            milestone_entries: vec![text.parse().unwrap()],
            ..first_entry_options()
        };
        let result = bench.with_generator(&NetworkGenerator, |tools| {
            devnet::init(&bench.root, &named, &NetworkGenerator, tools)
        });
        assert!(
            matches!(
                &result,
                Err(DevnetError::Generate(_) | DevnetError::Guard(_))
            ),
            "{text}: {result:?}"
        );
        assert_eq!(fs::read_dir(&bench.root).unwrap().count(), 0, "{text}");
    }
    assert!(bench.ops.calls().is_empty());
}

#[test]
fn start_starts_the_relays_then_the_forgers_once_the_apis_answer() {
    let bench = Bench::new("start");
    bench
        .init(&InitOptions {
            relays: 1,
            ..options(3)
        })
        .unwrap();
    bench.api.every(4, &["genesis"]);
    bench.api.silent.set(5);
    bench
        .with(|tools| devnet::start(&bench.root, &bench.all(), tools))
        .unwrap();
    let relays = (1..=4).map(|k| format!("start node{k}-devnet-relay"));
    let forgers = (1..=3).map(|k| format!("start node{k}-devnet-forger"));
    assert_eq!(bench.ops.calls(), relays.chain(forgers).collect::<Vec<_>>());
    assert_eq!(*bench.pauses.borrow(), [Duration::from_secs(1); 2]);
    let envs = bench.ops.envs.borrow();
    let env = &envs["node2-devnet-forger"];
    let value = |key: &str| {
        env.iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .unwrap()
    };
    assert_eq!(value("HEARTWOOD_P2P_HOST"), "127.13.0.12");
    assert_eq!(value("HEARTWOOD_P2P_PORT"), "27668");
    assert_eq!(
        PathBuf::from(value("HEARTWOOD_PATH_CONFIG")),
        bench.root.join("node2/config")
    );
    assert_eq!(
        PathBuf::from(value("HEARTWOOD_PATH_TEMP")),
        bench.root.join("node2/temp")
    );
    drop(envs);
    // A selected role that runs refuses the start, before anything starts.
    let running = bench.with(|tools| devnet::start(&bench.root, &bench.all(), tools));
    assert!(matches!(
        running,
        Err(DevnetError::Process(ProcessError::AlreadyRunning { .. }))
    ));
    assert!(bench.ops.calls().is_empty());
}

#[test]
fn start_gives_up_on_relays_whose_api_never_answers_and_starts_no_forger() {
    let bench = Bench::new("silent");
    bench.init(&options(2)).unwrap();
    bench.api.chain(1, &["genesis"]);
    let timeout = bench.with(|tools| devnet::start(&bench.root, &bench.all(), tools));
    assert!(
        matches!(&timeout, Err(DevnetError::Timeout { what, seconds: 30 }) if what.contains("node 2")),
        "{timeout:?}"
    );
    assert_eq!(bench.pauses.borrow().len(), 30);
    assert_eq!(
        bench.ops.calls(),
        ["start node1-devnet-relay", "start node2-devnet-relay"]
    );
}

#[test]
fn start_refuses_changed_crypto_files_open_listeners_and_taken_addresses() {
    let bench = Bench::new("preflight");
    bench.init(&options(2)).unwrap();
    bench.api.every(2, &["genesis"]);
    let start = || bench.with(|tools| devnet::start(&bench.root, &bench.all(), tools));
    let milestones = bench.root.join("node2/config/crypto/milestones.json");
    let text = bench.file("node2/config/crypto/milestones.json");
    fs::write(
        &milestones,
        text.replace("\"blockTime\": 8", "\"blockTime\": 4"),
    )
    .unwrap();
    assert!(
        matches!(start(), Err(DevnetError::Manifest { reason, .. }) if reason.contains("node 2's crypto/milestones.json"))
    );
    fs::write(&milestones, text).unwrap();
    let env = bench.root.join("node1/config/.env");
    let text = bench.file("node1/config/.env");
    fs::write(
        &env,
        text.replace(
            "HEARTWOOD_P2P_HOST=127.13.0.11",
            "HEARTWOOD_P2P_HOST=0.0.0.0",
        ),
    )
    .unwrap();
    assert!(
        matches!(start(), Err(DevnetError::Guard(text)) if text.contains("HEARTWOOD_P2P_HOST"))
    );
    fs::write(&env, text).unwrap();
    let held = TcpListener::bind(SocketAddr::new(ip(12), 27669)).unwrap();
    assert!(matches!(start(), Err(DevnetError::Address { .. })));
    drop(held);
    assert!(bench.ops.calls().is_empty());
    start().unwrap();
}

#[test]
fn start_guards_the_hosts_the_nodes_would_listen_on_not_only_their_env_file() {
    let bench = Bench::new("effective-hosts");
    bench.init(&options(2)).unwrap();
    bench.api.every(2, &["genesis"]);
    let start = || bench.with(|tools| devnet::start(&bench.root, &bench.all(), tools));
    let app = bench.root.join("node2/config/app.json");
    let text = bench.file("node2/config/app.json");
    let mut json: serde_json::Value = serde_json::from_str(&text).unwrap();
    let api = json["relay"]["plugins"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|plugin| plugin["package"] == "heartwood-api")
        .unwrap();
    api["options"] = serde_json::json!({ "server": { "http": { "host": "0.0.0.0" } } });
    fs::write(&app, serde_json::to_string_pretty(&json).unwrap()).unwrap();
    let refused = start();
    assert!(
        matches!(&refused, Err(DevnetError::Guard(text)) if text.contains("node 2") && text.contains("server.http.host")),
        "{refused:?}"
    );
    fs::write(&app, text).unwrap();
    assert!(bench.ops.calls().is_empty());
    start().unwrap();
}

#[test]
fn a_manifest_whose_address_prefix_is_not_loopback_is_refused_when_read() {
    let bench = Bench::new("prefix-read");
    bench.init(&options(1)).unwrap();
    let text = bench.file("devnet.json");
    fs::write(
        bench.root.join("devnet.json"),
        text.replace(
            "\"addressPrefix\": \"127.13.0\"",
            "\"addressPrefix\": \"10.13.0\"",
        ),
    )
    .unwrap();
    let read = Manifest::read(&bench.root);
    assert!(
        matches!(&read, Err(DevnetError::Manifest { reason, .. }) if reason.contains("127.0.0.0/8")),
        "{read:?}"
    );
}

#[test]
fn stop_stops_the_forgers_before_the_relays_and_skips_what_does_not_run() {
    let bench = Bench::new("stop");
    bench.init(&options(3)).unwrap();
    bench.api.every(3, &["genesis"]);
    bench
        .with(|tools| devnet::start(&bench.root, &bench.all(), tools))
        .unwrap();
    bench
        .ops
        .set("node2-devnet-forger", SupervisedStatus::Errored);
    bench.ops.calls();
    bench
        .with(|tools| devnet::stop(&bench.root, &bench.all(), false, tools))
        .unwrap();
    let expected = ["stop node1-devnet-forger", "stop node3-devnet-forger"]
        .into_iter()
        .map(str::to_owned)
        .chain((1..=3).map(|k| format!("stop node{k}-devnet-relay")));
    assert_eq!(bench.ops.calls(), expected.collect::<Vec<_>>());
    bench
        .with(|tools| devnet::start(&bench.root, &bench.all(), tools))
        .unwrap();
    bench.ops.calls();
    let relays = NodeSelection {
        nodes: vec![3, 1],
        role: Some(Role::Relay),
    };
    bench
        .with(|tools| devnet::stop(&bench.root, &relays, true, tools))
        .unwrap();
    assert_eq!(
        bench.ops.calls(),
        ["kill node1-devnet-relay", "kill node3-devnet-relay"]
    );
    let unknown = NodeSelection {
        nodes: vec![4],
        role: None,
    };
    let refused = bench.with(|tools| devnet::stop(&bench.root, &unknown, false, tools));
    assert!(matches!(refused, Err(DevnetError::NoNode(4))));
}

#[test]
fn the_node_verbs_act_on_one_node_in_the_roles_order() {
    let bench = Bench::new("verbs");
    bench.init(&options(3)).unwrap();
    bench.api.every(3, &["genesis"]);
    bench
        .with(|tools| devnet::start(&bench.root, &bench.all(), tools))
        .unwrap();
    bench.ops.calls();
    let root = &bench.root;
    bench
        .with(|tools| devnet::stop_node(root, 2, Some(Role::Forger), false, tools))
        .unwrap();
    assert_eq!(bench.ops.calls(), ["stop node2-devnet-forger"]);
    bench
        .with(|tools| devnet::stop_node(root, 2, None, true, tools))
        .unwrap();
    assert_eq!(bench.ops.calls(), ["kill node2-devnet-relay"]);
    bench
        .with(|tools| devnet::start_node(root, 2, None, tools))
        .unwrap();
    assert_eq!(
        bench.ops.calls(),
        ["start node2-devnet-relay", "start node2-devnet-forger"]
    );
    bench
        .with(|tools| devnet::restart_node(root, 3, None, false, tools))
        .unwrap();
    let restart = ["stop node3-devnet-forger", "stop node3-devnet-relay"];
    let restart = restart
        .into_iter()
        .chain(["start node3-devnet-relay", "start node3-devnet-forger"]);
    assert_eq!(bench.ops.calls(), restart.collect::<Vec<_>>());
    bench
        .with(|tools| devnet::restart_node(root, 1, Some(Role::Relay), false, tools))
        .unwrap();
    assert_eq!(
        bench.ops.calls(),
        ["stop node1-devnet-relay", "start node1-devnet-relay"]
    );
    // A role that does not run is not restarted, and nothing stops.
    bench
        .ops
        .set("node1-devnet-forger", SupervisedStatus::Stopped);
    let stopped = bench.with(|tools| devnet::restart_node(root, 1, None, false, tools));
    assert!(matches!(
        stopped,
        Err(DevnetError::Process(ProcessError::NotRunning { .. }))
    ));
    assert!(bench.ops.calls().is_empty());
    let unknown = bench.with(|tools| devnet::restart_node(root, 9, None, false, tools));
    assert!(matches!(unknown, Err(DevnetError::NoNode(9))));
}

#[test]
fn reset_stops_a_node_and_deletes_its_state_but_keeps_its_config_and_signing_record() {
    let bench = Bench::new("reset");
    bench.init(&options(2)).unwrap();
    bench.api.every(2, &["genesis"]);
    bench
        .with(|tools| devnet::start(&bench.root, &bench.all(), tools))
        .unwrap();
    bench.ops.calls();
    let node = bench.root.join("node2");
    for file in [
        "data/database/blockchain.db",
        "data/forger/signing-record.json",
        "data/forger/signing-record/02aa.json",
        "log/x.log",
        "temp/clear-pool.lock",
        "cache/c",
    ] {
        fs::create_dir_all(node.join(file).parent().unwrap()).unwrap();
        fs::write(node.join(file), "x").unwrap();
    }
    bench
        .with(|tools| devnet::reset(&bench.root, 2, tools))
        .unwrap();
    assert_eq!(
        bench.ops.calls(),
        ["stop node2-devnet-forger", "stop node2-devnet-relay"]
    );
    assert!(!node.join("data/database").exists());
    assert!(node.join("data/forger/signing-record.json").exists());
    assert!(node.join("data/forger/signing-record/02aa.json").exists());
    for dir in ["log", "temp", "cache"] {
        assert_eq!(fs::read_dir(node.join(dir)).unwrap().count(), 0, "{dir}");
    }
    assert!(node.join("config/validators.json").exists());
    assert!(bench.root.join("node1/data").exists());
}

#[test]
fn reset_refuses_a_directory_that_is_a_link_and_leaves_its_target_alone() {
    let bench = Bench::new("reset-link");
    bench.init(&options(1)).unwrap();
    let target = scratch("reset-link-target");
    fs::write(target.join("keep.txt"), "mine").unwrap();
    let log = bench.root.join("node1/log");
    let _ = fs::remove_dir_all(&log);
    std::os::unix::fs::symlink(&target, &log).unwrap();
    let refused = bench.with(|tools| devnet::reset(&bench.root, 1, tools));
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(fs::read_to_string(target.join("keep.txt")).unwrap(), "mine");
}

#[test]
fn wait_polls_every_two_seconds_until_the_answering_relays_reach_the_height() {
    let bench = Bench::new("wait");
    bench.init(&options(3)).unwrap();
    let root = &bench.root;
    let wait = |height, node, seconds| {
        bench.with(|tools| devnet::wait(root, height, node, Duration::from_secs(seconds), tools))
    };
    // No relay answers: a timeout after 120 s of polls.
    let silent = wait(2, None, 120);
    assert!(matches!(
        silent,
        Err(DevnetError::Timeout { seconds: 120, .. })
    ));
    assert_eq!(*bench.pauses.borrow(), vec![Duration::from_secs(2); 60]);
    bench.pauses.take();
    bench.api.chain(1, &["genesis", "b2", "b3"]);
    bench.api.chain(2, &["genesis", "b2"]);
    assert!(matches!(wait(3, None, 4), Err(DevnetError::Timeout { .. })));
    assert_eq!(bench.pauses.take().len(), 2);
    assert_eq!(wait(2, None, 4).unwrap(), 2);
    assert_eq!(wait(3, Some(1), 4).unwrap(), 3);
    assert!(bench.pauses.borrow().is_empty());
    assert!(matches!(wait(1, Some(7), 4), Err(DevnetError::NoNode(7))));
}

#[test]
fn status_compares_the_relays_at_their_lowest_common_height_and_counts_online_validators() {
    let bench = Bench::new("status");
    bench
        .init(&InitOptions {
            relays: 1,
            ..options(5)
        })
        .unwrap();
    let status = |bench: &Bench| {
        bench
            .with(|tools| devnet::status(&bench.root, tools))
            .unwrap()
    };
    let quiet = status(&bench);
    assert_eq!(
        (quiet.consistency, quiet.online_validators),
        (Consistency::Unknown, 0)
    );
    assert!(!quiet.has_quorum());
    assert_eq!(quiet.nodes.len(), 6);
    assert_eq!(quiet.nodes[5].forger, None);
    for k in 1..=3 {
        bench
            .ops
            .set(&format!("node{k}-devnet-forger"), SupervisedStatus::Online);
    }
    bench
        .ops
        .set("node4-devnet-forger", SupervisedStatus::Launching);
    bench.api.chain(1, &["genesis", "b2", "b3", "b4"]);
    bench.api.chain(2, &["genesis", "b2", "b3"]);
    bench.api.chain(3, &["genesis", "b2", "b3", "b4", "b5"]);
    let consistent = status(&bench);
    assert_eq!(consistent.consistency, Consistency::Consistent(3));
    assert_eq!(
        (consistent.online_validators, consistent.validators()),
        (33, 53)
    );
    assert!(consistent.has_quorum());
    let view = consistent.nodes[0].api.clone().unwrap();
    assert_eq!(
        (view.status.now, view.last_block.id.as_str(), view.peers),
        (4, "b4", Some(2))
    );
    assert_eq!(consistent.nodes[3].api, None);
    assert_eq!(
        consistent.to_string(),
        "chain consistent at height 3 (3 of 6 relays); validators with an online forger: 33 of 53 (27 needed)"
    );
    bench.api.chain(6, &["genesis", "b2", "x3", "x4"]);
    bench
        .ops
        .set("node3-devnet-forger", SupervisedStatus::Stopped);
    let diverged = status(&bench);
    assert_eq!(diverged.consistency, Consistency::Diverged(3));
    assert_eq!(diverged.online_validators, 22);
    assert!(!diverged.has_quorum());
    assert!(diverged.to_string().starts_with(
        "chain DIVERGED at 3 (4 of 6 relays); validators with an online forger: 22 of 53"
    ));
}

#[test]
fn status_reads_each_relay_once_so_the_rate_limit_of_its_api_is_not_reached() {
    let bench = Bench::new("status-reads");
    bench.init(&options(3)).unwrap();
    bench.api.every(3, &["genesis", "b2"]);
    bench
        .with(|tools| devnet::status(&bench.root, tools))
        .unwrap();
    // One whole-relay read for each of the three relays, not a read for each of the values.
    assert_eq!(bench.api.views.get(), 3);
}

#[test]
fn logs_merge_the_selected_processes_in_time_order_with_their_prefixes() {
    let bench = Bench::new("logs");
    bench.init(&options(2)).unwrap();
    let log = |name: &str, lines: &[&str]| {
        let path = bench.root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            path,
            lines
                .iter()
                .map(|line| format!("{line}\n"))
                .collect::<String>(),
        )
        .unwrap();
    };
    log(
        "node1/log/node1-devnet-relay-out.log",
        &[
            "[2026-09-27 10:00:01.000] INFO: r1",
            "[2026-09-27 10:00:03.000] INFO: r3",
            "  a continuation",
        ],
    );
    log(
        "node1/log/node1-devnet-forger-out.log",
        &[
            "[2026-09-27 10:00:00.500] INFO: f0",
            "[2026-09-27 10:00:02.000] INFO: f2",
        ],
    );
    log(
        "node2/log/node2-devnet-relay-out.log",
        &["[2026-09-27 10:00:02.500] INFO: s2"],
    );
    log("node2/log/node2-devnet-relay-error.log", &["boom"]);
    let read = |selection: NodeSelection, stream, lines| {
        let mut out = Vec::new();
        devnet::logs(&bench.root, &selection, stream, lines, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    };
    let merged = read(NodeSelection::default(), LogStream::Out, 15);
    assert_eq!(
        merged,
        "node1/forger: [2026-09-27 10:00:00.500] INFO: f0\n\
         node1/relay: [2026-09-27 10:00:01.000] INFO: r1\n\
         node1/forger: [2026-09-27 10:00:02.000] INFO: f2\n\
         node2/relay: [2026-09-27 10:00:02.500] INFO: s2\n\
         node1/relay: [2026-09-27 10:00:03.000] INFO: r3\n\
         node1/relay:   a continuation\n"
    );
    let last = read(
        NodeSelection {
            nodes: vec![1],
            role: Some(Role::Relay),
        },
        LogStream::Out,
        2,
    );
    assert_eq!(
        last,
        "[2026-09-27 10:00:03.000] INFO: r3\n  a continuation\n"
    );
    let errors = read(NodeSelection::default(), LogStream::Error, 15);
    assert_eq!(errors, "node2/relay: boom\n");
    assert_eq!(read(NodeSelection::default(), LogStream::File, 15), "");
}

#[test]
fn env_gives_a_nodes_dot_env_values_then_its_five_directories() {
    let bench = Bench::new("env");
    bench.init(&options(2)).unwrap();
    let env = devnet::env(&bench.root, 2).unwrap();
    let pairs: Vec<(String, String)> = env
        .iter()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        })
        .collect();
    let keys: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "HEARTWOOD_LOG_LEVEL",
            "HEARTWOOD_LOG_LEVEL_FILE",
            "HEARTWOOD_P2P_HOST",
            "HEARTWOOD_P2P_PORT",
            "HEARTWOOD_P2P_MIN_NETWORK_REACH",
            "HEARTWOOD_PATH_CONFIG",
            "HEARTWOOD_PATH_DATA",
            "HEARTWOOD_PATH_CACHE",
            "HEARTWOOD_PATH_LOG",
            "HEARTWOOD_PATH_TEMP",
        ]
    );
    assert_eq!(pairs[3].1, "27668");
    assert_eq!(pairs[2].1, "127.13.0.12");
    assert_eq!(pairs[7].1, bench.root.join("node2/cache").to_string_lossy());
    assert!(matches!(
        devnet::env(&bench.root, 3),
        Err(DevnetError::NoNode(3))
    ));
    let missing = devnet::env(&bench.root.join("nowhere"), 1);
    assert!(matches!(missing, Err(DevnetError::Manifest { .. })));
}

#[test]
fn init_writes_a_devnet_over_the_real_network_generator() {
    let bench = Bench::new("real-generator");
    let manifest = bench
        .with(|tools| devnet::init(&bench.root, &options(5), &NetworkGenerator, tools))
        .unwrap();
    let sizes: Vec<usize> = manifest
        .nodes
        .iter()
        .map(|node| node.validators.len())
        .collect();
    assert_eq!(sizes, [11, 11, 11, 10, 10]);
    let all: Vec<String> = (1..=5).flat_map(|k| names(&manifest, k)).collect();
    let unique: std::collections::BTreeSet<&String> = all.iter().collect();
    assert_eq!((all.len(), unique.len()), (53, 53));
    assert!(unique.iter().all(|name| name.starts_with("validator")));
    let network = json_file(&bench, "genesis/crypto/network.json");
    assert_eq!(network["name"], "devnet");
    assert_eq!(network["genesisHash"], manifest.genesis_hash.as_str());
    assert_eq!(network["epoch"], manifest.epoch.as_str());
    let listed = json_file(&bench, "node1/config/validators.json");
    assert_eq!(listed["validators"].as_array().unwrap().len(), 11);
    assert_eq!(Manifest::read(&bench.root).unwrap(), manifest);
    // The node's own loaders read every tree: the crypto files, the environment, the profiles
    // of `app.json`, `peers.json`; the node ids of the peers are those of the nodes' keys.
    for node in &manifest.nodes {
        let config = node.paths().config;
        let files = heartwood_kernel::config::crypto::load(&config.join("crypto")).unwrap();
        assert_eq!(files.network.name, "devnet");
        let env = devnet::env(&bench.root, node.index).unwrap();
        let vars = env.iter().map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        });
        heartwood_kernel::config::env::load(&config, Path::new(""), "node", vars).unwrap();
        for role in [AppRole::Relay, AppRole::Forger, AppRole::Core] {
            heartwood_kernel::config::app::load(&config, role).unwrap();
        }
        let peers = heartwood_kernel::config::peers::load(&config).unwrap();
        let ids: Vec<Option<[u8; 32]>> = peers.list.iter().map(|peer| peer.node_id).collect();
        assert!(ids.iter().all(Option::is_some));
        assert_eq!(peers.list.len(), manifest.nodes.len() - 1);
    }
}

// milestone-append: the release writer of a development network.

/// An entry file holding protocol version 2 from height 54, in `bench`'s directory.
fn entry_file(bench: &Bench, name: &str, text: &str) -> PathBuf {
    let path = bench.root.join(name);
    fs::write(&path, text).unwrap();
    path
}

const RELEASE_ENTRY: &str = r#"{"height": 54, "protocolVersion": 2}"#;

fn real_devnet(name: &str) -> (Bench, Manifest) {
    let bench = Bench::new(name);
    let manifest = bench
        .with_generator(&NetworkGenerator, |tools| {
            devnet::init(&bench.root, &options(5), &NetworkGenerator, tools)
        })
        .unwrap();
    (bench, manifest)
}

#[test]
fn an_appended_entry_reaches_the_named_nodes_milestones_and_no_other_file() {
    let (bench, before) = real_devnet("append-reach");
    assert!(before.releases.is_empty());
    assert!(!bench.file("devnet.json").contains("releases"));
    let default_milestones = bench.file("node2/config/crypto/milestones.json");
    let entry = entry_file(&bench, "entry.json", RELEASE_ENTRY);
    let files = listing(&bench.root);
    devnet::milestone_append(&bench.root, &[3, 1], &entry).unwrap();
    // Only the two nodes' milestones files and the manifest differ.
    let after: Vec<String> = listing(&bench.root).lines().map(str::to_owned).collect();
    let changed: Vec<&String> = after
        .iter()
        .filter(|line| !files.lines().any(|old| old == line.as_str()))
        .collect();
    let names: Vec<&str> = changed
        .iter()
        .map(|line| line.split(' ').next().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "devnet.json",
            "node1/config/crypto/milestones.json",
            "node3/config/crypto/milestones.json"
        ]
    );
    assert_eq!(
        bench.file("node2/config/crypto/milestones.json"),
        default_milestones
    );
    // The entry is the last of the file; the entries before it are the text they were.
    for k in [1, 3] {
        let text = bench.file(&format!("node{k}/config/crypto/milestones.json"));
        assert!(text.ends_with("\n"));
        let files = heartwood_kernel::config::crypto::load(
            &before.node(k).unwrap().paths().config.join("crypto"),
        )
        .unwrap();
        assert_eq!(files.milestones.entries().len(), 2);
        assert_eq!(files.milestones.at(53).protocol_version, Some(1));
        assert_eq!(files.milestones.at(54).protocol_version, Some(2));
        let head = default_milestones
            .trim_end()
            .trim_end_matches(['}', ']', '\n', ' ']);
        assert!(
            text.starts_with(head),
            "node {k}: the first entry is unchanged"
        );
    }
    // The manifest records, for each node, the entry and the digest of the file it runs.
    let manifest = Manifest::read(&bench.root).unwrap();
    assert_eq!(manifest.releases.len(), 2);
    for release in &manifest.releases {
        let text = bench.file(&format!(
            "node{}/config/crypto/milestones.json",
            release.node
        ));
        assert_eq!(release.milestones, hex::encode(&sha256(text.as_bytes())));
        assert_eq!(release.entries.len(), 1);
    }
    assert_eq!(manifest.crypto_hashes, before.crypto_hashes);
}

#[test]
fn a_released_devnet_starts_and_a_second_release_adds_to_the_first() {
    let (bench, _) = real_devnet("append-start");
    let entry = entry_file(&bench, "entry.json", RELEASE_ENTRY);
    devnet::milestone_append(&bench.root, &[1], &entry).unwrap();
    let second = entry_file(
        &bench,
        "second.json",
        r#"{"height": 60, "protocolVersion": 3}"#,
    );
    devnet::milestone_append(&bench.root, &[1, 2], &second).unwrap();
    let manifest = Manifest::read(&bench.root).unwrap();
    let node1 = manifest.releases.iter().find(|r| r.node == 1).unwrap();
    assert_eq!(node1.entries.len(), 2);
    let node2 = manifest.releases.iter().find(|r| r.node == 2).unwrap();
    assert_eq!(node2.entries.len(), 1);
    // The start checks read the files against the manifest: they pass for a released node.
    bench.api.every(5, &["genesis"]);
    bench
        .with_generator(&NetworkGenerator, |tools| {
            devnet::start_with(
                &bench.root,
                &bench.all(),
                &devnet::StartOptions {
                    keep_epoch: true,
                    no_wait: true,
                },
                tools,
            )
        })
        .unwrap();
}

#[test]
fn a_release_refused_for_any_node_writes_nothing() {
    let (bench, _) = real_devnet("append-refused");
    let good = entry_file(&bench, "good.json", RELEASE_ENTRY);
    // Entries that are not an entry, or that the loader refuses: a key it does not know, a height
    // at or below the last entry.
    let bad = [
        ("array.json", "[1]"),
        ("empty.json", ""),
        ("noheight.json", r#"{"protocolVersion": 2}"#),
        ("zero.json", r#"{"height": 0, "protocolVersion": 2}"#),
        ("unknown.json", r#"{"height": 54, "noSuchKey": 2}"#),
        ("below.json", r#"{"height": 1, "protocolVersion": 2}"#),
    ];
    let bad: Vec<PathBuf> = bad
        .iter()
        .map(|(name, text)| entry_file(&bench, name, text))
        .collect();
    let before = listing(&bench.root);
    // A node the devnet does not have, named after one it has; no node at all.
    assert!(devnet::milestone_append(&bench.root, &[1, 99], &good).is_err());
    assert!(devnet::milestone_append(&bench.root, &[], &good).is_err());
    for path in &bad {
        assert!(devnet::milestone_append(&bench.root, &[1], path).is_err());
    }
    assert_eq!(listing(&bench.root), before);
    // A file that is not there.
    let missing = bench.root.join("none.json");
    assert!(devnet::milestone_append(&bench.root, &[1], &missing).is_err());
    assert_eq!(listing(&bench.root), before);
}

#[test]
fn only_a_development_network_takes_a_release() {
    for name in ["devnet", "devnet-2", "devnet-x-1"] {
        assert!(devnet::check_development(name).is_ok(), "{name}");
    }
    for name in [
        "testnet", "mainnet", "devnet2", "", "xdevnet", "Devnet", "dev",
    ] {
        let refused = devnet::check_development(name).unwrap_err().to_string();
        assert!(refused.contains("development network"), "{name}: {refused}");
    }
}

#[test]
fn a_regeneration_makes_the_releases_again() {
    let (bench, _) = real_devnet("append-regenerate");
    let entry = entry_file(&bench, "entry.json", RELEASE_ENTRY);
    devnet::milestone_append(&bench.root, &[2, 4], &entry).unwrap();
    let released = Manifest::read(&bench.root).unwrap();
    let node4 = bench.file("node4/config/crypto/milestones.json");
    let regenerated = bench
        .with_generator(&NetworkGenerator, |tools| {
            devnet::regenerate(&bench.root, None, tools)
        })
        .unwrap();
    assert_eq!(regenerated.releases, released.releases);
    assert_eq!(Manifest::read(&bench.root).unwrap(), regenerated);
    assert_eq!(bench.file("node4/config/crypto/milestones.json"), node4);
    assert!(
        !bench
            .file("node1/config/crypto/milestones.json")
            .contains("protocolVersion\": 2")
    );
}

#[test]
fn a_released_node_passes_the_start_check_of_the_genesis_manifest() {
    let (bench, _) = real_devnet("append-seal");
    let entry = entry_file(&bench, "entry.json", RELEASE_ENTRY);
    devnet::milestone_append(&bench.root, &[1, 2], &entry).unwrap();
    let manifest = Manifest::read(&bench.root).unwrap();
    for node in &manifest.nodes {
        // The node's own check of the manifest it holds against the file it loads: the manifest
        // records the entries the chain was made with, and a released node's file has one more.
        let config = node.paths().config;
        let files = heartwood_kernel::config::crypto::load(&config.join("crypto")).unwrap();
        heartwood_kernel::config::crypto::check_manifest(&config, &files).unwrap();
        let released = [1, 2].contains(&node.index);
        assert_eq!(files.milestones.entries().len(), 1 + usize::from(released));
    }
}

#[test]
fn a_late_first_start_keeps_the_releases_and_the_devnet_starts_again() {
    let (bench, _) = real_devnet("append-late-start");
    let entry = entry_file(&bench, "entry.json", RELEASE_ENTRY);
    devnet::milestone_append(&bench.root, &[1], &entry).unwrap();
    bench.api.every(5, &["genesis"]);
    let start = || {
        bench.with_generator(&NetworkGenerator, |tools| {
            devnet::start(&bench.root, &bench.all(), tools)
        })
    };
    // 60 s after `init`, the epoch is past: the start makes the chain again with a new epoch.
    bench.clock.set(T0 + 60_000);
    start().unwrap();
    let after = Manifest::read(&bench.root).unwrap();
    assert_eq!(after.epoch, epoch(T0 + 90_000));
    let text = bench.file("node1/config/crypto/milestones.json");
    let release = after.releases.iter().find(|r| r.node == 1).unwrap();
    assert_eq!(release.entries.len(), 1);
    assert_eq!(release.milestones, hex::encode(&sha256(text.as_bytes())));
    let crypto = after.node(1).unwrap().paths().config.join("crypto");
    let files = heartwood_kernel::config::crypto::load(&crypto).unwrap();
    assert_eq!(files.milestones.at(54).protocol_version, Some(2));
    assert_eq!(files.network.epoch, epoch(T0 + 90_000));
    assert!(
        !bench
            .file("node2/config/crypto/milestones.json")
            .contains("protocolVersion\": 2")
    );
    // A stop and a start: the files are the manifest's, so the start passes its checks.
    bench
        .with(|tools| devnet::stop(&bench.root, &bench.all(), false, tools))
        .unwrap();
    start().unwrap();
    assert_eq!(Manifest::read(&bench.root).unwrap(), after);
}

#[test]
fn a_release_the_node_would_refuse_is_refused_and_writes_nothing() {
    let (bench, _) = real_devnet("append-asset-rules");
    // A key of the asset release that its own rules refuse, which the plain loader takes.
    let text = r#"{"height": 54, "htlc.minLockBlocks": 5}"#;
    let file = bench.file("node1/config/crypto/milestones.json");
    let mut made: Value = serde_json::from_str(&file).unwrap();
    let list = made["milestones"].as_array_mut().unwrap();
    list.push(serde_json::from_str(text).unwrap());
    let made = made.to_string();
    let network =
        heartwood_crypto::Network::load(&bench.file("node1/config/crypto/network.json")).unwrap();
    assert!(heartwood_crypto::Milestones::load(&made, network.hrp).is_ok());
    let node = heartwood_crypto::Milestones::load_seedbed(&made, network.hrp, network.chain_id);
    assert!(node.is_err());
    let entry = entry_file(&bench, "entry.json", text);
    let before = listing(&bench.root);
    let refused = devnet::milestone_append(&bench.root, &[1], &entry).unwrap_err();
    assert!(refused.to_string().contains("loader refuses"), "{refused}");
    assert_eq!(listing(&bench.root), before);
}

#[test]
fn a_forced_init_whose_address_is_taken_leaves_the_old_devnet_whole() {
    let bench = Bench::new("force-taken");
    let old = bench.init(&options(2)).unwrap();
    bench
        .ops
        .set("node1-devnet-relay", SupervisedStatus::Online);
    let before = listing(&bench.root);
    let held = TcpListener::bind(SocketAddr::new(ip(12), 27669)).unwrap();
    let forced = InitOptions {
        force: true,
        ..options(2)
    };
    let refused = bench.init(&forced);
    assert!(
        matches!(refused, Err(DevnetError::Address { .. })),
        "{refused:?}"
    );
    // The old devnet is stopped, then the address check fails: its files are all there.
    assert_eq!(bench.ops.calls(), ["stop node1-devnet-relay"]);
    assert_eq!(listing(&bench.root), before);
    assert_eq!(Manifest::read(&bench.root).unwrap(), old);
    drop(held);
    assert_eq!(bench.init(&forced).unwrap().nodes.len(), 2);
}

#[test]
fn a_forced_init_that_fails_to_build_leaves_the_old_devnet_whole() {
    let (bench, old) = real_devnet("force-build-fails");
    let before = listing(&bench.root);
    let init = |options: InitOptions| {
        let forced = InitOptions {
            force: true,
            ..options
        };
        bench.with_generator(&NetworkGenerator, |tools| {
            devnet::init(&bench.root, &forced, &NetworkGenerator, tools)
        })
    };
    // An entry the chain's loader refuses, and an epoch that is no time: both are judged once the
    // old devnet's files are out of the way.
    let unknown = InitOptions {
        milestone_entries: vec!["54:noSuchKey=1".parse().expect("a setting")],
        ..options(5)
    };
    let no_time = InitOptions {
        epoch: Some("not a time".to_owned()),
        ..options(5)
    };
    for refused in [unknown, no_time] {
        assert!(init(refused).is_err());
        assert_eq!(listing(&bench.root), before);
        assert_eq!(Manifest::read(&bench.root).unwrap(), old);
    }
    // The files of an init that did not finish are not guessed about.
    let left = bench.root.join(".init-aside");
    fs::create_dir(&left).unwrap();
    let refused = init(options(5)).unwrap_err();
    assert!(refused.to_string().contains(".init-aside"), "{refused}");
    fs::remove_dir(&left).unwrap();
    assert_eq!(listing(&bench.root), before);
    assert_eq!(init(options(5)).unwrap().nodes.len(), 5);
    assert!(fs::symlink_metadata(&left).is_err());
}

/// A devnet whose recorded release names `entry` in place of the one it made: the node file still
/// has the digest the manifest records, so a start's checks pass, and making the release again
/// is refused.
fn a_release_made_again_is_refused(bench: &Bench, entry: &str) -> Manifest {
    let good = entry_file(bench, "entry.json", RELEASE_ENTRY);
    devnet::milestone_append(&bench.root, &[1], &good).unwrap();
    let path = bench.root.join("devnet.json");
    let mut manifest: Value = serde_json::from_str(&bench.file("devnet.json")).unwrap();
    manifest["releases"][0]["entries"] = json!([entry]);
    fs::write(&path, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();
    Manifest::read(&bench.root).unwrap()
}

#[test]
fn a_late_first_start_whose_release_is_refused_is_refused_again() {
    let (bench, _) = real_devnet("append-late-refused");
    let recorded = a_release_made_again_is_refused(&bench, r#"{"height":54,"noSuchKey":2}"#);
    bench.api.every(5, &["genesis"]);
    let start = || {
        bench.with_generator(&NetworkGenerator, |tools| {
            devnet::start(&bench.root, &bench.all(), tools)
        })
    };
    bench.clock.set(T0 + 60_000);
    assert!(start().is_err());
    // The manifest is the one before the start: the node files it made differ from it.
    assert_eq!(Manifest::read(&bench.root).unwrap(), recorded);
    let refused = start().unwrap_err().to_string();
    assert!(refused.contains("differs from the manifest"), "{refused}");
    assert!(
        bench
            .ops
            .calls()
            .iter()
            .all(|call| !call.starts_with("start"))
    );
}

#[test]
fn a_regeneration_whose_release_is_refused_leaves_the_devnet_whole() {
    let (bench, _) = real_devnet("append-regenerate-refused");
    let recorded = a_release_made_again_is_refused(&bench, r#"{"height":54,"noSuchKey":2}"#);
    let before = listing(&bench.root);
    let regenerated = bench.with_generator(&NetworkGenerator, |tools| {
        devnet::regenerate(&bench.root, None, tools)
    });
    assert!(regenerated.is_err());
    assert_eq!(listing(&bench.root), before);
    assert_eq!(Manifest::read(&bench.root).unwrap(), recorded);
}

#[test]
fn a_restart_with_kill_kills() {
    let bench = Bench::new("restart-kill");
    bench.init(&options(2)).unwrap();
    bench.api.every(2, &["genesis"]);
    bench
        .with(|tools| devnet::start(&bench.root, &bench.all(), tools))
        .unwrap();
    bench.ops.calls();
    let root = &bench.root;
    bench
        .with(|tools| devnet::restart_node(root, 2, None, true, tools))
        .unwrap();
    assert_eq!(
        bench.ops.calls(),
        [
            "kill node2-devnet-forger",
            "kill node2-devnet-relay",
            "start node2-devnet-relay",
            "start node2-devnet-forger"
        ]
    );
}

#[test]
fn a_node_named_twice_in_a_release_is_one_node() {
    let (bench, _) = real_devnet("append-twice");
    let entry = entry_file(&bench, "entry.json", RELEASE_ENTRY);
    let reached = devnet::milestone_append(&bench.root, &[1, 1], &entry).unwrap();
    assert_eq!(reached, 1);
    let manifest = Manifest::read(&bench.root).unwrap();
    assert_eq!(manifest.releases.len(), 1);
}
