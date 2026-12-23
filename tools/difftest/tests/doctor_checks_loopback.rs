//! The doctor's checks that read the node API, run whole over the API's real HTTP server on a
//! loopback socket and a stored chain (`tour`). Everything else of the world (files, processes,
//! `/proc`, the node's own view) is the fakes of the doctor's tests; the API is the real one, read
//! through the doctor's own client. Nothing in a request or an answer is altered, and no node
//! process, devnet or second host is involved.

#[path = "../../../packages/cli/tests/doctor_support/mod.rs"]
mod doctor_support;

use std::net::SocketAddr;
use std::sync::Arc;

use heartwood_api::server::{self, ServerHandle};
use heartwood_api::views::{NetworkView, PeerRecord, SyncView};
use heartwood_api::{ApiContext, RateLimitConfig};
use heartwood_cli::doctor::HostApi;
use heartwood_cli::doctor::report::{Fact, Finding, Status};
use heartwood_cli::doctor::seams::{
    ChainFacts, DoctorApi, DoctorFs, FloorFacts, NodeView, Probes, ProcFile, ProcView, ProcessView,
    RelayFacts, Subject, World,
};
use heartwood_cli::doctor::view::Reason;
use heartwood_cli::doctor::{DoctorOptions, DoctorProfile, run};
use heartwood_cli::{Role, StatusRow, SupervisedStatus};
use heartwood_difftest::id_vectors;
use heartwood_difftest::subjects::api_v2::{CorpusFile, default_dir};
use heartwood_difftest::subjects::api_v2_served::{HarnessValues, Served};
use heartwood_kernel::Clock;
use heartwood_kernel::SystemClock;
use heartwood_kernel::log::Level;

use doctor_support::{FakeWorld, scope};

const CHAIN: &str = "tour";
const NODE: [u8; 4] = [127, 0, 0, 12];
const GENESIS: &str = "5c97bf2648551e10290801149f85a3fdd5c874d9dc2b1522e834152fb2e6b0f5";
/// The version the served node reports (`software_version` of the harness).
const NODE_VERSION: &str = env!("CARGO_PKG_VERSION");

struct Peers {
    sync: SyncView,
    peers: Vec<PeerRecord>,
}

impl NetworkView for Peers {
    fn sync(&self) -> SyncView {
        self.sync
    }
    fn peers(&self) -> Vec<PeerRecord> {
        self.peers.clone()
    }
}

/// A real API server over the stored chain, on a loopback socket.
struct Edge {
    runtime: tokio::runtime::Runtime,
    server: Option<ServerHandle>,
}

impl Edge {
    fn start(disclose: bool, peers: Option<Peers>) -> Edge {
        Edge::start_on(NODE, disclose, peers)
    }

    /// As [`Edge::start`], with the server bound on `bind`.
    fn start_on(bind: [u8; 4], disclose: bool, peers: Option<Peers>) -> Edge {
        let corpus = CorpusFile::load(&default_dir(), CHAIN).expect("the corpus file");
        let values = HarnessValues::from_meta(corpus.meta.get("harness").expect("a harness"))
            .expect("the harness values");
        let served = Arc::new(
            Served::load(&id_vectors::default_dir(), CHAIN, values).expect("the stored chain"),
        );
        let base = served.context().expect("a context");
        let mut config = base.config.clone();
        config.address = SocketAddr::from((bind, 0));
        config.rate_limit = RateLimitConfig::default();
        config.disclose_peers = disclose;
        let view: Arc<dyn NetworkView> = match peers {
            Some(peers) => Arc::new(peers),
            None => Arc::clone(&base.peers),
        };
        let context = Arc::new(ApiContext {
            config,
            network: Arc::clone(&base.network),
            milestones: Arc::clone(&base.milestones),
            software_version: base.software_version.clone(),
            release: base.release,
            chain: Arc::clone(&base.chain),
            state: Arc::clone(&base.state),
            pool: Arc::clone(&base.pool),
            submitter: Arc::clone(&base.submitter),
            peers: view,
            clock: Arc::new(SystemClock),
        });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime");
        let server = server::start(context, runtime.handle()).expect("the server starts");
        Edge {
            runtime,
            server: Some(server),
        }
    }

    fn addr(&self) -> SocketAddr {
        self.server.as_ref().expect("running").local_addr()
    }
}

impl Drop for Edge {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            self.runtime.block_on(server.stop());
        }
    }
}

/// The fakes of the doctor's tests, with the API of the real server in place of the fake one.
struct Live<'a> {
    fakes: &'a FakeWorld,
    api: HostApi,
}

impl World for Live<'_> {
    fn fs(&self) -> &dyn DoctorFs {
        self.fakes.fs()
    }
    fn api(&self) -> &dyn DoctorApi {
        &self.api
    }
    fn node(&self) -> &dyn NodeView {
        self.fakes.node()
    }
    fn procfs(&self) -> &dyn ProcView {
        self.fakes.procfs()
    }
    fn probes(&self) -> &dyn Probes {
        self.fakes.probes()
    }
    fn processes(&self) -> &dyn ProcessView {
        self.fakes.processes()
    }
    fn clock(&self) -> &dyn Clock {
        self.fakes.clock()
    }
}

/// The relay's options: its API at `api`, the chain of the stored answers, and `reach` as the
/// number of peers it wants.
fn relay_facts(api: SocketAddr, chain_id: u64, reach: u32) -> RelayFacts {
    RelayFacts {
        p2p: SocketAddr::from(([192, 0, 2, 1], 4001)),
        api: Some(api),
        remote_access: Vec::new(),
        minimum_network_reach: reach,
        file_log_level: Level::Info,
        warnings: Vec::new(),
        env_names: Vec::new(),
        chain: ChainFacts {
            genesis_hash: GENESIS.to_owned(),
            chain_id,
            epoch_ms: 1_767_225_600_000,
            block_time_s: 8,
            active_validators: 53,
            election_upgrade: None,
        },
        store_file: std::path::PathBuf::from("/nodes/node1/data/blockchain.db"),
    }
}

/// A world whose relay runs, has its API at `edge` and holds the socket that listens there.
fn world_for(edge: &Edge, chain_id: u64, reach: u32) -> FakeWorld {
    let mut world = FakeWorld::default();
    world.node.relay = Ok(relay_facts(edge.addr(), chain_id, reach));
    world.node.build.version = NODE_VERSION;
    let row = StatusRow {
        pid: Some(4242),
        name: "heartwood-testnet-relay".into(),
        version: NODE_VERSION.into(),
        status: SupervisedStatus::Online,
        uptime: None,
        restarts: 0,
        cpu_percent: None,
        rss_bytes: None,
    };
    world.processes.rows.insert(Role::Relay, (row, None));
    let SocketAddr::V4(api) = edge.addr() else {
        panic!("the edge listens on IPv4");
    };
    listening(&mut world, api.ip().octets(), api.port());
    world
}

/// The relay's process listens on `address:port` (a socket of inode 7).
fn listening(world: &mut FakeWorld, address: [u8; 4], port: u16) {
    let [a, b, c, d] = address;
    let row = format!(
        "   0: {d:02X}{c:02X}{b:02X}{a:02X}:{port:04X} 00000000:0000 0A 00000000:00000000 \
         00:00000000 00000000  1000        0 7 1 0000000000000000 100 0 0 10 0\n"
    );
    let head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    let files = &mut world.procfs.files;
    files.insert(ProcFile::NetTcp.path(), format!("{head}{row}").into_bytes());
    world
        .procfs
        .fd_targets
        .insert(4242, vec!["socket:[7]".into()]);
}

fn findings(world: &FakeWorld, profile: DoctorProfile) -> Vec<Finding> {
    let live = Live {
        fakes: world,
        api: HostApi,
    };
    let options = DoctorOptions {
        profile,
        ..DoctorOptions::default()
    };
    run(&live, &scope("/nodes/node1"), &options).findings
}

fn relay_finding(found: &[Finding], id: &str) -> Finding {
    let pick = found
        .iter()
        .find(|f| f.id.as_str() == id && f.subject == Subject::Relay);
    pick.unwrap_or_else(|| panic!("{id} is in the report"))
        .clone()
}

fn verdict(finding: &Finding) -> (Status, &'static str) {
    (finding.status, finding.advice.key)
}

fn value<'a>(finding: &'a Finding, name: &str) -> Option<&'a Fact> {
    let values = &finding.advice.values;
    values
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, fact)| fact)
}

fn reason(finding: &Finding) -> Option<&'static str> {
    match value(finding, "reason") {
        Some(Fact::Word(word)) => Some(word),
        _ => None,
    }
}

/// Peers at `height`, two of them, with versions.
fn peers_at(height: u32, syncing: bool, target: Option<u32>) -> Peers {
    let peer = |byte: u8| PeerRecord {
        node_id: [byte; 32],
        version: Some(NODE_VERSION.into()),
        height: Some(height),
    };
    Peers {
        sync: SyncView {
            syncing,
            target_height: target,
            far_behind: false,
            unknown_activation: None,
        },
        peers: vec![peer(1), peer(2)],
    }
}

#[test]
fn a_healthy_node_passes_every_check_that_reads_the_api() {
    // The relay binds its API on every interface, as one that serves the onboarding proof does,
    // and the doctor reaches it on 127.0.0.1, so the server listens there.
    let peers = Some(peers_at(18, false, Some(18)));
    let edge = Edge::start_on([127, 0, 0, 1], true, peers);
    let mut world = world_for(&edge, 27_668, 2);
    world.node.floor = Ok(FloorFacts {
        refused_now: false,
        refused_from: Vec::new(),
    });
    let every_interface = SocketAddr::from(([0, 0, 0, 0], edge.addr().port()));
    world.node.relay = Ok(relay_facts(every_interface, 27_668, 2));
    listening(&mut world, [0, 0, 0, 0], every_interface.port());
    let found = findings(&world, DoctorProfile::Onboarding);
    for (id, expected) in [
        ("sync.state", (Status::Pass, "synced")),
        ("peers.count", (Status::Pass, "enough")),
        ("peers.height", (Status::Pass, "close")),
        ("version.installed", (Status::Pass, "same")),
        ("version.floor", (Status::Pass, "ok")),
        ("onboarding.sync-proof", (Status::Pass, "ready")),
    ] {
        let finding = relay_finding(&found, id);
        assert_eq!(verdict(&finding), expected, "{id}: {finding:#?}");
    }
    // The peers carry no address, whatever the check: the one check that needs one says so.
    let diversity = relay_finding(&found, "peers.diversity");
    assert_eq!(diversity.status, Status::Unknown);
    assert_eq!(reason(&diversity), Some(Reason::NoPeerAddresses.name()));
    // No API check says that the doctor does not read a route.
    for finding in &found {
        assert_ne!(
            reason(finding),
            Some(Reason::ApiNotRead.name()),
            "{}",
            finding.id.as_str()
        );
    }
}

#[test]
fn a_node_behind_its_peers_warns_on_the_sync_state_and_the_peers_height() {
    let edge = Edge::start(true, Some(peers_at(40, true, Some(40))));
    let world = world_for(&edge, 27_668, 2);
    let found = findings(&world, DoctorProfile::Default);
    let state = relay_finding(&found, "sync.state");
    assert_eq!(verdict(&state), (Status::Warn, "catching-up"));
    let height = relay_finding(&found, "peers.height");
    assert_eq!(verdict(&height), (Status::Warn, "behind"));
}

#[test]
fn a_node_with_fewer_peers_than_the_configuration_wants_warns_and_one_with_none_fails() {
    let edge = Edge::start(true, Some(peers_at(18, false, Some(18))));
    let world = world_for(&edge, 27_668, 20);
    let count = relay_finding(&findings(&world, DoctorProfile::Default), "peers.count");
    assert_eq!(verdict(&count), (Status::Warn, "few"));
    // Disclosure on and no peer: a count of none.
    let alone = Edge::start(true, None);
    let world = world_for(&alone, 27_668, 20);
    let count = relay_finding(&findings(&world, DoctorProfile::Default), "peers.count");
    assert_eq!(verdict(&count), (Status::Fail, "none"));
}

#[test]
fn a_node_that_hides_its_peers_gives_the_reason_for_the_checks_that_need_them() {
    let edge = Edge::start(false, None);
    let world = world_for(&edge, 27_668, 2);
    let found = findings(&world, DoctorProfile::Default);
    for id in ["peers.count", "peers.height", "version.peers"] {
        let finding = relay_finding(&found, id);
        assert_eq!(finding.status, Status::Unknown, "{id}");
        assert_eq!(reason(&finding), Some(Reason::PeersHidden.name()), "{id}");
    }
    // The sync state does not need them.
    let state = relay_finding(&found, "sync.state");
    assert_eq!(verdict(&state), (Status::Pass, "synced"));
}

#[test]
fn a_configuration_for_another_chain_than_the_node_serves_is_unknown_with_that_reason() {
    let edge = Edge::start(true, Some(peers_at(18, false, Some(18))));
    // The configuration names a chain id one above the served chain's.
    let world = world_for(&edge, 27_669, 2);
    let found = findings(&world, DoctorProfile::Default);
    for id in ["sync.state", "peers.count", "peers.height"] {
        let finding = relay_finding(&found, id);
        assert_eq!(finding.status, Status::Unknown, "{id}");
        assert_eq!(reason(&finding), Some(Reason::ChainMismatch.name()), "{id}");
    }
}

#[test]
fn a_running_node_whose_version_differs_from_the_installed_build_asks_for_a_restart() {
    let edge = Edge::start(false, None);
    let mut world = world_for(&edge, 27_668, 2);
    // The installed build is newer than the version the node reports.
    world.node.build.version = "0.3.0";
    let found = findings(&world, DoctorProfile::Default);
    let installed = relay_finding(&found, "version.installed");
    assert_eq!(verdict(&installed), (Status::Warn, "restart-pending"));
}

#[test]
fn the_floor_counts_the_time_to_a_later_milestone_in_the_block_time_of_the_node() {
    let edge = Edge::start(false, None);
    let mut world = world_for(&edge, 27_668, 2);
    world.node.floor = Ok(FloorFacts {
        refused_now: false,
        refused_from: vec![100],
    });
    let found = findings(&world, DoctorProfile::Default);
    let floor = relay_finding(&found, "version.floor");
    assert_eq!(verdict(&floor), (Status::Warn, "later"));
    // 82 blocks from the tip of 18, at the configuration's block time.
    assert_eq!(value(&floor, "days"), Some(&Fact::Int(0)));
}
