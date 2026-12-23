//! The doctor's API reader against the real HTTP server of the node API, on a loopback socket,
//! over a stored chain (`tour`).
//!
//! The doctor sends the POST of `docs/spec/api.md` through its own client (`heartwood_cli::http`,
//! behind `HostApi`) and reads the answer of the API's routes; nothing in a request or an answer
//! is altered. The answers are held against the stored ones of the route corpus, which the
//! reference model wrote. No devnet, no node process and no second host is involved.

use std::net::SocketAddr;
use std::sync::Arc;

use heartwood_api::server::{self, ServerHandle};
use heartwood_api::views::{NetworkView, PeerRecord, SyncView};
use heartwood_api::{ApiContext, RateLimitConfig};
use heartwood_cli::doctor::HostApi;
use heartwood_cli::doctor::sources::api::{
    ApiContext as Reader, ApiNetwork, peers_of, read_block, read_network,
    read_network_configuration, read_network_status, read_node_version, status_of, syncing_of,
    tip_of,
};
use heartwood_cli::doctor::view::{Budget, Reason};
use heartwood_difftest::id_vectors;
use heartwood_difftest::subjects::api_v2::{CorpusFile, default_dir};
use heartwood_difftest::subjects::api_v2_served::{HarnessValues, Served};
use heartwood_kernel::SystemClock;
use serde_json::Value;

const CHAIN: &str = "tour";
/// The address a devnet node's API listens at (`127.P.(10+k)`, here node 1).
const NODE: [u8; 4] = [127, 0, 0, 11];

/// The peers and the sync status the API shows.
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
    corpus: CorpusFile,
}

impl Edge {
    /// The server with `limit` as its rate limit, `disclose` as the peer disclosure and `peers`
    /// as its view of the network.
    fn start(limit: RateLimitConfig, disclose: bool, peers: Option<Peers>) -> Edge {
        let corpus = CorpusFile::load(&default_dir(), CHAIN).expect("the corpus file");
        let values = HarnessValues::from_meta(corpus.meta.get("harness").expect("a harness"))
            .expect("the harness values");
        let served = Arc::new(
            Served::load(&id_vectors::default_dir(), CHAIN, values).expect("the stored chain"),
        );
        let base = served.context().expect("a context");
        let mut config = base.config.clone();
        config.address = SocketAddr::from((NODE, 0));
        config.rate_limit = limit;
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
            corpus,
        }
    }

    fn addr(&self) -> SocketAddr {
        self.server.as_ref().expect("running").local_addr()
    }

    /// The stored answer of the case `name`.
    fn stored(&self, name: &str) -> Value {
        let case = self.corpus.cases.iter().find(|case| case.id == name);
        let case = case.unwrap_or_else(|| panic!("no case {name}"));
        case.response.clone().expect("a stored answer")
    }
}

impl Drop for Edge {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            self.runtime.block_on(server.stop());
        }
    }
}

fn default_limit() -> RateLimitConfig {
    RateLimitConfig::default()
}

/// The reader for `edge`: the doctor's own client and a fresh budget.
struct Read<'a> {
    edge: &'a Edge,
    api: HostApi,
    budget: Budget,
    clock: SystemClock,
}

impl<'a> Read<'a> {
    fn new(edge: &'a Edge) -> Read<'a> {
        let now = heartwood_kernel::Clock::now_ms(&SystemClock);
        Read {
            edge,
            api: HostApi,
            budget: Budget::new(now, std::time::Duration::from_secs(5)),
            clock: SystemClock,
        }
    }

    fn context(&self) -> Reader<'_> {
        Reader {
            api: &self.api,
            address: self.edge.addr(),
            budget: &self.budget,
            clock: &self.clock,
        }
    }
}

#[test]
fn the_doctor_reads_the_network_and_the_tip_of_a_stored_chain_as_the_reference_wrote_them() {
    let edge = Edge::start(default_limit(), false, None);
    let read = Read::new(&edge);
    let network = read_network(&read.context()).expect("the network");
    let stored = edge.stored("tour/network/list");
    assert_eq!(
        network,
        ApiNetwork {
            network: stored["network_identifiers"][0]["network"]
                .as_str()
                .expect("a name")
                .to_owned(),
        }
    );
    let status = read_network_status(&read.context(), &network).expect("the status");
    let stored = edge.stored("tour/network/status");
    let index = stored["current_block_identifier"]["index"].as_u64();
    assert_eq!(Some(u64::from(status.current_index)), index);
    assert_eq!(
        stored["current_block_identifier"]["hash"].as_str(),
        Some(status.tip_id.as_str())
    );
    assert_eq!(
        stored["genesis_block_identifier"]["hash"].as_str(),
        Some(status.genesis_id.as_str())
    );
    assert_eq!(
        stored["metadata"]["chain_id"].as_u64(),
        Some(status.chain_id)
    );
    // A node without a peer shows no target, reports itself synced and lists no peers.
    assert_eq!(status.target_index, None);
    let facts = status_of(&status);
    assert_eq!((facts.synced, facts.blocks_count), (true, 0));
    assert!(!syncing_of(&status).syncing);
    assert_eq!(
        peers_of(&status).expect_err("hidden").reason,
        Reason::PeersHidden
    );
    // The tip is made from the same answer: two requests in all.
    let tip = tip_of(&status, 1_767_225_600_000);
    assert_eq!(u64::from(tip.height), index.expect("an index"));
    assert_eq!(read.budget.requests_taken(), 2);
}

#[test]
fn a_node_behind_its_peers_and_listing_them_is_read_as_the_node_shows_it() {
    let peers = Peers {
        sync: SyncView {
            syncing: true,
            target_height: Some(40),
            far_behind: false,
            unknown_activation: None,
        },
        peers: vec![
            PeerRecord {
                node_id: [2; 32],
                version: Some("0.1.0".into()),
                height: Some(40),
            },
            PeerRecord {
                node_id: [1; 32],
                version: None,
                height: None,
            },
        ],
    };
    let edge = Edge::start(default_limit(), true, Some(peers));
    let read = Read::new(&edge);
    let network = read_network(&read.context()).expect("the network");
    let status = read_network_status(&read.context(), &network).expect("the status");
    let facts = status_of(&status);
    assert_eq!(
        (facts.synced, facts.now, facts.blocks_count),
        (false, 18, 22)
    );
    let syncing = syncing_of(&status);
    assert_eq!((syncing.syncing, syncing.blocks), (true, 22));
    let listed = peers_of(&status).expect("peers");
    assert_eq!(listed.total_count, 2);
    // The node orders its peers by node id.
    assert_eq!(listed.peers[0].node_id, "01".repeat(32));
    assert_eq!(listed.peers[0].height, None);
    assert_eq!(listed.peers[1].node_id, "02".repeat(32));
    assert_eq!(listed.peers[1].height, Some(40));
    assert_eq!(listed.peers[1].version.as_deref(), Some("0.1.0"));
}

#[test]
fn a_node_with_disclosure_on_and_no_peer_has_a_count_of_none() {
    let edge = Edge::start(default_limit(), true, None);
    let read = Read::new(&edge);
    let network = read_network(&read.context()).expect("the network");
    let status = read_network_status(&read.context(), &network).expect("the status");
    let listed = peers_of(&status).expect("an empty list");
    assert_eq!((listed.total_count, listed.peers.len()), (0, 0));
}

#[test]
fn the_edge_s_rate_limit_is_unknown_as_rate_limited_and_not_asked_again() {
    let limit = RateLimitConfig {
        enabled: true,
        requests: 1,
        window_seconds: 60,
    };
    let edge = Edge::start(limit, false, None);
    let read = Read::new(&edge);
    assert!(read_network(&read.context()).is_ok());
    let limited = read_network(&read.context()).expect_err("limited");
    assert_eq!(limited.reason, Reason::RateLimited);
    assert_eq!(read.budget.requests_taken(), 2);
}

#[test]
fn the_doctor_reads_the_version_the_chain_identity_and_block_2_as_the_reference_wrote_them() {
    let edge = Edge::start(default_limit(), false, None);
    let read = Read::new(&edge);
    let network = read_network(&read.context()).expect("the network");
    let version = read_node_version(&read.context(), &network).expect("the version");
    let stored = edge.stored("tour/network/options");
    assert_eq!(
        stored["version"]["node_version"].as_str(),
        Some(version.as_str())
    );
    let configuration =
        read_network_configuration(&read.context(), &network).expect("the configuration");
    let stored = edge.stored("tour/network/configuration");
    assert_eq!(stored["chain_id"].as_u64(), Some(configuration.chain_id));
    assert_eq!(
        stored["genesis_hash"].as_str(),
        Some(configuration.genesis_id.as_str())
    );
    let block_time = stored["milestone"]["blockTime"].as_u64();
    assert_eq!(block_time, Some(u64::from(configuration.block_time_s)));
    // Block 2: the id, the height and the slot's second the stored answer shows.
    let block = read_block(&read.context(), &network, 2)
        .expect("block 2")
        .expect("the chain has a block 2");
    let stored = edge.stored("tour/block/index-2");
    let identifier = &stored["block"]["block_identifier"];
    assert_eq!(identifier["hash"].as_str(), Some(block.id.as_str()));
    assert_eq!(identifier["index"].as_u64(), Some(u64::from(block.height)));
    let seconds = stored["block"]["metadata"]["timestamp_seconds"].as_u64();
    assert_eq!(seconds, block.timestamp.map(u64::from));
    // A height above the tip is no block, which is not an unknown.
    let above = read_block(&read.context(), &network, 19).expect("read");
    assert_eq!(above, None);
    // Five requests in all: the list, the options, the configuration and the two blocks.
    assert_eq!(read.budget.requests_taken(), 5);
}
