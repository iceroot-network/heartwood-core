//! Two nodes of different chains on loopback over real TLS, each built the way a node is: a key,
//! a listener that judges the hello of every connection, a dial that states the node's hello from
//! its own chain. Each dials the other. The accepting side answers the hello with the code of its
//! refusal and closes (`docs/spec/wire.md`, "Refusal codes of this file"), so each node's peer
//! record of the other shows the code `chain_id_mismatch` as its own refusal, and the dialer is
//! told the code in the answer and records it on the peer it dialled as the peer's refusal.
//!
//! Every hello is well formed and states the chain its node runs; nothing is crafted.

#![cfg(all(feature = "node", feature = "difftest"))]

mod chain_support;
mod peer_fakes;
mod server_support;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use heartwood_crypto::Network;
use heartwood_p2p::errors::SessionError;
use heartwood_p2p::handshake::{HelloExchange, HelloIdentity, HelloRefusal, dialer_hellos};
use heartwood_p2p::monitor::CleanseOptions;
use heartwood_p2p::nes::{ConnectOptions, Session};
use heartwood_p2p::node_services::{NodeServices, PeerSide};
use heartwood_p2p::peer::{Peer, SharedPeer};
use heartwood_p2p::scoring::{self, Scoring, Violation};
use heartwood_p2p::server::wire::NodeWire;
use heartwood_p2p::server::{P2pServer, ServerParts};
use heartwood_p2p::testing::server::{FakeChain, FakeNode, RecordedEvents, StubHandlers};
use heartwood_p2p::tls::{NodeId, NodeIdentity, PeerPins};
use heartwood_p2p::transport::Dial;
use heartwood_p2p::{ChainView, PeerRepository};
use heartwood_primitives::Address;
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use server_support::*;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

const WAIT: Duration = Duration::from_secs(10);

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
}

/// The address node `n` dials from.
fn source(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 12, 1, n))
}

/// The address node `n` listens on.
fn host(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 12, 2, n))
}

/// A peer side over a repository, as a node's is: it notes the refused hello on the peer held or
/// pending at the address, else keeps it for the address.
struct RepositorySide {
    repository: Arc<PeerRepository>,
    clock: Arc<heartwood_kernel::ManualClock>,
}

impl PeerSide for RepositorySide {
    fn accept(&self, _ip: IpAddr, _port: u16) {}

    fn is_peer(&self, ip: IpAddr) -> bool {
        self.repository.has(ip)
    }

    fn record_version(&self, _ip: IpAddr, _version: &str) {}

    fn mark_stale(&self, _ip: IpAddr) {}

    fn record_violation(&self, ip: IpAddr, violation: Violation) {
        let now = heartwood_kernel::Clock::now_ms(&*self.clock);
        scoring::record_address(&self.repository, ip, violation, now);
    }

    fn record_hello_refusal(&self, ip: IpAddr, code: &'static str) {
        let now = heartwood_kernel::Clock::now_ms(&*self.clock);
        self.repository.note_hello_refused(ip, code, now);
    }

    fn peers(&self) -> Vec<Peer> {
        let peers = self.repository.peers();
        peers.iter().map(|peer| peer.with(|p| p.clone())).collect()
    }

    fn remove_validators(&self, _validators: &[Address]) {}

    fn is_cold_start(&self) -> bool {
        false
    }

    fn complete_cold_start(&self) {}

    fn cleanse(&self, _options: CleanseOptions) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// A node of the chain `chain_id`, listening on [`host`] and dialling from [`source`].
struct Node {
    id: NodeIdentity,
    chain: Arc<dyn ChainView>,
    dial_expecting: heartwood_p2p::tls::DialExpecting,
    keys: Arc<heartwood_p2p::tls::PeerKeys>,
    server: Arc<P2pServer>,
    repository: Arc<PeerRepository>,
    scoring: Arc<Scoring>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Node {
    async fn start(n: u8, chain_id: u64) -> Node {
        Node::start_on(n, chain_id, None).await
    }

    /// [`Node::start`] on the genesis hash `genesis`, when it is not the development one.
    async fn start_on(n: u8, chain_id: u64, genesis: Option<[u8; 32]>) -> Node {
        let (milestones, mut network): (_, Network) = devnet();
        network.chain_id = chain_id;
        if let Some(hash) = genesis {
            network.genesis_hash = Some(hash);
        }
        Node::start_over(n, FakeChain::at(10, milestones, network).expect("a chain")).await
    }

    /// A node of `chain`, as [`Node::start`] builds one.
    async fn start_over(n: u8, chain: FakeChain) -> Node {
        let id = identity(n);
        let node = Arc::new(FakeNode::new(chain));
        let hello = Arc::new(HelloIdentity::new(id.node_id(), 4002, "0.4.2"));
        let pins = Arc::new(PeerPins::default());
        let NodeWire {
            wire,
            dial_expecting,
            keys,
            ..
        } = NodeWire::with_pins(&id, Some(source(n)), pins, hello).expect("a wire");
        let repository = Arc::new(PeerRepository::new());
        let clock = Arc::new(heartwood_kernel::ManualClock::new(START_MS));
        let peers = Arc::new(RepositorySide {
            repository: Arc::clone(&repository),
            clock: Arc::clone(&clock),
        });
        let scoring = Arc::new(Scoring::default());
        let parts = ServerParts {
            options: heartwood_p2p::server::ServerOptions {
                host: host(n),
                ..options()
            },
            node: node.clone(),
            peers,
            handlers: Arc::new(StubHandlers::default()),
            events: Arc::new(RecordedEvents::default()),
            scoring: Arc::clone(&scoring),
        };
        let server = P2pServer::bind_wire_with_clock(parts, clock, wire)
            .await
            .expect("a server");
        let server = Arc::new(server);
        let (stop, signal) = watch::channel(false);
        let serving = Arc::clone(&server);
        let task = tokio::spawn(async move { serving.serve(signal).await });
        Node {
            id,
            chain: node.chain(),
            dial_expecting,
            keys,
            server,
            repository,
            scoring,
            stop,
            task,
        }
    }

    fn address(&self) -> SocketAddr {
        self.server.local_addr()
    }

    async fn finish(self) {
        self.stop.send(true).expect("the server is listening");
        self.task.await.expect("the server stops");
    }

    /// The hello exchange this node makes for a dial of `to`, from its own chain.
    fn exchange(&self, to: &Node) -> HelloExchange {
        let identity = HelloIdentity::new(self.id.node_id(), 4002, "0.4.2");
        let keys = Arc::clone(&self.keys);
        let source = dialer_hellos(identity, Arc::clone(&self.chain), keys);
        source(to.address()).expect("this node can state a hello")
    }

    /// A session from this node to `to`, pinned to the id this node knows `to` by.
    async fn dial(&self, to: &Node) -> Result<Session, SessionError> {
        let (dial, expected): (_, NodeId) = (Arc::clone(&self.dial_expecting), to.id.node_id());
        let dial: Dial = Arc::new(move |address| dial(address, expected));
        let options = ConnectOptions {
            retries: 0,
            ..ConnectOptions::default()
        };
        let hook = Arc::new(|_: SessionError| {});
        let hello = Some(self.exchange(to));
        let (session, connected) = Session::connect_hello(to.address(), options, hello, hook, dial);
        tokio::time::timeout(WAIT, connected)
            .await
            .expect("the dial ends")
            .map(|()| session)
    }
}

#[tokio::test]
async fn two_nodes_of_different_chains_refuse_each_other_and_each_record_shows_the_code() {
    mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    let (a, b) = (Node::start(1, 27_668).await, Node::start(2, 27_669).await);
    let (a_at_b, b_at_a) = (source(1), source(2));
    let now = START_MS;

    // Neither node holds the other: the code is kept for the address.
    let refused = a.dial(&b).await.expect_err("b refuses the hello of a");
    // The dialer is told the code, exactly: the reply to its hello carries it, as the whole payload.
    assert_eq!(
        refused,
        SessionError::HelloRefusedByPeer(HelloRefusal::ChainId)
    );
    let kept = b.repository.hello_refused_at(a_at_b, now).expect("kept");
    assert_eq!(kept.code, "chain_id_mismatch");
    assert_eq!(a.repository.hello_refused_at(b_at_a, now), None);
    b.dial(&a).await.expect_err("a refuses the hello of b");
    let kept = a.repository.hello_refused_at(b_at_a, now).expect("kept");
    assert_eq!(kept.code, "chain_id_mismatch");

    // The scoring is the one a refused hello has always had: 25 for the address.
    assert_eq!(b.scoring.score(a_at_b, now), 25);
    assert_eq!(a.scoring.score(b_at_a, now), 25);

    // A node that holds the other as a peer shows the code on the peer's record.
    let held = SharedPeer::new(Peer::new(a_at_b, 4002));
    b.repository.set(held.clone());
    a.dial(&b)
        .await
        .expect_err("b refuses the hello of a again");
    let note = held.with(|peer| peer.hello_refused).expect("the record");
    assert_eq!(note.code, "chain_id_mismatch");
    assert!(held.with(|peer| peer.violations.is_empty()), "no violation");

    a.finish().await;
    b.finish().await;
}

#[tokio::test]
async fn two_nodes_of_one_chain_accept_each_other_and_record_no_refusal() {
    mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    let (a, b) = (Node::start(3, 27_668).await, Node::start(4, 27_668).await);
    let session = a.dial(&b).await.expect("the hellos are accepted");
    drop(session);
    assert_eq!(b.repository.hello_refused_at(source(3), START_MS), None);
    assert!(b.repository.refused_addresses(START_MS).is_empty());
    a.finish().await;
    b.finish().await;
}

#[tokio::test]
async fn two_nodes_of_different_genesis_hashes_refuse_each_other_with_that_code() {
    mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    let (a, b) = (
        Node::start_on(5, 27_668, Some([0xcd; 32])).await,
        Node::start(6, 27_668).await,
    );
    let refused = a.dial(&b).await.expect_err("b refuses the hello of a");
    assert_eq!(
        refused,
        SessionError::HelloRefusedByPeer(HelloRefusal::Genesis)
    );
    let kept = b
        .repository
        .hello_refused_at(source(5), START_MS)
        .expect("kept");
    assert_eq!((kept.code, kept.by_peer), ("genesis_mismatch", false));
    a.finish().await;
    b.finish().await;
}

#[tokio::test]
async fn the_dialer_of_a_refused_hello_records_the_code_on_the_peer_it_dialled() {
    use heartwood_p2p::connector::Connector;
    use heartwood_p2p::seams::PeerClient;
    use peer_fakes::{Fixture, Rules, chain_at, options as client_options};

    mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    let (a, b) = (Node::start(7, 27_668).await, Node::start(8, 27_669).await);
    // The dialer is a node's client: the real connector with the node's dial and hello source,
    // under the communicator that records what a request to a peer ends in.
    let expected = b.id.node_id();
    let dial_expecting = Arc::clone(&a.dial_expecting);
    let dial: Dial = Arc::new(move |address| dial_expecting(address, expected));
    let identity = HelloIdentity::new(a.id.node_id(), 4002, "0.4.2");
    let hellos = dialer_hellos(identity, Arc::clone(&a.chain), Arc::clone(&a.keys));
    let connector = Connector::over(dial, hellos);
    let fixture = Fixture::over(connector, Rules::default(), chain_at(10), client_options());
    let held = SharedPeer::new(Peer::new(b.address().ip(), b.address().port()));
    let reply = fixture.communicator.get_peers(&held, true).await;
    assert_eq!(reply, None);
    let note = held.snapshot().hello_refused.expect("the code is noted");
    assert_eq!((note.code, note.by_peer), ("chain_id_mismatch", true));
    // It is a refusal by the peer and no fault of the peer: nothing is scored against it.
    assert!(held.with(|peer| peer.violations.is_empty()), "no violation");
    // The node on the other side noted its own refusal of the dialer.
    let own = b
        .repository
        .hello_refused_at(source(7), START_MS)
        .expect("kept");
    assert_eq!((own.code, own.by_peer), ("chain_id_mismatch", false));
    a.finish().await;
    b.finish().await;
}

/// A development chain at `height` whose milestones set the protocol version of each
/// `(height, version)` of `steps` from that height.
fn stepped(height: u32, steps: &[(u32, u16)]) -> FakeChain {
    let (_, network): (_, Network) = devnet();
    let mut entries =
        vec![serde_json::json!({"height": 1, "activeValidators": 53, "blockTime": 8})];
    for &(from, version) in steps {
        match from {
            1 => entries[0]["protocolVersion"] = serde_json::json!(version),
            _ => entries.push(serde_json::json!({"height": from, "protocolVersion": version})),
        }
    }
    let text = serde_json::json!({ "milestones": entries }).to_string();
    let milestones = heartwood_crypto::Milestones::load(&text, network.hrp).expect("milestones");
    FakeChain::at(height, milestones, network).expect("a chain")
}

/// Nodes `n` at `a` and `n + 1` at `b` on `steps` dial each other: both hellos are accepted
/// both ways, and neither side records a refusal.
async fn dial_both_ways(n: u8, steps: &[(u32, u16)], a: u32, b: u32) {
    let first = Node::start_over(n, stepped(a, steps)).await;
    let second = Node::start_over(n + 1, stepped(b, steps)).await;
    let forth = first.dial(&second).await.map(drop);
    let back = second.dial(&first).await.map(drop);
    assert_eq!(
        (forth, back),
        (Ok(()), Ok(())),
        "a node at {a} and one at {b}"
    );
    assert!(first.repository.refused_addresses(START_MS).is_empty());
    assert!(second.repository.refused_addresses(START_MS).is_empty());
    first.finish().await;
    second.finish().await;
}

#[tokio::test]
async fn a_node_syncing_from_genesis_and_a_peer_past_a_later_scheduled_step_dial_each_other() {
    mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    // The testnet's schedule (2 from height 1, 3 from 36,000) and one more step, to 4.
    let steps = [(1, 2), (36_000, 3), (200_000, 4)];
    dial_both_ways(11, &steps, 1, 103_000).await;
    dial_both_ways(13, &steps, 1, 200_001).await;
}

#[tokio::test]
async fn an_in_sync_pair_dials_each_other_across_the_first_of_two_scheduled_steps() {
    mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    dial_both_ways(15, &[(1, 1), (100, 2), (200, 3)], 99, 100).await;
}
