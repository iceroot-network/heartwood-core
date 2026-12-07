//! The fork choice's conflicting claims through the real path: a blockchain follower on a real
//! node thread (a chain by slot that enforces finality, forged by the production builders), the
//! relay's own `MonitorNetwork`, and the network monitor over the real connector, communicator,
//! verifier and sanctions against the production server over real TLS on an in-memory pipe. The
//! peer's blocks are those of the peer-to-peer crate's tests (production encoders, real consensus
//! signatures); the follower's choice is made by the real node on its own chain, from the claims
//! the real monitor names. Nothing is crafted or altered after it was built.
//!
//! The two chains are not one chain: what joins them is the height. The node's finalized height is
//! `F`; the peer's chain forks from the verifier's chain after block `F - 1`, and the verifier's
//! view of finality is set to `F` when the test says so.

#![cfg(feature = "difftest")]
#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../p2p/tests/chain_support/mod.rs"]
mod chain_support;
#[path = "../../blockchain/tests/common/mod.rs"]
mod common;
#[path = "../../p2p/tests/server_support/mod.rs"]
mod server_support;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use chain_support::served_node::{ServedNode, connector, serve};
use chain_support::{TestChain, chain, fork};
use heartwood_blockchain::follower::{Follower, FollowerHandle, FollowerOptions, FollowerParts};
use heartwood_blockchain::{IncomingBlock, Node, QueueLimits};
use heartwood_core::app::follow::MonitorNetwork;
use heartwood_kernel::{Clock, ManualClock};
use heartwood_p2p::conflict::ConflictSanctions;
use heartwood_p2p::connector::Connector;
use heartwood_p2p::diversity::Sampler;
use heartwood_p2p::options::P2pOptions;
use heartwood_p2p::seams::{PeerAcceptor, PeerClient};
use heartwood_p2p::utils::rules::Rules;
use heartwood_p2p::view::{NoEvents, OnlineSink};
use heartwood_p2p::{
    AcceptOptions, ChainView, Communicator, CommunicatorParts, MonitorParts, NetworkMonitor, Peer,
    PeerRepository, PeerVerifier, SharedPeer,
};
use heartwood_p2p_wire::replies::PeerAddress;
use heartwood_primitives::Address;
use heartwood_primitives::mldsa;
use server_support::{START_MS, VERSION, options as server_options};

fn at(last: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, last])
}

fn source() -> IpAddr {
    IpAddr::from([192, 0, 2, 200])
}

const PING: Duration = Duration::from_secs(30);

struct Online;

impl OnlineSink for Online {
    fn set_version(&self, _validator: Address, _round: u32, _version: String) {}
}

struct NoAcceptor;

impl PeerAcceptor for NoAcceptor {
    fn validate_peer_ip(&self, _peer: &mut PeerAddress, _options: AcceptOptions) -> bool {
        false
    }
    async fn validate_and_accept(&self, _peer: PeerAddress, _options: AcceptOptions) {}
}

type Client = Communicator<Connector, PeerVerifier, Rules>;
type Monitor = NetworkMonitor<Client, NoAcceptor, Rules>;

/// The node's side: a real node thread on a chain by slot that enforces finality, held to its tip.
struct Local {
    net: Arc<common::Net>,
    clock: Arc<ManualClock>,
    node: Node,
    _scratch: common::Scratch,
    /// The node's tip height.
    tip: u32,
    /// The finalized height of the node's tally at its tip.
    finalized: u32,
}

fn local(name: &str) -> Local {
    let net = Arc::new(common::Net::with_milestones(
        4,
        2,
        common::lifted::milestones(true),
    ));
    let (blocks, state) = common::lifted::honest_chain(&net, common::lifted::thirteen_slots());
    let scratch = common::Scratch::new(name);
    let clock = Arc::new(ManualClock::new(10_000_000));
    let node = common::lifted::spawn_node(&net, &scratch, clock.clone());
    for bytes in blocks {
        node.handle()
            .handle_incoming_block(IncomingBlock { bytes }, false)
            .expect("queued");
    }
    let tip = state.height();
    common::lifted::wait_height(&node.handle(), tip);
    let committed = node.handle().committed();
    let finalized = committed
        .finality
        .as_ref()
        .expect("a tally")
        .finalized_height;
    assert!(
        1 < finalized && finalized < tip,
        "the chain finalizes part of itself"
    );
    // The tip is young for the follower: nothing to download.
    let stamp = committed.last_blocks.last().expect("a tip").block.timestamp;
    clock.set((i64::from(stamp) + 1) * 1_000);
    Local {
        net,
        clock,
        node,
        _scratch: scratch,
        tip,
        finalized,
    }
}

/// The peer's side and the monitor, as in the peer-to-peer crate's sanction tests.
struct Remote {
    client: Arc<Client>,
    monitor: Arc<Monitor>,
    repository: Arc<PeerRepository>,
    clock: Arc<ManualClock>,
    chain: Arc<TestChain>,
    conflicts: Arc<ConflictSanctions>,
    served: Arc<ServedNode>,
    peer: SharedPeer,
}

async fn remote(
    ours: Vec<Arc<heartwood_p2p::chain::ChainBlock>>,
    theirs: Vec<Arc<heartwood_p2p::chain::ChainBlock>>,
) -> Remote {
    mldsa::selftest::run().expect("the start-up self-test passes");
    let served = Arc::new(ServedNode::new(theirs));
    let mut servers = HashMap::new();
    servers.insert(at(1), serve(&served, server_options(), vec![]).await);
    let chain = Arc::new(TestChain::new(ours));
    let clock = Arc::new(ManualClock::new(START_MS));
    let repository = Arc::new(PeerRepository::new());
    let options = Arc::new(P2pOptions {
        version: VERSION.to_owned(),
        minimum_network_reach: 1,
        ..P2pOptions::default()
    });
    let conflicts = Arc::new(ConflictSanctions::new(
        Duration::from_secs(600),
        clock.clone(),
    ));
    let verifier = PeerVerifier::new(chain.clone(), chain.clone(), clock.clone())
        .with_conflicts(Arc::clone(&conflicts));
    let client = Arc::new(
        Communicator::new(CommunicatorParts {
            transport: Arc::new(connector(servers, source())),
            verifier: Arc::new(verifier),
            rules: Arc::new(Rules::new(100, 25)),
            repository: Arc::clone(&repository),
            chain: chain.clone(),
            online: Arc::new(Online),
            attestations: heartwood_p2p::attestation::AttestationStore::new(),
            events: Arc::new(NoEvents),
            options: Arc::clone(&options),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
        })
        .expect("the options name a version"),
    );
    let view: Arc<dyn ChainView> = chain.clone();
    let wall: Arc<dyn Clock> = clock.clone();
    let monitor = Arc::new(
        NetworkMonitor::new(MonitorParts {
            client: Arc::clone(&client),
            acceptor: Arc::new(NoAcceptor),
            rules: Arc::new(Rules::new(100, 25)),
            repository: Arc::clone(&repository),
            chain: view,
            events: Arc::new(NoEvents),
            options: Arc::clone(&options),
            clock: wall,
            sampler: Sampler::from_os().expect("a random source"),
            runtime: tokio::runtime::Handle::current(),
        })
        .with_conflicts(Arc::clone(&conflicts)),
    );
    let peer = SharedPeer::new(Peer::new(at(1), 4002));
    repository.set(peer.clone());
    Remote {
        client,
        monitor,
        repository,
        clock,
        chain,
        conflicts,
        served,
        peer,
    }
}

impl Remote {
    async fn full_ping(&self) {
        let pinged = self.client.ping(&self.peer, PING, false, true, false).await;
        assert!(pinged.expect("the ping is answered").is_some());
    }

    async fn fast_ping(&self) {
        let pinged = self.client.ping(&self.peer, PING, false, true, true).await;
        assert!(pinged.expect("the ping is answered").is_some());
    }

    /// The real follower over the node, with the relay's `MonitorNetwork` over the monitor.
    fn follow(&self, local: &Local) -> (FollowerHandle, tokio::task::JoinHandle<()>) {
        let mut options = FollowerOptions::new(&local.net.milestones, 0, QueueLimits::default());
        options.timing.poll = Duration::from_millis(20);
        options.timing.no_block_wait = Duration::from_millis(20);
        options.timing.not_synced_wait = Duration::from_millis(20);
        let (follower, handle) = Follower::new(FollowerParts {
            network: MonitorNetwork {
                monitor: Arc::clone(&self.monitor),
                may_start_alone: true,
            },
            handoff: local.node.handle(),
            node: local.node.handle(),
            clock: local.clock.clone(),
            options,
        });
        let task = tokio::spawn(async move {
            let _ = follower.run().await;
        });
        (handle, task)
    }
}

/// Wait, in real time, until `done`.
async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..1_500 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

/// A peer on a fork whose common block lies below the node's finalized height: the real node's
/// fork choice names it, the follower tells the relay's `MonitorNetwork`, the monitor verifies the
/// peer fully once more, and that verification, which finds the conflict itself, sanctions it. No
/// other ping runs: the peer was pinged a moment ago on the monitor's clock, and fast pings find
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_on_a_fork_below_finality_is_sanctioned_through_the_real_follower() {
    let local = local("o1-follower-conflict");
    let common = local.finalized - 1;
    let ours = chain(local.tip, 0);
    let theirs = fork(&ours, common, local.tip, 3, |_| None);
    let remote = remote(ours, theirs).await;
    // Verified while the verifier's finality was low: a fork, and a claim.
    remote.full_ping().await;
    assert_eq!(remote.monitor.tip_claims().len(), 1);
    // The verifier's finality has passed the fork point, as the node's has.
    remote.chain.set_finalized(local.finalized);
    let (handle, task) = remote.follow(&local);
    until("the sanction", || !remote.conflicts.takes_from(at(1))).await;
    assert!(!remote.repository.has(at(1)), "the peer is forgotten");
    assert!(
        remote.peer.snapshot().violations.is_empty(),
        "with no violation"
    );
    handle.stop();
    task.await.unwrap();
    local.node.stop().expect("a clean stop");
}

/// The trace's peer through the same path: verified on a fork, then reorganised onto the node's
/// chain, then only fast pings, then finality passed the fork point. The follower names no claim of
/// it, the monitor makes no verification, and the peer is neither sanctioned nor forgotten.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_reorganised_onto_the_chain_is_not_sanctioned_through_the_real_follower() {
    let local = local("o1-follower-honest");
    let common = local.finalized - 1;
    let ours = chain(local.tip, 0);
    let theirs = fork(&ours, common, local.tip, 3, |_| None);
    let remote = remote(ours.clone(), theirs).await;
    remote.full_ping().await;
    assert_eq!(remote.monitor.tip_claims().len(), 1);
    remote.served.reorg(ours);
    remote.clock.advance(10_000);
    remote.fast_ping().await;
    remote.chain.set_finalized(local.finalized);
    let pinged = remote.peer.snapshot().last_pinged;
    let (handle, task) = remote.follow(&local);
    until("the follower", || handle.status().booted).await;
    // Many looks of the idle follower (every 20 ms).
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        remote.conflicts.takes_from(at(1)),
        "an honest peer is not sanctioned"
    );
    assert!(remote.repository.has(at(1)), "and it stays a peer");
    assert_eq!(
        remote.peer.snapshot().last_pinged,
        pinged,
        "with no verification"
    );
    handle.stop();
    task.await.unwrap();
    local.node.stop().expect("a clean stop");
}

/// A block the peer posted itself, on a fork below the node's finalized height, reaches the
/// follower as a claim and the peer is sanctioned at once, with no verification of its status.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_posted_a_fork_block_below_finality_is_sanctioned_through_the_real_follower() {
    let local = local("o1-follower-posted");
    let common = local.finalized - 1;
    let ours = chain(local.tip, 0);
    let theirs = fork(&ours, common, local.tip, 3, |_| None);
    let remote = remote(ours.clone(), ours).await;
    remote.full_ping().await;
    let posted = &theirs[usize::try_from(common).unwrap()];
    let now = Clock::now_ms(&*remote.clock);
    (remote.monitor).note_posted_claim(at(1), (&posted.header, posted.id), common, now);
    remote.chain.set_finalized(local.finalized);
    let pinged = remote.peer.snapshot().last_pinged;
    let (handle, task) = remote.follow(&local);
    until("the sanction", || !remote.conflicts.takes_from(at(1))).await;
    assert_eq!(
        remote.peer.snapshot().last_pinged,
        pinged,
        "with no verification"
    );
    handle.stop();
    task.await.unwrap();
    local.node.stop().expect("a clean stop");
}
