//! The chain-facing client against the production server over real TLS on an in-memory pipe: the
//! real connector, communicator, peer rules and peer verifier on one side, the real controllers
//! over a node that stores a chain of ID blocks on the other.
//!
//! Every block is built with the production encoders and carries a real signature by the key of its
//! producer; nothing in a reply is changed after it was written. A peer is bad only in the ways an
//! honest-looking one can be: a fork signed by a valid key the chain does not expect, a short
//! chain, a reply longer than asked, blocks out of order, a transaction no block can hold, a
//! stalled reply. No test here alters a signature, a witness or a frame.

#![cfg(all(feature = "node", feature = "difftest"))]

mod chain_support;
mod server_support;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use chain_support::served_node::{Faults, ServedNode, connector, serve};
use chain_support::*;
use heartwood_kernel::{Clock, ManualClock};
use heartwood_p2p::communicator::BlocksRequest;
use heartwood_p2p::connector::Connector;
use heartwood_p2p::diversity::Sampler;
use heartwood_p2p::errors::{DownloadError, PingError};
use heartwood_p2p::monitor::DownloadPolicy;
use heartwood_p2p::options::P2pOptions;
use heartwood_p2p::seams::{PeerAcceptor, PeerClient};
use heartwood_p2p::utils::rules::Rules;
use heartwood_p2p::view::{NoEvents, OnlineSink};
use heartwood_p2p::{
    AcceptOptions, ChainView, Communicator, CommunicatorParts, MonitorParts, NetworkMonitor, Peer,
    PeerRepository, PeerVerifier, SharedPeer,
};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::replies::PeerAddress;
use heartwood_primitives::Address;
use heartwood_primitives::mldsa;
use server_support::{START_MS, VERSION, options as server_options};

/// Where a served peer lives (the client reaches it by this address).
fn at(last: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, last])
}

/// The address the servers see the client come from.
fn source() -> IpAddr {
    IpAddr::from([192, 0, 2, 200])
}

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

/// A served peer: its address, its node and the routes it answers late.
type Served<'a> = (u8, &'a Arc<ServedNode>, Vec<(RouteId, Duration)>);

type Client = Communicator<Connector, PeerVerifier, Rules>;

/// Our node, the peers it knows and the client that talks to them.
struct Bench {
    client: Arc<Client>,
    repository: Arc<PeerRepository>,
    clock: Arc<ManualClock>,
    chain: Arc<TestChain>,
    options: Arc<P2pOptions>,
}

/// The servers of `peers`, one per address, each serving the node it is given.
async fn servers(peers: &[Served<'_>]) -> HashMap<IpAddr, Arc<heartwood_p2p::P2pServer>> {
    let mut servers = HashMap::new();
    for (last, node, waits) in peers {
        servers.insert(
            at(*last),
            serve(node, server_options(), waits.clone()).await,
        );
    }
    servers
}

fn bench(
    ours: Vec<Arc<heartwood_p2p::chain::ChainBlock>>,
    servers: HashMap<IpAddr, Arc<heartwood_p2p::P2pServer>>,
) -> Bench {
    mldsa::selftest::run().expect("the start-up self-test passes");
    let chain = Arc::new(TestChain::new(ours));
    let clock = Arc::new(ManualClock::new(START_MS));
    let repository = Arc::new(PeerRepository::new());
    let options = Arc::new(P2pOptions {
        version: VERSION.to_owned(),
        ..P2pOptions::default()
    });
    let verifier = PeerVerifier::new(chain.clone(), chain.clone(), clock.clone());
    let client = Communicator::new(CommunicatorParts {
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
    .expect("the options name a version");
    Bench {
        client: Arc::new(client),
        repository,
        clock,
        chain,
        options,
    }
}

impl Bench {
    /// The peer at `last`, known to the node.
    fn known(&self, last: u8) -> SharedPeer {
        let peer = SharedPeer::new(Peer::new(at(last), 4002));
        self.repository.set(peer.clone());
        peer
    }

    /// How many protocol violations the peer has in its window (the peer keeps their times).
    fn violations(&self, peer: &SharedPeer) -> usize {
        let _ = self;
        peer.snapshot().violations.len()
    }
}

const PING: Duration = Duration::from_secs(30);

#[tokio::test(start_paused = true)]
async fn a_peer_on_a_fork_is_verified_through_the_wire() {
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    let node = Arc::new(ServedNode::new(theirs.clone()));
    let bench = bench(ours, servers(&[(1, &node, vec![])]).await);
    let peer = bench.known(1);
    let state = bench
        .client
        .ping(&peer, PING, false, false, false)
        .await
        .expect("the ping is answered")
        .expect("the peer is pinged");
    assert_eq!(state.header.height, 12);
    let verification = peer.snapshot().verification.expect("verified");
    assert_eq!(
        (
            verification.my_height,
            verification.their_height,
            verification.highest_common_height
        ),
        (9, 12, 5)
    );
    assert_eq!(bench.violations(&peer), 0);
}

#[tokio::test(start_paused = true)]
async fn a_fork_signed_by_a_valid_but_unexpected_key_is_refused_and_scored() {
    let ours = chain(9, 0);
    let outsider = seed(2, 9);
    let theirs = fork(&ours, 5, 10, 3, |height| (height == 7).then_some(outsider));
    let node = Arc::new(ServedNode::new(theirs));
    let bench = bench(ours, servers(&[(1, &node, vec![])]).await);
    let peer = bench.known(1);
    let ping = bench.client.ping(&peer, PING, false, false, false).await;
    assert!(
        matches!(ping, Err(PingError::VerificationFailed)),
        "{ping:?}"
    );
    assert_eq!(bench.violations(&peer), 1);
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_serves_a_short_chain_is_refused_without_a_score() {
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    let node = Arc::new(ServedNode::new(theirs));
    node.serve_with(Faults {
        at_most: Some(2),
        ..Faults::default()
    });
    let bench = bench(ours, servers(&[(1, &node, vec![])]).await);
    let peer = bench.known(1);
    let ping = bench.client.ping(&peer, PING, false, false, false).await;
    assert!(
        matches!(ping, Err(PingError::VerificationFailed)),
        "{ping:?}"
    );
    assert_eq!(bench.violations(&peer), 0);
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_stalls_past_the_time_limit_does_not_verify() {
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    let node = Arc::new(ServedNode::new(theirs));
    // The block fetch of the fork segment answers after the ping's whole time.
    let stall = vec![(RouteId::GetBlocks, Duration::from_secs(40))];
    let bench = bench(ours, servers(&[(1, &node, stall)]).await);
    let peer = bench.known(1);
    let ping = bench
        .client
        .ping(&peer, Duration::from_secs(20), false, false, false)
        .await;
    assert!(ping.is_err(), "{ping:?}");
    assert!(peer.snapshot().verification.is_none());
}

#[tokio::test(start_paused = true)]
async fn blocks_are_downloaded_whole_and_chained() {
    let theirs = chain(12, 0);
    let node = Arc::new(ServedNode::new(theirs.clone()));
    let bench = bench(chain(3, 0), servers(&[(1, &node, vec![])]).await);
    let peer = bench.known(1);
    let blocks = bench
        .client
        .get_peer_blocks(&peer, BlocksRequest::after(3))
        .await
        .expect("a download");
    let heights: Vec<u32> = blocks.iter().map(|block| block.height()).collect();
    assert_eq!(heights, (4..=12).collect::<Vec<u32>>());
    for (got, sent) in blocks.iter().zip(&theirs[3..]) {
        assert_eq!(got.block.bytes, sent.bytes);
    }
    assert_eq!(bench.violations(&peer), 0);
}

#[tokio::test(start_paused = true)]
async fn a_reply_with_more_blocks_than_asked_is_refused_and_scored() {
    let node = Arc::new(ServedNode::new(chain(12, 0)));
    node.serve_with(Faults {
        extra: 2,
        ..Faults::default()
    });
    let bench = bench(chain(3, 0), servers(&[(1, &node, vec![])]).await);
    let peer = bench.known(1);
    let request = BlocksRequest {
        block_limit: 3,
        ..BlocksRequest::after(3)
    };
    let result = bench.client.get_peer_blocks(&peer, request).await;
    assert!(
        matches!(
            result,
            Err(DownloadError::TooManyBlocks { asked: 3, got: 5 })
        ),
        "{result:?}"
    );
    assert_eq!(bench.violations(&peer), 1);
}

#[tokio::test(start_paused = true)]
async fn blocks_out_of_order_are_refused_and_scored() {
    let node = Arc::new(ServedNode::new(chain(12, 0)));
    node.serve_with(Faults {
        swapped: true,
        ..Faults::default()
    });
    let bench = bench(chain(3, 0), servers(&[(1, &node, vec![])]).await);
    let peer = bench.known(1);
    let result = bench
        .client
        .get_peer_blocks(&peer, BlocksRequest::after(3))
        .await;
    assert!(
        matches!(result, Err(DownloadError::NotChained { .. })),
        "{result:?}"
    );
    assert_eq!(bench.violations(&peer), 1);
}

#[tokio::test(start_paused = true)]
async fn the_pool_of_a_peer_is_fetched_and_the_node_posts_its_own() {
    let node = Arc::new(ServedNode::new(chain(9, 0)));
    let pool: Vec<Vec<u8>> = (1..=3_u8).map(|n| vec![n; 200]).collect();
    node.pool(pool.clone());
    let bench = bench(chain(9, 0), servers(&[(1, &node, vec![])]).await);
    let peer = bench.known(1);
    let got = bench.client.get_unconfirmed_transactions(&peer, &[]).await;
    assert_eq!(got, pool);
    // The ids it already has are left out of the reply.
    let known = bench.chain.transaction_id(&pool[0]).unwrap();
    let got = bench
        .client
        .get_unconfirmed_transactions(&peer, &[known])
        .await;
    assert_eq!(got, pool[1..]);
    // The node's own transactions go to the peer's pool through its queue.
    let own = vec![vec![9_u8; 300], vec![8_u8; 100]];
    bench.client.post_transactions(&peer, Arc::new(own.clone()));
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(node.posted(), own);
    assert_eq!(bench.violations(&peer), 0);
}

#[tokio::test(start_paused = true)]
async fn a_pool_with_a_transaction_no_block_can_hold_is_discarded_and_scored() {
    let node = Arc::new(ServedNode::new(chain(9, 0)));
    // The default maxTransactionBytes is 32,768.
    node.unchecked_pool(vec![vec![1; 200], vec![2; 40_000]]);
    let bench = bench(chain(9, 0), servers(&[(1, &node, vec![])]).await);
    let peer = bench.known(1);
    let got = bench.client.get_unconfirmed_transactions(&peer, &[]).await;
    assert!(got.is_empty());
    assert_eq!(bench.violations(&peer), 1);
}

/// The monitor downloads from several peers in chunks, each peer asked once in 2 seconds, and the
/// blocks come back as one unbroken run.
#[tokio::test(start_paused = true)]
async fn the_monitor_downloads_chunks_from_several_peers_as_one_run() {
    let theirs = chain(40, 0);
    let nodes: Vec<Arc<ServedNode>> = (0..3)
        .map(|_| Arc::new(ServedNode::new(theirs.clone())))
        .collect();
    let spec: Vec<_> = nodes
        .iter()
        .zip(1_u8..)
        .map(|(node, last)| (last, node, vec![]))
        .collect();
    let bench = bench(chain(3, 0), servers(&spec).await);
    for last in 1..=3 {
        let peer = bench.known(last);
        peer.with(|peer| peer.state = Some(state_of(theirs.last().unwrap())));
    }
    let chain: Arc<dyn ChainView> = bench.chain.clone();
    let clock: Arc<dyn Clock> = bench.clock.clone();
    let monitor = NetworkMonitor::new(MonitorParts {
        client: Arc::clone(&bench.client),
        acceptor: Arc::new(NoAcceptor),
        rules: Arc::new(Rules::new(100, 25)),
        repository: Arc::clone(&bench.repository),
        chain,
        events: Arc::new(NoEvents),
        options: Arc::clone(&bench.options),
        clock,
        sampler: Sampler::from_os().expect("a random source"),
        runtime: tokio::runtime::Handle::current(),
    })
    .with_download_policy(DownloadPolicy {
        chunk: 10,
        ..DownloadPolicy::NODE
    });
    assert_eq!(monitor.network_height(), 40);
    let blocks = monitor
        .download_blocks_from_height(3, 3, true, None, false)
        .await;
    let heights: Vec<u32> = blocks.iter().map(|block| block.height()).collect();
    assert_eq!(
        heights,
        (4..=33).collect::<Vec<u32>>(),
        "three chunks of ten"
    );
    let asked: usize = nodes.iter().map(|node| node.block_requests()).sum();
    assert_eq!(asked, 3);
    // The next download starts after the last block taken.
    let blocks = monitor
        .download_blocks_from_height(33, 3, true, None, false)
        .await;
    let heights: Vec<u32> = blocks.iter().map(|block| block.height()).collect();
    assert_eq!(heights, (34..=40).collect::<Vec<u32>>());
}
