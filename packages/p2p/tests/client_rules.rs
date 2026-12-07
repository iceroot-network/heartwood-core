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
use heartwood_p2p::connector::Connector;
use heartwood_p2p::diversity::Sampler;
use heartwood_p2p::errors::{PingError, VerificationStopped};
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

fn monitor_of(bench: &Bench) -> NetworkMonitor<Client, NoAcceptor, Rules> {
    monitor_with(
        bench,
        DownloadPolicy {
            chunk: 10,
            ..DownloadPolicy::NODE
        },
    )
}

fn monitor_with(
    bench: &Bench,
    policy: DownloadPolicy,
) -> NetworkMonitor<Client, NoAcceptor, Rules> {
    let chain: Arc<dyn ChainView> = bench.chain.clone();
    let clock: Arc<dyn Clock> = bench.clock.clone();
    NetworkMonitor::new(MonitorParts {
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
    .with_download_policy(policy)
}

/// A fork segment of five blocks, every one signed with the registered key of the SAME
/// seated validator (4), though the block specification schedules the producer of a slot as
/// `slot mod activeValidators` of the forging order. Per blocks.md only the block at a height whose
/// slot is validator 4's may be signed by it. Expected by the specification: refused.
#[tokio::test(start_paused = true)]
async fn one_seated_key_cannot_sign_a_whole_fork_segment_out_of_its_slots() {
    mldsa::selftest::run().expect("self-test");
    let ours = chain(9, 0);
    let id = identity();
    let mut theirs: Vec<_> = ours[..5].to_vec();
    for height in 6..=10_u32 {
        let previous = *theirs.last().unwrap().id.as_bytes();
        theirs.push(Arc::new(signed_block(
            &id,
            height,
            previous,
            4,
            seed(4, 0),
            3,
        )));
    }
    let node = Arc::new(ServedNode::new(theirs.clone()));
    let bench = bench(ours, servers(&[(1, &node, vec![])]).await);
    let peer = bench.known(1);
    let ping = bench.client.ping(&peer, PING, false, false, false).await;
    eprintln!(
        "ping result: {ping:?}; verification: {:?}",
        peer.snapshot().verification
    );
    assert!(
        matches!(ping, Err(PingError::VerificationFailed)),
        "a segment of five blocks by validator 4 alone was judged valid: {ping:?}"
    );
}

/// One of three peers answers every getBlocks with one block, whatever was asked, and
/// is the first in line. The others serve whole chunks.
#[tokio::test(start_paused = true)]
async fn one_peer_that_serves_one_block_per_request_does_not_cut_the_run() {
    let theirs = chain(40, 0);
    let nodes: Vec<Arc<ServedNode>> = (0..3)
        .map(|_| Arc::new(ServedNode::new(theirs.clone())))
        .collect();
    nodes[0].serve_with(Faults {
        at_most: Some(1),
        ..Faults::default()
    });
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
    let monitor = monitor_of(&bench);
    let mut from = 3;
    let mut rounds = 0;
    let mut got = Vec::new();
    while from < 40 && rounds < 6 {
        let blocks = monitor
            .download_blocks_from_height(from, 3, true, None, false)
            .await;
        got.push(blocks.len());
        if let Some(last) = blocks.last() {
            from = last.height();
        }
        rounds += 1;
    }
    eprintln!("blocks per download: {got:?}");
    assert!(
        from >= 33,
        "after {rounds} downloads only {from} reached; per download {got:?}"
    );
}

/// A fork of `ours` after height 5 whose blocks are signed by the scheduled producer of the slot
/// `height + skipped`, each by that validator's own key: every slot between is empty.
fn fork_with_missed_slots(
    ours: &[Arc<heartwood_p2p::chain::ChainBlock>],
    skipped: u32,
) -> Vec<Arc<heartwood_p2p::chain::ChainBlock>> {
    let id = identity();
    let mut theirs: Vec<_> = ours[..5].to_vec();
    for height in 6..=10_u32 {
        let previous = *theirs.last().unwrap().id.as_bytes();
        let producer = producer_of(height + skipped);
        theirs.push(Arc::new(signed_block(
            &id,
            height,
            previous,
            producer,
            seed(producer, 0),
            8 * skipped,
        )));
    }
    theirs
}

/// A fork in which the slots between the blocks are empty, each block by the validator the round
/// schedules for its own slot, is a fork like any other.
#[tokio::test(start_paused = true)]
async fn a_fork_by_the_producer_of_each_slot_with_empty_slots_between_is_verified() {
    mldsa::selftest::run().expect("self-test");
    let ours = chain(9, 0);
    let theirs = fork_with_missed_slots(&ours, 2);
    let node = Arc::new(ServedNode::new(theirs));
    let bench = bench(ours, servers(&[(1, &node, vec![])]).await);
    let peer = bench.known(1);
    let ping = bench.client.ping(&peer, PING, false, false, false).await;
    assert!(ping.is_ok(), "{ping:?}");
    assert_eq!(bench.violations(&peer), 0);
    let verification = peer.snapshot().verification.expect("verified");
    assert_eq!(verification.highest_common_height, 5);
}

/// The first block of the segment must lie in a slot above the common block's: ours has missed two
/// slots at the end, the peer's block is in the slot of its height.
#[tokio::test(start_paused = true)]
async fn a_fork_block_in_a_slot_not_above_the_common_blocks_is_refused_and_scored() {
    mldsa::selftest::run().expect("self-test");
    let ours = chain(9, 16);
    let theirs = fork(&ours, 5, 10, 0, |_| None);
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

/// A block signed by the right producer in a slot that has not started by our clock is no
/// evidence yet: the peer is not verified and not scored.
#[tokio::test(start_paused = true)]
async fn a_fork_block_in_a_slot_that_has_not_started_is_not_evidence_and_not_scored() {
    mldsa::selftest::run().expect("self-test");
    let ours = chain(9, 0);
    // 40,000,000 s is 5,000,000 slots of 8 s, a multiple of the five seats: each producer is the
    // same validator as it is at the slot of its height.
    let theirs = fork(&ours, 5, 10, 40_000_000, |_| None);
    let node = Arc::new(ServedNode::new(theirs));
    let bench = bench(ours, servers(&[(1, &node, vec![])]).await);
    let peer = bench.known(1);
    let ping = bench.client.ping(&peer, PING, false, false, false).await;
    // The peer is not at fault and stays: the verification is left for a later round.
    assert!(
        matches!(ping, Err(PingError::Stopped(VerificationStopped::Later))),
        "{ping:?}"
    );
    assert_eq!(bench.violations(&peer), 0);
}

/// Two chunks of one download from two peers that are on different chains: the second chunk does
/// not name the last block of the first, so the run ends at the seam.
#[tokio::test(start_paused = true)]
async fn chunks_of_one_download_from_different_chains_do_not_join() {
    let (one, other) = (chain(40, 0), chain(40, 3));
    let nodes = [
        Arc::new(ServedNode::new(one.clone())),
        Arc::new(ServedNode::new(other.clone())),
    ];
    let spec: Vec<_> = nodes
        .iter()
        .zip(1_u8..)
        .map(|(node, last)| (last, node, vec![]))
        .collect();
    let bench = bench(chain(3, 0), servers(&spec).await);
    for (last, theirs) in (1..=2).zip([&one, &other]) {
        let peer = bench.known(last);
        peer.with(|peer| peer.state = Some(state_of(theirs.last().unwrap())));
    }
    let monitor = monitor_with(
        &bench,
        DownloadPolicy {
            chunk: 10,
            parallel: 2,
            ..DownloadPolicy::default()
        },
    );
    let blocks = monitor
        .download_blocks_from_height(3, 2, true, None, false)
        .await;
    let heights: Vec<u32> = blocks.iter().map(|block| block.height()).collect();
    assert_eq!(heights, (4..=13).collect::<Vec<u32>>());
    assert!(
        blocks
            .windows(2)
            .all(|pair| pair[1].block.header.previous_block == *pair[0].block.id.as_bytes())
    );
}

/// One fast peer serves one block per request and the node downloads with a single chunk (one
/// parallel slot, or one peer, or a network height within one chunk of ours): that chunk is the
/// last one and is not refused for being short, since the claimed height is unsigned. The peer
/// claims more than it served, with room to spare in its reply, so it goes last in the order of the
/// next downloads: the run is not cut for good.
#[tokio::test(start_paused = true)]
async fn a_last_chunk_cut_short_by_a_peer_that_claims_more_demotes_that_peer() {
    let theirs = chain(40, 0);
    let nodes: Vec<Arc<ServedNode>> = (0..3)
        .map(|_| Arc::new(ServedNode::new(theirs.clone())))
        .collect();
    nodes[0].serve_with(Faults {
        at_most: Some(1),
        ..Faults::default()
    });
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
    let monitor = monitor_of(&bench);
    let (mut from, mut rounds, mut got) = (3, 0, Vec::new());
    while from < 40 && rounds < 6 {
        let blocks = monitor
            .download_blocks_from_height(from, 1, true, None, false)
            .await;
        got.push(blocks.len());
        if let Some(last) = blocks.last() {
            from = last.height();
        }
        rounds += 1;
    }
    // The blocks of the short reply were taken (the first download is not empty), and the peer
    // that cut it was not asked again: the next download is a whole chunk.
    assert_eq!(got.first(), Some(&1), "{got:?}");
    assert!(
        from >= 33,
        "after {rounds} downloads only {from}; per download {got:?}"
    );
    assert!(
        got.iter().skip(1).all(|count| *count > 1),
        "per download {got:?}"
    );
}
