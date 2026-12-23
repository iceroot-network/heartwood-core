//! A node's download policy over the real communicator and its real outgoing rate limiter, on
//! tokio's paused clock: ten peers and a slow one, downloads one after another as a sync makes
//! them, and no peer asked for blocks more than once in 2 s; and an honest peer whose replies grow
//! within the configured timeout, which the adaptive first-attempt deadline neither counts as an
//! error nor cuts (and with a configured timeout above 30 s, which every getBlocks is sent with).
//!
//! The blocks are ID blocks with real signatures. A download of the node's policy asks ten chunks
//! at once; here a chunk is [`CHUNK`] blocks (the policy's field), so that a download costs fifty
//! signed blocks and not four thousand. The chunk is the only scale that differs from the node's
//! policy: the spacing, the order, the deadlines and the timeouts are the policy's own.

#![cfg(all(feature = "node", feature = "difftest"))]

mod chain_support;
mod peer_fakes;

use std::cmp::Ordering;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heartwood_crypto::Params;
use heartwood_kernel::{Clock, ManualClock};
use heartwood_p2p::chain::ChainBlock;
use heartwood_p2p::diversity::Sampler;
use heartwood_p2p::monitor::DownloadPolicy;
use heartwood_p2p::seams::{PeerAcceptor, PeerRules, PeerTransport};
use heartwood_p2p::utils::rules::Rules as RealRules;
use heartwood_p2p::{
    AcceptOptions, ChainView, Communicator, CommunicatorParts, MonitorParts, NetworkMonitor,
    P2pOptions, Peer, PeerEvents, PeerRepository, PeerState, SessionError, SharedPeer,
};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::blocks::{self, ListedBlock};
use heartwood_p2p_wire::errors::ReplyRefused;
use heartwood_p2p_wire::messages::blocks::PostBlockResponse;
use heartwood_p2p_wire::messages::peer::{GetCommonBlocksResponse, Peer as ListedPeer};
use heartwood_p2p_wire::replies::{CommonBlock, DiscoveryCandidate, PeerAddress, UnconfirmedReply};
use heartwood_p2p_wire::requests::{ClientRequest, Headers};
use peer_fakes::{Events, Online, START_MS, Verifier, options};
use tokio::time::Instant;

/// The blocks of a chunk in these tests (the node's policy asks 400).
const CHUNK: u32 = 5;
/// The blocks of a download of ten chunks.
const DOWNLOAD: u32 = 10 * CHUNK;
/// The height every peer serves up to and claims: four downloads from the genesis block.
const TOP: u32 = 4 * DOWNLOAD + 1;

/// The chain every peer serves, built once with real signatures.
static CHAIN: std::sync::LazyLock<Vec<Arc<ChainBlock>>> = std::sync::LazyLock::new(|| {
    heartwood_primitives::mldsa::selftest::run().expect("the start-up self-test passes");
    chain_support::chain(TOP, 0)
});

/// The node's download policy at the scale of these tests.
const POLICY: DownloadPolicy = DownloadPolicy {
    chunk: CHUNK,
    ..DownloadPolicy::NODE
};

/// Peers whose getBlocks replies take, request by request, the delays of their schedule (its last
/// delay afterwards; 50 ms without one), a reply that would come after the request's timeout
/// timing out, each serving every height up to [`TOP`]; every getBlocks is recorded with the
/// peer, the time, the height asked from and the timeout.
#[derive(Default)]
struct Paced {
    delays: HashMap<IpAddr, Vec<Duration>>,
    counts: Mutex<HashMap<IpAddr, usize>>,
    asked: Mutex<Vec<(IpAddr, Instant, u32, Duration)>>,
}

impl PeerTransport for Paced {
    async fn emit(
        &self,
        peer: &SharedPeer,
        route: RouteId,
        payload: Vec<u8>,
        timeout: Duration,
        _max_payload: usize,
    ) -> Result<Vec<u8>, SessionError> {
        assert_eq!(route, RouteId::GetBlocks, "a download asks for blocks only");
        let request = blocks::get_blocks_decode_request(&payload).expect("a getBlocks request");
        let from = request.last_block_height.unwrap_or(0);
        let limit = request.block_limit.unwrap_or(0);
        let ip = peer.ip();
        self.asked
            .lock()
            .unwrap()
            .push((ip, Instant::now(), from, timeout));
        let n = {
            let mut counts = self.counts.lock().unwrap();
            let count = counts.entry(ip).or_default();
            *count += 1;
            *count - 1
        };
        let schedule = self.delays.get(&ip);
        let delay = schedule.and_then(|delays| delays.get(n).or(delays.last()));
        let delay = delay.copied().unwrap_or(Duration::from_millis(50));
        if delay >= timeout {
            tokio::time::sleep(timeout).await;
            return Err(SessionError::Timeout);
        }
        tokio::time::sleep(delay).await;
        let last = TOP.min(from.saturating_add(limit));
        let listed: Vec<ListedBlock> = (from + 1..=last).map(listed).collect();
        Ok(blocks::get_blocks_encode_response(&listed))
    }

    fn disconnect(&self, _ip: IpAddr) {}

    fn set_error(&self, _ip: IpAddr, _name: &'static str) {}

    fn forget_error(&self, _ip: IpAddr) {}
}

/// Block `height` of the served chain, as a getBlocks reply lists it.
fn listed(height: u32) -> ListedBlock {
    ListedBlock {
        block: CHAIN[usize::try_from(height).unwrap() - 1].bytes.clone(),
    }
}

/// A peer's state at `height`: the tip of the served chain there.
fn state(height: u32) -> PeerState {
    chain_support::state_of(&CHAIN[usize::try_from(height).unwrap() - 1])
}

/// The real rules for the requests and the outgoing rate limiter, with every reply accepted.
struct Lenient(RealRules);

impl PeerRules for Lenient {
    fn encode_request(&self, request: &ClientRequest, headers: &Headers) -> Vec<u8> {
        self.0.encode_request(request, headers)
    }
    fn check_peers(&self, peers: &[ListedPeer]) -> Result<Vec<DiscoveryCandidate>, ReplyRefused> {
        self.0.check_peers(peers)
    }
    fn check_common_blocks(
        &self,
        reply: &GetCommonBlocksResponse,
    ) -> Result<Option<CommonBlock>, ReplyRefused> {
        self.0.check_common_blocks(reply)
    }
    fn check_blocks(&self, _blocks: &mut [ListedBlock]) -> Result<(), ReplyRefused> {
        Ok(())
    }
    fn check_post_block(&self, reply: &PostBlockResponse) -> Result<Option<u32>, ReplyRefused> {
        self.0.check_post_block(reply)
    }
    fn check_unconfirmed(&self, reply: &UnconfirmedReply, most: usize) -> Result<(), ReplyRefused> {
        self.0.check_unconfirmed(reply, most)
    }
    fn check_post_transactions(&self, accept: &[String]) -> Result<(), ReplyRefused> {
        self.0.check_post_transactions(accept)
    }
    fn throttle(&self, ip: IpAddr, route: RouteId, now: Instant) -> Option<Duration> {
        self.0.throttle(ip, route, now)
    }
    fn would_throttle(&self, ip: IpAddr, route: RouteId, now: Instant) -> bool {
        self.0.would_throttle(ip, route, now)
    }
    fn is_valid_peer(&self, ip: &mut String, allow_private: bool, interfaces: &[IpAddr]) -> bool {
        self.0.is_valid_peer(ip, allow_private, interfaces)
    }
    fn is_valid_version(
        &self,
        version: Option<&str>,
        milestone: &Params,
        configured: &[String],
        network_name: &str,
    ) -> bool {
        self.0
            .is_valid_version(version, milestone, configured, network_name)
    }
    fn same_subnet(&self, a: IpAddr, b: IpAddr) -> bool {
        self.0.same_subnet(a, b)
    }
    fn compare_versions(&self, a: &str, b: &str) -> Option<Ordering> {
        self.0.compare_versions(a, b)
    }
}

/// An acceptance the downloads never call.
struct NoAcceptor;

impl PeerAcceptor for NoAcceptor {
    fn validate_peer_ip(&self, _peer: &mut PeerAddress, _options: AcceptOptions) -> bool {
        false
    }
    async fn validate_and_accept(&self, _peer: PeerAddress, _options: AcceptOptions) {}
}

type Client<T> = Communicator<T, Verifier, Lenient>;
type Monitor<T> = NetworkMonitor<Client<T>, NoAcceptor, Lenient>;

/// 192.0.2.`last`.
fn ip(last: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, last])
}

/// A monitor downloading by the node's policy through the real communicator, over the peers
/// 192.0.2.1 to 192.0.2.11, each claiming [`TOP`], the first replying in `slow`.
fn node_monitor(slow: Duration) -> (Arc<Monitor<Paced>>, Arc<Paced>) {
    let transport = Arc::new(Paced {
        delays: HashMap::from([(ip(1), vec![slow])]),
        ..Paced::default()
    });
    let addresses: Vec<SocketAddr> = (1..=11).map(|n| SocketAddr::new(ip(n), 4002)).collect();
    let (monitor, _) = monitor_over(Arc::clone(&transport), &addresses, TOP);
    (monitor, transport)
}

/// A monitor downloading by the node's policy through the real communicator over `transport`,
/// with a peer at each of `addresses` claiming `top`; and the peers.
fn monitor_over<T: PeerTransport + 'static>(
    transport: Arc<T>,
    addresses: &[SocketAddr],
    top: u32,
) -> (Arc<Monitor<T>>, Arc<PeerRepository>) {
    configured_monitor_over(transport, addresses, top, options().get_blocks_timeout)
}

/// [`monitor_over`] with `getBlocksTimeout` configured at `get_blocks_timeout`.
fn configured_monitor_over<T: PeerTransport + 'static>(
    transport: Arc<T>,
    addresses: &[SocketAddr],
    top: u32,
    get_blocks_timeout: Duration,
) -> (Arc<Monitor<T>>, Arc<PeerRepository>) {
    let repository = Arc::new(PeerRepository::new());
    for address in addresses {
        let mut peer = Peer::new(address.ip(), address.port());
        peer.state = Some(state(top));
        repository.set(SharedPeer::new(peer));
    }
    let chain: Arc<dyn ChainView> = Arc::new(peer_fakes::chain_at(10));
    let events: Arc<dyn PeerEvents> = Arc::new(Events::default());
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(START_MS));
    let options = Arc::new(P2pOptions {
        get_blocks_timeout,
        ..options()
    });
    let rules = Arc::new(Lenient(RealRules::new(100, 25)));
    let client = Communicator::new(CommunicatorParts {
        transport: Arc::clone(&transport),
        verifier: Arc::new(Verifier::default()),
        rules: Arc::clone(&rules),
        repository: Arc::clone(&repository),
        chain: Arc::clone(&chain),
        online: Arc::new(Online::default()),
        attestations: heartwood_p2p::attestation::AttestationStore::new(),
        events: Arc::clone(&events),
        options: Arc::clone(&options),
        clock: Arc::clone(&clock),
        runtime: tokio::runtime::Handle::current(),
    })
    .expect("the options name a version");
    let monitor = NetworkMonitor::new(MonitorParts {
        client: Arc::new(client),
        acceptor: Arc::new(NoAcceptor),
        rules,
        repository: Arc::clone(&repository),
        chain,
        events,
        options,
        clock,
        sampler: Sampler::from_os().expect("a random source"),
        runtime: tokio::runtime::Handle::current(),
    });
    let monitor = monitor.with_download_policy(POLICY);
    (Arc::new(monitor), repository)
}

#[tokio::test(start_paused = true)]
async fn ten_peers_and_a_slow_one_are_each_asked_for_blocks_at_most_once_in_2_s() {
    let (monitor, transport) = node_monitor(Duration::from_secs(60));
    assert_eq!(monitor.network_height(), TOP);
    // Downloads one after another from the last block each gave, as the sync asks.
    let (mut from, mut downloads) = (1, 0);
    while from < TOP {
        let blocks = (monitor.download_blocks_from_height(from, 10, true, None, false)).await;
        let heights: Vec<u32> = blocks.iter().map(|block| block.height()).collect();
        let unbroken = heights
            .iter()
            .zip(from + 1..)
            .all(|(&got, want)| got == want);
        assert!(
            unbroken && heights.len() == usize::try_from(DOWNLOAD).unwrap(),
            "the download from {from}"
        );
        from += DOWNLOAD;
        downloads += 1;
    }
    assert_eq!(downloads, 4);
    let asked = transport.asked.lock().unwrap().clone();
    // At most one getBlocks a peer in any 2 s, the outgoing limiter's rate, whichever the order.
    let mut by_peer: HashMap<IpAddr, Vec<Instant>> = HashMap::new();
    for (ip, at, _, _) in &asked {
        by_peer.entry(*ip).or_default().push(*at);
    }
    for (ip, times) in &by_peer {
        for pair in times.windows(2) {
            let gap = pair[1] - pair[0];
            assert!(
                gap >= Duration::from_secs(2),
                "{ip}: {gap:?} between two getBlocks"
            );
        }
    }
    // The slow peer was a first peer once: it timed out, and its chunk went on to the eleventh.
    let slow = IpAddr::from([192, 0, 2, 1]);
    assert_eq!(by_peer[&slow].len(), 1);
    assert_eq!(asked.len(), 4 * 10 + 1);
}

/// The sequential errors of the peer at `ip`, while it is known.
fn errors(repository: &PeerRepository, ip: IpAddr) -> Option<u32> {
    let peer = repository.get(ip)?;
    Some(peer.with(|peer| peer.sequential_errors))
}

#[tokio::test(start_paused = true)]
async fn an_honest_peer_whose_replies_grow_within_the_configured_timeout_stays_known() {
    let ms = Duration::from_millis;
    // Three peers; peer 1 replies in 50 ms to its first three getBlocks, then in 8 s: well within
    // the configured 30 s, but past the 5 s its first three replies give its chunks' first
    // attempts.
    let transport = Arc::new(Paced {
        delays: HashMap::from([(ip(1), vec![ms(50), ms(50), ms(50), ms(8_000)])]),
        ..Paced::default()
    });
    let addresses: Vec<SocketAddr> = (1..=3).map(|n| SocketAddr::new(ip(n), 4002)).collect();
    let (monitor, repository) = monitor_over(Arc::clone(&transport), &addresses, TOP);
    let mut from = 1;
    for download in 1..=8 {
        let blocks = (monitor.download_blocks_from_height(from, 10, true, None, false)).await;
        let heights: Vec<u32> = blocks.iter().map(|block| block.height()).collect();
        let expected: Vec<u32> = (from + 1..=from + 3 * CHUNK).collect();
        assert_eq!(heights, expected, "download {download}");
        from += 3 * CHUNK;
        assert_eq!(errors(&repository, ip(1)), Some(0), "download {download}");
    }
    // Its replies all came within their timeout: no error, no late reply.
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(errors(&repository, ip(1)), Some(0));
    let asked = transport.asked.lock().unwrap().clone();
    let configured = Duration::from_secs(30);
    assert!(
        asked
            .iter()
            .all(|(_, _, _, timeout)| *timeout == configured)
    );
    // Its chunks went on to the next peer at the deadline, while its own request ran on.
    let slow = asked.iter().filter(|(peer, ..)| *peer == ip(1)).count();
    assert!(slow >= 8, "{slow} getBlocks to the slow peer");
}

/// `downloads` downloads one after another from height 1 over three peers whose replies take
/// `delays` (peer 1's) or 50 ms, with `getBlocksTimeout` configured at `configured`: each must
/// give its three chunks while peer 1 stays known with no error; then every getBlocks asked.
async fn three_peers_configured(
    delays: Vec<Duration>,
    configured: Duration,
    downloads: u32,
) -> Vec<(IpAddr, Instant, u32, Duration)> {
    let transport = Arc::new(Paced {
        delays: HashMap::from([(ip(1), delays)]),
        ..Paced::default()
    });
    let addresses: Vec<SocketAddr> = (1..=3).map(|n| SocketAddr::new(ip(n), 4002)).collect();
    let (monitor, repository) =
        configured_monitor_over(Arc::clone(&transport), &addresses, TOP, configured);
    let mut from = 1;
    for download in 1..=downloads {
        let blocks = (monitor.download_blocks_from_height(from, 10, true, None, false)).await;
        let heights: Vec<u32> = blocks.iter().map(|block| block.height()).collect();
        let expected: Vec<u32> = (from + 1..=from + 3 * CHUNK).collect();
        assert_eq!(heights, expected, "download {download}");
        from += 3 * CHUNK;
        assert_eq!(errors(&repository, ip(1)), Some(0), "download {download}");
    }
    // Every reply came within its request's timeout: no error, no late reply.
    tokio::time::sleep(configured).await;
    assert_eq!(errors(&repository, ip(1)), Some(0));
    let asked = transport.asked.lock().unwrap().clone();
    assert!(
        asked
            .iter()
            .all(|(_, _, _, timeout)| *timeout == configured),
        "a getBlocks not sent with the configured {configured:?}"
    );
    asked
}

#[tokio::test(start_paused = true)]
async fn an_honest_peer_answering_in_40_s_within_a_configured_60_s_timeout_stays_known() {
    let s = Duration::from_secs;
    // getBlocksTimeout configured at 60 s, and peer 1 answers every getBlocks in 40 s: as with the
    // reference's download, six downloads of three chunks, each waiting for peer 1's chunk.
    let asked = three_peers_configured(vec![s(40)], s(60), 6).await;
    let slow = asked.iter().filter(|(peer, ..)| *peer == ip(1)).count();
    assert_eq!(slow, 6, "one getBlocks to the slow peer a download");
}

#[tokio::test(start_paused = true)]
async fn a_reply_growing_past_30_s_within_a_configured_60_s_timeout_keeps_the_peer() {
    let (s, ms) = (Duration::from_secs, Duration::from_millis);
    // Peer 1 answers its first three getBlocks in 50 ms, then in 40 s: past the 5 s deadline of
    // its chunk's first attempt and past 30 s, but within the configured 60 s. Its chunk goes on
    // to the next peer at the deadline while its own request runs on to its answer.
    let asked = three_peers_configured(vec![ms(50), ms(50), ms(50), s(40)], s(60), 8).await;
    let fourth = asked.iter().filter(|(peer, ..)| *peer == ip(1)).nth(3);
    let (_, at, from, _) = fourth.expect("a fourth getBlocks to peer 1");
    let next = asked
        .iter()
        .find(|(peer, when, start, _)| *peer != ip(1) && start == from && *when > *at);
    let (_, hedged, ..) = next.expect("the chunk asked of the next peer");
    assert_eq!(*hedged - *at, s(5));
}

#[tokio::test(start_paused = true)]
async fn an_empty_last_chunk_is_timed_from_its_emission_after_the_outgoing_limiter() {
    // Two peers at the top; a download from the top asks peer 1 for an empty last chunk, with a
    // caller's timeout of 2 s.
    let two = Duration::from_secs(2);
    let transport = Arc::new(Paced::default());
    let addresses: Vec<SocketAddr> = (1..=2).map(|n| SocketAddr::new(ip(n), 4002)).collect();
    let (monitor, _) = monitor_over(Arc::clone(&transport), &addresses, TOP);
    for _ in 0..3 {
        let blocks = monitor.download_blocks_from_height(TOP, 10, true, Some(two), false);
        assert!(blocks.await.is_empty());
    }
    // The second and third waited 2 s for the limiter before they were sent, then had their
    // empty answer in 50 ms: no attempt of its timeout, so peer 1 stays the first asked.
    let asked = transport.asked.lock().unwrap().clone();
    let peers: Vec<IpAddr> = asked.iter().map(|(peer, ..)| *peer).collect();
    assert_eq!(peers, [ip(1); 3]);
    let gaps: Vec<Duration> = asked.windows(2).map(|w| w[1].1 - w[0].1).collect();
    assert!(gaps.iter().all(|gap| *gap >= two), "{gaps:?}");
}
