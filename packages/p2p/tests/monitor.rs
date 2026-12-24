//! The network monitor over fakes of the client, the acceptance and the peer rules, with tokio's
//! paused clock and a manual wall clock: the cadences of the network status and of `pingAll`, the
//! discovery thresholds, the cleanse race and its infractions, the download plan and its chunk
//! cache over several peers and chunk sizes, a node's download policy (its peer order, its
//! adaptive first-attempt deadlines and a chunk giving up above a failed one), the transaction
//! download's memory, the broadcast delay, the tip claims and the branch pages, seeds and sources,
//! and the sources over a local HTTP listener.
//!
//! The blocks the fake client hands over carry a height and the peer they came from; the monitor
//! reads nothing else of them, so they are built without a signature and nothing here verifies
//! one. The monitor against the real communicator, connector and production servers is
//! `client_sync.rs`.

#![cfg(all(feature = "node", feature = "difftest"))]

use std::cmp::Ordering;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heartwood_crypto::blocks::{BlockHeader, BlockId, BlockWitness, BodySummary};
use heartwood_crypto::{Milestones, Network, Params};
use heartwood_kernel::{Event, ManualClock};
use heartwood_p2p::chain::{ChainBlock, ChainTransaction, TransactionId};
use heartwood_p2p::conflict::ConflictSanctions;
use heartwood_p2p::diversity::Sampler;
use heartwood_p2p::errors::{DownloadError, PingError, SeedError, VerificationStopped};
use heartwood_p2p::monitor::{
    AdaptiveTimeout, CleanseOptions, DownloadPolicy, MonitorParts, PAGE_BLOCKS, PageRefused,
    PeerOrder, TipClaim,
};
use heartwood_p2p::peer::{Peer, PeerState, SharedPeer, Verification};
use heartwood_p2p::processor::{AcceptOptions, DiscoveryIds};
use heartwood_p2p::seams::{PeerAcceptor, PeerClient, PeerRules};
use heartwood_p2p::utils::rules::Rules as AddressRules;
use heartwood_p2p::view::{BlockPing, ChainView, PeerEvents, ValidatorInfo};
use heartwood_p2p::{
    BlocksRequest, DownloadedBlock, NetworkMonitor, P2pOptions, PeerProcessor, PeerRepository,
    ProcessorParts,
};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::blocks::ListedBlock;
use heartwood_p2p_wire::errors::ReplyRefused;
use heartwood_p2p_wire::messages::blocks::PostBlockResponse;
use heartwood_p2p_wire::messages::peer::{GetCommonBlocksResponse, Peer as ListedPeer};
use heartwood_p2p_wire::replies::{CommonBlock, DiscoveryCandidate, PeerAddress, UnconfirmedReply};
use heartwood_p2p_wire::requests::{ClientRequest, Headers};
use heartwood_primitives::Address;
use heartwood_primitives::ChainIdentity;
use heartwood_primitives::mldsa::AnyPublicKey;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{Instant, advance, sleep};

/// 2026-01-01T00:00:00Z, the devnet epoch, in milliseconds.
const EPOCH_MS: i64 = 1_767_225_600_000;

fn ip(last: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, last])
}

fn address(last: u8) -> PeerAddress {
    PeerAddress {
        ip: format!("198.51.100.{last}"),
        port: 4002,
    }
}

/// A candidate of its own /24 for each `last`: outbound connections take at most two a subnet.
fn apart(last: u8) -> PeerAddress {
    PeerAddress {
        ip: format!("198.51.{last}.1"),
        port: 4002,
    }
}

fn network() -> Network {
    Network::load(
        &json!({
            "name": "devnet", "chainId": 27_668, "hrp": "tice",
            "genesisHash": "ab".repeat(32), "epoch": "2026-01-01T00:00:00Z",
        })
        .to_string(),
    )
    .expect("the network loads")
}

/// The milestones of the tests: 53 seats and 8-second blocks.
fn milestones() -> Milestones {
    let milestones = json!({"milestones": [{
        "height": 1, "activeValidators": 53, "blockTime": 8,
        "p2p.minimumVersions": [">=4.3.0"],
    }]});
    Milestones::load(&milestones.to_string(), network().hrp).expect("the milestones load")
}

/// The address of validator number `n`.
fn validator(n: u32) -> Address {
    let mut bytes = [0x77_u8; 32];
    bytes[..4].copy_from_slice(&n.to_le_bytes());
    Address::from_bytes(bytes)
}

/// The stand-in id of the block at `height` of a chain nobody serves.
fn plain_id(height: u32) -> [u8; 32] {
    let mut id = [0xa5; 32];
    id[..4].copy_from_slice(&height.to_be_bytes());
    id
}

/// The block at `height` of a chain nobody serves: a header that names the stand-in id of its
/// parent, the stand-in id, and a witness slot, no signature.
fn plain_block(height: u32) -> ChainBlock {
    let mut header = BlockHeader::genesis(
        [1; 32],
        &BodySummary {
            count: 0,
            payload_length: 0,
            payload_root: [0; 32],
            witness_root: [0; 32],
        },
    );
    header.height = height;
    header.timestamp = 8 * height.saturating_sub(1);
    header.previous_block = plain_id(height.saturating_sub(1));
    let id = BlockId::from_bytes(plain_id(height));
    ChainBlock {
        header,
        id,
        witness: BlockWitness::Genesis,
        bytes: Vec::new(),
    }
}

/// A downloaded block of the plan tests: only its height and the peer matter.
fn stub_block(height: u32, from: IpAddr) -> DownloadedBlock {
    DownloadedBlock {
        block: plain_block(height),
        ip: from,
    }
}

fn state(height: u32) -> PeerState {
    let block = plain_block(height);
    PeerState {
        header: block.header,
        id: block.id,
    }
}

/// A transaction of the broadcast tests: opaque filler of `len` bytes.
fn filler(nonce: u8, len: usize) -> ChainTransaction {
    ChainTransaction {
        id: TransactionId([nonce; 32]),
        bytes: vec![nonce; len],
    }
}

// ---- the fakes ------------------------------------------------------------------------------

/// The node's chain: its last block, its validators' ranks and its block ping.
struct Chain {
    milestones: Milestones,
    network: Network,
    last: Mutex<Arc<ChainBlock>>,
    ranks: HashMap<Address, u32>,
    ping: Mutex<Option<BlockPing>>,
    /// The values in force at the tip when they are not those of the tip's height.
    tip_params: std::sync::OnceLock<Params>,
}

impl ChainView for Chain {
    fn milestone_at_tip(&self) -> &Params {
        (self.tip_params.get()).unwrap_or_else(|| self.milestones.at(self.last_block().height()))
    }
    fn last_block(&self) -> Arc<ChainBlock> {
        Arc::clone(&self.last.lock().unwrap())
    }
    fn last_blocks(&self) -> Vec<Arc<ChainBlock>> {
        vec![self.last_block()]
    }
    fn milestones(&self) -> &Milestones {
        &self.milestones
    }
    fn network(&self) -> &Network {
        &self.network
    }
    fn chain_identity(&self) -> Option<ChainIdentity> {
        None
    }
    fn validator_by_address(&self, address: &Address) -> Option<ValidatorInfo> {
        self.ranks.get(address).map(|&rank| ValidatorInfo {
            name: format!("d{rank}"),
            rank: Some(rank),
        })
    }
    fn block_key(&self, _: &Address, _: u32) -> Option<AnyPublicKey> {
        None
    }
    fn consensus_key_for_round(&self, _: &Address, _: u32) -> Option<AnyPublicKey> {
        None
    }
    fn node_keys_of(&self, _: &Address) -> Vec<AnyPublicKey> {
        Vec::new()
    }
    fn active_validators(&self) -> Vec<Address> {
        self.ranks.keys().copied().collect()
    }
    fn transaction_id(&self, bytes: &[u8]) -> Option<TransactionId> {
        // Opaque filler: the id is the bytes, padded or cut to 32.
        let mut id = [0_u8; 32];
        let n = bytes.len().min(32);
        id[..n].copy_from_slice(&bytes[..n]);
        Some(TransactionId(id))
    }
    fn is_synced(&self) -> bool {
        true
    }
    fn is_idle(&self) -> bool {
        true
    }
    fn block_ping(&self) -> Option<BlockPing> {
        self.ping.lock().unwrap().clone()
    }
}

/// How a peer answers a ping.
#[derive(Debug, Clone)]
enum Ping {
    /// At once, with this height, attesting these keys, with this verification.
    Ok(u32, Vec<Address>, Option<Verification>),
    /// After a while, with this height.
    Slow(Duration, u32),
    /// A failure.
    Fail,
    /// A verification that stopped.
    Stop(VerificationStopped),
}

/// A request the fake client got.
#[derive(Debug, Clone, PartialEq)]
enum Call {
    Ping {
        ip: IpAddr,
        timeout: Duration,
        force: bool,
        skip: bool,
    },
    Peers(IpAddr),
    Blocks(IpAddr, BlocksRequest),
    Unconfirmed(IpAddr),
    PostBlock(IpAddr),
    PostTransactions(IpAddr, usize),
    Removed(IpAddr),
}

/// What the fake client answers.
#[derive(Default)]
struct Answers {
    pings: HashMap<IpAddr, Ping>,
    peers: HashMap<IpAddr, Vec<PeerAddress>>,
    /// Timed getPeers replies that pass through the node's reply checks.
    listed: HashMap<IpAddr, (Duration, Vec<ListedPeer>)>,
    /// Per peer, the height up to which it serves blocks.
    tops: HashMap<IpAddr, u32>,
    /// Peers and chunk starts whose getBlocks fails as the reader of a run of blocks fails.
    failing: Vec<(IpAddr, u32)>,
    pool: HashMap<IpAddr, Vec<Vec<u8>>>,
    throttled: Vec<(IpAddr, RouteId)>,
    /// Peers whose getBlocks replies start a height late.
    late: Vec<IpAddr>,
    /// Per peer, how long its getBlocks replies take; one that would come after the request's
    /// timeout (30 s when it has none) times out instead, answering nothing as the communicator
    /// does. A reply records its time on the peer, as the communicator does.
    delays: HashMap<IpAddr, Duration>,
}

struct Client {
    answers: Mutex<Answers>,
    calls: Mutex<Vec<Call>>,
    repository: Arc<PeerRepository>,
}

impl Client {
    fn log(&self, call: Call) {
        self.calls.lock().unwrap().push(call);
    }
    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
    fn blocks_calls(&self) -> Vec<(IpAddr, u32, u32)> {
        let calls = self.calls();
        let blocks = calls.iter().filter_map(|call| match call {
            Call::Blocks(ip, request) => Some((*ip, request.from_height, request.block_limit)),
            _ => None,
        });
        blocks.collect()
    }
    fn count(&self, matches: impl Fn(&Call) -> bool) -> usize {
        self.calls().iter().filter(|call| matches(call)).count()
    }
    fn answers(&self) -> std::sync::MutexGuard<'_, Answers> {
        self.answers.lock().unwrap()
    }
}

impl PeerClient for Client {
    async fn ping(
        &self,
        peer: &SharedPeer,
        timeout: Duration,
        attest: bool,
        force: bool,
        skip_common_blocks: bool,
    ) -> Result<Option<PeerState>, PingError> {
        assert!(attest, "a cleanse's pings attest");
        self.log(Call::Ping {
            ip: peer.ip(),
            timeout,
            force,
            skip: skip_common_blocks,
        });
        let answer = self.answers().pings.get(&peer.ip()).cloned();
        let (height, keys, verification) = match answer {
            Some(Ping::Ok(height, keys, verification)) => (height, keys, verification),
            Some(Ping::Slow(delay, height)) => {
                sleep(delay).await;
                (height, Vec::new(), None)
            }
            Some(Ping::Stop(stop)) => return Err(PingError::Stopped(stop)),
            Some(Ping::Fail) | None => return Err(PingError::StatusResponse(peer.ip())),
        };
        peer.with(|p| {
            p.state = Some(state(height));
            p.validators = keys;
            verify(p, verification);
            p.stale = false;
        });
        Ok(Some(state(height)))
    }

    async fn get_peers(&self, peer: &SharedPeer, _silent: bool) -> Option<Vec<DiscoveryCandidate>> {
        self.log(Call::Peers(peer.ip()));
        let listed = self.answers().listed.get(&peer.ip()).cloned();
        if let Some((delay, reply)) = listed {
            sleep(delay).await;
            return AddressRules::new(100, 25).check_peers(&reply).ok();
        }
        self.answers().peers.get(&peer.ip()).map(|reply| {
            reply
                .iter()
                .cloned()
                .map(|address| DiscoveryCandidate {
                    address,
                    node_id: None,
                })
                .collect()
        })
    }

    async fn has_common_blocks(
        &self,
        _peer: &SharedPeer,
        _ids: &[BlockId],
        _timeout: Duration,
    ) -> Option<CommonBlock> {
        unreachable!("the monitor never asks for common blocks")
    }

    async fn get_peer_blocks(
        &self,
        peer: &SharedPeer,
        request: BlocksRequest,
    ) -> Result<Vec<DownloadedBlock>, DownloadError> {
        self.log(Call::Blocks(peer.ip(), request));
        let delay = self.answers().delays.get(&peer.ip()).copied();
        if let Some(delay) = delay {
            let timeout = request.timeout.filter(|t| !t.is_zero());
            let timeout = timeout.unwrap_or(Duration::from_secs(30));
            if delay >= timeout {
                sleep(timeout).await;
                return Ok(Vec::new());
            }
            sleep(delay).await;
            peer.with(|p| p.latency = Some(u32::try_from(delay.as_millis()).unwrap()));
        }
        let answers = self.answers();
        if answers.failing.contains(&(peer.ip(), request.from_height)) {
            return Err(DownloadError::NotChained {
                height: request.from_height + 1,
            });
        }
        let top = answers.tops.get(&peer.ip()).copied().unwrap_or(0);
        let last = top.min(request.from_height + request.block_limit);
        let late = u32::from(answers.late.contains(&peer.ip()));
        let heights = (request.from_height + 1 + late)..=last;
        Ok(heights
            .map(|height| stub_block(height, peer.ip()))
            .collect())
    }

    async fn get_unconfirmed_transactions(
        &self,
        peer: &SharedPeer,
        _exclude: &[TransactionId],
    ) -> Vec<Vec<u8>> {
        self.log(Call::Unconfirmed(peer.ip()));
        self.answers()
            .pool
            .get(&peer.ip())
            .cloned()
            .unwrap_or_default()
    }

    async fn post_block(&self, peer: &SharedPeer, _block: &ChainBlock) {
        self.log(Call::PostBlock(peer.ip()));
    }

    fn post_transactions(&self, peer: &SharedPeer, transactions: Arc<Vec<Vec<u8>>>) {
        self.log(Call::PostTransactions(peer.ip(), transactions.len()));
    }

    fn would_throttle(&self, ip: IpAddr, route: RouteId) -> bool {
        self.answers().throttled.contains(&(ip, route))
    }

    fn disconnect(&self, _ip: IpAddr) {}

    fn remove_peer(&self, ip: IpAddr) {
        self.log(Call::Removed(ip));
        self.repository.forget(ip);
    }
}

/// The acceptance: records each candidate, whether it was still a peer, and adds it when told.
struct Acceptor {
    accepted: Mutex<Vec<(PeerAddress, AcceptOptions, bool)>>,
    adds: AtomicBool,
    /// How long each acceptance takes after it is recorded (a ping that waits for its timeout).
    delay: Mutex<Duration>,
    repository: Arc<PeerRepository>,
}

impl Acceptor {
    fn accepted(&self) -> Vec<(PeerAddress, AcceptOptions, bool)> {
        self.accepted.lock().unwrap().clone()
    }
}

impl PeerAcceptor for Acceptor {
    fn validate_peer_ip(&self, _peer: &mut PeerAddress, _options: AcceptOptions) -> bool {
        unreachable!("the monitor never checks an address on its own")
    }

    async fn validate_and_accept(&self, peer: PeerAddress, options: AcceptOptions) {
        // The acceptance reads the address as ipaddr.js does, and stores that form.
        let parsed: IpAddr = heartwood_p2p::utils::is_valid_peer::process(&peer.ip)
            .and_then(|text| text.parse().ok())
            .expect("an address");
        let known = self.repository.has(parsed);
        self.accepted
            .lock()
            .unwrap()
            .push((peer.clone(), options, known));
        let delay = *self.delay.lock().unwrap();
        if !delay.is_zero() {
            sleep(delay).await;
        }
        if self.adds.load(SeqCst) {
            self.repository
                .set(SharedPeer::new(Peer::new(parsed, peer.port)));
        }
    }
}

/// The peer rules the monitor calls: the version comparison and the version gate.
struct Rules {
    valid: Vec<String>,
}

impl PeerRules for Rules {
    fn encode_request(&self, _: &ClientRequest, _: &Headers) -> Vec<u8> {
        unreachable!()
    }
    fn check_peers(&self, _: &[ListedPeer]) -> Result<Vec<DiscoveryCandidate>, ReplyRefused> {
        unreachable!()
    }
    fn check_common_blocks(
        &self,
        _: &GetCommonBlocksResponse,
    ) -> Result<Option<CommonBlock>, ReplyRefused> {
        unreachable!()
    }
    fn check_blocks(&self, _: &mut [ListedBlock]) -> Result<(), ReplyRefused> {
        unreachable!()
    }
    fn check_post_block(&self, _: &PostBlockResponse) -> Result<Option<u32>, ReplyRefused> {
        unreachable!()
    }
    fn check_unconfirmed(&self, _: &UnconfirmedReply, _: usize) -> Result<(), ReplyRefused> {
        unreachable!()
    }
    fn check_post_transactions(&self, _: &[String]) -> Result<(), ReplyRefused> {
        unreachable!()
    }
    fn throttle(&self, _: IpAddr, _: RouteId, _: Instant) -> Option<Duration> {
        unreachable!()
    }
    fn would_throttle(&self, _: IpAddr, _: RouteId, _: Instant) -> bool {
        unreachable!()
    }
    fn is_valid_peer(&self, _: &mut String, _: bool, _: &[IpAddr]) -> bool {
        unreachable!()
    }
    fn is_valid_version(
        &self,
        version: Option<&str>,
        milestone: &Params,
        _: &[String],
        _: &str,
    ) -> bool {
        // A milestone that lists the floor `>=99.0.0` admits no version the tests use.
        let raised = (milestone.minimum_versions.as_ref())
            .is_some_and(|ranges| ranges.iter().any(|range| range == ">=99.0.0"));
        !raised && version.is_some_and(|v| self.valid.iter().any(|valid| valid == v))
    }
    fn same_subnet(&self, _: IpAddr, _: IpAddr) -> bool {
        unreachable!()
    }
    fn compare_versions(&self, a: &str, b: &str) -> Option<Ordering> {
        Some(a.cmp(b))
    }
}

#[derive(Default)]
struct Events(Mutex<Vec<Event>>);

impl PeerEvents for Events {
    fn emit(&self, event: Event) {
        self.0.lock().unwrap().push(event);
    }
}

type Monitor = NetworkMonitor<Client, Acceptor, Rules>;

struct Net {
    monitor: Arc<Monitor>,
    client: Arc<Client>,
    acceptor: Arc<Acceptor>,
    repository: Arc<PeerRepository>,
    chain: Arc<Chain>,
    clock: Arc<ManualClock>,
    events: Arc<Events>,
    /// The sanctions of finality conflicts, by address, with a period of ten minutes.
    conflicts: Arc<ConflictSanctions>,
}

impl Net {
    /// A peer at `ip(last)` with the state `height`, when given.
    fn add(&self, last: u8, height: Option<u32>) -> SharedPeer {
        let mut peer = Peer::new(ip(last), 4002);
        peer.state = height.map(state);
        peer.version = Some("4.3.1".into());
        let shared = SharedPeer::new(peer);
        self.repository.set(shared.clone());
        shared
    }

    fn answers(&self) -> std::sync::MutexGuard<'_, Answers> {
        self.client.answers()
    }
}

/// A chain at `height` with 60 ranked validators.
fn new_chain(height: u32) -> Arc<Chain> {
    new_chain_over(height, milestones())
}

/// [`new_chain`], over `milestones`.
fn new_chain_over(height: u32, milestones: Milestones) -> Arc<Chain> {
    let ranks = (0..60).map(|n| (validator(100 + n), n + 1)).collect();
    Arc::new(Chain {
        milestones,
        network: network(),
        last: Mutex::new(Arc::new(plain_block(height))),
        ranks,
        ping: Mutex::new(None),
        tip_params: std::sync::OnceLock::new(),
    })
}

fn net_with(options: P2pOptions, sampler: Sampler, adds: bool, height: u32) -> Net {
    net_by(options, sampler, adds, height, None)
}

/// [`net_with`], downloading by `policy` when given.
fn net_by(
    options: P2pOptions,
    sampler: Sampler,
    adds: bool,
    height: u32,
    policy: Option<DownloadPolicy>,
) -> Net {
    net_over(milestones(), options, sampler, adds, height, policy)
}

/// [`net_by`], over `milestones`.
fn net_over(
    milestones: Milestones,
    options: P2pOptions,
    sampler: Sampler,
    adds: bool,
    height: u32,
    policy: Option<DownloadPolicy>,
) -> Net {
    let repository = Arc::new(PeerRepository::new());
    let chain = new_chain_over(height, milestones);
    let client = Arc::new(Client {
        answers: Mutex::default(),
        calls: Mutex::default(),
        repository: Arc::clone(&repository),
    });
    let acceptor = Arc::new(Acceptor {
        accepted: Mutex::default(),
        adds: AtomicBool::new(adds),
        delay: Mutex::default(),
        repository: Arc::clone(&repository),
    });
    let clock = Arc::new(ManualClock::new(EPOCH_MS + 3_600_000));
    let events = Arc::new(Events::default());
    let monitor = NetworkMonitor::new(MonitorParts {
        client: Arc::clone(&client),
        acceptor: Arc::clone(&acceptor),
        rules: Arc::new(Rules {
            valid: vec!["4.3.1".into()],
        }),
        repository: Arc::clone(&repository),
        chain: Arc::clone(&chain) as Arc<dyn ChainView>,
        events: Arc::clone(&events) as Arc<dyn PeerEvents>,
        options: Arc::new(options),
        clock: Arc::clone(&clock) as Arc<dyn heartwood_kernel::Clock>,
        sampler,
        runtime: tokio::runtime::Handle::current(),
    });
    let conflicts = Arc::new(ConflictSanctions::new(
        Duration::from_secs(600),
        Arc::clone(&clock) as Arc<dyn heartwood_kernel::Clock>,
    ));
    let monitor = monitor.with_conflicts(Arc::clone(&conflicts));
    let monitor = Arc::new(match policy {
        Some(policy) => monitor.with_download_policy(policy),
        None => monitor,
    });
    Net {
        monitor,
        client,
        acceptor,
        repository,
        chain,
        clock,
        events,
        conflicts,
    }
}

fn new_net() -> Net {
    let options = P2pOptions {
        minimum_network_reach: 1,
        ..P2pOptions::default()
    };
    net_with(options, Sampler::from_os().unwrap(), false, 10)
}

/// Let the spawned tasks run until they wait for a timer (a millisecond passes).
async fn settle() {
    sleep(Duration::from_millis(1)).await;
}

// ---- the network height, cleansing and pingAll -----------------------------------------------

#[tokio::test(start_paused = true)]
async fn the_network_height_is_the_median_of_the_known_heights() {
    let net = new_net();
    assert_eq!(net.monitor.network_height(), 0);
    net.add(1, None);
    net.add(2, Some(9));
    net.add(3, Some(3));
    net.add(4, Some(5));
    net.add(5, Some(0));
    assert_eq!(net.monitor.network_height(), 5);
    net.add(6, Some(7));
    assert_eq!(net.monitor.network_height(), 7);
}

#[tokio::test(start_paused = true)]
async fn only_the_indexers_configured_relay_gets_a_forced_ping_on_routine_checks() {
    let options = P2pOptions {
        indexer_relay: Some(ip(1)),
        ..P2pOptions::default()
    };
    let net = net_with(options, Sampler::from_os().unwrap(), false, 10);
    for last in [1, 2] {
        net.add(last, Some(10));
        net.answers()
            .pings
            .insert(ip(last), Ping::Ok(10, Vec::new(), None));
    }
    net.monitor.cleanse_peers(CleanseOptions::default()).await;
    for (last, force) in [(1, true), (2, false)] {
        assert!(net.client.calls().contains(&Call::Ping {
            ip: ip(last),
            timeout: P2pOptions::default().verify_timeout,
            force,
            skip: false,
        }));
    }
}

#[tokio::test(start_paused = true)]
async fn discovery_retries_a_missing_indexer_relay_even_with_other_peers() {
    let relay = address(1).ip.parse().unwrap();
    let options = P2pOptions {
        indexer_relay: Some(relay),
        seeds: vec![address(1)],
        minimum_network_reach: 1,
        skip_discovery: true,
        ..P2pOptions::default()
    };
    let net = net_with(options, Sampler::from_os().unwrap(), true, 10);
    net.add(2, Some(10));
    assert!(net.monitor.has_minimum_peers(true));
    net.monitor.discover_peers(false, true, true).await;
    assert!(net.repository.has(relay));
    net.monitor.discover_peers(false, true, true).await;
    assert_eq!(accepted_seeds(&net), [(1, true)]);
}

#[tokio::test(start_paused = true)]
async fn a_stale_relay_needs_a_new_answer_and_an_error_or_expiry_still_clears_it() {
    use heartwood_kernel::Clock;
    use heartwood_p2p::monitor::FAST_PING;
    use heartwood_p2p::peer::RECENTLY_PINGED_MS;

    let options = P2pOptions {
        indexer_relay: Some(ip(1)),
        ..P2pOptions::default()
    };
    let net = net_with(options, Sampler::from_os().unwrap(), false, 10);
    let peer = net.add(1, Some(10));
    let now = net.clock.now_ms();
    peer.with(|p| p.last_pinged = Some(now));
    net.answers()
        .pings
        .insert(ip(1), Ping::Slow(Duration::from_secs(10), 10));
    let started = Instant::now();
    net.monitor.recheck_stale_relay().await;
    assert_eq!(started.elapsed(), FAST_PING);
    assert_eq!(peer.snapshot().fresh_tip(now), None);

    peer.with(|p| p.sequential_errors = 1);
    net.monitor.recheck_stale_relay().await;
    peer.with(|p| p.stale = false);
    assert_eq!(peer.snapshot().fresh_tip(now), None);
    peer.with(|p| p.sequential_errors = 0);
    assert_eq!(peer.snapshot().fresh_tip(now), Some((now, 10)));
    peer.with(|p| p.stale = true);
    net.clock.advance(RECENTLY_PINGED_MS);
    net.monitor.recheck_stale_relay().await;
    assert_eq!(
        net.client.calls(),
        [Call::Ping {
            ip: ip(1),
            timeout: FAST_PING,
            force: false,
            skip: false,
        }]
    );
    peer.with(|p| p.stale = false);
    assert_eq!(peer.snapshot().fresh_tip(net.clock.now_ms()), None);
}

#[tokio::test(start_paused = true)]
async fn a_cleanse_races_its_ping_delay_and_gives_the_peers_still_pinging_an_infraction() {
    let net = new_net();
    let quick = net.add(1, None);
    let slow = net.add(2, None);
    net.add(3, None);
    net.answers()
        .pings
        .insert(ip(1), Ping::Ok(12, Vec::new(), None));
    net.answers()
        .pings
        .insert(ip(2), Ping::Slow(Duration::from_secs(10), 12));
    net.answers().pings.insert(ip(3), Ping::Fail);
    let started = Instant::now();
    let fast = CleanseOptions {
        fast: true,
        ..CleanseOptions::default()
    };
    net.monitor.cleanse_peers(fast).await;
    assert_eq!(started.elapsed(), Duration::from_millis(2_500));
    assert_eq!(slow.snapshot().infractions, [EPOCH_MS + 3_600_000]);
    assert!(quick.snapshot().infractions.is_empty());
    // The failed ping disconnects and forgets its peer.
    assert!(!net.repository.has(ip(3)));
    assert!(net.client.calls().contains(&Call::Removed(ip(3))));
    assert_eq!(*net.events.0.lock().unwrap(), [Event::PeerRemoved]);
    let timeouts: Vec<Duration> = (net.client.calls().iter())
        .filter_map(|call| match call {
            Call::Ping { timeout, .. } => Some(*timeout),
            _ => None,
        })
        .collect();
    assert_eq!(timeouts, [Duration::from_millis(2_500); 3]);
    // The slow ping goes on and ends later.
    advance(Duration::from_secs(8)).await;
    settle().await;
    assert_eq!(slow.snapshot().height(), Some(12));
    assert_eq!(slow.snapshot().infractions.len(), 1);

    // A full cleanse pings with verifyTimeout and returns when every ping has ended.
    let started = Instant::now();
    net.monitor.cleanse_peers(CleanseOptions::default()).await;
    assert_eq!(started.elapsed(), Duration::from_secs(10));
    assert!(net.client.calls().contains(&Call::Ping {
        ip: ip(2),
        timeout: Duration::from_secs(60),
        force: false,
        skip: false,
    }));
}

#[tokio::test(start_paused = true)]
async fn a_cleanse_for_the_quorum_waits_only_for_the_peers_that_bear_on_it() {
    let net = new_net();
    // A peer that carries a validator, one that answered and carries none, and one that never
    // answered: the first and the last are waited for, the second is pinged in the background.
    let carrying = net.add(1, Some(9));
    carrying.with(|p| {
        p.validators = vec![validator(100)];
        p.last_pinged = Some(1);
    });
    let indexer = net.add(2, Some(9));
    indexer.with(|p| p.last_pinged = Some(1));
    net.add(3, None);
    for n in 1..=3 {
        net.answers()
            .pings
            .insert(ip(n), Ping::Slow(Duration::from_secs(10), 12));
    }
    let options = CleanseOptions {
        quorum_only: true,
        ..CleanseOptions::PING_ALL
    };
    let started = Instant::now();
    net.monitor.cleanse_peers(options).await;
    // The delay of the fast cleanse passes for the peers waited for, and for them alone.
    assert_eq!(started.elapsed(), Duration::from_millis(2_500));
    assert_eq!(carrying.snapshot().infractions, [EPOCH_MS + 3_600_000]);
    assert!(indexer.snapshot().infractions.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_cleanse_keeps_the_peers_whose_verification_stopped_on_this_node_and_removes_the_rest() {
    let net = new_net();
    let stops = [
        (1, VerificationStopped::Later, true),
        (2, VerificationStopped::Lookup, true),
        (3, VerificationStopped::Verifier, true),
        (4, VerificationStopped::Deadline, false),
    ];
    for (n, stop, _) in stops {
        net.add(n, None);
        net.answers().pings.insert(ip(n), Ping::Stop(stop));
    }
    net.monitor.cleanse_peers(CleanseOptions::default()).await;
    for (n, stop, kept) in stops {
        assert_eq!(net.repository.has(ip(n)), kept, "{stop:?}");
    }
    assert_eq!(*net.events.0.lock().unwrap(), [Event::PeerRemoved]);
}

#[tokio::test(start_paused = true)]
async fn a_cleanse_of_a_peer_count_pings_that_many() {
    let net = new_net();
    for n in 1..=6 {
        net.add(n, None);
        net.answers()
            .pings
            .insert(ip(n), Ping::Ok(12, Vec::new(), None));
    }
    let options = CleanseOptions {
        peer_count: Some(4),
        ..CleanseOptions::default()
    };
    net.monitor.cleanse_peers(options).await;
    assert_eq!(net.client.count(|c| matches!(c, Call::Ping { .. })), 4);
    net.monitor.cleanse_peers(CleanseOptions::default()).await;
    assert_eq!(net.client.count(|c| matches!(c, Call::Ping { .. })), 10);
}

#[tokio::test(start_paused = true)]
async fn ping_all_cleanses_fast_and_forced_at_most_every_ten_seconds() {
    let net = new_net();
    net.add(1, None);
    net.answers()
        .pings
        .insert(ip(1), Ping::Ok(12, Vec::new(), None));
    let pings = |net: &Net| net.client.count(|c| matches!(c, Call::Ping { .. }));
    net.monitor.ping_all();
    settle().await;
    assert_eq!(pings(&net), 1);
    assert_eq!(
        net.client.calls()[0],
        Call::Ping {
            ip: ip(1),
            timeout: Duration::from_millis(2_500),
            force: true,
            skip: true,
        }
    );
    net.clock.advance(10_000);
    net.monitor.ping_all();
    settle().await;
    assert_eq!(pings(&net), 1);
    net.clock.advance(1);
    net.monitor.ping_all();
    settle().await;
    assert_eq!(pings(&net), 2);
    // A finished sync pings all after 1 s.
    net.clock.advance(10_001);
    net.monitor.synced();
    settle().await;
    assert_eq!(pings(&net), 2);
    advance(Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(pings(&net), 3);
}

#[tokio::test(start_paused = true)]
async fn a_step_of_the_wall_clock_moves_the_interval_of_ping_all_neither_way() {
    for step in [3_600_000, -3_600_000] {
        let net = new_net();
        net.add(1, None);
        net.answers()
            .pings
            .insert(ip(1), Ping::Ok(12, Vec::new(), None));
        let pings = |net: &Net| net.client.count(|c| matches!(c, Call::Ping { .. }));
        net.monitor.ping_all();
        settle().await;
        net.clock.step(step);
        net.monitor.ping_all();
        settle().await;
        assert_eq!(pings(&net), 1, "{step}: 10 s have not passed");
        net.clock.advance(10_001);
        net.monitor.ping_all();
        settle().await;
        assert_eq!(pings(&net), 2, "{step}: 10 s have passed");
    }
}

// ---- discovery and the network status --------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn discovery_asks_eight_peers_for_fifty_entries_each() {
    let net = new_net();
    for n in 1..=10 {
        net.add(n, None);
        let reply = (0..60)
            .map(|k| apart(n.wrapping_mul(60).wrapping_add(k)))
            .collect();
        net.answers().peers.insert(ip(n), reply);
    }
    assert!(net.monitor.discover_peers(false, false, false).await);
    assert_eq!(net.client.count(|c| matches!(c, Call::Peers(_))), 8);
    let accepted = net.acceptor.accepted();
    // 8 replies of 50 sampled entries, merged by address (the replies overlap).
    assert!(
        accepted.len() <= 400 && accepted.len() > 50,
        "{}",
        accepted.len()
    );
    let unique: std::collections::HashSet<&str> =
        accepted.iter().map(|(a, _, _)| a.ip.as_str()).collect();
    assert_eq!(unique.len(), accepted.len());
    for (_, options, _) in &accepted {
        assert_eq!(
            *options,
            AcceptOptions {
                seed: false,
                less_verbose: true,
                dialled: true,
                discovery_id: None,
            }
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_later_reply_does_not_replace_the_port_an_earlier_reply_gave() {
    let options = P2pOptions {
        minimum_network_reach: 1,
        ..P2pOptions::default()
    };
    let net = net_with(options, Sampler::from_os().unwrap(), false, 10);
    for n in 1..=3 {
        net.add(n, None);
        // Each source names the same address at a port of its own.
        let named = PeerAddress {
            ip: "198.51.100.9".into(),
            port: 4_000 + u16::from(n),
        };
        net.answers().peers.insert(ip(n), vec![named]);
    }
    assert!(net.monitor.discover_peers(true, false, true).await);
    // The replies are merged in the order the sources were asked: the first to name the address
    // sets its port.
    let asked: Vec<IpAddr> = (net.client.calls().into_iter())
        .filter_map(|call| match call {
            Call::Peers(source) => Some(source),
            _ => None,
        })
        .collect();
    let first = (1..=3)
        .find(|n| ip(*n) == asked[0])
        .expect("a known source");
    let accepted = net.acceptor.accepted();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].0.port, 4_000 + u16::from(first));
}

#[derive(Default)]
struct Learned(Mutex<Vec<(IpAddr, [u8; 32])>>);

impl DiscoveryIds for Learned {
    fn learn(&self, ip: IpAddr, id: [u8; 32]) {
        self.0.lock().unwrap().push((ip, id));
    }
}

fn listed(ip: IpAddr, port: u16, id: Option<u8>) -> ListedPeer {
    ListedPeer {
        ip: Some(ip.to_string()),
        port: Some(u32::from(port)),
        node_id: id.map(|byte| vec![byte; 32]),
        ..ListedPeer::default()
    }
}

/// Run discovery through the real address rules and pending table, recording each learned id.
async fn discover_ids(
    net: &Net,
    orders: Vec<Vec<usize>>,
    ping_all: bool,
) -> Vec<(IpAddr, [u8; 32])> {
    let ids = Arc::new(Learned::default());
    let sampler = Sampler::scripted(orders);
    let options = Arc::new(P2pOptions {
        minimum_network_reach: 1,
        ..P2pOptions::default()
    });
    let rules = Arc::new(AddressRules::from_options(&options));
    let acceptor = PeerProcessor::new(ProcessorParts {
        client: net.client.clone(),
        rules: rules.clone(),
        repository: net.repository.clone(),
        events: net.events.clone(),
        options: options.clone(),
        interfaces: Vec::new(),
        clock: net.clock.clone(),
    })
    .with_discovery_ids(ids.clone());
    let monitor = NetworkMonitor::new(MonitorParts {
        client: net.client.clone(),
        acceptor: Arc::new(acceptor),
        rules,
        repository: net.repository.clone(),
        chain: net.chain.clone(),
        events: net.events.clone(),
        options,
        clock: net.clock.clone(),
        sampler: sampler.clone(),
        runtime: tokio::runtime::Handle::current(),
    });
    assert_eq!(
        monitor.discover_peers(ping_all, false, true).await,
        ping_all
    );
    assert_eq!(sampler.script_left(), (0, 0));
    ids.0.lock().unwrap().clone()
}

#[tokio::test(start_paused = true)]
async fn the_first_sampled_reply_supplies_both_port_and_optional_id_whichever_finishes_first() {
    let named = IpAddr::from([11, 22, 33, 1]);
    let unnamed = IpAddr::from([11, 22, 33, 2]);
    for slower in [1, 2] {
        let net = new_net();
        for source in [1, 2] {
            net.add(source, None);
            let delay = Duration::from_secs(u64::from(source == slower));
            let port = 4000 + u16::from(source);
            let reply = vec![
                listed(named, port, Some(source)),
                listed(unnamed, port, (source == 1).then_some(source)),
            ];
            net.answers().listed.insert(ip(source), (delay, reply));
        }
        for address in [named, unnamed] {
            net.answers()
                .pings
                .insert(address, Ping::Ok(12, Vec::new(), None));
        }
        // Source 2 wins even when source 1 replies first. A skipped round learns nothing.
        let orders = vec![vec![1, 0], vec![0, 1], vec![1, 0]];
        assert!(discover_ids(&net, orders.clone(), false).await.is_empty());
        assert_eq!(discover_ids(&net, orders, true).await, [(named, [2; 32])]);
        for address in [named, unnamed] {
            assert_eq!(net.repository.get(address).unwrap().port(), 4002);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn only_the_sampled_entries_that_fit_the_subnet_spread_teach_ids() {
    use heartwood_p2p_wire::limits::MAX_PEERS;
    let net = new_net();
    net.add(1, None);
    let mut reply: Vec<_> = (0..MAX_PEERS)
        .map(|index| {
            let [high, low] = u16::try_from(index).unwrap().to_be_bytes();
            listed(IpAddr::from([11, 33, high, low]), 4002, Some(low))
        })
        .collect();
    let mut expected = Vec::new();
    // Take the final fifty entries in reverse order. The third of one subnet is left out.
    for n in 1..=50_u8 {
        let subnet = if n <= 3 { 0 } else { n };
        let address = IpAddr::from([11, 22, subnet, n]);
        reply[MAX_PEERS - usize::from(n)] = listed(address, 4002, Some(n));
        if n != 3 {
            expected.push((address, [n; 32]));
        }
    }
    net.answers().listed.insert(ip(1), (Duration::ZERO, reply));
    let orders = vec![vec![0], (0..MAX_PEERS).rev().collect()];
    let mut learned = discover_ids(&net, orders, true).await;
    learned.sort();
    assert_eq!(learned, expected);
}

#[tokio::test(start_paused = true)]
async fn discovery_accepts_when_we_know_fewer_than_three_quarters_as_many_peers() {
    let net = new_net();
    for n in 1..=3 {
        net.add(n, None);
        net.answers()
            .peers
            .insert(ip(n), (1..=4).map(address).collect());
    }
    // 3 peers against 4 candidates: 3 is not fewer than 3.
    assert!(!net.monitor.discover_peers(false, false, false).await);
    assert!(net.acceptor.accepted().is_empty());
    net.answers()
        .peers
        .insert(ip(1), (1..=5).map(apart).collect());
    net.answers()
        .peers
        .insert(ip(2), (1..=5).map(apart).collect());
    net.answers()
        .peers
        .insert(ip(3), (1..=5).map(apart).collect());
    assert!(net.monitor.discover_peers(false, false, false).await);
    assert_eq!(net.acceptor.accepted().len(), 5);
    // Pinging all accepts whatever the counts.
    assert!(net.monitor.discover_peers(true, false, true).await);
}

#[tokio::test(start_paused = true)]
async fn discovery_connects_out_to_two_peers_of_a_subnet_at_most() {
    let accepted_in = |net: &Net, block: &str| {
        (net.acceptor.accepted().into_iter())
            .filter(|(peer, _, _)| peer.ip.starts_with(block))
            .count()
    };
    for (allow_private, flooding, other, held) in [(false, 2, 1, 0), (true, 10, 1, 10)] {
        let options = P2pOptions {
            minimum_network_reach: 1,
            allow_private_ip_ranges: allow_private,
            ..P2pOptions::default()
        };
        let net = net_with(options, Sampler::from_os().unwrap(), false, 10);
        for n in 1..=3 {
            net.add(n, None);
        }
        // A flood from one block, one peer of another, and one of the block the node holds.
        let mut reply: Vec<PeerAddress> = (1..=10)
            .map(|k| PeerAddress {
                ip: format!("198.51.100.{k}"),
                port: 4002,
            })
            .collect();
        reply.push(PeerAddress {
            ip: "203.0.113.1".into(),
            port: 4002,
        });
        reply.push(PeerAddress {
            ip: "192.0.2.99".into(),
            port: 4002,
        });
        for n in 1..=3 {
            net.answers().peers.insert(ip(n), reply.clone());
        }
        assert!(net.monitor.discover_peers(false, false, true).await);
        let label = format!("private ranges allowed: {allow_private}");
        let flood = accepted_in(&net, "198.51.100.");
        assert!(flood >= 2, "{label}: {flood}");
        if allow_private {
            assert_eq!(flood, 10, "{label}");
            assert_eq!(accepted_in(&net, "192.0.2."), 1, "{label}");
        } else {
            assert_eq!(flood, flooding, "{label}");
            assert_eq!(accepted_in(&net, "203.0.113."), other, "{label}");
            // The node holds three peers of 192.0.2.0/24: that subnet takes no more.
            assert_eq!(accepted_in(&net, "192.0.2."), held, "{label}");
        }
    }
}

/// A net holding the peers 198.51.100.`held` and three of 192.0.2.0/24 as sources, each of which
/// answers `reply`; discovery is run once.
async fn discovered_with_held(held: &[u8], reply: &[&str]) -> Net {
    let options = P2pOptions {
        minimum_network_reach: 1,
        ..P2pOptions::default()
    };
    let net = net_with(options, Sampler::from_os().unwrap(), false, 10);
    for n in 1..=3 {
        net.add(n, None);
    }
    for last in held {
        let mut peer = Peer::new(IpAddr::from([198, 51, 100, *last]), 4002);
        peer.version = Some("4.3.1".into());
        net.repository.set(SharedPeer::new(peer));
    }
    let reply: Vec<PeerAddress> = reply
        .iter()
        .map(|ip| PeerAddress {
            ip: (*ip).into(),
            port: 4002,
        })
        .collect();
    for n in 1..=3 {
        net.answers().peers.insert(ip(n), reply.clone());
    }
    assert!(net.monitor.discover_peers(true, false, true).await);
    net
}

/// The accepted candidates, by the address the acceptance stores.
fn accepted_addresses(net: &Net) -> Vec<String> {
    (net.acceptor.accepted().into_iter())
        .filter_map(|(peer, _, _)| heartwood_p2p::utils::is_valid_peer::process(&peer.ip))
        .collect()
}

#[tokio::test(start_paused = true)]
async fn discovery_spreads_candidates_by_the_address_the_acceptance_stores() {
    // Forms ipaddr.js reads as 198.51.100.x that Rust's parser refuses, and plain ones.
    let reply = [
        "198.51.25601",
        "0xc6.0x33.0x64.0x2",
        "::ffff:198.51.100.3",
        "198.51.100.4",
        "198.51.100.5",
        "0306.063.0144.06",
    ];
    let in_block = |net: &Net| {
        (accepted_addresses(net).into_iter())
            .filter(|ip| ip.starts_with("198.51.100."))
            .count()
    };
    assert_eq!(in_block(&discovered_with_held(&[], &reply).await), 2);
    assert_eq!(in_block(&discovered_with_held(&[40, 41], &reply).await), 0);
}

#[tokio::test(start_paused = true)]
async fn discovery_re_pings_held_peers_outside_the_spread() {
    let block = |net: &Net| {
        (accepted_addresses(net).into_iter())
            .filter(|ip| ip.starts_with("198.51.100."))
            .collect::<Vec<_>>()
    };
    // One held peer in the block: it does not use the block's room, so one new peer is taken too.
    let net = discovered_with_held(&[1], &["198.51.100.1", "198.51.100.2", "198.51.100.3"]).await;
    let taken = block(&net);
    assert!(taken.contains(&"198.51.100.1".to_string()), "{taken:?}");
    assert_eq!(taken.len(), 2, "{taken:?}");
    // A full block: the held peer is still passed on, a new one is not.
    let net = discovered_with_held(&[1, 2], &["198.51.100.1", "198.51.100.3"]).await;
    assert_eq!(block(&net), ["198.51.100.1"]);
}

#[tokio::test(start_paused = true)]
async fn adding_all_skips_throttled_peers_and_a_violation_skips_a_source() {
    let net = new_net();
    for n in 1..=3 {
        net.add(n, None);
        net.answers().peers.insert(ip(n), vec![address(n)]);
    }
    net.answers().throttled.push((ip(1), RouteId::GetPeers));
    let now = EPOCH_MS + 3_600_000;
    net.repository
        .get(ip(2))
        .unwrap()
        .with(|p| p.add_violation(now));
    assert!(net.monitor.discover_peers(false, true, true).await);
    assert_eq!(
        net.client
            .calls()
            .iter()
            .filter(|c| matches!(c, Call::Peers(_)))
            .cloned()
            .collect::<Vec<_>>(),
        [Call::Peers(ip(3))]
    );
    // An honest slow peer's infractions do not make it no source.
    let net = new_net();
    net.add(1, None).with(|p| {
        for t in 0..3 {
            p.add_infraction(now - t);
        }
    });
    net.answers().peers.insert(ip(1), vec![address(1)]);
    net.monitor.discover_peers(false, false, true).await;
    assert_eq!(net.client.count(|c| matches!(c, Call::Peers(_))), 1);
}

#[tokio::test(start_paused = true)]
async fn the_network_status_runs_every_600_s_and_every_60_s_below_the_minimum() {
    let options = P2pOptions {
        minimum_network_reach: 3,
        seeds: vec![address(1)],
        ..P2pOptions::default()
    };
    let net = net_with(options, Sampler::from_os().unwrap(), true, 10);
    net.monitor.boot().await.unwrap();
    settle().await;
    // The seed, again after the first discovery found too few peers.
    let seeds = |net: &Net| {
        net.acceptor
            .accepted()
            .iter()
            .filter(|(_, o, _)| o.seed)
            .count()
    };
    assert_eq!(seeds(&net), 2);
    advance(Duration::from_secs(59)).await;
    settle().await;
    assert_eq!(seeds(&net), 2);
    advance(Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(seeds(&net), 3);
    // Enough peers: the next runs come every 600 s.
    net.add(2, None);
    net.add(3, None);
    advance(Duration::from_secs(60)).await;
    settle().await;
    let asked = net.client.count(|c| matches!(c, Call::Peers(_)));
    assert_eq!(seeds(&net), 3);
    advance(Duration::from_secs(599)).await;
    settle().await;
    assert_eq!(net.client.count(|c| matches!(c, Call::Peers(_))), asked);
    advance(Duration::from_secs(1)).await;
    settle().await;
    assert!(net.client.count(|c| matches!(c, Call::Peers(_))) > asked);
}

/// A net with seeds 1 to 5 (`address`), all held after the boot, and `reach` as the minimum; the
/// seeds from `lost` on are then forgotten (as a partition's drops do), and the log of the
/// acceptance is cleared. The held peers answer their pings.
async fn net_with_seeds_held(reach: usize, lost: u8) -> Net {
    let options = P2pOptions {
        minimum_network_reach: reach,
        seeds: (1..=5).map(address).collect(),
        ..P2pOptions::default()
    };
    seeds_held_in(options, lost, true).await
}

/// [`net_with_seeds_held`] by `options` (which name the seeds); after the boot the acceptance
/// adds the peers it is asked for only when `adds`.
async fn seeds_held_in(options: P2pOptions, lost: u8, adds: bool) -> Net {
    let net = net_with(options, Sampler::from_os().unwrap(), true, 10);
    // The seeds answer from the start, so the boot's cleanse keeps them and its status run is
    // followed by the 600 s one.
    for last in 1..=5 {
        let seed: IpAddr = address(last).ip.parse().unwrap();
        net.answers()
            .pings
            .insert(seed, Ping::Ok(10, Vec::new(), None));
    }
    net.monitor.boot().await.unwrap();
    settle().await;
    assert_eq!(net.repository.len(), 5);
    net.acceptor.adds.store(adds, SeqCst);
    for last in lost..=5 {
        net.repository.forget(address(last).ip.parse().unwrap());
    }
    net.acceptor.accepted.lock().unwrap().clear();
    net.client.calls.lock().unwrap().clear();
    net
}

/// The seeds the acceptance was asked for, by last octet, in the order asked.
fn accepted_seeds(net: &Net) -> Vec<(u8, bool)> {
    let mut asked: Vec<_> = (net.acceptor.accepted().into_iter())
        .map(|(peer, options, _)| {
            let last = peer.ip.rsplit('.').next().unwrap().parse().unwrap();
            (last, options.seed)
        })
        .collect();
    asked.sort_unstable();
    asked
}

#[tokio::test(start_paused = true)]
async fn enough_peers_do_not_stop_the_network_status_accepting_the_seeds_it_lacks() {
    // 5 seeds, 2 held, a reach of 1: the count says enough, the status run still asks for the 3.
    let net = net_with_seeds_held(1, 3).await;
    assert_eq!(net.repository.len(), 2);
    advance(Duration::from_secs(600)).await;
    settle().await;
    assert_eq!(accepted_seeds(&net), [(3, true), (4, true), (5, true)]);
    // Nothing held was forgotten (the fake client's pings answered, the held peers stay).
    assert!(net.repository.has(address(1).ip.parse().unwrap()));
    assert!(net.repository.has(address(2).ip.parse().unwrap()));
    assert!(
        !net.client
            .calls()
            .iter()
            .any(|c| matches!(c, Call::Removed(_)))
    );
    // The fake acceptance added the 3, so the next run finds none missing and asks for none.
    assert_eq!(net.repository.len(), 5);
    net.acceptor.accepted.lock().unwrap().clear();
    advance(Duration::from_secs(600)).await;
    settle().await;
    assert!(net.acceptor.accepted().is_empty());
}

#[tokio::test(start_paused = true)]
async fn slow_acceptances_of_missing_seeds_start_together_and_leave_the_cadence_at_60_s() {
    // 3 seeds missing, an acceptance that adds nothing and takes a whole verify timeout (60 s):
    // the run starts all 3 at once (not one after another), and the next run is still 60 s after
    // this one (the cadence while a seed is missing), so the run does not push it later by its
    // own length.
    let options = P2pOptions {
        minimum_network_reach: 1,
        seeds: (1..=5).map(address).collect(),
        ..P2pOptions::default()
    };
    let net = seeds_held_in(options, 3, false).await;
    *net.acceptor.delay.lock().unwrap() = Duration::from_secs(60);
    advance(Duration::from_secs(600)).await;
    settle().await;
    assert_eq!(accepted_seeds(&net), [(3, true), (4, true), (5, true)]);
    net.acceptor.accepted.lock().unwrap().clear();
    advance(Duration::from_secs(58)).await;
    settle().await;
    assert!(net.acceptor.accepted().is_empty());
    advance(Duration::from_secs(2)).await;
    settle().await;
    assert_eq!(accepted_seeds(&net), [(3, true), (4, true), (5, true)]);
}

#[tokio::test(start_paused = true)]
async fn a_lost_seed_brings_the_next_network_status_in_60_s_with_enough_peers() {
    // 5 seeds, 2 held, a reach of 1 (enough), the lost seeds not coming back: after the 600 s run
    // that finds them missing, the next run is 60 s later, and so on while they are missing.
    let net = net_with_seeds_held(1, 3).await;
    net.acceptor.adds.store(false, SeqCst);
    advance(Duration::from_secs(600)).await;
    settle().await;
    assert_eq!(accepted_seeds(&net), [(3, true), (4, true), (5, true)]);
    for _ in 0..3 {
        net.acceptor.accepted.lock().unwrap().clear();
        net.client.calls.lock().unwrap().clear();
        advance(Duration::from_secs(59)).await;
        settle().await;
        assert!(net.acceptor.accepted().is_empty());
        assert_eq!(net.client.count(|c| matches!(c, Call::Peers(_))), 0);
        advance(Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(accepted_seeds(&net), [(3, true), (4, true), (5, true)]);
        assert!(net.client.count(|c| matches!(c, Call::Peers(_))) > 0);
    }
    // The seeds come back: the run after that finds none missing and the cadence is 600 s again.
    net.acceptor.adds.store(true, SeqCst);
    advance(Duration::from_secs(60)).await;
    settle().await;
    assert_eq!(net.repository.len(), 5);
    net.acceptor.accepted.lock().unwrap().clear();
    advance(Duration::from_secs(60)).await;
    settle().await;
    assert!(net.acceptor.accepted().is_empty());
    net.client.calls.lock().unwrap().clear();
    advance(Duration::from_secs(599)).await;
    settle().await;
    assert_eq!(net.client.count(|c| matches!(c, Call::Peers(_))), 0);
    advance(Duration::from_secs(1)).await;
    settle().await;
    assert!(net.client.count(|c| matches!(c, Call::Peers(_))) > 0);
}

#[tokio::test(start_paused = true)]
async fn with_every_seed_held_the_network_status_stays_at_600_s() {
    let net = net_with_seeds_held(1, 6).await;
    assert_eq!(net.repository.len(), 5);
    advance(Duration::from_secs(600)).await;
    settle().await;
    assert!(net.client.count(|c| matches!(c, Call::Peers(_))) > 0);
    net.client.calls.lock().unwrap().clear();
    advance(Duration::from_secs(599)).await;
    settle().await;
    assert_eq!(net.client.count(|c| matches!(c, Call::Peers(_))), 0);
    advance(Duration::from_secs(1)).await;
    settle().await;
    assert!(net.client.count(|c| matches!(c, Call::Peers(_))) > 0);
}

/// A net at the default reach of 20 with the 5 seeds and 20 other peers held, all answering their
/// pings, and a network status run just done (the next is 600 s away).
async fn net_with_enough_peers() -> Net {
    let net = net_with_seeds_held(20, 6).await;
    for n in 10..30 {
        net.add(n, None);
        net.answers()
            .pings
            .insert(ip(n), Ping::Ok(10, Vec::new(), None));
    }
    // The boot's run found 5 peers of the 20: the next, 60 s on, is the one that sees enough.
    tick(60).await;
    assert_eq!(net.repository.len(), 25);
    net.acceptor.accepted.lock().unwrap().clear();
    net.client.calls.lock().unwrap().clear();
    net
}

/// `seconds` of one second each, the tasks settling after each.
async fn tick(seconds: u64) {
    for _ in 0..seconds {
        advance(Duration::from_secs(1)).await;
        settle().await;
    }
}

fn seed_held(net: &Net, last: u8) -> bool {
    net.repository.has(address(last).ip.parse().unwrap())
}

/// A split: the 5 seeds are lost and cannot be reached for `split` seconds, the node keeping its
/// 20 other peers; it then heals. The seconds after the heal until all 5 seeds are held again.
async fn seconds_to_reconnect_after(split: u64) -> u64 {
    let net = net_with_enough_peers().await;
    net.acceptor.adds.store(false, SeqCst);
    (1..=5).for_each(|last| net.repository.forget(address(last).ip.parse().unwrap()));
    tick(split).await;
    assert_eq!(net.repository.len(), 20);
    net.acceptor.adds.store(true, SeqCst);
    for seconds in 1..=700 {
        tick(1).await;
        if (1..=5).all(|last| seed_held(&net, last)) {
            eprintln!("split {split} s: the seeds are held {seconds} s after the heal");
            return seconds;
        }
    }
    panic!("the seeds were not held 700 s after the heal");
}

#[tokio::test(start_paused = true)]
async fn a_split_that_leaves_20_peers_is_bridged_within_70_s_of_the_heal_after_216_s() {
    assert!(seconds_to_reconnect_after(216).await <= 70);
}

#[tokio::test(start_paused = true)]
async fn a_split_that_leaves_20_peers_is_bridged_within_70_s_of_the_heal_after_632_s() {
    assert!(seconds_to_reconnect_after(632).await <= 70);
}

#[tokio::test(start_paused = true)]
async fn a_flapping_seed_brings_at_most_one_network_status_run_a_minute() {
    let net = net_with_enough_peers().await;
    net.acceptor.adds.store(false, SeqCst);
    let seed: IpAddr = address(1).ip.parse().unwrap();
    for _ in 0..60 {
        // Lost and back every 5 s for 300 s.
        net.repository.forget(seed);
        tick(2).await;
        net.repository.set(SharedPeer::new(Peer::new(seed, 4002)));
        tick(3).await;
    }
    // A run asks 8 peers for more.
    let runs = net.client.count(|c| matches!(c, Call::Peers(_))) / 8;
    assert!((1..=5).contains(&runs), "{runs} runs in 300 s");
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_is_no_seed_dropping_leaves_the_cadence_at_600_s() {
    let net = net_with_enough_peers().await;
    net.repository.forget(ip(10));
    net.repository.forget(ip(11));
    tick(599).await;
    assert_eq!(net.client.count(|c| matches!(c, Call::Peers(_))), 0);
    tick(2).await;
    assert!(net.client.count(|c| matches!(c, Call::Peers(_))) > 0);
}

/// A directory under the temp directory that is removed when it goes out of scope, so a failed
/// assertion in the test that holds it leaves nothing behind.
struct ScratchDir(std::path::PathBuf);

impl ScratchDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("heartwood-p2p-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_scratch_directory_is_removed_when_the_test_holding_it_fails() {
    let path = Mutex::new(None);
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let dir = ScratchDir::new("scratch-guard");
        std::fs::write(dir.0.join("file"), "x").unwrap();
        *path.lock().unwrap() = Some(dir.0.clone());
        assert!(dir.0.is_dir());
        panic!("a planted failure");
    }));
    assert!(outcome.is_err());
    let path = path.lock().unwrap().take().unwrap();
    assert!(!path.exists());
}

#[tokio::test(start_paused = true)]
async fn only_the_configured_seeds_are_accepted_again_not_those_a_source_gave() {
    // Seeds 1 to 3 are in `peers.json`'s list, 4 and 5 come from its source: the boot accepts all
    // five, and the grown list stays the one the boot and the fall-back use. After seeds 3 to 5
    // are lost, the status run accepts again the configured 3 and not the two the source gave.
    let dir = ScratchDir::new("reseed");
    let file = dir.0.join("peers.json");
    let peers = [address(4), address(5)].map(|a| json!({"ip": a.ip, "port": a.port}));
    std::fs::write(&file, json!(peers).to_string()).unwrap();
    let options = P2pOptions {
        minimum_network_reach: 1,
        seeds: (1..=3).map(address).collect(),
        sources: vec![file.to_string_lossy().into_owned()],
        ..P2pOptions::default()
    };
    let net = seeds_held_in(options, 3, true).await;
    assert_eq!(net.repository.len(), 2);
    advance(Duration::from_secs(600)).await;
    settle().await;
    assert_eq!(accepted_seeds(&net), [(3, true)]);
    // Later runs find nothing more to ask for: the two from the source stay lost.
    net.acceptor.accepted.lock().unwrap().clear();
    advance(Duration::from_secs(1200)).await;
    settle().await;
    assert!(net.acceptor.accepted().is_empty());
    assert!(!net.repository.has(address(4).ip.parse().unwrap()));
    assert!(!net.repository.has(address(5).ip.parse().unwrap()));
}

#[tokio::test(start_paused = true)]
async fn a_node_that_ignores_the_minimum_reach_accepts_the_seeds_it_lacks_too() {
    let options = P2pOptions {
        ignore_minimum_network_reach: true,
        minimum_network_reach: 100,
        seeds: (1..=5).map(address).collect(),
        ..P2pOptions::default()
    };
    let net = seeds_held_in(options, 3, true).await;
    advance(Duration::from_secs(600)).await;
    settle().await;
    assert_eq!(accepted_seeds(&net), [(3, true), (4, true), (5, true)]);
}

#[tokio::test(start_paused = true)]
async fn no_seed_is_accepted_again_while_every_seed_is_held() {
    let net = net_with_seeds_held(1, 6).await;
    assert_eq!(net.repository.len(), 5);
    // Three status runs, each shown by its discovery asking a peer for peers.
    for run in 1..=3 {
        advance(Duration::from_secs(600)).await;
        settle().await;
        let asked = net.client.count(|c| matches!(c, Call::Peers(_)));
        assert!(asked >= run, "status run {run} asked {asked} times");
    }
    assert!(net.acceptor.accepted().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_seed_with_a_protocol_violation_is_not_accepted_again() {
    let net = net_with_seeds_held(1, 3).await;
    let now = heartwood_kernel::Clock::now_ms(&*net.clock);
    net.repository
        .note_violation(address(4).ip.parse().unwrap(), now);
    advance(Duration::from_secs(600)).await;
    settle().await;
    assert_eq!(accepted_seeds(&net), [(3, true), (5, true)]);
}

#[tokio::test(start_paused = true)]
async fn a_seed_is_accepted_again_once_its_violation_leaves_the_window() {
    let net = net_with_seeds_held(1, 3).await;
    let now = heartwood_kernel::Clock::now_ms(&*net.clock);
    net.repository
        .note_violation(address(4).ip.parse().unwrap(), now);
    // The window is 10 minutes of the wall clock, which the paused tokio clock does not move.
    net.clock.advance(heartwood_p2p::peer::FAULT_WINDOW_MS + 1);
    advance(Duration::from_secs(600)).await;
    settle().await;
    assert_eq!(accepted_seeds(&net), [(3, true), (4, true), (5, true)]);
}

#[tokio::test(start_paused = true)]
async fn below_the_reach_the_status_run_falls_back_to_all_the_seeds_as_before() {
    // 2 seeds held, a reach of 3, and an acceptance that adds nothing: the 60 s run forgets the
    // held seeds and accepts each of the 5 once, none of them as a peer still held.
    let options = P2pOptions {
        minimum_network_reach: 3,
        seeds: (1..=5).map(address).collect(),
        ..P2pOptions::default()
    };
    let net = net_with(options, Sampler::from_os().unwrap(), false, 10);
    net.monitor.boot().await.unwrap();
    settle().await;
    for last in 1..=2 {
        let seed: IpAddr = address(last).ip.parse().unwrap();
        net.repository.set(SharedPeer::new(Peer::new(seed, 4002)));
        net.answers()
            .pings
            .insert(seed, Ping::Ok(10, Vec::new(), None));
    }
    net.acceptor.accepted.lock().unwrap().clear();
    advance(Duration::from_secs(60)).await;
    settle().await;
    assert_eq!(
        accepted_seeds(&net),
        [(1, true), (2, true), (3, true), (4, true), (5, true)]
    );
    assert!(net.acceptor.accepted().iter().all(|(_, _, held)| !held));
}

#[tokio::test(start_paused = true)]
async fn the_real_acceptance_pings_only_the_seeds_that_are_neither_held_nor_pending() {
    // The monitor over the real acceptance: seeds written in other forms than the processed one
    // are matched to the peers held under it.
    let (held_plain, held_mapped) = ("11.22.33.1", "::ffff:11.22.33.2");
    let (missing_plain, missing_hex, pending) = ("11.22.33.3", "0xb.22.33.4", "11.22.33.5");
    let seeds = [held_plain, held_mapped, missing_plain, missing_hex, pending];
    let options = Arc::new(P2pOptions {
        minimum_network_reach: 1,
        seeds: seeds
            .iter()
            .map(|ip| PeerAddress {
                ip: (*ip).to_owned(),
                port: 4002,
            })
            .collect(),
        ..P2pOptions::default()
    });
    let repository = Arc::new(PeerRepository::new());
    let client = Arc::new(Client {
        answers: Mutex::default(),
        calls: Mutex::default(),
        repository: Arc::clone(&repository),
    });
    let events = Arc::new(Events::default());
    let clock = Arc::new(ManualClock::new(EPOCH_MS + 3_600_000));
    let acceptor = Arc::new(PeerProcessor::new(ProcessorParts {
        client: Arc::clone(&client),
        rules: Arc::new(heartwood_p2p::utils::rules::Rules::new(100, 25)),
        repository: Arc::clone(&repository),
        events: Arc::clone(&events) as Arc<dyn PeerEvents>,
        options: Arc::clone(&options),
        interfaces: Vec::new(),
        clock: Arc::clone(&clock) as Arc<dyn heartwood_kernel::Clock>,
    }));
    let monitor = Arc::new(NetworkMonitor::new(MonitorParts {
        client: Arc::clone(&client),
        acceptor,
        rules: Arc::new(Rules {
            valid: vec!["4.3.1".into()],
        }),
        repository: Arc::clone(&repository),
        chain: new_chain(10) as Arc<dyn ChainView>,
        events: events as Arc<dyn PeerEvents>,
        options,
        clock: clock as Arc<dyn heartwood_kernel::Clock>,
        sampler: Sampler::from_os().unwrap(),
        runtime: tokio::runtime::Handle::current(),
    }));
    let at = |text: &str| -> IpAddr { text.parse().unwrap() };
    for held in ["11.22.33.1", "11.22.33.2"] {
        repository.set(SharedPeer::new(Peer::new(at(held), 4002)));
    }
    assert!(repository.try_set_pending(SharedPeer::new(Peer::new(at(pending), 4002))));
    for up in ["11.22.33.3", "11.22.33.4"] {
        client
            .answers()
            .pings
            .insert(at(up), Ping::Ok(10, Vec::new(), None));
    }
    monitor.update_network_status(false).await;
    settle().await;
    let pinged = |text: &str| {
        let wanted = at(text);
        client.count(|c| matches!(c, Call::Ping { ip, .. } if *ip == wanted))
    };
    assert_eq!(
        [
            "11.22.33.1",
            "11.22.33.2",
            "11.22.33.3",
            "11.22.33.4",
            pending
        ]
        .map(pinged),
        [0, 0, 1, 1, 0]
    );
    assert_eq!(repository.len(), 4);
    assert!(!client.calls().iter().any(|c| matches!(c, Call::Removed(_))));
}

#[tokio::test(start_paused = true)]
async fn the_boot_does_not_accept_the_seeds_it_lacks_a_second_time() {
    // A peer that is no seed meets the reach, so the boot's status run finds enough peers; the
    // seeds were just accepted by the boot itself.
    let options = P2pOptions {
        minimum_network_reach: 1,
        seeds: (1..=5).map(address).collect(),
        ..P2pOptions::default()
    };
    let net = net_with(options, Sampler::from_os().unwrap(), false, 10);
    net.add(9, Some(10));
    net.answers()
        .pings
        .insert(ip(9), Ping::Ok(10, Vec::new(), None));
    net.monitor.boot().await.unwrap();
    settle().await;
    assert_eq!(net.acceptor.accepted().len(), 5);
}

#[tokio::test(start_paused = true)]
async fn without_discovery_the_network_status_runs_nothing() {
    let options = P2pOptions {
        disable_discovery: true,
        network_start: true,
        seeds: vec![address(1)],
        ..P2pOptions::default()
    };
    let net = net_with(options, Sampler::from_os().unwrap(), false, 10);
    net.add(1, None);
    net.monitor.boot().await.unwrap();
    assert!(net.monitor.is_cold_start());
    advance(Duration::from_secs(3_600)).await;
    settle().await;
    assert_eq!(net.client.count(|c| matches!(c, Call::Peers(_))), 0);
    net.monitor.complete_cold_start();
    assert!(!net.monitor.is_cold_start());
}

// ---- tip claims and branch pages -----------------------------------------------------------

/// The peer's last full verification is `result`, made against the status header it holds.
fn verify(peer: &mut Peer, result: Option<Verification>) {
    peer.verified_tip = peer
        .state
        .as_ref()
        .and_then(|state| result.map(|_| state.id));
    peer.verification = result;
}

fn verified(common: u32) -> Option<Verification> {
    Some(Verification {
        my_height: 120,
        their_height: 130,
        highest_common_height: common,
    })
}

#[tokio::test(start_paused = true)]
async fn tip_claims_name_verified_peers_with_their_header_and_common_height() {
    let net = new_net();
    net.add(1, Some(130)).with(|p| verify(p, verified(100)));
    net.add(2, Some(125)).with(|p| verify(p, verified(110)));
    let mut claims = net.monitor.tip_claims();
    claims.sort_by_key(|claim| claim.ip);
    let at = |height: u32, last: u8, common: u32| TipClaim {
        ip: ip(last),
        header: state(height).header,
        id: state(height).id,
        common,
        received_ms: None,
    };
    assert_eq!(claims, vec![at(130, 1, 100), at(125, 2, 110)]);
}

#[tokio::test(start_paused = true)]
async fn a_claim_needs_the_verification_to_have_been_made_against_the_same_status_header() {
    let net = new_net();
    let peer = net.add(1, Some(130));
    peer.with(|p| verify(p, verified(100)));
    assert_eq!(net.monitor.tip_claims().len(), 1);
    // A fast ping names another tip and leaves the full verification as it was: the old common
    // height is not paired with the new header.
    peer.with(|p| p.state = Some(state(131)));
    assert!(net.monitor.tip_claims().is_empty());
    // The next full verification, made against the new tip, makes the claim again.
    peer.with(|p| verify(p, verified(100)));
    assert_eq!(net.monitor.tip_claims()[0].id, state(131).id);
}

#[tokio::test(start_paused = true)]
async fn a_refused_or_unverified_peer_makes_no_claim() {
    let net = new_net();
    net.add(1, Some(130)).with(|p| verify(p, verified(100)));
    // No full verification yet, or no status answer: no claim.
    net.add(2, Some(130));
    net.add(3, None).with(|p| verify(p, verified(100)));
    // A peer whose chain held the node's tip when it was verified is on the node's chain: the
    // sync's, no claim.
    net.add(5, Some(140)).with(|p| verify(p, verified(120)));
    // A peer set aside is no source of blocks: no claim.
    net.add(4, Some(140)).with(|p| verify(p, verified(90)));
    net.monitor.set_aside(ip(4));
    let claims = net.monitor.tip_claims();
    let ips: Vec<IpAddr> = claims.iter().map(|claim| claim.ip).collect();
    assert_eq!(ips, vec![ip(1)]);
}

/// A block a source peer posted on another branch names its tip as a claim, with the time it came,
/// for a minute; a later post of the same peer takes its place, and a peer that is no source of
/// blocks makes no claim by posting.
#[tokio::test(start_paused = true)]
async fn a_posted_block_is_its_peer_s_claim_for_a_minute_with_the_time_it_came() {
    use heartwood_p2p::monitor::POSTED_CLAIM_MS;

    let net = new_net();
    net.add(1, Some(120));
    net.add(4, Some(120));
    net.monitor.set_aside(ip(4));
    let now = heartwood_kernel::Clock::now_ms(&*net.clock);
    let block = state(121);
    net.monitor
        .note_posted_claim(ip(1), (&block.header, block.id), 120, now);
    net.monitor
        .note_posted_claim(ip(4), (&block.header, block.id), 120, now);
    let claim = TipClaim {
        ip: ip(1),
        header: block.header,
        id: block.id,
        common: 120,
        received_ms: Some(now),
    };
    assert_eq!(net.monitor.tip_claims(), vec![claim]);
    // A later post of the same peer replaces it.
    let later = state(122);
    net.clock.advance(1_000);
    net.monitor
        .note_posted_claim(ip(1), (&later.header, later.id), 121, now + 1_000);
    let claims = net.monitor.tip_claims();
    assert_eq!(claims.len(), 1);
    assert_eq!((claims[0].id, claims[0].common), (later.id, 121));
    net.clock.advance(POSTED_CLAIM_MS);
    assert!(
        net.monitor.tip_claims().is_empty(),
        "forgotten after a minute"
    );
}

#[tokio::test(start_paused = true)]
async fn a_page_is_asked_of_the_named_peer_only() {
    let net = serving(3, 1_200);
    let page = net
        .monitor
        .fetch_page(ip(2), 500, 400)
        .await
        .expect("a page");
    assert_eq!(heights(&page), (501..=900).collect::<Vec<_>>());
    assert!(page.iter().all(|block| block.ip == ip(2)));
    assert_eq!(net.client.blocks_calls(), [(ip(2), 500, PAGE_BLOCKS)]);
    // A peer that is not a source, or not a peer, gives no page and is not asked.
    net.monitor.set_aside(ip(3));
    assert!(matches!(
        net.monitor.fetch_page(ip(3), 500, 400).await,
        Err(PageRefused::Unavailable(_))
    ));
    assert!(matches!(
        net.monitor.fetch_page(ip(9), 500, 400).await,
        Err(PageRefused::Unavailable(_))
    ));
    assert_eq!(net.client.blocks_calls().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_peer_s_branch_pages_wait_for_its_budget_and_another_peer_s_do_not() {
    let net = serving(2, 1_200);
    for _ in 0..12 {
        net.monitor.fetch_page(ip(1), 0, 10).await.expect("a page");
    }
    let Err(PageRefused::Wait(wait)) = net.monitor.fetch_page(ip(1), 0, 10).await else {
        panic!("the thirteenth page of a minute waits");
    };
    assert!(wait <= Duration::from_secs(60));
    net.monitor
        .fetch_page(ip(2), 0, 10)
        .await
        .expect("another peer's page");
    net.clock.advance(60_000);
    net.monitor
        .fetch_page(ip(1), 0, 10)
        .await
        .expect("a page of the next minute");
    assert_eq!(net.client.blocks_calls().len(), 14);
}

// ---- downloads -----------------------------------------------------------------------------

/// `n` peers that serve blocks up to `top`, at the network height `top`.
fn serving(n: u8, top: u32) -> Net {
    let net = new_net();
    for last in 1..=n {
        net.add(last, Some(top));
        net.answers().tops.insert(ip(last), top);
    }
    net
}

fn heights(blocks: &[DownloadedBlock]) -> Vec<u32> {
    blocks.iter().map(DownloadedBlock::height).collect()
}

/// A download as the sync's: no timeout of its own, so the configured `getBlocksTimeout`.
async fn download(net: &Net, from: u32) -> Vec<DownloadedBlock> {
    net.monitor
        .download_blocks_from_height(from, 10, false, None, false)
        .await
}

#[tokio::test(start_paused = true)]
async fn chunk_i_is_asked_of_peer_i_and_the_chunks_are_joined() {
    let net = serving(3, 1_200);
    let blocks = download(&net, 0).await;
    assert_eq!(heights(&blocks), (1..=1_200).collect::<Vec<_>>());
    assert_eq!(
        net.client.blocks_calls(),
        [(ip(1), 0, 400), (ip(2), 400, 400), (ip(3), 800, 400)]
    );
    assert_eq!(net.monitor.chunk_size(), 400);
    let request = BlocksRequest::after(0);
    assert_eq!(net.client.calls()[0], Call::Blocks(ip(1), request));
    // The number of chunks is bounded by the network height, the peers and the parallel limit.
    let net = serving(5, 1_000);
    let limit = Duration::from_secs(2);
    let blocks = net
        .monitor
        .download_blocks_from_height(0, 2, true, Some(limit), true)
        .await;
    assert_eq!(heights(&blocks).len(), 800);
    assert_eq!(net.client.blocks_calls().len(), 2);
    let net = serving(5, 10);
    assert_eq!(heights(&download(&net, 10).await), Vec::<u32>::new());
    assert_eq!(net.client.blocks_calls(), [(ip(1), 10, 400)]);
}

#[tokio::test(start_paused = true)]
async fn a_failed_chunk_goes_to_the_other_peers_and_higher_chunks_are_cached() {
    let net = serving(3, 1_200);
    // Every peer fails the second chunk: the first is returned, the third cached.
    for n in 1..=3 {
        net.answers().failing.push((ip(n), 400));
    }
    let blocks = download(&net, 0).await;
    assert_eq!(heights(&blocks), (1..=400).collect::<Vec<_>>());
    let second: Vec<IpAddr> = (net.client.blocks_calls().iter())
        .filter(|(_, from, _)| *from == 400)
        .map(|(ip, _, _)| *ip)
        .collect();
    // No peer after the chunks' own: every other peer, in the repository's order.
    assert_eq!(second, [ip(2), ip(1), ip(3)]);
    assert_eq!(net.monitor.cached_chunks(), ["[801, 1,200]"]);
    // The next download from 400 asks for its last chunk as [801, ..], which the cache does not
    // hold under that key (reproduced): it is downloaded again and the cached one stays.
    net.answers().failing.clear();
    let blocks = download(&net, 400).await;
    assert_eq!(heights(&blocks), (401..=1_200).collect::<Vec<_>>());
    assert_eq!(net.monitor.cached_chunks(), ["[801, 1,200]"]);
    // With the network higher, [801, 1,200] is a middle chunk: taken from the cache, not asked.
    for n in 1..=3 {
        net.repository
            .get(ip(n))
            .unwrap()
            .with(|p| p.state = Some(state(1_600)));
        net.answers().tops.insert(ip(n), 1_600);
    }
    let before = net.client.blocks_calls().len();
    let blocks = download(&net, 400).await;
    assert_eq!(heights(&blocks), (401..=1_600).collect::<Vec<_>>());
    let asked: Vec<u32> = net.client.blocks_calls()[before..]
        .iter()
        .map(|c| c.1)
        .collect();
    assert_eq!(asked, [400, 1_200]);
    assert!(net.monitor.cached_chunks().is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_chunk_size_falls_to_a_tenth_after_an_empty_download() {
    let net = serving(2, 1_000);
    net.answers().tops.clear();
    assert!(download(&net, 0).await.is_empty());
    assert_eq!(net.monitor.chunk_size(), 40);
    assert!(download(&net, 0).await.is_empty());
    assert_eq!(net.monitor.chunk_size(), 4);
    assert!(download(&net, 0).await.is_empty());
    assert_eq!(net.monitor.chunk_size(), 1);
    assert!(download(&net, 0).await.is_empty());
    assert_eq!(net.monitor.chunk_size(), 1);
    net.answers().tops.insert(ip(1), 1_000);
    net.answers().tops.insert(ip(2), 1_000);
    assert_eq!(heights(&download(&net, 0).await), [1, 2]);
    assert_eq!(net.monitor.chunk_size(), 400);
    // Chunks of 40: two peers, two chunks.
    net.answers().tops.clear();
    download(&net, 0).await;
    net.answers().tops.insert(ip(1), 1_000);
    net.answers().tops.insert(ip(2), 1_000);
    let before = net.client.blocks_calls().len();
    assert_eq!(
        heights(&download(&net, 0).await),
        (1..=80).collect::<Vec<_>>()
    );
    assert_eq!(
        net.client.blocks_calls()[before..],
        [(ip(1), 0, 40), (ip(2), 40, 40)]
    );
}

#[tokio::test(start_paused = true)]
async fn the_last_chunk_may_be_empty_but_a_reader_failure_is_not_an_answer() {
    let net = serving(3, 1_200);
    net.answers().tops.insert(ip(3), 800);
    // The last chunk's peer has nothing above 800: its empty answer is the chunk.
    net.answers().tops.insert(ip(1), 800);
    net.answers().tops.insert(ip(2), 800);
    let blocks = download(&net, 0).await;
    assert_eq!(heights(&blocks).len(), 800);
    assert_eq!(net.client.blocks_calls().len(), 3);
    // A middle chunk's empty answer is not: the other peers are asked.
    let net = serving(3, 1_200);
    net.answers().tops.insert(ip(2), 400);
    let blocks = download(&net, 0).await;
    assert_eq!(heights(&blocks).len(), 1_200);
    assert_eq!(net.client.blocks_calls().len(), 4);
    // A transaction the reader refuses fails the chunk from that peer, the last one too.
    let net = serving(2, 800);
    net.answers().failing.push((ip(2), 400));
    let blocks = download(&net, 0).await;
    assert_eq!(heights(&blocks).len(), 800);
    assert_eq!(net.client.blocks_calls()[2], (ip(1), 400, 400));
}

#[tokio::test(start_paused = true)]
async fn throttled_peers_and_peers_with_a_violation_are_no_download_source() {
    let net = serving(3, 400);
    net.answers().throttled.push((ip(1), RouteId::GetBlocks));
    let now = EPOCH_MS + 3_600_000;
    net.repository
        .get(ip(2))
        .unwrap()
        .with(|p| p.add_violation(now));
    let limit = Duration::from_secs(2);
    let blocks = net
        .monitor
        .download_blocks_from_height(0, 10, true, Some(limit), true)
        .await;
    assert_eq!(heights(&blocks).len(), 400);
    assert_eq!(net.client.blocks_calls(), [(ip(3), 0, 400)]);
    // Without peers nothing is asked and the chunk size stays.
    let empty = new_net();
    assert!(download(&empty, 0).await.is_empty());
    assert_eq!(empty.monitor.chunk_size(), 400);
    // No source at all: no chunk, and the size falls.
    net.answers().throttled.push((ip(3), RouteId::GetBlocks));
    let blocks = net
        .monitor
        .download_blocks_from_height(0, 10, true, Some(limit), true)
        .await;
    assert!(blocks.is_empty());
    assert_eq!(net.monitor.chunk_size(), 40);
}

#[tokio::test(start_paused = true)]
async fn a_peer_set_aside_is_no_block_source_for_a_minute_and_is_not_scored() {
    let net = serving(2, 400);
    net.monitor.set_aside(ip(1));
    // No violation: a body that may be the header's own fault is nobody's score.
    assert!(
        net.repository
            .get(ip(1))
            .unwrap()
            .snapshot()
            .violations
            .is_empty()
    );
    let blocks = download(&net, 0).await;
    assert_eq!(heights(&blocks).len(), 400);
    assert_eq!(net.client.blocks_calls(), [(ip(2), 0, 400)]);
    // Set aside again, the time restarts from then: 45 s later it is still aside.
    net.clock.advance(30_000);
    net.monitor.set_aside(ip(1));
    net.clock.advance(45_000);
    let _ = download(&net, 0).await;
    assert_eq!(
        net.client.blocks_calls().last().map(|call| call.0),
        Some(ip(2))
    );
    // After its minute the peer is a source again, and the first chunk goes to it.
    net.clock.advance(16_000);
    let _ = download(&net, 0).await;
    assert_eq!(
        net.client.blocks_calls().last().map(|call| call.0),
        Some(ip(1))
    );
}

#[tokio::test(start_paused = true)]
async fn extended_seeds_are_accepted_and_a_closure_that_changes_a_seed_is_undone() {
    let options = P2pOptions {
        seeds: vec![address(1), address(2)],
        ..P2pOptions::default()
    };
    let net = net_with(options, Sampler::from_os().unwrap(), false, 10);
    net.monitor.populate_seed_peers().await.unwrap();
    net.acceptor.accepted.lock().unwrap().clear();
    let added = net.monitor.extend_seeds(|seeds| {
        seeds.push(address(3));
        1
    });
    assert_eq!(added.await, 1);
    let seed = AcceptOptions {
        seed: true,
        less_verbose: true,
        dialled: true,
        discovery_id: None,
    };
    assert_eq!(net.acceptor.accepted(), [(address(3), seed, false)]);
    // A closure that removes or replaces a seed changes nothing.
    net.acceptor.accepted.lock().unwrap().clear();
    let kept = net.monitor.extend_seeds(|seeds| {
        seeds.remove(0);
        seeds.push(address(4));
        1
    });
    assert_eq!(kept.await, 0);
    assert!(net.acceptor.accepted().is_empty());
    // The next seeding accepts the three, the first among them.
    net.monitor.populate_seed_peers().await.unwrap();
    let mut seeded: Vec<_> = net.acceptor.accepted().into_iter().map(|a| a.0).collect();
    seeded.sort_by(|a, b| a.ip.cmp(&b.ip));
    assert_eq!(seeded, [address(1), address(2), address(3)]);
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_served_a_refused_block_is_no_longer_a_source() {
    let net = serving(2, 400);
    net.monitor.refused_block(ip(1));
    let violations = net.repository.get(ip(1)).unwrap().snapshot().violations;
    assert_eq!(violations.len(), 1);
    let blocks = download(&net, 0).await;
    assert_eq!(heights(&blocks).len(), 400);
    assert_eq!(net.client.blocks_calls(), [(ip(2), 0, 400)]);
    // An address that is no peer is left as it is.
    net.monitor.refused_block(ip(9));
    assert!(!net.repository.has(ip(9)));
}

// ---- finality conflicts and candidate branches -----------------------------------------------

/// The minute and the period of a sanction, in milliseconds.
const SANCTION_MS: i64 = 60_000 + 600_000;

#[tokio::test(start_paused = true)]
async fn a_conflicting_peer_is_no_source_of_blocks_tips_or_peers_from_the_moment_it_is_found() {
    let net = serving(2, 400);
    net.answers().peers.insert(ip(1), vec![address(7)]);
    net.monitor.conflicting(ip(1));
    // Forgotten at once, with no violation.
    assert!(net.client.calls().contains(&Call::Removed(ip(1))));
    assert!(!net.repository.has(ip(1)));
    assert!(net.events.0.lock().unwrap().contains(&Event::PeerRemoved));
    // A peer list or a re-add brings it back to the repository: still no source of anything.
    let back = net.add(1, Some(400));
    back.with(|p| verify(p, verified(100)));
    assert!(back.snapshot().violations.is_empty());
    assert!(net.monitor.tip_claims().is_empty());
    let block = state(401);
    let now = heartwood_kernel::Clock::now_ms(&*net.clock);
    (net.monitor).note_posted_claim(ip(1), (&block.header, block.id), 400, now);
    assert!(net.monitor.tip_claims().is_empty());
    assert!(matches!(
        net.monitor.fetch_page(ip(1), 0, 10).await,
        Err(PageRefused::Unavailable(_))
    ));
    let blocks = download(&net, 0).await;
    assert_eq!(heights(&blocks).len(), 400);
    assert!(
        net.client
            .blocks_calls()
            .iter()
            .all(|(peer, ..)| *peer == ip(2))
    );
    net.monitor.discover_peers(false, true, true).await;
    assert_eq!(net.client.count(|c| *c == Call::Peers(ip(1))), 0);
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_still_conflicts_after_the_period_is_sanctioned_again() {
    let net = serving(2, 400);
    net.monitor.conflicting(ip(1));
    net.clock.advance(SANCTION_MS - 1);
    assert!(!net.conflicts.takes_from(ip(1)));
    net.clock.advance(1);
    assert!(net.conflicts.takes_from(ip(1)));
    // It still serves the conflict: a new minute and a new period.
    net.add(1, Some(400));
    net.monitor.conflicting(ip(1));
    assert!(!net.conflicts.takes_from(ip(1)));
    net.clock.advance(SANCTION_MS);
    assert!(net.conflicts.takes_from(ip(1)));
}

#[tokio::test(start_paused = true)]
async fn the_sanction_expires_and_records_no_violation_no_ban_and_no_score() {
    let net = serving(2, 400);
    let peer = net.repository.get(ip(1)).unwrap();
    net.monitor.conflicting(ip(1));
    for _ in 0..3 {
        net.monitor.conflicting(ip(1));
        net.clock.advance(SANCTION_MS / 3);
    }
    net.clock.advance(1);
    assert!(net.conflicts.is_empty());
    let now = heartwood_kernel::Clock::now_ms(&*net.clock);
    assert!(peer.snapshot().violations.is_empty());
    assert!(!net.repository.has_violation(ip(1), now));
    // Taken again as a peer and a source of tips and blocks.
    net.add(1, Some(400)).with(|p| verify(p, verified(100)));
    assert_eq!(net.monitor.tip_claims().len(), 1);
    let page = net.monitor.fetch_page(ip(1), 0, 10).await.expect("a page");
    assert_eq!(heights(&page).len(), 10);
}

#[tokio::test(start_paused = true)]
async fn a_sanctioned_address_is_not_accepted_again_until_the_period_ends() {
    let net = new_net();
    let acceptor = PeerProcessor::new(ProcessorParts {
        client: Arc::clone(&net.client),
        rules: Arc::new(heartwood_p2p::utils::rules::Rules::new(100, 25)),
        repository: Arc::clone(&net.repository),
        events: Arc::clone(&net.events) as Arc<dyn PeerEvents>,
        options: Arc::new(P2pOptions::default()),
        interfaces: Vec::new(),
        clock: Arc::clone(&net.clock) as Arc<dyn heartwood_kernel::Clock>,
    })
    .with_conflicts(Arc::clone(&net.conflicts));
    let candidate = || PeerAddress {
        ip: "11.22.33.1".to_owned(),
        port: 4002,
    };
    let other = || PeerAddress {
        ip: "11.22.33.2".to_owned(),
        port: 4002,
    };
    let valid = |peer: fn() -> PeerAddress| {
        acceptor.validate_peer_ip(&mut peer(), AcceptOptions::default())
    };
    assert!(valid(candidate));
    net.conflicts.found("11.22.33.1".parse().unwrap());
    assert!(!valid(candidate));
    // Another address of the subnet is not limited.
    assert!(valid(other));
    net.clock.advance(60_000);
    assert!(!valid(candidate));
    net.clock.advance(600_000 - 1);
    assert!(!valid(candidate));
    net.clock.advance(1);
    assert!(valid(candidate));
}

#[tokio::test(start_paused = true)]
async fn a_step_of_the_wall_clock_moves_no_window_of_violations_and_no_time_aside() {
    for step in [3_600_000, -3_600_000] {
        let net = serving(2, 400);
        net.monitor.refused_candidate_object(ip(1));
        net.monitor.set_aside(ip(2));
        net.clock.step(step);
        let unavailable = async |n| {
            let page = net.monitor.fetch_page(ip(n), 0, 10).await;
            matches!(page, Err(PageRefused::Unavailable(_)))
        };
        assert!(unavailable(1).await && unavailable(2).await, "{step}");
        net.clock.advance(60_000);
        assert!(!unavailable(2).await, "{step}: a minute aside is over");
        assert!(
            unavailable(1).await,
            "{step}: the violation is in its window"
        );
        net.clock.advance(540_001);
        assert!(!unavailable(1).await, "{step}: the window is over");
    }
}

#[tokio::test(start_paused = true)]
async fn a_bad_object_of_a_candidate_page_records_a_violation_against_its_supplier() {
    let net = serving(2, 400);
    net.monitor.refused_candidate_object(ip(1));
    let violations = net.repository.get(ip(1)).unwrap().snapshot().violations;
    assert_eq!(violations.len(), 1);
    assert!(
        net.repository
            .get(ip(2))
            .unwrap()
            .snapshot()
            .violations
            .is_empty()
    );
    assert!(matches!(
        net.monitor.fetch_page(ip(1), 0, 10).await,
        Err(PageRefused::Unavailable(_))
    ));
    // The supplier is scored, not sanctioned: no finality conflict is held against it.
    assert!(net.conflicts.takes_from(ip(1)));
    net.monitor.refused_candidate_object(ip(9));
    assert!(!net.repository.has(ip(9)));
}

#[tokio::test(start_paused = true)]
async fn a_candidate_branch_that_breaks_a_rule_records_a_violation_against_its_peer() {
    let net = serving(2, 400);
    net.repository
        .get(ip(1))
        .unwrap()
        .with(|p| verify(p, verified(100)));
    net.monitor.refused_candidate_branch(ip(1));
    let violations = net.repository.get(ip(1)).unwrap().snapshot().violations;
    assert_eq!(violations.len(), 1);
    assert!(net.monitor.tip_claims().is_empty());
    assert!(net.conflicts.takes_from(ip(1)));
}

#[tokio::test(start_paused = true)]
async fn a_reply_that_does_not_start_after_the_height_asked_goes_to_the_next_peer() {
    let net = serving(2, 400);
    net.answers().late.push(ip(1));
    let blocks = download(&net, 0).await;
    assert_eq!(heights(&blocks), (1..=400).collect::<Vec<_>>());
    assert_eq!(
        net.client.blocks_calls(),
        [(ip(1), 0, 400), (ip(2), 0, 400)]
    );
}

#[tokio::test(start_paused = true)]
async fn a_single_block_comes_from_the_named_peer() {
    let net = serving(2, 50);
    let block = net
        .monitor
        .download_block_at_height(ip(2), 10)
        .await
        .unwrap();
    assert_eq!(block.map(|b| (b.height(), b.ip)), Some((10, ip(2))));
    let request = BlocksRequest {
        block_limit: 1,
        silent: true,
        timeout: Some(Duration::from_secs(2)),
        ..BlocksRequest::after(9)
    };
    assert_eq!(net.client.calls(), [Call::Blocks(ip(2), request)]);
    assert!(
        net.monitor
            .download_block_at_height(ip(9), 10)
            .await
            .unwrap()
            .is_none()
    );
    net.repository
        .get(ip(2))
        .unwrap()
        .with(|p| p.add_violation(EPOCH_MS + 3_600_000));
    assert!(
        net.monitor
            .download_block_at_height(ip(2), 10)
            .await
            .unwrap()
            .is_none()
    );
    net.answers().failing.push((ip(1), 9));
    assert!(
        net.monitor
            .download_block_at_height(ip(1), 10)
            .await
            .is_err()
    );
}

#[cfg(feature = "difftest")]
#[tokio::test(start_paused = true)]
async fn backup_peers_are_tried_in_the_sampled_order() {
    let options = P2pOptions {
        minimum_network_reach: 1,
        ..P2pOptions::default()
    };
    // Two chunks (the parallel limit), five peers: backups are peers 3 to 5, in the order given.
    let net = net_with(
        options,
        Sampler::scripted(vec![vec![2, 0, 1], vec![1, 2, 0]]),
        false,
        10,
    );
    for n in 1..=5 {
        net.add(n, Some(2_000));
        net.answers().tops.insert(ip(n), 2_000);
        net.answers().failing.push((ip(n), 0));
    }
    net.answers().failing.retain(|&(ip, _)| ip != self::ip(4));
    let limit = Duration::from_secs(30);
    let blocks = net
        .monitor
        .download_blocks_from_height(0, 2, false, Some(limit), false)
        .await;
    assert_eq!(heights(&blocks).len(), 800);
    let first: Vec<IpAddr> = (net.client.blocks_calls().iter())
        .filter(|(_, from, _)| *from == 0)
        .map(|(ip, _, _)| *ip)
        .collect();
    // Peer 1, then the backups 5, 3 and 4: 4 serves.
    assert_eq!(first, [ip(1), ip(5), ip(3), ip(4)]);
}

#[tokio::test(start_paused = true)]
async fn downloaded_transactions_are_remembered_for_thirty_seconds() {
    let net = new_net();
    let [one, two, three] = [1_u8, 2, 3].map(|n| vec![n; 40]);
    net.add(1, None);
    net.add(2, None);
    net.answers()
        .pool
        .insert(ip(1), vec![one.clone(), two.clone()]);
    net.answers()
        .pool
        .insert(ip(2), vec![two.clone(), three.clone()]);
    let started = Instant::now();
    let mut downloaded = net.monitor.download_transactions(&[]).await;
    downloaded.sort();
    let mut expected = vec![one.clone(), two.clone(), three.clone()];
    expected.sort();
    assert_eq!(downloaded, expected);
    // A pause of a millisecond after each distinct transaction read.
    assert_eq!(started.elapsed(), Duration::from_millis(3));
    assert!(net.monitor.download_transactions(&[]).await.is_empty());
    net.clock.advance(30_000);
    assert!(net.monitor.download_transactions(&[]).await.is_empty());
    net.clock.advance(1_000);
    assert_eq!(net.monitor.download_transactions(&[]).await.len(), 3);
}

#[tokio::test(start_paused = true)]
async fn a_step_of_the_wall_clock_moves_the_memory_of_downloaded_transactions_neither_way() {
    for step in [3_600_000, -3_600_000] {
        let net = new_net();
        served_by_two_peers(&net);
        assert_eq!(net.monitor.download_transactions(&[]).await.len(), 3);
        net.clock.step(step);
        assert!(
            net.monitor.download_transactions(&[]).await.is_empty(),
            "{step}"
        );
        net.clock.advance(31_000);
        let again = net.monitor.download_transactions(&[]).await;
        assert_eq!(again.len(), 3, "{step}");
    }
}

fn served_by_two_peers(net: &Net) -> [Vec<u8>; 3] {
    let [one, two, three] = [1_u8, 2, 3].map(|n| vec![n; 40]);
    net.add(1, None);
    net.add(2, None);
    net.answers()
        .pool
        .insert(ip(1), vec![one.clone(), two.clone()]);
    net.answers()
        .pool
        .insert(ip(2), vec![two.clone(), three.clone()]);
    [one, two, three]
}

#[tokio::test(start_paused = true)]
async fn a_call_cut_short_in_its_pauses_loses_no_transaction() {
    let net = new_net();
    served_by_two_peers(&net);
    // Three transactions take three pauses of a millisecond: the call is cut after one or two.
    let cut = tokio::time::timeout(
        Duration::from_micros(1_500),
        net.monitor.download_transactions(&[]),
    )
    .await;
    assert!(cut.is_err(), "the call was cut short");
    // The transactions it had read come with the next call, with the rest.
    assert_eq!(net.monitor.download_transactions(&[]).await.len(), 3);
    assert!(net.monitor.download_transactions(&[]).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_call_returns_no_more_than_the_ready_bound_and_the_rest_comes_with_the_next() {
    let net = new_net();
    net.add(1, None);
    let many: Vec<Vec<u8>> = (0_u32..1_200)
        .map(|n| {
            let mut bytes = n.to_be_bytes().to_vec();
            bytes.resize(40, 7);
            bytes
        })
        .collect();
    net.answers().pool.insert(ip(1), many);
    let first = net.monitor.download_transactions(&[]).await;
    assert_eq!(first.len(), heartwood_p2p::monitor::TRANSACTIONS_READY);
    // What was left unseen is served again, once.
    assert_eq!(net.monitor.download_transactions(&[]).await.len(), 200);
    assert!(net.monitor.download_transactions(&[]).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn transactions_the_node_released_are_served_again_at_once_or_after_a_short_memory() {
    let net = new_net();
    let [one, two, three] = served_by_two_peers(&net);
    assert_eq!(net.monitor.download_transactions(&[]).await.len(), 3);
    // Released at once: served again by the next call, the others are not.
    net.monitor
        .release_transactions(std::slice::from_ref(&one), 0);
    assert_eq!(net.monitor.download_transactions(&[]).await, [one]);
    // Released with a memory of eight seconds: not before, and not later than that.
    net.monitor
        .release_transactions(std::slice::from_ref(&two), 8);
    assert!(net.monitor.download_transactions(&[]).await.is_empty());
    net.clock.advance(8_000);
    assert!(net.monitor.download_transactions(&[]).await.is_empty());
    net.clock.advance(1_000);
    assert_eq!(net.monitor.download_transactions(&[]).await, [two]);
    // A release never lengthens a memory: three was seen 9 s ago and is due when its 30 s are past.
    net.monitor
        .release_transactions(std::slice::from_ref(&three), 29);
    net.clock.advance(22_000);
    assert!(
        net.monitor
            .download_transactions(&[])
            .await
            .contains(&three)
    );
}

#[tokio::test(start_paused = true)]
async fn a_downloaded_transaction_names_the_first_peer_that_served_it() {
    let net = new_net();
    let [one, two, three] = [1_u8, 2, 3].map(|n| vec![n; 40]);
    net.add(1, None);
    net.add(2, None);
    net.answers()
        .pool
        .insert(ip(1), vec![one.clone(), two.clone()]);
    net.answers()
        .pool
        .insert(ip(2), vec![two.clone(), three.clone()]);
    let served = net.monitor.download_transactions_from(&[]).await;
    let from = |bytes: &Vec<u8>| {
        served
            .iter()
            .find(|(_, held)| held == bytes)
            .map(|(ip, _)| *ip)
    };
    assert_eq!(served.len(), 3);
    assert_eq!(from(&one), Some(ip(1)));
    assert_eq!(from(&three), Some(ip(2)));
    // The one both served is named once, with the peer that was asked first.
    assert!(from(&two).is_some());
}

#[tokio::test(start_paused = true)]
async fn a_peer_whose_transaction_the_pool_refused_is_no_longer_asked_for_its_pool() {
    let net = new_net();
    net.add(1, None);
    net.add(2, None);
    net.monitor.refused_transaction(ip(1));
    let violations = net.repository.get(ip(1)).unwrap().snapshot().violations;
    assert_eq!(violations.len(), 1);
    net.monitor.download_transactions(&[]).await;
    assert_eq!(net.client.calls(), [Call::Unconfirmed(ip(2))]);
    // An address that is no peer is left as it is.
    net.monitor.refused_transaction(ip(9));
    assert!(!net.repository.has(ip(9)));
}

#[tokio::test(start_paused = true)]
async fn at_most_five_unthrottled_peers_give_their_pool() {
    let net = new_net();
    for n in 1..=8 {
        net.add(n, None);
    }
    net.monitor.download_transactions(&[]).await;
    assert_eq!(net.client.count(|c| matches!(c, Call::Unconfirmed(_))), 5);
    // Three throttled peers leave five: the throttle's answers are matched by position.
    for n in 1..=3 {
        net.answers()
            .throttled
            .push((ip(n), RouteId::GetUnconfirmedTransactions));
    }
    net.add(9, None);
    net.monitor.download_transactions(&[]).await;
    assert_eq!(net.client.count(|c| matches!(c, Call::Unconfirmed(_))), 10);
}

#[cfg(feature = "difftest")]
#[tokio::test(start_paused = true)]
async fn the_throttle_is_matched_to_the_shuffled_order_by_position() {
    let options = P2pOptions::default();
    // Peer 1 would throttle; the shuffle puts peer 3 first, and the first position is dropped.
    let net = net_with(options, Sampler::scripted(vec![vec![2, 0, 1]]), false, 10);
    for n in 1..=3 {
        net.add(n, None);
    }
    net.answers()
        .throttled
        .push((ip(1), RouteId::GetUnconfirmedTransactions));
    net.monitor.download_transactions(&[]).await;
    let asked: Vec<Call> = net.client.calls();
    assert_eq!(asked, [Call::Unconfirmed(ip(1)), Call::Unconfirmed(ip(2))]);
}

// ---- broadcasts ----------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_block_waits_for_the_rest_of_half_a_second_after_its_first_ping() {
    let net = new_net();
    net.add(1, None);
    net.add(2, None);
    let block = net.chain.last_block();
    let ping = BlockPing {
        id: block.id,
        height: block.height(),
        first_ms: 1_000,
        last_ms: 1_100,
        from_forger: false,
    };
    *net.chain.ping.lock().unwrap() = Some(ping.clone());
    let started = Instant::now();
    net.monitor.broadcast_block(&block).await;
    assert_eq!(started.elapsed(), Duration::from_millis(400));
    assert_eq!(
        net.client.calls(),
        [Call::PostBlock(ip(1)), Call::PostBlock(ip(2))]
    );
    // The ping moved to another height during the wait: no broadcast.
    let monitor = Arc::clone(&net.monitor);
    let sent = Arc::clone(&block);
    let waiting = tokio::spawn(async move { monitor.broadcast_block(&sent).await });
    advance(Duration::from_millis(100)).await;
    *net.chain.ping.lock().unwrap() = Some(BlockPing {
        height: block.height() + 1,
        ..ping.clone()
    });
    waiting.await.unwrap();
    assert_eq!(net.client.count(|c| matches!(c, Call::PostBlock(_))), 2);
    // A ping from the node's own forger, or 500 ms old, does not wait.
    for ping in [
        BlockPing {
            from_forger: true,
            ..ping.clone()
        },
        BlockPing {
            last_ms: 1_500,
            ..ping.clone()
        },
    ] {
        *net.chain.ping.lock().unwrap() = Some(ping);
        let started = Instant::now();
        net.monitor.broadcast_block(&block).await;
        assert_eq!(started.elapsed(), Duration::ZERO);
    }
    assert_eq!(net.client.count(|c| matches!(c, Call::PostBlock(_))), 6);
}

#[tokio::test(start_paused = true)]
async fn transactions_are_broadcast_in_batches_of_forty_through_each_peer() {
    let net = new_net();
    net.add(1, None);
    net.add(2, None);
    let transactions: Vec<ChainTransaction> = (1..=85).map(|n| filler(n, 30)).collect();
    net.monitor.broadcast_transactions(&transactions);
    let batches: Vec<Call> = net.client.calls();
    assert_eq!(
        batches,
        [
            Call::PostTransactions(ip(1), 40),
            Call::PostTransactions(ip(2), 40),
            Call::PostTransactions(ip(1), 40),
            Call::PostTransactions(ip(2), 40),
            Call::PostTransactions(ip(1), 5),
            Call::PostTransactions(ip(2), 5),
        ]
    );
    net.monitor.broadcast_transactions(&[]);
    assert_eq!(net.client.calls().len(), 6);
}

#[tokio::test(start_paused = true)]
async fn the_broadcast_batch_is_forty_whatever_the_pools_count_per_request() {
    // A relay whose pool takes 100 or 10 per request still posts its peers 40 at most at once,
    // which every relay takes.
    for count_of_pool in [100, 10] {
        let options = P2pOptions {
            minimum_network_reach: 1,
            max_transactions_per_request: count_of_pool,
            ..P2pOptions::default()
        };
        let net = net_with(options, Sampler::from_os().unwrap(), false, 10);
        net.add(1, None);
        let transactions: Vec<ChainTransaction> = (1..=85).map(|n| filler(n, 30)).collect();
        net.monitor.broadcast_transactions(&transactions);
        assert_eq!(
            net.client.calls(),
            [
                Call::PostTransactions(ip(1), 40),
                Call::PostTransactions(ip(1), 40),
                Call::PostTransactions(ip(1), 5),
            ],
            "under {count_of_pool}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_batch_is_queued_on_one_known_peer_and_on_no_other() {
    let net = new_net();
    net.add(1, None);
    net.add(2, None);
    let batch = Arc::new(vec![vec![1_u8; 30], vec![2_u8; 30]]);
    assert!(net.monitor.post_transactions_to(ip(2), Arc::clone(&batch)));
    assert!(!net.monitor.post_transactions_to(ip(9), batch));
    assert_eq!(net.client.calls(), [Call::PostTransactions(ip(2), 2)]);
}

#[test]
fn a_broadcast_batch_is_cut_by_bytes_as_well_as_by_count() {
    let transactions: Vec<ChainTransaction> = [100, 100, 100, 100, 7_000, 100, 100]
        .into_iter()
        .zip(1..)
        .map(|(len, nonce)| filler(nonce, len))
        .collect();
    let sizes: Vec<usize> = transactions.iter().map(|t| t.bytes().len()).collect();
    let lengths = |count, bytes| -> Vec<usize> {
        heartwood_p2p::broadcaster::batches(&transactions, count, bytes)
            .iter()
            .map(|batch| batch.len())
            .collect()
    };
    // By count alone.
    assert_eq!(lengths(3, usize::MAX), [3, 3, 1]);
    // The byte limit closes a batch before the transaction that would pass it, and a transaction
    // over the limit travels alone.
    assert_eq!(lengths(40, 5_000), [4, 1, 2]);
    assert_eq!(lengths(2, 5_000), [2, 2, 1, 2]);
    // Nothing is lost or reordered, and no batch passes either limit unless it is one transaction.
    let flat: usize = lengths(40, 5_000).iter().sum();
    assert_eq!(flat, transactions.len());
    for batch in heartwood_p2p::broadcaster::batches(&transactions, 40, 5_000) {
        let bytes: usize = batch.iter().map(|t| t.bytes().len()).sum();
        assert!(bytes <= 5_000 || batch.len() == 1);
    }
    // A batch that fills the byte limit exactly stays whole; one byte less room cuts it.
    let size = sizes[0];
    assert!(sizes[..4].iter().all(|each| *each == size), "{sizes:?}");
    let first_four = &transactions[..4];
    let cuts = |bytes| -> Vec<usize> {
        heartwood_p2p::broadcaster::batches(first_four, 40, bytes)
            .iter()
            .map(|batch| batch.len())
            .collect()
    };
    assert_eq!(cuts(2 * size), [2, 2]);
    assert_eq!(cuts(2 * size - 1), [1, 1, 1, 1]);
    // A batch size of 0 reads as 1, as before.
    assert_eq!(lengths(0, usize::MAX), [1; 7]);
}

// ---- seeds, sources and invalid versions ---------------------------------------------------

#[tokio::test(start_paused = true)]
async fn each_seed_is_forgotten_and_accepted_again_as_a_seed() {
    let options = P2pOptions {
        seeds: vec![address(1), address(2)],
        ..P2pOptions::default()
    };
    let net = net_with(options, Sampler::from_os().unwrap(), false, 10);
    let known: IpAddr = address(1).ip.parse().unwrap();
    net.repository.set(SharedPeer::new(Peer::new(known, 4002)));
    net.monitor.populate_seed_peers().await.unwrap();
    let seed = AcceptOptions {
        seed: true,
        less_verbose: true,
        dialled: true,
        discovery_id: None,
    };
    assert_eq!(
        net.acceptor.accepted(),
        [(address(1), seed, false), (address(2), seed, false)]
    );
    let none = net_with(
        P2pOptions::default(),
        Sampler::from_os().unwrap(),
        false,
        10,
    );
    assert_eq!(
        none.monitor.populate_seed_peers().await,
        Err(SeedError::NoSeeds)
    );
    assert_eq!(none.monitor.boot().await, Err(SeedError::NoSeeds));
}

#[tokio::test]
async fn a_local_file_source_grows_the_seeds_for_good() {
    let dir = std::env::temp_dir().join(format!("heartwood-p2p-sources-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("peers.json");
    let write = |peers: serde_json::Value| std::fs::write(&file, peers.to_string()).unwrap();
    write(json!([{"ip": "198.51.100.1", "port": 4000}, {"ip": "198.51.100.3", "port": 4003}]));
    let options = P2pOptions {
        seeds: vec![address(1)],
        sources: vec![
            file.to_string_lossy().into_owned(),
            "http://192.0.2.1/".into(),
        ],
        ..P2pOptions::default()
    };
    let net = net_with(options, Sampler::from_os().unwrap(), false, 10);
    net.monitor.populate_seed_peers().await.unwrap();
    let seeds: Vec<PeerAddress> = net.acceptor.accepted().into_iter().map(|a| a.0).collect();
    assert_eq!(
        seeds,
        [
            address(1),
            PeerAddress {
                ip: "198.51.100.3".into(),
                port: 4003
            }
        ]
    );
    // The source changes: the seeds it gave stay.
    write(json!([{"ip": "198.51.100.4", "port": 4004}]));
    net.monitor.populate_seed_peers().await.unwrap();
    assert_eq!(net.acceptor.accepted().len(), 2 + 3);
    // An unreadable source adds nothing.
    std::fs::remove_file(&file).unwrap();
    net.monitor.populate_seed_peers().await.unwrap();
    assert_eq!(net.acceptor.accepted().len(), 2 + 3 + 3);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn the_peers_a_source_names_are_not_exempt_from_the_peer_caps() {
    let dir = std::env::temp_dir().join(format!("heartwood-p2p-capped-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("peers.json");
    std::fs::write(
        &file,
        json!([{"ip": "198.51.100.3", "port": 4003}]).to_string(),
    )
    .unwrap();
    let options = P2pOptions {
        seeds: vec![address(1)],
        sources: vec![file.to_string_lossy().into_owned()],
        ..P2pOptions::default()
    };
    let net = net_with(options, Sampler::from_os().unwrap(), false, 10);
    let seeded = |net: &Net| -> Vec<(String, bool)> {
        let accepted = net.acceptor.accepted().into_iter();
        accepted.map(|(peer, how, _)| (peer.ip, how.seed)).collect()
    };
    // The list of `peers.json` is accepted as seeds, the source's peer under the caps; again on
    // the next call, when the source's peer is among the seeds already.
    for _ in 0..2 {
        net.monitor.populate_seed_peers().await.unwrap();
    }
    let sourced = ("198.51.100.3".to_owned(), false);
    let listed = (address(1).ip, true);
    assert_eq!(
        seeded(&net),
        [listed.clone(), sourced.clone(), listed, sourced]
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A local HTTP server that answers every connection with `response`, and counts them.
async fn http_server(response: &'static str) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buffer = [0u8; 4096];
            let read = socket.read(&mut buffer).await.unwrap_or(0);
            seen.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buffer[..read]).into_owned());
            let _ = socket.write_all(response.as_bytes()).await;
        }
    });
    (port, requests)
}

#[tokio::test]
async fn a_plain_http_source_is_fetched_and_an_https_one_refused() {
    let body = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[{\"ip\":\"198.51.100.9\",\"port\":4009}]";
    let (port, requests) = http_server(body).await;
    let options = P2pOptions {
        seeds: vec![address(1)],
        sources: vec![format!("http://127.0.0.1:{port}/peers.json")],
        ..P2pOptions::default()
    };
    let net = net_with(options, Sampler::from_os().unwrap(), false, 10);
    net.monitor.populate_seed_peers().await.unwrap();
    assert_eq!(net.acceptor.accepted().len(), 2);
    assert!(requests.lock().unwrap()[0].starts_with("GET /peers.json HTTP/1.0\r\n"));
    // An error status gives no peers.
    let (port, _) = http_server("HTTP/1.1 404 Not Found\r\n\r\n[]").await;
    let options = P2pOptions {
        seeds: vec![address(1)],
        sources: vec![format!("http://127.0.0.1:{port}/")],
        ..P2pOptions::default()
    };
    let net = net_with(options, Sampler::from_os().unwrap(), false, 10);
    net.monitor.populate_seed_peers().await.unwrap();
    assert_eq!(net.acceptor.accepted().len(), 1);
    // HTTPS refuses the start, naming the source.
    let options = P2pOptions {
        seeds: vec![address(1)],
        sources: vec!["https://192.0.2.1/peers.json".into()],
        ..P2pOptions::default()
    };
    let net = net_with(options, Sampler::from_os().unwrap(), false, 10);
    let refused = net.monitor.boot().await;
    assert!(
        matches!(refused, Err(SeedError::Source { source_name, .. }) if source_name.starts_with("https://"))
    );
    assert!(net.acceptor.accepted().is_empty());
}

#[tokio::test(start_paused = true)]
async fn peers_whose_version_no_longer_passes_are_disconnected() {
    let net = new_net();
    net.add(1, None);
    net.add(2, None).with(|p| p.version = Some("3.0.0".into()));
    net.add(3, None).with(|p| p.version = None);
    net.monitor.disconnect_invalid_peers();
    assert_eq!(
        net.client.calls(),
        [Call::Removed(ip(2)), Call::Removed(ip(3))]
    );
    assert_eq!(net.repository.len(), 1);
    assert_eq!(net.monitor.peer_count(), 1);
    let listed = net.monitor.peers();
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].ip, listed[0].port), (ip(1), 4002));
    assert_eq!(listed[0].version.as_deref(), Some("4.3.1"));
}

#[tokio::test(start_paused = true)]
async fn peers_are_judged_by_the_floor_in_force_at_the_tip_the_chain_names() {
    let net = new_net();
    net.add(1, None);
    // By the tip's height the floor is >=4.3.0 and the peer passes; the chain says the tip is
    // under the entry that raises it.
    let raised = json!({"milestones": [
        {"height": 1, "activeValidators": 53, "blockTime": 8, "p2p.minimumVersions": [">=4.3.0"]},
        {"height": 60, "p2p.minimumVersions": [">=99.0.0"]},
    ]});
    let loaded = Milestones::load(&raised.to_string(), network().hrp).unwrap();
    net.chain
        .tip_params
        .set(loaded.all().last().unwrap().clone())
        .unwrap();
    net.monitor.disconnect_invalid_peers();
    assert_eq!(net.client.calls(), [Call::Removed(ip(1))]);
}

#[tokio::test(start_paused = true)]
async fn the_peer_list_carries_the_key_a_handshake_verified_for_the_peers_address() {
    use heartwood_p2p::seams::{VerifiedKey, VerifiedKeys};
    struct Verified;
    impl VerifiedKeys for Verified {
        fn verified_key(&self, address: IpAddr) -> Option<VerifiedKey> {
            (address == ip(2)).then(|| VerifiedKey {
                node_id: "cd".repeat(32),
                pinned: true,
            })
        }
    }
    let net = new_net();
    net.add(1, None);
    net.add(2, None);
    // Without keys no peer has one.
    assert!(net.monitor.peers().iter().all(|peer| peer.key.is_none()));
    let monitor = Arc::try_unwrap(net.monitor)
        .ok()
        .expect("the test holds the monitor alone")
        .with_verified_keys(Arc::new(Verified));
    let mut listed = monitor.peers();
    listed.sort_by_key(|peer| peer.ip);
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].key, None);
    let key = listed[1].key.as_ref().expect("the second peer has a key");
    assert_eq!(
        (key.node_id.as_str(), key.pinned),
        ("cd".repeat(32).as_str(), true)
    );
}

#[tokio::test(start_paused = true)]
async fn the_peer_list_shows_the_code_of_the_last_refused_hello_and_the_monitor_lists_the_addresses()
 {
    let net = new_net();
    net.add(1, None);
    net.add(2, None);
    let now = heartwood_kernel::Clock::now_ms(&*net.clock);
    assert!(
        net.monitor
            .peers()
            .iter()
            .all(|peer| peer.hello_refused.is_none())
    );
    // A peer held, and an address that is no peer: the code is kept for either.
    net.repository
        .note_hello_refused(ip(2), "chain_id_mismatch", now);
    net.repository
        .note_hello_refused(ip(9), "genesis_mismatch", now);
    let mut listed = net.monitor.peers();
    listed.sort_by_key(|peer| peer.ip);
    assert_eq!(listed[0].hello_refused, None);
    let note = listed[1].hello_refused.expect("the second peer has a note");
    assert_eq!((note.code, note.at_ms), ("chain_id_mismatch", now));
    let refused = net.monitor.refused_hellos();
    assert_eq!(refused.len(), 1);
    assert_eq!(
        (refused[0].0, refused[0].1.code),
        (ip(9), "genesis_mismatch")
    );
    // The latest note of an address replaces the earlier one.
    net.repository
        .note_hello_refused(ip(9), "chain_id_mismatch", now + 1);
    assert_eq!(net.monitor.refused_hellos()[0].1.code, "chain_id_mismatch");
    // An address that becomes a peer is no longer listed as one that is no peer.
    net.add(9, None);
    assert!(net.monitor.refused_hellos().is_empty());
    // A note outside the window of faults is no longer shown.
    net.clock.advance(601_000);
    assert!(net.monitor.refused_hellos().is_empty());
    // A forgotten peer keeps its note as an address.
    let later = heartwood_kernel::Clock::now_ms(&*net.clock);
    net.repository
        .note_hello_refused(ip(1), "node_id_mismatch", later);
    net.repository.forget(ip(1));
    let refused = net.monitor.refused_hellos();
    assert_eq!(
        (refused[0].0, refused[0].1.code),
        (ip(1), "node_id_mismatch")
    );
}

// ---- a node's download policy ----------------------------------------------------------------

/// `n` peers that serve blocks up to `top`, at the network height `top`, downloaded by a node's
/// policy.
fn node_serving(n: u8, top: u32) -> Net {
    let options = P2pOptions {
        minimum_network_reach: 1,
        ..P2pOptions::default()
    };
    let sampler = Sampler::from_os().unwrap();
    let net = net_by(options, sampler, false, 10, Some(DownloadPolicy::NODE));
    for last in 1..=n {
        net.add(last, Some(top));
        net.answers().tops.insert(ip(last), top);
    }
    net
}

/// The getBlocks since the call `from` on: each peer with the timeout it was asked with.
fn asked_since(net: &Net, from: usize) -> Vec<(IpAddr, Option<Duration>)> {
    let calls = net.client.calls();
    let blocks = calls.get(from..).unwrap_or_default().iter();
    let asked = blocks.filter_map(|call| match call {
        Call::Blocks(ip, request) => Some((*ip, request.timeout)),
        _ => None,
    });
    asked.collect()
}

/// The getBlocks since the call `from` on, by the start of their chunk (a chunk's first
/// attempt may run in its own task, so the calls' own order is not the chunks').
fn chunks_since(net: &Net, from: usize) -> Vec<IpAddr> {
    let calls = net.client.calls();
    let blocks = calls.get(from..).unwrap_or_default().iter();
    let mut asked: Vec<(u32, IpAddr)> = (blocks.filter_map(|call| match call {
        Call::Blocks(ip, request) => Some((request.from_height, *ip)),
        _ => None,
    }))
    .collect();
    asked.sort_by_key(|(start, _)| *start);
    asked.into_iter().map(|(_, ip)| ip).collect()
}

/// The peer each chunk asked first, by the chunk's start.
fn first_asked(net: &Net) -> Vec<(u32, IpAddr)> {
    let mut firsts: Vec<(u32, IpAddr)> = Vec::new();
    for (ip, from, _) in net.client.blocks_calls() {
        if !firsts.iter().any(|(start, _)| *start == from) {
            firsts.push((from, ip));
        }
    }
    firsts.sort_by_key(|(start, _)| *start);
    firsts
}

#[tokio::test(start_paused = true)]
async fn a_monitor_downloads_as_the_reference_unless_it_is_given_a_node_s_policy() {
    let reference = serving(1, 10).monitor.download_policy();
    let configured = P2pOptions::default().get_blocks_timeout;
    assert_eq!(reference.timeout, AdaptiveTimeout::Fixed(configured));
    assert_eq!(reference.order, PeerOrder::Reference);
    // No bound of its own on the chunks at once: the caller's, as the reference's.
    assert_eq!((reference.parallel, reference.chunk), (usize::MAX, 400));
    let node = node_serving(1, 10).monitor.download_policy();
    assert_eq!(node, DownloadPolicy::NODE);
    // The node keeps the reference's parallelism and chunk size.
    assert_eq!((node.parallel, node.chunk), (10, 400));
}

#[tokio::test(start_paused = true)]
async fn the_reference_s_download_follows_a_caller_s_parallelism_above_10_and_a_node_keeps_10() {
    let chunks = |net: &Net| {
        let calls = net.client.blocks_calls();
        let starts: std::collections::BTreeSet<u32> = calls.iter().map(|call| call.1).collect();
        starts.len()
    };
    let reference = serving(12, 12 * 400);
    let blocks = reference
        .monitor
        .download_blocks_from_height(0, 12, true, None, false)
        .await;
    assert!(heights(&blocks).into_iter().eq(1..=12 * 400));
    assert_eq!(chunks(&reference), 12);
    let node = node_serving(12, 12 * 400);
    let blocks = node
        .monitor
        .download_blocks_from_height(0, 12, true, None, false)
        .await;
    assert!(heights(&blocks).into_iter().eq(1..=10 * 400));
    assert_eq!(chunks(&node), 10);
}

#[tokio::test(start_paused = true)]
async fn a_node_asks_the_peers_at_the_network_height_first_then_the_fastest() {
    let set = |net: &Net, last: u8, height: Option<u32>, latency: Option<u32>| {
        let peer = net.repository.get(ip(last)).unwrap();
        peer.with(|p| {
            p.state = height.map(state);
            p.latency = latency;
        });
    };
    // Peer 1 is behind and the fastest, peer 6 claims more than the network has; the others
    // differ by their last request's time, and peer 4 has none.
    let peers = [
        (1, Some(1_000), Some(10)),
        (2, Some(2_000), Some(300)),
        (3, Some(2_000), Some(100)),
        (4, Some(2_000), None),
        (5, Some(2_000), Some(200)),
        (6, Some(9_999), Some(500)),
    ];
    let node = node_serving(6, 2_000);
    for (last, height, latency) in peers {
        set(&node, last, height, latency);
    }
    assert_eq!(node.monitor.network_height(), 2_000);
    let blocks = download(&node, 0).await;
    assert_eq!(heights(&blocks), (1..=2_000).collect::<Vec<_>>());
    let firsts = [(0, 3), (400, 5), (800, 2), (1_200, 6), (1_600, 4)];
    let firsts: Vec<(u32, IpAddr)> = firsts.into_iter().map(|(at, n)| (at, ip(n))).collect();
    assert_eq!(first_asked(&node), firsts);
    // The reference asks the repository's peers in turn.
    let reference = serving(6, 2_000);
    for (last, height, latency) in peers {
        set(&reference, last, height, latency);
    }
    download(&reference, 0).await;
    let firsts = [(0, 1), (400, 2), (800, 3), (1_200, 4), (1_600, 5)];
    let firsts: Vec<(u32, IpAddr)> = firsts.into_iter().map(|(at, n)| (at, ip(n))).collect();
    assert_eq!(first_asked(&reference), firsts);
}

#[test]
fn a_chunk_s_first_timeout_is_four_times_the_median_attempt_within_5_to_30_s() {
    let node = DownloadPolicy::NODE.timeout;
    let (s, ms) = (Duration::from_secs, Duration::from_millis);
    let configured = s(30);
    // Before three attempts are known: the longest.
    assert_eq!(node.first_attempt(&[], configured), s(30));
    assert_eq!(node.first_attempt(&[s(1), s(1)], configured), s(30));
    // Four times the median, the upper one of an even number.
    assert_eq!(node.first_attempt(&[s(3), s(1), s(2)], configured), s(8));
    assert_eq!(
        node.first_attempt(&[s(1), s(4), s(2), s(3)], configured),
        s(12)
    );
    // Clamped to 5 s and 30 s, and never above the configured timeout.
    assert_eq!(node.first_attempt(&[ms(100); 3], configured), s(5));
    assert_eq!(node.first_attempt(&[s(10); 3], configured), s(30));
    assert_eq!(node.first_attempt(&[s(10); 3], s(20)), s(20));
    assert_eq!(node.first_attempt(&[ms(100); 3], s(2)), s(2));
    // A configured timeout above 30 s: the deadline stays within 30 s, and before three
    // attempts are known it is the configured timeout itself, which is no deadline.
    assert_eq!(node.first_attempt(&[s(10); 3], s(60)), s(30));
    assert_eq!(node.first_attempt(&[s(1); 3], s(60)), s(5));
    assert_eq!(node.first_attempt(&[s(1); 2], s(60)), s(60));
    // Every attempt is sent with the configured timeout, whatever its value.
    assert_eq!(node.later_attempts(configured), s(30));
    assert_eq!(node.later_attempts(s(20)), s(20));
    assert_eq!(node.later_attempts(s(60)), s(60));
    assert_eq!(node.later_attempts(s(600)), s(600));
    // A fixed timeout is every attempt's.
    let fixed = AdaptiveTimeout::Fixed(s(7));
    let both = (
        fixed.first_attempt(&[s(1); 8], configured),
        fixed.later_attempts(configured),
    );
    assert_eq!(both, (s(7), s(7)));
    assert_eq!(AdaptiveTimeout::default(), AdaptiveTimeout::Fixed(s(30)));
}

#[tokio::test(start_paused = true)]
async fn a_chunk_s_next_peer_is_asked_at_four_times_the_first_s_median_reply_while_it_runs_on() {
    let s = Duration::from_secs;
    // Two chunks over three peers, each replying in 2 s: peers 1 and 2 serve them three times.
    let net = node_serving(3, 800);
    for n in 1..=3 {
        net.answers().delays.insert(ip(n), s(2));
    }
    for _ in 0..3 {
        assert_eq!(heights(&download(&net, 0).await).len(), 800);
    }
    // Peer 1 now replies in 20 s: at 8 s, four times its median, its chunk's next peer is asked,
    // and its own request runs on with the configured timeout, as every request is asked.
    net.answers().delays.insert(ip(1), s(20));
    let (from, started) = (net.client.calls().len(), Instant::now());
    assert_eq!(heights(&download(&net, 0).await).len(), 800);
    assert_eq!(started.elapsed(), s(10));
    let mut asked = asked_since(&net, from);
    asked.sort();
    assert_eq!(asked, [(ip(1), None), (ip(2), None), (ip(3), None)]);
    sleep(s(11)).await;
    let latency = net.repository.get(ip(1)).unwrap().with(|p| p.latency);
    assert_eq!(latency, Some(20_000));
    // A caller's own timeout is kept, with no deadline.
    let two = Duration::from_secs(2) + Duration::from_millis(1);
    let from = net.client.calls().len();
    net.monitor
        .download_blocks_from_height(0, 10, true, Some(two), true)
        .await;
    let asked = asked_since(&net, from);
    assert!(!asked.is_empty() && asked.iter().all(|(_, timeout)| *timeout == Some(two)));
}

#[tokio::test(start_paused = true)]
async fn when_the_next_peers_give_no_blocks_the_first_attempt_s_late_answer_is_the_chunk_s() {
    let s = Duration::from_secs;
    // Two chunks over three peers replying in 2 s; peers 1 and 2 serve them three times.
    let net = node_serving(3, 800);
    for n in 1..=3 {
        net.answers().delays.insert(ip(n), s(2));
    }
    for _ in 0..3 {
        assert_eq!(heights(&download(&net, 0).await).len(), 800);
    }
    // Peer 1 now replies in 20 s, and peer 3, its chunk's next, has no block to give: the chunk
    // takes peer 1's answer, as the reference's download would.
    net.answers().delays.insert(ip(1), s(20));
    net.answers().tops.insert(ip(3), 0);
    let started = Instant::now();
    assert_eq!(
        heights(&download(&net, 0).await),
        (1..=800).collect::<Vec<_>>()
    );
    assert_eq!(started.elapsed(), s(20));
}

#[tokio::test(start_paused = true)]
async fn a_last_chunk_s_first_peer_is_waited_for_as_its_empty_answer_would_be_the_chunk_s() {
    let s = Duration::from_secs;
    // One chunk over two peers, peer 1 replying in 2 s three times, then in 20 s.
    let net = node_serving(2, 400);
    net.answers().delays.insert(ip(1), s(2));
    for _ in 0..3 {
        assert_eq!(heights(&download(&net, 0).await).len(), 400);
    }
    net.answers().delays.insert(ip(1), s(20));
    let (from, started) = (net.client.calls().len(), Instant::now());
    assert_eq!(heights(&download(&net, 0).await).len(), 400);
    assert_eq!(started.elapsed(), s(20));
    assert_eq!(asked_since(&net, from), [(ip(1), None)]);
}

#[tokio::test(start_paused = true)]
async fn a_last_chunk_s_slow_first_peer_costs_four_times_the_download_s_quickest_reply() {
    let s = Duration::from_secs;
    // Three chunks over three peers replying in 1 s, and peer 3, the last chunk's first, stalls:
    // at 5 s (four times the quickest reply of the download, at least 5 s) the chunk's next peer
    // is asked, and the download does not wait for the configured timeout.
    let net = node_serving(3, 1_200);
    for n in 1..=2 {
        net.answers().delays.insert(ip(n), s(1));
    }
    net.answers().delays.insert(ip(3), s(60));
    let started = Instant::now();
    assert_eq!(
        heights(&download(&net, 0).await),
        (1..=1_200).collect::<Vec<_>>()
    );
    assert_eq!(started.elapsed(), s(6));
    // With a fourth peer that has no block to give as the last chunk's next: its empty answer
    // is not the chunk's while the first attempt runs, and peer 3's late blocks are.
    let net = node_serving(4, 1_200);
    for n in 1..=2 {
        net.answers().delays.insert(ip(n), s(1));
    }
    net.answers().delays.insert(ip(3), s(20));
    net.answers().tops.insert(ip(4), 0);
    let started = Instant::now();
    assert_eq!(
        heights(&download(&net, 0).await),
        (1..=1_200).collect::<Vec<_>>()
    );
    assert_eq!(started.elapsed(), s(20));
}

#[tokio::test(start_paused = true)]
async fn a_stalled_first_peer_costs_its_deadline_and_its_chunk_goes_on_to_the_next_peer() {
    let (s, ms) = (Duration::from_secs, Duration::from_millis);
    // Two chunks over three peers, each replying in 1 s: peers 1 and 2 serve them three times.
    let node = node_serving(3, 800);
    for n in 1..=3 {
        node.answers().delays.insert(ip(n), s(1));
    }
    for _ in 0..3 {
        assert_eq!(heights(&download(&node, 0).await).len(), 800);
    }
    // Peer 1 stalls: 5 s for it, then peer 3, while peer 2 replies; nobody is asked with a
    // shorter timeout than the configured one, and the last chunk has no deadline.
    node.answers().delays.insert(ip(1), s(60));
    let (from, started) = (node.client.calls().len(), Instant::now());
    assert_eq!(heights(&download(&node, 0).await).len(), 800);
    assert_eq!(started.elapsed(), s(6));
    let mut asked = asked_since(&node, from);
    asked.sort();
    assert_eq!(asked, [(ip(1), None), (ip(2), None), (ip(3), None)]);
    // The stalled peer goes behind the peers whose last attempt gave blocks, for a minute.
    let (from, started) = (node.client.calls().len(), Instant::now());
    download(&node, 0).await;
    assert_eq!(started.elapsed(), s(1));
    assert_eq!(chunks_since(&node, from), [ip(2), ip(3)]);
    // Past the minute it is ordered by its replies again, the fastest: back, it replies.
    node.answers().delays.insert(ip(1), s(1));
    node.clock.advance(59_999);
    let from = node.client.calls().len();
    download(&node, 0).await;
    assert_eq!(chunks_since(&node, from)[0], ip(2));
    node.clock.advance(1);
    let from = node.client.calls().len();
    download(&node, 0).await;
    assert_eq!(chunks_since(&node, from)[0], ip(1));
    // The reference waits for the configured timeout.
    let reference = serving(3, 800);
    for n in 1..=3 {
        reference.answers().delays.insert(ip(n), s(1));
    }
    reference.answers().delays.insert(ip(1), s(60));
    let started = Instant::now();
    assert_eq!(heights(&download(&reference, 0).await).len(), 800);
    assert_eq!(started.elapsed(), ms(31_000));
}

#[tokio::test(start_paused = true)]
async fn a_chunk_above_a_failed_one_gives_up_after_its_failed_attempt() {
    // Three chunks over four peers: the first fails on every peer, the other two on their first.
    let fail = |net: &Net| {
        let mut answers = net.answers();
        answers.failing.extend((1..=4).map(|n| (ip(n), 0)));
        answers.failing.extend([(ip(2), 400), (ip(3), 800)]);
    };
    let asked = |net: &Net, from: u32| {
        let calls = net.client.blocks_calls();
        calls.iter().filter(|call| call.1 == from).count()
    };
    let node = node_serving(4, 1_200);
    fail(&node);
    assert!(download(&node, 0).await.is_empty());
    assert_eq!(
        (asked(&node, 0), asked(&node, 400), asked(&node, 800)),
        (2, 1, 1)
    );
    assert!(node.monitor.cached_chunks().is_empty());
    // The reference goes on with each chunk and caches those above the failed one.
    let reference = serving(4, 1_200);
    fail(&reference);
    assert!(download(&reference, 0).await.is_empty());
    let counts = (
        asked(&reference, 0),
        asked(&reference, 400),
        asked(&reference, 800),
    );
    assert_eq!(counts, (2, 2, 2));
    assert_eq!(
        reference.monitor.cached_chunks(),
        ["[401, 800]", "[801, 1,200]"]
    );
}

#[tokio::test(start_paused = true)]
async fn a_node_s_late_reply_goes_to_the_next_peer_and_above_a_failed_chunk_gives_up_uncached() {
    // As the reference's download policy: a reply that does not start after the height asked is
    // no answer, and the chunk goes on to its next peer.
    let net = node_serving(2, 400);
    net.answers().late.push(ip(1));
    let blocks = download(&net, 0).await;
    assert_eq!(heights(&blocks), (1..=400).collect::<Vec<_>>());
    assert_eq!(
        net.client.blocks_calls(),
        [(ip(1), 0, 400), (ip(2), 0, 400)]
    );
    // Above a chunk that failed on every peer, a late reply gives up: no next peer is asked and
    // nothing is cached, so no peer is asked again for the chunk by it.
    let node = node_serving(3, 800);
    {
        let mut answers = node.answers();
        answers.failing.extend((1..=3).map(|n| (ip(n), 0)));
        answers.late.push(ip(2));
    }
    assert!(download(&node, 0).await.is_empty());
    let above: Vec<IpAddr> = (node.client.blocks_calls().iter())
        .filter(|(_, from, _)| *from == 400)
        .map(|(ip, _, _)| *ip)
        .collect();
    assert_eq!(above, [ip(2)]);
    assert!(node.monitor.cached_chunks().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_chunk_below_a_failed_one_keeps_trying() {
    // The last chunk fails on every peer at once; the first chunk's first peer fails a second
    // later, and the chunk goes on to its next peer.
    let node = node_serving(4, 1_200);
    {
        let mut answers = node.answers();
        answers.failing.extend((1..=4).map(|n| (ip(n), 800)));
        answers.failing.push((ip(1), 0));
        answers.delays.insert(ip(1), Duration::from_secs(1));
    }
    let blocks = download(&node, 0).await;
    assert_eq!(heights(&blocks), (1..=800).collect::<Vec<_>>());
    let first: Vec<IpAddr> = (node.client.blocks_calls().iter())
        .filter(|(_, from, _)| *from == 0)
        .map(|(ip, _, _)| *ip)
        .collect();
    assert_eq!(first, [ip(1), ip(4)]);
}
