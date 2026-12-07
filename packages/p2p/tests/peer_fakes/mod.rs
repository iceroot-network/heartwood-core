//! Fakes of the client's neighbours for the tests of the communicator, the acceptance, the
//! monitor and the protocol violations: a scripted transport, scripted peer rules, a verifier, a
//! node's chain (the chains of `chain_support`, with ID blocks signed by real
//! keys), and recorders of the online record and the peer events. Each test file uses part of
//! them. A reply a script gives is encoded by the wire crate's codecs from valid parts.

#![allow(dead_code)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heartwood_crypto::blocks::encode_header;
use heartwood_crypto::{Milestones, Network, Params};
use heartwood_kernel::{Event, ManualClock};
use heartwood_p2p::chain::ChainBlock;
use heartwood_p2p::errors::VerificationStopped;
use heartwood_p2p::seams::{Deadline, PeerRules, PeerTransport, StateCheck, VerifierLink};
use heartwood_p2p::{
    Communicator, CommunicatorParts, FastVerification, OnlineSink, P2pOptions, PeerEvents,
    PeerRepository, PeerState, SessionError, SharedPeer, Verification,
};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::blocks::ListedBlock;
use heartwood_p2p_wire::codecs::peer::{StatusReply, get_status_encode_response};
use heartwood_p2p_wire::errors::{ReplyRefused, RequestError};
use heartwood_p2p_wire::messages::blocks::PostBlockResponse;
use heartwood_p2p_wire::messages::peer::{GetCommonBlocksResponse, Peer as ListedPeer};
use heartwood_p2p_wire::replies::{CommonBlock, PeerAddress, UnconfirmedReply};
use heartwood_p2p_wire::requests::{ClientRequest, Headers};
use heartwood_primitives::Address;
use tokio::time::Instant;

use crate::chain_support::{self, TestChain};

/// The network and milestones of the tests: five seats, 8-second blocks.
pub struct Devnet {
    pub network: Network,
    pub milestones: Milestones,
}

pub static DEVNET: std::sync::LazyLock<Devnet> = std::sync::LazyLock::new(|| {
    let (milestones, network) = chain_support::devnet();
    Devnet {
        network,
        milestones,
    }
});

/// The node's chain: blocks 1 to `height` of the chain of `chain_support`.
pub type Chain = TestChain;

/// The blocks 1 to [`BLOCKS`] of the chain, built once: a signature is made with fresh
/// randomness, so two builds of one block differ in their witness bytes.
static CHAIN: std::sync::LazyLock<Vec<Arc<ChainBlock>>> =
    std::sync::LazyLock::new(|| chain_support::chain(BLOCKS, 0));

/// How many blocks the shared chain has.
pub const BLOCKS: u32 = 40;

pub fn chain_at(height: u32) -> Chain {
    let kept = usize::try_from(height).unwrap();
    TestChain::new(CHAIN[..kept].to_vec())
}

/// The block at `height` of the chain of `chain_support`, built with the production encoders and
/// signed by the key of its producer.
pub fn block(height: u32) -> ChainBlock {
    (*CHAIN[usize::try_from(height).unwrap() - 1]).clone()
}

// ---- the transport ---------------------------------------------------------------------------

/// What the fake transport answers to one request.
#[derive(Debug, Clone)]
pub enum Answer {
    /// These bytes.
    Bytes(Vec<u8>),
    /// This error.
    Fail(SessionError),
    /// Wait, then the inner answer.
    After(Duration, Box<Answer>),
}

/// A request the fake transport received.
#[derive(Debug, Clone)]
pub struct Sent {
    pub address: SocketAddr,
    pub route: RouteId,
    pub payload: Vec<u8>,
    pub timeout: Duration,
    pub limit: usize,
    pub at: Instant,
}

/// A transport that answers each route from a script, in order; a route with no answer left
/// times out after the request's timeout.
#[derive(Default)]
pub struct Transport {
    answers: Mutex<HashMap<RouteId, VecDeque<Answer>>>,
    pub sent: Mutex<Vec<Sent>>,
    pub disconnected: Mutex<Vec<IpAddr>>,
    pub errors: Mutex<Vec<(IpAddr, &'static str)>>,
    pub forgotten: AtomicUsize,
}

impl Transport {
    pub fn answer(&self, route: RouteId, answer: Answer) {
        self.answers
            .lock()
            .unwrap()
            .entry(route)
            .or_default()
            .push_back(answer);
    }

    pub fn sent(&self) -> Vec<Sent> {
        self.sent.lock().unwrap().clone()
    }

    pub fn sent_on(&self, route: RouteId) -> Vec<Sent> {
        self.sent()
            .into_iter()
            .filter(|sent| sent.route == route)
            .collect()
    }

    pub fn disconnected(&self) -> Vec<IpAddr> {
        self.disconnected.lock().unwrap().clone()
    }

    pub fn errors(&self) -> Vec<(IpAddr, &'static str)> {
        self.errors.lock().unwrap().clone()
    }
}

impl PeerTransport for Transport {
    async fn emit(
        &self,
        address: SocketAddr,
        route: RouteId,
        payload: Vec<u8>,
        timeout: Duration,
        max_payload: usize,
    ) -> Result<Vec<u8>, SessionError> {
        self.sent.lock().unwrap().push(Sent {
            address,
            route,
            payload,
            timeout,
            limit: max_payload,
            at: Instant::now(),
        });
        let answer = self
            .answers
            .lock()
            .unwrap()
            .get_mut(&route)
            .and_then(VecDeque::pop_front);
        let mut answer = answer.unwrap_or(Answer::After(
            timeout,
            Box::new(Answer::Fail(SessionError::Timeout)),
        ));
        loop {
            match answer {
                Answer::Bytes(bytes) => return Ok(bytes),
                Answer::Fail(error) => return Err(error),
                Answer::After(wait, inner) => {
                    tokio::time::sleep(wait).await;
                    answer = *inner;
                }
            }
        }
    }

    fn disconnect(&self, ip: IpAddr) {
        self.disconnected.lock().unwrap().push(ip);
    }

    fn set_error(&self, ip: IpAddr, name: &'static str) {
        self.errors.lock().unwrap().push((ip, name));
    }

    fn forget_error(&self, _ip: IpAddr) {
        self.forgotten.fetch_add(1, Ordering::SeqCst);
    }
}

// ---- the peer rules --------------------------------------------------------------------------

/// Peer rules whose reply checks accept everything except the routes set to refuse, whose throttle
/// asks for the scripted waits, and whose address and version rules are simple stand-ins.
#[derive(Default)]
pub struct Rules {
    pub encoded: Mutex<Vec<ClientRequest>>,
    pub waits: Mutex<VecDeque<Duration>>,
    pub refuse: Mutex<HashSet<RouteId>>,
    pub throttled: AtomicBool,
    /// Versions the gate refuses.
    pub bad_versions: Mutex<HashSet<String>>,
}

impl Rules {
    pub fn refuse(&self, route: RouteId) {
        self.refuse.lock().unwrap().insert(route);
    }

    fn check(&self, route: RouteId) -> Result<(), ReplyRefused> {
        if self.refuse.lock().unwrap().contains(&route) {
            Err(ReplyRefused::Root)
        } else {
            Ok(())
        }
    }
}

impl PeerRules for Rules {
    fn encode_request(&self, request: &ClientRequest, _headers: &Headers) -> Vec<u8> {
        self.encoded.lock().unwrap().push(request.clone());
        request.route().id().as_bytes().to_vec()
    }

    fn check_peers(&self, peers: &[ListedPeer]) -> Result<Vec<PeerAddress>, ReplyRefused> {
        self.check(RouteId::GetPeers)?;
        Ok(peers
            .iter()
            .map(|peer| PeerAddress {
                ip: peer.ip.clone().unwrap_or_default(),
                port: u16::try_from(peer.port.unwrap_or(0)).unwrap(),
            })
            .collect())
    }

    fn check_common_blocks(
        &self,
        reply: &GetCommonBlocksResponse,
    ) -> Result<Option<CommonBlock>, ReplyRefused> {
        self.check(RouteId::GetCommonBlocks)?;
        Ok(reply.common.as_ref().map(|common| CommonBlock {
            height: common.height.unwrap_or(0),
            id: common.id.clone().unwrap_or_default(),
        }))
    }

    fn check_blocks(&self, _blocks: &mut [ListedBlock]) -> Result<(), ReplyRefused> {
        self.check(RouteId::GetBlocks)
    }

    fn check_post_block(&self, reply: &PostBlockResponse) -> Result<Option<u32>, ReplyRefused> {
        self.check(RouteId::PostBlock)?;
        Ok(reply.height)
    }

    fn check_unconfirmed(
        &self,
        reply: &UnconfirmedReply,
        max_transactions: usize,
    ) -> Result<(), ReplyRefused> {
        self.check(RouteId::GetUnconfirmedTransactions)?;
        if reply.transactions.len() > max_transactions {
            return Err(ReplyRefused::Unconfirmed);
        }
        Ok(())
    }

    fn check_post_transactions(&self, _accept: &[String]) -> Result<(), ReplyRefused> {
        self.check(RouteId::PostTransactions)
    }

    fn throttle(&self, _ip: IpAddr, _route: RouteId, _now: Instant) -> Option<Duration> {
        self.waits.lock().unwrap().pop_front()
    }

    fn would_throttle(&self, _ip: IpAddr, _route: RouteId, _now: Instant) -> bool {
        self.throttled.load(Ordering::SeqCst)
    }

    /// A stand-in for the address rules: an IPv4-mapped IPv6 address becomes IPv4; loopback,
    /// unspecified and (without `allow_private`) private addresses, text starting with `0`, and
    /// the host's addresses are refused.
    fn is_valid_peer(&self, ip: &mut String, allow_private: bool, interfaces: &[IpAddr]) -> bool {
        let Ok(parsed) = ip.parse::<IpAddr>() else {
            return false;
        };
        let parsed = match parsed {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 => v4,
        };
        *ip = parsed.to_string();
        let private = matches!(parsed, IpAddr::V4(v4) if v4.is_private());
        !ip.starts_with('0')
            && !parsed.is_loopback()
            && !parsed.is_unspecified()
            && (allow_private || !private)
            && !interfaces.contains(&parsed)
    }

    fn is_valid_version(
        &self,
        version: Option<&str>,
        _milestone: &Params,
        _configured: &[String],
        _network_name: &str,
    ) -> bool {
        version.is_some_and(|version| !self.bad_versions.lock().unwrap().contains(version))
    }

    fn same_subnet(&self, a: IpAddr, b: IpAddr) -> bool {
        match (a, b) {
            (IpAddr::V4(a), IpAddr::V4(b)) => a.octets()[..3] == b.octets()[..3],
            _ => false,
        }
    }

    fn compare_versions(&self, _a: &str, _b: &str) -> Option<std::cmp::Ordering> {
        None
    }
}

// ---- the verifier ---------------------------------------------------------------

/// A verifier that answers what it was set to, after its delay.
pub struct Verifier {
    pub full: Mutex<Result<Option<Verification>, VerificationStopped>>,
    pub fast: Mutex<Result<Option<FastVerification>, VerificationStopped>>,
    pub delay: Mutex<Duration>,
    pub claimed: Mutex<Vec<PeerState>>,
    pub deadlines: Mutex<Vec<Deadline>>,
}

impl Default for Verifier {
    fn default() -> Verifier {
        Verifier {
            full: Mutex::new(Ok(Some(Verification {
                my_height: 10,
                their_height: 10,
                highest_common_height: 10,
            }))),
            fast: Mutex::new(Ok(Some(FastVerification {
                my_height: 10,
                their_height: 10,
                highest_common_height: Some(10),
            }))),
            delay: Mutex::new(Duration::ZERO),
            claimed: Mutex::default(),
            deadlines: Mutex::default(),
        }
    }
}

impl StateCheck for Verifier {
    async fn check_state<L: VerifierLink>(
        &self,
        _link: &L,
        _peer: &SharedPeer,
        claimed: &PeerState,
        deadline: Deadline,
    ) -> Result<Option<Verification>, VerificationStopped> {
        self.claimed.lock().unwrap().push(claimed.clone());
        self.deadlines.lock().unwrap().push(deadline);
        let delay = *self.delay.lock().unwrap();
        tokio::time::sleep(delay).await;
        *self.full.lock().unwrap()
    }

    async fn check_state_fast(
        &self,
        _peer: &SharedPeer,
        claimed: &PeerState,
    ) -> Result<Option<FastVerification>, VerificationStopped> {
        self.claimed.lock().unwrap().push(claimed.clone());
        *self.fast.lock().unwrap()
    }
}

// ---- recorders -------------------------------------------------------------------------------

/// The online record's writes: validator, round and version.
#[derive(Default)]
pub struct Online(pub Mutex<Vec<(Address, u32, String)>>);

impl OnlineSink for Online {
    fn set_version(&self, validator: Address, round: u32, version: String) {
        self.0.lock().unwrap().push((validator, round, version));
    }
}

/// The peer events.
#[derive(Default)]
pub struct Events(pub Mutex<Vec<Event>>);

impl Events {
    pub fn all(&self) -> Vec<Event> {
        self.0.lock().unwrap().clone()
    }
}

impl PeerEvents for Events {
    fn emit(&self, event: Event) {
        self.0.lock().unwrap().push(event);
    }
}

// ---- a communicator over the fakes ------------------------------------------------------------

/// The devnet's epoch, in milliseconds since the Unix epoch.
pub const EPOCH_MS: i64 = 1_767_225_600_000;
/// The time the manual clock starts at, in milliseconds since the Unix epoch: the devnet epoch
/// plus 1,000 s.
pub const START_MS: i64 = EPOCH_MS + 1_000_000;

/// The options of the tests: version 4.3.1, the defaults otherwise.
pub fn options() -> P2pOptions {
    P2pOptions {
        version: "4.3.1".to_owned(),
        ..P2pOptions::default()
    }
}

/// A communicator over the fakes, with everything it was made of.
pub struct Fixture<Tr = Transport, Ru = Rules> {
    pub transport: Arc<Tr>,
    pub verifier: Arc<Verifier>,
    pub rules: Arc<Ru>,
    pub repository: Arc<PeerRepository>,
    pub chain: Arc<Chain>,
    pub online: Arc<Online>,
    pub events: Arc<Events>,
    pub clock: Arc<ManualClock>,
    pub options: Arc<P2pOptions>,
    pub communicator: Communicator<Tr, Verifier, Ru>,
}

impl Fixture {
    pub fn new() -> Fixture {
        Fixture::with(chain_at(10), options())
    }

    pub fn with(chain: Chain, options: P2pOptions) -> Fixture {
        Fixture::over(Transport::default(), Rules::default(), chain, options)
    }
}

impl<Tr, Ru> Fixture<Tr, Ru>
where
    Tr: PeerTransport + 'static,
    Ru: PeerRules + 'static,
{
    pub fn over(transport: Tr, rules: Ru, chain: Chain, options: P2pOptions) -> Fixture<Tr, Ru> {
        Fixture::try_over(transport, rules, chain, options).expect("the options name a version")
    }

    pub fn try_over(
        transport: Tr,
        rules: Ru,
        chain: Chain,
        options: P2pOptions,
    ) -> Result<Fixture<Tr, Ru>, RequestError> {
        heartwood_primitives::mldsa::selftest::run().expect("the start-up self-test passes");
        let (transport, rules) = (Arc::new(transport), Arc::new(rules));
        let verifier = Arc::new(Verifier::default());
        let repository = Arc::new(PeerRepository::new());
        let chain = Arc::new(chain);
        let online = Arc::new(Online::default());
        let events = Arc::new(Events::default());
        let clock = Arc::new(ManualClock::new(START_MS));
        let options = Arc::new(options);
        let communicator = Communicator::new(CommunicatorParts {
            transport: Arc::clone(&transport),
            verifier: Arc::clone(&verifier),
            rules: Arc::clone(&rules),
            repository: Arc::clone(&repository),
            chain: chain.clone(),
            online: online.clone(),
            attestations: heartwood_p2p::attestation::AttestationStore::new(),
            events: events.clone(),
            options: Arc::clone(&options),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
        })?;
        Ok(Fixture {
            transport,
            verifier,
            rules,
            repository,
            chain,
            online,
            events,
            clock,
            options,
            communicator,
        })
    }
}

/// A peer at 192.0.2.`last`, port 4002.
pub fn peer(last: u8) -> SharedPeer {
    SharedPeer::new(heartwood_p2p::Peer::new(
        IpAddr::from([192, 0, 2, last]),
        4002,
    ))
}

// ---- replies ----------------------------------------------------------------------------------

/// A getStatus reply with `block`'s header as the tip and these attestation objects.
pub fn status_reply(block: &ChainBlock, attestations: Vec<Vec<u8>>) -> Vec<u8> {
    get_status_encode_response(&StatusReply {
        header: encode_header(&block.header).unwrap(),
        attestations,
    })
}

/// A getStatus reply for `block` with no attestation.
pub fn status_of(block: &ChainBlock) -> Vec<u8> {
    status_reply(block, Vec::new())
}

/// Set `clock` to the first second of slot `number` (8-second slots from the epoch).
pub fn at_slot(clock: &ManualClock, number: i64) {
    clock.set(EPOCH_MS + number * 8_000);
}
