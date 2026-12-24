//! The relay's side of the forger link: a link is admitted by the consensus key its handshake
//! proved, one link per key; each hosted validator's link is asked for an attestation once a
//! round, and what it posts reaches the status reply; a link whose key stops being in force is
//! closed at the round start; the requests of a link are counted against the link.
//!
//! The first group calls the real controllers over a node whose chain has registered consensus
//! keys. The second connects forgers over `wss://` (in-memory pipes with the real TLS profile),
//! each with a validator's consensus seed as its client key. Every key here is valid and every
//! signature is the real signature of the registered key: nothing is tampered or crafted. A
//! connection that does nothing past its time limit stands for a process that opens a socket and
//! never speaks.

#![cfg(all(feature = "node", feature = "difftest"))]

mod attestation_support;
mod server_support;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use attestation_support::{
    KeyedChain, address, attest, height_of_round, replaced_state_at, seed, seed_bytes, state_at,
};
use futures_util::future::BoxFuture;
use heartwood_crypto::blocks::{BlockHeader, BlockId};
use heartwood_kernel::{ChainLink, Clock, ManualClock};
use heartwood_p2p::attestation::AttestationStore;
use heartwood_p2p::attestation_links::AttestationLinks;
use heartwood_p2p::chain::{ChainBlock, TransactionId};
use heartwood_p2p::errors::{LookupError, SessionError};
use heartwood_p2p::handshake::{HelloExchange, HelloIdentity, HelloRefusal, compatible};
use heartwood_p2p::hidden::HiddenPeers;
use heartwood_p2p::nes::{ConnectOptions, Session};
use heartwood_p2p::node_id::NodeId;
use heartwood_p2p::node_services::{
    AttestedKeys, Collation, ForgerEvent, NodeServices, NodeUnavailable, QueueState,
};
use heartwood_p2p::scoring::Scoring;
use heartwood_p2p::server::controllers::{ControllerParts, Controllers};
use heartwood_p2p::server::seams::SessionId;
use heartwood_p2p::server::seams::{RouteHandlers, ServerRefusal, ServerRequest, SessionEvents};
use heartwood_p2p::server::wire::Wire;
use heartwood_p2p::server::{P2pServer, ServerParts};
use heartwood_p2p::status_server::{LOOK_EVERY, StatusServer, UNASKED_FOR_MS, WARN_EVERY_MS};
use heartwood_p2p::testing::server::FakePeers;
use heartwood_p2p::tls::{self, AnyNode, NodeIdentity, TlsProfile};
use heartwood_p2p::transport::{Dial, Stream};
use heartwood_p2p::view::{BlockRef, ChainView, OnlineSink};
use heartwood_p2p::{P2pOptions, PeerSide};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::blocks::ListedBlock;
use heartwood_p2p_wire::codecs::peer::get_status_decode_response;
use heartwood_p2p_wire::hello::Hello;
use heartwood_p2p_wire::internal::finality_view::{self, FinalityView, FinalityViewRequest};
use heartwood_p2p_wire::internal::{
    self, AttestationPost, AttestationRequest, CurrentRound, LastBlockData, NetworkState,
    NetworkStateRequest, NetworkStateStatus, OwnLatest, OwnLatestRequest, QuorumDetails,
    SlotNumberRequest,
};
use heartwood_primitives::Address;
use heartwood_primitives::mldsa::{self, AnyPublicKey};
use rustls::ClientConfig;
use server_support::{FORGER, START_MS, VERSION, options, peer, status_request};
use tokio::sync::watch;
use tokio::time::{Instant, sleep};
use zeroize::Zeroizing;

const LIMIT: Duration = Duration::from_secs(10);

fn start() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    });
}

/// The chain in `round`: validators 0 to 3 seated with their first consensus key from round 1;
/// validator 0 has a second key from round 3 (so it is pending in round 2); validator 8 is
/// registered and the next round seats it. Validator 10 is registered and no round seats it, and
/// has a second key from round 3; validator 12 is registered and resigned for good.
fn chain_in(round: u32) -> KeyedChain {
    chain_at(height_of_round(round))
}

/// The chain of [`chain_in`] with its tip at `height`.
fn chain_at(height: u32) -> KeyedChain {
    KeyedChain::at(height)
        .with_seated([0, 2, 4, 6])
        .with_key(address(0), 3, key(0, 1))
        .with_key(address(8), 1, key(8, 0))
        .with_key(address(10), 1, key(10, 0))
        .with_key(address(10), 3, key(10, 1))
        .with_key(address(12), 1, key(12, 0))
        .with_resigned_for_good(address(12))
}

/// The consensus key of validator `index` for `role` (0: the first key, 1: the second).
fn key(index: u8, role: u8) -> AnyPublicKey {
    seed(index, role).public_key()
}

/// The node: a chain that the test moves from round to round, and the rest of the services idle.
struct LinkNode {
    chain: Mutex<Arc<KeyedChain>>,
    queue: watch::Sender<QueueState>,
    /// The forger events dispatched to the node, in order.
    events: Mutex<Vec<ForgerEvent>>,
    /// How many times the node was told to wake up.
    wakeups: std::sync::atomic::AtomicUsize,
    /// Whether the finality view is given for other validators than the ones asked.
    view_for_others: std::sync::atomic::AtomicBool,
    /// Whether the node holds its forgers back (a relay below its finality anchor).
    held: std::sync::atomic::AtomicBool,
    /// The first height the node holds below for an activation it does not know; 0 holds nothing.
    hold_below: std::sync::atomic::AtomicU32,
}

impl LinkNode {
    fn at(round: u32) -> Arc<LinkNode> {
        Arc::new(LinkNode {
            chain: Mutex::new(Arc::new(chain_in(round))),
            queue: watch::channel(QueueState::default()).0,
            events: Mutex::default(),
            wakeups: std::sync::atomic::AtomicUsize::new(0),
            view_for_others: std::sync::atomic::AtomicBool::new(false),
            held: std::sync::atomic::AtomicBool::new(false),
            hold_below: std::sync::atomic::AtomicU32::new(0),
        })
    }

    fn set(&self, chain: KeyedChain) {
        *self.chain.lock().unwrap() = Arc::new(chain);
    }

    fn move_to(&self, round: u32) {
        *self.chain.lock().unwrap() = Arc::new(chain_in(round));
    }

    fn keyed(&self) -> Arc<KeyedChain> {
        self.chain.lock().unwrap().clone()
    }
}

impl NodeServices for LinkNode {
    fn is_booted(&self) -> bool {
        true
    }
    fn first_synced_ms(&self) -> Option<i64> {
        None
    }
    fn queue_state(&self) -> watch::Receiver<QueueState> {
        self.queue.subscribe()
    }
    fn chain(&self) -> Arc<dyn ChainView> {
        self.keyed()
    }
    fn last_downloaded_block(&self) -> ChainLink {
        let last = self.keyed().last_block();
        ChainLink {
            id: *last.id.as_bytes(),
            previous_block: last.header.previous_block,
            height: last.header.height,
            timestamp: last.header.timestamp,
        }
    }
    fn ping_block(&self, _header: &BlockHeader) -> bool {
        false
    }
    fn ping_block_id(&self, _id: &BlockId, _height: u32, _copy: [u8; 32]) -> bool {
        false
    }
    fn handle_incoming_block(
        &self,
        _block: ChainBlock,
        _from_forger: bool,
        _from: heartwood_p2p::scoring::Source,
        _session: heartwood_p2p::server::seams::SessionId,
    ) {
    }
    fn validator_rank(&self, _name: &str) -> Option<u32> {
        None
    }
    fn already_forged(&self, _height: u32, _name: &str) -> Result<bool, LookupError> {
        Ok(false)
    }
    fn active_validators_next_round(&self) -> Result<Vec<Address>, LookupError> {
        // The validator 8 is the one the next round seats.
        Ok(vec![address(8)])
    }
    fn blocks_for_download(
        &self,
        _from: u32,
        _limit: u32,
        _headers_only: bool,
    ) -> Result<Vec<ListedBlock>, LookupError> {
        Ok(Vec::new())
    }
    fn common_blocks(&self, _: &[BlockId], _: usize) -> Result<Vec<BlockRef>, LookupError> {
        Ok(Vec::new())
    }
    fn pool_size(&self) -> usize {
        0
    }
    fn collate(
        &self,
        _validate: bool,
        _exclude: Vec<TransactionId>,
    ) -> BoxFuture<'_, Result<Collation, NodeUnavailable>> {
        Box::pin(async { Ok(Collation::default()) })
    }
    fn post_transactions(
        &self,
        _transactions: Vec<Vec<u8>>,
    ) -> BoxFuture<'_, Result<Vec<TransactionId>, NodeUnavailable>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn current_round(&self, _now_ms: i64) -> Result<CurrentRound, LookupError> {
        let height = self.keyed().last_block().height();
        let tip = serde_json::Map::from_iter([("height".to_owned(), height.into())]);
        Ok(CurrentRound {
            all_validators: Vec::new(),
            can_forge: true,
            current: 1,
            current_forger: None,
            validators: Vec::new(),
            last_block: LastBlockData::new(tip).unwrap(),
            next_forger: None,
            reward: "0".to_owned(),
            timestamp: 0,
        })
    }
    fn slot_number(&self, _timestamp: Option<i64>, _now_ms: i64) -> i64 {
        5
    }
    fn own_latest(&self, validator: &Address) -> Result<u32, LookupError> {
        // The node's chain: the validator whose account is the byte `n` repeated has its latest
        // block at height `10 n`, the zero account has none, and the account of byte 255 is one
        // the node cannot tell about.
        match validator.as_bytes().first() {
            Some(255) => Err(LookupError("no such validator".to_owned())),
            Some(n) => Ok(u32::from(*n) * 10),
            None => Ok(0),
        }
    }
    fn finality_view(&self, validators: &[Address]) -> Result<FinalityView, LookupError> {
        // The node's chain: a tip at the chain's height with the id of byte 7, the expected
        // `maxHeightPrevoted` 5 and the finalized height 3; the latest blocks are those of
        // `own_latest`, so the account of byte 255 is one the node cannot tell about.
        let others = [Address::from_bytes([200; 32])];
        let asked = if self
            .view_for_others
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            &others[..]
        } else {
            validators
        };
        let own_latest = (asked.iter())
            .map(|validator| {
                self.own_latest(validator).map(|height| OwnLatest {
                    validator: *validator,
                    height,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let tip = self.keyed().last_block().height();
        FinalityView::new(tip, BlockId::from_bytes([7; 32]), 5, 3, own_latest)
            .map_err(|error| LookupError(error.to_string()))
    }
    fn force_wakeup(&self) {
        self.wakeups
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    fn forger_event(&self, event: ForgerEvent) {
        self.events.lock().unwrap().push(event);
    }
    fn forging_held(&self) -> bool {
        self.held.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn holds_after(&self, tip: u32) -> bool {
        let below = self.hold_below.load(std::sync::atomic::Ordering::SeqCst);
        below != 0 && tip + 1 >= below
    }
}

/// Remembers which validators were recorded online and in which round.
#[derive(Default)]
struct Recorded(Mutex<Vec<(Address, u32, String)>>);

impl OnlineSink for Recorded {
    fn set_version(&self, validator: Address, round: u32, version: String) {
        self.0.lock().unwrap().push((validator, round, version));
    }
}

/// A relay: its node, the session, the controllers over them and a clock.
struct Relay {
    node: Arc<LinkNode>,
    session: Arc<AttestationLinks>,
    controllers: Arc<Controllers>,
    status: Arc<StatusServer>,
    clock: Arc<ManualClock>,
    online: Arc<Recorded>,
    scoring: Arc<Scoring>,
    peers: Arc<FakePeers>,
}

impl Relay {
    fn at(round: u32) -> Relay {
        Relay::with(round, P2pOptions::default(), |session| session)
    }

    fn with(
        round: u32,
        options: P2pOptions,
        configure: impl FnOnce(AttestationLinks) -> AttestationLinks,
    ) -> Relay {
        Relay::over(round, options, configure, None)
    }

    /// A relay whose controllers read `side` as their peers.
    fn with_peers(round: u32, side: Arc<dyn PeerSide>) -> Relay {
        Relay::over(round, P2pOptions::default(), |session| session, Some(side))
    }

    fn over(
        round: u32,
        options: P2pOptions,
        configure: impl FnOnce(AttestationLinks) -> AttestationLinks,
        side: Option<Arc<dyn PeerSide>>,
    ) -> Relay {
        start();
        let node = LinkNode::at(round);
        let clock = Arc::new(ManualClock::new(START_MS));
        let online = Arc::new(Recorded::default());
        let session = AttestationLinks::new(node.clone(), clock.clone())
            .with_online(online.clone() as Arc<dyn OnlineSink>);
        let session = Arc::new(configure(session));
        let peers = Arc::new(FakePeers::default());
        let side: Arc<dyn PeerSide> = side.unwrap_or_else(|| peers.clone());
        let status = StatusServer::new(node.clone(), session.clone(), clock.clone());
        let status = Arc::new(status.with_peers(side.clone()));
        let scoring = Arc::new(Scoring::default());
        let controllers = Arc::new(Controllers::new(ControllerParts {
            node: node.clone(),
            peers: side,
            attestation: session.clone(),
            status: status.clone(),
            clock: clock.clone(),
            options: Arc::new(options),
            scoring: scoring.clone(),
            hidden: Arc::new(HiddenPeers::default()),
        }));
        Relay {
            node,
            session,
            controllers,
            status,
            clock,
            online,
            scoring,
            peers,
        }
    }

    /// The socket `number` opened from the forger's address.
    fn open(&self, number: u64) {
        self.session.opened(SessionId(number), FORGER);
    }

    fn close(&self, number: u64) {
        self.session.closed(SessionId(number), FORGER);
    }

    /// A request on socket `number` that proved `key`.
    fn request(&self, number: u64, key: &AnyPublicKey, payload: &[u8]) -> ServerRequest {
        ServerRequest {
            payload: payload.to_vec(),
            ip: FORGER,
            session: SessionId(number),
            from_forger: true,
            node_id: Some(NodeId::of(key).0),
        }
    }

    async fn call(
        &self,
        route: RouteId,
        number: u64,
        key: &AnyPublicKey,
        payload: &[u8],
    ) -> Result<Vec<u8>, ServerRefusal> {
        let request = self.request(number, key, payload);
        self.controllers.handle(route, request).await
    }

    /// The slot route, which any admitted link may call and nothing else guards.
    async fn slot(&self, number: u64, key: &AnyPublicKey) -> Result<Vec<u8>, ServerRefusal> {
        let body = internal::encode(&SlotNumberRequest { timestamp: None });
        self.call(RouteId::GetSlotNumber, number, key, &body).await
    }

    async fn ask(
        &self,
        number: u64,
        key: &AnyPublicKey,
    ) -> Result<AttestationRequest, ServerRefusal> {
        let answer = self
            .call(RouteId::GetAttestationRequest, number, key, b"{}")
            .await?;
        Ok(internal::decode(&answer).expect("the poll's answer reads"))
    }

    async fn post(
        &self,
        number: u64,
        key: &AnyPublicKey,
        attestation: Vec<u8>,
    ) -> Result<Vec<u8>, ServerRefusal> {
        let body = internal::encode(&AttestationPost { attestation });
        self.call(RouteId::PostAttestation, number, key, &body)
            .await
    }

    /// The attestation of validator `index` for `round`, signed by its first consensus key.
    fn attestation(&self, index: u8, round: u32) -> Vec<u8> {
        let identity = self.node.keyed().identity();
        attest(
            &identity,
            address(index),
            round,
            "0.4.2",
            seed_bytes(index, 0),
        )
    }
}

fn refused(result: Result<Vec<u8>, ServerRefusal>) -> (u16, String) {
    let refusal = result.expect_err("the request is refused");
    (refusal.status, refusal.message)
}

// ---------------------------------------------------------------------------------------------
// The forger's protocol version at the next block

/// The relay's milestones: version 1 from the start, version 2 from height 100.
const ACTIVATING: [(u32, u16); 2] = [(1, 1), (100, 2)];
/// A release before that activation: it knows no entry above version 1.
const BEFORE: [(u32, u16); 1] = [(1, 1)];
/// The activation's height.
const ACTIVATION: u32 = 100;

/// The chain of a node whose tip is at `tip`, under the milestones `table`, with validator 0's key.
fn versioned(tip: u32, table: &[(u32, u16)]) -> KeyedChain {
    KeyedChain::at_versions(tip, table).with_seated([0, 2, 4, 6])
}

/// The hello a node that holds `table` states when its tip is at `tip`: the node's own builder.
fn hello_at(tip: u32, table: &[(u32, u16)]) -> Hello {
    let identity = HelloIdentity::new(NodeId([7; 32]), 0, "1.0.0");
    identity
        .local(&KeyedChain::at_versions(tip, table))
        .unwrap()
        .hello
}

impl Relay {
    /// The socket `number` opened, with the forger's accepted hello `hello`.
    fn open_with(&self, number: u64, hello: &Hello) {
        self.open(number);
        self.session.helloed(SessionId(number), hello);
    }

    /// The round, asked on socket `number` by validator 0's first key.
    async fn round(&self, number: u64) -> Result<Vec<u8>, ServerRefusal> {
        let key = key(0, 0);
        self.call(RouteId::GetCurrentRound, number, &key, b"{}")
            .await
    }

    /// The relay's tip is at `tip` under `table`.
    fn tip_at(&self, tip: u32, table: &[(u32, u16)]) {
        self.node.set(versioned(tip, table));
    }
}

#[tokio::test(start_paused = true)]
async fn a_forger_of_the_relays_own_version_is_served_the_round_at_every_tip() {
    let relay = Relay::at(2);
    // The forger of the same release linked when the tip was at 50 and announces the activation.
    relay.open_with(1, &hello_at(50, &ACTIVATING));
    for tip in [50, 98, ACTIVATION - 1, ACTIVATION, ACTIVATION + 50] {
        relay.tip_at(tip, &ACTIVATING);
        assert!(relay.round(1).await.is_ok(), "tip {tip}");
    }
    // A link with no hello on record (a server that judges none) is served.
    relay.open(2);
    assert!(relay.round(2).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn a_forger_that_announces_no_activation_is_refused_from_the_block_before_it() {
    let relay = Relay::at(2);
    // The forger of the previous release, linked at tip 50, states version 1 and nothing after.
    relay.open_with(1, &hello_at(50, &BEFORE));
    for tip in [50, 98] {
        relay.tip_at(tip, &ACTIVATING);
        assert!(
            relay.round(1).await.is_ok(),
            "served at tip {tip}, before the activation"
        );
    }
    for tip in [ACTIVATION - 1, ACTIVATION, ACTIVATION + 50] {
        relay.tip_at(tip, &ACTIVATING);
        let (status, message) = refused(relay.round(1).await);
        assert_eq!(status, 499, "tip {tip}");
        let code = HelloRefusal::IncompatibleProtocol.code();
        assert!(message.starts_with(code), "{message}");
        assert_eq!(message, heartwood_p2p::attestation_links::VERSION_DIFFERS);
    }
    // The refusal is a graceful error: the socket stays, and a link that states the relay's version
    // is served the same routes (the other forging routes have a test each, below).
    relay.open_with(2, &hello_at(50, &ACTIVATING));
    assert_eq!(relay.slot(2, &key(0, 0)).await.unwrap(), b"5");
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_holds_for_an_unknown_activation_refuses_the_round_from_its_height() {
    let relay = Relay::at(2);
    relay.open_with(1, &hello_at(50, &BEFORE));
    // The seats announce an activation at 100 that the relay does not know: it holds below 100.
    relay
        .node
        .hold_below
        .store(100, std::sync::atomic::Ordering::SeqCst);
    for tip in [50, 98] {
        relay.tip_at(tip, &BEFORE);
        assert!(relay.round(1).await.is_ok(), "served at tip {tip}");
    }
    for tip in [99, 100, 150] {
        relay.tip_at(tip, &BEFORE);
        let (status, message) = refused(relay.round(1).await);
        assert_eq!(status, 499, "tip {tip}");
        assert_eq!(
            message,
            heartwood_p2p::attestation_links::HELD_FOR_ACTIVATION
        );
        assert!(!message.contains(HelloRefusal::IncompatibleProtocol.code()));
    }
    // Upgraded: the hold is gone and the round is served again.
    relay
        .node
        .hold_below
        .store(0, std::sync::atomic::Ordering::SeqCst);
    assert!(relay.round(1).await.is_ok());
}

/// A relay whose tip is the block before the activation, with socket 1 held by a forger of the
/// previous release and socket 2 by a forger of the relay's own.
fn relay_with_an_old_and_a_new_forger() -> Relay {
    let relay = Relay::at(2);
    relay.open_with(1, &hello_at(50, &BEFORE));
    relay.open_with(2, &hello_at(50, &ACTIVATING));
    relay.tip_at(ACTIVATION - 1, &ACTIVATING);
    relay
}

fn assert_version_refusal(result: Result<Vec<u8>, ServerRefusal>) {
    let (status, message) = refused(result);
    assert_eq!(status, 499);
    assert_eq!(message, heartwood_p2p::attestation_links::VERSION_DIFFERS);
}

#[tokio::test(start_paused = true)]
async fn the_slot_route_is_refused_to_a_forger_of_another_version() {
    let relay = relay_with_an_old_and_a_new_forger();
    assert_version_refusal(relay.slot(1, &key(0, 0)).await);
    assert_eq!(relay.slot(2, &key(0, 0)).await.unwrap(), b"5");
}

#[tokio::test(start_paused = true)]
async fn the_attestation_poll_is_refused_to_a_forger_of_another_version() {
    let relay = relay_with_an_old_and_a_new_forger();
    let key = key(0, 0);
    assert_version_refusal(
        relay
            .call(RouteId::GetAttestationRequest, 1, &key, b"{}")
            .await,
    );
    assert!(
        relay.ask(2, &key).await.is_ok(),
        "the forger of the relay's version is served"
    );
}

#[tokio::test(start_paused = true)]
async fn an_attestation_is_refused_from_a_forger_of_another_version() {
    let relay = relay_with_an_old_and_a_new_forger();
    let key = key(0, 0);
    assert_version_refusal(relay.post(1, &key, relay.attestation(0, 1)).await);
    assert!(
        relay.post(2, &key, relay.attestation(0, 1)).await.is_ok(),
        "the forger of the relay's version is served"
    );
}

#[tokio::test(start_paused = true)]
async fn the_latest_block_is_refused_to_a_forger_of_another_version() {
    let relay = relay_with_an_old_and_a_new_forger();
    let key = key(0, 0);
    let asked = internal::encode(&OwnLatestRequest {
        validator: Address::from_bytes([3; 32]),
    });
    assert_version_refusal(relay.call(RouteId::GetOwnLatest, 1, &key, &asked).await);
    assert!(
        relay
            .call(RouteId::GetOwnLatest, 2, &key, &asked)
            .await
            .is_ok()
    );
}

#[tokio::test(start_paused = true)]
async fn the_finality_view_is_refused_to_a_forger_of_another_version() {
    let relay = relay_with_an_old_and_a_new_forger();
    let key = key(0, 0);
    let asked = finality_view::encode_request(&FinalityViewRequest::new(Vec::new()).unwrap());
    assert_version_refusal(relay.call(RouteId::GetFinalityView, 1, &key, &asked).await);
    assert!(
        relay
            .call(RouteId::GetFinalityView, 2, &key, &asked)
            .await
            .is_ok()
    );
}

#[tokio::test(start_paused = true)]
async fn the_finality_view_is_answered_to_an_admitted_link_and_to_no_other() {
    let relay = Relay::at(2);
    relay.open(1);
    let key = key(0, 0);
    let account = |byte: u8| Address::from_bytes([byte; 32]);
    let asked = |accounts: &[u8]| {
        let accounts = accounts.iter().map(|byte| account(*byte)).collect();
        finality_view::encode_request(&FinalityViewRequest::new(accounts).unwrap())
    };
    let tip = relay.node.keyed().last_block().height();
    // One entry for each validator asked, in the order asked; a validator with no block has 0.
    let answer = relay
        .call(RouteId::GetFinalityView, 1, &key, &asked(&[3, 0, 9]))
        .await
        .unwrap();
    let view = finality_view::decode_view(&answer).unwrap();
    let expected = [(account(3), 30), (account(0), 0), (account(9), 90)];
    assert_eq!(
        (view.tip_height(), view.tip_id().as_bytes()),
        (tip, &[7; 32])
    );
    assert_eq!(
        (view.expected_max_height_prevoted(), view.finalized_height()),
        (5, 3)
    );
    assert_eq!(view.own_latest().len(), expected.len());
    for (validator, height) in expected {
        assert_eq!(view.own_latest_of(&validator), Some(height));
    }
    assert!(view.answers(&FinalityViewRequest::new(expected.map(|(v, _)| v).to_vec()).unwrap()));
    // No validators asked: the facts of the chain alone.
    let answer = relay
        .call(RouteId::GetFinalityView, 1, &key, &asked(&[]))
        .await
        .unwrap();
    assert!(
        finality_view::decode_view(&answer)
            .unwrap()
            .own_latest()
            .is_empty()
    );
    // A source outside remoteAccess, or a socket without a key, gets no answer.
    let relay = Relay::at(2);
    relay.open(1);
    let mut stranger = relay.request(1, &key, &asked(&[3]));
    stranger.from_forger = false;
    let refusal = relay
        .controllers
        .handle(RouteId::GetFinalityView, stranger)
        .await
        .unwrap_err();
    assert_eq!(
        (refusal.status, refusal.message.as_str()),
        (403, "IP unauthorised on internal route")
    );
    let mut keyless = relay.request(1, &key, &asked(&[3]));
    keyless.node_id = None;
    let refusal = relay
        .controllers
        .handle(RouteId::GetFinalityView, keyless)
        .await
        .unwrap_err();
    assert_eq!(refusal.status, 403);
}

#[tokio::test(start_paused = true)]
async fn a_view_for_other_validators_than_the_ones_asked_is_a_fault_of_the_node() {
    let relay = Relay::at(2);
    relay.open(1);
    let key = key(0, 0);
    let asked = finality_view::encode_request(
        &FinalityViewRequest::new(vec![Address::from_bytes([3; 32])]).unwrap(),
    );
    // A legal answer first, then the same node giving the view of another validator.
    assert!(
        relay
            .call(RouteId::GetFinalityView, 1, &key, &asked)
            .await
            .is_ok()
    );
    relay
        .node
        .view_for_others
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let refusal = relay
        .call(RouteId::GetFinalityView, 1, &key, &asked)
        .await
        .unwrap_err();
    // The status that ends the socket, not the graceful one.
    assert_eq!(refusal.status, 500);
}

#[tokio::test(start_paused = true)]
async fn a_node_that_cannot_give_the_finality_view_answers_a_graceful_error_and_keeps_the_link() {
    let relay = Relay::at(2);
    relay.open(1);
    let key = key(0, 0);
    // The node cannot tell about the account of byte 255.
    let asked = finality_view::encode_request(
        &FinalityViewRequest::new(vec![Address::from_bytes([255; 32])]).unwrap(),
    );
    let refusal = relay
        .call(RouteId::GetFinalityView, 1, &key, &asked)
        .await
        .unwrap_err();
    assert_eq!(
        (refusal.status, refusal.message.as_str()),
        (499, "finality view unavailable")
    );
    // The link is kept: its other routes answer.
    assert_eq!(relay.slot(1, &key).await.unwrap(), b"5");
}

#[tokio::test(start_paused = true)]
async fn a_forger_restarted_on_the_relays_release_is_served_again() {
    let relay = Relay::at(2);
    relay.open_with(1, &hello_at(50, &BEFORE));
    relay.tip_at(ACTIVATION - 1, &ACTIVATING);
    assert!(relay.round(1).await.is_err());
    // The operator restarts the forger on the new release: a new link with a new hello.
    relay.close(1);
    relay.open_with(2, &hello_at(ACTIVATION - 1, &ACTIVATING));
    assert!(relay.round(2).await.is_ok());
    // After the activation a restarted forger states version 2 and nothing after.
    relay.tip_at(ACTIVATION + 20, &ACTIVATING);
    relay.open_with(3, &hello_at(ACTIVATION + 20, &ACTIVATING));
    assert!(relay.round(3).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn the_forger_rule_and_the_peer_rule_read_the_same_versions() {
    const THREE: [(u32, u16); 3] = [(1, 1), (100, 2), (200, 3)];
    let tables: [&[(u32, u16)]; 3] = [&ACTIVATING, &BEFORE, &THREE];
    let relay = Relay::at(2);
    relay.open(1);
    let mut stricter = Vec::new();
    for ours in tables {
        for theirs in tables {
            // The tips around each activation, and some between and beyond them.
            let tips = [
                1, 50, 97, 98, 99, 100, 101, 150, 197, 198, 199, 200, 201, 230,
            ];
            for tip in tips {
                relay.node.set(KeyedChain::at_versions(tip, ours));
                let (local, remote) = (hello_at(tip, ours), hello_at(tip, theirs));
                relay.session.helloed(SessionId(1), &remote);
                let request = relay.request(1, &key(0, 0), b"{}");
                let served = relay.session.serves_round(&request, tip);
                let peer = compatible(&local, &remote);
                if served.is_ok() == peer {
                    continue;
                }
                // They differ only where the peer rule reads equal current versions: at the block
                // before an activation that only one side knows, where the forger is refused.
                assert!(
                    served.is_err() && peer,
                    "tip {tip}: the forger rule is the stricter"
                );
                assert_eq!(local.protocol_version, remote.protocol_version, "tip {tip}");
                stricter.push(tip + 1);
            }
        }
    }
    // The one height where a pair differs is an activation of one table the other lacks.
    stricter.sort_unstable();
    stricter.dedup();
    assert_eq!(stricter, [100, 200]);
    // Tables that are equal never differ.
    for table in tables {
        let (local, remote) = (hello_at(99, table), hello_at(99, table));
        assert!(compatible(&local, &remote));
    }
}

// ---------------------------------------------------------------------------------------------
// Admission

#[tokio::test(start_paused = true)]
async fn the_key_active_for_the_round_and_the_one_pending_for_the_next_are_admitted() {
    let relay = Relay::at(2);
    relay.open(1);
    relay.open(2);
    assert_eq!(relay.slot(1, &key(0, 0)).await.unwrap(), b"5");
    // Validator 0's second key becomes active in round 3: pending in round 2.
    assert_eq!(relay.slot(2, &key(0, 1)).await.unwrap(), b"5");
    assert_eq!(
        relay.session.on_this_node(),
        [address(0)],
        "a validator counts once"
    );
}

#[tokio::test(start_paused = true)]
async fn only_the_links_whose_key_is_active_now_are_counted() {
    let relay = Relay::at(2);
    relay.open(1);
    relay.open(2);
    // A link whose key is only pending signs nothing yet and is not counted.
    assert_eq!(relay.slot(2, &key(0, 1)).await.unwrap(), b"5");
    assert!(relay.session.on_this_node().is_empty());
    // The first key's link is counted while the key is active.
    assert_eq!(relay.slot(1, &key(0, 0)).await.unwrap(), b"5");
    assert_eq!(relay.session.on_this_node(), [address(0)]);
    // Round 4: the first key lapsed and its link made no request since; it is no longer counted,
    // and the second key's link, now active, is.
    relay.node.move_to(4);
    assert_eq!(relay.session.on_this_node(), [address(0)]);
    let alone = Relay::at(2);
    alone.open(1);
    assert_eq!(alone.slot(1, &key(0, 0)).await.unwrap(), b"5");
    alone.node.move_to(4);
    assert!(
        alone.session.on_this_node().is_empty(),
        "a lapsed key's link that only waits is not counted"
    );
}

#[tokio::test(start_paused = true)]
async fn a_valid_key_that_no_validator_registered_is_refused() {
    let relay = Relay::at(2);
    relay.open(1);
    let unexpected = key(100, 0);
    let (status, message) = refused(relay.slot(1, &unexpected).await);
    assert_eq!(
        (status, message.as_str()),
        (403, "Key unauthorised on internal route")
    );
    assert!(!relay.session.is_attached());
}

#[tokio::test(start_paused = true)]
async fn emit_event_dispatches_the_four_forger_events_and_refuses_any_other_gracefully() {
    let relay = Relay::at(2);
    relay.open(1);
    let key = key(0, 0);
    let names = [
        "forger.started",
        "forger.failed",
        "block.forged",
        "transaction.forged",
    ];
    for name in names {
        let payload = internal::encode(&internal::EmitEvent {
            event: name.into(),
            body: serde_json::json!({"id": name}),
        });
        let answer = relay
            .call(RouteId::EmitEvent, 1, &key, &payload)
            .await
            .unwrap();
        assert_eq!(answer, b"true");
    }
    let body = |name: &str| serde_json::json!({"id": name});
    assert_eq!(
        *relay.node.events.lock().unwrap(),
        [
            ForgerEvent::Started(body(names[0])),
            ForgerEvent::Failed(body(names[1])),
            ForgerEvent::BlockForged(body(names[2])),
            ForgerEvent::TransactionForged(body(names[3])),
        ]
    );
    // Another name: a graceful error (499, the socket kept, never a ban), not dispatched.
    let payload = internal::encode(&internal::EmitEvent {
        event: "block.applied".into(),
        body: serde_json::json!({}),
    });
    let (status, _) = refused(relay.call(RouteId::EmitEvent, 1, &key, &payload).await);
    assert_eq!(status, 499);
    assert_eq!(relay.node.events.lock().unwrap().len(), 4);
}

#[tokio::test(start_paused = true)]
async fn the_slot_and_the_wake_up_answer_an_admitted_link() {
    let relay = Relay::at(2);
    relay.open(1);
    let key = key(0, 0);
    // The slot of a timestamp, or of now.
    let asked = |timestamp| internal::encode(&SlotNumberRequest { timestamp });
    let answer = relay
        .call(RouteId::GetSlotNumber, 1, &key, &asked(Some(17)))
        .await
        .unwrap();
    assert_eq!(answer, b"5");
    let answer = relay
        .call(RouteId::SyncBlockchain, 1, &key, b"{}")
        .await
        .unwrap();
    assert_eq!(
        (
            answer.as_slice(),
            relay.node.wakeups.load(std::sync::atomic::Ordering::SeqCst)
        ),
        (&b"true"[..], 1)
    );
}

#[tokio::test(start_paused = true)]
async fn the_network_state_route_answers_a_held_relay_as_below_the_minimum_of_validators() {
    // A reach of none: the count of the validators found never holds the forgers back here, so
    // the status the route answers is the hold's alone.
    let options = P2pOptions {
        minimum_validator_reach: Some(0),
        ..P2pOptions::default()
    };
    let relay = Relay::with(2, options, |session| session);
    relay.open(1);
    let key = key(0, 0);
    let body = internal::encode(&NetworkStateRequest { log: false });
    let ask = || async {
        let answer = relay.call(RouteId::GetNetworkState, 1, &key, &body).await;
        internal::decode::<NetworkState>(&answer.expect("an answer")).expect("a network state")
    };
    let open = ask().await;
    assert_eq!(open.status, NetworkStateStatus::Default);
    assert!(!open.quorum_details.validators.no_response.is_empty());
    // Below the anchor: the forgers read the state as below the minimum, with no quorum details.
    relay
        .node
        .held
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let held = ask().await;
    assert_eq!(held.status, NetworkStateStatus::BelowMinimumValidators);
    assert_eq!(held.quorum_details, QuorumDetails::default());
    assert_eq!(held.node_height, open.node_height);
    // The anchored block applied: the hold ends.
    relay
        .node
        .held
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(ask().await, open);
}

#[tokio::test(start_paused = true)]
async fn the_latest_block_of_a_validator_is_answered_to_an_admitted_link_and_to_no_other() {
    let relay = Relay::at(2);
    relay.open(1);
    let key = key(0, 0);
    let asked = |byte: u8| {
        internal::encode(&OwnLatestRequest {
            validator: Address::from_bytes([byte; 32]),
        })
    };
    let answer = relay
        .call(RouteId::GetOwnLatest, 1, &key, &asked(3))
        .await
        .unwrap();
    assert_eq!(
        internal::decode::<OwnLatest>(&answer).unwrap(),
        OwnLatest {
            validator: Address::from_bytes([3; 32]),
            height: 30
        }
    );
    // A validator with no block on the chain has height 0.
    let answer = relay
        .call(RouteId::GetOwnLatest, 1, &key, &asked(0))
        .await
        .unwrap();
    assert_eq!(internal::decode::<OwnLatest>(&answer).unwrap().height, 0);
    // The node cannot tell about the account of byte 255: an internal error, not a height.
    let refusal = relay
        .call(RouteId::GetOwnLatest, 1, &key, &asked(255))
        .await
        .unwrap_err();
    assert_eq!(refusal.status, 500);
    // A source outside remoteAccess, or a socket without a key, gets no answer (on a relay that
    // holds no link of its own yet: a link once admitted is only re-judged).
    let relay = Relay::at(2);
    relay.open(1);
    let mut stranger = relay.request(1, &key, &asked(3));
    stranger.from_forger = false;
    let refusal = relay
        .controllers
        .handle(RouteId::GetOwnLatest, stranger)
        .await
        .unwrap_err();
    assert_eq!(
        (refusal.status, refusal.message.as_str()),
        (403, "IP unauthorised on internal route")
    );
    let mut keyless = relay.request(1, &key, &asked(3));
    keyless.node_id = None;
    let refusal = relay
        .controllers
        .handle(RouteId::GetOwnLatest, keyless)
        .await
        .unwrap_err();
    assert_eq!(refusal.status, 403);
}

#[test]
fn remote_access_entries_that_admit_no_forger_are_warned_of_at_start() {
    use heartwood_p2p::server::controllers::remote_access_warnings;
    let with = |entries: &[&str]| P2pOptions {
        remote_access: entries.iter().map(|entry| (*entry).to_owned()).collect(),
        ..P2pOptions::default()
    };
    assert!(remote_access_warnings(&with(&["127.0.0.1", "::1"])).is_empty());
    // A prefix entry matches no source; with no exact address left, no forger is admitted.
    let warnings = remote_access_warnings(&with(&["127.0.0.1", "10.0.0.0/8"]));
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("10.0.0.0/8"));
    assert_eq!(remote_access_warnings(&with(&["10.0.0.0/8"])).len(), 2);
    assert_eq!(remote_access_warnings(&with(&[])).len(), 1);
    let exact = heartwood_p2p::ServerOptions::from_p2p(&with(&["10.0.0.0/8"]));
    assert!(exact.remote_access.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_key_the_state_replaced_is_refused_as_not_in_force() {
    // In round 3 validator 0's first key was replaced a round ago and its second key is active.
    let relay = Relay::at(3);
    relay.open(1);
    relay.open(2);
    let (status, message) = refused(relay.slot(1, &key(0, 0)).await);
    assert_eq!(
        (status, message.as_str()),
        (403, "Consensus key not in force")
    );
    assert_eq!(relay.slot(2, &key(0, 1)).await.unwrap(), b"5");
    // A round later the old key is no longer one the state remembers as recent: unknown.
    relay.node.move_to(4);
    relay.open(3);
    let (status, message) = refused(relay.slot(3, &key(0, 0)).await);
    assert_eq!(
        (status, message.as_str()),
        (403, "Key unauthorised on internal route")
    );
}

#[tokio::test(start_paused = true)]
async fn a_source_outside_remote_access_or_a_socket_without_a_key_gets_no_internal_route() {
    let relay = Relay::at(2);
    relay.open(1);
    let body = internal::encode(&SlotNumberRequest { timestamp: None });
    let mut stranger = relay.request(1, &key(0, 0), &body);
    stranger.from_forger = false;
    let refusal = relay
        .controllers
        .handle(RouteId::GetSlotNumber, stranger)
        .await
        .unwrap_err();
    assert_eq!(
        (refusal.status, refusal.message.as_str()),
        (403, "IP unauthorised on internal route")
    );
    let mut keyless = relay.request(1, &key(0, 0), &body);
    keyless.node_id = None;
    let refusal = relay
        .controllers
        .handle(RouteId::GetSlotNumber, keyless)
        .await
        .unwrap_err();
    assert_eq!(refusal.status, 403);
    assert!(!relay.session.is_attached());
}

/// The warnings a relay writes on this thread while the guard is held.
#[derive(Clone, Default)]
struct Warnings(Arc<Mutex<Vec<u8>>>);

impl io::Write for Warnings {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Warnings {
    type Writer = Warnings;

    fn make_writer(&'a self) -> Warnings {
        self.clone()
    }
}

impl Warnings {
    /// Collect the warnings and errors this thread logs until the guard is dropped.
    fn collect() -> (Warnings, tracing::subscriber::DefaultGuard) {
        Warnings::collect_at(tracing::Level::WARN)
    }

    /// Collect the lines at `level` and above this thread logs until the guard is dropped.
    fn collect_at(level: tracing::Level) -> (Warnings, tracing::subscriber::DefaultGuard) {
        let lines = Warnings::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(lines.clone())
            .with_ansi(false)
            .without_time()
            .with_max_level(level)
            .finish();
        (lines, tracing::subscriber::set_default(subscriber))
    }

    /// How many lines hold `text`.
    fn count(&self, text: &str) -> usize {
        let bytes = self.0.lock().unwrap().clone();
        let lines = String::from_utf8(bytes).expect("the lines are text");
        lines.lines().filter(|line| line.contains(text)).count()
    }

    /// The lines of the refusals of a forger link, one text each.
    fn refusals(&self) -> Vec<String> {
        let bytes = self.0.lock().unwrap().clone();
        String::from_utf8(bytes)
            .expect("the lines are text")
            .lines()
            .filter(|line| line.contains("A forger link from"))
            .map(str::to_owned)
            .collect()
    }
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_hosts_validators_logs_one_line_when_it_refuses_a_key_that_is_not_theirs() {
    let (warnings, _guard) = Warnings::collect();
    let relay = Relay::with(2, P2pOptions::default(), |session| {
        session.hosting(vec![address(0), address(2)])
    });
    relay.open(1);
    relay.open(2);
    assert!(relay.slot(1, &key(2, 0)).await.is_ok());
    assert!(
        warnings.refusals().is_empty(),
        "an admitted link logs no refusal"
    );
    // Validator 4 is seated and registered but not hosted here.
    assert_eq!(refused(relay.slot(2, &key(4, 0)).await).0, 403);
    let lines = warnings.refusals();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("WARN"), "{}", lines[0]);
    assert!(lines[0].contains(&FORGER.to_string()), "{}", lines[0]);
    assert!(
        lines[0].contains("was refused: the key is not one of the validators this relay hosts"),
        "{}",
        lines[0]
    );
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_hosts_nothing_logs_one_line_for_a_key_no_validator_registered() {
    let (warnings, _guard) = Warnings::collect();
    let relay = Relay::at(2);
    relay.open(1);
    assert_eq!(refused(relay.slot(1, &key(100, 0)).await).0, 403);
    let lines = warnings.refusals();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("was refused: the key is not the consensus key of a registered validator that has not resigned for good"),
        "{}",
        lines[0]
    );
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_does_not_know_its_validators_admits_a_registered_validator_no_round_seats() {
    let (warnings, _guard) = Warnings::collect();
    let relay = Relay::at(2);
    relay.open(1);
    // Validator 10 is registered; neither this round nor the next seats it.
    assert!(
        !relay
            .node
            .keyed()
            .active_validators()
            .contains(&address(10))
    );
    assert_eq!(relay.slot(1, &key(10, 0)).await.unwrap(), b"5");
    assert_eq!(relay.session.on_this_node(), [address(10)]);
    assert!(warnings.refusals().is_empty(), "{:?}", warnings.refusals());
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_does_not_know_its_validators_refuses_one_that_resigned_for_good_and_a_stranger()
 {
    let (warnings, _guard) = Warnings::collect();
    let relay = Relay::at(2);
    relay.open(1);
    relay.open(2);
    for (number, key) in [(1, key(12, 0)), (2, key(100, 0))] {
        let (status, message) = refused(relay.slot(number, &key).await);
        assert_eq!(
            (status, message.as_str()),
            (403, "Key unauthorised on internal route")
        );
    }
    assert!(relay.session.on_this_node().is_empty());
    let lines = warnings.refusals();
    assert_eq!(lines.len(), 2, "{lines:?}");
    for line in &lines {
        assert!(
            line.contains("registered validator that has not resigned for good"),
            "{line}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_registered_validator_that_no_round_seats_is_judged_again_at_every_request() {
    // In round 3 validator 10's first key was replaced a round ago and its second key is active.
    let relay = Relay::at(3);
    relay.open(1);
    relay.open(2);
    let (status, message) = refused(relay.slot(1, &key(10, 0)).await);
    assert_eq!(
        (status, message.as_str()),
        (403, "Consensus key not in force")
    );
    assert_eq!(relay.slot(2, &key(10, 1)).await.unwrap(), b"5");
    // The link of the second key, held in round 3, is judged again when the round moves on and
    // its key is replaced in round 4.
    relay
        .node
        .set(chain_in(4).with_key(address(10), 4, key(10, 2)));
    let (status, message) = refused(relay.slot(2, &key(10, 1)).await);
    assert_eq!(
        (status, message.as_str()),
        (403, "Consensus key not in force")
    );
}

#[tokio::test(start_paused = true)]
async fn a_relay_logs_one_line_for_a_key_the_state_replaced_and_one_for_an_address_it_does_not_admit()
 {
    let (warnings, _guard) = Warnings::collect();
    // In round 3 validator 0's first key was replaced a round ago.
    let relay = Relay::at(3);
    relay.open(1);
    assert_eq!(refused(relay.slot(1, &key(0, 0)).await).0, 403);
    let lines = warnings.refusals();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains(
            "was refused: the key is neither active for this round nor pending for the next"
        ),
        "{}",
        lines[0]
    );
    let body = internal::encode(&SlotNumberRequest { timestamp: None });
    let mut stranger = relay.request(1, &key(0, 1), &body);
    stranger.from_forger = false;
    relay
        .controllers
        .handle(RouteId::GetSlotNumber, stranger)
        .await
        .unwrap_err();
    let lines = warnings.refusals();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[1].contains("was refused: the source address is not in remoteAccess"),
        "{}",
        lines[1]
    );
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_knows_its_validators_admits_only_theirs() {
    let relay = Relay::with(2, P2pOptions::default(), |session| {
        session.hosting(vec![address(0), address(2)])
    });
    relay.open(1);
    relay.open(2);
    relay.open(3);
    assert!(relay.slot(1, &key(2, 0)).await.is_ok());
    // Validator 4 is seated and registered but not hosted here; validator 8 is neither.
    assert_eq!(refused(relay.slot(2, &key(4, 0)).await).0, 403);
    assert_eq!(refused(relay.slot(3, &key(8, 0)).await).0, 403);
    assert_eq!(relay.session.on_this_node(), [address(2)]);
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_does_not_know_its_validators_admits_those_the_next_round_seats() {
    let relay = Relay::at(2);
    relay.open(1);
    relay.open(2);
    // Validator 8 is registered, not seated now, and seated by the next round.
    assert!(relay.slot(1, &key(8, 0)).await.is_ok());
    assert!(relay.slot(2, &key(6, 0)).await.is_ok());
    assert_eq!(relay.session.on_this_node(), [address(8), address(6)]);
}

#[tokio::test(start_paused = true)]
async fn the_forgers_routes_are_counted_per_link_not_per_address() {
    let options = P2pOptions {
        rate_limit: 5,
        ..P2pOptions::default()
    };
    let relay = Relay::with(2, options, |session| session);
    relay.open(1);
    relay.open(2);
    for _ in 0..5 {
        assert!(relay.slot(1, &key(0, 0)).await.is_ok());
    }
    let (status, message) = refused(relay.slot(1, &key(0, 0)).await);
    assert_eq!((status, message.as_str()), (429, "Rate limit exceeded"));
    // Another link from the same address has its own count.
    assert!(relay.slot(2, &key(2, 0)).await.is_ok());
    // The window is a second.
    relay.clock.advance(1_000);
    assert!(relay.slot(1, &key(0, 0)).await.is_ok());
}

// ---------------------------------------------------------------------------------------------
// Links: one per consensus key, replaced only by a newer authenticated link, gone with the socket

#[tokio::test(start_paused = true)]
async fn a_forger_with_several_keys_has_one_link_per_key() {
    let relay = Relay::at(2);
    for number in 1..=3 {
        relay.open(number);
    }
    for (number, index) in [(1, 0), (2, 2), (3, 4)] {
        assert!(relay.slot(number, &key(index, 0)).await.is_ok());
    }
    assert_eq!(
        relay.session.on_this_node(),
        [address(0), address(2), address(4)]
    );
    assert_eq!(relay.session.attested(), relay.session.on_this_node());
    relay.close(2);
    assert_eq!(relay.session.on_this_node(), [address(0), address(4)]);
}

#[tokio::test(start_paused = true)]
async fn a_newer_link_of_a_key_replaces_the_older_and_is_asked_again() {
    let relay = Relay::at(2);
    relay.open(1);
    assert_eq!(
        relay.ask(1, &key(2, 0)).await.unwrap(),
        AttestationRequest::Round(2)
    );
    // The same key on a newer socket: the older socket's close, which comes later, takes nothing.
    relay.open(2);
    assert_eq!(
        relay.ask(2, &key(2, 0)).await.unwrap(),
        AttestationRequest::Round(2)
    );
    relay.close(1);
    assert_eq!(relay.session.on_this_node(), [address(2)]);
    // The replaced socket no longer holds the link: its poll ends at once with nothing to ask.
    let started = Instant::now();
    assert_eq!(
        relay.ask(1, &key(2, 0)).await.unwrap(),
        AttestationRequest::Idle
    );
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn an_older_socket_that_is_not_gone_yet_takes_the_link_back_from_no_one() {
    let relay = Relay::at(2);
    relay.open(1);
    relay.open(2);
    // The newer socket holds the key's link first; the older one, still open on the relay's books
    // for a moment, asks for it.
    assert!(relay.slot(2, &key(2, 0)).await.is_ok());
    let (status, message) = refused(relay.slot(1, &key(2, 0)).await);
    assert_eq!(
        (status, message.as_str()),
        (403, "A newer link of this key holds the link")
    );
    assert_eq!(
        relay.ask(2, &key(2, 0)).await.unwrap(),
        AttestationRequest::Round(2)
    );
    assert_eq!(relay.session.on_this_node(), [address(2)]);
}

#[tokio::test(start_paused = true)]
async fn a_request_on_a_socket_that_has_closed_attaches_no_link() {
    let relay = Relay::at(2);
    relay.open(1);
    relay.close(1);
    assert!(relay.slot(1, &key(0, 0)).await.is_ok());
    assert!(!relay.session.is_attached());
}

// ---------------------------------------------------------------------------------------------
// Attestation requests: once a round from each link whose key is active

#[tokio::test(start_paused = true)]
async fn a_link_is_asked_once_a_round_and_the_poll_holds_between() {
    let relay = Arc::new(Relay::at(2));
    relay.open(1);
    let k = key(2, 0);
    assert_eq!(
        relay.ask(1, &k).await.unwrap(),
        AttestationRequest::Round(2)
    );
    // The next poll holds for the round: it ends with nothing after the hold.
    let started = Instant::now();
    assert_eq!(relay.ask(1, &k).await.unwrap(), AttestationRequest::Idle);
    assert_eq!(started.elapsed(), Duration::from_secs(10));
    // And a poll in the middle of a round gets the next round as soon as it starts.
    let polling = Arc::clone(&relay);
    let poll = tokio::spawn(async move { polling.ask(1, &key(2, 0)).await });
    sleep(Duration::from_secs(3)).await;
    relay.node.move_to(3);
    let answer = poll.await.unwrap().unwrap();
    assert_eq!(answer, AttestationRequest::Round(3));
    assert!(started.elapsed() < Duration::from_secs(14));
}

#[tokio::test(start_paused = true)]
async fn a_link_with_a_pending_key_is_not_asked_until_the_key_is_active() {
    let relay = Arc::new(Relay::at(2));
    relay.open(1);
    let polling = Arc::clone(&relay);
    let poll = tokio::spawn(async move { polling.ask(1, &key(0, 1)).await });
    sleep(Duration::from_secs(4)).await;
    assert!(
        !poll.is_finished(),
        "round 2 is no round for a key that is pending in it"
    );
    relay.node.move_to(3);
    assert_eq!(poll.await.unwrap().unwrap(), AttestationRequest::Round(3));
    // The key was admitted all along, so it is still the validator's one link.
    assert_eq!(relay.session.on_this_node(), [address(0)]);
}

#[tokio::test(start_paused = true)]
async fn a_link_whose_key_is_replaced_at_the_round_start_is_refused_in_its_poll() {
    let relay = Arc::new(Relay::at(2));
    relay.open(1);
    let k = key(0, 0);
    assert_eq!(
        relay.ask(1, &k).await.unwrap(),
        AttestationRequest::Round(2)
    );
    let polling = Arc::clone(&relay);
    let poll = tokio::spawn(async move { polling.ask(1, &key(0, 0)).await });
    sleep(Duration::from_secs(2)).await;
    // Round 4: validator 0's second key is active and its first was replaced a round before.
    relay.node.move_to(4);
    let refusal = poll.await.unwrap().unwrap_err();
    assert_eq!(
        (refusal.status, refusal.message.as_str()),
        (403, "Consensus key not in force")
    );
}

// ---------------------------------------------------------------------------------------------
// Posted attestations

#[tokio::test(start_paused = true)]
async fn what_a_link_posts_is_kept_recorded_and_served_in_the_status_reply() {
    let relay = Relay::at(2);
    relay.open(1);
    let k = key(2, 0);
    assert_eq!(
        relay.ask(1, &k).await.unwrap(),
        AttestationRequest::Round(2)
    );
    let object = relay.attestation(2, 2);
    assert_eq!(relay.post(1, &k, object.clone()).await.unwrap(), b"true");
    assert_eq!(relay.session.store().len(), 1);
    let recorded = relay.online.0.lock().unwrap().clone();
    assert_eq!(recorded, [(address(2), 2, "0.4.2".to_owned())]);
    let reply = get_status_decode_response(&relay.status.get_status().await.unwrap()).unwrap();
    assert_eq!(reply.attestations, [object]);
    // The same object again changes nothing and is recorded once.
    assert_eq!(
        relay.post(1, &k, relay.attestation(2, 2)).await.unwrap(),
        b"true"
    );
    assert_eq!(relay.online.0.lock().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn the_link_of_a_validator_no_round_seats_attests_and_is_served_in_the_status_reply() {
    let relay = Relay::at(2);
    relay.open(1);
    let k = key(10, 0);
    assert_eq!(
        relay.ask(1, &k).await.unwrap(),
        AttestationRequest::Round(2)
    );
    let object = relay.attestation(10, 2);
    assert_eq!(relay.post(1, &k, object.clone()).await.unwrap(), b"true");
    assert_eq!(relay.session.store().len(), 1);
    let recorded = relay.online.0.lock().unwrap().clone();
    assert_eq!(recorded, [(address(10), 2, "0.4.2".to_owned())]);
    let reply = get_status_decode_response(&relay.status.get_status().await.unwrap()).unwrap();
    assert_eq!(reply.attestations, [object]);
}

#[tokio::test(start_paused = true)]
async fn the_status_reply_does_not_wait_for_a_signature() {
    let relay = Relay::at(2);
    let started = Instant::now();
    let reply = get_status_decode_response(&relay.status.get_status().await.unwrap()).unwrap();
    assert!(reply.attestations.is_empty());
    assert_eq!(started.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn a_link_posts_for_its_own_validator_only() {
    let relay = Relay::at(2);
    relay.open(1);
    // Validator 4's real attestation, posted on validator 2's link: refused before any signature
    // is looked at, and the socket stays.
    let other = relay.attestation(4, 2);
    let (status, message) = refused(relay.post(1, &key(2, 0), other).await);
    assert_eq!(status, 499);
    assert!(message.contains("another validator"), "{message}");
    assert!(relay.session.store().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_link_whose_key_is_pending_posts_nothing() {
    let relay = Relay::at(2);
    relay.open(1);
    // Validator 0's second key is pending in round 2: it signs from round 3.
    let (status, message) = refused(relay.post(1, &key(0, 1), relay.attestation(0, 2)).await);
    assert_eq!(status, 499);
    assert!(message.contains("pending"), "{message}");
    assert!(relay.session.store().is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_attestation_outside_its_window_is_answered_and_not_kept() {
    // Round 5: an attestation of round 2 is more than a round old.
    let relay = Relay::at(2);
    relay.open(1);
    let old = relay.attestation(2, 2);
    relay.node.move_to(5);
    let (status, message) = refused(relay.post(1, &key(2, 0), old).await);
    assert_eq!(status, 499);
    assert!(message.contains("OutsideWindow"), "{message}");
    assert!(relay.session.store().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_cut_attestation_object_is_bad_attestation() {
    let relay = Relay::at(2);
    relay.open(1);
    let mut cut = relay.attestation(2, 2);
    cut.truncate(100);
    let (status, message) = refused(relay.post(1, &key(2, 0), cut).await);
    assert_eq!((status, message.as_str()), (400, "bad_attestation"));
}

#[tokio::test(start_paused = true)]
async fn the_session_keeps_into_the_store_it_is_given() {
    start();
    let store = AttestationStore::new();
    let held = store.clone();
    let relay = Relay::with(2, P2pOptions::default(), move |session| {
        session.with_store(store)
    });
    relay.open(1);
    relay
        .post(1, &key(2, 0), relay.attestation(2, 2))
        .await
        .unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(relay.status.store().len(), 1);
}

// ---------------------------------------------------------------------------------------------
// Over wss://

fn identity_of(seed: mldsa::MlDsaSeed) -> NodeIdentity {
    NodeIdentity::new(Arc::new(seed))
}

fn relay_identity() -> NodeIdentity {
    identity_of(mldsa::MlDsaSeed::from_bytes(Zeroizing::new([1; 32])))
}

/// A relay speaking `wss://` with its node key, over the controllers of `relay`.
async fn serve(relay: &Relay) -> Arc<P2pServer> {
    let tls = TlsProfile::server(&relay_identity(), Arc::new(AnyNode)).expect("server config");
    serve_over(relay, Wire::without_hello(Arc::new(tls))).await
}

/// A relay over `wire`.
async fn serve_over(relay: &Relay, wire: Wire) -> Arc<P2pServer> {
    let parts = ServerParts {
        options: options(),
        node: relay.node.clone(),
        peers: relay.peers.clone() as Arc<dyn PeerSide>,
        handlers: relay.controllers.clone(),
        events: relay.session.clone(),
        scoring: relay.scoring.clone(),
    };
    let server = P2pServer::bind_wire_with_clock(parts, relay.clock.clone(), wire).await;
    Arc::new(server.expect("the server binds"))
}

/// A dial from `ip` over TLS to `server`, the client holding `client` and pinned to the relay.
fn dial_from(server: &Arc<P2pServer>, ip: IpAddr, client: &NodeIdentity) -> Dial {
    let pinned = TlsProfile::client_pinned(client, relay_identity().node_id());
    let config: Arc<ClientConfig> = Arc::new(pinned.expect("client configuration"));
    let server = Arc::clone(server);
    Arc::new(move |_| {
        let (near, served) = tokio::io::duplex(64 * 1024 * 1024);
        server.accept(Box::new(served), ip);
        let config = Arc::clone(&config);
        Box::pin(async move {
            let (stream, _) = tls::connect(config, near, LIMIT)
                .await
                .map_err(io::Error::other)?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    })
}

async fn session_from(
    server: &Arc<P2pServer>,
    ip: IpAddr,
    client: &NodeIdentity,
) -> Result<Session, SessionError> {
    let options = ConnectOptions {
        retries: 0,
        ..ConnectOptions::default()
    };
    let address = SocketAddr::new(peer(1), 4002);
    let hook = Arc::new(|_: SessionError| {});
    let (session, connected) =
        Session::connect(address, options, hook, dial_from(server, ip, client));
    connected.await.map(|()| session)
}

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

async fn call(session: &Session, route: RouteId, body: Vec<u8>) -> Result<Vec<u8>, SessionError> {
    session.request(route, body, ms(30_000), 0).await
}

#[tokio::test(start_paused = true)]
async fn a_forger_links_with_each_of_its_keys_and_each_link_attests() {
    let relay = Relay::at(2);
    let server = serve(&relay).await;
    let mut links = Vec::new();
    for index in [0u8, 2, 4] {
        let forger = identity_of(seed(index, 0));
        let session = session_from(&server, FORGER, &forger)
            .await
            .expect("the link");
        links.push((index, session));
    }
    for (index, session) in &links {
        let answer = call(session, RouteId::GetAttestationRequest, b"{}".to_vec())
            .await
            .expect("the poll answers");
        assert_eq!(
            internal::decode::<AttestationRequest>(&answer),
            Ok(AttestationRequest::Round(2))
        );
        let post = AttestationPost {
            attestation: relay.attestation(*index, 2),
        };
        let posted = call(session, RouteId::PostAttestation, internal::encode(&post)).await;
        assert_eq!(posted.expect("the post is taken"), b"true");
    }
    assert_eq!(
        relay.session.on_this_node(),
        [address(0), address(2), address(4)]
    );
    // A plain peer (a node key of its own, another address) reads the three in the status reply.
    let node_key = identity_of(mldsa::MlDsaSeed::from_bytes(Zeroizing::new([200; 32])));
    let peer_session = session_from(&server, peer(2), &node_key)
        .await
        .expect("the peer");
    let reply = call(&peer_session, RouteId::GetStatus, status_request(VERSION))
        .await
        .expect("the status");
    let reply = get_status_decode_response(&reply).unwrap();
    assert_eq!(reply.attestations.len(), 3);
}

#[tokio::test(start_paused = true)]
async fn a_forger_of_a_validator_no_round_seats_links_over_tls_and_attests() {
    let relay = Relay::at(2);
    let server = serve(&relay).await;
    // Validator 10 is registered and no round seats it; a validator that resigned for good is
    // refused the route.
    let waiting = session_from(&server, FORGER, &identity_of(seed(10, 0)))
        .await
        .expect("the link");
    let answer = call(&waiting, RouteId::GetAttestationRequest, b"{}".to_vec())
        .await
        .expect("the poll answers");
    assert_eq!(
        internal::decode::<AttestationRequest>(&answer),
        Ok(AttestationRequest::Round(2))
    );
    let post = AttestationPost {
        attestation: relay.attestation(10, 2),
    };
    let posted = call(&waiting, RouteId::PostAttestation, internal::encode(&post)).await;
    assert_eq!(posted.expect("the post is taken"), b"true");
    assert_eq!(relay.session.on_this_node(), [address(10)]);
    let gone = session_from(&server, FORGER, &identity_of(seed(12, 0)))
        .await
        .expect("the TLS link opens");
    let body = internal::encode(&SlotNumberRequest { timestamp: None });
    assert!(call(&gone, RouteId::GetSlotNumber, body).await.is_err());
    assert_eq!(relay.session.on_this_node(), [address(10)]);
}

#[tokio::test(start_paused = true)]
async fn a_registered_key_of_a_validator_no_round_seats_from_outside_remote_access_gets_no_route() {
    let relay = Relay::at(2);
    let server = serve(&relay).await;
    let session = session_from(&server, peer(4), &identity_of(seed(10, 0)))
        .await
        .expect("the TLS link opens");
    let body = internal::encode(&SlotNumberRequest { timestamp: None });
    assert!(call(&session, RouteId::GetSlotNumber, body).await.is_err());
    assert!(!relay.session.is_attached());
}

#[tokio::test(start_paused = true)]
async fn a_valid_key_that_is_nobody_s_gets_no_internal_route_over_tls() {
    let relay = Relay::at(2);
    let server = serve(&relay).await;
    let stranger = identity_of(seed(100, 0));
    let session = session_from(&server, FORGER, &stranger)
        .await
        .expect("the TLS link opens");
    let body = internal::encode(&SlotNumberRequest { timestamp: None });
    assert!(
        call(&session, RouteId::GetSlotNumber, body.clone())
            .await
            .is_err()
    );
    assert!(!relay.session.is_attached());
    // The same stranger from another address is no forger at all.
    let other = session_from(&server, peer(3), &stranger)
        .await
        .expect("the TLS link opens");
    assert!(call(&other, RouteId::GetSlotNumber, body).await.is_err());
}

#[tokio::test(start_paused = true)]
async fn a_registered_key_from_an_address_outside_remote_access_gets_no_internal_route() {
    let relay = Relay::at(2);
    let server = serve(&relay).await;
    let key_holder = identity_of(seed(0, 0));
    let session = session_from(&server, peer(4), &key_holder)
        .await
        .expect("the TLS link opens");
    let body = internal::encode(&SlotNumberRequest { timestamp: None });
    assert!(call(&session, RouteId::GetSlotNumber, body).await.is_err());
    assert!(!relay.session.is_attached());
}

#[tokio::test(start_paused = true)]
async fn a_link_that_loses_its_key_at_the_round_start_is_closed() {
    let relay = Relay::at(2);
    let server = serve(&relay).await;
    let forger = identity_of(seed(0, 0));
    let session = session_from(&server, FORGER, &forger)
        .await
        .expect("the link");
    let first = call(&session, RouteId::GetAttestationRequest, b"{}".to_vec())
        .await
        .unwrap();
    assert_eq!(
        internal::decode::<AttestationRequest>(&first),
        Ok(AttestationRequest::Round(2))
    );
    let waiting = session.clone();
    let poll = tokio::spawn(async move {
        call(&waiting, RouteId::GetAttestationRequest, b"{}".to_vec()).await
    });
    sleep(Duration::from_secs(2)).await;
    relay.node.move_to(4);
    assert!(poll.await.unwrap().is_err(), "the poll ends in the refusal");
    sleep(Duration::from_secs(1)).await;
    assert!(!session.is_ready(), "the socket is closed");
    assert!(!relay.session.is_attached());
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_never_finishes_its_handshake_evicts_no_link() {
    let relay = Relay::at(2);
    let server = serve(&relay).await;
    let forger = identity_of(seed(2, 0));
    let session = session_from(&server, FORGER, &forger)
        .await
        .expect("the link");
    let body = internal::encode(&SlotNumberRequest { timestamp: None });
    assert_eq!(
        call(&session, RouteId::GetSlotNumber, body.clone())
            .await
            .unwrap(),
        b"5"
    );
    // A process at the forger's address opens a socket and says nothing.
    let (silent, served) = tokio::io::duplex(1024);
    server.accept(Box::new(served), FORGER);
    sleep(Duration::from_secs(5)).await;
    assert_eq!(
        call(&session, RouteId::GetSlotNumber, body).await.unwrap(),
        b"5"
    );
    assert_eq!(relay.session.on_this_node(), [address(2)]);
    drop(silent);
}

#[tokio::test(start_paused = true)]
async fn a_newer_link_of_the_same_key_takes_over_after_its_own_handshake() {
    let relay = Relay::at(2);
    let server = serve(&relay).await;
    let forger = identity_of(seed(2, 0));
    let older = session_from(&server, FORGER, &forger)
        .await
        .expect("the first link");
    let first = call(&older, RouteId::GetAttestationRequest, b"{}".to_vec())
        .await
        .unwrap();
    assert_eq!(
        internal::decode::<AttestationRequest>(&first),
        Ok(AttestationRequest::Round(2))
    );
    let newer = session_from(&server, FORGER, &forger)
        .await
        .expect("the second link");
    sleep(ms(200)).await;
    assert!(
        !older.is_ready(),
        "the older link ended when the newer one finished its handshake"
    );
    let second = call(&newer, RouteId::GetAttestationRequest, b"{}".to_vec())
        .await
        .unwrap();
    assert_eq!(
        internal::decode::<AttestationRequest>(&second),
        Ok(AttestationRequest::Round(2))
    );
    assert_eq!(relay.session.on_this_node(), [address(2)]);
    let _ = relay.clock.now_ms();
}

#[tokio::test(start_paused = true)]
async fn the_round_is_judged_by_the_hello_the_relay_accepted_on_the_link() {
    let relay = Relay::at(2);
    relay.tip_at(ACTIVATION - 3, &ACTIVATING);
    let tls = TlsProfile::server(&relay_identity(), Arc::new(AnyNode)).expect("server config");
    let hello = HelloIdentity::new(relay_identity().node_id(), 4002, "0.4.2");
    let server = serve_over(&relay, Wire::wss(Arc::new(tls), Arc::new(hello))).await;
    // Two forgers link while the tip is at 97: one of the previous release, which knows no
    // activation, and one of this release.
    let mut links = Vec::new();
    for (index, table) in [(0u8, &BEFORE[..]), (2, &ACTIVATING[..])] {
        let forger = identity_of(seed(index, 0));
        let stated = HelloIdentity::new(forger.node_id(), 0, "0.4.2");
        let local = stated.local(&KeyedChain::at_versions(ACTIVATION - 3, table));
        let exchange = HelloExchange::new(
            local.unwrap(),
            Arc::new(|| Some(relay_identity().node_id())),
        );
        let options = ConnectOptions {
            retries: 0,
            ..ConnectOptions::default()
        };
        let address = SocketAddr::new(peer(1), 4002);
        let hook = Arc::new(|_: SessionError| {});
        let dial = dial_from(&server, FORGER, &forger);
        let (session, connected) =
            Session::connect_hello(address, options, Some(exchange.unwrap()), hook, dial);
        connected.await.expect("the relay accepts the hello");
        links.push(session);
    }
    for session in &links {
        let round = call(session, RouteId::GetCurrentRound, b"{}".to_vec()).await;
        assert!(round.is_ok(), "{round:?}: before the block that activates");
    }
    relay.tip_at(ACTIVATION - 1, &ACTIVATING);
    let old = call(&links[0], RouteId::GetCurrentRound, b"{}".to_vec()).await;
    let Err(SessionError::Server { status, payload }) = old else {
        panic!("the old forger is served: {old:?}");
    };
    assert_eq!(status, 499);
    assert!(payload.contains("incompatible_protocol"), "{payload}");
    let new = call(&links[1], RouteId::GetCurrentRound, b"{}".to_vec()).await;
    assert!(new.is_ok(), "{new:?}: the forger of this release is served");
}

// ---- the network state read and a slow peer ---------------------------------------------------

/// The pieces of a real network monitor over peers that answer pings after a set delay: the relay
/// of a testnet with a validator peer, a peer that carries none (an indexer) and one that has
/// never answered.
mod slow_peer {
    use std::cmp::Ordering;
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::time::Duration;

    use heartwood_crypto::Params;
    use heartwood_crypto::blocks::BlockId;
    use heartwood_kernel::Event;
    use heartwood_p2p::chain::{ChainBlock, TransactionId};
    use heartwood_p2p::diversity::Sampler;
    use heartwood_p2p::errors::{DownloadError, PingError};
    use heartwood_p2p::monitor::MonitorParts;
    use heartwood_p2p::peer::{FastVerification, Peer, PeerState, SharedPeer};
    use heartwood_p2p::processor::AcceptOptions;
    use heartwood_p2p::seams::{PeerAcceptor, PeerClient, PeerRules};
    use heartwood_p2p::view::PeerEvents;
    use heartwood_p2p::{BlocksRequest, DownloadedBlock, NetworkMonitor, PeerRepository, PeerSide};
    use heartwood_p2p_wire::RouteId;
    use heartwood_p2p_wire::codecs::blocks::ListedBlock;
    use heartwood_p2p_wire::errors::ReplyRefused;
    use heartwood_p2p_wire::messages::blocks::PostBlockResponse;
    use heartwood_p2p_wire::messages::peer::{GetCommonBlocksResponse, Peer as ListedPeer};
    use heartwood_p2p_wire::replies::{
        CommonBlock, DiscoveryCandidate, PeerAddress, UnconfirmedReply,
    };
    use heartwood_p2p_wire::requests::{ClientRequest, Headers};
    use tokio::time::{Instant, sleep};

    use super::*;

    /// A client whose pings answer after the delay set for the peer; the rest is never asked.
    pub struct Slow {
        pub delays: HashMap<IpAddr, Duration>,
        pub finished: Mutex<Vec<IpAddr>>,
        pub forced: Mutex<Vec<bool>>,
        /// The peers that name a height: their tip, and when the block above it reaches them.
        pub tips: Mutex<HashMap<IpAddr, (u32, Option<Instant>)>>,
        /// The peers at [`READ_TIP`] whose tip another block replaces at that height, and when it
        /// reaches them; and when it reaches the relay. A peer's quick check compares the block it
        /// names with the relay's block at that height in that moment.
        pub replaced: Mutex<Replaced>,
    }

    /// When the block that replaces the tip reaches each peer, and when it reaches the relay.
    pub type Replaced = (HashMap<IpAddr, Option<Instant>>, Option<Instant>);

    impl PeerClient for Slow {
        async fn ping(
            &self,
            peer: &SharedPeer,
            _: Duration,
            _: bool,
            force: bool,
            _: bool,
        ) -> Result<Option<PeerState>, PingError> {
            self.forced.lock().unwrap().push(force);
            // A peer that names a height names the one it has halfway through the ping.
            let delay = self.delays[&peer.ip()];
            sleep(delay / 2).await;
            let tip = self.tips.lock().unwrap().get(&peer.ip()).copied();
            let named = tip.map(|(tip, block)| {
                state_at(tip + u32::from(block.is_some_and(|at| Instant::now() >= at)))
            });
            let has = |at: Option<Instant>| at.is_some_and(|at| Instant::now() >= at);
            let checked = {
                let replaced = self.replaced.lock().unwrap();
                replaced.0.get(&peer.ip()).map(|&at| {
                    let named = match has(at) {
                        true => replaced_state_at(READ_TIP),
                        false => state_at(READ_TIP),
                    };
                    let ours = match has(replaced.1) {
                        true => replaced_state_at(READ_TIP).id,
                        false => state_at(READ_TIP).id,
                    };
                    let fast = FastVerification {
                        my_height: READ_TIP,
                        their_height: READ_TIP,
                        highest_common_height: (named.id == ours).then_some(READ_TIP),
                    };
                    (named, fast)
                })
            };
            let named = named.or_else(|| checked.as_ref().map(|(named, _)| named.clone()));
            sleep(delay - delay / 2).await;
            peer.with(|p| {
                p.last_pinged = Some(2_000);
                p.state = named.or_else(|| p.state.take());
                if let Some((_, fast)) = checked {
                    p.fast_verification = Some(fast);
                }
            });
            self.finished.lock().unwrap().push(peer.ip());
            Ok(None)
        }
        async fn get_peers(&self, _: &SharedPeer, _: bool) -> Option<Vec<DiscoveryCandidate>> {
            unreachable!()
        }
        async fn has_common_blocks(
            &self,
            _: &SharedPeer,
            _: &[BlockId],
            _: Duration,
        ) -> Option<CommonBlock> {
            unreachable!()
        }
        async fn get_peer_blocks(
            &self,
            _: &SharedPeer,
            _: BlocksRequest,
        ) -> Result<Vec<DownloadedBlock>, DownloadError> {
            unreachable!()
        }
        async fn get_unconfirmed_transactions(
            &self,
            _: &SharedPeer,
            _: &[TransactionId],
        ) -> Vec<Vec<u8>> {
            unreachable!()
        }
        async fn post_block(&self, _: &SharedPeer, _: &ChainBlock) {
            unreachable!()
        }
        fn post_transactions(&self, _: &SharedPeer, _: Arc<Vec<Vec<u8>>>) {
            unreachable!()
        }
        fn would_throttle(&self, _: IpAddr, _: RouteId) -> bool {
            unreachable!()
        }
        fn disconnect(&self, _: IpAddr) {}
        fn remove_peer(&self, _: IpAddr) {}
    }

    pub struct NoAcceptor;

    impl PeerAcceptor for NoAcceptor {
        fn validate_peer_ip(&self, _: &mut PeerAddress, _: AcceptOptions) -> bool {
            unreachable!()
        }
        async fn validate_and_accept(&self, _: PeerAddress, _: AcceptOptions) {
            unreachable!()
        }
    }

    pub struct NoRules;

    impl PeerRules for NoRules {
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
        fn is_valid_version(&self, _: Option<&str>, _: &Params, _: &[String], _: &str) -> bool {
            unreachable!()
        }
        fn same_subnet(&self, _: IpAddr, _: IpAddr) -> bool {
            unreachable!()
        }
        fn compare_versions(&self, _: &str, _: &str) -> Option<Ordering> {
            unreachable!()
        }
    }

    struct NoEvents;

    impl PeerEvents for NoEvents {
        fn emit(&self, _: Event) {}
    }

    /// The peer side of a relay: its peers and cleanse are the real monitor's.
    pub struct Monitored {
        pub client: Arc<Slow>,
        pub repository: Arc<PeerRepository>,
        monitor: Arc<NetworkMonitor<Slow, NoAcceptor, NoRules>>,
        known: FakePeers,
    }

    impl Monitored {
        pub fn new(delays: &[(u8, u64)]) -> Monitored {
            let repository = Arc::new(PeerRepository::new());
            let client = Arc::new(Slow {
                delays: (delays.iter())
                    .map(|&(last, ms)| (peer(last), Duration::from_millis(ms)))
                    .collect(),
                finished: Mutex::default(),
                forced: Mutex::default(),
                tips: Mutex::default(),
                replaced: Mutex::default(),
            });
            let monitor = NetworkMonitor::new(MonitorParts {
                client: Arc::clone(&client),
                acceptor: Arc::new(NoAcceptor),
                rules: Arc::new(NoRules),
                repository: Arc::clone(&repository),
                chain: Arc::new(chain_in(2)),
                events: Arc::new(NoEvents),
                options: Arc::new(P2pOptions::default()),
                clock: Arc::new(ManualClock::new(START_MS)),
                sampler: Sampler::from_os().unwrap(),
                runtime: tokio::runtime::Handle::current(),
            });
            Monitored {
                client,
                repository,
                monitor: Arc::new(monitor),
                known: FakePeers::default(),
            }
        }

        /// A peer at `peer(last)` that answered a ping before and carried `carrying` validators.
        pub fn add(&self, last: u8, answered: bool, carrying: &[Address]) -> SharedPeer {
            let mut known = Peer::new(peer(last), 4002);
            known.last_pinged = answered.then_some(1_000);
            known.validators = carrying.to_vec();
            let shared = SharedPeer::new(known);
            self.repository.set(shared.clone());
            shared
        }
    }

    impl PeerSide for Monitored {
        fn accept(&self, ip: IpAddr, port: u16) {
            self.known.accept(ip, port);
        }
        fn is_peer(&self, ip: IpAddr) -> bool {
            self.repository.has(ip)
        }
        fn record_version(&self, ip: IpAddr, version: &str) {
            self.known.record_version(ip, version);
        }
        fn mark_stale(&self, ip: IpAddr) {
            self.known.mark_stale(ip);
        }
        fn record_violation(&self, ip: IpAddr, violation: heartwood_p2p::scoring::Violation) {
            self.known.record_violation(ip, violation);
        }
        fn peers(&self) -> Vec<Peer> {
            self.repository
                .peers()
                .iter()
                .map(SharedPeer::snapshot)
                .collect()
        }
        fn remove_validators(&self, _: &[Address]) {}
        fn is_cold_start(&self) -> bool {
            false
        }
        fn complete_cold_start(&self) {}
        fn cleanse(&self, options: heartwood_p2p::monitor::CleanseOptions) -> BoxFuture<'_, ()> {
            Box::pin(self.monitor.cleanse_peers(options))
        }
    }
}

/// One `getNetworkState` read on a relay with a slow peer: a validator peer that answers at once
/// (peer 1), an indexer that answered before and carries no validator and takes 2.4 s to answer
/// a ping (peer 2), and the same slow indexer's twin that never answered one (peer 3, at once).
async fn read_with_a_slow_indexer() -> (Arc<slow_peer::Monitored>, Duration) {
    let side = Arc::new(slow_peer::Monitored::new(&[(1, 5), (2, 2_400), (3, 5)]));
    side.add(1, true, &[address(0)]);
    side.add(2, true, &[]);
    side.add(3, false, &[]);
    let relay = Relay::with_peers(2, side.clone());
    relay.open(1);
    let body = internal::encode(&NetworkStateRequest { log: false });
    let started = Instant::now();
    let answer = relay
        .call(RouteId::GetNetworkState, 1, &key(0, 0), &body)
        .await;
    let took = started.elapsed();
    internal::decode::<NetworkState>(&answer.expect("an answer")).expect("a network state");
    (side, took)
}

#[tokio::test(start_paused = true)]
async fn a_forger_read_of_the_network_state_does_not_wait_for_a_slow_peer_that_carries_no_validator()
 {
    let (side, took) = read_with_a_slow_indexer().await;
    // The peer that carries a validator and the one that never answered were waited for.
    assert!(
        took < Duration::from_millis(100),
        "the read took {took:?}: it waited for the slow peer (2.4 s)"
    );
    let finished = side.client.finished.lock().unwrap().clone();
    assert!(
        finished.contains(&peer(1)) && finished.contains(&peer(3)),
        "{finished:?}"
    );
    assert!(
        !finished.contains(&peer(2)),
        "the slow ping is still running"
    );
    // Its ping goes on in the background, forced, and ends; no infraction is given for the read.
    sleep(Duration::from_secs(3)).await;
    assert!(side.client.finished.lock().unwrap().contains(&peer(2)));
    assert!(
        side.client
            .forced
            .lock()
            .unwrap()
            .iter()
            .all(|forced| *forced)
    );
    let slow = side.repository.get(peer(2)).expect("a peer");
    assert!(slow.snapshot().infractions.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_forger_read_of_the_network_state_waits_for_a_slow_peer_that_carries_a_validator() {
    let side = Arc::new(slow_peer::Monitored::new(&[(1, 2_400), (2, 5)]));
    side.add(1, true, &[address(0)]);
    side.add(2, true, &[]);
    let relay = Relay::with_peers(2, side.clone());
    relay.open(1);
    let body = internal::encode(&NetworkStateRequest { log: false });
    let started = Instant::now();
    let answer = relay
        .call(RouteId::GetNetworkState, 1, &key(0, 0), &body)
        .await;
    assert!(answer.is_ok());
    // The quorum reads this peer's height and validators: it is pinged and waited for, up to the
    // fast ping's 2.5 s.
    assert_eq!(started.elapsed(), Duration::from_millis(2_400));
    assert!(side.client.finished.lock().unwrap().contains(&peer(1)));
}

// ---- the network state read while a block comes in --------------------------------------------

/// The relay's tip in these reads: the first height of round 2.
const READ_TIP: u32 = 54;

/// When the block above the relay's tip reaches the relay, the near peer and the far one, in ms
/// after the forger's question; `None` for a block that does not come.
struct Arrival {
    relay: Option<u64>,
    near: Option<u64>,
    far: Option<u64>,
}

/// One `getNetworkState` read on a relay with a near peer (a 40 ms ping) and a far one (`far_ms`),
/// both carrying validator 8, the one validator the next round seats, whose attestation the relay's
/// store verified (a reach of 1, so the count alone decides). What the forger reads: `hasQuorum`,
/// whether it may forge, and how many pings the read made.
async fn read_while_a_block_comes_in(far_ms: u64, block: &Arrival) -> (u32, bool, usize) {
    let side = Arc::new(slow_peer::Monitored::new(&[(1, 40), (2, far_ms)]));
    side.add(1, true, &[address(8)]);
    side.add(2, true, &[address(8)]);
    let options = P2pOptions {
        minimum_validator_reach: Some(1),
        ..P2pOptions::default()
    };
    let relay = Relay::over(2, options, |session| session, Some(side.clone()));
    assert_eq!(relay.node.keyed().last_block().height(), READ_TIP);
    let attestation = relay.attestation(8, 2);
    let store = relay.status.store();
    let verified = store.offer(relay.node.keyed().as_ref(), &attestation);
    assert!(verified.is_ok(), "validator 8's attestation verifies");
    relay.open(1);
    let asked = Instant::now();
    let at = |after: Option<u64>| after.map(|after| asked + ms(after));
    {
        let mut tips = side.client.tips.lock().unwrap();
        tips.insert(peer(1), (READ_TIP, at(block.near)));
        tips.insert(peer(2), (READ_TIP, at(block.far)));
    }
    let node = relay.node.clone();
    let relay_gets = block.relay.map(|after| {
        tokio::spawn(async move {
            sleep(ms(after)).await;
            node.set(chain_at(READ_TIP + 1));
        })
    });
    let body = internal::encode(&NetworkStateRequest { log: false });
    let answer = relay
        .call(RouteId::GetNetworkState, 1, &key(0, 0), &body)
        .await;
    let state = internal::decode::<NetworkState>(&answer.expect("an answer")).expect("a state");
    let pings = side.client.finished.lock().unwrap().len();
    if let Some(task) = relay_gets {
        task.await.unwrap();
    }
    (state.quorum_details.has_quorum, state.can_forge(53), pings)
}

#[tokio::test(start_paused = true)]
async fn a_relay_in_sync_allows_forging_also_while_its_next_block_comes_in() {
    // The handler table of the report (near peer 40 ms, far 240 ms), the relay getting the block
    // 30 ms after the question and the peers after it. A peer names its height halfway through
    // its ping (near at 20 ms, far at 120 ms); the relay reads its own tip after the pings.
    let never = Arrival {
        relay: None,
        near: None,
        far: None,
    };
    let at = |relay, near, far| Arrival {
        relay: Some(relay),
        near: Some(near),
        far: Some(far),
    };
    let rows = [
        (240, never, (1, true, 2), "no block"),
        (
            240,
            at(300, 320, 400),
            (1, true, 2),
            "the block after the answers",
        ),
        (
            240,
            at(30, 50, 100),
            (1, true, 4),
            "the far peer has it at its answer",
        ),
        // Before: the relay at 55 against both peers at 54, no to forging. Asked once more, at
        // 240 ms, both name 55.
        (
            240,
            at(30, 50, 170),
            (1, true, 4),
            "both peers answer before they have it",
        ),
        // Asked once only: both peers still name 54 in the second answers (near at 260 ms, far at
        // 360 ms), and the answer stays no.
        (
            240,
            at(30, 400, 500),
            (0, false, 4),
            "the peers have it after the second answers",
        ),
        // A read of a second or more is not asked again.
        (1_200, at(30, 50, 700), (0, false, 2), "a slow far peer"),
    ];
    let (mut found, mut expected) = (Vec::new(), Vec::new());
    for (far_ms, block, row, case) in rows {
        found.push((case, read_while_a_block_comes_in(far_ms, &block).await));
        expected.push((case, row));
    }
    assert_eq!(found, expected, "(hasQuorum, may forge, pings) per case");
}

/// One `getNetworkState` read on the relay of [`read_while_a_block_comes_in`], whose tip another
/// block replaces at the same height (a fork of one block) `relay_ms` after the question; it reaches
/// the near and the far peer at `near_ms` and `far_ms` (`None`: never). What the forger reads:
/// `hasQuorum`, whether it may forge, and how many pings the read made.
async fn read_while_the_tip_is_replaced(
    relay_ms: u64,
    near_ms: Option<u64>,
    far_ms: Option<u64>,
) -> (u32, bool, usize) {
    let side = Arc::new(slow_peer::Monitored::new(&[(1, 40), (2, 240)]));
    side.add(1, true, &[address(8)]);
    side.add(2, true, &[address(8)]);
    let options = P2pOptions {
        minimum_validator_reach: Some(1),
        ..P2pOptions::default()
    };
    let relay = Relay::over(2, options, |session| session, Some(side.clone()));
    assert_eq!(relay.node.keyed().last_block().height(), READ_TIP);
    let attestation = relay.attestation(8, 2);
    let store = relay.status.store();
    let verified = store.offer(relay.node.keyed().as_ref(), &attestation);
    assert!(verified.is_ok(), "validator 8's attestation verifies");
    relay.open(1);
    let asked = Instant::now();
    let at = |after: Option<u64>| after.map(|after| asked + ms(after));
    {
        let mut replaced = side.client.replaced.lock().unwrap();
        replaced.0.insert(peer(1), at(near_ms));
        replaced.0.insert(peer(2), at(far_ms));
        replaced.1 = at(Some(relay_ms));
    }
    let node = relay.node.clone();
    let relay_gets = tokio::spawn(async move {
        sleep(ms(relay_ms)).await;
        node.set(chain_at(READ_TIP).with_replaced_tip());
    });
    let body = internal::encode(&NetworkStateRequest { log: false });
    let answer = relay
        .call(RouteId::GetNetworkState, 1, &key(0, 0), &body)
        .await;
    let state = internal::decode::<NetworkState>(&answer.expect("an answer")).expect("a state");
    let pings = side.client.finished.lock().unwrap().len();
    relay_gets.await.unwrap();
    (state.quorum_details.has_quorum, state.can_forge(53), pings)
}

#[tokio::test(start_paused = true)]
async fn a_relay_whose_tip_is_replaced_at_its_height_during_the_read_asks_its_peers_again() {
    // Near peer 40 ms (names its block at 20 ms), far 240 ms (at 120 ms). The relay's tip is
    // replaced at 150 ms, after both answered.
    let rows = [
        // Before: both peers named the new block while the relay still had the old one, so both
        // were on another chain at the relay's tip, no to forging. Asked once more, at 240 ms,
        // both name the block the relay has.
        (
            (150, Some(10), Some(10)),
            (1, true, 4),
            "the peers have the new block",
        ),
        // Asked once more, both peers name the old block, which the relay no longer has.
        (
            (150, None, None),
            (0, false, 4),
            "the peers keep the old block",
        ),
        // Replaced before any peer answered, and the peers have it: the first answers count, and
        // the tip moved during the read, so it asks once more, as for a new block.
        (
            (10, Some(5), Some(5)),
            (1, true, 4),
            "replaced before the answers",
        ),
    ];
    let (mut found, mut expected) = (Vec::new(), Vec::new());
    for ((relay, near, far), row, case) in rows {
        found.push((case, read_while_the_tip_is_replaced(relay, near, far).await));
        expected.push((case, row));
    }
    assert_eq!(found, expected, "(hasQuorum, may forge, pings) per case");
}

// ---------------------------------------------------------------------------------------------
// Attestations that reach no other node

/// The warning of a relay whose status no peer asks for.
const UNASKED: &str = "No peer has asked this relay for its status for";
/// The line of the first peer's request after it.
const ASKED_AGAIN: &str = "A peer asked this relay for its status again";

fn millis(wait: Duration) -> i64 {
    i64::try_from(wait.as_millis()).unwrap()
}

/// A relay that holds one peer (`with_peer`) and has validator 2's forger linked (`linked`).
async fn reach_relay(with_peer: bool, linked: bool) -> Relay {
    let side = Arc::new(slow_peer::Monitored::new(&[]));
    if with_peer {
        side.add(1, true, &[]);
    }
    let relay = Relay::with_peers(2, side);
    if linked {
        relay.open(1);
        assert_eq!(
            relay.ask(1, &key(2, 0)).await.unwrap(),
            AttestationRequest::Round(2)
        );
    }
    relay
}

/// The peer at `peer(1)` asks the relay for its status.
async fn peer_asks(relay: &Relay) {
    let request = ServerRequest {
        payload: status_request(VERSION),
        ip: peer(1),
        session: SessionId(90),
        from_forger: false,
        node_id: None,
    };
    let reply = relay.controllers.handle(RouteId::GetStatus, request).await;
    reply.expect("the status reply");
}

#[tokio::test(start_paused = true)]
async fn a_linked_relay_no_peer_asks_for_its_status_warns_once_an_hour_until_one_asks() {
    let (lines, _guard) = Warnings::collect_at(tracing::Level::INFO);
    let relay = reach_relay(true, true).await;
    // The forger link's own status read is not a peer's.
    let (k, body) = (key(2, 0), status_request(VERSION));
    let forger_read = relay.call(RouteId::GetStatus, 1, &k, &body).await;
    forger_read.expect("the forger's status reply");
    relay.clock.advance(UNASKED_FOR_MS - 1);
    relay.status.look();
    assert_eq!(
        lines.count(UNASKED),
        0,
        "warned before the silence was long"
    );
    relay.clock.advance(1);
    relay.status.look();
    assert_eq!(lines.count(UNASKED), 1);
    assert_eq!(
        lines.count("its 1 linked validators reach no other node"),
        1
    );
    // Looked at every minute, it repeats once an hour.
    relay.clock.advance(WARN_EVERY_MS - 1);
    relay.status.look();
    assert_eq!(lines.count(UNASKED), 1);
    relay.clock.advance(1);
    relay.status.look();
    assert_eq!(lines.count(UNASKED), 2);
    // A peer asks: one line says so, and the count starts again.
    peer_asks(&relay).await;
    peer_asks(&relay).await;
    assert_eq!(lines.count(ASKED_AGAIN), 1);
    relay.clock.advance(UNASKED_FOR_MS - 1);
    relay.status.look();
    assert_eq!(lines.count(UNASKED), 2);
}

#[tokio::test(start_paused = true)]
async fn a_linked_relay_a_peer_asks_for_its_status_every_two_minutes_never_warns() {
    let (lines, _guard) = Warnings::collect_at(tracing::Level::INFO);
    let relay = reach_relay(true, true).await;
    for minute in 1..=180 {
        relay.clock.advance(millis(LOOK_EVERY));
        if minute % 2 == 0 {
            peer_asks(&relay).await;
        }
        relay.status.look();
    }
    assert_eq!(lines.count(UNASKED), 0);
    assert_eq!(lines.count(ASKED_AGAIN), 0);
}

/// The minutes in which the warning came over 50 minutes looked at once a minute, after the wall
/// clock was stepped by `step_ms` at the start, with a peer asking every two minutes or never.
async fn warned_in(step_ms: i64, peers_ask: bool) -> Vec<i64> {
    let (lines, _guard) = Warnings::collect();
    let relay = reach_relay(true, true).await;
    relay.clock.step(step_ms);
    let mut minutes = Vec::new();
    for minute in 1..=50 {
        relay.clock.advance(millis(LOOK_EVERY));
        if peers_ask && minute % 2 == 0 {
            peer_asks(&relay).await;
        }
        let before = lines.count(UNASKED);
        relay.status.look();
        if lines.count(UNASKED) > before {
            minutes.push(minute);
        }
    }
    minutes
}

#[tokio::test(start_paused = true)]
async fn a_step_of_the_wall_clock_neither_brings_nor_hides_the_warning_of_no_status_request() {
    const HOUR: i64 = 3_600_000;
    for (step, peers_ask, expected) in [
        (0, true, vec![]),
        (0, false, vec![20]),
        (HOUR, true, vec![]),
        (-HOUR, false, vec![20]),
    ] {
        assert_eq!(
            warned_in(step, peers_ask).await,
            expected,
            "clock stepped {step} ms, peers ask: {peers_ask}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_relay_with_no_linked_forger_or_no_peer_of_its_own_does_not_warn() {
    let (lines, _guard) = Warnings::collect();
    for (with_peer, linked) in [(true, false), (false, true)] {
        let relay = reach_relay(with_peer, linked).await;
        relay.clock.advance(UNASKED_FOR_MS * 10);
        relay.status.look();
    }
    assert_eq!(lines.count(UNASKED), 0);
}

#[tokio::test(start_paused = true)]
async fn the_status_task_looks_once_a_minute_until_the_shutdown() {
    let (lines, _guard) = Warnings::collect();
    let relay = reach_relay(true, true).await;
    let (stop, shutdown) = watch::channel(false);
    let status = relay.status.clone();
    let task = tokio::spawn(async move { status.run(shutdown).await });
    let minutes = UNASKED_FOR_MS / millis(LOOK_EVERY);
    for _ in 0..minutes {
        relay.clock.advance(millis(LOOK_EVERY));
        sleep(LOOK_EVERY).await;
    }
    sleep(Duration::from_millis(1)).await;
    stop.send(true).unwrap();
    task.await.unwrap();
    assert_eq!(lines.count(UNASKED), 1);
}
