//! A node that serves a chain of ID blocks through the crate's own controllers and server over
//! real TLS, and a client made of the real connector, communicator and verifier that reaches it.
//!
//! The server side is the production code: `Controllers` over a node that stores the blocks. The
//! node here only answers what the node answers in production (its stored blocks, its common
//! blocks, its pool) and can be told to serve badly in ways an honest-looking peer could: a reply
//! longer than asked, blocks out of order, fewer blocks than asked, a transaction too large for any
//! block, a stalled reply. Every block and every signature in a reply is a real one; no byte of a
//! reply is changed after it was written.
#![allow(dead_code)]

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use heartwood_crypto::blocks::{BlockHeader, BlockId};
use heartwood_kernel::{ChainLink, ManualClock};
use heartwood_p2p::attestation_links::AttestationLinks;
use heartwood_p2p::chain::{ChainBlock, TransactionId};
use heartwood_p2p::connector::Connector;
use heartwood_p2p::errors::LookupError;
use heartwood_p2p::hidden::HiddenPeers;
use heartwood_p2p::monitor::CleanseOptions;
use heartwood_p2p::node_services::{
    Collation, ForgerEvent, NodeServices, NodeUnavailable, PeerSide, PostedTransactions, QueueState,
};
use heartwood_p2p::options::P2pOptions;
use heartwood_p2p::peer::Peer;
use heartwood_p2p::scoring::{Scoring, Violation};
use heartwood_p2p::server::controllers::{ControllerParts, Controllers};
use heartwood_p2p::server::seams::{RouteHandlers, ServerRefusal, ServerRequest};
use heartwood_p2p::server::wire::Wire;
use heartwood_p2p::server::{P2pServer, ServerOptions, ServerParts};
use heartwood_p2p::status_server::StatusServer;
use heartwood_p2p::testing::server::{FakePeers, RecordedEvents};
use heartwood_p2p::tls::{self, AnyNode, NodeIdentity, TlsProfile};
use heartwood_p2p::transport::{Dial, Stream};
use heartwood_p2p::view::{BlockRef, ChainView};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::blocks::ListedBlock;
use heartwood_p2p_wire::codecs::transactions::{
    UnconfirmedListing, get_unconfirmed_transactions_encode_listing,
};
use heartwood_p2p_wire::internal::CurrentRound;
use heartwood_primitives::Address;
use heartwood_primitives::mldsa::MlDsaSeed;
use tokio::sync::watch;
use zeroize::Zeroizing;

use super::TestChain;

/// How long a TLS handshake may take in these tests.
const LIMIT: Duration = Duration::from_secs(10);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The key of node number `n`.
pub fn node_identity(n: u8) -> NodeIdentity {
    NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
}

/// A block handed to the node: its id, its height and the digest of its copy.
type Handed = (BlockId, u32, [u8; 32]);

/// How a served node serves badly.
#[derive(Debug, Clone, Default)]
pub struct Faults {
    /// A getBlocks reply holds at most this many blocks, whatever was asked.
    pub at_most: Option<usize>,
    /// A getBlocks reply holds this many blocks more than were asked (the next ones of the chain).
    pub extra: usize,
    /// The first two blocks of a getBlocks reply are swapped.
    pub swapped: bool,
}

/// The chain a node stores and serves, and what its pool holds and was posted.
pub struct ServedNode {
    chain: Mutex<Arc<TestChain>>,
    stored: Mutex<Vec<Arc<ChainBlock>>>,
    faults: Mutex<Faults>,
    pool: Mutex<Vec<Vec<u8>>>,
    unchecked_pool: Mutex<Option<Vec<Vec<u8>>>>,
    posted: Mutex<Vec<Vec<u8>>>,
    /// The addresses the posts came from, in order.
    posted_from: Mutex<Vec<IpAddr>>,
    failures: Mutex<Vec<String>>,
    incoming: Mutex<Vec<(ChainBlock, bool)>>,
    /// Who each incoming block came from, in order.
    incoming_from: Mutex<Vec<heartwood_p2p::scoring::Source>>,
    incoming_sessions: Mutex<Vec<heartwood_p2p::server::seams::SessionId>>,
    collations: Mutex<Vec<bool>>,
    /// The blocks handed to the node, by id, height and copy digest, once it keeps them (the
    /// node's ping board); none while it keeps none.
    seen: Mutex<Option<Vec<Handed>>>,
    asked: AtomicUsize,
    store_asks: Mutex<Vec<(u32, u32)>>,
    queue: watch::Sender<QueueState>,
}

impl ServedNode {
    /// A node whose chain, and whose stored blocks, are `blocks`.
    pub fn new(blocks: Vec<Arc<ChainBlock>>) -> ServedNode {
        ServedNode::over(TestChain::new(blocks.clone()), blocks)
    }

    /// A node whose chain is `chain` and whose stored blocks are `blocks`.
    pub fn over(chain: TestChain, blocks: Vec<Arc<ChainBlock>>) -> ServedNode {
        ServedNode {
            chain: Mutex::new(Arc::new(chain)),
            stored: Mutex::new(blocks),
            faults: Mutex::default(),
            pool: Mutex::default(),
            unchecked_pool: Mutex::default(),
            posted: Mutex::default(),
            posted_from: Mutex::default(),
            failures: Mutex::default(),
            incoming: Mutex::default(),
            incoming_from: Mutex::default(),
            incoming_sessions: Mutex::default(),
            collations: Mutex::default(),
            seen: Mutex::default(),
            asked: AtomicUsize::new(0),
            store_asks: Mutex::default(),
            queue: watch::Sender::new(QueueState::default()),
        }
    }

    /// The node keeps the blocks it is handed and answers a ping as the node's ping board does:
    /// the header-only ping for any copy of the block, the ping with a digest for that copy only.
    pub fn keeping_pings(self) -> ServedNode {
        *lock(&self.seen) = Some(Vec::new());
        self
    }

    /// The node's chain as it is now.
    fn chain_now(&self) -> Arc<TestChain> {
        Arc::clone(&lock(&self.chain))
    }

    /// The node reorganises: its chain, and its stored blocks, are `blocks` from now on (the
    /// milestones and keys of its chain stay as they were).
    pub fn reorg(&self, blocks: Vec<Arc<ChainBlock>>) {
        *lock(&self.chain) = Arc::new(TestChain::new(blocks.clone()));
        *lock(&self.stored) = blocks;
    }

    /// Serve badly as `faults` say from now on.
    pub fn serve_with(&self, faults: Faults) {
        *lock(&self.faults) = faults;
    }

    /// The pool holds `transactions`.
    pub fn pool(&self, transactions: Vec<Vec<u8>>) {
        *lock(&self.pool) = transactions;
    }

    /// A peer that lists `transactions` in its getUnconfirmedTransactions reply as they are, past
    /// the limits the production controller keeps (a transaction no block can hold, more than a
    /// block's count): the reply bypasses the controller.
    pub fn unchecked_pool(&self, transactions: Vec<Vec<u8>>) {
        *lock(&self.unchecked_pool) = Some(transactions);
    }

    /// The address each post came from, in order.
    pub fn posted_from(&self) -> Vec<IpAddr> {
        lock(&self.posted_from).clone()
    }

    /// The transactions peers posted to this node.
    pub fn posted(&self) -> Vec<Vec<u8>> {
        lock(&self.posted).clone()
    }

    /// The pool fails these lines on every post of transactions (the pool's attribution rule).
    pub fn failing(&self, lines: Vec<String>) {
        *lock(&self.failures) = lines;
    }

    /// The blocks handed to the node as incoming, and whether each came from the forger.
    pub fn incoming(&self) -> Vec<(ChainBlock, bool)> {
        lock(&self.incoming).clone()
    }

    /// The source of each block handed to the node as incoming, in order.
    pub fn incoming_from(&self) -> Vec<heartwood_p2p::scoring::Source> {
        lock(&self.incoming_from).clone()
    }

    /// The sockets the posted blocks came on, in the order they were posted.
    pub fn incoming_sessions(&self) -> Vec<heartwood_p2p::server::seams::SessionId> {
        lock(&self.incoming_sessions).clone()
    }

    /// For each collation asked of the pool, whether it was to be validated.
    pub fn collations(&self) -> Vec<bool> {
        lock(&self.collations).clone()
    }

    /// The `(from, limit)` of each read of the store for a getBlocks.
    pub fn store_asks(&self) -> Vec<(u32, u32)> {
        lock(&self.store_asks).clone()
    }

    /// How many getBlocks the node answered.
    pub fn block_requests(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

impl NodeServices for ServedNode {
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
        self.chain_now() as Arc<dyn ChainView>
    }

    fn last_downloaded_block(&self) -> ChainLink {
        let last = self.chain_now().last_block();
        ChainLink {
            id: *last.id.as_bytes(),
            previous_block: last.header.previous_block,
            height: last.header.height,
            timestamp: last.header.timestamp,
        }
    }

    fn ping_block(&self, header: &BlockHeader) -> bool {
        let Ok(id) = heartwood_crypto::blocks::header_id(header) else {
            return false;
        };
        let seen = lock(&self.seen);
        (seen.iter().flatten()).any(|(seen, height, _)| *seen == id && *height == header.height)
    }

    fn ping_block_id(&self, id: &BlockId, height: u32, copy: [u8; 32]) -> bool {
        let seen = lock(&self.seen);
        (seen.iter().flatten()).any(|entry| *entry == (*id, height, copy))
    }

    fn handle_incoming_block(
        &self,
        block: ChainBlock,
        from_forger: bool,
        from: heartwood_p2p::scoring::Source,
        session: heartwood_p2p::server::seams::SessionId,
    ) {
        if let Some(seen) = lock(&self.seen).as_mut() {
            let copy = heartwood_primitives::hash::sha256(&block.bytes);
            seen.push((block.id, block.height(), copy));
        }
        lock(&self.incoming).push((block, from_forger));
        lock(&self.incoming_from).push(from);
        lock(&self.incoming_sessions).push(session);
    }

    /// The seated validators are named `validator_<n>` by the chain view and ranked n + 1.
    fn validator_rank(&self, name: &str) -> Option<u32> {
        let index: u32 = name.strip_prefix("validator_")?.parse().ok()?;
        Some(index + 1)
    }

    fn already_forged(&self, _height: u32, _name: &str) -> Result<bool, LookupError> {
        Ok(false)
    }

    fn active_validators_next_round(&self) -> Result<Vec<Address>, LookupError> {
        Ok(Vec::new())
    }

    fn blocks_for_download(
        &self,
        from: u32,
        limit: u32,
        _headers_only: bool,
    ) -> Result<Vec<ListedBlock>, LookupError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        lock(&self.store_asks).push((from, limit));
        let faults = lock(&self.faults).clone();
        let first = usize::try_from(from.saturating_sub(1)).unwrap_or(usize::MAX);
        let count = usize::try_from(limit).unwrap_or(usize::MAX);
        let count = count.saturating_add(faults.extra);
        let count = faults.at_most.map_or(count, |most| count.min(most));
        let stored = lock(&self.stored);
        let mut reply: Vec<&Arc<ChainBlock>> = stored.iter().skip(first).take(count).collect();
        if faults.swapped && reply.len() >= 2 {
            reply.swap(0, 1);
        }
        Ok(reply
            .into_iter()
            .map(|block| ListedBlock {
                block: block.bytes.clone(),
            })
            .collect())
    }

    fn common_blocks(&self, ids: &[BlockId], _asked: usize) -> Result<Vec<BlockRef>, LookupError> {
        Ok(lock(&self.stored)
            .iter()
            .filter(|block| ids.contains(&block.id))
            .map(|block| BlockRef {
                height: block.height(),
                id: block.id,
            })
            .collect())
    }

    fn pool_size(&self) -> usize {
        lock(&self.pool).len()
    }

    fn collate(
        &self,
        validate: bool,
        exclude: Vec<TransactionId>,
    ) -> BoxFuture<'_, Result<Collation, NodeUnavailable>> {
        lock(&self.collations).push(validate);
        let pool = lock(&self.pool).clone();
        let chain = self.chain_now();
        Box::pin(async move {
            let transactions: Vec<Vec<u8>> = pool
                .iter()
                .filter(|bytes| {
                    chain
                        .transaction_id(bytes)
                        .is_none_or(|id| !exclude.contains(&id))
                })
                .cloned()
                .collect();
            Ok(Collation {
                pool_size: pool.len(),
                transactions,
            })
        })
    }

    fn post_transactions(
        &self,
        transactions: Vec<Vec<u8>>,
    ) -> BoxFuture<'_, Result<Vec<TransactionId>, NodeUnavailable>> {
        let ids: Vec<TransactionId> = transactions
            .iter()
            .filter_map(|bytes| self.chain_now().transaction_id(bytes))
            .collect();
        lock(&self.posted).extend(transactions);
        Box::pin(async move { Ok(ids) })
    }

    fn post_transactions_charged(
        &self,
        transactions: Vec<Vec<u8>>,
    ) -> BoxFuture<'_, Result<PostedTransactions, NodeUnavailable>> {
        let failures = lock(&self.failures).clone();
        let accepted = self.post_transactions(transactions);
        Box::pin(async move {
            let accepted = accepted.await?;
            Ok(PostedTransactions { accepted, failures })
        })
    }

    fn post_transactions_from(
        &self,
        from: IpAddr,
        transactions: Vec<Vec<u8>>,
    ) -> BoxFuture<'_, Result<PostedTransactions, NodeUnavailable>> {
        lock(&self.posted_from).push(from);
        self.post_transactions_charged(transactions)
    }

    fn current_round(&self, _now_ms: i64) -> Result<CurrentRound, LookupError> {
        Err(LookupError("no round in the served node".to_owned()))
    }

    fn slot_number(&self, _timestamp: Option<i64>, _now_ms: i64) -> i64 {
        0
    }

    fn force_wakeup(&self) {}

    fn forger_event(&self, _event: ForgerEvent) {}
}

/// Route handlers that wait before they pass a route on to the production controllers.
pub struct Delayed {
    node: Arc<ServedNode>,
    inner: Controllers,
    waits: Vec<(RouteId, Duration)>,
}

impl RouteHandlers for Delayed {
    fn handle(
        &self,
        route: RouteId,
        request: ServerRequest,
    ) -> BoxFuture<'_, Result<Vec<u8>, ServerRefusal>> {
        let unchecked = lock(&self.node.unchecked_pool).clone();
        if route == RouteId::GetUnconfirmedTransactions
            && let Some(transactions) = unchecked
        {
            let pool_size = u32::try_from(transactions.len()).unwrap_or(u32::MAX);
            let listing = UnconfirmedListing {
                pool_size,
                transactions,
            };
            let reply = get_unconfirmed_transactions_encode_listing(&listing);
            return Box::pin(async move { Ok(reply) });
        }
        let wait = (self.waits.iter())
            .find(|(known, _)| *known == route)
            .map(|(_, wait)| *wait);
        let answer = self.inner.handle(route, request);
        Box::pin(async move {
            if let Some(wait) = wait {
                tokio::time::sleep(wait).await;
            }
            answer.await
        })
    }
}

/// The peers a node names to others, each with the node id its handshake proved, if any.
#[derive(Default)]
pub struct ListedPeers {
    listed: Mutex<Vec<(Peer, Option<[u8; 32]>)>>,
    /// The tips the peers named by posting blocks: the peer, the block, the common height, when.
    pub posted: Mutex<Vec<(IpAddr, BlockId, u32, i64)>>,
}

impl ListedPeers {
    /// The node knows `peer`, with the id its handshake proved (`None`: it proved none).
    pub fn know(&self, peer: Peer, id: Option<[u8; 32]>) {
        lock(&self.listed).push((peer, id));
    }
}

impl PeerSide for ListedPeers {
    fn accept(&self, _ip: IpAddr, _port: u16) {}

    fn posted_claim(
        &self,
        ip: IpAddr,
        (_, id): (&BlockHeader, BlockId),
        common: u32,
        received_ms: i64,
    ) {
        lock(&self.posted).push((ip, id, common, received_ms));
    }

    fn is_peer(&self, ip: IpAddr) -> bool {
        lock(&self.listed).iter().any(|(peer, _)| peer.ip == ip)
    }

    fn record_version(&self, _ip: IpAddr, _version: &str) {}

    fn mark_stale(&self, _ip: IpAddr) {}

    fn record_violation(&self, _ip: IpAddr, _violation: Violation) {}

    fn peers(&self) -> Vec<Peer> {
        lock(&self.listed)
            .iter()
            .map(|(peer, _)| peer.clone())
            .collect()
    }

    fn node_id_of(&self, ip: IpAddr) -> Option<[u8; 32]> {
        let listed = lock(&self.listed);
        listed.iter().find(|(peer, _)| peer.ip == ip)?.1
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

/// The production controllers over `node` and `peers`, scoring by `scoring` and hiding `hidden`.
pub fn controllers(
    node: &Arc<ServedNode>,
    peers: Arc<dyn PeerSide>,
    scoring: Arc<Scoring>,
    hidden: HiddenPeers,
) -> Controllers {
    controllers_with(node, peers, scoring, hidden, P2pOptions::default())
}

/// [`controllers`] with the p2p options `options`.
pub fn controllers_with(
    node: &Arc<ServedNode>,
    peers: Arc<dyn PeerSide>,
    scoring: Arc<Scoring>,
    hidden: HiddenPeers,
    options: P2pOptions,
) -> Controllers {
    let clock = Arc::new(ManualClock::new(1_800_000_000_000));
    let services: Arc<dyn NodeServices> = node.clone();
    let attestation = Arc::new(AttestationLinks::new(Arc::clone(&services), clock.clone()));
    let status = Arc::new(StatusServer::new(
        Arc::clone(&services),
        Arc::clone(&attestation),
        clock.clone(),
    ));
    Controllers::new(ControllerParts {
        node: services,
        peers,
        attestation,
        status,
        clock,
        options: Arc::new(options),
        scoring,
        hidden: Arc::new(hidden),
    })
}

/// A server whose handlers are the crate's controllers over `node`; the routes of `waits` answer
/// after the wait.
pub async fn serve(
    node: &Arc<ServedNode>,
    options: ServerOptions,
    waits: Vec<(RouteId, Duration)>,
) -> Arc<P2pServer> {
    serve_with_peers(node, options, waits, Arc::new(FakePeers::default())).await
}

/// [`serve`], with the peer side `peers`.
pub async fn serve_with_peers(
    node: &Arc<ServedNode>,
    options: ServerOptions,
    waits: Vec<(RouteId, Duration)>,
    peers: Arc<dyn PeerSide>,
) -> Arc<P2pServer> {
    heartwood_primitives::mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    let clock = Arc::new(ManualClock::new(1_800_000_000_000));
    let services: Arc<dyn NodeServices> = node.clone();
    let controllers = controllers(
        node,
        Arc::clone(&peers),
        Arc::default(),
        HiddenPeers::new([]),
    );
    let parts = ServerParts {
        options,
        node: services,
        peers,
        handlers: Arc::new(Delayed {
            node: Arc::clone(node),
            inner: controllers,
            waits,
        }),
        events: Arc::new(RecordedEvents::default()),
        scoring: Arc::default(),
    };
    let config = TlsProfile::server(&node_identity(1), Arc::new(AnyNode)).expect("a server");
    let wire = Wire::without_hello(Arc::new(config));
    Arc::new(
        P2pServer::bind_wire_with_clock(parts, clock, wire)
            .await
            .expect("a bound server"),
    )
}

/// A connector whose dial of an address reaches the server that lives there over real TLS: the
/// server sees every connection come from `source`.
pub fn connector(servers: HashMap<IpAddr, Arc<P2pServer>>, source: IpAddr) -> Connector {
    let config =
        Arc::new(TlsProfile::client_unpinned(&node_identity(2)).expect("a client configuration"));
    let dial: Dial = Arc::new(move |address: SocketAddr| {
        let server = servers.get(&address.ip()).cloned();
        let config = Arc::clone(&config);
        Box::pin(async move {
            let server = server.ok_or_else(|| io::Error::other("no server there"))?;
            let (client, served) = tokio::io::duplex(64 * 1024 * 1024);
            server.accept(Box::new(served), source);
            let (stream, _) = tls::connect(config, client, LIMIT)
                .await
                .map_err(io::Error::other)?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    });
    Connector::with_dial(dial)
}
