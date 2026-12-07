//! Fakes of the server's neighbours, for the server's tests, its fuzz target and the harness's
//! subject of its plugin chain: a node ([`FakeNode`]) with a chain at a height, a boot flag, a
//! first sync and a queue state; a peer side ([`FakePeers`]) that records what the server tells
//! it; route handlers ([`StubHandlers`]) that answer after an optional wait; and a recorder of the
//! sockets' opens and closes ([`RecordedEvents`]).
//!

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use heartwood_crypto::blocks::{BlockHeader, BlockId, BlockWitness, BodySummary, encode_block};
use heartwood_crypto::{Milestones, Network, Params};
use heartwood_kernel::ChainLink;
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::blocks::ListedBlock;
use heartwood_p2p_wire::hello::Hello;
use heartwood_p2p_wire::internal::CurrentRound;
use heartwood_p2p_wire::limits::BlockParams;
use heartwood_primitives::mldsa::{AnyPublicKey, AnySignature, SIGNATURE_LEN};
use heartwood_primitives::{Address, ChainIdentity, SchemeId};
use tokio::sync::watch;

use crate::chain::{ChainBlock, TransactionId};
use crate::errors::LookupError;
use crate::monitor::CleanseOptions;
use crate::node_services::{
    Collation, ForgerEvent, NodeServices, NodeUnavailable, PeerSide, QueueState,
};
use crate::peer::Peer;
use crate::scoring::{Source, Violation};
use crate::server::seams::{RouteHandlers, ServerRefusal, ServerRequest, SessionEvents, SessionId};
use crate::view::{BlockPing, BlockRef, ChainView, ValidatorInfo};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A chain whose last block is at a height, under milestones and a network.
pub struct FakeChain {
    last: Arc<ChainBlock>,
    milestones: Milestones,
    network: Network,
    tip_params: Option<Params>,
    block_params: Option<BlockParams>,
}

impl FakeChain {
    /// A chain with its last block at `height`: an empty block of the block specification, its
    /// witness a signature-shaped filler above the genesis height (nothing here verifies it).
    pub fn at(height: u32, milestones: Milestones, network: Network) -> Result<FakeChain, String> {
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
        header.timestamp = height.saturating_mul(8);
        header.previous_block = [1; 32];
        let witness = match height {
            0 | 1 => BlockWitness::Genesis,
            _ => BlockWitness::Signature(
                AnySignature::from_bytes(SchemeId::MlDsa65, &[7; SIGNATURE_LEN])
                    .map_err(|e| e.to_string())?,
            ),
        };
        let none: [&[u8]; 0] = [];
        let bytes = encode_block(&header, &witness, &none).map_err(|e| e.to_string())?;
        let last = Arc::new(ChainBlock::decode(&bytes).map_err(|e| e.to_string())?);
        Ok(FakeChain {
            last,
            milestones,
            network,
            tip_params: None,
            block_params: None,
        })
    }

    /// The chain with the milestone values in force at its tip given by `params` and not by the
    /// tip's height (what a node on a chain by slot answers when an entry takes effect later than
    /// its position by height).
    #[must_use]
    pub fn with_tip_params(mut self, params: Params) -> FakeChain {
        self.tip_params = Some(params);
        self
    }

    /// The chain with the block parameters of every posted block given by `params`.
    #[must_use]
    pub fn with_block_params(mut self, params: BlockParams) -> FakeChain {
        self.block_params = Some(params);
        self
    }
}

impl ChainView for FakeChain {
    fn milestone_at_tip(&self) -> &Params {
        self.tip_params
            .as_ref()
            .unwrap_or_else(|| self.milestones.at(self.last.height()))
    }

    fn block_params(&self, header: &BlockHeader) -> BlockParams {
        self.block_params
            .unwrap_or_else(|| BlockParams::of(self.milestones.at(header.height)))
    }

    fn last_block(&self) -> Arc<ChainBlock> {
        Arc::clone(&self.last)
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
        Some(ChainIdentity {
            chain_id: self.network.chain_id,
            genesis_hash: self.network.genesis_hash?,
            hrp: self.network.hrp,
        })
    }

    fn validator_by_address(&self, _address: &Address) -> Option<ValidatorInfo> {
        None
    }

    fn block_key(&self, _producer: &Address, _height: u32) -> Option<AnyPublicKey> {
        None
    }

    fn consensus_key_for_round(&self, _validator: &Address, _round: u32) -> Option<AnyPublicKey> {
        None
    }

    fn node_keys_of(&self, _validator: &Address) -> Vec<AnyPublicKey> {
        Vec::new()
    }

    fn active_validators(&self) -> Vec<Address> {
        Vec::new()
    }

    fn transaction_id(&self, _bytes: &[u8]) -> Option<TransactionId> {
        None
    }

    fn is_synced(&self) -> bool {
        true
    }

    fn is_idle(&self) -> bool {
        true
    }

    fn block_ping(&self) -> Option<BlockPing> {
        None
    }
}

/// A node: its chain, whether it has booted, its first sync and its queue.
pub struct FakeNode {
    chain: Arc<FakeChain>,
    booted: AtomicBool,
    first_synced: Mutex<Option<i64>>,
    queue: watch::Sender<QueueState>,
    /// The blocks the node serves for download, the first of height 2.
    stored: Mutex<Vec<ListedBlock>>,
}

impl FakeNode {
    /// A booted node over `chain`, never synced, its queue idle.
    pub fn new(chain: FakeChain) -> FakeNode {
        FakeNode {
            chain: Arc::new(chain),
            booted: AtomicBool::new(true),
            first_synced: Mutex::new(None),
            queue: watch::Sender::new(QueueState::default()),
            stored: Mutex::new(Vec::new()),
        }
    }

    /// Serve `blocks` for download: the first has height 2, the next 3, and so on.
    pub fn set_stored_blocks(&self, blocks: Vec<ListedBlock>) {
        *lock(&self.stored) = blocks;
    }

    /// Set whether the node has booted.
    pub fn set_booted(&self, booted: bool) {
        self.booted.store(booted, Ordering::SeqCst);
    }

    /// Set when the node first synced.
    pub fn set_first_synced(&self, at_ms: Option<i64>) {
        *lock(&self.first_synced) = at_ms;
    }

    /// Set the queue's state.
    pub fn set_queue(&self, state: QueueState) {
        self.queue.send_replace(state);
    }
}

impl NodeServices for FakeNode {
    fn is_booted(&self) -> bool {
        self.booted.load(Ordering::SeqCst)
    }

    fn first_synced_ms(&self) -> Option<i64> {
        *lock(&self.first_synced)
    }

    fn queue_state(&self) -> watch::Receiver<QueueState> {
        self.queue.subscribe()
    }

    fn chain(&self) -> Arc<dyn ChainView> {
        Arc::clone(&self.chain) as Arc<dyn ChainView>
    }

    fn last_downloaded_block(&self) -> ChainLink {
        let last = &self.chain.last;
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
        _from: Source,
        _session: SessionId,
    ) {
    }

    fn validator_rank(&self, _name: &str) -> Option<u32> {
        None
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
        let stored = lock(&self.stored);
        let first = usize::try_from(from.saturating_sub(2)).unwrap_or(usize::MAX);
        let count = usize::try_from(limit).unwrap_or(usize::MAX);
        Ok(stored.iter().skip(first).take(count).cloned().collect())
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
        Err(LookupError("no round in the fake node".to_owned()))
    }

    fn slot_number(&self, _timestamp: Option<i64>, _now_ms: i64) -> i64 {
        0
    }

    fn force_wakeup(&self) {}

    fn forger_event(&self, _event: ForgerEvent) {}
}

/// One thing the server told the peer side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerCall {
    /// `accept(ip, port)`.
    Accept(IpAddr, u16),
    /// `record_version(ip, version)`.
    Version(IpAddr, String),
    /// `mark_stale(ip)`.
    Stale(IpAddr),
    /// `record_violation(ip, violation)`.
    Violation(IpAddr, Violation),
    /// `record_hello_refusal(ip, code)`.
    HelloRefusal(IpAddr, &'static str),
}

/// A peer side with a set of known peers, recording what the server tells it.
#[derive(Debug, Default)]
pub struct FakePeers {
    known: Mutex<HashSet<IpAddr>>,
    trusted: Mutex<HashSet<IpAddr>>,
    calls: Mutex<Vec<PeerCall>>,
}

impl FakePeers {
    /// Know `ip` as a peer.
    pub fn know(&self, ip: IpAddr) {
        lock(&self.known).insert(ip);
    }

    /// Know `ip` as a peer the node trusts: a seed or a peer the node dialled.
    pub fn trust(&self, ip: IpAddr) {
        lock(&self.known).insert(ip);
        lock(&self.trusted).insert(ip);
    }

    /// What the server told the peer side, in order.
    pub fn calls(&self) -> Vec<PeerCall> {
        lock(&self.calls).clone()
    }

    /// The violations recorded, in order.
    pub fn violations(&self) -> Vec<(IpAddr, Violation)> {
        let calls = self.calls().into_iter();
        let violation = |call| match call {
            PeerCall::Violation(ip, violation) => Some((ip, violation)),
            _ => None,
        };
        calls.filter_map(violation).collect()
    }

    /// The refused hellos told to the peer side, in order: the address and the code.
    pub fn hello_refusals(&self) -> Vec<(IpAddr, &'static str)> {
        let refusal = |call| match call {
            PeerCall::HelloRefusal(ip, code) => Some((ip, code)),
            _ => None,
        };
        self.calls().into_iter().filter_map(refusal).collect()
    }

    fn record(&self, call: PeerCall) {
        lock(&self.calls).push(call);
    }
}

impl PeerSide for FakePeers {
    fn accept(&self, ip: IpAddr, port: u16) {
        self.record(PeerCall::Accept(ip, port));
    }

    fn is_peer(&self, ip: IpAddr) -> bool {
        lock(&self.known).contains(&ip)
    }

    fn is_trusted(&self, ip: IpAddr) -> bool {
        lock(&self.trusted).contains(&ip)
    }

    fn record_version(&self, ip: IpAddr, version: &str) {
        if self.is_peer(ip) {
            self.record(PeerCall::Version(ip, version.to_owned()));
        }
    }

    fn mark_stale(&self, ip: IpAddr) {
        self.record(PeerCall::Stale(ip));
    }

    fn record_violation(&self, ip: IpAddr, violation: Violation) {
        self.record(PeerCall::Violation(ip, violation));
    }

    fn record_hello_refusal(&self, ip: IpAddr, code: &'static str) {
        self.record(PeerCall::HelloRefusal(ip, code));
    }

    fn peers(&self) -> Vec<Peer> {
        Vec::new()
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

/// How a stub handler answers a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StubAnswer {
    /// The payload.
    Payload(Vec<u8>),
    /// A refusal.
    Refuse(ServerRefusal),
    /// The payload after a wait.
    After(Duration, Vec<u8>),
}

/// Route handlers that answer each route as scripted (an empty payload by default), recording
/// every request they get.
#[derive(Debug, Default)]
pub struct StubHandlers {
    answers: Mutex<Vec<(RouteId, StubAnswer)>>,
    requests: Mutex<Vec<(RouteId, ServerRequest)>>,
}

impl StubHandlers {
    /// Answer `route` with `answer` from now on.
    pub fn answer(&self, route: RouteId, answer: StubAnswer) {
        let mut answers = lock(&self.answers);
        answers.retain(|(known, _)| *known != route);
        answers.push((route, answer));
    }

    /// The requests the handlers got, in order.
    pub fn requests(&self) -> Vec<(RouteId, ServerRequest)> {
        lock(&self.requests).clone()
    }
}

impl RouteHandlers for StubHandlers {
    fn handle(
        &self,
        route: RouteId,
        request: ServerRequest,
    ) -> BoxFuture<'_, Result<Vec<u8>, ServerRefusal>> {
        lock(&self.requests).push((route, request));
        let answer = lock(&self.answers)
            .iter()
            .find(|(known, _)| *known == route)
            .cloned();
        Box::pin(async move {
            match answer.map(|(_, answer)| answer) {
                None => Ok(Vec::new()),
                Some(StubAnswer::Payload(payload)) => Ok(payload),
                Some(StubAnswer::Refuse(refusal)) => Err(refusal),
                Some(StubAnswer::After(wait, payload)) => {
                    tokio::time::sleep(wait).await;
                    Ok(payload)
                }
            }
        })
    }
}

/// A recorder of the sockets' opens (`true`) and closes (`false`) and of the hellos accepted.
#[derive(Debug, Default)]
pub struct RecordedEvents {
    events: Mutex<Vec<(SessionId, IpAddr, bool)>>,
    hellos: Mutex<Vec<(SessionId, Hello)>>,
}

impl RecordedEvents {
    /// The opens and closes, in order.
    pub fn events(&self) -> Vec<(SessionId, IpAddr, bool)> {
        lock(&self.events).clone()
    }

    /// The hellos the server accepted, in order, each with the session it came on.
    pub fn hellos(&self) -> Vec<(SessionId, Hello)> {
        lock(&self.hellos).clone()
    }
}

impl SessionEvents for RecordedEvents {
    fn opened(&self, session: SessionId, ip: IpAddr) {
        lock(&self.events).push((session, ip, true));
    }

    fn closed(&self, session: SessionId, ip: IpAddr) {
        lock(&self.events).push((session, ip, false));
    }

    fn helloed(&self, session: SessionId, hello: &Hello) {
        lock(&self.hellos).push((session, hello.clone()));
    }
}
