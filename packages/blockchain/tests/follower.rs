//! The follower against a real node thread and a scripted network: it downloads blocks, hands
//! them to the node in pieces, waits while the queue is busy, does not download a held block again,
//! downloads again from the tip when the node dropped what it was handed, fetches a better branch
//! that a peer names and keeps its tip against a shorter one however many peers name it, polls
//! for the next block when idle, broadcasts only the blocks it did not hand, and reports synced.
//!
//! The network is a double that serves blocks the production builders made (decoded for their
//! heights and ids only; no byte of a block is changed). A body that the node refuses is a verdict
//! the processor double answers, never a changed block.

mod common;

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use common::{Knobs, Limits, Net, Scratch};
use heartwood_blockchain::follower::machine::State as FollowState;
use heartwood_blockchain::follower::{
    BootError, DriverStatus, Follower, FollowerError, FollowerHandle, FollowerOptions,
    FollowerParts, Handoff, HandoffError, Network, Page, PeerBlock, Refresh, Request, Timing,
};
use heartwood_blockchain::fork_choice::TipClaim;
use heartwood_blockchain::{
    BlockProcess, BlockProcessor, BlockSink, ChainRules, IncomingBlock, Node, NodeConfig,
    NodeHandle, NodeParts, PendingFaults, ProcessContext, ProcessError, Processed, QueueLimits,
    Refused, Verdict,
};
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{BlockId, decode_block};
use heartwood_database::StoredBlock;
use heartwood_kernel::ManualClock;
use heartwood_kernel::log::__private::tracing;
use heartwood_pool::{Options, Pool};
use heartwood_primitives::Address;
use heartwood_state::{ApplyContext, State};

struct Rules(Arc<Net>);

impl ChainRules for Rules {
    fn milestones(&self) -> &Milestones {
        self.0.milestones()
    }

    fn genesis_context(&self) -> ApplyContext<'_> {
        self.0.genesis_context()
    }

    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        self.0.block_context(height)
    }
}

fn ip(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, n))
}

/// The warning and error lines the process logged, kept by a subscriber installed once for the
/// test process (the node's thread logs too, so a capture by thread would not see them all).
static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct Message(String);

impl tracing::field::Visit for Message {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

struct Capture;

impl tracing::Subscriber for Capture {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::WARN
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut message = Message(String::new());
        event.record(&mut message);
        LINES.lock().expect("the lines").push(message.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn capture_lines() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        tracing::subscriber::set_global_default(Capture).expect("the process's only subscriber");
        tracing::callsite::rebuild_interest_cache();
    });
}

/// The lines logged so far that hold `part`.
fn lines_with(part: &str) -> usize {
    (LINES.lock().expect("the lines").iter())
        .filter(|line| line.contains(part))
        .count()
}

/// A block as a peer serves it: the production decoder reads its height, id and parent.
/// A block as a peer serves it. The header is read with the finality fields on, so that the blocks
/// of a lifted network are read too (on any other network those fields are zero).
fn peer_block(bytes: &[u8], ip: IpAddr) -> PeerBlock {
    let decoded = decode_block(bytes, |version, _| version == 1, true).expect("a block");
    PeerBlock {
        bytes: bytes.to_vec(),
        id: decoded.id,
        previous: BlockId::from_bytes(decoded.header.previous_block),
        height: decoded.header.height,
        timestamp: decoded.header.timestamp,
        ip,
    }
}

/// The chain the scripted peers hold: blocks from height 2 up.
#[derive(Default)]
struct Peers {
    chain: Mutex<Vec<Vec<u8>>>,
    /// The blocks a download returns at most.
    per_call: AtomicUsize,
    /// The `from` of every download, in order.
    asked: Mutex<Vec<u32>>,
    /// The heights served so far.
    served: Mutex<Vec<u32>>,
    broadcasts: Mutex<Vec<BlockId>>,
    synced_calls: AtomicU32,
    refreshes: Mutex<Vec<Refresh>>,
    /// The tips the peers name.
    claims: Mutex<Vec<TipClaim>>,
    /// The chain the claiming peers serve pages of: blocks from height 2 up.
    branch: Mutex<Vec<Vec<u8>>>,
    /// The chains single peers serve pages of instead, by peer.
    branch_of: Mutex<Vec<(IpAddr, Vec<Vec<u8>>)>>,
    /// Every page asked: the peer, the height after which, the limit.
    pages: Mutex<Vec<(IpAddr, u32, u32)>>,
    /// The next pages asked answer that the peer's budget is used.
    page_waits: AtomicUsize,
    /// The peers whose page budget is used: how long each answers to wait.
    budget_used: Mutex<Vec<(IpAddr, Duration)>>,
    /// The peers that take this long to answer a page.
    slow_pages: Mutex<Vec<(IpAddr, Duration)>>,
    /// The peers that serve this many blocks a page at most, whatever is asked.
    small_pages: Mutex<Vec<(IpAddr, usize)>>,
    /// A claim named beside the others, under another id after each page asked of its peer.
    renewed_claim: Mutex<Option<TipClaim>>,
    /// The peers named as conflicting with local finality.
    conflicts: Mutex<Vec<IpAddr>>,
    /// The peers named as suppliers of a bad object of a branch.
    bad_objects: Mutex<Vec<IpAddr>>,
    /// The peers named as claimants of a branch that breaks a rule.
    bad_branches: Mutex<Vec<IpAddr>>,
    /// The tips the peers name once they are verified again (taken by the first re-verification).
    claims_after_reverify: Mutex<Vec<TipClaim>>,
    /// The downloads asked so far at each re-verification.
    downloads_at_reverify: Mutex<Vec<usize>>,
    fail_boot: bool,
    /// The peer that served each block first.
    first_server: Mutex<Vec<(BlockId, IpAddr)>>,
    /// While set, a download waits and gives nothing.
    hold_downloads: AtomicBool,
    /// While set, the next page asked sets `hold_downloads` (and clears this).
    hold_after_page: AtomicBool,
    /// While set, a broadcast never ends by itself (a peer that does not answer).
    hang_broadcasts: AtomicBool,
    /// The broadcasts begun, ended or not.
    broadcast_attempts: AtomicUsize,
    /// How long a broadcast takes before it ends, in milliseconds.
    broadcast_delay_ms: AtomicU64,
    /// The unconfirmed transactions the peers hold: id and wire bytes.
    held_by_peers: Mutex<Vec<([u8; 32], Vec<u8>)>>,
    /// The exclusion list of every unconfirmed-transactions request, in order.
    unconfirmed_asked: Mutex<Vec<Vec<[u8; 32]>>>,
    /// While set, an unconfirmed-transactions request never ends by itself.
    hang_unconfirmed: AtomicBool,
    /// While set, the peers send their transactions whatever the exclusion list says.
    ignore_exclusion: AtomicBool,
    /// The peer the transactions are said to come from, when the network names sources.
    tx_source: Mutex<Option<IpAddr>>,
    /// The peers the pool's refusals were held against.
    blamed: Mutex<Vec<IpAddr>>,
    /// The transactions released to be served again, with the memory each was left.
    released: Mutex<Vec<(Vec<Vec<u8>>, Duration)>>,
    /// While set, the node holds fewer peers than its minimum, so the idle follower re-seeds.
    below_minimum: AtomicBool,
    /// While set, a re-seed that began does not end by itself (a seed that does not answer).
    hold_reseed: AtomicBool,
    /// Set from the start of a re-seed to its end: the peer table is open (every seed forgotten).
    reseeding: AtomicBool,
    /// The requests for blocks or transactions that read the peer list while the table was open.
    read_while_open: AtomicUsize,
}

impl Peers {
    fn new(per_call: usize, chain: Vec<Vec<u8>>) -> Arc<Peers> {
        let peers = Peers {
            chain: Mutex::new(chain),
            ..Peers::default()
        };
        peers.per_call.store(per_call, Ordering::SeqCst);
        Arc::new(peers)
    }

    fn height(&self) -> u32 {
        u32::try_from(self.chain.lock().unwrap().len()).unwrap() + 1
    }

    fn push(&self, bytes: Vec<u8>) {
        self.chain.lock().unwrap().push(bytes);
    }

    fn asked(&self) -> Vec<u32> {
        self.asked.lock().unwrap().clone()
    }

    /// The pages asked of `peer` so far.
    fn pages_of(&self, peer: IpAddr) -> usize {
        (self.pages.lock().unwrap().iter())
            .filter(|(of, ..)| *of == peer)
            .count()
    }
}

/// What `of` lists for `peer`, if anything.
fn listed<T: Copy>(of: &Mutex<Vec<(IpAddr, T)>>, peer: IpAddr) -> Option<T> {
    (of.lock().unwrap().iter())
        .find(|(ip, _)| *ip == peer)
        .map(|(_, value)| *value)
}

struct Scripted(Arc<Peers>);

impl Network for Scripted {
    async fn boot(&self) -> Result<(), BootError> {
        if self.0.fail_boot {
            Err(BootError("no seed answered".to_owned()))
        } else {
            Ok(())
        }
    }

    async fn refresh(&self, what: Refresh) {
        self.0.refreshes.lock().unwrap().push(what);
        if what == Refresh::Reseed && self.0.below_minimum.load(Ordering::SeqCst) {
            self.0.reseeding.store(true, Ordering::SeqCst);
            while self.0.hold_reseed.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            self.0.reseeding.store(false, Ordering::SeqCst);
        }
        if what == Refresh::Reverify {
            let downloads = self.0.asked.lock().unwrap().len();
            self.0.downloads_at_reverify.lock().unwrap().push(downloads);
            let fresh = std::mem::take(&mut *self.0.claims_after_reverify.lock().unwrap());
            if !fresh.is_empty() {
                *self.0.claims.lock().unwrap() = fresh;
            }
        }
    }

    async fn download(&self, from: u32, _request: Request) -> Vec<PeerBlock> {
        self.0.asked.lock().unwrap().push(from);
        if self.0.reseeding.load(Ordering::SeqCst) {
            self.0.read_while_open.fetch_add(1, Ordering::SeqCst);
        }
        while self.0.hold_downloads.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let per_call = self.0.per_call.load(Ordering::SeqCst);
        let chain = self.0.chain.lock().unwrap();
        let start = usize::try_from(from).unwrap().saturating_sub(1);
        // A block is served by peer 1 the first time and by peer 2 after that.
        let mut first = self.0.first_server.lock().unwrap();
        chain
            .iter()
            .skip(start)
            .take(per_call)
            .map(|bytes| {
                let block = peer_block(bytes, ip(1));
                let seen = first.iter().any(|(id, _)| *id == block.id);
                if !seen {
                    first.push((block.id, ip(1)));
                }
                let by = if seen { ip(2) } else { ip(1) };
                self.0.served.lock().unwrap().push(block.height);
                PeerBlock { ip: by, ..block }
            })
            .collect()
    }

    fn network_height(&self) -> u32 {
        self.0.height()
    }

    fn has_minimum_peers(&self) -> bool {
        !self.0.below_minimum.load(Ordering::SeqCst)
    }

    fn claims(&self) -> Vec<TipClaim> {
        let mut claims = self.0.claims.lock().unwrap().clone();
        claims.extend(self.0.renewed_claim.lock().unwrap().map(|claim| {
            let asked = u8::try_from(self.0.pages_of(claim.peer) % 250).unwrap();
            let id = BlockId::from_bytes([asked; 32]);
            TipClaim { id, ..claim }
        }));
        claims
    }

    async fn fetch_page(&self, peer: IpAddr, after: u32, limit: u32) -> Page {
        self.0.pages.lock().unwrap().push((peer, after, limit));
        if self.0.hold_after_page.swap(false, Ordering::SeqCst) {
            self.0.hold_downloads.store(true, Ordering::SeqCst);
        }
        let waits = &self.0.page_waits;
        if waits
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok()
        {
            return Page::Wait(Duration::from_millis(20));
        }
        if let Some(wait) = listed(&self.0.budget_used, peer) {
            return Page::Wait(wait);
        }
        if let Some(delay) = listed(&self.0.slow_pages, peer) {
            tokio::time::sleep(delay).await;
        }
        let asked = usize::try_from(limit).unwrap();
        let limit = listed(&self.0.small_pages, peer).map_or(asked, |most| most.min(asked));
        let own = self.0.branch_of.lock().unwrap();
        let own = own
            .iter()
            .find(|(of, _)| *of == peer)
            .map(|(_, chain)| chain);
        let branch = own
            .cloned()
            .unwrap_or_else(|| self.0.branch.lock().unwrap().clone());
        let start = usize::try_from(after).unwrap().saturating_sub(1);
        let blocks: Vec<PeerBlock> = (branch.iter())
            .skip(start)
            .take(limit)
            .map(|bytes| peer_block(bytes, peer))
            .collect();
        if blocks.is_empty() {
            Page::Unavailable
        } else if blocks.len() < asked {
            Page::Last(blocks)
        } else {
            Page::Blocks(blocks)
        }
    }

    fn conflicting(&self, ip: IpAddr, _claimed: BlockId) {
        self.0.conflicts.lock().unwrap().push(ip);
    }

    fn bad_object(&self, ip: IpAddr) {
        self.0.bad_objects.lock().unwrap().push(ip);
        // The supplier is scored, so it is no source and names no tip any more.
        self.0
            .claims
            .lock()
            .unwrap()
            .retain(|claim| claim.peer != ip);
    }

    fn bad_branch(&self, ip: IpAddr) {
        self.0.bad_branches.lock().unwrap().push(ip);
    }

    async fn broadcast(&self, block: Arc<StoredBlock>) {
        self.0.broadcast_attempts.fetch_add(1, Ordering::SeqCst);
        while self.0.hang_broadcasts.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let delay = self.0.broadcast_delay_ms.load(Ordering::SeqCst);
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        self.0
            .broadcasts
            .lock()
            .unwrap()
            .push(BlockId::from_bytes(block.block.id));
    }

    fn synced(&self) {
        self.0.synced_calls.fetch_add(1, Ordering::SeqCst);
    }

    async fn unconfirmed(&self, exclude: &[[u8; 32]]) -> Vec<Vec<u8>> {
        self.0
            .unconfirmed_asked
            .lock()
            .unwrap()
            .push(exclude.to_vec());
        if self.0.reseeding.load(Ordering::SeqCst) {
            self.0.read_while_open.fetch_add(1, Ordering::SeqCst);
        }
        while self.0.hang_unconfirmed.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let ignore = self.0.ignore_exclusion.load(Ordering::SeqCst);
        let held = self.0.held_by_peers.lock().unwrap();
        (held.iter())
            .filter(|(id, _)| ignore || !exclude.contains(id))
            .map(|(_, bytes)| bytes.clone())
            .collect()
    }

    async fn unconfirmed_from(&self, exclude: &[[u8; 32]]) -> Vec<(Option<IpAddr>, Vec<u8>)> {
        let from = *self.0.tx_source.lock().unwrap();
        let served = self.unconfirmed(exclude).await;
        served.into_iter().map(|bytes| (from, bytes)).collect()
    }

    fn refused_transaction(&self, ip: IpAddr) {
        self.0.blamed.lock().unwrap().push(ip);
    }

    fn release_transactions(&self, bytes: &[Vec<u8>], keep: Duration) {
        if !bytes.is_empty() {
            self.0.released.lock().unwrap().push((bytes.to_vec(), keep));
        }
    }
}

/// What the sink heard, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Heard {
    Refused(BlockId, Verdict),
    Matched(BlockId, u32),
    Scored(IpAddr),
}

#[derive(Default)]
struct Sink {
    heard: Mutex<Vec<Heard>>,
    node: OnceLock<NodeHandle>,
    peers: OnceLock<Arc<Peers>>,
    faults: Mutex<PendingFaults<IpAddr>>,
}

impl Sink {
    fn heard(&self) -> Vec<Heard> {
        self.heard.lock().unwrap().clone()
    }
}

impl BlockSink for Sink {
    fn refused(&self, refused: Refused<'_>) {
        let id = peer_block(&refused.block.bytes, ip(0)).id;
        self.heard
            .lock()
            .unwrap()
            .push(Heard::Refused(id, refused.verdict));
        // The policy a sink that scores peers follows: a bad body is remembered with its sender
        // (never the node's own forger), and nobody is scored.
        if refused.verdict == Verdict::BadBody && !refused.from_forger {
            let sender = self.peers.get().and_then(|peers| {
                let first = peers.first_server.lock().unwrap();
                first
                    .iter()
                    .find(|(known, _)| *known == id)
                    .map(|(_, ip)| *ip)
            });
            if let Some(sender) = sender {
                self.faults.lock().unwrap().record(id, sender, 0);
            }
        }
    }

    fn matched(&self, id: &BlockId) {
        // The view is published before the sink hears of the block.
        let tip = self
            .node
            .get()
            .map_or(0, |node| node.status().unwrap().height);
        self.heard.lock().unwrap().push(Heard::Matched(*id, tip));
        for sender in self.faults.lock().unwrap().matched(id) {
            self.heard.lock().unwrap().push(Heard::Scored(sender));
        }
    }
}

/// The real processor, except that the n-th call (counting from 0) answers a verdict the test names.
struct Verdicts {
    script: Mutex<VecDeque<(usize, ProcessError)>>,
    calls: AtomicUsize,
}

impl BlockProcess for Verdicts {
    fn process(
        &self,
        state: &mut State,
        ctx: &ProcessContext<'_>,
        block: &IncomingBlock,
    ) -> Result<Processed, ProcessError> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        let mut script = self.script.lock().unwrap();
        if script.front().is_some_and(|(at, _)| *at == call) {
            return Err(script.pop_front().unwrap().1);
        }
        drop(script);
        BlockProcessor.process(state, ctx, block)
    }
}

/// Hands blocks to the node; the first `busy` pushes answer that the queue is full, and the
/// node's applied height is read when each block of `watch` is pushed.
struct Hands {
    node: NodeHandle,
    busy: AtomicUsize,
    busy_answers: AtomicUsize,
    watch: Vec<u32>,
    at_push: Mutex<Vec<(u32, u32)>>,
    /// How many times the follower said it forgot the blocks it handed.
    forgot: AtomicUsize,
}

/// The hands the test keeps a handle on while the follower owns the other.
struct Shared(Arc<Hands>);

impl Handoff for Shared {
    fn push(&self, block: &PeerBlock) -> Result<(), HandoffError> {
        self.0.push(block)
    }

    fn forget(&self) {
        self.0.forgot.fetch_add(1, Ordering::SeqCst);
    }
}

impl Hands {
    fn push(&self, block: &PeerBlock) -> Result<(), HandoffError> {
        if self.watch.contains(&block.height) {
            let tip = self.node.status().unwrap().height;
            self.at_push.lock().unwrap().push((block.height, tip));
        }
        if self
            .busy
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok()
        {
            self.busy_answers.fetch_add(1, Ordering::SeqCst);
            return Err(HandoffError::Busy);
        }
        self.node.push(block)
    }
}

fn timing() -> Timing {
    Timing {
        retry_busy: Duration::from_millis(5),
        drain_wait: Duration::from_secs(20),
        not_synced_wait: Duration::from_millis(20),
        no_block_wait: Duration::from_millis(20),
        poll: Duration::from_millis(20),
        poll_timeout: Duration::from_secs(1),
        reseed: Duration::from_millis(100),
        rediscover: Duration::from_secs(60),
        stall: Duration::from_secs(60),
        paced_poll: Duration::from_millis(10),
        broadcast_wait: Duration::from_secs(1),
        nudge_grace: Duration::from_millis(100),
        far_ahead_wait: Duration::from_millis(100),
        tx_poll: Duration::from_millis(40),
        tx_poll_timeout: Duration::from_millis(300),
    }
}

/// A network, a scratch store, a clock and the sink.
struct Fixture {
    net: Arc<Net>,
    scratch: Scratch,
    clock: Arc<ManualClock>,
    sink: Arc<Sink>,
    /// The first pause after a block too far ahead of the clock.
    far_ahead_wait: Duration,
    /// How long a send in flight is given to end after a nudge.
    nudge_grace: Duration,
    /// The blocks of a page.
    chunk_blocks: u32,
}

impl Fixture {
    fn new(name: &str) -> Fixture {
        Fixture {
            net: Arc::new(Net::new(3, 4, Limits::default())),
            scratch: Scratch::new(&format!("follower-{name}")),
            clock: Arc::new(ManualClock::new(0)),
            sink: Arc::new(Sink::default()),
            far_ahead_wait: timing().far_ahead_wait,
            nudge_grace: timing().nudge_grace,
            chunk_blocks: 400,
        }
    }

    /// The next `count` blocks (heights 2 up) and the state after each (index `n` is the state at
    /// height `n + 1`).
    fn chain(&self, count: usize) -> (Vec<Vec<u8>>, Vec<State>) {
        let mut state = self.net.genesis_state();
        let mut states = vec![state.clone()];
        let mut blocks = Vec::new();
        for _ in 0..count {
            blocks.extend(self.net.grow(&mut state, 1));
            states.push(state.clone());
        }
        (blocks, states)
    }

    /// `count` blocks on `state` that differ from the ones `chain` makes (other amounts).
    fn branch(&self, state: &State, count: usize) -> Vec<Vec<u8>> {
        let mut state = state.clone();
        let mut blocks = Vec::new();
        for n in 0..count {
            let to = self.net.others[(n + 2) % self.net.others.len()].address;
            let tx = self.net.transfer(
                &state,
                (n + 1) % self.net.others.len(),
                to,
                7_000 + n as u128,
            );
            let bytes = self.net.forge(&state, &[tx], &Knobs::default());
            self.net
                .process(&mut state, bytes.clone(), common::LATE)
                .expect("a valid block");
            blocks.push(bytes);
        }
        blocks
    }

    /// One block at height 2 whose slot is `skip` slots after the first one, over the genesis
    /// state: made by the production builders, valid, and far in the future when `skip` is large.
    fn block_after_skip(&self, skip: u64) -> Vec<u8> {
        let mut state = self.net.genesis_state();
        let to = self.net.others[1].address;
        let transaction = self.net.transfer(&state, 0, to, 1_000);
        let bytes = self.net.forge(
            &state,
            &[transaction],
            &Knobs {
                skip,
                ..Knobs::default()
            },
        );
        self.net
            .process(&mut state, bytes.clone(), common::LATE)
            .expect("a valid block");
        bytes
    }

    /// The clock one second after the slot of `block`.
    fn clock_after(&self, block: &[u8]) {
        let timestamp = peer_block(block, ip(1)).timestamp;
        self.clock.set((i64::from(timestamp) + 1) * 1000);
    }

    fn spawn<P: BlockProcess + Send + 'static>(&self, limits: QueueLimits, processor: P) -> Node {
        let config = NodeConfig {
            rules: Rules(Arc::clone(&self.net)),
            pinned: self.net.pinned.clone(),
            genesis_bytes: self.net.genesis.bytes.clone(),
            settings: self.scratch.settings(),
            epoch_seconds: 0,
            limits,
            journal_budget: 256 * 1024 * 1024,
        };
        let mut parts = NodeParts::new(self.clock.clone());
        parts.sink = self.sink.clone();
        let node = Node::spawn(config, parts, processor).expect("the node starts");
        let _ = self.sink.node.set(node.handle());
        node
    }

    /// [`Fixture::spawn`] with the real pool.
    fn spawn_pooled(&self) -> Node {
        let config = NodeConfig {
            rules: Rules(Arc::clone(&self.net)),
            pinned: self.net.pinned.clone(),
            genesis_bytes: self.net.genesis.bytes.clone(),
            settings: self.scratch.settings(),
            epoch_seconds: 0,
            limits: QueueLimits::default(),
            journal_budget: 256 * 1024 * 1024,
        };
        let pool =
            Pool::open(Options::defaults(&self.scratch.dir.join("node"), 2), None).expect("a pool");
        let mut parts = NodeParts::new(self.clock.clone());
        parts.sink = self.sink.clone();
        parts.pool = Some(Box::new(pool));
        let node = Node::spawn(config, parts, BlockProcessor).expect("the node starts");
        let _ = self.sink.node.set(node.handle());
        node
    }

    fn options(&self, entries: Vec<u32>) -> FollowerOptions {
        let mut options = FollowerOptions::new(&self.net.milestones, 0, QueueLimits::default());
        options.timing = timing();
        options.timing.far_ahead_wait = self.far_ahead_wait;
        options.timing.nudge_grace = self.nudge_grace;
        options.entries = entries;
        options.chunk_blocks = self.chunk_blocks;
        options
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime")
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..3_000 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

fn follow(
    fixture: &Fixture,
    node: &Node,
    peers: &Arc<Peers>,
    entries: Vec<u32>,
) -> (
    tokio::task::JoinHandle<Result<(), FollowerError>>,
    FollowerHandle,
    Arc<Hands>,
) {
    let hands = Arc::new(Hands {
        node: node.handle(),
        busy: AtomicUsize::new(0),
        busy_answers: AtomicUsize::new(0),
        watch: entries.clone(),
        at_push: Mutex::new(Vec::new()),
        forgot: AtomicUsize::new(0),
    });
    follow_with(fixture, node, peers, entries, hands)
}

fn follow_with(
    fixture: &Fixture,
    node: &Node,
    peers: &Arc<Peers>,
    entries: Vec<u32>,
    hands: Arc<Hands>,
) -> (
    tokio::task::JoinHandle<Result<(), FollowerError>>,
    FollowerHandle,
    Arc<Hands>,
) {
    let (follower, handle) = Follower::new(FollowerParts {
        network: Scripted(Arc::clone(peers)),
        handoff: Shared(Arc::clone(&hands)),
        node: node.handle(),
        clock: fixture.clock.clone(),
        options: fixture.options(entries),
    });
    (tokio::spawn(follower.run()), handle, hands)
}

fn status(handle: &FollowerHandle) -> DriverStatus {
    handle.status()
}

#[test]
fn a_node_is_brought_to_the_tip_and_reported_synced_without_broadcasting_what_it_downloaded() {
    let fixture = Fixture::new("sync");
    let (blocks, states) = fixture.chain(12);
    fixture.clock_after(&blocks[11]);
    let peers = Peers::new(5, blocks.clone());
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        let tip = node.handle().status().unwrap();
        assert_eq!((tip.height, tip.id), (13, states[12].tip().id));
        let seen = status(&handle);
        assert!(seen.booted && seen.idle);
        assert_eq!(seen.downloaded, 12);
        assert_eq!(seen.state, FollowState::Idle);
        assert_eq!(peers.synced_calls.load(Ordering::SeqCst), 1);
        // The download starts at the tip and goes on from the last block it handed.
        assert_eq!(&peers.asked()[..3], &[1, 6, 11]);
        assert!(
            peers.broadcasts.lock().unwrap().is_empty(),
            "nothing it downloaded is broadcast"
        );
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn a_run_is_handed_in_pieces_and_the_node_has_applied_the_one_before_a_milestone() {
    let fixture = Fixture::new("pieces");
    let (blocks, _) = fixture.chain(11);
    fixture.clock_after(&blocks[10]);
    let peers = Peers::new(100, blocks);
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, hands) = follow(&fixture, &node, &peers, vec![5, 9]);
        until("synced", || status(&handle).synced).await;
        assert_eq!(node.handle().status().unwrap().height, 12);
        // When the block that starts a milestone was handed, the block before it was applied.
        let at_push = hands.at_push.lock().unwrap().clone();
        assert_eq!(at_push, vec![(5, 4), (9, 8)]);
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn a_full_queue_makes_the_follower_wait_and_offer_again_and_nobody_is_blamed() {
    let fixture = Fixture::new("busy");
    let (blocks, _) = fixture.chain(6);
    fixture.clock_after(&blocks[5]);
    let peers = Peers::new(100, blocks);
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let hands = Arc::new(Hands {
            node: node.handle(),
            busy: AtomicUsize::new(9),
            busy_answers: AtomicUsize::new(0),
            watch: Vec::new(),
            at_push: Mutex::new(Vec::new()),
            forgot: AtomicUsize::new(0),
        });
        let (task, handle, hands) = follow_with(&fixture, &node, &peers, Vec::new(), hands);
        until("synced", || status(&handle).synced).await;
        assert_eq!(node.handle().status().unwrap().height, 7);
        assert_eq!(hands.busy_answers.load(Ordering::SeqCst), 9);
        assert_eq!(status(&handle).downloaded, 6, "each block counted once");
        assert!(
            fixture
                .sink
                .heard()
                .iter()
                .all(|h| matches!(h, Heard::Matched(..)))
        );
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn blocks_held_for_their_slot_are_not_downloaded_again_and_apply_when_the_slot_starts() {
    let fixture = Fixture::new("held");
    let (blocks, states) = fixture.chain(10);
    // The clock is inside the slot of height 9: heights 10 and 11 are held.
    fixture.clock_after(&blocks[7]);
    let peers = Peers::new(100, blocks.clone());
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("height 9", || node.handle().status().unwrap().height == 9).await;
        until("the held blocks are handed", || {
            status(&handle)
                .last_downloaded
                .is_some_and(|l| l.height == 11)
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(node.handle().status().unwrap().height, 9);
        assert!(
            peers.asked().iter().all(|from| *from == 1 || *from == 11),
            "never from the tip below the last block handed: {:?}",
            peers.asked()
        );
        fixture.clock_after(&blocks[9]);
        node.handle().wake();
        until("height 11", || node.handle().status().unwrap().height == 11).await;
        assert_eq!(node.handle().status().unwrap().id, states[10].tip().id);
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// The node's clock is `clock_secs` and the only block of the peers has a slot far past the
/// 120 seconds the node holds a block ahead: the node drops it, and the follower asks for it again
/// with pauses that grow, not at network speed. When the clock comes within the bound the block is
/// held and judged at its slot.
fn a_block_far_ahead_of_the_clock_is_asked_for_with_pauses(name: &str, clock_secs: i64) {
    let fixture = Fixture::new(name);
    let far = fixture.block_after_skip(40);
    let slot = i64::from(peer_block(&far, ip(1)).timestamp);
    assert!(slot > clock_secs + 120, "the block is far ahead: {slot}");
    fixture.clock.set(clock_secs * 1000);
    let peers = Peers::new(100, vec![far]);
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("the first request", || !peers.asked().is_empty()).await;
        // Over 1.2 seconds the pauses are 0.1, 0.2 and 0.4 seconds: the block is asked for about
        // four times in all. Without a pause the follower asks every 20 ms, about sixty times.
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        let asked = peers.asked().len();
        assert!(
            (3..=6).contains(&asked),
            "{asked} requests: {:?}",
            peers.asked()
        );
        assert_eq!(node.handle().status().unwrap().height, 1);
        assert!(!task.is_finished(), "the follower goes on, it did not fail");
        // The clock comes within the bound: the block is handed and held, not asked for from the
        // tip again, and applied when its slot starts.
        fixture.clock.set((slot - 100) * 1000);
        until("the block is held", || {
            node.handle().queue_status().borrow().held == 1
        })
        .await;
        let before = peers.asked().len();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            peers.asked()[before..].iter().all(|from| *from > 1),
            "a held block is not downloaded again: {:?}",
            peers.asked()
        );
        assert_eq!(
            node.handle().status().unwrap().height,
            1,
            "not before its slot"
        );
        fixture.clock.set((slot + 1) * 1000);
        node.handle().wake();
        until("height 2", || node.handle().status().unwrap().height == 2).await;
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn a_far_block_dropped_while_the_follower_is_idle_is_asked_for_with_growing_pauses() {
    // The clock reads the genesis time: the tip is young, the follower polls for the next block.
    a_block_far_ahead_of_the_clock_is_asked_for_with_pauses("far-idle", 0);
}

#[test]
fn a_far_block_dropped_while_the_follower_syncs_is_asked_for_with_growing_pauses() {
    // The clock is 30 s past the genesis block: the tip is old, so the follower syncs again.
    a_block_far_ahead_of_the_clock_is_asked_for_with_pauses("far-sync", 30);
}

#[test]
fn the_follower_stops_at_once_during_the_pause_after_a_far_block() {
    let mut fixture = Fixture::new("far-stop");
    // A pause of 30 s: only a pause that a stop can end lets the follower end within a second.
    fixture.far_ahead_wait = Duration::from_secs(30);
    let far = fixture.block_after_skip(40);
    let peers = Peers::new(100, vec![far]);
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("the first request", || !peers.asked().is_empty()).await;
        // The block is dropped and the pause begins: no further request comes in the time the
        // follower would otherwise have asked again many times (its poll is 20 ms).
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            peers.asked().len(),
            1,
            "the follower pauses: {:?}",
            peers.asked()
        );
        handle.stop();
        tokio::time::timeout(Duration::from_millis(400), task)
            .await
            .expect("the follower ends at once")
            .unwrap()
            .unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn a_nudge_does_not_end_the_pause_after_a_far_block() {
    let mut fixture = Fixture::new("far-nudge");
    fixture.far_ahead_wait = Duration::from_secs(30);
    let far = fixture.block_after_skip(40);
    let peers = Peers::new(100, vec![far]);
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("the first request", || !peers.asked().is_empty()).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(peers.asked().len(), 1, "the follower pauses");
        handle.refetch();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            peers.asked().len(),
            1,
            "a nudge does not shorten the pause: {:?}",
            peers.asked()
        );
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn a_block_that_arrives_another_way_ends_the_pause_after_a_far_block() {
    let mut fixture = Fixture::new("far-moved");
    fixture.far_ahead_wait = Duration::from_secs(30);
    let far = fixture.block_after_skip(40);
    let (blocks, _) = fixture.chain(1);
    let peers = Peers::new(100, vec![far]);
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("the first request", || !peers.asked().is_empty()).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(peers.asked().len(), 1, "the follower pauses");
        // The next block comes in by a post, not through the follower: the tip moves on, and
        // the pause belonged to the block above the old tip.
        fixture.clock_after(&blocks[0]);
        node.handle()
            .handle_incoming_block(
                IncomingBlock {
                    bytes: blocks[0].clone(),
                },
                false,
            )
            .unwrap();
        until("height 2", || node.handle().status().unwrap().height == 2).await;
        // The pause is 30 s: a follower that kept it would ask again only when it ended.
        tokio::time::timeout(
            Duration::from_secs(5),
            until("a request from the new tip", || {
                peers.asked().iter().any(|from| *from >= 2)
            }),
        )
        .await
        .expect("the pause ends when the tip moves");
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn a_body_the_node_drops_is_downloaded_again_and_the_sink_hears_the_match_after_the_refusal() {
    let fixture = Fixture::new("badbody");
    let (blocks, states) = fixture.chain(6);
    fixture.clock_after(&blocks[5]);
    let peers = Peers::new(100, blocks.clone());
    let _ = fixture.sink.peers.set(Arc::clone(&peers));
    // The node's third call (the block at height 4) answers a bad body, a verdict and no change of
    // the block; the blocks behind it name a parent the node does not have and are refused.
    let script = VecDeque::from([(2, ProcessError::BadBody("payload_root_mismatch"))]);
    let processor = Verdicts {
        script: Mutex::new(script),
        calls: AtomicUsize::new(0),
    };
    let node = fixture.spawn(QueueLimits::default(), processor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("height 7", || node.handle().status().unwrap().height == 7).await;
        assert_eq!(node.handle().status().unwrap().id, states[6].tip().id);
        let id4 = peer_block(&blocks[2], ip(1)).id;
        let heard = fixture.sink.heard();
        let refused = heard
            .iter()
            .position(|h| *h == Heard::Refused(id4, Verdict::BadBody))
            .expect("the bad body was reported");
        let matched = heard
            .iter()
            .position(|h| matches!(h, Heard::Matched(id, _) if *id == id4))
            .expect("the matching body was applied");
        assert!(refused < matched, "{heard:?}");
        // The match is heard once per applied block, after the view shows the block.
        let matches: Vec<(BlockId, u32)> = heard
            .iter()
            .filter_map(|h| match h {
                Heard::Matched(id, tip) => Some((*id, *tip)),
                Heard::Refused(..) | Heard::Scored(_) => None,
            })
            .collect();
        assert_eq!(matches.len(), 6, "{heard:?}");
        // Each match is heard with the tip at or above the matched block's height (the node's
        // jobs may take the blocks one by one or several together).
        let height_of = |id: &BlockId| {
            (blocks.iter())
                .map(|bytes| peer_block(bytes, ip(1)))
                .find(|block| block.id == *id)
                .expect("a block of the chain")
                .height
        };
        assert!(
            matches.iter().all(|(id, tip)| *tip >= height_of(id)),
            "{matches:?}"
        );
        // The peer that served the dropped body is scored once, after the matching body (from the
        // second peer) was applied, and nobody else is.
        let scored: Vec<usize> = heard
            .iter()
            .enumerate()
            .filter_map(|(at, h)| matches!(h, Heard::Scored(_)).then_some(at))
            .collect();
        assert_eq!(scored.len(), 1, "{heard:?}");
        assert!(matched < scored[0] && refused < scored[0]);
        assert_eq!(heard[scored[0]], Heard::Scored(ip(1)));
        assert!(
            heard[..matched]
                .iter()
                .all(|h| !matches!(h, Heard::Scored(_))),
            "nobody is scored before the matching body is applied"
        );
        assert!(
            peers.asked().contains(&3),
            "block 4 was asked for again from the tip: {:?}",
            peers.asked()
        );
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// The claim of the peer at `ip(1)` to the tip of `chain` (blocks from height 2), whose common block
/// with the node's chain is at `common`.
fn claim_of(chain: &[Vec<u8>], common: u32, peer: u8) -> TipClaim {
    let tip = peer_block(chain.last().unwrap(), ip(peer));
    TipClaim {
        peer: ip(peer),
        id: tip.id,
        height: tip.height,
        max_height_prevoted: 0,
        timestamp: tip.timestamp,
        common,
        received_at: None,
    }
}

/// A node that holds `ours` (blocks from height 2).
fn holding(fixture: &Fixture, ours: &[Vec<u8>]) -> Node {
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    for bytes in ours {
        node.handle()
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            )
            .unwrap();
    }
    node
}

/// Our chain to height 8 and the peers' chain that forks after height 4 and reaches height 9.
fn two_branches(fixture: &Fixture) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (ours, states) = fixture.chain(7);
    let mut theirs = ours[..3].to_vec();
    theirs.extend(fixture.branch(&states[3], 5));
    (ours, theirs)
}

/// Run the follower until the node's tip is the tip of `theirs`.
fn follow_to_their_tip(fixture: &Fixture, node: &Node, peers: &Arc<Peers>, theirs: &[Vec<u8>]) {
    let theirs_tip = peer_block(theirs.last().unwrap(), ip(1)).id;
    runtime().block_on(async {
        until("our chain", || node.handle().status().unwrap().height == 8).await;
        let (task, handle, hands) = follow(fixture, node, peers, Vec::new());
        until("the peers' branch", || {
            let tip = node.handle().status().unwrap();
            tip.id == theirs_tip && status(&handle).synced
        })
        .await;
        // The blocks handed before the switch are no longer counted on.
        assert!(hands.forgot.load(Ordering::SeqCst) >= 1);
        assert!(
            peers
                .refreshes
                .lock()
                .unwrap()
                .contains(&Refresh::AfterFork)
        );
        handle.stop();
        task.await.unwrap().unwrap();
    });
}

#[test]
fn a_better_branch_is_fetched_from_its_peer_and_followed() {
    let fixture = Fixture::new("branch");
    let (ours, theirs) = two_branches(&fixture);
    fixture.clock_after(theirs.last().unwrap());
    let node = holding(&fixture, &ours);
    let peers = Peers::new(100, theirs.clone());
    *peers.claims.lock().unwrap() = vec![claim_of(&theirs, 4, 1)];
    *peers.branch.lock().unwrap() = theirs.clone();
    follow_to_their_tip(&fixture, &node, &peers, &theirs);
    // One page, asked of the claiming peer after the common block.
    assert_eq!(peers.pages.lock().unwrap()[0], (ip(1), 4, 400));
    assert_eq!(node.handle().status().unwrap().height, 9);
    node.stop().unwrap();
}

#[test]
fn the_branch_fetch_waits_for_the_page_budget() {
    let fixture = Fixture::new("branch-budget");
    let (ours, theirs) = two_branches(&fixture);
    fixture.clock_after(theirs.last().unwrap());
    let node = holding(&fixture, &ours);
    let peers = Peers::new(100, theirs.clone());
    *peers.claims.lock().unwrap() = vec![claim_of(&theirs, 4, 1)];
    *peers.branch.lock().unwrap() = theirs.clone();
    peers.page_waits.store(2, Ordering::SeqCst);
    follow_to_their_tip(&fixture, &node, &peers, &theirs);
    // Two answers to wait, then the page: the same page asked again each time.
    let pages = peers.pages.lock().unwrap().clone();
    assert_eq!(pages[..3], [(ip(1), 4, 400); 3]);
    node.stop().unwrap();
}

/// The peers' claims rest on their last full verifications: one made before the peers moved to
/// another branch names no other tip. After the third empty download in a row the follower has the
/// peers verified again, and the claim that verification gives is fetched and followed.
#[test]
fn the_peers_are_verified_again_after_three_empty_downloads_and_their_branch_followed() {
    let fixture = Fixture::new("branch-reverify");
    let (ours, theirs) = two_branches(&fixture);
    fixture.clock_after(theirs.last().unwrap());
    let node = holding(&fixture, &ours);
    // The downloads serve the peers' branch, whose blocks do not follow the node's tip; no claim
    // until the peers are verified again.
    let peers = Peers::new(100, theirs.clone());
    *peers.claims_after_reverify.lock().unwrap() = vec![claim_of(&theirs, 4, 1)];
    *peers.branch.lock().unwrap() = theirs.clone();
    follow_to_their_tip(&fixture, &node, &peers, &theirs);
    assert_eq!(peers.downloads_at_reverify.lock().unwrap()[0], 3);
    assert_eq!(peers.pages.lock().unwrap()[0], (ip(1), 4, 400));
    node.stop().unwrap();
}

#[test]
fn a_shorter_branch_held_by_most_peers_does_not_take_the_tip() {
    let fixture = Fixture::new("branch-shorter");
    let (ours, states) = fixture.chain(7);
    let mut theirs = ours[..3].to_vec();
    theirs.extend(fixture.branch(&states[3], 2));
    fixture.clock_after(ours.last().unwrap());
    let node = holding(&fixture, &ours);
    let peers = Peers::new(100, theirs.clone());
    // Three peers name the shorter branch; no peer names ours.
    *peers.claims.lock().unwrap() = (1..=3).map(|n| claim_of(&theirs, 4, n)).collect();
    *peers.branch.lock().unwrap() = theirs.clone();
    let ours_tip = peer_block(ours.last().unwrap(), ip(1)).id;
    runtime().block_on(async {
        until("our chain", || node.handle().status().unwrap().height == 8).await;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        // Many polls of the idle follower.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(node.handle().status().unwrap().id, ours_tip);
        assert!(peers.pages.lock().unwrap().is_empty(), "no page was asked");
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn an_idle_node_on_a_worse_branch_finds_the_better_one() {
    let fixture = Fixture::new("branch-idle");
    let (ours, states) = fixture.chain(5);
    let mut theirs = ours[..3].to_vec();
    theirs.extend(fixture.branch(&states[3], 5));
    fixture.clock_after(ours.last().unwrap());
    let node = holding(&fixture, &ours);
    // At first the peers hold our chain and name no other tip.
    let peers = Peers::new(100, ours.clone());
    let theirs_tip = peer_block(theirs.last().unwrap(), ip(1)).id;
    runtime().block_on(async {
        until("our chain", || node.handle().status().unwrap().height == 6).await;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        // Then a peer names the longer branch that forks after height 4, whose slots have come.
        fixture.clock_after(theirs.last().unwrap());
        *peers.branch.lock().unwrap() = theirs.clone();
        *peers.chain.lock().unwrap() = theirs.clone();
        *peers.claims.lock().unwrap() = vec![claim_of(&theirs, 4, 1)];
        until("the peers' branch", || {
            node.handle().status().unwrap().id == theirs_tip && status(&handle).synced
        })
        .await;
        assert_eq!(peers.pages.lock().unwrap()[0], (ip(1), 4, 400));
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn a_branch_whose_first_block_does_not_link_changes_nothing() {
    let fixture = Fixture::new("branch-unlinked");
    let (ours, states) = fixture.chain(7);
    // The branch forks after height 3, but the claim names height 4 as the common block (a
    // verification made before the peer's chain moved).
    let mut theirs = ours[..2].to_vec();
    theirs.extend(fixture.branch(&states[2], 6));
    fixture.clock_after(ours.last().unwrap());
    let node = holding(&fixture, &ours);
    let peers = Peers::new(100, ours.clone());
    *peers.claims.lock().unwrap() = vec![claim_of(&theirs, 4, 1)];
    *peers.branch.lock().unwrap() = theirs.clone();
    let ours_tip = peer_block(ours.last().unwrap(), ip(1)).id;
    runtime().block_on(async {
        until("our chain", || node.handle().status().unwrap().height == 8).await;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("the page", || !peers.pages.lock().unwrap().is_empty()).await;
        until("synced", || status(&handle).synced).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(node.handle().status().unwrap().id, ours_tip);
        // The candidate was abandoned: its page is not asked again.
        assert_eq!(*peers.pages.lock().unwrap(), vec![(ip(1), 4, 400)]);
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// A branch one of whose blocks is not what its peer should serve is refused on the node's isolated
/// copy, before anything live changes, and its peer is named to the network side: a block by a
/// validator in another's slot (signed with its own valid key) breaks a rule of the branch (a bad
/// branch); a block of the scheduled producer whose witness was made with another validator's valid
/// key is a bad object of its supplier. Either candidate is abandoned and the node keeps its tip.
#[test]
fn a_branch_that_breaks_a_rule_or_holds_a_bad_object_is_refused_with_no_revert_and_its_peer_named()
{
    capture_lines();
    for object in [false, true] {
        let fixture = Fixture::new(&format!("branch-refused-{object}"));
        let (ours, states) = fixture.chain(7);
        // Theirs forks after height 4: one valid block, then the one the peer should not serve,
        // then claims height 9.
        let mut theirs = ours[..3].to_vec();
        theirs.extend(fixture.branch(&states[3], 1));
        let mut state = states[3].clone();
        fixture
            .net
            .process(&mut state, theirs[3].clone(), common::LATE)
            .expect("a valid block");
        let scheduled = *state
            .round()
            .scheduled(u64::from(state.tip().timestamp) / u64::from(fixture.net.block_time()) + 1)
            .expect("a producer");
        let other = (fixture.net.validators.iter())
            .find(|v| v.account.address != scheduled)
            .expect("another validator");
        let knobs = if object {
            Knobs {
                signer: Some(&other.consensus),
                ..Knobs::default()
            }
        } else {
            Knobs {
                producer: Some(other.account.address),
                ..Knobs::default()
            }
        };
        theirs.push(fixture.net.forge(&state, &[], &knobs));
        fixture.clock_after(ours.last().unwrap());
        let node = holding(&fixture, &ours);
        let peers = Peers::new(100, ours.clone());
        let mut claim = claim_of(&theirs, 4, 1);
        claim.height = 9;
        *peers.claims.lock().unwrap() = vec![claim];
        *peers.branch.lock().unwrap() = theirs.clone();
        let ours_tip = peer_block(ours.last().unwrap(), ip(1)).id;
        runtime().block_on(async {
            until("our chain", || node.handle().status().unwrap().height == 8).await;
            let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
            until("the peer named", || {
                let named = if object {
                    &peers.bad_objects
                } else {
                    &peers.bad_branches
                };
                !named.lock().unwrap().is_empty()
            })
            .await;
            until("synced", || status(&handle).synced).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(node.handle().status().unwrap().id, ours_tip);
            let (objects, branches) = (
                peers.bad_objects.lock().unwrap().clone(),
                peers.bad_branches.lock().unwrap().clone(),
            );
            if object {
                assert_eq!((objects, branches), (vec![ip(1)], Vec::new()));
            } else {
                assert_eq!((objects, branches), (Vec::new(), vec![ip(1)]));
            }
            // The refusal leaves a warning line that names the peer, the claimed height and the
            // verdict (and, for the bad object, the code of the block signature).
            let line = format!(
                "The branch of {} to height 9 was not taken: one of its blocks was refused (InvalidBlock, code ",
                ip(1)
            );
            assert!(lines_with(&line) > usize::from(object), "{line}");
            if object {
                assert_eq!(lines_with("(InvalidBlock, code bad_block_signature)"), 1);
            }
            // The candidate was abandoned: its page is not asked again.
            assert_eq!(*peers.pages.lock().unwrap(), vec![(ip(1), 4, 400)]);
            assert!(
                !(peers.refreshes.lock().unwrap()).contains(&Refresh::AfterFork),
                "nothing was switched"
            );
            handle.stop();
            task.await.unwrap().unwrap();
        });
        node.stop().unwrap();
    }
}

/// After a page with a bad object (the scheduled producer's block whose witness was made with
/// another validator's valid key) the candidate's tip is not abandoned: its supplier is no source
/// any more, and another peer's copy of the same tip, with the producer's own witness, is fetched
/// at once and taken.
#[test]
fn after_a_bad_object_another_peer_s_copy_of_the_same_tip_is_fetched() {
    let fixture = Fixture::new("branch-object-copy");
    let (ours, states) = fixture.chain(4);
    // Theirs forks after height 4 and is one block longer than ours. Its block at height 5 is in
    // the slot after our block's, so no validator signs two blocks for one slot (a pair the node
    // would demote: docs/finality.md section 7, Demotion).
    let mut prefix = ours[..3].to_vec();
    let mut state = states[3].clone();
    let to = fixture.net.others[2 % fixture.net.others.len()].address;
    let transfer = fixture
        .net
        .transfer(&state, 1 % fixture.net.others.len(), to, 7_000);
    let skipped = Knobs {
        skip: 1,
        ..Knobs::default()
    };
    prefix.push(fixture.net.forge(&state, &[transfer], &skipped));
    fixture
        .net
        .process(&mut state, prefix[3].clone(), common::LATE)
        .expect("a valid block");
    let scheduled = *state
        .round()
        .scheduled(u64::from(state.tip().timestamp) / u64::from(fixture.net.block_time()) + 1)
        .expect("a producer");
    let other = (fixture.net.validators.iter())
        .find(|v| v.account.address != scheduled)
        .expect("another validator");
    let poisoned = Knobs {
        signer: Some(&other.consensus),
        ..Knobs::default()
    };
    let mut bad = prefix.clone();
    bad.push(fixture.net.forge(&state, &[], &poisoned));
    let mut good = prefix.clone();
    good.push(fixture.net.forge(&state, &[], &Knobs::default()));
    let tip = peer_block(good.last().unwrap(), ip(2)).id;
    assert_eq!(
        peer_block(bad.last().unwrap(), ip(1)).id,
        tip,
        "one header, two witnesses"
    );
    fixture.clock_after(good.last().unwrap());
    let node = holding(&fixture, &ours);
    let peers = Peers::new(100, ours.clone());
    *peers.branch_of.lock().unwrap() = vec![(ip(1), bad.clone()), (ip(2), good.clone())];
    *peers.claims.lock().unwrap() = vec![claim_of(&bad, 4, 1)];
    runtime().block_on(async {
        until("our chain", || node.handle().status().unwrap().height == 5).await;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("the supplier named", || {
            !peers.bad_objects.lock().unwrap().is_empty()
        })
        .await;
        assert_eq!(*peers.bad_objects.lock().unwrap(), vec![ip(1)]);
        // An honest peer names the same tip: its copy is fetched at the next look and taken.
        peers.claims.lock().unwrap().push(claim_of(&good, 4, 2));
        until("the honest copy", || {
            node.handle().status().unwrap().id == tip
        })
        .await;
        let pages = peers.pages.lock().unwrap().clone();
        assert_eq!(pages.first(), Some(&(ip(1), 4, 400)));
        assert!(pages.contains(&(ip(2), 4, 400)), "{pages:?}");
        assert!(peers.bad_branches.lock().unwrap().is_empty());
        assert_eq!(*peers.bad_objects.lock().unwrap(), vec![ip(1)]);
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// A peer that names a tip and then serves no page of its branch (gone, or answering nothing) does
/// not hide that tip: another peer that names the same tip is asked for the branch at once, and
/// it is taken. No peer is blamed.
#[test]
fn a_supplier_that_serves_no_page_does_not_hide_the_tip_another_peer_serves() {
    let fixture = Fixture::new("branch-supplier");
    let (ours, theirs) = two_branches(&fixture);
    fixture.clock_after(theirs.last().unwrap());
    let node = holding(&fixture, &ours);
    let peers = Peers::new(100, ours.clone());
    // Both name the tip; the first named is asked first, and serves nothing.
    *peers.claims.lock().unwrap() = vec![claim_of(&theirs, 4, 1), claim_of(&theirs, 4, 2)];
    *peers.branch_of.lock().unwrap() = vec![(ip(1), Vec::new()), (ip(2), theirs.clone())];
    let theirs_tip = peer_block(theirs.last().unwrap(), ip(2)).id;
    runtime().block_on(async {
        until("our chain", || node.handle().status().unwrap().height == 8).await;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("their tip", || {
            node.handle().status().unwrap().id == theirs_tip
        })
        .await;
        let pages = peers.pages.lock().unwrap().clone();
        assert_eq!(pages[..2], [(ip(1), 4, 400), (ip(2), 4, 400)]);
        assert!(peers.bad_objects.lock().unwrap().is_empty());
        assert!(peers.bad_branches.lock().unwrap().is_empty());
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// When every peer that names a tip serves no page of its branch, each is asked once, and none
/// again while the node keeps its tip: the follower does not loop on them.
#[test]
fn when_no_supplier_serves_a_page_each_is_asked_once() {
    let fixture = Fixture::new("branch-no-supplier");
    let (ours, theirs) = two_branches(&fixture);
    fixture.clock_after(theirs.last().unwrap());
    let node = holding(&fixture, &ours);
    let peers = Peers::new(100, ours.clone());
    *peers.claims.lock().unwrap() = vec![claim_of(&theirs, 4, 1), claim_of(&theirs, 4, 2)];
    let ours_tip = peer_block(ours.last().unwrap(), ip(1)).id;
    runtime().block_on(async {
        until("our chain", || node.handle().status().unwrap().height == 8).await;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("a page of each", || peers.pages.lock().unwrap().len() >= 2).await;
        // Many polls of the idle follower.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let pages = peers.pages.lock().unwrap().clone();
        assert_eq!(pages, vec![(ip(1), 4, 400), (ip(2), 4, 400)]);
        assert_eq!(node.handle().status().unwrap().id, ours_tip);
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// The claim of the peer at `ip(peer)` to a tip far above every chain here, after the node's block
/// at `common`.
fn claim_far_above(common: u32, peer: u8) -> TipClaim {
    TipClaim {
        peer: ip(peer),
        id: BlockId::from_bytes([0xEE; 32]),
        height: 1_000_000,
        max_height_prevoted: 1_000_000,
        timestamp: 0,
        common,
        received_at: None,
    }
}

/// An idle follower on a node that holds `blocks` less the last, which the clock has reached; the
/// peers serve what the node holds. Runs `body` once it is synced, with the last block to give.
fn synced_before_the_last<F: Future<Output = ()>>(
    name: &str,
    count: usize,
    body: impl FnOnce(Arc<Peers>, FollowerHandle, NodeHandle, Vec<Vec<u8>>) -> F,
) {
    let fixture = Fixture::new(name);
    let (blocks, _) = fixture.chain(count);
    let (last, held) = blocks.split_last().unwrap();
    fixture.clock_after(last);
    let node = holding(&fixture, held);
    let peers = Peers::new(100, held.to_vec());
    let height = u32::try_from(count).unwrap();
    runtime().block_on(async {
        until("our chain", || {
            node.handle().status().unwrap().height == height
        })
        .await;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        body(
            Arc::clone(&peers),
            handle.clone(),
            node.handle(),
            blocks.clone(),
        )
        .await;
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// Give the node `bytes` as its own forger does, and answer how long its announcement takes: at
/// most ten seconds.
async fn announced_after(peers: &Peers, node: &NodeHandle, bytes: &[u8]) -> Option<Duration> {
    let id = peer_block(bytes, ip(1)).id;
    let block = IncomingBlock {
        bytes: bytes.to_vec(),
    };
    node.handle_incoming_block(block, true).unwrap();
    let began = tokio::time::Instant::now();
    while began.elapsed() < Duration::from_secs(10) {
        if peers.broadcasts.lock().unwrap().contains(&id) {
            return Some(began.elapsed());
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    None
}

/// A peer whose page budget is used is left alone until it has a page again: the follower does not
/// wait for it. The node's own block is announced meanwhile, and the follower is idle.
#[test]
fn a_peer_with_no_page_left_does_not_hold_the_follower() {
    synced_before_the_last(
        "branch-budget-used",
        6,
        |peers, handle, node, blocks| async move {
            *peers.budget_used.lock().unwrap() = vec![(ip(3), Duration::from_secs(60))];
            *peers.renewed_claim.lock().unwrap() = Some(claim_far_above(4, 3));
            until("a page asked", || peers.pages_of(ip(3)) >= 1).await;
            let announced = announced_after(&peers, &node, blocks.last().unwrap()).await;
            assert!(announced.is_some(), "the block was not announced in 10 s");
            until("synced again", || status(&handle).synced).await;
            assert_eq!(peers.pages_of(ip(3)), 1, "asked again before it has a page");
        },
    );
}

/// A block the node commits while a peer takes long to answer a page is announced at once.
#[test]
fn a_block_committed_while_a_page_is_awaited_is_announced() {
    synced_before_the_last(
        "branch-slow-page",
        6,
        |peers, handle, node, blocks| async move {
            *peers.slow_pages.lock().unwrap() = vec![(ip(3), Duration::from_secs(30))];
            *peers.claims.lock().unwrap() = vec![claim_far_above(4, 3)];
            until("a page asked", || peers.pages_of(ip(3)) >= 1).await;
            let announced = announced_after(&peers, &node, blocks.last().unwrap()).await;
            assert!(announced.is_some(), "the block was not announced in 10 s");
            assert_eq!(status(&handle).state, FollowState::Branch);
        },
    );
}

/// A peer that names one tip after another and serves none of them takes a small share of the
/// follower's time: after each it is left alone for ten times the time it took.
#[test]
fn a_peer_that_serves_no_tip_it_names_is_left_alone_for_many_times_the_time_it_took() {
    synced_before_the_last(
        "branch-aside",
        6,
        |peers, _handle, _node, _blocks| async move {
            *peers.slow_pages.lock().unwrap() = vec![(ip(3), Duration::from_millis(200))];
            *peers.renewed_claim.lock().unwrap() = Some(claim_far_above(4, 3));
            until("a page asked", || peers.pages_of(ip(3)) >= 1).await;
            // Pages from 0, 2.2 and 4.4 s on, not one after another.
            tokio::time::sleep(Duration::from_secs(5)).await;
            let asked = peers.pages_of(ip(3));
            assert!((2..=3).contains(&asked), "{asked} pages asked in 5 s");
        },
    );
}

/// A peer that serves blocks the node holds, one at a time, toward a tip far above them does not
/// reach it: a page with room for more that ends below the tip named is the last.
#[test]
fn a_page_with_room_that_ends_below_the_named_tip_ends_the_branch() {
    synced_before_the_last(
        "branch-small-pages",
        9,
        |peers, _handle, _node, blocks| async move {
            *peers.small_pages.lock().unwrap() = vec![(ip(3), 1)];
            *peers.branch_of.lock().unwrap() = vec![(ip(3), blocks.clone())];
            *peers.claims.lock().unwrap() = vec![claim_far_above(2, 3)];
            until("a page asked", || peers.pages_of(ip(3)) >= 1).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(peers.pages_of(ip(3)), 1);
        },
    );
}

/// The branch of an honest peer is fetched while another peer names a tip after another above it
/// and serves none.
#[test]
fn a_better_branch_is_followed_beside_a_peer_that_serves_no_tip_it_names() {
    let fixture = Fixture::new("branch-beside");
    let (ours, theirs) = two_branches(&fixture);
    fixture.clock_after(theirs.last().unwrap());
    let node = holding(&fixture, &ours);
    let peers = Peers::new(100, ours.clone());
    *peers.budget_used.lock().unwrap() = vec![(ip(3), Duration::from_secs(60))];
    *peers.renewed_claim.lock().unwrap() = Some(claim_far_above(4, 3));
    *peers.claims.lock().unwrap() = vec![claim_of(&theirs, 4, 1)];
    *peers.branch.lock().unwrap() = theirs.clone();
    let theirs_tip = peer_block(theirs.last().unwrap(), ip(1)).id;
    runtime().block_on(async {
        until("our chain", || node.handle().status().unwrap().height == 8).await;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("their tip", || {
            node.handle().status().unwrap().id == theirs_tip
        })
        .await;
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// A long branch whose peer has no page left half way goes on after its last page once the peer has
/// one again, and is taken: no page is asked twice, and the follower is not held in between.
#[test]
fn a_long_branch_goes_on_after_the_page_budget_is_used_half_way() {
    let mut fixture = Fixture::new("branch-parked");
    fixture.chunk_blocks = 2;
    let (ours, states) = fixture.chain(12);
    let mut theirs = ours[..3].to_vec();
    theirs.extend(fixture.branch(&states[3], 11));
    fixture.clock_after(theirs.last().unwrap());
    let node = holding(&fixture, &ours);
    let peers = Peers::new(100, ours.clone());
    *peers.claims.lock().unwrap() = vec![claim_of(&theirs, 4, 1)];
    *peers.branch.lock().unwrap() = theirs.clone();
    // Each page takes long enough for the test to see the first.
    *peers.slow_pages.lock().unwrap() = vec![(ip(1), Duration::from_millis(300))];
    let theirs_tip = peer_block(theirs.last().unwrap(), ip(1)).id;
    runtime().block_on(async {
        until("our chain", || node.handle().status().unwrap().height == 13).await;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("the second page", || peers.pages_of(ip(1)) == 2).await;
        *peers.budget_used.lock().unwrap() = vec![(ip(1), Duration::from_millis(1_500))];
        until("the wait", || peers.pages_of(ip(1)) == 3).await;
        peers.budget_used.lock().unwrap().clear();
        until("not held", || status(&handle).state == FollowState::Idle).await;
        assert_eq!(peers.pages_of(ip(1)), 3);
        until("their tip", || {
            node.handle().status().unwrap().id == theirs_tip
        })
        .await;
        let after: Vec<u32> = (peers.pages.lock().unwrap().iter())
            .map(|(_, after, _)| *after)
            .collect();
        assert_eq!(after, [4, 6, 8, 8, 10, 12, 14]);
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// A peer that takes long for each page and serves the tip it named is followed to it, and is not
/// left alone after it: its next tip is fetched at once.
#[test]
fn a_slow_peer_that_serves_the_tip_it_names_is_not_left_alone() {
    let fixture = Fixture::new("branch-slow");
    let (ours, states) = fixture.chain(7);
    let mut theirs = ours[..3].to_vec();
    theirs.extend(fixture.branch(&states[3], 6));
    fixture.clock_after(theirs.last().unwrap());
    let node = holding(&fixture, &ours);
    let peers = Peers::new(100, ours.clone());
    // First only up to height 9.
    *peers.claims.lock().unwrap() = vec![claim_of(&theirs[..8], 4, 1)];
    *peers.branch.lock().unwrap() = theirs[..8].to_vec();
    *peers.slow_pages.lock().unwrap() = vec![(ip(1), Duration::from_secs(1))];
    runtime().block_on(async {
        until("our chain", || node.handle().status().unwrap().height == 8).await;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("height 9", || node.handle().status().unwrap().height == 9).await;
        *peers.branch.lock().unwrap() = theirs.clone();
        *peers.claims.lock().unwrap() = vec![claim_of(&theirs, 4, 1)];
        let began = tokio::time::Instant::now();
        until("height 10", || node.handle().status().unwrap().height == 10).await;
        assert!(began.elapsed() < Duration::from_secs(5));
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// A node far behind reaches the network's tip beside a peer that names a tip after another above
/// it and takes long to serve none.
#[test]
fn a_node_far_behind_catches_up_beside_a_peer_that_serves_no_tip_it_names() {
    let fixture = Fixture::new("branch-behind");
    let (blocks, _) = fixture.chain(40);
    fixture.clock_after(blocks.last().unwrap());
    let node = holding(&fixture, &blocks[..3]);
    let peers = Peers::new(5, blocks.clone());
    *peers.slow_pages.lock().unwrap() = vec![(ip(3), Duration::from_millis(500))];
    *peers.renewed_claim.lock().unwrap() = Some(claim_far_above(4, 3));
    runtime().block_on(async {
        until("our chain", || node.handle().status().unwrap().height == 4).await;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("the tip", || {
            node.handle().status().unwrap().height == 41 && status(&handle).synced
        })
        .await;
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// Two nodes behind one address: one names a tip that is never served, the other's real tip is
/// fetched when the address is asked again, ten times the time of the first later.
#[test]
fn a_tip_behind_the_address_of_a_peer_left_alone_is_fetched_after_the_wait() {
    let fixture = Fixture::new("branch-one-address");
    let (ours, theirs) = two_branches(&fixture);
    fixture.clock_after(theirs.last().unwrap());
    let node = holding(&fixture, &ours);
    let peers = Peers::new(100, ours.clone());
    *peers.claims.lock().unwrap() = vec![claim_far_above(4, 1), claim_of(&theirs, 4, 1)];
    *peers.branch_of.lock().unwrap() = vec![(ip(1), Vec::new())];
    *peers.slow_pages.lock().unwrap() = vec![(ip(1), Duration::from_millis(100))];
    let theirs_tip = peer_block(theirs.last().unwrap(), ip(1)).id;
    runtime().block_on(async {
        until("our chain", || node.handle().status().unwrap().height == 8).await;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("the first page", || peers.pages_of(ip(1)) == 1).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        *peers.branch_of.lock().unwrap() = vec![(ip(1), theirs.clone())];
        let began = tokio::time::Instant::now();
        until("their tip", || {
            node.handle().status().unwrap().id == theirs_tip
        })
        .await;
        assert!(began.elapsed() < Duration::from_secs(5));
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// A candidate one of whose blocks would stop the node (the test's processor answers an internal
/// error when the block is judged on the copy: a fault of the processor, no byte of any block
/// changed) is not taken and leaves an error line that names its peer and the claimed height; the
/// node keeps running on its own tip, and the peer is named neither a bad object nor a bad branch.
#[test]
fn a_branch_whose_block_would_stop_the_node_is_not_taken_and_leaves_an_error_line() {
    capture_lines();
    let fixture = Fixture::new("branch-stop");
    let (ours, theirs) = two_branches(&fixture);
    fixture.clock_after(ours.last().unwrap());
    // The node judges our seven blocks (calls 0 to 6); the next call is the branch's first block,
    // judged on the copy.
    let fault = ProcessError::Internal("a fault of the test's processor".to_owned());
    let processor = Verdicts {
        script: Mutex::new(VecDeque::from([(ours.len(), fault)])),
        calls: AtomicUsize::new(0),
    };
    let node = fixture.spawn(QueueLimits::default(), processor);
    for bytes in &ours {
        (node.handle())
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            )
            .unwrap();
    }
    let peers = Peers::new(100, ours.clone());
    *peers.claims.lock().unwrap() = vec![claim_of(&theirs, 4, 1)];
    *peers.branch.lock().unwrap() = theirs.clone();
    let ours_tip = peer_block(ours.last().unwrap(), ip(1)).id;
    let line = format!(
        "The branch of {} to height 9 was not taken: one of its blocks would stop the node (Stop, code none); nothing was applied",
        ip(1)
    );
    runtime().block_on(async {
        until("our chain", || node.handle().status().unwrap().height == 8).await;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("the error line", || lines_with(&line) == 1).await;
        until("synced", || status(&handle).synced).await;
        assert_eq!(node.handle().status().unwrap().id, ours_tip);
        assert!(peers.bad_objects.lock().unwrap().is_empty());
        assert!(peers.bad_branches.lock().unwrap().is_empty());
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// A branch whose tip's slot has not started by the node's clock (a clock a few seconds behind the
/// tip's producer) is no failed candidate: the node judges nothing before the slot starts, and the
/// follower fetches the branch again when it has started, not ten minutes later, and takes it. No
/// peer is blamed.
#[test]
fn a_branch_whose_tip_slot_has_not_started_is_fetched_again_when_the_slot_starts() {
    let fixture = Fixture::new("branch-later");
    let (ours, states) = fixture.chain(7);
    // Theirs forks after height 4 and reaches height 9, in slots after our tip's, so that no
    // validator signs two blocks for one slot (a pair the node would demote: docs/finality.md
    // section 7, Demotion).
    let mut theirs = ours[..3].to_vec();
    let mut state = states[3].clone();
    for n in 0..5 {
        let to = fixture.net.others[(n + 2) % fixture.net.others.len()].address;
        let from = (n + 1) % fixture.net.others.len();
        let transfer = fixture.net.transfer(&state, from, to, 7_000 + n as u128);
        let skip = if n == 0 { 4 } else { 0 };
        let knobs = Knobs {
            skip,
            ..Knobs::default()
        };
        let bytes = fixture.net.forge(&state, &[transfer], &knobs);
        (fixture.net)
            .process(&mut state, bytes.clone(), common::LATE)
            .expect("a valid block");
        theirs.push(bytes);
    }
    // Our tip is received in its own slot, so their block at height 8 does not win alone and the
    // replay reaches height 9.
    fixture.clock_after(ours.last().unwrap());
    let node = holding(&fixture, &ours);
    // The downloads serve their chain, whose blocks do not follow our tip.
    let peers = Peers::new(100, theirs.clone());
    *peers.claims.lock().unwrap() = vec![claim_of(&theirs, 4, 1)];
    *peers.branch.lock().unwrap() = theirs.clone();
    let theirs_tip = peer_block(theirs.last().unwrap(), ip(1)).id;
    let slot = i64::from(peer_block(theirs.last().unwrap(), ip(1)).timestamp);
    runtime().block_on(async {
        until("our chain", || node.handle().status().unwrap().height == 8).await;
        // Five seconds before the slot of their tip.
        fixture.clock.set((slot - 5) * 1000);
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("the first page", || !peers.pages.lock().unwrap().is_empty()).await;
        // The follower waits for the slot: no page is asked again before it starts.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(peers.pages.lock().unwrap().len(), 1);
        fixture.clock.set(slot * 1000 + 500);
        until("their tip", || {
            node.handle().status().unwrap().id == theirs_tip
        })
        .await;
        assert_eq!(peers.pages.lock().unwrap()[1], (ip(1), 4, 400));
        assert!(peers.bad_objects.lock().unwrap().is_empty());
        assert!(peers.bad_branches.lock().unwrap().is_empty());
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// A branch the node could not judge (its signature verifier unavailable, twice in a row) is no
/// failed candidate: the follower fetches it again after a short wait that doubles each time, and
/// takes it once the node can judge it. No peer is blamed.
#[test]
fn a_branch_the_node_could_not_judge_is_fetched_again_after_a_short_wait() {
    let fixture = Fixture::new("branch-not-judged");
    let (ours, theirs) = two_branches(&fixture);
    fixture.clock_after(theirs.last().unwrap());
    // The node judges our seven blocks (calls 0 to 6); the next call is the branch's first block,
    // judged on the copy, and the one after it the same block on the second fetch.
    let unavailable =
        || ProcessError::NotJudged("the block signature: the verifier is unavailable");
    let script = VecDeque::from([(ours.len(), unavailable()), (ours.len() + 1, unavailable())]);
    let processor = Verdicts {
        script: Mutex::new(script),
        calls: AtomicUsize::new(0),
    };
    let node = fixture.spawn(QueueLimits::default(), processor);
    for bytes in &ours {
        (node.handle())
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            )
            .unwrap();
    }
    let peers = Peers::new(100, ours.clone());
    *peers.claims.lock().unwrap() = vec![claim_of(&theirs, 4, 1)];
    *peers.branch.lock().unwrap() = theirs.clone();
    let theirs_tip = peer_block(theirs.last().unwrap(), ip(1)).id;
    runtime().block_on(async {
        until("our chain", || node.handle().status().unwrap().height == 8).await;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("the first page", || !peers.pages.lock().unwrap().is_empty()).await;
        let begun = tokio::time::Instant::now();
        until("their tip", || {
            node.handle().status().unwrap().id == theirs_tip
        })
        .await;
        // One second, then two.
        assert!(
            begun.elapsed() >= Duration::from_millis(2_900),
            "{:?}",
            begun.elapsed()
        );
        assert_eq!(*peers.pages.lock().unwrap(), vec![(ip(1), 4, 400); 3]);
        assert!(peers.bad_objects.lock().unwrap().is_empty());
        assert!(peers.bad_branches.lock().unwrap().is_empty());
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// The real processor, except that it answers that it could not judge the block `bytes` (its
/// signature verifier unavailable) the times (counting from 1) listed in `at`.
struct NotJudgedOn {
    bytes: Vec<u8>,
    at: Vec<usize>,
    seen: AtomicUsize,
}

impl BlockProcess for NotJudgedOn {
    fn process(
        &self,
        state: &mut State,
        ctx: &ProcessContext<'_>,
        block: &IncomingBlock,
    ) -> Result<Processed, ProcessError> {
        if block.bytes == self.bytes
            && (self.at).contains(&(self.seen.fetch_add(1, Ordering::SeqCst) + 1))
        {
            return Err(ProcessError::NotJudged(
                "the block signature: the verifier is unavailable",
            ));
        }
        BlockProcessor.process(state, ctx, block)
    }
}

/// A node that holds `ours` and judges with `processor`.
fn holding_with<P: BlockProcess + Send + 'static>(
    fixture: &Fixture,
    ours: &[Vec<u8>],
    processor: P,
) -> Node {
    let node = fixture.spawn(QueueLimits::default(), processor);
    for bytes in ours {
        (node.handle())
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            )
            .unwrap();
    }
    node
}

/// A branch the node judged valid on its copy but could not judge on its live state (the switch
/// was refused there and the old chain restored) is no failed candidate: the copy judged the same
/// blocks a moment before, so the trouble is the node's own. The follower fetches it again after a
/// short wait, not ten minutes later, and takes it. No peer is blamed.
#[test]
fn a_branch_the_node_could_not_judge_on_its_live_state_is_fetched_again_after_a_short_wait() {
    let fixture = Fixture::new("branch-not-judged-live");
    let (ours, theirs) = two_branches(&fixture);
    fixture.clock_after(theirs.last().unwrap());
    // The branch's first block is judged on the copy first, then on the live state.
    let processor = NotJudgedOn {
        bytes: theirs[3].clone(),
        at: vec![2],
        seen: AtomicUsize::new(0),
    };
    let node = holding_with(&fixture, &ours, processor);
    let peers = Peers::new(100, ours.clone());
    *peers.claims.lock().unwrap() = vec![claim_of(&theirs, 4, 1)];
    *peers.branch.lock().unwrap() = theirs.clone();
    let theirs_tip = peer_block(theirs.last().unwrap(), ip(1)).id;
    runtime().block_on(async {
        until("our chain", || node.handle().status().unwrap().height == 8).await;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("the first page", || !peers.pages.lock().unwrap().is_empty()).await;
        let begun = tokio::time::Instant::now();
        until("their tip", || {
            node.handle().status().unwrap().id == theirs_tip
        })
        .await;
        assert!(
            begun.elapsed() >= Duration::from_millis(900),
            "{:?}",
            begun.elapsed()
        );
        assert_eq!(*peers.pages.lock().unwrap(), vec![(ip(1), 4, 400); 2]);
        assert!(peers.bad_objects.lock().unwrap().is_empty());
        assert!(peers.bad_branches.lock().unwrap().is_empty());
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// A branch the node could not judge is fetched again even when the follower's next look comes
/// only after the wait is over and the peers' claims have not changed since the look that chose
/// it (here the download after the branch is held a second and a half).
#[test]
fn a_branch_the_node_could_not_judge_is_fetched_again_when_the_next_look_comes_after_the_wait() {
    let fixture = Fixture::new("branch-not-judged-late-look");
    let (ours, theirs) = two_branches(&fixture);
    fixture.clock_after(theirs.last().unwrap());
    let processor = NotJudgedOn {
        bytes: theirs[3].clone(),
        at: vec![1],
        seen: AtomicUsize::new(0),
    };
    let node = holding_with(&fixture, &ours, processor);
    let peers = Peers::new(100, ours.clone());
    *peers.claims.lock().unwrap() = vec![claim_of(&theirs, 4, 1)];
    *peers.branch.lock().unwrap() = theirs.clone();
    peers.hold_after_page.store(true, Ordering::SeqCst);
    let theirs_tip = peer_block(theirs.last().unwrap(), ip(1)).id;
    runtime().block_on(async {
        until("our chain", || node.handle().status().unwrap().height == 8).await;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("the first page", || !peers.pages.lock().unwrap().is_empty()).await;
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        assert_eq!(peers.pages.lock().unwrap().len(), 1);
        peers.hold_downloads.store(false, Ordering::SeqCst);
        until("their tip", || {
            node.handle().status().unwrap().id == theirs_tip
        })
        .await;
        assert_eq!(*peers.pages.lock().unwrap(), vec![(ip(1), 4, 400); 2]);
        assert!(peers.bad_objects.lock().unwrap().is_empty());
        assert!(peers.bad_branches.lock().unwrap().is_empty());
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// A page whose leading blocks the node holds at their heights (a claim whose common block was
/// found before the node's chain went on): those blocks are kept, nothing is removed, and the rest
/// of the page is applied; a page the node holds whole below its tip removes nothing.
#[test]
fn a_page_whose_leading_blocks_the_node_holds_removes_nothing() {
    use heartwood_blockchain::fork_choice::{BranchOffer, SwitchOutcome};

    let fixture = Fixture::new("branch-held");
    let (chain, _) = fixture.chain(9);
    fixture.clock_after(chain.last().unwrap());
    let node = holding(&fixture, &chain[..7]);
    runtime().block_on(async {
        until("our chain", || node.handle().status().unwrap().height == 8).await;
        let page: Vec<PeerBlock> = chain[3..].iter().map(|b| peer_block(b, ip(1))).collect();
        let offer = BranchOffer {
            common: 4,
            parent: page[0].previous,
            ids: page.iter().map(|block| block.id).collect(),
            blocks: (page.iter())
                .map(|block| IncomingBlock {
                    bytes: block.bytes.clone(),
                })
                .collect(),
            received: None,
        };
        let outcome = node.handle().offer_branch(offer).await.unwrap();
        assert_eq!(
            outcome,
            SwitchOutcome::Applied {
                removed: 0,
                holds_last: true
            }
        );
        let tip = node.handle().status().unwrap();
        assert_eq!((tip.height, tip.id), (10, page.last().unwrap().id));
        // A page the node holds whole, below its tip, removes nothing either.
        let held = BranchOffer {
            common: 4,
            parent: page[0].previous,
            ids: page[..3].iter().map(|block| block.id).collect(),
            blocks: (page[..3].iter())
                .map(|block| IncomingBlock {
                    bytes: block.bytes.clone(),
                })
                .collect(),
            received: None,
        };
        let outcome = node.handle().offer_branch(held).await.unwrap();
        assert_eq!(
            outcome,
            SwitchOutcome::Applied {
                removed: 0,
                holds_last: true
            }
        );
        assert_eq!(node.handle().status().unwrap(), tip);
    });
    node.stop().unwrap();
}

/// On a network that enforces finality a claim whose common block lies below the local finalized
/// height is never fetched, and its peer is named to the network side.
#[test]
fn a_candidate_below_the_floor_is_not_fetched() {
    use common::lifted::{honest_chain, milestones, spawn_node, thirteen_slots, wait_height};

    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, state) = honest_chain(&net, thirteen_slots());
    let finalized = state.tally().unwrap().finalized_height();
    let scratch = Scratch::new("follower-floor");
    // The clock a second after the last slot: the tip is young.
    let clock = Arc::new(ManualClock::new(121_000));
    let node = spawn_node(&net, &scratch, clock.clone());
    for bytes in &blocks {
        node.handle()
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            )
            .unwrap();
    }
    wait_height(&node.handle(), state.height());
    let peers = Peers::new(100, blocks.clone());
    let deep = TipClaim {
        peer: ip(7),
        id: BlockId::from_bytes([7; 32]),
        height: state.height() + 20,
        max_height_prevoted: state.height(),
        timestamp: 0,
        common: finalized - 1,
        received_at: None,
    };
    *peers.claims.lock().unwrap() = vec![deep];
    let hands = Arc::new(Hands {
        node: node.handle(),
        busy: AtomicUsize::new(0),
        busy_answers: AtomicUsize::new(0),
        watch: Vec::new(),
        at_push: Mutex::new(Vec::new()),
        forgot: AtomicUsize::new(0),
    });
    let mut options = FollowerOptions::new(&net.milestones, 0, QueueLimits::default());
    options.timing = timing();
    let (follower, handle) = Follower::new(FollowerParts {
        network: Scripted(Arc::clone(&peers)),
        handoff: Shared(hands),
        node: node.handle(),
        clock,
        options,
    });
    runtime().block_on(async {
        let task = tokio::spawn(follower.run());
        until("the peer named", || {
            !peers.conflicts.lock().unwrap().is_empty()
        })
        .await;
        assert_eq!(peers.conflicts.lock().unwrap()[0], ip(7));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(peers.pages.lock().unwrap().is_empty(), "no page was asked");
        assert_eq!(node.handle().status().unwrap().id, state.tip().id);
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// The claim of the peer at `ip(1)` to the tip of `chain`, a branch of a lifted network, with the
/// `MHP` its tip's header carries and the common block at `common`.
fn lifted_claim(chain: &[Vec<u8>], common: u32) -> TipClaim {
    let tip = decode_block(chain.last().unwrap(), |version, _| version == 1, true).unwrap();
    TipClaim {
        max_height_prevoted: tip.header.max_height_prevoted,
        ..claim_of(chain, common, 1)
    }
}

/// The `MHP` the tip's header of `chain` carries.
fn tip_mhp(chain: &[Vec<u8>]) -> u32 {
    let tip = decode_block(chain.last().unwrap(), |version, _| version == 1, true).unwrap();
    tip.header.max_height_prevoted
}

/// A branch of a lifted network on `state` (whose producers' last heights are `last_own`): a block
/// in each slot from `from` on whose scheduled producer `keep` accepts, until `count` blocks.
fn lifted_branch(
    net: &Net,
    state: &State,
    last_own: &BTreeMap<Address, u32>,
    from: u32,
    count: usize,
    keep: impl Fn(&Address) -> bool,
) -> Vec<Vec<u8>> {
    use common::lifted::{SEATS, forge, round_for};

    let (mut state, mut last_own) = (state.clone(), last_own.clone());
    let mut blocks = Vec::new();
    let mut slot = from;
    while blocks.len() < count {
        let round = round_for(net, &state, slot);
        let producer = round.order()[usize::try_from(slot % SEATS).unwrap()];
        if keep(&producer) {
            let bytes = forge(net, &state, slot, &last_own);
            net.process(&mut state, bytes.clone(), common::LATE)
                .expect("a valid block");
            last_own.insert(producer, state.height());
            blocks.push(bytes);
        }
        slot += 1;
    }
    blocks
}

/// The prefix of a lifted network in `slots`: its blocks, the state after them and the producers'
/// last heights.
fn lifted_prefix(
    net: &Net,
    slots: std::ops::RangeInclusive<u32>,
) -> (Vec<Vec<u8>>, State, BTreeMap<Address, u32>) {
    let mut state = net.genesis_state();
    let mut last_own = BTreeMap::new();
    let mut blocks = Vec::new();
    for slot in slots {
        let bytes = common::lifted::forge(net, &state, slot, &last_own);
        let processed = net
            .process(&mut state, bytes.clone(), common::LATE)
            .expect("a valid block");
        last_own.insert(
            Address::from_bytes(processed.block.block.producer),
            state.height(),
        );
        blocks.push(bytes);
    }
    (blocks, state, last_own)
}

/// A node of the lifted network `net` that holds `ours`, a follower whose peers serve and name
/// `theirs` (forked after `common`), run until the node's tip is the tip of `theirs`; answers the
/// node and its store (removed when dropped).
fn heal_on_a_lifted_network(
    net: &Arc<Net>,
    name: &str,
    ours: &[Vec<u8>],
    theirs: &[Vec<u8>],
    common: u32,
) -> (Node, Scratch) {
    use common::lifted::{spawn_node, wait_height};

    let scratch = Scratch::new(name);
    let last = peer_block(theirs.last().unwrap(), ip(1));
    let clock = Arc::new(ManualClock::new((i64::from(last.timestamp) + 1) * 1000));
    let node = spawn_node(net, &scratch, clock.clone());
    for bytes in ours {
        node.handle()
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            )
            .unwrap();
    }
    wait_height(&node.handle(), u32::try_from(ours.len()).unwrap() + 1);
    let peers = Peers::new(100, theirs.to_vec());
    *peers.claims.lock().unwrap() = vec![lifted_claim(theirs, common)];
    *peers.branch.lock().unwrap() = theirs.to_vec();
    let hands = Arc::new(Hands {
        node: node.handle(),
        busy: AtomicUsize::new(0),
        busy_answers: AtomicUsize::new(0),
        watch: Vec::new(),
        at_push: Mutex::new(Vec::new()),
        forgot: AtomicUsize::new(0),
    });
    let mut options = FollowerOptions::new(&net.milestones, 0, QueueLimits::default());
    options.timing = timing();
    let (follower, handle) = Follower::new(FollowerParts {
        network: Scripted(Arc::clone(&peers)),
        handoff: Shared(hands),
        node: node.handle(),
        clock,
        options,
    });
    runtime().block_on(async {
        let task = tokio::spawn(follower.run());
        until("the peers' branch", || {
            node.handle().status().unwrap().id == last.id && status(&handle).synced
        })
        .await;
        assert_eq!(peers.pages.lock().unwrap()[0], (ip(1), common, 400));
        handle.stop();
        task.await.unwrap().unwrap();
    });
    (node, scratch)
}

/// The read of counter (d) of the node's shadow recorder.
fn counter_d(node: &Node) -> u64 {
    (node.handle().shadow_reader())
        .expect("a recorder on a lifted network")
        .counters()
        .branch_verdict_differs
}

/// On a lifted network that does not enforce finality the longer branch is followed although its
/// tip's `MHP` is smaller (its blocks come from two of the four producers, so few heights above
/// the fork are prevoted): the comparison skips step 2, and the shadow recorder counts each
/// comparison whose verdict with step 2 would differ, once per pair of tips: the claim's (the
/// node's tip against the claimed tip) and the validated prefix's that won (the node's tip against
/// the seventh block of the branch, the first that is higher).
#[test]
fn a_shadow_network_heals_by_height_and_counts_the_verdict_step_2_would_change() {
    let net = Arc::new(Net::with_milestones(
        4,
        2,
        common::lifted::milestones(false),
    ));
    let (prefix, state, last_own) = lifted_prefix(&net, 1..=4);
    let common = state.height();
    let mut ours = prefix.clone();
    ours.extend(lifted_branch(&net, &state, &last_own, 5, 6, |_| true));
    let next = common::lifted::round_for(&net, &state, 5);
    let two = [next.order()[0], next.order()[1]];
    let mut theirs = prefix;
    theirs.extend(lifted_branch(&net, &state, &last_own, 5, 8, |p| {
        two.contains(p)
    }));
    assert!(theirs.len() > ours.len());
    assert!(
        tip_mhp(&theirs) < tip_mhp(&ours),
        "the longer branch prevotes less: {} against {}",
        tip_mhp(&theirs),
        tip_mhp(&ours)
    );
    let (node, _scratch) =
        heal_on_a_lifted_network(&net, "follower-heal-shadow", &ours, &theirs, common);
    assert_eq!(counter_d(&node), 2);
    node.stop().unwrap();
}

/// On a network that enforces finality the node follows a branch that forks above its finalized
/// height and wins the comparison (an `MHP` at least the tip's, and greater height); nothing is
/// counted by the recorder's (d).
#[test]
fn a_better_branch_is_followed_where_finality_is_enforced() {
    let net = Arc::new(Net::with_milestones(4, 2, common::lifted::milestones(true)));
    let (prefix, state, last_own) = lifted_prefix(&net, 1..=8);
    let common = state.height();
    let mut ours = prefix.clone();
    ours.extend(lifted_branch(&net, &state, &last_own, 9, 2, |_| true));
    let mut theirs = prefix;
    theirs.extend(lifted_branch(&net, &state, &last_own, 11, 4, |_| true));
    assert!(theirs.len() > ours.len());
    assert!(tip_mhp(&theirs) >= tip_mhp(&ours));
    let mut held = net.genesis_state();
    for bytes in &ours {
        net.process(&mut held, bytes.clone(), common::LATE).unwrap();
    }
    let finalized = held.tally().unwrap().finalized_height();
    assert!(
        finalized <= common,
        "the fork lies above the finalized height"
    );
    let (node, _scratch) =
        heal_on_a_lifted_network(&net, "follower-heal-enforced", &ours, &theirs, common);
    // A network that enforces finality runs no recorder: there is no counter to read.
    assert!(node.handle().shadow_reader().is_none());
    node.stop().unwrap();
}

#[test]
fn the_idle_follower_polls_for_a_block_and_broadcasts_only_blocks_it_did_not_hand() {
    let fixture = Fixture::new("idle");
    let (blocks, _) = fixture.chain(8);
    fixture.clock_after(&blocks[4]);
    let peers = Peers::new(100, blocks[..5].to_vec());
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        assert_eq!(node.handle().status().unwrap().height, 6);
        // A peer has the next block: the poll hands it, and it is not broadcast.
        fixture.clock_after(&blocks[5]);
        peers.push(blocks[5].clone());
        until("height 7", || node.handle().status().unwrap().height == 7).await;
        // A block the node is given another way (a post to it) is broadcast, once.
        fixture.clock_after(&blocks[6]);
        node.handle()
            .handle_incoming_block(
                IncomingBlock {
                    bytes: blocks[6].clone(),
                },
                false,
            )
            .unwrap();
        until("height 8", || node.handle().status().unwrap().height == 8).await;
        let posted = peer_block(&blocks[6], ip(1)).id;
        until("the broadcast", || {
            !peers.broadcasts.lock().unwrap().is_empty()
        })
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(*peers.broadcasts.lock().unwrap(), vec![posted]);
        assert!(status(&handle).synced);
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// A second block for the slot of the tip by its producer (both blocks valid, made by the
/// production builders), handed to the node by a peer, is taken in: the node stands on the
/// parent, and the follower sends the second block once to the peers, as it sends a block the
/// node applies (docs/finality.md section 7, Demotion).
#[test]
fn a_second_block_of_a_slot_the_node_takes_in_is_broadcast_once() {
    let fixture = Fixture::new("pair-news");
    let (blocks, states) = fixture.chain(6);
    fixture.clock_after(&blocks[5]);
    let peers = Peers::new(100, blocks[..5].to_vec());
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    let second = fixture.branch(&states[5], 1).remove(0);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        let hand = |bytes: &Vec<u8>| {
            node.handle()
                .handle_incoming_block(
                    IncomingBlock {
                        bytes: bytes.clone(),
                    },
                    false,
                )
                .unwrap();
        };
        hand(&blocks[5]);
        until("height 7", || node.handle().status().unwrap().height == 7).await;
        let tip = peer_block(&blocks[5], ip(1)).id;
        until("the tip's broadcast", || {
            peers.broadcasts.lock().unwrap().contains(&tip)
        })
        .await;
        hand(&second);
        until("height 6", || node.handle().status().unwrap().height == 6).await;
        let paired = peer_block(&second, ip(1)).id;
        until("the second block's broadcast", || {
            peers.broadcasts.lock().unwrap().contains(&paired)
        })
        .await;
        hand(&second);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(*peers.broadcasts.lock().unwrap(), vec![tip, paired]);
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// The second block reaches the node right after the first, before the follower may have
/// announced the first: whichever the follower saw, each block of the pair reaches the peers once
/// (the node offers the block a demotion reverts too, and the follower does not send one it
/// announced).
#[test]
fn both_blocks_of_a_pair_formed_at_once_are_broadcast_once() {
    let fixture = Fixture::new("pair-at-once");
    let (blocks, states) = fixture.chain(6);
    fixture.clock_after(&blocks[5]);
    let peers = Peers::new(100, blocks[..5].to_vec());
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    let second = fixture.branch(&states[5], 1).remove(0);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        for bytes in [&blocks[5], &second] {
            node.handle()
                .handle_incoming_block(
                    IncomingBlock {
                        bytes: bytes.clone(),
                    },
                    false,
                )
                .unwrap();
        }
        let first = peer_block(&blocks[5], ip(1)).id;
        let paired = peer_block(&second, ip(1)).id;
        until("both broadcasts", || {
            let sent = peers.broadcasts.lock().unwrap();
            sent.contains(&first) && sent.contains(&paired)
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(peers.broadcasts.lock().unwrap().len(), 2);
        assert_eq!(node.handle().status().unwrap().height, 6);
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn a_block_committed_while_the_follower_was_not_idle_is_broadcast_when_it_is_idle_again() {
    let fixture = Fixture::new("outside-idle");
    let (blocks, _) = fixture.chain(8);
    fixture.clock_after(&blocks[4]);
    let peers = Peers::new(100, blocks[..5].to_vec());
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        assert!(peers.broadcasts.lock().unwrap().is_empty());
        // A download that waits keeps the follower out of its idle state ...
        peers.hold_downloads.store(true, Ordering::SeqCst);
        handle.refetch();
        until("the download", || {
            status(&handle).state == FollowState::Syncing
        })
        .await;
        // ... while the node is given a block another way and commits it.
        fixture.clock_after(&blocks[5]);
        node.handle()
            .handle_incoming_block(
                IncomingBlock {
                    bytes: blocks[5].clone(),
                },
                false,
            )
            .unwrap();
        until("height 7", || node.handle().status().unwrap().height == 7).await;
        assert!(
            peers.broadcasts.lock().unwrap().is_empty(),
            "not idle: not broadcast yet"
        );
        peers.hold_downloads.store(false, Ordering::SeqCst);
        let posted = peer_block(&blocks[5], ip(1)).id;
        until("the broadcast", || {
            !peers.broadcasts.lock().unwrap().is_empty()
        })
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(*peers.broadcasts.lock().unwrap(), vec![posted], "once");
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// A block the node commits before its follower is first idle (a validator's own block while the
/// first download runs, as after a start of the whole network) is broadcast once the follower is
/// idle; the blocks the node held when the follower started are not.
#[test]
fn a_block_committed_during_the_first_download_is_broadcast_when_the_follower_is_idle() {
    let fixture = Fixture::new("first-download");
    let (blocks, _) = fixture.chain(8);
    fixture.clock_after(&blocks[4]);
    let node = holding(&fixture, &blocks[..5]);
    let peers = Peers::new(100, blocks[..5].to_vec());
    // The first download waits, so the follower is not idle yet.
    peers.hold_downloads.store(true, Ordering::SeqCst);
    runtime().block_on(async {
        until("the node's blocks", || {
            node.handle().status().unwrap().height == 6
        })
        .await;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("the first download", || !peers.asked().is_empty()).await;
        fixture.clock_after(&blocks[5]);
        node.handle()
            .handle_incoming_block(
                IncomingBlock {
                    bytes: blocks[5].clone(),
                },
                false,
            )
            .unwrap();
        until("height 7", || node.handle().status().unwrap().height == 7).await;
        assert!(!status(&handle).synced, "the follower was not idle yet");
        peers.hold_downloads.store(false, Ordering::SeqCst);
        let committed = peer_block(&blocks[5], ip(1)).id;
        until("the broadcast", || {
            !peers.broadcasts.lock().unwrap().is_empty()
        })
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(*peers.broadcasts.lock().unwrap(), vec![committed], "once");
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// A node that committed `count` blocks while its follower was not idle: the follower is brought
/// to Syncing with a held download, the blocks are posted to the node, and the follower is let
/// idle again. Answers the blocks.
fn catch_up_while_not_idle(
    fixture: &Fixture,
    node: &Node,
    peers: &Peers,
    handle: &FollowerHandle,
    blocks: &[Vec<u8>],
    from: usize,
) -> impl Future<Output = ()> {
    let last = blocks.len() - 1;
    async move {
        peers.hold_downloads.store(true, Ordering::SeqCst);
        handle.refetch();
        until("the download", || {
            status(handle).state == FollowState::Syncing
        })
        .await;
        fixture.clock_after(&blocks[last]);
        for bytes in &blocks[from..] {
            loop {
                match node.handle().handle_incoming_block(
                    IncomingBlock {
                        bytes: bytes.clone(),
                    },
                    false,
                ) {
                    Ok(()) => break,
                    Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                }
            }
        }
        until("the node has them", || {
            node.handle().status().unwrap().height == u32::try_from(blocks.len()).unwrap() + 1
        })
        .await;
    }
}

#[test]
fn a_catch_up_of_a_hundred_blocks_announces_only_the_newest_two_and_the_rest_are_left_to_the_peers()
{
    let fixture = Fixture::new("announce-newest");
    let (blocks, _) = fixture.chain(106);
    fixture.clock_after(&blocks[4]);
    let peers = Peers::new(100, blocks[..5].to_vec());
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        catch_up_while_not_idle(&fixture, &node, &peers, &handle, &blocks[..105], 5).await;
        assert!(peers.broadcasts.lock().unwrap().is_empty());
        peers.hold_downloads.store(false, Ordering::SeqCst);
        let ids: Vec<BlockId> = blocks[103..105]
            .iter()
            .map(|bytes| peer_block(bytes, ip(1)).id)
            .collect();
        until("the announcement", || {
            peers.broadcasts.lock().unwrap().len() >= 2
        })
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            *peers.broadcasts.lock().unwrap(),
            ids,
            "the newest two, oldest first"
        );
        // The next block is announced alone: the older ones were left to the peers for good.
        fixture.clock_after(&blocks[105]);
        node.handle()
            .handle_incoming_block(
                IncomingBlock {
                    bytes: blocks[105].clone(),
                },
                false,
            )
            .unwrap();
        until("the next announcement", || {
            peers.broadcasts.lock().unwrap().len() >= 3
        })
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let heard = peers.broadcasts.lock().unwrap().clone();
        assert_eq!(heard.len(), 3, "{heard:?}");
        assert_eq!(heard[2], peer_block(&blocks[105], ip(1)).id);
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn peers_that_do_not_answer_hold_a_catch_up_announcement_for_two_time_limits_at_most() {
    let fixture = Fixture::new("announce-bound");
    let (blocks, _) = fixture.chain(106);
    fixture.clock_after(&blocks[4]);
    let peers = Peers::new(100, blocks[..5].to_vec());
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        catch_up_while_not_idle(&fixture, &node, &peers, &handle, &blocks[..105], 5).await;
        peers.hang_broadcasts.store(true, Ordering::SeqCst);
        peers.hold_downloads.store(false, Ordering::SeqCst);
        let begun = tokio::time::Instant::now();
        until("two announcements were tried", || {
            peers.broadcast_attempts.load(Ordering::SeqCst) >= 2
        })
        .await;
        // The follower is back to polling once both time limits (1 s each here) have run out.
        let asked = peers.asked().len();
        until("the poll goes on", || peers.asked().len() > asked + 1).await;
        let took = begun.elapsed();
        assert!(took < Duration::from_millis(3_500), "{took:?}");
        assert_eq!(
            peers.broadcast_attempts.load(Ordering::SeqCst),
            2,
            "two of a hundred"
        );
        assert!(peers.broadcasts.lock().unwrap().is_empty());
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn a_stop_during_an_announcement_ends_it_and_the_follower_at_once() {
    let fixture = Fixture::new("announce-stop");
    let (blocks, _) = fixture.chain(8);
    fixture.clock_after(&blocks[4]);
    let peers = Peers::new(100, blocks[..5].to_vec());
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        catch_up_while_not_idle(&fixture, &node, &peers, &handle, &blocks[..8], 5).await;
        peers.hang_broadcasts.store(true, Ordering::SeqCst);
        peers.hold_downloads.store(false, Ordering::SeqCst);
        until("an announcement begins", || {
            peers.broadcast_attempts.load(Ordering::SeqCst) == 1
        })
        .await;
        // The time limit is a second: a stop that waited for it would take that long.
        handle.stop();
        tokio::time::timeout(Duration::from_millis(400), task)
            .await
            .expect("the follower ends at once")
            .unwrap()
            .unwrap();
        assert_eq!(
            peers.broadcast_attempts.load(Ordering::SeqCst),
            1,
            "no other begins"
        );
    });
    node.stop().unwrap();
}

#[test]
fn a_nudge_during_an_announcement_is_acted_on_before_the_time_limit() {
    let fixture = Fixture::new("announce-nudge");
    let (blocks, _) = fixture.chain(8);
    fixture.clock_after(&blocks[4]);
    let peers = Peers::new(100, blocks[..5].to_vec());
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        catch_up_while_not_idle(&fixture, &node, &peers, &handle, &blocks[..8], 5).await;
        peers.hang_broadcasts.store(true, Ordering::SeqCst);
        peers.hold_downloads.store(false, Ordering::SeqCst);
        until("an announcement begins", || {
            peers.broadcast_attempts.load(Ordering::SeqCst) == 1
        })
        .await;
        // The time limit of an announcement is a second. The follower, held by it, asks for no
        // block; a nudge makes it ask at once.
        let before = peers.asked().len();
        handle.refetch();
        tokio::time::timeout(Duration::from_millis(400), async {
            while peers.asked().len() == before {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the follower acts on the nudge");
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn a_nudge_does_not_cancel_a_send_that_ends_within_the_grace() {
    let mut fixture = Fixture::new("announce-grace");
    fixture.nudge_grace = Duration::from_secs(2);
    let (blocks, _) = fixture.chain(8);
    fixture.clock_after(&blocks[4]);
    let peers = Peers::new(100, blocks[..5].to_vec());
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        catch_up_while_not_idle(&fixture, &node, &peers, &handle, &blocks[..8], 5).await;
        peers.broadcast_delay_ms.store(300, Ordering::SeqCst);
        peers.hold_downloads.store(false, Ordering::SeqCst);
        until("an announcement begins", || {
            peers.broadcast_attempts.load(Ordering::SeqCst) == 1
        })
        .await;
        handle.refetch();
        until("both blocks were announced", || {
            peers.broadcasts.lock().unwrap().len() >= 2
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        // The send the nudge met was kept: each of the newest two blocks was sent once. A send
        // that was cancelled would be begun again, and the attempts would be three.
        let ids: Vec<BlockId> = blocks[6..8]
            .iter()
            .map(|bytes| peer_block(bytes, ip(1)).id)
            .collect();
        assert_eq!(*peers.broadcasts.lock().unwrap(), ids);
        assert_eq!(peers.broadcast_attempts.load(Ordering::SeqCst), 2);
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn a_nudge_makes_an_idle_follower_download_from_the_tip_at_once() {
    let fixture = Fixture::new("nudge");
    let (blocks, _) = fixture.chain(4);
    fixture.clock_after(&blocks[3]);
    let peers = Peers::new(100, blocks[..2].to_vec());
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let hands = Arc::new(Hands {
            node: node.handle(),
            busy: AtomicUsize::new(0),
            busy_answers: AtomicUsize::new(0),
            watch: Vec::new(),
            at_push: Mutex::new(Vec::new()),
            forgot: AtomicUsize::new(0),
        });
        let mut options = fixture.options(Vec::new());
        // The poll is a minute away: only the nudge can bring the next block.
        options.timing.poll = Duration::from_secs(60);
        let (follower, handle) = Follower::new(FollowerParts {
            network: Scripted(Arc::clone(&peers)),
            handoff: Shared(hands),
            node: node.handle(),
            clock: fixture.clock.clone(),
            options,
        });
        let task = tokio::spawn(follower.run());
        until("synced", || status(&handle).synced).await;
        assert_eq!(node.handle().status().unwrap().height, 3);
        peers.push(blocks[2].clone());
        handle.refetch();
        until("height 4", || node.handle().status().unwrap().height == 4).await;
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn an_old_tip_is_not_synced_and_a_clock_near_it_is() {
    let fixture = Fixture::new("old");
    let (blocks, _) = fixture.chain(3);
    // The clock is far past the slots: every block is judged, but the tip is old.
    fixture.clock.set(100_000_000);
    let peers = Peers::new(100, blocks.clone());
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("height 4", || node.handle().status().unwrap().height == 4).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let seen = status(&handle);
        assert!(!seen.synced && seen.state != FollowState::Idle);
        assert_eq!(peers.synced_calls.load(Ordering::SeqCst), 0);
        fixture.clock_after(&blocks[2]);
        until("synced", || status(&handle).synced).await;
        assert_eq!(peers.synced_calls.load(Ordering::SeqCst), 1);
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn a_network_that_does_not_start_ends_the_follower_with_the_error() {
    let fixture = Fixture::new("noboot");
    let peers = Arc::new(Peers {
        fail_boot: true,
        ..Peers::default()
    });
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        let ended = task.await.unwrap();
        assert!(matches!(ended, Err(FollowerError::Boot(_))), "{ended:?}");
        assert!(!status(&handle).booted);
    });
    node.stop().unwrap();
}

#[test]
fn a_stopped_follower_ends_and_a_stopped_node_ends_it_with_an_error() {
    let fixture = Fixture::new("stop");
    let (blocks, _) = fixture.chain(2);
    fixture.clock_after(&blocks[1]);
    let peers = Peers::new(100, blocks);
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        handle.stop();
        task.await.unwrap().unwrap();
        assert!(
            !status(&handle).synced,
            "a follower that ended is not synced"
        );

        let (task, _handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        node.handle().stop();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let ended = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the follower ends")
            .unwrap();
        assert!(
            matches!(ended, Err(FollowerError::NodeStopped)),
            "{ended:?}"
        );
    });
}

/// Transactions by three accounts the chain's blocks never use, valid at `state`'s tip: the
/// production builder signs them; each has its id and wire bytes.
fn pooled_transfers(fixture: &Fixture, state: &State, count: usize) -> Vec<([u8; 32], Vec<u8>)> {
    let net = &fixture.net;
    (1..=count)
        .map(|from| {
            let to = net.others[0].address;
            let transaction = net.transfer(state, from, to, 1_000 + from as u128);
            (transaction.id().0, transaction.bytes().to_vec())
        })
        .collect()
}

async fn pool_ids(node: &Node) -> Vec<[u8; 32]> {
    node.handle().pool_by_arrival(0, 100).await.unwrap()
}

#[test]
fn the_idle_follower_hands_the_peers_transactions_to_the_pool_and_names_the_ones_it_holds() {
    let fixture = Fixture::new("tx-poll");
    let (blocks, states) = fixture.chain(2);
    fixture.clock_after(&blocks[1]);
    let peers = Peers::new(100, blocks);
    let held = pooled_transfers(&fixture, &states[2], 3);
    *peers.held_by_peers.lock().unwrap() = held.clone();
    let node = fixture.spawn_pooled();
    runtime().block_on(async {
        let (follower, handle) = Follower::new(FollowerParts {
            network: Scripted(Arc::clone(&peers)),
            handoff: Shared(Arc::new(Hands {
                node: node.handle(),
                busy: AtomicUsize::new(0),
                busy_answers: AtomicUsize::new(0),
                watch: Vec::new(),
                at_push: Mutex::new(Vec::new()),
                forgot: AtomicUsize::new(0),
            })),
            node: node.handle(),
            clock: fixture.clock.clone(),
            options: {
                let mut options = fixture.options(Vec::new());
                options.tx_batch = 2;
                options
            },
        });
        let task = tokio::spawn(follower.run());
        until("synced", || status(&handle).synced).await;
        let mut ids = Vec::new();
        for _ in 0..300 {
            ids = pool_ids(&node).await;
            if ids.len() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut want: Vec<[u8; 32]> = held.iter().map(|(id, _)| *id).collect();
        let mut got = ids.clone();
        want.sort();
        got.sort();
        assert_eq!(got, want, "the pool holds what the peers sent");
        assert!(
            peers.released.lock().unwrap().is_empty(),
            "the pool took them all: nothing to serve again"
        );
        // The first request names nothing; later ones name the three ids the pool now holds, so
        // the peers send nothing and the pool is not asked again.
        until("a second poll", || {
            peers.unconfirmed_asked.lock().unwrap().len() >= 3
        })
        .await;
        let asked = peers.unconfirmed_asked.lock().unwrap().clone();
        assert!(asked[0].is_empty());
        let mut last = asked.last().unwrap().clone();
        last.sort();
        assert_eq!(last, want);
        assert_eq!(pool_ids(&node).await.len(), 3);
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn a_transaction_the_pool_already_holds_is_refused_by_the_pool_alone_and_the_follower_goes_on() {
    let fixture = Fixture::new("tx-held");
    let (blocks, states) = fixture.chain(2);
    fixture.clock_after(&blocks[1]);
    let peers = Peers::new(100, blocks.clone());
    *peers.held_by_peers.lock().unwrap() = pooled_transfers(&fixture, &states[2], 1);
    peers.ignore_exclusion.store(true, Ordering::SeqCst);
    let node = fixture.spawn_pooled();
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        until("the transaction", || node.handle().pool_size() == 1).await;
        // The peers send it again at every poll; the pool says it is held and holds it once.
        until("more polls", || {
            peers.unconfirmed_asked.lock().unwrap().len() >= 4
        })
        .await;
        assert_eq!(pool_ids(&node).await.len(), 1);
        assert!(
            peers.released.lock().unwrap().is_empty(),
            "a transaction the pool holds keeps the whole memory"
        );
        // The follower is still idle and synced.
        assert!(status(&handle).synced);
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn a_poll_that_the_peers_answer_late_hands_nothing_and_does_not_hold_the_follower() {
    let fixture = Fixture::new("tx-late");
    let (blocks, states) = fixture.chain(4);
    fixture.clock_after(&blocks[2]);
    let peers = Peers::new(100, blocks[..3].to_vec());
    *peers.held_by_peers.lock().unwrap() = pooled_transfers(&fixture, &states[3], 2);
    peers.hang_unconfirmed.store(true, Ordering::SeqCst);
    let node = fixture.spawn_pooled();
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        until("two polls", || {
            peers.unconfirmed_asked.lock().unwrap().len() >= 2
        })
        .await;
        assert_eq!(node.handle().pool_size(), 0, "a late answer hands nothing");
        // A block a peer has is still found and applied while the polls run out of time.
        fixture.clock_after(&blocks[3]);
        peers.push(blocks[3].clone());
        until("height 5", || node.handle().status().unwrap().height == 5).await;
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn a_node_with_no_pool_stops_asking_the_peers_for_transactions() {
    let fixture = Fixture::new("tx-nopool");
    let (blocks, states) = fixture.chain(2);
    fixture.clock_after(&blocks[1]);
    let peers = Peers::new(100, blocks);
    let held = pooled_transfers(&fixture, &states[2], 1);
    *peers.held_by_peers.lock().unwrap() = held.clone();
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        until("a poll", || {
            !peers.unconfirmed_asked.lock().unwrap().is_empty()
        })
        .await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(peers.unconfirmed_asked.lock().unwrap().len(), 1);
        // The pool never saw the transaction: it is released at once, to be served again.
        assert_eq!(
            *peers.released.lock().unwrap(),
            [(vec![held[0].1.clone()], Duration::ZERO)]
        );
        assert!(status(&handle).synced);
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn a_transaction_a_named_peer_serves_and_the_pool_already_holds_blames_no_one() {
    let fixture = Fixture::new("tx-source");
    let (blocks, states) = fixture.chain(2);
    fixture.clock_after(&blocks[1]);
    let peers = Peers::new(100, blocks);
    *peers.held_by_peers.lock().unwrap() = pooled_transfers(&fixture, &states[2], 2);
    *peers.tx_source.lock().unwrap() = Some(ip(7));
    peers.ignore_exclusion.store(true, Ordering::SeqCst);
    let node = fixture.spawn_pooled();
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        until("the transactions", || node.handle().pool_size() == 2).await;
        // Served again at every poll, refused as held every time, and never held against the peer.
        until("more polls", || {
            peers.unconfirmed_asked.lock().unwrap().len() >= 4
        })
        .await;
        assert_eq!(pool_ids(&node).await.len(), 2);
        assert!(peers.blamed.lock().unwrap().is_empty());
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// A follower whose transaction poll may take a long time.
fn follow_slow_poll(
    fixture: &Fixture,
    node: &Node,
    peers: &Arc<Peers>,
) -> (
    tokio::task::JoinHandle<Result<(), FollowerError>>,
    FollowerHandle,
) {
    let mut options = fixture.options(Vec::new());
    options.timing.tx_poll_timeout = Duration::from_secs(60);
    let (follower, handle) = Follower::new(FollowerParts {
        network: Scripted(Arc::clone(peers)),
        handoff: Shared(Arc::new(Hands {
            node: node.handle(),
            busy: AtomicUsize::new(0),
            busy_answers: AtomicUsize::new(0),
            watch: Vec::new(),
            at_push: Mutex::new(Vec::new()),
            forgot: AtomicUsize::new(0),
        })),
        node: node.handle(),
        clock: fixture.clock.clone(),
        options,
    });
    (tokio::spawn(follower.run()), handle)
}

#[test]
fn a_block_the_node_commits_is_broadcast_while_a_poll_of_transactions_is_still_waiting() {
    let fixture = Fixture::new("tx-slow-commit");
    let (blocks, _) = fixture.chain(8);
    fixture.clock_after(&blocks[4]);
    let peers = Peers::new(100, blocks[..5].to_vec());
    peers.hang_unconfirmed.store(true, Ordering::SeqCst);
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle) = follow_slow_poll(&fixture, &node, &peers);
        until("synced", || status(&handle).synced).await;
        until("a poll that waits", || {
            !peers.unconfirmed_asked.lock().unwrap().is_empty()
        })
        .await;
        fixture.clock_after(&blocks[5]);
        node.handle()
            .handle_incoming_block(
                IncomingBlock {
                    bytes: blocks[5].clone(),
                },
                false,
            )
            .unwrap();
        // The poll may wait for a minute; the broadcast does not wait for it.
        until("the broadcast", || {
            !peers.broadcasts.lock().unwrap().is_empty()
        })
        .await;
        assert_eq!(
            *peers.broadcasts.lock().unwrap(),
            vec![peer_block(&blocks[5], ip(1)).id]
        );
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn a_wake_up_and_a_stop_end_a_poll_of_transactions_that_is_still_waiting() {
    let fixture = Fixture::new("tx-slow-wake");
    let (blocks, _) = fixture.chain(4);
    fixture.clock_after(&blocks[2]);
    let peers = Peers::new(100, blocks[..3].to_vec());
    peers.hang_unconfirmed.store(true, Ordering::SeqCst);
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle) = follow_slow_poll(&fixture, &node, &peers);
        until("synced", || status(&handle).synced).await;
        until("a poll that waits", || {
            !peers.unconfirmed_asked.lock().unwrap().is_empty()
        })
        .await;
        // The wake-up leaves idle at once: the follower downloads again, and a download that waits
        // keeps it there.
        peers.hold_downloads.store(true, Ordering::SeqCst);
        handle.refetch();
        until("the download", || {
            status(&handle).state == FollowState::Syncing
        })
        .await;
        peers.hold_downloads.store(false, Ordering::SeqCst);
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// The node demoted the first block of a pair, and the network went on from it (its child is the
/// peers' tip). The follower downloads the first block and its child from the node's tip, with
/// the milestones `entries`; the node keeps the first block whole and ends on the child.
fn a_kept_member_and_its_child_are_taken(name: &str, entries: Vec<u32>) {
    let fixture = Fixture::new(name);
    let (blocks, states) = fixture.chain(7);
    fixture.clock_after(&blocks[6]);
    let peers = Peers::new(100, blocks.clone());
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    let second = fixture.branch(&states[5], 1).remove(0);
    runtime().block_on(async {
        let hand = |bytes: &Vec<u8>| {
            node.handle()
                .handle_incoming_block(
                    IncomingBlock {
                        bytes: bytes.clone(),
                    },
                    false,
                )
                .unwrap();
        };
        for bytes in &blocks[..6] {
            hand(bytes);
        }
        until("height 7", || node.handle().status().unwrap().height == 7).await;
        hand(&second);
        until("height 6", || node.handle().status().unwrap().height == 6).await;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, entries);
        until("height 8", || node.handle().status().unwrap().height == 8).await;
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// A pair member the node keeps whole and its child, downloaded in one piece, are both taken.
#[test]
fn a_kept_member_and_its_child_downloaded_together_are_taken() {
    a_kept_member_and_its_child_are_taken("member-child", Vec::new());
}

/// A milestone's first height is the child's, so the run is cut between the member and its child:
/// the node does not apply the member alone, and the piece that starts with its child is handed
/// all the same.
#[test]
fn a_kept_member_and_its_child_across_a_piece_cut_are_taken() {
    a_kept_member_and_its_child_are_taken("member-child-cut", vec![8]);
}

/// The real processor, except that the `nth` time (counting from 1) it judges the block `bytes`
/// it answers a fault of its own, the verdict on which the node stops.
struct FaultOn {
    bytes: Vec<u8>,
    nth: usize,
    seen: AtomicUsize,
}

impl BlockProcess for FaultOn {
    fn process(
        &self,
        state: &mut State,
        ctx: &ProcessContext<'_>,
        block: &IncomingBlock,
    ) -> Result<Processed, ProcessError> {
        if block.bytes == self.bytes && self.seen.fetch_add(1, Ordering::SeqCst) + 1 == self.nth {
            return Err(ProcessError::Internal(
                "a fault of the test's processor".to_owned(),
            ));
        }
        BlockProcessor.process(state, ctx, block)
    }
}

/// A fault met where the node applies a pair member it keeps whole ahead of the child that names
/// it stops the node, as the same fault met on any block of a job does.
#[test]
fn a_fault_met_where_a_kept_member_is_applied_with_its_child_stops_the_node() {
    let fixture = Fixture::new("member-fault");
    let (blocks, states) = fixture.chain(7);
    fixture.clock_after(&blocks[6]);
    let second = fixture.branch(&states[5], 1).remove(0);
    // The member is judged when it is first applied, then again ahead of its child.
    let processor = FaultOn {
        bytes: blocks[5].clone(),
        nth: 2,
        seen: AtomicUsize::new(0),
    };
    let node = fixture.spawn(QueueLimits::default(), processor);
    let mut fatal = node.fatal();
    runtime().block_on(async {
        let hand = |bytes: &Vec<u8>| {
            node.handle()
                .handle_incoming_block(
                    IncomingBlock {
                        bytes: bytes.clone(),
                    },
                    false,
                )
                .unwrap();
        };
        for bytes in &blocks[..6] {
            hand(bytes);
        }
        until("height 7", || node.handle().status().unwrap().height == 7).await;
        hand(&second);
        until("height 6", || node.handle().status().unwrap().height == 6).await;
        hand(&blocks[6]);
        until("the stop", || fatal.borrow_and_update().is_some()).await;
    });
    let ended = fatal.borrow().clone();
    assert!(
        matches!(ended, Some(heartwood_blockchain::NodeFatal::Internal(_))),
        "{ended:?}"
    );
    assert!(matches!(
        node.join(),
        Err(heartwood_blockchain::NodeFatal::Internal(_))
    ));
}

/// The node forms a pair before the follower first looks (the follower never saw the first block
/// as the tip): both blocks reach the peers once, the second block first; when the first block's
/// child then reaches the node, the member is applied with it and only the child is announced.
#[test]
fn a_pair_formed_before_the_follower_looks_reaches_the_peers_once() {
    let fixture = Fixture::new("pair-before");
    let (blocks, states) = fixture.chain(7);
    fixture.clock_after(&blocks[5]);
    let peers = Peers::new(100, blocks[..5].to_vec());
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    let second = fixture.branch(&states[5], 1).remove(0);
    runtime().block_on(async {
        let hand = |bytes: &Vec<u8>| {
            node.handle()
                .handle_incoming_block(
                    IncomingBlock {
                        bytes: bytes.clone(),
                    },
                    false,
                )
                .unwrap();
        };
        for bytes in &blocks[..6] {
            hand(bytes);
        }
        until("height 7", || node.handle().status().unwrap().height == 7).await;
        hand(&second);
        until("height 6", || node.handle().status().unwrap().height == 6).await;
        let first = peer_block(&blocks[5], ip(1)).id;
        let paired = peer_block(&second, ip(1)).id;
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("both broadcasts", || {
            peers.broadcasts.lock().unwrap().len() >= 2
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(*peers.broadcasts.lock().unwrap(), vec![paired, first]);
        fixture.clock_after(&blocks[6]);
        hand(&blocks[6]);
        until("height 8", || node.handle().status().unwrap().height == 8).await;
        let child = peer_block(&blocks[6], ip(1)).id;
        until("the child's broadcast", || {
            peers.broadcasts.lock().unwrap().contains(&child)
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            *peers.broadcasts.lock().unwrap(),
            vec![paired, first, child]
        );
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

/// Wait until the re-seed that a node below its minimum begins is open (the seeds forgotten, one
/// not answering), then give the polls time to come due.
async fn reseed_held_open(peers: &Peers) {
    peers.below_minimum.store(true, Ordering::SeqCst);
    peers.hold_reseed.store(true, Ordering::SeqCst);
    until("a re-seed in flight", || {
        peers.reseeding.load(Ordering::SeqCst)
    })
    .await;
}

#[test]
fn the_polls_wait_for_a_re_seed_in_flight_and_then_see_the_peers() {
    let fixture = Fixture::new("reseed-polls");
    let (blocks, states) = fixture.chain(2);
    fixture.clock_after(&blocks[1]);
    let peers = Peers::new(100, blocks);
    let held = pooled_transfers(&fixture, &states[2], 3);
    let node = fixture.spawn_pooled();
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        reseed_held_open(&peers).await;
        // The peers hold the transactions only from here on: the pool cannot have them yet.
        *peers.held_by_peers.lock().unwrap() = held.clone();
        let blocks_asked = peers.asked().len();
        let transactions_asked = peers.unconfirmed_asked.lock().unwrap().len();
        // Many ticks of both polls (20 ms and 40 ms) come due while the re-seed holds the table
        // open: neither asks anybody, and the pool has nothing yet.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            peers.asked().len(),
            blocks_asked,
            "the block poll waited for the re-seed"
        );
        assert_eq!(
            peers.unconfirmed_asked.lock().unwrap().len(),
            transactions_asked,
            "the transaction poll waited for the re-seed"
        );
        assert_eq!(peers.read_while_open.load(Ordering::SeqCst), 0);
        assert!(pool_ids(&node).await.is_empty());
        // The re-seed ends: the next ticks see the peers, and the pool takes their transactions.
        peers.hold_reseed.store(false, Ordering::SeqCst);
        let mut got = Vec::new();
        for _ in 0..300 {
            got = pool_ids(&node).await;
            if got.len() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut want: Vec<[u8; 32]> = held.iter().map(|(id, _)| *id).collect();
        want.sort();
        got.sort();
        assert_eq!(got, want, "the pool holds what the peers sent");
        assert!(peers.asked().len() > blocks_asked, "the block poll went on");
        assert_eq!(peers.read_while_open.load(Ordering::SeqCst), 0);
        handle.stop();
        task.await.unwrap().unwrap();
    });
    node.stop().unwrap();
}

#[test]
fn a_block_the_node_commits_is_broadcast_and_a_stop_is_acted_on_while_a_re_seed_holds_the_polls() {
    let fixture = Fixture::new("reseed-announce");
    let (blocks, _) = fixture.chain(8);
    fixture.clock_after(&blocks[4]);
    let peers = Peers::new(100, blocks[..5].to_vec());
    let node = fixture.spawn(QueueLimits::default(), BlockProcessor);
    runtime().block_on(async {
        let (task, handle, _hands) = follow(&fixture, &node, &peers, Vec::new());
        until("synced", || status(&handle).synced).await;
        reseed_held_open(&peers).await;
        // A poll of blocks is now waiting for the re-seed.
        tokio::time::sleep(Duration::from_millis(150)).await;
        fixture.clock_after(&blocks[5]);
        node.handle()
            .handle_incoming_block(
                IncomingBlock {
                    bytes: blocks[5].clone(),
                },
                false,
            )
            .unwrap();
        let begun = tokio::time::Instant::now();
        until("the broadcast", || {
            !peers.broadcasts.lock().unwrap().is_empty()
        })
        .await;
        assert!(
            begun.elapsed() < Duration::from_secs(1),
            "the announcement did not wait for the re-seed"
        );
        assert_eq!(
            *peers.broadcasts.lock().unwrap(),
            vec![peer_block(&blocks[5], ip(1)).id]
        );
        // The re-seed is still open, and the stop ends the follower all the same.
        assert!(peers.reseeding.load(Ordering::SeqCst));
        handle.stop();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the follower ended while the re-seed was open")
            .unwrap()
            .unwrap();
        peers.hold_reseed.store(false, Ordering::SeqCst);
    });
    node.stop().unwrap();
}
