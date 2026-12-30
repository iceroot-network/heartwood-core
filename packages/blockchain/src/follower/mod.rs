//! The follower: the part of a relay that brings the node to the network's tip and keeps it there.
//!
//! One task ([`Follower::run`]) owns a small state machine ([`machine`]). It starts the network
//! side, downloads blocks after the last one it handed (or the tip), gives them to the node
//! thread's queue, decides whether the node is synced, then polls for the next block, refreshes the
//! peers and broadcasts the node's own blocks. The node thread judges every block; the follower
//! never decides that a block is valid, and it blames no one: a block the node refuses or holds is
//! found out from the queue and the tip, and the download starts again from the tip.
//!
//! The crate has no edge to the peer-to-peer layer: [`Network`] is what the follower asks of it
//! (the relay implements it over the network monitor) and [`Handoff`] is where the blocks go (the
//! relay's implementation notes where each came from, then queues it on the node).
//!
//! - [`machine`]: the states and the table between them, and the pieces a run of blocks is handed
//!   in (cut before the first block of a milestone).
//! - [`pacing`]: the chunks to download at once, from the room in the node's queue.
//!
//! While idle the follower also asks the peers for their unconfirmed transactions every few
//! seconds ([`Timing::tx_poll`]), naming the ids its pool holds, and hands what they send to the
//! node thread's pool request. The pool judges each transaction by its own rules; the follower
//! only reads its verdict: a peer whose transaction the pool refuses for a failure that counts
//! against the sender is reported to the network side, once in a tick. A tick of the poll is
//! bounded and gives way to a stop, a wake-up and a committed block.
//!
//! When a download does not follow the tip, and at each poll of the idle follower whose peers'
//! claims or tip changed, the follower asks the node to choose among the tips the peers name
//! ([`Network::claims`], [`NodeHandle::choose`]: the fork choice of docs/finality.md section 7).
//! A chosen claim is fetched from its peer, page by page ([`Network::fetch_page`]), and each page
//! is offered to the node ([`NodeHandle::offer_branch`]), which replays it on an isolated copy of
//! its state and switches only to a validated prefix that wins, never below the local finalized
//! height. No peer count decides a rollback: a claim is a reason to fetch, never a reason to
//! revert. A candidate that could not be fetched, did not link, was refused or did not win is not
//! chosen again for [`crate::fork_choice::ABANDON_FOR`] (unless its peer names another tip); when
//! its peer served no page of the branch, only that peer's claim of the tip is set aside. One
//! whose branch the node could not judge yet ([`crate::fork_choice::SwitchOutcome::NotYet`]) is no
//! failed candidate: it is chosen again once its block's slot has started, or after a short wait.
//!
//! A claim is a reason to fetch and no more. A peer whose branches do not hold the tips it names is
//! kept from taking the follower's time: after such a branch none of its claims is chosen for
//! [`crate::fork_choice::ASIDE_TIMES`] times the time it took, a branch ends at the
//! first page the peer cut short below the tip ([`Page::Last`]), a peer with no page left is not
//! waited for ([`Page::Wait`]: its claims are left alone until then, and a branch it has served
//! pages of goes on then), and the blocks the node commits while a page is awaited are announced.

mod actions;
pub mod machine;
pub mod pacing;
mod probe;
mod transactions;
mod upkeep;

use std::collections::VecDeque;
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::BlockId;
use heartwood_database::StoredBlock;
use heartwood_kernel::Clock;
use thiserror::Error;
use tokio::sync::{Notify, watch};

use crate::errors::NodeError;
use crate::fork_choice::TipClaim;
use crate::node::NodeHandle;
use crate::processor::IncomingBlock;
use crate::queue::QueueLimits;
use machine::State;
use pacing::{Pace, Pacing};
use upkeep::PeerGate;

/// The wire's byte limit of a getBlocks reply: the message limit less the margin the reply keeps
/// free (`wire.md`).
pub const REPLY_BYTES: usize = 20 * 1024 * 1024 - 100 * 1024;

/// A block of the chain, by height and id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    /// The height.
    pub height: u32,
    /// The id.
    pub id: BlockId,
}

/// A block a peer served: its bytes and what the follower needs to know before the node judges it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerBlock {
    /// The block's bytes.
    pub bytes: Vec<u8>,
    /// Its id.
    pub id: BlockId,
    /// The id of its parent.
    pub previous: BlockId,
    /// Its height.
    pub height: u32,
    /// Its timestamp.
    pub timestamp: u32,
    /// The peer that served it.
    pub ip: IpAddr,
}

impl PeerBlock {
    /// The block as a link of the chain.
    pub fn link(&self) -> Link {
        Link {
            height: self.height,
            id: self.id,
        }
    }
}

/// How a download goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    /// The most chunks at once.
    pub parallel: usize,
    /// Whether the download logs nothing.
    pub quiet: bool,
    /// Each request's time limit, when the follower sets one.
    pub timeout: Option<Duration>,
    /// Whether peers that are throttled for this route are skipped.
    pub skip_throttled: bool,
}

/// What the network side refreshes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refresh {
    /// The seeds again, below the minimum number of peers.
    Reseed,
    /// A discovery that adds the peers it finds, then a cleanse when it added some.
    Discover,
    /// A forced cleanse after the node took another branch.
    AfterFork,
    /// A forced cleanse that verifies the peers' chains again, so that their claims rest on
    /// verifications made against the node's chain as it is.
    Reverify,
}

/// A page of a candidate branch, as the network side answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Page {
    /// The blocks, in order.
    Blocks(Vec<PeerBlock>),
    /// The blocks, in order, fewer than asked although the reply had room for one more: the peer
    /// serves none above them.
    Last(Vec<PeerBlock>),
    /// The peer's pages of this minute are used: ask again after the wait.
    Wait(Duration),
    /// The peer gave no page.
    Unavailable,
}

/// The network side could not start: the follower ends.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("the network side did not start: {0}")]
pub struct BootError(pub String);

/// What the follower asks of the peer-to-peer layer.
pub trait Network: Send + Sync + 'static {
    /// Start: the seeds, the discovery, and the probe of each peer's highest common block.
    fn boot(&self) -> impl Future<Output = Result<(), BootError>> + Send;

    /// Refresh the peers.
    fn refresh(&self, what: Refresh) -> impl Future<Output = ()> + Send;

    /// The blocks after height `from`, an unbroken run of heights from `from + 1` (or none).
    fn download(&self, from: u32, request: Request) -> impl Future<Output = Vec<PeerBlock>> + Send;

    /// The height most peers claim; 0 without a peer that claims one.
    fn network_height(&self) -> u32;

    /// Whether the node knows the minimum number of peers.
    fn has_minimum_peers(&self) -> bool;

    /// The tips the verified peers name, each with the highest block its chain and the node's
    /// have in common; a network that keeps no claims names none.
    fn claims(&self) -> Vec<TipClaim> {
        Vec::new()
    }

    /// At most `limit` blocks after height `after` of the branch the peer at `peer` names, asked of
    /// that peer only, within its page budget.
    fn fetch_page(
        &self,
        peer: IpAddr,
        after: u32,
        limit: u32,
    ) -> impl Future<Output = Page> + Send {
        let _ = (peer, after, limit);
        async { Page::Unavailable }
    }

    /// The branch of the tip `claimed`, which the peer at `ip` names, does not contain the local
    /// finalized block: a network that sanctions such a peer does it here, once it has checked
    /// that the claim is current (the peer's chain may have changed since the claim's common block
    /// was found).
    fn conflicting(&self, ip: IpAddr, claimed: BlockId) {
        let _ = (ip, claimed);
    }

    /// The peer at `ip` served a page of its branch with a bad object (a body that does not belong
    /// to its header, or a block signature that does not verify): a network that scores the
    /// supplier, and fetches another copy, does it here.
    fn bad_object(&self, ip: IpAddr) {
        let _ = ip;
    }

    /// The branch the peer at `ip` names breaks a rule of the chain on its own prefix: a network
    /// that scores such a peer does it here.
    fn bad_branch(&self, ip: IpAddr) {
        let _ = ip;
    }

    /// Send `block` to every peer.
    fn broadcast(&self, block: Arc<StoredBlock>) -> impl Future<Output = ()> + Send;

    /// The node is synced (told once each time it becomes so).
    fn synced(&self);

    /// The wire bytes of the unconfirmed transactions of the peers, without those of `exclude`
    /// (the ids the node's pool holds). The peers' replies are bounded by the wire; a peer's
    /// reply the client refuses is not in the answer. A network with no pool exchange gives none.
    fn unconfirmed(&self, exclude: &[[u8; 32]]) -> impl Future<Output = Vec<Vec<u8>>> + Send {
        let _ = exclude;
        async { Vec::new() }
    }

    /// [`Network::unconfirmed`] with the address of the peer that served each transaction, so that
    /// a peer whose transaction the pool refuses for its sender's fault can be told apart from the
    /// others. A network that does not know the sources gives none, and no one is blamed.
    fn unconfirmed_from(
        &self,
        exclude: &[[u8; 32]],
    ) -> impl Future<Output = Vec<(Option<IpAddr>, Vec<u8>)>> + Send {
        async move {
            let served = self.unconfirmed(exclude).await;
            served.into_iter().map(|bytes| (None, bytes)).collect()
        }
    }

    /// The pool refused a transaction that the peer at `ip` served for a failure that counts
    /// against whoever sent it: the network side holds it against the peer. Called once for the
    /// peer in a tick of the poll, whatever the number of its transactions.
    fn refused_transaction(&self, ip: IpAddr) {
        let _ = ip;
    }

    /// The pool did not take these transactions that the network served, and the reason can
    /// pass (they were not offered to it, or it refused them for a gap in the sender's nonces or
    /// for room): serve them again after `keep` (at once when it is zero), not after the network
    /// side's usual memory. A network that keeps no memory does nothing.
    fn release_transactions(&self, bytes: &[Vec<u8>], keep: Duration) {
        let _ = (bytes, keep);
    }
}

/// A block could not be queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffError {
    /// The queue is full: wait and offer it again; nobody is blamed.
    Busy,
    /// The node has stopped.
    Stopped,
}

/// Where the follower gives the blocks it downloaded.
pub trait Handoff: Send + Sync + 'static {
    /// Queue `block` on the node. It does not wait for the node to judge it.
    fn push(&self, block: &PeerBlock) -> Result<(), HandoffError>;

    /// The follower no longer counts on the blocks it handed and the node has not applied (the
    /// node dropped them, or took another branch): a record of them is to be forgotten.
    fn forget(&self) {}
}

impl Handoff for NodeHandle {
    fn push(&self, block: &PeerBlock) -> Result<(), HandoffError> {
        let incoming = IncomingBlock {
            bytes: block.bytes.clone(),
        };
        self.handle_incoming_block(incoming, false)
            .map_err(|error| match error {
                NodeError::Busy(_) => HandoffError::Busy,
                _ => HandoffError::Stopped,
            })
    }
}

/// The waits of the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// The wait before a block the queue refused for room is offered again.
    pub retry_busy: Duration,
    /// The longest the follower waits for the node to drain the queue between two pieces.
    pub drain_wait: Duration,
    /// The wait between two tries while the node is not synced.
    pub not_synced_wait: Duration,
    /// The wait after a download gave nothing to follow.
    pub no_block_wait: Duration,
    /// How often the idle follower polls for the next block.
    pub poll: Duration,
    /// The time limit of a poll's request.
    pub poll_timeout: Duration,
    /// How often the idle follower looks for peers below the minimum.
    pub reseed: Duration,
    /// How often the idle follower runs a discovery.
    pub rediscover: Duration,
    /// How long blocks handed and not applied are waited for while a block is held for its slot,
    /// before the download goes back to the tip.
    pub stall: Duration,
    /// How often a paused download looks at the queue.
    pub paced_poll: Duration,
    /// The longest the idle follower waits for one broadcast.
    pub broadcast_wait: Duration,
    /// How long a send in flight is given to end once the follower has been nudged during an
    /// announcement: a send that ends within it is kept, one that does not is given up and the
    /// block is announced again when the follower is idle. A nudge is thereby acted on after this
    /// time at the latest, and peers that nudge often cannot cancel the sends that end in time.
    pub nudge_grace: Duration,
    /// How often the idle follower asks the peers for their unconfirmed transactions.
    pub tx_poll: Duration,
    /// The time limit of one such poll, the peers' requests included.
    pub tx_poll_timeout: Duration,
    /// The first wait before a block the node dropped for being too far ahead of its clock is
    /// asked for again; it doubles with each drop at the same tip, up to [`FAR_AHEAD_STEPS`]
    /// doublings and never past [`FAR_AHEAD_BLOCK_TIMES`] block times.
    pub far_ahead_wait: Duration,
}

/// The doublings of the wait after a block dropped for being too far ahead: 1, 2, 4 and 8 times
/// the first wait.
pub const FAR_AHEAD_STEPS: u32 = 3;

/// The longest wait after a block dropped for being too far ahead, in block times.
pub const FAR_AHEAD_BLOCK_TIMES: u64 = 4;

/// The blocks announced to the peers at most in one go: the client keeps itself to two postBlock
/// requests per peer in four seconds, so only the newest two are announced and the peers download
/// the older ones. One go therefore takes `ANNOUNCE_NEWEST` times [`Timing::broadcast_wait`] at
/// the longest (10 seconds), and it ends at once when the follower is asked to stop.
pub const ANNOUNCE_NEWEST: usize = 2;

/// The ids of the pool's transactions the poll names as already held, at most: the wire's
/// exclusion list.
pub const TX_EXCLUDE_MOST: usize = 15_000;

/// The transactions handed to the pool in one tick of the poll, at most: the wire's reply count.
pub const TX_POLL_MOST: usize = 1_000;

/// How long the network side keeps a transaction the pool refused for a reason that can pass
/// before it serves it again: two polls (the default poll is 4 s).
pub const TX_RETRY_AFTER: Duration = Duration::from_secs(8);

/// The pool's default per-request count (`wire.md`); the relay sets the configured one.
pub const TX_BATCH: usize = 40;

/// How many times [`Timing::tx_poll_timeout`] one tick of the transaction poll may take in all,
/// reading the pool, asking the peers and handing the transactions over: after that the tick ends
/// and the next one begins from the pool as it is.
pub const TX_POLL_BUDGETS: u32 = 3;

impl Timing {
    /// The waits of a relay.
    pub const NODE: Timing = Timing {
        retry_busy: Duration::from_millis(50),
        drain_wait: Duration::from_secs(30),
        not_synced_wait: Duration::from_secs(1),
        no_block_wait: Duration::from_secs(1),
        poll: Duration::from_millis(500),
        poll_timeout: Duration::from_secs(2),
        reseed: Duration::from_secs(1),
        rediscover: Duration::from_secs(30),
        stall: Duration::from_secs(30),
        paced_poll: Duration::from_millis(100),
        broadcast_wait: Duration::from_secs(5),
        nudge_grace: Duration::from_secs(1),
        far_ahead_wait: Duration::from_secs(1),
        tx_poll: Duration::from_secs(4),
        tx_poll_timeout: Duration::from_secs(2),
    };
}

/// What the follower is configured with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FollowerOptions {
    /// The network's epoch, in seconds since the Unix epoch.
    pub epoch_seconds: i64,
    /// The first heights of the milestones: a run of blocks is handed in pieces that end before
    /// them. On a chain by slot these are the heights the entries name, and the piece ends before
    /// the first block at or after each that opens a round.
    pub entries: Vec<u32>,
    /// The slots of the chain when it counts its rounds by slot.
    pub rounds: Option<machine::SlotRounds>,
    /// The block time in seconds from each height on, ascending by height.
    pub block_times: Vec<(u32, u32)>,
    /// The node's queue bounds.
    pub limits: QueueLimits,
    /// The blocks a chunk of a download asks for.
    pub chunk_blocks: u32,
    /// The bytes of a getBlocks reply, at most.
    pub reply_bytes: usize,
    /// The most chunks at once.
    pub max_parallel: usize,
    /// The transactions handed to the pool in one request: the pool's per-request count.
    pub tx_batch: usize,
    /// The waits.
    pub timing: Timing,
}

impl FollowerOptions {
    /// A relay's options for the network with `milestones` and the epoch `epoch_seconds`, the
    /// node's queue having `limits`.
    pub fn new(milestones: &Milestones, epoch_seconds: i64, limits: QueueLimits) -> Self {
        let all = milestones.all();
        let by_slot = crate::chain_state::round_rules(milestones, 1)
            .ok()
            .filter(|rules| rules.is_by_slot());
        FollowerOptions {
            epoch_seconds,
            entries: all
                .iter()
                .filter_map(|params| match by_slot {
                    Some(_) => Some(params.height()),
                    None => u32::try_from(params.effective_height()).ok(),
                })
                .collect(),
            rounds: by_slot
                .zip(milestones.at(1).block_time)
                .map(|(rules, block_time)| machine::SlotRounds {
                    block_time: u32::from(block_time),
                    seats: u32::from(rules.seats()),
                }),
            block_times: all
                .iter()
                .filter_map(|params| {
                    Some((
                        u32::try_from(params.effective_height()).ok()?,
                        u32::from(params.block_time?),
                    ))
                })
                .collect(),
            limits,
            chunk_blocks: 400,
            reply_bytes: REPLY_BYTES,
            max_parallel: 10,
            tx_batch: TX_BATCH,
            timing: Timing::NODE,
        }
    }

    /// The pieces a run of blocks (each a height and a timestamp, in order) is handed in.
    pub fn pieces(&self, blocks: &[(u32, u32)]) -> Vec<std::ops::Range<usize>> {
        if let Some(slots) = self.rounds {
            return machine::pieces_by_slot(blocks, &self.entries, slots);
        }
        let heights: Vec<u32> = blocks.iter().map(|(height, _)| *height).collect();
        machine::pieces(&heights, &self.entries)
    }

    /// The block time at `height`, in seconds.
    pub fn block_time(&self, height: u32) -> u32 {
        self.block_times
            .iter()
            .rev()
            .find(|(from, _)| *from <= height)
            .map_or(8, |(_, seconds)| *seconds)
    }

    fn pace(&self) -> Pace {
        Pace {
            max_parallel: self.max_parallel,
            chunk_blocks: self.chunk_blocks,
            reply_bytes: self.reply_bytes,
        }
    }
}

/// What the follower publishes of itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverStatus {
    /// The state of the machine.
    pub state: State,
    /// Whether the network side started.
    pub booted: bool,
    /// Whether the node is synced: the tip is young, nothing is queued or running.
    pub synced: bool,
    /// Whether the node's queue holds no block and no job runs.
    pub idle: bool,
    /// The last block handed to the node, until the node passes it.
    pub last_downloaded: Option<Link>,
    /// The blocks handed to the node, in all.
    pub downloaded: u64,
}

/// The follower ended.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FollowerError {
    /// The network side did not start.
    #[error(transparent)]
    Boot(#[from] BootError),
    /// The node thread has stopped.
    #[error("the node has stopped")]
    NodeStopped,
}

#[derive(Debug, Default)]
struct Control {
    stopped: AtomicBool,
    stop: Notify,
    wake: Notify,
}

/// A handle to a follower: its status, a nudge and the stop.
#[derive(Debug, Clone)]
pub struct FollowerHandle {
    control: Arc<Control>,
    status: watch::Receiver<DriverStatus>,
}

impl FollowerHandle {
    /// What the follower last published.
    pub fn status(&self) -> DriverStatus {
        *self.status.borrow()
    }

    /// A receiver of the follower's status.
    pub fn subscribe(&self) -> watch::Receiver<DriverStatus> {
        self.status.clone()
    }

    /// Ask the follower to download again from the tip: for a block the node dropped as a body that
    /// does not match its header, which another peer is to serve.
    pub fn refetch(&self) {
        self.control.wake.notify_one();
    }

    /// Ask the follower to end.
    pub fn stop(&self) {
        self.control.stopped.store(true, Ordering::Release);
        self.control.stop.notify_one();
        self.control.wake.notify_one();
    }
}

/// What a follower is made of.
pub struct FollowerParts<N, H> {
    /// The peer-to-peer side.
    pub network: N,
    /// Where the downloaded blocks go.
    pub handoff: H,
    /// The node.
    pub node: NodeHandle,
    /// The clock the tip's age is read against.
    pub clock: Arc<dyn Clock>,
    /// The configuration.
    pub options: FollowerOptions,
}

/// [`FollowerParts`] as the follower holds them: the network shared with the idle follower's
/// upkeep task ([`upkeep`]).
struct Parts<N, H> {
    network: Arc<N>,
    handoff: H,
    node: NodeHandle,
    clock: Arc<dyn Clock>,
    options: FollowerOptions,
}

/// The follower.
pub struct Follower<N, H> {
    p: Parts<N, H>,
    control: Arc<Control>,
    status: watch::Sender<DriverStatus>,
    pacing: Pacing,
    /// Downloaded blocks waiting to be handed.
    pending: Vec<PeerBlock>,
    /// The last block handed to the node; the download goes on from it until the node passes it.
    last_downloaded: Option<Link>,
    /// The downloads in a row that gave nothing to follow.
    empties: u32,
    /// The claim the node chose, to fetch, and the time its branch took so far.
    candidate: Option<(TipClaim, Duration)>,
    /// The tip and the claims of the last look for a candidate.
    last_look: Option<(BlockId, Vec<TipClaim>)>,
    /// The candidates not chosen again for a while, by tip id and, for a peer that served no page
    /// of the branch, by that peer only: until when, and the waits in a row for a branch the node
    /// could not judge yet (0 for a candidate that failed).
    abandoned: VecDeque<(BlockId, Option<IpAddr>, tokio::time::Instant, u32)>,
    /// The peers no claim of which is chosen for a while, and until when: they served no tip they
    /// named, or have no page left.
    aside: Vec<(IpAddr, tokio::time::Instant)>,
    /// A branch that waits for its peer to have a page again: the claim, after which height it
    /// goes on, the time it took so far, and until when it waits.
    parked: Option<(TipClaim, Duration, tokio::time::Instant)>,
    /// The ids of the blocks handed or announced, newest last: the node's peers have these
    /// already.
    handed: VecDeque<BlockId>,
    downloaded: u64,
    booted: bool,
    synced: bool,
    /// The height up to which the node's blocks were announced to the peers, from the follower's
    /// start (the tip then).
    announced: Option<u32>,
    /// The number of the last second block of a slot sent to the peers (`Committed::pair_news`).
    pairs_sent: u64,
    /// The highest tip height seen, and when the tip last moved or a block was handed.
    seen_tip: u32,
    progress_at: tokio::time::Instant,
    /// The slot start of the last block handed, in seconds since the epoch.
    last_slot: u32,
    /// The blocks the node dropped for being too far ahead of its clock, in a row at the tip
    /// height `far_tip`.
    far_drops: u32,
    far_tip: u32,
    /// Until when the follower does not ask for the dropped block again.
    far_until: Option<tokio::time::Instant>,
    /// The node has no pool: the poll for transactions ends.
    pool_off: bool,
    /// The exclusion between the idle upkeep's re-seed and the polls that read the peers.
    gate: PeerGate,
    /// The local finalized height of the last probes toward the release checkpoint, and the peers
    /// asked at it (at most `probe::PROBED_PEERS`).
    probed: (u32, Vec<IpAddr>),
    /// The local finalized height the last probe's line named.
    probe_told: Option<u32>,
}

/// The ids of handed blocks remembered, at most.
const HANDED_KEPT: usize = 256;

impl<N: Network, H: Handoff> Follower<N, H> {
    /// A follower and its handle.
    pub fn new(parts: FollowerParts<N, H>) -> (Follower<N, H>, FollowerHandle) {
        let control = Arc::new(Control::default());
        let initial = DriverStatus {
            state: State::Boot,
            booted: false,
            synced: false,
            idle: true,
            last_downloaded: None,
            downloaded: 0,
        };
        let (status, receiver) = watch::channel(initial);
        let handle = FollowerHandle {
            control: Arc::clone(&control),
            status: receiver,
        };
        let FollowerParts {
            network,
            handoff,
            node,
            clock,
            options,
        } = parts;
        let follower = Follower {
            p: Parts {
                network: Arc::new(network),
                handoff,
                node,
                clock,
                options,
            },
            control,
            status,
            pacing: Pacing::new(),
            pending: Vec::new(),
            last_downloaded: None,
            empties: 0,
            candidate: None,
            last_look: None,
            abandoned: VecDeque::new(),
            aside: Vec::new(),
            parked: None,
            handed: VecDeque::new(),
            downloaded: 0,
            booted: false,
            synced: false,
            announced: None,
            pairs_sent: 0,
            seen_tip: 0,
            progress_at: tokio::time::Instant::now(),
            last_slot: 0,
            far_drops: 0,
            far_tip: 0,
            far_until: None,
            pool_off: false,
            gate: PeerGate::default(),
            probed: (0, Vec::new()),
            probe_told: None,
        };
        (follower, handle)
    }

    /// Run the machine until it is stopped, the node stops, or the network side does not start.
    pub async fn run(mut self) -> Result<(), FollowerError> {
        let mut state = State::Boot;
        while !self.stopped() {
            self.publish(state);
            let event = match state {
                State::Boot => self.boot().await?,
                State::Syncing => self.syncing().await?,
                State::Handing => self.handing().await?,
                State::NoBlock => self.no_block().await?,
                State::Check => self.check().await?,
                State::Idle => self.idle().await?,
                State::Branch => self.branch().await?,
            };
            let after = machine::next(state, event);
            if state == State::Idle && after != State::Idle {
                self.synced = false;
            }
            state = after;
        }
        self.synced = false;
        self.publish(state);
        Ok(())
    }

    fn stopped(&self) -> bool {
        self.control.stopped.load(Ordering::Acquire)
    }

    fn publish(&self, state: State) {
        let idle = actions::is_idle(&self.p.node.queue_status().borrow());
        self.status.send_replace(DriverStatus {
            state,
            booted: self.booted,
            synced: self.synced,
            idle,
            last_downloaded: self.last_downloaded,
            downloaded: self.downloaded,
        });
    }

    fn remember_handed(&mut self, id: BlockId) {
        self.handed.push_back(id);
        while self.handed.len() > HANDED_KEPT {
            self.handed.pop_front();
        }
    }
}
