//! The network monitor: boot, discovery, cleansing, the network height, tip claims, block and
//! transaction downloads, broadcasts and seeds, as the reference's network monitor runs them.
//!
//! - Boot: the seeds, then (unless `skipDiscovery`) the network status with a first discovery and
//!   one `Discovered N peers with v<version>` line per version.
//! - Network status, every 600 s (60 s below `minimumNetworkReach`, after re-seeding, and 60 s
//!   while a configured seed has no held peer, and 60 s from the loss of a held seed): discovery, then a cleanse when discovery pinged.
//! - Discovery: getPeers from 8 sampled peers, 50 sampled entries of each reply, merged by IP;
//!   every candidate accepted (less verbose) when pinging all, adding all, below the minimum, or
//!   knowing fewer than 3/4 as many peers as they sent.
//! - Cleanse: every peer (or `peerCount` sampled ones) pinged, 2.5 s when fast and
//!   `verifyTimeout` otherwise, as a race: after the delay the cleanse returns and each peer still
//!   pinging gets an infraction; a failed ping disconnects and forgets the peer (`peer.removed`).
//! - Network height: the median of the peers' heights, the element at `floor(n / 2)` of the sorted
//!   heights; 0 without peers.
//! - Tip claims: the tip of each verified peer's last status answer with the highest common height
//!   its full verification found, and a page of a peer's branch within a per-peer budget, for the
//!   fork choice of docs/finality.md section 7. A claim is a reason to fetch, never a reason to
//!   revert: the peer-majority rollback of the reference is not built.
//! - Download: chunks of 400 (a tenth after a download that returned nothing), chunk i asked of
//!   the repository's peer i first and then of the other peers in a random order, cached chunks
//!   above a missing one. A node downloads by [`DownloadPolicy::NODE`] instead: peers by claimed
//!   height, then by their recent replies, an adaptive deadline after which each chunk's next
//!   peer is asked while the first runs on to its timeout, and a chunk above a failed one
//!   stopping after its failed attempt; the same requests, timeouts, sizes, parallelism and
//!   per-peer rate.
//! - Broadcast: a block to every peer (after the rest of 500 ms from a peer's recent block ping),
//!   transactions in batches through each peer's queue.

use std::cmp::Ordering;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::future::join_all;
use heartwood_crypto::blocks::{BlockHeader, BlockId};
use heartwood_kernel::{Clock, Event, debug, error, info, warning};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::limits::DOWNLOAD_PARALLEL;
use heartwood_p2p_wire::replies::{DiscoveryCandidate as Candidate, PeerAddress};
use indexmap::IndexMap;
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout};

use crate::broadcaster::{self, grouped, plural};
use crate::chain::{ChainBlock, ChainTransaction, TransactionId};
use crate::chunk_cache::ChunkCache;
use crate::communicator::BlocksRequest;
use crate::conflict::ConflictSanctions;
use crate::diversity::{OUTBOUND_PER_SUBNET, Sampler, outbound_spread, round_robin};
use crate::download::{DownloadedBlock, ListedKey, stopped_early};
use crate::errors::{DownloadError, PingError, SeedError};
use crate::options::P2pOptions;
use crate::peer::{HelloRefused, SharedPeer, Verification};
use crate::processor::AcceptOptions;
use crate::repository::PeerRepository;
use crate::scoring::{self, Violation};
use crate::seams::{PeerAcceptor, PeerClient, PeerRules, VerifiedKey, VerifiedKeys};
use crate::seeds;
use crate::utils::{insert_bounded, is_valid_peer};
use crate::view::{BlockPing, ChainView, PeerEvents};

/// The chunk size of a download that follows one that returned blocks.
pub const DEFAULT_CHUNK_SIZE: u32 = 400;
/// The ping delay of a fast cleanse.
pub const FAST_PING: Duration = Duration::from_millis(2_500);
/// How many peers discovery asks for their peers.
pub const DISCOVERY_SOURCES: usize = 8;
/// How many entries of each getPeers reply discovery takes.
pub const PEERS_PER_REPLY: usize = 50;
/// How many peers the transaction download asks, in turn.
pub const TRANSACTION_SOURCES: usize = 5;
/// How long a downloaded transaction id is remembered, in seconds.
pub const TRANSACTION_MEMORY_S: i64 = 30;

/// Whether `at` lies in the `window` ending at `now`: `0 <= now - at < window`.
fn within(now: i64, at: i64, window: i64) -> bool {
    (0..window).contains(&now.saturating_sub(at))
}

/// The transactions served and not yet returned that the monitor holds at most; beyond it a
/// transaction is left unseen, to be served again. It is the most the node's follower hands to the
/// pool in one tick, so a call returns no more than a tick uses.
pub const TRANSACTIONS_READY: usize = 1_000;
/// The shortest time between two `pingAll` cleanses, in milliseconds.
pub const PING_ALL_INTERVAL_MS: i64 = 10_000;
/// How long after a peer's first block ping the block is broadcast, in milliseconds.
pub const BLOCK_PING_WAIT_MS: i64 = 500;
/// The network status cadence.
pub const STATUS_INTERVAL: Duration = Duration::from_secs(600);
/// The network status cadence below `minimumNetworkReach`, after re-seeding.
pub const LOW_REACH_STATUS_INTERVAL: Duration = Duration::from_secs(60);
/// The wait before the `pingAll` of a finished sync.
pub const SETTLE_DELAY: Duration = Duration::from_secs(1);
/// The timeout of a single block's download.
pub const SINGLE_BLOCK_TIMEOUT: Duration = Duration::from_secs(2);
/// The getBlocks attempts of a download remembered per peer, for the download policy.
pub const ATTEMPTS_KEPT: usize = 8;
/// The attempts a peer needs before its timeout adapts.
pub const ADAPT_AFTER: usize = 3;
/// The peers whose attempts are remembered; the first remembered is forgotten first.
pub const TIMED_PEERS: usize = 1_024;
/// How long a peer whose last attempt gave no blocks is asked after the others.
pub const FAILED_PEER_COOL_DOWN: Duration = Duration::from_secs(60);
/// How long a peer set aside ([`NetworkMonitor::set_aside`]) is no source of blocks, in
/// milliseconds.
pub const ASIDE_MS: i64 = 60_000;
/// The peers set aside that are remembered, at most; the oldest is forgotten first.
pub const ASIDE_KEPT: usize = 64;
/// The pages of a candidate branch the fork choice asks of one peer in a minute, at most
/// (docs/finality.md section 7, Candidates); a page is a request's limit of blocks.
pub const PAGES_PER_MINUTE: usize = 12;
/// The blocks of a page of a candidate branch, at most: a request's limit.
pub const PAGE_BLOCKS: u32 = DEFAULT_CHUNK_SIZE;
/// The window the pages of a peer are counted in, in milliseconds.
const PAGE_WINDOW_MS: i64 = 60_000;
/// How long the tip a peer named by a block it posted is kept as its claim, in milliseconds.
pub const POSTED_CLAIM_MS: i64 = 60_000;
/// The peers whose posted claims are kept, at most; the oldest is forgotten first.
pub const POSTED_CLAIMS_KEPT: usize = 64;
/// The peers, and the claims, whose conflict with local finality was checked by a forced
/// verification ([`NetworkMonitor::claim_conflicts`]) that are remembered, at most each; the oldest
/// is forgotten first.
pub const FORCED_KEPT: usize = 1_024;
/// How long a forced verification of a peer stands in the way of another of it, and how long a
/// conclusive check of a claim stands in the way of a check of the same claim, in milliseconds.
pub const FORCED_WINDOW_MS: i64 = 60_000;

/// How a sync downloads chunks of blocks: node-local choices within the reference's server
/// limits. The default is the reference's own download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadPolicy {
    /// The most chunks downloaded at once, besides the caller's own bound: none for the
    /// reference's (`usize::MAX`), 10 for a node's.
    pub parallel: usize,
    /// The blocks a chunk asks for after a download that returned blocks (400).
    pub chunk: u32,
    /// Each chunk's timeout.
    pub timeout: AdaptiveTimeout,
    /// Which peers the chunks go to.
    pub order: PeerOrder,
}

impl Default for DownloadPolicy {
    fn default() -> DownloadPolicy {
        DownloadPolicy {
            parallel: usize::MAX,
            chunk: DEFAULT_CHUNK_SIZE,
            timeout: AdaptiveTimeout::default(),
            order: PeerOrder::default(),
        }
    }
}

impl DownloadPolicy {
    /// A node's download: the reference's 10 chunks of 400, to peers by claimed height then by
    /// their recent replies; a chunk's next peer is asked once its first has not answered in 4
    /// times its median reply (5 s to 30 s, never above the configured `getBlocksTimeout`), while
    /// that first request runs on; requests, their timeouts (the configured `getBlocksTimeout`,
    /// whatever its value), sizes and the per-peer rate are the reference's.
    pub const NODE: DownloadPolicy = DownloadPolicy {
        parallel: DOWNLOAD_PARALLEL,
        chunk: DEFAULT_CHUNK_SIZE,
        timeout: AdaptiveTimeout::Median {
            factor: 4,
            min: Duration::from_secs(5),
            max: Duration::from_secs(30),
        },
        order: PeerOrder::ByHeightThenLatency,
    };
}

/// A chunk's timeout, when the download's caller gives none, and the deadline of its first
/// attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdaptiveTimeout {
    /// The same timeout for every peer: the reference's `getBlocksTimeout` (a monitor starts with
    /// the configured one; 30 s by default).
    Fixed(Duration),
    /// Every attempt sent with the configured `getBlocksTimeout`, whatever its value; once
    /// [`ADAPT_AFTER`] attempts of its peer are known, a chunk's first attempt has a deadline of
    /// `factor` times their median, clamped to `min` to `max` and never above the configured
    /// timeout, after which the chunk's next peer is asked while the first request runs on to
    /// its own timeout. The deadline never shortens a request.
    Median {
        /// The multiple of the median.
        factor: u32,
        /// The shortest deadline.
        min: Duration,
        /// The longest deadline.
        max: Duration,
    },
}

impl Default for AdaptiveTimeout {
    fn default() -> AdaptiveTimeout {
        AdaptiveTimeout::Fixed(Duration::from_secs(30))
    }
}

impl AdaptiveTimeout {
    /// The deadline of a chunk's first getBlocks to a peer whose last attempts took `attempts`
    /// (each its reply time, or the timeout or deadline it had when it gave no blocks), with
    /// `configured` the configured `getBlocksTimeout`: for `Median`, once [`ADAPT_AFTER`] are
    /// known, `factor` times their median clamped to `min` to `max` and never above `configured`;
    /// else the timeout itself, which is no deadline.
    pub fn first_attempt(self, attempts: &[Duration], configured: Duration) -> Duration {
        match median(attempts).filter(|_| attempts.len() >= ADAPT_AFTER) {
            Some(typical) => self.of_typical(typical, configured),
            None => self.later_attempts(configured),
        }
    }

    /// For `Median`, `factor` times `typical` clamped to `min` to `max` and never above
    /// `configured`: the deadline of a chunk's first getBlocks to a peer whose median attempt is
    /// `typical`, and of a last chunk's first one once another chunk of the same download gave
    /// blocks in `typical`, its quickest reply. For `Fixed`, its timeout, which is no deadline.
    pub fn of_typical(self, typical: Duration, configured: Duration) -> Duration {
        match self {
            AdaptiveTimeout::Median { factor, min, max } => {
                let ceiling = max.min(configured);
                typical
                    .saturating_mul(factor)
                    .clamp(min.min(ceiling), ceiling)
            }
            AdaptiveTimeout::Fixed(fixed) => fixed,
        }
    }

    /// The timeout every getBlocks of a chunk is sent with, its first included: `Fixed`'s
    /// duration, or for `Median` the configured `getBlocksTimeout` itself, whatever its value, as
    /// the reference sends it.
    pub fn later_attempts(self, configured: Duration) -> Duration {
        match self {
            AdaptiveTimeout::Fixed(fixed) => fixed,
            AdaptiveTimeout::Median { .. } => configured,
        }
    }
}

/// The order of the peers a sync's chunks go to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PeerOrder {
    /// The reference's order: the repository's, every peer of a chunk tried until one answers.
    #[default]
    Reference,
    /// The peers whose claimed height reaches the network height first, then the others (a
    /// claimed height above the network's buys no place); within each, the peers whose last
    /// attempt gave no blocks, for [`FAILED_PEER_COOL_DOWN`], last, and each by the median of its
    /// last attempts (its last request's time before one is known). A chunk above one that failed
    /// stops after its failed attempt, since its blocks could only be cached.
    ByHeightThenLatency,
}

/// A peer's last getBlocks attempts of the downloads, in milliseconds (each its reply time when it
/// gave blocks, or the timeout it had), and when the last gave none, in milliseconds since the Unix
/// epoch.
#[derive(Debug, Default)]
struct Attempts {
    times: VecDeque<u32>,
    failed_at: Option<i64>,
}

/// The peers' last getBlocks attempts: at most [`ATTEMPTS_KEPT`] per peer and [`TIMED_PEERS`]
/// peers, the first remembered forgotten first.
#[derive(Debug, Default)]
struct PeerAttempts(IndexMap<IpAddr, Attempts>);

impl PeerAttempts {
    fn remember(&mut self, ip: IpAddr, time: Duration, failed_at: Option<i64>) {
        if !self.0.contains_key(&ip) && self.0.len() >= TIMED_PEERS {
            self.0.shift_remove_index(0);
        }
        let attempts = self.0.entry(ip).or_default();
        if attempts.times.len() >= ATTEMPTS_KEPT {
            attempts.times.pop_front();
        }
        let ms = u32::try_from(time.as_millis()).unwrap_or(u32::MAX);
        attempts.times.push_back(ms);
        attempts.failed_at = failed_at;
    }

    fn times(&self, ip: IpAddr) -> Vec<Duration> {
        let times = self.0.get(&ip).map(|attempts| attempts.times.iter());
        let times = times.into_iter().flatten();
        times.map(|&ms| Duration::from_millis(ms.into())).collect()
    }

    /// Whether the last attempt of the peer at `ip` gave no blocks less than `cool_down` before
    /// `now_ms`.
    fn failed_within(&self, ip: IpAddr, now_ms: i64, cool_down: Duration) -> bool {
        let cool_down = i64::try_from(cool_down.as_millis()).unwrap_or(i64::MAX);
        let failed_at = self.0.get(&ip).and_then(|attempts| attempts.failed_at);
        failed_at.is_some_and(|at| now_ms.saturating_sub(at) < cool_down)
    }
}

/// The median of `values`: the element at half their number once sorted (the upper one of an
/// even number, as the network height's); `None` without one.
fn median<T: Ord + Copy>(values: &[T]) -> Option<T> {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted.get(sorted.len() / 2).copied()
}

/// The reply of an attempt that ran in its own task: a panic raised again, as on the caller's
/// thread; a task the runtime cancelled at its shutdown gave no blocks.
fn joined_reply<T: Default, E>(
    joined: Result<Result<T, E>, tokio::task::JoinError>,
) -> Result<T, E> {
    match joined {
        Ok(reply) => reply,
        Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        Err(_) => Ok(T::default()),
    }
}

/// The log lines of a chunk's attempt: its failure, from the peer `printed` because of `why`, when
/// it failed; then the give-up line when `gives_up`.
fn report_attempt(key: &str, failed: Option<(&str, &str)>, gives_up: bool) {
    if let Some((printed, why)) = failed {
        info!("Failed to download blocks {key} from {printed}: {why} :bangbang:");
    }
    if gives_up {
        let why = "another download job failed";
        info!("Giving up on trying to download blocks {key}: {why} :bangbang:");
    }
}

/// One chunk of a download, as its attempts need it.
struct Chunk<'a> {
    key: String,
    index: usize,
    last: bool,
    request: BlocksRequest,
    /// Every attempt's timeout (`None`: the configured one).
    timeout: Option<Duration>,
    /// When the chunk's next peer is asked while the first attempt still runs (`None`: never).
    deadline: Option<Duration>,
    /// Whether the first attempt of a last chunk has the deadline of the download's quickest
    /// reply ([`AdaptiveTimeout::of_typical`]), once another chunk has given blocks.
    late_deadline: bool,
    /// The quickest reply of the download that gave blocks so far.
    quickest: &'a watch::Sender<Option<Duration>>,
    /// The lowest index of a chunk that failed (`usize::MAX`: none yet).
    failed: &'a AtomicUsize,
}

/// How a cleanse runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CleanseOptions {
    /// Ping with 2.5 s instead of `verifyTimeout`.
    pub fast: bool,
    /// Ping peers that were pinged recently too.
    pub force_ping: bool,
    /// Log the "Checking N peers" line.
    pub log: bool,
    /// Ping only this many sampled peers.
    pub peer_count: Option<usize>,
    /// Verify fast, without common blocks.
    pub skip_common_blocks: bool,
    /// Wait only for the peers whose answer can change the quorum: those that carried validators
    /// at their last ping and those that never answered one (a peer that answered and carried none,
    /// an indexer, an explorer or a wallet, cannot, whatever its height). The others are pinged in
    /// the background, and a ping of theirs that runs past the delay gives no infraction here.
    pub quorum_only: bool,
}

impl Default for CleanseOptions {
    fn default() -> CleanseOptions {
        CleanseOptions {
            fast: false,
            force_ping: false,
            log: true,
            peer_count: None,
            skip_common_blocks: false,
            quorum_only: false,
        }
    }
}

impl CleanseOptions {
    /// The fast forced cleanse without common blocks of `pingAll` and of the first idle entry.
    pub const PING_ALL: CleanseOptions = CleanseOptions {
        fast: true,
        force_ping: true,
        log: false,
        peer_count: None,
        skip_common_blocks: true,
        quorum_only: false,
    };
}

/// A peer as the API lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct PeerInfo {
    /// The address.
    pub ip: IpAddr,
    /// The peer-to-peer port.
    pub port: u16,
    /// The version the peer reported.
    pub version: Option<String>,
    /// The height of the peer's last state.
    pub height: Option<u32>,
    /// The time of the last successful request, in milliseconds.
    pub latency: Option<u32>,
    /// The key the peer proved to hold in its last `wss://` connection, when it had one.
    pub key: Option<VerifiedKey>,
    /// The last hello refused at the peer's address (its code and time), until a request to the
    /// peer is answered.
    pub hello_refused: Option<HelloRefused>,
}

/// A tip a peer names: the header and id of its last status answer, with the height of the
/// highest block its chain and the node's have in common by its last full verification; or the
/// header and id of a block it posted that does not chain to the node's tip and whose parent the
/// node holds, with when it came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TipClaim {
    /// The peer's address.
    pub ip: IpAddr,
    /// The header of the peer's last block.
    pub header: BlockHeader,
    /// The id of that header.
    pub id: BlockId,
    /// The height of the highest block both chains have.
    pub common: u32,
    /// When the node received the block, by the wall clock in milliseconds, for a posted block;
    /// `None` for a tip named in a status answer.
    pub received_ms: Option<i64>,
}

/// Why a page of a candidate branch was not fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PageRefused {
    /// The peer's pages of this minute are used: ask again after this wait.
    Wait(Duration),
    /// The peer is not a source of blocks, or its request failed.
    Unavailable(String),
}

/// The pages of candidate branches asked of each peer in the last minute, at most
/// [`PAGES_PER_MINUTE`] a peer; at most [`TIMED_PEERS`] peers are counted, the first counted is
/// forgotten first.
#[derive(Debug, Default)]
pub struct PageBudget {
    asked: IndexMap<IpAddr, VecDeque<i64>>,
}

impl PageBudget {
    /// Take a page of the peer at `ip` at `now_ms`, or the wait until one is free.
    pub fn take(&mut self, ip: IpAddr, now_ms: i64) -> Result<(), Duration> {
        let times = self.asked.entry(ip).or_default();
        times.retain(|at| within(now_ms, *at, PAGE_WINDOW_MS));
        if times.len() >= PAGES_PER_MINUTE {
            let oldest = times.front().copied().unwrap_or(now_ms);
            let left = PAGE_WINDOW_MS.saturating_sub(now_ms.saturating_sub(oldest));
            return Err(Duration::from_millis(
                u64::try_from(left.max(1)).unwrap_or(1),
            ));
        }
        times.push_back(now_ms);
        while self.asked.len() > TIMED_PEERS {
            self.asked.shift_remove_index(0);
        }
        Ok(())
    }
}

/// What a monitor is made of.
pub struct MonitorParts<C, A, R> {
    /// The requests to peers.
    pub client: Arc<C>,
    /// The acceptance of candidates.
    pub acceptor: Arc<A>,
    /// The peer rules.
    pub rules: Arc<R>,
    /// The peers.
    pub repository: Arc<PeerRepository>,
    /// The node's chain.
    pub chain: Arc<dyn ChainView>,
    /// Where peer events go.
    pub events: Arc<dyn PeerEvents>,
    /// The p2p options.
    pub options: Arc<P2pOptions>,
    /// The clock: its monotonic reading times faults, pings, the peers set aside and the memory
    /// of transactions, its wall time slots and posted blocks.
    pub clock: Arc<dyn Clock>,
    /// The random samples.
    pub sampler: Sampler,
    /// The runtime the background work runs on (the network status, the cleanse's pings, the
    /// port probes, `pingAll`), so the monitor's methods can be called from any thread.
    pub runtime: tokio::runtime::Handle,
}

/// How discovery accepts a candidate.
const CANDIDATE: AcceptOptions = AcceptOptions {
    seed: false,
    less_verbose: true,
    dialled: true,
    discovery_id: None,
};

/// How seeding accepts a seed.
const SEED: AcceptOptions = AcceptOptions {
    seed: true,
    ..CANDIDATE
};

/// How a source's peer is accepted: under the caps, as a candidate is.
const SOURCED: AcceptOptions = CANDIDATE;

/// What the monitor keeps between calls.
#[derive(Debug, Default)]
struct State {
    /// The size of the next download's chunks.
    chunk_size: u32,
    /// Chunks downloaded above a chunk that failed.
    cache: ChunkCache,
    /// Whether the boot has not finished.
    initialising: bool,
    /// Whether the node started a new network and has not completed its cold start.
    cold_start: bool,
    /// When `pingAll` last cleansed, in milliseconds.
    last_pinged_ms: i64,
    /// The ids of downloaded transactions, with the second they were first seen.
    seen: IndexMap<ListedKey, i64>,
    /// Transactions served and remembered as seen that no call has returned yet (a call that was
    /// cancelled while it read them): the next call returns them.
    ready: Vec<(IpAddr, Vec<u8>)>,
    /// The seeds: `peers.json`'s list, grown by its sources. The boot and the fall-back below the
    /// minimum use all of them; the re-accept uses the options' own list.
    seeds: Vec<PeerAddress>,
    /// The seeds a source named: accepted under the peer caps.
    sourced: Vec<PeerAddress>,
    /// The last getBlocks attempts of the downloads, by peer.
    attempts: PeerAttempts,
    /// The peers that are no source of blocks for a while, with the millisecond they are one
    /// again, oldest first.
    aside: Vec<(IpAddr, i64)>,
    /// The pages of candidate branches asked of each peer lately.
    pages: PageBudget,
    /// The newest tip each peer named by a block it posted, oldest first.
    posted: IndexMap<IpAddr, TipClaim>,
    /// When the node last started a forced verification of each peer because a claim of it
    /// conflicted with local finality, oldest first.
    forced_at: IndexMap<IpAddr, i64>,
    /// When a forced verification of the peer that was conclusive last checked its claim of the
    /// tip, oldest first.
    checked: IndexMap<(IpAddr, BlockId), i64>,
}

/// What a cleanse's pings report while it waits.
#[derive(Debug, Default)]
struct Tally {
    /// The peers whose ping has not finished.
    pinging: Vec<SharedPeer>,
    /// The failed pings, by error text.
    errors: IndexMap<String, usize>,
    /// How many pings failed.
    failed: usize,
}

/// The network monitor.
pub struct NetworkMonitor<C, A, R> {
    /// The parts.
    p: MonitorParts<C, A, R>,
    state: Mutex<State>,
    /// Whether the next network status is scheduled.
    scheduled: AtomicBool,
    /// How the downloads go.
    policy: DownloadPolicy,
    /// The keys the TLS handshakes verified, when the node has a TLS wire.
    keys: Option<Arc<dyn VerifiedKeys>>,
    /// The sanction of a peer whose chain conflicts with local finality, when the node has one.
    conflicts: Option<Arc<ConflictSanctions>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The address a configured seed is held under, read as the acceptance reads it.
fn seed_ip(seed: &PeerAddress) -> Option<IpAddr> {
    is_valid_peer::process(&seed.ip).and_then(|text| text.parse().ok())
}

fn bump(count: &mut usize) {
    *count = count.saturating_add(1);
}

/// The key of a chunk from height `from`: `[<from>, <to>]`, or `[<from>, ..]` for the last one.
fn range_key(from: u64, to: Option<u64>) -> String {
    let to = to.map_or_else(|| "..".to_owned(), grouped);
    format!("[{}, {to}]", grouped(from))
}

impl<C, A, R> NetworkMonitor<C, A, R>
where
    C: PeerClient + 'static,
    A: PeerAcceptor + 'static,
    R: PeerRules + 'static,
{
    /// A monitor of `parts`, downloading as the reference does.
    pub fn new(parts: MonitorParts<C, A, R>) -> NetworkMonitor<C, A, R> {
        let seeds = parts.options.seeds.clone();
        let timeout = AdaptiveTimeout::Fixed(parts.options.get_blocks_timeout);
        NetworkMonitor {
            p: parts,
            state: Mutex::new(State {
                chunk_size: DEFAULT_CHUNK_SIZE,
                initialising: true,
                seeds,
                ..State::default()
            }),
            scheduled: AtomicBool::new(false),
            policy: DownloadPolicy {
                timeout,
                ..DownloadPolicy::default()
            },
            keys: None,
            conflicts: None,
        }
    }

    /// This monitor, taking nothing from a peer that `conflicts` holds sanctioned.
    pub fn with_conflicts(mut self, conflicts: Arc<ConflictSanctions>) -> NetworkMonitor<C, A, R> {
        self.conflicts = Some(conflicts);
        self
    }

    /// This monitor, listing with each peer the key `keys` verified for its address.
    pub fn with_verified_keys(mut self, keys: Arc<dyn VerifiedKeys>) -> NetworkMonitor<C, A, R> {
        self.keys = Some(keys);
        self
    }

    /// This monitor, downloading by `policy` ([`DownloadPolicy::NODE`] for a node).
    pub fn with_download_policy(mut self, policy: DownloadPolicy) -> NetworkMonitor<C, A, R> {
        let state = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
        state.chunk_size = policy.chunk.max(1);
        self.policy = policy;
        self
    }

    /// How the monitor downloads.
    pub fn download_policy(&self) -> DownloadPolicy {
        self.policy
    }

    fn state<T>(&self, use_it: impl FnOnce(&mut State) -> T) -> T {
        use_it(&mut lock(&self.state))
    }

    /// `peers` without those with a protocol violation in the window, those set aside and those
    /// whose chain conflicts with local finality: no source of blocks, tips, transactions or peers.
    /// A frozen devnet relay (`devnet.frozen`) has no source at all.
    fn sources(&self, mut peers: Vec<SharedPeer>) -> Vec<SharedPeer> {
        #[cfg(feature = "devnet")]
        if self.p.options.frozen {
            return Vec::new();
        }
        let now = self.p.clock.monotonic_ms();
        let aside = self.state(|s| {
            s.aside.retain(|(_, until)| *until > now);
            s.aside.iter().map(|(ip, _)| *ip).collect::<Vec<_>>()
        });
        let takes = |ip| (self.conflicts.as_ref()).is_none_or(|c| c.takes_from(ip));
        peers.retain(|peer| {
            !peer.with(|p| p.has_violation(now)) && !aside.contains(&peer.ip()) && takes(peer.ip())
        });
        peers
    }

    /// The repository's peers.
    fn all(&self) -> Vec<SharedPeer> {
        self.p.repository.peers()
    }

    /// At most `count` of `peers`, sampled across subnets.
    fn sample(&self, peers: Vec<SharedPeer>, count: usize) -> Vec<SharedPeer> {
        self.p.sampler.diverse(peers, count, SharedPeer::ip)
    }

    /// Whether a request on `route` to `peer` would wait for the rate limiter now.
    fn throttled(&self, peer: &SharedPeer, route: RouteId) -> bool {
        self.p.client.would_throttle(peer.ip(), route)
    }

    /// The size of the next download's chunks.
    pub fn chunk_size(&self) -> u32 {
        self.state(|s| s.chunk_size)
    }

    /// The keys of the cached chunks, oldest first.
    pub fn cached_chunks(&self) -> Vec<String> {
        self.state(|s| s.cache.keys().map(str::to_owned).collect())
    }

    /// Whether the node started a new network (`networkStart`) and has not completed it.
    pub fn is_cold_start(&self) -> bool {
        self.state(|s| s.cold_start)
    }

    /// The end of the cold start.
    pub fn complete_cold_start(&self) {
        self.state(|s| s.cold_start = false);
    }

    /// Boot: an HTTPS source is refused, the seeds are accepted, then the first network status
    /// runs unless `skipDiscovery`, with one `Discovered N peers with v<version>` line per version.
    /// The network status then schedules itself. The DNS and NTP checks are not built.
    pub async fn boot(self: &Arc<Self>) -> Result<(), SeedError> {
        seeds::check_sources(&self.p.options.sources)?;
        self.populate_seed_peers().await?;
        if self.p.options.skip_discovery {
            warning!(
                "Skipped peer discovery because the relay is in skip-discovery mode :see_no_evil:"
            );
        } else {
            self.update_network_status(true).await;
            let mut versions: IndexMap<String, usize> = IndexMap::new();
            for peer in self.all() {
                let version = peer
                    .with(|p| p.version.clone())
                    .unwrap_or("undefined".into());
                bump(versions.entry(version).or_default());
            }
            let ours = &self.p.options.version;
            for (version, count) in versions {
                let mark = match self.p.rules.compare_versions(&version, ours) {
                    Some(Ordering::Greater) => " :eyes:",
                    Some(Ordering::Less) => " :zzz:",
                    _ => "",
                };
                info!("Discovered {} with v{version}{mark}", plural("peer", count));
            }
        }
        self.state(|s| s.initialising = false);
        Ok(())
    }

    /// Discovery and a cleanse, then the next run scheduled: in 600 s, or in 60 s after re-seeding
    /// when below the minimum; with enough peers and not at boot, the configured seeds no peer is
    /// held at are then accepted again (`accept_missing_seeds`), which does not delay that
    /// run, and the next run is in 60 s while any is missing (a lost seed is the usual bridge
    /// across a healed partition), and a seed forgotten while the next run waits brings that run
    /// forward to 60 s from then (`schedule_network_status`). With `disableDiscovery` nothing runs, and nothing is scheduled.
    pub async fn update_network_status(self: &Arc<Self>, initial: bool) {
        if self.p.options.network_start {
            self.state(|s| s.cold_start = true);
            warning!("Entering cold start because the relay is in genesis-start mode :snowflake:");
        }
        if self.p.options.disable_discovery {
            warning!("Skipped peer discovery because the relay is in non-discovery mode :mag:");
            return;
        }
        if self.discover_peers(initial, false, false).await {
            self.cleanse_peers(CleanseOptions::default()).await;
        }
        let enough = self.has_minimum_peers(false);
        let mut next = STATUS_INTERVAL;
        if !enough {
            // Only a boot without seeds fails here, and that boot stops the node.
            let _ = self.populate_seed_peers().await;
            next = LOW_REACH_STATUS_INTERVAL;
            info!("Couldn't find enough peers. Falling back to seed peers :fire:");
        } else if !initial && self.missing_seeds().next().is_some() {
            next = LOW_REACH_STATUS_INTERVAL;
        }
        self.schedule_network_status(next);
        if enough && !initial {
            // After the schedule: a seed that is down costs a verify timeout, which must not
            // move the next run.
            self.accept_missing_seeds().await;
        }
    }

    /// Run the network status again after `after`, unless a run is scheduled already. While it
    /// waits, a configured seed that is forgotten (a split drops it) brings the run forward to
    /// 60 s from then, so a healed split is bridged by the seeds asked again within about a
    /// minute, whatever the peer count. Only one run waits at a time, and a peer that is no seed
    /// changes nothing.
    fn schedule_network_status(self: &Arc<Self>, after: Duration) {
        if !self.scheduled.swap(true, SeqCst) {
            let (monitor, mut lost) = (Arc::clone(self), self.p.repository.forgotten.subscribe());
            self.p.runtime.spawn(async move {
                let seeds: Vec<_> = monitor.p.options.seeds.iter().filter_map(seed_ip).collect();
                let mut wait = after;
                loop {
                    let started = Instant::now();
                    tokio::select! {
                        () = sleep(wait) => break,
                        ip = lost.recv() => {
                            wait = wait.saturating_sub(started.elapsed());
                            if ip.map_or(true, |ip| seeds.contains(&ip)) {
                                wait = wait.min(LOW_REACH_STATUS_INTERVAL);
                            }
                        }
                    }
                }
                monitor.scheduled.store(false, SeqCst);
                monitor.update_network_status(false).await;
            });
        }
    }

    /// A closed inbound socket or an unproven tip from a fast ping can mark a reachable
    /// relay stale. Give a previously fresh relay one bounded full verification.
    /// A concurrent successful check can make this ping unnecessary.
    pub async fn recheck_stale_relay(&self) {
        let Some(peer) = self
            .p
            .options
            .indexer_relay
            .and_then(|ip| self.p.repository.get(ip))
        else {
            return;
        };
        if peer.with(|p| {
            p.stale && p.sequential_errors == 0 && p.recently_pinged(self.p.clock.monotonic_ms())
        }) {
            let delay = self.p.options.verify_timeout.min(FAST_PING);
            let ping = self.p.client.ping(&peer, delay, true, false, false);
            let _ = timeout(delay, ping).await;
        }
    }

    /// Ping the peers as `options` asks, as a race against the ping delay (2.5 s when fast,
    /// `verifyTimeout` otherwise): the cleanse returns when every ping has finished or the delay
    /// has passed, whichever is first, and each peer still pinging then gets an infraction; the
    /// pings go on. A failed ping disconnects and forgets the peer (`peer.removed`).
    pub async fn cleanse_peers(&self, options: CleanseOptions) {
        let (mut peers, verify) = (self.all(), self.p.options.verify_timeout);
        let mut max = peers.len();
        let delay = if options.fast { FAST_PING } else { verify };
        if let Some(count) = options.peer_count.filter(|&count| count > 0) {
            peers = self.sample(peers, count);
            max = peers.len().min(count);
        }
        if options.log {
            info!("Checking {} :telescope:", plural("peer", max));
        }
        let tally = Arc::new(Mutex::new(Tally::default()));
        let waited = |peer: &SharedPeer| {
            !options.quorum_only
                || peer.with(|p| !p.validators.is_empty() || p.last_pinged.is_none())
        };
        lock(&tally).pinging.clone_from(&peers);
        lock(&tally).pinging.retain(|peer| waited(peer));
        let pings: Vec<_> = peers
            .into_iter()
            .filter_map(|peer| {
                let (client, events) = (Arc::clone(&self.p.client), Arc::clone(&self.p.events));
                let (tally, waits) = (Arc::clone(&tally), waited(&peer));
                // The indexer drops its relay's status at the same age that an ordinary
                // ping becomes due. Refresh that relay on each 30 s discovery round so
                // the previous answer stays fresh while the next one is verified.
                let force = options.force_ping || self.p.options.indexer_relay == Some(peer.ip());
                let ping = self.p.runtime.spawn(async move {
                    let skip = options.skip_common_blocks;
                    let pinged = client.ping(&peer, delay, true, force, skip).await;
                    let mut counts = lock(&tally);
                    counts.pinging.retain(|other| !other.same(&peer));
                    // A verification left for a later round, or stopped by a fault of this node's
                    // own, says nothing of the peer: it stays, and the next round asks again.
                    if pinged.as_ref().is_err_and(PingError::keeps_peer) {
                        return;
                    }
                    if let Err(failure) = pinged {
                        bump(&mut counts.failed);
                        bump(counts.errors.entry(failure.to_string()).or_default());
                        drop(counts);
                        client.remove_peer(peer.ip());
                        events.emit(Event::PeerRemoved);
                    }
                });
                waits.then_some(ping)
            })
            .collect();
        // Past the delay the pings run on in the background.
        let _ = timeout(delay, join_all(pings)).await;
        let now = self.p.clock.monotonic_ms();
        let counts = lock(&tally);
        for peer in &counts.pinging {
            peer.with(|p| p.add_infraction(now));
        }
        for (failure, count) in &counts.errors {
            let count = plural("peer", *count);
            debug!("Removed {count} because of \"{failure}\" :wastebasket:");
        }
        let responsive = max.saturating_sub(counts.failed);
        drop(counts);
        if self.state(|s| s.initialising) {
            let (max, height) = (plural("peer", max), grouped(self.network_height().into()));
            info!("{responsive} of {max} on the network are responsive");
            info!("Median Network Height: {height}");
        }
    }

    /// Discovery: getPeers from 8 sampled peers (those that would be throttled left out when
    /// `add_all`), 50 sampled entries of each reply, merged by IP (the first reply to name an
    /// address sets its port). When pinging all, adding all,
    /// below the minimum, or knowing fewer than 3/4 as many peers as they sent, every candidate
    /// goes through acceptance (less verbose); whether it did so.
    pub async fn discover_peers(&self, ping_all: bool, add_all: bool, silent: bool) -> bool {
        // Other peers can satisfy the follower's minimum while the indexer's one seed is
        // missing. Retry that seed on discovery without dropping a relay we still hold.
        if add_all && self.p.options.indexer_relay.is_some() {
            self.accept_missing_seeds().await;
        }
        let own = self.all();
        let mut to_try = self.sources(own.clone());
        if add_all {
            to_try.retain(|peer| !self.throttled(peer, RouteId::GetPeers));
        }
        let client = Arc::clone(&self.p.client);
        let asked = self.sample(to_try, DISCOVERY_SOURCES);
        let replies = join_all(asked.iter().map(|peer| client.get_peers(peer, silent))).await;
        let mut candidates: IndexMap<String, Candidate> = IndexMap::new();
        for reply in replies {
            let sampled = self.p.sampler.shuffle(reply.unwrap_or_default());
            let mut one: IndexMap<String, Candidate> = IndexMap::new();
            for peer in sampled.into_iter().take(PEERS_PER_REPLY) {
                one.insert(peer.address.ip.clone(), peer);
            }
            // The first sampled reply to name an address supplies both port and optional id.
            for (address, peer) in one {
                candidates.entry(address).or_insert(peer);
            }
        }
        let too_few = own.len().saturating_mul(4) < candidates.len().saturating_mul(3);
        let accept = ping_all || add_all || !self.has_minimum_peers(false) || too_few;
        if accept {
            let held: Vec<IpAddr> = own.iter().map(SharedPeer::ip).collect();
            let candidates = self.spread(candidates.into_values().collect(), &held);
            let accept_one = |c: Candidate| {
                let options = AcceptOptions {
                    discovery_id: c.node_id,
                    ..CANDIDATE
                };
                self.p.acceptor.validate_and_accept(c.address, options)
            };
            join_all(candidates.into_iter().map(accept_one)).await;
        }
        accept
    }

    /// The `candidates` to connect out to, given the outbound peers `held`: no more than
    /// [`OUTBOUND_PER_SUBNET`] peers in one subnet, the emptiest subnets first, so that a block of
    /// addresses cannot be most of the node's outbound peers. A network that allows private ranges
    /// has its peers in a few subnets by design and is not spread; a candidate that is not an
    /// address is left to the acceptance, which refuses it. The hosting provider is not a key of
    /// the spread: the node has no table of address blocks to providers.
    fn spread(&self, candidates: Vec<Candidate>, held: &[IpAddr]) -> Vec<Candidate> {
        if self.p.options.allow_private_ip_ranges {
            return candidates;
        }
        // A candidate is keyed by the address the acceptance stores (the processed form).
        let keyed = |candidate: &Candidate| {
            is_valid_peer::process(&candidate.address.ip)
                .and_then(|text| text.parse::<IpAddr>().ok())
        };
        // A peer already held, or a candidate no address can be made of, goes straight to the
        // acceptance: the first is re-pinged there, the second refused.
        let (named, other): (Vec<_>, Vec<_>) = (candidates.into_iter())
            .partition(|candidate| keyed(candidate).is_some_and(|ip| !held.contains(&ip)));
        let count = named.len();
        let address =
            |candidate: &Candidate| keyed(candidate).unwrap_or(IpAddr::from([0, 0, 0, 0]));
        let mut chosen = outbound_spread(held, named, count, OUTBOUND_PER_SUBNET, address);
        chosen.extend(other);
        chosen
    }

    /// The median of the peers' heights ([`median_height`]).
    pub fn network_height(&self) -> u32 {
        let peers = self.all();
        median_height(peers.iter().map(|peer| peer.with(|p| p.height())))
    }

    /// The block at `height` from the peer at `ip`, if it is a peer and a source (one block, 2 s,
    /// silent).
    pub async fn download_block_at_height(
        &self,
        ip: IpAddr,
        height: u32,
    ) -> Result<Option<DownloadedBlock>, DownloadError> {
        let peer = self.p.repository.get(ip).into_iter().collect();
        let Some(peer) = self.sources(peer).pop() else {
            return Ok(None);
        };
        let request = BlocksRequest {
            block_limit: 1,
            silent: true,
            timeout: Some(SINGLE_BLOCK_TIMEOUT),
            ..BlocksRequest::after(height.saturating_sub(1))
        };
        let blocks = self.p.client.get_peer_blocks(&peer, request).await?;
        Ok(blocks.into_iter().next())
    }

    /// The tips the peers name: each peer that is a source of blocks, with the tip of its last
    /// status answer when a full verification made against that same tip found its chain on
    /// another branch than the node's (a peer whose chain held the node's tip then is the sync's),
    /// and the highest common height that verification found; and the tip each source peer named by a block it posted in
    /// the last [`POSTED_CLAIM_MS`] ([`NetworkMonitor::note_posted_claim`]). A claim is a reason to
    /// fetch, never a reason to revert.
    pub fn tip_claims(&self) -> Vec<TipClaim> {
        let peers = self.sources(self.all());
        let mut claims: Vec<TipClaim> = peers
            .iter()
            .filter_map(|peer| {
                peer.with(|p| {
                    let state = p.state.as_ref()?;
                    let verification = p.verification.filter(Verification::forked)?;
                    // The common height is that of the header the verification was made against:
                    // a fast ping that named another tip since leaves no claim to pair it with.
                    if p.verified_tip != Some(state.id) {
                        return None;
                    }
                    Some(TipClaim {
                        ip: p.ip,
                        header: state.header,
                        id: state.id,
                        common: verification.highest_common_height,
                        received_ms: None,
                    })
                })
            })
            .collect();
        let now = self.p.clock.now_ms();
        let sources: Vec<IpAddr> = peers.iter().map(|peer| peer.with(|p| p.ip)).collect();
        self.state(|s| {
            s.posted.retain(|_, claim| {
                (claim.received_ms).is_some_and(|at| within(now, at, POSTED_CLAIM_MS))
            });
            claims.extend((s.posted.values()).filter(|claim| sources.contains(&claim.ip)));
        });
        claims
    }

    /// The peer at `ip` posted the block `id` with `header`, which does not chain to the node's
    /// tip and whose parent is the node's block at `common`: the tip it names, kept as its claim
    /// for [`POSTED_CLAIM_MS`] with the time it came (`received_ms`), in place of an earlier one.
    pub fn note_posted_claim(
        &self,
        ip: IpAddr,
        (header, id): (&BlockHeader, BlockId),
        common: u32,
        received_ms: i64,
    ) {
        let claim = TipClaim {
            ip,
            header: *header,
            id,
            common,
            received_ms: Some(received_ms),
        };
        self.state(|s| insert_bounded(&mut s.posted, ip, claim, POSTED_CLAIMS_KEPT));
    }

    /// A page of the branch the peer at `ip` names: at most `limit` (and [`PAGE_BLOCKS`]) blocks
    /// after `after`, asked of that peer only, within its [`PageBudget`].
    pub async fn fetch_page(
        &self,
        ip: IpAddr,
        after: u32,
        limit: u32,
    ) -> Result<Vec<DownloadedBlock>, PageRefused> {
        let peer = self.p.repository.get(ip).into_iter().collect();
        let Some(peer) = self.sources(peer).pop() else {
            return Err(PageRefused::Unavailable(format!("{ip} is not a source")));
        };
        let now = self.p.clock.now_ms();
        self.state(|s| s.pages.take(ip, now))
            .map_err(PageRefused::Wait)?;
        let request = BlocksRequest {
            block_limit: limit.clamp(1, PAGE_BLOCKS),
            silent: true,
            ..BlocksRequest::after(after)
        };
        self.p
            .client
            .get_peer_blocks(&peer, request)
            .await
            .map_err(|error| PageRefused::Unavailable(error.to_string()))
    }

    /// Whether a page of `blocks` asked with `limit` ([`NetworkMonitor::fetch_page`]) is all its
    /// peer serves after that height: fewer than asked, with room for one more ([`stopped_early`]).
    pub fn page_stopped_early(&self, blocks: &[DownloadedBlock], limit: u32) -> bool {
        stopped_early(
            blocks,
            limit.clamp(1, PAGE_BLOCKS),
            self.p.chain.milestones(),
        )
    }

    /// The blocks after `from`, downloaded in parallel chunks: an unbroken run of heights from
    /// `from + 1`, up to the first chunk no peer gave, or that does not follow the one before it.
    ///
    /// `min(ceil((network height - from) / size) or 1, peers, max_parallel, the policy's
    /// parallel)` chunks of the current size (the policy's chunk, 400, or a tenth of the last size
    /// after a download that returned nothing); chunk `i` is asked of peer `i` first (in the
    /// repository's order, or in the policy's), then of the peers after the first chunks' peers in
    /// a sampled order (of every other peer when there are none). A cached chunk is used and
    /// removed; chunks above a missing one are cached. The last chunk may be empty. Each getBlocks
    /// has `timeout`, or when `None` the policy's ([`AdaptiveTimeout`]).
    pub async fn download_blocks_from_height(
        &self,
        from: u32,
        max_parallel: usize,
        silent: bool,
        timeout: Option<Duration>,
        check_throttle: bool,
    ) -> Vec<DownloadedBlock> {
        let all = self.all();
        if all.is_empty() {
            if !silent {
                error!("Could not download blocks: we have 0 peers :bangbang:");
            }
            return Vec::new();
        }
        let mut peers = self.sources(all);
        if check_throttle {
            peers.retain(|peer| !self.throttled(peer, RouteId::GetBlocks));
        }
        let (network, size, from) = (self.network_height(), self.chunk_size(), u64::from(from));
        let peers = self.in_policy_order(peers, network);
        let behind = u64::from(network).saturating_sub(from);
        let missing = usize::try_from(behind.div_ceil(size.max(1).into())).unwrap_or(usize::MAX);
        let parallel = max_parallel.min(self.policy.parallel.max(1));
        let chunks = missing.max(1).min(peers.len()).min(parallel);
        let start = |i: usize| from.saturating_add(u64::from(size).saturating_mul(i as u64));
        let end = |i: usize| start(i).saturating_add(size.into());
        let (quickest, adaptive) = (watch::Sender::new(None), timeout.is_none());
        let (failed, mut jobs, mut names) = (AtomicUsize::new(usize::MAX), Vec::new(), Vec::new());
        let adaptive = adaptive && matches!(self.policy.timeout, AdaptiveTimeout::Median { .. });
        for (i, first) in peers.iter().take(chunks).enumerate() {
            let last = i.saturating_add(1) == chunks;
            let key = range_key(start(i).saturating_add(1), (!last).then(|| end(i)));
            names.push(key.clone());
            let cached = self.state(|s| s.cache.take(&key));
            let mut to_try = Vec::new();
            if cached.is_none() {
                let backups = peers.get(chunks..).unwrap_or_default().to_vec();
                to_try = [vec![first.clone()], self.sample(backups, peers.len())].concat();
                if to_try.len() == 1 {
                    to_try.extend(peers.iter().filter(|p| p.ip() != first.ip()).cloned());
                }
            }
            let request = BlocksRequest {
                block_limit: size,
                silent,
                ..BlocksRequest::after(u32::try_from(start(i)).unwrap_or(u32::MAX))
            };
            let (timeout, deadline) = self.chunk_timeouts(first, timeout);
            let chunk = Chunk {
                key,
                index: i,
                last,
                request,
                timeout,
                // A last chunk's empty answer is its answer only once its first attempt has
                // ended, and a lone peer has no next one.
                deadline: deadline.filter(|_| !last && to_try.len() > 1),
                late_deadline: adaptive && last && to_try.len() > 1,
                quickest: &quickest,
                failed: &failed,
            };
            jobs.push(self.download_chunk(cached, chunk, to_try));
        }
        if !silent {
            debug!("Downloading blocks in chunks: {}", names.join(", "));
        }
        let (mut downloaded, mut results) = (Vec::new(), join_all(jobs).await.into_iter());
        // The run is unbroken: a reply cut by the byte limit holds fewer blocks than its chunk
        // spans, and the chunks above it do not follow it. They are dropped, not cached under
        // ranges that the next download, which starts after the last block taken, will not ask.
        let (mut next, mut last) = (from.saturating_add(1), None);
        for result in results.by_ref() {
            match result {
                Ok(blocks) => {
                    let (asked, before) = (blocks.len(), downloaded.len());
                    downloaded.extend(blocks.into_iter().take_while(|block| {
                        // The run is one chain: the next height, naming the block before it, also
                        // where one chunk ends and the next begins.
                        let links = last.is_none_or(|id: BlockId| {
                            block.block.header.previous_block == *id.as_bytes()
                        });
                        let follows = u64::from(block.height()) == next && links;
                        next = next.saturating_add(u64::from(follows));
                        if follows {
                            last = Some(block.block.id);
                        }
                        follows
                    }));
                    if downloaded.len().saturating_sub(before) < asked {
                        results.by_ref().for_each(drop);
                        break;
                    }
                }
                Err(message) => {
                    if !silent {
                        error!("{message} :exclamation:");
                    }
                    break;
                }
            }
        }
        let skipped = chunks.saturating_sub(results.len());
        self.state(|s| {
            for (i, blocks) in (skipped..)
                .zip(results)
                .filter_map(|(i, r)| Some((i, r.ok()?)))
            {
                let key = range_key(start(i).saturating_add(1), Some(end(i)));
                s.cache.set(key, blocks);
            }
            let (tenth, full) = (s.chunk_size.div_ceil(10), self.policy.chunk.max(1));
            s.chunk_size = if downloaded.is_empty() { tenth } else { full };
        });
        downloaded
    }

    /// `peers` in the order of the policy: as they are for the reference's; else those whose
    /// claimed height reaches `network` first, then the others; within each, those whose last
    /// attempt failed within the cool-down last, and each by the median of its last attempts, or
    /// its last request's time before one is known, unknown last (a stable sort).
    fn in_policy_order(&self, peers: Vec<SharedPeer>, network: u32) -> Vec<SharedPeer> {
        if self.policy.order == PeerOrder::Reference {
            return peers;
        }
        let now = self.p.clock.monotonic_ms();
        let mut keyed: Vec<((bool, bool, u32), SharedPeer)> = peers
            .into_iter()
            .map(|peer| {
                // The height a peer named in the reply to a posted block counts for the order, not
                // for the median.
                let heights = |p: &crate::peer::Peer| p.height().max(p.height_hint);
                let (ip, (height, latency)) = (peer.ip(), peer.with(|p| (heights(p), p.latency)));
                let cool_down = FAILED_PEER_COOL_DOWN;
                let (times, failed) = self.state(|s| {
                    (
                        s.attempts.times(ip),
                        s.attempts.failed_within(ip, now, cool_down),
                    )
                });
                let median = median(&times);
                let ms = median.map(|m| u32::try_from(m.as_millis()).unwrap_or(u32::MAX));
                let behind = height.is_none_or(|height| height < network);
                ((behind, failed, ms.or(latency).unwrap_or(u32::MAX)), peer)
            })
            .collect();
        keyed.sort_by_key(|(key, _)| *key);
        keyed.into_iter().map(|(_, peer)| peer).collect()
    }

    /// A chunk's timeout, and the deadline after which its next peer is asked while the first
    /// attempt, to `first`, runs on: the caller's `given` and no deadline; else the policy's
    /// later attempts' timeout for every attempt, and its first attempt's when that is shorter.
    /// A `None` timeout asks with the configured `getBlocksTimeout`.
    fn chunk_timeouts(
        &self,
        first: &SharedPeer,
        given: Option<Duration>,
    ) -> (Option<Duration>, Option<Duration>) {
        if given.is_some() {
            return (given, None);
        }
        let configured = self.p.options.get_blocks_timeout;
        let attempts = self.state(|s| s.attempts.times(first.ip()));
        let policy = self.policy.timeout;
        let (first, later) = (
            policy.first_attempt(&attempts, configured),
            policy.later_attempts(configured),
        );
        let timeout = (later != configured).then_some(later);
        (timeout, (first < later).then_some(first))
    }

    /// When the first attempt of a last chunk, asked at `asked` with the timeout `had`, passes its
    /// deadline: the policy's multiple of the download's quickest reply that gave blocks
    /// ([`AdaptiveTimeout::of_typical`]), waited for; never while there is none, or while the
    /// deadline is not shorter than `had`.
    async fn quickest_deadline(
        &self,
        quickest: &watch::Sender<Option<Duration>>,
        asked: Instant,
        had: Duration,
    ) -> Duration {
        let (mut seen, configured) = (quickest.subscribe(), self.p.options.get_blocks_timeout);
        loop {
            let typical = *seen.borrow_and_update();
            let wait = typical.map(|typical| self.policy.timeout.of_typical(typical, configured));
            let wait = wait.filter(|wait| *wait < had);
            let left = wait.map(|wait| wait.saturating_sub(asked.elapsed()));
            tokio::select! {
                () = sleep(left.unwrap_or_default()), if left.is_some() => {
                    return wait.unwrap_or(had);
                }
                _ = seen.changed() => {}
            }
        }
    }

    /// Remember an attempt of the peer at `ip` that took `time`: its reply time, or the timeout
    /// it had when it `failed` to give blocks.
    fn remember_attempt(&self, ip: IpAddr, time: Duration, failed: bool) {
        let failed_at = failed.then(|| self.p.clock.monotonic_ms());
        self.state(|s| s.attempts.remember(ip, time, failed_at));
    }

    /// One chunk: the cached blocks, or asked of `peers` in turn until one gives blocks (or, for
    /// the last chunk, any answer); the blocks, or the reference's failure message. Each attempt
    /// is remembered: the reply's time when it gave blocks (the time the communicator records on
    /// the peer), else the timeout it had (for an empty last chunk only when it took that long
    /// from the request's emission: the communicator answers a timeout as no blocks). With the
    /// policy's order, a chunk above one that failed gives up after its failed attempt (and says
    /// so); with the reference's, the give-up line follows every failed attempt once a chunk
    /// failed, and the chunk goes on. A first attempt that passes the chunk's deadline is
    /// remembered as failed at the deadline and runs on to its own timeout, as the reference's
    /// would, so the peer sees no shorter timeout; meanwhile the next peers are asked, and when
    /// none gives blocks the first attempt's answer is the chunk's. A last chunk's first attempt
    /// has a deadline once another chunk gave blocks (the policy's multiple of the quickest
    /// reply), and a later peer's empty answer is the chunk's only once the first has ended.
    async fn download_chunk(
        &self,
        cached: Option<Vec<DownloadedBlock>>,
        chunk: Chunk<'_>,
        peers: Vec<SharedPeer>,
    ) -> Result<Vec<DownloadedBlock>, String> {
        if let Some(blocks) = cached {
            return Ok(blocks);
        }
        let (mut returned, mut printed, log) = (false, String::new(), !chunk.request.silent);
        let (key, index, failed) = (&chunk.key, chunk.index, chunk.failed);
        let reference = self.policy.order == PeerOrder::Reference;
        let request = BlocksRequest {
            timeout: chunk.timeout,
            ..chunk.request
        };
        let had = chunk.timeout.filter(|timeout| !timeout.is_zero());
        let had = had.unwrap_or(self.p.options.get_blocks_timeout);
        let (mut running, mut empty_later) = (None, false);
        for (attempt, peer) in peers.iter().enumerate() {
            printed = format!("{}:{}", peer.ip(), peer.port());
            // An attempt is timed from its emission, after the outgoing limiter's wait.
            while !reference && self.throttled(peer, RouteId::GetBlocks) {
                sleep(crate::utils::rules::RECHECK).await;
            }
            let asked = Instant::now();
            let deadline = chunk.deadline.filter(|_| attempt == 0);
            let raced = attempt == 0 && (deadline.is_some() || chunk.late_deadline);
            let reply = if !raced {
                self.p.client.get_peer_blocks(peer, request).await
            } else {
                let (client, asking) = (Arc::clone(&self.p.client), peer.clone());
                let ask = async move { client.get_peer_blocks(&asking, request).await };
                let mut task = self.p.runtime.spawn(ask);
                let passed = async {
                    match deadline {
                        Some(deadline) => {
                            sleep(deadline).await;
                            deadline
                        }
                        None => self.quickest_deadline(chunk.quickest, asked, had).await,
                    }
                };
                let outcome = tokio::select! {
                    biased;
                    joined = &mut task => Ok(joined),
                    deadline = passed => Err(deadline),
                };
                match outcome {
                    Ok(joined) => joined_reply(joined),
                    Err(deadline) => {
                        self.remember_attempt(peer.ip(), deadline, true);
                        running = Some((task, peer.clone(), asked));
                        if !reference && failed.load(SeqCst) < index {
                            if log {
                                report_attempt(key, None, true);
                            }
                            break;
                        }
                        if log {
                            let ms = deadline.as_millis();
                            debug!("Asking another peer for blocks {key}: no answer in {ms} ms");
                        }
                        continue;
                    }
                }
            };
            let why = match self.judge(&chunk, peer, reply, asked, had) {
                // A later peer's empty answer to a last chunk counts only once its first attempt
                // has ended: a peer that is behind has nothing for it.
                Ok(blocks) if blocks.is_empty() && running.is_some() => {
                    (returned, empty_later) = (true, true);
                    "Peer did not return any block".to_owned()
                }
                Ok(blocks) => return Ok(blocks),
                Err((why, empty)) => {
                    returned |= empty;
                    why
                }
            };
            let lowest = failed.load(SeqCst);
            let gives_up = !reference && lowest < index;
            if log {
                let give_up_line = gives_up || (reference && lowest != usize::MAX);
                report_attempt(key, Some((&printed, &why)), give_up_line);
            }
            if gives_up {
                break;
            }
        }
        // No later peer gave blocks: the first attempt's answer, as the reference waits for,
        // unless the chunk gave up.
        let waits = reference || failed.load(SeqCst) >= index;
        if let Some((task, peer, asked)) = running.filter(|_| waits) {
            printed = format!("{}:{}", peer.ip(), peer.port());
            match self.judge(&chunk, &peer, joined_reply(task.await), asked, had) {
                Ok(blocks) => return Ok(blocks),
                Err((why, empty)) => {
                    returned |= empty;
                    if log {
                        report_attempt(key, Some((&printed, &why)), false);
                    }
                }
            }
        }
        if empty_later {
            return Ok(Vec::new());
        }
        failed.fetch_min(index, SeqCst);
        if !returned {
            // The reference reads the length of a reply it never had.
            return Err("Cannot read properties of undefined (reading 'length')".to_owned());
        }
        let tried = peers.len();
        Err(format!(
            "Could not download blocks {key} from any of {tried} peer(s). Last attempt returned 0 \
             block(s) from peer {printed}"
        ))
    }

    /// An attempt of `chunk` to `peer`, asked at `asked` with the timeout `had`: its blocks, or
    /// why it is no answer and whether the peer returned no block; the attempt is remembered.
    fn judge(
        &self,
        chunk: &Chunk<'_>,
        peer: &SharedPeer,
        reply: Result<Vec<DownloadedBlock>, DownloadError>,
        asked: Instant,
        had: Duration,
    ) -> Result<Vec<DownloadedBlock>, (String, bool)> {
        let first = chunk.request.from_height.saturating_add(1);
        let why = match reply {
            // Blocks that do not start after the height asked are no answer (the reference
            // takes them, and its sync then asks the same peer again).
            Ok(blocks) if blocks.first().is_some_and(|block| block.height() != first) => (
                "Peer returned blocks that do not follow the height asked".to_owned(),
                false,
            ),
            // A chunk that is not the last spans `block_limit` heights: a reply that stopped short
            // with room to spare for another block is no answer, or one fast peer that serves a
            // block at a time would hold the chunk's place and cut the run (the byte limit's cut
            // is an answer; the last chunk ends where the chain does).
            Ok(blocks)
                if !chunk.last
                    && !blocks.is_empty()
                    && stopped_early(
                        &blocks,
                        chunk.request.block_limit,
                        self.p.chain.milestones(),
                    ) =>
            {
                ("Peer returned fewer blocks than asked".to_owned(), false)
            }
            Ok(blocks) if !blocks.is_empty() || chunk.last => {
                let took = asked.elapsed();
                chunk.quickest.send_if_modified(|quickest| {
                    let quicker = !blocks.is_empty() && quickest.is_none_or(|q| took < q);
                    *quickest = if quicker { Some(took) } else { *quickest };
                    quicker
                });
                let replied = peer.with(|p| p.latency).filter(|_| !blocks.is_empty());
                if self.fell_short_of_claim(chunk, peer, &blocks) {
                    // The last chunk has no length to compare against, so the blocks are taken;
                    // the peer, which claims more than it served with room to spare, goes last
                    // in the order of the next downloads.
                    self.remember_attempt(peer.ip(), had, true);
                } else if let Some(ms) = replied {
                    let time = Duration::from_millis(ms.into());
                    self.remember_attempt(peer.ip(), time, false);
                } else if blocks.is_empty() && asked.elapsed() >= had {
                    self.remember_attempt(peer.ip(), had, true);
                }
                if !chunk.request.silent {
                    let (key, n) = (&chunk.key, blocks.len());
                    debug!(
                        "Downloaded blocks {key} ({n}) from {}:{}",
                        peer.ip(),
                        peer.port()
                    );
                }
                return Ok(blocks);
            }
            Ok(_) => ("Peer did not return any block".to_owned(), true),
            Err(fault) => (fault.to_string(), false),
        };
        self.remember_attempt(peer.ip(), had, true);
        Err(why)
    }

    /// Whether a non-empty reply to the last chunk stopped early by the peer's own claim: the
    /// peer says its chain reaches past the blocks it served, by as many blocks as the request
    /// could have held, and the reply had room for another. The claim is unsigned, so this only
    /// orders peers; it refuses nothing.
    fn fell_short_of_claim(
        &self,
        chunk: &Chunk<'_>,
        peer: &SharedPeer,
        blocks: &[DownloadedBlock],
    ) -> bool {
        let from = chunk.request.from_height;
        let claimed = peer.with(|p| p.height());
        let Some(reach) = claimed.map(|height| height.saturating_sub(from)) else {
            return false;
        };
        let expected = reach.min(chunk.request.block_limit);
        chunk.last
            && !blocks.is_empty()
            && stopped_early(blocks, expected, self.p.chain.milestones())
    }

    /// The pool transactions of up to 5 sampled peers, in turn, without `exclude`; the ids seen in
    /// the last 30 s are dropped, and the rest remembered. The throttle's answers are matched to
    /// the sampled order by position, not by peer (reproduced).
    pub async fn download_transactions(&self, exclude: &[TransactionId]) -> Vec<Vec<u8>> {
        let downloaded = self.download_transactions_from(exclude).await;
        downloaded.into_iter().map(|(_, bytes)| bytes).collect()
    }

    /// [`Self::download_transactions`] with the address of the peer that served each
    /// transaction (the first one, when several served the same).
    pub async fn download_transactions_from(
        &self,
        exclude: &[TransactionId],
    ) -> Vec<(IpAddr, Vec<u8>)> {
        let peers = self.all();
        let route = RouteId::GetUnconfirmedTransactions;
        let throttled: Vec<bool> = peers.iter().map(|p| self.throttled(p, route)).collect();
        let shuffled = self.p.sampler.shuffle(peers).into_iter().zip(throttled);
        let open = shuffled.filter(|(_, t)| !t).map(|(peer, _)| peer).collect();
        let asked = round_robin(self.sources(open), TRANSACTION_SOURCES, SharedPeer::ip);
        let (client, mut downloaded) = (&self.p.client, IndexMap::new());
        for peer in asked {
            for bytes in client.get_unconfirmed_transactions(&peer, exclude).await {
                downloaded.entry(bytes).or_insert_with(|| peer.ip());
            }
        }
        let now_s = self.now_s();
        let fresh = |seen: &mut i64| now_s.saturating_sub(*seen) <= TRANSACTION_MEMORY_S;
        self.state(|s| s.seen.retain(|_, seen| fresh(seen)));
        // A transaction is held in `ready` as soon as it is remembered: a call cancelled in the
        // pauses below (the follower's time limit) does not lose what it had read, the next call
        // returns it.
        for (bytes, ip) in downloaded {
            if let Some(id) = self.p.chain.transaction_id(&bytes) {
                self.state(move |s| {
                    if s.ready.len() < TRANSACTIONS_READY && !s.seen.contains_key(&id) {
                        s.seen.insert(id, now_s);
                        s.ready.push((ip, bytes));
                    }
                });
            }
            sleep(Duration::from_millis(1)).await;
        }
        self.state(|s| std::mem::take(&mut s.ready))
    }

    /// The current second, rounded up.
    fn now_s(&self) -> i64 {
        self.p
            .clock
            .monotonic_ms()
            .saturating_add(999)
            .div_euclid(1_000)
    }

    /// The node did not take the transactions in `bytes` into its pool, for a reason that may
    /// pass (they were left unread, or a transaction they depend on had not arrived): let them be
    /// returned by [`Self::download_transactions_from`] again after `keep_s` seconds, not after
    /// [`TRANSACTION_MEMORY_S`] (at once when `keep_s` is 0). A memory is only shortened.
    pub fn release_transactions(&self, bytes: &[Vec<u8>], keep_s: i64) {
        let kept = keep_s.clamp(0, TRANSACTION_MEMORY_S);
        let until = self
            .now_s()
            .saturating_sub(TRANSACTION_MEMORY_S.saturating_sub(kept));
        for bytes in bytes {
            let Some(id) = self.p.chain.transaction_id(bytes) else {
                continue;
            };
            self.state(|s| {
                if kept == 0 {
                    s.seen.swap_remove(&id);
                } else if let Some(seen) = s.seen.get_mut(&id) {
                    *seen = (*seen).min(until);
                }
            });
        }
    }

    /// The peer at `ip`, if the node holds it, served a transaction that the node's pool refused
    /// for a failure no honest peer makes: a violation of the peer, so it is no source of
    /// transactions, blocks or peers while it is in its window.
    pub fn refused_transaction(&self, ip: IpAddr) {
        if let Some(peer) = self.p.repository.get(ip) {
            scoring::record(
                &peer,
                Violation::BadTransaction,
                self.p.clock.monotonic_ms(),
            );
        }
    }

    /// Broadcast `block` to every peer. A block whose ping came from a peer less than 500 ms
    /// before its last one waits for the rest of the 500 ms, and is not broadcast when the ping
    /// has moved to another height by then.
    pub async fn broadcast_block(&self, block: &ChainBlock) {
        let (peers, chain, at) = (self.all(), &self.p.chain, block.height());
        let own = |ping: &BlockPing| ping.id == block.id && !ping.from_forger;
        if let Some(ping) = chain.block_ping().filter(own) {
            let seen = ping.last_ms.saturating_sub(ping.first_ms);
            if seen < BLOCK_PING_WAIT_MS {
                let wait = u64::try_from(BLOCK_PING_WAIT_MS.saturating_sub(seen)).unwrap_or(0);
                sleep(Duration::from_millis(wait)).await;
                if chain.block_ping().is_none_or(|ping| ping.height != at) {
                    return;
                }
            }
        }
        let (height, count) = (grouped(at.into()), plural("peer", peers.len()));
        info!("Broadcasting block {height} to {count} :satellite_antenna:");
        let client = &self.p.client;
        join_all(peers.iter().map(|peer| client.post_block(peer, block))).await;
    }

    /// Broadcast `transactions` to every peer, in batches of [`crate::options::POST_BATCH`],
    /// whatever `maxTransactionsPerRequest` is.
    pub fn broadcast_transactions(&self, transactions: &[ChainTransaction]) {
        let (peers, batch) = (self.all(), crate::options::POST_BATCH);
        broadcaster::broadcast_transactions(self.p.client.as_ref(), &peers, transactions, batch);
    }

    /// Queue a postTransactions of `transactions` on the peer at `ip`'s own queue (the requests
    /// of one peer are spaced by the postTransactions rate limit); false when no such peer is
    /// known. The peer is not scored for anything it answers.
    pub fn post_transactions_to(&self, ip: IpAddr, transactions: Arc<Vec<Vec<u8>>>) -> bool {
        let Some(peer) = self.p.repository.get(ip) else {
            return false;
        };
        self.p.client.post_transactions(&peer, transactions);
        true
    }

    /// Whether the node knows `minimumNetworkReach` peers (always with
    /// `ignoreMinimumNetworkReach`, with a warning unless `silent`).
    pub fn has_minimum_peers(&self, silent: bool) -> bool {
        if self.p.options.ignore_minimum_network_reach {
            if !silent {
                warning!(
                    "Ignored the minimum network reach because the relay is in seed mode :exclamation:"
                );
            }
            return true;
        }
        self.p.repository.len() >= self.p.options.minimum_network_reach
    }

    /// Accept again each configured seed that no peer is held at, forgetting no peer: a node
    /// whose count meets `minimumNetworkReach` otherwise never looks beyond the peers it holds,
    /// and after a partition those are its own side's. Only `peers.json`'s own list is read, not
    /// the peers its sources added to the seeds (those stay with the boot and the fall-back
    /// below the minimum), so a source cannot make a peer re-enter on every run. A seed with a
    /// protocol violation in its window is skipped, as the acceptance skips it. A seed is read as
    /// the acceptance reads it (an IPv4-mapped address as IPv4, ipaddr.js's other forms of an
    /// IPv4 address), so a seed written in another form than the one its peer is held under is
    /// still found held. The reference does not do this.
    pub async fn accept_missing_seeds(&self) {
        let missing = self.missing_seeds();
        join_all(missing.map(|seed| self.p.acceptor.validate_and_accept(seed.clone(), SEED))).await;
    }

    /// The configured seeds that no peer is held at and that have no protocol violation in their
    /// window: what `accept_missing_seeds` accepts, and what keeps the status run at 60 s.
    fn missing_seeds(&self) -> impl Iterator<Item = &PeerAddress> {
        let (now, repo) = (self.p.clock.monotonic_ms(), &self.p.repository);
        (self.p.options.seeds.iter()).filter(move |seed| {
            seed_ip(seed).is_some_and(|ip| !repo.has(ip) && !repo.has_violation(ip, now))
        })
    }

    /// Forget each seed and accept it again (as a seed, less verbose): `peers.json`'s list, grown
    /// for good by the peers of its first source that it lacks. A source that cannot be read adds
    /// nothing; [`SeedError::NoSeeds`] stops the node.
    pub async fn populate_seed_peers(&self) -> Result<(), SeedError> {
        let from_sources = seeds::load_sources(&self.p.options.sources)
            .await
            .unwrap_or_default();
        let (list, sourced) = self.state(|s| {
            let before = s.seeds.len();
            s.seeds = seeds::merge_seeds(&s.seeds, &from_sources);
            let added = s.seeds.get(before..).unwrap_or_default().to_vec();
            s.sourced.extend(added);
            (s.seeds.clone(), s.sourced.clone())
        });
        if list.is_empty() {
            return Err(SeedError::NoSeeds);
        }
        // A source's peers are named over plain HTTP, which anyone on the path can rewrite: they
        // are accepted under the peer caps, and are no seeds in that.
        let accepts: Vec<_> = (list.into_iter())
            .map(|seed| {
                if let Ok(ip) = seed.ip.parse() {
                    self.p.repository.forget(ip);
                }
                let how = if sourced.contains(&seed) {
                    SOURCED
                } else {
                    SEED
                };
                self.p.acceptor.validate_and_accept(seed, how)
            })
            .collect();
        join_all(accepts).await;
        Ok(())
    }

    /// A fast forced cleanse without common blocks, at most every 10 s, in the background. The
    /// node calls it after each applied round while synced, and through [`Self::synced`].
    pub fn ping_all(self: &Arc<Self>) {
        let now = self.p.clock.monotonic_ms();
        let due = self.state(|s| {
            let due = now.saturating_sub(s.last_pinged_ms) > PING_ALL_INTERVAL_MS;
            if due {
                s.last_pinged_ms = now;
            }
            due
        });
        if due {
            let monitor = Arc::clone(self);
            let cleanse = async move { monitor.cleanse_peers(CleanseOptions::PING_ALL).await };
            self.p.runtime.spawn(cleanse);
        }
    }

    /// The `blockchain.synced` listener: [`Self::ping_all`] after 1 s, in the background.
    pub fn synced(self: &Arc<Self>) {
        let monitor = Arc::clone(self);
        self.p.runtime.spawn(async move {
            sleep(SETTLE_DELAY).await;
            monitor.ping_all();
        });
    }

    /// A forced cleanse after a fork recovery.
    pub async fn refresh_peers_after_fork(&self) {
        let count = plural("peer", self.p.repository.len());
        info!("Refreshing {count} after fork :fork_and_knife:");
        self.cleanse_peers(CleanseOptions {
            force_ping: true,
            ..CleanseOptions::default()
        })
        .await;
    }

    /// Disconnect the peers whose version no longer passes the version gate (a milestone change).
    pub fn disconnect_invalid_peers(&self) {
        let (chain, options) = (&self.p.chain, &self.p.options);
        let milestone = chain.network_tip().1;
        for peer in self.all() {
            let version = peer.with(|p| p.version.clone());
            let (ranges, name) = (&options.minimum_versions, &chain.network().name);
            if !self
                .p
                .rules
                .is_valid_version(version.as_deref(), milestone, ranges, name)
            {
                self.p.client.remove_peer(peer.ip());
            }
        }
    }

    /// The peer at `ip`, if the node holds it, served a block that the node refused for a fault
    /// no honest peer makes (the blockchain's job tells): a violation of the peer, so it is no
    /// source of blocks while it is in its window. The reference records nothing.
    pub fn refused_block(&self, ip: IpAddr) {
        if let Some(peer) = self.p.repository.get(ip) {
            scoring::record(
                &peer,
                Violation::DownloadedBlock,
                self.p.clock.monotonic_ms(),
            );
        }
    }

    /// The chain the peer at `ip` served conflicts with local finality (a block it served that
    /// the node refused as such): the node takes nothing more from it and forgets it now (its
    /// sessions into the node are the sanction's), with no violation, no score and no ban. A tip
    /// the peer only names is [`NetworkMonitor::claim_conflicts`].
    pub fn conflicting(&self, ip: IpAddr) {
        if let Some(conflicts) = &self.conflicts {
            conflicts.found(ip);
        }
        if self.p.repository.get(ip).is_some() {
            self.p.client.remove_peer(ip);
            self.p.events.emit(Event::PeerRemoved);
        }
    }

    /// The fork choice finds that the tip `claimed`, named by the peer at `ip`, lies on a branch
    /// that does not contain the local finalized block.
    ///
    /// A tip the peer posted itself (a block whose parent is the node's block below finality, in
    /// [`POSTED_CLAIM_MS`]) is fresh evidence: the peer is sanctioned at once ([`Self::conflicting`]).
    ///
    /// A tip named in a status answer rests on the peer's last full verification, which may be
    /// older than the peer's chain (a fast ping refreshes the tip and never the common block), so
    /// it is no evidence yet: the node verifies the peer fully once more, now, in the background,
    /// and that verification sanctions the peer only if it finds the conflict itself
    /// ([`crate::verifier`]; `docs/finality.md` section 7, Conflicting peers). A peer whose chain is
    /// on the node's now is verified and kept, and its claim is gone. At most one verification is
    /// started per peer in [`FORCED_WINDOW_MS`] whatever the claimed tip, and a claim whose check
    /// was conclusive (the peer was verified, or refused; not skipped because the peer is ignored,
    /// nor left for later) is not checked again in that time, so a claim that comes and goes, or a
    /// stream of new tips, cannot make the node verify a peer in a loop, and a conflicting peer
    /// whose tip does not change is checked again. `None` for a claim not checked, and for an
    /// address that is no peer. No violation, no score and no ban either way.
    pub fn claim_conflicts(
        self: &Arc<Self>,
        ip: IpAddr,
        claimed: BlockId,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let peer = self.p.repository.get(ip)?;
        let now = self.p.clock.now_ms();
        let posted = self.state(|s| {
            s.posted.get(&ip).is_some_and(|claim| {
                claim.id == claimed
                    && (claim.received_ms).is_some_and(|at| within(now, at, POSTED_CLAIM_MS))
            })
        });
        if posted {
            self.conflicting(ip);
            return None;
        }
        let due = self.state(|s| {
            let standing =
                |at: Option<&i64>| at.is_some_and(|at| within(now, *at, FORCED_WINDOW_MS));
            if standing(s.checked.get(&(ip, claimed))) || standing(s.forced_at.get(&ip)) {
                return false;
            }
            insert_bounded(&mut s.forced_at, ip, now, FORCED_KEPT);
            true
        });
        if !due {
            debug!("The claim of {ip} was checked by a verification lately");
            return None;
        }
        let monitor = Arc::clone(self);
        let delay = self.p.options.verify_timeout;
        Some(self.p.runtime.spawn(async move {
            // A verification that finds the conflict hands the peer to the sanction itself.
            let pinged = monitor.p.client.ping(&peer, delay, true, true, false).await;
            // A verification that was skipped (the peer is ignored) or left for later says nothing
            // of the claim, which is checked again; the claim of a peer that was verified, or
            // refused, is not checked again for a minute.
            let conclusive = match &pinged {
                Ok(verified) => verified.is_some(),
                Err(failure) => !failure.keeps_peer(),
            };
            if conclusive {
                let done = monitor.p.clock.now_ms();
                monitor.state(|s| insert_bounded(&mut s.checked, (ip, claimed), done, FORCED_KEPT));
            }
            if pinged.as_ref().is_err_and(|failure| !failure.keeps_peer()) {
                monitor.p.client.remove_peer(peer.ip());
                monitor.p.events.emit(Event::PeerRemoved);
            }
        }))
    }

    /// The peer at `ip` served a page of a candidate branch with a bad object (a body that does
    /// not belong to its header, or a block signature that does not verify): a violation of the
    /// peer, so it is no source while it is in its window.
    pub fn refused_candidate_object(&self, ip: IpAddr) {
        if let Some(peer) = self.p.repository.get(ip) {
            scoring::record(
                &peer,
                Violation::CandidateObject,
                self.p.clock.monotonic_ms(),
            );
            info!(
                "Peer {ip} served a block of a candidate branch that does not match its header or its signer: protocol violation"
            );
        }
    }

    /// The candidate branch the peer at `ip` names breaks a rule of the chain on its own prefix: a
    /// violation of the peer.
    pub fn refused_candidate_branch(&self, ip: IpAddr) {
        if let Some(peer) = self.p.repository.get(ip) {
            scoring::record(
                &peer,
                Violation::CandidateBranch,
                self.p.clock.monotonic_ms(),
            );
            info!("Peer {ip} named a branch that breaks a rule of the chain: protocol violation");
        }
    }

    /// Take the peer at `ip` out of the sources of blocks, transactions and peers for
    /// [`ASIDE_MS`], without a violation: the node dropped a block it served and wants the block
    /// from another peer, and it is not yet known whose fault the block was (the node holds no
    /// body that matches the header). A peer set aside again has its time restarted.
    pub fn set_aside(&self, ip: IpAddr) {
        let until = self.p.clock.monotonic_ms().saturating_add(ASIDE_MS);
        self.state(|s| {
            s.aside.retain(|(held, _)| *held != ip);
            s.aside.push((ip, until));
            while s.aside.len() > ASIDE_KEPT {
                s.aside.remove(0);
            }
        });
    }

    /// Add seeds with `add`, which is given the seed list and may only push to it (the standing
    /// rule of a fetched hint list: it adds, it never removes or changes a seed); the new
    /// seeds are accepted as the boot's seeds are. The number added.
    pub async fn extend_seeds(&self, add: impl FnOnce(&mut Vec<PeerAddress>) -> usize) -> usize {
        let (added, new) = self.state(|s| {
            let held = s.seeds.clone();
            let added = add(&mut s.seeds);
            // A closure that removed or changed a seed is undone: only a tail is accepted.
            if s.seeds.get(..held.len()) != Some(held.as_slice()) {
                s.seeds = held;
                return (0, Vec::new());
            }
            (
                added,
                s.seeds.get(held.len()..).unwrap_or_default().to_vec(),
            )
        });
        let accepts: Vec<_> = (new.into_iter())
            .map(|seed| self.p.acceptor.validate_and_accept(seed, SEED))
            .collect();
        join_all(accepts).await;
        added
    }

    /// How many peers the node knows: the repository's size, which the reference's `hasPeers`
    /// reads.
    pub fn peer_count(&self) -> usize {
        self.p.repository.len()
    }

    /// The addresses that are no peer whose hello was refused within the window of faults, oldest
    /// first, with the refusal (a candidate whose acceptance failed, or a caller of the server).
    pub fn refused_hellos(&self) -> Vec<(IpAddr, HelloRefused)> {
        let now = self.p.clock.monotonic_ms();
        self.p.repository.refused_addresses(now)
    }

    /// The peers, as the API lists them.
    pub fn peers(&self) -> Vec<PeerInfo> {
        let info = |p: &mut crate::peer::Peer| PeerInfo {
            ip: p.ip,
            port: p.port,
            version: p.version.clone(),
            height: p.height(),
            latency: p.latency,
            key: self.keys.as_ref().and_then(|keys| keys.verified_key(p.ip)),
            hello_refused: p.hello_refused,
        };
        self.p
            .repository
            .peers()
            .iter()
            .map(|peer| peer.with(info))
            .collect()
    }
}

/// The median of `heights`: the element at `floor(n / 2)` of the known, nonzero heights sorted;
/// 0 without one.
pub fn median_height(heights: impl IntoIterator<Item = Option<u32>>) -> u32 {
    let mut known: Vec<u32> = heights.into_iter().flatten().filter(|&h| h != 0).collect();
    known.sort_unstable();
    known.get(known.len() / 2).copied().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_median_is_at_half_the_known_heights() {
        assert_eq!(median_height([]), 0);
        assert_eq!(median_height([None, Some(0)]), 0);
        assert_eq!(median_height([Some(5)]), 5);
        assert_eq!(median_height([Some(9), Some(3)]), 9);
        assert_eq!(median_height([Some(9), None, Some(3), Some(7)]), 7);
        assert_eq!(median_height([Some(4), Some(1), Some(3), Some(2)]), 3);
    }

    #[test]
    fn chunk_keys_are_written_as_the_reference_writes_them() {
        assert_eq!(range_key(1_201, Some(1_600)), "[1,201, 1,600]");
        assert_eq!(range_key(5, None), "[5, ..]");
    }

    #[test]
    fn the_attempts_kept_are_bounded_per_peer_and_in_peers() {
        let ip = |n: u32| IpAddr::from(n.to_be_bytes());
        let ms = Duration::from_millis;
        let (minute, at) = (Duration::from_secs(60), 1_000_000);
        let mut attempts = PeerAttempts::default();
        for n in 1..=10 {
            attempts.remember(ip(1), ms(n), (n == 10).then_some(at));
        }
        assert_eq!(attempts.times(ip(1)), (3..=10).map(ms).collect::<Vec<_>>());
        // A failure counts for the cool-down after it.
        assert!(attempts.failed_within(ip(1), at, minute));
        assert!(attempts.failed_within(ip(1), at + 59_999, minute));
        assert!(!attempts.failed_within(ip(1), at + 60_000, minute));
        assert!(attempts.times(ip(2)).is_empty() && !attempts.failed_within(ip(2), at, minute));
        for n in 2..=u32::try_from(TIMED_PEERS).unwrap() {
            attempts.remember(ip(n), ms(1), None);
        }
        assert_eq!(attempts.0.len(), TIMED_PEERS);
        // One peer more forgets the first remembered; a known peer forgets nobody. A reply ends
        // a failure's cool-down.
        attempts.remember(ip(1), ms(11), None);
        assert!(!attempts.failed_within(ip(1), at, minute));
        attempts.remember(ip(5_000), ms(1), None);
        assert_eq!(attempts.0.len(), TIMED_PEERS);
        assert!(attempts.times(ip(1)).is_empty());
        assert_eq!(attempts.times(ip(2)), [ms(1)]);
        assert_eq!(attempts.times(ip(5_000)), [ms(1)]);
        let long = Duration::from_secs(u64::from(u32::MAX));
        attempts.remember(ip(2), long, Some(at));
        assert_eq!(attempts.times(ip(2))[1], ms(u32::MAX.into()));
    }

    #[test]
    fn the_median_is_the_upper_middle_value() {
        assert_eq!(median::<u32>(&[]), None);
        assert_eq!(median(&[7]), Some(7));
        assert_eq!(median(&[3, 1, 2]), Some(2));
        assert_eq!(median(&[4, 1, 3, 2]), Some(3));
    }

    #[test]
    fn a_peer_s_pages_are_limited_to_twelve_a_minute() {
        let mut budget = PageBudget::default();
        let peer = IpAddr::from([127, 0, 0, 1]);
        for at in 0..12_i64 {
            assert_eq!(budget.take(peer, at * 1_000), Ok(()));
        }
        // The first page was taken at 0 s: the thirteenth waits for the minute to pass.
        assert_eq!(budget.take(peer, 30_000), Err(Duration::from_secs(30)));
        assert_eq!(budget.take(peer, 59_999), Err(Duration::from_millis(1)));
        assert_eq!(budget.take(peer, 60_000), Ok(()));
        assert!(budget.take(peer, 60_001).is_err());
    }

    #[test]
    fn the_page_budget_is_per_peer() {
        let mut budget = PageBudget::default();
        let (one, two) = (IpAddr::from([127, 0, 0, 1]), IpAddr::from([127, 0, 0, 2]));
        for _ in 0..12 {
            budget.take(one, 5).expect("a page");
        }
        assert!(budget.take(one, 5).is_err());
        for _ in 0..12 {
            budget.take(two, 5).expect("a page of another peer");
        }
    }
}
