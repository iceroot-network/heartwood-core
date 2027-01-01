//! The announcement of the transactions the node's pool accepted: a transaction that came by a
//! peer's post or by the node API is offered to the node's other peers with postTransactions.
//!
//! The two producers (the post path in [`super::services`] and the API submit in
//! [`super::api_views`]) push what the pool ACCEPTED into one bounded queue and go on; nothing
//! here waits for the network, and a full queue drops its oldest item. One task ([`run`]) looks at
//! the queue every [`ANNOUNCE_TICK`] and offers each peer its next batch, so that:
//!
//! - a transaction is offered to a peer at most once (each peer has a cursor that only moves
//!   forward, and the cursor moves over an item whether or not it is sent);
//! - a transaction is never offered to the peer it came from;
//! - a peer is given at most [`POSTS_PER_WINDOW`] requests in any [`ANNOUNCE_WINDOW_MS`] (the
//!   postTransactions rate the plan keeps to), each of at most the pool's per-request count of
//!   transactions and the broadcaster's byte limit;
//! - an item older than [`ANNOUNCE_LIFETIME_MS`] is no longer offered: a peer that arrives late
//!   pulls what it lacks;
//! - an item leaves the queue when its transaction is confirmed in a block or evicted from the
//!   pool, so that no peer is offered what the pool no longer holds;
//! - a peer that leaves the list keeps its cursor and its request times for as long as an item can
//!   live ([`ANNOUNCE_LIFETIME_MS`]), at most [`PEER_MEMORY`] peers: a peer that comes back is not
//!   offered the same items again, and does not start a new request window by leaving.
//!
//! A peer here is a source as the pool's per-peer budgets and the p2p limits count it
//! ([`source_of`]): an IPv4 address by itself, an IPv6 address by its /64, since an address of a
//! /64 costs its holder nothing. The addresses of one /64 share one cursor, one request window and
//! one place in the memory, and none of them is offered what one of them posted: an address taken
//! anew inside a /64 starts nothing again. Two nodes of one /64 are offered each item once between
//! them, and pull the rest as a node that arrives late does.
//!
//! Transactions the follower pulled from the peers are not announced here. An `EVIDENCE` the node's
//! own evidence observer offered and its pool took (the committed view's `evidence_news`) is
//! queued as a transaction submitted through the API is.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use heartwood_blockchain::Committed;
use heartwood_blockchain::committed::EvidenceNews;
use heartwood_kernel::Clock;
use heartwood_p2p::broadcaster::MAX_BATCH_BYTES;
use heartwood_pool::{BatchResult, Entry};
use tokio::sync::watch;

use super::chain::NodeView;
use super::relay::Monitor;

/// The announcements held at most; the oldest goes first.
pub const ANNOUNCE_QUEUE: usize = 2_000;

/// How long an announcement stays offerable, in milliseconds.
pub const ANNOUNCE_LIFETIME_MS: i64 = 60_000;

/// The postTransactions requests a peer is given in one window, at most.
pub const POSTS_PER_WINDOW: usize = 2;

/// The window of [`POSTS_PER_WINDOW`], in milliseconds.
pub const ANNOUNCE_WINDOW_MS: i64 = 4_000;

/// How often the queue is looked at.
pub const ANNOUNCE_TICK: Duration = Duration::from_millis(500);

/// The peers whose cursor and request times are kept after they leave the list, at most.
pub const PEER_MEMORY: usize = 1_024;

/// A transaction the pool accepted: its id and its wire bytes.
pub type Accepted = ([u8; 32], Vec<u8>);

/// The source a peer's address is counted as: an IPv4 address by itself (an IPv4-mapped IPv6
/// address as its IPv4 address), an IPv6 address by its /64, as the pool's per-peer budgets count it.
pub fn source_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => std::net::Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64)).into(),
        v4 => v4,
    }
}

/// The transactions of `entries` that `result` says the pool accepted and passes the broadcast rule,
/// with their bytes. The result's lists are in the order of the entries that were not refused; if
/// they do not line up with `entries` nothing is announced.
pub fn accepted_of(entries: &[Entry], result: &BatchResult) -> Vec<Accepted> {
    let refused: HashSet<usize> = result.refused.iter().map(|refused| refused.index).collect();
    let kept: Vec<&Entry> = (entries.iter().enumerate())
        .filter(|(at, _)| !refused.contains(at))
        .map(|(_, entry)| entry)
        .collect();
    if kept.len() != result.accepted.len() {
        return Vec::new();
    }
    (kept.into_iter().zip(&result.accepted))
        .filter(|(_, id)| result.broadcast.contains(id))
        .map(|(entry, id)| (id.0, entry.bytes.clone()))
        .collect()
}

#[derive(Debug)]
struct Item {
    seq: u64,
    id: [u8; 32],
    bytes: Vec<u8>,
    from: Option<IpAddr>,
    at_ms: i64,
}

#[derive(Debug, Default)]
struct Queue {
    items: VecDeque<Item>,
    /// The ids of `items`, so that a duplicate is found without a scan.
    ids: HashSet<[u8; 32]>,
    /// When each peer (by its source) was last in the list, in milliseconds.
    seen: HashMap<IpAddr, i64>,
    next: u64,
    /// The sequence number of the next item each peer (by its source) has not been offered.
    cursors: HashMap<IpAddr, u64>,
    /// When each peer (by its source) was last given a request, newest last.
    posts: HashMap<IpAddr, VecDeque<i64>>,
}

impl Queue {
    /// Take the oldest item out, with its id.
    fn pop_oldest(&mut self) -> bool {
        match self.items.pop_front() {
            Some(item) => {
                self.ids.remove(&item.id);
                true
            }
            None => false,
        }
    }
}

/// The queue of announcements and the rules for offering them.
pub struct Announcements {
    queue: Mutex<Queue>,
    clock: Arc<dyn Clock>,
    capacity: usize,
    batch: usize,
    dropped: AtomicU64,
    offered: AtomicU64,
}

/// Where a batch goes: the peers and the post to one of them.
pub trait Sender {
    /// The addresses of the peers.
    fn peers(&self) -> Vec<IpAddr>;

    /// Queue `batch` on the peer at `ip`; false when it is no peer.
    fn send(&self, ip: IpAddr, batch: Arc<Vec<Vec<u8>>>) -> bool;
}

impl Sender for Monitor {
    fn peers(&self) -> Vec<IpAddr> {
        Monitor::peers(self)
            .into_iter()
            .map(|peer| peer.ip)
            .collect()
    }

    fn send(&self, ip: IpAddr, batch: Arc<Vec<Vec<u8>>>) -> bool {
        self.post_transactions_to(ip, batch)
    }
}

impl Announcements {
    /// An empty queue of [`ANNOUNCE_QUEUE`] items, whose batches hold at most `batch` transactions
    /// (the pool's per-request count).
    pub fn new(clock: Arc<dyn Clock>, batch: usize) -> Announcements {
        Announcements::with_capacity(clock, batch, ANNOUNCE_QUEUE)
    }

    /// [`Announcements::new`] holding `capacity` items.
    pub fn with_capacity(clock: Arc<dyn Clock>, batch: usize, capacity: usize) -> Announcements {
        Announcements {
            queue: Mutex::new(Queue::default()),
            clock,
            capacity: capacity.max(1),
            batch: batch.max(1),
            dropped: AtomicU64::new(0),
            offered: AtomicU64::new(0),
        }
    }

    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queue `accepted`, which the pool took from the peer at `from` (none: from the API). It
    /// takes the lock for a moment and nothing else; a transaction already queued is kept once,
    /// and the oldest items go when the queue is full.
    pub fn push(&self, from: Option<IpAddr>, accepted: Vec<Accepted>) {
        if accepted.is_empty() {
            return;
        }
        let from = from.map(source_of);
        let now = self.clock.monotonic_ms();
        let mut queue = self.queue();
        for (id, bytes) in accepted {
            if !queue.ids.insert(id) {
                continue;
            }
            let seq = queue.next;
            queue.next = seq.saturating_add(1);
            queue.items.push_back(Item {
                seq,
                id,
                bytes,
                from,
                at_ms: now,
            });
            while queue.items.len() > self.capacity {
                queue.pop_oldest();
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// The next batch for the peer at `ip`, if it is due: items it has not been offered, not its
    /// own, within the count and byte limits, and only if it has been given fewer than
    /// [`POSTS_PER_WINDOW`] requests in the last [`ANNOUNCE_WINDOW_MS`]. The peer's cursor moves
    /// over everything looked at, so no item is offered to a peer twice. The peer is its source
    /// ([`source_of`]).
    pub fn next_for(&self, ip: IpAddr) -> Option<Vec<Vec<u8>>> {
        let ip = source_of(ip);
        let now = self.clock.monotonic_ms();
        let mut queue = self.queue();
        while (queue.items.front())
            .is_some_and(|item| now.saturating_sub(item.at_ms) >= ANNOUNCE_LIFETIME_MS)
        {
            queue.pop_oldest();
        }
        let oldest = queue.items.front()?.seq;
        let posts = queue.posts.entry(ip).or_default();
        while posts
            .front()
            .is_some_and(|at| now.saturating_sub(*at) >= ANNOUNCE_WINDOW_MS)
        {
            posts.pop_front();
        }
        if posts.len() >= POSTS_PER_WINDOW {
            return None;
        }
        let from = (*queue.cursors.entry(ip).or_insert(oldest)).max(oldest);
        let (mut cursor, mut batch, mut bytes) = (from, Vec::new(), 0_usize);
        for item in queue.items.iter().filter(|item| item.seq >= from) {
            let size = item.bytes.len();
            let full = batch.len() >= self.batch
                || (!batch.is_empty() && bytes.saturating_add(size) > MAX_BATCH_BYTES);
            if full {
                break;
            }
            cursor = item.seq.saturating_add(1);
            if item.from != Some(ip) {
                bytes = bytes.saturating_add(size);
                batch.push(item.bytes.clone());
            }
        }
        queue.cursors.insert(ip, cursor);
        if batch.is_empty() {
            return None;
        }
        queue.posts.entry(ip).or_default().push_back(now);
        self.offered.fetch_add(
            u64::try_from(batch.len()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        Some(batch)
    }

    /// Note the peers in `live`, and forget the cursor and the request times of a peer that has
    /// been out of the list for [`ANNOUNCE_LIFETIME_MS`] (no item it was offered is still queued),
    /// and of the peers that left longest ago when more than [`PEER_MEMORY`] are held.
    pub fn keep_only(&self, live: &[IpAddr]) {
        let now = self.clock.monotonic_ms();
        let mut queue = self.queue();
        for ip in live {
            queue.seen.insert(source_of(*ip), now);
        }
        queue
            .seen
            .retain(|_, at| now.saturating_sub(*at) < ANNOUNCE_LIFETIME_MS);
        while queue.seen.len() > PEER_MEMORY {
            let oldest = queue
                .seen
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(ip, _)| *ip);
            match oldest {
                Some(ip) => queue.seen.remove(&ip),
                None => break,
            };
        }
        let Queue {
            seen,
            cursors,
            posts,
            ..
        } = &mut *queue;
        cursors.retain(|ip, _| seen.contains_key(ip));
        posts.retain(|ip, _| seen.contains_key(ip));
    }

    /// Take the items with these ids out of the queue: their transactions were confirmed or
    /// evicted, and the pool no longer holds them.
    pub fn forget(&self, ids: &[[u8; 32]]) {
        let mut queue = self.queue();
        let gone: HashSet<&[u8; 32]> = ids.iter().filter(|id| queue.ids.contains(*id)).collect();
        if gone.is_empty() {
            return;
        }
        queue.items.retain(|item| !gone.contains(&item.id));
        let gone: Vec<[u8; 32]> = gone.into_iter().copied().collect();
        for id in gone {
            queue.ids.remove(&id);
        }
    }

    /// Queue what the pool accepted of `entries` (see [`Announcements::push`]) and take out what
    /// it evicted to make room.
    pub fn record(&self, from: Option<IpAddr>, entries: &[Entry], result: &BatchResult) {
        let evicted: Vec<[u8; 32]> = result.evicted.iter().map(|id| id.0).collect();
        self.forget(&evicted);
        self.push(from, accepted_of(entries, result));
    }

    /// Take out the transactions of the blocks above `seen` in `committed` (the block with the
    /// transaction is the one the pool dropped it for); `seen` becomes the tip's height. A tip
    /// below `seen` (blocks taken back) only moves `seen` down.
    pub fn confirmed(&self, committed: &Committed, seen: &mut u32) {
        let tip = committed.tip.height;
        if tip > *seen {
            let ids: Vec<[u8; 32]> = (committed.last_blocks.iter())
                .filter(|block| block.block.height > *seen)
                .flat_map(|block| block.transactions.iter().map(|row| row.id))
                .collect();
            self.forget(&ids);
        }
        *seen = tip;
    }

    /// Queue the items of `news` (the committed view's `evidence_news`: number, id, bytes) whose
    /// number is above `seen`, as transactions submitted through the API; `seen` becomes the
    /// newest number.
    pub fn evidence(&self, news: &[EvidenceNews], seen: &mut u64) {
        let new: Vec<Accepted> = (news.iter())
            .filter(|(number, _, _)| *number > *seen)
            .map(|(_, id, bytes)| (*id, bytes.as_ref().clone()))
            .collect();
        *seen = news
            .iter()
            .map(|(number, _, _)| *number)
            .fold(*seen, u64::max);
        self.push(None, new);
    }

    /// One look at the queue: every peer of `sender` is given its next batch if one is due.
    pub fn round(&self, sender: &impl Sender) {
        let peers = sender.peers();
        self.keep_only(&peers);
        for ip in peers {
            if let Some(batch) = self.next_for(ip) {
                sender.send(ip, Arc::new(batch));
            }
        }
    }

    /// The items queued now.
    pub fn len(&self) -> usize {
        self.queue().items.len()
    }

    /// Whether nothing is queued.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The ids queued now, oldest first.
    pub fn ids(&self) -> Vec<[u8; 32]> {
        self.queue().items.iter().map(|item| item.id).collect()
    }

    /// The transactions put in batches so far, over all peers.
    pub fn offered(&self) -> u64 {
        self.offered.load(Ordering::Relaxed)
    }

    /// The items dropped because the queue was full.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// The announcing task: [`Announcements::confirmed`] and [`Announcements::round`] every `tick`
/// until `stop` says so.
pub async fn run(
    monitor: Arc<Monitor>,
    announcements: Arc<Announcements>,
    view: Arc<NodeView>,
    mut stop: watch::Receiver<bool>,
    tick: Duration,
) {
    let mut seen = view.published().committed.tip.height;
    let mut evidence_seen = 0;
    loop {
        tokio::select! {
            () = tokio::time::sleep(tick) => {}
            _ = stop.changed() => {}
        }
        if *stop.borrow() {
            return;
        }
        let published = view.published();
        announcements.evidence(&published.committed.evidence_news, &mut evidence_seen);
        announcements.confirmed(&published.committed, &mut seen);
        announcements.round(monitor.as_ref());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_crypto::transactions::TransactionId;
    use heartwood_kernel::ManualClock;
    use heartwood_pool::{Refusal, Refused};

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    fn item(n: u8) -> Accepted {
        ([n; 32], vec![n; 10])
    }

    fn queue(capacity: usize) -> (Announcements, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::new(1_000_000));
        (
            Announcements::with_capacity(clock.clone(), 2, capacity),
            clock,
        )
    }

    /// Records what was sent.
    #[derive(Default)]
    struct Recorder {
        peers: Vec<IpAddr>,
        sent: Mutex<Vec<(IpAddr, usize)>>,
    }

    impl Sender for Recorder {
        fn peers(&self) -> Vec<IpAddr> {
            self.peers.clone()
        }

        fn send(&self, ip: IpAddr, batch: Arc<Vec<Vec<u8>>>) -> bool {
            self.sent.lock().unwrap().push((ip, batch.len()));
            true
        }
    }

    #[test]
    fn the_evidence_the_observer_offered_is_queued_once_as_from_the_api() {
        let (announcements, _clock) = queue(10);
        let news = |numbers: &[u8]| -> Vec<EvidenceNews> {
            (numbers.iter())
                .map(|n| (u64::from(*n), [*n; 32], Arc::new(vec![*n; 10])))
                .collect()
        };
        let mut seen = 0;
        announcements.evidence(&news(&[1, 2]), &mut seen);
        assert_eq!((announcements.ids(), seen), (vec![[1; 32], [2; 32]], 2));
        // The same view again, then a view that dropped the oldest and holds a new one.
        announcements.evidence(&news(&[1, 2]), &mut seen);
        announcements.evidence(&news(&[2, 3]), &mut seen);
        assert_eq!(announcements.ids(), vec![[1; 32], [2; 32], [3; 32]]);
        assert_eq!(seen, 3);
        // Every peer is offered them, as items from the API are (no peer they came from).
        let batch = announcements.next_for(ip(1)).expect("a batch");
        assert_eq!(batch, vec![vec![1; 10], vec![2; 10]]);
    }

    #[test]
    fn the_oldest_announcement_goes_when_the_queue_is_full_and_nothing_waits() {
        let (queue, _) = queue(3);
        queue.push(None, (1..=5).map(item).collect());
        assert_eq!(queue.ids(), [[3; 32], [4; 32], [5; 32]]);
        assert_eq!(queue.dropped(), 2);
        // The same transaction twice is held once.
        queue.push(Some(ip(1)), vec![item(5)]);
        assert_eq!(queue.len(), 3);
        assert_eq!(queue.dropped(), 2);
    }

    #[test]
    fn a_peer_is_offered_each_transaction_once_and_never_its_own() {
        let (queue, clock) = queue(10);
        queue.push(Some(ip(1)), vec![item(1)]);
        queue.push(None, vec![item(2)]);
        // The peer that posted item 1 is offered only item 2; another peer, both.
        assert_eq!(queue.next_for(ip(1)), Some(vec![vec![2; 10]]));
        assert_eq!(queue.next_for(ip(2)).map(|batch| batch.len()), Some(2));
        // Nothing new: nothing offered, whatever the window.
        clock.set(clock.now_ms() + 5_000);
        assert_eq!(queue.next_for(ip(1)), None);
        assert_eq!(queue.next_for(ip(2)), None);
        queue.push(None, vec![item(3)]);
        assert_eq!(queue.next_for(ip(2)), Some(vec![vec![3; 10]]));
        assert_eq!(queue.next_for(ip(2)), None);
    }

    #[test]
    fn a_peer_is_given_two_requests_in_four_seconds_of_at_most_the_batch_size() {
        let (queue, clock) = queue(20);
        queue.push(None, (1..=9).map(item).collect());
        let first = queue.next_for(ip(1)).unwrap();
        let second = queue.next_for(ip(1)).unwrap();
        assert_eq!((first.len(), second.len()), (2, 2));
        // The window is full: more is waiting but nothing is offered.
        assert_eq!(queue.next_for(ip(1)), None);
        clock.set(clock.now_ms() + 3_999);
        assert_eq!(queue.next_for(ip(1)), None);
        clock.set(clock.now_ms() + 1);
        assert_eq!(queue.next_for(ip(1)).map(|batch| batch.len()), Some(2));
        // Another peer has a window of its own.
        assert_eq!(queue.next_for(ip(2)).map(|batch| batch.len()), Some(2));
    }

    /// The address `host` of the IPv6 /64 `net`.
    fn ip6(net: u16, host: u16) -> IpAddr {
        IpAddr::from([0x2001, 0xdb8, net, 0, 0, 0, 0, host])
    }

    #[test]
    fn the_addresses_of_one_ipv6_64_share_one_cursor_one_window_and_one_origin() {
        let (queue, clock) = queue(20);
        queue.push(None, (1..=6).map(item).collect());
        assert_eq!(queue.next_for(ip6(1, 1)).map(|b| b.len()), Some(2));
        // Another address of the /64 goes on from where the first left, in the same window.
        assert_eq!(
            queue.next_for(ip6(1, 2)),
            Some(vec![vec![3; 10], vec![4; 10]])
        );
        assert_eq!(
            queue.next_for(ip6(1, 3)),
            None,
            "two requests in the window"
        );
        // Another /64 has a cursor and a window of its own; an IPv4 address is its own source.
        assert_eq!(queue.next_for(ip6(2, 1)).map(|b| b.len()), Some(2));
        assert_eq!(queue.next_for(ip(1)).map(|b| b.len()), Some(2));
        clock.set(clock.now_ms() + ANNOUNCE_WINDOW_MS);
        assert_eq!(
            queue.next_for(ip6(1, 4)),
            Some(vec![vec![5; 10], vec![6; 10]])
        );
        // What one address of a /64 posted is offered to no address of it.
        queue.push(Some(ip6(1, 5)), vec![item(7)]);
        assert_eq!(queue.next_for(ip6(1, 6)), None);
        assert_eq!(queue.next_for(ip6(3, 1)).map(|b| b.len()), Some(2));
        // The memory of peers that left counts a /64 once.
        queue.keep_only(&[ip6(4, 1), ip6(4, 2), ip6(4, 3)]);
        assert_eq!(queue.queue().seen.len(), 1);
    }

    #[test]
    fn a_step_of_the_wall_clock_moves_no_window_no_life_and_no_memory_of_a_peer() {
        for step in [-3_600_000, 3_600_000] {
            let (queue, clock) = queue(20);
            queue.push(None, (1..=6).map(item).collect());
            queue.keep_only(&[ip(1)]);
            assert!(queue.next_for(ip(1)).is_some() && queue.next_for(ip(1)).is_some());
            clock.step(step);
            // The window is full until 4 s have passed, whatever the wall clock reads.
            assert_eq!(queue.next_for(ip(1)), None, "{step}");
            // A peer that left a moment ago keeps its place.
            queue.keep_only(&[]);
            assert!(queue.queue().cursors.contains_key(&ip(1)), "{step}");
            clock.advance(ANNOUNCE_WINDOW_MS);
            // What was queued before the step is still offered.
            let rest = Some(vec![vec![5; 10], vec![6; 10]]);
            assert_eq!(queue.next_for(ip(1)), rest, "{step}");
        }
    }

    #[test]
    fn a_batch_is_cut_by_bytes_and_a_big_transaction_goes_alone() {
        let clock = Arc::new(ManualClock::new(0));
        let queue = Announcements::with_capacity(clock, 40, 10);
        let big = MAX_BATCH_BYTES / 2 + 1;
        queue.push(
            None,
            vec![
                ([1; 32], vec![1; big]),
                ([2; 32], vec![2; big]),
                ([3; 32], vec![3; 5]),
            ],
        );
        let first = queue.next_for(ip(1)).unwrap();
        assert_eq!(first.len(), 1, "the second would pass the byte limit");
        let second = queue.next_for(ip(1)).unwrap();
        assert_eq!(second.len(), 2);
    }

    #[test]
    fn an_announcement_expires_and_a_late_peer_is_not_offered_old_news() {
        let (queue, clock) = queue(10);
        queue.push(None, vec![item(1)]);
        clock.set(clock.now_ms() + ANNOUNCE_LIFETIME_MS);
        assert_eq!(queue.next_for(ip(1)), None);
        assert!(queue.is_empty());
    }

    #[test]
    fn the_round_offers_each_listed_peer_and_a_peer_that_left_keeps_its_place_for_a_while() {
        let (queue, clock) = queue(10);
        queue.push(Some(ip(1)), vec![item(1), item(2)]);
        let sender = Recorder {
            peers: vec![ip(1), ip(2)],
            ..Recorder::default()
        };
        queue.round(&sender);
        assert_eq!(*sender.sent.lock().unwrap(), [(ip(2), 2)]);
        // A peer that left and came back within the life of the items is not offered them again.
        let gone = Recorder {
            peers: vec![ip(1)],
            ..Recorder::default()
        };
        queue.round(&gone);
        clock.set(clock.now_ms() + 10_000);
        let back = Recorder {
            peers: vec![ip(2)],
            ..Recorder::default()
        };
        queue.round(&back);
        assert!(back.sent.lock().unwrap().is_empty());
        // A new item reaches it once.
        queue.push(None, vec![item(3)]);
        clock.set(clock.now_ms() + 5_000);
        queue.round(&back);
        assert_eq!(*back.sent.lock().unwrap(), [(ip(2), 1)]);
    }

    #[test]
    fn a_peer_that_flaps_does_not_start_a_new_request_window() {
        let (queue, _) = queue(20);
        queue.push(None, (1..=9).map(item).collect());
        let listed = Recorder {
            peers: vec![ip(1)],
            ..Recorder::default()
        };
        let away = Recorder::default();
        queue.round(&listed);
        queue.round(&away);
        queue.round(&listed);
        queue.round(&away);
        queue.round(&listed);
        // Two requests in the window, however often it left and came back.
        assert_eq!(listed.sent.lock().unwrap().len(), 2);
    }

    #[test]
    fn what_a_peer_that_left_long_ago_was_offered_is_forgotten_and_the_memory_is_bounded() {
        let (queue, clock) = queue(10);
        queue.push(None, vec![item(1)]);
        let listed = Recorder {
            peers: vec![ip(1)],
            ..Recorder::default()
        };
        queue.round(&listed);
        queue.round(&Recorder::default());
        clock.set(clock.now_ms() + ANNOUNCE_LIFETIME_MS - 1);
        queue.push(None, vec![item(2)]);
        clock.set(clock.now_ms() + 1);
        queue.round(&Recorder::default());
        assert!(
            queue.queue().cursors.is_empty(),
            "past the life of its items"
        );
        // More peers than the memory holds: the ones that left longest ago go first.
        let many: Vec<IpAddr> = (0..PEER_MEMORY + 5)
            .map(|n| {
                let (high, low) = (u8::try_from(n / 256), u8::try_from(n % 256));
                IpAddr::from([10, 1, high.unwrap_or(0), low.unwrap_or(0)])
            })
            .collect();
        for ip in &many {
            clock.set(clock.now_ms() + 1);
            queue.keep_only(&[*ip]);
        }
        assert_eq!(queue.queue().seen.len(), PEER_MEMORY);
        assert!(!queue.queue().seen.contains_key(&many[0]));
        assert!(queue.queue().seen.contains_key(&many[PEER_MEMORY + 4]));
    }

    #[test]
    fn transactions_the_pool_dropped_leave_the_queue_and_are_not_offered() {
        let (queue, _) = queue(10);
        queue.push(None, (1..=4).map(item).collect());
        queue.forget(&[[2; 32], [4; 32], [9; 32]]);
        assert_eq!(queue.ids(), [[1; 32], [3; 32]]);
        assert_eq!(queue.next_for(ip(1)).map(|batch| batch.len()), Some(2));
        // The same transaction can be queued again once it has left.
        queue.push(None, vec![item(2)]);
        assert_eq!(queue.ids(), [[1; 32], [3; 32], [2; 32]]);
    }

    #[test]
    fn the_transactions_a_batch_evicted_leave_the_queue_as_the_accepted_ones_join_it() {
        let (queue, _) = queue(10);
        queue.push(None, vec![item(1), item(2)]);
        let entries = vec![Entry { bytes: vec![7; 3] }];
        let result = BatchResult {
            accepted: vec![id(7)],
            broadcast: vec![id(7)],
            refused: Vec::new(),
            evicted: vec![id(1)],
        };
        queue.record(Some(ip(3)), &entries, &result);
        assert_eq!(queue.ids(), [[2; 32], [7; 32]]);
    }

    fn id(n: u8) -> TransactionId {
        TransactionId([n; 32])
    }

    fn refused(index: usize, n: u8) -> Refused {
        Refused {
            index,
            id: Some(id(n)),
            refusal: Refusal::new(
                heartwood_pool::PoolCode::Duplicate,
                "already_in_pool",
                "already_in_pool",
            ),
        }
    }

    #[test]
    fn the_accepted_are_paired_with_their_bytes_around_the_refused_ones() {
        let entries: Vec<Entry> = (1..=4).map(|n| Entry { bytes: vec![n; 3] }).collect();
        let result = BatchResult {
            accepted: vec![id(1), id(3)],
            broadcast: vec![id(1), id(3)],
            refused: vec![refused(1, 2), refused(3, 4)],
            evicted: Vec::new(),
        };
        assert_eq!(
            accepted_of(&entries, &result),
            [([1; 32], vec![1; 3]), ([3; 32], vec![3; 3])]
        );
        // Lists that do not line up announce nothing.
        let odd = BatchResult {
            accepted: vec![id(1)],
            ..result
        };
        assert!(accepted_of(&entries, &odd).is_empty());
    }
}
