//! The node thread's inbox: the block queue, the thread's own work and the pool's work, behind one
//! lock, with the condition the thread waits on.
//!
//! Two lanes. The thread's own work (removing blocks, the fork choice) runs ahead of the pool's (posting,
//! collating); queued blocks run as jobs between them, and after a job the pool's waiting work
//! gets its turn, so a stream of blocks cannot starve a poster. The pool's lane is bounded
//! ([`POOL_WAITING`]); past it a call answers `Busy`. A validated collation (the forger's, which has
//! a slot to meet) goes ahead of the posts waiting in the pool's lane, and a full lane still takes
//! a few of them ([`FORGER_WAITING`]).

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use heartwood_pool::{BatchResult, Entry, Source};
use tokio::sync::{oneshot, watch};

use heartwood_crypto::blocks::BlockId;

use crate::checkpoint::{ProbeLink, ProbeVerdict};
use crate::errors::NodeError;
use crate::fork_choice::{BranchOffer, Choice, SwitchOutcome, TipClaim};
use crate::fork_round::{Asker, RoundAfter, RoundAfterError};
use crate::queue::{BlockQueue, QueueLimits, QueueStatus, QueuedBlock};

/// The pool calls that wait for the thread, at most.
pub const POOL_WAITING: usize = 256;

/// Of those, the reads of the pool that wait at most: a flood of reads cannot fill the lane and
/// turn away a post or the forger's collation.
pub const POOL_READS_WAITING: usize = 64;

/// The validated collations that wait at most when the lane is full: its other calls cannot turn
/// away the forger's.
pub const FORGER_WAITING: usize = 8;

/// The longest the thread sleeps without looking at the clock.
const LONGEST_SLEEP: Duration = Duration::from_millis(500);

/// Work only the thread does, ahead of the pool's.
pub(crate) enum Own {
    /// Remove the last `count` blocks.
    Remove {
        count: u32,
        reply: oneshot::Sender<Result<u32, NodeError>>,
    },
    /// The claim of another tip to fetch first, if one would win.
    Choose {
        claims: Vec<TipClaim>,
        reply: oneshot::Sender<Choice>,
    },
    /// A page of a candidate branch.
    Offer {
        offer: BranchOffer,
        reply: oneshot::Sender<Result<SwitchOutcome, NodeError>>,
    },
    /// The answer of a probe toward the release checkpoint.
    Probe {
        links: Vec<ProbeLink>,
        reply: oneshot::Sender<Result<ProbeVerdict, NodeError>>,
    },
    /// The round `round` as the state after the block `(height, id)` opens it.
    Round {
        block: (u32, BlockId),
        round: u32,
        asker: Asker,
        reply: oneshot::Sender<Result<Arc<RoundAfter>, RoundAfterError>>,
    },
}

/// The questions about a round that wait for the thread, at most.
pub const ROUNDS_WAITING: usize = 8;

/// A read of the pool that changes nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolQuery {
    /// `limit` ids in the order of arrival, from `offset`.
    ByArrival {
        /// The first position.
        offset: usize,
        /// The most ids.
        limit: usize,
    },
    /// The wire bytes of a held transaction.
    Get([u8; 32]),
    /// The highest nonce of a sender among the held transactions.
    HighestNonce([u8; 32]),
    /// The code a transaction the pool took out was dropped with.
    Dropped([u8; 32]),
}

/// What a [`PoolQuery`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolFound {
    /// Ids, in the order of arrival, and the number of transactions the pool held as they were
    /// read.
    Page(Vec<[u8; 32]>, usize),
    /// The wire bytes of one transaction, when it is held.
    Bytes(Option<Vec<u8>>),
    /// A nonce, when the sender has a transaction held.
    Nonce(Option<u64>),
    /// The code a transaction was dropped with, when the node's log holds it.
    Dropped(Option<&'static str>),
}

/// Work that reads or changes the pool.
pub(crate) enum PoolWork {
    /// A read of the pool.
    Read {
        query: PoolQuery,
        reply: oneshot::Sender<Result<PoolFound, NodeError>>,
    },
    /// Admit a batch.
    Post {
        source: Source,
        entries: Vec<Entry>,
        reply: oneshot::Sender<Result<BatchResult, NodeError>>,
    },
    /// The transactions of a block candidate (`validate`), or the held ones within a block's
    /// limits.
    Collate {
        validate: bool,
        exclude: Vec<[u8; 32]>,
        reply: oneshot::Sender<Result<Vec<Vec<u8>>, NodeError>>,
    },
}

/// What the thread does next.
pub(crate) enum Next {
    /// The inbox was empty and a maintenance deadline arrived.
    Idle,
    /// Stop.
    Stop,
    /// The thread's own work.
    Own(Own),
    /// A job of queued blocks.
    Job(Vec<QueuedBlock>),
    /// A pool call.
    Pool(PoolWork),
}

pub(crate) struct Inbox {
    pub(crate) queue: BlockQueue,
    own: VecDeque<Own>,
    pool: VecDeque<PoolWork>,
    stop: bool,
    stopped: bool,
    running: bool,
    pool_turn: bool,
}

/// The inbox, its condition and the queue's status channel.
pub(crate) struct Shared {
    inbox: Mutex<Inbox>,
    wake: Condvar,
    status: watch::Sender<QueueStatus>,
    forger_linked: AtomicBool,
    pool_size: AtomicUsize,
    /// The height of the persisted finality anchor the chain is still below, 0 for none.
    below_anchor: AtomicU32,
    /// The local finalized height (the floor of the fork choice).
    floor: AtomicU32,
}

impl Shared {
    pub(crate) fn new(limits: QueueLimits) -> (Shared, watch::Receiver<QueueStatus>) {
        let (status, receiver) = watch::channel(QueueStatus::default());
        let shared = Shared {
            inbox: Mutex::new(Inbox {
                queue: BlockQueue::new(limits),
                own: VecDeque::new(),
                pool: VecDeque::new(),
                stop: false,
                stopped: false,
                running: false,
                pool_turn: false,
            }),
            wake: Condvar::new(),
            status,
            forger_linked: AtomicBool::new(false),
            pool_size: AtomicUsize::new(0),
            below_anchor: AtomicU32::new(0),
            floor: AtomicU32::new(0),
        };
        (shared, receiver)
    }

    /// Say whether a forger is linked: the candidates of the next block are built ahead when so.
    pub(crate) fn set_forger_linked(&self, linked: bool) {
        self.forger_linked.store(linked, Ordering::Release);
        self.notify();
    }

    /// Record the number of transactions the pool holds.
    pub(crate) fn set_pool_size(&self, size: usize) {
        self.pool_size.store(size, Ordering::Release);
    }

    /// Record the height of the finality anchor the chain is still below (`None` once reached).
    pub(crate) fn set_below_anchor(&self, height: Option<u32>) {
        self.below_anchor
            .store(height.unwrap_or(0), Ordering::Release);
    }

    pub(crate) fn below_anchor(&self) -> Option<u32> {
        Some(self.below_anchor.load(Ordering::Acquire)).filter(|&height| height != 0)
    }

    /// Record the local finalized height.
    pub(crate) fn set_floor(&self, height: u32) {
        self.floor.store(height, Ordering::Release);
    }

    pub(crate) fn floor(&self) -> u32 {
        self.floor.load(Ordering::Acquire)
    }

    pub(crate) fn pool_size(&self) -> usize {
        self.pool_size.load(Ordering::Acquire)
    }

    pub(crate) fn forger_linked(&self) -> bool {
        self.forger_linked.load(Ordering::Acquire)
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Inbox> {
        self.inbox.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Publish the queue's status from `inbox`.
    pub(crate) fn publish(&self, inbox: &Inbox) {
        self.status.send_replace(inbox.queue.status(inbox.running));
    }

    /// Wake the thread.
    pub(crate) fn notify(&self) {
        self.wake.notify_all();
    }

    /// Queue a block; the queue answers `Busy` when full.
    pub(crate) fn push_block(&self, block: QueuedBlock) -> Result<(), NodeError> {
        let mut inbox = self.lock();
        if inbox.stopped || inbox.stop {
            return Err(crate::errors::NodeStopped.into());
        }
        inbox
            .queue
            .push(block)
            .map_err(|busy| NodeError::Busy(busy.0))?;
        self.publish(&inbox);
        drop(inbox);
        self.notify();
        Ok(())
    }

    /// Queue the thread's own work.
    pub(crate) fn push_own(&self, work: Own) -> Result<(), NodeError> {
        let mut inbox = self.lock();
        if inbox.stopped || inbox.stop {
            return Err(crate::errors::NodeStopped.into());
        }
        inbox.own.push_back(work);
        drop(inbox);
        self.notify();
        Ok(())
    }

    /// Queue a question about a round; `Busy` past [`ROUNDS_WAITING`].
    pub(crate) fn push_round(&self, work: Own) -> Result<(), RoundAfterError> {
        let mut inbox = self.lock();
        if inbox.stopped || inbox.stop {
            return Err(RoundAfterError::Stopped);
        }
        let waiting = inbox.own.iter().filter(|w| matches!(w, Own::Round { .. }));
        if waiting.count() >= ROUNDS_WAITING {
            return Err(RoundAfterError::Busy);
        }
        inbox.own.push_back(work);
        drop(inbox);
        self.notify();
        Ok(())
    }

    /// Queue a pool call; `Busy` past [`POOL_WAITING`], for a validated collation only when
    /// [`FORGER_WAITING`] of them wait too.
    pub(crate) fn push_pool(&self, work: PoolWork) -> Result<(), NodeError> {
        let mut inbox = self.lock();
        if inbox.stopped || inbox.stop {
            return Err(crate::errors::NodeStopped.into());
        }
        // The forger's validated collation has a slot to meet: it goes ahead of the posts
        // (after the collations that asked before it), and a full lane does not turn it away.
        let ahead = matches!(work, PoolWork::Collate { validate: true, .. }).then(|| {
            inbox
                .pool
                .iter()
                .take_while(|waiting| matches!(waiting, PoolWork::Collate { validate: true, .. }))
                .count()
        });
        if inbox.pool.len() >= POOL_WAITING && ahead.is_none_or(|ahead| ahead >= FORGER_WAITING) {
            return Err(NodeError::Busy(
                "the pool's calls are waiting for the node thread",
            ));
        }
        if matches!(work, PoolWork::Read { .. })
            && inbox
                .pool
                .iter()
                .filter(|waiting| matches!(waiting, PoolWork::Read { .. }))
                .count()
                >= POOL_READS_WAITING
        {
            return Err(NodeError::Busy(
                "the pool's reads are waiting for the node thread",
            ));
        }
        match ahead {
            Some(at) => inbox.pool.insert(at, work),
            None => inbox.pool.push_back(work),
        }
        drop(inbox);
        self.notify();
        Ok(())
    }

    /// Ask the thread to stop after the job it runs.
    pub(crate) fn request_stop(&self) {
        self.lock().stop = true;
        self.notify();
    }

    /// The thread has ended: later calls answer `NodeStopped`, and the work waiting is dropped
    /// (its callers hear the node stopped).
    pub(crate) fn close(&self) {
        let mut inbox = self.lock();
        inbox.stopped = true;
        inbox.running = false;
        inbox.own.clear();
        inbox.pool.clear();
        inbox.queue.clear();
        self.publish(&inbox);
    }

    /// Mark whether a job runs, and publish.
    pub(crate) fn set_running(&self, running: bool) {
        let mut inbox = self.lock();
        inbox.running = running;
        inbox.pool_turn = !running;
        self.publish(&inbox);
    }

    /// Wait for the next work. `now` reads the clock, in seconds since the network epoch; held
    /// blocks whose slot has started are offered first.
    pub(crate) fn next(&self, now: &dyn Fn() -> u32) -> Next {
        self.next_with_idle(now, None)
    }

    pub(crate) fn next_with_idle(
        &self,
        now: &dyn Fn() -> u32,
        idle: Option<tokio::time::Instant>,
    ) -> Next {
        let mut inbox = self.lock();
        loop {
            if inbox.stop {
                return Next::Stop;
            }
            let released = inbox.queue.release_due(now());
            if released > 0 {
                self.publish(&inbox);
            }
            if let Some(own) = inbox.own.pop_front() {
                return Next::Own(own);
            }
            if inbox.pool_turn {
                inbox.pool_turn = false;
                if let Some(work) = inbox.pool.pop_front() {
                    return Next::Pool(work);
                }
            }
            if inbox.queue.has_work() {
                let job = inbox.queue.take_job();
                // The job runs from here: the status never shows an idle node between the two.
                inbox.running = true;
                self.publish(&inbox);
                return Next::Job(job);
            }
            if let Some(work) = inbox.pool.pop_front() {
                return Next::Pool(work);
            }
            let wait = inbox
                .queue
                .next_due()
                .map_or(LONGEST_SLEEP, |due| {
                    Duration::from_secs(u64::from(due.saturating_sub(now()))).min(LONGEST_SLEEP)
                })
                .max(Duration::from_millis(20));
            let wait = if let Some(deadline) = idle {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Next::Idle;
                }
                wait.min(remaining)
            } else {
                wait
            };
            inbox = self
                .wake
                .wait_timeout(inbox, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_yields_to_ordinary_work_and_stop() {
        let (shared, _) = Shared::new(QueueLimits::default());
        let due = Some(tokio::time::Instant::now());
        shared.push_pool(collect()).unwrap();
        shared.push_own(ask()).unwrap();
        assert!(matches!(shared.next_with_idle(&|| 0, due), Next::Own(_)));
        assert!(matches!(shared.next_with_idle(&|| 0, due), Next::Pool(_)));
        assert!(matches!(shared.next_with_idle(&|| 0, due), Next::Idle));
        shared.request_stop();
        assert!(matches!(shared.next_with_idle(&|| 0, due), Next::Stop));
    }

    fn collect() -> PoolWork {
        let (reply, _receiver) = oneshot::channel();
        PoolWork::Collate {
            validate: false,
            exclude: Vec::new(),
            reply,
        }
    }

    fn ask() -> Own {
        Own::Round {
            block: (2, BlockId::from_bytes([0; 32])),
            round: 2,
            asker: [0; 7],
            reply: oneshot::channel().0,
        }
    }

    #[test]
    fn the_questions_about_a_round_are_bounded_and_do_not_fill_the_thread_s_other_work() {
        let (shared, _status) = Shared::new(QueueLimits::default());
        for _ in 0..ROUNDS_WAITING {
            shared.push_round(ask()).expect("room");
        }
        assert_eq!(shared.push_round(ask()), Err(RoundAfterError::Busy));
        // A removal still has its place.
        assert!(
            shared
                .push_own(Own::Remove {
                    count: 1,
                    reply: oneshot::channel().0,
                })
                .is_ok()
        );
    }

    #[test]
    fn the_pool_lane_is_bounded_and_answers_busy_past_it() {
        let (shared, _status) = Shared::new(QueueLimits::default());
        for _ in 0..POOL_WAITING {
            shared.push_pool(collect()).expect("room");
        }
        assert!(matches!(
            shared.push_pool(collect()),
            Err(NodeError::Busy(_))
        ));
    }

    #[test]
    fn the_reads_of_the_pool_wait_in_a_lane_of_their_own_size_and_leave_room_for_the_rest() {
        let (shared, _status) = Shared::new(QueueLimits::default());
        let read = || {
            let (reply, _receiver) = oneshot::channel();
            PoolWork::Read {
                query: PoolQuery::Get([1; 32]),
                reply,
            }
        };
        for _ in 0..POOL_READS_WAITING {
            shared.push_pool(read()).expect("room");
        }
        assert!(matches!(shared.push_pool(read()), Err(NodeError::Busy(_))));
        // A post and a collation still find room.
        shared.push_pool(collect()).expect("room for a collation");
        shared
            .push_pool(validated())
            .expect("room for a validated collation");
    }

    fn post() -> PoolWork {
        let (reply, _receiver) = oneshot::channel();
        PoolWork::Post {
            source: Source::Local,
            entries: Vec::new(),
            reply,
        }
    }

    fn validated() -> PoolWork {
        let (reply, _receiver) = oneshot::channel();
        PoolWork::Collate {
            validate: true,
            exclude: Vec::new(),
            reply,
        }
    }

    #[test]
    fn a_validated_collation_goes_ahead_of_the_posts_waiting() {
        let (shared, _status) = Shared::new(QueueLimits::default());
        shared.push_pool(post()).expect("room");
        shared.push_pool(post()).expect("room");
        shared.push_pool(validated()).expect("room");
        shared.push_pool(collect()).expect("room");
        let now = || 0_u32;
        let first = shared.next(&now);
        assert!(matches!(
            first,
            Next::Pool(PoolWork::Collate { validate: true, .. })
        ));
        // The posts and the plain collation follow in the order they came.
        for want_post in [true, true, false] {
            let Next::Pool(work) = shared.next(&now) else {
                panic!("a pool call");
            };
            assert_eq!(matches!(work, PoolWork::Post { .. }), want_post);
        }
    }

    #[test]
    fn a_full_lane_still_takes_a_validated_collation_and_gives_it_the_next_turn() {
        let (shared, _status) = Shared::new(QueueLimits::default());
        for _ in 0..POOL_WAITING {
            shared.push_pool(post()).expect("room");
        }
        assert!(matches!(shared.push_pool(post()), Err(NodeError::Busy(_))));
        shared
            .push_pool(validated())
            .expect("a full lane takes the forger's collation");
        assert!(matches!(
            shared.next(&|| 0),
            Next::Pool(PoolWork::Collate { validate: true, .. })
        ));
    }

    #[test]
    fn a_full_lane_takes_a_bounded_number_of_validated_collations_and_nothing_else() {
        let (shared, _status) = Shared::new(QueueLimits::default());
        let read = || PoolWork::Read {
            query: PoolQuery::Get([1; 32]),
            reply: oneshot::channel().0,
        };
        for _ in 0..POOL_WAITING {
            shared.push_pool(post()).expect("room");
        }
        for _ in 0..FORGER_WAITING {
            shared.push_pool(validated()).expect("the forger's room");
            for other in [post(), collect(), read()] {
                assert!(matches!(shared.push_pool(other), Err(NodeError::Busy(_))));
            }
        }
        assert!(matches!(
            shared.push_pool(validated()),
            Err(NodeError::Busy(_))
        ));
        // One taken, one more finds room; the posts have none before the lane is under its bound.
        assert!(matches!(shared.next(&|| 0), Next::Pool(_)));
        shared.push_pool(validated()).expect("the forger's room");
        assert!(matches!(shared.push_pool(post()), Err(NodeError::Busy(_))));
    }

    fn block(byte: u8) -> QueuedBlock {
        QueuedBlock::new(crate::IncomingBlock { bytes: vec![byte] }, false)
    }

    /// Between two jobs of blocks the pool's lane has one turn, however many collations of the
    /// forger wait: a block waits for one pool call, as before.
    #[test]
    fn a_block_waits_for_one_pool_call_however_many_validated_collations_wait() {
        let (shared, _status) = Shared::new(QueueLimits::default());
        for _ in 0..POOL_WAITING {
            shared.push_pool(post()).expect("room");
        }
        for _ in 0..FORGER_WAITING {
            shared.push_pool(validated()).expect("the forger's room");
        }
        for turn in 0..3 {
            shared.push_block(block(turn)).expect("room for a block");
            assert!(matches!(shared.next(&|| 0), Next::Job(_)));
            shared.push_block(block(turn + 10)).expect("room");
            // The job ends: one pool call, then the block.
            shared.set_running(false);
            assert!(matches!(shared.next(&|| 0), Next::Pool(_)));
            assert!(matches!(shared.next(&|| 0), Next::Job(_)));
            shared.set_running(false);
            assert!(matches!(shared.next(&|| 0), Next::Pool(_)));
        }
    }

    #[test]
    fn a_closed_inbox_answers_stopped_and_drops_what_waited() {
        let (shared, status) = Shared::new(QueueLimits::default());
        shared.push_pool(collect()).expect("room");
        shared.close();
        assert!(matches!(
            shared.push_pool(collect()),
            Err(NodeError::Stopped(_))
        ));
        assert!(matches!(
            shared.push_own(Own::Remove {
                count: 1,
                reply: oneshot::channel().0,
            }),
            Err(NodeError::Stopped(_))
        ));
        assert_eq!(*status.borrow(), QueueStatus::default());
    }
}
