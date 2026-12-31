//! The block queue: the blocks the node was handed and has not judged yet, and the blocks held
//! until their slot starts.
//!
//! Two bounds keep the memory of a node that is fed faster than it applies: the queue takes at most
//! [`QueueLimits::max_blocks`] blocks and [`QueueLimits::max_bytes`] bytes, then answers
//! [`Busy`] (nobody is blamed: the sender asks again). The bounds govern what is pushed: blocks
//! put back in front ([`BlockQueue::requeue_front`], and the held blocks released when their slot
//! starts) can take the queue past them by at most one job and the held blocks. A block whose slot has not started by the
//! clock is held (at most [`QueueLimits::held_blocks`] blocks and [`QueueLimits::held_bytes`]
//! bytes, ordered by slot; at the cap a block nobody could judge yet goes first, the farthest slot
//! first, and a judged block goes only when every held block is judged) and offered again when its
//! slot starts. A job takes at most [`QueueLimits::job_blocks`] blocks and [`QueueLimits::job_bytes`]
//! bytes from the front.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::processor::IncomingBlock;

/// The queue's and the held blocks' bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueLimits {
    /// The most blocks queued.
    pub max_blocks: usize,
    /// The most bytes queued.
    pub max_bytes: usize,
    /// The most blocks held for a later slot.
    pub held_blocks: usize,
    /// The most bytes held for a later slot.
    pub held_bytes: usize,
    /// How far ahead of the clock, in seconds, a block's slot may start for the block to be held:
    /// a block further ahead is answered and not held (a clock that wrong is not one to wait
    /// for, and a block nobody has checked yet must not sit in the queue for hours).
    pub held_ahead: u32,
    /// The most blocks one job takes.
    pub job_blocks: usize,
    /// The most bytes one job takes (a job takes at least one block).
    pub job_bytes: usize,
}

impl Default for QueueLimits {
    fn default() -> QueueLimits {
        QueueLimits {
            max_blocks: 1_000,
            max_bytes: 64 * 1024 * 1024,
            held_blocks: 64,
            held_bytes: 16 * 1024 * 1024,
            held_ahead: 120,
            job_blocks: 100,
            job_bytes: 16 * 1024 * 1024,
        }
    }
}

/// The queue is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Busy(pub &'static str);

/// A block waiting to be judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedBlock {
    /// The block.
    pub block: IncomingBlock,
    /// Whether the block comes from this node's own forger.
    pub from_forger: bool,
    /// How many times the node could not judge it (a verifier that was unavailable).
    pub unjudged: u8,
    /// When the node received it, by its clock in seconds since the network epoch; `None` counts
    /// as received in the block's own slot.
    pub received_at: Option<u32>,
}

impl QueuedBlock {
    /// A block handed to the node.
    pub fn new(block: IncomingBlock, from_forger: bool) -> QueuedBlock {
        QueuedBlock {
            block,
            from_forger,
            unjudged: 0,
            received_at: None,
        }
    }

    /// The block, received at `at` (the node's clock in seconds since the network epoch).
    pub fn received_at(mut self, at: u32) -> QueuedBlock {
        self.received_at = Some(at);
        self
    }

    fn size(&self) -> usize {
        self.block.bytes.len()
    }
}

/// What the queue holds, as published after each change.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueueStatus {
    /// Blocks waiting to be judged.
    pub queued: usize,
    /// Their bytes.
    pub queued_bytes: usize,
    /// Blocks held for a later slot.
    pub held: usize,
    /// Whether a job runs.
    pub running: bool,
}

/// The queue and the held blocks.
#[derive(Debug, Default)]
pub struct BlockQueue {
    limits: QueueLimits,
    queued: VecDeque<QueuedBlock>,
    queued_bytes: usize,
    /// Held blocks by the first second of their slot, then by arrival.
    held: BTreeMap<(u32, u64), QueuedBlock>,
    /// The keys of the held blocks that were not judged when they were held.
    unjudged: BTreeSet<(u32, u64)>,
    held_bytes: usize,
    arrivals: u64,
}

impl BlockQueue {
    /// An empty queue with `limits`.
    pub fn new(limits: QueueLimits) -> BlockQueue {
        BlockQueue {
            limits,
            ..BlockQueue::default()
        }
    }

    /// The bounds.
    pub fn limits(&self) -> &QueueLimits {
        &self.limits
    }

    /// Queue `block` behind the others, or [`Busy`] when either bound would be passed.
    pub fn push(&mut self, block: QueuedBlock) -> Result<(), Busy> {
        if self.queued.len() >= self.limits.max_blocks {
            return Err(Busy("the block queue holds its most blocks"));
        }
        if self.queued_bytes.saturating_add(block.size()) > self.limits.max_bytes {
            return Err(Busy("the block queue holds its most bytes"));
        }
        self.queued_bytes = self.queued_bytes.saturating_add(block.size());
        self.queued.push_back(block);
        Ok(())
    }

    /// Put `block` back at the front (a block the node could not judge, to be tried once more).
    pub fn requeue_front(&mut self, block: QueuedBlock) {
        self.queued_bytes = self.queued_bytes.saturating_add(block.size());
        self.queued.push_front(block);
    }

    /// Take the next job: blocks from the front, at most `job_blocks` and `job_bytes` (at least
    /// one when any is queued).
    pub fn take_job(&mut self) -> Vec<QueuedBlock> {
        let mut job = Vec::new();
        let mut bytes = 0_usize;
        while job.len() < self.limits.job_blocks.max(1) {
            let Some(next) = self.queued.front() else {
                break;
            };
            if !job.is_empty() && bytes.saturating_add(next.size()) > self.limits.job_bytes {
                break;
            }
            let Some(next) = self.queued.pop_front() else {
                break;
            };
            bytes = bytes.saturating_add(next.size());
            self.queued_bytes = self.queued_bytes.saturating_sub(next.size());
            job.push(next);
        }
        job
    }

    /// Hold `block` until the slot starting at `slot_start` (seconds since the epoch), `now` being
    /// the clock. `judged` is whether the block follows the tip and its header, body and block
    /// witness passed on the tip's state when it was held. A block whose slot starts more than
    /// [`QueueLimits::held_ahead`] seconds ahead is not held, and is handed back at once. Past the
    /// held bounds blocks go, and are answered (no one is blamed): first the blocks that were not
    /// judged, the farthest slot first, so that such blocks never push out a judged one; then the
    /// judged blocks with the farthest slots. Of one slot the latest to come goes first.
    pub fn hold(
        &mut self,
        block: QueuedBlock,
        slot_start: u32,
        now: u32,
        judged: bool,
    ) -> Vec<QueuedBlock> {
        if slot_start > now.saturating_add(self.limits.held_ahead) {
            return vec![block];
        }
        self.arrivals = self.arrivals.wrapping_add(1);
        self.held_bytes = self.held_bytes.saturating_add(block.size());
        let key = (slot_start, self.arrivals);
        self.held.insert(key, block);
        if !judged {
            self.unjudged.insert(key);
        }
        let mut dropped = Vec::new();
        while self.held.len() > self.limits.held_blocks
            || (self.held_bytes > self.limits.held_bytes && self.held.len() > 1)
        {
            let last = match self.unjudged.pop_last() {
                Some(key) => self.held.remove(&key),
                None => self.held.pop_last().map(|(_, block)| block),
            };
            let Some(farthest) = last else {
                break;
            };
            self.held_bytes = self.held_bytes.saturating_sub(farthest.size());
            dropped.push(farthest);
        }
        dropped
    }

    /// Move the held blocks whose slot has started at `now` to the front of the queue, earliest
    /// slot first; how many.
    pub fn release_due(&mut self, now: u32) -> usize {
        let mut due = Vec::new();
        while let Some(entry) = self.held.first_entry() {
            if entry.key().0 > now {
                break;
            }
            self.unjudged.remove(entry.key());
            let block = entry.remove();
            self.held_bytes = self.held_bytes.saturating_sub(block.size());
            due.push(block);
        }
        let count = due.len();
        for block in due.into_iter().rev() {
            self.requeue_front(block);
        }
        count
    }

    /// The first second at which a held block's slot starts.
    pub fn next_due(&self) -> Option<u32> {
        self.held.keys().next().map(|(slot_start, _)| *slot_start)
    }

    /// The number of blocks queued.
    pub fn queued(&self) -> usize {
        self.queued.len()
    }

    /// The number of blocks held.
    pub fn held(&self) -> usize {
        self.held.len()
    }

    /// The bytes held.
    pub fn held_bytes(&self) -> usize {
        self.held_bytes
    }

    /// Whether a block is waiting to be judged.
    pub fn has_work(&self) -> bool {
        !self.queued.is_empty()
    }

    /// Drop every queued and held block (the node stops).
    pub fn clear(&mut self) {
        self.queued.clear();
        self.held.clear();
        self.unjudged.clear();
        self.queued_bytes = 0;
        self.held_bytes = 0;
    }

    /// What the queue holds.
    pub fn status(&self, running: bool) -> QueueStatus {
        QueueStatus {
            queued: self.queued.len(),
            queued_bytes: self.queued_bytes,
            held: self.held.len(),
            running,
        }
    }
}

// The queue's tests are in `tests/queue.rs`, with blocks the production builders made.
