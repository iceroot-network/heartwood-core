//! How many chunks the sync downloads at a time, from what the node's queue has room for.
//!
//! A download is `parallel` chunks of at most `chunk_blocks` blocks, and a reply is at most
//! `reply_bytes` (the wire's limit of a getBlocks reply). The queue takes the blocks of every
//! chunk, so the sync asks for no more chunks than the queue has room for in blocks and in bytes:
//! `min(max_parallel, free blocks / chunk blocks, free bytes / reply bytes)`. When that is 0 the
//! download pauses, and it resumes once the queue is at most half full.

use crate::queue::{QueueLimits, QueueStatus};

/// What the sync knows of the wire's limits and its own bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pace {
    /// The most chunks at once.
    pub max_parallel: usize,
    /// The blocks a chunk asks for, at most.
    pub chunk_blocks: u32,
    /// The bytes of a reply, at most.
    pub reply_bytes: usize,
}

/// The pause and its hysteresis.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Pacing {
    paused: bool,
}

impl Pacing {
    /// A pacing that is not paused.
    pub const fn new() -> Pacing {
        Pacing { paused: false }
    }

    /// Whether the download is paused.
    pub const fn paused(&self) -> bool {
        self.paused
    }

    /// The chunks to download at once with `status` as the queue's state: 0 pauses the download.
    /// An empty queue always has room for one chunk, whatever the limits are, so a small queue
    /// still moves.
    pub fn parallel(&mut self, status: &QueueStatus, limits: &QueueLimits, pace: &Pace) -> usize {
        let free_blocks = limits.max_blocks.saturating_sub(status.queued);
        let free_bytes = limits.max_bytes.saturating_sub(status.queued_bytes);
        let chunk = usize::try_from(pace.chunk_blocks)
            .unwrap_or(usize::MAX)
            .max(1);
        let mut parallel = pace
            .max_parallel
            .min(free_blocks.checked_div(chunk).unwrap_or(0))
            .min(free_bytes.checked_div(pace.reply_bytes.max(1)).unwrap_or(0));
        if parallel == 0 && status.queued == 0 && !status.running {
            parallel = 1;
        }
        let half = free_blocks.saturating_mul(2) >= limits.max_blocks
            && free_bytes.saturating_mul(2) >= limits.max_bytes;
        if self.paused {
            if parallel > 0 && half {
                self.paused = false;
            }
        } else if parallel == 0 {
            self.paused = true;
        }
        if self.paused { 0 } else { parallel }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(queued: usize, queued_bytes: usize) -> QueueStatus {
        QueueStatus {
            queued,
            queued_bytes,
            held: 0,
            running: false,
        }
    }

    const PACE: Pace = Pace {
        max_parallel: 10,
        chunk_blocks: 400,
        reply_bytes: 20 * 1024 * 1024,
    };

    #[test]
    fn the_chunks_are_what_the_queue_has_room_for_in_blocks_and_in_bytes() {
        let limits = QueueLimits::default();
        let mut pacing = Pacing::new();
        // 1,000 blocks and 64 MiB: two chunks of 400 blocks, three replies of 20 MiB.
        assert_eq!(pacing.parallel(&status(0, 0), &limits, &PACE), 2);
        // 300 blocks queued leaves 700: one chunk.
        assert_eq!(pacing.parallel(&status(300, 1_000), &limits, &PACE), 1);
        // The bytes bound first: 50 MiB queued leaves 14 MiB, under one reply.
        let mut pacing = Pacing::new();
        assert_eq!(
            pacing.parallel(&status(10, 50 * 1024 * 1024), &limits, &PACE),
            0
        );
        // The caller's own bound caps it.
        let wide = QueueLimits {
            max_blocks: 100_000,
            max_bytes: usize::MAX,
            ..limits
        };
        assert_eq!(Pacing::new().parallel(&status(0, 0), &wide, &PACE), 10);
    }

    #[test]
    fn a_paused_download_resumes_once_the_queue_is_half_free() {
        let limits = QueueLimits::default();
        let mut pacing = Pacing::new();
        assert_eq!(
            pacing.parallel(&status(700, 1), &limits, &PACE),
            0,
            "300 free: none"
        );
        assert!(pacing.paused());
        // 450 free of 1,000 has room for a chunk, but is not yet half free.
        assert_eq!(pacing.parallel(&status(550, 1), &limits, &PACE), 0);
        assert!(pacing.paused());
        assert_eq!(pacing.parallel(&status(500, 1), &limits, &PACE), 1);
        assert!(!pacing.paused());
    }

    #[test]
    fn an_empty_queue_always_moves_whatever_the_limits() {
        let tiny = QueueLimits {
            max_blocks: 10,
            max_bytes: 1_000,
            ..QueueLimits::default()
        };
        assert_eq!(Pacing::new().parallel(&status(0, 0), &tiny, &PACE), 1);
        let mut running = status(0, 0);
        running.running = true;
        assert_eq!(Pacing::new().parallel(&running, &tiny, &PACE), 0);
    }
}
