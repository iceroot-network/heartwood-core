//! Who is told of a refused block.
//!
//! The node thread judges blocks it was handed by peers and by its own forger. A block that the
//! rules refuse is reported here with its [`Verdict`], so that the layer that knows where the block
//! came from can hold the refusal against the peer that served it (for an invalid block) or against
//! nobody (a slot that has not started, a verifier that was unavailable, a node that stops).
//!
//! A body that does not match its header ([`Verdict::BadBody`]) is held against nobody when it is
//! reported: the header may be inconsistent with every body, and an honest peer that forwards the
//! only body there is must not be punished for it (`blocks.md`, after the roots). The sink is told
//! when the node applies a block ([`BlockSink::matched`]): from then on a body that matches the
//! header is known to exist, and the peers that served a disagreeing body for the same block may
//! be held to it.

use std::collections::VecDeque;

use heartwood_crypto::blocks::BlockId;

use crate::processor::{IncomingBlock, Verdict};

/// A refused block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused<'a> {
    /// The block as it was handed to the node.
    pub block: &'a IncomingBlock,
    /// Whether it came from this node's own forger.
    pub from_forger: bool,
    /// Whom the refusal is held against.
    pub verdict: Verdict,
    /// The refusal's stable code, when it has one.
    pub code: Option<&'static str>,
}

/// Who hears of the blocks the node refused.
pub trait BlockSink: Send + Sync {
    /// The node refused `refused`. Called on the node thread, before the next block; it must not
    /// block. For [`Verdict::BadBody`] nobody is to be scored yet: remember the sender and wait
    /// for [`BlockSink::matched`].
    fn refused(&self, refused: Refused<'_>);

    /// The node applied the block `id` and committed it: a body that matches the header of that
    /// id exists, so a sender whose body for the same id was refused as a bad body can be held to
    /// it. Called on the node thread after the commit, once per applied block, in order; it must
    /// not block.
    fn matched(&self, id: &BlockId) {
        let _ = id;
    }
}

/// Refusals heard by no one.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSink;

impl BlockSink for NoSink {
    fn refused(&self, _refused: Refused<'_>) {}
}

/// The bad bodies the node dropped and the senders that served them, waiting for a body that
/// matches the same header.
///
/// A sink that scores peers records a sender here when the node refuses a body as
/// [`Verdict::BadBody`] (never for the node's own forger), and scores the senders [`matched`]
/// returns, once, when the node applies a block. A fault whose block is never applied is dropped
/// after its time: until a matching body exists no peer is scored. At most [`FAULT_IDS`] blocks are
/// remembered, the oldest forgotten first, and at most [`FAULT_SENDERS`] senders of each.
///
/// [`matched`]: PendingFaults::matched
#[derive(Debug)]
pub struct PendingFaults<S> {
    max_ids: usize,
    keep_ms: i64,
    /// The block, its senders, and when the first fault was recorded, oldest first.
    faults: VecDeque<(BlockId, Vec<S>, i64)>,
}

/// The blocks whose bad bodies a [`PendingFaults`] remembers, at most.
pub const FAULT_IDS: usize = 64;

/// How long a bad body waits for a matching one, in milliseconds (5 minutes).
pub const FAULT_KEEP_MS: i64 = 5 * 60 * 1000;

/// The senders remembered for one block, at most; later senders of the same block are not
/// remembered (so a peer is left unscored, never scored wrongly).
pub const FAULT_SENDERS: usize = 16;

impl<S: PartialEq> Default for PendingFaults<S> {
    fn default() -> PendingFaults<S> {
        PendingFaults::new(FAULT_IDS, FAULT_KEEP_MS)
    }
}

impl<S: PartialEq> PendingFaults<S> {
    /// An empty record of at most `max_ids` blocks, each kept `keep_ms` milliseconds.
    pub fn new(max_ids: usize, keep_ms: i64) -> PendingFaults<S> {
        PendingFaults {
            max_ids,
            keep_ms,
            faults: VecDeque::new(),
        }
    }

    /// Remember that `sender` served a body for the block `id` that the node dropped, at `now_ms`.
    pub fn record(&mut self, id: BlockId, sender: S, now_ms: i64) {
        self.expire(now_ms);
        if let Some((_, senders, _)) = self.faults.iter_mut().find(|(known, _, _)| *known == id) {
            if senders.len() < FAULT_SENDERS && !senders.contains(&sender) {
                senders.push(sender);
            }
            return;
        }
        self.faults.push_back((id, vec![sender], now_ms));
        while self.faults.len() > self.max_ids {
            self.faults.pop_front();
        }
    }

    /// The node applied the block `id`: the senders of the bodies it dropped for the same block,
    /// who are to be scored now. They are forgotten.
    pub fn matched(&mut self, id: &BlockId) -> Vec<S> {
        match self.faults.iter().position(|(known, _, _)| known == id) {
            Some(at) => self
                .faults
                .remove(at)
                .map(|(_, senders, _)| senders)
                .unwrap_or_default(),
            None => Vec::new(),
        }
    }

    /// Forget the faults recorded more than the keep time before `now_ms`.
    pub fn expire(&mut self, now_ms: i64) {
        let keep = self.keep_ms;
        self.faults
            .retain(|(_, _, at)| now_ms.saturating_sub(*at) <= keep);
    }

    /// The number of blocks with a fault waiting.
    pub fn len(&self) -> usize {
        self.faults.len()
    }

    /// Whether no fault is waiting.
    pub fn is_empty(&self) -> bool {
        self.faults.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> BlockId {
        BlockId::from_bytes([byte; 32])
    }

    #[test]
    fn a_sender_is_scored_only_once_a_matching_body_is_applied_and_only_once() {
        let mut faults = PendingFaults::default();
        faults.record(id(1), "peer 1", 0);
        faults.record(id(1), "peer 1", 10);
        faults.record(id(1), "peer 3", 20);
        // Nothing is scored for the dropped body, or for another block.
        assert!(faults.matched(&id(2)).is_empty());
        assert_eq!(faults.len(), 1);
        assert_eq!(faults.matched(&id(1)), vec!["peer 1", "peer 3"]);
        assert!(faults.matched(&id(1)).is_empty());
        assert!(faults.is_empty());
    }

    #[test]
    fn a_fault_that_finds_no_matching_body_in_time_scores_nobody() {
        let mut faults = PendingFaults::new(8, 1_000);
        faults.record(id(1), "peer 1", 0);
        faults.record(id(2), "peer 2", 600);
        faults.expire(1_500);
        assert_eq!(faults.len(), 1, "the first expired, the second did not");
        assert!(faults.matched(&id(1)).is_empty());
        assert_eq!(faults.matched(&id(2)), vec!["peer 2"]);
        // A record also expires what is old.
        faults.record(id(3), "peer 3", 0);
        faults.record(id(4), "peer 4", 5_000);
        assert!(faults.matched(&id(3)).is_empty());
    }

    #[test]
    fn the_senders_of_one_block_are_bounded() {
        let mut faults = PendingFaults::default();
        let senders = u32::try_from(FAULT_SENDERS).expect("small") + 5;
        for sender in 0..senders {
            faults.record(id(1), sender, 0);
        }
        let scored = faults.matched(&id(1));
        assert_eq!(scored.len(), FAULT_SENDERS);
        assert_eq!(
            scored.first(),
            Some(&0),
            "the first senders are the ones kept"
        );
    }

    #[test]
    fn the_oldest_blocks_are_forgotten_past_the_bound() {
        let mut faults = PendingFaults::new(3, FAULT_KEEP_MS);
        for byte in 1..=5_u8 {
            faults.record(id(byte), byte, 0);
        }
        assert_eq!(faults.len(), 3);
        assert!(faults.matched(&id(1)).is_empty());
        assert!(faults.matched(&id(2)).is_empty());
        assert_eq!(faults.matched(&id(3)), vec![3]);
    }
}
