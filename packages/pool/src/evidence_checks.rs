//! What the pool remembers of the evidence it judged: how many witness verifications it ran, and
//! the ids it recently refused for a witness that does not verify, so that a repeat costs none.
//!
//! A refusal is remembered only for the block it was judged for (its height and round): the keys
//! in force, the book of the penalties and the rounds are the same within it, so a repeat is
//! answered as it would be judged. A new block, a new round or a revert forgets all of them.
//!
//! It also counts, for each peer, the verifications that failed at the block, so that a peer
//! cannot make the pool verify without end (`EVIDENCE_CHECK_BUDGET`).

use std::collections::{BTreeMap, VecDeque};

use heartwood_crypto::transactions::TransactionId;

use crate::check_budgets::{EVIDENCE_CHECK_BUDGET, PeerCounts, Source};
use crate::errors::Refusal;

/// How many refused ids are kept; the oldest goes first.
const KEPT: usize = 1_024;

/// The witness verifications of the evidence the pool judged, and the recently refused ids.
#[derive(Debug, Default)]
pub(crate) struct EvidenceChecks {
    verified: u64,
    /// The block (height, round) the refusals were judged for.
    block: (u32, u32),
    refused: BTreeMap<TransactionId, Refusal>,
    order: VecDeque<TransactionId>,
    /// The verifications that failed for each peer at `block`. A revert does not clear them: they
    /// are the work a peer made the pool do, whatever the state is now.
    failed: PeerCounts,
    /// Whether refusals are kept at all (not for a throwaway).
    keep: bool,
}

impl EvidenceChecks {
    /// A record that keeps refusals.
    pub(crate) fn keeping() -> EvidenceChecks {
        EvidenceChecks {
            keep: true,
            ..EvidenceChecks::default()
        }
    }

    /// How many witness verifications ran.
    pub(crate) fn verified(&self) -> u64 {
        self.verified
    }

    /// A verification is about to run.
    pub(crate) fn count_verification(&mut self) {
        self.verified = self.verified.saturating_add(1);
    }

    /// The refusal kept for `id`, judged for the block at `height` in `round`.
    pub(crate) fn refusal(
        &mut self,
        id: &TransactionId,
        height: u32,
        round: u32,
    ) -> Option<Refusal> {
        self.at(height, round);
        self.refused.get(id).cloned()
    }

    /// Keep the refusal of `id`, judged for the block at `height` in `round`.
    pub(crate) fn remember(
        &mut self,
        id: TransactionId,
        refusal: Refusal,
        height: u32,
        round: u32,
    ) {
        if !self.keep {
            return;
        }
        self.at(height, round);
        if self.refused.insert(id, refusal).is_none() {
            self.order.push_back(id);
        }
        while self.order.len() > KEPT {
            if let Some(oldest) = self.order.pop_front() {
                self.refused.remove(&oldest);
            }
        }
    }

    /// Whether `source` has had its failed verifications for the block at `height` in `round`:
    /// its next evidence is not verified. The node's own evidence is never limited.
    pub(crate) fn budget_spent(&mut self, source: Source, height: u32, round: u32) -> bool {
        self.at(height, round);
        matches!(source, Source::Peer(peer) if self.failed.spent(&peer, EVIDENCE_CHECK_BUDGET))
    }

    /// A verification of evidence from `source` failed.
    pub(crate) fn charge(&mut self, source: Source) {
        if let Source::Peer(peer) = source {
            self.failed.add(peer);
        }
    }

    /// Forget every refusal: the state the evidence was judged on changed.
    pub(crate) fn forget(&mut self) {
        self.refused.clear();
        self.order.clear();
    }

    fn at(&mut self, height: u32, round: u32) {
        if self.block != (height, round) {
            self.forget();
            self.failed.clear();
            self.block = (height, round);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::PoolCode;

    fn id(n: u32) -> TransactionId {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&n.to_be_bytes());
        TransactionId(bytes)
    }

    fn refusal() -> Refusal {
        Refusal::new(PoolCode::Apply, "evidence_signature", "evidence_signature")
    }

    #[test]
    fn the_oldest_goes_first_and_a_new_block_forgets_all() {
        let mut checks = EvidenceChecks::keeping();
        for n in 0..=KEPT as u32 {
            checks.remember(id(n), refusal(), 5, 1);
        }
        assert_eq!(checks.refusal(&id(0), 5, 1), None);
        assert!(checks.refusal(&id(1), 5, 1).is_some());
        assert!(checks.refusal(&id(KEPT as u32), 5, 1).is_some());
        assert_eq!(checks.refused.len(), KEPT);
        assert_eq!(checks.refusal(&id(1), 5, 2), None, "a new round");
        checks.remember(id(1), refusal(), 5, 2);
        assert_eq!(checks.refusal(&id(1), 6, 2), None, "a new height");
        let mut throwaway = EvidenceChecks::default();
        throwaway.remember(id(1), refusal(), 5, 2);
        assert_eq!(throwaway.refusal(&id(1), 5, 2), None);
    }
}
