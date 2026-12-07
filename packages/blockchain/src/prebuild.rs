//! The candidate list of the next block, built ahead of the forger's request.
//!
//! After a commit, when a forger is linked, the node thread collates the pool for the block after
//! the tip and keeps the list. A request for the same candidates (validated, nothing excluded)
//! while the tip and the pool are what they were when the list was built is answered from it.
//! The list is keyed by the tip's id, by a revision of the pool that the thread bumps at every
//! call that changed what the pool holds, by the entry of the milestones the list was built
//! under (on a chain by slot the entry in force for the next block moves with the clock, the tip
//! unchanged), by the pause of the stall rule it was built under (which moves with the clock
//! too) and by the round of the next block it was judged for (on a chain that enforces finality
//! the keys an `EVIDENCE` is judged under move with that round: a list judged for one round is not
//! served after a round with no block) and by the slot the time-locked transfers were judged at (on
//! a chain whose rounds are by height that is the clock's slot, which moves with no new block); a
//! request that excludes transactions is never served from it.

use heartwood_crypto::blocks::BlockId;
use heartwood_state::finality::stall::Pause;

use crate::node::Candidates;

/// A candidate list and what it was built for.
#[derive(Debug, Clone)]
pub(crate) struct Prebuilt {
    tip: BlockId,
    revision: u64,
    entry: u32,
    pause: Pause,
    round: u32,
    slot: u32,
    candidates: Candidates,
}

impl Prebuilt {
    /// The list `candidates` built at the tip `tip` with the pool at `revision`, under the
    /// milestone entry whose height is `entry` and the pause `pause`, for a next block in `round`.
    pub(crate) fn new(
        tip: BlockId,
        revision: u64,
        (entry, pause, round, slot): (u32, Pause, u32, u32),
        candidates: Candidates,
    ) -> Prebuilt {
        Prebuilt {
            tip,
            revision,
            entry,
            pause,
            round,
            slot,
            candidates,
        }
    }

    /// The list, when it was built for this tip, this pool, this entry, this pause and this round.
    pub(crate) fn serving(
        &self,
        tip: &BlockId,
        revision: u64,
        (entry, pause, round, slot): (u32, Pause, u32, u32),
    ) -> Option<&Candidates> {
        (self.tip == *tip
            && self.revision == revision
            && self.entry == entry
            && self.pause == pause
            && self.round == round
            && self.slot == slot)
            .then_some(&self.candidates)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_is_served_only_for_the_tip_and_the_pool_it_was_built_for() {
        let tip = BlockId::from_bytes([1; 32]);
        let free = Pause::Free;
        let built = Prebuilt::new(tip, 4, (1, free, 2, 5), vec![vec![1, 2, 3]]);
        assert_eq!(
            built.serving(&tip, 4, (1, free, 2, 5)),
            Some(&vec![vec![1, 2, 3]])
        );
        assert!(built.serving(&tip, 5, (1, free, 2, 5)).is_none());
        assert!(built.serving(&tip, 4, (9, free, 2, 5)).is_none());
        assert!(
            built
                .serving(&BlockId::from_bytes([2; 32]), 4, (1, free, 2, 5))
                .is_none()
        );
        // A list built without the pause is not served for a paused block, nor the other way.
        assert!(built.serving(&tip, 4, (1, Pause::Paused, 2, 5)).is_none());
        let paused = Prebuilt::new(tip, 4, (1, Pause::Paused, 2, 5), Vec::new());
        assert!(paused.serving(&tip, 4, (1, free, 2, 5)).is_none());
        // A list judged for a block of one round is not served for a block of the next.
        assert!(built.serving(&tip, 4, (1, free, 3, 5)).is_none());
        // A list judged at one slot is not served for a collation at another: a chain by height
        // judges the time-locked transfers at the clock's slot, which moves with no new block.
        assert!(built.serving(&tip, 4, (1, free, 2, 6)).is_none());
        assert!(built.serving(&tip, 4, (1, free, 2, 4)).is_none());
        assert!(built.serving(&tip, 4, (1, free, 2, 5)).is_some());
    }
}
