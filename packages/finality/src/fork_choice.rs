//! The comparison of two tips (docs/finality.md section 7), the order of the claims a node fetches
//! first and the slot rule of the receipt flag. The branch replay before a comparison and demotion
//! are not here.
//!
//! Given the current tip `C` and a candidate tip `X` on another branch:
//!
//! 1. `X` is refused outright if its branch does not contain the local finalized block;
//! 2. otherwise the larger `MHP` is preferred;
//! 3. then the greater height;
//! 4. on a full tie `C` is kept, unless `C` was not received in its own slot and `X` was.
//!
//! A network that does not enforce finality skips step 2 ([`Mode::NotEnforced`]). There is no
//! block-id tie-break between a held tip and a candidate: [`TipView`] holds no id.

use std::cmp::Ordering;

use heartwood_crypto::blocks::BlockId;

/// Whether the network enforces finality: the comparison reads the `MHP` only where it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The network enforces finality: steps 1 to 4.
    Enforced,
    /// The network does not: step 2 is skipped (the height, then the receipt flag).
    NotEnforced,
}

/// What the comparison reads of a tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TipView {
    /// The `MHP` of the tip's header.
    pub max_height_prevoted: u32,
    /// The tip's height.
    pub height: u32,
    /// Whether the node received the tip in the tip's own slot: a node-local flag stored with each
    /// accepted block, never part of validity.
    pub received_in_slot: bool,
    /// Whether the tip's branch contains the node's finalized block.
    pub contains_finalized: bool,
}

/// The verdict of the comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preference {
    /// Keep the current tip.
    KeepCurrent,
    /// Take the candidate.
    TakeCandidate,
    /// The candidate's branch does not contain the local finalized block.
    RefuseConflictsWithFinality,
}

/// The comparison of section 7 of the current tip with a candidate, on a network that enforces
/// finality ([`prefer_in`] with [`Mode::Enforced`]).
pub fn prefer(current: &TipView, candidate: &TipView) -> Preference {
    prefer_in(Mode::Enforced, current, candidate)
}

/// The comparison of section 7 of the current tip with a candidate under `mode`.
pub fn prefer_in(mode: Mode, current: &TipView, candidate: &TipView) -> Preference {
    if !candidate.contains_finalized {
        return Preference::RefuseConflictsWithFinality;
    }
    let reads_mhp = mode == Mode::Enforced;
    let take = if reads_mhp && candidate.max_height_prevoted != current.max_height_prevoted {
        candidate.max_height_prevoted > current.max_height_prevoted
    } else if candidate.height != current.height {
        candidate.height > current.height
    } else {
        !current.received_in_slot && candidate.received_in_slot
    };
    if take {
        Preference::TakeCandidate
    } else {
        Preference::KeepCurrent
    }
}

/// Whether a block of the slot that starts at `slot_start` (seconds since the epoch) was received
/// in its own slot when the node received it at `received_at` (the node's clock, seconds since the
/// epoch): before the slot ends, `slot_start + block_time`. A block that arrived before its slot
/// started and was held for it counts as received in it.
pub fn received_in_slot(slot_start: u32, block_time: u32, received_at: u32) -> bool {
    received_at < slot_start.saturating_add(block_time.max(1))
}

/// The order in which claims of other tips are fetched, best first: a claim whose branch holds the
/// finalized block before one that does not, then the order of the comparison under `mode`, and
/// among claims the comparison cannot tell apart the lower tip id (bytewise) first. It orders the
/// fetches only; a fetched branch is compared with the current tip by [`prefer_in`], which reads no
/// id.
pub fn claim_order(mode: Mode, a: (&TipView, &BlockId), b: (&TipView, &BlockId)) -> Ordering {
    let ((x, x_id), (y, y_id)) = (a, b);
    let mhp = |view: &TipView| match mode {
        Mode::Enforced => view.max_height_prevoted,
        Mode::NotEnforced => 0,
    };
    (y.contains_finalized.cmp(&x.contains_finalized))
        .then(mhp(y).cmp(&mhp(x)))
        .then(y.height.cmp(&x.height))
        .then(y.received_in_slot.cmp(&x.received_in_slot))
        .then(x_id.as_bytes().cmp(y_id.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(mhp: u32, height: u32, in_slot: bool) -> TipView {
        TipView {
            max_height_prevoted: mhp,
            height,
            received_in_slot: in_slot,
            contains_finalized: true,
        }
    }

    #[test]
    fn a_branch_without_the_finalized_block_is_refused_whatever_it_offers() {
        let c = view(10, 100, false);
        let x = TipView {
            contains_finalized: false,
            ..view(99, 999, true)
        };
        assert_eq!(prefer(&c, &x), Preference::RefuseConflictsWithFinality);
    }

    #[test]
    fn the_larger_prevoted_height_wins_before_the_height() {
        assert_eq!(
            prefer(&view(10, 100, true), &view(11, 50, false)),
            Preference::TakeCandidate
        );
        assert_eq!(
            prefer(&view(11, 50, false), &view(10, 100, true)),
            Preference::KeepCurrent
        );
    }

    #[test]
    fn then_the_greater_height_and_the_slot_flag_only_on_a_full_tie() {
        assert_eq!(
            prefer(&view(10, 100, true), &view(10, 101, false)),
            Preference::TakeCandidate
        );
        assert_eq!(
            prefer(&view(10, 101, false), &view(10, 100, true)),
            Preference::KeepCurrent
        );
        assert_eq!(
            prefer(&view(10, 100, false), &view(10, 100, true)),
            Preference::TakeCandidate
        );
        assert_eq!(
            prefer(&view(10, 100, true), &view(10, 100, true)),
            Preference::KeepCurrent
        );
        assert_eq!(
            prefer(&view(10, 100, false), &view(10, 100, false)),
            Preference::KeepCurrent
        );
        assert_eq!(
            prefer(&view(10, 100, true), &view(10, 100, false)),
            Preference::KeepCurrent
        );
    }

    /// Antisymmetry over every view of a small range: the candidate beating the current tip and the
    /// current tip beating the candidate never hold together.
    #[test]
    fn the_comparison_is_antisymmetric() {
        let mut views = Vec::new();
        for mhp in 0..3 {
            for height in 0..3 {
                for in_slot in [false, true] {
                    views.push(view(mhp, height, in_slot));
                }
            }
        }
        for a in &views {
            for b in &views {
                let both = prefer(a, b) == Preference::TakeCandidate
                    && prefer(b, a) == Preference::TakeCandidate;
                assert!(!both, "{a:?} {b:?}");
            }
        }
    }

    #[test]
    fn prefer_in_reads_the_prevoted_height_only_where_finality_is_enforced() {
        let (c, x) = (view(10, 100, true), view(11, 50, false));
        assert_eq!(prefer_in(Mode::Enforced, &c, &x), Preference::TakeCandidate);
        assert_eq!(
            prefer_in(Mode::NotEnforced, &c, &x),
            Preference::KeepCurrent
        );
        assert_eq!(
            prefer_in(Mode::NotEnforced, &x, &c),
            Preference::TakeCandidate
        );
        // The finalized block is required in both forms.
        let lacking = TipView {
            contains_finalized: false,
            ..view(0, 999, true)
        };
        for mode in [Mode::Enforced, Mode::NotEnforced] {
            assert_eq!(
                prefer_in(mode, &c, &lacking),
                Preference::RefuseConflictsWithFinality
            );
        }
    }

    #[test]
    fn a_full_tie_with_equal_flags_keeps_the_current_tip_in_both_forms() {
        for mode in [Mode::Enforced, Mode::NotEnforced] {
            for flag in [false, true] {
                let (c, x) = (view(4, 9, flag), view(4, 9, flag));
                assert_eq!(prefer_in(mode, &c, &x), Preference::KeepCurrent);
            }
            assert_eq!(
                prefer_in(mode, &view(4, 9, false), &view(4, 9, true)),
                Preference::TakeCandidate
            );
        }
        // Without step 2 a different prevoted height is a tie too.
        assert_eq!(
            prefer_in(Mode::NotEnforced, &view(1, 9, true), &view(7, 9, true)),
            Preference::KeepCurrent
        );
    }

    #[test]
    fn a_block_counts_as_received_in_its_slot_only_before_its_slot_ends() {
        // The slot of 8 s that starts at 80 ends at 88.
        assert!(received_in_slot(80, 8, 70));
        assert!(received_in_slot(80, 8, 80));
        assert!(received_in_slot(80, 8, 87));
        assert!(!received_in_slot(80, 8, 88));
        assert!(!received_in_slot(80, 8, 500));
        // No overflow at the end of the clock.
        assert!(received_in_slot(u32::MAX, 8, u32::MAX - 1));
        assert!(!received_in_slot(u32::MAX, 8, u32::MAX));
    }

    #[test]
    fn claims_are_ordered_best_first_and_equal_claims_by_the_lower_tip_id() {
        let id = |b: u8| BlockId::from_bytes([b; 32]);
        let lacking = TipView {
            contains_finalized: false,
            ..view(99, 999, true)
        };
        let mut claims = [
            (view(3, 10, false), id(9)),
            (lacking, id(1)),
            (view(3, 10, false), id(2)),
            (view(4, 5, false), id(3)),
            (view(3, 12, false), id(4)),
            (view(3, 10, true), id(5)),
        ];
        claims.sort_by(|a, b| claim_order(Mode::Enforced, (&a.0, &a.1), (&b.0, &b.1)));
        let order: Vec<u8> = claims.iter().map(|(_, id)| id.as_bytes()[0]).collect();
        assert_eq!(order, vec![3, 4, 5, 2, 9, 1]);
        claims.sort_by(|a, b| claim_order(Mode::NotEnforced, (&a.0, &a.1), (&b.0, &b.1)));
        let order: Vec<u8> = claims.iter().map(|(_, id)| id.as_bytes()[0]).collect();
        assert_eq!(order, vec![4, 5, 2, 9, 3, 1]);
        // The first of the order is never a claim the comparison would keep the other over.
        for mode in [Mode::Enforced, Mode::NotEnforced] {
            for a in &claims {
                for b in &claims {
                    if claim_order(mode, (&a.0, &a.1), (&b.0, &b.1)) == Ordering::Less
                        && b.0.contains_finalized
                    {
                        assert_ne!(prefer_in(mode, &a.0, &b.0), Preference::TakeCandidate);
                    }
                }
            }
        }
    }
}
