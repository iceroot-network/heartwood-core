//! The milestone entry a block is built under on a chain that counts its rounds by slot.
//!
//! By slot an entry takes effect for a round, not for a height: the values in force for a block
//! are those of the last entry at or below the height that opened the block's round
//! (`docs/finality.md` section 3.3, `docs/spec/config.md`). The state crate's reader of that rule
//! is `params_of_round`; this crate links no state, so [`entry_of_round`] is the same read of the
//! same list (a test of the crate holds the two equal at every height of a file with several
//! entries).
//!
//! The height that opened the round is known to the relay's state and is not in the round answer.
//! The answer carries the round's number, the tip's height and the tip's slot, which bound it
//! ([`opener_bounds`]): the round's blocks have distinct slots from the round's first slot to the
//! tip's, so the opener is no further back than the number of those slots. Where the entry in
//! force is the same at both bounds the bounds are enough; where an entry begins between them the
//! forger reads the block that settles it (`forger_service`).

use heartwood_crypto::{Milestones, Params};

/// The milestone values of the entry that takes effect for a block of a round opened at height
/// `opened`: the last entry whose height is at or below it, the first entry when none is.
pub fn entry_of_round(milestones: &Milestones, opened: u32) -> &Params {
    let all = milestones.all();
    all.iter()
        .rev()
        .find(|params| params.height() <= opened)
        .or_else(|| all.first())
        .unwrap_or_else(|| milestones.at(1))
}

/// The lowest and the highest height that can have opened the round the tip is in, when that round
/// is not the first and the next block does not open a later one: `tip` is the tip's height,
/// `tip_slot` the slot of its block and `first_slot` the first slot of the round. The highest is
/// the tip itself. The lowest assumes every slot from the round's first to the tip's held a block
/// (a round's blocks are in distinct slots), and is never below 2: the genesis block, at height 1,
/// is in no round but the first. `None` when the tip's slot is before the round's first slot,
/// which no tip of the round has.
pub fn opener_bounds(tip: u32, tip_slot: u32, first_slot: u32) -> Option<(u32, u32)> {
    let behind = tip_slot.checked_sub(first_slot)?;
    let lowest = tip.saturating_sub(behind).max(2).min(tip);
    Some((lowest, tip))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_round_without_a_missed_slot_is_opened_at_a_height_the_bounds_give_exactly() {
        // The tip at height 9 in slot 12, in a round that began in slot 12: it opened the round.
        assert_eq!(opener_bounds(9, 12, 12), Some((9, 9)));
        // The tip at height 11 in slot 14, two slots after the round began: at most three blocks
        // in the round so far, so it opened at height 9 or later.
        assert_eq!(opener_bounds(11, 14, 12), Some((9, 11)));
    }

    #[test]
    fn the_lowest_opener_is_never_below_the_second_height_or_above_the_tip() {
        assert_eq!(opener_bounds(3, 100, 4), Some((2, 3)));
        assert_eq!(opener_bounds(2, 7, 0), Some((2, 2)));
        assert_eq!(opener_bounds(5, 9, 0), Some((2, 5)));
        assert_eq!(opener_bounds(5, 3, 4), None);
    }
}
