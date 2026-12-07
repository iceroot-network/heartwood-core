//! How a chain counts its rounds, and the values of its own state that the processor reads for
//! it: the rules of the rounds at a height, the height at which the state's round was opened, and
//! the milestone values in force for a block.
//!
//! A chain is by height or by slot as a whole: the scheme is read from the milestone key
//! `finality.roundsBySlot` (`RoundScheme::in_force`) and a chain by slot has it in the entry at
//! height 1 (a fresh genesis); the switch of a running chain in place is not built and is refused
//! here. The round length is `Milestones::seats()`, the first entry's `activeValidators`, never a
//! later entry's.
//!
//! The milestone entries of a chain by slot take effect at the first block, at or after the
//! entry's height, that opens a round. That block depends on the slots that stayed empty, so it
//! cannot be found at load time: the height at which the round of the block was opened is a value
//! of the chain's state ([`round_opened_at`], a function of the round record and the tip, so it is
//! the same after a replay, a restart and a revert), and the values in force for a block are those
//! of the last entry at or below it ([`params_for_next`]). `Milestones::at` stays the answer by
//! height. The functions of the entries that need no state are in `heartwood_state::milestone_values`
//! and are re-exported here.

pub use crate::runtime::next_params;
use heartwood_crypto::blocks::BlockId;
use heartwood_crypto::{Milestones, Params};
use heartwood_state::finality::recovery::Crossing;
use heartwood_state::finality::stall::Pause;
use heartwood_state::milestone_values::params_after;
pub use heartwood_state::milestone_values::{
    opened_by_slot, params_after_tip, params_after_tip_at, params_at_round_start, params_at_tip,
    params_next_either, params_of_block, params_of_header, params_of_round, round_of_timestamp,
    round_rules, rounds_needed,
};
pub use heartwood_state::slot_rounds::opened_at;
use heartwood_state::slot_rounds::{RoundRules, slot_of};
use heartwood_state::{State, StateError};
use heartwood_transactions::pool_query::SlotBounds;

/// The ids of the chain at the anchors of the recovery records due at the round start of a block
/// after the tip of `state` whose slot starts at `timestamp`'s (`docs/finality.md` section 14.2):
/// `id_at` reads the id of the block at a height of the chain the block extends (`Ok(None)`: none
/// there). None on a chain whose milestone file names no record, and none where no record is due;
/// `id_at` is then not asked.
pub fn crossing_after_tip(
    rules: &RoundRules,
    state: &State,
    (height, timestamp, block_time): (u32, u32, u16),
    mut id_at: impl FnMut(u32) -> Result<Option<[u8; 32]>, String>,
) -> Result<Crossing, String> {
    let records = rules.recoveries();
    if records.is_empty() || !rules.is_by_slot() {
        return Ok(Crossing::none());
    }
    let slot = slot_of(timestamp, block_time).map_err(|error| error.to_string())?;
    let round = (rules.round_of_block(height, slot)).map_err(|error| error.to_string())?;
    Crossing::gather(records, state.round().number(), round, |at| {
        id_at(at).map(|id| id.map(BlockId::from_bytes))
    })
}

/// The height of the block that opened the round the state is in. By slot a round is opened by
/// its first block, which the state's round counts as the first of its blocks, so the height is
/// the tip's less the blocks counted in the round, plus one; the first round is opened by the
/// genesis block (height 1), which is counted in no round. By height a round starts after the
/// block that ends the one before it, so the question has no answer there and the answer is `None`.
pub fn round_opened_at(state: &State, rules: &RoundRules) -> Option<u32> {
    opened_at(state.round(), state.height(), rules)
}

/// The height that opened the round the state's tip is in on a chain by slot, and `None` by height
/// (where the entries take effect at fixed heights).
pub fn tip_opened_at(milestones: &Milestones, state: &State) -> Option<u32> {
    opened_by_slot(milestones, state.round(), state.height())
}

/// Fails closed on the derivation of [`round_opened_at`]: after the block at `height` opened a
/// round by slot, the height derived from the state's round record is that block's own height. A
/// difference means the blocks counted in the round no longer add up to the blocks it holds, which
/// would move the effective block of every milestone entry, so the node stops. By height it holds
/// trivially.
pub fn check_round_opening(
    state: &State,
    rules: &RoundRules,
    height: u32,
) -> Result<(), StateError> {
    if !rules.is_by_slot() || round_opened_at(state, rules) == Some(height) {
        return Ok(());
    }
    Err(StateError::Invariant(
        "the height that opened the round is not the height of its first block",
    ))
}

/// The milestone values in force for the block after the tip with timestamp `timestamp`. By height
/// they are `Milestones::at` the block's height. By slot they are the values of the round the
/// block is in: the entries at or below the height at which that round was opened, which is the
/// block's own height when its slot lies in a later round than the state's.
///
/// PROVISIONAL (the specification is silent): whether the block opens a round depends on its slot,
/// which depends on `blockTime`, which an entry may set. The slot is read with the `blockTime` of
/// the state's round, and a block that opens a round under an entry with another `blockTime` is
/// refused as `bad_slot` (its slot cannot be read: not built), a refusal of the block and not a
/// stop of the node. A slot with no round (past `u32`) is `bad_slot` too.
pub fn params_for_next<'a>(
    milestones: &'a Milestones,
    rules: &RoundRules,
    state: &State,
    timestamp: u32,
) -> Result<&'a Params, StateError> {
    params_after(milestones, rules, state.round(), state.height(), timestamp)
}

/// The pause of the stall rule for the block after the tip, judged with the round of the clock's
/// slot at `now` (seconds after the epoch; `docs/finality.md` section 13), and never with a round
/// before the tip's: the pool's admission and the collation of the block's candidates read it, as
/// they read the values of [`params_after_tip`]. [`Pause::Free`] on a chain that does not enforce
/// finality.
///
/// A block whose round start applies a recovery record is judged after it, free of the pause
/// (section 14.2). The view takes each due record's anchor as an ancestor of the tip: where one is
/// not, no block opens the round at all (it is refused `recovery_not_applicable`), so the pool's
/// view of the pause there is never read by a block.
pub fn pause_after_tip(milestones: &Milestones, state: &State, now: u32) -> Pause {
    let round = round_after_tip(milestones, state, now);
    let pause = state.pause_at(round);
    if pause == Pause::Free || round <= state.round().number() {
        return pause;
    }
    let height = state.height().saturating_add(1);
    let Ok(rules) = round_rules(milestones, height) else {
        return pause;
    };
    let records = rules.recoveries();
    if records.is_empty() {
        return pause;
    }
    let held = |at: u32| -> Result<Option<BlockId>, std::convert::Infallible> {
        let found = records.iter().find(|record| record.anchor_height() == at);
        Ok(found.map(heartwood_crypto::managers::Recovery::anchor_id))
    };
    let Ok(crossing) = Crossing::gather(records, state.round().number(), round, held);
    let params = params_of_round(milestones, height);
    match state.recovery_applies_at(&rules, &crossing, round, params) {
        Ok(true) => Pause::Free,
        _ => pause,
    }
}

/// The round of the block after the tip as the pool judges it: the round of the clock's slot at
/// `now`, never one before the tip's.
pub fn round_after_tip(milestones: &Milestones, state: &State, now: u32) -> u32 {
    let round = round_of_timestamp(milestones, now).unwrap_or(0);
    round.max(state.round().number())
}

/// The slots the pool judges the time-locked rules of the block after the tip at, the clock being
/// at `now` (`docs/spec/assets.md` section 10, `AC-PLAN` 5.5). Claims are judged at the tip's slot
/// plus 1, the earliest slot the next block can have. Transfers are judged, for admission and for
/// the relay's collation alike, at the highest slot a forger can sign for in the round of the
/// clock's slot, which is that round's last slot (the slot of the requesting link's validator in
/// the round is not known to the collation, so the fallback is the bound that is safe for every
/// validator): a transfer the collation would leave out is never admitted, so it cannot hold room
/// in the pool without being able to pay. On a chain whose rounds are by height both judge at the
/// clock's slot. `_collation` is kept for the callers that name the use; the bound is the same.
/// **PROVISIONAL (S-1).**
pub fn pool_slots(
    milestones: &Milestones,
    state: &State,
    now: u32,
    _collation: bool,
) -> SlotBounds {
    let params = params_after_tip(milestones, state.round(), state.height(), Some(now));
    let block_time = params.block_time.unwrap_or(0);
    let tip_slot = slot_of(state.tip().timestamp, block_time).unwrap_or(0);
    let clock_slot = slot_of(now, block_time).unwrap_or(0);
    let last_of_round = round_rules(milestones, state.height().saturating_add(1))
        .ok()
        .and_then(|rules| {
            let seats = u32::from(rules.seats());
            let round = rules.scheme().round_of_slot(clock_slot, seats)?;
            let next = rules
                .scheme()
                .first_slot_of_round(round.checked_add(1)?, seats)?;
            next.checked_sub(1)
        })
        .unwrap_or(clock_slot);
    SlotBounds::for_collation(tip_slot, last_of_round)
}
