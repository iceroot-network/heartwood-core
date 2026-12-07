//! The milestone values of a chain for readers that hold no state: the rules of the rounds at a
//! height, the entry in force for a block of a round, and the entry in force at the tip, for the
//! block after it, and for a stored block.
//!
//! On a chain by slot a milestone entry takes effect at the first block, at or after the entry's
//! height, that opens a round (`docs/finality.md`). That block depends on the slots that stayed
//! empty, so it cannot be found at load time: the height that opened the round the chain is in is
//! a function of the round record and the tip ([`opened_at`]), and the values in force for a block
//! are those of the last entry at or below the height that opened its round. `Milestones::at` stays
//! the answer by height, and every function here gives it for a chain by height.

use heartwood_crypto::{Milestones, Params};
use heartwood_kernel::{RoundScheme, SlotOrigin};

use crate::errors::StateError;
use crate::refusal::Refusal;
use crate::round_state::RoundState;
use crate::slot_rounds::{RoundRules, opened_at, slot_of};

/// The rules of the rounds for the block at `height`: the scheme in force there, the round length
/// of the chain and the chain's recovery records. A chain whose switch to rounds by slot lies above height 1 is refused (the
/// in-place transition is not built).
pub fn round_rules(milestones: &Milestones, height: u32) -> Result<RoundRules, StateError> {
    let scheme = RoundScheme::in_force(milestones, height, SlotOrigin::FRESH_GENESIS);
    if matches!(scheme, RoundScheme::BySlot { .. }) {
        let first = RoundScheme::in_force(milestones, 1, SlotOrigin::FRESH_GENESIS);
        if !matches!(first, RoundScheme::BySlot { .. }) {
            return Err(StateError::Invariant(
                "rounds by slot start above height 1: the in-place switch is not built",
            ));
        }
    }
    Ok(RoundRules::new(scheme, milestones.seats())?
        .with_recoveries(milestones.recoveries().cloned()))
}

/// The milestone values of the entry that takes effect for a block of a round opened at `opened`:
/// the last entry whose height is at or below it.
pub fn params_of_round(milestones: &Milestones, opened: u32) -> &Params {
    let all = milestones.all();
    all.iter()
        .rev()
        .find(|params| params.height() <= opened)
        .or_else(|| all.first())
        .unwrap_or_else(|| milestones.at(1))
}

/// The milestone values in force for the block after the tip with timestamp `timestamp`, for the
/// round a chain with its tip at `tip` is in (a state or a view holds both). By height they are
/// `Milestones::at` the block's height. By slot they are the values of the round the block is in:
/// the entries at or below the height at which that round was opened, which is the block's own
/// height when its slot lies in a later round than the round's.
///
/// Whether the block opens a round depends on its slot,
/// which depends on `blockTime`, which an entry may set. The slot is read with the `blockTime` of
/// the round the chain is in, and a block that opens a round under an entry with another
/// `blockTime` is refused as `bad_slot` (its slot cannot be read: not built), a refusal of the
/// block and not a stop of the node. A slot with no round (past `u32`) is `bad_slot` too.
pub fn params_after<'a>(
    milestones: &'a Milestones,
    rules: &RoundRules,
    round: &RoundState,
    tip: u32,
    timestamp: u32,
) -> Result<&'a Params, StateError> {
    let height = tip.saturating_add(1);
    if !rules.is_by_slot() {
        return Ok(milestones.at(height));
    }
    let current = opened_at(round, tip, rules)
        .ok_or(StateError::Invariant("the round has no opening height"))?;
    let held = params_of_round(milestones, current);
    let block_time = held
        .block_time
        .ok_or(StateError::Invariant("blockTime is unset"))?;
    let number = rules.round_of_block(height, slot_of(timestamp, block_time)?)?;
    if number <= round.number() {
        return Ok(held);
    }
    let params = params_of_round(milestones, height);
    keep_block_time(held.block_time, params.block_time)?;
    Ok(params)
}

/// The height that opened the round of a tip at `tip` whose state is in `round`, on a chain by
/// slot, and `None` by height (where the entries take effect at fixed heights).
pub fn opened_by_slot(milestones: &Milestones, round: &RoundState, tip: u32) -> Option<u32> {
    let rules = round_rules(milestones, tip.saturating_add(1)).ok()?;
    opened_at(round, tip, &rules)
}

/// The values of the round a chain by slot is in, or `None` by height.
fn held_by_slot<'a>(
    milestones: &'a Milestones,
    round: &RoundState,
    tip: u32,
) -> Option<&'a Params> {
    let opened = opened_by_slot(milestones, round, tip)?;
    Some(params_of_round(milestones, opened))
}

/// The milestone values in force for the block at the tip of a chain, for a reader that holds the
/// round and the tip and no block (a committed view). By height they are `Milestones::at` the tip's
/// height; by slot those of the round the tip is in, which the height that opened the round decides
/// (the effective height of the entries), not the tip's own height.
pub fn params_at_tip<'a>(milestones: &'a Milestones, round: &RoundState, tip: u32) -> &'a Params {
    held_by_slot(milestones, round, tip).unwrap_or_else(|| milestones.at(tip))
}

/// The milestone values in force for the block after the tip, for a reader that holds the round and
/// the tip and no block. By height they are `Milestones::at` the next height. By slot, with the
/// `timestamp` the block will carry (the clock's reading for a reader that looks ahead) they are
/// those [`params_after`] gives, and without one, or when it gives none, those of the round the
/// tip is in: a block that opens a round under another entry is not foreseen.
pub fn params_after_tip<'a>(
    milestones: &'a Milestones,
    round: &RoundState,
    tip: u32,
    timestamp: Option<u32>,
) -> &'a Params {
    let by_height = || milestones.at(tip.saturating_add(1));
    let Some(held) = held_by_slot(milestones, round, tip) else {
        return by_height();
    };
    let ahead = timestamp.and_then(|timestamp| {
        let rules = round_rules(milestones, tip.saturating_add(1)).ok()?;
        params_after(milestones, &rules, round, tip, timestamp).ok()
    });
    ahead.unwrap_or(held)
}

/// [`params_after_tip`] for a reader with a wall clock: `now_ms` is the clock's reading in
/// milliseconds since the Unix epoch and `epoch_seconds` the network's epoch.
pub fn params_after_tip_at<'a>(
    milestones: &'a Milestones,
    round: &RoundState,
    tip: u32,
    now_ms: i64,
    epoch_seconds: i64,
) -> &'a Params {
    let seconds = now_ms.div_euclid(1000).saturating_sub(epoch_seconds).max(0);
    params_after_tip(milestones, round, tip, u32::try_from(seconds).ok())
}

/// The two sets of values a block after the tip can be under when its slot is not known: those of
/// the round the tip is in, and those of the round the block would open. By height both are the
/// values of the next height.
pub fn params_next_either<'a>(
    milestones: &'a Milestones,
    round: &RoundState,
    tip: u32,
) -> [&'a Params; 2] {
    let next = tip.saturating_add(1);
    match held_by_slot(milestones, round, tip) {
        Some(held) => [held, params_of_round(milestones, next)],
        None => [milestones.at(next); 2],
    }
}

/// The milestone values a block with the height `height` and the timestamp `timestamp` is judged
/// under, for a reader that holds the round and the tip. By height those of its height. By slot
/// only the block after the tip can be placed (its round is its slot's); for any other height the
/// answer is `None`, and the reader takes what holds for every block that could have the height.
pub fn params_of_header<'a>(
    milestones: &'a Milestones,
    round: &RoundState,
    tip: u32,
    height: u32,
    timestamp: u32,
) -> Option<&'a Params> {
    match held_by_slot(milestones, round, tip) {
        None => Some(milestones.at(height)),
        Some(_) if height == tip.saturating_add(1) => {
            Some(params_after_tip(milestones, round, tip, Some(timestamp)))
        }
        Some(_) => None,
    }
}

/// The round of a block with `timestamp` on a chain by slot: the round its slot is in, whatever
/// blocks the rounds before it held. `None` by height, or when the slot has no round.
pub fn round_of_timestamp(milestones: &Milestones, timestamp: u32) -> Option<u32> {
    let rules = round_rules(milestones, 1)
        .ok()
        .filter(RoundRules::is_by_slot)?;
    let slot = slot_of(timestamp, milestones.at(1).block_time?).ok()?;
    rules.scheme().round_of_slot(slot, u32::from(rules.seats()))
}

/// The milestone values in force for the stored block at `height`, for a reader of history.
/// `round_at(h)` gives the round of the stored block at height `h` ([`round_of_timestamp`] of its
/// timestamp), or `None` when that block cannot be read, and then the answer is `None` too. By
/// height the answer is `Milestones::at(height)` and `round_at` is not asked. By slot an entry
/// above height 1 is in force for the block when the block's round opened at or after the entry's
/// height, which holds exactly when the block before the entry's height is in an earlier round than
/// the block; a chain whose entries all lie at height 1 asks nothing.
pub fn params_of_block(
    milestones: &Milestones,
    height: u32,
    mut round_at: impl FnMut(u32) -> Option<u32>,
) -> Option<&Params> {
    let by_slot = round_rules(milestones, height).is_ok_and(|rules| rules.is_by_slot());
    if !by_slot {
        return Some(milestones.at(height));
    }
    let mut own = None;
    for params in milestones.all().iter().rev() {
        let first = params.height();
        if first <= 1 {
            return Some(params);
        }
        if first > height {
            continue;
        }
        let own = match own {
            Some(round) => round,
            None => *own.insert(round_at(height)?),
        };
        if round_at(first.saturating_sub(1))? < own {
            return Some(params);
        }
    }
    milestones.all().first()
}

/// The heights whose rounds [`params_of_block`] may ask for the block at `height`: the block itself
/// and the block before each entry above height 1 that lies at or below it. Empty by height, and
/// for a chain whose entries all lie at height 1.
pub fn rounds_needed(milestones: &Milestones, height: u32) -> Vec<u32> {
    let by_slot = round_rules(milestones, height).is_ok_and(|rules| rules.is_by_slot());
    let before = milestones
        .all()
        .iter()
        .map(Params::height)
        .filter(|first| *first > 1 && *first <= height)
        .map(|first| first.saturating_sub(1));
    let wanted: Vec<u32> = before.collect();
    if by_slot && !wanted.is_empty() {
        let mut all = wanted;
        all.push(height);
        all
    } else {
        Vec::new()
    }
}

/// The block time may not change between the round a chain by slot is in and the round a block
/// opens: the block's slot is read with the block time of the round it is in, so a block that took
/// another block time would be read under two. The loader refuses a file by slot whose entries
/// change the block time (`block_time_changed`, its own test); this is the processor's defence if
/// such a file ever got through: the block is refused as a slot.
fn keep_block_time(held: Option<u16>, taken: Option<u16>) -> Result<(), StateError> {
    if held == taken {
        Ok(())
    } else {
        Err(StateError::Refused(Refusal::BadSlot))
    }
}

/// The milestone values of the block at `height` that has just opened a round: by height the
/// values at its height, by slot the entries at or below the height of the block itself, which
/// opened the round.
pub fn params_at_round_start(milestones: &Milestones, height: u32) -> &Params {
    match round_rules(milestones, height) {
        Ok(rules) if rules.is_by_slot() => params_of_round(milestones, height),
        _ => milestones.at(height),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_time_that_differs_between_the_rounds_is_refused_as_a_slot() {
        assert!(matches!(
            keep_block_time(Some(8), Some(4)),
            Err(StateError::Refused(Refusal::BadSlot))
        ));
        assert!(matches!(
            keep_block_time(Some(8), None),
            Err(StateError::Refused(Refusal::BadSlot))
        ));
        assert!(keep_block_time(Some(8), Some(8)).is_ok());
    }
}
