//! The forger index of a slot: which validator of the round's forging list may forge at a time.

use heartwood_crypto::crypto::slots;

use crate::utils::round_calculator::{RoundScheme, RoundShape};

/// The forging slot of a time, as the reference's `calculateForgingInfo` gives it.
///
/// The indexes are the slot number modulo `activeValidators` with JavaScript's `%`, so they are
/// negative for a time before the network epoch, where no validator is scheduled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForgingInfo {
    /// The index of the validator that forges in the slot of the time.
    pub current_forger: i64,
    /// The index of the validator that forges in the next slot.
    pub next_forger: i64,
    /// The first second of the slot.
    pub block_timestamp: i64,
    /// Whether the time is in the first half of its slot, where forging is allowed.
    pub can_forge: bool,
}

/// The forging slot of `timestamp` (seconds since the network epoch) for a block at `height`.
///
/// The block time and the round length are those of height 1, so the height does not change the
/// result; it is taken because the reference's signature has it.
pub fn calculate_forging_info(
    timestamp: i64,
    _height: u32,
    milestones: &impl RoundShape,
) -> ForgingInfo {
    let slot = slots::slot_info(timestamp, milestones.block_time());
    let n = i64::try_from(milestones.active_validators())
        .unwrap_or(i64::MAX)
        .max(1);
    // `checked_rem` keeps the sign of the dividend, as JavaScript's `%` does; it fails only for a
    // divisor of 0 or −1, which `n` is not.
    let current_forger = slot.slot_number.checked_rem(n).unwrap_or(0);
    let next_forger = current_forger.saturating_add(1).checked_rem(n).unwrap_or(0);
    ForgingInfo {
        current_forger,
        next_forger,
        block_timestamp: slot.start_time,
        can_forge: slot.forging_status,
    }
}

/// The forging slot of `timestamp` under `scheme`: the same as [`calculate_forging_info`] by
/// height, and by slot the indexes are the position of the slot in its round,
/// `(slot - origin_slot) mod N`, with `N` = `activeValidators` of the first milestone entry
/// (`Milestones::seats`). The next forger is the index of the slot after, which is 0 at the end of
/// a round: no validator has a second slot in a round, so nothing wraps inside one.
///
/// `None` by slot when the slot is before the origin, does not fit a `u32` (a time before the
/// network epoch has a negative slot), the next slot would not fit, or `N` is 0.
pub fn calculate_forging_info_in(
    scheme: &RoundScheme,
    timestamp: i64,
    height: u32,
    milestones: &impl RoundShape,
) -> Option<ForgingInfo> {
    if matches!(scheme, RoundScheme::ByHeight) {
        return Some(calculate_forging_info(timestamp, height, milestones));
    }
    let slot = slots::slot_info(timestamp, milestones.block_time());
    let seats = u32::try_from(milestones.active_validators()).ok()?;
    let number = u32::try_from(slot.slot_number).ok()?;
    Some(ForgingInfo {
        current_forger: i64::from(scheme.producer_index(number, seats)?),
        next_forger: i64::from(scheme.producer_index(number.checked_add(1)?, seats)?),
        block_timestamp: slot.start_time,
        can_forge: slot.forging_status,
    })
}
