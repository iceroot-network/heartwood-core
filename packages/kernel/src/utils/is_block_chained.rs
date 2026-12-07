//! Whether a block chains onto the one before it: it names the previous block's id, its height is
//! one more, and its slot is later.

use heartwood_crypto::crypto::slots;

use crate::errors::NotChained;
use crate::utils::round_calculator::RoundShape;

/// What chaining reads of a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainLink {
    /// The block's id.
    pub id: [u8; 32],
    /// The id of the block it follows.
    pub previous_block: [u8; 32],
    /// The height.
    pub height: u32,
    /// Seconds since the network epoch.
    pub timestamp: u32,
}

/// Whether `next` chains onto `previous`; the first check that fails is the error.
pub fn is_block_chained(
    previous: &ChainLink,
    next: &ChainLink,
    milestones: &impl RoundShape,
) -> Result<(), NotChained> {
    if next.previous_block != previous.id {
        return Err(NotChained::PreviousBlock);
    }
    if previous.height.checked_add(1) != Some(next.height) {
        return Err(NotChained::HeightNotPlusOne);
    }
    let block_time = milestones.block_time();
    let previous_slot = slots::slot_number(i64::from(previous.timestamp), block_time);
    let next_slot = slots::slot_number(i64::from(next.timestamp), block_time);
    if previous_slot < next_slot {
        Ok(())
    } else {
        Err(NotChained::SlotNotAfterPrevious {
            previous: previous_slot,
            next: next_slot,
        })
    }
}
