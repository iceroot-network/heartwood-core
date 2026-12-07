//! The pool's view of the checks that read the slot (`TIME_LOCK_TRANSFER`, `TIME_LOCK_CLAIM`;
//! `docs/spec/assets.md` sections 10 and 13).
//!
//! A time-locked claim is judged at the earliest slot the next block can have: a later slot never
//! unlocks less. A time-locked transfer needs its unlock slots after the block's slot, so it is
//! judged at the slot the pool or the collation expects the block to have, never below that
//! earliest slot. [`SlotBounds`] holds the two; [`SlotBounds::context`] gives the context a
//! transaction is judged with, so the rules read `ctx.slot` as they do for a block.

use heartwood_crypto::transactions::types::Operation;
use heartwood_state::ApplyContext;

/// The slots the pool judges the time-locked rules at, one for each rule that reads the slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotBounds {
    /// The slot a `TIME_LOCK_CLAIM` is judged at: the tip's slot plus 1.
    pub claim: u32,
    /// The slot a `TIME_LOCK_TRANSFER` is judged at: never below `claim`.
    pub transfer: u32,
}

impl SlotBounds {
    /// The bounds for admission: claims at the tip's slot plus 1, transfers at the pool's clock
    /// slot, never below that.
    pub fn for_admission(tip_slot: u32, clock_slot: u32) -> SlotBounds {
        SlotBounds::new(tip_slot, clock_slot)
    }

    /// The bounds for the relay's collation: claims at the tip's slot plus 1, transfers at
    /// `transfer_slot`, the highest slot the requesting forger can sign for (the slot of its
    /// validator in the clock's round, else that round's last slot), never below that.
    pub fn for_collation(tip_slot: u32, transfer_slot: u32) -> SlotBounds {
        SlotBounds::new(tip_slot, transfer_slot)
    }

    fn new(tip_slot: u32, transfer_slot: u32) -> SlotBounds {
        let claim = tip_slot.saturating_add(1);
        SlotBounds {
            claim,
            transfer: transfer_slot.max(claim),
        }
    }

    /// The context `operation` is judged with: `ctx` with the slot of its rule. An operation that
    /// reads no slot is judged at the claim slot.
    pub fn context<'a>(&self, ctx: &ApplyContext<'a>, operation: &Operation) -> ApplyContext<'a> {
        let slot = match operation {
            Operation::TimeLockTransfer(_) => self.transfer,
            _ => self.claim,
        };
        ApplyContext { slot, ..*ctx }
    }
}
