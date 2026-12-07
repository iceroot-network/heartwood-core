//! The re-validation at a new tip of the time-locked transfers and claims, as the slot moves
//! (group 2d). A transfer whose unlock slot is no longer after the slot of the next block is
//! evicted with `unlock_not_in_future`; a claim is judged at the tip's slot plus 1, and one whose
//! entries are not yet unlocked is evicted with `time_lock_not_unlocked`.

use heartwood_crypto::transactions::TransactionId;

use super::dropped_with;
use crate::pool::Changes;

/// The refusal codes the moving slot gives a pooled time-locked transaction.
pub const SLOT_CODES: [&str; 2] = ["unlock_not_in_future", "time_lock_not_unlocked"];

/// The transactions `changes` (a clean-up at a new tip) evicted because the slot moved.
pub fn time_locks_dropped(changes: &Changes) -> Vec<TransactionId> {
    dropped_with(changes, &SLOT_CODES)
}
