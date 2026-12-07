//! The re-validation of pooled transactions of the asset release at each new tip
//! (`docs/spec/assets.md` section 13): the time-locked ones as the slot moves (group 2d), the hash
//! time-locked claims and refunds as the finalized height moves (group 3b), and the swaps on both
//! sides (group 4c).
//!
//! The re-validation itself is the pool's clean-up: at every new tip it applies each sender's
//! queue, in nonce order, to the confirmed state under the new tip's context (the slots of
//! `SlotBounds`, the tip's finalized height) and evicts the first transaction that no longer
//! applies with its later ones, which cannot apply without it. [`crate::Changes::dropped`] names
//! each eviction's refusal code; one file here per milestone names the codes that its movement
//! causes and picks them out of a clean-up's changes.

use heartwood_crypto::transactions::TransactionId;

use crate::pool::Changes;

pub mod finality;
pub mod slot;
pub mod swap;

/// The evictions of `changes` whose code is one of `codes`.
fn dropped_with(changes: &Changes, codes: &[&str]) -> Vec<TransactionId> {
    changes
        .dropped
        .iter()
        .filter(|(_, code)| codes.contains(code))
        .map(|(id, _)| *id)
        .collect()
}
