//! The re-validation at a new tip of the hash time-locked claims and refunds, as the finalized
//! height moves (group 3b). A claim is valid in a block above the expiry height while the expiry
//! is not yet final, so a claim whose expiry became final is evicted with `htlc_expired`; a refund
//! is valid once the expiry is final, so one that was refused as `htlc_not_expired` is admitted
//! when the pool is asked again and one whose lock another transaction closed is evicted with
//! `escrow_entry_not_found`.

use heartwood_crypto::transactions::TransactionId;

use super::dropped_with;
use crate::pool::Changes;

/// The refusal codes the moving finalized height gives a pooled hash time-locked transaction.
pub const FINALITY_CODES: [&str; 3] =
    ["htlc_expired", "htlc_not_expired", "escrow_entry_not_found"];

/// The transactions `changes` (a clean-up at a new tip) evicted because the finalized height moved
/// or a lock was closed.
pub fn htlcs_dropped(changes: &Changes) -> Vec<TransactionId> {
    dropped_with(changes, &FINALITY_CODES)
}
