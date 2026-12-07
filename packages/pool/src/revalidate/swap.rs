//! The re-validation at a new tip of the swaps, both sides (group 4c): the maker's nonce and the
//! expiry, the taker's nonce and balances. A swap whose maker's nonce moved is evicted with
//! `offer_nonce_mismatch`, one past its expiry with `offer_expired`, one the maker can no longer
//! fund with `maker_insufficient_balance`, and one the taker can no longer pay with
//! `insufficient_balance` or `bad_nonce`. Each eviction frees the maker's reserved nonce at once.

use heartwood_crypto::transactions::TransactionId;

use super::dropped_with;
use crate::pool::Changes;

/// The refusal codes a moving tip gives a pooled swap.
pub const SWAP_CODES: [&str; 6] = [
    "offer_nonce_mismatch",
    "offer_expired",
    "maker_insufficient_balance",
    "insufficient_balance",
    "bad_nonce",
    "nonce_reserved",
];

/// The transactions `changes` (a clean-up at a new tip) evicted because a side of a swap moved.
pub fn swaps_dropped(changes: &Changes) -> Vec<TransactionId> {
    dropped_with(changes, &SWAP_CODES)
}
