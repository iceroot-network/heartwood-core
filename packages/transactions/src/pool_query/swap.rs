//! The pool's view of the checks that read the maker's nonce and the taker's side (`SWAP`;
//! `docs/spec/assets.md` sections 11 and 13).
//!
//! The rule is the handler's: the maker's nonce, the expiry, the key binding, the offer's
//! uniqueness and the taker's balances. What the pool adds on top, the reservation of the maker's
//! next nonce, is the pool's own (`heartwood_pool::NonceReservation`).

use heartwood_crypto::transactions::types::Operation;
/// The maker of a swap: the account whose offer it takes and whose next nonce it reserves.
pub fn maker_of(operation: &Operation) -> Option<[u8; 32]> {
    match operation {
        Operation::Swap(swap) => Some(*swap.offer().maker().as_bytes()),
        _ => None,
    }
}

/// The id of the offer a swap takes, as the pool tells a replacement from another swap.
pub fn offer_id_of(operation: &Operation) -> Option<[u8; 32]> {
    match operation {
        Operation::Swap(swap) => Some(*swap.offer().id().as_bytes()),
        _ => None,
    }
}
