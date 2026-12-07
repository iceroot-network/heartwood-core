//! The reservation of an account's next nonce by a pending swap or a pending name claim
//! (`docs/spec/assets.md` section 13): a swap reserves its maker's next nonce, `maker_nonce + 1`,
//! and a name claim reserves its holder's. A second claim on the reserved nonce is refused
//! (`nonce_reserved`), a swap for the same offer with a higher fee replaces the reserved swap, the
//! maker's own transaction evicts the swap (the maker's cancellation always wins), and a taker that
//! invalidates its swap frees the reservation at once, because the reservation follows the held
//! transactions: `crate::index::Index` holds one and updates it as it holds and releases them.

use std::collections::BTreeMap;

use heartwood_crypto::transactions::TransactionId;

/// What reserves an account's next nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservedFor {
    /// A pending swap of the offer `offer`, with the fee it pays.
    Swap {
        /// The offer's id.
        offer: [u8; 32],
        /// The swap's fee.
        fee: u128,
    },
    /// A pending name claim for the holder.
    NameClaim,
}

/// One reservation: the pending transaction that holds it and what it holds it for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reserved {
    /// The pending transaction.
    pub by: TransactionId,
    /// Why.
    pub kind: ReservedFor,
}

/// What a swap for `offer` finds on its maker's account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapVerdict {
    /// Nothing reserves the maker's next nonce.
    Free,
    /// A swap for the same offer holds it with a lower fee: the new swap replaces it.
    Replaces(TransactionId),
    /// Another swap, a swap for another offer, a swap for the same offer at the same or a higher
    /// fee, or a name claim holds it: the swap is refused with `nonce_reserved`.
    Refused(Reserved),
}

/// The nonces that pending swaps and name claims reserve, by account.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NonceReservation {
    by_account: BTreeMap<[u8; 32], Reserved>,
}

impl NonceReservation {
    /// Reserve the next nonce of `account` for `reserved`. An account holds one reservation: when
    /// it is already held the call changes nothing and answers the holder.
    pub fn reserve(&mut self, account: &[u8; 32], reserved: Reserved) -> Result<(), Reserved> {
        match self.by_account.get(account) {
            Some(held) => Err(*held),
            None => {
                self.by_account.insert(*account, reserved);
                Ok(())
            }
        }
    }

    /// Free the reservation of `account`.
    pub fn release(&mut self, account: &[u8; 32]) -> Option<Reserved> {
        self.by_account.remove(account)
    }

    /// Free every reservation the pending transaction `by` holds.
    pub fn release_by(&mut self, by: &TransactionId) {
        self.by_account.retain(|_, held| held.by != *by);
    }

    /// What reserves the next nonce of `account`.
    pub fn reserved(&self, account: &[u8; 32]) -> Option<&Reserved> {
        self.by_account.get(account)
    }

    /// The pending transaction that reserves the next nonce of `account`, if any.
    pub fn reserved_by(&self, account: &[u8; 32]) -> Option<TransactionId> {
        self.reserved(account).map(|held| held.by)
    }

    /// The pending swap that reserves the next nonce of `account`, if a swap (and not a name
    /// claim) holds it.
    pub fn swap_on(&self, account: &[u8; 32]) -> Option<TransactionId> {
        match self.reserved(account) {
            Some(Reserved {
                by,
                kind: ReservedFor::Swap { .. },
            }) => Some(*by),
            _ => None,
        }
    }

    /// What a swap for `offer` paying `fee` finds on its maker's account.
    pub fn judge_swap(&self, maker: &[u8; 32], offer: &[u8; 32], fee: u128) -> SwapVerdict {
        match self.reserved(maker) {
            None => SwapVerdict::Free,
            Some(Reserved {
                by,
                kind:
                    ReservedFor::Swap {
                        offer: held,
                        fee: lower,
                    },
            }) if held == offer && fee > *lower => SwapVerdict::Replaces(*by),
            Some(held) => SwapVerdict::Refused(*held),
        }
    }

    /// The reservations held, for a test or a view.
    pub fn len(&self) -> usize {
        self.by_account.len()
    }

    /// Whether nothing is reserved.
    pub fn is_empty(&self) -> bool {
        self.by_account.is_empty()
    }

    /// Free every reservation.
    pub fn clear(&mut self) {
        self.by_account.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> TransactionId {
        TransactionId([byte; 32])
    }

    fn swap(by: u8, offer: u8, fee: u128) -> Reserved {
        Reserved {
            by: id(by),
            kind: ReservedFor::Swap {
                offer: [offer; 32],
                fee,
            },
        }
    }

    #[test]
    fn an_account_holds_one_reservation_until_it_is_released() {
        let mut map = NonceReservation::default();
        let maker = [1; 32];
        assert!(map.is_empty());
        assert_eq!(map.reserve(&maker, swap(1, 9, 10)), Ok(()));
        assert_eq!(map.reserve(&maker, swap(2, 8, 10)), Err(swap(1, 9, 10)));
        assert_eq!(map.reserved_by(&maker), Some(id(1)));
        assert_eq!(map.len(), 1);
        assert_eq!(map.release(&maker), Some(swap(1, 9, 10)));
        assert_eq!(map.reserved_by(&maker), None);
        assert_eq!(map.reserve(&maker, swap(2, 8, 10)), Ok(()));
    }

    #[test]
    fn a_swap_for_the_same_offer_replaces_only_at_a_higher_fee() {
        let mut map = NonceReservation::default();
        let maker = [1; 32];
        map.reserve(&maker, swap(1, 9, 10)).unwrap();
        assert_eq!(
            map.judge_swap(&maker, &[9; 32], 11),
            SwapVerdict::Replaces(id(1))
        );
        assert_eq!(
            map.judge_swap(&maker, &[9; 32], 10),
            SwapVerdict::Refused(swap(1, 9, 10))
        );
        assert_eq!(
            map.judge_swap(&maker, &[8; 32], 99),
            SwapVerdict::Refused(swap(1, 9, 10))
        );
        assert_eq!(map.judge_swap(&[2; 32], &[9; 32], 1), SwapVerdict::Free);
    }

    #[test]
    fn a_name_claim_reserves_like_a_swap_and_is_never_replaced() {
        let mut map = NonceReservation::default();
        let holder = [3; 32];
        let claim = Reserved {
            by: id(7),
            kind: ReservedFor::NameClaim,
        };
        map.reserve(&holder, claim).unwrap();
        assert_eq!(
            map.judge_swap(&holder, &[1; 32], u128::MAX),
            SwapVerdict::Refused(claim)
        );
        map.release_by(&id(7));
        assert!(map.is_empty());
    }
}
