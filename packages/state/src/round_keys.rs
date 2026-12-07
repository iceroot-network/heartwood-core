//! The per-round key table and the seated rank (`FIN-PLAN` sections 3.2 and 5.3, group 1.2).
//!
//! From the finality release a round's record names, for each seated validator, the consensus key
//! registered for it at the round start, so that inside one round every validator has exactly one
//! consensus key and a header at height `h` is verified against the key in the table of `h`'s
//! round. This module holds the shapes only: the values are filled at each round start and
//! compared with the headers by the group that owns the rule. Nothing in the state reads it yet.
//!
//! PROVISIONAL (where the types live): `FIN-PLAN` section 5.2 declares `Seat` and `SeatedSet` in
//! `heartwood-finality`, which does not exist before the next milestone's step 0. The state
//! carries the key table's types here, as [`SeatedKey`] and [`RoundKeyTable`], and the finality
//! crate takes them over when it exists.

use heartwood_primitives::{Address, KeyId};

use crate::errors::StateError;

/// A seat of a round: the validator account that holds it and the consensus key registered for it
/// at the round start (`FIN-PLAN` section 5.2, `Seat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeatedKey {
    /// The validator's account.
    pub validator: Address,
    /// The id of the validator's consensus key in force for the round.
    pub consensus_key: KeyId,
}

/// The consensus key of every seated validator of one round, sorted bytewise by validator account
/// (`FIN-PLAN` section 5.2: "sorted bytewise by validator"), with no validator twice. Its length
/// is the round's number of seats (53 on the networks of the plan).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundKeyTable {
    round: u32,
    keys: Vec<SeatedKey>,
}

impl RoundKeyTable {
    /// The table of `round` for these seats, in any order. A validator that appears twice, or a
    /// consensus key that two seats hold, is not a table. The number of seats is not bounded
    /// here: it is the round's `activeValidators`, which the caller holds. The caller guarantees
    /// `1..=53` seats and a `round` of 1 or more (rounds start at 1, `docs/finality.md` section
    /// 3.1); this shape builds the table of any count, the empty one included.
    pub fn from_seats(round: u32, mut keys: Vec<SeatedKey>) -> Result<RoundKeyTable, StateError> {
        keys.sort_by_key(|seat| seat.validator);
        if keys.windows(2).any(|pair| match pair {
            [a, b] => a.validator == b.validator,
            _ => false,
        }) {
            return Err(StateError::Invariant("a validator is seated twice"));
        }
        // A key belongs to one account for ever (the key index), so two seats never share one.
        let mut ids: Vec<KeyId> = keys.iter().map(|seat| seat.consensus_key).collect();
        ids.sort_unstable();
        if ids.windows(2).any(|pair| match pair {
            [a, b] => a == b,
            _ => false,
        }) {
            return Err(StateError::Invariant("a consensus key is seated twice"));
        }
        Ok(RoundKeyTable { round, keys })
    }

    /// The round the table belongs to.
    pub fn round(&self) -> u32 {
        self.round
    }

    /// The seats, ascending by validator account.
    pub fn seats(&self) -> &[SeatedKey] {
        &self.keys
    }

    /// The number of seats.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether the table has no seat.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The key ids of the seats in the order of `order`, which is the round's forging order: entry
    /// `position` is the key of `order[position]`, the way the store keeps the table (one row per
    /// seat, by position). `None` when `order` does not name exactly the validators of the table.
    pub fn in_order(&self, order: &[Address]) -> Option<Vec<KeyId>> {
        if order.len() != self.keys.len() {
            return None;
        }
        order
            .iter()
            .map(|validator| self.key_of(validator))
            .collect()
    }

    /// The consensus key id of `validator` in this round; `None` when it holds no seat.
    pub fn key_of(&self, validator: &Address) -> Option<KeyId> {
        let index = self
            .keys
            .binary_search_by_key(validator, |seat| seat.validator)
            .ok()?;
        self.keys.get(index).map(|seat| seat.consensus_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seat(validator: u8, key: u8) -> SeatedKey {
        SeatedKey {
            validator: Address::from_bytes([validator; 32]),
            consensus_key: KeyId([key; 32]),
        }
    }

    #[test]
    fn the_table_is_sorted_by_validator_and_answers_by_account() {
        let table = RoundKeyTable::from_seats(4, vec![seat(9, 1), seat(2, 2), seat(5, 3)])
            .expect("a table");
        assert_eq!(table.round(), 4);
        assert_eq!(table.len(), 3);
        assert!(!table.is_empty());
        let order: Vec<_> = table.seats().iter().map(|s| s.validator).collect();
        assert_eq!(order, [2, 5, 9].map(|byte| Address::from_bytes([byte; 32])));
        assert_eq!(
            table.key_of(&Address::from_bytes([5; 32])),
            Some(KeyId([3; 32]))
        );
        assert_eq!(table.key_of(&Address::from_bytes([6; 32])), None);
    }

    /// Accounts that differ only in their last byte are ordered by that byte: the order is the
    /// bytewise order of the account, not an order of some other part of it.
    #[test]
    fn accounts_that_differ_in_the_last_byte_are_sorted_bytewise() {
        let account = |last: u8| {
            let mut bytes = [0u8; 32];
            bytes[31] = last;
            Address::from_bytes(bytes)
        };
        let seat_of = |last: u8, key: u8| SeatedKey {
            validator: account(last),
            consensus_key: KeyId([key; 32]),
        };
        let table =
            RoundKeyTable::from_seats(2, vec![seat_of(9, 1), seat_of(2, 2), seat_of(200, 3)])
                .expect("a table");
        let order: Vec<_> = table.seats().iter().map(|s| s.validator).collect();
        assert_eq!(order, vec![account(2), account(9), account(200)]);
        assert_eq!(table.key_of(&account(200)), Some(KeyId([3; 32])));
    }

    #[test]
    fn a_validator_seated_twice_is_not_a_table() {
        let error = RoundKeyTable::from_seats(1, vec![seat(3, 1), seat(3, 2)]).expect_err("twice");
        assert_eq!(error, StateError::Invariant("a validator is seated twice"));
    }

    #[test]
    fn a_key_held_by_two_seats_is_not_a_table() {
        let error = RoundKeyTable::from_seats(1, vec![seat(3, 1), seat(4, 1)]).expect_err("shared");
        assert_eq!(
            error,
            StateError::Invariant("a consensus key is seated twice")
        );
    }

    /// The store keeps a table by position in the forging order: entry `position` is the key of
    /// the validator at that position, whatever the table's own order.
    #[test]
    fn the_keys_of_a_table_follow_the_forging_order() {
        let table = RoundKeyTable::from_seats(7, vec![seat(2, 0xA2), seat(9, 0xA9), seat(5, 0xA5)])
            .expect("a table");
        let account = |byte: u8| Address::from_bytes([byte; 32]);
        assert_eq!(
            table.in_order(&[account(9), account(2), account(5)]),
            Some(vec![
                KeyId([0xA9; 32]),
                KeyId([0xA2; 32]),
                KeyId([0xA5; 32])
            ])
        );
        // An order that does not name the validators of the table is no order of it.
        assert_eq!(table.in_order(&[account(9), account(2), account(6)]), None);
        assert_eq!(table.in_order(&[account(9), account(2)]), None);
    }

    #[test]
    fn an_empty_table_has_no_keys() {
        let table = RoundKeyTable::from_seats(1, Vec::new()).expect("a table");
        assert!(table.is_empty());
        assert_eq!(table.key_of(&Address::ZERO), None);
    }
}
