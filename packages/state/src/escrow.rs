//! The escrow of the asset release (`docs/spec/assets.md` section 9.3): the open time-locked and
//! hash time-locked entries and the total held per asset.
//!
//! The escrow is one map from escrow id to entry and one map of per-asset totals. Opening an entry
//! raises its asset's total by the entry's amount and closing it lowers the total by the same amount;
//! an asset with no open entry has no total. The units of an open entry are in no balance, so they
//! carry no vote weight; they are hosted all the same (`assets.md` 9.2), which the supply check reads
//! through [`Escrow::total`].

use std::collections::BTreeMap;

use heartwood_crypto::assets::EscrowId;
use heartwood_primitives::{Address, AssetId};

use crate::errors::StateError;
use crate::undo::set_or_remove;

/// The kind of an escrow entry, with what releases it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscrowKind {
    /// A time-locked entry, claimable from its unlock slot.
    TimeLock {
        /// The first slot at which the recipient may claim it.
        unlock_slot: u32,
    },
    /// A hash time-locked entry.
    Htlc {
        /// The hash a claim's secret must give.
        hash_lock: [u8; 32],
        /// The height from which the sender may take it back.
        expiry_height: u32,
    },
}

/// One open escrow entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EscrowEntry {
    /// The kind, with what releases it.
    pub kind: EscrowKind,
    /// The asset held.
    pub asset: AssetId,
    /// The amount held, in base units.
    pub amount: u128,
    /// The account that opened the entry.
    pub sender: Address,
    /// The account a claim credits.
    pub recipient: Address,
}

/// Why the escrow refused a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscrowError {
    /// The entry is not open.
    NotFound,
    /// An entry of that id is open already.
    AlreadyOpen,
    /// A total does not fit `u128`.
    AmountOverflow,
}

impl From<EscrowError> for StateError {
    fn from(error: EscrowError) -> StateError {
        match error {
            EscrowError::NotFound => StateError::Invariant("an escrow entry is not open"),
            EscrowError::AlreadyOpen => StateError::Invariant("an escrow entry is open already"),
            EscrowError::AmountOverflow => StateError::AmountOverflow,
        }
    }
}

/// The open entries and the total held per asset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Escrow {
    /// The height of the block at which the escrow came into being (the migration `ac2-escrow`).
    since: u32,
    entries: BTreeMap<EscrowId, EscrowEntry>,
    totals: BTreeMap<AssetId, u128>,
}

impl Escrow {
    /// The empty escrow of the block at `since`.
    pub fn new(since: u32) -> Escrow {
        Escrow {
            since,
            ..Escrow::default()
        }
    }

    /// The height of the block at which the escrow came into being.
    pub fn since(&self) -> u32 {
        self.since
    }

    /// The number of open entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no entry is open.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Open the entry `id`. An id that is open is `AlreadyOpen`, a total that would pass `u128`
    /// `AmountOverflow`; a failing call changes nothing.
    pub fn open(&mut self, id: EscrowId, entry: EscrowEntry) -> Result<(), EscrowError> {
        if self.entries.contains_key(&id) {
            return Err(EscrowError::AlreadyOpen);
        }
        let total = self
            .total(&entry.asset)
            .checked_add(entry.amount)
            .ok_or(EscrowError::AmountOverflow)?;
        self.totals.insert(entry.asset, total);
        self.entries.insert(id, entry);
        Ok(())
    }

    /// Close the entry `id` and return it; a total that reaches zero is removed.
    pub fn close(&mut self, id: &EscrowId) -> Result<EscrowEntry, EscrowError> {
        let entry = *self.entries.get(id).ok_or(EscrowError::NotFound)?;
        let left = self
            .total(&entry.asset)
            .checked_sub(entry.amount)
            .ok_or(EscrowError::AmountOverflow)?;
        if left == 0 {
            self.totals.remove(&entry.asset);
        } else {
            self.totals.insert(entry.asset, left);
        }
        self.entries.remove(id);
        Ok(entry)
    }

    /// The open entry `id`, if any.
    pub fn get(&self, id: &EscrowId) -> Option<&EscrowEntry> {
        self.entries.get(id)
    }

    /// The total held of the asset `asset` (0 when it has no open entry).
    pub fn total(&self, asset: &AssetId) -> u128 {
        self.totals.get(asset).copied().unwrap_or(0)
    }

    /// The open entries, ascending by id.
    pub fn iter(&self) -> impl Iterator<Item = (&EscrowId, &EscrowEntry)> {
        self.entries.iter()
    }

    /// The totals, ascending by asset.
    pub fn totals(&self) -> impl Iterator<Item = (&AssetId, &u128)> {
        self.totals.iter()
    }

    /// Invariant 3 of `assets.md` 9.2: each total is the sum of the open entries of its asset, a
    /// total of zero is absent, and every sum is a checked one.
    pub fn check_totals(&self) -> Result<(), StateError> {
        let mut sums: BTreeMap<AssetId, u128> = BTreeMap::new();
        for entry in self.entries.values() {
            let sum = sums.entry(entry.asset).or_insert(0);
            *sum = sum.checked_add(entry.amount).ok_or(StateError::Invariant(
                "the open entries of an asset overflow 128 bits",
            ))?;
        }
        if sums != self.totals || self.totals.values().any(|total| *total == 0) {
            return Err(StateError::Invariant(
                "an escrow total is not the sum of the open entries of its asset",
            ));
        }
        Ok(())
    }

    /// Put an entry back as an image holds it (`None`: it was not open); the undo's restore.
    pub(crate) fn restore_entry(&mut self, id: EscrowId, image: Option<EscrowEntry>) {
        set_or_remove(&mut self.entries, id, image);
    }

    /// Put a total back as an image holds it (`None`: the asset had no total).
    pub(crate) fn restore_total(&mut self, asset: AssetId, image: Option<u128>) {
        set_or_remove(&mut self.totals, asset, image);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(asset: u8, amount: u128, kind: EscrowKind) -> EscrowEntry {
        EscrowEntry {
            kind,
            asset: AssetId::from_bytes([asset; 32]),
            amount,
            sender: Address::from_bytes([1; 32]),
            recipient: Address::from_bytes([2; 32]),
        }
    }

    fn id(byte: u8) -> EscrowId {
        EscrowId::from_bytes([byte; 32])
    }

    #[test]
    fn totals_follow_the_entries_and_a_total_at_zero_leaves_the_map() {
        let mut escrow = Escrow::new(7);
        let slot = EscrowKind::TimeLock { unlock_slot: 9 };
        let lock = EscrowKind::Htlc {
            hash_lock: [3; 32],
            expiry_height: 100,
        };
        escrow.open(id(1), entry(5, 10, slot)).expect("open");
        escrow.open(id(2), entry(5, 15, lock)).expect("open");
        escrow.open(id(3), entry(6, 1, slot)).expect("open");
        assert_eq!(escrow.total(&AssetId::from_bytes([5; 32])), 25);
        escrow.check_totals().expect("consistent");
        assert_eq!(
            escrow.open(id(1), entry(5, 1, slot)),
            Err(EscrowError::AlreadyOpen)
        );
        let closed = escrow.close(&id(3)).expect("close");
        assert_eq!(closed.amount, 1);
        assert_eq!(
            escrow.totals().count(),
            1,
            "the total of asset 6 left the map"
        );
        assert_eq!(escrow.close(&id(3)), Err(EscrowError::NotFound));
        escrow.open(id(3), closed).expect("reopen");
        assert_eq!(escrow.total(&AssetId::from_bytes([6; 32])), 1);
    }

    #[test]
    fn a_total_past_128_bits_is_refused_and_changes_nothing() {
        let mut escrow = Escrow::new(1);
        let slot = EscrowKind::TimeLock { unlock_slot: 1 };
        escrow.open(id(1), entry(5, u128::MAX, slot)).expect("open");
        let before = escrow.clone();
        assert_eq!(
            escrow.open(id(2), entry(5, 1, slot)),
            Err(EscrowError::AmountOverflow)
        );
        assert_eq!(escrow, before);
    }

    // ===== proptest fuzz: escrow open/close invariants =====
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn open_close_invariants(
            amounts in proptest::collection::vec(1u128..1_000_000, 1..15),
            assets in proptest::collection::vec(any::<u8>(), 1..4),
        ) {
            let mut escrow = Escrow::new(7);
            let slot = EscrowKind::TimeLock { unlock_slot: 9 };
            let mut opened = Vec::new();

            for (i, amount) in amounts.iter().enumerate() {
                let id_byte = u8::try_from(i.checked_add(1).expect("index overflow"))
                    .expect("index fits in u8");
                let asset_byte = assets[i.checked_rem(assets.len()).expect("assets non-empty")];
                let asset = AssetId::from_bytes([asset_byte; 32]);
                let before = escrow.total(&asset);
                escrow
                    .open(id(id_byte), entry(asset_byte, *amount, slot))
                    .expect("open");
                prop_assert_eq!(
                    escrow.total(&asset),
                    before.checked_add(*amount).expect("no overflow"),
                );
                escrow.check_totals().expect("totals consistent after open");
                opened.push((id_byte, asset_byte, *amount));
            }

            for (id_byte, asset_byte, amount) in opened.into_iter().rev() {
                let asset = AssetId::from_bytes([asset_byte; 32]);
                let before = escrow.total(&asset);
                let closed = escrow.close(&id(id_byte)).expect("close");
                prop_assert_eq!(closed.amount, amount);
                prop_assert_eq!(
                    escrow.total(&asset),
                    before.checked_sub(amount).expect("no underflow"),
                );
                prop_assert!(escrow.get(&id(id_byte)).is_none());
                escrow.check_totals().expect("totals consistent after close");
            }
            prop_assert_eq!(escrow.len(), 0);
        }

        #[test]
        fn fifo_close_invariants(
            amounts in proptest::collection::vec(1u128..1_000_000, 1..15),
            assets in proptest::collection::vec(1u8..4, 1..15),
        ) {
            let mut escrow = Escrow::new(7);
            let slot = EscrowKind::TimeLock { unlock_slot: 9 };
            let n = amounts.len().min(assets.len());
            let mut opened = Vec::new();
            let mut expected_totals: BTreeMap<u8, u128> = BTreeMap::new();

            for i in 0..n {
                let id_byte = u8::try_from(i.checked_add(1).expect("index overflow"))
                    .expect("index fits in u8");
                let asset = assets[i];
                escrow
                    .open(id(id_byte), entry(asset, amounts[i], slot))
                    .expect("open");
                opened.push((id_byte, asset, amounts[i]));
                let sum = expected_totals.entry(asset).or_insert(0);
                *sum = sum.checked_add(amounts[i]).expect("no overflow");
            }

            for (id_byte, asset, amount) in opened {
                let closed = escrow.close(&id(id_byte)).expect("close");
                prop_assert_eq!(closed.amount, amount);
                let after = expected_totals[&asset]
                    .checked_sub(amount)
                    .expect("no underflow");
                if after == 0 {
                    expected_totals.remove(&asset);
                } else {
                    expected_totals.insert(asset, after);
                }
                escrow.check_totals().expect("totals consistent");
                for (a, t) in &expected_totals {
                    prop_assert_eq!(
                        escrow.total(&AssetId::from_bytes([*a; 32])),
                        *t,
                    );
                }
            }
            prop_assert_eq!(escrow.len(), 0);
            prop_assert_eq!(escrow.totals().count(), 0);
        }
    }
}
