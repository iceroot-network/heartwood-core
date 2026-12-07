//! The bodies of the time-locked transfer (3/6) and its claim (3/7) (`docs/spec/assets.md`,
//! sections 4.4 and 4.5).
//!
//! `TIME_LOCK_TRANSFER`: `asset_id (32) ‖ count (u16, 1 to timeLocks.maxEntries) ‖ count ×
//! (amount (u128) ‖ recipient (32) ‖ unlock_slot (u32))`, each entry checked as soon as its
//! fields are read (the amount before the recipient and the unlock slot). `TIME_LOCK_CLAIM`:
//! `asset_id (32) ‖ count (u16, 1 to 256) ‖ count × escrow_id (32)`, a repeated id refused as soon
//! as it is read.
//!
//! The entry limit and the last unlock slot are values of the milestone in force, which the caller
//! passes as [`TimeLockBounds`]; nothing here has a default for them. The entry minimum of an
//! asset (`minEntryWholeUnits x 10^decimals`) is a rule of the transfer's handler, which reads the
//! asset's decimals, and not a check of the body.

use std::collections::BTreeSet;

use heartwood_primitives::{Address, AssetId};

use super::AssetBodyError;
use super::bodies::{body_bytes, read_address, read_asset, read_u128, whole};
use super::fields::{CLAIM_IDS_MAX, check_amount, check_unlock_slot, last_slot};
use super::id::EscrowId;
use crate::managers::{Params, TimeLockParams};
use crate::utils::bytes::{Reader, Writer};

/// The milestone values a time-locked transfer is read and built under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeLockBounds {
    /// `timeLocks.maxEntries`: the most entries of a transfer (1 to 256 in a loaded milestone).
    pub max_entries: u16,
    /// The last unlock slot: `floor((2^32 - 1) / blockTime)` ([`last_slot`]).
    pub last_slot: u32,
}

impl TimeLockBounds {
    /// The bounds of the time-lock parameters in force and the block time in force.
    pub fn new(params: &TimeLockParams, block_time_seconds: u16) -> TimeLockBounds {
        TimeLockBounds {
            max_entries: params.max_entries(),
            last_slot: last_slot(block_time_seconds),
        }
    }

    /// The bounds of the milestone values `params`, `None` where they set no time-lock parameters
    /// or no block time (a loaded milestone that turns `seedbed.timeLocks` on sets both
    /// parameters, and a node's first entry sets the block time).
    pub fn in_force(params: &Params) -> Option<TimeLockBounds> {
        let time_locks = params.time_lock_params()?;
        Some(TimeLockBounds::new(&time_locks, params.block_time?))
    }
}

/// One entry of a time-locked transfer: `amount` base units for `recipient`, claimable in a block
/// whose slot is at or after `unlock_slot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeLockEntry {
    amount: u128,
    recipient: Address,
    unlock_slot: u32,
}

impl TimeLockEntry {
    /// An entry, checked in the body's order: the amount (`amount_zero`), then the unlock slot
    /// against the bounds' last slot (`invalid_unlock_slot`).
    pub fn new(
        amount: u128,
        recipient: Address,
        unlock_slot: u32,
        bounds: TimeLockBounds,
    ) -> Result<TimeLockEntry, AssetBodyError> {
        let amount = check_amount(amount)?;
        let unlock_slot = check_unlock_slot(unlock_slot, bounds.last_slot)?;
        Ok(TimeLockEntry {
            amount,
            recipient,
            unlock_slot,
        })
    }

    /// The amount in base units, at least 1.
    pub fn amount(&self) -> u128 {
        self.amount
    }

    /// The recipient; entries may name the same one.
    pub fn recipient(&self) -> &Address {
        &self.recipient
    }

    /// The unlock slot, counted from the network epoch.
    pub fn unlock_slot(&self) -> u32 {
        self.unlock_slot
    }

    /// Read one entry: the amount (`amount_zero` before the recipient is read), the recipient,
    /// the unlock slot (`invalid_unlock_slot`).
    fn read(
        reader: &mut Reader<'_>,
        bounds: TimeLockBounds,
    ) -> Result<TimeLockEntry, AssetBodyError> {
        let amount = check_amount(read_u128(reader)?)?;
        let recipient = read_address(reader)?;
        let unlock_slot = check_unlock_slot(reader.u32_le()?, bounds.last_slot)?;
        Ok(TimeLockEntry {
            amount,
            recipient,
            unlock_slot,
        })
    }
}

/// The count of a transfer: 1 to the bounds' entry limit (`count_out_of_range`).
fn check_entry_count(count: usize, bounds: TimeLockBounds) -> Result<u16, AssetBodyError> {
    match u16::try_from(count) {
        Ok(count) if count >= 1 && count <= bounds.max_entries => Ok(count),
        _ => Err(AssetBodyError::CountOutOfRange),
    }
}

/// `TIME_LOCK_TRANSFER`: one asset moved into escrow as 1 to `timeLocks.maxEntries` entries. Entry
/// `i` (counting from 0) gets the escrow id [`EscrowId::time_lock`] of the transaction and `i`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeLockTransfer {
    /// The asset of every entry.
    pub asset: AssetId,
    entries: Vec<TimeLockEntry>,
}

impl TimeLockTransfer {
    /// A transfer of `entries` (`count_out_of_range` for none or more than the bounds' limit;
    /// each entry was checked when it was made).
    pub fn new(
        asset: AssetId,
        entries: Vec<TimeLockEntry>,
        bounds: TimeLockBounds,
    ) -> Result<TimeLockTransfer, AssetBodyError> {
        check_entry_count(entries.len(), bounds)?;
        for entry in &entries {
            check_unlock_slot(entry.unlock_slot, bounds.last_slot)?;
        }
        Ok(TimeLockTransfer { asset, entries })
    }

    /// The entries, in body order.
    pub fn entries(&self) -> &[TimeLockEntry] {
        &self.entries
    }

    /// The fee units of the transfer: its number of entries (the `timeLockTransfer` surcharge is
    /// paid once per entry).
    pub fn units(&self) -> u32 {
        // At most 2^16 - 1 entries (the count is a u16).
        u32::try_from(self.entries.len()).unwrap_or(u32::MAX)
    }

    /// Read the body: the asset, the count (`count_out_of_range` before any entry), then each
    /// entry as [`TimeLockEntry`] reads it.
    pub fn read(
        reader: &mut Reader<'_>,
        bounds: TimeLockBounds,
    ) -> Result<TimeLockTransfer, AssetBodyError> {
        let asset = read_asset(reader)?;
        let count = check_entry_count(usize::from(reader.u16_le()?), bounds)?;
        let mut entries = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            entries.push(TimeLockEntry::read(reader, bounds)?);
        }
        Ok(TimeLockTransfer { asset, entries })
    }

    /// Read a whole body.
    pub fn from_bytes(
        bytes: &[u8],
        bounds: TimeLockBounds,
    ) -> Result<TimeLockTransfer, AssetBodyError> {
        whole(bytes, |reader| TimeLockTransfer::read(reader, bounds))
    }

    /// Append the body.
    pub fn write(&self, writer: &mut Writer) {
        writer.bytes(self.asset.as_bytes());
        // At most the bounds' limit, a u16 (`new` and `read`).
        writer.u16_le(u16::try_from(self.entries.len()).unwrap_or(u16::MAX));
        for entry in &self.entries {
            writer.bytes(&entry.amount.to_le_bytes());
            writer.bytes(entry.recipient.as_bytes());
            writer.u32_le(entry.unlock_slot);
        }
    }

    body_bytes!(to_bytes);
}

/// The count of a claim: 1 to 256 (`count_out_of_range`).
fn check_claim_count(count: usize) -> Result<u16, AssetBodyError> {
    match u16::try_from(count) {
        Ok(count) if (1..=CLAIM_IDS_MAX).contains(&count) => Ok(count),
        _ => Err(AssetBodyError::CountOutOfRange),
    }
}

/// `TIME_LOCK_CLAIM`: 1 to 256 distinct time-locked entries of one asset, claimed for their
/// recipients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeLockClaim {
    /// The asset every named entry must hold.
    pub asset: AssetId,
    ids: Vec<EscrowId>,
}

impl TimeLockClaim {
    /// A claim of `ids`, in the order given: `count_out_of_range` for none or more than 256, then
    /// `duplicate_entry` at the first repeat.
    pub fn new(asset: AssetId, ids: Vec<EscrowId>) -> Result<TimeLockClaim, AssetBodyError> {
        check_claim_count(ids.len())?;
        let mut seen = BTreeSet::new();
        if !ids.iter().all(|id| seen.insert(*id)) {
            return Err(AssetBodyError::DuplicateEntry);
        }
        Ok(TimeLockClaim { asset, ids })
    }

    /// The ids, in body order.
    pub fn ids(&self) -> &[EscrowId] {
        &self.ids
    }

    /// Read the body: the asset, the count (`count_out_of_range` before any id), then each id,
    /// refused as soon as it repeats an earlier one (`duplicate_entry`).
    pub fn read(reader: &mut Reader<'_>) -> Result<TimeLockClaim, AssetBodyError> {
        let asset = read_asset(reader)?;
        let count = check_claim_count(usize::from(reader.u16_le()?))?;
        let mut ids = Vec::with_capacity(usize::from(count));
        let mut seen = BTreeSet::new();
        for _ in 0..count {
            let id = EscrowId::from_bytes(reader.array()?);
            if !seen.insert(id) {
                return Err(AssetBodyError::DuplicateEntry);
            }
            ids.push(id);
        }
        Ok(TimeLockClaim { asset, ids })
    }

    body_bytes!(TimeLockClaim);

    /// Append the body.
    pub fn write(&self, writer: &mut Writer) {
        writer.bytes(self.asset.as_bytes());
        // At most 256 ids (`new` and `read`).
        writer.u16_le(u16::try_from(self.ids.len()).unwrap_or(u16::MAX));
        for id in &self.ids {
            writer.bytes(id.as_bytes());
        }
    }
}

#[cfg(test)]
mod tests;
