//! The fees of the asset operations (`docs/spec/assets.md`, section 8).
//!
//! ```text
//! floor = ( addonBytes[type] x units + ceil( max( len(T) - witnessAllowance x w , 0 ) / 2 ) ) x minFee
//! ```
//!
//! `units` is the number of entries of a `TIME_LOCK_TRANSFER` and 1 for every other operation.
//! The surcharges are milestone values: consensus reads `dynamicFees.addonBytes[<name>]` of the
//! milestone in force and nothing else. They are written in ROOT and converted to `addonBytes`
//! against the milestone's `minFee` by whoever writes the file; [`AssetFeeKey::release_surcharge_root`]
//! holds the values of this release for a generator, and [`addon_bytes_for`] the exact conversion.

use heartwood_primitives::asset::ONE_ROOT;

use crate::managers::Params;
use crate::utils::fee_floor::{FeeError, floor_by_name};

/// The thirteen names of `dynamicFees.addonBytes` that the asset release adds, one per operation,
/// in the order of the type numbers 3/0 to 3/12.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AssetFeeKey {
    /// `ASSET_CREATE` (3/0).
    AssetCreate,
    /// `ASSET_METADATA_UPDATE` (3/1).
    AssetMetadataUpdate,
    /// `AUTHORITY_PROPOSE` (3/2).
    AuthorityPropose,
    /// `AUTHORITY_ACCEPT` (3/3).
    AuthorityAccept,
    /// `AUTHORITY_CANCEL` (3/4).
    AuthorityCancel,
    /// `AUTHORITY_RENOUNCE` (3/5).
    AuthorityRenounce,
    /// `TIME_LOCK_TRANSFER` (3/6): the surcharge is paid once per entry.
    TimeLockTransfer,
    /// `TIME_LOCK_CLAIM` (3/7).
    TimeLockClaim,
    /// `HTLC_LOCK` (3/8).
    HtlcLock,
    /// `HTLC_CLAIM` (3/9).
    HtlcClaim,
    /// `HTLC_REFUND` (3/10).
    HtlcRefund,
    /// `SWAP` (3/11).
    Swap,
    /// `ASSET_EXIT` (3/12).
    AssetExit,
}

impl AssetFeeKey {
    /// Every name, in the order of the type numbers.
    pub const ALL: [AssetFeeKey; 13] = [
        AssetFeeKey::AssetCreate,
        AssetFeeKey::AssetMetadataUpdate,
        AssetFeeKey::AuthorityPropose,
        AssetFeeKey::AuthorityAccept,
        AssetFeeKey::AuthorityCancel,
        AssetFeeKey::AuthorityRenounce,
        AssetFeeKey::TimeLockTransfer,
        AssetFeeKey::TimeLockClaim,
        AssetFeeKey::HtlcLock,
        AssetFeeKey::HtlcClaim,
        AssetFeeKey::HtlcRefund,
        AssetFeeKey::Swap,
        AssetFeeKey::AssetExit,
    ];

    /// The name inside `dynamicFees.addonBytes`.
    pub const fn name(self) -> &'static str {
        match self {
            AssetFeeKey::AssetCreate => "assetCreate",
            AssetFeeKey::AssetMetadataUpdate => "assetMetadataUpdate",
            AssetFeeKey::AuthorityPropose => "authorityPropose",
            AssetFeeKey::AuthorityAccept => "authorityAccept",
            AssetFeeKey::AuthorityCancel => "authorityCancel",
            AssetFeeKey::AuthorityRenounce => "authorityRenounce",
            AssetFeeKey::TimeLockTransfer => "timeLockTransfer",
            AssetFeeKey::TimeLockClaim => "timeLockClaim",
            AssetFeeKey::HtlcLock => "htlcLock",
            AssetFeeKey::HtlcClaim => "htlcClaim",
            AssetFeeKey::HtlcRefund => "htlcRefund",
            AssetFeeKey::Swap => "swap",
            AssetFeeKey::AssetExit => "assetExit",
        }
    }

    /// The name of `name`, `None` for a name that is not one of the thirteen.
    pub fn from_name(name: &str) -> Option<AssetFeeKey> {
        AssetFeeKey::ALL.into_iter().find(|key| key.name() == name)
    }

    /// Whether the surcharge is paid once per entry (only `TIME_LOCK_TRANSFER`).
    pub const fn per_entry(self) -> bool {
        matches!(self, AssetFeeKey::TimeLockTransfer)
    }

    /// The surcharge of this release, in whole ROOT per fee unit: 75 to create an asset; 1 for a
    /// metadata update, each authority operation, each time-locked entry and a hash lock; 0 (the
    /// size-based fee alone) for claims, refunds, swaps and exits. These are the values a
    /// generator writes into a milestone file, converted with [`addon_bytes_for`]; a later
    /// milestone may set others, and consensus reads only the milestone's `addonBytes`.
    pub const fn release_surcharge_root(self) -> u128 {
        match self {
            AssetFeeKey::AssetCreate => 75,
            AssetFeeKey::AssetMetadataUpdate
            | AssetFeeKey::AuthorityPropose
            | AssetFeeKey::AuthorityAccept
            | AssetFeeKey::AuthorityCancel
            | AssetFeeKey::AuthorityRenounce
            | AssetFeeKey::TimeLockTransfer
            | AssetFeeKey::HtlcLock => 1,
            AssetFeeKey::TimeLockClaim
            | AssetFeeKey::HtlcClaim
            | AssetFeeKey::HtlcRefund
            | AssetFeeKey::Swap
            | AssetFeeKey::AssetExit => 0,
        }
    }
}

/// A surcharge in base units of ROOT that is not a whole number of `addonBytes` at the base rate,
/// or whose `addonBytes` would leave the range of the key (0 to 2^40): `addon_not_exact`. A
/// generator fails; it never rounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddonNotExact;

impl AddonNotExact {
    /// The stable code.
    pub const fn code(self) -> &'static str {
        "addon_not_exact"
    }
}

/// The largest `addonBytes` value a milestone file may hold.
pub const ADDON_BYTES_MAX: u64 = 1 << 40;

/// The exact `addonBytes` of a surcharge of `surcharge` base units of ROOT at the base rate
/// `min_fee` (base units per fee unit): `surcharge / min_fee` when it is whole and at most 2^40.
pub fn addon_bytes_for(surcharge: u128, min_fee: u128) -> Result<u64, AddonNotExact> {
    if min_fee == 0 || !surcharge.is_multiple_of(min_fee) {
        return Err(AddonNotExact);
    }
    u64::try_from(surcharge / min_fee)
        .ok()
        .filter(|bytes| *bytes <= ADDON_BYTES_MAX)
        .ok_or(AddonNotExact)
}

/// The surcharge in base units of ROOT of `whole_root` whole ROOT, `None` past `u128`.
pub fn root_to_base_units(whole_root: u128) -> Option<u128> {
    whole_root.checked_mul(ONE_ROOT.units())
}

/// The floor of an asset operation of `key` in the block at `height` under `params`: `length` is
/// the whole transaction's length, `signatures` its ML-DSA-65 signatures (in a swap the offer's
/// too) and `units` the entries of a time-locked transfer, 1 to `timeLocks.maxEntries` (a 0 is read
/// as 1, so an unchecked count never lowers the floor below one entry's; for every other operation
/// `units` is not read). A name the milestones do not set has a surcharge of 0. It is 0 in the
/// genesis block, as every floor is; no asset operation is allowed there.
pub fn minimum_fee(
    key: AssetFeeKey,
    units: u32,
    length: usize,
    signatures: usize,
    height: u32,
    params: &Params,
) -> Result<u128, FeeError> {
    let times = if key.per_entry() { units.max(1) } else { 1 };
    floor_by_name(
        key.name(),
        u128::from(times),
        length,
        signatures,
        height,
        params,
    )
}

#[cfg(test)]
mod tests;
