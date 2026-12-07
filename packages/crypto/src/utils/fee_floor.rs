//! The fee floor (`docs/spec/fees.md`, section 1).
//!
//! The least fee a transaction may pay is
//!
//! ```text
//! size  = max( len(T) - witnessAllowance x w , 0 )
//! floor = ( addonBytes[type] x units + ceil( size / 2 ) ) x minFee
//! ```
//!
//! computed in checked `u128` arithmetic. `len(T)` is the length of the whole transaction, `w` the
//! number of ML-DSA-65 signatures it carries ([`crate::transactions::Transaction::signature_count`]),
//! and the three milestone values come from [`Params`]. `units` is 1 for every operation of this
//! release; the time-locked transfer of the asset release pays its surcharge once per entry, and
//! its floor is [`fee_floor_times`] (`crate::assets::fees`).
//!
//! The functions are pure: a client computes the floor before it signs, and a node checks every fee
//! against the same functions.

use std::fmt;

use crate::assets::AssetFeeKey;
use crate::blocks::GENESIS_HEIGHT;
use crate::errors::ConfigCode;
use crate::managers::Params;
use crate::transactions::registry::OperationKind;
use crate::transactions::types::{Operation, ROOT_ASSET};

/// Why a floor cannot be computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeError {
    /// A sum or a product does not fit `u128`: `amount_overflow`.
    AmountOverflow,
    /// A milestone value the formula needs is not set in the values in force: `missing_key`.
    Unset(&'static str),
}

impl FeeError {
    /// The specification's refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            FeeError::AmountOverflow => ConfigCode::AmountOverflow.as_str(),
            FeeError::Unset(_) => ConfigCode::MissingKey.as_str(),
        }
    }
}

impl fmt::Display for FeeError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FeeError::AmountOverflow => {
                out.write_str("amount_overflow: the fee floor does not fit u128")
            }
            FeeError::Unset(key) => write!(out, "missing_key: {key}"),
        }
    }
}

impl std::error::Error for FeeError {}

/// The size term of the formula in units of the base rate: `ceil( max(length - allowance x
/// signatures, 0) / 2 )`.
pub fn size_units(length: u64, signatures: u64, allowance: u64) -> u128 {
    let free = u128::from(allowance) * u128::from(signatures);
    u128::from(length).saturating_sub(free).div_ceil(2)
}

/// The floor in units of the base rate: `addonBytes + ceil( size / 2 )`.
pub fn fee_units(
    length: u64,
    signatures: u64,
    allowance: u64,
    addon_bytes: u128,
) -> Result<u128, FeeError> {
    fee_units_times(length, signatures, allowance, addon_bytes, 1)
}

/// The floor in units of the base rate when the surcharge is paid `times` times:
/// `addonBytes x times + ceil( size / 2 )`.
pub fn fee_units_times(
    length: u64,
    signatures: u64,
    allowance: u64,
    addon_bytes: u128,
    times: u128,
) -> Result<u128, FeeError> {
    addon_bytes
        .checked_mul(times)
        .and_then(|surcharge| surcharge.checked_add(size_units(length, signatures, allowance)))
        .ok_or(FeeError::AmountOverflow)
}

/// The floor in base units: [`fee_units`] times `min_fee`.
pub fn fee_floor(
    length: u64,
    signatures: u64,
    allowance: u64,
    addon_bytes: u128,
    min_fee: u128,
) -> Result<u128, FeeError> {
    fee_floor_times(length, signatures, allowance, addon_bytes, 1, min_fee)
}

/// The floor in base units when the surcharge is paid `times` times: [`fee_units_times`] times
/// `min_fee`, every product and sum checked.
pub fn fee_floor_times(
    length: u64,
    signatures: u64,
    allowance: u64,
    addon_bytes: u128,
    times: u128,
    min_fee: u128,
) -> Result<u128, FeeError> {
    fee_units_times(length, signatures, allowance, addon_bytes, times)?
        .checked_mul(min_fee)
        .ok_or(FeeError::AmountOverflow)
}

/// The `dynamicFees.addonBytes` key of an operation, `None` for the operations that have none: the
/// genesis issuance and the evidence (their fee is 0), the burn and the validator resignation (their floor is 0).
/// The asset group's keys are the asset layer's ([`AssetFeeKey`]); a time-locked transfer pays its
/// surcharge once per entry ([`crate::assets::fees::minimum_fee`]).
pub const fn addon_key(kind: OperationKind) -> Option<&'static str> {
    match kind {
        OperationKind::Transfer => Some("transfer"),
        OperationKind::SecondKeyRegister => Some("secondKeyRegister"),
        OperationKind::KeyRotate => Some("keyRotate"),
        OperationKind::MultisigRegister => Some("multiSignature"),
        OperationKind::Vote => Some("vote"),
        OperationKind::ValidatorUpdate => Some("validatorUpdate"),
        OperationKind::ValidatorRegister => Some("validatorRegistration"),
        OperationKind::NameRegister => Some("nameRegister"),
        OperationKind::NameClaim => Some("nameClaim"),
        OperationKind::ShareDeclare => Some("shareDeclare"),
        OperationKind::AssetCreate => Some(AssetFeeKey::AssetCreate.name()),
        OperationKind::AssetMetadataUpdate => Some(AssetFeeKey::AssetMetadataUpdate.name()),
        OperationKind::AuthorityPropose => Some(AssetFeeKey::AuthorityPropose.name()),
        OperationKind::AuthorityAccept => Some(AssetFeeKey::AuthorityAccept.name()),
        OperationKind::AuthorityCancel => Some(AssetFeeKey::AuthorityCancel.name()),
        OperationKind::AuthorityRenounce => Some(AssetFeeKey::AuthorityRenounce.name()),
        OperationKind::TimeLockTransfer => Some(AssetFeeKey::TimeLockTransfer.name()),
        OperationKind::TimeLockClaim => Some(AssetFeeKey::TimeLockClaim.name()),
        OperationKind::HtlcLock => Some(AssetFeeKey::HtlcLock.name()),
        OperationKind::HtlcClaim => Some(AssetFeeKey::HtlcClaim.name()),
        OperationKind::HtlcRefund => Some(AssetFeeKey::HtlcRefund.name()),
        OperationKind::Swap => Some(AssetFeeKey::Swap.name()),
        OperationKind::AssetExit => Some(AssetFeeKey::AssetExit.name()),
        OperationKind::GenesisIssue
        | OperationKind::Evidence
        | OperationKind::Burn
        | OperationKind::ValidatorResign => None,
    }
}

/// The floor of a transaction of `kind`, `length` bytes long with `signatures` signatures, in the
/// block at `height` under `params`.
///
/// It is 0 in the genesis block (height 1), and for a ROOT burn and a validator resignation at any
/// height. A name that no entry sets in `dynamicFees.addonBytes` has a surcharge of 0. An unset
/// `dynamicFees.minFee` or `dynamicFees.witnessAllowance` is [`FeeError::Unset`]: a node that
/// started holds both (`Milestones::require_complete`).
pub fn minimum_fee(
    kind: OperationKind,
    length: usize,
    signatures: usize,
    height: u32,
    params: &Params,
) -> Result<u128, FeeError> {
    let Some(key) = addon_key(kind) else {
        return Ok(0);
    };
    floor_by_name(key, 1, length, signatures, height, params)
}

/// The floor of an operation, which is [`minimum_fee`] of its kind except where the operation and
/// not only its kind decides: a `BURN` of an asset other than ROOT pays the ordinary fee, the size
/// term alone (its surcharge is 0 and no milestone key is added for it), where a ROOT `BURN` has
/// a floor of 0, and a `TIME_LOCK_TRANSFER` pays its surcharge once per entry, so that the floor
/// grows with the number of entries (`docs/spec/assets.md` sections 2, 8 and 11).
pub fn minimum_fee_of(
    operation: &Operation,
    length: usize,
    signatures: usize,
    height: u32,
    params: &Params,
) -> Result<u128, FeeError> {
    match operation {
        Operation::Burn(burn) if burn.asset_id != ROOT_ASSET => {
            floor_with_addon(0, 1, length, signatures, height, params)
        }
        Operation::TimeLockTransfer(transfer) => {
            let key = AssetFeeKey::TimeLockTransfer.name();
            let entries = u128::from(transfer.units().max(1));
            floor_by_name(key, entries, length, signatures, height, params)
        }
        other => minimum_fee(other.kind(), length, signatures, height, params),
    }
}

/// The floor of a transaction whose surcharge is the `dynamicFees.addonBytes` name `key`, paid
/// `times` times, `length` bytes long with `signatures` signatures, in the block at `height` under
/// `params`: 0 in the genesis block, a surcharge of 0 for a name no entry sets, and
/// [`FeeError::Unset`] for an unset base rate or allowance.
pub fn floor_by_name(
    key: &str,
    times: u128,
    length: usize,
    signatures: usize,
    height: u32,
    params: &Params,
) -> Result<u128, FeeError> {
    let addon = u128::from(params.addon_bytes(key).unwrap_or(0));
    floor_with_addon(addon, times, length, signatures, height, params)
}

/// [`floor_by_name`] with the surcharge `addon` given and not read from the milestone.
fn floor_with_addon(
    addon: u128,
    times: u128,
    length: usize,
    signatures: usize,
    height: u32,
    params: &Params,
) -> Result<u128, FeeError> {
    if height == GENESIS_HEIGHT {
        return Ok(0);
    }
    let min_fee = params
        .min_fee
        .ok_or(FeeError::Unset("dynamicFees.minFee"))?;
    let allowance = params
        .witness_allowance
        .ok_or(FeeError::Unset("dynamicFees.witnessAllowance"))?;
    fee_floor_times(
        u64::try_from(length).unwrap_or(u64::MAX),
        u64::try_from(signatures).unwrap_or(u64::MAX),
        u64::from(allowance),
        addon,
        times,
        min_fee,
    )
}

#[cfg(test)]
mod tests;
