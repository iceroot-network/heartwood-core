//! The bodies of the hash time-locked transfer (`docs/spec/assets.md`, sections 4.6 to 4.8):
//! `HTLC_LOCK` (3/8, 116 bytes), `HTLC_CLAIM` (3/9, 96 bytes) and `HTLC_REFUND` (3/10, 64 bytes).
//!
//! The lock's escrow id is the id of the transaction that opens it ([`EscrowId::htlc`]). The
//! expiry height has no maximum; whether it is far enough ahead, whether the secret matches the
//! lock and whether the finalized height has reached the expiry are rules of the handlers, which
//! read the state and the block's context.

use heartwood_primitives::{Address, AssetId};

use super::AssetBodyError;
use super::bodies::{body_bytes, read_address, read_asset, read_u128};
use super::fields::check_amount;
use super::id::EscrowId;
use crate::utils::bytes::{Reader, Writer};

fn read_escrow(reader: &mut Reader<'_>) -> Result<EscrowId, AssetBodyError> {
    Ok(EscrowId::from_bytes(reader.array()?))
}

/// `HTLC_LOCK`: `asset_id (32) ‖ recipient (32) ‖ amount (u128, at least 1) ‖ hash_lock (32) ‖
/// expiry_height (u32)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtlcLock {
    /// The asset locked.
    pub asset: AssetId,
    /// Who may claim it with the secret.
    pub recipient: Address,
    amount: u128,
    /// The SHA-256 of the secret ([`super::hash_lock`]).
    pub hash_lock: [u8; 32],
    /// The height from which the sender may refund it, once that height is final.
    pub expiry_height: u32,
}

impl HtlcLock {
    /// A lock of `amount` base units (`amount_zero` for 0).
    pub fn new(
        asset: AssetId,
        recipient: Address,
        amount: u128,
        hash_lock: [u8; 32],
        expiry_height: u32,
    ) -> Result<HtlcLock, AssetBodyError> {
        let amount = check_amount(amount)?;
        Ok(HtlcLock {
            asset,
            recipient,
            amount,
            hash_lock,
            expiry_height,
        })
    }

    /// The amount in base units, at least 1.
    pub fn amount(&self) -> u128 {
        self.amount
    }

    /// Read the body: the asset, the recipient, the amount (`amount_zero` before the hash lock is
    /// read), the hash lock, the expiry height.
    pub fn read(reader: &mut Reader<'_>) -> Result<HtlcLock, AssetBodyError> {
        let asset = read_asset(reader)?;
        let recipient = read_address(reader)?;
        let amount = check_amount(read_u128(reader)?)?;
        let hash_lock = reader.array()?;
        let expiry_height = reader.u32_le()?;
        Ok(HtlcLock {
            asset,
            recipient,
            amount,
            hash_lock,
            expiry_height,
        })
    }

    body_bytes!(HtlcLock);

    /// Append the body.
    pub fn write(&self, writer: &mut Writer) {
        writer.bytes(self.asset.as_bytes());
        writer.bytes(self.recipient.as_bytes());
        writer.bytes(&self.amount.to_le_bytes());
        writer.bytes(&self.hash_lock);
        writer.u32_le(self.expiry_height);
    }
}

/// `HTLC_CLAIM`: `asset_id (32) ‖ escrow_id (32) ‖ secret (32)`; anyone may submit it, and the
/// lock's recipient is credited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtlcClaim {
    /// The asset; it must be the lock's.
    pub asset: AssetId,
    /// The lock.
    pub escrow: EscrowId,
    /// The secret whose SHA-256 is the lock's hash lock.
    pub secret: [u8; 32],
}

impl HtlcClaim {
    /// Read the body: the asset, the lock's id, the secret.
    pub fn read(reader: &mut Reader<'_>) -> Result<HtlcClaim, AssetBodyError> {
        let asset = read_asset(reader)?;
        let escrow = read_escrow(reader)?;
        let secret = reader.array()?;
        Ok(HtlcClaim {
            asset,
            escrow,
            secret,
        })
    }

    body_bytes!(HtlcClaim);

    /// Append the body.
    pub fn write(&self, writer: &mut Writer) {
        writer.bytes(self.asset.as_bytes());
        writer.bytes(self.escrow.as_bytes());
        writer.bytes(&self.secret);
    }
}

/// `HTLC_REFUND`: `asset_id (32) ‖ escrow_id (32)`; only the lock's sender, once the expiry is
/// final.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtlcRefund {
    /// The asset; it must be the lock's.
    pub asset: AssetId,
    /// The lock.
    pub escrow: EscrowId,
}

impl HtlcRefund {
    /// Read the body: the asset, the lock's id.
    pub fn read(reader: &mut Reader<'_>) -> Result<HtlcRefund, AssetBodyError> {
        let asset = read_asset(reader)?;
        let escrow = read_escrow(reader)?;
        Ok(HtlcRefund { asset, escrow })
    }

    body_bytes!(HtlcRefund);

    /// Append the body.
    pub fn write(&self, writer: &mut Writer) {
        writer.bytes(self.asset.as_bytes());
        writer.bytes(self.escrow.as_bytes());
    }
}

#[cfg(test)]
mod tests;
