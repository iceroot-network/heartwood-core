//! `HTLC_LOCK` (3 / 8), `HTLC_CLAIM` (3 / 9) and `HTLC_REFUND` (3 / 10): their rules,
//! `docs/spec/assets.md` section 11.
//!
//! A lock: the asset is registered (`asset_not_found`); `expiry_height` is at least the block height
//! plus `htlc.minLockBlocks`, in `u64` (`htlc_expiry_too_soon`); the escrow total plus the amount fits
//! `u128` (`amount_overflow`: reachable, the amount is the transaction's and not bounded by a
//! supply); the sender holds the amount of an asset other than ROOT (`insufficient_balance`; a ROOT
//! amount is covered at stage 4 with the fee). Effects: debit the sender and open the entry under
//! the transaction id.
//!
//! A claim: the id is open (`escrow_entry_not_found`), a hash-locked entry (`escrow_kind_mismatch`)
//! and of `asset_id` (`escrow_asset_mismatch`); `SHA-256(secret)` equals the hash lock
//! (`htlc_secret_mismatch`); the context's finalized height, as of the parent block, is below
//! `expiry_height` (`htlc_expired`). Effects: close the entry and credit the lock's recipient.
//! Anyone may submit.
//!
//! A refund: the same three tests of the entry; the sender is the lock's sender (`not_lock_sender`);
//! the finalized height is at least `expiry_height` (`htlc_not_expired`). Effects: close the entry
//! and credit the lock's sender. A claim or a refund reads no registry.

use heartwood_crypto::assets::{EscrowId, HtlcClaim, HtlcLock, HtlcRefund, hash_lock};
use heartwood_primitives::Amount;
use heartwood_state::errors::StateError;
use heartwood_state::escrow::{EscrowEntry, EscrowKind};
use heartwood_state::{Ledger, Refusal};

use crate::errors::TxError;
use crate::handlers::assets::authority::{guard_with, slot_of};
use crate::handlers::{OperationRule, TxEnv, require_held};

/// The rule of `HTLC_LOCK`.
#[derive(Debug, Clone, Copy)]
pub struct HtlcLockRule;

impl OperationRule for HtlcLockRule {
    type Body = HtlcLock;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &HtlcLock) -> Result<(), TxError> {
        guard_with(env, |features| features.htlc)?;
        slot_of(ledger, &body.asset)?;
        let minimum = env
            .ctx
            .params
            .htlc_params()
            .ok_or(StateError::Invariant("the hash-lock parameters are unset"))?
            .min_lock_blocks;
        let earliest = u64::from(env.ctx.height).saturating_add(u64::from(minimum));
        if u64::from(body.expiry_height) < earliest {
            return Err(Refusal::HtlcExpiryTooSoon.into());
        }
        let amount = Amount::new(body.amount());
        ledger.escrow_total(&body.asset)?.checked_add(amount)?;
        if !body.asset.is_root() {
            require_held(ledger, &env.sender, body.asset, amount)?;
        }
        Ok(())
    }

    fn root_moved(body: &HtlcLock) -> Result<Amount, TxError> {
        if body.asset.is_root() {
            Ok(Amount::new(body.amount()))
        } else {
            Ok(Amount::ZERO)
        }
    }

    fn effects(env: &TxEnv<'_>, ledger: &mut Ledger, body: &HtlcLock) -> Result<(), TxError> {
        ledger.open_escrow_entry(
            EscrowId::htlc(&env.transaction.id()),
            EscrowEntry {
                kind: EscrowKind::Htlc {
                    hash_lock: body.hash_lock,
                    expiry_height: body.expiry_height,
                },
                asset: body.asset,
                amount: body.amount(),
                sender: env.sender,
                recipient: body.recipient,
            },
        )?;
        Ok(())
    }
}

/// The open hash-locked entry `id` of `asset` with its hash lock and expiry height, or the refusal
/// of the three tests, in order.
fn locked_entry(
    ledger: &Ledger,
    id: &EscrowId,
    asset: &heartwood_primitives::AssetId,
) -> Result<(EscrowEntry, [u8; 32], u32), TxError> {
    let entry = *ledger
        .escrow()
        .and_then(|escrow| escrow.get(id))
        .ok_or(Refusal::EscrowEntryNotFound)?;
    let EscrowKind::Htlc {
        hash_lock,
        expiry_height,
    } = entry.kind
    else {
        return Err(Refusal::EscrowKindMismatch.into());
    };
    if entry.asset != *asset {
        return Err(Refusal::EscrowAssetMismatch.into());
    }
    Ok((entry, hash_lock, expiry_height))
}

/// The finalized height of the context: a hash-lock rule is never reached without one, because a
/// network takes `seedbed.htlc` only with finality enforced.
fn finalized(env: &TxEnv<'_>) -> Result<u32, TxError> {
    env.ctx.finalized_height.ok_or_else(|| {
        StateError::Invariant("a hash-lock rule is judged without a finalized height").into()
    })
}

/// The rule of `HTLC_CLAIM`.
#[derive(Debug, Clone, Copy)]
pub struct HtlcClaimRule;

impl OperationRule for HtlcClaimRule {
    type Body = HtlcClaim;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &HtlcClaim) -> Result<(), TxError> {
        guard_with(env, |features| features.htlc)?;
        let (_, lock, expiry_height) = locked_entry(ledger, &body.escrow, &body.asset)?;
        if hash_lock(&body.secret) != lock {
            return Err(Refusal::HtlcSecretMismatch.into());
        }
        if finalized(env)? >= expiry_height {
            return Err(Refusal::HtlcExpired.into());
        }
        Ok(())
    }

    fn effects(_env: &TxEnv<'_>, ledger: &mut Ledger, body: &HtlcClaim) -> Result<(), TxError> {
        let (entry, _, _) = locked_entry(ledger, &body.escrow, &body.asset)?;
        ledger.close_escrow_entry(&body.escrow, entry.recipient)?;
        Ok(())
    }
}

/// The rule of `HTLC_REFUND`.
#[derive(Debug, Clone, Copy)]
pub struct HtlcRefundRule;

impl OperationRule for HtlcRefundRule {
    type Body = HtlcRefund;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &HtlcRefund) -> Result<(), TxError> {
        guard_with(env, |features| features.htlc)?;
        let (entry, _, expiry_height) = locked_entry(ledger, &body.escrow, &body.asset)?;
        if entry.sender != env.sender {
            return Err(Refusal::NotLockSender.into());
        }
        if finalized(env)? < expiry_height {
            return Err(Refusal::HtlcNotExpired.into());
        }
        Ok(())
    }

    fn effects(_env: &TxEnv<'_>, ledger: &mut Ledger, body: &HtlcRefund) -> Result<(), TxError> {
        let (entry, _, _) = locked_entry(ledger, &body.escrow, &body.asset)?;
        ledger.close_escrow_entry(&body.escrow, entry.sender)?;
        Ok(())
    }
}
