//! `TIME_LOCK_TRANSFER` (3 / 6) and `TIME_LOCK_CLAIM` (3 / 7): their rules, `docs/spec/assets.md`
//! section 11.
//!
//! A transfer: the asset is registered (`asset_not_found`); every amount is at least the entry
//! minimum of the asset, `minEntryWholeUnits x 10^decimals` (`entry_below_minimum`, all amounts
//! before any slot); every `unlock_slot` is greater than the block's slot (`unlock_not_in_future`);
//! the sum, and the asset's escrow total plus the sum, fit `u128` (`amount_overflow`); the sender
//! holds the sum of an asset other than ROOT (`insufficient_balance`; a ROOT sum is covered at stage
//! 4 with the fee, as a checked sum). Effects: debit the sender the sum and open one entry per item
//! under the id of section 5 (the units stay hosted, in the escrow).
//!
//! A claim: per id, in order, the entry is open (`escrow_entry_not_found`), a time-locked entry
//! (`escrow_kind_mismatch`) and of `asset_id` (`escrow_asset_mismatch`); then, once every id has
//! passed, for each id in order its `unlock_slot` is at most the block's slot
//! (`time_lock_not_unlocked`). Effects: close each entry and credit its recipient. Anyone may submit;
//! the submitter pays the fee. A claim reads no registry.

use heartwood_crypto::assets::{Decimals, EscrowId, TimeLockClaim, TimeLockTransfer};
use heartwood_crypto::managers::TimeLockParams;
use heartwood_primitives::{Amount, AssetId};
use heartwood_state::errors::StateError;
use heartwood_state::escrow::{EscrowEntry, EscrowKind};
use heartwood_state::{Ledger, Refusal};

use crate::errors::TxError;
use crate::handlers::assets::authority::{guard_with, registry, slot_of};
use crate::handlers::{OperationRule, TxEnv, require_held, sum_amounts};

/// ROOT's decimals (`primitives.md`): its entry minimum reads this row of the table.
const ROOT_DECIMALS: u8 = 18;

/// The rule of `TIME_LOCK_TRANSFER`.
#[derive(Debug, Clone, Copy)]
pub struct TimeLockTransferRule;

impl TimeLockTransferRule {
    /// The sum of the amounts of every entry, checked.
    fn sum(body: &TimeLockTransfer) -> Result<Amount, TxError> {
        sum_amounts(body.entries().iter().map(|entry| entry.amount()))
    }
}

/// The entry minimum of `asset` in base units, from the time-lock parameters in force.
fn entry_minimum(env: &TxEnv<'_>, ledger: &Ledger, asset: &AssetId) -> Result<u128, TxError> {
    let params: TimeLockParams = env
        .ctx
        .params
        .time_lock_params()
        .ok_or(StateError::Invariant("the time-lock parameters are unset"))?;
    let decimals = if asset.is_root() {
        Decimals::new(ROOT_DECIMALS)
            .map_err(|_| StateError::Invariant("ROOT's decimals are out of range"))?
    } else {
        registry(ledger)?
            .get(asset)
            .map(|record| record.decimals)
            .ok_or(Refusal::AssetNotFound)?
    };
    Ok(params.min_entry_base_units(decimals))
}

impl OperationRule for TimeLockTransferRule {
    type Body = TimeLockTransfer;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &TimeLockTransfer) -> Result<(), TxError> {
        guard_with(env, |features| features.time_locks)?;
        slot_of(ledger, &body.asset)?;
        let minimum = entry_minimum(env, ledger, &body.asset)?;
        if body.entries().iter().any(|entry| entry.amount() < minimum) {
            return Err(Refusal::EntryBelowMinimum.into());
        }
        if body
            .entries()
            .iter()
            .any(|entry| entry.unlock_slot() <= env.ctx.slot)
        {
            return Err(Refusal::UnlockNotInFuture.into());
        }
        let sum = Self::sum(body)?;
        ledger.escrow_total(&body.asset)?.checked_add(sum)?;
        if !body.asset.is_root() {
            require_held(ledger, &env.sender, body.asset, sum)?;
        }
        Ok(())
    }

    fn root_moved(body: &TimeLockTransfer) -> Result<Amount, TxError> {
        if body.asset.is_root() {
            Self::sum(body)
        } else {
            Ok(Amount::ZERO)
        }
    }

    fn effects(
        env: &TxEnv<'_>,
        ledger: &mut Ledger,
        body: &TimeLockTransfer,
    ) -> Result<(), TxError> {
        let txid = env.transaction.id();
        for (index, entry) in body.entries().iter().enumerate() {
            let index = u16::try_from(index).map_err(|_| {
                StateError::Invariant("a time-locked transfer has more than 65,535 entries")
            })?;
            ledger.open_escrow_entry(
                EscrowId::time_lock(&txid, index),
                EscrowEntry {
                    kind: EscrowKind::TimeLock {
                        unlock_slot: entry.unlock_slot(),
                    },
                    asset: body.asset,
                    amount: entry.amount(),
                    sender: env.sender,
                    recipient: *entry.recipient(),
                },
            )?;
        }
        Ok(())
    }
}

/// The rule of `TIME_LOCK_CLAIM`.
#[derive(Debug, Clone, Copy)]
pub struct TimeLockClaimRule;

/// The open entry `id`, if the escrow exists and holds it.
fn open_entry<'a>(ledger: &'a Ledger, id: &EscrowId) -> Option<&'a EscrowEntry> {
    ledger.escrow().and_then(|escrow| escrow.get(id))
}

impl OperationRule for TimeLockClaimRule {
    type Body = TimeLockClaim;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &TimeLockClaim) -> Result<(), TxError> {
        guard_with(env, |features| features.time_locks)?;
        for id in body.ids() {
            let entry = open_entry(ledger, id).ok_or(Refusal::EscrowEntryNotFound)?;
            let EscrowKind::TimeLock { .. } = entry.kind else {
                return Err(Refusal::EscrowKindMismatch.into());
            };
            if entry.asset != body.asset {
                return Err(Refusal::EscrowAssetMismatch.into());
            }
        }
        for id in body.ids() {
            let entry = open_entry(ledger, id).ok_or(Refusal::EscrowEntryNotFound)?;
            if let EscrowKind::TimeLock { unlock_slot } = entry.kind
                && unlock_slot > env.ctx.slot
            {
                return Err(Refusal::TimeLockNotUnlocked.into());
            }
        }
        Ok(())
    }

    fn effects(_env: &TxEnv<'_>, ledger: &mut Ledger, body: &TimeLockClaim) -> Result<(), TxError> {
        for id in body.ids() {
            let recipient = open_entry(ledger, id)
                .map(|entry| entry.recipient)
                .ok_or(StateError::Invariant("a claimed entry is not open"))?;
            ledger.close_escrow_entry(id, recipient)?;
        }
        Ok(())
    }
}
