//! `ASSET_EXIT` (3 / 12): the rule, `docs/spec/assets.md` section 11.
//!
//! The asset is not ROOT (`root_cannot_exit`); registered (`asset_not_found`); the sender holds the
//! amount (`insufficient_balance`). No allow-list, delay, flag or authority is read, and the memo is
//! not read. Effects: debit the sender, `migrated_out` += amount (`hosted` -= amount with the
//! debit); the memo stays with the transaction. The check comes before the base checks, so an exit
//! of ROOT answers `root_cannot_exit` whatever its nonce and fee.

use heartwood_crypto::assets::AssetExit;
use heartwood_primitives::Amount;
use heartwood_state::{Ledger, Refusal};

use super::authority::{guard, slot_of};
use crate::errors::TxError;
use crate::handlers::{OperationRule, TxEnv, require_held};

/// The rule of `ASSET_EXIT`.
#[derive(Debug, Clone, Copy)]
pub struct AssetExitRule;

impl OperationRule for AssetExitRule {
    type Body = AssetExit;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &AssetExit) -> Result<(), TxError> {
        guard(env)?;
        if body.asset.is_root() {
            return Err(Refusal::RootCannotExit.into());
        }
        slot_of(ledger, &body.asset)?;
        require_held(ledger, &env.sender, body.asset, Amount::new(body.amount()))
    }

    fn effects(env: &TxEnv<'_>, ledger: &mut Ledger, body: &AssetExit) -> Result<(), TxError> {
        let amount = Amount::new(body.amount());
        ledger.debit(env.sender, body.asset, amount)?;
        ledger.record_exited(body.asset, amount)?;
        Ok(())
    }
}
