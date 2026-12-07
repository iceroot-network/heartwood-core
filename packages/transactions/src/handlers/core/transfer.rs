//! 7.4 `TRANSFER` (1 / 6): the rule (group ID2-L), `docs/spec/operations.md` section 7.4.
//!
//! For ROOT, TR-1, the one balance check, is stage 4: the sender's ROOT balance covers the sum of the
//! amounts plus the fee (`insufficient_balance`), so `root_moved` is the checked sum. Effects: the
//! sender is debited the sum, each line is credited to its recipient in order (the account is
//! created); a repeated recipient is credited once per line, and the sender may be a recipient.
//!
//! For another asset (`docs/spec/assets.md` section 11; the decoder takes it only where
//! `seedbed.assets` is in force): the asset is registered (`asset_not_found`), the sum of the
//! amounts fits `u128` (`amount_overflow`: the fee is in ROOT and does not join it) and the sender
//! holds the sum (`insufficient_balance`), all before the base checks, so a wrong nonce still gets
//! `insufficient_balance`; nothing of ROOT moves except the fee. The credits go through the
//! fail-closed credit of the asset layer.

use heartwood_crypto::transactions::types::{ROOT_ASSET, Transfer};
use heartwood_primitives::{Address, Amount, AssetId};
use heartwood_state::Ledger;

use crate::errors::TxError;
use crate::handlers::{OperationRule, TxEnv, require_held, require_registered, sum_amounts};

/// The rule of `Transfer`.
#[derive(Debug, Clone, Copy)]
pub struct TransferRule;

impl TransferRule {
    /// The sum of the amounts, checked: past `u128` is `amount_overflow`.
    fn amounts_sum(body: &Transfer) -> Result<Amount, TxError> {
        sum_amounts(body.lines.iter().map(|line| line.amount))
    }
}

impl OperationRule for TransferRule {
    type Body = Transfer;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &Transfer) -> Result<(), TxError> {
        // The decoder judged the asset, the count and the amounts; TR-1 is the balance rule of
        // stage 4, so this stage has no rule of its own for ROOT.
        if body.asset_id == ROOT_ASSET {
            return Ok(());
        }
        let asset = AssetId::from_bytes(body.asset_id);
        // The registry is judged before the sum (the records `ac-rules:782` and `783`).
        require_registered(ledger, &asset)?;
        let sum = Self::amounts_sum(body)?;
        require_held(ledger, &env.sender, asset, sum)
    }

    fn root_moved(body: &Transfer) -> Result<Amount, TxError> {
        if body.asset_id != ROOT_ASSET {
            // The fee is in ROOT and the amounts are of the asset: nothing of ROOT moves, and the
            // sum of the amounts is judged in `check`.
            return Ok(Amount::ZERO);
        }
        Self::amounts_sum(body)
    }

    fn effects(env: &TxEnv<'_>, ledger: &mut Ledger, body: &Transfer) -> Result<(), TxError> {
        let total = Self::amounts_sum(body)?;
        let asset = AssetId::from_bytes(body.asset_id);
        ledger.debit(env.sender, asset, total)?;
        for line in &body.lines {
            let (recipient, amount) = (
                Address::from_bytes(line.recipient),
                Amount::new(line.amount),
            );
            if asset.is_root() {
                ledger.credit(recipient, asset, amount)?;
            } else {
                ledger.credit_asset(recipient, asset, amount)?;
            }
        }
        Ok(())
    }
}
