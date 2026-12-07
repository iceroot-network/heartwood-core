//! 7.6 `BURN` (2 / 0): the rule (group ID2-L), `docs/spec/operations.md` section 7.6.
//!
//! BU-1 the amount is at least `burn.minimumAmount` (`burn_below_minimum`). The fee floor of a ROOT
//! burn is 0; the balance rule of stage 4 covers the amount plus the fee, so `root_moved` is the
//! amount. Effects: the sender is debited the amount and ROOT's `burned` grows by it.
//!
//! A burn of another asset (`docs/spec/assets.md` section 11) is registered (`asset_not_found`),
//! has no minimum, pays the ordinary fee, and the sender holds the amount (`insufficient_balance`,
//! before the base checks); nothing of ROOT moves except the fee. Effects: debit, `burned` += amount
//! (`hosted` -= amount with the debit) of that asset.

use heartwood_crypto::transactions::types::{Burn, ROOT_ASSET};
use heartwood_primitives::{Amount, AssetId};
use heartwood_state::errors::StateError;
use heartwood_state::{Ledger, Refusal};

use crate::errors::TxError;
use crate::handlers::{OperationRule, TxEnv, require_held, require_registered};

/// The rule of `Burn`.
#[derive(Debug, Clone, Copy)]
pub struct BurnRule;

impl OperationRule for BurnRule {
    type Body = Burn;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &Burn) -> Result<(), TxError> {
        if body.asset_id != ROOT_ASSET {
            let asset = AssetId::from_bytes(body.asset_id);
            require_registered(ledger, &asset)?;
            return require_held(ledger, &env.sender, asset, Amount::new(body.amount));
        }
        // BU-1. A node checks that the milestone sets the minimum before it starts.
        let minimum = env
            .ctx
            .params
            .burn_minimum_amount
            .ok_or(StateError::Invariant(
                "burn.minimumAmount of the milestone is unset",
            ))?;
        if body.amount < minimum {
            return Err(Refusal::BurnBelowMinimum.into());
        }
        Ok(())
    }

    fn root_moved(body: &Burn) -> Result<Amount, TxError> {
        if body.asset_id != ROOT_ASSET {
            return Ok(Amount::ZERO);
        }
        Ok(Amount::new(body.amount))
    }

    fn effects(env: &TxEnv<'_>, ledger: &mut Ledger, body: &Burn) -> Result<(), TxError> {
        let (asset, amount) = (AssetId::from_bytes(body.asset_id), Amount::new(body.amount));
        ledger.debit(env.sender, asset, amount)?;
        ledger.record_burned(asset, amount)?;
        Ok(())
    }
}
