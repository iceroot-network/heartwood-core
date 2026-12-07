//! `ASSET_CREATE` (3 / 0): the rule, `docs/spec/assets.md` section 11.
//!
//! The derived AssetID (section 5: the chain, the creator and the transaction's nonce) is not
//! registered (`asset_already_exists`, a guard that no input reaches; the list was checked at
//! decode). Effects: register the record of 9.1 (no metadata yet unless the body gives it, the
//! asset authority held by the creator); credit each list recipient its amount and the creator the
//! remainder `supply - sum` (an entry for the creator adds to it; a credit of zero is not made);
//! `issued` and `hosted` = supply. Every credit goes through the fail-closed credit of the asset
//! layer: a sum past 128 bits is an internal error, never a refusal.

use heartwood_crypto::assets::{AssetCreate, native_asset_id};
use heartwood_primitives::{Amount, AssetId};
use heartwood_state::assets::record::AssetRecord;
use heartwood_state::{Ledger, Refusal};

use super::authority::{guard, registry};
use crate::errors::TxError;
use crate::handlers::{OperationRule, TxEnv};

/// The AssetID this creation makes: the chain binding of the context, the sender and the nonce.
fn derived_id(env: &TxEnv<'_>) -> AssetId {
    let chain = &env.ctx.scope.chain;
    native_asset_id(chain.chain_id, &chain.genesis_hash, &env.sender, env.nonce)
}

/// The rule of `ASSET_CREATE`.
#[derive(Debug, Clone, Copy)]
pub struct AssetCreateRule;

impl OperationRule for AssetCreateRule {
    type Body = AssetCreate;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, _body: &AssetCreate) -> Result<(), TxError> {
        guard(env)?;
        if registry(ledger)?.get(&derived_id(env)).is_some() {
            return Err(Refusal::AssetAlreadyExists.into());
        }
        Ok(())
    }

    fn effects(env: &TxEnv<'_>, ledger: &mut Ledger, body: &AssetCreate) -> Result<(), TxError> {
        let id = derived_id(env);
        let mut record = AssetRecord::native(
            id,
            body.name.clone(),
            body.symbol.clone(),
            body.decimals,
            env.sender,
        );
        record.metadata = body.metadata.clone();
        ledger.register_native(record)?;
        for entry in body.distribution() {
            ledger.credit_asset(entry.recipient, id, Amount::new(entry.amount))?;
        }
        let remainder = body.remainder();
        if remainder > 0 {
            ledger.credit_asset(env.sender, id, Amount::new(remainder))?;
        }
        ledger.record_issued(id, Amount::new(body.supply()))?;
        Ok(())
    }
}
