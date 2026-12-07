//! `ASSET_METADATA_UPDATE` (3 / 1): the rule, `docs/spec/assets.md` section 11.
//!
//! The asset is registered (`asset_not_found`); its asset authority is `held` with the sender as
//! holder (the shared slot rule: `asset_has_no_authority`, `authority_renounced`,
//! `not_authority_holder`); the new metadata differs from the current one as a whole, the pair (URI,
//! content hash) or none against none (`metadata_unchanged`). Effect: replace `metadata`.

use heartwood_crypto::assets::AssetMetadataUpdate;
use heartwood_state::{Ledger, Refusal};

use super::authority::{guard, held_by, registry, slot_of};
use crate::errors::TxError;
use crate::handlers::{OperationRule, TxEnv};

/// The rule of `ASSET_METADATA_UPDATE`.
#[derive(Debug, Clone, Copy)]
pub struct AssetMetadataUpdateRule;

impl OperationRule for AssetMetadataUpdateRule {
    type Body = AssetMetadataUpdate;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &AssetMetadataUpdate) -> Result<(), TxError> {
        guard(env)?;
        let slot = slot_of(ledger, &body.asset)?;
        held_by(&slot, &env.sender)?;
        // A holder exists only for a native asset, whose record is in the registry.
        let current = registry(ledger)?
            .get(&body.asset)
            .map(|record| &record.metadata);
        if current == Some(&body.metadata) {
            return Err(Refusal::MetadataUnchanged.into());
        }
        Ok(())
    }

    fn effects(
        _env: &TxEnv<'_>,
        ledger: &mut Ledger,
        body: &AssetMetadataUpdate,
    ) -> Result<(), TxError> {
        ledger.set_metadata(&body.asset, body.metadata.clone())?;
        Ok(())
    }
}
