//! The migration `ac1-asset-record`: the asset layer comes into existence. Every existing asset
//! record (only ROOT's can exist, and ROOT has no stored record) gets the metadata pointer `None`
//! and the asset authority held by the protocol, which is how ROOT answers already; the registry
//! exists from then on, empty, and the digest gains its `assets` section.
//!
//! It changes no byte of a section that exists. Its undo is the image of the layer's presence in the
//! scope it ran in.

use crate::errors::StateError;
use crate::ledger::Ledger;

/// Run the migration on `ledger` at the block `since`: create the empty registry. Journaled in the
/// open scope.
pub fn apply_ac1_asset_record(ledger: &mut Ledger, since: u32) -> Result<(), StateError> {
    ledger.activate_assets(since)
}
