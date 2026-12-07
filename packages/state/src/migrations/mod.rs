//! The one-shot state migrations of the asset release (`docs/spec/assets.md` section 14): each
//! runs once, inside the block at which its feature takes effect, before the block's first
//! transaction, and its undo restores the state's earlier shape exactly.
//!
//! A migration is due at a block judged under `params` when the feature is on in them and the state
//! does not hold the layer yet. The params are the round-aware ones of the block (the entry takes
//! effect at the first block at or after its height that opens a round), so the first block under
//! the entry is the one that finds the layer missing, and the layer's presence makes the migration
//! run once and never twice, whatever entries share the height.

use heartwood_crypto::Params;

use crate::errors::StateError;
use crate::ledger::Ledger;
use crate::undo::UndoLog;

pub mod ac1_asset_record;
pub mod ac2_escrow;

/// Whether `ac1-asset-record` is due: the asset switch is on and the registry does not exist.
pub fn assets_due(ledger: &Ledger, params: &Params) -> bool {
    params.seedbed_features().assets && ledger.assets().is_none()
}

/// Whether `ac2-escrow` is due: the time-lock switch is on and the escrow does not exist.
pub fn escrow_due(ledger: &Ledger, params: &Params) -> bool {
    params.seedbed_features().time_locks && ledger.escrow().is_none()
}

/// Run the migrations that are due under `params`, in the order of the release
/// (`ac1-asset-record`, then `ac2-escrow`).
pub fn run_due(ledger: &mut Ledger, params: &Params, height: u32) -> Result<(), StateError> {
    if assets_due(ledger, params) {
        ac1_asset_record::apply_ac1_asset_record(ledger, height)?;
    }
    if escrow_due(ledger, params) {
        ac2_escrow::apply_ac2_escrow(ledger, height)?;
    }
    Ok(())
}

/// [`run_due`] in a scope of its own: the log of what it changed, `None` when nothing was due. A
/// failing migration put back nothing itself; the block's scope holds the images.
pub(crate) fn run_scoped(
    ledger: &mut Ledger,
    params: &Params,
    height: u32,
) -> Result<Option<UndoLog>, StateError> {
    ledger.begin_scope();
    let ran = run_due(ledger, params, height);
    let log = ledger.end_scope();
    ran?;
    Ok((!log.is_empty()).then_some(log))
}
