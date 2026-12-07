//! What reverting an asset operation needs: the before-images of the asset layer.
//!
//! The node's undo is a log of before-images ([`super::UndoLog`]); the asset layer joins it the way
//! the other records did. The seven undo records of `docs/spec/assets.md` section 14 state what a
//! revert restores, and the images restore exactly that, without reading the block body again:
//!
//! - `AssetCreated`: the registry record and the supply counters are put back absent, the balance
//!   rows of the accounts the creation credited go back with the account images;
//! - `AssetExit`: the account image and the supply image;
//! - `Metadata { previous }` and `Authority { role, previous }`: the image of the asset's record,
//!   which holds the previous pointer and the previous slot, holder and pending included;
//! - the migration `ac1-asset-record`: the image of the layer's presence, taken first.

use std::collections::BTreeMap;

use heartwood_primitives::AssetId;

use crate::assets::record::AssetRecord;
use crate::errors::StateError;
use crate::ledger::Ledger;

/// The asset layer's part of one scope's before-images.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AssetImages {
    /// Whether the asset layer existed when the scope first touched it (`None`: not touched).
    pub layer: Option<bool>,
    /// The record of each asset the scope touched, ascending by id, as it was (`None`: absent).
    pub records: BTreeMap<AssetId, Option<AssetRecord>>,
}

impl AssetImages {
    /// Whether the scope touched nothing of the asset layer.
    pub fn is_empty(&self) -> bool {
        self.layer.is_none() && self.records.is_empty()
    }
}

/// Put `images` back on `ledger`: the layer's presence, then each record.
pub fn revert_asset_undo(ledger: &mut Ledger, images: &AssetImages) -> Result<(), StateError> {
    let assets = ledger.parts_mut().assets;
    match images.layer {
        Some(false) => *assets = None,
        Some(true) if assets.is_none() => {
            *assets = Some(crate::assets::registry::AssetRegistry::new(0));
        }
        _ => {}
    }
    if let Some(registry) = assets.as_mut() {
        for (id, image) in &images.records {
            registry.restore(*id, image.clone());
        }
    } else if images.records.values().any(Option::is_some) {
        return Err(StateError::Invariant(
            "a record image is put back onto a state without the asset layer",
        ));
    }
    Ok(())
}
