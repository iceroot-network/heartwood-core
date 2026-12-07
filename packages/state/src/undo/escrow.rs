//! What reverting an escrow operation needs: the before-images of the escrow.
//!
//! Like the asset layer's ([`super::assets`]), the escrow joins the log of before-images. The undo
//! records `EscrowOpened { ids }` and `EscrowClosed { entries }` of `docs/spec/assets.md` section 14
//! state what a revert restores; the images hold exactly that, the entries as they were (absent for
//! the ones opened, present for the ones closed) and the totals of the assets touched.

use std::collections::BTreeMap;

use heartwood_crypto::assets::EscrowId;
use heartwood_primitives::AssetId;

use crate::errors::StateError;
use crate::escrow::{Escrow, EscrowEntry};
use crate::ledger::Ledger;

/// The escrow's part of one scope's before-images.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EscrowImages {
    /// Whether the escrow existed when the scope first touched it (`None`: not touched).
    pub layer: Option<bool>,
    /// The entry of each id the scope touched, as it was (`None`: it was not open).
    pub entries: BTreeMap<EscrowId, Option<EscrowEntry>>,
    /// The total of each asset the scope touched, as it was (`None`: the asset had none).
    pub totals: BTreeMap<AssetId, Option<u128>>,
}

impl EscrowImages {
    /// Whether the scope touched nothing of the escrow.
    pub fn is_empty(&self) -> bool {
        self.layer.is_none() && self.entries.is_empty() && self.totals.is_empty()
    }
}

/// Put `images` back on `ledger`: the escrow's presence, then each entry and each total.
pub fn revert_escrow_undo(ledger: &mut Ledger, images: &EscrowImages) -> Result<(), StateError> {
    let escrow = ledger.parts_mut().escrow;
    match images.layer {
        Some(false) => *escrow = None,
        Some(true) if escrow.is_none() => *escrow = Some(Escrow::new(0)),
        _ => {}
    }
    match escrow.as_mut() {
        Some(escrow) => {
            for (id, image) in &images.entries {
                escrow.restore_entry(*id, *image);
            }
            for (asset, image) in &images.totals {
                escrow.restore_total(*asset, *image);
            }
            Ok(())
        }
        None if images.entries.values().any(Option::is_some) => Err(StateError::Invariant(
            "an escrow image is put back onto a state without the escrow",
        )),
        None => Ok(()),
    }
}
