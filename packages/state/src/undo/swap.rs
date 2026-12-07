//! What reverting a swap needs, and the one place that names the operation undo records.
//!
//! A swap moves units between the maker and the taker, advances the maker's nonce and may bind the
//! key the offer carries to the maker (the account and the key index). Each of those is a record the
//! scope's log holds a before-image of, so the revert of a swap is the restore of its scope's log: the
//! maker's nonce, the key binding and both balances come back with it, the account and the key index
//! of a bound maker included (`docs/spec/assets.md` section 14, `Swap { maker_nonce, key_bound,
//! key_index_undo }`).

use crate::errors::StateError;
use crate::ledger::Ledger;
use crate::undo::UndoLog;

/// The undo record of a swap: the before-images of the scope that applied it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapUndo {
    /// The images of the swap's scope: both parties' accounts (the maker's nonce and key record
    /// included), the key index entry of a key the swap bound, and the supply counters.
    pub images: UndoLog,
}

impl SwapUndo {
    /// The undo of a swap whose scope's log is `images`.
    pub fn new(images: UndoLog) -> SwapUndo {
        SwapUndo { images }
    }

    /// The maker's nonce before the swap, when the swap touched the maker's account: `maker`'s
    /// image in the log (`None` for an account that did not exist, whose nonce was 0).
    pub fn maker_nonce(&self, maker: &heartwood_primitives::Address) -> Option<u64> {
        self.images
            .account_images()
            .get(maker)
            .map(|image| image.as_ref().map_or(0, |account| account.nonce()))
    }

    /// Whether the swap bound a key: the log holds an image of a key-index entry.
    pub fn key_bound(&self) -> bool {
        self.images.touched_keys().next().is_some()
    }
}

/// Revert `undo` on `ledger`: put the images back.
pub fn revert_swap_undo(ledger: &mut Ledger, undo: &SwapUndo) -> Result<(), StateError> {
    ledger.restore(&undo.images)
}
