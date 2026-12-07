//! The migration `ac2-escrow`: the escrow and its totals come into existence, empty, and the digest
//! gains its `escrow` section. It runs once, inside the block at which `seedbed.timeLocks` takes
//! effect and after `ac1-asset-record`, before the block's first transaction; it changes no byte of a
//! section that exists. Its undo is the image of the escrow's presence in the scope it ran in.

use crate::errors::StateError;
use crate::ledger::Ledger;

/// Run the migration on `ledger` at the block `since`: create the empty escrow. Journaled in the
/// open scope.
pub fn apply_ac2_escrow(ledger: &mut Ledger, since: u32) -> Result<(), StateError> {
    ledger.activate_escrow(since)
}
