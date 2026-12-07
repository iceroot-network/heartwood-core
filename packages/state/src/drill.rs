//! The migration drill's state side (feature `migration-drill`, a TEST seam that no default build
//! and no release build enables).
//!
//! A change to the shape of the state is a one-shot deterministic migration at the activation
//! height, with undo: the milestone that activates it names the migration, the block at the
//! milestone's effective height runs it exactly once inside the same state transaction, a replay
//! gives the state after that block, and reverting that block restores the state before it exactly.
//! No such change has happened yet, so the drill rehearses the machinery with a migration that
//! exists only for it.
//!
//! The milestone key is `drill.migration` (`heartwood-crypto`, same feature): an entry that sets it
//! to `true` starts the migration at the entry's effective height ([`Params::effective_height`]; on
//! a chain by slot at the first block at or after the entry's height that opens a round, whatever
//! entries land there with it), and only there; later entries inherit the key but do not start it
//! again.
//!
//! The migration changes the name records: every registered name's `transfer_count` grows by one,
//! once. The records, their undo images, their store rows and their section of the state digest all
//! exist already, so the drill exercises the hook and the undo and does not add a second shape of
//! the state to the default code. The count is chosen because a second run would show: the
//! migration is not idempotent. A name registered after the migration is not touched by it. The
//! field's meaning (claims) is bent for the drill alone; a chain that carries the key is a drill
//! chain.
//!
//! The undo of the migration is the first entry of the block's transaction logs, so a revert, which
//! takes the logs back from the last, restores it after everything the block's transactions did.

use heartwood_crypto::Params;
use heartwood_primitives::Name;

use crate::errors::StateError;
use crate::ledger::Ledger;
use crate::undo::{TxUndo, UndoLog};

/// Whether the block at `height`, judged under `params`, runs the drill's migration: the entry in
/// force sets `drill.migration` itself and the block is the first one under it.
pub fn is_due(params: &Params, height: u32) -> bool {
    params.starts_drill_migration() && u64::from(height) == params.effective_height()
}

/// Whether a block of a chain by slot, judged under `params`, runs the migration: the block opens
/// a round, and an entry at or below the one in force that sets `drill.migration` itself lies above
/// the height that opened the round before (`opened_before`, the height of the block that opened
/// the round the block's parent is in). So the migration runs once, at the first block that opens a
/// round at or after the flagged entry's height, whatever entries land with it.
pub fn is_due_by_slot(params: &Params, opens_round: bool, opened_before: Option<u32>) -> bool {
    opens_round
        && params
            .drill_since()
            .zip(opened_before)
            .is_some_and(|(since, opened)| since > opened)
}

/// Runs the migration on `ledger` when it is due, in a scope of its own, and hands over the undo
/// log. `None` when nothing is due. A migration that fails has put back nothing itself: the block's
/// scope, which encloses this one, holds the images. `by_slot` is, on a chain by slot, whether the
/// block is due by [`is_due_by_slot`], and `None` by height, where [`is_due`] decides.
pub(crate) fn run_if_due(
    ledger: &mut Ledger,
    params: &Params,
    height: u32,
    by_slot: Option<bool>,
) -> Result<Option<UndoLog>, StateError> {
    if !by_slot.unwrap_or_else(|| is_due(params, height)) {
        return Ok(None);
    }
    ledger.begin_scope();
    let ran = migrate_names(ledger);
    let log = ledger.end_scope();
    ran?;
    Ok(Some(log))
}

/// The block's transaction logs with the migration's in front, when there was one.
pub(crate) fn migration_first(migration: Option<UndoLog>, mut logs: Vec<TxUndo>) -> Vec<TxUndo> {
    if let Some(log) = migration {
        logs.insert(0, log);
    }
    logs
}

/// The migration: every name record's `transfer_count` grows by one. A count that would pass
/// `u32::MAX` is an invariant error, as it is for a claim.
pub(crate) fn migrate_names(ledger: &mut Ledger) -> Result<(), StateError> {
    let records: Vec<(Name, crate::names::NameRecord)> = ledger
        .names()
        .iter()
        .map(|(name, record)| (name.clone(), record.clone()))
        .collect();
    for (name, mut record) in records {
        record.transfer_count =
            record
                .transfer_count
                .checked_add(1)
                .ok_or(StateError::Invariant(
                    "the drill's migration overflows a count",
                ))?;
        ledger.rewrite_name_record(&name, record)?;
    }
    Ok(())
}
