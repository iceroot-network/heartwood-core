//! The start checks of the recovery records of a node's release (`docs/finality.md` section 14.2,
//! "Installation" and "Restart after application"): the facts are gathered here from the store and
//! the restored state; the rules are the plain functions of `heartwood_finality::recovery`
//! ([`restart_refusal`] and [`install_refusals_with_change`]), so the reference's records reach the
//! code that runs.
//!
//! - **Restart identity**, before the state is read back or replayed: a replay writes the decided
//!   rows again from the configured release, so a comparison after it would compare the release
//!   with itself. A decided record (applied or void) that the release no
//!   longer holds, or holds with another hash, refuses the start naming the height of the block that
//!   decided it; a record of the release whose round is at or below the stored tip's round that the
//!   node never decided refuses it naming the height of the first stored block at or past that
//!   round. A store whose state was cleared (`state clear`, `snapshot rollback`) keeps the decided
//!   rows of the blocks at or below the tip it is left with, as it keeps the applied milestone
//!   entries: it is compared like any other store, and its replay then writes the same rows again.
//! - **Installation**, after the state is restored: every record of the release that the node has
//!   not decided and whose round is above the stored tip's, in ascending `(round, set_id)`. A node is
//!   synced for a record when its stored chain holds the record's anchor height; on a node that is
//!   not, the checks of the anchor block, of the current sequence and of the listed accounts are
//!   deferred and the node says once that the record waits for its anchor. A record whose anchor
//!   the local finalized height has passed, where the chain's block at the anchor height is the
//!   anchor, is void at its round: the start says that it will change nothing and judges nothing
//!   else of it (another block there is a conflicting finalized block). A set change pending in the
//!   restored state (recorded, not yet in effect) and elected at or below the record's anchor asks
//!   a synced node for a set id at least the current sequence plus 2. The release's own finality
//!   terms are absent until the release carries a checkpoint, so only local finality is compared.
//!   A refusal stops the start and names the record and the check.
//!
//! Nothing is read on a chain that does not enforce finality (no record can be configured there),
//! and on one whose milestone file names no record the installation has nothing to judge.

use std::cell::RefCell;

use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::BlockId;
use heartwood_crypto::managers::Recovery;
use heartwood_database::{ChainRead, Database, DatabaseError};
use heartwood_finality::recovery::{
    Configured, Decided, InstallFacts, RecordId, RestartRefusal, install_refusals_with_change,
    restart_refusal,
};
use heartwood_state::State;

use crate::chain_state::round_of_timestamp;
use crate::errors::{StartError, StoreError};
use crate::rules::ChainRules;

/// A database result as a start error.
pub(crate) fn db<T>(result: Result<T, DatabaseError>) -> Result<T, StartError> {
    result.map_err(|error| StartError::Store(StoreError::from(error)))
}

/// The round of the stored block at `height`, `None` when the store holds none there.
fn round_at(
    database: &Database,
    milestones: &Milestones,
    height: u32,
) -> Result<Option<u32>, StartError> {
    let Some(block) = db(database.history_at(height))?.map(|row| row.stored) else {
        return Ok(None);
    };
    round_of_timestamp(milestones, block.block.timestamp)
        .map(Some)
        .ok_or_else(|| {
            StartError::Store(StoreError::Corrupt(format!(
                "the round of the stored block at height {height} cannot be read"
            )))
        })
}

/// The height of the first stored block at or below `tip` whose round is at or past `round`, by
/// halving (the rounds of a chain never go down with its height).
fn first_height_at(
    database: &Database,
    milestones: &Milestones,
    tip: u32,
    round: u32,
) -> Result<Option<u32>, StartError> {
    let (mut low, mut high) = (1_u32, tip);
    let mut found = None;
    while low <= high {
        let middle = low.saturating_add(high.saturating_sub(low) / 2);
        match round_at(database, milestones, middle)? {
            Some(at) if at >= round => {
                found = Some(middle);
                if middle == 1 {
                    break;
                }
                high = middle.saturating_sub(1);
            }
            Some(_) => low = middle.saturating_add(1),
            None => break,
        }
    }
    Ok(found)
}

/// The record's hash on the chain of `rules` (the signing scope of a block above the genesis block).
fn hash_of(record: &Recovery, rules: &impl ChainRules) -> [u8; 32] {
    let chain = &rules.block_context(2).scope.chain;
    record.hash(chain.chain_id, &chain.genesis_hash)
}

/// The restart identity check of a store whose tip is at `tip`, before the state is read back or
/// replayed.
pub fn check_restart(
    database: &Database,
    rules: &impl ChainRules,
    tip: u32,
) -> Result<(), StartError> {
    let milestones = rules.milestones();
    if !milestones.enforces_finality_rules_at(2) {
        return Ok(());
    }
    let decided: Vec<Decided> = (db(database.recovery_decisions())?.into_iter())
        .map(|row| Decided {
            id: RecordId {
                round: row.round,
                set_id: row.set_id,
            },
            hash: row.record_hash,
            height: row.height,
        })
        .collect();
    let configured: Vec<Configured> = (milestones.recoveries())
        .map(|record| Configured {
            id: RecordId::from(record),
            hash: hash_of(record, rules),
        })
        .collect();
    if decided.is_empty() && configured.is_empty() {
        return Ok(());
    }
    let tip_round = round_at(database, milestones, tip)?.ok_or_else(|| {
        StartError::Store(StoreError::Corrupt(
            "the store holds no block at its tip".to_owned(),
        ))
    })?;
    let failed: RefCell<Option<StartError>> = RefCell::new(None);
    let first = |round: u32| match first_height_at(database, milestones, tip, round) {
        Ok(found) => found,
        Err(error) => {
            failed.replace(Some(error));
            None
        }
    };
    let refusal = restart_refusal(&decided, &configured, tip_round, first);
    if let Some(error) = failed.into_inner() {
        return Err(error);
    }
    match refusal {
        None => Ok(()),
        Some(RestartRefusal::Changed { id, height }) => Err(StartError::RecoveryChanged {
            round: id.round,
            set_id: id.set_id,
            height,
        }),
        Some(RestartRefusal::NotDecided { id, height }) => Err(StartError::RecoveryNotDecided {
            round: id.round,
            set_id: id.set_id,
            height: height.unwrap_or(tip),
        }),
    }
}

/// The installation checks of the release's records that the node has not decided and whose round
/// is above the round of the tip of `state`, the state the start restored.
pub fn check_install(
    database: &Database,
    rules: &impl ChainRules,
    state: &State,
) -> Result<(), StartError> {
    let milestones = rules.milestones();
    if !milestones.enforces_finality_rules_at(2) || milestones.recoveries().next().is_none() {
        return Ok(());
    }
    let tip = state.height();
    let tip_round = state.round().number();
    let decided = db(database.recovery_decisions())?;
    let local = state.finalized_height().unwrap_or(0);
    let finalized_round = round_at(database, milestones, local.max(1))?.unwrap_or(0);
    let validators = state.ledger().validators();
    let elected = (state.rules())
        .and_then(|rules| rules.set_change().pending)
        .map(|pending| pending.election_height);
    for record in milestones.recoveries() {
        let id = RecordId::from(record);
        if id.round <= tip_round
            || (decided.iter()).any(|row| row.round == id.round && row.set_id == id.set_id)
        {
            continue;
        }
        let anchor = record.anchor_height();
        let synced = tip >= anchor;
        let at_anchor = match synced {
            true => db(database.block_id_at(anchor))?.map(BlockId::from_bytes),
            false => None,
        };
        // Finality has passed the anchor, and the chain's block there is the anchor: the record is
        // void at its round (section 14.2, "A record overtaken by finality"). A node's finality
        // never goes back (fork choice keeps its finalized block, and its finalized height is never
        // lowered), so the record stays void and no other check of it can matter. This is what a
        // restart meets after finality moved on since the record was installed.
        if local > anchor && at_anchor == Some(record.anchor_id()) {
            heartwood_kernel::info!(
                "The recovery record for round {} (set {}) will change nothing: the finalized height {local} is above its anchor at height {anchor}, which is the chain's own block, and finality never goes back, so the record is void at its round",
                id.round,
                id.set_id
            );
            continue;
        }
        // Only a pending change elected at or below the anchor can raise the sequence before the
        // record's round while finality stays at or below the anchor; one elected above it takes
        // effect only once finality has passed the anchor, when the record is void ("Set id bound").
        let change_pending = elected.is_some_and(|election| election <= anchor);
        let facts = InstallFacts {
            synced,
            current_sequence: state.set_sequence(),
            finalized_round,
            release_finalized_height: 0,
            local_finalized_height: local,
            anchor_id_at_height: at_anchor,
            conflicting_finalized: local >= anchor
                && at_anchor.is_some_and(|held| held != record.anchor_id()),
            release_round: 0,
            listed_registered: (record.validators().iter())
                .all(|account| validators.get(account).is_some()),
        };
        let refusals =
            install_refusals_with_change(record, milestones.seats(), &facts, change_pending);
        if let Some(refused) = refusals.first() {
            return Err(StartError::RecoveryInstall {
                round: id.round,
                set_id: id.set_id,
                check: refused.code(),
            });
        }
        if !synced {
            heartwood_kernel::info!(
                "The recovery record for round {} (set {}) waits for its anchor at height {anchor}: the node syncs to it",
                id.round,
                id.set_id
            );
        }
    }
    Ok(())
}
