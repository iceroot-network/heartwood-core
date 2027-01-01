//! `snapshot rollback`: the rollback of the stored chain to the last block of a finished round,
//! done on the store in one transaction, and the clear of the state records (`state clear`).
//!
//! The rollback lands on the last block of the round before the requested height's round, strictly
//! below the requested height, and deletes the rows above it. On a chain whose rounds are counted by
//! slot the round of each stored block is read from its slot (its timestamp divided by the first
//! entry's `blockTime`): a round holds at most one block per seat, so the block before its first
//! lies at most that many heights below the requested one. The rollback deletes the blocks, their
//! transactions, the undo records, the missed-slot rows and the milestone entries above the
//! landing block. The state tables go with
//! them in the same transaction, so that the next start finds no state records and replays the
//! state from the genesis block over the blocks that are left ([`restore()`](crate::restore())).
//! Both commands keep the applied milestone entries at or below the tip they leave: on a chain
//! that enforces finality the next start compares them with the configured entries before it
//! replays, and refuses a changed one. The pool's
//! storage is not touched here: `pool clear` is the pool's own marker (`clear-pool.lock`), read
//! when the pool storage opens. The marker rule of `heartwood_cli::recovery` (the file must be
//! the user's own, of its kind, not writable by every user) is that command's and the start's.
//!
//! The state is never rolled back in memory by this module: it runs on a stopped node's store.
//!
//! The operator's rollback ([`plan_judged`]) first makes the start's check of the first milestone
//! entry ([`first_entry`]): a store whose applied entry at height 1 is not the configured one, or
//! that holds none, is refused before a plan is made, as the plan's rounds and the question
//! whether the chain enforces finality are both read from the configuration.
//!
//! While a marker of an owed finality anchor write is there (`<data>/finality-anchor.owed` or
//! `<data>/database/finality-anchor.owed`, left by a relay whose write of the anchor file failed),
//! or a marker's place cannot be looked at or a marker there cannot be read, the operator's
//! rollback is then refused before anything is deleted, whatever its target
//! ([`unless_anchor_owed`]): the anchor file may be below a finalized height the relay served. The
//! markers are judged before the anchor file, on every network, so a file that may be behind is
//! not judged.
//!
//! On a relay that enforces finality the operator's rollback is then judged against the relay's
//! finality anchor file ([`judge`], [`within_anchor`]): a target below the file's height, and a
//! file the start would refuse, refuse the rollback before anything is deleted. Without the file
//! the rollback goes on: deleting the file by hand is the way below the anchor.

use std::path::{Path, PathBuf};

use heartwood_crypto::Milestones;
use heartwood_database::{ChainRead, Database};
use heartwood_kernel::calculate_round;
use heartwood_kernel::log::Level;
use heartwood_state::slot_rounds::{RoundRules, slot_of};
use thiserror::Error;

use crate::chain_state::round_rules;
use crate::commit::ChainStore;
use crate::errors::StoreError;
use crate::finality_anchor::{self, AnchorFileError, AnchorRecord};
use crate::milestones::{FirstEntry, entry_rows, first_entry};

/// The first line of a rollback that is not refused before it starts.
const START: &str = "Rolling back the blockchain";
/// The command's line when neither flag asks for a rollback.
const NO_REQUEST: &str = "Please specify either a height or number of blocks to roll back";

/// What a rollback would do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollbackPlan {
    /// The stored tip.
    pub current: u32,
    /// The requested height (`--height`, or the tip minus `--number`).
    pub requested: i64,
    /// The requested height's round.
    pub round: u64,
    /// The landing block: the last block before that round (by height its first height minus 1).
    pub target: u32,
}

impl RollbackPlan {
    /// The log lines written before anything is deleted: "Rolling back the blockchain" and "Last
    /// block height is: `<current>`".
    pub fn opening(&self) -> Vec<String> {
        vec![START.to_owned(), last_height(self.current)]
    }
}

/// What a rollback did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rolled {
    /// The tip before.
    pub from: u32,
    /// The tip after: the plan's target.
    pub target: u32,
    /// The requested height's round, which the last line names.
    pub round: u64,
    /// The blocks deleted.
    pub blocks: u32,
}

impl Rolled {
    /// The line written after the deletion: "Rolling back blockchain to last finished round `<r>`
    /// with last block height `<h>`".
    pub fn landing(&self, _plan: &RollbackPlan) -> String {
        format!(
            "Rolling back blockchain to last finished round {} with last block height {}",
            self.round, self.target
        )
    }
}

/// Why a rollback changes nothing.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RollbackRefusal {
    /// Neither `--height` nor `--number` was given (or both were 0).
    #[error("{}", NO_REQUEST)]
    NoRequest,
    /// The height is not above 0.
    #[error("Rollback height {height} is invalid")]
    Invalid {
        /// The requested height.
        height: i64,
    },
    /// The height is above the stored tip.
    #[error("Rollback height {height} is above the current height {current}")]
    AboveCurrent {
        /// The requested height.
        height: i64,
        /// The stored tip.
        current: u32,
    },
    /// A height of round 1: there is no block before the round.
    #[error("Cannot find block on height {round_height}")]
    NoBlock {
        /// The first height of the requested height's round.
        round_height: u32,
        /// The stored tip.
        current: u32,
    },
    /// The target lies below the finality anchor of the relay's file.
    #[error("{}", below_anchor(*.target, .anchor, .path))]
    BelowAnchor {
        /// The landing block's height.
        target: u32,
        /// The stored tip.
        current: u32,
        /// The file's anchor (boxed, so that the refusal stays small).
        anchor: Box<AnchorRecord>,
        /// The file.
        path: PathBuf,
    },
    /// The relay's finality anchor file is one the start refuses.
    #[error(
        "The rollback is refused: the finality anchor file is not read ({refused}), and the next start would stop on it too"
    )]
    AnchorFile {
        /// The stored tip.
        current: u32,
        /// The file and why it is refused.
        refused: AnchorFileError,
    },
    /// The marker of an owed finality anchor write is there.
    #[error(
        "The rollback is refused while {} is there: the finality anchor may be behind the node's finalized height; a marker that holds a height is removed by a start of the node that writes the anchor, a marker that holds no height is removed by no start and is deleted by hand once the anchor is up to date; or delete the anchor and both markers by hand",
        .path.display()
    )]
    AnchorOwed {
        /// The stored tip.
        current: u32,
        /// The marker.
        path: PathBuf,
    },
    /// Whether a marker of an owed finality anchor write is there cannot be told.
    #[error(
        "The rollback is refused: whether {} is there cannot be told ({reason}), so the finality anchor may be behind the node's finalized height",
        .path.display()
    )]
    AnchorUnknown {
        /// The stored tip.
        current: u32,
        /// The marker's path.
        path: PathBuf,
        /// The system's error.
        reason: String,
    },
    /// The rollback would remove more blocks than the relay's bound allows.
    #[error(
        "The rollback is refused: it removes {blocks} blocks, more than databaseRollback.maxBlockRewind ({max}) of the heartwood-blockchain entry in the relay profile of app.json allows; raise it there for a longer rollback"
    )]
    TooFar {
        /// The stored tip.
        current: u32,
        /// The blocks the plan removes.
        blocks: u32,
        /// The bound.
        max: u32,
    },
    /// The store's applied first milestone entry is not the configured one, or the store holds
    /// none: the start would refuse it too.
    #[error("The rollback is refused: {0}")]
    FirstEntry(#[from] FirstEntry),
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl RollbackRefusal {
    /// The lines that say why, each with its level, in order.
    pub fn lines(&self) -> Vec<(Level, String)> {
        let refused = |text: String| vec![(Level::Info, START.to_owned()), (Level::Error, text)];
        match self {
            RollbackRefusal::NoRequest => vec![(Level::Error, NO_REQUEST.to_owned())],
            RollbackRefusal::Invalid { .. }
            | RollbackRefusal::AboveCurrent { .. }
            | RollbackRefusal::FirstEntry(_) => refused(self.to_string()),
            RollbackRefusal::BelowAnchor { current, .. }
            | RollbackRefusal::AnchorFile { current, .. }
            | RollbackRefusal::AnchorOwed { current, .. }
            | RollbackRefusal::AnchorUnknown { current, .. }
            | RollbackRefusal::TooFar { current, .. } => vec![
                (Level::Info, START.to_owned()),
                (Level::Info, last_height(*current)),
                (Level::Error, self.to_string()),
            ],
            RollbackRefusal::NoBlock { current, .. } => vec![
                (Level::Info, START.to_owned()),
                (Level::Info, last_height(*current)),
                (Level::Error, "Rollback failed".to_owned()),
                (Level::Error, format!("Error: {self}")),
            ],
            RollbackRefusal::Store(error) => vec![
                (Level::Error, "Rollback failed".to_owned()),
                (Level::Error, error.to_string()),
            ],
        }
    }
}

/// The operator's rollback of `plan` on the relay whose data directory is `data`, judged before
/// anything is deleted: while a marker of an owed finality anchor write is there (anything at the
/// path beside the file or in the store's directory, looked at in that order) it is refused,
/// whatever the target, naming the first found; a path that cannot be looked at, and a marker
/// that is there and cannot be read, refuses it too, naming that path; without either marker,
/// the plan as it is. The markers are only looked at and read.
pub fn unless_anchor_owed(
    plan: RollbackPlan,
    data: &Path,
) -> Result<RollbackPlan, RollbackRefusal> {
    for marker in finality_anchor::markers_in(data) {
        match finality_anchor::owed_at(&marker) {
            Ok(None) => {}
            Err(error) => {
                return Err(RollbackRefusal::AnchorUnknown {
                    current: plan.current,
                    path: marker,
                    reason: error.to_string(),
                });
            }
            Ok(Some(_)) => {
                return Err(RollbackRefusal::AnchorOwed {
                    current: plan.current,
                    path: marker,
                });
            }
        }
    }
    Ok(plan)
}

/// The refusal of a rollback to `target` below the finality anchor `anchor` of the file at `path`.
fn below_anchor(target: u32, anchor: &AnchorRecord, path: &Path) -> String {
    format!(
        "The rollback to height {target} is refused: it goes below the finality anchor at height {} ({}). To go below the anchor, delete {} by hand first; the next start then has no anchor and syncs from its peers",
        anchor.height,
        finality_anchor::hex(anchor.block_id.as_bytes()),
        path.display()
    )
}

/// On a relay that enforces finality, judge `plan` against the finality anchor file at `path` of
/// the chain `(chain id, genesis hash)` before anything is deleted: a target below the file's
/// height is refused (a target at it or above goes on), and so is a file the start would refuse,
/// whatever the target. No file (the genesis anchor) refuses nothing. The file is only read.
pub fn within_anchor(
    plan: &RollbackPlan,
    path: &Path,
    (chain_id, genesis_hash): (u64, [u8; 32]),
) -> Result<(), RollbackRefusal> {
    let current = plan.current;
    match finality_anchor::read(path, chain_id, &genesis_hash) {
        Ok(Some(anchor)) if plan.target < anchor.height => Err(RollbackRefusal::BelowAnchor {
            target: plan.target,
            current,
            anchor: Box::new(anchor),
            path: path.to_owned(),
        }),
        Ok(_) => Ok(()),
        Err(refused) => Err(RollbackRefusal::AnchorFile { current, refused }),
    }
}

/// The operator's judgement of `plan` on the relay whose data directory is `data`, before anything
/// is deleted: where `milestones` enforce finality (the relay then reads and writes the anchor
/// file), [`within_anchor`] on the file of `data`; elsewhere the plan as it is. The plan to carry
/// out, or the refusal.
pub fn judge(
    plan: RollbackPlan,
    milestones: &Milestones,
    data: &Path,
    chain: (u64, [u8; 32]),
) -> Result<RollbackPlan, RollbackRefusal> {
    if milestones.enforces_finality_rules_at(2) {
        within_anchor(&plan, &finality_anchor::path_in(data), chain)?;
    }
    Ok(plan)
}

/// The operator's rollback on the store `database` (tip `current`) of the relay whose data
/// directory is `data`, judged before anything is deleted. First the start's check of the first
/// milestone entry ([`first_entry`]) on the stored entries and those of `milestones`: both the
/// plan and the anchor's judgement read `milestones`, so a file whose first entry is not the one
/// the chain applied (one that drops the enforcement key, say) is refused before either. Then
/// the plan for `request` ([`plan_on`]), the markers of an owed anchor write
/// ([`unless_anchor_owed`], on every network) and the anchor's judgement ([`judge`]).
pub fn plan_judged(
    database: &impl ChainRead,
    request: (Option<i64>, Option<i64>),
    current: u32,
    milestones: &Milestones,
    data: &Path,
    chain: (u64, [u8; 32]),
) -> Result<RollbackPlan, RollbackRefusal> {
    plan_judged_in(database, request, current, milestones, (data, data), chain)
}

/// Judge a rollback on a selected store. Check both roots for debt before
/// trusting the anchor, which always belongs to the stable data directory.
pub fn plan_judged_in(
    database: &impl ChainRead,
    request: (Option<i64>, Option<i64>),
    current: u32,
    milestones: &Milestones,
    (data, stores): (&Path, &Path),
    chain: (u64, [u8; 32]),
) -> Result<RollbackPlan, RollbackRefusal> {
    let stored = database.milestone_entries().map_err(StoreError::from)?;
    first_entry(&stored, &entry_rows(milestones))?;
    let plan = plan_on(database, request, current, milestones)?;
    let plan = unless_anchor_owed(plan, data)?;
    if data != stores {
        unless_anchor_owed(plan, stores)?;
    }
    judge(plan, milestones, data, chain)
}

/// `plan` within the relay's bound `max` (`databaseRollback.maxBlockRewind`): a rollback that removes
/// more blocks is refused before anything is deleted.
pub fn within_bound(plan: RollbackPlan, max: u32) -> Result<RollbackPlan, RollbackRefusal> {
    let (current, blocks) = (plan.current, plan.current.saturating_sub(plan.target));
    match blocks > max {
        true => Err(RollbackRefusal::TooFar {
            current,
            blocks,
            max,
        }),
        false => Ok(plan),
    }
}

/// The line of the stored tip, logged before the rollback looks up its target.
fn last_height(current: u32) -> String {
    format!("Last block height is: {current}")
}

/// Plan the rollback to the last block of the round before the requested height's round: to
/// `height`, else `number` blocks back, from the tip `current`. On a chain whose rounds are counted
/// by slot, `slot_at` answers the slot of the stored block at a height; by height it is not read.
pub fn plan(
    height: Option<i64>,
    number: Option<i64>,
    current: u32,
    milestones: &Milestones,
    slot_at: impl Fn(u32) -> Result<u32, StoreError>,
) -> Result<RollbackPlan, RollbackRefusal> {
    let given = |flag: Option<i64>| flag.filter(|&value| value != 0);
    let requested = match (given(height), given(number)) {
        (Some(height), _) => height,
        (None, Some(number)) => i64::from(current).saturating_sub(number),
        (None, None) => return Err(RollbackRefusal::NoRequest),
    };
    if requested <= 0 {
        return Err(RollbackRefusal::Invalid { height: requested });
    }
    let Some(below) = u32::try_from(requested).ok().filter(|&h| h <= current) else {
        return Err(RollbackRefusal::AboveCurrent {
            height: requested,
            current,
        });
    };
    if let Some(rules) = round_rules(milestones, 1)
        .ok()
        .filter(RoundRules::is_by_slot)
    {
        return by_slot((requested, below, current), &rules, slot_at);
    }
    let info = calculate_round(below, milestones);
    let round_height = u32::try_from(info.round_height).unwrap_or(u32::MAX);
    match round_height.checked_sub(1).filter(|&target| target >= 1) {
        Some(target) => Ok(RollbackPlan {
            current,
            requested,
            round: info.round,
            target,
        }),
        None => Err(RollbackRefusal::NoBlock {
            round_height,
            current,
        }),
    }
}

/// [`plan`] on the stored chain of `database`: the slot of each block it reads is the stored
/// header's timestamp divided by the first entry's `blockTime`.
pub fn plan_on(
    database: &impl ChainRead,
    (height, number): (Option<i64>, Option<i64>),
    current: u32,
    milestones: &Milestones,
) -> Result<RollbackPlan, RollbackRefusal> {
    let block_time = milestones.at(1).block_time.unwrap_or(0);
    let slot_at = |at: u32| {
        let block = (database.block_at(at)?)
            .ok_or_else(|| StoreError::Corrupt(format!("no stored block at height {at}")))?;
        slot_of(block.block.timestamp, block_time)
            .map_err(|error| StoreError::Corrupt(error.to_string()))
    };
    plan(height, number, current, milestones, slot_at)
}

/// The plan by slot for the height `below` (requested as `requested`, the tip at `current`): the
/// last block whose round is below the round of the block at `below`. The first round is opened by
/// the genesis block, so a height of it has no block before its round.
fn by_slot(
    (requested, below, current): (i64, u32, u32),
    rules: &RoundRules,
    slot_at: impl Fn(u32) -> Result<u32, StoreError>,
) -> Result<RollbackPlan, RollbackRefusal> {
    let round_at = |at: u32| -> Result<u32, StoreError> {
        let slot = slot_at(at)?;
        (rules.round_of_block(at, slot)).map_err(|error| {
            StoreError::Corrupt(format!("the stored block at height {at}: {error}"))
        })
    };
    let round = round_at(below)?;
    let first = rules.scheme().origin().map_or(1, |origin| origin.round);
    if round <= first {
        return Err(RollbackRefusal::NoBlock {
            round_height: 1,
            current,
        });
    }
    let mut at = below;
    for _ in 0..rules.seats() {
        at = match at.checked_sub(1) {
            Some(lower) if lower >= 1 => lower,
            _ => break,
        };
        if round_at(at)? < round {
            return Ok(RollbackPlan {
                current,
                requested,
                round: u64::from(round),
                target: at,
            });
        }
    }
    Err(RollbackRefusal::Store(StoreError::Corrupt(format!(
        "round {round} holds more blocks below height {below} than it has seats"
    ))))
}

/// Carry out `plan` in one transaction: the rows above the target and the state tables, then the
/// commit. The next start replays the state over the blocks that are left. The transaction is not
/// split (`databaseRollback.steps` is not read), so a rollback that fails leaves the store as it
/// was; its size is bounded by `databaseRollback.maxBlockRewind` ([`within_bound`]).
pub fn roll_back(store: &mut ChainStore, plan: &RollbackPlan) -> Result<Rolled, RollbackRefusal> {
    let mut writer = store.begin()?;
    writer.delete_blocks_above(plan.target)?;
    writer.delete_state()?;
    writer.commit()?;
    Ok(Rolled {
        from: plan.current,
        target: plan.target,
        round: plan.round,
        blocks: plan.current.saturating_sub(plan.target),
    })
}

/// Delete the state records and keep the blocks, so that the next start replays them
/// (`state clear`, the store step of the relay's start when the command's marker is there). The
/// chain's identity, the node-local validator versions, the applied milestone entries and the
/// decided recovery records stay.
pub fn clear_state(database: &mut Database) -> Result<(), StoreError> {
    let mut chunk = database.begin()?;
    heartwood_database::ChainWrite::delete_state(&mut chunk)?;
    chunk.commit()?;
    Ok(())
}
