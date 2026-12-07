//! The round a block would open after an earlier block of the chain: what the peer verifier needs
//! to judge a first fork block that opens a later round than the common block's.
//!
//! Under rounds by slot the block that opens a round is judged against the round start taken on
//! the state after its parent: the ranking of that state, seated and shuffled for the opened
//! round, and the pending consensus keys that start enacts. For a fork block the parent is the
//! common block, which the node's state no longer is when its own chain went on. The state is
//! copied without its journal and taken back through the undo records of the blocks above the
//! common block (the journal's, then the store's, as a removal reads them), and the round is
//! planned on it with the functions the processor calls for the same block; the state in use is
//! never changed.
//!
//! The cost is one copy of the ledger and the reverts from the tip to the common block, at most
//! [`MAX_REWIND`] of them, and never below the local finalized height on a network that enforces
//! finality (a question about a block below it is answered at once as a conflict with local
//! finality, with no copy); the records of the journal are not copied. It is bounded: a state that
//! stands at the common block is read in place, the answers are kept ([`ROUNDS_KEPT`]; an answer
//! is a function of the state after the common block, so it never goes stale), a question that
//! cannot be answered (too deep, or about a block the chain has left) costs no copy and holds no
//! one's turn, and a copy is not made again within [`REBUILD_GAP_MS`] of the last one, nor within
//! [`COPY_DUTY`] times the time the last one took. The one copy a second is shared among askers
//! (the subnets of the peers being verified): the asker whose question caused the last copy is
//! turned away while another's question waits, so that one subnet cannot keep another's from its
//! turn.

use std::sync::Arc;

use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::BlockId;
use heartwood_database::{ChainRead, Database};
use heartwood_kernel::Clock;
use heartwood_state::State;
use heartwood_state::errors::RevertError;
use heartwood_state::finality::recovery::Crossing;
use heartwood_state::persist::StoreForms;
use heartwood_state::persist::decode_block_undo_at;
pub use heartwood_state::slot_rounds::RoundAfter;
use heartwood_state::undo::BlockUndo;
use thiserror::Error;

use crate::chain_state::{params_of_round, round_rules};

/// The answers kept at most.
pub const ROUNDS_KEPT: usize = 8;

/// The most blocks a copy of the state is taken back: a resource bound of the verifier, not a rule
/// of the chain (a walk of this depth over a real store was measured at 92 ms in a release
/// build). A fork that lies deeper is left to the processor. The walk is one copy and its reverts
/// on the node thread, held back like any copy ([`COPY_DUTY`]), so a walk of this depth is no more
/// frequent than one of a single block. It is also the deepest switch of the fork choice
/// ([`crate::fork_choice::MAX_BRANCH_DEPTH`]).
pub const MAX_REWIND: u32 = 5_000;

/// Who asked: the key of the asker's subnet (the peer verifier groups its peers by it). The one
/// copy a second is shared among askers by it ([`RoundsKept::answer`]).
pub type Asker = [u8; 7];

/// How long a question that was turned away is remembered as waiting for its turn, in
/// milliseconds: a little longer than the verifier's gap between one subnet's new questions, so
/// that the subnet's next question finds its place kept, and short enough that a question never
/// repeated holds no one back for long.
pub const WAITING_MS: i64 = 10_000;

/// The most askers remembered as waiting; past that a new one is not remembered (it keeps no
/// place in line, and no one's place is pushed out).
pub const WAITING_KEPT: usize = 64;

/// The least time between two copies of the state made to answer, in milliseconds.
pub const REBUILD_GAP_MS: i64 = 1_000;

/// A copy of the state holds the next one back for this many times its own length, so that the
/// node thread spends at most about a tenth of its time on copies, whatever the ledger's size.
pub const COPY_DUTY: i64 = 10;

/// The longest the next copy is held back, in milliseconds, however long the last one took (a
/// clock that jumped forward during a copy does not hold the next one for long).
pub const HOLD_MAX_MS: i64 = 60_000;

/// Why a round could not be given.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RoundAfterError {
    /// The node has stopped.
    #[error("the node has stopped")]
    Stopped,
    /// A copy of the state was made a moment ago, or answers wait for the node thread: ask again
    /// later.
    #[error("the node is busy")]
    Busy,
    /// The block of the chain at the asked height is not the one asked about (the chain moved).
    #[error("the chain has moved from the block asked about")]
    Moved,
    /// The undo records the node keeps do not reach back to the block, or the block lies more than
    /// [`MAX_REWIND`] blocks below the tip.
    #[error("the undo records do not reach the block at height {0}")]
    Beyond(u32),
    /// The block lies below the local finalized height (`floor`, [`crate::fork_choice::Floor`]):
    /// a chain that forks there conflicts with local finality, and no copy is made.
    #[error(
        "the block lies below the finalized height {floor}: the fork conflicts with local finality"
    )]
    BelowFinalized {
        /// The local finalized height.
        floor: u32,
    },
    /// The round is not one the state can plan (the chain does not count its rounds by slot, the
    /// round is not later than the block's, or the state refused).
    #[error("{0}")]
    Unplannable(String),
}

/// An answer worth keeping: the round (a function of the state after the block, so it never goes
/// stale), or that the records did not reach the block, which holds only while the tip is the one
/// it was found under.
#[derive(Debug)]
struct Kept {
    block: (u32, BlockId),
    round: u32,
    tip: BlockId,
    answer: Result<Arc<RoundAfter>, RoundAfterError>,
}

/// What the store holds of the chain, as far as an answer needs it.
pub trait Records {
    /// The id of the block of the chain at `height`.
    fn id_at(&self, height: u32) -> Result<Option<[u8; 32]>, String>;
    /// The undo record of the block at `height`, whose round is `round`, read with the forms
    /// `forms` of the chain's stored records (those from the lift hold the tally part).
    fn undo_of(
        &self,
        height: u32,
        round: u32,
        forms: &StoreForms,
    ) -> Result<Option<BlockUndo>, String>;
}

impl Records for Database {
    fn id_at(&self, height: u32) -> Result<Option<[u8; 32]>, String> {
        self.block_id_at(height).map_err(|error| error.to_string())
    }

    fn undo_of(
        &self,
        height: u32,
        round: u32,
        forms: &StoreForms,
    ) -> Result<Option<BlockUndo>, String> {
        let row = self.undo(height).map_err(|error| error.to_string())?;
        // The layers the store's marker names decide how a record at or above their block reads.
        let marker = self.layers_marker().map_err(|error| error.to_string())?;
        let forms = &forms
            .with_layers(&marker)
            .map_err(|error| error.to_string())?;
        row.map(|row| {
            decode_block_undo_at(&row.record, height, forms, round)
                .map_err(|error| error.to_string())
        })
        .transpose()
    }
}

/// The answers kept, when a copy was last made and how long the next one is held back.
#[derive(Debug)]
pub struct RoundsKept {
    answers: Vec<Kept>,
    copied_ms: Option<i64>,
    hold_ms: i64,
    /// The asker whose question caused the last copy.
    copier: Option<Asker>,
    /// The askers whose questions were turned away for a copy lately, and when.
    waiting: Vec<(Asker, i64)>,
    /// The local finalized height: a block below it is not taken back to.
    floor: u32,
}

impl Default for RoundsKept {
    fn default() -> RoundsKept {
        RoundsKept {
            answers: Vec::new(),
            copied_ms: None,
            hold_ms: REBUILD_GAP_MS,
            copier: None,
            waiting: Vec::new(),
            floor: 0,
        }
    }
}

impl RoundsKept {
    /// The local finalized height ([`crate::fork_choice::Floor`]): a question about a block below
    /// it is answered [`RoundAfterError::BelowFinalized`] at once, with no copy.
    pub fn set_floor(&mut self, floor: u32) {
        self.floor = floor;
    }

    fn get(
        &self,
        block: (u32, BlockId),
        round: u32,
        tip: &BlockId,
    ) -> Option<Result<Arc<RoundAfter>, RoundAfterError>> {
        let found = self.answers.iter().find(|kept| {
            kept.block == block && kept.round == round && (kept.answer.is_ok() || kept.tip == *tip)
        });
        found.map(|kept| kept.answer.clone())
    }

    /// Remember that `asker` was turned away for a copy at `now_ms` (the oldest time is kept, so a
    /// repeated question does not renew it); forget the askers whose time has passed.
    fn wait(&mut self, asker: Asker, now_ms: i64) {
        self.waiting
            .retain(|(_, since)| (0..WAITING_MS).contains(&now_ms.saturating_sub(*since)));
        if self.waiting.iter().all(|(other, _)| *other != asker)
            && self.waiting.len() < WAITING_KEPT
        {
            self.waiting.push((asker, now_ms));
        }
    }

    fn keep(&mut self, kept: Kept) {
        if self.answers.len() >= ROUNDS_KEPT {
            drop(self.answers.remove(0));
        }
        self.answers.push(kept);
    }

    /// The answer for the state after the block `(height, id)`, from the kept ones or by
    /// [`round_after`] on `state`. A block below the floor ([`RoundsKept::set_floor`]) is answered
    /// [`RoundAfterError::BelowFinalized`] before any kept answer is read, one more than [`MAX_REWIND`] below the tip `Beyond` and
    /// one the chain has left `Moved`, all without a copy and without using the turn of a copy. A copy of the state is made at most once per [`REBUILD_GAP_MS`] and not
    /// within [`COPY_DUTY`] times the length of the last one (a clock that steps back does not hold
    /// it); `clock` is the node's. The one copy a second is shared among askers: an asker whose
    /// question caused the last copy is turned away `Busy` while another asker's question waits
    /// (turned away lately), so that one asker's questions cannot keep another's from its turn.
    pub fn answer(
        &mut self,
        (state, milestones, records): (&State, &Milestones, &impl Records),
        (height, id): (u32, BlockId),
        round: u32,
        asker: Asker,
        clock: &dyn Clock,
    ) -> Result<Arc<RoundAfter>, RoundAfterError> {
        if height < self.floor {
            // A fork below the finalized height: the asker's chain conflicts with local finality,
            // whatever was answered while the block stood at or above the floor.
            return Err(RoundAfterError::BelowFinalized { floor: self.floor });
        }
        let tip = state.tip().id;
        if let Some(kept) = self.get((height, id), round, &tip) {
            // The asker has its answer: it no longer waits for a turn.
            self.waiting.retain(|(other, _)| *other != asker);
            return kept;
        }
        if height == 0 || height > state.height() {
            return Err(RoundAfterError::Moved);
        }
        let mut copy_began = None;
        if too_deep(state.height(), height) {
            // A subtraction, not worth a place among the kept answers.
            return Err(RoundAfterError::Beyond(height.saturating_add(1)));
        }
        if state.height() != height {
            let held = records
                .id_at(height)
                .map_err(RoundAfterError::Unplannable)?;
            if held != Some(*id.as_bytes()) {
                return Err(RoundAfterError::Moved);
            }
            let now_ms = clock.now_ms();
            let hold = self.hold_ms;
            let recent = |last: i64| (0..hold).contains(&now_ms.saturating_sub(last));
            if self.copied_ms.is_some_and(recent) {
                self.wait(asker, now_ms);
                return Err(RoundAfterError::Busy);
            }
            // The turn is free, but it is not this asker's when it had the last one and another
            // waits.
            self.wait(asker, now_ms);
            let other_waits = self.waiting.iter().any(|(other, _)| *other != asker);
            if self.copier == Some(asker) && other_waits {
                return Err(RoundAfterError::Busy);
            }
            self.waiting.retain(|(other, _)| *other != asker);
            self.copier = Some(asker);
            self.copied_ms = Some(now_ms);
            copy_began = Some(now_ms);
        }
        let forms = StoreForms::of(milestones)
            .map_err(|error| RoundAfterError::Unplannable(error.to_string()))?;
        let found = round_after_at(
            state,
            milestones,
            (height, id),
            round,
            |at, round| records.undo_of(at, round, &forms),
            |at| records.id_at(at),
        );
        if let Some(began) = copy_began {
            let spent = clock.now_ms().saturating_sub(began);
            self.hold_ms = spent
                .max(0)
                .saturating_mul(COPY_DUTY)
                .clamp(REBUILD_GAP_MS, HOLD_MAX_MS);
        }
        let answer = match found {
            Ok(found) => Ok(Arc::new(found)),
            Err(error @ RoundAfterError::Beyond(_)) => Err(error),
            Err(error) => return Err(error),
        };
        self.keep(Kept {
            block: (height, id),
            round,
            tip,
            answer: answer.clone(),
        });
        answer
    }
}

/// Whether the block at `height` lies more than [`MAX_REWIND`] blocks below a tip at `tip`.
fn too_deep(tip: u32, height: u32) -> bool {
    tip.saturating_sub(height) > MAX_REWIND
}

/// The round `round` as the state after the block `(height, id)` opens it: the state is read in
/// place when it stands at that block and otherwise copied without its journal and taken back to
/// it, the undo record of each block above it being the journal's or, when the journal no longer
/// holds it, asked of `stored` by the block's height and round. `Moved` when the block at
/// `height` is not `id`, `Beyond` when a record is missing.
pub fn round_after(
    state: &State,
    milestones: &Milestones,
    block: (u32, BlockId),
    round: u32,
    stored: impl Fn(u32, u32) -> Result<Option<BlockUndo>, String>,
) -> Result<RoundAfter, RoundAfterError> {
    let no_ids = |_| Err("the caller gave no ids of the chain".to_owned());
    round_after_at(state, milestones, block, round, stored, no_ids)
}

/// [`round_after`] with `ids`, the id of the block of the chain at a height at or below
/// `height` (the chain the block `(height, id)` is on), which a round start with a due recovery
/// record reads at the records' anchors (`docs/finality.md` section 14.2). A due record that is
/// not applicable on that chain leaves the round `Unplannable`: no block opens it there.
pub fn round_after_at(
    state: &State,
    milestones: &Milestones,
    (height, id): (u32, BlockId),
    round: u32,
    stored: impl Fn(u32, u32) -> Result<Option<BlockUndo>, String>,
    mut ids: impl FnMut(u32) -> Result<Option<[u8; 32]>, String>,
) -> Result<RoundAfter, RoundAfterError> {
    let unplannable = |why: &dyn std::fmt::Display| RoundAfterError::Unplannable(why.to_string());
    if height == 0 || height > state.height() {
        return Err(RoundAfterError::Moved);
    }
    if too_deep(state.height(), height) {
        return Err(RoundAfterError::Beyond(height.saturating_add(1)));
    }
    let copy;
    let at = if state.height() == height {
        state
    } else {
        copy = copy_back_to(state, height, stored)?;
        &copy
    };
    if at.tip().id != id {
        return Err(RoundAfterError::Moved);
    }
    let opener = height.saturating_add(1);
    let rules = round_rules(milestones, opener).map_err(|e| unplannable(&e))?;
    let params = params_of_round(milestones, opener);
    // On a chain that enforces finality the copy's rules state came back with the in-memory undo
    // records (a record read back from the store has none: `Beyond` above), and the round is the
    // gated one, with the recovery records due at its round start.
    let crossing = Crossing::gather(rules.recoveries(), at.round().number(), round, |at| {
        ids(at).map(|id| id.map(BlockId::from_bytes))
    })
    .map_err(RoundAfterError::Unplannable)?;
    at.round_after_tip_at(&rules, &crossing, round, params)
        .map(|(after, _)| after)
        .map_err(|e| unplannable(&e))
}

/// A copy of `state` without its journal, taken back to the block at `height` below its tip: the
/// undo record of each block above it is the journal's or, when the journal no longer holds it,
/// asked of `stored` by the block's height and its round (the copy stands at the block when its
/// record is asked for). `Beyond` when a record is missing; the state in use is never changed. The
/// caller checks that the copy's tip is the block it wants.
pub(crate) fn copy_back_to(
    state: &State,
    height: u32,
    stored: impl Fn(u32, u32) -> Result<Option<BlockUndo>, String>,
) -> Result<State, RoundAfterError> {
    let unplannable = |why: &dyn std::fmt::Display| RoundAfterError::Unplannable(why.to_string());
    let mut back = state.clone_without_journal();
    for top in (height.saturating_add(1)..=state.height()).rev() {
        let undo = match state.undo_at(top) {
            Some(held) => held.clone(),
            None => stored(top, back.round().number())
                .map_err(RoundAfterError::Unplannable)?
                .ok_or(RoundAfterError::Beyond(top))?,
        };
        back.push_undo(top, undo).map_err(|e| unplannable(&e))?;
        match back.revert_last_block() {
            Ok(_) => {}
            Err(RevertError::NotInMemory { height }) => {
                return Err(RoundAfterError::Beyond(height));
            }
            Err(other) => return Err(unplannable(&other)),
        }
    }
    Ok(back)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_askers_that_wait_are_bounded_and_forgotten_in_time() {
        let mut kept = RoundsKept::default();
        for who in 0..=u8::try_from(WAITING_KEPT).unwrap() + 1 {
            kept.wait([who; 7], 1_000);
        }
        assert_eq!(kept.waiting.len(), WAITING_KEPT);
        // A repeated question keeps the first time.
        kept.wait([0; 7], 5_000);
        assert_eq!(kept.waiting[0], ([0; 7], 1_000));
        // Past the time they are forgotten, and room is made.
        kept.wait([200; 7], 1_000 + WAITING_MS);
        assert_eq!(kept.waiting, vec![([200; 7], 1_000 + WAITING_MS)]);
    }

    #[test]
    fn a_block_is_too_deep_only_past_the_most_blocks_a_copy_is_taken_back() {
        let tip = 3 * MAX_REWIND;
        assert!(!too_deep(tip, tip));
        assert!(!too_deep(tip, tip - MAX_REWIND));
        assert!(too_deep(tip, tip - MAX_REWIND - 1));
        assert!(!too_deep(10, 20));
    }
}
