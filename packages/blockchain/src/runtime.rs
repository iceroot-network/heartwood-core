//! The node thread's body: the loop that owns the state, the store and the pool.
//!
//! Everything that blocks runs here, on one OS thread: decoding, signature checks, applying a block,
//! SQLite, the pool. The order of one job is fixed (the design of the follower runtime):
//!
//! 1. `store.begin()` opens a chunk; the clock is read once per block.
//! 2. Per block: the processor judges and applies it to the state ([`BlockProcess`]); the chunk
//!    writes its rows ([`crate::commit::ChunkWriter::write_applied`]); the observer sees the state. The state is
//!    ahead of the store from here to step 4, and nothing is published.
//! 3. A refusal does not end the job: the blocks behind it are judged in turn (each is applied,
//!    held or reported to the sink, so none is dropped without an answer). A block or a body no
//!    honest peer serves is reported to the [`BlockSink`]; a block whose slot has not started is
//!    held (the blocks behind it name later slots and are held too); a block the verifier could
//!    not judge is put back in front of the others once and then reported; a conservation
//!    violation or a broken invariant stops the node: the chunk is dropped, so nothing of the job
//!    is committed.
//! 4. The chunk commits. A failed commit is fatal; the next start restores from the store.
//! 5. Then, and only then: the pool removes what the blocks forged, the committed view is
//!    published, the listener hears the events.
//!
//! Removing blocks (`remove_blocks`) is the same order for reverts: each block is taken back with
//! its undo record (refilled from the store when the journal's byte bound dropped it), one chunk
//! holds them all, and the state is checked once at the end. On a network that enforces finality
//! it removes nothing that would take the tip below the local finalized height
//! ([`crate::fork_choice::Floor`]). A removal asked of the node is followed, before it is
//! answered, by the demotion of a pair member it leaves as the tip (`crate::demotion`); the
//! answer counts the blocks of the removal only. The switch to a candidate branch (`crate::branch`) takes
//! blocks back with the same step and applies the branch's with the same step as a job, in one
//! chunk, never below that height either.

use std::sync::{Arc, Mutex, PoisonError};

use heartwood_crypto::blocks::BlockId;
use heartwood_crypto::transactions::TransactionId;
use heartwood_crypto::{Checkpoint, Milestones, Params};
use heartwood_database::MilestoneEntryRow;
use heartwood_database::{ChainRead, StoredBlock};
use heartwood_kernel::Clock;
use heartwood_pool::{
    AddError, BatchResult, Changes, Entry, Pool, PoolContext, PoolFinality, Source,
    ValidatorVersions,
};
use heartwood_state::dpos::rank_table;
use heartwood_state::errors::RevertError;
use heartwood_state::finality::penalties::{PenaltyDelta, record_enacted};
use heartwood_state::finality::stall::Level;
use heartwood_state::persist::StoreForms;
use heartwood_state::persist::decode_block_undo_at;
use heartwood_state::slot_rounds::{Parent, enact_due_keys};
use heartwood_state::tally_glue::Tally;
use heartwood_state::undo::BlockUndo;
use heartwood_state::{State, StateError};
use tokio::sync::{oneshot, watch};

use crate::activation_hold::ActivationHold;
use crate::branch::{Session, chain_block};
use crate::chain_state::{
    params_after_tip, params_at_round_start, pause_after_tip, pool_slots, round_after_tip,
    round_opened_at, round_rules,
};
use crate::checkpoint::{self, ProbeLink, ProbeVerdict};
use crate::commit::ChainStore;
use crate::commit::ChunkWriter;
use crate::committed::{Committed, recent_blocks};
use crate::committed::{Snapshot, snapshot_table};
use crate::demotion::{Pairs, holds_back, side_parent};
use crate::dropped::Dropped;
use crate::errors::{NodeError, NodeFatal, RevertRefusal, StoreError};
use crate::events::{CommitObserver, NodeEvent, NodeListener};
use crate::evidence_observer::Observer;
use crate::finality_anchor;
use crate::fork_choice::{Choice, Floor, HeldTip, Reach, ReceiptFlags, TipClaim, choose, mode_at};
use crate::fork_round::{Asker, RoundAfter, RoundAfterError, RoundsKept};
use crate::inbox::{Next, Own, PoolFound, PoolQuery, PoolWork, Shared};
use crate::milestones::entry_rows;
use crate::node::Candidates;
use crate::pool_steps::PoolSteps;
use crate::prebuild::Prebuilt;
use crate::processor::{BlockProcess, ProcessContext, ProcessError, Verdict};
use crate::queue::QueuedBlock;
use crate::rules::ChainRules;
use crate::shadow::{Shadow, ancestor_at};
use crate::sink::{BlockSink, Refused};

/// The thread's whole world.
pub(crate) struct Runtime<R: ChainRules, P: BlockProcess> {
    pub(crate) rules: R,
    pub(crate) processor: P,
    pub(crate) state: State,
    pub(crate) store: ChainStore,
    pub(crate) pool: Option<Box<dyn PoolSteps>>,
    pub(crate) online: Arc<Mutex<ValidatorVersions>>,
    pub(crate) observer: Box<dyn CommitObserver>,
    pub(crate) listener: Arc<dyn NodeListener>,
    pub(crate) sink: Arc<dyn BlockSink>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) epoch_seconds: i64,
    pub(crate) shared: Arc<Shared>,
    pub(crate) committed: Arc<Committed>,
    pub(crate) published: watch::Sender<Arc<Committed>>,
    /// The candidate list of the next block, when one was built.
    pub(crate) prebuilt: Option<Prebuilt>,
    /// The bytes of transactions one removal keeps for the pool, at most.
    pub(crate) readd_bytes: usize,
    /// Counts the calls that changed what the pool holds: a prebuilt list is good for one value.
    pub(crate) pool_revision: u64,
    /// The transactions the pool took out because the tip moved under them, with their codes.
    pub(crate) dropped: Dropped,
    /// The rounds already worked out for a fork block, and when the state was last copied.
    pub(crate) rounds: RoundsKept,
    /// The shadow recorder of the finality release: it reads, and nothing it holds is read back by
    /// the node's rules.
    pub(crate) shadow: Shadow,
    /// The level of the stall rule the node last reported at its tip.
    pub(crate) stall_level: Level,
    /// The local finalized height no choice and no removal goes below.
    pub(crate) floor: Floor,
    /// The writer of the persisted finality anchor file, for a relay on a network that enforces
    /// finality.
    pub(crate) anchor: Option<finality_anchor::Writer>,
    /// The release checkpoint: a block of another id at its height is not written.
    pub(crate) checkpoint: Option<Checkpoint>,
    /// The hold for an activation the node's software does not know: no block at or above its
    /// height is applied.
    pub(crate) activations: Option<Arc<dyn ActivationHold>>,
    /// Whether the node received each of its newest blocks in the block's own slot.
    pub(crate) receipts: ReceiptFlags,
    /// The candidate branch being replayed on its isolated copy of the state, at most one
    /// ([`crate::fork_choice::CANDIDATE_BRANCHES_AT_ONCE`]).
    pub(crate) session: Option<Session>,
    /// The blocks the node holds by slot and producer, and the pair members kept whole
    /// ([`crate::demotion`]).
    pub(crate) pairs: Pairs,
    /// The evidence observer's memory ([`crate::evidence_observer`]).
    pub(crate) evidence: Observer,
}

/// The default bytes of transactions one removal keeps in memory for the pool, at most: a removal
/// that would pass it stops with [`RevertRefusal::ReaddBudget`] after the blocks it took back.
pub const READD_BYTES: usize = 64 * 1024 * 1024;

/// The clock reading in seconds since the network epoch (0 before it).
pub(crate) fn now_secs(clock: &dyn Clock, epoch_seconds: i64) -> u32 {
    seconds_of(epoch_seconds, clock.now_ms())
}

/// The second since the network epoch `epoch_seconds` of a reading in milliseconds since the Unix
/// epoch (0 before the epoch).
pub(crate) fn seconds_of(epoch_seconds: i64, unix_ms: i64) -> u32 {
    let seconds = unix_ms.div_euclid(1000).saturating_sub(epoch_seconds);
    u32::try_from(seconds.max(0)).unwrap_or(u32::MAX)
}

/// Take the block just applied off the state with its undo record, before anything is written: a
/// block refused at the height of the `rule`.
fn take_back(state: &mut State, rule: &str) -> Result<(), NodeFatal> {
    (state.revert_last_block()).map(|_| ()).map_err(|error| {
        NodeFatal::Internal(format!(
            "a block refused at the {rule}'s height was not taken back: {error}"
        ))
    })
}

/// Whether a block of `height` and `timestamp` was received, at second `at`, before the end of its
/// slot.
fn in_slot(milestones: &Milestones, (height, timestamp): (u32, u32), at: u32) -> bool {
    let block_time = milestones.at(height).block_time.map_or(1, u32::from).max(1);
    let slot_start = timestamp.saturating_sub(timestamp.checked_rem(block_time).unwrap_or(0));
    heartwood_finality::fork_choice::received_in_slot(slot_start, block_time, at)
}

/// Whether `queued` reached the node before the end of the slot of `block` (its own); a block with
/// no time of receipt counts as received in its slot.
pub(crate) fn received_in_own_slot(
    milestones: &Milestones,
    block: &StoredBlock,
    queued: &QueuedBlock,
) -> bool {
    queued
        .received_at
        .is_none_or(|at| in_slot(milestones, (block.block.height, block.block.timestamp), at))
}

/// The node's log lines of the recovery records the round start of the block at `height` decided
/// (`docs/finality.md` section 14.2): an applied record with the anchor finality now stands on, a
/// void one because finality had passed its anchor.
fn recovery_decided(height: u32, state: &State, applied: &heartwood_state::machine::Applied) {
    for decided in &applied.recovery {
        let (round, set) = (decided.record.round(), decided.record.set_id());
        let anchor = decided.record.anchor_height();
        if decided.applied {
            heartwood_kernel::info!(
                "The recovery record for round {round} (set {set}) is applied at height {height}: finality is anchored at height {anchor}"
            );
        } else {
            heartwood_kernel::info!(
                "The recovery record for round {round} (set {set}) is void at height {height}: finality had passed its anchor at height {anchor} (finalized height {})",
                state.finalized_height().unwrap_or(0)
            );
        }
    }
}

/// What the blocks of one chunk did, for the steps after its commit.
#[derive(Default)]
pub(crate) struct Accepted {
    /// The blocks applied, in order.
    pub(crate) blocks: Vec<Arc<StoredBlock>>,
    /// The transactions they hold, for the pool.
    pub(crate) forged: Vec<TransactionId>,
    /// What the listener hears after the commit, in order.
    pub(crate) events: Vec<NodeEvent>,
    /// Whether a block touched a validator record or started a round.
    pub(crate) validators_changed: bool,
    /// The ranking tables taken at round starts, each with its round-start ranking on a chain that
    /// enforces finality.
    pub(crate) tables: Vec<Snapshot>,
    /// Whether a block opened a round.
    pub(crate) round_started: bool,
}

/// The parts of the thread that the judgement and the apply of one block read and change.
pub(crate) struct Apply<'a, R, P> {
    pub(crate) rules: &'a R,
    pub(crate) processor: &'a P,
    pub(crate) state: &'a mut State,
    pub(crate) observer: &'a mut Box<dyn CommitObserver>,
    pub(crate) shadow: &'a mut Shadow,
    pub(crate) receipts: &'a mut ReceiptFlags,
    pub(crate) entries: &'a [MilestoneEntryRow],
    /// The persisted finality anchor still to be reached, by height and id: a block of another id
    /// at that height is not applied.
    pub(crate) anchor: Option<(u32, BlockId)>,
    /// The release checkpoint: a block of another id at its height is not applied.
    pub(crate) checkpoint: Option<Checkpoint>,
    /// The hold for an activation the node's software does not know.
    pub(crate) hold: Option<&'a dyn ActivationHold>,
    /// How far ahead of the clock a block's slot may start for the queue to hold the block, when
    /// a block whose slot has not started is held (a job's blocks; not a branch's).
    pub(crate) held_ahead: Option<u32>,
}

impl<R: ChainRules, P: BlockProcess> Apply<'_, R, P> {
    /// Judge `queued` with the clock at `now` (seconds after the epoch) and, when it passes, apply
    /// it to the state, write it in `chunk`, let the observer see the state and the recorder read
    /// the block, note its receipt flag and what the steps after the commit need in `done`. The
    /// refusal otherwise, with the state as it was.
    pub(crate) fn block(
        &mut self,
        chunk: &mut ChunkWriter<'_>,
        queued: &QueuedBlock,
        now: u32,
        done: &mut Accepted,
    ) -> Result<Result<(), ProcessError>, NodeFatal> {
        let (rules, state) = (self.rules, &mut *self.state);
        let height = state.height().saturating_add(1);
        // Held: the block is not judged, so nothing is taken back and nothing is held against it.
        if self
            .hold
            .is_some_and(|hold| hold.holds_after(state.height()))
        {
            return Ok(Err(ProcessError::HeldForActivation { height }));
        }
        // The chain the block extends, as the open chunk holds it, for header rule 3.
        let below = |at: u32| chain_block(chunk.producer_at(at));
        let ctx = ProcessContext::new(rules, height, now).with_chain(&below);
        let ctx = match self.held_ahead {
            Some(ahead) => ctx.with_held_ahead(ahead),
            None => ctx,
        };
        // Under rounds by slot, the height that opened the state's round before this block: the
        // entries that take effect at this block lie above it.
        let opened_before = round_rules(rules.milestones(), height)
            .ok()
            .and_then(|round_rules| round_opened_at(state, &round_rules));
        let expected = state.tally().map(Tally::expected_max_height_prevoted);
        let processed = match self.processor.process(state, &ctx, &queued.block) {
            Ok(processed) => processed,
            Err(error) => return Ok(Err(error)),
        };
        if let Some((at, anchored)) = self.anchor
            && at == height
            && processed.id != anchored
        {
            take_back(state, "finality anchor")?;
            heartwood_kernel::warning!("{}", finality_anchor::not_applied(height, &anchored));
            return Ok(Err(ProcessError::ConflictsWithFinality { height }));
        }
        if let Some(release) = self.checkpoint.filter(|c| c.height == height) {
            if !checkpoint::allows(Some(&release), height, &processed.id) {
                take_back(state, "release checkpoint")?;
                let expected = &release.block_id;
                heartwood_kernel::warning!(
                    "{}",
                    checkpoint::not_written(height, &processed.id, expected)
                );
                return Ok(Err(ProcessError::ConflictsWithFinality { height }));
            }
            heartwood_kernel::info!("{}", checkpoint::held(height));
        }
        done.validators_changed |= state
            .newest_undo()
            .is_none_or(|(_, undo)| touches_validators(undo));
        chunk.write_applied(&processed.block, state, &processed.applied)?;
        self.observer
            .applied(state, &queued.block.bytes, &processed.applied);
        self.receipts.record(
            height,
            &processed.id,
            received_in_own_slot(rules.milestones(), &processed.block, queued),
        );
        // The chunk already holds this block and the blocks before it, so the recorder reads the
        // chain the block extends, not the committed rows only.
        self.shadow
            .block_applied(&processed.block.block, state.tally(), expected, &|at| {
                ancestor_at(chunk, at)
            });
        kept_jailed_alert(state, &processed.applied);
        recovery_decided(height, state, &processed.applied);
        done.round_started |= processed.applied.round_started.is_some();
        if let Some(started) = &processed.applied.round_started {
            // The state now is the round's snapshot: the table is taken here, not at the end of
            // the job. A table that cannot be made is left to the view, which makes it from the
            // state taken back to the round's snapshot block. By slot the round start ranked on
            // the state before the block that opened it, so the table is made from that state.
            let params = params_at_round_start(rules.milestones(), height);
            let made = if opened_before.is_some() {
                snapshot_table(state, rules.milestones()).ok_or_else(|| {
                    "the state does not reach the block before the opener".to_owned()
                })
            } else {
                rank_table(state.ledger(), started.number(), params)
                    .map(|table| (table, None))
                    .map_err(|error| error.to_string())
            };
            match made {
                Ok(table) => done.tables.push(table),
                Err(error) => heartwood_kernel::warning!(
                    "The ranking table of round {} was not made at its first block: {error}",
                    started.number()
                ),
            }
        }
        done.events.push(NodeEvent::BlockApplied {
            height,
            round_started: (processed.applied.round_started.as_ref())
                .map(heartwood_state::round_state::RoundState::number),
        });
        // By height an entry takes effect at its own height's round start; by slot at the first
        // block that opens a round at or after it.
        let changed = match opened_before {
            Some(before) => {
                processed.applied.round_started.is_some()
                    && (self.entries.iter())
                        .any(|entry| entry.height > before && entry.height <= height)
            }
            None => self.entries.iter().any(|entry| entry.height == height),
        };
        if height > 1 && changed {
            done.events.push(NodeEvent::MilestoneChanged { height });
        }
        done.forged
            .extend((processed.block.transactions.iter()).map(|t| TransactionId(t.id)));
        done.blocks.push(Arc::new(processed.block));
        Ok(Ok(()))
    }
}

/// The fatal error of a refusal that stops the node.
pub(crate) fn stop_of_error(error: ProcessError) -> NodeFatal {
    match error {
        ProcessError::Conservation(stop) => NodeFatal::Conservation(stop),
        other => NodeFatal::Internal(other.to_string()),
    }
}

/// The tip taken back: its undo record and the block's stored rows.
pub(crate) struct Reverted {
    pub(crate) undo: BlockUndo,
    pub(crate) rows: Option<StoredBlock>,
}

/// Take the tip of `state` back with its undo record (the journal's, refilled from the store when
/// the journal's byte bound dropped it) and write the revert in `chunk`. `admit` is asked first,
/// with the block's stored rows: false stops with [`RevertRefusal::ReaddBudget`] before anything is
/// taken back. A refusal leaves the state and the chunk as they were.
pub(crate) fn revert_tip(
    state: &mut State,
    chunk: &mut ChunkWriter<'_>,
    forms: &StoreForms,
    admit: impl FnOnce(Option<&StoredBlock>) -> bool,
) -> Result<Result<Reverted, RevertRefusal>, NodeFatal> {
    let height = state.height();
    if height <= 1 {
        return Ok(Err(RevertRefusal::NothingToRemove));
    }
    if state.newest_undo().map(|(newest, _)| newest) != Some(height) {
        let Some(row) = chunk.undo_at(height)? else {
            return Ok(Err(RevertRefusal::NotKept { height }));
        };
        // The state stands at the block: its round is the block's.
        let undo = decode_block_undo_at(&row.record, height, forms, state.round().number())
            .map_err(|error| StoreError::Corrupt(error.to_string()))?;
        if undo.block != state.tip().id {
            return Err(StoreError::Corrupt(format!(
                "the stored undo record at height {height} is not the tip's"
            ))
            .into());
        }
        state
            .push_undo(height, undo)
            .map_err(|error| NodeFatal::Store(StoreError::from(error)))?;
    }
    let Some((_, undo)) = state.newest_undo() else {
        return Ok(Err(RevertRefusal::NotKept { height }));
    };
    let undo = undo.clone();
    let rows = chunk.block_at(height)?;
    if !admit(rows.as_ref()) {
        return Ok(Err(RevertRefusal::ReaddBudget { height }));
    }
    match state.revert_last_block() {
        Ok(_) => {}
        Err(RevertError::NotInMemory { height }) => {
            return Ok(Err(RevertRefusal::NotKept { height }));
        }
        Err(RevertError::NothingToRevert) => return Ok(Err(RevertRefusal::NothingToRemove)),
        Err(RevertError::State(error)) => return Err(NodeFatal::Store(StoreError::from(error))),
    }
    chunk.write_reverted(state, &undo)?;
    Ok(Ok(Reverted { undo, rows }))
}

/// The bytes of the transactions of a block's stored rows.
pub(crate) fn transaction_bytes(rows: &StoredBlock) -> usize {
    (rows.transactions.iter()).fold(0_usize, |sum, row| sum.saturating_add(row.bytes.len()))
}

/// Whether the undo record of a block touched a validator record or started a round.
pub(crate) fn touches_validators(undo: &BlockUndo) -> bool {
    undo.round_start.is_some()
        || undo.payout.touched_validators().next().is_some()
        || undo
            .transactions
            .iter()
            .any(|log| log.touched_validators().next().is_some())
}

/// The milestone values the pool and the collation judge the block after the tip under, the clock
/// being at `now` (seconds after the epoch): by height those of the next height; by slot those of
/// the round the clock's slot is in (see [`params_after_tip`]).
pub fn next_params<'a>(milestones: &'a Milestones, state: &State, now: u32) -> &'a Params {
    params_after_tip(milestones, state.round(), state.height(), Some(now))
}

/// Run `work` with the pool's context for the block after the tip, the clock being at `now`
/// (seconds after the epoch). The state's ledger is lent inside a scratch scope of the state, so it
/// is what it was when `work` returns; a scope that cannot be restored is fatal.
///
/// On a chain that enforces finality, when the clock's round is after the tip's, the scope first
/// enacts the consensus keys that the next block's round start enacts and the pool's view of the
/// book keeps the keys they replace, as the block does before its transactions: an `EVIDENCE` is
/// judged under the keys in force for the next block (`docs/finality.md` 9.1). A round start
/// whose enactment fails is fatal, as is the scope's.
pub(crate) fn with_pool<R: ChainRules, T>(
    rules: &R,
    state: &mut State,
    online: &Mutex<ValidatorVersions>,
    now: u32,
    collation: bool,
    work: impl FnOnce(&mut PoolContext<'_>) -> T,
) -> Result<T, NodeFatal> {
    let params = next_params(rules.milestones(), state, now);
    // The two values the asset release's rules read besides the state: the slots the pool judges
    // the time-locked rules at, and the tip's finalized height (exact for the next block: a
    // block's own header never counts).
    let slots = pool_slots(rules.milestones(), state, now, collation);
    let mut apply = rules.block_context_in(state.height().saturating_add(1), params);
    apply.slot = slots.claim;
    apply.finalized_height = state.finalized_height();
    let pause = pause_after_tip(rules.milestones(), state, now);
    let round = round_after_tip(rules.milestones(), state, now);
    let parent = Parent {
        height: state.height(),
        round: state.round().number(),
    };
    let rounds = round_rules(rules.milestones(), state.height().saturating_add(1))
        .map_err(|error| NodeFatal::Store(StoreError::from(error)))?;
    let block_time = params.block_time.unwrap_or(1);
    // A copy of the record as it is now: the lock is not held through the pool call, which can take
    // seconds, so attestations that announce a version are not kept waiting behind it.
    let record = online
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    state
        .with_round_preview(
            &rounds,
            params,
            round,
            |ledger, enforced| -> Result<T, StateError> {
                // The migrations of the asset release that the next block runs before its first
                // transaction (`heartwood_state::migrations`): under the values the pool reads, which
                // are the block's, the layer exists in the pool's view of the block that takes the
                // entry, as it does for the block's own transactions. Where the entry is not in
                // force yet, none is due, and a type the release adds is `reserved_type`.
                heartwood_state::migrations::run_due(ledger, apply.params, apply.height)?;
                let mut opening = PenaltyDelta::default();
                let finality = match enforced {
                    Some(enforced) => {
                        if round > parent.round {
                            let enacted = enact_due_keys(ledger, &parent, round)?;
                            record_enacted(enforced.penalties(), &mut opening, enacted, round)?;
                        }
                        Some((enforced.penalties(), &rounds))
                    }
                    None => None,
                };
                let mut ctx = PoolContext {
                    apply,
                    slots,
                    ledger,
                    online: &record,
                    pause,
                    finality: finality.map(|(book, rounds)| PoolFinality {
                        book,
                        opening: &opening,
                        round,
                        rounds,
                        block_time,
                    }),
                };
                Ok(work(&mut ctx))
            },
        )
        .map_err(|error| NodeFatal::Store(StoreError::from(error)))
}

/// Post `entries` to `pool` as the node thread's post does, for a harness that holds a state and
/// no node thread: the pool's context for the block after the tip is the node's own
/// (`with_pool`), the clock being at `now` (seconds after the epoch), so what the pool answers is
/// what a node with that state and clock answers.
pub fn post_to_pool<R: ChainRules>(
    rules: &R,
    state: &mut State,
    pool: &mut Pool,
    now: u32,
    entries: &[Entry],
) -> Result<Result<BatchResult, NodeError>, NodeFatal> {
    let online = Mutex::new(ValidatorVersions::default());
    soft(with_pool(rules, state, &online, now, false, |ctx| {
        pool.add_batch(entries, ctx)
    })?)
}

/// A pool call's result as the thread takes it: a storage error is fatal, any other is the
/// caller's answer.
fn soft<T>(result: Result<T, AddError>) -> Result<Result<T, NodeError>, NodeFatal> {
    match result {
        Ok(value) => Ok(Ok(value)),
        Err(error) => pool_error(error).map(Err),
    }
}

/// Answer a waiting caller; a fatal error is also told to it as a stop and ends the thread.
fn answer_call<T>(
    reply: oneshot::Sender<Result<T, NodeError>>,
    result: Result<Result<T, NodeError>, NodeFatal>,
) -> Result<(), NodeFatal> {
    match result {
        Ok(answer) => {
            let _ = reply.send(answer);
            Ok(())
        }
        Err(fatal) => {
            let _ = reply.send(Err(NodeError::Stopped(crate::errors::NodeStopped)));
            Err(fatal)
        }
    }
}

/// How a pool error ends a call.
fn pool_error(error: heartwood_pool::AddError) -> Result<NodeError, NodeFatal> {
    match error {
        heartwood_pool::AddError::Storage(storage) => Err(NodeFatal::Pool(storage)),
        other => Ok(NodeError::Pool(other)),
    }
}

impl<R: ChainRules, P: BlockProcess> Runtime<R, P> {
    /// Run until asked to stop or until a fatal error. A stop that was asked for makes an owed
    /// persisted anchor write first, and ends on the fatal error of a floor that is then recorded
    /// nowhere ([`Runtime::anchor_at_stop`]).
    pub(crate) fn run(
        &mut self,
        maintenance: Option<crate::sealing::Maintenance>,
    ) -> Result<(), NodeFatal> {
        let mut idle = maintenance.map(crate::sealing::Idle::new);
        let clock = Arc::clone(&self.clock);
        let epoch = self.epoch_seconds;
        let shared = Arc::clone(&self.shared);
        let now = move || now_secs(clock.as_ref(), epoch);
        loop {
            let next = match &idle {
                None => shared.next(&now),
                Some(work) => shared.next_with_idle(&now, Some(work.due)),
            };
            match next {
                Next::Idle => {
                    if let Some(work) = &mut idle {
                        work.run(self)?;
                    }
                }
                Next::Stop => return self.anchor_at_stop(),
                Next::Own(Own::Remove { count, reply }) => {
                    // A removal can leave a pair member as the tip: the demotion looks at the new
                    // tip before the removal is answered.
                    let answer = (self.remove_blocks(count))
                        .and_then(|removed| self.demote().map(|()| removed));
                    answer_call(reply, answer)?;
                }
                Next::Own(Own::Choose { claims, reply }) => {
                    let _ = reply.send(self.choose(&claims));
                }
                Next::Own(Own::Offer { offer, reply }) => {
                    let answer = self.offer_branch(offer);
                    answer_call(reply, answer)?;
                }
                Next::Own(Own::Probe { links, reply }) => {
                    let answer = self.probe(&links);
                    answer_call(reply, answer.map(Ok))?;
                }
                Next::Own(Own::Round {
                    block,
                    round,
                    asker,
                    reply,
                }) => {
                    // A question whose asker gave up costs nothing.
                    if !reply.is_closed() {
                        let _ = reply.send(self.round_after(block, round, asker));
                    }
                }
                Next::Job(job) => {
                    shared.set_running(true);
                    let ended = self.run_job(job);
                    shared.set_running(false);
                    ended?;
                }
                Next::Pool(work) => self.pool_work(work)?,
            }
        }
    }

    /// Judge the answer of a probe toward the release checkpoint ([`checkpoint::judge`]); a node
    /// without a checkpoint, or that does not enforce finality, judges none. The node stops when
    /// its finalized chain leaves the checkpoint's chain.
    fn probe(&self, links: &[ProbeLink]) -> Result<ProbeVerdict, NodeFatal> {
        let Some(release) = self.checkpoint.filter(|_| self.floor.enforced()) else {
            return Ok(ProbeVerdict::NotLinked);
        };
        let database = self.store.database();
        let mut failed = None;
        let verdict =
            checkpoint::judge(
                &release,
                links,
                self.floor.height(),
                |height| match database.block_id_at(height) {
                    Ok(id) => id.map(BlockId::from_bytes),
                    Err(error) => {
                        failed = Some(error);
                        None
                    }
                },
            );
        if let Some(error) = failed {
            return Err(NodeFatal::Store(StoreError::from(error)));
        }
        let ProbeVerdict::Unreachable { floor } = verdict else {
            return Ok(verdict);
        };
        let own = (database.block_id_at(floor))
            .map_err(|error| NodeFatal::Store(StoreError::from(error)))?
            .map_or(release.block_id, BlockId::from_bytes);
        let theirs = (links.iter().find(|link| link.height == floor))
            .map_or(release.block_id, |link| link.id);
        heartwood_kernel::error!("{}", checkpoint::differs(floor, &own, &theirs));
        Err(NodeFatal::CheckpointUnreachable {
            height: release.height,
            floor,
        })
    }

    fn pool_work(&mut self, work: PoolWork) -> Result<(), NodeFatal> {
        match work {
            PoolWork::Read { query, reply } => {
                let _ = reply.send(self.pool_read(&query));
                Ok(())
            }
            PoolWork::Post {
                source,
                entries,
                reply,
            } => {
                let result = self.post(source, &entries);
                answer_call(reply, result)
            }
            PoolWork::Collate {
                validate,
                exclude,
                reply,
            } => {
                let ids: Vec<TransactionId> = exclude.into_iter().map(TransactionId).collect();
                let result = self.collation(validate, &ids);
                answer_call(reply, result)
            }
        }
    }

    /// Answer a read of the pool; it changes nothing, so no revision counts it.
    fn pool_read(&self, query: &PoolQuery) -> Result<PoolFound, NodeError> {
        let Some(pool) = self.pool.as_ref() else {
            return Err(NodeError::PoolDisabled);
        };
        Ok(match query {
            PoolQuery::ByArrival { offset, limit } => PoolFound::Page(
                pool.by_arrival(*offset, *limit)
                    .into_iter()
                    .map(|id| id.0)
                    .collect(),
                pool.size(),
            ),
            PoolQuery::Get(id) => PoolFound::Bytes(pool.get(&TransactionId(*id))),
            PoolQuery::HighestNonce(sender) => PoolFound::Nonce(pool.highest_nonce(sender)),
            PoolQuery::Dropped(id) => PoolFound::Dropped(self.dropped.code_of(id)),
        })
    }

    pub(crate) fn post(
        &mut self,
        source: Source,
        entries: &[Entry],
    ) -> Result<Result<BatchResult, NodeError>, NodeFatal> {
        let Runtime {
            rules,
            state,
            pool,
            online,
            pool_revision,
            dropped,
            shared,
            clock,
            epoch_seconds,
            ..
        } = self;
        let Some(pool) = pool.as_mut() else {
            return Ok(Err(NodeError::PoolDisabled));
        };
        let now = now_secs(clock.as_ref(), *epoch_seconds);
        let result = soft(with_pool(rules, state, online, now, false, |ctx| {
            pool.add_batch_from(source, entries, ctx)
        })?)?;
        if let Ok(batch) = &result {
            // A transaction the pool takes again is no longer dropped.
            for id in &batch.accepted {
                dropped.forget(&id.0);
            }
        }
        if let Ok(batch) = &result
            && !(batch.accepted.is_empty() && batch.evicted.is_empty())
        {
            *pool_revision = pool_revision.wrapping_add(1);
        }
        shared.set_pool_size(pool.size());
        Ok(result)
    }

    /// The candidates of the block after the tip (`validate`), or the held transactions within a
    /// block's limits. A validated list that excludes nothing is served from the prebuilt one
    /// when the tip, the pool and the clock's view of the next block are what they were, and is
    /// kept for the next request.
    fn collation(
        &mut self,
        validate: bool,
        exclude: &[TransactionId],
    ) -> Result<Result<Candidates, NodeError>, NodeFatal> {
        let Runtime {
            rules,
            state,
            pool,
            online,
            pool_revision,
            prebuilt,
            shared,
            clock,
            epoch_seconds,
            ..
        } = self;
        let Some(pool) = pool.as_mut() else {
            return Ok(Err(NodeError::PoolDisabled));
        };
        let now = now_secs(clock.as_ref(), *epoch_seconds);
        if !validate {
            let params = next_params(rules.milestones(), state, now);
            return Ok(Ok(pool.unconfirmed(exclude, params)));
        }
        let tip = state.tip().id;
        let entry = next_params(rules.milestones(), state, now).height();
        let pause = pause_after_tip(rules.milestones(), state, now);
        let round = round_after_tip(rules.milestones(), state, now);
        // The slot the time-locked transfers are judged at: by slot the last slot of the round
        // (constant while the round is), by height the clock's slot.
        let slot = pool_slots(rules.milestones(), state, now, true).transfer;
        if exclude.is_empty()
            && let Some(list) = prebuilt
                .as_ref()
                .and_then(|built| built.serving(&tip, *pool_revision, (entry, pause, round, slot)))
        {
            return Ok(Ok(list.clone()));
        }
        let collated = soft(with_pool(rules, state, online, now, true, |ctx| {
            pool.collate(ctx, exclude)
        })?)?;
        Ok(collated.map(|collated| {
            if !collated.removed.is_empty() {
                *pool_revision = pool_revision.wrapping_add(1);
                shared.set_pool_size(pool.size());
            }
            if exclude.is_empty() {
                *prebuilt = Some(Prebuilt::new(
                    tip,
                    *pool_revision,
                    (entry, pause, round, slot),
                    collated.candidates.clone(),
                ));
            }
            collated.candidates
        }))
    }

    /// Build the candidates of the next block ahead of the forger's request, when a forger is
    /// linked.
    fn prebuild(&mut self) -> Result<(), NodeFatal> {
        if self.pool.is_none() || !self.shared.forger_linked() {
            return Ok(());
        }
        // A pool call that fails softly has nothing to keep; the forger asks again.
        self.collation(true, &[]).map(|_| ())
    }

    /// Judge, apply and commit the blocks of one job, then publish.
    pub(crate) fn run_job(&mut self, job: Vec<QueuedBlock>) -> Result<(), NodeFatal> {
        let anchor = self.floor.pending();
        let held_ahead = self.shared.lock().queue.limits().held_ahead;
        let Runtime {
            rules,
            processor,
            state,
            store,
            observer,
            sink,
            clock,
            epoch_seconds,
            shared,
            shadow,
            receipts,
            pairs,
            checkpoint,
            activations,
            ..
        } = self;
        let entries = entry_rows(rules.milestones());
        let mut done = Accepted::default();
        // The blocks the job does not apply that may be the second block of a slot: taken in
        // after the job (docs/finality.md section 7, Demotion).
        let mut held_back: Vec<QueuedBlock> = Vec::new();
        let applied = {
            let mut chunk = store.begin()?;
            let mut apply = Apply {
                rules,
                processor,
                state,
                observer,
                shadow,
                receipts,
                entries: &entries,
                anchor,
                checkpoint: *checkpoint,
                hold: activations.as_deref(),
                held_ahead: Some(held_ahead),
            };
            let mut blocks = job.into_iter().peekable();
            // A refusal ends nothing: the blocks behind it are judged too, so a duplicate or a
            // fork block cannot cost the valid blocks after it, and a held block does not drop
            // the blocks that follow it (they name later slots and are held in turn).
            while let Some(queued) = blocks.next() {
                let tip = (apply.state.height(), apply.state.tip().id);
                if let Some(member) = side_parent(apply.rules.milestones(), pairs, &queued, tip)? {
                    let now = now_secs(clock.as_ref(), *epoch_seconds);
                    // A refusal of the member leaves its child to be refused as not following; a
                    // verdict that stops the node stops it here too.
                    if let Err(error) = apply.block(&mut chunk, &member, now, &mut done)?
                        && error.verdict() == Verdict::Stop
                    {
                        return Err(stop_of_error(error));
                    }
                }
                // A block that would make a pair member the tip is not applied.
                if holds_back(apply.rules.milestones(), pairs, &queued, blocks.peek()) {
                    held_back.push(queued);
                    continue;
                }
                let now = now_secs(clock.as_ref(), *epoch_seconds);
                let Err(error) = apply.block(&mut chunk, &queued, now, &mut done)? else {
                    continue;
                };
                match error.verdict() {
                    Verdict::InvalidBlock | Verdict::BadBody | Verdict::ConflictsWithFinality => {
                        if matches!(error.code(), Some("bad_height" | "bad_previous")) {
                            held_back.push(queued.clone());
                        }
                        sink.refused(Refused {
                            block: &queued.block,
                            from_forger: queued.from_forger,
                            verdict: error.verdict(),
                            code: error.code(),
                        });
                    }
                    Verdict::Later => {
                        let ProcessError::Later { slot_start, judged } = error else {
                            continue;
                        };
                        let dropped = {
                            let mut inbox = shared.lock();
                            let dropped = inbox.queue.hold(queued, slot_start, now, judged);
                            shared.publish(&inbox);
                            dropped
                        };
                        for block in &dropped {
                            sink.refused(Refused {
                                block: &block.block,
                                from_forger: block.from_forger,
                                verdict: Verdict::Later,
                                code: None,
                            });
                        }
                    }
                    // Held for an activation: the block waits for the software that knows it.
                    Verdict::HeldForActivation => {}
                    Verdict::NotJudged => {
                        let mut again = queued;
                        if again.unjudged == 0 {
                            again.unjudged = 1;
                            let rest: Vec<QueuedBlock> = blocks.by_ref().collect();
                            let mut inbox = shared.lock();
                            for block in rest.into_iter().rev() {
                                inbox.queue.requeue_front(block);
                            }
                            inbox.queue.requeue_front(again);
                            shared.publish(&inbox);
                            break;
                        } else {
                            sink.refused(Refused {
                                block: &again.block,
                                from_forger: again.from_forger,
                                verdict: Verdict::NotJudged,
                                code: None,
                            });
                        }
                    }
                    Verdict::Stop => return Err(stop_of_error(error)),
                }
            }
            let applied = !done.blocks.is_empty();
            if applied {
                chunk.commit()?;
            }
            applied
        };
        if applied {
            self.after_commit(done)?;
        }
        let mut news = false;
        for queued in &held_back {
            news |= self.take_in(queued)?;
        }
        if news {
            // The new pair members go to the peers with the committed view.
            self.publish(Vec::new(), false, Vec::new())?;
        }
        self.demote()
    }

    /// Steps 5 of a job: the store's tip is the state's, the pool, the committed view, the
    /// listener.
    pub(crate) fn after_commit(&mut self, done: Accepted) -> Result<(), NodeFatal> {
        self.check_tip()?;
        self.floor
            .raise_to(self.state.tally().map_or(0, Tally::finalized_height));
        self.keep_anchor(done.round_started)?;
        if done.round_started {
            // The online record forgets an announcement five rounds after its own round
            // (`wire.md`, keeping and forwarding), at each round start the tip reaches.
            self.online
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .expire(self.state.round().number());
        }
        self.shared.set_floor(self.floor.height());
        self.pairs
            .note_applied(self.rules.milestones(), &done.blocks);
        self.pairs.forget_to(self.floor.height());
        self.change_pool(|pool, ctx| pool.remove_forged(&done.forged, ctx))?;
        let ids: Vec<BlockId> = (done.blocks.iter())
            .map(|block| BlockId::from_bytes(block.block.id))
            .collect();
        self.publish(done.blocks, done.validators_changed, done.tables)?;
        self.listener.committed(&done.events);
        // Each applied block is a body that matches its header: the sink may now hold a sender of
        // a disagreeing body for the same block to it.
        for id in &ids {
            self.sink.matched(id);
        }
        self.report_stall();
        self.prebuild()
    }

    /// The persisted finality anchor after a commit (`docs/finality.md` section 7): while the anchor
    /// is still to be reached a warning when a block of the commit opened a round; otherwise the
    /// file is written while the local finalized height (the floor) is above it
    /// ([`Runtime::write_anchor`]).
    fn keep_anchor(&mut self, round_started: bool) -> Result<(), NodeFatal> {
        let Some(writer) = self.anchor.as_mut() else {
            return Ok(());
        };
        if let Some((height, id)) = self.floor.pending() {
            let tip = self.state.height();
            let stored = if tip >= height {
                (self.store.database().block_id_at(height))
                    .map_err(|error| NodeFatal::Store(StoreError::from(error)))?
                    .map(BlockId::from_bytes)
            } else {
                None
            };
            match self.floor.reach(tip, stored) {
                Reach::Reached => {
                    writer.hold(height);
                    self.shared.set_below_anchor(None);
                    heartwood_kernel::info!("{}", finality_anchor::reached(height, &id));
                }
                // Every live path refuses another block at the anchor's height before it is
                // written: a store that holds one is a defect of this node.
                Reach::Other => {
                    return Err(NodeFatal::Internal(format!(
                        "the stored block at height {height} is not the finality anchor's block"
                    )));
                }
                Reach::NotThere => {
                    if round_started {
                        heartwood_kernel::warning!("{}", finality_anchor::still_below(height, &id));
                    }
                    return Ok(());
                }
            }
        }
        Ok(self.write_anchor().map_err(NodeFatal::Store)??)
    }

    /// Write the persisted finality anchor file with the floor's height and the id of the stored
    /// block there when the floor is above the file's height and no anchor is pending
    /// (`docs/finality.md` section 7): at a start, before the node serves a figure, after every
    /// commit (a removal's included), before the first revert of a removal or a branch switch and
    /// at a clean stop, so that the floor of a restart is the highest finalized height the node has
    /// served, and a write that failed, or that a crash cut off after the store's commit, is made at
    /// the next of these. While the file holds the floor nothing is written: one durable write per
    /// commit that raises the floor. While a write is owed and keeps failing, every attempt fails
    /// and is logged: one per commit, start and clean stop, and at most two per removal and per
    /// switch (before the first revert and after the commit; one when a removal takes nothing back
    /// or a switch is given up before its commit). A write that fails with no marker of the owed
    /// write made either is the inner error: the floor is recorded nowhere, and the caller ends
    /// the node (a start: stops) before the floor, the committed view or an event is published;
    /// a clean stop ends on it too.
    pub(crate) fn write_anchor(
        &mut self,
    ) -> Result<Result<(), finality_anchor::Unrecorded>, StoreError> {
        let finalized = self.floor.height();
        let Some(writer) = self.anchor.as_mut() else {
            return Ok(Ok(()));
        };
        if finalized <= writer.written() || self.floor.pending().is_some() {
            return Ok(Ok(()));
        }
        let stored = (self.store.database().block_id_at(finalized)).map_err(StoreError::from)?;
        let id = stored.ok_or_else(|| {
            StoreError::Corrupt(format!(
                "no stored block at the finalized height {finalized}"
            ))
        })?;
        Ok(writer.advance(finalized, BlockId::from_bytes(id)))
    }

    /// A clean stop's attempt of an owed persisted anchor write ([`Runtime::write_anchor`]): a
    /// floor that is then recorded nowhere (the file not written and no marker made) is the
    /// fatal error the stop ends on, as every other attempt does; a store that cannot name the
    /// block at the floor is logged as an error naming the file, and the stop goes on.
    fn anchor_at_stop(&mut self) -> Result<(), NodeFatal> {
        match self.write_anchor() {
            Ok(written) => Ok(written?),
            Err(error) => {
                let path = (self.anchor.as_ref()).map(|writer| writer.path().display().to_string());
                heartwood_kernel::error!(
                    "The finality anchor file {} was not written at the stop: {error}",
                    path.unwrap_or_default()
                );
                Ok(())
            }
        }
    }

    /// Log the level of the stall rule at the tip when it is not the one last reported
    /// (`docs/finality.md` section 13): an alert, never a refusal.
    fn report_stall(&mut self) {
        let Some(status) = self.state.stall_status() else {
            return;
        };
        if status.level == self.stall_level {
            return;
        }
        self.stall_level = status.level;
        write_stall_line(
            status.level,
            status.rounds_since_progress,
            status.last_finalized_at,
        );
    }

    /// Give the pool back the transactions of blocks taken back, judged at the new tip.
    pub(crate) fn readd(&mut self, readd: &[Entry]) -> Result<(), NodeFatal> {
        self.change_pool(|pool, ctx| pool.readd(readd, ctx))
    }

    /// One change of the pool (if the node has one) judged at the new tip: what it dropped is
    /// noted, the pool revision moves and the pool size is published. A soft pool error is an
    /// internal fault.
    fn change_pool(
        &mut self,
        call: impl FnOnce(&mut dyn PoolSteps, &mut PoolContext<'_>) -> Result<Changes, AddError>,
    ) -> Result<(), NodeFatal> {
        let now = now_secs(self.clock.as_ref(), self.epoch_seconds);
        if let Some(pool) = self.pool.as_mut() {
            let changes = with_pool(
                &self.rules,
                &mut self.state,
                &self.online,
                now,
                false,
                |ctx| call(pool.as_mut(), ctx),
            )?
            .map_err(|error| match pool_error(error) {
                Err(fatal) => fatal,
                Ok(soft) => NodeFatal::Internal(soft.to_string()),
            })?;
            self.dropped
                .note(changes.dropped.iter().map(|(id, code)| (id.0, *code)));
            self.pool_revision = self.pool_revision.wrapping_add(1);
            self.shared.set_pool_size(pool.size());
        }
        Ok(())
    }

    /// The stored tip is the state's tip: a mismatch is fatal.
    pub(crate) fn check_tip(&self) -> Result<(), NodeFatal> {
        let database = self.store.database();
        let stored = database
            .tip_height()
            .map_err(|error| NodeFatal::Store(StoreError::from(error)))?;
        let id = database
            .block_id_at(self.state.height())
            .map_err(|error| NodeFatal::Store(StoreError::from(error)))?;
        if stored != Some(self.state.height()) || id != Some(*self.state.tip().id.as_bytes()) {
            return Err(NodeFatal::Internal(format!(
                "the stored tip {stored:?} is not the state's tip at height {}",
                self.state.height()
            )));
        }
        Ok(())
    }

    pub(crate) fn publish(
        &mut self,
        blocks: Vec<Arc<StoredBlock>>,
        validators_changed: bool,
        tables: Vec<Snapshot>,
    ) -> Result<(), NodeFatal> {
        let database = self.store.database();
        let mut next = self
            .committed
            .advance_taken(
                &self.state,
                self.rules.milestones(),
                blocks,
                validators_changed,
                tables,
                &mut |at| (database.block_id_at(at)).map_err(|error| error.to_string()),
            )
            .map_err(|error| NodeFatal::Store(StoreError::from(error)))?;
        next.pair_news = self.pairs.news();
        next.evidence_news = self.evidence.news();
        let tip = self.state.height();
        if next.last_blocks.last().map(|block| block.block.height) != Some(tip) {
            // A removal took back more blocks than the view kept: read the newest back from the
            // store, so the view ends at its tip again.
            next.last_blocks = recent_blocks(self.store.database(), tip)
                .map_err(|error| NodeFatal::Store(StoreError::from(error)))?;
        }
        self.committed = Arc::new(next);
        self.committed
            .update_vote_view(&self.online, database, &self.rules, &self.state);
        self.published.send_replace(Arc::clone(&self.committed));
        Ok(())
    }

    /// The node's tip as the comparison reads it: its header's `MHP` (from the committed view's
    /// newest row), its height and its receipt flag.
    pub(crate) fn held_tip(&self) -> HeldTip {
        let tip = self.state.tip();
        let mhp = (self.committed.last_blocks.last())
            .filter(|block| block.block.height == tip.height)
            .map_or(0, |block| block.block.max_height_prevoted);
        HeldTip {
            id: tip.id,
            view: heartwood_finality::fork_choice::TipView {
                max_height_prevoted: mhp,
                height: tip.height,
                received_in_slot: self.receipts.get(tip.height, &tip.id),
                contains_finalized: true,
            },
        }
    }

    /// The claim to fetch first among `claims` ([`choose`]), leaving out a claim that is the
    /// node's own block at its height: the node's tip is read with its
    /// header's `MHP`, its height and its receipt flag; a claim named by a block its peer posted is
    /// read as received in its slot when it reached the node before its slot ended, any other as
    /// not; the comparison's form is read at the first block above each claim's common block; the
    /// recorder hears each comparison once per pair of tips. A candidate branch still being
    /// replayed is dropped: the follower looks again only when it fetches none.
    fn choose(&mut self, claims: &[TipClaim]) -> Choice {
        self.session = None;
        // A tip that is the node's own block at its height is on the node's chain: no candidate,
        // and no conflict with finality whatever common height its peer was last verified at.
        let database = self.store.database();
        let tip_height = self.state.height();
        let on_own_chain = |claim: &TipClaim| {
            claim.height <= tip_height
                && matches!(database.block_id_at(claim.height),
                    Ok(Some(own)) if own == *claim.id.as_bytes())
        };
        // A pair member is never a tip the node picks.
        let claims: Vec<TipClaim> = (claims.iter())
            .filter(|claim| !self.pairs.is_member(&claim.id) && !on_own_chain(claim))
            .copied()
            .collect();
        let held = self.held_tip();
        let (milestones, epoch) = (self.rules.milestones(), self.epoch_seconds);
        let claim_in_slot = |claim: &TipClaim| {
            (claim.received_at).is_some_and(|at| {
                in_slot(
                    milestones,
                    (claim.height, claim.timestamp),
                    seconds_of(epoch, at),
                )
            })
        };
        let shadow = &mut self.shadow;
        choose(
            &held,
            &claims,
            (&self.floor, claim_in_slot),
            |common| {
                mode_at(
                    |height| milestones.enforces_finality_rules_at(height),
                    common,
                )
            },
            |claim, view, outcome| {
                shadow.tips_compared((&held.id, &claim.id), (&held.view, view), outcome);
            },
        )
    }

    /// The round `round` as the state after the block `block` opens it.
    fn round_after(
        &mut self,
        block: (u32, BlockId),
        round: u32,
        asker: Asker,
    ) -> Result<Arc<RoundAfter>, RoundAfterError> {
        let parts = (&self.state, self.rules.milestones(), self.store.database());
        self.rounds.set_floor(self.floor.height());
        self.rounds
            .answer(parts, block, round, asker, self.clock.as_ref())
    }

    /// Remove the last `count` blocks: the soft answer is the number removed or a refusal; a
    /// fatal error ends the node. On a network that enforces finality a removal that would take
    /// the tip below the floor (read before the first revert) removes nothing. A persisted anchor
    /// write that is owed (the floor above the file after a write that failed) is made before the
    /// first revert, so a restart after the removal's commit keeps the floor, and once more after
    /// the store's commit if it is still owed, as a switch's commit makes it
    /// ([`Runtime::write_anchor`]).
    pub(crate) fn remove_blocks(
        &mut self,
        count: u32,
    ) -> Result<Result<u32, NodeError>, NodeFatal> {
        if count == 0 {
            return Ok(Ok(0));
        }
        let floor = self.floor.height();
        if self.floor.enforced() && self.state.height().saturating_sub(count) < floor {
            return Ok(Err(NodeError::Revert(RevertRefusal::BelowFinalized {
                floor,
            })));
        }
        self.write_anchor().map_err(NodeFatal::Store)??;
        let forms = (self.store.forms(self.rules.milestones())).map_err(NodeFatal::Store)?;
        let shadow_before = self
            .shadow
            .before_removal(&self.state, self.store.database());
        let Runtime {
            state,
            store,
            readd_bytes: budget,
            ..
        } = self;
        let budget = *budget;
        let mut readd: Vec<Vec<Entry>> = Vec::new();
        let mut readd_bytes = 0_usize;
        let mut events: Vec<NodeEvent> = Vec::new();
        let mut validators_changed = false;
        let mut refusal: Option<RevertRefusal> = None;
        let mut removed = 0_u32;
        {
            let mut chunk = store.begin()?;
            while removed < count {
                let height = state.height();
                // The transactions of the removed blocks wait in memory until the pool takes them
                // back: past the budget the call stops (the caller asks again).
                let admit = |rows: Option<&StoredBlock>| {
                    removed == 0
                        || rows.is_none_or(|rows| {
                            readd_bytes.saturating_add(transaction_bytes(rows)) <= budget
                        })
                };
                let reverted = match revert_tip(state, &mut chunk, &forms, admit)? {
                    Ok(reverted) => reverted,
                    Err(why) => {
                        refusal = Some(why);
                        break;
                    }
                };
                validators_changed |= touches_validators(&reverted.undo);
                if let Some(rows) = reverted.rows {
                    readd_bytes = readd_bytes.saturating_add(transaction_bytes(&rows));
                    let entries =
                        (rows.transactions.into_iter()).map(|row| Entry { bytes: row.bytes });
                    readd.push(entries.collect());
                }
                events.push(NodeEvent::BlockReverted { height });
                removed = removed.saturating_add(1);
            }
            if removed == 0 {
                return Ok(Err(refusal.map_or_else(
                    || NodeError::Stopped(crate::errors::NodeStopped),
                    NodeError::Revert,
                )));
            }
            chunk.commit()?;
        }
        self.state
            .check()
            .map_err(|error| NodeFatal::Internal(format!("the state after a removal: {error}")))?;
        self.check_tip()?;
        self.shadow.after_removal(shadow_before, &self.state);
        self.observer.reverted(&self.state);
        // The blocks were taken back newest first: the pool gets the oldest block's entries first.
        self.readd(&readd.into_iter().rev().flatten().collect::<Vec<_>>())?;
        self.write_anchor().map_err(NodeFatal::Store)??;
        self.publish(Vec::new(), validators_changed, Vec::new())?;
        self.listener.committed(&events);
        heartwood_kernel::info!(
            "Removing {removed} block(s). Reset to height {} :warning:",
            self.state.height()
        );
        self.report_stall();
        self.prebuild()?;
        Ok(match refusal {
            Some(why) if removed < count => Err(NodeError::Revert(RevertRefusal::Partial {
                count,
                removed,
                why: why.to_string(),
            })),
            _ => Ok(removed),
        })
    }
}

/// The operator alert of an election check that kept a jailed validator for lack of an entrant
/// (`docs/finality.md` section 11): one line at level `alert` for each such validator, at each check
/// that keeps it, for a block applied live. The stall level is not changed.
fn kept_jailed_alert(state: &State, applied: &heartwood_state::machine::Applied) {
    let round = applied
        .round_started
        .as_ref()
        .map_or(0, heartwood_state::round_state::RoundState::number);
    if let Some(outcome) = &applied.set_change {
        for (account, through) in &outcome.inactive {
            if let Some(record) = state.ledger().validators().get(account) {
                heartwood_kernel::warning!(
                    "Validator {} automatically resigned for inactivity through round {through} before opener transactions, still assigned until replaced",
                    record.name.as_str()
                );
            }
        }
        if matches!(
            outcome.check,
            heartwood_finality::set_change::CheckOutcome::NoEntrant
        ) && (!outcome.inactive.is_empty()
            || state.round().seated().iter().any(|a| {
                state
                    .ledger()
                    .validators()
                    .get(a)
                    .is_some_and(|r| r.inactivity_round().is_some())
            }))
        {
            heartwood_kernel::warning!(
                "Round {round} retains an inactive validator because no eligible replacement can enter"
            );
        }
    }
    let jailed =
        (applied.set_change.as_ref()).map_or(&[][..], |outcome| outcome.check.kept_jailed());
    write_kept_jailed(jailed, round, |account| {
        state
            .ledger()
            .validators()
            .get(account)
            .map_or_else(String::new, |record| record.name.as_str().to_owned())
    });
}

/// Write the alert line of each kept validator of the check of round `round`, in the order given,
/// naming each by `name_of`.
fn write_kept_jailed<A>(jailed: &[A], round: u32, name_of: impl Fn(&A) -> String) {
    for account in jailed {
        let validator = name_of(account);
        heartwood_kernel::alert!(
            "Finality: the election check of round {round} kept the jailed validator {validator}: no eligible validator can enter"
        );
    }
}

/// Write the line of a change of the stall level: the stalled and the paused lines are alerts.
fn write_stall_line(level: Level, rounds: u32, height: u32) {
    match level {
        Level::Ok => heartwood_kernel::info!(
            "Finality advances again: the finalized height last advanced at height {height}"
        ),
        Level::Stalled => heartwood_kernel::alert!(
            "Finality stalled: {rounds} round(s) without an advance of the finalized height, the last at height {height} :warning:"
        ),
        Level::Paused => heartwood_kernel::alert!(
            "Finality paused: {rounds} round(s) without an advance of the finalized height, the last at height {height}; blocks take only the kinds of the pause list :warning:"
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use heartwood_finality::set_change::CheckOutcome;
    use heartwood_kernel::log::__private::tracing;
    use heartwood_primitives::Address;
    use heartwood_state::finality::stall::Level;

    use super::{write_kept_jailed, write_stall_line};

    /// The lines written on this thread: (severity, message).
    type Lines = Arc<Mutex<Vec<(String, String)>>>;

    #[derive(Default)]
    struct Line {
        severity: String,
        message: String,
    }

    impl tracing::field::Visit for Line {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == "severity" {
                value.clone_into(&mut self.severity);
            }
        }
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.message = format!("{value:?}");
            }
        }
    }

    struct Capture(Lines);

    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut line = Line::default();
            event.record(&mut line);
            let mut lines = self.0.lock().expect("the lines");
            lines.push((line.severity, line.message));
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    fn account(byte: u8) -> Address {
        Address::from_bytes([byte; 32])
    }

    #[test]
    fn the_stalled_and_paused_lines_are_alerts_and_the_recovery_line_is_info() {
        let lines: Lines = Arc::default();
        tracing::subscriber::with_default(Capture(Arc::clone(&lines)), || {
            write_stall_line(Level::Stalled, 2, 40);
            write_stall_line(Level::Paused, 3, 40);
            write_stall_line(Level::Ok, 0, 44);
        });
        let lines = lines.lock().expect("the lines").clone();
        let expected = [
            (
                "alert",
                "Finality stalled: 2 round(s) without an advance of the finalized height, the last at height 40 :warning:",
            ),
            (
                "alert",
                "Finality paused: 3 round(s) without an advance of the finalized height, the last at height 40; blocks take only the kinds of the pause list :warning:",
            ),
            (
                "info",
                "Finality advances again: the finalized height last advanced at height 44",
            ),
        ]
        .map(|(severity, message)| (severity.to_owned(), message.to_owned()));
        assert_eq!(lines, expected);
    }

    #[test]
    fn each_kept_validator_gets_one_line_at_level_alert() {
        let lines: Lines = Arc::default();
        let kept = CheckOutcome::KeptJailed {
            jailed: vec![account(3), account(2)],
        };
        let name_of = |address: &Address| format!("validator{}", address.as_bytes()[0]);
        tracing::subscriber::with_default(Capture(Arc::clone(&lines)), || {
            write_kept_jailed(kept.kept_jailed(), 7, name_of);
            write_kept_jailed(CheckOutcome::Unchanged.kept_jailed(), 8, name_of);
        });
        let lines = lines.lock().expect("the lines").clone();
        let expected: Vec<(String, String)> = [3, 2]
            .iter()
            .map(|byte| {
                (
                    "alert".to_owned(),
                    format!(
                        "Finality: the election check of round 7 kept the jailed validator validator{byte}: no eligible validator can enter"
                    ),
                )
            })
            .collect();
        assert_eq!(lines, expected);
    }
}
