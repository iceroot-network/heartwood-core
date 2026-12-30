//! A candidate branch on the node thread (docs/finality.md section 7, Mechanics): the pages the
//! follower fetched are replayed on an isolated copy of the state, the switch takes the live chain
//! to the branch in one commit, and a switch refused on its live pass restores the old chain.
//!
//! The copy is the state without its journal, taken back to the common block through the undo
//! records (the journal's, then the store's: the walk of [`crate::fork_round::copy_back_to`]). Each
//! block of a page is judged and applied on the copy by the same processor, under the rules of its
//! height and with the copy's own key table and tally, so every rule of the branch is validated
//! before anything live changes. Nothing of the replay is written, published or observed. After
//! each block the copy's tip is compared with the node's tip ([`prefer_in`]); at the first prefix
//! that wins, the node switches: one chunk takes its blocks back to the common block with their
//! undo records and applies the validated blocks with the same processor, as a job does, and
//! commits once. The rest of the page then extends the new tip as ordinary blocks. A block the
//! live pass refuses drops the chunk (the store keeps the old chain), the branch blocks applied so
//! far are taken back with their undo records and the old blocks are applied again from the
//! store's rows; the observer hears the same reverts and applies.
//!
//! One candidate is replayed at a time ([`crate::fork_choice::CANDIDATE_BRANCHES_AT_ONCE`]); its copy is its own and
//! never takes the peer verifier's turn of a copy ([`crate::fork_round::RoundsKept`]). A branch is
//! never taken back to below the [`crate::fork_choice::Floor`], and never more than
//! [`MAX_BRANCH_DEPTH`] blocks below the tip.

use std::sync::Arc;

use heartwood_crypto::blocks::{BlockHeader, BlockId, encode_body, encode_header};
use heartwood_database::{BlockRow, ChainRead, ProducerRow, StoredBlock};
use heartwood_finality::demotion::{HeldBlock, HeldLeaf, Noted};
use heartwood_finality::fork_choice::{Preference, TipView, prefer_in};
use heartwood_pool::Entry;
use heartwood_state::State;

use crate::checkpoint;
use crate::errors::{NodeError, NodeFatal, StoreError};
use crate::events::NodeEvent;
use crate::finality_anchor;
use crate::fork_choice::{BranchOffer, MAX_BRANCH_DEPTH, SwitchOutcome, mode_at};
use crate::fork_round::{Records, RoundAfterError, copy_back_to};
use crate::milestones::entry_rows;
use crate::processor::finality_rules::ChainBlock;
use crate::processor::{BlockProcess, IncomingBlock, ProcessContext, ProcessError, Verdict};
use crate::queue::QueuedBlock;
use crate::rules::ChainRules;
use crate::runtime::{
    Accepted, Apply, Runtime, now_secs, received_in_own_slot, revert_tip, seconds_of,
    touches_validators, transaction_bytes,
};
use crate::shadow::NodeOutcome;

/// A candidate branch being replayed: the common block, the isolated copy of the state at the
/// branch's last validated block, the validated blocks in order, the account of each one's
/// producer (the branch above the common block, as header rule 3 reads it) and each one as the
/// re-selection after a demotion reads it.
pub(crate) struct Session {
    common: (u32, BlockId),
    copy: State,
    blocks: Vec<QueuedBlock>,
    producers: Vec<ChainBlock>,
    held: Vec<HeldBlock>,
}

// The runtime holds one session at a time (its `Option<Session>` field).
const _: () = assert!(crate::fork_choice::CANDIDATE_BRANCHES_AT_ONCE == 1);

impl Session {
    /// The branch's last validated block, by height and id.
    fn tip(&self) -> (u32, BlockId) {
        (self.copy.height(), self.copy.tip().id)
    }

    /// The validated blocks as held blocks of the re-selection, under the floor `floor`.
    pub(crate) fn held(&self, floor: u32) -> impl Iterator<Item = HeldBlock> + '_ {
        let contains_finalized = self.common.0 >= floor;
        self.held.iter().map(move |block| HeldBlock {
            leaf: HeldLeaf {
                view: TipView {
                    contains_finalized,
                    ..block.leaf.view
                },
                ..block.leaf
            },
            ..*block
        })
    }

    /// The validated block `id`, as it was offered.
    pub(crate) fn queued(&self, id: &BlockId) -> Option<QueuedBlock> {
        let at = self.held.iter().position(|block| block.leaf.id == *id)?;
        self.blocks.get(at).cloned()
    }
}

/// What an offer is answered with, or the fatal error that ends the node.
type Answer = Result<Result<SwitchOutcome, NodeError>, NodeFatal>;

/// A fatal error of the store.
fn store_fatal(error: impl Into<StoreError>) -> NodeFatal {
    NodeFatal::Store(error.into())
}

/// The wire bytes of a block the store holds (the inverse of [`crate::commit::stored_block`]).
pub(crate) fn stored_bytes(stored: &StoredBlock) -> Result<Vec<u8>, String> {
    let mut bytes =
        encode_header(&stored_header(&stored.block)).map_err(|error| error.to_string())?;
    bytes.extend_from_slice(&stored.block.witness);
    let bodies: Vec<&[u8]> = (stored.transactions.iter())
        .map(|t| t.bytes.as_slice())
        .collect();
    bytes.extend_from_slice(&encode_body(&bodies).map_err(|error| error.to_string())?);
    Ok(bytes)
}

/// The header of a block's row.
pub(crate) fn stored_header(row: &BlockRow) -> BlockHeader {
    BlockHeader {
        version: row.version,
        timestamp: row.timestamp,
        height: row.height,
        previous_block: row.previous_block,
        number_of_transactions: row.number_of_transactions,
        total_fee: row.total_fee,
        reward: row.reward,
        payload_length: row.payload_length,
        payload_root: row.payload_root,
        witness_root: row.witness_root,
        economics_hash: row.economics_hash,
        producer: row.producer,
        max_height_previously_forged: row.max_height_previously_forged,
        max_height_prevoted: row.max_height_prevoted,
        validator_set_hash: row.validator_set_hash,
    }
}

/// A read of the producer of a stored block as the chain reader's block, the error as text.
pub(crate) fn chain_block(
    row: Result<Option<ProducerRow>, impl std::fmt::Display>,
) -> Result<Option<ChainBlock>, String> {
    row.map(|row| row.map(ChainBlock::from))
        .map_err(|error| error.to_string())
}

/// The account of the producer of the block at `at` on a branch whose blocks above the common
/// block at height `common` have the producers `producers` in order: the branch's own block above
/// the common block (`None` above its last), the store's at or below it.
fn branch_producer_at(
    database: &impl ChainRead,
    common: u32,
    producers: &[ChainBlock],
    at: u32,
) -> Result<Option<ChainBlock>, String> {
    if at > common {
        let index = usize::try_from(at.saturating_sub(common).saturating_sub(1))
            .map_err(|error| error.to_string())?;
        return Ok(producers.get(index).copied());
    }
    chain_block(database.producer_at(at))
}

/// The outcome of a block of a branch the node could not judge yet ([`SwitchOutcome::NotYet`]),
/// or `None` for a refusal.
fn not_yet(error: &ProcessError) -> Option<SwitchOutcome> {
    let slot_start = match error {
        ProcessError::Later { slot_start, .. } => Some(*slot_start),
        _ => None,
    };
    let verdict = error.verdict();
    matches!(
        verdict,
        Verdict::Later | Verdict::NotJudged | Verdict::HeldForActivation
    )
    .then_some(SwitchOutcome::NotYet {
        verdict,
        slot_start,
    })
}

impl<R: ChainRules, P: BlockProcess> Runtime<R, P> {
    /// A page of a candidate branch ([`BranchOffer`], [`SwitchOutcome`]). A page that continues
    /// the branch being replayed is replayed after it; any other starts a new candidate (dropping
    /// the one being replayed): its first block's parent must be the node's block at `common`, the
    /// leading blocks the node holds at their heights are kept, a rest that extends the tip runs
    /// as an ordinary job, and otherwise the copy is taken back to the last block held in common.
    pub(crate) fn offer_branch(&mut self, offer: BranchOffer) -> Answer {
        if offer.blocks.is_empty() || offer.ids.len() != offer.blocks.len() {
            return Ok(Ok(SwitchOutcome::DoesNotLink));
        }
        let now = now_secs(self.clock.as_ref(), self.epoch_seconds);
        let epoch = self.epoch_seconds;
        let received = (offer.received).map(|(id, at)| (id, seconds_of(epoch, at).min(now)));
        let queued: Vec<(BlockId, QueuedBlock)> = (offer.ids.iter().zip(offer.blocks))
            .map(|(id, block)| {
                let at = received
                    .filter(|(posted, _)| posted == id)
                    .map_or(now, |(_, at)| at);
                (*id, QueuedBlock::new(block, false).received_at(at))
            })
            .collect();
        let floor = self.floor.height();
        let continued = (self.session.take()).filter(|s| s.tip() == (offer.common, offer.parent));
        if let Some(session) = continued {
            if session.common.0 < floor {
                return Ok(Ok(SwitchOutcome::BelowFloor { floor }));
            }
            return self.replay(session, queued, now);
        }
        if offer.common < floor {
            return Ok(Ok(SwitchOutcome::BelowFloor { floor }));
        }
        let database = self.store.database();
        if database.block_id_at(offer.common).map_err(store_fatal)?
            != Some(*offer.parent.as_bytes())
        {
            return Ok(Ok(SwitchOutcome::DoesNotLink));
        }
        let tip = self.state.height();
        let (mut common, mut common_id, mut kept) = (offer.common, offer.parent, 0_usize);
        for (id, _) in &queued {
            let at = common.saturating_add(1);
            if at > tip || database.block_id_at(at).map_err(store_fatal)? != Some(*id.as_bytes()) {
                break;
            }
            (common, common_id, kept) = (at, *id, kept.saturating_add(1));
        }
        let last = queued.last().map(|(id, _)| *id);
        let left = queued.len().saturating_sub(kept);
        let last_height = common.saturating_add(u32::try_from(left).unwrap_or(0));
        let rest: Vec<(BlockId, QueuedBlock)> = queued.into_iter().skip(kept).collect();
        if rest.is_empty() {
            // The node holds the whole page: nothing differs yet.
            return Ok(Ok(SwitchOutcome::Applied {
                removed: 0,
                holds_last: true,
            }));
        }
        if common == tip {
            // The rest extends the tip: nothing is taken back, so the blocks are ordinary.
            self.run_job(rest.into_iter().map(|(_, block)| block).collect())?;
            return self.applied(0, (last_height, last));
        }
        if tip.saturating_sub(common) > MAX_BRANCH_DEPTH {
            return Ok(Ok(SwitchOutcome::TooDeep));
        }
        let forms = crate::milestones::store_forms(self.rules.milestones(), database)
            .map_err(store_fatal)?;
        let copy = copy_back_to(&self.state, common, |at, round| {
            database.undo_of(at, round, &forms)
        });
        let copy = match copy {
            Ok(copy) if copy.tip().id == common_id => copy,
            Ok(_) | Err(RoundAfterError::Moved) => return Ok(Ok(SwitchOutcome::DoesNotLink)),
            Err(RoundAfterError::Beyond(_)) => return Ok(Ok(SwitchOutcome::TooDeep)),
            Err(error) => return Err(store_fatal(StoreError::Corrupt(error.to_string()))),
        };
        let session = Session {
            common: (common, common_id),
            copy,
            blocks: Vec::new(),
            producers: Vec::new(),
            held: Vec::new(),
        };
        self.replay(session, rest, now)
    }

    /// Replay `blocks` on the session's copy, comparing the copy's tip with the node's after each:
    /// the first prefix that wins is switched to and the rest of the page run as ordinary blocks;
    /// a refusal ends the candidate with nothing live changed; a page that does not win keeps the
    /// session for the next page. The recorder hears the comparison that decides (the winning
    /// prefix's, or the page's last) once per pair of tips.
    fn replay(
        &mut self,
        mut session: Session,
        blocks: Vec<(BlockId, QueuedBlock)>,
        now: u32,
    ) -> Answer {
        let held = self.held_tip();
        let enforced_at = |height| self.rules.milestones().enforces_finality_rules_at(height);
        let mode = mode_at(enforced_at, session.common.0);
        let last = blocks.last().map(|(id, _)| *id);
        let mut blocks = blocks.into_iter();
        while let Some((_, queued)) = blocks.next() {
            let milestones = self.rules.milestones();
            let height = session.copy.height().saturating_add(1);
            if (self.activations.as_ref())
                .is_some_and(|hold| hold.holds_after(session.copy.height()))
            {
                // Held for an activation: the candidate ends for now with nothing live changed,
                // and no fault is held against its blocks.
                self.demote()?;
                return Ok(Ok(SwitchOutcome::NotYet {
                    verdict: Verdict::HeldForActivation,
                    slot_start: None,
                }));
            }
            let database = self.store.database();
            // The chain the block extends, for header rule 3: the branch's own blocks replayed so
            // far above the common block, the store at or below it; never the live blocks above
            // the common block.
            let (common, producers) = (session.common.0, &session.producers);
            let below = |at: u32| branch_producer_at(database, common, producers, at);
            let ctx = ProcessContext::new(&self.rules, height, now).with_chain(&below);
            let processed = match self
                .processor
                .process(&mut session.copy, &ctx, &queued.block)
            {
                Ok(processed) => processed,
                Err(error) => {
                    // The blocks validated before the refusal are held: one may make a pair.
                    self.demote()?;
                    return Ok(Ok(not_yet(&error).unwrap_or(SwitchOutcome::Refused {
                        verdict: error.verdict(),
                        code: error.code(),
                    })));
                }
            };
            if let Some((at, anchored)) = self.floor.pending()
                && at == height
                && processed.id != anchored
            {
                // The copy is dropped with the candidate: nothing live changed.
                heartwood_kernel::warning!("{}", finality_anchor::not_applied(height, &anchored));
                // The blocks validated before the refusal are held: one may make a pair.
                self.demote()?;
                return Ok(Ok(SwitchOutcome::Refused {
                    verdict: Verdict::ConflictsWithFinality,
                    code: None,
                }));
            }
            if let Some(release) = self.checkpoint
                && !checkpoint::allows(Some(&release), height, &processed.id)
            {
                // The copy is dropped with the candidate: nothing live changed.
                let line = checkpoint::not_written(height, &processed.id, &release.block_id);
                heartwood_kernel::warning!("{line}");
                // The blocks validated before the refusal are held: one may make a pair.
                self.demote()?;
                return Ok(Ok(SwitchOutcome::Refused {
                    verdict: Verdict::ConflictsWithFinality,
                    code: None,
                }));
            }
            let view = TipView {
                max_height_prevoted: processed.block.block.max_height_prevoted,
                height,
                received_in_slot: received_in_own_slot(milestones, &processed.block, &queued),
                contains_finalized: session.common.0 >= self.floor.height(),
            };
            session.held.push(HeldBlock {
                leaf: HeldLeaf {
                    id: processed.id,
                    view,
                    chain_valid: true,
                    in_pair: false,
                },
                parent: Some(BlockId::from_bytes(processed.block.block.previous_block)),
            });
            session.producers.push(ChainBlock {
                id: *processed.id.as_bytes(),
                producer: processed.block.block.producer,
            });
            if let Noted::Paired(_) = self.pairs.note(milestones, &processed.block) {
                // A second block the node comes to hold is sent once to the peers.
                let in_slot = received_in_own_slot(milestones, &processed.block, &queued);
                (self.pairs).hold_second(Arc::new(processed.block), in_slot);
                self.publish(Vec::new(), false, Vec::new())?;
                // The evidence is offered now, while the node still holds its own block of the
                // pair: a prefix that wins takes that block back and deletes it.
                self.offer_evidence()?;
            }
            session.blocks.push(queued);
            // A prefix whose tip is a pair member never wins: the replay goes on to its child. The
            // recorder hears the comparison's own verdict.
            let takes = prefer_in(mode, &held.view, &view) == Preference::TakeCandidate;
            let wins = takes && !self.pairs.is_member(&processed.id);
            if wins || blocks.len() == 0 {
                let outcome = if takes {
                    NodeOutcome::TookCandidate
                } else {
                    NodeOutcome::KeptCurrent
                };
                (self.shadow).tips_compared(
                    (&held.id, &processed.id),
                    (&held.view, &view),
                    outcome,
                );
            }
            if wins {
                let removed = self.state.height().saturating_sub(session.common.0);
                let last_height = height.saturating_add(u32::try_from(blocks.len()).unwrap_or(0));
                let rest: Vec<QueuedBlock> = blocks.map(|(_, block)| block).collect();
                if let Err(outcome) = self.switch(session.common, session.blocks)? {
                    return Ok(Ok(outcome));
                }
                if !rest.is_empty() {
                    self.run_job(rest)?;
                }
                return self.applied(removed, (last_height, last));
            }
            if height.saturating_sub(session.common.0) > MAX_BRANCH_DEPTH {
                self.demote()?;
                return Ok(Ok(SwitchOutcome::TooDeep));
            }
        }
        let held = u32::try_from(session.blocks.len()).unwrap_or(u32::MAX);
        self.session = Some(session);
        // A block of the page may make the tip a pair member.
        self.demote()?;
        Ok(Ok(SwitchOutcome::Validated { held }))
    }

    /// The answer of a page that was taken: whether the store now holds `last` at its height.
    fn applied(&self, removed: u32, (height, last): (u32, Option<BlockId>)) -> Answer {
        let holds = (self.store.database().block_id_at(height)).map_err(store_fatal)?;
        Ok(Ok(SwitchOutcome::Applied {
            removed,
            holds_last: last.is_some_and(|last| holds == Some(*last.as_bytes())),
        }))
    }

    /// Take the live chain to the validated `blocks` above the block `common`: one chunk takes the
    /// node's blocks back to it with their undo records, applies the blocks with the processor as a
    /// job does, and commits; the pool is given back the transactions of the blocks taken back
    /// within its re-add budget (the rest come back from the peers' pools), the committed view (made
    /// from the state at the common block, then advanced by the branch's blocks) is published and
    /// the listener hears the reverts and then the applies. A block refused on this
    /// pass drops the chunk and restores the old chain (`Err(Restored)`); a common block below the
    /// floor changes nothing. A persisted anchor write that is owed (the floor above the file after
    /// a write that failed) is made before the first block is taken back, as a removal makes it, so
    /// a restart after the switch's commit keeps the floor ([`Runtime::write_anchor`]).
    pub(crate) fn switch(
        &mut self,
        common: (u32, BlockId),
        blocks: Vec<QueuedBlock>,
    ) -> Result<Result<(), SwitchOutcome>, NodeFatal> {
        let floor = self.floor.height();
        if self.floor.enforced() && common.0 < floor {
            return Ok(Err(SwitchOutcome::BelowFloor { floor }));
        }
        self.write_anchor().map_err(NodeFatal::Store)??;
        let forms = (self.store.forms(self.rules.milestones())).map_err(store_fatal)?;
        let shadow_before = (self.shadow).before_removal(&self.state, self.store.database());
        let (old_tip, budget) = (self.state.height(), self.readd_bytes);
        let entries = entry_rows(self.rules.milestones());
        let (anchor, checkpoint) = (self.floor.pending(), self.checkpoint);
        let mut done = Accepted::default();
        let (mut readd, mut readd_bytes, mut dropped) =
            (Vec::<Vec<Entry>>::new(), 0_usize, 0_usize);
        let Runtime {
            rules,
            processor,
            state,
            store,
            observer,
            shadow,
            receipts,
            clock,
            epoch_seconds,
            committed,
            activations,
            ..
        } = self;
        let (mut observed, mut view) = (false, None);
        let refused = {
            let mut chunk = store.begin()?;
            let mut refused = None;
            while refused.is_none() && state.height() > common.0 {
                let height = state.height();
                match revert_tip(state, &mut chunk, &forms, |_| true)? {
                    Ok(reverted) => {
                        done.validators_changed |= touches_validators(&reverted.undo);
                        if let Some(rows) = reverted.rows {
                            let size = transaction_bytes(&rows);
                            if readd_bytes.saturating_add(size) <= budget {
                                readd_bytes = readd_bytes.saturating_add(size);
                                let kept = rows.transactions.into_iter();
                                readd.push(kept.map(|row| Entry { bytes: row.bytes }).collect());
                            } else {
                                dropped = dropped.saturating_add(rows.transactions.len());
                            }
                        }
                        done.events.push(NodeEvent::BlockReverted { height });
                    }
                    Err(_) => refused = Some(height),
                }
            }
            if refused.is_none() && state.tip().id != common.1 {
                refused = Some(state.height());
            }
            if refused.is_none() {
                // The view the commit publishes from: the one a removal to the common block would
                // publish, so that no block, round order or key table of the old branch above it
                // stays in the view.
                let at_common = committed.advance_taken(
                    state,
                    rules.milestones(),
                    Vec::new(),
                    done.validators_changed,
                    Vec::new(),
                    &mut |at| {
                        let row = chunk.producer_at(at).map_err(|error| error.to_string())?;
                        Ok(row.map(|row| row.id))
                    },
                );
                view = Some(at_common.map_err(store_fatal)?);
                observer.reverted(state);
                observed = true;
                let mut apply = Apply {
                    rules,
                    processor,
                    state,
                    observer,
                    shadow,
                    receipts,
                    entries: &entries,
                    anchor,
                    checkpoint,
                    hold: activations.as_deref(),
                    held_ahead: None,
                };
                for queued in &blocks {
                    let now = now_secs(clock.as_ref(), *epoch_seconds);
                    let height = apply.state.height().saturating_add(1);
                    if apply.block(&mut chunk, queued, now, &mut done)?.is_err() {
                        refused = Some(height);
                        break;
                    }
                }
            }
            if refused.is_none() {
                chunk.commit()?;
            }
            refused
        };
        if let Some(height) = refused {
            let applied = done.blocks.len();
            self.restore(applied, old_tip, observed)?;
            heartwood_kernel::warning!(
                "The switch to another branch was refused at height {height}: the chain is back at height {old_tip}"
            );
            return Ok(Err(SwitchOutcome::Restored { height }));
        }
        self.state
            .check()
            .map_err(|error| NodeFatal::Internal(format!("the state after a switch: {error}")))?;
        self.shadow.after_removal_to(shadow_before, common);
        if let Some(view) = view {
            self.committed = Arc::new(view);
        }
        // The blocks were taken back newest first: the pool gets the oldest block's entries first.
        self.readd(&readd.into_iter().rev().flatten().collect::<Vec<_>>())?;
        let (removed, applied) = (old_tip.saturating_sub(common.0), done.blocks.len());
        self.after_commit(done)?;
        heartwood_kernel::info!(
            "Switched to another branch after height {}: {removed} block(s) taken back, {applied} applied, {dropped} transaction(s) left to the peers' pools",
            common.0
        );
        Ok(Ok(()))
    }

    /// The old chain back after a switch refused before its commit (the store still holds it): the
    /// `applied` branch blocks are taken back with their journal's undo records, then the blocks
    /// above where the state stands, up to `old_tip`, are applied again from the store's rows with
    /// the same processor. When the observer heard the switch (`observed`) it hears the reverts and
    /// the applies again; otherwise it heard nothing and hears nothing. A state that does not end
    /// at the stored tip stops the node.
    fn restore(&mut self, applied: usize, old_tip: u32, observed: bool) -> Result<(), NodeFatal> {
        let undo = |error: &dyn std::fmt::Display| {
            NodeFatal::Internal(format!("a refused switch could not be undone: {error}"))
        };
        for _ in 0..applied {
            self.state
                .revert_last_block()
                .map_err(|error| undo(&error))?;
        }
        if observed {
            self.observer.reverted(&self.state);
        }
        let now = now_secs(self.clock.as_ref(), self.epoch_seconds);
        for height in self.state.height().saturating_add(1)..=old_tip {
            let database = self.store.database();
            let stored = (database.block_at(height).map_err(store_fatal)?)
                .ok_or_else(|| undo(&format!("the store holds no block at height {height}")))?;
            let bytes = stored_bytes(&stored).map_err(|error| undo(&error))?;
            // The store still holds the old chain the block is applied again on.
            let below = |at: u32| chain_block(database.producer_at(at));
            let ctx = ProcessContext::new(&self.rules, height, now).with_chain(&below);
            let block = IncomingBlock { bytes };
            let processed = (self.processor.process(&mut self.state, &ctx, &block))
                .map_err(|error| undo(&error))?;
            if observed {
                self.observer
                    .applied(&self.state, &block.bytes, &processed.applied);
            }
        }
        self.state.check().map_err(|error| undo(&error))?;
        self.check_tip()
    }
}
