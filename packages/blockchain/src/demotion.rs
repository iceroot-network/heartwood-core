//! Demotion on the node thread (docs/finality.md section 7, Demotion): a node that holds two
//! blocks for one slot by one producer never picks either as its tip.
//!
//! What the node holds, in memory only: every block it validated (applied, replayed on a candidate
//! branch's copy, or taken in as a second block of a slot) is noted by slot and producer in a
//! [`PairBook`] until the floor passes it; the blocks of a pair that are not on its chain (a second
//! block taken in, a pair member reverted) are kept whole, at most [`SIDE_KEPT`] of them. At its
//! start the node notes the newest blocks of its chain.
//!
//! - A block the node refuses because it does not follow its tip (`bad_height`, `bad_previous`),
//!   or a block a job holds back because it would make a pair member the tip, is taken in when its
//!   slot and producer are those of another block the node holds and its parent is the node's
//!   block at the height below, at or above the floor: it is judged by the same processor on a
//!   copy of the state taken back to its parent, and held when it passes. A new member is offered
//!   once for broadcast to the peers ([`crate::committed::Committed::pair_news`]).
//! - When the tip is a pair member above the floor, it is reverted, and so is each parent that is
//!   itself one; the node stands on the last parent and re-selects its tip among the eligible
//!   leaves it holds ([`heartwood_finality::demotion`]), under the comparison of its network: the
//!   newest blocks of its chain, the candidate branch being replayed, and the pair members kept.
//!   A leaf that wins is switched to in one commit; otherwise the node stays on the parent.
//!
//! The signed header of every block the node validated is also remembered by producer
//! ([`heartwood_finality::cross_slot`]), so that a block which contradicts a block its producer
//! signed for ANOTHER slot is found and left for the evidence observer
//! ([`crate::evidence_observer`]). Such a pair is no pair of this module: it demotes nothing, the
//! tip's choice does not read it, and the floor does not forget it (the book has its own bounds).
//!
//! Nothing here is stored or published as state: demotion is local policy, not validity.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use heartwood_crypto::blocks::{BlockId, GENESIS_HEIGHT, HEADER_V1_LEN, decode_header};
use heartwood_crypto::{Milestones, Params};
use heartwood_database::{ChainRead, StoredBlock};
use heartwood_finality::cross_slot::CrossSlotBook;
use heartwood_finality::demotion::{
    HeldBlock, HeldLeaf, Noted, PairBook, Place, SlotKey, TipState, demotion_reselect, path_to,
    reselect_candidates, reverted_count, slot_of,
};
use heartwood_finality::evidence::SignedHeader;
use heartwood_finality::fork_choice::TipView;

use crate::branch::{chain_block, stored_bytes};
use crate::chain_state::{params_of_block, round_of_timestamp, round_rules, rounds_needed};
use crate::errors::{NodeFatal, StoreError};
use crate::fork_choice::{MAX_BRANCH_DEPTH, mode_at};
use crate::fork_round::{Records, copy_back_to};
use crate::processor::{
    BlockProcess, IncomingBlock, ProcessContext, ProcessError, Signer, Twin, Verdict,
};
use crate::queue::QueuedBlock;
use crate::rules::ChainRules;
use crate::runtime::{Runtime, now_secs};
use crate::sink::Refused;

/// The pair members kept whole that are not on the node's chain, at most; the lowest heights are
/// dropped first.
pub const SIDE_KEPT: usize = 64;

/// The bytes of the transactions of the pair members kept whole, at most.
pub const SIDE_KEPT_BYTES: usize = 64 * 1024 * 1024;

/// The new pair members offered for broadcast that the committed view keeps, at most.
pub const NEWS_KEPT: usize = 8;

/// The pairs found and not yet looked at by the evidence observer that are kept, at most; the
/// oldest are dropped first.
pub const FOUND_KEPT: usize = 64;

/// A pair member kept whole off the node's chain.
struct Side {
    block: Arc<StoredBlock>,
    received_in_slot: bool,
}

/// What the node holds of the pairs.
#[derive(Default)]
pub(crate) struct Pairs {
    book: PairBook,
    side: BTreeMap<[u8; 32], Side>,
    news: VecDeque<(u64, Arc<StoredBlock>)>,
    sent: u64,
    /// The pairs found since the evidence observer last looked ([`crate::evidence_observer`]).
    found: VecDeque<(BlockId, BlockId)>,
    /// The signed headers of the blocks the node validated, by producer: the floor does not
    /// forget them, and nothing but the evidence observer reads them.
    cross: CrossSlotBook,
}

impl Pairs {
    /// Whether the block `id` is one of a pair.
    pub(crate) fn is_member(&self, id: &BlockId) -> bool {
        self.book.is_member(id)
    }

    /// The new pair members offered for broadcast, each with its number, oldest first.
    pub(crate) fn news(&self) -> Vec<(u64, Arc<StoredBlock>)> {
        self.news.iter().cloned().collect()
    }

    /// The pair member `id` kept whole off the node's chain.
    pub(crate) fn side_block(&self, id: &BlockId) -> Option<&StoredBlock> {
        self.side.get(id.as_bytes()).map(|side| side.block.as_ref())
    }

    /// The signed header of the block `id`, while the book of headers by producer holds it.
    pub(crate) fn remembered(&self, id: &BlockId) -> Option<&SignedHeader> {
        self.cross.signed(id)
    }

    /// The pairs found since the last call, oldest first.
    pub(crate) fn take_found(&mut self) -> Vec<(BlockId, BlockId)> {
        self.found.drain(..).collect()
    }

    /// Forget every block at or below `floor`.
    pub(crate) fn forget_to(&mut self, floor: u32) {
        self.book.forget_to(floor);
        self.side.retain(|_, side| side.block.block.height > floor);
    }

    fn keep_side(&mut self, block: Arc<StoredBlock>, received_in_slot: bool) {
        let side = Side {
            block,
            received_in_slot,
        };
        self.side.insert(side.block.block.id, side);
        let bytes = |pairs: &Pairs| {
            (pairs.side.values()).fold(0_usize, |sum, side| {
                sum.saturating_add(crate::runtime::transaction_bytes(&side.block))
            })
        };
        while self.side.len() > SIDE_KEPT || (self.side.len() > 1 && bytes(self) > SIDE_KEPT_BYTES)
        {
            let lowest = (self.side.iter())
                .min_by_key(|(_, side)| side.block.block.height)
                .map(|(id, _)| *id);
            let Some(lowest) = lowest else {
                break;
            };
            self.side.remove(&lowest);
        }
    }

    /// Offer `block` once for broadcast to the peers.
    fn offer(&mut self, block: Arc<StoredBlock>) {
        self.sent = self.sent.wrapping_add(1);
        self.news.push_back((self.sent, block));
        while self.news.len() > NEWS_KEPT {
            self.news.pop_front();
        }
    }

    /// Keep whole the block that just made a pair and offer it once for broadcast.
    pub(crate) fn hold_second(&mut self, block: Arc<StoredBlock>, received_in_slot: bool) {
        self.keep_side(Arc::clone(&block), received_in_slot);
        self.offer(block);
    }
}

/// The slot and producer of a block of height `height` whose timestamp is `timestamp`.
pub(crate) fn slot_key(
    milestones: &Milestones,
    (height, timestamp, producer): (u32, u32, [u8; 32]),
) -> SlotKey {
    let block_time = milestones.at(height).block_time.map_or(1, u32::from);
    SlotKey {
        slot: slot_of(timestamp, block_time),
        producer,
    }
}

/// The id and the header of a block's bytes, read before anything else is judged; `None` when the
/// bytes do not start with a whole header.
pub(crate) fn peek(
    milestones: &Milestones,
    bytes: &[u8],
) -> Option<(BlockId, heartwood_crypto::blocks::BlockHeader)> {
    let prefix = bytes.get(..HEADER_V1_LEN)?;
    let lifted = (milestones.all().iter()).any(|params| params.lifts_finality_fields());
    let header = decode_header(prefix, |_, _| true, lifted).ok()?;
    Some((BlockId::of_header_bytes(prefix), header))
}

/// Whether a job holds `queued` back instead of applying it (`next` being the block queued after
/// it): its slot and producer are those of another block the node holds, and the next block does
/// not name it as its parent. A block held back goes to [`Runtime::take_in`].
pub(crate) fn holds_back(
    milestones: &Milestones,
    pairs: &Pairs,
    queued: &QueuedBlock,
    next: Option<&QueuedBlock>,
) -> bool {
    let Some((id, header)) = peek(milestones, &queued.block.bytes) else {
        return false;
    };
    let key = slot_key(
        milestones,
        (header.height, header.timestamp, header.producer),
    );
    if pairs.book.collides(&key, &id).is_none() {
        return false;
    }
    let child = next.and_then(|next| peek(milestones, &next.block.bytes));
    !child.is_some_and(|(_, child)| child.previous_block == *id.as_bytes())
}

/// The pair member kept whole that `queued` names as its parent, when that member's parent is the
/// tip `tip` (`height`, id): a job applies it first, as it applies a member followed by its child
/// (a member with a child stays).
pub(crate) fn side_parent(
    milestones: &Milestones,
    pairs: &Pairs,
    queued: &QueuedBlock,
    (height, tip): (u32, BlockId),
) -> Result<Option<QueuedBlock>, NodeFatal> {
    let Some((_, header)) = peek(milestones, &queued.block.bytes) else {
        return Ok(None);
    };
    let Some(side) = pairs.side.get(&header.previous_block) else {
        return Ok(None);
    };
    let row = &side.block.block;
    if row.previous_block != *tip.as_bytes() || row.height != height.saturating_add(1) {
        return Ok(None);
    }
    let bytes = stored_bytes(&side.block).map_err(NodeFatal::Internal)?;
    Ok(Some(QueuedBlock::new(IncomingBlock { bytes }, false)))
}

/// The id as lower-case hex, for a log line.
pub(crate) fn short(id: &BlockId) -> String {
    crate::finality_anchor::hex(id.as_bytes())
}

impl Pairs {
    /// Note a block the node validated in the pair book and its signed header in the book of
    /// headers by producer; a new pair, of one slot or of two, is logged and left for the evidence
    /// observer. The answer is the pair book's: a pair of two slots demotes nothing.
    pub(crate) fn note(&mut self, milestones: &Milestones, block: &StoredBlock) -> Noted {
        let row = &block.block;
        let key = slot_key(milestones, (row.height, row.timestamp, row.producer));
        let id = BlockId::from_bytes(row.id);
        let noted = self.book.note(key, &id, row.height);
        if let Noted::Paired(other) = noted {
            heartwood_kernel::debug!(
                "A second block of one producer for slot {} is held: {} and {}",
                key.slot,
                short(&other),
                short(&id)
            );
            self.found.push_back((other, id));
        }
        // Headers are remembered where finality is enforced: no other header is evidence.
        let signed = (milestones.enforces_finality_rules_at(row.height))
            .then(|| crate::evidence_observer::signed_of_stored(block))
            .flatten();
        if let Some(other) = signed.and_then(|signed| self.cross.note(key.slot, signed)) {
            heartwood_kernel::debug!(
                "The block {} of slot {} contradicts the block {} its producer signed for another slot",
                short(&id),
                key.slot,
                short(&other)
            );
            self.found.push_back((other, id));
        }
        while self.found.len() > FOUND_KEPT {
            self.found.pop_front();
        }
        noted
    }

    /// Note the blocks a commit put on the node's chain (and at the start its newest blocks).
    pub(crate) fn note_applied(&mut self, milestones: &Milestones, blocks: &[Arc<StoredBlock>]) {
        for block in blocks {
            self.note(milestones, block);
            self.side.remove(&block.block.id);
        }
    }
}

impl<R: ChainRules, P: BlockProcess> Runtime<R, P> {
    /// Take in a block the node refused because it does not follow its tip, or that a job held
    /// back: when its slot and producer are those of another block the node holds and its parent
    /// is the node's block at the height below, at or above the floor and within the switch depth,
    /// it is judged by the processor on a copy of the state taken back to its parent and, when it
    /// passes, kept as a pair member and offered once for broadcast. A refusal on the copy is told
    /// to the sink. Before the copy, the rows the node's block at the same height on the same
    /// parent settles are judged without it ([`BlockProcess::refusal_before_copy`]): a refusal found
    /// there is the one the copy would give, told the same way, and costs no copy.
    pub(crate) fn take_in(&mut self, queued: &QueuedBlock) -> Result<bool, NodeFatal> {
        let milestones = self.rules.milestones();
        let Some((id, header)) = peek(milestones, &queued.block.bytes) else {
            return Ok(false);
        };
        let key = slot_key(
            milestones,
            (header.height, header.timestamp, header.producer),
        );
        // A block held already, a slot and producer with no other block, and a pair known already
        // cost no copy of the state.
        let book = &self.pairs.book;
        let Some(other) = book.collides(&key, &id).filter(|_| !book.holds(&id)) else {
            return Ok(false);
        };
        if book.is_member(&other) {
            return Ok(false);
        }
        let Some(parent) = header.height.checked_sub(1) else {
            return Ok(false);
        };
        let tip = self.state.height();
        if parent < self.floor.height()
            || parent == 0
            || parent > tip
            || tip.saturating_sub(parent) > MAX_BRANCH_DEPTH
        {
            return Ok(false);
        }
        let database = self.store.database();
        let store = |error| NodeFatal::Store(StoreError::from(error));
        if database.block_id_at(parent).map_err(store)? != Some(header.previous_block) {
            return Ok(false);
        }
        let below = |at: u32| chain_block(database.producer_at(at));
        // Rows 0 to 7 first where the node's block at the height, on the same parent, settles them
        // (a witness that does not verify among them): such a refusal costs no copy of the state.
        let now = now_secs(self.clock.as_ref(), self.epoch_seconds);
        let early = ProcessContext::new(&self.rules, header.height, now).with_chain(&below);
        if let Some(refusal) = self.refusal_before_copy(&early, queued)? {
            self.tell_refused(queued, &refusal);
            return Ok(false);
        }
        // Anywhere else, a witness that no key of the producer the parent could use verifies.
        let signer = Signer {
            tip: &self.state,
            settled: self.key_settled(&header.producer, parent)?,
            params: self.params_at(header.height, header.timestamp)?,
        };
        if let Some(refusal) = (self.processor).unsigned_before_copy(&early, &queued.block, &signer)
        {
            self.tell_refused(queued, &refusal);
            return Ok(false);
        }
        let forms =
            crate::milestones::store_forms(milestones, database).map_err(NodeFatal::Store)?;
        let copy = copy_back_to(&self.state, parent, |at, round| {
            database.undo_of(at, round, &forms)
        });
        let Ok(mut copy) = copy else {
            return Ok(false);
        };
        if *copy.tip().id.as_bytes() != header.previous_block {
            return Ok(false);
        }
        let now = now_secs(self.clock.as_ref(), self.epoch_seconds);
        let ctx = ProcessContext::new(&self.rules, header.height, now).with_chain(&below);
        let processed = match self.processor.process(&mut copy, &ctx, &queued.block) {
            Ok(processed) => processed,
            Err(refusal) => {
                self.tell_refused(queued, &refusal);
                return Ok(false);
            }
        };
        let block = Arc::new(processed.block);
        if !matches!(
            self.pairs.note(self.rules.milestones(), &block),
            Noted::Paired(_)
        ) {
            return Ok(false);
        }
        let in_slot = crate::runtime::received_in_own_slot(self.rules.milestones(), &block, queued);
        self.pairs.hold_second(block, in_slot);
        Ok(true)
    }

    /// The refusal of rows 0 to 7 on `queued` without a copy of the state, from the node's block
    /// at its height ([`BlockProcess::refusal_before_copy`]); `None` where the copy must judge.
    fn refusal_before_copy(
        &self,
        ctx: &ProcessContext<'_>,
        queued: &QueuedBlock,
    ) -> Result<Option<ProcessError>, NodeFatal> {
        let height = ctx.apply.height;
        let database = self.store.database();
        let stored = |at: u32| -> Result<Option<StoredBlock>, NodeFatal> {
            (database.block_at(at).map_err(StoreError::from)).map_err(NodeFatal::Store)
        };
        let kept = self.committed.last_blocks.iter();
        let other = match kept.clone().find(|block| block.block.height == height) {
            Some(block) => Arc::clone(block),
            None => match stored(height)? {
                Some(block) => Arc::new(block),
                None => return Ok(None),
            },
        };
        let Some(params) = self.params_at(height, other.block.timestamp)? else {
            return Ok(None);
        };
        let twin = Twin {
            block: &other.block,
            params,
            tip: &self.state,
        };
        Ok(self
            .processor
            .refusal_before_copy(ctx, &queued.block, &twin))
    }

    /// The milestone values of the round of a block at `height` with `timestamp` on the node's
    /// chain below it, as a reader of the chain finds them: the rounds of the blocks below it are
    /// read from the store.
    fn params_at(&self, height: u32, timestamp: u32) -> Result<Option<&Params>, NodeFatal> {
        let milestones = self.rules.milestones();
        let database = self.store.database();
        let mut rounds = BTreeMap::new();
        for at in rounds_needed(milestones, height) {
            let time = match at == height {
                true => Some(timestamp),
                false => (database.block_at(at).map_err(StoreError::from))
                    .map_err(NodeFatal::Store)?
                    .map(|block| block.block.timestamp),
            };
            rounds.insert(
                at,
                time.and_then(|time| round_of_timestamp(milestones, time)),
            );
        }
        let round_at = |at: u32| rounds.get(&at).copied().flatten();
        Ok(params_of_block(milestones, height, round_at))
    }

    /// Whether the consensus key the tip holds for `producer` was its key at the height `parent`
    /// already ([`Signer::settled`]): a key of the genesis block, or one registered below the
    /// parent whose round is at least two rounds before the parent's, read from the node's chain.
    fn key_settled(&self, producer: &[u8; 32], parent: u32) -> Result<bool, NodeFatal> {
        let validators = self.state.ledger().validators();
        let Some(record) = (validators.iter()).find(|record| record.account.as_bytes() == producer)
        else {
            return Ok(true);
        };
        let since = record.keys.consensus.since;
        if since <= GENESIS_HEIGHT {
            return Ok(true);
        }
        if since >= parent {
            return Ok(false);
        }
        let milestones = self.rules.milestones();
        let database = self.store.database();
        let round = |at: u32| -> Result<Option<u32>, NodeFatal> {
            let Ok(rules) = round_rules(milestones, at) else {
                return Ok(None);
            };
            if !rules.is_by_slot() {
                return Ok(rules.round_of_block(at, 0).ok());
            }
            let block = database.block_at(at).map_err(StoreError::from);
            let block = block.map_err(NodeFatal::Store)?;
            Ok(block.and_then(|block| round_of_timestamp(milestones, block.block.timestamp)))
        };
        Ok(match (round(since)?, round(parent)?) {
            (Some(key), Some(parent)) => parent >= key.saturating_add(2),
            _ => false,
        })
    }

    /// Tell the sink of `refusal` of `queued`, a block taken in, when it is held against the block
    /// or its body.
    fn tell_refused(&self, queued: &QueuedBlock, refusal: &ProcessError) {
        if matches!(refusal.verdict(), Verdict::InvalidBlock | Verdict::BadBody) {
            self.sink.refused(Refused {
                block: &queued.block,
                from_forger: queued.from_forger,
                verdict: refusal.verdict(),
                code: refusal.code(),
            });
        }
    }

    /// The held tree of the re-selection: the newest blocks of the chain at or above the floor,
    /// the candidate branch being replayed and the pair members kept whole, each block once.
    fn held_tree(&self) -> Vec<HeldBlock> {
        let floor = self.floor.height();
        let mut seen = BTreeSet::new();
        let mut tree = Vec::new();
        let mut add = |block: HeldBlock| {
            if seen.insert(*block.leaf.id.as_bytes()) {
                tree.push(HeldBlock {
                    leaf: HeldLeaf {
                        in_pair: self.pairs.is_member(&block.leaf.id),
                        ..block.leaf
                    },
                    ..block
                });
            }
        };
        let on_chain = |block: &StoredBlock, received_in_slot: bool, contains_finalized| {
            let row = &block.block;
            HeldBlock {
                leaf: HeldLeaf {
                    id: BlockId::from_bytes(row.id),
                    view: TipView {
                        max_height_prevoted: row.max_height_prevoted,
                        height: row.height,
                        received_in_slot,
                        contains_finalized,
                    },
                    chain_valid: true,
                    in_pair: false,
                },
                parent: Some(BlockId::from_bytes(row.previous_block)),
            }
        };
        for block in &self.committed.last_blocks {
            let row = &block.block;
            if row.height >= floor && row.height <= self.state.height() {
                let flag = self.receipts.get(row.height, &BlockId::from_bytes(row.id));
                add(on_chain(block, flag, true));
            }
        }
        if let Some(session) = &self.session {
            for block in session.held(floor) {
                add(block);
            }
        }
        for side in self.pairs.side.values() {
            let parent = side.block.block.height.saturating_sub(1);
            add(on_chain(
                &side.block,
                side.received_in_slot,
                parent >= floor,
            ));
        }
        tree
    }

    /// The demotion ([`Runtime::demote_tip`]), then the evidence of the pairs found
    /// ([`Runtime::offer_evidence`]).
    pub(crate) fn demote(&mut self) -> Result<(), NodeFatal> {
        self.demote_tip()?;
        self.offer_evidence()
    }

    /// The demotion: when the tip is a pair member above the floor, take it back with each parent
    /// that is itself one, keep them whole, and re-select the tip among the eligible leaves the
    /// node holds. A leaf that wins is switched to; otherwise the node stays on the parent.
    fn demote_tip(&mut self) -> Result<(), NodeFatal> {
        let floor = self.floor.height();
        let tip = self.state.height();
        let top: Vec<Arc<StoredBlock>> = (self.committed.last_blocks.iter().rev())
            .skip_while(|block| block.block.height > tip)
            .cloned()
            .collect();
        if top
            .first()
            .is_none_or(|block| block.block.id != *self.state.tip().id.as_bytes())
        {
            return Ok(());
        }
        let marks = (top.iter()).map(|block| {
            let id = BlockId::from_bytes(block.block.id);
            (self.pairs.is_member(&id), block.block.height)
        });
        let count = reverted_count(marks, floor);
        let taken = usize::try_from(count).unwrap_or(0);
        let Some(lowest) = taken.checked_sub(1).and_then(|at| top.get(at)) else {
            return Ok(());
        };
        let lowest = Arc::clone(lowest);
        for block in top.iter().take(taken) {
            let id = BlockId::from_bytes(block.block.id);
            let flag = self.receipts.get(block.block.height, &id);
            self.pairs.keep_side(Arc::clone(block), flag);
            // The follower may not have announced it yet: it sends a block its peers lack once.
            self.pairs.offer(Arc::clone(block));
        }
        let mut left = count;
        while left > 0 {
            match self.remove_blocks(left)? {
                Ok(removed) => left = left.saturating_sub(removed),
                Err(crate::errors::NodeError::Revert(crate::errors::RevertRefusal::Partial {
                    removed,
                    ..
                })) if removed > 0 => left = left.saturating_sub(removed),
                Err(answer) => {
                    heartwood_kernel::warning!(
                        "A demotion took back {} of {count} block(s): {answer}",
                        count.saturating_sub(left)
                    );
                    return Ok(());
                }
            }
        }
        self.reselect(&lowest)
    }

    /// The re-selection after the pair members above the tip were taken back, `lowest` being the
    /// lowest of them.
    fn reselect(&mut self, lowest: &StoredBlock) -> Result<(), NodeFatal> {
        let floor = self.floor.height();
        let parent = self.held_tip();
        let milestones = self.rules.milestones();
        let mode = mode_at(
            |height| milestones.enforces_finality_rules_at(height),
            parent.view.height,
        );
        let tree = self.held_tree();
        let tip = TipState {
            in_pair: true,
            has_child: false,
            height: parent.view.height.saturating_add(1),
        };
        let row = &lowest.block;
        let id = BlockId::from_bytes(row.id);
        let chosen = reselect_candidates(&tree, &id, floor)
            .and_then(|leaves| demotion_reselect(mode, &tip, floor, &parent.view, &leaves));
        let place = chosen.map_or(Place::Parent, |chosen| chosen.place());
        let slot = slot_key(milestones, (row.height, row.timestamp, row.producer)).slot;
        if let Place::Leaf(leaf) = place {
            self.take_leaf(&tree, &leaf)?;
        }
        let now = self.state.tip();
        heartwood_kernel::info!(
            "Demoted block {} at height {}: its producer signed another block for slot {slot}; the tip is now {} at height {} :warning:",
            short(&id),
            row.height,
            short(&now.id),
            now.height
        );
        Ok(())
    }

    /// Switch to the held leaf `leaf` of `tree`: the blocks from the node's chain up to it, from
    /// the candidate branch being replayed and the pair members kept whole.
    fn take_leaf(&mut self, tree: &[HeldBlock], leaf: &BlockId) -> Result<(), NodeFatal> {
        let tip = self.state.height();
        let chain: BTreeMap<[u8; 32], u32> = (self.committed.last_blocks.iter())
            .filter(|block| block.block.height <= tip)
            .map(|block| (block.block.id, block.block.height))
            .collect();
        let Some((common, path)) = path_to(tree, leaf, |id| chain.contains_key(id.as_bytes()))
        else {
            return Ok(());
        };
        let Some(&height) = chain.get(common.as_bytes()) else {
            return Ok(());
        };
        let session = self.session.take();
        let mut blocks = Vec::new();
        for id in &path {
            let queued = match (session.as_ref()).and_then(|session| session.queued(id)) {
                Some(queued) => queued,
                None => {
                    let Some(side) = self.pairs.side.get(id.as_bytes()) else {
                        return Ok(());
                    };
                    let bytes = stored_bytes(&side.block).map_err(NodeFatal::Internal)?;
                    QueuedBlock::new(IncomingBlock { bytes }, false)
                }
            };
            blocks.push(queued);
        }
        if blocks.is_empty() {
            return Ok(());
        }
        if let Err(outcome) = self.switch((height, common), blocks)? {
            heartwood_kernel::warning!(
                "The re-selection after a demotion did not take the leaf {}: {outcome:?}",
                short(leaf)
            );
        }
        Ok(())
    }
}
