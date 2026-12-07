//! The shadow recorder of the finality release: five counters, and a log line with the block ids
//! for each count, that say what the rules of finality would have decided on the blocks the node
//! accepts and the branches it takes, before they are enforced.
//!
//! 1. `tip_below_finalized`: a removal of blocks (a fork step, a rollback) that took the tip below
//!    the highest finalized height the node has held since it started (the tally's own value falls
//!    with the blocks it is reverted with, so it is not read afresh at each removal), counted once
//!    per descent below it, however many removals the descent takes: a would-be safety event.
//! 2. `prevote_unexpected`: an accepted header whose `MHP` is not the value the tally expected
//!    for the chain it extends: a would-be invalid block.
//! 3. `contradicting_pairs`: two different headers of one producer that the contradiction
//!    predicate of `docs/finality.md` section 8 calls evidence, counted once per pair: would-be
//!    evidence. The recorder pairs each header it observes with every header of the same producer
//!    it still holds: those within the tally's reach of the newest one (at most
//!    [`MAX_HEADERS_PER_PRODUCER`]). It observes the headers of blocks the node applies; a block
//!    the node refuses before applying it (the second block of a double forge at one height, on a
//!    node that keeps the first) is not seen, so that pair is observed only if a fork step later
//!    applies both.
//! 4. `branch_verdict_differs`: a comparison of two tips whose verdict under the Lisk-BFT
//!    fork choice (with step 2) is not what the node did. The node's fork choice
//!    ([`crate::fork_choice::choose`]) compares its tip with each claim of a verified peer and
//!    tells the recorder through [`Shadow::tips_compared`], once per pair of tip ids (the last
//!    [`PAIRS_COMPARED_KEPT`] pairs are remembered); on a network that enforces finality the node's
//!    comparison is the Lisk-BFT one, so nothing differs.
//! 5. `previous_forged_below_latest`: an accepted header whose `MHPF` is below the height of the
//!    same producer's latest block on the chain the header extends, if that block lies within the
//!    reach of the header's height: a would-be violation of validity rule 3. The latest block is
//!    read from the chain the header extends (the rows of the node's store below the header,
//!    walking down from its parent), never from the headers the recorder holds for pairing, which
//!    can mix branches after a fork step, and never from the tally's own record of the producer's
//!    last block.
//!
//! The recorder reads and never decides: nothing it holds feeds back into what the node
//! accepts, stores or serves. It is active only on a chain whose milestone values set
//! `finality.fieldsFrom` (the state then keeps a tally, and the lift is the block above the genesis
//! block); on every other chain [`Shadow`] is inert: it holds nothing, allocates nothing, writes no
//! line and every call returns at once.
//!
//! The counters live in memory: they start at zero at every start of the node and are not stored.
//! [`ShadowReader`] is the plain accessor that a caller can hold to read them from another thread.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use heartwood_crypto::blocks::BlockId;
use heartwood_database::{BlockRow, ChainRead};
use heartwood_finality::fork_choice::{Preference, TipView, prefer};
use heartwood_finality::{Contradiction, HeaderVotes, Tally, contradicting};
use heartwood_state::State;

use crate::commit::ChunkWriter;
use crate::finality_anchor::hex as hex_bytes;

/// The producers whose last header the recorder keeps, at most: a seated set is far smaller, and a
/// producer past the bound is not paired (the recorder never grows without bound).
pub const MAX_PRODUCERS: usize = 1024;

/// The headers of one producer the recorder keeps, at most: those within the reach of its newest
/// header are about four (one block per producer per round), the rest is room for forks.
pub const MAX_HEADERS_PER_PRODUCER: usize = 16;

/// The contradicting pairs remembered, so that a pair seen again after a removal is not counted
/// twice.
pub const MAX_PAIRS: usize = 256;

/// The pairs of tips compared that are remembered, so that the same pair compared at every poll is
/// counted once.
pub const PAIRS_COMPARED_KEPT: usize = 256;

/// The five counters, since the node started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShadowCounters {
    /// (a) Removals that left the tip below the finalized height: would-be safety events.
    pub tip_below_finalized: u64,
    /// (b) Headers whose prevoted height is not the expected one: would-be invalid blocks.
    pub prevote_unexpected: u64,
    /// (c) Contradicting header pairs observed: would-be evidence.
    pub contradicting_pairs: u64,
    /// (d) Branch comparisons whose verdict differs from what the node did.
    pub branch_verdict_differs: u64,
    /// (e) Headers whose previously forged height is below the producer's latest block on the
    /// chain they extend, within the reach: would-be rule 3 violations.
    pub previous_forged_below_latest: u64,
}

#[derive(Debug, Default)]
struct Cells {
    tip_below_finalized: AtomicU64,
    prevote_unexpected: AtomicU64,
    contradicting_pairs: AtomicU64,
    branch_verdict_differs: AtomicU64,
    previous_forged_below_latest: AtomicU64,
}

impl Cells {
    fn read(&self) -> ShadowCounters {
        ShadowCounters {
            tip_below_finalized: self.tip_below_finalized.load(Ordering::Relaxed),
            prevote_unexpected: self.prevote_unexpected.load(Ordering::Relaxed),
            contradicting_pairs: self.contradicting_pairs.load(Ordering::Relaxed),
            branch_verdict_differs: self.branch_verdict_differs.load(Ordering::Relaxed),
            previous_forged_below_latest: self.previous_forged_below_latest.load(Ordering::Relaxed),
        }
    }
}

fn bump(cell: &AtomicU64) {
    cell.fetch_add(1, Ordering::Relaxed);
}

/// A reader of the counters that can be held and passed to another thread.
#[derive(Debug, Clone)]
pub struct ShadowReader(Arc<Cells>);

impl ShadowReader {
    /// The counters now.
    pub fn counters(&self) -> ShadowCounters {
        self.0.read()
    }
}

/// What the node did when it compared two branches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeOutcome {
    /// The node kept its tip.
    KeptCurrent,
    /// The node took the other branch.
    TookCandidate,
}

/// A block of the chain a header extends, as [`Shadow::block_applied`] reads it from the node's
/// store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ancestor {
    /// The address of the block's producer.
    pub producer: [u8; 32],
    /// The block id.
    pub id: BlockId,
}

/// The block at `at` as the open chunk sees it (its own uncommitted rows included), for
/// [`Shadow::block_applied`]: the producer and the id. A height with no row, and a store that cannot
/// be read, answer `None`, which ends the recorder's walk without a count.
pub fn ancestor_at(chunk: &ChunkWriter<'_>, at: u32) -> Option<Ancestor> {
    let row = chunk.producer_at(at).ok().flatten()?;
    Some(Ancestor {
        producer: row.producer,
        id: BlockId::from_bytes(row.id),
    })
}

/// The tip and the finalized block before a removal, as [`Shadow::before_removal`] reads them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Removal {
    from: (u32, BlockId),
    finalized: (u32, Option<BlockId>),
}

#[derive(Debug)]
struct Active {
    cells: Arc<Cells>,
    last: BTreeMap<[u8; 32], Vec<HeaderVotes>>,
    /// The reach of the tally, in heights: a header further than this below the newest of its
    /// producer is dropped (unbounded until the first block is applied).
    reach: u32,
    pairs: VecDeque<([u8; 32], [u8; 32])>,
    /// The pairs of tips (the node's, the candidate's) already compared, newest last.
    compared: VecDeque<([u8; 32], [u8; 32])>,
    /// The highest finalized height the node has held since it started, in memory only.
    finalized_high: u32,
}

/// The recorder. See the module.
#[derive(Debug, Default)]
pub struct Shadow {
    active: Option<Active>,
}

/// The id as lower-case hex, for a log line.
fn hex(id: &BlockId) -> String {
    hex_bytes(id.as_bytes())
}

impl Shadow {
    /// The recorder of a chain without the key: it holds nothing and records nothing.
    pub const fn inert() -> Shadow {
        Shadow { active: None }
    }

    /// A recording recorder, with its counters at zero.
    pub fn recording() -> Shadow {
        Shadow {
            active: Some(Active {
                cells: Arc::new(Cells::default()),
                last: BTreeMap::new(),
                reach: u32::MAX,
                pairs: VecDeque::new(),
                compared: VecDeque::new(),
                finalized_high: 0,
            }),
        }
    }

    /// The recorder for a node that starts on `state`: recording when the chain keeps a tally (its
    /// milestone values set `finality.fieldsFrom`) and does not enforce finality, inert otherwise.
    /// A network that enforces finality runs no recorder of the shadow period (`api.md` 4.22): its
    /// state keeps the rules state from the genesis block on.
    pub fn for_state(state: &State) -> Shadow {
        if state.tally().is_some() && state.rules().is_none() {
            Shadow::recording()
        } else {
            Shadow::inert()
        }
    }

    /// The counters, `None` on an inert recorder.
    pub fn counters(&self) -> Option<ShadowCounters> {
        self.active.as_ref().map(|active| active.cells.read())
    }

    /// A reader of the counters that can be passed on, `None` on an inert recorder.
    pub fn reader(&self) -> Option<ShadowReader> {
        self.active
            .as_ref()
            .map(|active| ShadowReader(Arc::clone(&active.cells)))
    }

    /// A header the node accepted: (b) when its `MHP` is not `expected` (the value the tally
    /// expected before the header), and (c) when it contradicts the last header of its producer
    /// that the recorder saw.
    pub fn header_seen(&mut self, votes: &HeaderVotes, expected: u32) {
        let Some(active) = self.active.as_mut() else {
            return;
        };
        count_unexpected(
            active,
            (votes.height, &votes.block_id),
            votes.max_height_prevoted,
            expected,
        );
        let key = *votes.producer.as_bytes();
        if !active.last.contains_key(&key) && active.last.len() >= MAX_PRODUCERS {
            return;
        }
        let reach = active.reach;
        let held = active.last.entry(key).or_default();
        let found: Vec<(HeaderVotes, Contradiction)> = held
            .iter()
            .filter_map(|before| contradicting(before, votes).map(|kind| (*before, kind)))
            .collect();
        if !held.iter().any(|header| header.block_id == votes.block_id) {
            held.push(*votes);
        }
        let newest = held.iter().map(|header| header.height).max().unwrap_or(0);
        held.retain(|header| {
            header.block_id == votes.block_id || header.height.saturating_add(reach) >= newest
        });
        while held.len() > MAX_HEADERS_PER_PRODUCER {
            let Some((lowest, _)) = held
                .iter()
                .enumerate()
                .filter(|(_, header)| header.block_id != votes.block_id)
                .min_by_key(|(_, header)| header.height)
            else {
                break;
            };
            held.remove(lowest);
        }
        for (before, kind) in found {
            let (a, b) = (*before.block_id.as_bytes(), *votes.block_id.as_bytes());
            let pair = if a <= b { (a, b) } else { (b, a) };
            if active.pairs.contains(&pair) {
                continue;
            }
            if active.pairs.len() >= MAX_PAIRS {
                active.pairs.pop_front();
            }
            active.pairs.push_back(pair);
            bump(&active.cells.contradicting_pairs);
            heartwood_kernel::warning!(
                "Shadow finality: blocks {} (height {}) and {} (height {}) of one producer contradict ({})",
                hex(&before.block_id),
                before.height,
                hex(&votes.block_id),
                votes.height,
                kind_name(kind)
            );
        }
    }

    /// A block the node applied: [`Shadow::header_seen`] on its row, with `tally` the tally after
    /// the block (the producer is one of its members, since the tally took the header) and
    /// `expected` what the tally expected before it. `chain` answers the block at a height below
    /// the row on the chain the row extends (the node's store, which already holds the row and the
    /// blocks before it), or `None` where it holds none or cannot be read; (e) walks it down from
    /// the row's parent and is not asked on an inert recorder.
    pub fn block_applied(
        &mut self,
        row: &BlockRow,
        tally: Option<&Tally>,
        expected: Option<u32>,
        chain: &dyn Fn(u32) -> Option<Ancestor>,
    ) {
        let Some(active) = self.active.as_mut() else {
            return;
        };
        let (Some(tally), Some(expected)) = (tally, expected) else {
            return;
        };
        active.finalized_high = active.finalized_high.max(tally.finalized_height());
        active.reach = tally.params().reach;
        count_below_latest(active, row, chain);
        let Some((producer, _)) = tally
            .validators()
            .find(|(account, _)| account.as_bytes() == &row.producer)
        else {
            // (b) does not need the producer: a header of a producer the tally does not seat is
            // still read for it, and is not paired.
            count_unexpected(
                active,
                (row.height, &BlockId::from_bytes(row.id)),
                row.max_height_prevoted,
                expected,
            );
            return;
        };
        let votes = HeaderVotes {
            height: row.height,
            producer: *producer,
            max_height_previously_forged: row.max_height_previously_forged,
            max_height_prevoted: row.max_height_prevoted,
            block_id: BlockId::from_bytes(row.id),
        };
        self.header_seen(&votes, expected);
    }

    /// What a removal needs from before it: the tip and the finalized height, the highest the node
    /// has held since it started (the state's own value, which falls as blocks are removed, never
    /// lowers it). `None` on an inert recorder (nothing is read), or when the state keeps no tally.
    pub fn before_removal<D: ChainRead + ?Sized>(
        &mut self,
        state: &State,
        database: &D,
    ) -> Option<Removal> {
        let active = self.active.as_mut()?;
        let finalized = state.finalized_height()?.max(active.finalized_high);
        active.finalized_high = finalized;
        let id = database
            .block_id_at(finalized)
            .ok()
            .flatten()
            .map(BlockId::from_bytes);
        Some(Removal {
            from: (state.height(), state.tip().id),
            finalized: (finalized, id),
        })
    }

    /// A removal ended with the tip of `state`: (a) when the tip is below the finalized height
    /// that [`Shadow::before_removal`] read.
    pub fn after_removal(&mut self, removal: Option<Removal>, state: &State) {
        self.after_removal_to(removal, (state.height(), state.tip().id));
    }

    /// A removal took the tip down to `to` (a switch to another branch, which then applied that
    /// branch's blocks): (a) when `to` is below the finalized height that
    /// [`Shadow::before_removal`] read.
    pub fn after_removal_to(&mut self, removal: Option<Removal>, to: (u32, BlockId)) {
        let Some(removal) = removal else {
            return;
        };
        self.tip_moved(removal.from, to, removal.finalized);
    }

    /// The tip moved from `from` to `to`: (a) when `to` is below the finalized height
    /// `finalized` and `from` was not already below it (one count per descent below it), whose
    /// block is named when known.
    pub fn tip_moved(
        &mut self,
        from: (u32, BlockId),
        to: (u32, BlockId),
        finalized: (u32, Option<BlockId>),
    ) {
        let Some(active) = self.active.as_ref() else {
            return;
        };
        if to.0 >= finalized.0 || from.0 < finalized.0 {
            return;
        }
        bump(&active.cells.tip_below_finalized);
        heartwood_kernel::warning!(
            "Shadow finality: the tip moved from height {} (block {}) to height {} (block {}), below the finalized height {} (block {})",
            from.0,
            hex(&from.1),
            to.0,
            hex(&to.1),
            finalized.0,
            finalized
                .1
                .as_ref()
                .map_or_else(|| "unknown".to_owned(), hex)
        );
    }

    /// [`Shadow::branches_compared`] once per pair of tip ids `(current, candidate)`: a pair among
    /// the last [`PAIRS_COMPARED_KEPT`] compared is not counted again.
    pub fn tips_compared(
        &mut self,
        (current_id, candidate_id): (&BlockId, &BlockId),
        views: (&TipView, &TipView),
        outcome: NodeOutcome,
    ) {
        let Some(active) = self.active.as_mut() else {
            return;
        };
        let pair = (*current_id.as_bytes(), *candidate_id.as_bytes());
        if active.compared.contains(&pair) {
            return;
        }
        active.compared.push_back(pair);
        while active.compared.len() > PAIRS_COMPARED_KEPT {
            active.compared.pop_front();
        }
        self.branches_compared(views, outcome);
    }

    /// The node compared its tip `current` with the tip `candidate` of another branch and did
    /// `outcome`: (d) when the Lisk-BFT comparison says otherwise. A branch the comparison refuses
    /// (it does not hold the finalized block) says "keep the current tip". Reported, not judged.
    pub fn branches_compared(
        &mut self,
        (current, candidate): (&TipView, &TipView),
        outcome: NodeOutcome,
    ) {
        let Some(active) = self.active.as_ref() else {
            return;
        };
        let takes = matches!(prefer(current, candidate), Preference::TakeCandidate);
        if takes == (outcome == NodeOutcome::TookCandidate) {
            return;
        }
        bump(&active.cells.branch_verdict_differs);
        heartwood_kernel::info!(
            "Shadow finality: the node {} the tip at height {} where the comparison {} the branch at height {}",
            if takes { "kept" } else { "took" },
            current.height,
            if takes { "takes" } else { "keeps" },
            candidate.height
        );
    }
}

/// (b): a count and a line when a header's prevoted height is not the expected one.
fn count_unexpected(active: &Active, (height, id): (u32, &BlockId), prevoted: u32, expected: u32) {
    if prevoted == expected {
        return;
    }
    bump(&active.cells.prevote_unexpected);
    heartwood_kernel::warning!(
        "Shadow finality: block {} at height {} carries prevoted height {} where {} was expected",
        hex(id),
        height,
        prevoted,
        expected
    );
}

/// (e): a count and a line when a header's previously forged height is below the height of its
/// producer's latest block on the chain it extends, if that block is within the reach of the
/// header's height (the lowest height the tally keeps, `height - reach`, is within it). The walk
/// goes down from the parent; a height the chain does not answer ends it, since the recorder
/// never fails its caller and a block it cannot read cannot be judged.
fn count_below_latest(active: &Active, row: &BlockRow, chain: &dyn Fn(u32) -> Option<Ancestor>) {
    let lowest = row.height.saturating_sub(active.reach).max(1);
    for at in (lowest..row.height).rev() {
        let Some(block) = chain(at) else {
            return;
        };
        if block.producer != row.producer {
            continue;
        }
        if row.max_height_previously_forged < at {
            bump(&active.cells.previous_forged_below_latest);
            heartwood_kernel::warning!(
                "Shadow finality: block {} at height {} by {} carries previously forged height {} below the producer's latest block {} at height {}",
                hex_bytes(&row.id),
                row.height,
                hex_bytes(&row.producer),
                row.max_height_previously_forged,
                hex(&block.id),
                at
            );
        }
        return;
    }
}

fn kind_name(kind: Contradiction) -> &'static str {
    match kind {
        Contradiction::DoubleForge => "double forging",
        Contradiction::OverlappingVotes => "overlapping votes",
        Contradiction::PrevotedDecreased => "prevoted height decreased",
    }
}

#[cfg(test)]
mod tests {
    use heartwood_finality::Params;
    use heartwood_primitives::Address;

    use super::*;

    fn account(n: u8) -> Address {
        Address::from_bytes([n; 32])
    }

    fn id(n: u8) -> BlockId {
        BlockId::from_bytes([n; 32])
    }

    fn votes(height: u32, producer: u8, (mhpf, mhp): (u32, u32), block: u8) -> HeaderVotes {
        HeaderVotes {
            height,
            producer: account(producer),
            max_height_previously_forged: mhpf,
            max_height_prevoted: mhp,
            block_id: id(block),
        }
    }

    fn tip(mhp: u32, height: u32, in_slot: bool, holds_finalized: bool) -> TipView {
        TipView {
            max_height_prevoted: mhp,
            height,
            received_in_slot: in_slot,
            contains_finalized: holds_finalized,
        }
    }

    fn no_chain(_: u32) -> Option<Ancestor> {
        None
    }

    fn counters(shadow: &Shadow) -> ShadowCounters {
        shadow.counters().expect("a recording recorder")
    }

    #[test]
    fn a_header_with_the_expected_prevoted_height_is_not_counted() {
        let mut shadow = Shadow::recording();
        shadow.header_seen(&votes(10, 1, (0, 7), 1), 7);
        shadow.header_seen(&votes(11, 2, (0, 0), 2), 0);
        assert_eq!(counters(&shadow), ShadowCounters::default());
    }

    #[test]
    fn a_header_whose_prevoted_height_is_not_the_expected_one_is_counted_either_way() {
        let mut shadow = Shadow::recording();
        shadow.header_seen(&votes(10, 1, (0, 6), 1), 7);
        shadow.header_seen(&votes(11, 2, (0, 9), 2), 7);
        assert_eq!(
            counters(&shadow),
            ShadowCounters {
                prevote_unexpected: 2,
                ..ShadowCounters::default()
            }
        );
    }

    #[test]
    fn an_honest_run_of_one_producer_is_never_a_pair() {
        let mut shadow = Shadow::recording();
        // Each block names the height of the producer's previous block; the prevoted height only
        // goes up.
        shadow.header_seen(&votes(10, 1, (0, 4), 1), 4);
        shadow.header_seen(&votes(14, 1, (10, 6), 2), 6);
        shadow.header_seen(&votes(18, 1, (14, 6), 3), 6);
        shadow.header_seen(&votes(19, 2, (0, 6), 4), 6);
        assert_eq!(counters(&shadow), ShadowCounters::default());
    }

    #[test]
    fn two_headers_at_one_height_by_one_producer_are_one_pair() {
        let mut shadow = Shadow::recording();
        shadow.header_seen(&votes(10, 1, (5, 7), 1), 7);
        shadow.header_seen(&votes(10, 1, (5, 7), 2), 7);
        assert_eq!(counters(&shadow).contradicting_pairs, 1);
    }

    #[test]
    fn overlapping_votes_and_a_falling_prevoted_height_are_pairs_too() {
        let mut shadow = Shadow::recording();
        // The second names a previous block (9) below the first's height (10).
        shadow.header_seen(&votes(10, 1, (5, 7), 1), 7);
        shadow.header_seen(&votes(12, 1, (9, 8), 2), 8);
        // Same chain shape, another producer: the prevoted height goes down.
        shadow.header_seen(&votes(10, 3, (5, 8), 3), 8);
        shadow.header_seen(&votes(12, 3, (10, 7), 4), 7);
        assert_eq!(counters(&shadow).contradicting_pairs, 2);
    }

    #[test]
    fn a_header_is_paired_with_an_older_header_than_the_last_of_its_producer() {
        let mut shadow = Shadow::recording();
        // A and B do not contradict; D is at A's height with A's votes, on another branch after a
        // fork step. D does not contradict B (the last one), but it contradicts A.
        shadow.header_seen(&votes(10, 1, (5, 7), 1), 7);
        shadow.header_seen(&votes(14, 1, (10, 7), 2), 7);
        assert_eq!(counters(&shadow).contradicting_pairs, 0);
        shadow.header_seen(&votes(10, 1, (5, 7), 3), 7);
        assert_eq!(counters(&shadow).contradicting_pairs, 1);
        // The same pair again after a removal is not counted twice.
        shadow.header_seen(&votes(10, 1, (5, 7), 1), 7);
        assert_eq!(counters(&shadow).contradicting_pairs, 1);
    }

    #[test]
    fn a_header_further_than_the_reach_below_the_newest_is_not_kept_for_pairing() {
        let mut shadow = Shadow::recording();
        shadow.active.as_mut().expect("recording").reach = 5;
        shadow.header_seen(&votes(10, 1, (5, 7), 1), 7);
        shadow.header_seen(&votes(30, 1, (10, 7), 2), 7);
        let held = &shadow.active.as_ref().expect("recording").last;
        assert_eq!(held.values().map(Vec::len).collect::<Vec<_>>(), [1]);
        // Within the reach of the newest the older header is kept and paired.
        shadow.header_seen(&votes(28, 1, (10, 7), 3), 7);
        assert_eq!(counters(&shadow).contradicting_pairs, 1);
        let held = &shadow.active.as_ref().expect("recording").last;
        assert_eq!(held.values().map(Vec::len).collect::<Vec<_>>(), [2]);
    }

    #[test]
    fn the_headers_kept_for_one_producer_are_bounded() {
        let mut shadow = Shadow::recording();
        for n in 0..(2 * MAX_HEADERS_PER_PRODUCER) {
            let n = u8::try_from(n).expect("small");
            shadow.header_seen(&votes(10 + u32::from(n), 1, (0, 7), n + 1), 7);
        }
        let held = &shadow.active.as_ref().expect("recording").last;
        assert_eq!(
            held.values().map(Vec::len).collect::<Vec<_>>(),
            [MAX_HEADERS_PER_PRODUCER]
        );
    }

    #[test]
    fn the_same_header_twice_and_two_producers_are_not_a_pair() {
        let mut shadow = Shadow::recording();
        shadow.header_seen(&votes(10, 1, (5, 7), 1), 7);
        shadow.header_seen(&votes(10, 1, (5, 7), 1), 7);
        shadow.header_seen(&votes(10, 2, (5, 7), 2), 7);
        assert_eq!(counters(&shadow), ShadowCounters::default());
    }

    #[test]
    fn a_pair_seen_again_after_a_removal_is_counted_once() {
        let mut shadow = Shadow::recording();
        let (first, second) = (votes(10, 1, (5, 7), 1), votes(10, 1, (5, 7), 2));
        for _ in 0..3 {
            shadow.header_seen(&first, 7);
            shadow.header_seen(&second, 7);
        }
        assert_eq!(counters(&shadow).contradicting_pairs, 1);
    }

    #[test]
    fn a_tip_below_the_finalized_height_is_counted() {
        let mut shadow = Shadow::recording();
        shadow.tip_moved((20, id(20)), (8, id(8)), (9, Some(id(9))));
        shadow.tip_moved((20, id(20)), (3, id(3)), (9, None));
        assert_eq!(counters(&shadow).tip_below_finalized, 2);
    }

    #[test]
    fn a_tip_at_or_above_the_finalized_height_is_not_counted() {
        let mut shadow = Shadow::recording();
        shadow.tip_moved((20, id(20)), (9, id(9)), (9, Some(id(9))));
        shadow.tip_moved((20, id(20)), (15, id(15)), (9, Some(id(9))));
        assert_eq!(counters(&shadow), ShadowCounters::default());
    }

    #[test]
    fn a_descent_below_the_finalized_height_is_one_count_however_many_removals_it_takes() {
        let mut shadow = Shadow::recording();
        let finalized = (8, Some(id(8)));
        // The first removal ends one below the finalized height: counted.
        shadow.tip_moved((14, id(14)), (7, id(7)), finalized);
        assert_eq!(counters(&shadow).tip_below_finalized, 1);
        // Further removals start below it already: not counted again.
        shadow.tip_moved((7, id(7)), (5, id(5)), finalized);
        shadow.tip_moved((5, id(5)), (2, id(2)), finalized);
        assert_eq!(counters(&shadow).tip_below_finalized, 1);
        // A move that starts at the finalized height and ends below it is a new crossing.
        shadow.tip_moved((8, id(8)), (6, id(6)), finalized);
        assert_eq!(counters(&shadow).tip_below_finalized, 2);
    }

    #[test]
    fn the_finalized_height_a_block_leaves_in_the_tally_is_kept_as_the_highest_held() {
        let members = [account(1), account(2), account(3), account(4)];
        let mut tally = Tally::anchored(&Params::scaled(4), 1, &members).expect("a tally");
        let mut shadow = Shadow::recording();
        let mut height = 1;
        let mut expected_high = 0;
        for n in 0..24_u8 {
            height += 1;
            let expected = tally.expected_max_height_prevoted();
            let block = row(height, account(1 + n % 4), (0, expected), n + 2);
            let own = tally
                .validator(&account(1 + n % 4))
                .map_or(0, |v| v.last_own);
            let block = BlockRow {
                max_height_previously_forged: own,
                ..block
            };
            tally
                .apply(&votes_of(&block))
                .expect("the tally takes the header");
            shadow.block_applied(&block, Some(&tally), Some(expected), &no_chain);
            expected_high = expected_high.max(tally.finalized_height());
            let active = shadow.active.as_ref().expect("recording");
            assert_eq!(
                active.finalized_high, expected_high,
                "after height {height}"
            );
        }
        assert!(expected_high > 1, "the run finalizes part of itself");
        assert_eq!(counters(&shadow), ShadowCounters::default());
    }

    #[test]
    fn a_comparison_that_agrees_with_what_the_node_did_is_not_counted() {
        let mut shadow = Shadow::recording();
        let current = tip(10, 100, true, true);
        // The candidate has the larger prevoted height and the node took it.
        shadow.branches_compared(
            (&current, &tip(11, 90, true, true)),
            NodeOutcome::TookCandidate,
        );
        // The candidate is behind and the node kept its tip.
        shadow.branches_compared(
            (&current, &tip(9, 120, true, true)),
            NodeOutcome::KeptCurrent,
        );
        // The candidate lacks the finalized block and the node kept its tip.
        shadow.branches_compared(
            (&current, &tip(50, 500, true, false)),
            NodeOutcome::KeptCurrent,
        );
        assert_eq!(counters(&shadow), ShadowCounters::default());
    }

    #[test]
    fn a_comparison_that_says_otherwise_is_counted() {
        let mut shadow = Shadow::recording();
        let current = tip(10, 100, true, true);
        // The node kept its tip, the comparison takes the branch with the larger prevoted height.
        shadow.branches_compared(
            (&current, &tip(11, 90, true, true)),
            NodeOutcome::KeptCurrent,
        );
        // The node took a branch that is behind.
        shadow.branches_compared(
            (&current, &tip(9, 120, true, true)),
            NodeOutcome::TookCandidate,
        );
        // The node took a branch that does not hold the finalized block.
        shadow.branches_compared(
            (&current, &tip(50, 500, true, false)),
            NodeOutcome::TookCandidate,
        );
        assert_eq!(counters(&shadow).branch_verdict_differs, 3);
        assert_eq!(counters(&shadow).tip_below_finalized, 0);
    }

    #[test]
    fn the_received_in_slot_tie_break_is_the_comparison_s() {
        let mut shadow = Shadow::recording();
        let late = tip(10, 100, false, true);
        let timely = tip(10, 100, true, true);
        // On a full tie the comparison takes a candidate received in its slot over a late tip.
        shadow.branches_compared((&late, &timely), NodeOutcome::TookCandidate);
        assert_eq!(counters(&shadow), ShadowCounters::default());
        shadow.branches_compared((&late, &timely), NodeOutcome::KeptCurrent);
        assert_eq!(counters(&shadow).branch_verdict_differs, 1);
    }

    #[test]
    fn an_inert_recorder_holds_and_counts_nothing() {
        let mut shadow = Shadow::inert();
        shadow.header_seen(&votes(10, 1, (0, 6), 1), 7);
        shadow.header_seen(&votes(10, 1, (5, 7), 2), 7);
        shadow.header_seen(&votes(10, 1, (5, 7), 3), 7);
        shadow.tip_moved((20, id(20)), (3, id(3)), (9, None));
        shadow.branches_compared(
            (&tip(10, 100, true, true), &tip(11, 90, true, true)),
            NodeOutcome::KeptCurrent,
        );
        assert_eq!(shadow.counters(), None);
        assert!(shadow.reader().is_none());
        assert!(shadow.active.is_none());
    }

    #[test]
    fn the_reader_sees_what_the_recorder_counts() {
        let mut shadow = Shadow::recording();
        let reader = shadow.reader().expect("a reader");
        assert_eq!(reader.counters(), ShadowCounters::default());
        shadow.header_seen(&votes(10, 1, (0, 6), 1), 7);
        shadow.tip_moved((20, id(20)), (3, id(3)), (9, None));
        assert_eq!(
            reader.clone().counters(),
            ShadowCounters {
                tip_below_finalized: 1,
                prevote_unexpected: 1,
                ..ShadowCounters::default()
            }
        );
    }

    #[test]
    fn the_producers_kept_and_the_pairs_remembered_are_bounded() {
        let mut shadow = Shadow::recording();
        for n in 0..(MAX_PRODUCERS + 40) {
            let mut producer = [0_u8; 32];
            producer[..8].copy_from_slice(&u64::try_from(n).expect("small").to_be_bytes());
            let header = HeaderVotes {
                producer: Address::from_bytes(producer),
                ..votes(10, 0, (0, 7), 1)
            };
            shadow.header_seen(&header, 7);
        }
        let active = shadow.active.as_ref().expect("recording");
        assert_eq!(active.last.len(), MAX_PRODUCERS);
        assert!(active.last.values().all(|held| held.len() == 1));
        for n in 0..(MAX_PAIRS + 10) {
            let n = u8::try_from(n % 200).expect("small");
            shadow.header_seen(&votes(10, 250, (5, 7), n), 7);
            shadow.header_seen(&votes(10, 250, (5, 7), n.wrapping_add(1)), 7);
        }
        let active = shadow.active.as_ref().expect("recording");
        assert!(active.pairs.len() <= MAX_PAIRS);
    }

    fn row(height: u32, producer: Address, (mhpf, mhp): (u32, u32), block: u8) -> BlockRow {
        BlockRow {
            height,
            id: [block; 32],
            version: 1,
            timestamp: 0,
            previous_block: [0; 32],
            number_of_transactions: 0,
            total_fee: 0,
            reward: 0,
            payload_length: 0,
            payload_root: [0; 32],
            witness_root: [0; 32],
            economics_hash: [0; 32],
            producer: *producer.as_bytes(),
            max_height_previously_forged: mhpf,
            max_height_prevoted: mhp,
            validator_set_hash: [0; 32],
            witness: Vec::new(),
        }
    }

    #[test]
    fn a_block_row_is_read_with_the_producer_the_tally_seats() {
        let members = [account(1), account(2), account(3), account(4)];
        let mut tally = Tally::anchored(&Params::scaled(4), 1, &members).expect("a tally");
        let mut shadow = Shadow::recording();
        // An honest header: the prevoted height is the expected one.
        let first = row(2, account(1), (0, tally.expected_max_height_prevoted()), 2);
        let expected = tally.expected_max_height_prevoted();
        tally
            .apply(&votes_of(&first))
            .expect("the tally takes the header");
        shadow.block_applied(&first, Some(&tally), Some(expected), &no_chain);
        assert_eq!(counters(&shadow), ShadowCounters::default());
        // The reach of the headers kept is the tally's: three rounds of seats, less one.
        assert_eq!(shadow.active.as_ref().expect("recording").reach, 11);
        // A header with another prevoted height than the expected one.
        let expected = tally.expected_max_height_prevoted();
        let second = row(3, account(2), (0, expected.saturating_add(1)), 3);
        tally
            .apply(&votes_of(&second))
            .expect("the tally takes the header");
        shadow.block_applied(&second, Some(&tally), Some(expected), &no_chain);
        assert_eq!(counters(&shadow).prevote_unexpected, 1);
        // A producer the tally does not seat: (b) is still read, and no pair is made.
        let stranger = row(4, account(9), (0, expected.saturating_add(2)), 4);
        shadow.block_applied(&stranger, Some(&tally), Some(expected), &no_chain);
        assert_eq!(counters(&shadow).prevote_unexpected, 2);
        let honest_stranger = row(4, account(9), (0, expected), 5);
        shadow.block_applied(&honest_stranger, Some(&tally), Some(expected), &no_chain);
        assert_eq!(counters(&shadow).prevote_unexpected, 2);
        assert_eq!(counters(&shadow).contradicting_pairs, 0);
        // Without a tally or an expected value nothing is read.
        shadow.block_applied(&second, None, Some(expected), &no_chain);
        shadow.block_applied(&second, Some(&tally), None, &no_chain);
        assert_eq!(counters(&shadow).prevote_unexpected, 2);
    }

    /// A chain as the store answers it: no height is missing up to the highest listed, and the
    /// heights not listed belong to another producer; the producer (an account number) and the
    /// block number (also its id) at each listed height.
    fn chain_of(blocks: &[(u32, u8, u8)]) -> impl Fn(u32) -> Option<Ancestor> {
        let blocks = blocks.to_vec();
        let top = blocks
            .iter()
            .map(|(height, _, _)| *height)
            .max()
            .unwrap_or(0);
        move |at| {
            if at == 0 || at > top {
                return None;
            }
            let (producer, block) = blocks
                .iter()
                .find(|(height, _, _)| *height == at)
                .map_or((99, 99), |(_, producer, block)| (*producer, *block));
            Some(Ancestor {
                producer: *account(producer).as_bytes(),
                id: id(block),
            })
        }
    }

    /// A tally of four seats (reach 11), for the recorder's reach and the honest `MHP`.
    fn small_tally() -> (Tally, u32) {
        let members = [account(1), account(2), account(3), account(4)];
        let tally = Tally::anchored(&Params::scaled(4), 1, &members).expect("a tally");
        let expected = tally.expected_max_height_prevoted();
        (tally, expected)
    }

    /// The counters after one block, `(height, producer, mhpf)`, applied on `chain` (which holds
    /// the block itself, as the store does).
    fn judged(chain: &[(u32, u8, u8)], (height, producer, mhpf): (u32, u8, u32)) -> ShadowCounters {
        let (tally, expected) = small_tally();
        let mut shadow = Shadow::recording();
        let block = row(height, account(producer), (mhpf, expected), 200);
        shadow.block_applied(&block, Some(&tally), Some(expected), &chain_of(chain));
        counters(&shadow)
    }

    #[test]
    fn a_header_below_its_producers_latest_block_on_the_chain_is_counted() {
        // Producer 1 forged at 10 and at 14 (the second is the block itself, not its own
        // latest block); the header at 18 names 10 instead of 14.
        let chain = [
            (10, 1, 10),
            (12, 2, 12),
            (14, 1, 14),
            (16, 3, 16),
            (18, 1, 200),
        ];
        assert_eq!(
            judged(&chain, (18, 1, 10)),
            ShadowCounters {
                previous_forged_below_latest: 1,
                ..ShadowCounters::default()
            }
        );
        // Whatever it names below the latest block, down to zero.
        assert_eq!(judged(&chain, (18, 1, 0)).previous_forged_below_latest, 1);
        assert_eq!(judged(&chain, (18, 1, 13)).previous_forged_below_latest, 1);
    }

    #[test]
    fn a_header_that_names_its_producers_latest_block_or_a_later_height_is_not_counted() {
        let chain = [(10, 1, 10), (14, 1, 14), (16, 3, 16), (18, 1, 200)];
        // Equal to the latest block (the honest forger's value).
        assert_eq!(judged(&chain, (18, 1, 14)), ShadowCounters::default());
        // Above it: the producer signed a block on another branch in between.
        assert_eq!(judged(&chain, (18, 1, 15)), ShadowCounters::default());
        assert_eq!(judged(&chain, (18, 1, 17)), ShadowCounters::default());
    }

    #[test]
    fn a_first_block_and_a_latest_block_outside_the_reach_are_not_counted() {
        // No earlier block of the producer on the chain: MHPF 0 is the first-block value.
        let chain = [(10, 2, 10), (12, 3, 12), (14, 4, 14), (18, 1, 200)];
        assert_eq!(judged(&chain, (18, 1, 0)), ShadowCounters::default());
        // The reach is 11: the latest block of the producer at 6 is further than 18 - 11 = 7.
        let far = [(6, 1, 6), (10, 2, 10), (18, 1, 200)];
        assert_eq!(judged(&far, (18, 1, 0)), ShadowCounters::default());
        // At exactly the lowest height of the reach it is within it; one above is too.
        let edge = [(7, 1, 7), (10, 2, 10), (18, 1, 200)];
        assert_eq!(judged(&edge, (18, 1, 0)).previous_forged_below_latest, 1);
        let inside = [(8, 1, 8), (18, 1, 200)];
        assert_eq!(judged(&inside, (18, 1, 7)).previous_forged_below_latest, 1);
    }

    #[test]
    fn the_latest_block_is_the_first_of_the_producer_found_going_down_from_the_parent() {
        // Producer 1 at 5 and 9: only the block at 9 is its latest; a header naming 9 is
        // honest, though it is above the block at 5.
        let chain = [(5, 1, 5), (9, 1, 9), (12, 2, 12), (13, 1, 200)];
        assert_eq!(judged(&chain, (13, 1, 9)), ShadowCounters::default());
        assert_eq!(judged(&chain, (13, 1, 5)).previous_forged_below_latest, 1);
    }

    #[test]
    fn a_chain_that_does_not_answer_ends_the_walk_without_a_count() {
        // The store holds nothing below the header (a read that fails answers the same).
        assert_eq!(judged(&[], (18, 1, 0)), ShadowCounters::default());
        // A height the store does not answer before the producer's block ends the walk.
        let (tally, expected) = small_tally();
        let mut shadow = Shadow::recording();
        let block = row(18, account(1), (0, expected), 200);
        let with_gap = |at: u32| match at {
            14 => None,
            10 => Some(Ancestor {
                producer: *account(1).as_bytes(),
                id: id(10),
            }),
            _ => Some(Ancestor {
                producer: *account(99).as_bytes(),
                id: id(99),
            }),
        };
        shadow.block_applied(&block, Some(&tally), Some(expected), &with_gap);
        assert_eq!(counters(&shadow), ShadowCounters::default());
    }

    #[test]
    fn the_latest_block_is_read_from_the_chain_the_header_extends_not_from_the_headers_held() {
        let (tally, expected) = small_tally();
        let mut shadow = Shadow::recording();
        // Branch one: producer 1 forged at 8 and at 14 (naming 8, honest); both are held for
        // pairing.
        let branch_one = chain_of(&[(8, 1, 8), (11, 2, 11), (14, 1, 14), (15, 3, 15)]);
        for block in [
            row(8, account(1), (0, expected), 8),
            row(14, account(1), (8, expected), 14),
        ] {
            shadow.block_applied(&block, Some(&tally), Some(expected), &branch_one);
        }
        assert_eq!(counters(&shadow), ShadowCounters::default());
        assert_eq!(
            shadow
                .active
                .as_ref()
                .expect("recording")
                .last
                .values()
                .map(Vec::len)
                .collect::<Vec<_>>(),
            [2]
        );
        // The node removed the blocks above 8 and took branch two, where producer 1 has no
        // block after 8: its next block at 16 names 8, honest on this chain, though the
        // recorder holds a header of producer 1 at 14.
        let branch_two = chain_of(&[
            (8, 1, 8),
            (11, 2, 21),
            (14, 3, 24),
            (15, 4, 25),
            (16, 1, 26),
        ]);
        let honest = row(16, account(1), (8, expected), 26);
        shadow.block_applied(&honest, Some(&tally), Some(expected), &branch_two);
        assert_eq!(counters(&shadow).previous_forged_below_latest, 0);
        // On a third branch producer 1 forged at 15; a header at 16 naming 14, the height the
        // recorder holds, is below the latest block on the chain it extends: counted.
        let branch_three = chain_of(&[(8, 1, 8), (14, 1, 14), (15, 1, 35), (16, 1, 36)]);
        let below = row(16, account(1), (14, expected), 36);
        shadow.block_applied(&below, Some(&tally), Some(expected), &branch_three);
        assert_eq!(counters(&shadow).previous_forged_below_latest, 1);
    }

    #[test]
    fn an_inert_recorder_never_reads_the_chain() {
        let (tally, expected) = small_tally();
        let mut shadow = Shadow::inert();
        let block = row(18, account(1), (0, expected), 200);
        shadow.block_applied(&block, Some(&tally), Some(expected), &|_| {
            panic!("an inert recorder reads nothing")
        });
        assert_eq!(shadow.counters(), None);
        assert!(shadow.active.is_none());
    }

    #[test]
    fn a_recording_recorder_without_a_tally_does_not_read_the_chain_either() {
        let (_, expected) = small_tally();
        let mut shadow = Shadow::recording();
        let block = row(18, account(1), (0, expected), 200);
        shadow.block_applied(&block, None, Some(expected), &|_| {
            panic!("no tally, nothing to judge")
        });
        assert_eq!(counters(&shadow), ShadowCounters::default());
    }

    #[test]
    fn the_reader_passes_the_counter() {
        let (tally, expected) = small_tally();
        let mut shadow = Shadow::recording();
        let reader = shadow.reader().expect("a reader");
        let chain = chain_of(&[(10, 1, 10), (18, 1, 200)]);
        let block = row(18, account(1), (3, expected), 200);
        shadow.block_applied(&block, Some(&tally), Some(expected), &chain);
        assert_eq!(reader.counters().previous_forged_below_latest, 1);
    }

    fn votes_of(row: &BlockRow) -> HeaderVotes {
        HeaderVotes {
            height: row.height,
            producer: Address::from_bytes(row.producer),
            max_height_previously_forged: row.max_height_previously_forged,
            max_height_prevoted: row.max_height_prevoted,
            block_id: BlockId::from_bytes(row.id),
        }
    }

    #[test]
    fn a_pair_of_tips_is_counted_once_and_an_inert_recorder_counts_nothing() {
        let view = |mhp: u32, height: u32| TipView {
            max_height_prevoted: mhp,
            height,
            received_in_slot: true,
            contains_finalized: true,
        };
        let (tip, other) = (BlockId::from_bytes([1; 32]), BlockId::from_bytes([2; 32]));
        let mut shadow = Shadow::recording();
        for _ in 0..3 {
            shadow.tips_compared(
                (&tip, &other),
                (&view(3, 10), &view(4, 10)),
                NodeOutcome::KeptCurrent,
            );
        }
        assert_eq!(counters(&shadow).branch_verdict_differs, 1);
        let mut inert = Shadow::inert();
        inert.tips_compared(
            (&tip, &other),
            (&view(3, 10), &view(4, 10)),
            NodeOutcome::KeptCurrent,
        );
        assert_eq!(inert.counters(), None);
    }
}
