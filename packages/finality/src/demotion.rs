//! Demotion (docs/finality.md section 7, Demotion) on plain values: the decision, the re-selection
//! of the tip among the eligible leaves a node holds, the candidates of that re-selection over a
//! held tree, and the book of the blocks a node holds by slot and producer that says which of them
//! are one of a pair. No I/O, no key, no signature: the node gives the values it holds.
//!
//! - A node that holds two different blocks for one slot by one producer (a pair, whatever their
//!   parents or heights) never picks either as its tip. If one is its tip and has no child on its
//!   chain, it reverts that block ([`demotion`]) and at once re-selects its tip
//!   ([`demotion_reselect`]): it stands on the parent of the reverted block, and a held eligible
//!   leaf takes the tip only if the fork choice prefers it to the parent; on a tie with the parent
//!   the parent stays, and among tied leaves the lower block id (bytewise) wins.
//! - A parent that is itself one of a pair is reverted too, and so on, never at or below the
//!   finalized height ([`reverted_count`]).
//! - Demotion never acts at or below the finalized height. On a network that does not enforce
//!   finality it acts too, with that network's comparison ([`Mode::NotEnforced`]) and the genesis
//!   block as the protected block.
//! - Only a pair member is marked: a descendant of one is an ordinary eligible leaf.
//!
//! The functions follow the reference (`tools/finality-ref`, `forkchoice.py`) function for
//! function; each input that cannot be a node's is refused with a [`DemotionError`].

use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::blocks::BlockId;

use crate::fork_choice::{Mode, Preference, TipView, prefer_in};

/// A candidate of the re-selection as it reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldLeaf {
    /// The block id.
    pub id: BlockId,
    /// The tip view of the block's branch (its header's `MHP`, its height, its receipt flag, and
    /// whether the branch contains the node's finalized block).
    pub view: TipView,
    /// Whether the whole branch passed validation.
    pub chain_valid: bool,
    /// Whether the block is one of a pair.
    pub in_pair: bool,
}

/// A block of the held tree: the values of [`HeldLeaf`] and its parent's id (`None` for the root
/// of a branch the node does not hold further down).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldBlock {
    /// The block as a candidate.
    pub leaf: HeldLeaf,
    /// The id of its parent.
    pub parent: Option<BlockId>,
}

/// The node's tip as the demotion reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TipState {
    /// Whether the tip is one of a pair.
    pub in_pair: bool,
    /// Whether the tip has a child on the node's chain.
    pub has_child: bool,
    /// The tip's height.
    pub height: u32,
}

/// What the demotion does with the tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Revert the tip and re-select.
    RevertTip,
    /// Keep the tip.
    Keep,
}

/// Where the node stands after [`demotion_reselect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// Its current tip (nothing was reverted).
    Current,
    /// The parent of the reverted block.
    Parent,
    /// The held leaf with this id.
    Leaf(BlockId),
}

/// The answer of [`demotion_reselect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reselect {
    /// The demotion's action.
    pub action: Action,
    /// After a revert, the leaf taken as the tip, or `None` for the parent; `None` after a keep.
    pub tip: Option<BlockId>,
}

impl Reselect {
    /// Where the node stands.
    pub fn place(&self) -> Place {
        match (self.action, self.tip) {
            (Action::Keep, _) => Place::Current,
            (Action::RevertTip, None) => Place::Parent,
            (Action::RevertTip, Some(id)) => Place::Leaf(id),
        }
    }
}

/// An input no node can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DemotionError {
    /// The parent's height is not one below the tip's.
    #[error("the parent is not one below the tip")]
    ParentNotBelowTip,
    /// A leaf is listed twice.
    #[error("a leaf is listed twice")]
    LeafListedTwice,
    /// The reverted block is not in the held tree.
    #[error("the reverted block is not held")]
    RevertedNotHeld,
}

/// The demotion: revert the tip only if it is one of a pair, has no child on the node's chain and
/// lies above the finalized height `finalized`.
pub fn demotion(tip: &TipState, finalized: u32) -> Action {
    if tip.in_pair && !tip.has_child && tip.height > finalized {
        Action::RevertTip
    } else {
        Action::Keep
    }
}

/// Whether `leaf` may take the tip after a demotion: its branch is valid and contains the
/// finalized block, it is not one of a pair, and it lies above the finalized height.
pub fn leaf_is_eligible(leaf: &HeldLeaf, finalized: u32) -> bool {
    leaf.chain_valid
        && leaf.view.contains_finalized
        && !leaf.in_pair
        && leaf.view.height > finalized
}

/// The demotion of the tip `tip` followed at once by the choice of the new tip under `mode`: after
/// a revert the node stands on `parent` (the parent of the reverted block) and takes the eligible
/// `leaves` one after the other in the order of their ids (bytewise), each only when the
/// comparison prefers it to the tip taken so far. The parent stays on a tie with every leaf; among
/// tied leaves the lower id is taken. `leaves` are the candidates ([`reselect_candidates`]).
pub fn demotion_reselect(
    mode: Mode,
    tip: &TipState,
    finalized: u32,
    parent: &TipView,
    leaves: &[HeldLeaf],
) -> Result<Reselect, DemotionError> {
    if tip.height.checked_sub(1) != Some(parent.height) {
        return Err(DemotionError::ParentNotBelowTip);
    }
    let mut sorted: Vec<&HeldLeaf> = leaves.iter().collect();
    sorted.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
    if sorted
        .windows(2)
        .any(|pair| matches!(pair, [a, b] if a.id == b.id))
    {
        return Err(DemotionError::LeafListedTwice);
    }
    if demotion(tip, finalized) != Action::RevertTip {
        return Ok(Reselect {
            action: Action::Keep,
            tip: None,
        });
    }
    let (mut best, mut view) = (None, *parent);
    for leaf in sorted {
        if leaf_is_eligible(leaf, finalized)
            && prefer_in(mode, &view, &leaf.view) == Preference::TakeCandidate
        {
            (best, view) = (Some(leaf.id), leaf.view);
        }
    }
    Ok(Reselect {
        action: Action::RevertTip,
        tip: best,
    })
}

/// The candidates of the re-selection over the held tree `blocks`: each eligible block none of
/// whose held children is eligible, except the reverted block `reverted` and its parent (the tip
/// the re-selection starts from). An ancestor whose only held child is a pair member is one, and
/// so is a descendant of a pair member.
pub fn reselect_candidates(
    blocks: &[HeldBlock],
    reverted: &BlockId,
    finalized: u32,
) -> Result<Vec<HeldLeaf>, DemotionError> {
    let held = (blocks.iter().rev())
        .find(|block| block.leaf.id == *reverted)
        .ok_or(DemotionError::RevertedNotHeld)?;
    let parent = held.parent;
    let eligible: BTreeSet<[u8; 32]> = (blocks.iter())
        .filter(|block| leaf_is_eligible(&block.leaf, finalized))
        .map(|block| *block.leaf.id.as_bytes())
        .collect();
    let with_eligible_child: BTreeSet<[u8; 32]> = (blocks.iter())
        .filter(|block| eligible.contains(block.leaf.id.as_bytes()))
        .filter_map(|block| block.parent.map(|id| *id.as_bytes()))
        .collect();
    Ok((blocks.iter())
        .filter(|block| {
            let id = block.leaf.id;
            eligible.contains(id.as_bytes())
                && id != *reverted
                && Some(id) != parent
                && !with_eligible_child.contains(id.as_bytes())
        })
        .map(|block| block.leaf)
        .collect())
}

/// How many blocks at the top of the chain a demotion takes back, the chain being listed from the
/// tip down as (one of a pair, height): the tip, and while the parent it would stand on is itself
/// one of a pair, that parent too, never a block at or below the finalized height `finalized`.
pub fn reverted_count(top: impl IntoIterator<Item = (bool, u32)>, finalized: u32) -> u32 {
    let mut count = 0_u32;
    for (in_pair, height) in top {
        let tip = TipState {
            in_pair,
            has_child: false,
            height,
        };
        if demotion(&tip, finalized) != Action::RevertTip {
            break;
        }
        count = count.saturating_add(1);
    }
    count
}

/// The blocks of the held tree `blocks` that lead from the node's chain to `leaf`: walking down
/// the parents from `leaf`, the first block `on_chain` accepts is the common block; the answer is
/// its id and the ids above it, in order, up to `leaf`. `None` when the walk leaves the tree
/// before it meets the node's chain.
pub fn path_to(
    blocks: &[HeldBlock],
    leaf: &BlockId,
    on_chain: impl Fn(&BlockId) -> bool,
) -> Option<(BlockId, Vec<BlockId>)> {
    let by_id: BTreeMap<[u8; 32], &HeldBlock> = (blocks.iter())
        .map(|block| (*block.leaf.id.as_bytes(), block))
        .collect();
    let mut path = Vec::new();
    let mut at = *leaf;
    for _ in 0..=blocks.len() {
        if on_chain(&at) {
            path.reverse();
            return Some((at, path));
        }
        let block = by_id.get(at.as_bytes())?;
        path.push(at);
        at = block.parent?;
    }
    None
}

/// The slot of a block whose timestamp is `timestamp` (seconds after the network epoch) under the
/// block time `block_time`.
pub fn slot_of(timestamp: u32, block_time: u32) -> u32 {
    timestamp.checked_div(block_time.max(1)).unwrap_or(0)
}

/// The blocks a [`PairBook`] keeps, at most; the lowest heights are dropped first.
pub const PAIR_BOOK_KEPT: usize = 8_192;

/// The blocks of one slot and producer that make a pair: two. Every further block the node holds
/// for that slot and producer is one of a pair too, with any of the others.
pub const MEMBERS_PER_SLOT: usize = 2;

/// A slot and the producer of a block in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SlotKey {
    /// The slot.
    pub slot: u32,
    /// The producer's account, as the header's 32 bytes.
    pub producer: [u8; 32],
}

/// What [`PairBook::note`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Noted {
    /// The first block noted for its slot and producer.
    First,
    /// The block was noted before.
    Known,
    /// The block makes a pair with the block of this id.
    Paired(BlockId),
    /// The slot and producer hold a pair already: the block is noted as one more member.
    Full,
}

/// The blocks a node holds, by slot and producer: which are one of a pair, and which collide with
/// a held block. In memory only; entries at or below the finalized height are forgotten.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PairBook {
    slots: BTreeMap<SlotKey, Vec<([u8; 32], u32)>>,
    ids: BTreeMap<[u8; 32], SlotKey>,
    heights: BTreeSet<(u32, [u8; 32])>,
}

impl PairBook {
    /// Note the block `id` at `height` for `key`.
    pub fn note(&mut self, key: SlotKey, id: &BlockId, height: u32) -> Noted {
        let bytes = *id.as_bytes();
        if self.ids.contains_key(&bytes) {
            return Noted::Known;
        }
        let held = self.slots.entry(key).or_default();
        let noted = match held.first() {
            None => Noted::First,
            Some(_) if held.len() >= MEMBERS_PER_SLOT => Noted::Full,
            Some((other, _)) => Noted::Paired(BlockId::from_bytes(*other)),
        };
        held.push((bytes, height));
        self.ids.insert(bytes, key);
        self.heights.insert((height, bytes));
        while self.ids.len() > PAIR_BOOK_KEPT {
            let Some((low, low_id)) = self.heights.first().copied() else {
                break;
            };
            self.drop_entry(low, low_id);
        }
        noted
    }

    /// Another block held for `key` than `id`, when there is one.
    pub fn collides(&self, key: &SlotKey, id: &BlockId) -> Option<BlockId> {
        (self.slots.get(key)?.iter())
            .find(|(other, _)| other != id.as_bytes())
            .map(|(other, _)| BlockId::from_bytes(*other))
    }

    /// Whether the block `id` is noted.
    pub fn holds(&self, id: &BlockId) -> bool {
        self.ids.contains_key(id.as_bytes())
    }

    /// Whether the block `id` is one of a pair.
    pub fn is_member(&self, id: &BlockId) -> bool {
        (self.ids.get(id.as_bytes()))
            .and_then(|key| self.slots.get(key))
            .is_some_and(|held| held.len() >= MEMBERS_PER_SLOT)
    }

    /// Forget every block at or below `floor`.
    pub fn forget_to(&mut self, floor: u32) {
        while let Some((low, low_id)) = self.heights.first().copied() {
            if low > floor {
                break;
            }
            self.drop_entry(low, low_id);
        }
    }

    /// How many blocks are noted.
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Whether no block is noted.
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    fn drop_entry(&mut self, height: u32, id: [u8; 32]) {
        self.heights.remove(&(height, id));
        let Some(key) = self.ids.remove(&id) else {
            return;
        };
        if let Some(held) = self.slots.get_mut(&key) {
            held.retain(|(other, _)| *other != id);
            if held.is_empty() {
                self.slots.remove(&key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> BlockId {
        BlockId::from_bytes([byte; 32])
    }

    fn view(mhp: u32, height: u32, in_slot: bool) -> TipView {
        TipView {
            max_height_prevoted: mhp,
            height,
            received_in_slot: in_slot,
            contains_finalized: true,
        }
    }

    fn leaf(byte: u8, mhp: u32, height: u32) -> HeldLeaf {
        HeldLeaf {
            id: id(byte),
            view: view(mhp, height, false),
            chain_valid: true,
            in_pair: false,
        }
    }

    const REVERT: TipState = TipState {
        in_pair: true,
        has_child: false,
        height: 10,
    };

    fn parent() -> TipView {
        view(1, 9, true)
    }

    fn reselect(leaves: &[HeldLeaf]) -> Place {
        demotion_reselect(Mode::Enforced, &REVERT, 8, &parent(), leaves)
            .expect("an answer")
            .place()
    }

    #[test]
    fn nothing_held_stays_at_the_parent() {
        assert_eq!(reselect(&[]), Place::Parent);
    }

    #[test]
    fn the_action_is_the_demotion_s_whatever_leaves_are_held() {
        let better = [leaf(1, 5, 12)];
        for (in_pair, has_child, height, finalized) in [
            (false, false, 10, 8),
            (true, true, 10, 8),
            (true, false, 10, 10),
            (true, false, 10, 8),
        ] {
            let tip = TipState {
                in_pair,
                has_child,
                height,
            };
            let got = demotion_reselect(Mode::Enforced, &tip, finalized, &parent(), &better)
                .expect("an answer");
            assert_eq!(got.action, demotion(&tip, finalized));
        }
    }

    #[test]
    fn the_parent_stays_unless_a_leaf_beats_it() {
        assert_eq!(reselect(&[leaf(1, 1, 9)]), Place::Parent);
        assert_eq!(reselect(&[leaf(1, 0, 20)]), Place::Parent);
        assert_eq!(reselect(&[leaf(1, 1, 10)]), Place::Leaf(id(1)));
        assert_eq!(reselect(&[leaf(1, 2, 9)]), Place::Leaf(id(1)));
    }

    #[test]
    fn a_leaf_that_ties_the_parent_does_not_take_the_tip_whatever_the_ids() {
        for byte in [0, 1, 0xff] {
            let tie = HeldLeaf {
                view: parent(),
                ..leaf(byte, 1, 9)
            };
            assert_eq!(reselect(&[tie]), Place::Parent);
        }
    }

    #[test]
    fn tied_leaves_go_to_the_lower_block_id_and_the_receipt_flag_comes_before_the_id() {
        assert_eq!(
            reselect(&[leaf(9, 2, 10), leaf(3, 2, 10)]),
            Place::Leaf(id(3))
        );
        let flagged = HeldLeaf {
            view: view(2, 10, true),
            ..leaf(9, 2, 10)
        };
        assert_eq!(reselect(&[flagged, leaf(3, 2, 10)]), Place::Leaf(id(9)));
    }

    #[test]
    fn the_running_best_is_what_the_next_leaf_is_compared_with() {
        // 1 beats the parent, 2 does not beat 1 though it beats the parent.
        assert_eq!(
            reselect(&[leaf(1, 3, 10), leaf(2, 2, 30)]),
            Place::Leaf(id(1))
        );
    }

    #[test]
    fn a_demotion_at_or_below_the_finalized_height_keeps_the_tip() {
        for finalized in [10, 11] {
            let got = demotion_reselect(Mode::Enforced, &REVERT, finalized, &parent(), &[])
                .expect("an answer");
            assert_eq!(got.place(), Place::Current);
        }
        // A leaf at or below the finalized height is not eligible.
        assert!(!leaf_is_eligible(&leaf(1, 4, 8), 8));
        assert!(leaf_is_eligible(&leaf(1, 4, 9), 8));
    }

    #[test]
    fn a_pair_member_with_a_child_stays() {
        let tip = TipState {
            has_child: true,
            ..REVERT
        };
        assert_eq!(demotion(&tip, 8), Action::Keep);
    }

    #[test]
    fn inputs_that_cannot_be_a_node_are_refused() {
        let far = view(1, 7, true);
        assert_eq!(
            demotion_reselect(Mode::Enforced, &REVERT, 8, &far, &[]),
            Err(DemotionError::ParentNotBelowTip)
        );
        let ground = TipState {
            height: 0,
            ..REVERT
        };
        assert_eq!(
            demotion_reselect(Mode::Enforced, &ground, 0, &view(0, 0, true), &[]),
            Err(DemotionError::ParentNotBelowTip)
        );
        assert_eq!(
            demotion_reselect(
                Mode::Enforced,
                &REVERT,
                8,
                &parent(),
                &[leaf(4, 2, 10), leaf(4, 3, 11)]
            ),
            Err(DemotionError::LeafListedTwice)
        );
    }

    #[test]
    fn the_not_enforced_form_compares_by_height_and_ignores_the_prevoted_height() {
        let leaves = [leaf(1, 9, 9), leaf(2, 0, 10)];
        let got = demotion_reselect(Mode::NotEnforced, &REVERT, 1, &parent(), &leaves)
            .expect("an answer");
        assert_eq!(got.place(), Place::Leaf(id(2)));
    }

    /// The tree of the reference's candidate tests: the finalized block 15 at height 8, the parent
    /// 32 at 9, the reverted block 33 at 10, one of a pair.
    fn block(byte: u8, parent: Option<u8>, mhp: u32, height: u32) -> HeldBlock {
        HeldBlock {
            leaf: leaf(byte, mhp, height),
            parent: parent.map(id),
        }
    }

    fn base() -> Vec<HeldBlock> {
        let mut reverted = block(33, Some(32), 1, 10);
        reverted.leaf.in_pair = true;
        vec![block(15, None, 0, 8), block(32, Some(15), 1, 9), reverted]
    }

    fn run(extra: &[HeldBlock]) -> (Vec<u8>, Place) {
        let tree: Vec<HeldBlock> = base().into_iter().chain(extra.iter().copied()).collect();
        let candidates = reselect_candidates(&tree, &id(33), 8).expect("held");
        let mut ids: Vec<u8> = candidates.iter().map(|c| c.id.as_bytes()[0]).collect();
        ids.sort_unstable();
        (ids, reselect(&candidates))
    }

    fn paired(mut block: HeldBlock) -> HeldBlock {
        block.leaf.in_pair = true;
        block
    }

    #[test]
    fn a_block_whose_only_held_child_is_the_other_pair_member_is_a_candidate() {
        let extra = [
            block(48, Some(15), 2, 10),
            paired(block(49, Some(48), 2, 11)),
        ];
        assert_eq!(run(&extra), (vec![48], Place::Leaf(id(48))));
    }

    #[test]
    fn a_block_whose_only_held_child_failed_validation_is_a_candidate() {
        let mut bad = block(49, Some(48), 2, 11);
        bad.leaf.chain_valid = false;
        let extra = [block(48, Some(15), 2, 10), bad];
        assert_eq!(run(&extra), (vec![48], Place::Leaf(id(48))));
    }

    #[test]
    fn a_block_with_an_eligible_child_is_not_a_candidate_its_child_is() {
        let extra = [block(48, Some(15), 2, 10), block(49, Some(48), 2, 11)];
        assert_eq!(run(&extra), (vec![49], Place::Leaf(id(49))));
    }

    #[test]
    fn a_pair_member_with_a_child_leaves_its_child_an_ordinary_candidate() {
        let extra = [
            paired(block(48, Some(15), 2, 10)),
            block(49, Some(48), 2, 11),
        ];
        assert_eq!(run(&extra), (vec![49], Place::Leaf(id(49))));
    }

    #[test]
    fn the_reverted_block_and_its_parent_are_never_candidates() {
        assert_eq!(run(&[]), (vec![], Place::Parent));
        assert_eq!(run(&[block(48, Some(32), 1, 10)]).0, vec![48]);
    }

    #[test]
    fn blocks_that_are_not_eligible_are_left_out() {
        let mut off = block(48, None, 5, 12);
        off.leaf.view.contains_finalized = false;
        let mut bad = block(50, Some(15), 5, 10);
        bad.leaf.chain_valid = false;
        let extra = [
            off,
            block(49, Some(15), 5, 8),
            bad,
            paired(block(51, Some(15), 5, 10)),
        ];
        assert_eq!(run(&extra), (vec![], Place::Parent));
    }

    #[test]
    fn the_literal_reading_an_ancestor_whose_only_child_is_a_pair_member_is_a_candidate() {
        let extra = [
            block(40, Some(15), 2, 9),
            paired(block(48, Some(40), 2, 10)),
            block(49, Some(48), 2, 11),
        ];
        assert_eq!(run(&extra), (vec![40, 49], Place::Leaf(id(49))));
    }

    #[test]
    fn the_reverted_block_must_be_held() {
        let tree = &base()[..2];
        assert_eq!(
            reselect_candidates(tree, &id(33), 8),
            Err(DemotionError::RevertedNotHeld)
        );
    }

    #[test]
    fn the_reverted_count_goes_down_the_pair_members_and_stops_at_the_finalized_height() {
        assert_eq!(reverted_count([], 0), 0);
        assert_eq!(reverted_count([(false, 10)], 0), 0);
        assert_eq!(reverted_count([(true, 10), (false, 9)], 0), 1);
        assert_eq!(reverted_count([(true, 10), (true, 9), (false, 8)], 0), 2);
        assert_eq!(reverted_count([(true, 10), (true, 9), (true, 8)], 8), 2);
        assert_eq!(reverted_count([(true, 10), (false, 9), (true, 8)], 0), 1);
    }

    #[test]
    fn the_path_to_a_leaf_starts_at_the_first_block_of_the_node_s_chain() {
        let tree = [
            block(20, Some(10), 1, 5),
            block(21, Some(20), 1, 6),
            block(22, Some(21), 1, 7),
        ];
        let on_chain = |at: &BlockId| at.as_bytes()[0] == 10;
        assert_eq!(
            path_to(&tree, &id(22), on_chain),
            Some((id(10), vec![id(20), id(21), id(22)]))
        );
        assert_eq!(path_to(&tree, &id(10), on_chain), Some((id(10), vec![])));
        // A walk that leaves the tree before it meets the chain has no path.
        assert_eq!(path_to(&tree, &id(22), |_| false), None);
        assert_eq!(path_to(&tree, &id(99), on_chain), None);
    }

    #[test]
    fn the_slot_is_the_timestamp_over_the_block_time() {
        assert_eq!(slot_of(80, 8), 10);
        assert_eq!(slot_of(87, 8), 10);
        assert_eq!(slot_of(88, 8), 11);
        assert_eq!(slot_of(5, 0), 5);
    }

    fn key(slot: u32, producer: u8) -> SlotKey {
        SlotKey {
            slot,
            producer: [producer; 32],
        }
    }

    #[test]
    fn a_pair_is_two_different_ids_for_one_slot_and_one_producer() {
        let mut book = PairBook::default();
        assert_eq!(book.note(key(4, 1), &id(1), 5), Noted::First);
        assert!(!book.is_member(&id(1)));
        assert_eq!(book.collides(&key(4, 1), &id(2)), Some(id(1)));
        assert_eq!(book.collides(&key(4, 1), &id(1)), None);
        // Whatever the heights.
        assert_eq!(book.note(key(4, 1), &id(2), 9), Noted::Paired(id(1)));
        assert!(book.is_member(&id(1)) && book.is_member(&id(2)));
        assert_eq!(book.collides(&key(4, 1), &id(1)), Some(id(2)));
    }

    #[test]
    fn the_same_id_twice_is_no_pair() {
        let mut book = PairBook::default();
        assert_eq!(book.note(key(4, 1), &id(1), 5), Noted::First);
        assert_eq!(book.note(key(4, 1), &id(1), 5), Noted::Known);
        assert!(!book.is_member(&id(1)));
        assert_eq!(book.len(), 1);
    }

    #[test]
    fn two_producers_or_two_slots_are_no_pair() {
        let mut book = PairBook::default();
        book.note(key(4, 1), &id(1), 5);
        assert_eq!(book.note(key(4, 2), &id(2), 5), Noted::First);
        assert_eq!(book.note(key(5, 1), &id(3), 6), Noted::First);
        assert!(!(book.is_member(&id(1)) || book.is_member(&id(2)) || book.is_member(&id(3))));
        assert!(!book.is_member(&id(9)));
    }

    #[test]
    fn a_third_block_of_a_held_pair_is_held_and_one_of_a_pair() {
        let mut book = PairBook::default();
        book.note(key(4, 1), &id(1), 5);
        book.note(key(4, 1), &id(2), 6);
        assert_eq!(book.note(key(4, 1), &id(3), 6), Noted::Full);
        assert_eq!(book.note(key(4, 1), &id(3), 6), Noted::Known);
        assert!(book.holds(&id(3)) && book.is_member(&id(3)));
        assert_eq!(book.collides(&key(4, 1), &id(3)), Some(id(1)));
        assert_eq!(book.len(), 3);
        // Any two of the three are a pair: with the first forgotten, the other two still are.
        book.forget_to(5);
        assert!(!book.holds(&id(1)));
        assert!(book.is_member(&id(2)) && book.is_member(&id(3)));
    }

    #[test]
    fn the_book_forgets_what_the_floor_passes() {
        let mut book = PairBook::default();
        book.note(key(4, 1), &id(1), 5);
        book.note(key(4, 1), &id(2), 6);
        book.forget_to(5);
        assert!(!book.holds(&id(1)));
        assert!(book.holds(&id(2)) && !book.is_member(&id(2)));
        book.forget_to(6);
        assert!(book.is_empty());
        // The key is free again.
        assert_eq!(book.note(key(4, 1), &id(3), 7), Noted::First);
    }

    #[test]
    fn the_book_is_bounded_and_drops_the_lowest_heights_first() {
        let mut book = PairBook::default();
        let top = u32::try_from(PAIR_BOOK_KEPT)
            .expect("a height")
            .saturating_add(10);
        for height in 1..=top {
            let mut bytes = [0_u8; 32];
            bytes[..4].copy_from_slice(&height.to_be_bytes());
            book.note(key(height, 1), &BlockId::from_bytes(bytes), height);
        }
        assert_eq!(book.len(), PAIR_BOOK_KEPT);
        let at = |height: u32| {
            let mut bytes = [0_u8; 32];
            bytes[..4].copy_from_slice(&height.to_be_bytes());
            BlockId::from_bytes(bytes)
        };
        assert!(!book.holds(&at(10)));
        assert!(book.holds(&at(11)) && book.holds(&at(top)));
    }
}
