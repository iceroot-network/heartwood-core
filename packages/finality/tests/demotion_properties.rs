//! Property tests of demotion on plain values (docs/finality.md section 7, Demotion): generated held
//! trees and candidate lists with no key, no signature and no block bytes.
//!
//! - The re-selected tip is the best of the parent and the eligible candidates, by an independent
//!   maximum (the `MHP`, then the height, then the receipt flag; the lower id among equal leaves;
//!   the parent on a tie), and it does not depend on the order the leaves are listed in.
//! - It is never a pair member, never at or below the finalized height, and never a branch that
//!   failed validation or lacks the finalized block.
//! - Leaving out the main chain below a window above the finalized block (a valid chain's `MHP`
//!   does not decrease) does not change the choice.
//! - The form of a network that does not enforce finality never reads the prevoted height.
//! - The pair book agrees with a plain count of the different ids held for each slot and producer.
//!
//! The cases per property follow `PROPTEST_CASES` when it is set.

use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::blocks::BlockId;
use heartwood_finality::demotion::{
    HeldBlock, HeldLeaf, Noted, PairBook, Place, SlotKey, TipState, demotion_reselect,
    leaf_is_eligible, reselect_candidates,
};
use heartwood_finality::fork_choice::{Mode, TipView};
use proptest::prelude::*;

fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn id(byte: u8) -> BlockId {
    BlockId::from_bytes([byte; 32])
}

/// A leaf's values: id byte, `MHP`, height, receipt flag, contains the finalized block, valid,
/// one of a pair.
type Drawn = (u8, u32, u32, bool, bool, bool, bool);

fn leaves() -> impl Strategy<Value = Vec<HeldLeaf>> {
    proptest::collection::vec(
        (
            any::<u8>(),
            0_u32..5,
            0_u32..14,
            any::<bool>(),
            proptest::bool::weighted(0.85),
            proptest::bool::weighted(0.85),
            proptest::bool::weighted(0.25),
        ),
        0..10,
    )
    .prop_map(|drawn: Vec<Drawn>| {
        let mut seen = BTreeSet::new();
        drawn
            .into_iter()
            .filter(|d| seen.insert(d.0))
            .map(
                |(byte, mhp, height, flag, contains, valid, pair)| HeldLeaf {
                    id: id(byte),
                    view: TipView {
                        max_height_prevoted: mhp,
                        height,
                        received_in_slot: flag,
                        contains_finalized: contains,
                    },
                    chain_valid: valid,
                    in_pair: pair,
                },
            )
            .collect()
    })
}

/// The comparison's order as a key: the larger key wins, and equal keys tie.
fn key(mode: Mode, view: &TipView) -> (u32, u32, bool) {
    let mhp = match mode {
        Mode::Enforced => view.max_height_prevoted,
        Mode::NotEnforced => 0,
    };
    (mhp, view.height, view.received_in_slot)
}

/// The best of the parent and the eligible leaves, found without the fold of the crate.
fn independent(mode: Mode, finalized: u32, parent: &TipView, leaves: &[HeldLeaf]) -> Place {
    let eligible: Vec<&HeldLeaf> = (leaves.iter())
        .filter(|l| {
            l.chain_valid && l.view.contains_finalized && !l.in_pair && l.view.height > finalized
        })
        .collect();
    let Some(top) = eligible.iter().map(|l| key(mode, &l.view)).max() else {
        return Place::Parent;
    };
    if top <= key(mode, parent) {
        return Place::Parent;
    }
    let best = (eligible.iter())
        .filter(|l| key(mode, &l.view) == top)
        .map(|l| l.id)
        .min_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    best.map_or(Place::Parent, Place::Leaf)
}

fn tip_above(parent: &TipView) -> TipState {
    TipState {
        in_pair: true,
        has_child: false,
        height: parent.height.saturating_add(1),
    }
}

fn parent_view() -> impl Strategy<Value = TipView> {
    (0_u32..5, 0_u32..12, any::<bool>()).prop_map(|(mhp, height, flag)| TipView {
        max_height_prevoted: mhp,
        height,
        received_in_slot: flag,
        contains_finalized: true,
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases(1_000)))]

    #[test]
    fn the_reselected_tip_is_the_best_of_the_parent_and_the_eligible_candidates(
        parent in parent_view(), leaves in leaves(), finalized in 0_u32..10,
    ) {
        for mode in [Mode::Enforced, Mode::NotEnforced] {
            let got = demotion_reselect(mode, &tip_above(&parent), finalized, &parent, &leaves)
                .expect("an answer");
            let expected = if parent.height.saturating_add(1) > finalized {
                independent(mode, finalized, &parent, &leaves)
            } else {
                Place::Current
            };
            prop_assert_eq!(got.place(), expected);
        }
    }

    #[test]
    fn the_order_the_leaves_are_listed_in_does_not_change_the_choice(
        parent in parent_view(), leaves in leaves(), finalized in 0_u32..10, turn in any::<usize>(),
    ) {
        let mut turned = leaves.clone();
        turned.reverse();
        if !turned.is_empty() {
            let at = turn % turned.len();
            turned.rotate_left(at);
        }
        for mode in [Mode::Enforced, Mode::NotEnforced] {
            let tip = tip_above(&parent);
            prop_assert_eq!(
                demotion_reselect(mode, &tip, finalized, &parent, &leaves),
                demotion_reselect(mode, &tip, finalized, &parent, &turned)
            );
        }
    }

    #[test]
    fn the_reselected_tip_is_never_a_pair_member_nor_at_or_below_the_finalized_height(
        parent in parent_view(), leaves in leaves(), finalized in 0_u32..10,
    ) {
        for mode in [Mode::Enforced, Mode::NotEnforced] {
            let got = demotion_reselect(mode, &tip_above(&parent), finalized, &parent, &leaves)
                .expect("an answer");
            if let Place::Leaf(taken) = got.place() {
                let leaf = leaves.iter().find(|l| l.id == taken).expect("a listed leaf");
                prop_assert!(leaf_is_eligible(leaf, finalized));
                prop_assert!(!leaf.in_pair && leaf.view.height > finalized);
            }
        }
    }

    #[test]
    fn the_not_enforced_form_never_reads_the_prevoted_height(
        parent in parent_view(), leaves in leaves(), finalized in 0_u32..10,
        mhps in proptest::collection::vec(0_u32..1_000, 11),
    ) {
        let mut other = leaves.clone();
        for (leaf, mhp) in other.iter_mut().zip(mhps.iter()) {
            leaf.view.max_height_prevoted = *mhp;
        }
        let other_parent = TipView {
            max_height_prevoted: mhps.last().copied().unwrap_or(0),
            ..parent
        };
        let tip = tip_above(&parent);
        prop_assert_eq!(
            demotion_reselect(Mode::NotEnforced, &tip, finalized, &parent, &leaves),
            demotion_reselect(Mode::NotEnforced, &tip, finalized, &other_parent, &other)
        );
    }

    /// A main chain from the finalized block at height 2 to the parent at `2 + length`, each block's
    /// `MHP` at or above its parent's, some of its blocks pair members (each has a child on the chain),
    /// the reverted block above the parent, and side blocks hanging off the main chain: the choice
    /// over the whole tree is the choice over the tree whose main chain starts `cut` blocks up.
    #[test]
    fn leaving_out_the_main_chain_below_the_window_does_not_change_the_choice(
        steps in proptest::collection::vec((0_u32..2, proptest::bool::weighted(0.2)), 1..12),
        sides in proptest::collection::vec((any::<usize>(), 0_u32..4, 1_u32..4, any::<bool>()), 0..6),
        cut in any::<usize>(),
    ) {
        let finalized = 2_u32;
        let mut main: Vec<HeldBlock> = Vec::new();
        let mut mhp = 0_u32;
        for (n, (rise, pair)) in steps.iter().enumerate() {
            mhp = mhp.saturating_add(*rise);
            let byte = u8::try_from(n).expect("a small chain").saturating_add(1);
            main.push(HeldBlock {
                leaf: HeldLeaf {
                    id: id(byte),
                    view: TipView {
                        max_height_prevoted: mhp,
                        height: finalized.saturating_add(u32::try_from(n).expect("small")),
                        received_in_slot: true,
                        contains_finalized: true,
                    },
                    chain_valid: true,
                    // The parent (the last block) is not marked: the demotion stands on it.
                    in_pair: *pair && n.saturating_add(1) < steps.len(),
                },
                parent: n.checked_sub(1).map(|below| id(u8::try_from(below).expect("small").saturating_add(1))),
            });
        }
        let parent = *main.last().expect("a parent");
        let reverted = HeldBlock {
            leaf: HeldLeaf {
                id: id(100),
                view: TipView {
                    height: parent.leaf.view.height.saturating_add(1),
                    ..parent.leaf.view
                },
                chain_valid: true,
                in_pair: true,
            },
            parent: Some(parent.leaf.id),
        };
        let side: Vec<HeldBlock> = (sides.iter().enumerate())
            .map(|(n, (at, extra_mhp, up, flag))| {
                let root = &main[at % main.len()];
                HeldBlock {
                    leaf: HeldLeaf {
                        id: id(u8::try_from(n).expect("small").saturating_add(150)),
                        view: TipView {
                            max_height_prevoted: root.leaf.view.max_height_prevoted.saturating_add(*extra_mhp),
                            height: root.leaf.view.height.saturating_add(*up),
                            received_in_slot: *flag,
                            contains_finalized: true,
                        },
                        chain_valid: true,
                        in_pair: false,
                    },
                    parent: Some(root.leaf.id),
                }
            })
            .collect();
        let choose = |chain: &[HeldBlock]| {
            let tree: Vec<HeldBlock> = (chain.iter().chain(std::iter::once(&reverted)).chain(side.iter()))
                .copied()
                .collect();
            let candidates = reselect_candidates(&tree, &reverted.leaf.id, finalized).expect("held");
            let tip = TipState { in_pair: true, has_child: false, height: reverted.leaf.view.height };
            demotion_reselect(Mode::Enforced, &tip, finalized, &parent.leaf.view, &candidates)
                .expect("an answer")
        };
        let from = cut % main.len();
        let mut window: Vec<HeldBlock> = main[from..].to_vec();
        window[0].parent = None;
        prop_assert_eq!(choose(&main), choose(&window));
    }

    #[test]
    fn the_pair_book_agrees_with_a_count_of_the_ids_of_each_slot_and_producer(
        notes in proptest::collection::vec((0_u32..4, 0_u8..3, 0_u8..12), 0..40),
    ) {
        let mut book = PairBook::default();
        let mut model: BTreeMap<(u32, u8), Vec<u8>> = BTreeMap::new();
        for (slot, producer, byte) in &notes {
            let key = SlotKey { slot: *slot, producer: [*producer; 32] };
            // An id names one block: the model gives each id one slot and producer, as a header does.
            let holder = (model.iter())
                .find(|(_, ids)| ids.contains(byte))
                .map(|(k, _)| *k);
            if holder.is_some_and(|k| k != (*slot, *producer)) {
                continue;
            }
            let held = model.entry((*slot, *producer)).or_default();
            let expected = if held.contains(byte) {
                Noted::Known
            } else if held.len() >= 2 {
                Noted::Full
            } else if let Some(first) = held.first() {
                Noted::Paired(id(*first))
            } else {
                Noted::First
            };
            if expected != Noted::Known {
                held.push(*byte);
            }
            prop_assert_eq!(book.note(key, &id(*byte), 5), expected);
        }
        // Every block noted is held, and any two of one slot and producer are a pair.
        for ids in model.values() {
            for byte in ids {
                prop_assert_eq!(book.is_member(&id(*byte)), ids.len() >= 2);
                prop_assert!(book.holds(&id(*byte)));
            }
        }
    }
}
