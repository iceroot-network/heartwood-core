//! Demotion on the node (docs/finality.md section 7, Demotion): a node that holds two blocks for
//! one slot by one producer never picks either as its tip; when one is its tip without a child it
//! reverts it (and each parent that is itself one of a pair) and at once re-selects its tip among
//! the eligible leaves it holds, standing on the parent unless a leaf beats it.
//!
//! Every block is made by the production builders and signed with its producer's valid key, and
//! nothing is changed after it was built. A double sign is the scheduled producer's two blocks for
//! one slot on one parent: one empty, one that holds a transfer built by the production builder at
//! the fee floor. Forks are legal branches of the lifted chain by slot (four seats, eight-second
//! slots). The node's clock reads long after every slot, so every block it is handed counts as
//! received after its slot. Where a test says which tip the node ends on, the tip is also worked
//! out by `heartwood_finality::demotion::demotion_reselect` over the plain values of the blocks
//! the test built.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use common::lifted::{
    Rules, branch, forge, forge_by, forge_with, milestones, prefix, round_for, spawn_node,
};
use common::{LATE, Net, Scratch};
use heartwood_blockchain::fork_choice::{BranchOffer, SwitchOutcome, TipClaim};
use heartwood_blockchain::{
    BlockProcessor, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts, QueueLimits,
    RestorePath, restore,
};
use heartwood_crypto::blocks::{BlockHeader, BlockId, decode_block};
use heartwood_finality::demotion::{HeldLeaf, Place, TipState, demotion_reselect};
use heartwood_finality::fork_choice::{Mode, TipView};
use heartwood_kernel::{Clock, ManualClock};
use heartwood_primitives::Address;
use heartwood_state::State;
use heartwood_state::digest::csd2;

/// The node's clock, in milliseconds: long after every slot of the tests.
const NOW_MS: i64 = 10_000_000;

/// A lifted network and its honest prefix (slots 1 to 4, heights 2 to 5).
struct Chain {
    net: Arc<Net>,
    prefix: Vec<Vec<u8>>,
    state: State,
    last_own: BTreeMap<Address, u32>,
}

/// A state and each producer's last height on it.
type At = (State, BTreeMap<Address, u32>);

fn chain(enforced: bool) -> Chain {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(enforced)));
    let (prefix, state, last_own) = prefix(&net, 1..=4);
    Chain {
        net,
        prefix,
        state,
        last_own,
    }
}

impl Chain {
    fn at_tip(&self) -> At {
        (self.state.clone(), self.last_own.clone())
    }

    /// The two blocks of the producer of `slot` on `at`: one empty, one holding a transfer by
    /// `others[from]`.
    fn double(&self, at: &At, slot: u32, from: usize) -> (Vec<u8>, Vec<u8>) {
        let first = forge_by(&self.net, &at.0, (slot, None), &at.1);
        let to = self.net.others[1 - from].address;
        let transfer = self.net.transfer(&at.0, from, to, 1_000);
        let second = forge_with(&self.net, &at.0, (slot, None), &at.1, &[transfer]);
        assert_ne!(id_of(&first), id_of(&second));
        (first, second)
    }

    /// The state after `block` on `at`.
    fn after(&self, at: &At, block: &[u8]) -> At {
        let (mut state, mut last_own) = at.clone();
        let processed =
            (self.net.process(&mut state, block.to_vec(), LATE)).expect("a valid block");
        last_own.insert(
            Address::from_bytes(processed.block.block.producer),
            state.height(),
        );
        (state, last_own)
    }

    /// The honest block of `slot` on `at`.
    fn next(&self, at: &At, slot: u32) -> Vec<u8> {
        forge(&self.net, &at.0, slot, &at.1)
    }
}

fn node(chain: &Chain, scratch: &Scratch) -> Node {
    spawn_node(&chain.net, scratch, Arc::new(ManualClock::new(NOW_MS)))
}

/// Wait until the node has judged everything it was handed.
fn settle(handle: &NodeHandle) {
    let status = handle.queue_status();
    for _ in 0..6_000 {
        let queue = *status.borrow();
        if queue.queued == 0 && !queue.running {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("the node did not settle");
}

/// Hand the node `bytes` and wait until it judged them.
fn hand(node: &Node, bytes: &[u8], from_forger: bool) {
    (node.handle())
        .handle_incoming_block(
            IncomingBlock {
                bytes: bytes.to_vec(),
            },
            from_forger,
        )
        .expect("queued");
    settle(&node.handle());
}

fn hand_all(node: &Node, blocks: &[Vec<u8>]) {
    for bytes in blocks {
        hand(node, bytes, false);
    }
}

fn header_of(bytes: &[u8]) -> BlockHeader {
    decode_block(bytes, |v, _| v == 1, true)
        .expect("a block")
        .header
}

fn id_of(bytes: &[u8]) -> BlockId {
    decode_block(bytes, |v, _| v == 1, true)
        .expect("a block")
        .id
}

fn tip(node: &Node) -> (u32, BlockId) {
    let status = node.handle().status().expect("a status");
    (status.height, status.id)
}

/// The comparison's view of `bytes` as the node holds it: received after its slot.
fn view_of(bytes: &[u8]) -> TipView {
    let header = header_of(bytes);
    TipView {
        max_height_prevoted: header.max_height_prevoted,
        height: header.height,
        received_in_slot: false,
        contains_finalized: true,
    }
}

/// Where the re-selection stands, by the plain values of the blocks: the parent `parent`, the
/// eligible leaves `leaves`, the floor `floor`.
fn expected(mode: Mode, parent: &[u8], leaves: &[&Vec<u8>], floor: u32) -> (u32, BlockId) {
    let parent_view = view_of(parent);
    let leaves: Vec<HeldLeaf> = (leaves.iter())
        .map(|bytes| HeldLeaf {
            id: id_of(bytes),
            view: view_of(bytes),
            chain_valid: true,
            in_pair: false,
        })
        .collect();
    let reverted = TipState {
        in_pair: true,
        has_child: false,
        height: parent_view.height + 1,
    };
    let got = demotion_reselect(mode, &reverted, floor, &parent_view, &leaves).expect("an answer");
    match got.place() {
        Place::Parent => (parent_view.height, id_of(parent)),
        Place::Leaf(id) => {
            let leaf = leaves.iter().find(|leaf| leaf.id == id).expect("a leaf");
            (leaf.view.height, id)
        }
        Place::Current => panic!("nothing reverted"),
    }
}

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(future)
}

/// The page `blocks` after the block `parent` at `common`.
fn page(common: u32, parent: &[u8], blocks: &[&Vec<u8>]) -> BranchOffer {
    BranchOffer {
        common,
        parent: id_of(parent),
        ids: blocks.iter().map(|bytes| id_of(bytes)).collect(),
        blocks: (blocks.iter())
            .map(|bytes| IncomingBlock {
                bytes: (*bytes).clone(),
            })
            .collect(),
        received: None,
    }
}

fn offer(node: &Node, offer: BranchOffer) -> SwitchOutcome {
    let handle = node.handle();
    block_on(async move { handle.offer_branch(offer).await.expect("an answer") })
}

fn news(node: &Node) -> Vec<(u64, BlockId)> {
    (node.handle().committed().pair_news.iter())
        .map(|(number, block)| (*number, BlockId::from_bytes(block.block.id)))
        .collect()
}

/// The prefix, then the double sign of slot 5 on its tip: the first block is the tip, the second
/// arrives (from the forger when `from_forger`) and is refused as not following the tip; the node
/// takes it in, reverts the tip and stands on the parent.
fn demoted(chain: &Chain, scratch: &Scratch, from_forger: bool) -> (Node, Vec<u8>, Vec<u8>) {
    let node = node(chain, scratch);
    hand_all(&node, &chain.prefix);
    let (first, second) = chain.double(&chain.at_tip(), 5, 0);
    hand(&node, &first, from_forger);
    assert_eq!(tip(&node), (6, id_of(&first)));
    hand(&node, &second, from_forger);
    (node, first, second)
}

#[test]
fn the_forger_s_second_block_for_the_tip_s_slot_demotes_the_tip_and_the_node_stands_on_the_parent()
{
    let chain = chain(true);
    let scratch = Scratch::new("fin32-forger");
    let (node, first, second) = demoted(&chain, &scratch, true);
    let parent = chain.prefix.last().unwrap();
    assert_eq!(tip(&node), expected(Mode::Enforced, parent, &[], 1));
    assert_eq!(tip(&node), (5, id_of(parent)));
    assert_eq!(news(&node), vec![(1, id_of(&second)), (2, id_of(&first))]);
    node.stop().expect("a clean stop");
}

#[test]
fn a_second_block_handed_by_a_peer_demotes_the_tip() {
    let chain = chain(true);
    let scratch = Scratch::new("fin32-peer");
    let (node, _, _) = demoted(&chain, &scratch, false);
    let parent = chain.prefix.last().unwrap();
    assert_eq!(tip(&node), expected(Mode::Enforced, parent, &[], 1));
    assert_eq!(tip(&node), (5, id_of(parent)));
    node.stop().expect("a clean stop");
}

#[test]
fn a_job_does_not_take_a_pair_member_as_its_tip() {
    let chain = chain(true);
    let scratch = Scratch::new("fin32-job-member");
    let (node, first, second) = demoted(&chain, &scratch, false);
    let parent = (5, id_of(chain.prefix.last().unwrap()));
    // Each member, handed again on the parent it follows, is held back, not applied.
    hand(&node, &first, false);
    assert_eq!(tip(&node), parent);
    hand(&node, &second, false);
    assert_eq!(tip(&node), parent);
    // Nothing new was taken in.
    assert_eq!(news(&node).len(), 2);
    node.stop().expect("a clean stop");
}

#[test]
fn a_job_takes_a_pair_member_followed_by_its_child() {
    let chain = chain(true);
    let scratch = Scratch::new("fin32-job-child");
    let (node, first, _) = demoted(&chain, &scratch, false);
    let child = chain.next(&chain.after(&chain.at_tip(), &first), 6);
    // The page extends the tip, so it runs as one job: the member is applied with its child.
    let outcome = offer(
        &node,
        page(5, chain.prefix.last().unwrap(), &[&first, &child]),
    );
    assert_eq!(
        outcome,
        SwitchOutcome::Applied {
            removed: 0,
            holds_last: true
        }
    );
    assert_eq!(tip(&node), (7, id_of(&child)));
    node.stop().expect("a clean stop");
}

/// A claim whose tip is a pair member is never chosen, though it would win the comparison; a
/// candidate whose prefix ends on a pair member does not win on it, though the receipt flag would
/// take it: the node never stands on a pair member.
#[test]
fn a_claim_naming_a_pair_member_is_not_chosen_and_a_prefix_ending_on_one_does_not_win() {
    let chain = chain(true);
    // The prefix of a page.
    let scratch = Scratch::new("fin32-prefix");
    let node = node(&chain, &scratch);
    hand_all(&node, &chain.prefix);
    let (first, second) = chain.double(&chain.at_tip(), 5, 0);
    hand(&node, &first, false);
    let parent = chain.prefix.last().unwrap();
    // The second block reached the node inside its slot: the comparison alone would take it over
    // the tip, which was received after its slot.
    let slot_ms = i64::from(header_of(&second).timestamp) * 1_000 + 1_000;
    let mut offered = page(5, parent, &[&second]);
    offered.received = Some((id_of(&second), slot_ms));
    let outcome = offer(&node, offered);
    assert_eq!(outcome, SwitchOutcome::Validated { held: 1 });
    // The replay held the second block, so the tip was a pair member and was demoted.
    assert_eq!(tip(&node), expected(Mode::Enforced, parent, &[], 1));
    assert_eq!(tip(&node), (5, id_of(parent)));
    // A claim naming a member is no candidate; the same claim under another id is.
    let header = header_of(&first);
    let claim = |id: BlockId| TipClaim {
        peer: std::net::IpAddr::from([127, 0, 0, 1]),
        id,
        height: header.height,
        max_height_prevoted: header.max_height_prevoted,
        timestamp: header.timestamp,
        common: 4,
        received_at: None,
    };
    let handle = node.handle();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let chosen = |claims: Vec<TipClaim>| {
        runtime
            .block_on(handle.choose(claims))
            .expect("an answer")
            .chosen
            .map(|claim| claim.id)
    };
    assert_eq!(chosen(vec![claim(id_of(&first))]), None);
    assert_eq!(chosen(vec![claim(id_of(&second))]), None);
    let other = BlockId::from_bytes([0x77; 32]);
    assert_eq!(
        chosen(vec![claim(id_of(&first)), claim(other)]),
        Some(other)
    );
    node.stop().expect("a clean stop");
}

/// The D-5 drill's headless twin: after the double sign of slot 5 the next scheduled producer
/// forges slot 6 on the parent, and the node applies it; both blocks of the pair are held whole
/// (the second one offered once to the peers).
#[test]
fn after_a_double_sign_the_next_slot_s_block_builds_on_the_parent_and_is_applied() {
    let chain = chain(true);
    let scratch = Scratch::new("fin32-twin");
    let (node, first, second) = demoted(&chain, &scratch, true);
    let next = chain.next(&chain.at_tip(), 6);
    assert_eq!(
        header_of(&next).previous_block,
        *id_of(chain.prefix.last().unwrap()).as_bytes()
    );
    hand(&node, &next, false);
    assert_eq!(tip(&node), (6, id_of(&next)));
    let view = node.handle().committed();
    assert_eq!(view.pair_news.len(), 2);
    assert_eq!(view.pair_news[0].1.block.id, *id_of(&second).as_bytes());
    assert_eq!(view.pair_news[0].1.transactions.len(), 1);
    assert_eq!(view.pair_news[1].1.block.id, *id_of(&first).as_bytes());
    // Neither member of the pair is the tip's ancestor.
    let rows: Vec<[u8; 32]> = view.last_blocks.iter().map(|b| b.block.id).collect();
    assert!(!rows.contains(id_of(&first).as_bytes()));
    assert!(!rows.contains(id_of(&second).as_bytes()));
    node.stop().expect("a clean stop");
}

#[test]
fn a_pair_member_with_a_child_on_the_chain_stays() {
    let chain = chain(true);
    let scratch = Scratch::new("fin32-child-stays");
    let node = node(&chain, &scratch);
    hand_all(&node, &chain.prefix);
    let (first, second) = chain.double(&chain.at_tip(), 5, 0);
    let child = chain.next(&chain.after(&chain.at_tip(), &first), 6);
    hand_all(&node, &[first, child.clone()]);
    assert_eq!(tip(&node), (7, id_of(&child)));
    hand(&node, &second, false);
    // The pair is held, and nothing was reverted.
    assert_eq!(news(&node), vec![(1, id_of(&second))]);
    assert_eq!(tip(&node), (7, id_of(&child)));
    node.stop().expect("a clean stop");
}

#[test]
fn a_second_block_whose_parent_is_below_the_finalized_height_is_not_held_and_changes_nothing() {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (early, state, last_own) = prefix(&net, 1..=3);
    let chain = Chain {
        net,
        prefix: early.clone(),
        state,
        last_own,
    };
    // An honest chain on: slots 4 to 19.
    let mut at = chain.at_tip();
    let mut rest = Vec::new();
    for slot in 4..=19 {
        let bytes = chain.next(&at, slot);
        at = chain.after(&at, &bytes);
        rest.push(bytes);
    }
    let finalized = at.0.tally().unwrap().finalized_height();
    // The second block for slot 4, on the block at height 4.
    let (_, second) = chain.double(&chain.at_tip(), 4, 0);
    assert!(
        finalized > 4,
        "the chain finalizes past the second block's parent: {finalized}"
    );
    let scratch = Scratch::new("fin32-below");
    let node = node(&chain, &scratch);
    hand_all(&node, &early);
    hand_all(&node, &rest);
    let before = tip(&node);
    assert_eq!(before.0, 20);
    hand(&node, &second, false);
    assert_eq!(tip(&node), before);
    assert!(news(&node).is_empty());
    node.stop().expect("a clean stop");
}

/// A sibling of the tip by the next slot's producer, offered as a page, ties the tip and is kept as
/// the candidate being replayed; when the tip is demoted, the sibling beats the parent and is
/// taken at once.
#[test]
fn after_a_demotion_a_held_branch_that_beats_the_parent_is_taken_at_once() {
    let chain = chain(true);
    let scratch = Scratch::new("fin32-leaf-wins");
    let node = node(&chain, &scratch);
    hand_all(&node, &chain.prefix);
    let (first, second) = chain.double(&chain.at_tip(), 5, 0);
    hand(&node, &first, false);
    let parent = chain.prefix.last().unwrap();
    let sibling = chain.next(&chain.at_tip(), 6);
    assert_eq!(
        offer(&node, page(5, parent, &[&sibling])),
        SwitchOutcome::Validated { held: 1 }
    );
    assert_eq!(tip(&node), (6, id_of(&first)));
    hand(&node, &second, false);
    assert_eq!(tip(&node), expected(Mode::Enforced, parent, &[&sibling], 1));
    assert_eq!(tip(&node), (6, id_of(&sibling)));
    node.stop().expect("a clean stop");
}

/// A held branch whose tip is at the parent's height, with the parent's prevoted height and flag,
/// ties the parent: the parent stays, whatever the block ids.
#[test]
fn after_a_demotion_a_held_leaf_that_ties_the_parent_does_not_take_the_tip() {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (early, state, last_own) = prefix(&net, 1..=3);
    let base = Chain {
        net,
        prefix: early.clone(),
        state,
        last_own,
    };
    let below = base.at_tip();
    let parent = base.next(&below, 4);
    let rival = base.next(&below, 6);
    let at_parent = base.after(&below, &parent);
    let (first, second) = base.double(&at_parent, 5, 0);
    assert_eq!(view_of(&rival), view_of(&parent));
    let scratch = Scratch::new("fin32-leaf-ties");
    let node = node(&base, &scratch);
    hand_all(&node, &early);
    hand_all(&node, &[parent.clone(), first.clone()]);
    assert_eq!(
        offer(&node, page(4, early.last().unwrap(), &[&rival])),
        SwitchOutcome::Validated { held: 1 }
    );
    hand(&node, &second, false);
    assert_eq!(tip(&node), expected(Mode::Enforced, &parent, &[&rival], 1));
    assert_eq!(tip(&node), (5, id_of(&parent)));
    node.stop().expect("a clean stop");
}

/// Two producers double-sign two slots in a row: the first pair forms while its member has a
/// child on the chain (it stays); when the child's pair forms, the child is reverted and so is its
/// parent, and the node stands on the block below both.
#[test]
fn a_parent_that_is_itself_a_pair_member_is_reverted_too() {
    let chain = chain(true);
    let scratch = Scratch::new("fin32-cascade");
    let node = node(&chain, &scratch);
    hand_all(&node, &chain.prefix);
    let (b1, b2) = chain.double(&chain.at_tip(), 5, 0);
    let at_b1 = chain.after(&chain.at_tip(), &b1);
    let (c1, c2) = chain.double(&at_b1, 6, 1);
    hand_all(&node, &[b1.clone(), c1.clone()]);
    hand(&node, &b2, false);
    assert_eq!(tip(&node), (7, id_of(&c1)));
    hand(&node, &c2, false);
    let parent = chain.prefix.last().unwrap();
    assert_eq!(tip(&node), (5, id_of(parent)));
    // Both second blocks, then the two blocks the demotion reverted, the child first.
    let ids: Vec<BlockId> = news(&node).into_iter().map(|(_, id)| id).collect();
    assert_eq!(ids, vec![id_of(&b2), id_of(&c2), id_of(&c1), id_of(&b1)]);
    node.stop().expect("a clean stop");
}

/// At another tip of the parent's height, the network's branch of a pair member and its child is
/// fetched as a page: the replay does not stop on the member, its child wins, and the member is
/// an interior block of the new chain.
#[test]
fn a_pair_member_s_child_is_taken_through_the_branch() {
    let chain = chain(true);
    let scratch = Scratch::new("fin32-through");
    let (node, first, _) = demoted(&chain, &scratch, false);
    let parent = chain.prefix.last().unwrap();
    let other = chain.next(&chain.at_tip(), 6);
    hand(&node, &other, false);
    assert_eq!(tip(&node), (6, id_of(&other)));
    let child = chain.next(&chain.after(&chain.at_tip(), &first), 7);
    let outcome = offer(&node, page(5, parent, &[&first, &child]));
    assert_eq!(
        outcome,
        SwitchOutcome::Applied {
            removed: 1,
            holds_last: true
        }
    );
    assert_eq!(tip(&node), (7, id_of(&child)));
    node.stop().expect("a clean stop");
}

#[test]
fn the_demotion_acts_where_finality_is_not_enforced_with_the_comparison_by_height() {
    let chain = chain(false);
    let scratch = Scratch::new("fin32-not-enforced");
    let (node, _, _) = demoted(&chain, &scratch, true);
    let parent = chain.prefix.last().unwrap();
    assert_eq!(tip(&node), expected(Mode::NotEnforced, parent, &[], 1));
    assert_eq!(tip(&node), (5, id_of(parent)));
    node.stop().expect("a clean stop");
}

#[test]
fn a_restart_still_knows_the_pairs_of_the_newest_blocks() {
    let chain = chain(true);
    let scratch = Scratch::new("fin32-restart");
    let (first, second) = chain.double(&chain.at_tip(), 5, 0);
    let node = node(&chain, &scratch);
    hand_all(&node, &chain.prefix);
    hand(&node, &first, false);
    node.stop().expect("a clean stop");
    let node = self::node(&chain, &scratch);
    assert_eq!(tip(&node), (6, id_of(&first)));
    hand(&node, &second, false);
    assert_eq!(tip(&node), (5, id_of(chain.prefix.last().unwrap())));
    node.stop().expect("a clean stop");
}

#[test]
fn a_new_side_member_is_offered_for_broadcast_once() {
    let chain = chain(true);
    let scratch = Scratch::new("fin32-news");
    let (node, first, second) = demoted(&chain, &scratch, false);
    let once = vec![(1, id_of(&second)), (2, id_of(&first))];
    assert_eq!(news(&node), once);
    for bytes in [&second, &first, &second] {
        hand(&node, bytes, false);
        assert_eq!(news(&node), once);
    }
    // A third block for the slot handed alone is not taken in: the pair is known.
    let to = chain.net.others[0].address;
    let transfer = chain.net.transfer(&chain.state, 1, to, 2_000);
    let third = forge_with(
        &chain.net,
        &chain.state,
        (5, None),
        &chain.last_own,
        &[transfer],
    );
    hand(&node, &third, false);
    assert_eq!(news(&node), once);
    node.stop().expect("a clean stop");
}

/// What the node chooses among `claims`.
fn chosen(node: &Node, claims: Vec<TipClaim>) -> Option<BlockId> {
    let handle = node.handle();
    block_on(async move { handle.choose(claims).await.expect("an answer") })
        .chosen
        .map(|claim| claim.id)
}

/// A peer's claim of the block `bytes` under the id `id`, its branch parting at `common`.
fn claim_as(bytes: &[u8], id: BlockId, common: u32) -> TipClaim {
    let header = header_of(bytes);
    TipClaim {
        peer: std::net::IpAddr::from([127, 0, 0, 1]),
        id,
        height: header.height,
        max_height_prevoted: header.max_height_prevoted,
        timestamp: header.timestamp,
        common,
        received_at: None,
    }
}

/// The producer of slot 4 signs three blocks for it: two on one block (the node takes the first,
/// then the second in and stands on their parent) and a third on a sibling of that block. The
/// third and either of the others are a pair: when a peer's branch ending on it is replayed it
/// does not win, though it is higher than the tip, and a claim naming it is not chosen, though
/// the same claim under another id is; on a network that enforces finality and on one that does
/// not.
#[test]
fn a_third_block_of_a_paired_slot_held_through_a_replay_is_never_the_tip() {
    for enforced in [false, true] {
        let net = Arc::new(Net::with_milestones(4, 2, milestones(enforced)));
        let (early, state, last_own) = prefix(&net, 1..=1);
        let base = Chain {
            net,
            prefix: early.clone(),
            state,
            last_own,
        };
        let below = base.at_tip();
        let on = base.next(&below, 2);
        let at_on = base.after(&below, &on);
        let (first, second) = base.double(&at_on, 4, 0);
        let sibling = base.next(&below, 3);
        let third = base.next(&base.after(&below, &sibling), 4);
        assert_eq!(header_of(&first).producer, header_of(&third).producer);
        assert_eq!(
            header_of(&first).timestamp / 8,
            header_of(&third).timestamp / 8
        );
        let scratch = Scratch::new(&format!("fin32-third-{enforced}"));
        let node = node(&base, &scratch);
        hand_all(&node, &early);
        hand_all(&node, &[on.clone(), first.clone()]);
        assert_eq!(tip(&node), (4, id_of(&first)));
        hand(&node, &second, false);
        assert_eq!(tip(&node), (3, id_of(&on)));
        let outcome = offer(&node, page(2, early.last().unwrap(), &[&sibling, &third]));
        assert_eq!(outcome, SwitchOutcome::Validated { held: 2 });
        assert_eq!(tip(&node), (3, id_of(&on)), "enforced: {enforced}");
        let other = BlockId::from_bytes([0x77; 32]);
        assert_eq!(
            chosen(&node, vec![claim_as(&third, id_of(&third), 2)]),
            None
        );
        assert_eq!(chosen(&node, vec![claim_as(&third, other, 2)]), Some(other));
        node.stop().expect("a clean stop");
    }
}

/// On a network that lifts the fields without enforcing them, a page that ends on a pair member is
/// held back at the member; the shadow recorder hears the comparison's own verdict, which the
/// comparison with step 2 shares: no verdict difference is counted.
#[test]
fn a_page_held_back_at_a_pair_member_counts_no_verdict_difference() {
    let chain = chain(false);
    let scratch = Scratch::new("fin32-shadow");
    let node = node(&chain, &scratch);
    hand_all(&node, &chain.prefix);
    let reader = (node.handle().shadow_reader()).expect("a recorder on a lifted chain");
    let (first, second) = chain.double(&chain.at_tip(), 5, 0);
    hand(&node, &first, false);
    let before = reader.counters().branch_verdict_differs;
    let parent = chain.prefix.last().unwrap();
    let slot_ms = i64::from(header_of(&second).timestamp) * 1_000 + 1_000;
    let mut offered = page(5, parent, &[&second]);
    offered.received = Some((id_of(&second), slot_ms));
    assert_eq!(offer(&node, offered), SwitchOutcome::Validated { held: 1 });
    assert_eq!(tip(&node), (5, id_of(parent)));
    assert_eq!(reader.counters().branch_verdict_differs, before);
    node.stop().expect("a clean stop");
}

/// A second block the node comes to hold in a replayed page is offered once to the peers, as one
/// it takes in is.
#[test]
fn a_second_block_held_through_a_replay_is_offered_to_the_peers() {
    let chain = chain(true);
    let scratch = Scratch::new("fin32-replay-news");
    let node = node(&chain, &scratch);
    hand_all(&node, &chain.prefix);
    let (first, second) = chain.double(&chain.at_tip(), 5, 0);
    hand(&node, &first, false);
    let parent = chain.prefix.last().unwrap();
    assert_eq!(
        offer(&node, page(5, parent, &[&second])),
        SwitchOutcome::Validated { held: 1 }
    );
    assert_eq!(tip(&node), (5, id_of(parent)));
    assert_eq!(news(&node).first(), Some(&(1, id_of(&second))));
    // The same page again adds nothing.
    offer(&node, page(5, parent, &[&second]));
    let offered = news(&node);
    assert_eq!(
        offered
            .iter()
            .filter(|(_, id)| *id == id_of(&second))
            .count(),
        1
    );
    node.stop().expect("a clean stop");
}

/// After the demotion the network goes on from the first block: its child is forged on it. The
/// first block and then its child reach the node in two jobs, as the follower can hand two
/// downloaded blocks: the member alone is held back, and with its child it is applied first.
#[test]
fn a_pair_member_and_its_child_handed_as_two_jobs_are_both_taken() {
    let chain = chain(true);
    let scratch = Scratch::new("fin32-two-jobs");
    let (node, first, _) = demoted(&chain, &scratch, false);
    let child = chain.next(&chain.after(&chain.at_tip(), &first), 6);
    hand(&node, &first, false);
    assert_eq!(tip(&node).0, 5);
    hand(&node, &child, false);
    assert_eq!(tip(&node), (7, id_of(&child)));
    node.stop().expect("a clean stop");
}

/// Both blocks of a pair reach the node before their slot and wait for it; when the slot starts
/// they are judged in one job: the first is applied, the second refused as not following it and
/// taken in after the commit, and the first is demoted.
#[test]
fn both_blocks_of_a_pair_in_one_job_demote_the_first() {
    let chain = chain(true);
    let scratch = Scratch::new("fin32-one-job");
    // The clock reads one second before slot 5.
    let clock = Arc::new(ManualClock::new(39_000));
    let node = spawn_node(&chain.net, &scratch, Arc::clone(&clock) as Arc<dyn Clock>);
    hand_all(&node, &chain.prefix);
    let (first, second) = chain.double(&chain.at_tip(), 5, 0);
    hand(&node, &first, false);
    hand(&node, &second, false);
    let handle = node.handle();
    assert_eq!(handle.queue_status().borrow().held, 2);
    clock.set(NOW_MS);
    handle.wake();
    for _ in 0..6_000 {
        if handle.queue_status().borrow().held == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    settle(&handle);
    let parent = chain.prefix.last().unwrap();
    assert_eq!(tip(&node), (5, id_of(parent)));
    assert_eq!(news(&node).first(), Some(&(1, id_of(&second))));
    node.stop().expect("a clean stop");
}

/// The producer of slot 20 signs its block on the chain's tip, above the finalized height, and a
/// second block for slot 20 on a block below the finalized height (a branch that missed the slots
/// between): a pair at two heights, whose second block's parent is below the finalized height. It
/// is not held, and nothing changes.
#[test]
fn a_second_block_at_another_height_whose_parent_is_below_the_finalized_height_is_not_held() {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (early, state, last_own) = prefix(&net, 1..=3);
    let chain = Chain {
        net,
        prefix: early.clone(),
        state,
        last_own,
    };
    // An honest chain on: slots 4 to 20 (heights 5 to 21), each state kept by its height.
    let mut at = chain.at_tip();
    let mut states = BTreeMap::new();
    states.insert(at.0.height(), at.clone());
    let mut rest = Vec::new();
    for slot in 4..=20 {
        let bytes = chain.next(&at, slot);
        at = chain.after(&at, &bytes);
        states.insert(at.0.height(), at.clone());
        rest.push(bytes);
    }
    let finalized = at.0.tally().unwrap().finalized_height();
    let first = rest.last().unwrap().clone();
    assert!(finalized < header_of(&first).height, "{finalized}");
    // The slot's producer on the highest block below the finalized height where the round gives
    // it the slot too.
    let producer = header_of(&first).producer;
    let second = (4..finalized)
        .rev()
        .map(|height| chain.next(&states[&height], 20))
        .find(|bytes| header_of(bytes).producer == producer)
        .expect("a block below the finalized height whose slot 20 is the same producer's");
    let parent = header_of(&second).height - 1;
    assert!(parent < finalized);
    chain.after(&states[&parent], &second);
    let scratch = Scratch::new("fin32-two-heights");
    let node = node(&chain, &scratch);
    hand_all(&node, &early);
    hand_all(&node, &rest);
    let before = tip(&node);
    assert_eq!(before, (21, id_of(&first)));
    hand(&node, &second, false);
    assert_eq!(tip(&node), before);
    assert!(news(&node).is_empty());
    node.stop().expect("a clean stop");
}

/// Where finality is not enforced, the re-selection compares by height alone: a held leaf higher
/// than the parent wins though fewer heights are prevoted on its branch (two validators of four),
/// where the comparison of a network that enforces finality keeps the parent.
#[test]
fn where_finality_is_not_enforced_the_re_selection_takes_a_higher_leaf_with_fewer_heights_prevoted()
{
    let chain = chain(false);
    let below = chain.at_tip();
    let mut at = below.clone();
    let mut full = Vec::new();
    for slot in 5..=10 {
        let bytes = chain.next(&at, slot);
        at = chain.after(&at, &bytes);
        full.push(bytes);
    }
    let parent = full.last().unwrap().clone();
    let (first, second) = chain.double(&at, 11, 0);
    // Seven blocks from the prefix's tip by two validators, after the pair's slot.
    let round = round_for(&chain.net, &below.0, 12);
    let two = [round.order()[0], round.order()[1]];
    let (fewer, _) = branch(&chain.net, (&below.0, &below.1), 12, 7, |p| two.contains(p));
    let leaf = fewer.last().unwrap();
    assert_eq!(header_of(leaf).height, header_of(&first).height);
    assert_eq!(
        expected(Mode::Enforced, &parent, &[leaf], 1),
        (11, id_of(&parent))
    );
    let scratch = Scratch::new("fin32-by-height");
    let node = node(&chain, &scratch);
    hand_all(&node, &chain.prefix);
    hand_all(&node, &full);
    hand(&node, &first, false);
    let refs: Vec<&Vec<u8>> = fewer.iter().collect();
    assert_eq!(
        offer(&node, page(5, chain.prefix.last().unwrap(), &refs)),
        SwitchOutcome::Validated { held: 7 }
    );
    hand(&node, &second, false);
    assert_eq!(tip(&node), expected(Mode::NotEnforced, &parent, &[leaf], 1));
    assert_eq!(tip(&node), (12, id_of(leaf)));
    node.stop().expect("a clean stop");
}

/// A demotion offers the block it reverts once to the peers too, after the second block: the
/// follower may not have announced it before the second block came in.
#[test]
fn a_demotion_offers_the_reverted_block_after_the_second_block() {
    let chain = chain(true);
    let scratch = Scratch::new("fin32-reverted-news");
    let (node, first, second) = demoted(&chain, &scratch, false);
    assert_eq!(news(&node), vec![(1, id_of(&second)), (2, id_of(&first))]);
    node.stop().expect("a clean stop");
}

/// A third block of a paired slot, applied in one job ahead of its child whose slot has not
/// started, is a pair member once it is held: the job's demotion takes it back and the node
/// stands on the parent; when the child's slot starts, the member is applied with its child. The
/// node's clock is a manual one here, five seconds into slot 5, so that the child waits.
#[test]
fn a_third_block_applied_ahead_of_a_waiting_child_is_demoted() {
    for enforced in [true, false] {
        let chain = chain(enforced);
        let scratch = Scratch::new(&format!("fin32-third-job-{enforced}"));
        // The clock reads five seconds into slot 5.
        let clock = Arc::new(ManualClock::new(45_000));
        let node = spawn_node(&chain.net, &scratch, Arc::clone(&clock) as Arc<dyn Clock>);
        hand_all(&node, &chain.prefix);
        let (first, second) = chain.double(&chain.at_tip(), 5, 0);
        hand(&node, &first, false);
        assert_eq!(tip(&node), (6, id_of(&first)));
        hand(&node, &second, false);
        let parent = chain.prefix.last().unwrap();
        assert_eq!(tip(&node), (5, id_of(parent)));
        let to = chain.net.others[0].address;
        let transfer = chain.net.transfer(&chain.state, 1, to, 2_000);
        let third = forge_with(
            &chain.net,
            &chain.state,
            (5, None),
            &chain.last_own,
            &[transfer],
        );
        assert_eq!(header_of(&third).producer, header_of(&first).producer);
        assert!(id_of(&third) != id_of(&first) && id_of(&third) != id_of(&second));
        let child = chain.next(&chain.after(&chain.at_tip(), &third), 6);
        assert_eq!(header_of(&child).previous_block, *id_of(&third).as_bytes());
        let outcome = offer(&node, page(5, parent, &[&third, &child]));
        assert_eq!(
            outcome,
            SwitchOutcome::Applied {
                removed: 0,
                holds_last: false
            }
        );
        let handle = node.handle();
        assert_eq!(handle.queue_status().borrow().held, 1);
        assert_eq!(tip(&node), (5, id_of(parent)), "enforced: {enforced}");
        clock.set(48_500);
        handle.wake();
        for _ in 0..6_000 {
            if handle.queue_status().borrow().held == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        settle(&handle);
        assert_eq!(tip(&node), (7, id_of(&child)), "enforced: {enforced}");
        node.stop().expect("a clean stop");
    }
}

/// A second block that pairs in a replayed page while its partner has a child on the chain (so no
/// demotion follows) is offered at once, in the view the replay publishes.
#[test]
fn a_second_block_paired_in_a_replay_without_a_demotion_is_offered_at_once() {
    let chain = chain(true);
    let scratch = Scratch::new("fin32-replay-news-no-demotion");
    let node = node(&chain, &scratch);
    hand_all(&node, &chain.prefix);
    let (first, second) = chain.double(&chain.at_tip(), 5, 0);
    let child = chain.next(&chain.after(&chain.at_tip(), &first), 6);
    hand_all(&node, &[first.clone(), child.clone()]);
    assert_eq!(tip(&node), (7, id_of(&child)));
    let parent = chain.prefix.last().unwrap();
    assert_eq!(
        offer(&node, page(5, parent, &[&second])),
        SwitchOutcome::Validated { held: 1 }
    );
    assert_eq!(tip(&node), (7, id_of(&child)));
    assert_eq!(news(&node), vec![(1, id_of(&second))]);
    node.stop().expect("a clean stop");
}

/// A pair member that a removal leaves as the tip (its child taken back) is demoted at once: the
/// node reverts it and stands on its parent, before the removal is answered, and offers it to the
/// peers after the second block. The committed view ends at the new tip.
#[test]
fn a_pair_member_left_as_the_tip_by_a_removal_is_demoted_at_once() {
    let chain = chain(true);
    let scratch = Scratch::new("fin32-removal-demotes");
    let node = node(&chain, &scratch);
    hand_all(&node, &chain.prefix);
    let (first, second) = chain.double(&chain.at_tip(), 5, 0);
    let child = chain.next(&chain.after(&chain.at_tip(), &first), 6);
    hand_all(&node, &[first.clone(), child.clone()]);
    hand(&node, &second, false);
    // The member with a child stays.
    assert_eq!(tip(&node), (7, id_of(&child)));
    assert_eq!(news(&node), vec![(1, id_of(&second))]);
    let handle = node.handle();
    assert_eq!(handle.remove_blocks_blocking(1), Ok(1));
    let parent = chain.prefix.last().unwrap();
    assert_eq!(tip(&node), expected(Mode::Enforced, parent, &[], 1));
    assert_eq!(tip(&node), (5, id_of(parent)));
    assert_eq!(news(&node), vec![(1, id_of(&second)), (2, id_of(&first))]);
    let view = handle.committed();
    let newest = view.last_blocks.last().map(|block| block.block.id);
    assert_eq!(newest, Some(*id_of(parent).as_bytes()));
    node.stop().expect("a clean stop");
}

/// The node of `chain` on the store of `scratch` with a journal of one byte: every undo record it
/// takes a copy of the state back with, or reverts its tip through, is read back from the store.
fn stored_node(chain: &Chain, scratch: &Scratch) -> Node {
    let config = NodeConfig {
        rules: Rules(Arc::clone(&chain.net)),
        pinned: chain.net.pinned.clone(),
        genesis_bytes: chain.net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: 1,
    };
    let parts = NodeParts::new(Arc::new(ManualClock::new(NOW_MS)));
    Node::spawn(config, parts, BlockProcessor).expect("the node starts")
}

/// The state the store of `scratch` starts from, and how it got it.
fn started(chain: &Chain, scratch: &Scratch) -> (RestorePath, State) {
    let mut store = scratch.open();
    let net = chain.net.as_ref();
    let restored = restore(&mut store, net, &net.pinned, &net.genesis.bytes).expect("a start");
    (restored.path, restored.state)
}

/// A pair on a network that enforces finality, across starts from the store's records. The tip is
/// stored with its undo record (rules part included) and the node starts again from its records;
/// the second block of the tip's slot is then taken in on a copy of the state taken back through
/// the stored undo record, and the tip is reverted through it. The store then holds the parent's
/// state, its finality-rules section included, and starts from it: the pair the node held is not
/// in the rules record (demotion is local policy, not validity), which records no pair. The node
/// goes on from the parent, and its next tip starts from the records too. Legal blocks only: the
/// double sign is the scheduled producer's two blocks for one slot on one parent.
#[test]
fn a_pair_on_an_enforcing_chain_is_demoted_through_the_stored_undo_records_across_starts_from_them()
{
    let chain = chain(true);
    let scratch = Scratch::new("fin32-stored-records");
    let parent = chain.prefix.last().expect("the prefix");
    let (first, second) = chain.double(&chain.at_tip(), 5, 0);
    let node = stored_node(&chain, &scratch);
    hand_all(&node, &chain.prefix);
    hand(&node, &first, false);
    assert_eq!(tip(&node), (6, id_of(&first)));
    node.stop().expect("a clean stop");

    let node = stored_node(&chain, &scratch);
    assert_eq!(node.restore_path(), RestorePath::FromRecords);
    assert_eq!(tip(&node), (6, id_of(&first)));
    hand(&node, &second, false);
    assert_eq!(tip(&node), (5, id_of(parent)));
    assert_eq!(news(&node), vec![(1, id_of(&second)), (2, id_of(&first))]);
    node.stop().expect("a clean stop");

    let (path, state) = started(&chain, &scratch);
    assert_eq!(path, RestorePath::FromRecords);
    assert_eq!(state, chain.state);
    let digest = csd2(&state).expect("a digest");
    assert!(digest.finality_rules.is_some(), "the tenth section");
    assert_eq!(digest, csd2(&chain.state).expect("a digest"));
    let record = state.rules().expect("the rules state").record();
    assert!(record.pairs.is_empty() && record.penalties.is_empty());

    let next = chain.next(&chain.at_tip(), 6);
    let (after, _) = chain.after(&chain.at_tip(), &next);
    let node = stored_node(&chain, &scratch);
    assert_eq!(node.restore_path(), RestorePath::FromRecords);
    hand(&node, &next, false);
    assert_eq!(tip(&node), (6, id_of(&next)));
    node.stop().expect("a clean stop");
    let (path, state) = started(&chain, &scratch);
    assert_eq!(path, RestorePath::FromRecords);
    assert_eq!(state, after);
}

/// On a network that enforces finality, with a journal of one byte, a second block of a slot whose
/// partner has a child on the chain is judged on a copy of the state taken back two blocks: the
/// tip's undo record is the journal's, its parent's is read back from the store with its rules
/// part. The second block is held as a pair member and offered once; the tip, which is no pair
/// member, stays.
#[test]
fn a_second_block_two_below_the_tip_of_an_enforcing_chain_is_judged_through_a_stored_undo_record() {
    let chain = chain(true);
    let scratch = Scratch::new("fin32-stored-copy");
    let (first, second) = chain.double(&chain.at_tip(), 5, 0);
    let child = chain.next(&chain.after(&chain.at_tip(), &first), 6);
    let node = stored_node(&chain, &scratch);
    hand_all(&node, &chain.prefix);
    hand_all(&node, &[first, child.clone()]);
    assert_eq!(tip(&node), (7, id_of(&child)));
    hand(&node, &second, false);
    assert_eq!(news(&node), vec![(1, id_of(&second))]);
    assert_eq!(tip(&node), (7, id_of(&child)));
    node.stop().expect("a clean stop");
}
