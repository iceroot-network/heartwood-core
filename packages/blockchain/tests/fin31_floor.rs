//! The local finalized height on a network that enforces finality (`finality.rulesFrom`): a
//! removal of blocks that would take the tip below it removes nothing and names it; a removal to it
//! is allowed; the height is the highest the node has held since it started, so it does not fall
//! with the tally's own value when blocks are removed. On a lifted network that does not enforce
//! finality the removal goes on (the shadow recorder counts it: the tally store tests).
//!
//! The chain is honest and by slot, forged by the production builders and signed with valid keys.

mod common;

use std::sync::Arc;

use common::lifted::{honest_chain, milestones, spawn_node, thirteen_slots, wait_height};
use common::{Net, Scratch};
use heartwood_blockchain::fork_choice::{BranchOffer, SwitchOutcome};
use heartwood_blockchain::{
    IncomingBlock, Node, NodeError, RevertRefusal, RollbackRefusal, rollback,
};
use heartwood_crypto::blocks::{BlockId, decode_block};
use heartwood_kernel::ManualClock;

/// A node on the honest chain of thirteen blocks; answers the node, its tip and the finalized
/// height the tally holds at the tip.
fn node_on(scratch: &Scratch, enforced: bool) -> (Node, u32, u32) {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(enforced)));
    let (blocks, state) = honest_chain(&net, thirteen_slots());
    let node = spawn_node(&net, scratch, Arc::new(ManualClock::new(10_000_000)));
    for bytes in blocks {
        node.handle()
            .handle_incoming_block(IncomingBlock { bytes }, false)
            .expect("queued");
    }
    let tip = state.height();
    wait_height(&node.handle(), tip);
    let finalized = state.tally().expect("a tally").finalized_height();
    assert!(1 < finalized && finalized < tip);
    (node, tip, finalized)
}

#[test]
fn a_removal_below_the_finalized_height_is_refused_where_finality_is_enforced() {
    let scratch = Scratch::new("fin31-floor-below");
    let (node, tip, finalized) = node_on(&scratch, true);
    let before = node.handle().status().expect("a status");
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - finalized + 1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: finalized
        }))
    );
    assert_eq!(node.handle().status().expect("a status"), before);
    node.stop().expect("a clean stop");
}

#[test]
fn a_removal_to_the_finalized_height_is_allowed_where_finality_is_enforced() {
    let scratch = Scratch::new("fin31-floor-to");
    let (node, tip, finalized) = node_on(&scratch, true);
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - finalized),
        Ok(tip - finalized)
    );
    assert_eq!(node.handle().status().expect("a status").height, finalized);
    node.stop().expect("a clean stop");
}

#[test]
fn the_floor_is_read_before_the_first_revert() {
    let scratch = Scratch::new("fin31-floor-held");
    let (node, tip, finalized) = node_on(&scratch, true);
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - finalized),
        Ok(tip - finalized)
    );
    // The tally at the new tip finalizes less than the floor; the floor stays.
    let committed = node.handle().committed();
    assert!(committed.finality.expect("a tally").finalized_height < finalized);
    assert_eq!(
        node.handle().remove_blocks_blocking(1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: finalized
        }))
    );
    assert_eq!(node.handle().status().expect("a status").height, finalized);
    node.stop().expect("a clean stop");
}

/// A page of a candidate branch whose common block lies below the floor is answered as such before
/// anything is read or removed: the page here is the node's own blocks above that height, taken
/// from the chain the test built, so that only the floor can refuse it.
#[test]
fn a_page_whose_common_block_is_below_the_floor_changes_nothing() {
    let scratch = Scratch::new("fin31-floor-offer");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, state) = honest_chain(&net, thirteen_slots());
    let node = spawn_node(&net, &scratch, Arc::new(ManualClock::new(10_000_000)));
    for bytes in &blocks {
        node.handle()
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            )
            .expect("queued");
    }
    wait_height(&node.handle(), state.height());
    let finalized = state.tally().expect("a tally").finalized_height();
    assert!(1 < finalized && finalized < state.height());
    let before = node.handle().status().expect("a status");
    // `blocks[n]` is the block at height `n + 2`: the page starts at the height above `common`.
    let common = finalized - 1;
    let page = &blocks[usize::try_from(common - 1).expect("an index")..];
    let decoded: Vec<_> = (page.iter())
        .map(|bytes| decode_block(bytes, |version, _| version == 1, true).expect("a block"))
        .collect();
    assert_eq!(decoded[0].header.height, common + 1);
    let offer = BranchOffer {
        common,
        parent: BlockId::from_bytes(decoded[0].header.previous_block),
        ids: decoded.iter().map(|block| block.id).collect(),
        blocks: (page.iter())
            .map(|bytes| IncomingBlock {
                bytes: bytes.clone(),
            })
            .collect(),
        received: None,
    };
    let outcome = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(node.handle().offer_branch(offer))
        .expect("an answer");
    assert_eq!(outcome, SwitchOutcome::BelowFloor { floor: finalized });
    assert_eq!(node.handle().status().expect("a status"), before);
    node.stop().expect("a clean stop");
}

/// The store's own rollback (the operator's `snapshot rollback`, and the rollback to an indexer's
/// tip when a relay starts with an index behind its store) on a network that enforces finality,
/// whose rounds are counted by slot: the round of each stored block is read from its slot, and the
/// rollback lands on the last block of the round before the requested height's round. The thirteen
/// blocks lie in slots 1 to 15 without 5 and 9 (heights 2 to 14), so round 2 holds heights 5 to 7,
/// round 3 heights 8 to 10 and round 4 heights 11 to 14.
#[test]
fn the_store_rollback_by_slot_plans_the_last_block_of_the_round_before_where_finality_is_enforced()
{
    let scratch = Scratch::new("fin31-floor-rollback");
    let (node, tip, _) = node_on(&scratch, true);
    assert_eq!(tip, 14);
    node.stop().expect("a clean stop");
    let store = scratch.open();
    let milestones = milestones(true);
    assert!(milestones.enforces_finality_rules_at(2));
    let plan =
        |height, number| rollback::plan_on(store.database(), (height, number), tip, &milestones);
    for ((height, number), (target, round)) in [
        ((Some(9), None), (7, 3)),
        ((Some(8), None), (7, 3)),
        ((Some(12), None), (10, 4)),
        ((Some(6), None), (4, 2)),
        ((None, Some(1)), (10, 4)),
    ] {
        let planned = plan(height, number).expect("a plan");
        assert_eq!(
            (planned.target, planned.round),
            (target, round),
            "{height:?} {number:?}"
        );
    }
    assert_eq!(
        plan(Some(3), None),
        Err(RollbackRefusal::NoBlock {
            round_height: 1,
            current: tip
        })
    );
}

#[test]
fn a_removal_below_the_finalized_height_goes_on_where_finality_is_not_enforced() {
    let scratch = Scratch::new("fin31-floor-plain");
    let (node, tip, finalized) = node_on(&scratch, false);
    let count = tip - finalized + 1;
    assert_eq!(node.handle().remove_blocks_blocking(count), Ok(count));
    node.stop().expect("a clean stop");
}
