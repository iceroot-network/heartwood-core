//! The store rollback on a chain whose rounds are counted by slot (`snapshot rollback`,
//! docs/operating.md section 19): the round of each stored block is read from its slot, and the
//! rollback lands on the last block of the round before the requested height's round.
//!
//! The plans are first read on plain slot numbers (four seats, round `1 + slot / 4`, the genesis
//! block in slot 0 of round 1), then on a legal enforcing chain forged by the production builders
//! and signed with valid keys, whose rolled-back store replays at the next start to the state of
//! the same chain cut at the landing block.

mod common;

use std::sync::Arc;

use common::lifted::{Rules, honest_chain, milestones, spawn_node, thirteen_slots, wait_height};
use common::{Net, Scratch};
use heartwood_blockchain::{
    IncomingBlock, RestorePath, RollbackRefusal, StoreError, restore, rollback,
};
use heartwood_kernel::ManualClock;

/// The plan for `request` (height, number) on a chain whose block at height `h` is in the slot
/// `slots[h - 1]`, with the tip at the last of them.
fn plan_on_slots(
    slots: &[u32],
    request: (Option<i64>, Option<i64>),
) -> Result<rollback::RollbackPlan, RollbackRefusal> {
    let current = u32::try_from(slots.len()).expect("a height");
    let slot_at = |at: u32| {
        let index = usize::try_from(at).expect("an index") - 1;
        slots
            .get(index)
            .copied()
            .ok_or_else(|| StoreError::Corrupt(format!("no block at {at}")))
    };
    rollback::plan(request.0, request.1, current, &milestones(true), slot_at)
}

#[test]
fn the_rollback_by_slot_lands_on_the_last_block_of_the_round_before() {
    // Every slot forged: round 2 holds heights 5 to 8, round 3 heights 9 to 12.
    let slots: Vec<u32> = (0..14).collect();
    for (height, target, round) in [(8, 4, 2), (5, 4, 2), (9, 8, 3), (12, 8, 3), (13, 12, 4)] {
        let plan = plan_on_slots(&slots, (Some(height), None)).expect("a plan");
        assert_eq!(
            (plan.target, plan.round),
            (target, round),
            "height {height}"
        );
        assert_eq!((plan.requested, plan.current), (height, 14));
    }
}

#[test]
fn the_rollback_by_slot_lands_on_the_last_block_of_the_round_before_with_empty_slots_before_the_round()
 {
    // Slots 4, 5 and 8 stay empty: round 2 holds heights 5 and 6 (slots 6 and 7), round 3 heights 7
    // to 9 (slots 9 to 11), round 4 heights 10 and 11.
    let slots = [0, 1, 2, 3, 6, 7, 9, 10, 11, 12, 13];
    for (height, target, round) in [(5, 4, 2), (6, 4, 2), (7, 6, 3), (9, 6, 3), (10, 9, 4)] {
        let plan = plan_on_slots(&slots, (Some(height), None)).expect("a plan");
        assert_eq!(
            (plan.target, plan.round),
            (target, round),
            "height {height}"
        );
    }
    // A round whose blocks all stayed empty but the last: round 2 is slot 7 alone.
    let slots = [0, 1, 2, 7, 8];
    let plan = plan_on_slots(&slots, (Some(4), None)).expect("a plan");
    assert_eq!((plan.target, plan.round), (3, 2));
}

#[test]
fn a_height_of_the_first_round_has_no_block_before_its_round() {
    let slots: Vec<u32> = (0..10).collect();
    for height in [1, 2, 4] {
        assert_eq!(
            plan_on_slots(&slots, (Some(height), None)),
            Err(RollbackRefusal::NoBlock {
                round_height: 1,
                current: 10
            }),
            "height {height}"
        );
    }
}

#[test]
fn number_counts_blocks_down_from_the_tip_by_slot() {
    let slots = [0, 1, 2, 3, 6, 7, 9, 10, 11, 12];
    // Three blocks down from height 10 is height 7, the first of round 3.
    let plan = plan_on_slots(&slots, (None, Some(3))).expect("a plan");
    assert_eq!((plan.requested, plan.target, plan.round), (7, 6, 3));
    // The checks before the plan stay those of a chain by height.
    assert_eq!(
        plan_on_slots(&slots, (None, Some(10))),
        Err(RollbackRefusal::Invalid { height: 0 })
    );
    assert_eq!(
        plan_on_slots(&slots, (Some(10), None)),
        Err(RollbackRefusal::NotBelowCurrent {
            height: 10,
            current: 10
        })
    );
    assert_eq!(
        plan_on_slots(&slots, (None, None)),
        Err(RollbackRefusal::NoRequest)
    );
}

#[test]
fn a_round_longer_than_its_seats_is_a_store_fault() {
    // Six blocks that all read as slot 5 of round 2: more blocks than the round has seats.
    let slots = [0, 5, 5, 5, 5, 5, 5, 9];
    assert!(matches!(
        plan_on_slots(&slots, (Some(7), None)),
        Err(RollbackRefusal::Store(StoreError::Corrupt(_)))
    ));
}

#[test]
fn a_rolled_back_store_by_slot_replays_to_the_same_state_at_the_next_start() {
    let scratch = Scratch::new("rollback-by-slot-replay");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let slots: Vec<u32> = thirteen_slots().collect();
    let (blocks, state) = honest_chain(&net, slots.iter().copied());
    let node = spawn_node(&net, &scratch, Arc::new(ManualClock::new(10_000_000)));
    for bytes in blocks {
        node.handle()
            .handle_incoming_block(IncomingBlock { bytes }, false)
            .expect("queued");
    }
    wait_height(&node.handle(), state.height());
    node.stop().expect("a clean stop");

    let mut store = scratch.open();
    let tip = state.height();
    let plan =
        rollback::plan_on(store.database(), (Some(9), None), tip, &net.milestones).expect("a plan");
    // Height 9 is in round 3 (heights 8 to 10): the landing block is 7, the last of round 2.
    assert_eq!((plan.target, plan.round), (7, 3));
    let rolled = rollback::roll_back(&mut store, &plan).expect("the rollback");
    assert_eq!((rolled.from, rolled.target, rolled.blocks), (14, 7, 7));

    // The chain cut at the landing block: its first six blocks.
    let (_, cut) = honest_chain(&net, slots.iter().copied().take(6));
    assert_eq!(cut.height(), 7);
    let restored = restore(
        &mut store,
        &Rules(Arc::clone(&net)),
        &net.pinned,
        &net.genesis.bytes,
    )
    .expect("the next start");
    assert_eq!(restored.path, RestorePath::Replayed);
    assert_eq!(restored.state, cut);
}

#[test]
fn a_cleared_state_of_a_chain_that_enforces_finality_replays_at_the_next_start() {
    let scratch = Scratch::new("rollback-by-slot-clear");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, state) = honest_chain(&net, thirteen_slots());
    let node = spawn_node(&net, &scratch, Arc::new(ManualClock::new(10_000_000)));
    for bytes in blocks {
        node.handle()
            .handle_incoming_block(IncomingBlock { bytes }, false)
            .expect("queued");
    }
    wait_height(&node.handle(), state.height());
    node.stop().expect("a clean stop");

    // `state clear`: the state tables go, the blocks and the applied milestone entries stay.
    let mut store = scratch.open();
    rollback::clear_state(store.database_mut()).expect("cleared");
    let restored = restore(
        &mut store,
        &Rules(Arc::clone(&net)),
        &net.pinned,
        &net.genesis.bytes,
    )
    .expect("the next start");
    assert_eq!(restored.path, RestorePath::Replayed);
    assert_eq!(restored.state, state);
}
