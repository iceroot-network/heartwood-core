//! The place of an early block among the blocks held for a later slot: a block that follows the
//! tip and whose header and block witness pass is never pushed out of the held blocks by blocks
//! nobody could judge yet, however many come for the same slot. The blocks are made by the
//! production builders; the junk ones carry a wrong reward or a key that is not the producer's,
//! set before they were signed.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::lifted::Rules;
use common::{Knobs, Limits, Net, Scratch};
use heartwood_blockchain::{
    BlockProcessor, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts, QueueLimits,
};
use heartwood_crypto::blocks::decode_block;
use heartwood_kernel::ManualClock;

/// The held blocks of the node in these tests.
const HELD: usize = 4;

fn spawn(net: &Arc<Net>, scratch: &Scratch, clock: &Arc<ManualClock>) -> Node {
    let config = NodeConfig {
        rules: Rules(Arc::clone(net)),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits {
            held_blocks: HELD,
            ..QueueLimits::default()
        },
        journal_budget: 256 * 1024 * 1024,
    };
    let parts = NodeParts::new(Arc::clone(clock) as Arc<dyn heartwood_kernel::Clock>);
    Node::spawn(config, parts, BlockProcessor).expect("the node starts")
}

/// Wait until the node has judged and released everything it can at its clock.
fn settle(handle: &NodeHandle) {
    let status = handle.queue_status();
    // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
    for _ in 0..6_000 {
        let queue = *status.borrow();
        if queue.queued == 0 && !queue.running {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("the node did not settle");
}

fn hand(handle: &NodeHandle, bytes: &[u8]) {
    let block = IncomingBlock {
        bytes: bytes.to_vec(),
    };
    handle.handle_incoming_block(block, false).expect("queued");
    settle(handle);
}

fn held(handle: &NodeHandle) -> usize {
    handle.queue_status().borrow().held
}

/// The clock reaches the slot of the held blocks: wait until they are judged.
fn release(handle: &NodeHandle, clock: &ManualClock, slot_start: u32) {
    clock.set(i64::from(slot_start) * 1000);
    for _ in 0..6_000 {
        handle.wake();
        let queue = *handle.queue_status().borrow();
        if queue.held == 0 && queue.queued == 0 && !queue.running {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("the held blocks were not released");
}

/// Blocks for the next slot that nobody can judge before it starts: the same header signed with a
/// key that is not the producer's, then headers with a wrong reward.
fn junk(net: &Net, state: &heartwood_state::State, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|n| {
            let signer = &net.others[n % net.others.len()].secret;
            let reward = (n > 0).then_some(u128::try_from(n).expect("small"));
            let knobs = Knobs {
                signer: Some(signer),
                reward,
                ..Knobs::default()
            };
            net.forge(state, &[], &knobs)
        })
        .collect()
}

#[test]
fn an_early_block_that_follows_the_tip_keeps_its_place_behind_unjudged_blocks_of_its_slot() {
    let net = Arc::new(Net::new(3, 4, Limits::default()));
    let scratch = Scratch::new("held-place-behind");
    let clock = Arc::new(ManualClock::new(0));
    let node = spawn(&net, &scratch, &clock);
    let handle = node.handle();
    let state = net.genesis_state();
    let slot_start = u32::from(net.block_time());
    let honest = net.forge(&state, &[], &Knobs::default());

    // The held blocks are full of blocks of the same slot that nobody can judge yet ...
    for bytes in junk(&net, &state, HELD) {
        hand(&handle, &bytes);
    }
    assert_eq!(held(&handle), HELD);
    // ... and the honest block of that slot comes last, before its slot starts.
    hand(&handle, &honest);
    assert_eq!(held(&handle), HELD, "the bound holds");

    release(&handle, &clock, slot_start);
    let status = handle.status().expect("a status");
    let id = decode_block(&honest, |v, _| v == 1, true)
        .expect("a block")
        .id;
    assert_eq!(status.height, 2, "the honest block was kept and applied");
    assert_eq!(status.id, id);
    drop(handle);
    node.stop().expect("the node stops");
}

#[test]
fn unjudged_blocks_of_a_nearer_slot_do_not_push_out_a_judged_block() {
    // The honest block comes first; then the cap is passed by blocks nobody can judge, of its own
    // slot: each time an unjudged block goes, never the honest one (the genesis block is at
    // height 1).
    let net = Arc::new(Net::new(3, 4, Limits::default()));
    let scratch = Scratch::new("held-place-first");
    let clock = Arc::new(ManualClock::new(0));
    let node = spawn(&net, &scratch, &clock);
    let handle = node.handle();
    let state = net.genesis_state();
    let slot_start = u32::from(net.block_time());
    let honest = net.forge(&state, &[], &Knobs::default());
    hand(&handle, &honest);
    for bytes in junk(&net, &state, 2 * HELD) {
        hand(&handle, &bytes);
    }
    assert_eq!(held(&handle), HELD);
    release(&handle, &clock, slot_start);
    assert_eq!(handle.status().expect("a status").height, 2);
    drop(handle);
    node.stop().expect("the node stops");
}
