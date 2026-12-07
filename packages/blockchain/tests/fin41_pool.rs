//! The pool's view of the pause at a slot whose round start has a recovery record due
//! (`docs/finality.md` sections 13 and 14.2). The view takes each due record's anchor id as the id
//! of the chain at its height, so where the record names a block that is not the chain's, the
//! view calls a paused slot free and the pool admits a transaction that the pause would refuse.
//! Nothing it admits that way reaches a block: no block opens the record's round on that chain,
//! whatever it carries, so the processor refuses every block of that slot and of every later
//! slot with `recovery_not_applicable`, and the node keeps its tip and its pool.
//!
//! Every block comes from the production builders with valid signatures (the blocks of the
//! record's rounds are the ones a producer of the release before, whose milestones hold no record,
//! makes); every record is a plain value of a release's milestone file (a later entry). No byte of
//! a block is changed after it was made.

mod common;
mod lifted;

use std::sync::Arc;
use std::time::Duration;

use common::{LATE, Net, Scratch};
use heartwood_blockchain::chain_state::pause_after_tip;
use heartwood_blockchain::{
    BlockProcessor, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts, QueueLimits,
};
use heartwood_crypto::Milestones;
use heartwood_kernel::ManualClock;
use heartwood_pool::{Entry, Options, Pool};
use heartwood_primitives::Address;
use heartwood_state::finality::stall::Pause;
use lifted::{
    BLOCK_TIME, Lifted, Rules, SEATS, SetHash, milestones_enforced_released_with, producer_in,
};

/// The election check every 24 rounds: none in the rounds these chains run.
const CADENCE: u32 = 24;
/// The height of a release's entry that the chain here never reaches.
const FAR: u32 = 100_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The milestones of a network whose stall alert comes after 1 round and its pause after 2, with
/// the later entries `later`.
fn stalling(later: &str) -> Milestones {
    const STALL: &str = r#""finality.stallAlertRounds": 1, "finality.stallPauseRounds": 2,"#;
    milestones_enforced_released_with(CADENCE, STALL, later)
}

/// The entry of a release at `height` with the record of `round`, `set_id`, the anchor at
/// `anchor` with id `id` and the accounts `validators`.
fn entry(
    height: u32,
    (round, set_id): (u32, u32),
    (anchor, id): (u32, [u8; 32]),
    validators: &[Address],
) -> String {
    let mut sorted = validators.to_vec();
    sorted.sort();
    let list: Vec<String> = sorted
        .iter()
        .map(|a| format!("\"{}\"", hex(a.as_bytes())))
        .collect();
    format!(
        r#", {{"height": {height}, "finality.recovery": {{"round": {round}, "setId": {set_id},
        "anchor": {{"height": {anchor}, "blockId": "{}"}}, "validators": [{}]}}}}"#,
        hex(&id),
        list.join(", ")
    )
}

/// Half a second into `slot`, in milliseconds after the epoch.
fn at_slot(slot: u32) -> i64 {
    i64::from(slot * BLOCK_TIME) * 1000 + 500
}

/// A node of `net` with a pool, whose clock is `clock`.
fn spawn(net: &Arc<Net>, scratch: &Scratch, clock: &Arc<ManualClock>) -> Node {
    let config = NodeConfig {
        rules: Rules(Arc::clone(net)),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: 256 * 1024 * 1024,
    };
    let mut parts = NodeParts::new(Arc::clone(clock) as Arc<dyn heartwood_kernel::Clock>);
    let pool = Pool::open(Options::defaults(&scratch.dir.join("pool"), 2), None).expect("a pool");
    parts.pool = Some(Box::new(pool));
    Node::spawn(config, parts, BlockProcessor).expect("the node starts")
}

/// Hand `blocks` to the node and wait until it judged every one.
fn hand(handle: &NodeHandle, blocks: &[Vec<u8>]) {
    for bytes in blocks {
        let incoming = IncomingBlock {
            bytes: bytes.clone(),
        };
        handle
            .handle_incoming_block(incoming, false)
            .expect("queued");
    }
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

#[test]
fn nothing_the_pool_admits_where_a_due_record_is_not_applicable_is_carried_by_a_block() {
    let base = Net::with_milestones(u8::try_from(SEATS).expect("seats"), 20, stalling(""));
    let set: Vec<Address> = (base.validators.iter())
        .map(|v| v.account.address)
        .collect();
    let mut chain = Lifted::new(&base);
    for slot in 1..8 {
        chain.accept(slot, &[]);
    }
    // Two of four validators forge until the first slot of a paused round.
    let few = [set[0], set[1]];
    let mut slot = 8;
    let opener = loop {
        let paused = pause_after_tip(&base.milestones, &chain.state, slot * BLOCK_TIME);
        if slot % SEATS == 0 && paused == Pause::Paused {
            break slot;
        }
        if few.contains(&chain.scheduled(slot)) {
            chain.accept(slot, &[]);
        }
        slot += 1;
        assert!(slot < 80, "the pause comes");
    };
    let round = 1 + opener / SEATS;
    let finalized = chain.state.finalized_height().expect("a tally");
    assert!(finalized > 1, "finality advanced before the stall");
    // The release's record of that round anchors at the finalized height and names the block
    // below it: not the chain's block there, so the record is not applicable on this chain.
    let other = producer_in(&base, &chain.blocks, finalized - 1)
        .expect("a block")
        .id;
    let record = entry(FAR, (round, 1), (finalized, other), &set);
    // A transfer, and the blocks a producer whose milestones hold no record makes after the tip
    // in every slot of the record's round and the next: one empty and one with the transfer.
    let transfer = chain.transfer(0, 1, 1);
    let made: Vec<Vec<u8>> = (opener..opener + 2 * SEATS)
        .flat_map(|slot| {
            [
                chain.forge(slot, &[], SetHash::Round),
                chain.forge(slot, std::slice::from_ref(&transfer), SetHash::Round),
            ]
        })
        .collect();
    let blocks = chain.blocks.clone();
    let state = chain.state.clone();
    drop(chain);

    // The stall pauses the record's round; the pool's view of the release calls the slot free.
    let now = opener * BLOCK_TIME;
    assert_eq!(state.pause_at(round), Pause::Paused);
    assert_eq!(
        pause_after_tip(&base.milestones, &state, now),
        Pause::Paused
    );
    let net = Arc::new(base.released(stalling(&record)));
    assert_eq!(pause_after_tip(&net.milestones, &state, now), Pause::Free);

    // A node of the release on that chain, its clock in the record's first slot.
    let scratch = Scratch::new("fin41-pool-unplanned");
    let clock = Arc::new(ManualClock::new(at_slot(opener)));
    let node = spawn(&net, &scratch, &clock);
    let handle = node.handle();
    hand(&handle, &blocks);
    let tip = handle.status().expect("a status");
    assert_eq!(tip.height, state.height());
    // It plans no round there: its relay answers its forgers no round in that slot.
    let view = handle.committed();
    assert_eq!(view.round_for_slot(round), None);
    let (unplanned, _) = (view.unplanned_in_slot(&net.milestones, i64::from(opener)))
        .expect("the record that is not applicable");
    assert_eq!(unplanned.round, round);

    // The pool admits the transfer under the free view, and the collation offers it.
    let posted = handle
        .post_transactions_blocking(vec![Entry {
            bytes: transfer.bytes().to_vec(),
        }])
        .expect("a batch");
    assert_eq!(posted.accepted, [transfer.id()], "{:?}", posted.refused);
    let candidates = handle
        .collate_blocking(true, Vec::new())
        .expect("candidates");
    assert_eq!(candidates, [transfer.bytes().to_vec()]);

    // No block carries it: the processor refuses every block of the record's round and of the
    // next, with the transfer or without, as a block that opens a round no block can open there.
    for bytes in &made {
        let mut probe = state.clone();
        let refused = (net.process(&mut probe, bytes.clone(), LATE)).expect_err("refused");
        assert_eq!(refused.code(), Some("recovery_not_applicable"), "{refused}");
        assert_eq!(probe.height(), state.height());
    }
    // The node, handed every one of them, keeps its tip and its pool.
    clock.set(at_slot(opener + 2 * SEATS));
    hand(&handle, &made);
    assert_eq!(handle.status().expect("a status"), tip);
    assert_eq!(handle.pool_size(), 1);
    node.stop().expect("a clean stop");
}
