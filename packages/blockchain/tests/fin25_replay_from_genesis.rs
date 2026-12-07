//! A stored chain by slot with the finality fields lifted is replayed from the genesis block to the
//! state the node that built it held, at every height.
//!
//! The chain is the one of `lifted::scenario`: a validator registered and voted for in round 1 takes
//! a seat at the start of round 2, a seated validator updates its consensus key in round 2 (enacted
//! at the start of round 3), and slots are left empty, the opener of round 4 among them. A node
//! applies it in three runs, stopped and started again between them, so that its state is read back
//! from the stored records, the tally part of the chain record included. The state after every
//! block is kept.
//!
//! Then the store is cut back to each height in turn, the state records are cleared (`state
//! clear`), and the start replays the state from the genesis block over the stored blocks. The
//! replayed state (its tally, its records with the digest at that height, its journal) is the one
//! the node held at that height, and a replay of the whole chain writes the chain record the node
//! wrote.
//!
//! The blocks are the ones the production builders made; the store is cut and cleared by the
//! functions of the node's own tools. No byte is changed.

mod common;
mod lifted;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Net, Scratch};
use heartwood_blockchain::{
    BlockProcessor, ChainStore, CommitObserver, IncomingBlock, Node, NodeConfig, NodeHandle,
    NodeParts, QueueLimits, ReplayReason, RestorePath, restore, rollback,
};
use heartwood_database::ChainRead;
use heartwood_kernel::ManualClock;
use heartwood_state::State;
use heartwood_state::machine::Applied;
use heartwood_state::persist::export_records;
use lifted::Rules;

/// Every state a node held, in order: after each applied block and at each start.
#[derive(Clone)]
enum Held {
    Applied(State),
    Started(State),
}

type Log = Arc<Mutex<Vec<Held>>>;

struct Observer(Log);

impl CommitObserver for Observer {
    fn applied(&mut self, state: &State, _block: &[u8], _applied: &Applied) {
        self.0
            .lock()
            .expect("the log")
            .push(Held::Applied(state.clone()));
    }

    fn reverted(&mut self, _state: &State) {}

    fn restarted(&mut self, state: &State) {
        self.0
            .lock()
            .expect("the log")
            .push(Held::Started(state.clone()));
    }
}

fn spawn(net: &Arc<Net>, scratch: &Scratch, log: &Log) -> Node {
    let config = NodeConfig {
        rules: Rules(Arc::clone(net)),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: 256 * 1024 * 1024,
    };
    let mut parts = NodeParts::new(Arc::new(ManualClock::new(10_000_000)));
    parts.observer = Box::new(Observer(Arc::clone(log)));
    Node::spawn(config, parts, BlockProcessor).expect("the node starts")
}

fn wait_height(handle: &NodeHandle, height: u32) {
    // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
    for _ in 0..6_000 {
        if handle.status().expect("a status").height >= height {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for height {height}");
}

fn start(net: &Net, scratch: &Scratch) -> (ChainStore, heartwood_blockchain::Restored) {
    let mut store = scratch.open();
    let restored = restore(&mut store, net, &net.pinned, &net.genesis.bytes).expect("a start");
    (store, restored)
}

#[test]
fn the_state_replayed_from_the_genesis_block_is_the_state_the_node_held_at_every_height() {
    let net = Arc::new(lifted::net());
    let scenario = lifted::scenario(&net);
    let tip = 1 + scenario.blocks.len() as u32;
    let scratch = Scratch::new("fin25-replay");
    let log: Log = Arc::default();

    // The node applies the chain in three runs, a stop and a start between them.
    let cuts = [7_usize, 15, scenario.blocks.len()];
    let mut from = 0;
    for cut in cuts {
        let node = spawn(&net, &scratch, &log);
        let handle = node.handle();
        for bytes in &scenario.blocks[from..cut] {
            handle
                .handle_incoming_block(
                    IncomingBlock {
                        bytes: bytes.clone(),
                    },
                    false,
                )
                .expect("queued");
        }
        wait_height(&handle, 1 + cut as u32);
        node.stop().expect("a clean stop");
        from = cut;
    }

    // The state after each height; a start holds the state of the height it started at.
    let held = log.lock().expect("the log").clone();
    let mut states: std::collections::BTreeMap<u32, State> = std::collections::BTreeMap::new();
    let mut starts = 0;
    for event in &held {
        match event {
            Held::Applied(state) => {
                states.insert(state.height(), state.clone());
            }
            Held::Started(state) => {
                starts += 1;
                if state.height() > 1 {
                    assert_eq!(
                        Some(state),
                        states.get(&state.height()),
                        "the start at height {} reads back the state the node held",
                        state.height()
                    );
                }
            }
        }
    }
    assert_eq!(starts, 3, "a start for each run, two of them from records");
    assert_eq!(
        states.keys().copied().collect::<Vec<_>>(),
        (2..=tip).collect::<Vec<_>>(),
        "a state for every height above the genesis block"
    );
    let last = states[&tip].clone();
    let tally = last.tally().expect("a tally");
    assert!(tally.finalized_height() > 1, "finality advanced");
    assert!(
        tally.validator(&scenario.entered).is_some(),
        "the tally counts the validator that entered at a round start"
    );

    // A start from the stored records reads the same state back, the tally included.
    let stored_chain = scratch
        .open()
        .database()
        .state_records()
        .expect("records")
        .chain;
    let (_store, restored) = start(&net, &scratch);
    assert_eq!(restored.path, RestorePath::FromRecords);
    assert_eq!(restored.state, last);
    assert_eq!(restored.state.tally(), last.tally());
    assert_eq!(restored.state.journal().len() as u32, tip - 1);

    // The store is cut back to each height and the state replayed from the genesis block.
    for height in (2..=tip).rev() {
        let mut store = scratch.open();
        let mut chunk = store.begin().expect("a chunk");
        chunk.delete_blocks_above(height).expect("the cut");
        chunk.commit().expect("the cut is stored");
        rollback::clear_state(store.database_mut()).expect("the clear");
        drop(store);
        let (store, replayed) = start(&net, &scratch);
        assert_eq!(replayed.path, RestorePath::Replayed, "height {height}");
        assert_eq!(
            replayed.reason,
            Some(ReplayReason::NoState),
            "height {height}"
        );
        let held = &states[&height];
        assert_eq!(&replayed.state, held, "the replay at height {height}");
        assert_eq!(
            replayed.state.tally(),
            held.tally(),
            "the tally at height {height}"
        );
        assert_eq!(
            export_records(&replayed.state).expect("records"),
            export_records(held).expect("records"),
            "the records and the digest at height {height}"
        );
        assert_eq!(
            store.database().tip_height().expect("a tip"),
            Some(height),
            "the store ends at height {height}"
        );
        if height == tip {
            assert_eq!(
                store.database().state_records().expect("records").chain,
                stored_chain,
                "the replay writes the chain record the node wrote"
            );
        }
        // What the replay wrote is complete: the stored chain record (with the digest) is the
        // node's at this height, and a start from the replay's own records reads the same state.
        assert_eq!(
            store.database().state_records().expect("records").chain,
            export_records(held).expect("records").chain,
            "the stored chain record at height {height}"
        );
        drop(store);
        let (_again_store, again) = start(&net, &scratch);
        assert_eq!(
            again.path,
            RestorePath::FromRecords,
            "the restart at height {height}"
        );
        assert_eq!(
            &again.state, held,
            "the restart after the replay at height {height}"
        );
    }
}
