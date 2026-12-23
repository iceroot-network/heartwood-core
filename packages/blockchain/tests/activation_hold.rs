//! The hold of a relay's node below an activation its software does not know and the finality
//! supermajority of the seats announce (`docs/spec/wire.md`, "Announced activations"): no block
//! at or above the hold's height is applied, a branch that needs one is refused on its copy, no
//! refusal is held against a block or its sender, nothing below is taken back, and once the hold
//! lifts the same blocks are applied.
//!
//! Every chain is legal: forged by the production builders on one genesis and signed with the
//! producers' valid keys. The hold is set by the test, as the relay's record of announcements
//! sets it.

mod common;

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use common::lifted::{Rules, branch, milestones, prefix, wait_height};
use common::{Net, Scratch};
use heartwood_blockchain::fork_choice::{BranchOffer, SwitchOutcome};
use heartwood_blockchain::{
    ActivationHold, BlockProcessor, BlockSink, IncomingBlock, Node, NodeConfig, NodeParts,
    QueueLimits, Refused, Verdict,
};
use heartwood_crypto::blocks::{BlockId, decode_block};
use heartwood_kernel::ManualClock;

/// The hold the test sets: the first height not applied, 0 for none.
#[derive(Default)]
struct Below(AtomicU32);

impl ActivationHold for Below {
    fn hold_height(&self) -> Option<u32> {
        Some(self.0.load(Ordering::SeqCst)).filter(|height| *height != 0)
    }
}

/// The refusals a node's sink heard.
#[derive(Default)]
struct Heard(Mutex<Vec<Verdict>>);

impl BlockSink for Heard {
    fn refused(&self, refused: Refused<'_>) {
        self.0.lock().expect("the refusals").push(refused.verdict);
    }
}

fn start(net: &Arc<Net>, scratch: &Scratch, hold: &Arc<Below>, heard: &Arc<Heard>) -> Node {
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
    parts.sink = Arc::clone(heard) as Arc<dyn BlockSink>;
    parts.activations = Some(Arc::clone(hold) as Arc<dyn ActivationHold>);
    Node::spawn(config, parts, BlockProcessor).expect("the node starts")
}

fn give(node: &Node, blocks: &[Vec<u8>]) {
    for bytes in blocks {
        let incoming = IncomingBlock {
            bytes: bytes.clone(),
        };
        node.handle()
            .handle_incoming_block(incoming, false)
            .expect("queued");
    }
}

fn id_of(bytes: &[u8]) -> BlockId {
    decode_block(bytes, |version, _| version == 1, true)
        .expect("a block")
        .id
}

/// Wait a second of the system's time for the node to apply what it would.
fn settle() {
    std::thread::sleep(std::time::Duration::from_secs(1));
}

#[test]
fn no_block_at_or_above_the_hold_is_applied_and_none_is_held_against_anyone() {
    let scratch = Scratch::new("activation-hold-apply");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (common, state, last_own) = prefix(&net, 1..6);
    let (more, _) = branch(&net, (&state, &last_own), 6, 5, |_| true);
    let (hold, heard) = (Arc::new(Below::default()), Arc::new(Heard::default()));
    hold.0.store(9, Ordering::SeqCst);
    let node = start(&net, &scratch, &hold, &heard);
    give(&node, &common);
    give(&node, &more);
    wait_height(&node.handle(), 8);
    settle();
    let status = node.handle().status().expect("a status");
    assert_eq!(
        status.height, 8,
        "the block at the hold's height is not applied"
    );
    assert!(node.handle().held_after(8));
    assert!(!node.handle().held_after(7));
    assert!(heard.0.lock().expect("the refusals").is_empty(), "no fault");

    // The hold lifts: the same blocks are applied, and the ones below are those it kept.
    hold.0.store(0, Ordering::SeqCst);
    give(&node, &more[2..]);
    wait_height(&node.handle(), 11);
    assert_eq!(
        node.handle().status().expect("a status").id,
        id_of(&more[4])
    );
    assert!(heard.0.lock().expect("the refusals").is_empty());
    node.stop().expect("a clean stop");
}

#[test]
fn a_branch_that_needs_a_block_at_the_hold_is_refused_with_nothing_changed() {
    let scratch = Scratch::new("activation-hold-branch");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (common, state, last_own) = prefix(&net, 1..6);
    let skipped = state.round().order()[2];
    let (x, _) = branch(&net, (&state, &last_own), 6, 3, |_| true);
    let (y, _) = branch(&net, (&state, &last_own), 6, 4, |producer| {
        *producer != skipped
    });
    let (hold, heard) = (Arc::new(Below::default()), Arc::new(Heard::default()));
    let node = start(&net, &scratch, &hold, &heard);
    give(&node, &common);
    give(&node, &x[..1]);
    wait_height(&node.handle(), 7);
    hold.0.store(8, Ordering::SeqCst);
    let before = node.handle().status().expect("a status");
    let offer = BranchOffer {
        common: 6,
        parent: state.tip().id,
        ids: y.iter().map(|bytes| id_of(bytes)).collect(),
        blocks: (y.iter())
            .map(|bytes| IncomingBlock {
                bytes: bytes.clone(),
            })
            .collect(),
        received: None,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let outcome = (runtime.block_on(node.handle().offer_branch(offer))).expect("an answer");
    // Not a refusal of the branch: it ends for now, and the follower offers it again later.
    assert_eq!(
        outcome,
        SwitchOutcome::NotYet {
            verdict: Verdict::HeldForActivation,
            slot_start: None
        }
    );
    assert_eq!(node.handle().status().expect("a status"), before);
    assert!(heard.0.lock().expect("the refusals").is_empty());
    node.stop().expect("a clean stop");
}
