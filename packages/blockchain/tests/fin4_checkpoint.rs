//! The release checkpoint on the node (docs/finality.md section 14.1): the start judges the stored
//! chain against it after the persisted finality anchor; a block at its height with another id is
//! not written, on the node thread or on a candidate branch's copy; the node stays up; a node with
//! the checkpoint holds the same state as one without it.
//!
//! Every chain is legal: forged by the production builders on one genesis and signed with the
//! producers' valid keys; two branches of one prefix differ only by the slots their producers
//! forge in (a double sign over several slots, nothing edited after signing). Every checkpoint is
//! a plain configuration value: the height and the real id of a block of a chain of the test, or
//! of another legal chain of the same genesis.

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use common::lifted::{
    Configured, Rules, branch, changed_milestones, honest_chain, milestones, prefix, thirteen_slots,
};
use common::{Net, Scratch};
use heartwood_blockchain::finality_anchor::{self, AnchorRecord};
use heartwood_blockchain::follower::{
    BootError, Follower, FollowerOptions, FollowerParts, Network, Page, PeerBlock, Refresh, Request,
};
use heartwood_blockchain::fork_choice::{BranchOffer, SwitchOutcome};
use heartwood_blockchain::{
    BlockProcessor, BlockSink, CommitObserver, IncomingBlock, Node, NodeConfig, NodeParts,
    QueueLimits, Refused, StartError, Verdict, rollback,
};
use heartwood_crypto::blocks::{BlockId, decode_block};
use heartwood_crypto::{Checkpoint, Milestones};
use heartwood_database::{ChainRead, MilestoneEntryRow, StoredBlock};
use heartwood_kernel::ManualClock;
use heartwood_primitives::hex;
use heartwood_state::State;
use heartwood_state::digest::csd2;
use heartwood_state::machine::Applied;

/// The refusals a node's sink heard: the height and the verdict of each.
#[derive(Default)]
struct Heard(Mutex<Vec<(u32, Verdict)>>);

impl BlockSink for Heard {
    fn refused(&self, refused: Refused<'_>) {
        let height = decode_block(&refused.block.bytes, |version, _| version == 1, true)
            .map_or(0, |block| block.header.height);
        (self.0.lock().expect("the refusals")).push((height, refused.verdict));
    }
}

/// The state digest after each block the node applied, by height.
type Digests = Arc<Mutex<Vec<(u32, [u8; 32])>>>;

struct Digesting(Digests);

impl CommitObserver for Digesting {
    fn applied(&mut self, state: &State, _block: &[u8], _applied: &Applied) {
        let digest = csd2(state).expect("a digest").height_digest;
        self.0
            .lock()
            .expect("the digests")
            .push((state.height(), digest));
    }

    fn reverted(&mut self, _state: &State) {}

    fn restarted(&mut self, _state: &State) {}
}

/// What a test node is started with.
#[derive(Default)]
struct With {
    checkpoint: Option<Checkpoint>,
    anchor: bool,
    heard: Option<Arc<Heard>>,
    digests: Option<Digests>,
}

/// A node on the scratch store of `scratch`.
fn start(net: &Arc<Net>, scratch: &Scratch, with: With) -> Result<Node, StartError> {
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
    parts.checkpoint = with.checkpoint;
    if with.anchor {
        parts.anchor_path = Some(finality_anchor::path_in(&scratch.dir));
    }
    if let Some(heard) = with.heard {
        parts.sink = heard;
    }
    if let Some(digests) = with.digests {
        parts.observer = Box::new(Digesting(digests));
    }
    Node::spawn(config, parts, BlockProcessor)
}

/// Hand `blocks` to `node` and wait until its tip is at `height`.
fn feed(node: &Node, blocks: &[Vec<u8>], height: u32) {
    queue(node, blocks);
    common::lifted::wait_height(&node.handle(), height);
}

/// Hand `blocks` to `node` without waiting.
fn queue(node: &Node, blocks: &[Vec<u8>]) {
    for bytes in blocks {
        node.handle()
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            )
            .expect("queued");
    }
}

/// Wait until `heard` holds a refusal.
fn wait_refusal(heard: &Heard) {
    // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
    for _ in 0..6_000 {
        if !heard.0.lock().expect("the refusals").is_empty() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("timed out waiting for a refusal");
}

/// The id of a block's bytes.
fn id_of(bytes: &[u8]) -> BlockId {
    decode_block(bytes, |version, _| version == 1, true)
        .expect("a block")
        .id
}

/// The checkpoint at `height` naming `block_id`, final at `height` (a plain configuration value).
fn checkpoint(height: u32, block_id: BlockId) -> Checkpoint {
    Checkpoint {
        height,
        block_id,
        finalized_height: height,
    }
}

/// The network, the prefix, branch X, branch Y and the prefix's tip.
type Forked = (Arc<Net>, Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<Vec<u8>>, BlockId);

/// A prefix to height 6 (slots 1 to 5), then branch X forged in every slot from slot 6 and branch
/// Y in the slots of three of the four producers, so that their blocks at height 7 differ.
fn forked(count: usize) -> Forked {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (common, state, last_own) = prefix(&net, 1..6);
    assert_eq!(state.height(), 6);
    let skipped = state.round().order()[2];
    let (x, _) = branch(&net, (&state, &last_own), 6, count, |_| true);
    let (y, _) = branch(&net, (&state, &last_own), 6, count, |producer| {
        *producer != skipped
    });
    assert_ne!(id_of(&x[0]), id_of(&y[0]));
    (net, common, x, y, state.tip().id)
}

/// A store that holds the prefix and `blocks` above it, written by a node without a checkpoint.
fn stored(net: &Arc<Net>, scratch: &Scratch, chain: &[Vec<u8>], height: u32) {
    let node = start(net, scratch, With::default()).expect("the node starts");
    feed(&node, chain, height);
    node.stop().expect("a clean stop");
}

#[test]
fn a_restart_with_a_matching_checkpoint_starts() {
    let scratch = Scratch::new("checkpoint-match");
    let (net, common, x, _, _) = forked(5);
    stored(&net, &scratch, &[common, x.clone()].concat(), 11);
    let node = start(
        &net,
        &scratch,
        With {
            checkpoint: Some(checkpoint(8, id_of(&x[1]))),
            ..With::default()
        },
    )
    .expect("the node starts");
    assert_eq!(node.handle().status().expect("a status").height, 11);
    node.stop().expect("a clean stop");
}

#[test]
fn a_restart_whose_stored_block_differs_stops_and_names_the_height() {
    let scratch = Scratch::new("checkpoint-differs");
    let (net, common, x, y, _) = forked(5);
    stored(&net, &scratch, &[common, y.clone()].concat(), 11);
    // The checkpoint names branch X's block at height 8; the store holds Y's, and its tip is 11.
    let (x_id, y_id) = (id_of(&x[1]), id_of(&y[1]));
    let refused = start(
        &net,
        &scratch,
        With {
            checkpoint: Some(checkpoint(8, x_id)),
            ..With::default()
        },
    )
    .expect_err("the start stops");
    assert_eq!(
        refused,
        StartError::CheckpointMismatch {
            height: 8,
            stored: hex::encode(y_id.as_bytes()),
            expected: hex::encode(x_id.as_bytes()),
        }
    );
    assert_eq!(
        refused.to_string(),
        "the stored chain differs from the release checkpoint at height 8: the start stops. Roll back below height 8 (`heartwood snapshot rollback --height 8`) or resync: move <data>/database aside and start again"
    );
    assert_eq!(
        heartwood_blockchain::checkpoint::differs(8, &y_id, &x_id),
        format!(
            "checkpoint: the stored block at height 8 is {}, the release checkpoint names {}; resync from a trusted source",
            hex::encode(y_id.as_bytes()),
            hex::encode(x_id.as_bytes())
        )
    );
}

#[test]
fn a_restart_at_a_tip_equal_to_the_checkpoint_height_with_another_id_stops() {
    let scratch = Scratch::new("checkpoint-at-tip");
    let (net, common, x, y, _) = forked(5);
    stored(&net, &scratch, &[common, y[..2].to_vec()].concat(), 8);
    let refused = start(
        &net,
        &scratch,
        With {
            checkpoint: Some(checkpoint(8, id_of(&x[1]))),
            ..With::default()
        },
    )
    .expect_err("the start stops");
    assert!(matches!(
        refused,
        StartError::CheckpointMismatch { height: 8, .. }
    ));
}

#[test]
fn a_checkpoint_above_the_tip_is_not_reached() {
    let scratch = Scratch::new("checkpoint-above");
    let (net, common, x, _, _) = forked(5);
    stored(&net, &scratch, &[common, x[..1].to_vec()].concat(), 7);
    // The checkpoint names branch X's block at height 9: the stored chain ends at 7.
    let node = start(
        &net,
        &scratch,
        With {
            checkpoint: Some(checkpoint(9, id_of(&x[2]))),
            ..With::default()
        },
    )
    .expect("the node starts");
    assert_eq!(node.handle().status().expect("a status").height, 7);
    // The chain then reaches it with the checkpoint's block.
    feed(&node, &x[1..], 11);
    node.stop().expect("a clean stop");
}

#[test]
fn a_block_at_the_checkpoint_height_with_another_id_is_not_written() {
    let scratch = Scratch::new("checkpoint-other-id");
    let (net, common, x, y, _) = forked(5);
    stored(&net, &scratch, &common, 6);
    let heard = Arc::new(Heard::default());
    let node = start(
        &net,
        &scratch,
        With {
            checkpoint: Some(checkpoint(7, id_of(&x[0]))),
            heard: Some(Arc::clone(&heard)),
            ..With::default()
        },
    )
    .expect("the node starts");
    let before = node.handle().status().expect("a status");
    // Branch Y's block at height 7: a legal block of the same slot's producers, not the
    // checkpoint's.
    queue(&node, &y[..1]);
    wait_refusal(&heard);
    assert_eq!(
        *heard.0.lock().expect("the refusals"),
        vec![(7, Verdict::ConflictsWithFinality)]
    );
    // Nothing was written: the node stays at its tip and goes on with branch X.
    assert_eq!(node.handle().status().expect("a status"), before);
    feed(&node, &x, 11);
    node.stop().expect("a clean stop");
    // The stored chain holds the checkpoint's block: the next start passes.
    let node = start(
        &net,
        &scratch,
        With {
            checkpoint: Some(checkpoint(7, id_of(&x[0]))),
            ..With::default()
        },
    )
    .expect("the node starts");
    node.stop().expect("a clean stop");
}

#[test]
fn a_branch_with_another_block_at_the_height_is_refused_before_any_revert() {
    let scratch = Scratch::new("checkpoint-copy");
    let (net, common, x, y, parent) = forked(4);
    stored(&net, &scratch, &[common, x[..1].to_vec()].concat(), 7);
    // The checkpoint is branch X's block at height 8; the node holds X's block at height 7.
    let node = start(
        &net,
        &scratch,
        With {
            checkpoint: Some(checkpoint(8, id_of(&x[1]))),
            ..With::default()
        },
    )
    .expect("the node starts");
    let before = node.handle().status().expect("a status");
    // Branch Y from height 7: its block at height 8 is not the checkpoint's.
    let offer = BranchOffer {
        common: 6,
        parent,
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
    assert_eq!(
        outcome,
        SwitchOutcome::Refused {
            verdict: Verdict::ConflictsWithFinality,
            code: None
        }
    );
    assert_eq!(node.handle().status().expect("a status"), before);
    node.stop().expect("a clean stop");
}

#[test]
fn a_synced_node_and_a_node_without_the_checkpoint_hold_the_same_digest_at_every_height() {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, state) = honest_chain(&net, thirteen_slots());
    let tip = state.height();
    let mut seen = Vec::new();
    for with_checkpoint in [false, true] {
        let scratch = Scratch::new(if with_checkpoint {
            "checkpoint-digest-with"
        } else {
            "checkpoint-digest-without"
        });
        let digests = Digests::default();
        let node = start(
            &net,
            &scratch,
            With {
                checkpoint: with_checkpoint.then(|| checkpoint(9, id_of(&blocks[7]))),
                digests: Some(Arc::clone(&digests)),
                ..With::default()
            },
        )
        .expect("the node starts");
        feed(&node, &blocks, tip);
        node.stop().expect("a clean stop");
        let digests = digests.lock().expect("the digests").clone();
        // One apply per block above genesis: the checkpoint skips nothing and imports nothing.
        let heights: Vec<u32> = digests.iter().map(|(height, _)| *height).collect();
        assert_eq!(heights, (2..=tip).collect::<Vec<u32>>());
        seen.push(digests);
    }
    assert_eq!(seen[0], seen[1]);
}

#[test]
fn the_anchor_and_the_checkpoint_at_one_start_each_judge_the_stored_chain() {
    let scratch = Scratch::new("checkpoint-and-anchor");
    let (net, common, x, y, _) = forked(5);
    stored(&net, &scratch, &[common, y.clone()].concat(), 11);
    let file = finality_anchor::path_in(&scratch.dir);
    let record = |height: u32, block_id: BlockId| AnchorRecord {
        chain_id: net.chain_scope.chain.chain_id,
        genesis_hash: net.pinned.genesis_hash,
        height,
        block_id,
    };
    let with = |checkpoint_at: Checkpoint| With {
        checkpoint: Some(checkpoint_at),
        anchor: true,
        ..With::default()
    };
    // Both agree with the stored chain (Y): the start passes.
    finality_anchor::write(&file, &record(7, id_of(&y[0]))).expect("written");
    let node = start(&net, &scratch, with(checkpoint(9, id_of(&y[2])))).expect("the node starts");
    node.stop().expect("a clean stop");
    // The anchor agrees and the checkpoint names branch X: the checkpoint stops the start.
    let refused = start(&net, &scratch, with(checkpoint(9, id_of(&x[2])))).expect_err("stops");
    assert!(matches!(
        refused,
        StartError::CheckpointMismatch { height: 9, .. }
    ));
    // The anchor names branch X and the checkpoint agrees with the store: the anchor's judgement
    // comes first and stops the start.
    finality_anchor::write(&file, &record(7, id_of(&x[0]))).expect("written");
    let refused = start(&net, &scratch, with(checkpoint(9, id_of(&y[2])))).expect_err("stops");
    assert!(matches!(refused, StartError::AnchorBlock { height: 7, .. }));
}

/// Two branches of one prefix, longer than [`forked`]'s: the prefix to height 6, X (every slot)
/// and Y (three of the four producers) from height 7, `count` blocks each. The network, the
/// chain of X (the prefix and X: `x_chain[n]` is at height `n + 2`), the chain of Y, and the
/// finalized height of the tally after each block of X (`x_finalized[n]` at height `n + 2`).
struct Long {
    net: Arc<Net>,
    x_chain: Vec<Vec<u8>>,
    y_chain: Vec<Vec<u8>>,
    x_finalized: Vec<u32>,
}

fn long_fork(count: usize) -> Long {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (common, state, last_own) = prefix(&net, 1..6);
    let skipped = state.round().order()[2];
    let (x, _) = branch(&net, (&state, &last_own), 6, count, |_| true);
    let (y, _) = branch(&net, (&state, &last_own), 6, count, |producer| {
        *producer != skipped
    });
    let x_chain = [common.clone(), x].concat();
    let mut state = net.genesis_state();
    let x_finalized = (x_chain.iter())
        .map(|bytes| {
            net.process(&mut state, bytes.clone(), common::LATE)
                .expect("a valid block");
            state.tally().expect("a tally").finalized_height()
        })
        .collect();
    Long {
        net,
        x_chain,
        y_chain: [common, y].concat(),
        x_finalized,
    }
}

/// The links of the blocks of `chain` (`chain[n]` at height `n + 2`) from `from` to `to`.
fn links(
    chain: &[Vec<u8>],
    from: u32,
    to: u32,
) -> Vec<heartwood_blockchain::checkpoint::ProbeLink> {
    let index = |height: u32| usize::try_from(height - 2).expect("an index");
    chain[index(from)..=index(to)]
        .iter()
        .map(|bytes| heartwood_blockchain::checkpoint::ProbeLink::of(bytes).expect("a link"))
        .collect()
}

/// A node holding the first `held` blocks of X, started with the checkpoint `release`; its tip
/// and its local finalized height.
fn holding(long: &Long, scratch: &Scratch, held: usize, release: Checkpoint) -> (Node, u32, u32) {
    let tip = u32::try_from(held).expect("a height") + 1;
    stored(&long.net, scratch, &long.x_chain[..held], tip);
    let node = start(
        &long.net,
        scratch,
        With {
            checkpoint: Some(release),
            ..With::default()
        },
    )
    .expect("the node starts");
    let committed = node.handle().committed();
    let floor = committed
        .finality
        .as_ref()
        .expect("a tally")
        .finalized_height;
    (node, tip, floor)
}

/// The number of X's blocks a node holds whose finalized height is at least `at_least` and below
/// `below`, with at least one block of X above the prefix.
fn held_with_floor(long: &Long, at_least: u32, below: u32) -> usize {
    (6..=long.x_finalized.len())
        .find(|held| (at_least..below).contains(&long.x_finalized[held - 1]))
        .expect("a length of X with that finalized height")
}

/// The checkpoint at the height above `tip`, on Y.
fn on_y(long: &Long, tip: u32) -> Checkpoint {
    let at = tip + 1;
    let index = usize::try_from(at - 2).expect("an index");
    checkpoint(at, id_of(&long.y_chain[index]))
}

#[test]
fn a_probe_answer_that_does_not_reach_the_checkpoint_changes_nothing() {
    let scratch = Scratch::new("checkpoint-probe-short");
    let long = long_fork(30);
    let held = held_with_floor(&long, 7, u32::MAX);
    let tip = u32::try_from(held).expect("a height") + 1;
    let (node, tip_seen, floor) = holding(&long, &scratch, held, on_y(&long, tip));
    assert_eq!(tip_seen, tip);
    let before = node.handle().status().expect("a status");
    // An honest page of the node's own chain from its floor to its tip: it does not reach the
    // checkpoint.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let verdict = runtime.block_on(node.handle().checkpoint_probe(links(
        &long.x_chain,
        floor,
        tip,
    )));
    assert_eq!(
        verdict,
        Ok(heartwood_blockchain::checkpoint::ProbeVerdict::NotLinked)
    );
    // The checkpoint's block alone: it reaches the checkpoint but starts above the floor.
    let verdict = runtime.block_on(node.handle().checkpoint_probe(links(
        &long.y_chain,
        tip + 1,
        tip + 1,
    )));
    assert_eq!(
        verdict,
        Ok(heartwood_blockchain::checkpoint::ProbeVerdict::NotLinked)
    );
    assert_eq!(node.handle().status().expect("a status"), before);
    node.stop().expect("a clean stop");
}

#[test]
fn an_unreachable_checkpoint_stops_the_node_and_names_the_height() {
    let scratch = Scratch::new("checkpoint-unreachable");
    let long = long_fork(30);
    // The node finalized on X above height 7, where X and Y part; the checkpoint is Y's block
    // above the node's tip.
    let held = held_with_floor(&long, 7, u32::MAX);
    let tip = u32::try_from(held).expect("a height") + 1;
    let release = on_y(&long, tip);
    let (node, _, floor) = holding(&long, &scratch, held, release);
    assert!(floor >= 7);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let answer = runtime.block_on(node.handle().checkpoint_probe(links(
        &long.y_chain,
        floor,
        release.height,
    )));
    assert!(matches!(
        answer,
        Err(heartwood_blockchain::NodeError::Stopped(_))
    ));
    assert_eq!(
        node.join(),
        Err(heartwood_blockchain::NodeFatal::CheckpointUnreachable {
            height: release.height,
            floor
        })
    );
}

#[test]
fn a_checkpoint_branch_that_forks_above_the_floor_does_not_stop_the_node() {
    let scratch = Scratch::new("checkpoint-above-floor");
    let long = long_fork(30);
    // The node holds X past height 7 with a finalized height below 7: X and Y part above it.
    let held = held_with_floor(&long, 2, 7);
    let tip = u32::try_from(held).expect("a height") + 1;
    assert!(tip >= 7);
    let release = on_y(&long, tip);
    let (node, _, floor) = holding(&long, &scratch, held, release);
    assert!((2..7).contains(&floor));
    let before = node.handle().status().expect("a status");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let verdict = runtime.block_on(node.handle().checkpoint_probe(links(
        &long.y_chain,
        floor,
        release.height,
    )));
    assert_eq!(
        verdict,
        Ok(heartwood_blockchain::checkpoint::ProbeVerdict::Above)
    );
    assert_eq!(node.handle().status().expect("a status"), before);
    node.stop().expect("a clean stop");
}

/// A node holding the first `held` blocks of X with the persisted finality anchor written by the
/// production writer at X's block at height 7, where X and Y part, started with the checkpoint
/// `release`: the anchor seeds the node's floor at 7, above the tally's finalized height, which
/// is returned with the node.
fn anchored(long: &Long, scratch: &Scratch, held: usize, release: Checkpoint) -> (Node, u32) {
    let tip = u32::try_from(held).expect("a height") + 1;
    assert!(tip >= 7);
    stored(&long.net, scratch, &long.x_chain[..held], tip);
    let record = AnchorRecord {
        chain_id: long.net.chain_scope.chain.chain_id,
        genesis_hash: long.net.pinned.genesis_hash,
        height: 7,
        block_id: id_of(&long.x_chain[5]),
    };
    finality_anchor::write(&finality_anchor::path_in(&scratch.dir), &record).expect("written");
    let node = start(
        &long.net,
        scratch,
        With {
            checkpoint: Some(release),
            anchor: true,
            ..With::default()
        },
    )
    .expect("the node starts");
    let committed = node.handle().committed();
    let tally = (committed.finality.as_ref()).map_or(0, |tally| tally.finalized_height);
    (node, tally)
}

#[test]
fn a_probe_answer_from_below_an_anchor_held_floor_is_judged_at_the_floor() {
    let scratch = Scratch::new("checkpoint-anchor-floor");
    let long = long_fork(30);
    // The tally finalizes below 7, the anchor holds X's block at 7; the checkpoint is Y's block
    // above the tip, so the checkpoint's chain does not hold the node's block at its floor.
    let held = held_with_floor(&long, 2, 7);
    let tip = u32::try_from(held).expect("a height") + 1;
    let release = on_y(&long, tip);
    let (node, tally) = anchored(&long, &scratch, held, release);
    assert!((2..7).contains(&tally));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    // Y's honest links from the tally's height: they hold the node's block there, not at 7.
    let answer = runtime.block_on(node.handle().checkpoint_probe(links(
        &long.y_chain,
        tally,
        release.height,
    )));
    assert!(matches!(
        answer,
        Err(heartwood_blockchain::NodeError::Stopped(_))
    ));
    assert_eq!(
        node.join(),
        Err(heartwood_blockchain::NodeFatal::CheckpointUnreachable {
            height: release.height,
            floor: 7
        })
    );
}

/// Peers that serve one chain (`chain[n]` at height `n + 2`) to a download and to a page fetch,
/// and record the pages asked.
struct Served {
    chain: Vec<Vec<u8>>,
    pages: Mutex<Vec<(IpAddr, u32, u32)>>,
}

/// The peer that serves the chain.
fn peer() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 7))
}

fn peer_block(bytes: &[u8]) -> PeerBlock {
    let decoded = decode_block(bytes, |version, _| version == 1, true).expect("a block");
    PeerBlock {
        bytes: bytes.to_vec(),
        id: decoded.id,
        previous: BlockId::from_bytes(decoded.header.previous_block),
        height: decoded.header.height,
        timestamp: decoded.header.timestamp,
        ip: peer(),
    }
}

/// The blocks of `chain` after height `after`, at most `limit`.
fn after(chain: &[Vec<u8>], after: u32, limit: usize) -> Vec<PeerBlock> {
    let start = usize::try_from(after.saturating_sub(1)).expect("an index");
    chain
        .iter()
        .skip(start)
        .take(limit)
        .map(|b| peer_block(b))
        .collect()
}

struct ServedNet(Arc<Served>);

impl Network for ServedNet {
    async fn boot(&self) -> Result<(), BootError> {
        Ok(())
    }

    async fn refresh(&self, _what: Refresh) {}

    async fn download(&self, from: u32, _request: Request) -> Vec<PeerBlock> {
        after(&self.0.chain, from, 50)
    }

    fn network_height(&self) -> u32 {
        u32::try_from(self.0.chain.len()).expect("a height") + 1
    }

    fn has_minimum_peers(&self) -> bool {
        true
    }

    async fn fetch_page(&self, peer: IpAddr, after_height: u32, limit: u32) -> Page {
        self.0
            .pages
            .lock()
            .expect("the pages")
            .push((peer, after_height, limit));
        let limit = usize::try_from(limit).expect("a limit");
        Page::Blocks(after(&self.0.chain, after_height, limit))
    }

    async fn broadcast(&self, _block: Arc<StoredBlock>) {}

    fn synced(&self) {}
}

/// Run a follower over `node` whose peers serve `chain` until `done` holds of the pages asked or
/// the follower ends; answers the peers.
fn follow(
    node: &Node,
    chain: &[Vec<u8>],
    done: impl Fn(&[(IpAddr, u32, u32)]) -> bool,
) -> Arc<Served> {
    let served = Arc::new(Served {
        chain: chain.to_vec(),
        pages: Mutex::new(Vec::new()),
    });
    let net = &node.handle();
    let mut options =
        FollowerOptions::new(&common::lifted::milestones(true), 0, QueueLimits::default());
    options.timing.no_block_wait = std::time::Duration::from_millis(20);
    let (follower, handle) = Follower::new(FollowerParts {
        network: ServedNet(Arc::clone(&served)),
        handoff: net.clone(),
        node: net.clone(),
        clock: Arc::new(ManualClock::new(10_000_000)),
        options,
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        let task = tokio::spawn(follower.run());
        // Sixty seconds, in steps of ten milliseconds.
        for _ in 0..6_000 {
            if done(&served.pages.lock().expect("the pages")) || task.is_finished() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        handle.stop();
        let _ = task.await.expect("the follower's task");
    });
    served
}

#[test]
fn the_follower_offered_the_checkpoint_on_another_parent_probes_from_the_floor_and_the_node_stops()
{
    let scratch = Scratch::new("checkpoint-follower-stop");
    let long = long_fork(30);
    let held = held_with_floor(&long, 7, u32::MAX);
    let tip = u32::try_from(held).expect("a height") + 1;
    let release = on_y(&long, tip);
    let (node, _, floor) = holding(&long, &scratch, held, release);
    let fatal = node.fatal();
    let served = follow(&node, &long.y_chain, |_| fatal.borrow().is_some());
    // The pages were asked of the peer that served the checkpoint's block, from the floor.
    let pages = served.pages.lock().expect("the pages").clone();
    assert_eq!(
        pages.first().map(|(ip, at, _)| (*ip, *at)),
        Some((peer(), floor - 1))
    );
    // The node stopped on its own (read before the join, which waits for a node that runs).
    let unreachable = heartwood_blockchain::NodeFatal::CheckpointUnreachable {
        height: release.height,
        floor,
    };
    assert_eq!(fatal.borrow().clone(), Some(unreachable.clone()));
    assert_eq!(node.join(), Err(unreachable));
}

#[test]
fn the_follower_s_probe_of_a_checkpoint_chain_that_holds_the_floor_does_not_stop_the_node() {
    let scratch = Scratch::new("checkpoint-follower-above");
    let long = long_fork(30);
    let held = held_with_floor(&long, 2, 7);
    let tip = u32::try_from(held).expect("a height") + 1;
    let release = on_y(&long, tip);
    let (node, _, floor) = holding(&long, &scratch, held, release);
    let asked = |pages: &[(IpAddr, u32, u32)]| {
        pages
            .iter()
            .any(|(_, at, limit)| at + limit >= release.height)
    };
    let served = follow(&node, &long.y_chain, asked);
    let pages = served.pages.lock().expect("the pages").clone();
    assert_eq!(
        pages.first().map(|(ip, at, _)| (*ip, *at)),
        Some((peer(), floor - 1))
    );
    // The node judged the answer: its finalized block is on the checkpoint's chain, so it stays up.
    assert!(node.fatal().borrow().is_none());
    node.stop().expect("a clean stop");
}

#[test]
fn the_follower_probes_from_an_anchor_held_floor_and_the_node_stops() {
    let scratch = Scratch::new("checkpoint-follower-anchor");
    let long = long_fork(30);
    let held = held_with_floor(&long, 2, 7);
    let tip = u32::try_from(held).expect("a height") + 1;
    let release = on_y(&long, tip);
    let (node, tally) = anchored(&long, &scratch, held, release);
    assert!(tally < 7);
    assert_eq!(node.handle().floor(), 7);
    let fatal = node.fatal();
    let served = follow(&node, &long.y_chain, |_| fatal.borrow().is_some());
    // The pages were asked from the node's floor, the anchor's height, not the tally's.
    let pages = served.pages.lock().expect("the pages").clone();
    assert_eq!(
        pages.first().map(|(ip, at, _)| (*ip, *at)),
        Some((peer(), 6))
    );
    let unreachable = heartwood_blockchain::NodeFatal::CheckpointUnreachable {
        height: release.height,
        floor: 7,
    };
    assert_eq!(fatal.borrow().clone(), Some(unreachable.clone()));
    assert_eq!(node.join(), Err(unreachable));
}

/// The judge's bound on the answer's first height: an honest answer of the checkpoint's chain
/// that starts one above the local finalized height counts for nothing.
#[test]
fn a_probe_answer_starting_one_above_the_floor_changes_nothing() {
    let scratch = Scratch::new("checkpoint-probe-one-above");
    let long = long_fork(30);
    let held = held_with_floor(&long, 2, 7);
    let tip = u32::try_from(held).expect("a height") + 1;
    let release = on_y(&long, tip);
    let (node, _, floor) = holding(&long, &scratch, held, release);
    let before = node.handle().status().expect("a status");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let verdict = runtime.block_on(node.handle().checkpoint_probe(links(
        &long.y_chain,
        floor + 1,
        release.height,
    )));
    assert_eq!(
        verdict,
        Ok(heartwood_blockchain::checkpoint::ProbeVerdict::NotLinked)
    );
    assert_eq!(node.handle().status().expect("a status"), before);
    node.stop().expect("a clean stop");
}

/// A branch across the checkpoint's height that carries the checkpoint's block is taken: the
/// copy's guard judges the block at the checkpoint's height only.
#[test]
fn a_branch_that_carries_the_checkpoint_block_is_taken() {
    let scratch = Scratch::new("checkpoint-copy-takes");
    let (net, common, x, y, parent) = forked(4);
    stored(&net, &scratch, &[common, y[..1].to_vec()].concat(), 7);
    let node = start(
        &net,
        &scratch,
        With {
            checkpoint: Some(checkpoint(8, id_of(&x[1]))),
            ..With::default()
        },
    )
    .expect("the node starts");
    let offer = BranchOffer {
        common: 6,
        parent,
        ids: x.iter().map(|bytes| id_of(bytes)).collect(),
        blocks: (x.iter())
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
    assert_eq!(
        outcome,
        SwitchOutcome::Applied {
            removed: 1,
            holds_last: true
        }
    );
    assert_eq!(node.handle().status().expect("a status").height, 10);
    node.stop().expect("a clean stop");
}

/// Peers that serve one chain; each download comes from the next peer of `ips` in turn.
struct Rotating {
    chain: Vec<Vec<u8>>,
    ips: Vec<IpAddr>,
    turn: Mutex<usize>,
    pages: Mutex<Vec<(IpAddr, u32, u32)>>,
}

struct RotatingNet(Arc<Rotating>);

impl Network for RotatingNet {
    async fn boot(&self) -> Result<(), BootError> {
        Ok(())
    }

    async fn refresh(&self, _what: Refresh) {}

    async fn download(&self, from: u32, _request: Request) -> Vec<PeerBlock> {
        let ip = {
            let mut turn = self.0.turn.lock().expect("the turn");
            *turn += 1;
            self.0.ips[*turn % self.0.ips.len()]
        };
        (after(&self.0.chain, from, 50).into_iter())
            .map(|block| PeerBlock { ip, ..block })
            .collect()
    }

    fn network_height(&self) -> u32 {
        u32::try_from(self.0.chain.len()).expect("a height") + 1
    }

    fn has_minimum_peers(&self) -> bool {
        true
    }

    async fn fetch_page(&self, peer: IpAddr, after_height: u32, limit: u32) -> Page {
        self.0
            .pages
            .lock()
            .expect("the pages")
            .push((peer, after_height, limit));
        let limit = usize::try_from(limit).expect("a limit");
        Page::Blocks(
            (after(&self.0.chain, after_height, limit).into_iter())
                .map(|block| PeerBlock { ip: peer, ..block })
                .collect(),
        )
    }

    async fn broadcast(&self, _block: Arc<StoredBlock>) {}

    fn synced(&self) {}
}

/// Run a follower over `node` for `millis` milliseconds with peers `ips` that serve `chain`, each
/// download from the next of them; the peers of the probes asked (pages after `floor` less one).
fn probes_in(
    node: &Node,
    chain: &[Vec<u8>],
    ips: Vec<IpAddr>,
    floor: u32,
    millis: u64,
) -> Vec<IpAddr> {
    let served = Arc::new(Rotating {
        chain: chain.to_vec(),
        ips,
        turn: Mutex::new(0),
        pages: Mutex::new(Vec::new()),
    });
    let net = &node.handle();
    let mut options =
        FollowerOptions::new(&common::lifted::milestones(true), 0, QueueLimits::default());
    options.timing.no_block_wait = std::time::Duration::from_millis(20);
    let (follower, handle) = Follower::new(FollowerParts {
        network: RotatingNet(Arc::clone(&served)),
        handoff: net.clone(),
        node: net.clone(),
        clock: Arc::new(ManualClock::new(10_000_000)),
        options,
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        let task = tokio::spawn(follower.run());
        tokio::time::sleep(std::time::Duration::from_millis(millis)).await;
        handle.stop();
        let _ = task.await.expect("the follower's task");
    });
    let pages = served.pages.lock().expect("the pages").clone();
    (pages.iter())
        .filter(|(_, at, _)| *at == floor - 1)
        .map(|(ip, _, _)| *ip)
        .collect()
}

/// One probe is asked of each peer at a local finalized height, however often the peers serve
/// the checkpoint's block in turn.
#[test]
fn a_probe_is_asked_once_of_each_peer_at_a_floor() {
    let long = long_fork(30);
    let held = held_with_floor(&long, 2, 7);
    let tip = u32::try_from(held).expect("a height") + 1;
    let release = on_y(&long, tip);
    let other = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 8));
    let one = {
        let scratch = Scratch::new("checkpoint-probe-memo-one");
        let (node, _, floor) = holding(&long, &scratch, held, release);
        let probes = probes_in(&node, &long.y_chain, vec![peer()], floor, 3_000);
        node.stop().expect("a clean stop");
        probes
    };
    assert_eq!(one, vec![peer()]);
    let mut two = {
        let scratch = Scratch::new("checkpoint-probe-memo-two");
        let (node, _, floor) = holding(&long, &scratch, held, release);
        let probes = probes_in(&node, &long.y_chain, vec![peer(), other], floor, 3_000);
        node.stop().expect("a clean stop");
        probes
    };
    two.sort();
    assert_eq!(two, vec![peer(), other]);
}

/// The floor the node publishes to the follower follows its commits: the tally's finalized height
/// once the chain is applied, from the genesis block's height at the start.
#[test]
fn the_published_floor_follows_the_commits() {
    let scratch = Scratch::new("checkpoint-floor-follows");
    let long = long_fork(30);
    let held = held_with_floor(&long, 2, 7);
    let tip = u32::try_from(held).expect("a height") + 1;
    let node = start(&long.net, &scratch, With::default()).expect("the node starts");
    assert_eq!(node.handle().floor(), 1);
    feed(&node, &long.x_chain[..held], tip);
    let committed = node.handle().committed();
    let tally = (committed.finality.as_ref()).map_or(0, |tally| tally.finalized_height);
    assert!(tally >= 2);
    assert_eq!(node.handle().floor(), tally);
    node.stop().expect("a clean stop");
}

/// A node on the store of `scratch` with the release checkpoint `checkpoint`, whose configuration
/// holds `milestones` instead of the ones `net` was forged under.
fn start_configured(
    net: &Arc<Net>,
    scratch: &Scratch,
    checkpoint: Option<Checkpoint>,
    milestones: Milestones,
) -> Result<Node, StartError> {
    let config = NodeConfig {
        rules: Configured {
            net: Arc::clone(net),
            milestones,
        },
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: 256 * 1024 * 1024,
    };
    let mut parts = NodeParts::new(Arc::new(ManualClock::new(10_000_000)));
    parts.checkpoint = checkpoint;
    Node::spawn(config, parts, BlockProcessor)
}

/// The applied milestone entries of the store on `scratch`.
fn entries(scratch: &Scratch) -> Vec<MilestoneEntryRow> {
    scratch
        .open()
        .database()
        .milestone_entries()
        .expect("the entries")
}

/// A node that joined with the release checkpoint (it synced the chain while holding it) and a node
/// whose saved states `state clear` deleted start by the same comparison of the applied milestone
/// entries: a changed entry at or below the tip (the first entry, or one added at height 3) refuses
/// both starts with that height, with or without the checkpoint, and no start adopts it; with the
/// unchanged file both start (the cleared one replays). A checkpoint that names another block at
/// its height stays fatal on both stores and names the height.
#[test]
fn a_node_that_joined_with_the_checkpoint_and_one_after_state_clear_compare_the_entries_alike() {
    let (net, common, x, y, _) = forked(5);
    let chain = [common, x.clone()].concat();
    let matching = checkpoint(8, id_of(&x[1]));
    let other = checkpoint(8, id_of(&y[1]));
    // The node that joined with the release checkpoint syncs the chain through it.
    let joined = Scratch::new("checkpoint-entries-joined");
    let node = start(
        &net,
        &joined,
        With {
            checkpoint: Some(matching),
            ..With::default()
        },
    )
    .expect("the node starts");
    feed(&node, &chain, 11);
    node.stop().expect("a clean stop");
    // The other node synced without it, and its saved states were cleared by `state clear`'s store
    // step.
    let cleared = Scratch::new("checkpoint-entries-cleared");
    stored(&net, &cleared, &chain, 11);
    let mut store = cleared.open();
    rollback::clear_state(store.database_mut()).expect("the clear");
    drop(store);
    let applied = entries(&joined);
    assert_eq!(entries(&cleared), applied);
    assert_eq!(
        applied.iter().map(|entry| entry.height).collect::<Vec<_>>(),
        [1]
    );

    for (at_3, height) in [(false, 1), (true, 3)] {
        for scratch in [&joined, &cleared] {
            for held in [None, Some(matching), Some(other)] {
                let refused =
                    match start_configured(&net, scratch, held, changed_milestones(true, at_3)) {
                        Err(refused) => refused,
                        Ok(node) => panic!("started ({:?})", node.restore_path()),
                    };
                assert_eq!(refused, StartError::Milestones { height });
                assert!(
                    refused
                        .to_string()
                        .contains(&format!("the milestone entry at height {height} ")),
                    "{refused}"
                );
                assert_eq!(
                    entries(scratch),
                    applied,
                    "the changed entry is not adopted"
                );
            }
        }
    }
    // The cleared store still holds no state records: every refused start wrote nothing.
    assert!(
        (cleared
            .open()
            .database()
            .state_records()
            .expect("read")
            .chain)
            .is_empty()
    );

    // The checkpoint that names Y's block at height 8 stays fatal on both stores, named.
    for scratch in [&joined, &cleared] {
        let with = With {
            checkpoint: Some(other),
            ..With::default()
        };
        let refused = match start(&net, scratch, with) {
            Err(refused) => refused,
            Ok(node) => panic!("started ({:?})", node.restore_path()),
        };
        assert_eq!(
            refused,
            StartError::CheckpointMismatch {
                height: 8,
                stored: hex::encode(id_of(&x[1]).as_bytes()),
                expected: hex::encode(id_of(&y[1]).as_bytes()),
            }
        );
        assert!(refused.to_string().contains("at height 8"), "{refused}");
    }

    // The unchanged file and the matching checkpoint: both start at the tip, and the entries stay.
    for scratch in [&joined, &cleared] {
        let node = start(
            &net,
            scratch,
            With {
                checkpoint: Some(matching),
                ..With::default()
            },
        )
        .expect("the node starts");
        assert_eq!(node.handle().status().expect("a status").height, 11);
        node.stop().expect("a clean stop");
        assert_eq!(entries(scratch), applied);
    }
}

/// A relay that holds the release checkpoint from its first start (a node joining with it) and
/// syncs the checkpoint's chain one block a job: no file is written before the first commit that
/// raises the local finalized height above the genesis block, and that commit writes it; after
/// every commit the file holds the floor the node publishes, with the id of X's block there; it
/// never goes down, and once the floor has reached the checkpoint's height it is never below it.
/// A write that fails leaves the published floor above the file and the marker; the next commit
/// writes the file at the published floor and removes the marker. A restart with the checkpoint
/// publishes the file's height as its floor and writes nothing.
#[test]
fn a_relay_joining_with_the_checkpoint_writes_its_anchor_at_the_floor_it_publishes() {
    let scratch = Scratch::new("checkpoint-anchor-publish");
    let long = long_fork(24);
    let index = |height: u32| usize::try_from(height - 2).expect("an index");
    let at = 10;
    let release = checkpoint(at, id_of(&long.x_chain[index(at)]));
    let with = || With {
        checkpoint: Some(release),
        anchor: true,
        ..With::default()
    };
    let (chain_id, genesis) = (
        long.net.chain_scope.chain.chain_id,
        long.net.pinned.genesis_hash,
    );
    let file = finality_anchor::path_in(&scratch.dir);
    let owed = finality_anchor::owed_in(&scratch.dir);
    let read = || finality_anchor::read(&file, chain_id, &genesis).expect("a file that reads");
    let on_x = |height: u32| AnchorRecord {
        chain_id,
        genesis_hash: genesis,
        height,
        block_id: id_of(&long.x_chain[index(height)]),
    };
    let node = start(&long.net, &scratch, with()).expect("the node starts");
    assert_eq!(read(), None);
    let (mut published, mut first_write, mut failed) = (node.handle().floor(), None, None);
    for (n, bytes) in long.x_chain.iter().enumerate() {
        let height = u32::try_from(n).expect("a height") + 2;
        // Once the floor has passed the checkpoint, one block's write fails.
        let failing = failed.is_none() && published > at;
        if failing {
            std::fs::create_dir(finality_anchor::temporary(&file)).expect("the path taken");
        }
        feed(&node, std::slice::from_ref(bytes), height);
        let floor = node.handle().floor();
        assert!(floor >= published, "{floor} {published}");
        assert_eq!(floor, published.max(long.x_finalized[n]));
        if failing && floor > published {
            // The publish follows the attempt: the floor is published although the file lags,
            // and the marker records the debt.
            assert_eq!(read(), Some(on_x(published)));
            assert!(owed.is_file());
            std::fs::remove_dir(finality_anchor::temporary(&file)).expect("the path freed");
            failed = Some(height);
        } else {
            if failing {
                std::fs::remove_dir(finality_anchor::temporary(&file)).expect("the path freed");
            }
            if floor > 1 {
                first_write.get_or_insert(height);
                assert_eq!(read(), Some(on_x(floor)), "at height {height}");
            } else {
                assert_eq!(read(), None, "at height {height}");
            }
            assert!(!owed.exists(), "at height {height}");
            if floor >= at {
                assert!(read().is_some_and(|anchor| anchor.height >= at));
            }
        }
        published = floor;
    }
    let first_write = first_write.expect("a write");
    assert_eq!(
        long.x_finalized[..index(first_write)].iter().max(),
        Some(&1),
        "no commit before the first write raised the floor"
    );
    let failed = failed.expect("a failed write above the checkpoint");
    assert!(failed > at);
    assert_eq!(read(), Some(on_x(published)));
    assert!(published > at);
    node.stop().expect("a clean stop");

    // The restart with the checkpoint: the file's height is the published floor; nothing written.
    let open = std::fs::File::open(&file).expect("the file");
    let inode = |path: &std::path::Path| {
        std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(path).expect("the file"))
    };
    let before = inode(&file);
    assert_eq!(
        std::os::unix::fs::MetadataExt::ino(&open.metadata().expect("open")),
        before
    );
    let node = start(&long.net, &scratch, with()).expect("the node starts");
    assert_eq!(node.handle().floor(), published);
    node.stop().expect("a clean stop");
    assert_eq!(inode(&file), before);
    assert_eq!(read(), Some(on_x(published)));
    assert!(!owed.exists());
}

/// A node that joined with the release checkpoint (its records in place) and a node after
/// `state clear`, started with a file whose first entry no longer sets `finality.rulesFrom`: the
/// first entry is compared before the start reads the enforcement key from that file, so both
/// starts are refused at height 1, with or without the checkpoint, and no start adopts the file.
#[test]
fn a_first_entry_without_the_enforcement_key_is_refused_after_a_join_with_the_checkpoint() {
    let (net, common, x, _, _) = forked(5);
    let chain = [common, x.clone()].concat();
    let matching = checkpoint(8, id_of(&x[1]));
    let joined = Scratch::new("checkpoint-first-entry-joined");
    let node = start(
        &net,
        &joined,
        With {
            checkpoint: Some(matching),
            ..With::default()
        },
    )
    .expect("the node starts");
    feed(&node, &chain, 11);
    node.stop().expect("a clean stop");
    let cleared = Scratch::new("checkpoint-first-entry-cleared");
    stored(&net, &cleared, &chain, 11);
    let mut store = cleared.open();
    rollback::clear_state(store.database_mut()).expect("the clear");
    drop(store);
    let applied = entries(&joined);

    for scratch in [&joined, &cleared] {
        for held in [None, Some(matching)] {
            let refused = match start_configured(&net, scratch, held, milestones(false)) {
                Err(refused) => refused,
                Ok(node) => panic!("started ({:?})", node.restore_path()),
            };
            assert_eq!(refused, StartError::Milestones { height: 1 });
            assert_eq!(
                entries(scratch),
                applied,
                "the changed entry is not adopted"
            );
        }
    }
    for scratch in [&joined, &cleared] {
        let node = start(
            &net,
            scratch,
            With {
                checkpoint: Some(matching),
                ..With::default()
            },
        )
        .expect("the node starts");
        assert_eq!(node.handle().status().expect("a status").height, 11);
        node.stop().expect("a clean stop");
    }
}
