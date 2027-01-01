//! The persisted finality anchor on a relay's node (docs/finality.md section 7, Persisted anchor):
//! the start judges the stored chain against `<data>/finality-anchor.json`, seeds the floor from it
//! and, for a chain below it, holds the anchor until the anchored block is applied again; the
//! file is written after every commit that raises the local finalized height and never lowered, so
//! that no block at or below the highest finalized height a relay served is reverted after a stop
//! and a start; a start or a commit while the local finalized height is above the file's writes it
//! (after a write that failed, or one a crash cut off after the store's commit), and so do a
//! removal and a branch switch before their first revert. The operator's rollback refuses a target
//! below the file's anchor, and a file the start would refuse; without the file it goes on. While
//! the marker of an owed write is there it refuses whatever the target, before the file is judged.
//!
//! Every chain is legal: forged by the production builders on one genesis and signed with the
//! producers' valid keys; two branches of one prefix differ only by the slots their producers
//! forge in. Every anchor file is written by the production writer with plain values: the network's
//! chain id and genesis hash, or another chain's, and the real id of a block at its height. A
//! write that fails is an environment fault: the file's directory is moved away while the node
//! runs, by the test or, at the first revert of a switch, by the test's commit observer; or, where
//! the marker of an owed write must be made beside the file, the path of the write's temporary
//! file is taken by a directory. A clean stop and a removal's commit make an owed write too.
//! Where neither the file nor a marker may be written, the data directory and the store's
//! directory lose their write bit while the node runs (and a marker its own, or its read bit
//! where it must not be read); those tests put the modes back and skip, printing why, when the
//! modes do not bind them (they run as root).

mod common;

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use common::lifted::{
    Configured, Rules, branch, changed_milestones, forge_by, forge_with, honest_chain, milestones,
    milestones_text, prefix, round_for, thirteen_slots, wait_height,
};
use common::{LATE, Net, Scratch};
use heartwood_blockchain::finality_anchor::{self, AnchorRecord};
use heartwood_blockchain::fork_choice::{BranchOffer, SwitchOutcome, TipClaim};
use heartwood_blockchain::milestones::FirstEntry;
use heartwood_blockchain::{
    BlockProcessor, BlockSink, ChainStore, CommitObserver, IncomingBlock, Node, NodeConfig,
    NodeError, NodeEvent, NodeFatal, NodeHandle, NodeListener, NodeParts, QueueLimits, Refused,
    ReplayReason, RestorePath, RevertRefusal, RollbackPlan, RollbackRefusal, StartError, Verdict,
    restore, rollback,
};
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{BlockId, decode_block};
use heartwood_database::ChainRead;
use heartwood_kernel::ManualClock;
use heartwood_kernel::log::Level;
use heartwood_primitives::{Address, Hrp, hex};
use heartwood_state::State;
use heartwood_state::machine::Applied;

/// A node on the scratch store of `scratch`, with the anchor file of its data directory when
/// `anchored` (a relay's node) and without it otherwise.
fn start(net: &Arc<Net>, scratch: &Scratch, anchored: bool) -> Result<Node, StartError> {
    start_hearing(net, scratch, anchored, Arc::new(Heard::default()))
}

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

/// [`start`] with `heard` as the node's sink.
fn start_hearing(
    net: &Arc<Net>,
    scratch: &Scratch,
    anchored: bool,
    heard: Arc<Heard>,
) -> Result<Node, StartError> {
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
    parts.sink = heard;
    if anchored {
        parts.anchor_path = Some(finality_anchor::path_in(&scratch.dir));
    }
    Node::spawn(config, parts, BlockProcessor)
}

/// Hand `blocks` to `node` and wait until its tip is at `height`.
fn feed(node: &Node, blocks: &[Vec<u8>], height: u32) {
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
    wait_height(&node.handle(), height);
}

/// The id of a block's bytes.
fn id_of(bytes: &[u8]) -> BlockId {
    decode_block(bytes, |version, _| version == 1, true)
        .expect("a block")
        .id
}

/// The anchor of `net` at `height` with the id `block_id`.
fn anchor(net: &Net, height: u32, block_id: BlockId) -> AnchorRecord {
    AnchorRecord {
        chain_id: net.chain_scope.chain.chain_id,
        genesis_hash: net.pinned.genesis_hash,
        height,
        block_id,
    }
}

/// The thirteen blocks of the honest chain on an enforcing network, synced by a node without the
/// file and stopped: the network, the blocks (`blocks[n]` is at height `n + 2`) and the finalized
/// height of the tally at the tip.
fn synced(scratch: &Scratch, enforced: bool) -> (Arc<Net>, Vec<Vec<u8>>, u32) {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(enforced)));
    let (blocks, state) = honest_chain(&net, thirteen_slots());
    let node = start(&net, scratch, false).expect("the node starts");
    feed(&node, &blocks, state.height());
    node.stop().expect("a clean stop");
    let finalized = state.tally().expect("a tally").finalized_height();
    assert!(1 < finalized && finalized < state.height());
    (net, blocks, finalized)
}

#[test]
fn a_store_whose_block_at_the_anchor_height_is_another_stops_the_start_naming_the_height() {
    let scratch = Scratch::new("anchor-other-block");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    // A prefix to height 5 (slots 1 to 4), then branch X forged in every slot from slot 5 and
    // branch Y in the slots of three of the four producers: their blocks at height 6 differ.
    let (common, state, last_own) = prefix(&net, 1..5);
    let skipped = state.round().order()[1];
    let (x, _) = branch(&net, (&state, &last_own), 5, 6, |_| true);
    let (y, _) = branch(&net, (&state, &last_own), 5, 6, |producer| {
        *producer != skipped
    });
    assert_ne!(id_of(&x[1]), id_of(&y[1]));
    let node = start(&net, &scratch, false).expect("the node starts");
    feed(&node, &[common, y].concat(), 11);
    node.stop().expect("a clean stop");
    // The file names branch X's block at height 7.
    let x_id = id_of(&x[1]);
    finality_anchor::write(
        &finality_anchor::path_in(&scratch.dir),
        &anchor(&net, 7, x_id),
    )
    .expect("written");
    let refused = start(&net, &scratch, true).expect_err("the start stops");
    assert_eq!(
        refused,
        StartError::AnchorBlock {
            height: 7,
            id: hex::encode(x_id.as_bytes())
        }
    );
    assert_eq!(
        refused.to_string(),
        format!(
            "The block at height 7 is not the finality anchor's block {}: the start stops. The store left the chain this relay finalized, and a rollback below the anchor is refused: stop the relay, move <data>/database aside (keep finality-anchor.json) and start it again to sync from its peers, or put back a copy of the store that holds that block",
            hex::encode(x_id.as_bytes())
        )
    );
}

#[test]
fn a_file_of_another_chain_stops_the_start() {
    let scratch = Scratch::new("anchor-other-chain");
    let (net, blocks, finalized) = synced(&scratch, true);
    let file = finality_anchor::path_in(&scratch.dir);
    let at = usize::try_from(finalized - 2).expect("an index");
    let other = AnchorRecord {
        chain_id: net.chain_scope.chain.chain_id + 1,
        ..anchor(&net, finalized, id_of(&blocks[at]))
    };
    finality_anchor::write(&file, &other).expect("written");
    let refused = start(&net, &scratch, true).expect_err("the start stops");
    let StartError::AnchorFile { path, reason } = &refused else {
        panic!("{refused:?}");
    };
    assert_eq!(path, &file);
    assert!(reason.contains("chain id"), "{reason}");
    assert!(
        refused.to_string().ends_with(": the start stops"),
        "{refused}"
    );
    // Another genesis hash too.
    let other = AnchorRecord {
        genesis_hash: [0x33; 32],
        ..anchor(&net, finalized, id_of(&blocks[at]))
    };
    finality_anchor::write(&file, &other).expect("written");
    assert!(matches!(
        start(&net, &scratch, true),
        Err(StartError::AnchorFile { .. })
    ));
}

#[test]
fn a_file_is_left_alone_where_finality_is_not_enforced() {
    let scratch = Scratch::new("anchor-not-enforced");
    let (net, blocks, finalized) = synced(&scratch, false);
    let file = finality_anchor::path_in(&scratch.dir);
    let at = usize::try_from(finalized - 2).expect("an index");
    let other = AnchorRecord {
        chain_id: net.chain_scope.chain.chain_id + 1,
        ..anchor(&net, finalized, id_of(&blocks[at]))
    };
    finality_anchor::write(&file, &other).expect("written");
    let before = std::fs::read(&file).expect("the file");
    let node = start(&net, &scratch, true).expect("the node starts");
    node.stop().expect("a clean stop");
    assert_eq!(std::fs::read(&file).expect("the file"), before);
}

#[test]
fn the_floor_is_seeded_at_the_anchor_when_the_store_holds_it() {
    let scratch = Scratch::new("anchor-seeded");
    let (net, blocks, finalized) = synced(&scratch, true);
    // The store is taken back to the finalized height, where the tally finalizes less.
    let node = start(&net, &scratch, false).expect("the node starts");
    let tip = node.handle().status().expect("a status").height;
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - finalized),
        Ok(tip - finalized)
    );
    let committed = node.handle().committed();
    assert!(committed.finality.expect("a tally").finalized_height < finalized);
    node.stop().expect("a clean stop");
    let at = usize::try_from(finalized - 2).expect("an index");
    let file = finality_anchor::path_in(&scratch.dir);
    finality_anchor::write(&file, &anchor(&net, finalized, id_of(&blocks[at]))).expect("written");

    // With the file the floor is the anchor's height: nothing below it is removed.
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(
        node.handle().remove_blocks_blocking(1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: finalized
        }))
    );
    assert_eq!(node.handle().status().expect("a status").height, finalized);
    node.stop().expect("a clean stop");

    // Without it the floor is the tally's lower value, and the removal goes on.
    let node = start(&net, &scratch, false).expect("the node starts");
    assert_eq!(node.handle().remove_blocks_blocking(1), Ok(1));
    node.stop().expect("a clean stop");
}

#[test]
fn after_a_restart_a_branch_forking_below_the_anchor_is_not_taken_although_the_tally_finalized_less()
 {
    let scratch = Scratch::new("anchor-branch");
    let (net, blocks, finalized) = synced(&scratch, true);
    let node = start(&net, &scratch, false).expect("the node starts");
    let tip = node.handle().status().expect("a status").height;
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - finalized),
        Ok(tip - finalized)
    );
    node.stop().expect("a clean stop");
    let at = usize::try_from(finalized - 2).expect("an index");
    let file = finality_anchor::path_in(&scratch.dir);
    finality_anchor::write(&file, &anchor(&net, finalized, id_of(&blocks[at]))).expect("written");

    // Branch Y forks after the block below the anchor: the honest chain's slots to height
    // `finalized - 1`, then a block in every slot from one slot later.
    let slots: Vec<u32> = thirteen_slots().collect();
    let kept = usize::try_from(finalized - 2).expect("a count");
    let (_, state, last_own) = prefix(&net, slots.iter().copied().take(kept));
    let common = state.height();
    assert_eq!(common, finalized - 1);
    let (y, _) = branch(&net, (&state, &last_own), slots[kept] + 1, 12, |_| true);
    let last =
        decode_block(y.last().expect("a block"), |version, _| version == 1, true).expect("a block");
    let claim = TipClaim {
        peer: "203.0.113.7".parse().expect("an address"),
        id: last.id,
        height: last.header.height,
        max_height_prevoted: last.header.max_height_prevoted,
        timestamp: last.header.timestamp,
        common,
        received_at: None,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");

    // Without the file the floor is the tally's lower value: the branch is the one to fetch.
    let node = start(&net, &scratch, false).expect("the node starts");
    let choice = (runtime.block_on(node.handle().choose(vec![claim]))).expect("an answer");
    assert_eq!(choice.chosen, Some(claim));
    node.stop().expect("a clean stop");

    // With it the branch conflicts with local finality: not chosen, its peer named, and a page of
    // it changes nothing.
    let node = start(&net, &scratch, true).expect("the node starts");
    let before = node.handle().status().expect("a status");
    let choice = (runtime.block_on(node.handle().choose(vec![claim]))).expect("an answer");
    assert_eq!(choice.chosen, None);
    assert_eq!(choice.conflicting, vec![(claim.peer, claim.id)]);
    let offer = BranchOffer {
        common,
        parent: state.tip().id,
        ids: y.iter().map(|bytes| id_of(bytes)).collect(),
        blocks: (y.iter())
            .map(|bytes| IncomingBlock {
                bytes: bytes.clone(),
            })
            .collect(),
        received: None,
    };
    let outcome = (runtime.block_on(node.handle().offer_branch(offer))).expect("an answer");
    assert_eq!(outcome, SwitchOutcome::BelowFloor { floor: finalized });
    assert_eq!(node.handle().status().expect("a status"), before);
    node.stop().expect("a clean stop");
}

/// The highest finalized height of the tally after each block of `blocks`, replayed on the genesis
/// state of `net`.
fn highest_finalized(net: &Net, blocks: &[Vec<u8>]) -> u32 {
    let mut state = net.genesis_state();
    let mut finalized = 0;
    for bytes in blocks {
        (net.process(&mut state, bytes.clone(), LATE)).expect("a valid block");
        finalized = finalized.max(state.tally().expect("a tally").finalized_height());
    }
    finalized
}

/// The anchor file of `scratch` read for `net`.
fn held(net: &Net, scratch: &Scratch) -> Option<AnchorRecord> {
    finality_anchor::read(
        &finality_anchor::path_in(&scratch.dir),
        net.chain_scope.chain.chain_id,
        &net.pinned.genesis_hash,
    )
    .expect("a file that reads")
}

/// The thirteen blocks of the honest chain synced by a relay's node, which writes the file: the
/// network, the blocks and the anchor the file holds.
fn anchored_chain(scratch: &Scratch) -> (Arc<Net>, Vec<Vec<u8>>, AnchorRecord) {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, state) = honest_chain(&net, thirteen_slots());
    let node = start(&net, scratch, true).expect("the node starts");
    for bytes in &blocks {
        feed(&node, std::slice::from_ref(bytes), height_of(bytes));
    }
    wait_height(&node.handle(), state.height());
    node.stop().expect("a clean stop");
    let record = held(&net, scratch).expect("a file");
    (net, blocks, record)
}

/// The height of a block's bytes.
fn height_of(bytes: &[u8]) -> u32 {
    decode_block(bytes, |version, _| version == 1, true)
        .expect("a block")
        .header
        .height
}

#[test]
fn the_file_holds_the_highest_finalized_height_with_the_block_there() {
    let scratch = Scratch::new("anchor-written");
    let (net, blocks, record) = anchored_chain(&scratch);
    // Each block came in a job of its own: the last write is that of the last raise.
    let expected = highest_finalized(&net, &blocks);
    assert!(expected > 1, "the chain finalizes above the genesis block");
    let at = usize::try_from(expected - 2).expect("an index");
    assert_eq!(record, anchor(&net, expected, id_of(&blocks[at])));
    // A second start on the same chain finds the file it wrote.
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(node.handle().below_anchor(), None);
    node.stop().expect("a clean stop");
}

#[test]
fn no_file_is_written_where_finality_is_not_enforced() {
    let scratch = Scratch::new("anchor-not-written");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(false)));
    let (blocks, state) = honest_chain(&net, thirteen_slots());
    let node = start(&net, &scratch, true).expect("the node starts");
    feed(&node, &blocks, state.height());
    node.stop().expect("a clean stop");
    assert!(!finality_anchor::path_in(&scratch.dir).exists());
}

#[test]
fn a_node_without_the_path_writes_and_reads_no_file() {
    let scratch = Scratch::new("anchor-no-path");
    let (net, blocks, finalized) = synced(&scratch, true);
    let file = finality_anchor::path_in(&scratch.dir);
    assert!(!file.exists());
    // A file of another chain in its data directory does not stop it.
    let at = usize::try_from(finalized - 2).expect("an index");
    let other = AnchorRecord {
        chain_id: net.chain_scope.chain.chain_id + 1,
        ..anchor(&net, finalized, id_of(&blocks[at]))
    };
    finality_anchor::write(&file, &other).expect("written");
    let before = std::fs::read(&file).expect("the file");
    let node = start(&net, &scratch, false).expect("the node starts");
    node.stop().expect("a clean stop");
    assert_eq!(std::fs::read(&file).expect("the file"), before);
}

#[test]
fn a_start_below_the_anchor_holds_forging_and_reaches_it_again_with_the_anchored_id() {
    let scratch = Scratch::new("anchor-below");
    let (net, blocks, record) = anchored_chain(&scratch);
    // The store's own rollback below the anchor: a store older than the file. The operator's
    // command refuses it while the file is there (the rollback refusal tests below).
    let mut store = scratch.open();
    let tip = store
        .database()
        .tip_height()
        .expect("a tip")
        .expect("blocks");
    let plan = rollback::plan_on(
        store.database(),
        (Some(i64::from(record.height)), None),
        tip,
        &net.milestones,
    )
    .expect("a plan");
    assert!(plan.target < record.height);
    rollback::roll_back(&mut store, &plan).expect("the rollback");
    drop(store);

    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(
        node.handle().status().expect("a status").height,
        plan.target
    );
    assert_eq!(node.handle().below_anchor(), Some(record.height));
    let below = usize::try_from(plan.target - 1).expect("an index");
    feed(&node, &blocks[below..], tip);
    assert_eq!(node.handle().below_anchor(), None);
    // The floor is at the anchor or above: no removal goes below it.
    let floor = node
        .handle()
        .remove_blocks_blocking(tip - record.height + 1);
    assert!(
        matches!(floor, Err(NodeError::Revert(RevertRefusal::BelowFinalized { floor })) if floor >= record.height),
        "{floor:?}"
    );
    node.stop().expect("a clean stop");
    assert_eq!(held(&net, &scratch), Some(record));
}

#[test]
fn a_rollback_above_the_anchor_resyncs_to_the_same_ids() {
    let scratch = Scratch::new("anchor-above");
    let (net, blocks, record) = anchored_chain(&scratch);
    let file = finality_anchor::path_in(&scratch.dir);
    let before = std::fs::read(&file).expect("the file");
    // The operator's rollback by slot to the block below the tip, which lands at or above the
    // anchor.
    let mut store = scratch.open();
    let tip = store
        .database()
        .tip_height()
        .expect("a tip")
        .expect("blocks");
    let request = (Some(i64::from(tip - 1)), None);
    let plan = rollback::plan_on(store.database(), request, tip, &net.milestones).expect("a plan");
    assert!(
        record.height <= plan.target && plan.target < tip,
        "{plan:?}"
    );
    assert_eq!(
        rollback::within_anchor(&plan, &file, chain_of(&net)),
        Ok(())
    );
    rollback::roll_back(&mut store, &plan).expect("the rollback");
    drop(store);

    // The stored chain holds the anchored block: no hold, and the floor is the anchor's height.
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(
        node.handle().status().expect("a status").height,
        plan.target
    );
    assert_eq!(node.handle().below_anchor(), None);
    assert_eq!(
        node.handle()
            .remove_blocks_blocking(plan.target - record.height + 1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: record.height
        }))
    );
    // The resync, one job a block, reproduces the ids it had.
    let above = usize::try_from(plan.target - 1).expect("an index");
    for bytes in &blocks[above..] {
        feed(&node, std::slice::from_ref(bytes), height_of(bytes));
    }
    assert_eq!(node.handle().below_anchor(), None);
    node.stop().expect("a clean stop");
    let store = scratch.open();
    for (at, bytes) in blocks.iter().enumerate() {
        let height = u32::try_from(at + 2).expect("a height");
        let stored = store.database().block_id_at(height).expect("a read");
        assert_eq!(stored, Some(*id_of(bytes).as_bytes()), "height {height}");
    }
    assert_eq!(store.database().tip_height().expect("a tip"), Some(tip));
    // The file is the one the first sync wrote.
    assert_eq!(std::fs::read(&file).expect("the file"), before);
}

/// A prefix to height 6 (slots 1 to 5), then branch X forged in every slot from slot 6 and branch
/// Y in the slots of three of the four producers, so that their blocks at height 7 differ. The
/// network, the prefix, X, Y and the prefix's tip.
fn forked(count: usize) -> (Arc<Net>, Vec<Vec<u8>>, Branches, BlockId) {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (common, state, last_own) = prefix(&net, 1..6);
    assert_eq!(state.height(), 6);
    let skipped = state.round().order()[2];
    let (x, _) = branch(&net, (&state, &last_own), 6, count, |_| true);
    let (y, _) = branch(&net, (&state, &last_own), 6, count, |producer| {
        *producer != skipped
    });
    assert_ne!(id_of(&x[0]), id_of(&y[0]));
    (net, common, (x, y), state.tip().id)
}

/// The blocks of two branches of one prefix.
type Branches = (Vec<Vec<u8>>, Vec<Vec<u8>>);

#[test]
fn a_block_at_the_anchor_height_with_another_id_is_not_applied() {
    let scratch = Scratch::new("anchor-other-id");
    let (net, common, (x, y), _) = forked(5);
    let node = start(&net, &scratch, false).expect("the node starts");
    feed(&node, &common, 6);
    node.stop().expect("a clean stop");
    // The anchor is branch X's block at height 7, above the stored tip.
    let file = finality_anchor::path_in(&scratch.dir);
    finality_anchor::write(&file, &anchor(&net, 7, id_of(&x[0]))).expect("written");

    let heard = Arc::new(Heard::default());
    let node = start_hearing(&net, &scratch, true, Arc::clone(&heard)).expect("the node starts");
    assert_eq!(node.handle().below_anchor(), Some(7));
    let before = node.handle().status().expect("a status");
    feed(&node, &y[..1], 6);
    // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
    for _ in 0..6_000 {
        if !heard.0.lock().expect("the refusals").is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(
        *heard.0.lock().expect("the refusals"),
        vec![(7, Verdict::ConflictsWithFinality)]
    );
    assert_eq!(node.handle().status().expect("a status"), before);
    assert_eq!(node.handle().below_anchor(), Some(7));
    // Branch X then reaches the anchor.
    feed(&node, &x, 11);
    assert_eq!(node.handle().below_anchor(), None);
    assert!(matches!(
        node.handle().remove_blocks_blocking(5),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized { floor })) if floor >= 7
    ));
    node.stop().expect("a clean stop");
    assert_eq!(held(&net, &scratch), Some(anchor(&net, 7, id_of(&x[0]))));
}

#[test]
fn a_candidate_branch_with_another_block_at_the_pending_anchor_is_refused_on_the_copy() {
    let scratch = Scratch::new("anchor-copy");
    let (net, common, (x, y), parent) = forked(4);
    let node = start(&net, &scratch, false).expect("the node starts");
    feed(&node, &[common, x[..1].to_vec()].concat(), 7);
    node.stop().expect("a clean stop");
    // The anchor is branch X's block at height 8; the node holds X's block at height 7.
    let file = finality_anchor::path_in(&scratch.dir);
    finality_anchor::write(&file, &anchor(&net, 8, id_of(&x[1]))).expect("written");
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(node.handle().below_anchor(), Some(8));
    let before = node.handle().status().expect("a status");
    // Branch Y from height 7: its block at height 8 is not the anchored one.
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
    assert_eq!(node.handle().below_anchor(), Some(8));
    node.stop().expect("a clean stop");
}

/// The finalized height `node` serves: its committed view's, which the status and the blocks'
/// `finalized` members read.
fn served(node: &Node) -> u32 {
    let committed = node.handle().committed();
    committed.finality.expect("a tally").finalized_height
}

/// Hand `blocks` to `node` one block a job: the highest finalized height it served after each
/// commit, and on a relay's node (`file` of `net` in `scratch`) the file holds that height after
/// each commit, with the id of the block there.
fn fed_one_a_job(
    node: &Node,
    blocks: &[Vec<u8>],
    file: Option<(&Net, &Scratch)>,
    chain: &[Vec<u8>],
) -> u32 {
    let mut highest = 0;
    for bytes in blocks {
        feed(node, std::slice::from_ref(bytes), height_of(bytes));
        highest = highest.max(served(node));
        let Some((net, scratch)) = file else {
            continue;
        };
        let written = held(net, scratch);
        if highest > 1 {
            let at = usize::try_from(highest - 2).expect("an index");
            let expected = anchor(net, highest, id_of(&chain[at]));
            assert_eq!(written, Some(expected), "after height {}", height_of(bytes));
        } else {
            assert_eq!(written, None);
        }
    }
    highest
}

/// Wait until the tip of `node` is at `height`.
fn wait_tip(node: &Node, height: u32) {
    // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
    for _ in 0..6_000 {
        if node.handle().status().expect("a status").height == height {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("timed out waiting for the tip at height {height}");
}

/// A relay serves a finalized height F mid-round (above the height of the last round start), its
/// own removal of blocks steps its tally back, and it is stopped and started: no block at or
/// below F is removed, and the floor is F.
#[test]
fn a_block_a_relay_served_as_finalized_is_not_reverted_after_a_step_back_a_stop_and_a_start() {
    let scratch = Scratch::new("anchor-served-removal");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, state) = honest_chain(&net, thirteen_slots());
    let node = start(&net, &scratch, true).expect("the node starts");
    let highest = fed_one_a_job(&node, &blocks, None, &blocks);
    let tip = state.height();
    assert_eq!(highest, highest_finalized(&net, &blocks));
    // The removal down to the served height is allowed (the floor is that height) and steps the
    // tally back below it.
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - highest),
        Ok(tip - highest)
    );
    assert!(served(&node) < highest);
    node.stop().expect("a clean stop");

    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(node.handle().below_anchor(), None);
    assert_eq!(
        node.handle().remove_blocks_blocking(1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: highest
        }))
    );
    assert_eq!(node.handle().status().expect("a status").height, highest);
    node.stop().expect("a clean stop");
    let at = usize::try_from(highest - 2).expect("an index");
    assert_eq!(
        held(&net, &scratch),
        Some(anchor(&net, highest, id_of(&blocks[at])))
    );
}

/// The file follows every raise of the finalized height a relay serves, one block a job: after
/// each commit it holds the highest figure served, with the block there.
#[test]
fn a_relay_writes_the_file_after_every_commit_that_raises_the_finalized_height() {
    let scratch = Scratch::new("anchor-served-each");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let node = start(&net, &scratch, true).expect("the node starts");
    let highest = fed_one_a_job(&node, &blocks, Some((&net, &scratch)), &blocks);
    assert_eq!(highest, highest_finalized(&net, &blocks));
    node.stop().expect("a clean stop");
}

/// A relay serves the finalized height its tip's block raised; the producer of that block signs a
/// second block for its slot, the node demotes its tip and its tally steps back; after a stop and
/// a start no block at or below the served height is removed.
#[test]
fn a_block_a_relay_served_as_finalized_is_not_reverted_after_a_demotion_a_stop_and_a_start() {
    let scratch = Scratch::new("anchor-served-demotion");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let slots: Vec<u32> = thirteen_slots().collect();
    // The honest chain to height 12, then the double sign of the slot of height 13 on it: one
    // block empty (the honest chain's own), one that holds a transfer.
    let (blocks, state, last_own) = prefix(&net, slots[..11].iter().copied());
    let before = state.tally().expect("a tally").finalized_height();
    let first = forge_by(&net, &state, (slots[11], None), &last_own);
    let transfer = net.transfer(&state, 0, net.others[1].address, 1_000);
    let second = forge_with(&net, &state, (slots[11], None), &last_own, &[transfer]);
    assert_ne!(id_of(&first), id_of(&second));
    let chain = [blocks, vec![first]].concat();
    let node = start(&net, &scratch, true).expect("the node starts");
    let highest = fed_one_a_job(&node, &chain, None, &chain);
    assert!(
        highest > before,
        "the tip's block raised the finalized height"
    );
    // The second block demotes the tip: the node stands on its parent, whose tally finalizes less.
    feed(&node, std::slice::from_ref(&second), state.height());
    wait_tip(&node, state.height());
    assert_eq!(served(&node), before);
    node.stop().expect("a clean stop");

    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(node.handle().below_anchor(), None);
    let tip = state.height();
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - highest + 1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: highest
        }))
    );
    assert_eq!(node.handle().status().expect("a status").height, tip);
    node.stop().expect("a clean stop");
}

/// An indexer's node has no file: what it serves after its own restart is the tally at its stored
/// tip, and that is its floor; no block at or below the highest figure it has served since it
/// started is removed.
#[test]
fn an_indexer_s_floor_after_its_restart_is_the_highest_figure_served_since_it_started() {
    let scratch = Scratch::new("anchor-indexer-restart");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, state) = honest_chain(&net, thirteen_slots());
    let node = start(&net, &scratch, false).expect("the node starts");
    let highest = fed_one_a_job(&node, &blocks, None, &blocks);
    let tip = state.height();
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - highest),
        Ok(tip - highest)
    );
    let stepped = served(&node);
    assert!(stepped < highest);
    node.stop().expect("a clean stop");

    // Since it started it serves the tally at its stored tip, and its floor is that figure.
    let node = start(&net, &scratch, false).expect("the node starts");
    assert_eq!(served(&node), stepped);
    assert_eq!(
        node.handle().remove_blocks_blocking(highest - stepped + 1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: stepped
        }))
    );
    assert_eq!(node.handle().status().expect("a status").height, highest);
    // Fed again, it serves the higher figure, and its floor rises with it.
    let above = usize::try_from(highest - 1).expect("an index");
    let again = fed_one_a_job(&node, &blocks[above..], None, &blocks);
    assert_eq!(again, highest);
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - highest + 1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: highest
        }))
    );
    node.stop().expect("a clean stop");
    assert!(!finality_anchor::path_in(&scratch.dir).exists());
}

/// Wait until the tip of `node` is the block `id` at `height`.
fn wait_on(node: &Node, height: u32, id: BlockId) {
    // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
    for _ in 0..6_000 {
        let status = node.handle().status().expect("a status");
        if status.height == height && status.id == id {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("timed out waiting for the tip at height {height}");
}

/// Hand `blocks` to `node` one block a job, each awaited at its height.
fn one_a_job(node: &Node, blocks: &[Vec<u8>]) {
    for bytes in blocks {
        feed(node, std::slice::from_ref(bytes), height_of(bytes));
    }
}

/// A chain with a double sign: heights 2 to 6 honest (`pre`), the block at height 7 (`first`), a
/// second block of its producer for the same slot on the same parent (`second`, which holds a
/// transfer), then five blocks on `first` in the next slots (`rest`, heights 8 to 12).
struct Paired {
    net: Arc<Net>,
    pre: Vec<Vec<u8>>,
    first: Vec<u8>,
    second: Vec<u8>,
    rest: Vec<Vec<u8>>,
    base: heartwood_state::State,
    own: BTreeMap<Address, u32>,
}

fn paired() -> Paired {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let slots: Vec<u32> = thirteen_slots().collect();
    let (pre, state, last_own) = prefix(&net, slots[..5].iter().copied());
    assert_eq!(state.height(), 6);
    let first = forge_by(&net, &state, (slots[5], None), &last_own);
    let transfer = net.transfer(&state, 0, net.others[1].address, 1_000);
    let second = forge_with(&net, &state, (slots[5], None), &last_own, &[transfer]);
    assert_ne!(id_of(&first), id_of(&second));
    let mut after = state.clone();
    let processed = (net.process(&mut after, first.clone(), LATE)).expect("a valid block");
    let mut own = last_own.clone();
    own.insert(
        Address::from_bytes(processed.block.block.producer),
        after.height(),
    );
    let (rest, end) = branch(&net, (&after, &own), slots[5] + 1, 5, |_| true);
    assert_eq!(end.height(), 12);
    Paired {
        net,
        pre,
        first,
        second,
        rest,
        base: state,
        own: last_own,
    }
}

/// A candidate page whose first block is the second block of the tip's slot (a pair with the live
/// tip) and whose next block lies at the pending anchor's height with another id: the page is
/// refused as a conflict with finality, and the tip, now one of a pair, is demoted at once, before
/// any later job; the anchored block then comes with the demoted block and the anchor is reached.
#[test]
fn a_page_refused_at_the_pending_anchor_demotes_the_tip_its_earlier_block_paired() {
    let scratch = Scratch::new("anchor-page-pair");
    let p = paired();
    // The candidate's block at height 8 on `second`, one slot later (no further double sign).
    let slots: Vec<u32> = thirteen_slots().collect();
    let mut after = p.base.clone();
    let processed = (p.net.process(&mut after, p.second.clone(), LATE)).expect("a valid block");
    let mut own = p.own.clone();
    own.insert(
        Address::from_bytes(processed.block.block.producer),
        after.height(),
    );
    let (other, _) = branch(&p.net, (&after, &own), slots[5] + 2, 1, |_| true);
    assert_eq!(height_of(&other[0]), 8);
    assert_ne!(id_of(&other[0]), id_of(&p.rest[0]));

    let node = start(&p.net, &scratch, false).expect("the node starts");
    one_a_job(&node, &[p.pre.clone(), vec![p.first.clone()]].concat());
    node.stop().expect("a clean stop");
    let file = finality_anchor::path_in(&scratch.dir);
    finality_anchor::write(&file, &anchor(&p.net, 8, id_of(&p.rest[0]))).expect("written");

    let node = start(&p.net, &scratch, true).expect("the node starts");
    assert_eq!(node.handle().below_anchor(), Some(8));
    assert_eq!(node.handle().status().expect("a status").height, 7);
    let page = [&p.second, &other[0]];
    let offer = BranchOffer {
        common: 6,
        parent: p.base.tip().id,
        ids: page.iter().map(|bytes| id_of(bytes)).collect(),
        blocks: (page.iter())
            .map(|bytes| IncomingBlock {
                bytes: (*bytes).clone(),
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
    // Demoted at once: the node stands on height 6, still below the anchor.
    let status = node.handle().status().expect("a status");
    assert_eq!((status.height, status.id), (6, p.base.tip().id));
    assert_eq!(node.handle().below_anchor(), Some(8));
    // The anchored block names the demoted one: the job applies both and reaches the anchor.
    feed(&node, &p.rest[..1], 8);
    wait_on(&node, 8, id_of(&p.rest[0]));
    assert_eq!(node.handle().below_anchor(), None);
    node.stop().expect("a clean stop");
}

/// A pair member at the tip while the node is below its persisted anchor: the tip is demoted and
/// the node stands on its parent, still holding the anchor; the child of the demoted block brings
/// it back, the anchor is reached with its own id, and the store holds the anchored chain.
#[test]
fn a_pair_member_at_the_tip_below_the_anchor_is_demoted_and_the_anchor_reached_after() {
    let scratch = Scratch::new("anchor-pair-below");
    let p = paired();
    let node = start(&p.net, &scratch, false).expect("the node starts");
    one_a_job(&node, &p.pre);
    node.stop().expect("a clean stop");
    let file = finality_anchor::path_in(&scratch.dir);
    finality_anchor::write(&file, &anchor(&p.net, 9, id_of(&p.rest[1]))).expect("written");

    let node = start(&p.net, &scratch, true).expect("the node starts");
    assert_eq!(node.handle().below_anchor(), Some(9));
    feed(&node, std::slice::from_ref(&p.first), 7);
    wait_on(&node, 7, id_of(&p.first));
    feed(&node, std::slice::from_ref(&p.second), 7);
    wait_on(&node, 6, id_of(&p.pre[4]));
    assert_eq!(node.handle().below_anchor(), Some(9));
    for bytes in &p.rest {
        feed(&node, std::slice::from_ref(bytes), height_of(bytes));
        wait_on(&node, height_of(bytes), id_of(bytes));
    }
    assert_eq!(node.handle().below_anchor(), None);
    assert!(matches!(
        node.handle().remove_blocks_blocking(12 - 9 + 1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized { floor })) if floor >= 9
    ));
    node.stop().expect("a clean stop");
    let chain = [p.pre.clone(), vec![p.first.clone()], p.rest.clone()].concat();
    let store = scratch.open();
    for bytes in &chain {
        let height = height_of(bytes);
        let stored = store.database().block_id_at(height).expect("a read");
        assert_eq!(stored, Some(*id_of(bytes).as_bytes()), "height {height}");
    }
    assert!(held(&p.net, &scratch).expect("a file").height >= 9);
}

/// During the resync below the anchor (the anchored block is `first`), a peer's block at the
/// anchor's height with another id that is also its producer's second block for the slot: it is
/// refused as a conflict with finality (the sink hears it), not taken in as one of a pair; the
/// anchored block is then applied with no demotion, and a second copy changes nothing.
#[test]
fn a_double_signed_block_at_the_pending_anchor_is_refused_not_taken_in() {
    let scratch = Scratch::new("anchor-conflict-pair");
    let p = paired();
    let node = start(&p.net, &scratch, false).expect("the node starts");
    one_a_job(&node, &p.pre);
    node.stop().expect("a clean stop");
    let file = finality_anchor::path_in(&scratch.dir);
    finality_anchor::write(&file, &anchor(&p.net, 7, id_of(&p.first))).expect("written");

    let heard = Arc::new(Heard::default());
    let node = start_hearing(&p.net, &scratch, true, Arc::clone(&heard)).expect("the node starts");
    assert_eq!(node.handle().below_anchor(), Some(7));
    feed(&node, std::slice::from_ref(&p.second), 6);
    // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
    for _ in 0..6_000 {
        if !heard.0.lock().expect("the refusals").is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(
        *heard.0.lock().expect("the refusals"),
        vec![(7, Verdict::ConflictsWithFinality)]
    );
    assert_eq!(node.handle().status().expect("a status").height, 6);
    assert_eq!(node.handle().below_anchor(), Some(7));
    feed(&node, std::slice::from_ref(&p.first), 7);
    wait_on(&node, 7, id_of(&p.first));
    assert_eq!(node.handle().below_anchor(), None);
    for bytes in &p.rest {
        feed(&node, std::slice::from_ref(bytes), height_of(bytes));
        wait_on(&node, height_of(bytes), id_of(bytes));
    }
    // A second copy of the conflicting block: its parent is below the floor, no pair is formed.
    feed(&node, std::slice::from_ref(&p.second), 12);
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert_eq!(
        node.handle().status().expect("a status").id,
        id_of(&p.rest[4])
    );
    assert!(matches!(
        node.handle().remove_blocks_blocking(12 - 7 + 1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized { floor })) if floor >= 7
    ));
    node.stop().expect("a clean stop");
}

/// The chain id and genesis hash of `net`.
fn chain_of(net: &Net) -> (u64, [u8; 32]) {
    (net.chain_scope.chain.chain_id, net.pinned.genesis_hash)
}

/// The stored tip of `scratch` and the stored id at each height from 1 to it.
fn stored(scratch: &Scratch) -> (u32, Vec<Option<[u8; 32]>>) {
    let store = scratch.open();
    let tip = store
        .database()
        .tip_height()
        .expect("a tip")
        .expect("blocks");
    let ids = (1..=tip)
        .map(|height| store.database().block_id_at(height).expect("a read"))
        .collect();
    (tip, ids)
}

#[test]
fn the_operator_rollback_below_the_anchor_is_refused_and_changes_nothing() {
    let scratch = Scratch::new("anchor-rollback-refused");
    let (net, _, record) = anchored_chain(&scratch);
    let file = finality_anchor::path_in(&scratch.dir);
    let before = std::fs::read(&file).expect("the file");
    let (tip, ids) = stored(&scratch);
    let store = scratch.open();
    let (mut refused, mut taken) = (0, 0);
    let requests = (2..i64::from(tip))
        .map(|height| (Some(height), None))
        .chain((1..i64::from(tip)).map(|number| (None, Some(number))));
    for request in requests {
        let Ok(plan) = rollback::plan_on(store.database(), request, tip, &net.milestones) else {
            continue;
        };
        let guarded = rollback::within_anchor(&plan, &file, chain_of(&net));
        if plan.target < record.height {
            refused += 1;
            assert_eq!(
                guarded,
                Err(RollbackRefusal::BelowAnchor {
                    target: plan.target,
                    current: tip,
                    anchor: Box::new(record),
                    path: file.clone(),
                }),
                "{request:?}"
            );
        } else {
            taken += 1;
            assert_eq!(guarded, Ok(()), "{request:?}");
        }
    }
    assert!(refused > 0 && taken > 0, "{refused} {taken}");
    drop(store);
    assert_eq!(stored(&scratch), (tip, ids));
    assert_eq!(std::fs::read(&file).expect("the file"), before);
}

#[test]
fn the_operator_judgement_reads_the_file_of_the_data_directory_where_finality_is_enforced() {
    let scratch = Scratch::new("anchor-rollback-judge");
    let (net, _, record) = anchored_chain(&scratch);
    let file = finality_anchor::path_in(&scratch.dir);
    let before = std::fs::read(&file).expect("the file");
    let (tip, ids) = stored(&scratch);
    let store = scratch.open();
    let plan_at = |height: u32| {
        let request = (Some(i64::from(height)), None);
        rollback::plan_on(store.database(), request, tip, &net.milestones).expect("a plan")
    };
    let (below, above) = (plan_at(record.height), plan_at(tip - 1));
    assert!(below.target < record.height && record.height <= above.target);
    let enforcing = &net.milestones;
    let not_enforcing = &milestones(false);
    // Where finality is enforced: the file of the data directory, below it refused, above it the
    // plan as it was.
    assert_eq!(
        rollback::judge(below, enforcing, &scratch.dir, chain_of(&net)),
        Err(RollbackRefusal::BelowAnchor {
            target: below.target,
            current: tip,
            anchor: Box::new(record),
            path: file.clone(),
        })
    );
    assert_eq!(
        rollback::judge(above, enforcing, &scratch.dir, chain_of(&net)),
        Ok(above)
    );
    // Where it is not, the relay keeps no file and the same file is not read.
    assert_eq!(
        rollback::judge(below, not_enforcing, &scratch.dir, chain_of(&net)),
        Ok(below)
    );
    // A file the start would refuse (read for another chain id) refuses only where enforced.
    let other = (chain_of(&net).0 + 1, chain_of(&net).1);
    assert!(matches!(
        rollback::judge(above, enforcing, &scratch.dir, other),
        Err(RollbackRefusal::AnchorFile { refused, .. }) if refused.path == file
    ));
    assert_eq!(
        rollback::judge(above, not_enforcing, &scratch.dir, other),
        Ok(above)
    );
    drop(store);
    assert_eq!(stored(&scratch), (tip, ids));
    assert_eq!(std::fs::read(&file).expect("the file"), before);
}

/// The command's judgement ([`rollback::plan_judged`]) with a file whose first entry no longer
/// sets `finality.rulesFrom`, on a relay that holds its anchor at height 8 with the tip at 14: a
/// request that would land on block 7, below the anchor. That file says the chain does not
/// enforce finality, so the anchor's judgement alone would not read the anchor file; the first
/// entry is compared before the plan, as at the start, and the rollback is refused at height 1,
/// which the refusal names. No block is deleted and the anchor file is untouched. With the file
/// the chain was forged under, the same request is refused below the anchor as before.
#[test]
fn the_operator_rollback_with_a_first_entry_without_the_enforcement_key_is_refused_at_height_1() {
    let scratch = Scratch::new("anchor-rollback-first-entry");
    let (net, _, record) = anchored_chain(&scratch);
    let file = finality_anchor::path_in(&scratch.dir);
    let before = std::fs::read(&file).expect("the file");
    let (tip, ids) = stored(&scratch);
    assert_eq!((record.height, tip), (8, 14));
    let dropped = milestones(false);
    let store = scratch.open();
    let entries = store.database().milestone_entries().expect("the entries");
    let request = (Some(i64::from(record.height)), None);
    // The plan that file would give lands below the anchor, and its judgement alone lets it by.
    let plan = rollback::plan_on(store.database(), request, tip, &dropped).expect("a plan");
    assert_eq!(plan.target, 7);
    assert_eq!(
        rollback::judge(plan, &dropped, &scratch.dir, chain_of(&net)),
        Ok(plan)
    );
    for request in [request, (Some(i64::from(tip - 1)), None), (None, None)] {
        let judged = rollback::plan_judged(
            store.database(),
            request,
            tip,
            &dropped,
            &scratch.dir,
            chain_of(&net),
        );
        assert_eq!(
            judged,
            Err(RollbackRefusal::FirstEntry(FirstEntry::Changed)),
            "{request:?}"
        );
    }
    let refusal = RollbackRefusal::FirstEntry(FirstEntry::Changed);
    assert_eq!(
        refusal.lines(),
        vec![
            (Level::Info, "Rolling back the blockchain".to_owned()),
            (
                Level::Error,
                "The rollback is refused: the milestone entry at height 1 differs from the one this chain applied"
                    .to_owned()
            ),
        ]
    );
    // The file the chain was forged under: below the anchor, refused as before.
    let judged = rollback::plan_judged(
        store.database(),
        request,
        tip,
        &net.milestones,
        &scratch.dir,
        chain_of(&net),
    );
    assert_eq!(
        judged,
        Err(RollbackRefusal::BelowAnchor {
            target: 7,
            current: tip,
            anchor: Box::new(record),
            path: file.clone(),
        })
    );
    assert_eq!(
        store.database().milestone_entries().expect("the entries"),
        entries
    );
    drop(store);
    assert_eq!(stored(&scratch), (tip, ids));
    assert_eq!(std::fs::read(&file).expect("the file"), before);
}

/// With the file unchanged the command's judgement is the plan and the anchor's judgement as
/// before, and the rollback is carried out: on a relay that enforces finality a target at or
/// above the anchor, and on a chain that does not enforce it any target (no anchor file is read).
/// A file that adds the enforcement key to the first entry of the chain that does not enforce
/// it is refused at height 1 too.
#[test]
fn the_operator_rollback_with_the_unchanged_file_rolls_back_as_before() {
    let scratch = Scratch::new("anchor-rollback-unchanged");
    let (net, _, record) = anchored_chain(&scratch);
    let file = finality_anchor::path_in(&scratch.dir);
    let before = std::fs::read(&file).expect("the file");
    let (tip, ids) = stored(&scratch);
    let mut store = scratch.open();
    let request = (Some(i64::from(tip - 1)), None);
    let plan = rollback::plan_on(store.database(), request, tip, &net.milestones).expect("a plan");
    assert!(record.height <= plan.target && plan.target < tip);
    let judged = rollback::plan_judged(
        store.database(),
        request,
        tip,
        &net.milestones,
        &scratch.dir,
        chain_of(&net),
    );
    assert_eq!(judged, Ok(plan));
    let rolled = rollback::roll_back(&mut store, &plan).expect("the rollback");
    assert_eq!((rolled.from, rolled.target), (tip, plan.target));
    drop(store);
    let kept = usize::try_from(plan.target).expect("a count");
    assert_eq!(stored(&scratch), (plan.target, ids[..kept].to_vec()));
    assert_eq!(std::fs::read(&file).expect("the file"), before);
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(node.restore_path(), RestorePath::Replayed);
    assert_eq!(node.handle().below_anchor(), None);
    node.stop().expect("a clean stop");

    // A chain that does not enforce finality: the request at height 8 lands on block 7.
    let scratch = Scratch::new("anchor-rollback-unchanged-lifted");
    let (net, _, _) = synced(&scratch, false);
    let (tip, ids) = stored(&scratch);
    let mut store = scratch.open();
    let request = (Some(8), None);
    let judge = |milestones: &Milestones, store: &heartwood_blockchain::ChainStore| {
        let chain = chain_of(&net);
        rollback::plan_judged(
            store.database(),
            request,
            tip,
            milestones,
            &scratch.dir,
            chain,
        )
    };
    assert_eq!(
        judge(&milestones(true), &store),
        Err(RollbackRefusal::FirstEntry(FirstEntry::Changed))
    );
    let plan = judge(&net.milestones, &store).expect("a plan");
    assert_eq!((plan.current, plan.target), (tip, 7));
    rollback::roll_back(&mut store, &plan).expect("the rollback");
    drop(store);
    assert_eq!(stored(&scratch), (7, ids[..7].to_vec()));
    let node = start(&net, &scratch, false).expect("the node starts");
    assert_eq!(node.restore_path(), RestorePath::Replayed);
    node.stop().expect("a clean stop");
}

/// A store that holds blocks and no applied entry at height 1 (the state and the entries deleted
/// in one chunk by the production writer, as an earlier build's recovery step did): the command
/// refuses it on every chain, as the start does, naming height 1 and the remedy, and deletes
/// nothing.
#[test]
fn the_operator_rollback_of_a_store_with_no_applied_entry_at_height_1_is_refused() {
    for enforced in [true, false] {
        let name = format!("anchor-rollback-no-entry-{enforced}");
        let scratch = Scratch::new(&name);
        let (net, _, _) = synced(&scratch, enforced);
        let (tip, ids) = stored(&scratch);
        let mut store = scratch.open();
        let mut writer = store.begin().expect("a chunk");
        writer.delete_state().expect("the state tables");
        writer.delete_milestone_entries().expect("the entries");
        writer.commit().expect("the chunk");
        for file in [milestones(true), milestones(false)] {
            let chain = chain_of(&net);
            let request = (Some(8), None);
            let judged =
                rollback::plan_judged(store.database(), request, tip, &file, &scratch.dir, chain);
            let refusal = judged.expect_err("refused");
            assert_eq!(
                refusal,
                RollbackRefusal::FirstEntry(FirstEntry::Missing),
                "{name}"
            );
            assert_eq!(
                refusal.to_string(),
                "The rollback is refused: the store holds blocks and no applied milestone entry at height 1: delete the database and let the node sync again"
            );
        }
        drop(store);
        assert_eq!(stored(&scratch), (tip, ids), "{name}");
        let refused = start(&net, &scratch, false)
            .map(|_| ())
            .expect_err("refused");
        assert_eq!(refused, StartError::NoFirstEntry, "{name}");
    }
}

#[test]
fn the_refusal_names_the_anchor_its_id_and_the_file() {
    let scratch = Scratch::new("anchor-rollback-words");
    let file = finality_anchor::path_in(&scratch.dir);
    std::fs::create_dir_all(&scratch.dir).expect("the data directory");
    let record = AnchorRecord {
        chain_id: 7,
        genesis_hash: [3; 32],
        height: 20,
        block_id: BlockId::from_bytes([9; 32]),
    };
    finality_anchor::write(&file, &record).expect("written");
    let plan = |target| RollbackPlan {
        current: 30,
        requested: i64::from(target) + 1,
        round: 4,
        target,
    };
    let refusal = rollback::within_anchor(&plan(19), &file, (7, [3; 32])).expect_err("refused");
    let text = format!(
        "The rollback to height 19 is refused: it goes below the finality anchor at height 20 ({}). To go below the anchor, delete {} by hand first; the next start then has no anchor and syncs from its peers",
        "09".repeat(32),
        file.display()
    );
    assert_eq!(refusal.to_string(), text);
    assert_eq!(
        refusal.lines(),
        vec![
            (Level::Info, "Rolling back the blockchain".to_owned()),
            (Level::Info, "Last block height is: 30".to_owned()),
            (Level::Error, text),
        ]
    );
    // At the anchor and above it the rollback goes on; the file is only read.
    let before = std::fs::read(&file).expect("the file");
    for target in [20, 21, 29] {
        assert_eq!(
            rollback::within_anchor(&plan(target), &file, (7, [3; 32])),
            Ok(())
        );
    }
    assert_eq!(std::fs::read(&file).expect("the file"), before);
}

#[test]
fn a_file_the_start_would_refuse_refuses_the_rollback_whatever_the_target() {
    let scratch = Scratch::new("anchor-rollback-unread");
    let file = finality_anchor::path_in(&scratch.dir);
    std::fs::create_dir_all(&scratch.dir).expect("the data directory");
    let record = AnchorRecord {
        chain_id: 8,
        genesis_hash: [3; 32],
        height: 20,
        block_id: BlockId::from_bytes([9; 32]),
    };
    let plan = |target| RollbackPlan {
        current: 30,
        requested: i64::from(target) + 1,
        round: 4,
        target,
    };
    // A file of another chain id, written by the production writer.
    finality_anchor::write(&file, &record).expect("written");
    for target in [10, 25] {
        let refusal =
            rollback::within_anchor(&plan(target), &file, (7, [3; 32])).expect_err("refused");
        let RollbackRefusal::AnchorFile { current, refused } = &refusal else {
            panic!("{refusal:?}");
        };
        assert_eq!((*current, &refused.path), (30, &file));
        assert_eq!(
            refusal.to_string(),
            format!(
                "The rollback is refused: the finality anchor file is not read ({refused}), and the next start would stop on it too"
            )
        );
        assert_eq!(
            refusal.lines().last(),
            Some(&(Level::Error, refusal.to_string()))
        );
    }
    // The network's own file, readable by its group.
    let own = AnchorRecord {
        chain_id: 7,
        ..record
    };
    finality_anchor::write(&file, &own).expect("written");
    let mut permissions = std::fs::metadata(&file).expect("metadata").permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o640);
    std::fs::set_permissions(&file, permissions).expect("the mode");
    assert!(matches!(
        rollback::within_anchor(&plan(25), &file, (7, [3; 32])),
        Err(RollbackRefusal::AnchorFile { refused, .. }) if refused.path == file
    ));
}

#[test]
fn without_the_file_the_rollback_goes_below_and_the_start_begins_at_the_genesis_anchor() {
    let scratch = Scratch::new("anchor-rollback-no-file");
    let (net, blocks, record) = anchored_chain(&scratch);
    let file = finality_anchor::path_in(&scratch.dir);
    // The manual step: the file is deleted by hand.
    std::fs::remove_file(&file).expect("the file removed");
    let mut store = scratch.open();
    let tip = store
        .database()
        .tip_height()
        .expect("a tip")
        .expect("blocks");
    let request = (Some(i64::from(record.height)), None);
    let plan = rollback::plan_on(store.database(), request, tip, &net.milestones).expect("a plan");
    assert!(plan.target < record.height, "{plan:?}");
    assert_eq!(
        rollback::within_anchor(&plan, &file, chain_of(&net)),
        Ok(())
    );
    rollback::roll_back(&mut store, &plan).expect("the rollback");
    drop(store);
    assert!(!file.exists());

    // The start replays the blocks that are left from the genesis block and holds no anchor: no
    // forging hold, and the floor is the finalized height of the blocks left, below the deleted
    // anchor. A missing file is the genesis anchor (height 1), and a start writes the file whenever
    // its local finalized height is above the file's: this start writes that floor, with the block
    // there.
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(
        node.handle().status().expect("a status").height,
        plan.target
    );
    assert_eq!(node.handle().below_anchor(), None);
    let refused = node.handle().remove_blocks_blocking(plan.target);
    let Err(NodeError::Revert(RevertRefusal::BelowFinalized { floor })) = refused else {
        panic!("the removal below the floor is refused: {refused:?}");
    };
    assert!(floor > 1 && floor < record.height, "{floor}");
    let at = usize::try_from(floor - 2).expect("an index");
    assert_eq!(
        held(&net, &scratch),
        Some(anchor(&net, floor, id_of(&blocks[at])))
    );
    // It syncs the rest, one job a block, and writes the file again after each commit that raises
    // the finalized height.
    let below = usize::try_from(plan.target - 1).expect("an index");
    for bytes in &blocks[below..] {
        feed(&node, std::slice::from_ref(bytes), height_of(bytes));
    }
    node.stop().expect("a clean stop");
    assert_eq!(held(&net, &scratch), Some(record));
}

/// A relay on which a demotion has happened, its chain then grown until a round ends at or above
/// the finalized height it served: the operator's rollback is judged against the anchor the relay
/// wrote. Every target below it is refused with the lines the command logs and changes nothing; a
/// target at it or above is carried out, the file stays as it was, and the relay starts on the
/// chain left with the anchor's height as its floor.
#[test]
fn after_a_demotion_the_operator_rollback_below_the_anchor_is_refused_and_at_it_goes_on() {
    let scratch = Scratch::new("anchor-rollback-after-demotion");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let slots: Vec<u32> = thirteen_slots().collect();
    // The honest chain to height 12, then the double sign of the slot of height 13 on it: one
    // block empty (the honest chain's own), one that holds a transfer.
    let (blocks, mut state, mut last_own) = prefix(&net, slots[..11].iter().copied());
    let first = forge_by(&net, &state, (slots[11], None), &last_own);
    let transfer = net.transfer(&state, 0, net.others[1].address, 1_000);
    let second = forge_with(&net, &state, (slots[11], None), &last_own, &[transfer]);
    assert_ne!(id_of(&first), id_of(&second));
    let node = start(&net, &scratch, true).expect("the node starts");
    let fed = [blocks, vec![first]].concat();
    fed_one_a_job(&node, &fed, None, &fed);
    // The second block demotes the tip: the node stands on its parent.
    feed(&node, std::slice::from_ref(&second), state.height());
    wait_tip(&node, state.height());
    let status = node.handle().status().expect("a status");
    assert_eq!((status.height, status.id), (state.height(), state.tip().id));

    // The chain goes on from the parent, one job a block, until a block at or above the height
    // of the file ends its round below the tip (so that a rollback can land at it or above).
    let mut slot_of: Vec<u32> = slots[..11].to_vec();
    let mut slot = slots[11] + 1;
    let anchor = loop {
        assert!(slot < 80, "a round ends at or above the anchor");
        let bytes = forge_by(&net, &state, (slot, None), &last_own);
        let processed = (net.process(&mut state, bytes.clone(), LATE)).expect("a valid block");
        last_own.insert(
            Address::from_bytes(processed.block.block.producer),
            state.height(),
        );
        feed(&node, std::slice::from_ref(&bytes), state.height());
        slot_of.push(slot);
        slot += 1;
        let record = held(&net, &scratch).expect("a file");
        // slot_of[i] is the slot of the block at height i + 2.
        let ends = (0..slot_of.len() - 1).any(|i| {
            let height = u32::try_from(i).expect("a height") + 2;
            height >= record.height && slot_of[i] / 4 != slot_of[i + 1] / 4
        });
        if ends {
            break record;
        }
    };
    node.stop().expect("a clean stop");

    let file = finality_anchor::path_in(&scratch.dir);
    let before = std::fs::read(&file).expect("the file");
    let (tip, ids) = stored(&scratch);
    assert_eq!(tip, state.height());
    let store = scratch.open();
    let (mut refused, mut lowest_taken): (u32, Option<RollbackPlan>) = (0, None);
    let requests = (2..=i64::from(tip))
        .map(|height| (Some(height), None))
        .chain((1..i64::from(tip)).map(|number| (None, Some(number))));
    for request in requests {
        let Ok(plan) = rollback::plan_on(store.database(), request, tip, &net.milestones) else {
            continue;
        };
        let target = plan.target;
        match rollback::judge(plan, &net.milestones, &scratch.dir, chain_of(&net)) {
            Err(refusal) => {
                assert!(target < anchor.height, "{request:?}");
                let words = format!(
                    "The rollback to height {target} is refused: it goes below the finality anchor at height {} ({}). To go below the anchor, delete {} by hand first; the next start then has no anchor and syncs from its peers",
                    anchor.height,
                    hex::encode(anchor.block_id.as_bytes()),
                    file.display()
                );
                assert_eq!(
                    refusal.lines(),
                    vec![
                        (Level::Info, "Rolling back the blockchain".to_owned()),
                        (Level::Info, format!("Last block height is: {tip}")),
                        (Level::Error, words),
                    ],
                    "{request:?}"
                );
                refused += 1;
            }
            Ok(plan) => {
                assert!(plan.target >= anchor.height, "{request:?}");
                let lower = match &lowest_taken {
                    Some(taken) => plan.target < taken.target,
                    None => true,
                };
                if lower {
                    lowest_taken = Some(plan);
                }
            }
        }
    }
    assert!(refused > 0, "a target below the anchor");
    let plan = lowest_taken.expect("a target at the anchor or above");
    // The refusals changed nothing.
    drop(store);
    assert_eq!(stored(&scratch), (tip, ids.clone()));
    assert_eq!(std::fs::read(&file).expect("the file"), before);

    // The rollback at the anchor or above is carried out; the file is not touched.
    let mut store = scratch.open();
    rollback::roll_back(&mut store, &plan).expect("the rollback");
    drop(store);
    let kept = usize::try_from(plan.target).expect("a count");
    assert_eq!(stored(&scratch), (plan.target, ids[..kept].to_vec()));
    assert_eq!(std::fs::read(&file).expect("the file"), before);
    // The relay starts on the chain left: the anchored block is there, and the floor is its height.
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(
        node.handle().status().expect("a status").height,
        plan.target
    );
    assert_eq!(node.handle().below_anchor(), None);
    assert_eq!(
        node.handle()
            .remove_blocks_blocking(plan.target - anchor.height + 1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: anchor.height
        }))
    );
    node.stop().expect("a clean stop");
}

/// The rollback after a demotion of the test above, on a relay that starts from its stored records:
/// after the demotion the relay stops and starts again from the records of the parent it stands
/// on, and its chain then grows as above. Every target below the anchor is refused with the lines
/// the command logs, and after the refusals the store still starts from its records at the tip. A
/// target at the anchor or above is carried out: it clears the state tables, so the next start
/// replays the chain left from the genesis block and writes the records again, and the relay
/// starts from them on the chain left with the anchor's height as its floor.
#[test]
fn after_a_demotion_and_a_start_from_the_records_the_rollback_below_the_anchor_is_refused() {
    let scratch = Scratch::new("anchor-rollback-after-demotion-records");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let slots: Vec<u32> = thirteen_slots().collect();
    // The honest chain to height 12, then the double sign of the slot of height 13 on it.
    let (blocks, mut state, mut last_own) = prefix(&net, slots[..11].iter().copied());
    let first = forge_by(&net, &state, (slots[11], None), &last_own);
    let transfer = net.transfer(&state, 0, net.others[1].address, 1_000);
    let second = forge_with(&net, &state, (slots[11], None), &last_own, &[transfer]);
    assert_ne!(id_of(&first), id_of(&second));
    let node = start(&net, &scratch, true).expect("the node starts");
    let fed = [blocks, vec![first]].concat();
    fed_one_a_job(&node, &fed, None, &fed);
    feed(&node, std::slice::from_ref(&second), state.height());
    wait_tip(&node, state.height());
    node.stop().expect("a clean stop");

    // The relay starts again from the records of the parent it stands on.
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(node.restore_path(), RestorePath::FromRecords);
    let status = node.handle().status().expect("a status");
    assert_eq!((status.height, status.id), (state.height(), state.tip().id));

    // The chain goes on from the parent, one job a block, until a block at or above the height
    // of the file ends its round below the tip.
    let mut slot_of: Vec<u32> = slots[..11].to_vec();
    let mut slot = slots[11] + 1;
    let anchor = loop {
        assert!(slot < 80, "a round ends at or above the anchor");
        let bytes = forge_by(&net, &state, (slot, None), &last_own);
        let processed = (net.process(&mut state, bytes.clone(), LATE)).expect("a valid block");
        last_own.insert(
            Address::from_bytes(processed.block.block.producer),
            state.height(),
        );
        feed(&node, std::slice::from_ref(&bytes), state.height());
        slot_of.push(slot);
        slot += 1;
        let record = held(&net, &scratch).expect("a file");
        // slot_of[i] is the slot of the block at height i + 2.
        let ends = (0..slot_of.len() - 1).any(|i| {
            let height = u32::try_from(i).expect("a height") + 2;
            height >= record.height && slot_of[i] / 4 != slot_of[i + 1] / 4
        });
        if ends {
            break record;
        }
    };
    node.stop().expect("a clean stop");

    let file = finality_anchor::path_in(&scratch.dir);
    let before = std::fs::read(&file).expect("the file");
    let (tip, ids) = stored(&scratch);
    assert_eq!(tip, state.height());
    let store = scratch.open();
    let (mut refused, mut lowest_taken): (u32, Option<RollbackPlan>) = (0, None);
    let requests = (2..=i64::from(tip))
        .map(|height| (Some(height), None))
        .chain((1..i64::from(tip)).map(|number| (None, Some(number))));
    for request in requests {
        let Ok(plan) = rollback::plan_on(store.database(), request, tip, &net.milestones) else {
            continue;
        };
        let target = plan.target;
        match rollback::judge(plan, &net.milestones, &scratch.dir, chain_of(&net)) {
            Err(refusal) => {
                assert!(target < anchor.height, "{request:?}");
                let words = format!(
                    "The rollback to height {target} is refused: it goes below the finality anchor at height {} ({}). To go below the anchor, delete {} by hand first; the next start then has no anchor and syncs from its peers",
                    anchor.height,
                    hex::encode(anchor.block_id.as_bytes()),
                    file.display()
                );
                assert_eq!(
                    refusal.lines(),
                    vec![
                        (Level::Info, "Rolling back the blockchain".to_owned()),
                        (Level::Info, format!("Last block height is: {tip}")),
                        (Level::Error, words),
                    ],
                    "{request:?}"
                );
                refused += 1;
            }
            Ok(plan) => {
                assert!(plan.target >= anchor.height, "{request:?}");
                let lower = match &lowest_taken {
                    Some(taken) => plan.target < taken.target,
                    None => true,
                };
                if lower {
                    lowest_taken = Some(plan);
                }
            }
        }
    }
    assert!(refused > 0, "a target below the anchor");
    let plan = lowest_taken.expect("a target at the anchor or above");
    // The refusals changed nothing: the store starts from its records at the tip.
    drop(store);
    assert_eq!(stored(&scratch), (tip, ids.clone()));
    assert_eq!(std::fs::read(&file).expect("the file"), before);
    let mut store = scratch.open();
    let started =
        restore(&mut store, net.as_ref(), &net.pinned, &net.genesis.bytes).expect("a start");
    assert_eq!(started.path, RestorePath::FromRecords);
    assert_eq!(started.state, state);
    drop(store);

    // The rollback at the anchor or above is carried out; the file is not touched. The state
    // tables are cleared: the next start replays the chain left and writes its records again.
    let mut store = scratch.open();
    rollback::roll_back(&mut store, &plan).expect("the rollback");
    drop(store);
    let kept = usize::try_from(plan.target).expect("a count");
    assert_eq!(stored(&scratch), (plan.target, ids[..kept].to_vec()));
    assert_eq!(std::fs::read(&file).expect("the file"), before);
    let mut store = scratch.open();
    let replayed =
        restore(&mut store, net.as_ref(), &net.pinned, &net.genesis.bytes).expect("a start");
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(replayed.reason, Some(ReplayReason::NoState));
    assert_eq!(replayed.state.height(), plan.target);
    assert_eq!(
        Some(*replayed.state.tip().id.as_bytes()),
        ids[kept - 1],
        "the block left at the target"
    );
    drop(store);
    // The relay starts from those records on the chain left, the floor at the anchor's height.
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(node.restore_path(), RestorePath::FromRecords);
    assert_eq!(
        node.handle().status().expect("a status").height,
        plan.target
    );
    assert_eq!(node.handle().below_anchor(), None);
    assert_eq!(
        node.handle()
            .remove_blocks_blocking(plan.target - anchor.height + 1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: anchor.height
        }))
    );
    node.stop().expect("a clean stop");
}

/// A relay's node on the store of `scratch` (the anchor file of its data directory read) whose
/// configuration holds `milestones` instead of the ones `net` was forged under.
fn start_configured(
    net: &Arc<Net>,
    scratch: &Scratch,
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
    parts.anchor_path = Some(finality_anchor::path_in(&scratch.dir));
    Node::spawn(config, parts, BlockProcessor)
}

/// After a demotion on a relay that enforces finality, `snapshot rollback` at the anchor and then
/// `state clear` (the store steps of the two commands) keep the applied milestone entries at or
/// below the tip they leave. The next start of the relay compares them with its file: with a
/// changed entry at or below the tip (the first entry, or one added at height 3) it is refused and
/// names that height, and nothing is written; with the unchanged file it replays the chain left
/// from the genesis block, keeps the entries, and stands at the rollback's target with the
/// anchor's height as its floor; the start after it reads the records the replay wrote.
#[test]
fn after_a_demotion_a_rollback_at_the_anchor_and_a_state_clear_the_start_compares_the_kept_entries()
{
    let scratch = Scratch::new("anchor-rollback-clear-entries");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let slots: Vec<u32> = thirteen_slots().collect();
    // The honest chain to height 12, then the double sign of the slot of height 13 on it.
    let (blocks, mut state, mut last_own) = prefix(&net, slots[..11].iter().copied());
    let first = forge_by(&net, &state, (slots[11], None), &last_own);
    let transfer = net.transfer(&state, 0, net.others[1].address, 1_000);
    let second = forge_with(&net, &state, (slots[11], None), &last_own, &[transfer]);
    assert_ne!(id_of(&first), id_of(&second));
    let node = start(&net, &scratch, true).expect("the node starts");
    let fed = [blocks, vec![first]].concat();
    fed_one_a_job(&node, &fed, None, &fed);
    // The second block demotes the tip: the node stands on its parent.
    feed(&node, std::slice::from_ref(&second), state.height());
    wait_tip(&node, state.height());
    let status = node.handle().status().expect("a status");
    assert_eq!((status.height, status.id), (state.height(), state.tip().id));

    // The chain goes on from the parent, one job a block, until a block at or above the height
    // of the file ends its round below the tip.
    let mut slot_of: Vec<u32> = slots[..11].to_vec();
    let mut slot = slots[11] + 1;
    let anchor = loop {
        assert!(slot < 80, "a round ends at or above the anchor");
        let bytes = forge_by(&net, &state, (slot, None), &last_own);
        let processed = (net.process(&mut state, bytes.clone(), LATE)).expect("a valid block");
        last_own.insert(
            Address::from_bytes(processed.block.block.producer),
            state.height(),
        );
        feed(&node, std::slice::from_ref(&bytes), state.height());
        slot_of.push(slot);
        slot += 1;
        let record = held(&net, &scratch).expect("a file");
        // slot_of[i] is the slot of the block at height i + 2.
        let ends = (0..slot_of.len() - 1).any(|i| {
            let height = u32::try_from(i).expect("a height") + 2;
            height >= record.height && slot_of[i] / 4 != slot_of[i + 1] / 4
        });
        if ends {
            break record;
        }
    };
    node.stop().expect("a clean stop");
    let file = finality_anchor::path_in(&scratch.dir);
    let before = std::fs::read(&file).expect("the file");
    let (tip, ids) = stored(&scratch);
    assert_eq!(tip, state.height());

    // `snapshot rollback` at the anchor: the lowest target the command takes.
    let mut store = scratch.open();
    let plan = (2..=i64::from(tip))
        .filter_map(|height| {
            rollback::plan_on(store.database(), (Some(height), None), tip, &net.milestones).ok()
        })
        .filter_map(|plan| {
            rollback::judge(plan, &net.milestones, &scratch.dir, chain_of(&net)).ok()
        })
        .min_by_key(|plan| plan.target)
        .expect("a target at the anchor or above");
    assert!(plan.target >= anchor.height);
    assert!(plan.target < tip);
    rollback::roll_back(&mut store, &plan).expect("the rollback");
    // `state clear` on the store the rollback left.
    rollback::clear_state(store.database_mut()).expect("the clear");
    let entries = store.database().milestone_entries().expect("the entries");
    assert_eq!(
        entries.iter().map(|entry| entry.height).collect::<Vec<_>>(),
        [1],
        "the applied entry at or below the kept tip stays"
    );
    assert!((store.database().state_records().expect("read").chain).is_empty());
    drop(store);
    let kept = usize::try_from(plan.target).expect("a count");
    assert_eq!(stored(&scratch), (plan.target, ids[..kept].to_vec()));

    // A changed entry at or below the tip: the start is refused and names its height; nothing is
    // written, and the entries the commands kept stay.
    for (at_3, height) in [(false, 1), (true, 3)] {
        let refused = match start_configured(&net, &scratch, changed_milestones(true, at_3)) {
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
        let store = scratch.open();
        assert_eq!(
            store.database().milestone_entries().expect("the entries"),
            entries
        );
        assert!((store.database().state_records().expect("read").chain).is_empty());
        drop(store);
        assert_eq!(stored(&scratch), (plan.target, ids[..kept].to_vec()));
        assert_eq!(std::fs::read(&file).expect("the file"), before);
    }

    // The unchanged file: the relay replays the chain left and stands at the target, the floor at
    // the anchor's height; the entries stay; the next start reads the records the replay wrote.
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(node.restore_path(), RestorePath::Replayed);
    let status = node.handle().status().expect("a status");
    assert_eq!(
        (status.height, Some(*status.id.as_bytes())),
        (plan.target, ids[kept - 1])
    );
    assert_eq!(node.handle().below_anchor(), None);
    assert_eq!(
        node.handle()
            .remove_blocks_blocking(plan.target - anchor.height + 1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: anchor.height
        }))
    );
    node.stop().expect("a clean stop");
    assert_eq!(
        scratch
            .open()
            .database()
            .milestone_entries()
            .expect("the entries"),
        entries
    );
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(node.restore_path(), RestorePath::FromRecords);
    assert_eq!(
        node.handle().status().expect("a status").height,
        plan.target
    );
    node.stop().expect("a clean stop");
}

/// A relay's node on the scratch store of `scratch` with the anchor file `file`.
fn start_with_file(net: &Arc<Net>, scratch: &Scratch, file: &Path) -> Node {
    start_watched(net, scratch, file, AwayAtRevert::default())
}

/// The test's commit observer: once armed with two paths, the first time the node takes blocks
/// back it renames the first to the second. Armed with the anchor directory and the path away
/// from it, every write of the file after that point fails (an environment fault at a known point,
/// as a crash right after the store's commit leaves the file); armed the other way round, the
/// directory is back from that point on. Unarmed it does nothing.
#[derive(Clone, Default)]
struct AwayAtRevert(Arc<Mutex<Option<(PathBuf, PathBuf)>>>);

impl AwayAtRevert {
    fn arm(&self, dir: &Path, away: &Path) {
        *self.0.lock().expect("the arm") = Some((dir.to_owned(), away.to_owned()));
    }
}

impl CommitObserver for AwayAtRevert {
    fn applied(&mut self, _state: &State, _block: &[u8], _applied: &Applied) {}

    fn reverted(&mut self, _state: &State) {
        if let Some((dir, away)) = self.0.lock().expect("the arm").take() {
            std::fs::rename(&dir, &away).expect("the directory moved away");
        }
    }

    fn restarted(&mut self, _state: &State) {}
}

/// [`start_with_file`] with `observer` as the node's commit observer.
fn start_watched(
    net: &Arc<Net>,
    scratch: &Scratch,
    file: &Path,
    observer: impl CommitObserver + 'static,
) -> Node {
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
    parts.anchor_path = Some(file.to_owned());
    parts.observer = Box::new(observer);
    Node::spawn(config, parts, BlockProcessor).expect("the node starts")
}

/// The anchor file `file` read for `net`.
fn held_at(net: &Net, file: &Path) -> Option<AnchorRecord> {
    finality_anchor::read(
        file,
        net.chain_scope.chain.chain_id,
        &net.pinned.genesis_hash,
    )
    .expect("a file that reads")
}

/// The anchor of `net` at `height` with the id of the honest chain's block there (`blocks[n]` is
/// at height `n + 2`).
fn anchor_in(net: &Net, blocks: &[Vec<u8>], height: u32) -> AnchorRecord {
    let at = usize::try_from(height - 2).expect("an index");
    anchor(net, height, id_of(&blocks[at]))
}

/// The inode of `file`: every write of the anchor file renames a new file over it, so an inode
/// that stays the same as a [`Kept`] one is a file that was not written.
fn inode(file: &Path) -> u64 {
    std::fs::metadata(file).expect("the file").ino()
}

/// The anchor file held open while a test looks for writes. A write renames a new file over the
/// path and frees the old inode, and a second write can be given that freed number back, so an
/// inode compared with a number alone misses an even count of writes. While the old file is held
/// open its inode is not freed, so any number of writes leaves the path on another inode.
struct Kept {
    _open: std::fs::File,
    ino: u64,
}

fn kept(file: &Path) -> Kept {
    let open = std::fs::File::open(file).expect("the file");
    let ino = open.metadata().expect("its metadata").ino();
    assert_eq!(ino, inode(file));
    Kept { _open: open, ino }
}

/// The anchor file of a relay in a directory of its own, `<scratch>/anchor`, and the path the
/// tests move that directory to while its writes must fail (the directory is not there).
fn anchor_dir(scratch: &Scratch) -> (PathBuf, PathBuf, PathBuf) {
    let dir = scratch.dir.join("anchor");
    std::fs::create_dir_all(&dir).expect("the directory");
    let file = dir.join(finality_anchor::FILE_NAME);
    (dir, scratch.dir.join("anchor-away"), file)
}

/// The crash window: a relay's store commits the blocks that raise its finalized height to F while
/// the file's writes after them are missing (the file's directory is not there; a crash between
/// the store's commit and the file's write leaves the same), so the file lags below F. The next
/// start serves F at once with no further raise; its tally steps back (the node's own removal)
/// and it stops; after a further start no block at or below F is removed, because the start
/// wrote F before it served it.
#[test]
fn a_block_served_as_final_above_a_lagging_file_is_not_reverted_after_a_start_a_step_back_and_a_restart()
 {
    let scratch = Scratch::new("anchor-crash-window");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, state) = honest_chain(&net, thirteen_slots());
    let tip = state.height();
    let (dir, away, file) = anchor_dir(&scratch);
    // Run 1: heights 2 to 10 are committed and the file follows them.
    let node = start_with_file(&net, &scratch, &file);
    one_a_job(&node, &blocks[..9]);
    let written = served(&node);
    assert_eq!(
        held_at(&net, &file),
        Some(anchor_in(&net, &blocks, written))
    );
    // Heights 11 to 14 are committed, and every write after them is missing.
    std::fs::rename(&dir, &away).expect("the directory moved away");
    one_a_job(&node, &blocks[9..]);
    let highest = served(&node);
    assert_eq!(highest, highest_finalized(&net, &blocks));
    assert!(highest > written);
    node.stop().expect("a clean stop");
    std::fs::rename(&away, &dir).expect("the directory moved back");
    assert_eq!(
        held_at(&net, &file),
        Some(anchor_in(&net, &blocks, written))
    );

    // Run 2: it serves F from its stored chain at once, then steps back below F.
    let node = start_with_file(&net, &scratch, &file);
    assert_eq!(served(&node), highest);
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - highest),
        Ok(tip - highest)
    );
    assert!(served(&node) < highest);
    node.stop().expect("a clean stop");

    // Run 3: the block at F, served as final by runs 1 and 2, is not removed.
    let node = start_with_file(&net, &scratch, &file);
    assert_eq!(node.handle().below_anchor(), None);
    assert_eq!(
        node.handle().remove_blocks_blocking(1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: highest
        }))
    );
    assert_eq!(node.handle().status().expect("a status").height, highest);
    node.stop().expect("a clean stop");
    assert_eq!(
        held_at(&net, &file),
        Some(anchor_in(&net, &blocks, highest))
    );
}

/// A start whose floor is above the file's height writes the file before the node serves a
/// figure: with no file at all (a store synced by a node without the file), and with a file
/// that holds a lower height.
#[test]
fn a_start_whose_floor_is_above_the_file_writes_it_before_it_serves() {
    let scratch = Scratch::new("anchor-start-write");
    let (net, blocks, finalized) = synced(&scratch, true);
    let file = finality_anchor::path_in(&scratch.dir);
    assert!(!file.exists());
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(
        held(&net, &scratch),
        Some(anchor_in(&net, &blocks, finalized))
    );
    assert_eq!(served(&node), finalized);
    node.stop().expect("a clean stop");

    // A file at the height of the first block above the genesis block, with that block's id.
    finality_anchor::write(&file, &anchor_in(&net, &blocks, 2)).expect("written");
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(
        held(&net, &scratch),
        Some(anchor_in(&net, &blocks, finalized))
    );
    node.stop().expect("a clean stop");
}

/// A start whose file holds the floor writes nothing: after a plain stop (the file holds the
/// figure served) and after a step-back (the tally at the stored tip is below the file's height,
/// and the floor is the file's).
#[test]
fn a_start_whose_file_is_at_or_above_the_floor_writes_nothing() {
    let scratch = Scratch::new("anchor-start-no-write");
    let (net, blocks, record) = anchored_chain(&scratch);
    let file = finality_anchor::path_in(&scratch.dir);
    let before = kept(&file);
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(served(&node), record.height);
    let tip = node.handle().status().expect("a status").height;
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - record.height),
        Ok(tip - record.height)
    );
    assert!(served(&node) < record.height);
    node.stop().expect("a clean stop");
    assert_eq!(inode(&file), before.ino);

    let node = start(&net, &scratch, true).expect("the node starts");
    assert!(served(&node) < record.height);
    assert_eq!(
        node.handle().remove_blocks_blocking(1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: record.height
        }))
    );
    node.stop().expect("a clean stop");
    assert_eq!(inode(&file), before.ino);
    assert_eq!(
        held(&net, &scratch),
        Some(anchor_in(&net, &blocks, record.height))
    );
}

/// A commit that leaves the floor at the file's height writes nothing; the next raise writes.
#[test]
fn a_relay_writes_nothing_while_the_file_holds_the_floor() {
    let scratch = Scratch::new("anchor-steady");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start(&net, &scratch, true).expect("the node starts");
    // Heights 2 to 10, then height 11, which leaves the finalized height where height 10 put it.
    one_a_job(&node, &blocks[..9]);
    let written = served(&node);
    let before = kept(&file);
    one_a_job(&node, &blocks[9..10]);
    assert_eq!(served(&node), written);
    assert_eq!(inode(&file), before.ino);
    // Height 12 raises it: written.
    one_a_job(&node, &blocks[10..11]);
    assert!(served(&node) > written);
    assert_ne!(inode(&file), before.ino);
    assert_eq!(
        held(&net, &scratch),
        Some(anchor_in(&net, &blocks, served(&node)))
    );
    node.stop().expect("a clean stop");
}

/// A write that fails is tried again at the next commit while the floor is above the file's
/// height, a commit that does not raise the floor included.
#[test]
fn a_failed_write_is_tried_again_at_the_next_commit_while_the_floor_is_above_the_file() {
    let scratch = Scratch::new("anchor-retry-commit");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let (dir, away, file) = anchor_dir(&scratch);
    let node = start_with_file(&net, &scratch, &file);
    // Heights 2 to 12: the file follows the figure served.
    one_a_job(&node, &blocks[..11]);
    let written = served(&node);
    assert_eq!(
        held_at(&net, &file),
        Some(anchor_in(&net, &blocks, written))
    );
    // Height 13 raises the figure; its write fails.
    std::fs::rename(&dir, &away).expect("the directory moved away");
    one_a_job(&node, &blocks[11..12]);
    let highest = served(&node);
    assert!(highest > written);
    std::fs::rename(&away, &dir).expect("the directory moved back");
    assert_eq!(
        held_at(&net, &file),
        Some(anchor_in(&net, &blocks, written))
    );
    // Height 14 does not raise it, and the file is written.
    one_a_job(&node, &blocks[12..]);
    assert_eq!(served(&node), highest);
    assert_eq!(
        held_at(&net, &file),
        Some(anchor_in(&net, &blocks, highest))
    );
    node.stop().expect("a clean stop");
}

/// A write that failed, then the node's own removal below the figure served before any commit
/// that applies blocks made the write, then a restart: the removal makes the owed write first, so
/// the restart's floor is the figure served and the block there is not reverted.
#[test]
fn a_failed_write_then_a_removal_then_a_restart_keeps_the_block_served_as_final() {
    let scratch = Scratch::new("anchor-removal-owed");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let (dir, away, file) = anchor_dir(&scratch);
    let node = start_with_file(&net, &scratch, &file);
    // Heights 2 to 12: the file follows the figure served.
    one_a_job(&node, &blocks[..11]);
    let written = served(&node);
    assert_eq!(
        held_at(&net, &file),
        Some(anchor_in(&net, &blocks, written))
    );
    // Height 13 raises the figure; its write fails.
    std::fs::rename(&dir, &away).expect("the directory moved away");
    one_a_job(&node, &blocks[11..12]);
    let highest = served(&node);
    assert!(highest > written);
    std::fs::rename(&away, &dir).expect("the directory moved back");
    // The node's own removal down to the figure served: the tally steps back below it.
    let tip = node.handle().status().expect("a status").height;
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - highest),
        Ok(tip - highest)
    );
    assert!(served(&node) < highest);
    node.stop().expect("a clean stop");
    // The restart's floor is the figure served: the block there is not removed.
    let node = start_with_file(&net, &scratch, &file);
    assert_eq!(
        node.handle().remove_blocks_blocking(1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: highest
        }))
    );
    node.stop().expect("a clean stop");
    assert_eq!(
        held_at(&net, &file),
        Some(anchor_in(&net, &blocks, highest))
    );
}

/// A start whose write fails goes on and serves; the next commit, which does not raise the
/// figure, writes it.
#[test]
fn a_start_whose_write_fails_goes_on_and_the_next_commit_writes() {
    let scratch = Scratch::new("anchor-start-fails");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    // A node without the file syncs heights 2 to 13.
    let node = start(&net, &scratch, false).expect("the node starts");
    one_a_job(&node, &blocks[..12]);
    let finalized = served(&node);
    node.stop().expect("a clean stop");
    // A relay's start with its anchor directory away: the write fails, the node serves.
    let (dir, away, file) = anchor_dir(&scratch);
    std::fs::rename(&dir, &away).expect("the directory moved away");
    let node = start_with_file(&net, &scratch, &file);
    assert_eq!(served(&node), finalized);
    std::fs::rename(&away, &dir).expect("the directory moved back");
    assert_eq!(held_at(&net, &file), None);
    // Height 14 does not raise the figure, and the file is written.
    one_a_job(&node, &blocks[12..]);
    assert_eq!(served(&node), finalized);
    assert_eq!(
        held_at(&net, &file),
        Some(anchor_in(&net, &blocks, finalized))
    );
    node.stop().expect("a clean stop");
}

/// A fork whose winning branch finalizes less than the branch it replaces: the prefix (slots 1 to
/// 4, heights 2 to 5); the held branch `held` from slot 5 by the validators other than the one at
/// position 1 of that round's order (heights 6 to 10, slots 6, 7, 9, 10 and 11), after which the
/// finalized height is 5; and the branch `wins` by every validator from slot 12 (heights 6 to 10,
/// slots 12 to 16): its `MHP` at height 10 is above the held branch's, so its five blocks win, and
/// its finalized height there is below 5. The two branches use no slot in common, so no
/// validator signs two blocks for one slot.
struct LowerWinner {
    net: Arc<Net>,
    prefix: Vec<Vec<u8>>,
    held: Vec<Vec<u8>>,
    wins: Vec<Vec<u8>>,
    /// The finalized height after the held branch (the figure the node serves).
    finalized: u32,
    /// The finalized height after the held branch's fourth block.
    before: u32,
}

fn lower_winner() -> LowerWinner {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (prefix_blocks, state, last_own) = prefix(&net, 1..=4);
    assert_eq!(state.height(), 5);
    let skipped = round_for(&net, &state, 5).order()[1];
    let (held, held_state) = branch(&net, (&state, &last_own), 5, 5, |p| *p != skipped);
    let (wins, wins_state) = branch(&net, (&state, &last_own), 12, 5, |_| true);
    let chain = |blocks: &[Vec<u8>]| [prefix_blocks.clone(), blocks.to_vec()].concat();
    let finalized = highest_finalized(&net, &chain(&held));
    let before = highest_finalized(&net, &chain(&held[..4]));
    assert_eq!(
        finalized,
        held_state.tally().expect("a tally").finalized_height()
    );
    // The figure served is raised by the held branch's last block, to the common block at most
    // (a switch above it is allowed), and the winner finalizes less.
    assert!(before < finalized && finalized <= state.height());
    let winner = wins_state.tally().expect("a tally").finalized_height();
    assert!(winner < finalized, "{winner} {finalized}");
    let mhp = |blocks: &[Vec<u8>]| {
        let last = blocks.last().expect("a block");
        decode_block(last, |version, _| version == 1, true)
            .expect("a block")
            .header
            .max_height_prevoted
    };
    assert!(mhp(&wins) > mhp(&held));
    // No shorter prefix of the winner wins: the switch takes all five in one commit.
    for n in 1..wins.len() {
        assert!(mhp(&wins[..n]) <= mhp(&held), "{n}");
    }
    LowerWinner {
        net,
        prefix: prefix_blocks,
        held,
        wins,
        finalized,
        before,
    }
}

/// The page of the winning branch after the prefix of `fork`.
fn winning_page(fork: &LowerWinner) -> BranchOffer {
    BranchOffer {
        common: 5,
        parent: id_of(fork.prefix.last().expect("a block")),
        ids: fork.wins.iter().map(|bytes| id_of(bytes)).collect(),
        blocks: (fork.wins.iter())
            .map(|bytes| IncomingBlock {
                bytes: bytes.clone(),
            })
            .collect(),
        received: None,
    }
}

/// Offer `offer` to `node` and answer the outcome.
fn offered(node: &Node, offer: BranchOffer) -> SwitchOutcome {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(node.handle().offer_branch(offer))
        .expect("an answer")
}

/// The anchor of the network of `fork` at `height`, a height of its prefix.
fn anchor_of(fork: &LowerWinner, height: u32) -> AnchorRecord {
    anchor_in(&fork.net, &fork.prefix, height)
}

/// A write that failed, then a branch switch that takes blocks back and steps the tally back below
/// the figure served, with every write after the switch's commit failing too (as a crash right
/// after that commit leaves the file), then a restart: the switch makes the owed write before its
/// first revert, so the restart's floor is the figure served and the block there is not reverted.
#[test]
fn a_failed_write_then_a_branch_switch_then_a_restart_keeps_the_block_served_as_final() {
    let scratch = Scratch::new("anchor-switch-owed");
    let fork = lower_winner();
    let (dir, away, file) = anchor_dir(&scratch);
    let observer = AwayAtRevert::default();
    let node = start_watched(&fork.net, &scratch, &file, observer.clone());
    // The prefix and the held branch's first four blocks: the file follows the figure served.
    one_a_job(&node, &fork.prefix);
    one_a_job(&node, &fork.held[..4]);
    assert_eq!(served(&node), fork.before);
    assert_eq!(
        held_at(&fork.net, &file),
        Some(anchor_of(&fork, fork.before))
    );
    // The held branch's last block raises the figure; its write fails.
    std::fs::rename(&dir, &away).expect("the directory moved away");
    one_a_job(&node, &fork.held[4..]);
    assert_eq!(served(&node), fork.finalized);
    std::fs::rename(&away, &dir).expect("the directory moved back");
    assert_eq!(
        held_at(&fork.net, &file),
        Some(anchor_of(&fork, fork.before))
    );
    // The switch to the winning branch; from its first revert on, every write fails.
    observer.arm(&dir, &away);
    assert_eq!(
        offered(&node, winning_page(&fork)),
        SwitchOutcome::Applied {
            removed: 5,
            holds_last: true
        }
    );
    let tip = node.handle().status().expect("a status");
    assert_eq!(tip.id, id_of(fork.wins.last().expect("a block")));
    assert!(served(&node) < fork.finalized);
    node.stop().expect("a clean stop");
    std::fs::rename(&away, &dir).expect("the directory moved back");
    // The restart's floor is the figure served: the block there is not removed.
    let node = start_with_file(&fork.net, &scratch, &file);
    assert_eq!(
        node.handle()
            .remove_blocks_blocking(tip.height - fork.finalized + 1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: fork.finalized
        }))
    );
    assert_eq!(node.handle().status().expect("a status").height, tip.height);
    node.stop().expect("a clean stop");
    assert_eq!(
        held_at(&fork.net, &file),
        Some(anchor_of(&fork, fork.finalized))
    );
}

/// A branch switch while the file holds the floor writes nothing: the winning branch steps the
/// tally back below the figure served, and the file is the one written after the held branch.
#[test]
fn a_branch_switch_while_the_file_holds_the_floor_writes_nothing() {
    let scratch = Scratch::new("anchor-switch-steady");
    let fork = lower_winner();
    let (_, _, file) = anchor_dir(&scratch);
    let node = start_with_file(&fork.net, &scratch, &file);
    one_a_job(&node, &fork.prefix);
    one_a_job(&node, &fork.held);
    assert_eq!(served(&node), fork.finalized);
    assert_eq!(
        held_at(&fork.net, &file),
        Some(anchor_of(&fork, fork.finalized))
    );
    let before = kept(&file);
    assert_eq!(
        offered(&node, winning_page(&fork)),
        SwitchOutcome::Applied {
            removed: 5,
            holds_last: true
        }
    );
    assert!(served(&node) < fork.finalized);
    node.stop().expect("a clean stop");
    assert_eq!(inode(&file), before.ino);
}

/// The marker file of an owed write beside the anchor file `file`, by its name.
fn marker(file: &Path) -> PathBuf {
    file.with_file_name("finality-anchor.owed")
}

/// The second marker file of an owed write, in the store's directory of `scratch`, by its name.
fn store_marker(scratch: &Scratch) -> PathBuf {
    scratch.dir.join("database").join("finality-anchor.owed")
}

/// The text of the marker at `path`: the owed height on one line.
fn owed_text(path: &Path) -> String {
    std::fs::read_to_string(path).expect("the marker reads")
}

/// Make every write of the anchor file `file` fail while its directory stays: the path of the
/// write's temporary file is taken by a directory, which the write does not remove (an environment
/// fault, as a file with the wrong permissions is; no byte of any file is changed). A marker
/// beside the file can still be made. [`writes_work`] undoes it.
fn writes_fail(file: &Path) {
    std::fs::create_dir(finality_anchor::temporary(file)).expect("the temporary path taken");
}

/// Undo [`writes_fail`]: the writes of `file` work again.
fn writes_work(file: &Path) {
    std::fs::remove_dir(finality_anchor::temporary(file)).expect("the temporary path freed");
}

/// A write that fails leaves the marker beside the file and a second one in the store's
/// directory: each a file for the node's own user only that holds the owed height on one line;
/// the next write that succeeds, made by a commit that does not raise the figure, removes both.
#[test]
fn a_failed_write_leaves_the_marker_and_the_next_good_write_removes_it() {
    let scratch = Scratch::new("anchor-marker");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start(&net, &scratch, true).expect("the node starts");
    // Heights 2 to 12: the file follows the figure served, and there is no marker.
    one_a_job(&node, &blocks[..11]);
    let written = served(&node);
    assert_eq!(
        held(&net, &scratch),
        Some(anchor_in(&net, &blocks, written))
    );
    assert!(!marker(&file).exists());
    // Height 13 raises the figure; its write fails and leaves the marker.
    writes_fail(&file);
    one_a_job(&node, &blocks[11..12]);
    let highest = served(&node);
    assert!(highest > written);
    assert_eq!(
        held(&net, &scratch),
        Some(anchor_in(&net, &blocks, written))
    );
    for path in [marker(&file), store_marker(&scratch)] {
        let made = std::fs::symlink_metadata(&path).expect("the marker");
        assert!(made.is_file());
        assert_eq!(made.mode() & 0o077, 0);
        assert_eq!(owed_text(&path), format!("{highest}\n"));
    }
    // Height 14 does not raise it: its commit writes the file and removes both markers.
    writes_work(&file);
    one_a_job(&node, &blocks[12..]);
    assert_eq!(served(&node), highest);
    assert_eq!(
        held(&net, &scratch),
        Some(anchor_in(&net, &blocks, highest))
    );
    assert!(!marker(&file).exists());
    assert!(!store_marker(&scratch).exists());
    node.stop().expect("a clean stop");
    assert!(!marker(&file).exists());
    assert!(!store_marker(&scratch).exists());
}

/// A write that failed and no commit after it: the clean stop makes the owed write, so the file
/// holds the figure served, and leaves no marker (the one the failed write could not make in the
/// absent directory included).
#[test]
fn a_clean_stop_makes_the_owed_write_and_leaves_no_marker() {
    let scratch = Scratch::new("anchor-stop-write");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let (dir, away, file) = anchor_dir(&scratch);
    let node = start_with_file(&net, &scratch, &file);
    one_a_job(&node, &blocks[..11]);
    let written = served(&node);
    // Height 13 raises the figure; its write fails, and so does its marker.
    std::fs::rename(&dir, &away).expect("the directory moved away");
    one_a_job(&node, &blocks[11..12]);
    let highest = served(&node);
    assert!(highest > written);
    std::fs::rename(&away, &dir).expect("the directory moved back");
    assert_eq!(
        held_at(&net, &file),
        Some(anchor_in(&net, &blocks, written))
    );
    assert!(!marker(&file).exists());
    assert_eq!(owed_text(&store_marker(&scratch)), format!("{highest}\n"));
    // The clean stop writes it.
    node.stop().expect("a clean stop");
    assert_eq!(
        held_at(&net, &file),
        Some(anchor_in(&net, &blocks, highest))
    );
    assert!(!marker(&file).exists());
    assert!(!store_marker(&scratch).exists());
}

/// A removal whose write before its first revert fails (the directory is away) makes the owed
/// write again after its store's commit, through the same writer as a commit: the directory is
/// back by then (the test's commit observer moves it back when the blocks are taken back), so the
/// file holds the figure served as soon as the removal answers.
#[test]
fn a_removal_whose_early_write_failed_writes_the_file_after_its_commit() {
    let scratch = Scratch::new("anchor-removal-after");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let (dir, away, file) = anchor_dir(&scratch);
    let observer = AwayAtRevert::default();
    let node = start_watched(&net, &scratch, &file, observer.clone());
    one_a_job(&node, &blocks[..11]);
    let written = served(&node);
    // Height 13 raises the figure; its write fails, and the directory stays away.
    std::fs::rename(&dir, &away).expect("the directory moved away");
    one_a_job(&node, &blocks[11..12]);
    let highest = served(&node);
    assert!(highest > written);
    // The removal down to the figure served: its early write fails; the observer moves the
    // directory back once the blocks are taken back.
    observer.arm(&away, &dir);
    let tip = node.handle().status().expect("a status").height;
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - highest),
        Ok(tip - highest)
    );
    assert!(dir.is_dir());
    assert_eq!(
        held_at(&net, &file),
        Some(anchor_in(&net, &blocks, highest))
    );
    assert!(!marker(&file).exists());
    node.stop().expect("a clean stop");
}

/// A write that failed, then the node's own removal below the figure served whose write before
/// its first revert succeeds while every write after its store's commit fails (the test's commit
/// observer moves the directory away when the blocks are taken back, as a crash right after that
/// commit leaves the file), a clean stop whose write fails too, then a restart: the file holds the
/// figure served from the early write alone, so the restart's floor is that figure and the block
/// there is not reverted.
#[test]
fn a_removal_whose_early_write_succeeds_and_later_writes_fail_keeps_the_block_served_as_final() {
    let scratch = Scratch::new("anchor-removal-early");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let (dir, away, file) = anchor_dir(&scratch);
    let observer = AwayAtRevert::default();
    let node = start_watched(&net, &scratch, &file, observer.clone());
    // Heights 2 to 12: the file follows the figure served.
    one_a_job(&node, &blocks[..11]);
    let written = served(&node);
    assert_eq!(
        held_at(&net, &file),
        Some(anchor_in(&net, &blocks, written))
    );
    // Height 13 raises the figure; its write fails.
    std::fs::rename(&dir, &away).expect("the directory moved away");
    one_a_job(&node, &blocks[11..12]);
    let highest = served(&node);
    assert!(highest > written);
    std::fs::rename(&away, &dir).expect("the directory moved back");
    assert_eq!(
        held_at(&net, &file),
        Some(anchor_in(&net, &blocks, written))
    );
    // The removal down to the figure served; from its first revert on, every write fails.
    observer.arm(&dir, &away);
    let tip = node.handle().status().expect("a status").height;
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - highest),
        Ok(tip - highest)
    );
    assert!(served(&node) < highest);
    assert!(!dir.exists());
    let moved = away.join(finality_anchor::FILE_NAME);
    assert_eq!(
        held_at(&net, &moved),
        Some(anchor_in(&net, &blocks, highest))
    );
    node.stop().expect("a clean stop");
    std::fs::rename(&away, &dir).expect("the directory moved back");
    // The restart's floor is the figure served: the block there is not removed.
    let node = start_with_file(&net, &scratch, &file);
    assert_eq!(
        node.handle().remove_blocks_blocking(1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: highest
        }))
    );
    node.stop().expect("a clean stop");
    assert_eq!(
        held_at(&net, &file),
        Some(anchor_in(&net, &blocks, highest))
    );
}

/// Nothing owed: a commit that leaves the floor at the file's height and a clean stop write
/// nothing and leave no marker.
#[test]
fn with_nothing_owed_a_commit_and_a_clean_stop_write_nothing_and_leave_no_marker() {
    let scratch = Scratch::new("anchor-stop-steady");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start(&net, &scratch, true).expect("the node starts");
    // Heights 2 to 10, then height 11, which leaves the finalized height where height 10 put it.
    one_a_job(&node, &blocks[..9]);
    let written = served(&node);
    let before = kept(&file);
    one_a_job(&node, &blocks[9..10]);
    assert_eq!(served(&node), written);
    assert_eq!(inode(&file), before.ino);
    assert!(!marker(&file).exists());
    node.stop().expect("a clean stop");
    assert_eq!(inode(&file), before.ino);
    assert!(!marker(&file).exists());
    assert_eq!(
        held(&net, &scratch),
        Some(anchor_in(&net, &blocks, written))
    );
}

/// A rollback at the height of the stored tip is judged as every other: while a marker of an owed
/// write is there, and with an anchor above the block it would land on, it is refused and changes
/// nothing; with the anchor at or below that block it is made.
#[test]
fn a_rollback_at_the_height_of_the_tip_is_judged_by_the_markers_and_the_anchor() {
    let scratch = Scratch::new("anchor-rollback-at-tip");
    let (net, blocks, record) = anchored_chain(&scratch);
    let file = finality_anchor::path_in(&scratch.dir);
    let before = stored(&scratch);
    let tip = before.0;
    let at_tip = || {
        let mut store = scratch.open();
        operator_rollback(&mut store, &net, &scratch.dir, (Some(i64::from(tip)), None))
    };
    for owed in [marker(&file), store_marker(&scratch)] {
        std::fs::write(&owed, format!("{tip}\n")).expect("a marker");
        assert_eq!(
            at_tip(),
            Err(RollbackRefusal::AnchorOwed {
                current: tip,
                path: owed.clone(),
            })
        );
        std::fs::remove_file(&owed).expect("the marker goes");
    }
    // The tip, block 14, is in round 4 (heights 11 to 14): the rollback would land on block 10.
    let inside = anchor_in(&net, &blocks, 11);
    finality_anchor::write(&file, &inside).expect("written");
    assert_eq!(
        at_tip(),
        Err(RollbackRefusal::BelowAnchor {
            target: 10,
            current: tip,
            anchor: Box::new(inside),
            path: file.clone(),
        })
    );
    assert_eq!(stored(&scratch), before);
    // The anchor the relay itself wrote lies at or below that block.
    assert!(record.height <= 10);
    finality_anchor::write(&file, &record).expect("written");
    let rolled = at_tip().expect("the rollback");
    assert_eq!((rolled.from, rolled.target), (14, 10));
    assert_eq!(held(&net, &scratch), Some(record));
}

/// The command that a refused start prints works as printed: with a release that has an entry at
/// the height of the stored tip, the start stops and names that height, the rollback at it is
/// made, and the next start goes on.
#[test]
fn the_rollback_that_the_start_prints_for_an_entry_at_the_height_of_the_tip_is_made() {
    let scratch = Scratch::new("anchor-printed-rollback");
    let (net, _, record) = anchored_chain(&scratch);
    let later = milestones_text(true, r#", {"height": 14, "validator.revokeDelay": 6}"#);
    let release = || Milestones::load(&later, Hrp::Tice).expect("the release's milestones");
    let refused = match start_configured(&net, &scratch, release()) {
        Err(refused) => refused,
        Ok(node) => panic!("started ({:?})", node.restore_path()),
    };
    assert_eq!(refused, StartError::Milestones { height: 14 });
    let printed = "`heartwood snapshot rollback --network <network> --height 14`";
    assert!(refused.to_string().contains(printed), "{refused}");

    let mut store = scratch.open();
    let request = (Some(14), None);
    let chain = chain_of(&net);
    let plan = rollback::plan_judged(
        store.database(),
        request,
        14,
        &release(),
        &scratch.dir,
        chain,
    )
    .expect("a plan");
    rollback::roll_back(&mut store, &plan).expect("the rollback");
    drop(store);
    let node = start_configured(&net, &scratch, release()).expect("the node starts");
    assert_eq!(node.handle().status().expect("a status").height, 10);
    assert_eq!(node.handle().floor(), record.height);
    node.stop().expect("a clean stop");
}

/// The operator's `snapshot rollback` of `request` on the stopped relay whose store is `store`
/// and whose data directory is `data`, by the command's judgement ([`rollback::plan_judged`]):
/// the first milestone entry, the plan, then the markers' judgement, then the anchor file's, then
/// the deletion, made only when nothing refused.
fn operator_rollback(
    store: &mut ChainStore,
    net: &Net,
    data: &Path,
    request: (Option<i64>, Option<i64>),
) -> Result<rollback::Rolled, RollbackRefusal> {
    let tip = (store.database().tip_height())
        .expect("a tip")
        .expect("blocks");
    let chain = chain_of(net);
    let plan = rollback::plan_judged(store.database(), request, tip, &net.milestones, data, chain)?;
    rollback::roll_back(store, &plan)
}

/// A write that failed (the marker is left), then a clean stop whose write fails too: the
/// operator's rollback to the round before the figure served is refused, naming the marker, and
/// changes nothing (the stored chain, the file and the marker stay). Then the first of the
/// operator's two ways: the node started once makes its start write, which removes the marker, and
/// the restart's floor is the figure served.
#[test]
fn a_failed_write_then_a_clean_stop_then_a_rollback_below_the_figure_served_is_refused() {
    let scratch = Scratch::new("anchor-owed-rollback");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start(&net, &scratch, true).expect("the node starts");
    one_a_job(&node, &blocks[..11]);
    let written = served(&node);
    // Height 13 raises the figure; its write fails and leaves the marker; the stop's write fails.
    writes_fail(&file);
    one_a_job(&node, &blocks[11..12]);
    let highest = served(&node);
    assert!(highest > written);
    let tip = node.handle().status().expect("a status").height;
    node.stop().expect("a clean stop");
    assert_eq!(
        held(&net, &scratch),
        Some(anchor_in(&net, &blocks, written))
    );
    assert!(marker(&file).is_file());

    // The rollback to the round before the figure served is refused before anything is deleted.
    let mut store = scratch.open();
    let request = (Some(i64::from(highest)), None);
    let plan = rollback::plan_on(store.database(), request, tip, &net.milestones).expect("a plan");
    assert!(plan.target < highest, "{plan:?}");
    let refused = operator_rollback(&mut store, &net, &scratch.dir, request).unwrap_err();
    assert_eq!(
        refused,
        RollbackRefusal::AnchorOwed {
            current: tip,
            path: marker(&file),
        }
    );
    let error = format!(
        "The rollback is refused while {} is there: the finality anchor may be behind the node's finalized height; a marker that holds a height is removed by a start of the node that writes the anchor, a marker that holds no height is removed by no start and is deleted by hand once the anchor is up to date; or delete the anchor and both markers by hand",
        marker(&file).display()
    );
    assert_eq!(
        refused.lines(),
        vec![
            (Level::Info, "Rolling back the blockchain".to_owned()),
            (Level::Info, format!("Last block height is: {tip}")),
            (Level::Error, error),
        ]
    );
    assert_eq!(store.database().tip_height().expect("a tip"), Some(tip));
    drop(store);
    assert_eq!(
        held(&net, &scratch),
        Some(anchor_in(&net, &blocks, written))
    );
    assert!(marker(&file).is_file());

    // The node started once: its start write removes the marker, and its floor is the figure
    // served. The rollback is then judged without the marker.
    writes_work(&file);
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(
        held(&net, &scratch),
        Some(anchor_in(&net, &blocks, highest))
    );
    assert!(!marker(&file).exists());
    assert!(!store_marker(&scratch).exists());
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - highest + 1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: highest
        }))
    );
    node.stop().expect("a clean stop");
    let store = scratch.open();
    assert_eq!(rollback::unless_anchor_owed(plan, &scratch.dir), Ok(plan));
    assert_eq!(store.database().tip_height().expect("a tip"), Some(tip));
}

/// With no marker the operator's rollback is judged as before; anything at the path of either
/// marker, a directory included, refuses it whatever the target, naming the one found.
#[test]
fn the_rollback_is_refused_whatever_its_target_while_anything_is_at_the_marker_s_path() {
    let scratch = Scratch::new("anchor-owed-judge");
    std::fs::create_dir_all(&scratch.dir).expect("the directory");
    let plan = rollback::RollbackPlan {
        current: 30,
        requested: 25,
        round: 7,
        target: 24,
    };
    let owed = finality_anchor::owed_in(&scratch.dir);
    assert_eq!(owed, scratch.dir.join("finality-anchor.owed"));
    assert_eq!(rollback::unless_anchor_owed(plan, &scratch.dir), Ok(plan));
    std::fs::create_dir(&owed).expect("a directory at the marker's path");
    for target in [0, 24, 29] {
        let plan = rollback::RollbackPlan { target, ..plan };
        assert_eq!(
            rollback::unless_anchor_owed(plan, &scratch.dir),
            Err(RollbackRefusal::AnchorOwed {
                current: 30,
                path: owed.clone(),
            })
        );
    }
    // The second marker, in the store's directory, alone.
    std::fs::remove_dir(&owed).expect("the directory removed");
    let second = store_marker(&scratch);
    std::fs::create_dir_all(&second).expect("a directory at the second marker's path");
    for target in [0, 24, 29] {
        let plan = rollback::RollbackPlan { target, ..plan };
        assert_eq!(
            rollback::unless_anchor_owed(plan, &scratch.dir),
            Err(RollbackRefusal::AnchorOwed {
                current: 30,
                path: second.clone(),
            })
        );
    }
}

/// A place of a marker that cannot be looked at (here the store's directory is a plain file, so
/// the second marker's path is not in a directory) refuses the rollback, naming that place and
/// the system's error, rather than taking it as no marker.
#[test]
fn the_rollback_is_refused_when_a_marker_s_place_cannot_be_looked_at() {
    let scratch = Scratch::new("anchor-owed-unknown");
    std::fs::create_dir_all(&scratch.dir).expect("the directory");
    std::fs::File::create(scratch.dir.join("database")).expect("a plain file");
    let plan = rollback::RollbackPlan {
        current: 30,
        requested: 25,
        round: 7,
        target: 24,
    };
    let second = store_marker(&scratch);
    let reason = std::fs::symlink_metadata(&second)
        .expect_err("not a directory")
        .to_string();
    let refused = rollback::unless_anchor_owed(plan, &scratch.dir).unwrap_err();
    assert_eq!(
        refused,
        RollbackRefusal::AnchorUnknown {
            current: 30,
            path: second.clone(),
            reason: reason.clone(),
        }
    );
    assert_eq!(
        refused.lines(),
        vec![
            (Level::Info, "Rolling back the blockchain".to_owned()),
            (Level::Info, "Last block height is: 30".to_owned()),
            (
                Level::Error,
                format!(
                    "The rollback is refused: whether {} is there cannot be told ({reason}), so the finality anchor may be behind the node's finalized height",
                    second.display()
                )
            ),
        ]
    );
}

/// The data directory cannot take the marker (it is not there while the write fails), the store's
/// directory can: the failed write and the failed write of the clean stop leave the second marker
/// with the owed height, and the operator's rollback below the figure served is refused naming it,
/// with nothing deleted.
#[test]
fn a_failed_write_whose_first_marker_cannot_be_made_leaves_the_second_and_the_rollback_is_refused()
{
    let scratch = Scratch::new("anchor-owed-second");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let (dir, away, file) = anchor_dir(&scratch);
    let node = start_with_file(&net, &scratch, &file);
    one_a_job(&node, &blocks[..11]);
    let written = served(&node);
    // Height 13 raises the figure; the file's directory is away, so neither the file nor the
    // marker beside it is written, and the stop's write fails the same way.
    std::fs::rename(&dir, &away).expect("the directory moved away");
    one_a_job(&node, &blocks[11..12]);
    let highest = served(&node);
    assert!(highest > written);
    let tip = node.handle().status().expect("a status").height;
    node.stop().expect("a clean stop");
    std::fs::rename(&away, &dir).expect("the directory moved back");
    assert_eq!(
        held_at(&net, &file),
        Some(anchor_in(&net, &blocks, written))
    );
    assert!(!marker(&file).exists());
    assert_eq!(owed_text(&store_marker(&scratch)), format!("{highest}\n"));

    // Every rollback below the figure served is refused, naming the second marker.
    let mut store = scratch.open();
    let request = (Some(i64::from(highest)), None);
    let plan = rollback::plan_on(store.database(), request, tip, &net.milestones).expect("a plan");
    assert!(plan.target >= written && plan.target < highest, "{plan:?}");
    assert_eq!(
        operator_rollback(&mut store, &net, &scratch.dir, request),
        Err(RollbackRefusal::AnchorOwed {
            current: tip,
            path: store_marker(&scratch),
        })
    );
    assert_eq!(store.database().tip_height().expect("a tip"), Some(tip));
}

/// Every write fails from the first block on, a removal steps the tally back below the figure
/// served while they still fail, a clean stop, then a start that can write: the markers hold the
/// height served (a step-back does not lower them), the start writes the file at that height with
/// the id of the stored block there before it removes them, and its floor is that height. The
/// operator's rollback below it is then refused by the file's anchor, and deletes nothing.
#[test]
fn after_a_step_back_while_every_write_failed_a_start_writes_the_height_served_before_the_markers_go()
 {
    let scratch = Scratch::new("anchor-owed-height");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start(&net, &scratch, true).expect("the node starts");
    writes_fail(&file);
    one_a_job(&node, &blocks);
    let highest = served(&node);
    let tip = node.handle().status().expect("a status").height;
    assert_eq!(owed_text(&marker(&file)), format!("{highest}\n"));
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - highest),
        Ok(tip - highest)
    );
    let stepped = served(&node);
    assert!(stepped < highest);
    node.stop().expect("a clean stop");
    for path in [marker(&file), store_marker(&scratch)] {
        assert_eq!(owed_text(&path), format!("{highest}\n"));
    }

    // The start writes the height served, then removes both markers.
    writes_work(&file);
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(
        held(&net, &scratch),
        Some(anchor_in(&net, &blocks, highest))
    );
    assert!(!marker(&file).exists());
    assert!(!store_marker(&scratch).exists());
    assert_eq!(
        node.handle().remove_blocks_blocking(1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: highest
        }))
    );
    node.stop().expect("a clean stop");

    // A rollback below the height served (the store's tip is that height now) is below the
    // file's anchor: with no marker left, the anchor's judgement refuses it.
    let mut store = scratch.open();
    let request = (Some(i64::from(highest) - 1), None);
    let now = store
        .database()
        .tip_height()
        .expect("a tip")
        .expect("blocks");
    assert_eq!(now, highest);
    let plan = rollback::plan_on(store.database(), request, now, &net.milestones).expect("a plan");
    assert!(plan.target < highest, "{plan:?}");
    let anchor = held(&net, &scratch).expect("the file");
    assert!(plan.target < anchor.height);
    assert_eq!(
        operator_rollback(&mut store, &net, &scratch.dir, request),
        Err(RollbackRefusal::BelowAnchor {
            target: plan.target,
            current: now,
            anchor: Box::new(anchor),
            path: file.clone(),
        })
    );
    assert_eq!(store.database().tip_height().expect("a tip"), Some(now));
}

/// Markers found without a height (empty files, as an earlier build made them where it could not
/// write the height, or as left by hand) are owed with the height unknown: a start leaves them
/// and goes on. They record no raised height: when the file's write fails both count as not
/// made, so the raised height is recorded nowhere and the node ends before it serves it, leaving
/// them as they are, and the rollback is refused by the first. A start whose write works writes
/// the height from its own tally and leaves them, and the rollback stays refused, naming the
/// first, until they are deleted by hand.
#[test]
fn markers_found_without_a_height_are_left_by_a_start_and_record_no_raised_height() {
    let scratch = Scratch::new("anchor-owed-unread");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start(&net, &scratch, true).expect("the node starts");
    one_a_job(&node, &blocks[..11]);
    let written = served(&node);
    node.stop().expect("a clean stop");
    let markers = [marker(&file), store_marker(&scratch)];
    for path in &markers {
        std::fs::write(path, b"").expect("an empty marker");
    }
    let before = [inode(&markers[0]), inode(&markers[1])];
    let left = || {
        for (path, old) in markers.iter().zip(before) {
            assert_eq!((owed_text(path), inode(path)), (String::new(), old));
        }
    };

    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(served(&node), written);
    left();
    writes_fail(&file);
    let handle = node.handle();
    let fatal = ends_on(&node, &blocks[11], written);
    assert_eq!(node.join(), Err(fatal.clone()));
    let height = unrecorded(&fatal, &file, &scratch);
    assert!(height > written);
    let NodeFatal::AnchorUnrecorded(named) = &fatal else {
        panic!("{fatal:?}");
    };
    for (named, path) in named.markers.iter().zip(&markers) {
        assert_eq!(named, &format!("{} (it holds no height)", path.display()));
    }
    assert_eq!((served_by(&handle), handle.floor()), (written, written));
    left();
    refused_by_the_first_marker(&scratch, &net, &markers, height);

    writes_work(&file);
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(served(&node), height);
    assert_eq!(held(&net, &scratch), Some(anchor_in(&net, &blocks, height)));
    node.stop().expect("a clean stop");
    left();
    refused_by_the_first_marker(&scratch, &net, &markers, height);
}

/// The full-disk shape where there was no marker: the file's write and each marker's write fail
/// (the path of each one's temporary file is taken), while a new empty file could still be made
/// in each directory. No marker is made, not an empty one either: the raised height is recorded
/// nowhere and the node ends before it serves it. With no marker there, nothing that was not
/// served closes the operator's rollback: a target below the last height served is refused by
/// the file. A start with the paths still taken stops on the same error and makes no marker;
/// with the paths free a start writes the raised height from its own tally, and the node takes
/// back no block at or below it.
#[test]
fn markers_whose_height_cannot_be_written_where_there_were_none_are_not_made_and_the_node_ends_before_the_raised_height_is_served()
 {
    let scratch = Scratch::new("anchor-markers-none-made");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start(&net, &scratch, true).expect("the node starts");
    one_a_job(&node, &blocks[..11]);
    let written = served(&node);
    let record = anchor_in(&net, &blocks, written);
    assert_eq!(held(&net, &scratch), Some(record));
    let markers = [marker(&file), store_marker(&scratch)];
    for path in [&file, &markers[0], &markers[1]] {
        writes_fail(path);
    }
    let handle = node.handle();
    let fatal = ends_on(&node, &blocks[11], written);
    assert_eq!(node.join(), Err(fatal.clone()));
    let height = unrecorded(&fatal, &file, &scratch);
    assert!(height > written);
    assert_eq!((served_by(&handle), handle.floor()), (written, written));
    assert!(!markers[0].exists() && !markers[1].exists());

    let mut store = scratch.open();
    let below = (Some(i64::from(written)), None);
    assert!(matches!(
        operator_rollback(&mut store, &net, &scratch.dir, below),
        Err(RollbackRefusal::BelowAnchor { anchor, .. }) if *anchor == record
    ));
    drop(store);
    let again = start(&net, &scratch, true).expect_err("the start stops");
    assert!(
        matches!(&again, StartError::AnchorUnrecorded(named) if named.height == height),
        "{again:?}"
    );
    assert!(!markers[0].exists() && !markers[1].exists());

    for path in [&file, &markers[0], &markers[1]] {
        writes_work(path);
    }
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(served(&node), height);
    assert_eq!(held(&net, &scratch), Some(anchor_in(&net, &blocks, height)));
    assert!(!markers[0].exists() && !markers[1].exists());
    let tip = node.handle().status().expect("a status").height;
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - height + 1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: height
        }))
    );
    node.stop().expect("a clean stop");
}

/// `snapshot rollback` judges the marker after its plan and before its deletion: the command's
/// source calls its one judgement once, ahead of its one call of the deletion, and that judgement
/// in the rollback module calls the plan, then the markers' judgement, then the anchor file's.
#[test]
fn the_operator_command_judges_the_marker_before_it_deletes() {
    let read = |path: &str| {
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
            .expect("the source")
    };
    let at = |source: &str, call: &str| {
        assert_eq!(source.matches(call).count(), 1, "{call}");
        source.find(call).expect("the call")
    };
    let command = read("../core/src/commands/snapshot.rs");
    let judged = at(&command, "rollback::plan_judged_in(");
    assert!(!command.contains("rollback::plan_judged("));
    let deleted = at(&command, "rollback::roll_back(");
    assert!(judged < deleted);
    for apart in [
        "rollback::plan_on(",
        "rollback::unless_anchor_owed(",
        "rollback::judge(",
    ] {
        assert!(!command.contains(apart), "{apart}");
    }
    let module = read("src/rollback.rs");
    let entry = &module[at(&module, "pub fn plan_judged(")..];
    let entry = &entry[..entry.find("\n}\n").unwrap()];
    at(
        entry,
        "plan_judged_in(database, request, current, milestones, (data, data), chain)",
    );
    let body = &module[at(&module, "pub fn plan_judged_in(")..];
    let body = &body[..body.find("\n}\n").expect("the end of the function")];
    let planned = at(body, "plan_on(database, request, current, milestones)?");
    let marked = at(body, "unless_anchor_owed(plan, data)?");
    let anchored = at(body, "judge(plan, milestones, data, chain)");
    let selected = at(body, "unless_anchor_owed(plan, stores)?");
    assert!(planned < marked && marked < selected && selected < anchored);
}

/// The indexer's catch-up rollback runs only after a `restore` that compared the first entry:
/// the store it rolls back is the one of a `Prepared`, which `prepare` alone builds, after its one
/// call of `restore`; the indexer's start takes that `Prepared`, calls its one catch-up once, and
/// the catch-up goes by `plan_on` and `roll_back` on that store and never opens or restores one.
#[test]
fn the_indexer_catch_up_rolls_back_only_a_store_a_comparing_restore_has_read() {
    let read = |path: &str| {
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
            .expect("the source")
    };
    let at = |source: &str, call: &str| {
        assert_eq!(source.matches(call).count(), 1, "{call}");
        source.find(call).expect("the call")
    };
    let relay = read("../core/src/app/relay.rs");
    // Follow the writer through verification, the read-only view and
    // the only mutable accessor used for legacy index reconciliation.
    let body = &relay[at(&relay, "pub fn prepare_with(")..];
    let body = &body[..body.find("\n}\n").expect("the end of the function")];
    let restored = at(body, "let chain = CheckedStart::verify(");
    let compact = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    at(
        &compact(body),
        "CheckedStart::verify( store, NodeConfig { rules, pinned, genesis_bytes, settings,",
    );
    let handoff = read("src/node/prepared.rs");
    let handoff = compact(&handoff);
    let verified = at(
        &handoff,
        "let restored = restore( &mut store, &config.rules, &config.pinned, &config.genesis_bytes, )?;",
    );
    let kept = at(&handoff, "view: CheckedView { store, restored, config, }");
    assert!(verified < kept);
    at(
        &handoff,
        "self.version.is_none().then_some(&mut self.view.store)",
    );
    at(&handoff, "let before = if let Some(height) = activation {");
    at(&handoff, "Some(version(&store, &config)?) } else { None }");
    at(&handoff, "version: before,");
    let built = at(body, "Ok(Prepared {");
    assert!(restored < built);
    assert_eq!(relay.matches("Ok(Prepared {").count(), 1);

    let indexer = read("../core/src/app/indexer.rs");
    let code = &indexer[..at(&indexer, "#[cfg(test)]")];
    assert!(!code.contains("Prepared {"));
    assert!(!code.contains("restore("));
    assert!(!code.contains("ChainStore::open"));
    assert!(!code.contains("plan_judged("));
    assert!(!code.contains("plan_judged_in("));
    let selected = at(code, "generation::configured(&paths.data)");
    let checked = at(code, "reader::check_existing(&index_path(&stores))?");
    assert!(selected < checked);
    let prepared = at(code, "prepare_with(&config, &unlock, &stop)?");
    assert!(checked < prepared);
    let started = at(code, "Indexing::start(&config, prepared)");
    assert!(prepared < started);
    let start = at(code, "pub async fn start(");
    let caught = at(code, "catch_up_store(config, &index, &mut prepared)?;");
    let gate = at(
        code,
        "let sealed = prepared.store.database().activation().is_some();",
    );
    at(
        &compact(code),
        "if !sealed { catch_up_store(config, &index, &mut prepared)?; }",
    );
    at(
        &compact(code),
        "if sealed { observer.recover_checked(&prepared.chain)?; }",
    );
    assert!(start < gate && gate < caught);
    let catch_up = &code[at(code, "fn catch_up_store(")..];
    let catch_up = &catch_up[..catch_up.find("\n}\n").expect("the end of the function")];
    let planned = at(
        catch_up,
        "rollback::plan_on(prepared.store.database(), request, node,",
    );
    at(
        &compact(catch_up),
        "let plain = prepared .chain .plain_store_mut() .ok_or_else(",
    );
    let access = at(catch_up, ".plain_store_mut()");
    let deleted = at(catch_up, "rollback::roll_back(plain, &plan)");
    assert!(planned < access && access < deleted);
    assert_eq!(code.matches(".plain_store_mut()").count(), 1);
    assert_eq!(code.matches("rollback::roll_back(").count(), 1);
}

/// A write that failed (it leaves the marker), then a branch switch whose two writes fail too and
/// whose winning branch steps the tally back below the figure served, then a clean stop whose write
/// succeeds, then a start: the floor the node publishes stays at the figure served across the
/// switch, the stop writes that figure and removes the marker, and the start's floor is that
/// figure, so the block served as final is not removed and the start writes nothing.
#[test]
fn a_failed_write_then_a_branch_switch_then_a_clean_stop_then_a_start_keeps_the_block_served_as_final()
 {
    let scratch = Scratch::new("anchor-switch-stop-owed");
    let fork = lower_winner();
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start_with_file(&fork.net, &scratch, &file);
    // The prefix and the held branch's first four blocks: the file follows the figure served.
    one_a_job(&node, &fork.prefix);
    one_a_job(&node, &fork.held[..4]);
    assert_eq!(served(&node), fork.before);
    assert_eq!(
        held_at(&fork.net, &file),
        Some(anchor_of(&fork, fork.before))
    );
    assert!(!marker(&file).exists());
    // The held branch's last block raises the figure; its write fails and leaves the marker.
    writes_fail(&file);
    one_a_job(&node, &fork.held[4..]);
    assert_eq!(served(&node), fork.finalized);
    assert_eq!(node.handle().floor(), fork.finalized);
    assert_eq!(
        held_at(&fork.net, &file),
        Some(anchor_of(&fork, fork.before))
    );
    assert!(marker(&file).is_file());
    // The switch to the winning branch: its write before the first revert and the one after its
    // commit fail as well.
    assert_eq!(
        offered(&node, winning_page(&fork)),
        SwitchOutcome::Applied {
            removed: 5,
            holds_last: true
        }
    );
    let tip = node.handle().status().expect("a status");
    assert_eq!(tip.id, id_of(fork.wins.last().expect("a block")));
    assert!(served(&node) < fork.finalized);
    assert_eq!(node.handle().floor(), fork.finalized);
    assert_eq!(
        held_at(&fork.net, &file),
        Some(anchor_of(&fork, fork.before))
    );
    assert!(marker(&file).is_file());
    // The fault fixed, the clean stop makes the owed write: the figure served, the marker gone.
    writes_work(&file);
    node.stop().expect("a clean stop");
    assert_eq!(
        held_at(&fork.net, &file),
        Some(anchor_of(&fork, fork.finalized))
    );
    assert!(!marker(&file).exists());
    // The start: its floor is the figure served, the block there is not removed, and it writes
    // nothing.
    let before = kept(&file);
    let node = start_with_file(&fork.net, &scratch, &file);
    assert_eq!(node.handle().floor(), fork.finalized);
    assert_eq!(
        node.handle()
            .remove_blocks_blocking(tip.height - fork.finalized + 1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: fork.finalized
        }))
    );
    assert_eq!(node.handle().status().expect("a status").height, tip.height);
    node.stop().expect("a clean stop");
    assert_eq!(inode(&file), before.ino);
    assert!(!marker(&file).exists());
}

/// The modes of paths, put back when it goes.
struct Modes(Vec<(PathBuf, u32)>);

impl Modes {
    /// Give each path its mode. `None`, with every mode put back and the reason printed, when
    /// the modes do not bind this process (it runs as root): a directory without its write bit
    /// still takes a new file, or a file without its write bit still opens for writing, or one
    /// without its read bit still opens for reading.
    fn set(paths: &[(&Path, u32)]) -> Option<Modes> {
        use std::os::unix::fs::PermissionsExt;
        let mut modes = Modes(Vec::new());
        for (path, mode) in paths {
            let before = std::fs::metadata(path).expect("the path").mode() & 0o7777;
            modes.0.push(((*path).to_owned(), before));
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(*mode)).expect("a mode");
        }
        let bound = paths.iter().all(|(path, mode)| {
            if path.is_dir() {
                let probe = path.join("mode-probe");
                let made = std::fs::File::create(&probe).is_ok();
                let _ = std::fs::remove_file(&probe);
                !made
            } else {
                let appends = std::fs::OpenOptions::new().append(true).open(path).is_ok();
                let reads = std::fs::File::open(path).is_ok();
                (mode & 0o200 != 0 || !appends) && (mode & 0o400 != 0 || !reads)
            }
        });
        if !bound {
            println!("skipped: file modes do not bind this process (it runs as root)");
            return None;
        }
        Some(modes)
    }
}

impl Drop for Modes {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        for (path, mode) in &self.0 {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(*mode));
        }
    }
}

/// The heights of the applied blocks a node's listener heard of.
#[derive(Default)]
struct AppliedHeights(Mutex<Vec<u32>>);

impl NodeListener for AppliedHeights {
    fn committed(&self, events: &[NodeEvent]) {
        let mut heights = self.0.lock().expect("the heights");
        for event in events {
            if let NodeEvent::BlockApplied { height, .. } = event {
                heights.push(*height);
            }
        }
    }
}

/// A relay's node on the scratch store of `scratch` with `listener` as its listener.
fn start_listening(net: &Arc<Net>, scratch: &Scratch, listener: Arc<AppliedHeights>) -> Node {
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
    parts.listener = listener;
    parts.anchor_path = Some(finality_anchor::path_in(&scratch.dir));
    Node::spawn(config, parts, BlockProcessor).expect("the node starts")
}

/// The finalized height a node's committed view holds, read through `handle` (it answers after
/// the node thread ended too).
fn served_by(handle: &NodeHandle) -> u32 {
    let committed = handle.committed();
    committed.finality.expect("a tally").finalized_height
}

/// Hand `bytes` to `node` and wait until its thread ends on a fatal error, which is the answer.
/// A node that goes on and serves a finalized height above `served` fails the test.
fn ends_on(node: &Node, bytes: &[u8], served: u32) -> NodeFatal {
    let block = IncomingBlock {
        bytes: bytes.to_vec(),
    };
    (node.handle().handle_incoming_block(block, false)).expect("queued");
    let fatal = node.fatal();
    // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
    for _ in 0..6_000 {
        if let Some(fatal) = fatal.borrow().clone() {
            return fatal;
        }
        let now = served_by(&node.handle());
        assert_eq!(now, served, "the node went on and serves a higher height");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("timed out waiting for the node to end");
}

/// The height recorded nowhere that `fatal` names, which must name the anchor file `file` and
/// both markers of `scratch`, each with the system's error.
fn unrecorded(fatal: &NodeFatal, file: &Path, scratch: &Scratch) -> u32 {
    let NodeFatal::AnchorUnrecorded(unrecorded) = fatal else {
        panic!("the node ended on {fatal:?}, not on a height recorded nowhere");
    };
    assert_eq!(unrecorded.path, file);
    assert_eq!(unrecorded.markers.len(), 2, "{unrecorded:?}");
    let text = fatal.to_string();
    for path in [file.to_owned(), marker(file), store_marker(scratch)] {
        assert!(text.contains(&path.display().to_string()), "{text}");
    }
    assert_eq!(fatal.exit_code(), 1);
    unrecorded.height
}

/// The data directory and the store's directory both stop taking a new file while the relay
/// runs (the store goes on through the files it holds open). The commit that raises the
/// finalized height can then write neither the file nor a marker: the node ends on the fatal
/// error that names the three paths, and the raised height is served nowhere (not in the
/// committed view, not as the floor, not in an event). A start with the directories still closed
/// stops on the same error. The last height served is the file's: a rollback below it is refused
/// by the file, and one that lands on it or above it takes back nothing that was served. A
/// start with the directories open again writes the height from the tally of the stored chain.
#[test]
fn a_height_that_can_be_recorded_nowhere_ends_the_node_before_it_is_served() {
    let scratch = Scratch::new("anchor-unrecorded");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let heard = Arc::new(AppliedHeights::default());
    let node = start_listening(&net, &scratch, Arc::clone(&heard));
    one_a_job(&node, &blocks[..11]);
    let written = served(&node);
    let record = anchor_in(&net, &blocks, written);
    assert_eq!(held(&net, &scratch), Some(record));
    let database = scratch.dir.join("database");
    let Some(modes) = Modes::set(&[(&scratch.dir, 0o500), (&database, 0o500)]) else {
        node.stop().expect("a clean stop");
        return;
    };
    // Height 13 raises the finalized height: neither the file nor a marker can be written.
    let handle = node.handle();
    let fatal = ends_on(&node, &blocks[11], written);
    assert_eq!(node.join(), Err(fatal.clone()));
    let height = unrecorded(&fatal, &file, &scratch);
    assert!(height > written);
    // Nothing was served for that height, nor for its block.
    assert_eq!(served_by(&handle), written);
    assert_eq!(handle.floor(), written);
    let last = handle.committed().last_blocks.last().cloned();
    assert_eq!(last.expect("a block").block.height, 12);
    assert_eq!(
        *heard.0.lock().expect("the heights"),
        (2..=12).collect::<Vec<u32>>()
    );
    // A start with the directories still closed stops on the same error.
    let again = start(&net, &scratch, true).expect_err("the start stops");
    let StartError::AnchorUnrecorded(named) = &again else {
        panic!("the start stopped on {again:?}");
    };
    assert_eq!((named.height, &named.path), (height, &file));
    drop(modes);
    assert_eq!(held(&net, &scratch), Some(record));
    assert!(!marker(&file).exists() && !store_marker(&scratch).exists());

    // The stored chain holds the block of the commit. A rollback below the last height served
    // is refused by the file and deletes nothing; one that lands on that height or above it is
    // not refused, and takes back nothing that was served.
    let mut store = scratch.open();
    let tip = (store.database().tip_height().expect("a tip")).expect("blocks");
    assert_eq!(tip, 13);
    let below = (Some(i64::from(written)), None);
    let plan = rollback::plan_on(store.database(), below, tip, &net.milestones).expect("a plan");
    assert!(plan.target < written, "{plan:?}");
    assert_eq!(
        operator_rollback(&mut store, &net, &scratch.dir, below),
        Err(RollbackRefusal::BelowAnchor {
            target: plan.target,
            current: tip,
            anchor: Box::new(record),
            path: file.clone(),
        })
    );
    assert_eq!(store.database().tip_height().expect("a tip"), Some(tip));
    let at = (Some(i64::from(height)), None);
    let plan = rollback::plan_on(store.database(), at, tip, &net.milestones).expect("a plan");
    assert!(plan.target >= written && plan.target < height, "{plan:?}");
    let judged = rollback::unless_anchor_owed(plan, &scratch.dir)
        .and_then(|plan| rollback::judge(plan, &net.milestones, &scratch.dir, chain_of(&net)));
    assert_eq!(judged, Ok(plan));
    drop(store);

    // The directories take files again: the start writes the height from its own tally before
    // it serves it, and a rollback below it is then refused by the file.
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(served(&node), height);
    let record = anchor_in(&net, &blocks, height);
    assert_eq!(held(&net, &scratch), Some(record));
    assert!(!marker(&file).exists() && !store_marker(&scratch).exists());
    node.stop().expect("a clean stop");
    let mut store = scratch.open();
    assert!(matches!(
        operator_rollback(&mut store, &net, &scratch.dir, at),
        Err(RollbackRefusal::BelowAnchor { anchor, .. }) if *anchor == record
    ));
    assert_eq!(store.database().tip_height().expect("a tip"), Some(tip));
}

/// Every write of the file fails from the first block, so the markers hold a first height; then
/// the marker files lose their write bit and both directories stop taking a new file. The next
/// raise cannot replace a marker: each is left as it is and counts as not made, and the node
/// ends before it serves the raised height, with the markers still at the older height. After that stop the operator's rollback is refused by the first of them,
/// whatever its target. A start with the modes put back writes the raised height from its own
/// tally, removes both markers and keeps its floor there.
#[test]
fn markers_in_directories_that_take_no_file_are_left_with_their_height_and_the_node_ends_before_the_raised_height_is_served()
 {
    let scratch = Scratch::new("anchor-stale-markers");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start(&net, &scratch, true).expect("the node starts");
    writes_fail(&file);
    one_a_job(&node, &blocks[..11]);
    let first = served(&node);
    let markers = [marker(&file), store_marker(&scratch)];
    for path in &markers {
        assert_eq!(owed_text(path), format!("{first}\n"));
    }
    let database = scratch.dir.join("database");
    let closed = [
        (markers[0].as_path(), 0o400),
        (markers[1].as_path(), 0o400),
        (scratch.dir.as_path(), 0o500),
        (database.as_path(), 0o500),
    ];
    let Some(modes) = Modes::set(&closed) else {
        node.stop().expect("a clean stop");
        return;
    };
    let handle = node.handle();
    let fatal = ends_on(&node, &blocks[11], first);
    assert_eq!(node.join(), Err(fatal.clone()));
    let height = unrecorded(&fatal, &file, &scratch);
    assert!(height > first);
    assert_eq!((served_by(&handle), handle.floor()), (first, first));
    for path in &markers {
        assert_eq!(owed_text(path), format!("{first}\n"));
    }
    drop(modes);
    refused_by_the_first_marker(&scratch, &net, &markers, height);
    writes_work(&file);

    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(served(&node), height);
    assert_eq!(held(&net, &scratch), Some(anchor_in(&net, &blocks, height)));
    assert!(!markers[0].exists() && !markers[1].exists());
    let tip = node.handle().status().expect("a status").height;
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - height + 1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: height
        }))
    );
    node.stop().expect("a clean stop");
}

/// The stopped relay's rollback to the round of `height` and to that of the height below it:
/// each is refused by the first of `markers`, and the stored chain keeps its tip.
fn refused_by_the_first_marker(scratch: &Scratch, net: &Net, markers: &[PathBuf; 2], height: u32) {
    let mut store = scratch.open();
    let tip = (store.database().tip_height().expect("a tip")).expect("blocks");
    for target in [i64::from(height), i64::from(height) - 1] {
        assert_eq!(
            operator_rollback(&mut store, net, &scratch.dir, (Some(target), None)),
            Err(RollbackRefusal::AnchorOwed {
                current: tip,
                path: markers[0].clone(),
            })
        );
    }
    assert_eq!(store.database().tip_height().expect("a tip"), Some(tip));
}

/// A marker that holds a lower height and has lost its write bit, in a directory that still
/// takes files: the raised height is written to a new file that is renamed over it, so the
/// marker holds the raised height, for the node's own user only; the node goes on, and the
/// rollback stays refused.
#[test]
fn a_marker_that_lost_its_write_bit_is_raised_by_a_new_file_renamed_over_it() {
    let scratch = Scratch::new("anchor-marker-renamed");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start(&net, &scratch, true).expect("the node starts");
    writes_fail(&file);
    one_a_job(&node, &blocks[..11]);
    let first = served(&node);
    let markers = [marker(&file), store_marker(&scratch)];
    for path in &markers {
        assert_eq!(owed_text(path), format!("{first}\n"));
    }
    let before = [inode(&markers[0]), inode(&markers[1])];
    let read_only = [(markers[0].as_path(), 0o400), (markers[1].as_path(), 0o400)];
    let Some(modes) = Modes::set(&read_only) else {
        node.stop().expect("a clean stop");
        return;
    };
    one_a_job(&node, &blocks[11..12]);
    let highest = served(&node);
    assert!(highest > first);
    for (path, old) in markers.iter().zip(before) {
        let made = std::fs::symlink_metadata(path).expect("the marker");
        assert!(made.is_file());
        assert_eq!(owed_text(path), format!("{highest}\n"));
        assert_eq!(made.mode() & 0o777, 0o600);
        assert_ne!(made.ino(), old);
    }
    // The markers are new files: the modes put back are their own.
    drop(modes);
    node.stop().expect("a clean stop");
    refused_by_the_first_marker(&scratch, &net, &markers, highest);
}

/// Markers that are there and cannot be read are in a state that is not known, and are not
/// taken as markers without a height. Every write of the file fails from the first block, so
/// both markers hold a first height; then they lose their read bit (the node's user may still
/// write them, and their directories take files). The next raise reads neither, so it writes
/// over neither and counts neither as made: the raised height is recorded nowhere and the node
/// ends before it serves it. While they cannot be read the operator's rollback is refused,
/// naming the first and the system's error, whatever its target, and a start stops, naming the
/// first and the system's error, whether or not the file's write would work. With the modes put
/// back they are the files they were, with the first height: the rollback is refused by the
/// first, and the next start writes the file from its own tally and removes both.
#[test]
fn markers_that_cannot_be_read_count_as_not_made_and_the_node_ends_before_the_raised_height_is_served()
 {
    let scratch = Scratch::new("anchor-markers-unread");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start(&net, &scratch, true).expect("the node starts");
    writes_fail(&file);
    one_a_job(&node, &blocks[..11]);
    let first = served(&node);
    let markers = [marker(&file), store_marker(&scratch)];
    for path in &markers {
        assert_eq!(owed_text(path), format!("{first}\n"));
    }
    let before = [inode(&markers[0]), inode(&markers[1])];
    let unread = [(markers[0].as_path(), 0o200), (markers[1].as_path(), 0o200)];
    let Some(modes) = Modes::set(&unread) else {
        node.stop().expect("a clean stop");
        return;
    };
    let handle = node.handle();
    let fatal = ends_on(&node, &blocks[11], first);
    assert_eq!(node.join(), Err(fatal.clone()));
    let height = unrecorded(&fatal, &file, &scratch);
    assert!(height > first);
    assert_eq!((served_by(&handle), handle.floor()), (first, first));

    // The rollback while a marker cannot be read: what it holds cannot be told.
    let reason = (std::fs::File::open(&markers[0]).expect_err("not read")).to_string();
    let mut store = scratch.open();
    let tip = (store.database().tip_height().expect("a tip")).expect("blocks");
    for target in [i64::from(height), i64::from(height) - 1] {
        assert_eq!(
            operator_rollback(&mut store, &net, &scratch.dir, (Some(target), None)),
            Err(RollbackRefusal::AnchorUnknown {
                current: tip,
                path: markers[0].clone(),
                reason: reason.clone(),
            })
        );
    }
    assert_eq!(store.database().tip_height().expect("a tip"), Some(tip));
    drop(store);

    for works in [false, true] {
        if works {
            writes_work(&file);
        }
        let again = start(&net, &scratch, true).expect_err("the start stops");
        assert_eq!(again.to_string(), unread_marker(&markers[0], &reason));
        assert_eq!(held(&net, &scratch), None);
    }
    drop(modes);
    for (path, old) in markers.iter().zip(before) {
        assert_eq!(owed_text(path), format!("{first}\n"));
        assert_eq!(inode(path), old);
    }
    refused_by_the_first_marker(&scratch, &net, &markers, height);

    let node = start(&net, &scratch, true).expect("the node starts");
    assert!(!markers[0].exists() && !markers[1].exists());
    assert_eq!(served(&node), height);
    assert_eq!(held(&net, &scratch), Some(anchor_in(&net, &blocks, height)));
    node.stop().expect("a clean stop");
}

/// The error a start stops on when it cannot read the marker `path`, with the system's error
/// `reason`.
fn unread_marker(path: &Path, reason: &str) -> String {
    format!(
        "The marker {} of an owed finality anchor write cannot be read ({reason}): the start stops until it can be read or is deleted by hand",
        path.display()
    )
}

/// A start that cannot read a marker stops, as it does for an anchor file it cannot read. Every
/// write of the file fails, so both markers hold the height served; a removal steps the tally
/// back below it, then a clean stop; then the markers lose their read bit and the file's writes
/// work again. The start stops, naming the first marker and the system's error, and writes
/// nothing, so no floor below the height served is taken. With the first readable again and the
/// second not, it stops naming the second. With the second deleted by hand the start goes on:
/// the first raises its floor to the height served, the file is written there, the first is
/// removed, and the node takes back no block at or below that height.
#[test]
fn a_start_that_cannot_read_a_marker_stops_naming_it_until_it_can_be_read_or_is_deleted_by_hand() {
    let scratch = Scratch::new("anchor-start-unread");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start(&net, &scratch, true).expect("the node starts");
    writes_fail(&file);
    one_a_job(&node, &blocks);
    let highest = served(&node);
    let tip = node.handle().status().expect("a status").height;
    let markers = [marker(&file), store_marker(&scratch)];
    for path in &markers {
        assert_eq!(owed_text(path), format!("{highest}\n"));
    }
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - highest),
        Ok(tip - highest)
    );
    assert!(served(&node) < highest);
    node.stop().expect("a clean stop");
    writes_work(&file);
    let unread = [(markers[0].as_path(), 0o200), (markers[1].as_path(), 0o200)];
    let Some(modes) = Modes::set(&unread) else {
        return;
    };
    let reason = (std::fs::File::open(&markers[0]).expect_err("not read")).to_string();
    let again = start(&net, &scratch, true).expect_err("the start stops");
    assert_eq!(again.to_string(), unread_marker(&markers[0], &reason));
    assert_eq!(held(&net, &scratch), None);
    drop(modes);

    let second = Modes::set(&[(markers[1].as_path(), 0o200)]).expect("the modes bind");
    let again = start(&net, &scratch, true).expect_err("the start stops");
    assert_eq!(again.to_string(), unread_marker(&markers[1], &reason));
    assert_eq!(held(&net, &scratch), None);
    drop(second);
    for path in &markers {
        assert_eq!(owed_text(path), format!("{highest}\n"));
    }

    std::fs::remove_file(&markers[1]).expect("deleted by hand");
    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(node.handle().floor(), highest);
    assert_eq!(
        held(&net, &scratch),
        Some(anchor_in(&net, &blocks, highest))
    );
    assert!(!markers[0].exists());
    assert_eq!(
        node.handle().remove_blocks_blocking(1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: highest
        }))
    );
    node.stop().expect("a clean stop");
}

/// A marker is never removed before its replacement exists, and never emptied. Both markers
/// hold a first height, and the path of each one's temporary file is taken, in directories that
/// still take files; the markers keep their write bit (a removal of a marker would work, and so
/// would the making of a new one, or a write into the one that is there). The next raise cannot
/// write a marker's replacement: each is left exactly as it is, the same file with the first
/// height, and counts as not made, so the raised height is recorded nowhere and the node ends
/// before it serves it. After that stop the markers still hold the first height: the operator's
/// rollback is refused by the first, whatever its target, and a start under the same fault
/// stops on the same error and leaves them. With the paths freed a start writes the raised
/// height from its own tally, which is above the markers' height, removes both and keeps its
/// floor there.
#[test]
fn a_marker_whose_replacement_cannot_be_written_is_left_with_its_height_and_the_node_ends_before_the_raised_height_is_served()
 {
    let scratch = Scratch::new("anchor-marker-kept");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start(&net, &scratch, true).expect("the node starts");
    writes_fail(&file);
    one_a_job(&node, &blocks[..11]);
    let first = served(&node);
    let markers = [marker(&file), store_marker(&scratch)];
    for path in &markers {
        assert_eq!(owed_text(path), format!("{first}\n"));
        writes_fail(path);
    }
    let before = [inode(&markers[0]), inode(&markers[1])];
    let handle = node.handle();
    let fatal = ends_on(&node, &blocks[11], first);
    assert_eq!(node.join(), Err(fatal.clone()));
    let height = unrecorded(&fatal, &file, &scratch);
    assert!(height > first);
    assert_eq!((served_by(&handle), handle.floor()), (first, first));
    let left = |markers: &[PathBuf; 2]| {
        for (path, old) in markers.iter().zip(before) {
            let left = std::fs::symlink_metadata(path).expect("the marker");
            assert_eq!(owed_text(path), format!("{first}\n"));
            assert_eq!((left.ino(), left.mode() & 0o777), (old, 0o600));
        }
    };
    left(&markers);
    refused_by_the_first_marker(&scratch, &net, &markers, height);
    let again = start(&net, &scratch, true).expect_err("the start stops");
    assert!(
        matches!(&again, StartError::AnchorUnrecorded(named) if named.height == height),
        "{again:?}"
    );
    left(&markers);
    refused_by_the_first_marker(&scratch, &net, &markers, height);
    for path in [&file, &markers[0], &markers[1]] {
        writes_work(path);
    }

    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(served(&node), height);
    assert_eq!(held(&net, &scratch), Some(anchor_in(&net, &blocks, height)));
    assert!(!markers[0].exists() && !markers[1].exists());
    let tip = node.handle().status().expect("a status").height;
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - height + 1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: height
        }))
    );
    node.stop().expect("a clean stop");
}

/// The step-back shape with the writes still failing at the start: the start's write fails
/// again, and both markers stay with the height served; the start's floor is that height, so
/// the node takes back nothing below it, and a clean stop leaves the markers too.
#[test]
fn a_start_whose_write_fails_again_keeps_both_markers_and_its_floor() {
    let scratch = Scratch::new("anchor-owed-start-fails");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start(&net, &scratch, true).expect("the node starts");
    writes_fail(&file);
    one_a_job(&node, &blocks);
    let highest = served(&node);
    let tip = node.handle().status().expect("a status").height;
    assert_eq!(
        node.handle().remove_blocks_blocking(tip - highest),
        Ok(tip - highest)
    );
    assert!(served(&node) < highest);
    node.stop().expect("a clean stop");
    let markers = [marker(&file), store_marker(&scratch)];

    let node = start(&net, &scratch, true).expect("the node starts");
    for path in &markers {
        assert_eq!(owed_text(path), format!("{highest}\n"));
    }
    assert_eq!(held(&net, &scratch), None);
    assert_eq!(node.handle().floor(), highest);
    assert_eq!(
        node.handle().remove_blocks_blocking(1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: highest
        }))
    );
    node.stop().expect("a clean stop");
    for path in &markers {
        assert_eq!(owed_text(path), format!("{highest}\n"));
    }
}

/// Markers that hold the height the file holds (the file was written at that height after the
/// relay's writes failed and it stopped): a start that has nothing to write does not write the
/// file, and removes both.
#[test]
fn a_start_that_writes_nothing_removes_the_markers_whose_height_the_file_holds() {
    let scratch = Scratch::new("anchor-owed-settled");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start(&net, &scratch, true).expect("the node starts");
    writes_fail(&file);
    one_a_job(&node, &blocks);
    let highest = served(&node);
    node.stop().expect("a clean stop");
    let markers = [marker(&file), store_marker(&scratch)];
    for path in &markers {
        assert_eq!(owed_text(path), format!("{highest}\n"));
    }
    writes_work(&file);
    finality_anchor::write(&file, &anchor_in(&net, &blocks, highest)).expect("the file written");
    let before = kept(&file);

    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(inode(&file), before.ino);
    assert!(!markers[0].exists() && !markers[1].exists());
    assert_eq!(served(&node), highest);
    node.stop().expect("a clean stop");
}

/// A marker found without a height is never given one, and the other marker records the
/// height: with the marker beside the file an empty file and none in the store's directory, a
/// failed write of the file makes the second with the raised height and the node goes on; the
/// next failed write leaves the first empty, and the second holds the height served.
#[test]
fn a_marker_found_without_a_height_is_not_given_one_and_the_other_records_the_height() {
    let scratch = Scratch::new("anchor-owed-unread-kept");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start(&net, &scratch, true).expect("the node starts");
    one_a_job(&node, &blocks[..11]);
    let written = served(&node);
    node.stop().expect("a clean stop");
    let markers = [marker(&file), store_marker(&scratch)];
    std::fs::write(&markers[0], b"").expect("an empty marker");
    let node = start(&net, &scratch, true).expect("the node starts");
    writes_fail(&file);
    one_a_job(&node, &blocks[11..12]);
    let highest = served(&node);
    assert!(highest > written);
    assert!(node.fatal().borrow().is_none());
    let owed = |markers: &[PathBuf; 2]| {
        assert_eq!(owed_text(&markers[0]), "");
        assert_eq!(owed_text(&markers[1]), format!("{highest}\n"));
    };
    owed(&markers);
    // Height 14 does not raise the figure; its commit tries the owed write, which fails again.
    one_a_job(&node, &blocks[12..]);
    assert_eq!(served(&node), highest);
    assert!(held(&net, &scratch).is_none_or(|record| record.height < highest));
    owed(&markers);
    node.stop().expect("a clean stop");
    owed(&markers);
}

/// A marker whose height the stored chain holds no block at: every write fails, the relay stops
/// with both markers at the height served, and its store's directory is deleted (the second
/// marker goes with it). The start, on the genesis block alone, leaves the marker beside the
/// file as it is; while the chain synced again finalizes less than that height the marker stays
/// and the rollback is refused, naming it.
#[test]
fn a_start_leaves_a_marker_whose_height_the_stored_chain_has_no_block_at() {
    let scratch = Scratch::new("anchor-owed-no-block");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start(&net, &scratch, true).expect("the node starts");
    writes_fail(&file);
    one_a_job(&node, &blocks[..11]);
    let first = served(&node);
    one_a_job(&node, &blocks[11..]);
    let highest = served(&node);
    assert!(highest > first);
    node.stop().expect("a clean stop");
    assert_eq!(owed_text(&store_marker(&scratch)), format!("{highest}\n"));
    std::fs::remove_dir_all(scratch.dir.join("database")).expect("the store's directory deleted");
    writes_work(&file);

    let node = start(&net, &scratch, true).expect("the node starts");
    assert_eq!(node.handle().status().expect("a status").height, 1);
    assert_eq!(owed_text(&marker(&file)), format!("{highest}\n"));
    assert!(!store_marker(&scratch).exists());
    // Heights 2 to 12 finalize less than the marker's height: the file follows, the marker stays.
    one_a_job(&node, &blocks[..11]);
    assert_eq!(served(&node), first);
    assert_eq!(held(&net, &scratch), Some(anchor_in(&net, &blocks, first)));
    let tip = node.handle().status().expect("a status").height;
    node.stop().expect("a clean stop");
    assert_eq!(owed_text(&marker(&file)), format!("{highest}\n"));
    let mut store = scratch.open();
    assert_eq!(
        operator_rollback(
            &mut store,
            &net,
            &scratch.dir,
            (Some(i64::from(highest)), None)
        ),
        Err(RollbackRefusal::AnchorOwed {
            current: tip,
            path: marker(&file),
        })
    );
    assert_eq!(store.database().tip_height().expect("a tip"), Some(tip));
}

/// Wait until the thread of `node` ends on a fatal error, which is the answer.
fn ended(node: &Node) -> NodeFatal {
    let fatal = node.fatal();
    // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
    for _ in 0..6_000 {
        if let Some(fatal) = fatal.borrow().clone() {
            return fatal;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("timed out waiting for the node to end");
}

/// Both markers of the owed write of `file` are deleted while the relay runs, and the data
/// directory and the store's directory stop taking a new file: the height the relay serves is
/// then recorded nowhere, and no write can record it. `None`, with the reason printed, when
/// the modes do not bind this process.
fn nowhere(scratch: &Scratch, file: &Path) -> Option<Modes> {
    for path in [marker(file), store_marker(scratch)] {
        std::fs::remove_file(path).expect("the marker deleted");
    }
    let database = scratch.dir.join("database");
    Modes::set(&[(&scratch.dir, 0o500), (&database, 0o500)])
}

/// A removal while the height served is recorded nowhere: its write before the first revert
/// can make neither the file nor a marker, so the node ends on the fatal error that names the
/// three paths before it takes a block back; the stored chain keeps its tip and the node
/// serves nothing new.
#[test]
fn a_removal_whose_floor_is_recorded_nowhere_ends_the_node_before_its_first_revert() {
    let scratch = Scratch::new("anchor-unrecorded-removal");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start(&net, &scratch, true).expect("the node starts");
    writes_fail(&file);
    one_a_job(&node, &blocks);
    let highest = served(&node);
    let tip = node.handle().status().expect("a status");
    assert!(tip.height > highest);
    let Some(modes) = nowhere(&scratch, &file) else {
        node.stop().expect("a clean stop");
        return;
    };
    let handle = node.handle();
    assert!(handle.remove_blocks_blocking(1).is_err());
    let fatal = ended(&node);
    assert_eq!(node.join(), Err(fatal.clone()));
    assert_eq!(unrecorded(&fatal, &file, &scratch), highest);
    assert_eq!((served_by(&handle), handle.floor()), (highest, highest));
    assert_eq!(handle.status().expect("a status").id, tip.id);
    drop(modes);
    let store = scratch.open();
    assert_eq!(
        store.database().tip_height().expect("a tip"),
        Some(tip.height)
    );
    assert!(!marker(&file).exists() && !store_marker(&scratch).exists());
}

/// The test's commit observer of a removal: once armed with paths, the first time the node
/// takes blocks back it takes the read bit of each (an environment fault at a known point:
/// after the removal's commit in the store, before the removal's second write of the file).
#[derive(Clone, Default)]
struct UnreadAtRevert(Arc<Mutex<Vec<PathBuf>>>);

impl CommitObserver for UnreadAtRevert {
    fn applied(&mut self, _state: &State, _block: &[u8], _applied: &Applied) {}

    fn reverted(&mut self, _state: &State) {
        use std::os::unix::fs::PermissionsExt;
        for path in self.0.lock().expect("the arm").drain(..) {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o200)).expect("a mode");
        }
    }

    fn restarted(&mut self, _state: &State) {}
}

/// A removal whose height served stops being recorded between its first revert and its commit:
/// every write of the file fails and both markers hold the height served, so the write before
/// the first revert has nothing to make; once the blocks are taken back the markers cannot be
/// read. The write after the removal's commit can then record the height nowhere, and the node
/// ends on the fatal error that names the three paths before it publishes the removal: the
/// committed view still holds the old tip, while the store holds the removal's commit. The
/// markers are the files they were.
#[test]
fn a_removal_whose_floor_is_recorded_nowhere_after_its_commit_ends_the_node_before_it_is_published()
{
    let scratch = Scratch::new("anchor-unrecorded-removal-after");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let observer = UnreadAtRevert::default();
    let node = start_watched(&net, &scratch, &file, observer.clone());
    writes_fail(&file);
    one_a_job(&node, &blocks);
    let highest = served(&node);
    let tip = node.handle().status().expect("a status");
    assert!(tip.height > highest);
    let markers = [marker(&file), store_marker(&scratch)];
    for path in &markers {
        assert_eq!(owed_text(path), format!("{highest}\n"));
    }
    // The modes are tried once and put back: the observer takes the read bits later.
    let unread = [(markers[0].as_path(), 0o200), (markers[1].as_path(), 0o200)];
    if Modes::set(&unread).is_none() {
        node.stop().expect("a clean stop");
        return;
    }
    let put_back = Modes(markers.iter().map(|path| (path.clone(), 0o600)).collect());
    *observer.0.lock().expect("the arm") = markers.to_vec();
    let handle = node.handle();
    assert!(handle.remove_blocks_blocking(1).is_err());
    let fatal = ended(&node);
    assert_eq!(node.join(), Err(fatal.clone()));
    assert_eq!(unrecorded(&fatal, &file, &scratch), highest);
    assert_eq!((served_by(&handle), handle.floor()), (highest, highest));
    let last = handle.committed().last_blocks.last().cloned();
    assert_eq!(last.expect("a block").block.height, tip.height);
    assert_eq!(handle.status().expect("a status").id, tip.id);
    drop(put_back);
    let store = scratch.open();
    assert_eq!(
        store.database().tip_height().expect("a tip"),
        Some(tip.height - 1)
    );
    for path in &markers {
        assert_eq!(owed_text(path), format!("{highest}\n"));
    }
}

/// A branch switch while the height served is recorded nowhere: its write before the first
/// block is taken back can make neither the file nor a marker, so the node ends on the fatal
/// error that names the three paths; the stored chain is still the held branch.
#[test]
fn a_branch_switch_whose_floor_is_recorded_nowhere_ends_the_node_before_its_first_revert() {
    let scratch = Scratch::new("anchor-unrecorded-switch");
    let fork = lower_winner();
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start_with_file(&fork.net, &scratch, &file);
    one_a_job(&node, &fork.prefix);
    one_a_job(&node, &fork.held[..4]);
    writes_fail(&file);
    one_a_job(&node, &fork.held[4..]);
    assert_eq!(served(&node), fork.finalized);
    let tip = node.handle().status().expect("a status");
    assert_eq!(tip.id, id_of(fork.held.last().expect("a block")));
    let Some(modes) = nowhere(&scratch, &file) else {
        node.stop().expect("a clean stop");
        return;
    };
    let handle = node.handle();
    let answer = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(handle.offer_branch(winning_page(&fork)));
    assert!(answer.is_err(), "{answer:?}");
    let fatal = ended(&node);
    assert_eq!(node.join(), Err(fatal.clone()));
    assert_eq!(unrecorded(&fatal, &file, &scratch), fork.finalized);
    assert_eq!(served_by(&handle), fork.finalized);
    assert_eq!(handle.status().expect("a status").id, tip.id);
    drop(modes);
    let store = scratch.open();
    let stored = store.database().block_id_at(tip.height).expect("a row");
    assert_eq!(stored, Some(*tip.id.as_bytes()));
    assert!(!marker(&file).exists() && !store_marker(&scratch).exists());
}

/// A clean stop while the height served is recorded nowhere: the stop's one more attempt can
/// make neither the file nor a marker, so the stop ends on the fatal error that names the three
/// paths (exit status 1), as every other attempt does; nothing higher is served, the file is as
/// it was and no marker is made.
#[test]
fn a_clean_stop_whose_floor_is_recorded_nowhere_ends_on_the_fatal_error_and_serves_nothing_new() {
    let scratch = Scratch::new("anchor-unrecorded-stop");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let node = start(&net, &scratch, true).expect("the node starts");
    one_a_job(&node, &blocks[..11]);
    let written = held(&net, &scratch);
    writes_fail(&file);
    one_a_job(&node, &blocks[11..]);
    let highest = served(&node);
    assert!(written.is_some_and(|record| record.height < highest));
    let Some(modes) = nowhere(&scratch, &file) else {
        node.stop().expect("a clean stop");
        return;
    };
    let (handle, published) = (node.handle(), node.fatal());
    let fatal = node.stop().expect_err("the stop ends on the fatal error");
    assert_eq!(unrecorded(&fatal, &file, &scratch), highest);
    assert_eq!(published.borrow().clone(), Some(fatal));
    assert_eq!((served_by(&handle), handle.floor()), (highest, highest));
    drop(modes);
    assert_eq!(held(&net, &scratch), written);
    assert!(!marker(&file).exists() && !store_marker(&scratch).exists());
}
