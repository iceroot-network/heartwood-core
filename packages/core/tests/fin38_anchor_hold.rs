//! The forging hold of a relay below its persisted finality anchor (docs/finality.md section 7,
//! Persisted anchor), as the relay's services ask the node thread for it: through the core's
//! [`NodeCalls`] link over the blockchain crate's own node. And the operator's `snapshot rollback`
//! on a relay's data directory, run through the command's own function, while the marker of an
//! owed anchor write is there and after it is gone; and the command's three guards on one chain
//! after a demotion: the marker, then the anchor file, then the applied milestone entries the
//! rollback keeps, which the next start compares.
//!
//! The chain is legal: forged by the production builders on one genesis and signed with the
//! producers' valid keys. The anchor file is written by the relay's node itself (the production
//! writer), and the store is taken below it by the production rollback by slot. A write that fails
//! does so because the path of the write's temporary file is taken by a directory (an environment
//! fault; no byte of any file is changed).

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../blockchain/tests/common/mod.rs"]
mod common;

use std::sync::Arc;

use common::lifted::{
    Configured, Rules, changed_milestones, forge_by, forge_with, honest_chain, milestones, prefix,
    thirteen_slots, wait_height,
};
use common::{LATE, Net, Scratch};
use heartwood_blockchain::{
    BlockProcessor, Node, NodeConfig, NodeError, NodeHandle, NodeParts, QueueLimits, RestorePath,
    RevertRefusal, RollbackRefusal, StartError, finality_anchor, rollback,
};
use heartwood_core::app::services::NodeCalls;
use heartwood_core::commands::snapshot;
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{BlockId, decode_block};
use heartwood_database::ChainRead;
use heartwood_kernel::ManualClock;
use heartwood_kernel::log::Level;
use heartwood_primitives::Address;

/// A relay's node on the scratch store of `scratch`: it keeps the anchor file of its data
/// directory.
fn start(net: &Arc<Net>, scratch: &Scratch) -> Node {
    try_start(net, scratch).expect("the node starts")
}

fn try_start(net: &Arc<Net>, scratch: &Scratch) -> Result<Node, StartError> {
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
    parts.anchor_path = Some(finality_anchor::path_in(&scratch.dir));
    Node::spawn(config, parts, BlockProcessor)
}

/// Hand each of `blocks` to the node through the core's link, one job each, and wait for it.
fn feed(calls: &dyn NodeCalls, handle: &NodeHandle, blocks: &[Vec<u8>]) {
    for bytes in blocks {
        let height = decode_block(bytes, |version, _| version == 1, true)
            .expect("a block")
            .header
            .height;
        calls
            .handle_incoming_block(bytes.clone(), false, None)
            .expect("queued");
        wait_height(handle, height);
    }
}

#[test]
fn the_link_to_a_node_below_its_anchor_holds_the_forgers_until_the_anchored_block() {
    let scratch = Scratch::new("core-anchor-hold");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let node = start(&net, &scratch);
    let handle = node.handle();
    feed(&handle, &handle, &blocks);
    node.stop().expect("a clean stop");
    let file = finality_anchor::path_in(&scratch.dir);
    let (chain_id, genesis) = (net.chain_scope.chain.chain_id, net.pinned.genesis_hash);
    let record = finality_anchor::read(&file, chain_id, &genesis)
        .expect("a file that reads")
        .expect("a file");

    // The operator's rollback below the anchor.
    let mut store = scratch.open();
    let tip = (store.database().tip_height())
        .expect("a tip")
        .expect("blocks");
    let request = (Some(i64::from(record.height)), None);
    let plan = rollback::plan_on(store.database(), request, tip, &net.milestones).expect("a plan");
    assert!(plan.target < record.height);
    rollback::roll_back(&mut store, &plan).expect("the rollback");
    drop(store);

    let node = start(&net, &scratch);
    let handle = node.handle();
    let calls: Arc<dyn NodeCalls> = Arc::new(handle.clone());
    assert_eq!(calls.below_anchor(), Some(record.height));
    let below = usize::try_from(plan.target - 1).expect("an index");
    feed(calls.as_ref(), &handle, &blocks[below..]);
    assert_eq!(handle.status().expect("a status").height, tip);
    assert_eq!(calls.below_anchor(), None);
    node.stop().expect("a clean stop");
}

/// The finalized height `handle`'s node serves: its committed view's.
fn served(handle: &NodeHandle) -> u32 {
    let committed = handle.committed();
    committed.finality.expect("a tally").finalized_height
}

/// The operator's rollback that `request` asks for, run by the command's own function on the data
/// directory of `scratch` for the chain of `net`: whether it was made, and the lines it logged.
fn operator_rollback(
    net: &Net,
    scratch: &Scratch,
    request: (Option<i64>, Option<i64>),
) -> (bool, Vec<(Level, String)>) {
    let chain = (
        net.chain_scope.chain.chain_id,
        Some(net.pinned.genesis_hash),
    );
    let mut lines = Vec::new();
    let mut log = |level, line| lines.push((level, line));
    let made = snapshot::roll_back_in(&scratch.dir, chain, &net.milestones, request, &mut log);
    (made.expect("the command runs"), lines)
}

/// A write that failed (it leaves the marker), then a clean stop whose write fails too: the
/// operator's `snapshot rollback` to the round before the height served as final is refused by the
/// command, with the ruled words naming the marker, and deletes nothing; with the anchor file and
/// both markers deleted by hand (the operator's second way) the same command rolls back.
#[test]
fn snapshot_rollback_is_refused_by_the_command_while_the_marker_is_in_the_data_directory() {
    let scratch = Scratch::new("core-anchor-owed");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let file = finality_anchor::path_in(&scratch.dir);
    let owed = finality_anchor::owed_in(&scratch.dir);
    let node = start(&net, &scratch);
    let handle = node.handle();
    feed(&handle, &handle, &blocks[..11]);
    let written = served(&handle);
    std::fs::create_dir(finality_anchor::temporary(&file)).expect("the temporary path taken");
    feed(&handle, &handle, &blocks[11..12]);
    let highest = served(&handle);
    assert!(highest > written);
    let tip = handle.status().expect("a status").height;
    node.stop().expect("a clean stop");
    let (chain_id, genesis) = (net.chain_scope.chain.chain_id, net.pinned.genesis_hash);
    let held = || finality_anchor::read(&file, chain_id, &genesis).expect("a file that reads");
    let anchor = held().expect("a file");
    assert_eq!(anchor.height, written);
    assert!(owed.is_file());

    let request = (Some(i64::from(highest)), None);
    let plan = {
        let store = scratch.open();
        rollback::plan_on(store.database(), request, tip, &net.milestones).expect("a plan")
    };
    assert!(plan.target < highest, "{plan:?}");
    let (made, lines) = operator_rollback(&net, &scratch, request);
    let error = format!(
        "The rollback is refused while {} is there: the finality anchor may be behind the node's finalized height; a marker that holds a height is removed by a start of the node that writes the anchor, a marker that holds no height is removed by no start and is deleted by hand once the anchor is up to date; or delete the anchor and both markers by hand",
        owed.display()
    );
    assert!(!made);
    assert_eq!(
        lines,
        vec![
            (Level::Info, "Rolling back the blockchain".to_owned()),
            (Level::Info, format!("Last block height is: {tip}")),
            (Level::Error, error),
        ]
    );
    let stored = |scratch: &Scratch| {
        let store = scratch.open();
        store
            .database()
            .tip_height()
            .expect("a tip")
            .expect("blocks")
    };
    assert_eq!(stored(&scratch), tip);
    assert_eq!(held(), Some(anchor));
    assert!(owed.is_file());

    // The operator's second way: the anchor file and both markers deleted by hand. With the
    // second marker, in the store's directory, still there the command is refused naming it.
    let second = scratch.dir.join("database").join("finality-anchor.owed");
    assert!(second.is_file());
    std::fs::remove_file(&file).expect("the anchor file deleted");
    std::fs::remove_file(&owed).expect("the marker deleted");
    let (made, lines) = operator_rollback(&net, &scratch, request);
    assert!(!made);
    assert_eq!(
        lines.last(),
        Some(&(
            Level::Error,
            format!(
                "The rollback is refused while {} is there: the finality anchor may be behind the node's finalized height; a marker that holds a height is removed by a start of the node that writes the anchor, a marker that holds no height is removed by no start and is deleted by hand once the anchor is up to date; or delete the anchor and both markers by hand",
                second.display()
            )
        ))
    );
    assert_eq!(stored(&scratch), tip);
    std::fs::remove_file(&second).expect("the second marker deleted");
    let (made, lines) = operator_rollback(&net, &scratch, request);
    assert!(made, "{lines:?}");
    assert_eq!(stored(&scratch), plan.target);
    let opening = plan.opening().into_iter().map(|line| (Level::Info, line));
    assert_eq!(lines[..2], opening.collect::<Vec<_>>());
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(lines[2].0, Level::Info);
}

/// The marker is judged on every network: on a network that does not enforce finality (its relay
/// writes no anchor file and no marker) the operator's `snapshot rollback`, run by the command's
/// own function, is refused with the marker's words while anything is at the marker's path of the
/// data directory, and deletes nothing; with the path empty again the same command rolls back.
/// The marker is an empty file put at its path (an environment state; no byte of the store or of
/// any block is changed).
#[test]
fn snapshot_rollback_is_refused_on_a_network_that_does_not_enforce_finality_while_the_marker_is_there()
 {
    let scratch = Scratch::new("core-anchor-owed-unenforced");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(false)));
    assert!(!net.milestones.enforces_finality_rules_at(2));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let node = start(&net, &scratch);
    let handle = node.handle();
    feed(&handle, &handle, &blocks);
    let tip = handle.status().expect("a status").height;
    node.stop().expect("a clean stop");
    let file = finality_anchor::path_in(&scratch.dir);
    let owed = finality_anchor::owed_in(&scratch.dir);
    assert!(!file.exists());
    assert!(!owed.exists());

    let request = (Some(i64::from(tip - 3)), None);
    let plan = {
        let store = scratch.open();
        rollback::plan_on(store.database(), request, tip, &net.milestones).expect("a plan")
    };
    assert!(plan.target < tip, "{plan:?}");
    std::fs::File::create(&owed).expect("the marker put at its path");
    let (made, lines) = operator_rollback(&net, &scratch, request);
    let error = format!(
        "The rollback is refused while {} is there: the finality anchor may be behind the node's finalized height; a marker that holds a height is removed by a start of the node that writes the anchor, a marker that holds no height is removed by no start and is deleted by hand once the anchor is up to date; or delete the anchor and both markers by hand",
        owed.display()
    );
    assert!(!made);
    assert_eq!(
        lines,
        vec![
            (Level::Info, "Rolling back the blockchain".to_owned()),
            (Level::Info, format!("Last block height is: {tip}")),
            (Level::Error, error),
        ]
    );
    let stored = || {
        let store = scratch.open();
        store
            .database()
            .tip_height()
            .expect("a tip")
            .expect("blocks")
    };
    assert_eq!(stored(), tip);
    assert!(owed.is_file());

    // The marker deleted: the same command rolls back.
    std::fs::remove_file(&owed).expect("the marker deleted");
    let (made, lines) = operator_rollback(&net, &scratch, request);
    assert!(made, "{lines:?}");
    assert_eq!(stored(), plan.target);
    assert!(!file.exists());
}

/// The operator's rollback removes at most `databaseRollback.maxBlockRewind` blocks: a plan that
/// removes more is refused with the bound's words and deletes nothing; at the bound it is made.
#[test]
fn snapshot_rollback_removes_no_more_blocks_than_the_configured_bound() {
    let scratch = Scratch::new("core-rollback-bound");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(false)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let node = start(&net, &scratch);
    feed(&node.handle(), &node.handle(), &blocks);
    let tip = node.handle().status().expect("a status").height;
    node.stop().expect("a clean stop");
    let request = (Some(i64::from(tip - 3)), None);
    let plan = {
        let store = scratch.open();
        rollback::plan_on(store.database(), request, tip, &net.milestones).expect("a plan")
    };
    let removed = tip - plan.target;
    let chain = (
        net.chain_scope.chain.chain_id,
        Some(net.pinned.genesis_hash),
    );
    let mut lines = Vec::new();
    let mut log = |level, line| lines.push((level, line));
    let mut bounded = |rewind: u32| {
        let request = (request, rewind);
        snapshot::guarded(
            &scratch.dir,
            chain,
            &net.milestones,
            request,
            &mut log,
            None,
        )
    };
    assert_eq!(bounded(removed - 1), Ok(false));
    assert_eq!(chain_in(&scratch).0, tip);
    assert_eq!(bounded(removed), Ok(true));
    assert_eq!(chain_in(&scratch).0, plan.target);
    let refusal = format!(
        "The rollback is refused: it removes {removed} blocks, more than databaseRollback.maxBlockRewind ({}) of the heartwood-blockchain entry in the relay profile of app.json allows; raise it there for a longer rollback",
        removed - 1
    );
    assert_eq!(lines[2], (Level::Error, refusal), "{lines:?}");
}

/// A relay's node on the store of `scratch` (the anchor file of its data directory read and
/// written) whose configuration holds `milestones` instead of the ones `net` was forged under.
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

/// Wait until the tip of `handle`'s node is the block `id`.
fn wait_tip(handle: &NodeHandle, id: BlockId) {
    // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
    for _ in 0..6_000 {
        if handle.status().expect("a status").id == id {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("timed out waiting for the tip {id:?}");
}

/// The stored tip of `scratch` and the stored id at each height from 1 to it.
fn chain_in(scratch: &Scratch) -> (u32, Vec<Option<[u8; 32]>>) {
    let store = scratch.open();
    let tip = (store.database().tip_height())
        .expect("a tip")
        .expect("blocks");
    let ids = (1..=tip)
        .map(|height| store.database().block_id_at(height).expect("a read"))
        .collect();
    (tip, ids)
}

/// The three guards of `snapshot rollback` on one relay's chain after a demotion, run by the
/// command's own function on the relay's data directory. A write of the anchor file that failed
/// leaves the marker of an owed write: the command then refuses with the marker's words whatever
/// the target, a target below the file's height included (the marker is judged before the file),
/// and deletes no block. Once a start has made the owed write (the marker gone), a target below the
/// file's height is refused with the anchor's words and deletes no block. The lowest target the
/// command then takes is carried out: the applied milestone entries at or below it stay; the next
/// start refuses a changed entry at or below the tip and names its height, and with the unchanged
/// file it replays the chain left and stands there with the anchor's height as its floor.
#[test]
fn after_a_demotion_the_marker_the_anchor_file_and_the_kept_entries_each_guard_the_rollback() {
    let scratch = Scratch::new("core-rollback-guards");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let chain = (
        net.chain_scope.chain.chain_id,
        Some(net.pinned.genesis_hash),
    );
    let file = finality_anchor::path_in(&scratch.dir);
    let owed = finality_anchor::owed_in(&scratch.dir);
    let (chain_id, genesis) = (net.chain_scope.chain.chain_id, net.pinned.genesis_hash);
    let held = || finality_anchor::read(&file, chain_id, &genesis).expect("a file that reads");
    let slots: Vec<u32> = thirteen_slots().collect();
    // The honest chain to height 12, then the double sign of the slot of height 13 on it.
    let (blocks, mut state, mut last_own) = prefix(&net, slots[..11].iter().copied());
    let first = forge_by(&net, &state, (slots[11], None), &last_own);
    let transfer = net.transfer(&state, 0, net.others[1].address, 1_000);
    let second = forge_with(&net, &state, (slots[11], None), &last_own, &[transfer]);
    let node = start(&net, &scratch);
    let handle = node.handle();
    feed(&handle, &handle, &[blocks, vec![first]].concat());
    // The second block demotes the tip: the node stands on its parent.
    NodeCalls::handle_incoming_block(&handle, second, false, None).expect("queued");
    wait_tip(&handle, state.tip().id);
    assert_eq!(handle.status().expect("a status").height, state.height());

    // From here every write of the file fails (the path of its temporary file is taken by a
    // directory). The chain goes on from the parent, one job a block, until the figure served is
    // above the file's height and a round ends at or above that figure below the tip.
    let written = held().expect("a file").height;
    assert!(!owed.exists());
    std::fs::create_dir(finality_anchor::temporary(&file)).expect("the temporary path taken");
    let mut slot_of: Vec<u32> = slots[..11].to_vec();
    let mut slot = slots[11] + 1;
    let highest = loop {
        assert!(slot < 80, "a round ends at or above the figure served");
        let bytes = forge_by(&net, &state, (slot, None), &last_own);
        let processed = (net.process(&mut state, bytes.clone(), LATE)).expect("a valid block");
        last_own.insert(
            Address::from_bytes(processed.block.block.producer),
            state.height(),
        );
        feed(&handle, &handle, std::slice::from_ref(&bytes));
        slot_of.push(slot);
        slot += 1;
        let figure = served(&handle);
        // slot_of[i] is the slot of the block at height i + 2.
        let ends = (0..slot_of.len() - 1).any(|i| {
            let height = u32::try_from(i).expect("a height") + 2;
            height >= figure && slot_of[i] / 4 != slot_of[i + 1] / 4
        });
        if figure > written && ends {
            break figure;
        }
    };
    let tip = handle.status().expect("a status").height;
    node.stop().expect("a clean stop");
    let lagging = held().expect("a file");
    assert_eq!(lagging.height, written);
    assert!(owed.is_file());
    let (_, ids) = chain_in(&scratch);
    assert_eq!(ids.len(), usize::try_from(tip).expect("a count"));

    // The marker: refused with its words, a target below the file's height included, nothing
    // deleted, both files left as they are.
    let marker_lines = vec![
        (Level::Info, "Rolling back the blockchain".to_owned()),
        (Level::Info, format!("Last block height is: {tip}")),
        (
            Level::Error,
            format!(
                "The rollback is refused while {} is there: the finality anchor may be behind the node's finalized height; a marker that holds a height is removed by a start of the node that writes the anchor, a marker that holds no height is removed by no start and is deleted by hand once the anchor is up to date; or delete the anchor and both markers by hand",
                owed.display()
            ),
        ),
    ];
    let plan_of = |request| {
        let store = scratch.open();
        rollback::plan_on(store.database(), request, tip, &net.milestones).expect("a plan")
    };
    let below_file = (Some(i64::from(written)), None);
    let below_served = (Some(i64::from(highest)), None);
    assert!(plan_of(below_file).target < written);
    assert!(plan_of(below_served).target < highest);
    for request in [below_file, below_served] {
        let mut lines = Vec::new();
        let mut log = |level, line| lines.push((level, line));
        let made = snapshot::roll_back_in(&scratch.dir, chain, &net.milestones, request, &mut log);
        assert_eq!(made, Ok(false));
        assert_eq!(lines, marker_lines);
        assert_eq!(chain_in(&scratch), (tip, ids.clone()));
        assert_eq!(held(), Some(lagging));
        assert!(owed.is_file());
    }

    // The operator's first way: the fault fixed, the relay started once; its start writes the
    // figure served (no block was taken back while the writes failed) and removes the marker.
    std::fs::remove_dir(finality_anchor::temporary(&file)).expect("the temporary path freed");
    let node = start(&net, &scratch);
    node.stop().expect("a clean stop");
    let anchor = held().expect("a file");
    assert_eq!(anchor.height, highest);
    assert_eq!(
        Some(*anchor.block_id.as_bytes()),
        ids[usize::try_from(highest - 1).expect("an index")]
    );
    assert!(!owed.exists());

    // The anchor file: a target below its height is refused with the anchor's words, nothing
    // deleted.
    let plan = plan_of(below_served);
    let mut lines = Vec::new();
    let mut log = |level, line| lines.push((level, line));
    let made = snapshot::roll_back_in(&scratch.dir, chain, &net.milestones, below_served, &mut log);
    assert_eq!(made, Ok(false));
    let refusal = RollbackRefusal::BelowAnchor {
        target: plan.target,
        current: tip,
        anchor: Box::new(anchor),
        path: file.clone(),
    };
    assert_eq!(lines, refusal.lines());
    assert_eq!(chain_in(&scratch), (tip, ids.clone()));
    assert_eq!(held(), Some(anchor));

    // Neither: the lowest target the command takes (at the anchor or above) is carried out.
    let request = (2..=i64::from(tip))
        .map(|height| (Some(height), None))
        .filter(|&request| {
            let store = scratch.open();
            rollback::plan_on(store.database(), request, tip, &net.milestones)
                .is_ok_and(|plan| plan.target >= anchor.height)
        })
        .min_by_key(|&request| plan_of(request).target)
        .expect("a target at the anchor or above");
    let plan = plan_of(request);
    assert!(plan.target >= highest && plan.target < tip, "{plan:?}");
    let mut lines = Vec::new();
    let mut log = |level, line| lines.push((level, line));
    let made = snapshot::roll_back_in(&scratch.dir, chain, &net.milestones, request, &mut log);
    assert_eq!(made, Ok(true), "{lines:?}");
    let kept = usize::try_from(plan.target).expect("a count");
    assert_eq!(chain_in(&scratch), (plan.target, ids[..kept].to_vec()));
    assert_eq!(held(), Some(anchor));
    let entries = {
        let store = scratch.open();
        assert!((store.database().state_records().expect("read").chain).is_empty());
        store.database().milestone_entries().expect("the entries")
    };
    assert_eq!(
        entries.iter().map(|entry| entry.height).collect::<Vec<_>>(),
        [1],
        "the applied entry at or below the kept tip stays"
    );

    // The next start compares the kept entries: a changed entry at or below the tip (the first
    // entry, or one added at height 3) is refused, naming its height, and nothing is written.
    let before = std::fs::read(&file).expect("the file");
    for (at_3, height) in [(false, 1), (true, 3)] {
        let refused = match start_configured(&net, &scratch, changed_milestones(true, at_3)) {
            Err(refused) => refused,
            Ok(node) => panic!("started ({:?})", node.restore_path()),
        };
        assert_eq!(refused, StartError::Milestones { height });
        let store = scratch.open();
        assert_eq!(
            store.database().milestone_entries().expect("the entries"),
            entries
        );
        drop(store);
        assert_eq!(chain_in(&scratch), (plan.target, ids[..kept].to_vec()));
        assert_eq!(std::fs::read(&file).expect("the file"), before);
        assert!(!owed.exists());
    }
    // With the unchanged file the relay replays the chain left and stands at the target, its
    // floor the anchor's height.
    let node = start(&net, &scratch);
    assert_eq!(node.restore_path(), RestorePath::Replayed);
    let handle = node.handle();
    let status = handle.status().expect("a status");
    assert_eq!(
        (status.height, Some(*status.id.as_bytes())),
        (plan.target, ids[kept - 1])
    );
    assert_eq!(handle.floor(), highest);
    assert_eq!(
        handle.remove_blocks_blocking(plan.target - highest + 1),
        Err(NodeError::Revert(RevertRefusal::BelowFinalized {
            floor: highest
        }))
    );
    node.stop().expect("a clean stop");
    assert_eq!(std::fs::read(&file).expect("the file"), before);
}

#[test]
fn refused_starts_and_rollbacks_leave_a_version_three_chain_unchanged() {
    use rusqlite::Connection;
    let scratch = Scratch::new("refused-upgrade");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    start(&net, &scratch).stop().expect("a clean stop");
    let path = scratch.settings().path;
    // The current schema is the previous one with six empty tables appended.
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=DELETE;
         DROP TABLE asset_records; DROP TABLE asset_layer; DROP TABLE asset_index;
         DROP TABLE asset_exits; DROP TABLE escrow_entries; DROP TABLE escrow_index;
         PRAGMA user_version=3;
         UPDATE meta SET value='3' WHERE key='schema_version';",
    )
    .unwrap();
    let chain_id = net.chain_scope.chain.chain_id;
    db.execute(
        "UPDATE meta SET value=?1 WHERE key='chain_id'",
        [chain_id.wrapping_add(1).to_string()],
    )
    .unwrap();
    drop(db);
    let bytes = || std::fs::read(&path).unwrap();
    let before = bytes();
    assert!(matches!(
        try_start(&net, &scratch),
        Err(StartError::Identity(_))
    ));
    assert_eq!(bytes(), before);
    let rollback = || {
        snapshot::roll_back_in(
            &scratch.dir,
            (chain_id, Some(net.pinned.genesis_hash)),
            &net.milestones,
            (Some(1), None),
            &mut |_, _| {},
        )
    };
    assert!(rollback().unwrap_err().contains("not this network"));
    assert_eq!(bytes(), before);
    let db = Connection::open(&path).unwrap();
    db.execute(
        "UPDATE meta SET value=?1 WHERE key='chain_id'",
        [chain_id.to_string()],
    )
    .unwrap();
    drop(db);
    let before = bytes();
    assert!(!rollback().unwrap(), "nothing to remove from genesis");
    assert_eq!(bytes(), before);
    start(&net, &scratch)
        .stop()
        .expect("an accepted start upgrades");
    assert_eq!(
        heartwood_database::Reader::store_version(&scratch.settings()).unwrap(),
        4
    );
}

#[test]
fn snapshot_rollback_refuses_a_missing_or_unbound_store_without_initializing_it() {
    let net = Net::with_milestones(4, 2, milestones(true));
    let scratch = Scratch::new("unbound-upgrade");
    let path = scratch.settings().path;
    let rollback = || {
        snapshot::roll_back_in(
            &scratch.dir,
            (
                net.chain_scope.chain.chain_id,
                Some(net.pinned.genesis_hash),
            ),
            &net.milestones,
            (Some(1), None),
            &mut |_, _| {},
        )
    };
    assert!(rollback().is_err());
    assert!(!path.exists());
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    let (old, _) = heartwood_database::connection::SCHEMA
        .split_once("-- @@ version 4 @@")
        .unwrap();
    db.execute_batch(old).unwrap();
    db.execute_batch("PRAGMA user_version=3").unwrap();
    drop(db);
    let before = std::fs::read(&path).unwrap();
    assert!(rollback().unwrap_err().contains("not this network"));
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn a_missed_activation_is_offered_only_for_a_safe_plan_and_needs_separate_consent() {
    struct Answer(bool, Vec<String>);
    impl heartwood_cli::recovery::Confirm for Answer {
        fn confirm(&mut self, question: &str) -> Option<bool> {
            self.1.push(question.into());
            Some(self.0)
        }
    }
    let scratch = Scratch::new("missed-activation");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(false)));
    let chain = (
        net.chain_scope.chain.chain_id,
        Some(net.pinned.genesis_hash),
    );
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let node = start(&net, &scratch);
    let handle = node.handle();
    feed(&handle, &handle, &blocks);
    node.stop().unwrap();
    let original = chain_in(&scratch);
    let text =
        common::lifted::milestones_text(false, r#", {"height": 10, "validator.revokeDelay": 6}"#);
    let changed = Milestones::load(&text, heartwood_primitives::Hrp::Tice).unwrap();
    let attempt = |entries: &Milestones, answer: &mut Answer| {
        snapshot::guarded(
            &scratch.dir,
            chain,
            entries,
            ((None, None), u32::MAX),
            &mut |_, _| {},
            Some(answer),
        )
    };
    let mut answer = Answer(false, Vec::new());
    assert_eq!(attempt(&net.milestones, &mut answer), Ok(true));
    assert!(attempt(&changed_milestones(false, false), &mut answer).is_err());
    let marker = finality_anchor::owed_in(&scratch.dir);
    std::fs::write(&marker, "owed").unwrap();
    assert_eq!(attempt(&changed, &mut answer), Ok(false));
    std::fs::remove_file(&marker).unwrap();
    assert!(answer.1.is_empty());
    assert_eq!(chain_in(&scratch), original);
    assert!(
        attempt(&changed, &mut answer)
            .unwrap_err()
            .contains("declined")
    );
    assert_eq!(answer.1.len(), 1);
    assert!(answer.1[0].contains("heartwood snapshot rollback --height 10`"));
    assert_eq!(chain_in(&scratch), original);
    answer.0 = true;
    assert_eq!(attempt(&changed, &mut answer), Ok(true));
    assert_eq!(answer.1.len(), 2);
    assert!(chain_in(&scratch).0 < 10);
    start_configured(&net, &scratch, changed)
        .unwrap()
        .stop()
        .unwrap();
}
