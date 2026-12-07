//! A recovery record on the node thread (`docs/finality.md` section 14.2): a node started on a
//! store whose next round has a record due plans that round from the ids of its own store, at the
//! start and after each commit, takes the block that crosses it and goes on after a restart; and a
//! node that holds one branch above the last block before the record's round switches to another
//! across both branches' crossing blocks, the decision of the branch it left taken back with its
//! block and the one of the branch it took stored with its own. A second block of the crossing
//! slot by its producer (the legal double sign: one empty block and one with a transfer, each made
//! by the production builders and signed once with the key in force) demotes the crossing block:
//! the node stands on the parent with the parent's tally and plan, and the next slot's block
//! crosses the record again. And two branches from a block below a record's anchor: on the branch
//! that does not hold the anchor block no block opens the record's round (the opener a node
//! without the record makes there is refused `recovery_not_applicable`, and the node plans no
//! round from it on), and the node leaves that branch for the other only when the other wins the
//! fork choice. A node on one branch answers the peer verifier's question for the other branch's
//! crossing block with the round the processor judges that block by.
//!
//! Every block comes from the production builders with valid signatures; every record is a plain
//! value of a release's milestone file (a later entry). No byte of a block is changed after it was
//! made.

mod common;
mod lifted;

use std::sync::Arc;
use std::time::Duration;

use common::{LATE, Net, Scratch};
use heartwood_blockchain::fork_choice::{BranchOffer, SwitchOutcome};
use heartwood_blockchain::{
    BlockProcessor, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts, QueueLimits, restore,
};
use heartwood_crypto::blocks::{BlockId, decode_block};
use heartwood_database::{ChainRead, RecoveryRow};
use heartwood_finality::demotion::{Place, TipState, demotion_reselect};
use heartwood_finality::fork_choice::{Mode, TipView};
use heartwood_kernel::ManualClock;
use heartwood_primitives::Address;
use lifted::{
    Lifted, Rules, SEATS, SetHash, milestones_enforced_released, net_enforced, producer_in,
};

/// The election check every 24 rounds: none in the rounds these chains run.
const CADENCE: u32 = 24;
/// The last slot of round 4 (four seats; round `1 + slot / 4`).
const LAST_OF_ROUND_FOUR: u32 = 15;
/// The height of a release's entry that the chains here never reach.
const FAR: u32 = 100_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The chain to the end of round 4 without a record, and its release whose record of round 5
/// (set id 2, the genesis set) anchors at the chain's finalized block. Answers the release, the
/// blocks and the anchor's height.
fn released() -> (Arc<Net>, Vec<Vec<u8>>, u32) {
    let base = net_enforced(CADENCE);
    let (blocks, anchor) = {
        let mut chain = Lifted::new(&base);
        for slot in 1..=LAST_OF_ROUND_FOUR {
            chain.accept(slot, &[]);
        }
        let anchor = chain.state.finalized_height().expect("a tally");
        (chain.blocks.clone(), anchor)
    };
    let id = producer_in(&base, &blocks, anchor).expect("a block").id;
    let mut set: Vec<Address> = (base.validators.iter())
        .map(|v| v.account.address)
        .collect();
    set.sort();
    let list: Vec<String> = (set.iter())
        .map(|a| format!("\"{}\"", hex(a.as_bytes())))
        .collect();
    let later = format!(
        r#", {{"height": {FAR}, "finality.recovery": {{"round": 5, "setId": 2,
        "anchor": {{"height": {anchor}, "blockId": "{}"}}, "validators": [{}]}}}}"#,
        hex(&id),
        list.join(", ")
    );
    let net = base.released(milestones_enforced_released(CADENCE, &later));
    (Arc::new(net), blocks, anchor)
}

/// A builder of the release's chain holding `blocks`.
fn holding<'a>(net: &'a Net, blocks: &[Vec<u8>]) -> Lifted<'a> {
    let mut chain = Lifted::new(net);
    for bytes in blocks {
        chain.apply(bytes.clone()).expect("a block of the chain");
    }
    chain
}

/// A node of `net` on the store of `scratch`, its clock long after every slot.
fn node(net: &Arc<Net>, scratch: &Scratch) -> Node {
    node_with(net, scratch, 256 * 1024 * 1024)
}

/// [`node`] with a journal of `journal_budget` bytes: with one byte no undo record stays in
/// memory, and every revert and every copy taken back reads the stored record.
fn node_with(net: &Arc<Net>, scratch: &Scratch, journal_budget: usize) -> Node {
    let config = NodeConfig {
        rules: Rules(Arc::clone(net)),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget,
    };
    let parts = NodeParts::new(Arc::new(ManualClock::new(10_000_000)));
    Node::spawn(config, parts, BlockProcessor).expect("the node starts")
}

fn height_of(handle: &NodeHandle) -> u32 {
    handle.status().expect("a status").height
}

/// The node takes `blocks` on its tip, which was at `from`.
fn give(handle: &NodeHandle, from: u32, blocks: &[Vec<u8>]) {
    assert_eq!(height_of(handle), from);
    for bytes in blocks {
        handle
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            )
            .expect("queued");
    }
    let tip = from + u32::try_from(blocks.len()).expect("a count");
    // Sixty seconds, in steps of ten milliseconds.
    for _ in 0..6_000 {
        if height_of(handle) >= tip {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for height {tip}");
}

fn id_of(bytes: &[u8]) -> BlockId {
    decode_block(bytes, |version, _| version == 1, true)
        .expect("a block")
        .id
}

/// The answer of the node to the page `blocks` after the block `parent` at `common`.
fn offer(handle: &NodeHandle, common: u32, parent: &[u8], blocks: &[Vec<u8>]) -> SwitchOutcome {
    let offer = BranchOffer {
        common,
        parent: id_of(parent),
        ids: blocks.iter().map(|bytes| id_of(bytes)).collect(),
        blocks: (blocks.iter())
            .map(|bytes| IncomingBlock {
                bytes: bytes.clone(),
            })
            .collect(),
        received: None,
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(handle.offer_branch(offer))
        .expect("an answer")
}

/// The decided records the stopped node's store holds.
fn decisions(net: &Net, scratch: &Scratch) -> Vec<RecoveryRow> {
    let mut store = scratch.open();
    restore(&mut store, net, &net.pinned, &net.genesis.bytes).expect("the store starts");
    store.database().recovery_decisions().expect("read")
}

/// What the committed view plans for round 5: its order, its set sequence and its expected
/// prevoted height.
fn planned_five(handle: &NodeHandle) -> (Vec<Address>, u32, Option<u32>) {
    let view = handle.committed();
    let round = view.round_for_slot(5).expect("round 5 planned");
    (
        round.order().to_vec(),
        view.set_sequence_of(5),
        view.expected_prevoted_of(5),
    )
}

#[test]
fn a_node_plans_the_round_of_a_due_record_from_its_store_takes_the_crossing_block_and_goes_on() {
    let (net, blocks, anchor) = released();
    let scratch = Scratch::new("fin41-node-crossing");
    let tip = u32::try_from(blocks.len()).expect("a count") + 1;
    let mut chain = holding(&net, &blocks);
    let crossing = chain.forge(LAST_OF_ROUND_FOUR + 1, &[], SetHash::Round);

    // The view published after the commits: round 5 as the record seats it.
    let first = node(&net, &scratch);
    give(&first.handle(), 1, &blocks);
    let planned = planned_five(&first.handle());
    assert_eq!((planned.1, planned.2), (2, Some(anchor)));
    assert_eq!(first.handle().committed().set_sequence_of(4), 0);
    first.stop().expect("a clean stop");

    // The view of a start on that store plans the same round, and the node takes the block that
    // crosses the record and publishes the round it opened.
    let again = node(&net, &scratch);
    let handle = again.handle();
    assert_eq!(planned_five(&handle), planned);
    give(&handle, tip, std::slice::from_ref(&crossing));
    chain.apply(crossing).expect("the same block");
    let view = handle.committed();
    assert_eq!(view.round.number(), 5);
    assert_eq!(view.round.order(), &planned.0[..]);
    assert_eq!(view.set_sequence, 2);
    let finality = view.finality.expect("a tally");
    assert!(finality.finalized_height >= anchor);
    let next = chain.forge(LAST_OF_ROUND_FOUR + 2, &[], SetHash::Round);
    give(&handle, tip + 1, std::slice::from_ref(&next));
    again.stop().expect("a clean stop");

    // A start between the crossing block's successor and the next: the decision is read back.
    let rows = decisions(&net, &scratch);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (
            rows[0].round,
            rows[0].set_id,
            rows[0].applied,
            rows[0].height
        ),
        (5, 2, true, tip + 1)
    );
    let last = node(&net, &scratch);
    assert_eq!(height_of(&last.handle()), tip + 2);
    assert_eq!(last.handle().committed().set_sequence, 2);
    last.stop().expect("a clean stop");
}

#[test]
fn a_node_switches_across_the_crossing_blocks_of_two_branches_and_keeps_the_decision_of_the_one_it_took()
 {
    let (net, blocks, _) = released();
    let common = u32::try_from(blocks.len()).expect("a count") + 1;
    // The branch of every validator: the six slots from the first of round 5; its first block
    // crosses the record.
    let full: Vec<Vec<u8>> = {
        let mut chain = holding(&net, &blocks);
        (LAST_OF_ROUND_FOUR + 1..=LAST_OF_ROUND_FOUR + 6)
            .map(|slot| chain.accept(slot, &[]))
            .collect()
    };
    // The branch of two validators, in later slots (no validator signs two blocks for one slot):
    // eight blocks, the first of which crosses the record in a later round.
    let two: Vec<Vec<u8>> = {
        let mut chain = holding(&net, &blocks);
        let pair = [
            net.validators[0].account.address,
            net.validators[1].account.address,
        ];
        let mut made = Vec::new();
        let mut slot = LAST_OF_ROUND_FOUR + 7;
        while made.len() < 8 {
            if pair.contains(&chain.scheduled(slot)) {
                made.push(chain.accept(slot, &[]));
            }
            slot += 1;
            assert!(slot < 40 * SEATS, "the two validators have slots");
        }
        made
    };
    let parent = blocks.last().expect("a block");
    let crossing_of = |branch: &[Vec<u8>]| {
        vec![RecoveryRow {
            round: 5,
            set_id: 2,
            record_hash: decisions_hash(&net, &blocks, &branch[0]),
            applied: true,
            height: common + 1,
        }]
    };

    // A node on the branch of two is offered the branch of every validator, which prevotes more.
    let scratch = Scratch::new("fin41-node-switch");
    let held = node(&net, &scratch);
    give(&held.handle(), 1, &[blocks.clone(), two.clone()].concat());
    let outcome = offer(&held.handle(), common, parent, &full);
    assert!(
        matches!(outcome, SwitchOutcome::Applied { removed: 8, .. }),
        "the branch of every validator is switched to: {outcome:?}"
    );
    let status = held.handle().status().expect("a status");
    assert_eq!(status.id, id_of(full.last().expect("a block")));
    let view = held.handle().committed();
    assert_eq!((view.round.number(), view.set_sequence), (6, 2));
    held.stop().expect("a clean stop");
    // One decision, stored with the crossing block of the branch the node took: the rows of a node
    // that never held the other branch.
    let rows = decisions(&net, &scratch);
    assert_eq!(rows, crossing_of(&full));
    let plain = Scratch::new("fin41-node-switch-plain");
    let only = node(&net, &plain);
    give(&only.handle(), 1, &[blocks.clone(), full.clone()].concat());
    let tip = only.handle().status().expect("a status");
    assert_eq!(tip, status);

    // That node is offered the branch of two: it loses, and nothing changes.
    let outcome = offer(&only.handle(), common, parent, &two);
    assert!(
        !matches!(outcome, SwitchOutcome::Applied { .. }),
        "the branch of two is not switched to: {outcome:?}"
    );
    assert_eq!(only.handle().status().expect("a status"), tip);
    only.stop().expect("a clean stop");
    assert_eq!(decisions(&net, &plain), rows);
}

/// The switch of the test above on a node that was stopped and started again on its store and
/// keeps no undo record in memory: the common block's state is a copy taken back through the
/// stored undo records, the crossing block's among them (its tally part is the undo of the
/// record's re-anchor, read with the round of its block), and the tip is reverted from the stored
/// records too.
#[test]
fn a_restarted_node_switches_across_the_crossing_blocks_from_its_stored_undo_records() {
    let (net, blocks, _) = released();
    let common = u32::try_from(blocks.len()).expect("a count") + 1;
    let full: Vec<Vec<u8>> = {
        let mut chain = holding(&net, &blocks);
        (LAST_OF_ROUND_FOUR + 1..=LAST_OF_ROUND_FOUR + 6)
            .map(|slot| chain.accept(slot, &[]))
            .collect()
    };
    // The branch of two validators in later slots: its first block crosses the record.
    let two: Vec<Vec<u8>> = {
        let mut chain = holding(&net, &blocks);
        let pair = [
            net.validators[0].account.address,
            net.validators[1].account.address,
        ];
        let mut made = Vec::new();
        let mut slot = LAST_OF_ROUND_FOUR + 7;
        while made.len() < 8 {
            if pair.contains(&chain.scheduled(slot)) {
                made.push(chain.accept(slot, &[]));
            }
            slot += 1;
            assert!(slot < 40 * SEATS, "the two validators have slots");
        }
        made
    };
    let parent = blocks.last().expect("a block");
    let scratch = Scratch::new("fin41-node-switch-stored");
    let first = node_with(&net, &scratch, 1);
    give(&first.handle(), 1, &[blocks.clone(), two.clone()].concat());
    first.stop().expect("a clean stop");
    let before = decisions(&net, &scratch);
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].height, common + 1);

    let held = node_with(&net, &scratch, 1);
    assert_eq!(height_of(&held.handle()), common + 8);
    let outcome = offer(&held.handle(), common, parent, &full);
    assert!(
        matches!(outcome, SwitchOutcome::Applied { removed: 8, .. }),
        "the branch of every validator is switched to: {outcome:?}"
    );
    let status = held.handle().status().expect("a status");
    assert_eq!(status.id, id_of(full.last().expect("a block")));
    let view = held.handle().committed();
    assert_eq!((view.round.number(), view.set_sequence), (6, 2));
    held.stop().expect("a clean stop");
    // The decision is the one of the crossing block of the branch the node took.
    let rows = decisions(&net, &scratch);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].record_hash, decisions_hash(&net, &blocks, &full[0]));
    assert_eq!((rows[0].set_id, rows[0].height), (2, common + 1));
}

/// The peer verifier's question to a node that holds the branch of two validators: the round that
/// a block after the last block of round 4 opens in round 5, the crossing block of the branch of
/// every validator. The node takes its state back to that block and plans the round from the ids
/// of its own store, as the processor then judges the crossing block: the record's set in the
/// order the block's round has.
#[test]
fn a_node_on_one_branch_answers_the_peer_verifier_the_round_the_other_branch_s_crossing_block_opens()
 {
    let (net, blocks, _) = released();
    let common = u32::try_from(blocks.len()).expect("a count") + 1;
    let (crossing, opened) = {
        let mut chain = holding(&net, &blocks);
        let crossing = chain.accept(LAST_OF_ROUND_FOUR + 1, &[]);
        (crossing, chain.state.round().clone())
    };
    assert_eq!(opened.number(), 5);
    let two: Vec<Vec<u8>> = {
        let mut chain = holding(&net, &blocks);
        let pair = [
            net.validators[0].account.address,
            net.validators[1].account.address,
        ];
        let mut made = Vec::new();
        let mut slot = LAST_OF_ROUND_FOUR + 7;
        while made.len() < 3 {
            if pair.contains(&chain.scheduled(slot)) {
                made.push(chain.accept(slot, &[]));
            }
            slot += 1;
            assert!(slot < 40 * SEATS, "the two validators have slots");
        }
        made
    };
    let scratch = Scratch::new("fin41-node-round-after");
    let held = node(&net, &scratch);
    let handle = held.handle();
    give(&handle, 1, &[blocks.clone(), two.clone()].concat());
    assert_ne!(handle.status().expect("a status").id, id_of(&crossing));
    let parent = id_of(blocks.last().expect("a block"));
    let answer = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(handle.round_after(common, parent, 5, [7; 7]))
        .expect("the round the crossing block opens");
    assert_eq!(answer.order, opened.order().to_vec());
    // The node stays on its branch: the question changes nothing.
    assert_eq!(height_of(&handle), common + 3);
    held.stop().expect("a clean stop");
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

/// The fork choice's view of the block `bytes` as the node holds it: received after its slot.
fn view_of(bytes: &[u8]) -> TipView {
    let header = decode_block(bytes, |version, _| version == 1, true)
        .expect("a block")
        .header;
    TipView {
        max_height_prevoted: header.max_height_prevoted,
        height: header.height,
        received_in_slot: false,
        contains_finalized: true,
    }
}

/// A node on the crossing block is handed the producer's second block of the crossing slot: on
/// the node that took the crossing block, and on one stopped and started again on it, whose start
/// read the crossing block's undo record back from the store (its tally part is the undo of the
/// re-anchor, read with the round of its block).
#[test]
fn a_second_block_of_the_crossing_slot_demotes_the_crossing_block_and_the_next_block_crosses_again()
{
    for (tag, restarted) in [("kept", false), ("restarted", true)] {
        let (net, blocks, anchor) = released();
        let common = u32::try_from(blocks.len()).expect("a count") + 1;
        let parent = blocks.last().expect("a block");
        let chain = holding(&net, &blocks);
        let slot = LAST_OF_ROUND_FOUR + 1;
        let first = chain.forge(slot, &[], SetHash::Round);
        let second = chain.forge(slot, &[chain.transfer(1, 2, 1)], SetHash::Round);
        assert_ne!(id_of(&first), id_of(&second));
        let scratch = Scratch::new(&format!("fin41-node-demotion-{tag}"));
        let mut held = node(&net, &scratch);
        let mut handle = held.handle();
        give(&handle, 1, &blocks);
        let before = handle.committed();
        let plan = planned_five(&handle);
        assert_eq!((plan.1, plan.2), (2, Some(anchor)));

        // The crossing block: the record is applied.
        give(&handle, common, std::slice::from_ref(&first));
        if restarted {
            held.stop().expect("a clean stop");
            held = node(&net, &scratch);
            handle = held.handle();
            assert_eq!(height_of(&handle), common + 1, "{tag}");
        }
        let crossed = handle.committed();
        assert_eq!((crossed.tip.id, crossed.set_sequence), (id_of(&first), 2));
        assert_ne!(crossed.finality, before.finality);

        // The second block of the slot: the tip is one of a pair without a child, so the node
        // reverts it and stands on the parent, as the re-selection over the plain values says.
        handle
            .handle_incoming_block(IncomingBlock { bytes: second }, false)
            .expect("queued");
        settle(&handle);
        let reverted = TipState {
            in_pair: true,
            has_child: false,
            height: common + 1,
        };
        let chosen = demotion_reselect(Mode::Enforced, &reverted, 1, &view_of(parent), &[])
            .expect("an answer");
        assert_eq!(chosen.place(), Place::Parent, "{tag}");
        let status = handle.status().expect("a status");
        assert_eq!((status.height, status.id), (common, id_of(parent)), "{tag}");
        // The parent's tally, sequence and plan are back: the re-anchor is taken back whole.
        let back = handle.committed();
        assert_eq!(back.finality, before.finality, "{tag}");
        assert_eq!(back.set_sequence, before.set_sequence, "{tag}");
        assert_eq!(back.round, before.round, "{tag}");
        assert_eq!(planned_five(&handle), plan, "{tag}");

        // The next slot's block on the parent is the crossing block again.
        let next = holding(&net, &blocks).accept(slot + 1, &[]);
        give(&handle, common, std::slice::from_ref(&next));
        let again = handle.committed();
        assert_eq!(
            (again.tip.id, again.set_sequence),
            (id_of(&next), 2),
            "{tag}"
        );
        held.stop().expect("a clean stop");
        // One decision, stored with the block that crossed last; the demoted block's went with it.
        let rows = decisions(&net, &scratch);
        assert_eq!(rows.len(), 1, "{tag}");
        assert_eq!(rows[0].record_hash, decisions_hash(&net, &blocks, &next));
        assert_eq!((rows[0].round, rows[0].set_id), (5, 2));
        assert_eq!((rows[0].applied, rows[0].height), (true, common + 1));
    }
}

/// The entry of a release with the record of round `round`, set id 2, the genesis set of `net`
/// and the anchor `(height, id)`.
fn record_entry(net: &Net, round: u32, (height, id): (u32, [u8; 32])) -> String {
    let mut set: Vec<Address> = (net.validators.iter()).map(|v| v.account.address).collect();
    set.sort();
    let list: Vec<String> = (set.iter())
        .map(|a| format!("\"{}\"", hex(a.as_bytes())))
        .collect();
    format!(
        r#", {{"height": {FAR}, "finality.recovery": {{"round": {round}, "setId": 2,
        "anchor": {{"height": {height}, "blockId": "{}"}}, "validators": [{}]}}}}"#,
        hex(&id),
        list.join(", ")
    )
}

/// Two branches from the block of slot 7, below the anchor of a record of round 9: branch A of
/// every validator in the slots of rounds 3 and 4, branch B of two validators in their slots of
/// rounds 5 to 8 (no validator signs two blocks for one slot, and B, short of the threshold,
/// finalizes nothing above the common block). The record names A's finalized block. B's opener of
/// round 9 is the block a node without the record makes there (the production builder and signer
/// under the milestones without the record); A's is made under the release and applies the record.
#[test]
fn a_node_on_the_branch_without_the_anchor_opens_no_round_there_and_leaves_it_when_the_other_wins()
{
    const RECORD_ROUND: u32 = 9;
    let first_of_record_round = (RECORD_ROUND - 1) * SEATS;
    let base = net_enforced(CADENCE);
    let shared: Vec<Vec<u8>> = {
        let mut chain = Lifted::new(&base);
        (1..=7).map(|slot| chain.accept(slot, &[])).collect()
    };
    let common = u32::try_from(shared.len()).expect("a count") + 1;
    // Branch A to the end of round 4, and its finalized block, above the common block.
    let (a_before, anchor) = {
        let mut chain = holding(&base, &shared);
        let made: Vec<Vec<u8>> = (8..=LAST_OF_ROUND_FOUR)
            .map(|slot| chain.accept(slot, &[]))
            .collect();
        (made, chain.state.finalized_height().expect("a tally"))
    };
    assert!(anchor > common, "the anchor lies above the common block");
    let on_a = [shared.clone(), a_before.clone()].concat();
    let anchor_id = producer_in(&base, &on_a, anchor).expect("a block").id;
    // Branch B: the two validators' slots of rounds 5 to 8, then the opener of round 9 that a node
    // without the record makes in the first of their slots there.
    let pair = [
        base.validators[0].account.address,
        base.validators[1].account.address,
    ];
    let (b_before, b_opener, opener_slot) = {
        let mut chain = holding(&base, &shared);
        let mut made = Vec::new();
        for slot in LAST_OF_ROUND_FOUR + 1..first_of_record_round {
            if pair.contains(&chain.scheduled(slot)) {
                made.push(chain.accept(slot, &[]));
            }
        }
        assert!(chain.state.finalized_height().expect("a tally") <= common);
        let slot = (first_of_record_round..first_of_record_round + SEATS)
            .find(|slot| pair.contains(&chain.scheduled(*slot)))
            .expect("one of the two has a slot in the round");
        let opener = chain.forge(slot, &[], SetHash::Round);
        (made, opener, slot)
    };
    assert!(b_before.len() >= 4);
    let on_b = [shared.clone(), b_before.clone()].concat();
    assert_ne!(
        producer_in(&base, &on_b, anchor).expect("a block").id,
        anchor_id,
        "B holds another block at the anchor's height"
    );

    // The release, and A's blocks from its crossing block on, in slots after B's opener.
    let later = record_entry(&base, RECORD_ROUND, (anchor, anchor_id));
    let net = Arc::new(base.released(milestones_enforced_released(CADENCE, &later)));
    let a_after: Vec<Vec<u8>> = {
        let mut chain = holding(&net, &on_a);
        (opener_slot + 1..=opener_slot + 8)
            .map(|slot| chain.accept(slot, &[]))
            .collect()
    };
    let a_crossing = common + u32::try_from(a_before.len()).expect("a count") + 1;

    // A node of the release on B.
    let scratch = Scratch::new("fin41-node-two-branches");
    let held = node(&net, &scratch);
    let handle = held.handle();
    give(&handle, 1, &on_b);
    let tip = handle.status().expect("a status");
    // (1) B's opener of the record's round is refused with the code of a record that is not
    // applicable, by the processor on B's state and by the node, which stays where it is.
    let mut probe = holding(&net, &on_b).state;
    let refused = (net.process(&mut probe, b_opener.clone(), LATE)).expect_err("refused");
    assert_eq!(refused.code(), Some("recovery_not_applicable"));
    handle
        .handle_incoming_block(IncomingBlock { bytes: b_opener }, false)
        .expect("queued");
    settle(&handle);
    assert_eq!(handle.status().expect("a status"), tip);
    // (2) The node plans the rounds before the record's as usual and no round from it on.
    let view = handle.committed();
    assert!(view.round.number() < RECORD_ROUND);
    for number in view.round.number() + 1..RECORD_ROUND {
        assert!(view.round_for_slot(number).is_some(), "round {number}");
    }
    for number in RECORD_ROUND..RECORD_ROUND + 4 {
        assert_eq!(view.round_for_slot(number), None, "round {number}");
    }

    // (3) The fork choice. A's first block does not beat B's tip (no larger prevoted height, and
    // lower): nothing changes.
    let parent = shared.last().expect("a block");
    let (b_tip, a_first) = (
        view_of(on_b.last().expect("a block")),
        view_of(&a_before[0]),
    );
    assert!(a_first.max_height_prevoted <= b_tip.max_height_prevoted);
    assert!(a_first.height < b_tip.height);
    let outcome = offer(&handle, common, parent, &a_before[..1]);
    assert!(
        !matches!(outcome, SwitchOutcome::Applied { .. }),
        "a branch that does not win is not switched to: {outcome:?}"
    );
    assert_eq!(handle.status().expect("a status"), tip);
    // The whole of A, across its crossing block, prevotes above B's tip: the node switches.
    let a_page = [a_before.clone(), a_after.clone()].concat();
    let a_tip = view_of(a_page.last().expect("a block"));
    assert!(a_tip.max_height_prevoted > b_tip.max_height_prevoted);
    let removed = u32::try_from(b_before.len()).expect("a count");
    let outcome = offer(&handle, common, parent, &a_page);
    assert!(
        matches!(outcome, SwitchOutcome::Applied { removed: gone, .. } if gone == removed),
        "the branch that holds the anchor is switched to: {outcome:?}"
    );
    let status = handle.status().expect("a status");
    assert_eq!(status.id, id_of(a_page.last().expect("a block")));
    let view = handle.committed();
    assert_eq!(view.set_sequence, 2);
    assert!(view.round.number() >= RECORD_ROUND);
    held.stop().expect("a clean stop");
    // The record was decided once, at A's crossing block.
    let rows = decisions(&net, &scratch);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (
            rows[0].round,
            rows[0].set_id,
            rows[0].applied,
            rows[0].height
        ),
        (RECORD_ROUND, 2, true, a_crossing)
    );
    assert_eq!(
        rows[0].record_hash,
        decisions_hash(&net, &on_a, &a_after[0])
    );
}

/// The hash of the record the block `crossing` applied on the chain `blocks`, as the processor
/// reports it.
fn decisions_hash(net: &Net, blocks: &[Vec<u8>], crossing: &[u8]) -> [u8; 32] {
    let mut state = holding(net, blocks).state;
    let processed = (net.process(&mut state, crossing.to_vec(), common::LATE))
        .unwrap_or_else(|error| panic!("the crossing block: {error}"));
    let decided = &processed.applied.recovery;
    assert_eq!(decided.len(), 1);
    assert!(decided[0].applied);
    decided[0].hash
}
