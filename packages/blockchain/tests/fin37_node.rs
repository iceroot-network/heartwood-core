//! Header rules 2 and 3 on the node thread, where the processor reads the chain a block extends from
//! the node's own store (the open chunk of the job), on a chain by slot whose milestone file sets
//! `finality.rulesFrom`: the honest chain is taken whole; a block whose `MHP` is not the expected
//! one, and a block whose `MHPF` is below the producer's latest block on the chain, are refused with
//! their codes and reported to the sink as invalid blocks, the first again signed by another
//! validator's valid key is reported as a bad object (the verdict of a bad body), the tip stays where
//! it was, and the honest block of the same slot is taken after them; after a removal of blocks the same block is refused
//! again from the store as it then stands. A candidate branch is replayed with a reader of the
//! branch itself: a branch block that rule 2 refuses, and one whose `MHPF` is below its producer's
//! latest block on the branch (though not below its latest block on the node's chain), are refused
//! on the isolated copy, and the node's chain is not taken back.
//!
//! Every block is built with the production builders and signed by its producer with its valid key;
//! the two refused blocks are headers the builder was given a plain value for. No byte of a block is
//! changed after it was made.

mod common;
mod lifted;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{BURN_MINIMUM, Net, SECONDARY, Scratch, TIERS};
use heartwood_blockchain::fork_choice::{BranchOffer, SwitchOutcome};
use heartwood_blockchain::processor::finality_rules::{
    MAX_HEIGHT_PREVOTED_UNEXPECTED, PREVIOUS_FORGED_HEIGHT_BELOW_LATEST,
};
use heartwood_blockchain::{
    BlockProcessor, BlockSink, IncomingBlock, Node, NodeConfig, NodeEvent, NodeHandle,
    NodeListener, NodeParts, QueueLimits, Refused, Verdict,
};
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{BlockId, decode_block};
use heartwood_kernel::ManualClock;
use heartwood_primitives::{Address, Hrp};
use lifted::{BLOCK_TIME, Lifted, OTHERS, Rules, SEATS, SetHash};

/// The milestones of `lifted::milestones` with `finality.rulesFrom` in the first entry.
fn enforced_net() -> Net {
    let text = format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {SEATS}, "blockTime": {BLOCK_TIME},
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85, "validatorUpdate": 98, "validatorRegistration": 98, "vote": 98}},
        "names.listVersion": 1,
        "burn.minimumAmount": "{BURN_MINIMUM}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500,
        "vote": {{"minEntries": 1, "maxEntries": 53, "maxBasisPointsPerValidator": 10000,
        "maxContentBytes": 1280}},
        "finality.roundsBySlot": true, "finality.fieldsFrom": true, "finality.rulesFrom": true,
        "donations": [{{"address": "{}", "basisPoints": 500}}]}}]}}"#,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
    );
    let milestones = Milestones::load(&text, Hrp::Tice).expect("the enforced milestones");
    Net::with_milestones(u8::try_from(SEATS).expect("seats"), OTHERS, milestones)
}

type Heard = Arc<Mutex<Vec<(Vec<u8>, Verdict, Option<&'static str>)>>>;

struct Sink(Heard);

impl BlockSink for Sink {
    fn refused(&self, refused: Refused<'_>) {
        self.0.lock().expect("the refusals").push((
            refused.block.bytes.clone(),
            refused.verdict,
            refused.code,
        ));
    }
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    // Sixty seconds, in steps of ten milliseconds.
    for _ in 0..6_000 {
        if done() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for {what}");
}

fn height_of(handle: &NodeHandle) -> u32 {
    handle.status().expect("a status").height
}

fn give(handle: &NodeHandle, bytes: &[u8]) {
    handle
        .handle_incoming_block(
            IncomingBlock {
                bytes: bytes.to_vec(),
            },
            false,
        )
        .expect("queued");
}

/// A block the rules accept: the node's tip moves to `height` and nothing is refused.
fn taken(handle: &NodeHandle, heard: &Heard, bytes: &[u8], height: u32) {
    let before = heard.lock().expect("the refusals").len();
    give(handle, bytes);
    wait_for("an applied block", || height_of(handle) >= height);
    assert_eq!(height_of(handle), height);
    assert_eq!(heard.lock().expect("the refusals").len(), before);
}

/// A block the rules refuse: the sink hears it and the tip stays. Answers the verdict and the code.
fn refused(handle: &NodeHandle, heard: &Heard, bytes: &[u8]) -> (Verdict, Option<&'static str>) {
    let before = heard.lock().expect("the refusals").len();
    let tip = height_of(handle);
    give(handle, bytes);
    wait_for("a refusal", || {
        heard.lock().expect("the refusals").len() > before
    });
    assert_eq!(height_of(handle), tip, "a refused block moves no tip");
    let heard = heard.lock().expect("the refusals");
    let (block, verdict, code) = heard.last().expect("a refusal").clone();
    assert_eq!(block, bytes);
    (verdict, code)
}

#[test]
fn the_node_refuses_both_rules_from_its_store_and_takes_the_honest_chain() {
    let net = Arc::new(enforced_net());
    let mut chain = Lifted::new(&net);
    for slot in 1..=3 {
        chain.accept(slot, &[]);
    }
    let mut slot = 4;
    while chain.latest_of(&chain.scheduled(slot)) == 0 {
        chain.accept(slot, &[]);
        slot += 1;
    }
    let high = chain.forge_with(slot, &[], SetHash::Round, |expected| expected + 1);
    let low = chain.forge_fields(
        slot,
        &[],
        SetHash::Round,
        |expected| expected,
        |latest| latest - 1,
    );
    let honest = chain.forge(slot, &[], SetHash::Round);
    // The high header again, signed by another validator's valid key: a bad object.
    let producer = chain.scheduled(slot);
    let other = (net.validators.iter())
        .find(|v| v.account.address != producer)
        .expect("another validator");
    chain.signer = Some(&other.consensus);
    let unsigned = chain.forge_with(slot, &[], SetHash::Round, |expected| expected + 1);
    chain.signer = None;
    let before: Vec<Vec<u8>> = chain.blocks.clone();

    let scratch = Scratch::new("fin37-node");
    let heard: Heard = Arc::default();
    let config = NodeConfig {
        rules: Rules(Arc::clone(&net)),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: 256 * 1024 * 1024,
    };
    let mut parts = NodeParts::new(Arc::new(ManualClock::new(10_000_000)));
    parts.sink = Arc::new(Sink(Arc::clone(&heard)));
    let node = Node::spawn(config, parts, BlockProcessor).expect("the node starts");
    let handle = node.handle();
    for (n, bytes) in before.iter().enumerate() {
        taken(
            &handle,
            &heard,
            bytes,
            u32::try_from(n).expect("a count") + 2,
        );
    }
    let tip = height_of(&handle);
    assert_eq!(
        refused(&handle, &heard, &high),
        (Verdict::InvalidBlock, Some(MAX_HEIGHT_PREVOTED_UNEXPECTED))
    );
    assert_eq!(
        refused(&handle, &heard, &low),
        (
            Verdict::InvalidBlock,
            Some(PREVIOUS_FORGED_HEIGHT_BELOW_LATEST)
        )
    );
    assert_eq!(
        refused(&handle, &heard, &unsigned),
        (Verdict::BadBody, Some(MAX_HEIGHT_PREVOTED_UNEXPECTED))
    );
    taken(&handle, &heard, &honest, tip + 1);

    // Remove the honest block and the one below it, and give that one back: the store the
    // processor reads is the one after the removal, and the refusal is the same.
    assert_eq!(handle.remove_blocks_blocking(2), Ok(2));
    taken(&handle, &heard, before.last().expect("a block"), tip);
    assert_eq!(
        refused(&handle, &heard, &low),
        (
            Verdict::InvalidBlock,
            Some(PREVIOUS_FORGED_HEIGHT_BELOW_LATEST)
        )
    );
    taken(&handle, &heard, &honest, tip + 1);
    node.stop().expect("a clean stop");
}

/// The removal of blocks of an enforced chain through the undo records the store keeps: with a
/// journal of one byte every record is read back from the store, its rules part with it, and the
/// node takes two blocks back and accepts them again. Only honest blocks are made.
#[test]
fn the_node_removes_blocks_of_an_enforced_chain_through_its_stored_undo_records() {
    let net = Arc::new(enforced_net());
    let mut chain = Lifted::new(&net);
    for slot in 1..=6 {
        chain.accept(slot, &[]);
    }
    let blocks: Vec<Vec<u8>> = chain.blocks.clone();
    let scratch = Scratch::new("fin37-node-stored");
    let heard: Heard = Arc::default();
    let config = NodeConfig {
        rules: Rules(Arc::clone(&net)),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: 1,
    };
    let mut parts = NodeParts::new(Arc::new(ManualClock::new(10_000_000)));
    parts.sink = Arc::new(Sink(Arc::clone(&heard)));
    let node = Node::spawn(config, parts, BlockProcessor).expect("the node starts");
    let handle = node.handle();
    for (n, bytes) in blocks.iter().enumerate() {
        let height = u32::try_from(n).expect("a count") + 2;
        taken(&handle, &heard, bytes, height);
    }
    let tip = height_of(&handle);
    assert_eq!(handle.remove_blocks_blocking(2), Ok(2));
    assert_eq!(height_of(&handle), tip - 2);
    for (n, bytes) in blocks.iter().enumerate().skip(blocks.len() - 2) {
        let height = u32::try_from(n).expect("a count") + 2;
        taken(&handle, &heard, bytes, height);
    }
    assert_eq!(height_of(&handle), tip);
    node.stop().expect("a clean stop");
}

type Events = Arc<Mutex<Vec<NodeEvent>>>;

struct Listener(Events);

impl NodeListener for Listener {
    fn committed(&self, events: &[NodeEvent]) {
        self.0.lock().expect("the events").extend_from_slice(events);
    }
}

fn id_of(bytes: &[u8]) -> BlockId {
    decode_block(bytes, |version, _| version == 1, true)
        .expect("a block")
        .id
}

/// A fork of the enforced network. The node's chain: the honest blocks of slots 1 to 4 (heights 2
/// to 5, the common block at 5), then three blocks of the slots after them whose producer is not
/// `producer`, a seated validator that made a block of the prefix. The candidate branch: the block
/// of `producer`'s next slot after the prefix, and a builder of the branch ready for the block of
/// its slot after that one (`next`). The node's chain does not finalize above the common block.
struct Fork<'a> {
    ours: Vec<Vec<u8>>,
    common: u32,
    producer: Address,
    first: Vec<u8>,
    branch: Lifted<'a>,
    next: u32,
}

fn fork(net: &Net) -> Fork<'_> {
    let mut ours = Lifted::new(net);
    for slot in 1..=4 {
        ours.accept(slot, &[]);
    }
    let common = ours.state.height();
    let producer = ours.scheduled(4);
    assert!(ours.latest_of(&producer) >= 2);
    let mut branch = Lifted::new(net);
    for bytes in &ours.blocks {
        branch.apply(bytes.clone()).expect("the prefix");
    }
    let mut slot = 5;
    let mut held = 0;
    while held < 3 {
        if ours.scheduled(slot) != producer {
            ours.accept(slot, &[]);
            held += 1;
        }
        slot += 1;
    }
    assert!(
        ours.state.tally().expect("a tally").finalized_height() <= common,
        "the node's chain finalizes no block above the common one"
    );
    let mut slot = 5;
    while branch.scheduled(slot) != producer {
        slot += 1;
    }
    let first = branch.accept(slot, &[]);
    let mut next = slot + 1;
    while branch.scheduled(next) != producer {
        next += 1;
    }
    Fork {
        ours: ours.blocks,
        common,
        producer,
        first,
        branch,
        next,
    }
}

/// A node of `net` holding `blocks` (from height 2), whose listener writes into `events`.
fn holding(net: &Arc<Net>, scratch: &Scratch, blocks: &[Vec<u8>], events: &Events) -> Node {
    let config = NodeConfig {
        rules: Rules(Arc::clone(net)),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: 256 * 1024 * 1024,
    };
    let heard: Heard = Arc::default();
    let mut parts = NodeParts::new(Arc::new(ManualClock::new(10_000_000)));
    parts.sink = Arc::new(Sink(Arc::clone(&heard)));
    parts.listener = Arc::new(Listener(Arc::clone(events)));
    let node = Node::spawn(config, parts, BlockProcessor).expect("the node starts");
    for (n, bytes) in blocks.iter().enumerate() {
        taken(
            &node.handle(),
            &heard,
            bytes,
            u32::try_from(n).expect("a count") + 2,
        );
    }
    node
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

/// The node is offered the branch of `fork` with `bad` after its first block: the replay refuses
/// `bad` on the isolated copy with `code` as an invalid block, the node's tip is where it was and
/// nothing is taken back; the same page with the honest block of the slot instead is validated.
fn branch_refused(fork: &Fork<'_>, net: &Arc<Net>, name: &str, bad: &[u8], code: &'static str) {
    let scratch = Scratch::new(name);
    let events: Events = Arc::default();
    let node = holding(net, &scratch, &fork.ours, &events);
    let handle = node.handle();
    let before = handle.status().expect("a status");
    // The listener is told of a block after the node has committed it, so the height can be seen
    // before the event of the last setup block: wait for that event, then clear the list.
    wait_for("the setup's last applied block", || {
        let heard = events.lock().expect("the events");
        heard.iter().any(
            |event| matches!(event, NodeEvent::BlockApplied { height, .. } if *height == before.height),
        )
    });
    events.lock().expect("the events").clear();
    let parent = &fork.ours[usize::try_from(fork.common).expect("a height") - 2];
    let outcome = offer(
        &handle,
        fork.common,
        parent,
        &[fork.first.clone(), bad.to_vec()],
    );
    assert_eq!(
        outcome,
        SwitchOutcome::Refused {
            verdict: Verdict::InvalidBlock,
            code: Some(code),
        }
    );
    assert_eq!(handle.status().expect("a status"), before);
    let heard = events.lock().expect("the events").clone();
    assert!(
        !heard
            .iter()
            .any(|event| matches!(event, NodeEvent::BlockReverted { .. })),
        "nothing is taken back: {heard:?}"
    );
    assert!(heard.is_empty(), "nothing is committed: {heard:?}");
    let honest = fork.branch.forge(fork.next, &[], SetHash::Round);
    let outcome = offer(&handle, fork.common, parent, &[fork.first.clone(), honest]);
    assert_eq!(outcome, SwitchOutcome::Validated { held: 2 });
    assert_eq!(handle.status().expect("a status"), before);
    node.stop().expect("a clean stop");
}

/// A branch block whose `MHP` is not the expected prevoted height of the branch is refused on the
/// isolated copy with `max_height_prevoted_unexpected`: the node's chain is not taken back and no
/// block is reverted. The branch's first block is judged with the reader of the branch (rule 3
/// reads it): without one, the enforcing network's block would be the node's error.
#[test]
fn a_branch_failing_rule_2_is_refused_without_a_revert() {
    let net = Arc::new(enforced_net());
    let fork = fork(&net);
    let bad = (fork.branch).forge_with(fork.next, &[], SetHash::Round, |expected| expected + 1);
    branch_refused(
        &fork,
        &net,
        "fin37-branch-rule-2",
        &bad,
        MAX_HEIGHT_PREVOTED_UNEXPECTED,
    );
}

/// Rule 3 reads the branch: a branch block whose `MHPF` is the height of its producer's latest block
/// on the node's chain (a block of the common prefix), but below the producer's latest block on the
/// branch (the branch's first block), is refused with `previous_forged_height_below_latest`; the
/// node's chain is not taken back.
#[test]
fn a_branch_block_below_its_producers_latest_block_on_the_branch_is_refused() {
    let net = Arc::new(enforced_net());
    let fork = fork(&net);
    let mut ours = Lifted::new(&net);
    for bytes in &fork.ours {
        ours.apply(bytes.clone()).expect("the node's chain");
    }
    let on_ours = ours.latest_of(&fork.producer);
    assert!((2..=fork.common).contains(&on_ours));
    assert_eq!(fork.branch.latest_of(&fork.producer), fork.common + 1);
    let bad = fork.branch.forge_fields(
        fork.next,
        &[],
        SetHash::Round,
        |expected| expected,
        |_| on_ours,
    );
    branch_refused(
        &fork,
        &net,
        "fin37-branch-rule-3",
        &bad,
        PREVIOUS_FORGED_HEIGHT_BELOW_LATEST,
    );
}

#[test]
fn configured_store_yields_after_slow_idle_work_and_keeps_its_live_tip() {
    use heartwood_blockchain::{ChainRules, CommitObserver};
    use heartwood_database::{ChainRead, Database};
    use heartwood_state::{State, machine::Applied};
    use std::sync::atomic::{AtomicU32, Ordering};
    struct Network(Rules);
    impl ChainRules for Network {
        fn sealing_height(&self) -> Option<u32> {
            Some(1)
        }
        fn history_volume(&self, _: &std::path::Path) -> Option<(u64, u64)> {
            Some((2 << 40, 1 << 40))
        }
        fn milestones(&self) -> &Milestones {
            self.0.milestones()
        }
        fn genesis_context(&self) -> heartwood_state::ApplyContext<'_> {
            self.0.genesis_context()
        }
        fn block_context(&self, h: u32) -> heartwood_state::ApplyContext<'_> {
            self.0.block_context(h)
        }
    }
    struct Slow(Arc<AtomicU32>);
    impl CommitObserver for Slow {
        fn applied(&mut self, _: &State, _: &[u8], _: &Applied) {}
        fn reverted(&mut self, _: &State) {}
        fn restarted(&mut self, _: &State) {}
        fn idle(&mut self, db: &Database) -> Result<bool, String> {
            assert_eq!(db.activation(), Some(1));
            assert_eq!(db.seal_cursor().unwrap(), Some(0));
            self.0.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(65));
            Ok(true)
        }
    }
    let net = Arc::new(enforced_net());
    let mut chain = Lifted::new(&net);
    for slot in 1..=16 {
        chain.accept(slot, &[]);
    }
    let dir = Scratch::new("configured-node");
    let config = || NodeConfig {
        rules: Network(Rules(net.clone())),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: dir.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: 256 * 1024 * 1024,
    };
    let seen = Arc::new(AtomicU32::new(0));
    let mut parts = NodeParts::new(Arc::new(ManualClock::new(10_000_000)));
    parts.observer = Box::new(Slow(seen.clone()));
    let node = Node::spawn(config(), parts, BlockProcessor).unwrap();
    let handle = node.handle();
    for bytes in &chain.blocks {
        give(&handle, bytes);
    }
    wait_for("a live tip and an idle turn", || {
        height_of(&handle) == 17 && seen.load(Ordering::SeqCst) > 0
    });
    std::thread::sleep(Duration::from_millis(180));
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    let finalized = handle
        .committed()
        .finality
        .as_ref()
        .unwrap()
        .finalized_height;
    assert!((2..17).contains(&finalized));
    assert_eq!(
        handle.remove_blocks_blocking(17 - finalized),
        Ok(17 - finalized)
    );
    assert!(
        handle
            .committed()
            .finality
            .as_ref()
            .unwrap()
            .finalized_height
            < finalized
    );
    node.stop().unwrap();
    let parts = NodeParts::new(Arc::new(ManualClock::new(10_000_000)));
    let restarted = Node::spawn(config(), parts, BlockProcessor).unwrap();
    let handle = restarted.handle();
    assert_eq!(
        handle.remove_blocks_blocking(1),
        Err(heartwood_blockchain::NodeError::Revert(
            heartwood_blockchain::RevertRefusal::BelowFinalized { floor: finalized }
        ))
    );
    for bytes in chain
        .blocks
        .iter()
        .skip(usize::try_from(finalized - 1).unwrap())
    {
        give(&handle, bytes);
    }
    wait_for("the voting suffix again", || height_of(&handle) == 17);
    restarted.stop().unwrap();
    assert!(Database::open(&dir.settings()).is_err());
    let db = Database::open_sealing(&dir.settings(), 1).unwrap();
    assert_eq!(db.tip_height().unwrap(), Some(17));
    assert!(db.integrity().unwrap().is_ok());
}
