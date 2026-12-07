//! A node with the shadow recorder and a node without it store and accept the same bytes over a
//! chain whose milestone sets `finality.fieldsFrom`: the recorder's hooks (the node thread's apply
//! of a job and its removal of blocks) change nothing the node decides, stores or serves.
//!
//! The two nodes differ in one thing, the test seam `NodeParts::without_recorder`, and are given the
//! same chain by the same steps: every block of a chain by slot with a seat change, a consensus key
//! update and empty slots (valid blocks made by the production builders); a block of the pending
//! round whose set hash has the replacement key and a block given twice, both refused; then a
//! removal of blocks across the finalized height, and the removed blocks again. After every step
//! the node's published tip is the same; at every apply and every revert the state's records
//! (accounts, validators, names, supply, round, and the chain record with its digest) are the same;
//! every verdict is the same; and when the nodes have stopped, the stores hold the same blocks,
//! undo records, state records, round rows, missed blocks and milestone rows.
//!
//! The recorder is shown to have been recording on its node: the removal crosses the finalized
//! height and its counter says so. The chain is made by honest forgers, which write the height of
//! their previous block (on the chain being extended) in the `MHPF` field and the expected prevoted
//! height in `MHP`: the counters of a header whose `MHP` is not the expected one, of a contradicting
//! pair and of an `MHPF` below the producer's latest block stay at zero, also over the blocks given
//! again after the removal, which the recorder reads from the chain they extend.
//!
//! A second test gives both nodes a chain with one block whose header carries a prevoted height
//! (`MHP`) other than the expected one: the header is made by the production builder with that
//! plain value, signed by its producer as any other, and the rules accept it before finality is
//! enforced. The recorder counts it once (counter (b)) and writes one line; the node without the
//! recorder writes none, and the two stores hold the same bytes.
//!
//! A third test gives both nodes a chain in which a producer that has forged a block makes its
//! next block with an `MHPF` below the height of that earlier block (a legal value: below the
//! block's own height, with the set hash and the `MHP` honest): the header is made by the production
//! builder with that plain value and signed as any other, and the rules accept it before finality
//! is enforced. The recorder counts it once (counter (e)) and writes one line naming the block, the
//! producer, the `MHPF` and the producer's latest block; the node without the recorder accepts the
//! same block and stores the same bytes. A block whose `MHPF` is the height of the producer's
//! latest block (the control) counts nothing. The block given again after a removal is counted
//! again, as a prevoted height other than the expected one (counter (b)) is: the counters are
//! kept in memory and count applications, and only a pair of headers is remembered across a removal.
//! The producer's earlier block and this one also form a pair of the second kind of contradiction
//! (counter (c) reads one, once however many times the block is applied).
//!
//! No byte of a block is changed after it was made, and no signature is altered.
#![cfg(feature = "recorder-switch")]

mod common;
mod lifted;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::Scratch;
use heartwood_blockchain::{
    BlockProcessor, BlockSink, CommitObserver, IncomingBlock, Node, NodeConfig, NodeHandle,
    NodeParts, QueueLimits, Refused, ShadowCounters, Verdict,
};
use heartwood_crypto::blocks::BlockId;
use heartwood_database::ChainRead as _;
use heartwood_kernel::ManualClock;
use heartwood_kernel::log::__private::tracing;
use heartwood_state::State;
use heartwood_state::machine::Applied;
use heartwood_state::persist::{StateRecords, export_records};
use lifted::{Lifted, Rules, Scenario, SetHash};

/// What a node thread reported, in order.
#[derive(Debug, Clone, PartialEq)]
enum Event {
    Applied(u32, StateRecords),
    Reverted(u32, StateRecords),
    Restarted(u32, StateRecords),
    Refused(Vec<u8>, Verdict, Option<&'static str>),
    Matched([u8; 32]),
}

type Log = Arc<Mutex<Vec<Event>>>;

struct Observer(Log);

impl Observer {
    fn push(&self, event: Event) {
        self.0.lock().expect("the log").push(event);
    }
}

impl CommitObserver for Observer {
    fn applied(&mut self, state: &State, _block: &[u8], _applied: &Applied) {
        self.push(Event::Applied(
            state.height(),
            export_records(state).expect("records"),
        ));
    }

    fn reverted(&mut self, state: &State) {
        self.push(Event::Reverted(
            state.height(),
            export_records(state).expect("records"),
        ));
    }

    fn restarted(&mut self, state: &State) {
        self.push(Event::Restarted(
            state.height(),
            export_records(state).expect("records"),
        ));
    }
}

struct Sink(Log);

impl BlockSink for Sink {
    fn refused(&self, refused: Refused<'_>) {
        self.0.lock().expect("the log").push(Event::Refused(
            refused.block.bytes.clone(),
            refused.verdict,
            refused.code,
        ));
    }

    fn matched(&self, id: &BlockId) {
        self.0
            .lock()
            .expect("the log")
            .push(Event::Matched(*id.as_bytes()));
    }
}

/// One step given to a node.
#[derive(Clone)]
enum Step {
    /// A block the rules accept.
    Block(Vec<u8>),
    /// A block the rules refuse.
    Refused(Vec<u8>),
    /// A removal of this many blocks.
    Remove(u32),
}

/// What a node did over the steps and what its store holds after it stopped.
struct Outcome {
    events: Vec<Event>,
    /// The tip height after each step.
    heights: Vec<u32>,
    counters: Option<ShadowCounters>,
    store: Vec<(&'static str, String)>,
    /// The stored blocks that name an earlier block of their producer (an `MHPF` above zero).
    naming_a_previous_block: usize,
    /// The ids of the stored blocks, by height from 1.
    block_ids: Vec<[u8; 32]>,
    /// The producers of the stored blocks, by height from 1.
    producers: Vec<[u8; 32]>,
    /// The `MHPF` of the stored blocks, by height from 1.
    forged_heights: Vec<u32>,
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
    for _ in 0..6_000 {
        if done() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for {what}");
}

fn refusals(log: &Log) -> usize {
    log.lock()
        .expect("the log")
        .iter()
        .filter(|event| matches!(event, Event::Refused(..)))
        .count()
}

/// The store of a stopped node, piece by piece, as text.
fn dump(scratch: &Scratch) -> Vec<(&'static str, String)> {
    let store = scratch.open();
    let db = store.database();
    let tip = db.tip_height().expect("a tip").expect("a stored chain");
    let blocks = db.blocks(1, tip, tip + 1).expect("blocks");
    assert_eq!(blocks.len() as u32, tip, "every block is stored");
    let (low, high) = db
        .undo_window()
        .expect("a window")
        .expect("undo records are stored");
    let undo: Vec<_> = (low..=high)
        .map(|height| db.undo(height).expect("an undo row"))
        .collect();
    assert!(undo.iter().all(Option::is_some), "the journal has no gap");
    // The scenario ends in round 6; round 7 holds no row.
    let rounds: Vec<_> = (1..=7)
        .map(|round| {
            (
                db.round(round).expect("a round"),
                db.round_keys(round).expect("keys"),
            )
        })
        .collect();
    assert!(
        rounds.iter().any(|(_, keys)| keys.is_some()),
        "the key tables of the rounds are stored"
    );
    vec![
        ("meta", format!("{:?}", db.meta().expect("meta"))),
        ("tip", format!("{tip}")),
        ("blocks", format!("{blocks:?}")),
        ("undo", format!("{undo:?}")),
        (
            "state records",
            format!("{:?}", db.state_records().expect("records")),
        ),
        ("rounds", format!("{rounds:?}")),
        (
            "missed blocks",
            format!("{:?}", db.missed_blocks(0, 100_000).expect("missed")),
        ),
        (
            "milestone rows",
            format!("{:?}", db.milestone_entries().expect("rows")),
        ),
        (
            "validator versions",
            format!("{:?}", db.validator_versions().expect("rows")),
        ),
        (
            "integrity",
            format!("{:?}", db.integrity().expect("a report")),
        ),
    ]
}

/// The stored blocks of a stopped node.
fn stored_blocks(scratch: &Scratch) -> Vec<heartwood_database::records::StoredBlock> {
    let store = scratch.open();
    let db = store.database();
    let tip = db.tip_height().expect("a tip").expect("a stored chain");
    db.blocks(1, tip, tip + 1).expect("blocks")
}

fn spawn(net: &Arc<common::Net>, scratch: &Scratch, log: &Log, recorder: bool) -> Node {
    let config = NodeConfig {
        rules: Rules(Arc::clone(net)),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        // One byte: only the newest undo record stays in memory, so every removal reads the others
        // from the store.
        journal_budget: 1,
    };
    let clock = Arc::new(ManualClock::new(10_000_000));
    let mut parts = NodeParts::new(clock);
    parts.observer = Box::new(Observer(Arc::clone(log)));
    parts.sink = Arc::new(Sink(Arc::clone(log)));
    if !recorder {
        parts = parts.without_recorder();
    }
    Node::spawn(config, parts, BlockProcessor).expect("the node starts")
}

fn height_of(handle: &NodeHandle) -> u32 {
    handle.status().expect("a status").height
}

/// Run `steps` on a node with or without the recorder, on a store of its own.
fn run(net: &Arc<common::Net>, name: &str, recorder: bool, steps: &[Step]) -> Outcome {
    let scratch = Scratch::new(name);
    let log: Log = Arc::default();
    let node = spawn(net, &scratch, &log, recorder);
    let handle = node.handle();
    assert_eq!(
        handle.shadow_reader().is_some(),
        recorder,
        "the recorder is on the node that has it, and only there"
    );
    let mut heights = Vec::new();
    let mut height = height_of(&handle);
    for step in steps {
        match step {
            Step::Block(bytes) => {
                let heard = refusals(&log);
                handle
                    .handle_incoming_block(
                        IncomingBlock {
                            bytes: bytes.clone(),
                        },
                        false,
                    )
                    .expect("queued");
                height += 1;
                wait_for("an applied block", || {
                    assert_eq!(
                        refusals(&log),
                        heard,
                        "a block the rules accept was refused"
                    );
                    height_of(&handle) >= height
                });
            }
            Step::Refused(bytes) => {
                let before = refusals(&log);
                handle
                    .handle_incoming_block(
                        IncomingBlock {
                            bytes: bytes.clone(),
                        },
                        false,
                    )
                    .expect("queued");
                wait_for("a refusal", || refusals(&log) > before);
            }
            Step::Remove(count) => {
                assert_eq!(handle.remove_blocks_blocking(*count), Ok(*count));
                height -= count;
            }
        }
        assert_eq!(height_of(&handle), height);
        heights.push(height);
    }
    let counters = handle.shadow_reader().map(|reader| reader.counters());
    node.stop().expect("a clean stop");
    let events = log.lock().expect("the log").clone();
    let stored = stored_blocks(&scratch);
    Outcome {
        events,
        heights,
        counters,
        store: dump(&scratch),
        naming_a_previous_block: stored
            .iter()
            .filter(|stored| stored.block.max_height_previously_forged > 0)
            .count(),
        block_ids: stored.iter().map(|stored| stored.block.id).collect(),
        producers: stored.iter().map(|stored| stored.block.producer).collect(),
        forged_heights: stored
            .iter()
            .map(|stored| stored.block.max_height_previously_forged)
            .collect(),
    }
}

/// The steps over the scenario: its blocks with its refused block where it belongs and a block given
/// twice, then a removal across the finalized height and the removed blocks again.
fn steps_of(scenario: &Scenario) -> (Vec<Step>, u32) {
    let mut steps = Vec::new();
    for (index, block) in scenario.blocks.iter().enumerate() {
        for (after, bytes) in &scenario.refused {
            if *after == index {
                steps.push(Step::Refused(bytes.clone()));
            }
        }
        steps.push(Step::Block(block.clone()));
        if index == 6 {
            // A block given a second time, after the node applied it.
            steps.push(Step::Refused(scenario.blocks[3].clone()));
        }
    }
    let tip = 1 + scenario.blocks.len() as u32;
    let count = tip - scenario.finalized + 2;
    steps.push(Step::Remove(count));
    let again = &scenario.blocks[scenario.blocks.len() - count as usize..];
    steps.extend(again.iter().cloned().map(Step::Block));
    (steps, count)
}

#[test]
fn a_node_with_the_recorder_and_a_node_without_it_store_and_accept_the_same_bytes() {
    let net = Arc::new(lifted::net());
    let scenario = lifted::scenario(&net);
    let (steps, removed) = steps_of(&scenario);
    assert!(
        removed >= 3,
        "the removal reaches below the finalized height"
    );

    let with = run(&net, "fin25-with", true, &steps);
    let without = run(&net, "fin25-without", false, &steps);

    // The producers of the chain forge again and again, so the walk of counter (e) finds an
    // earlier block of the producer for most headers, and every one of them names it.
    assert!(
        with.naming_a_previous_block > scenario.blocks.len() / 2,
        "most blocks of the chain name an earlier block of their producer"
    );
    assert_eq!(
        with.naming_a_previous_block,
        without.naming_a_previous_block
    );

    // The recorder recorded on its node, and only the descent below the finalized height counted
    // (no header of an honest forger is below its producer's latest block).
    assert_eq!(
        with.counters,
        Some(ShadowCounters {
            tip_below_finalized: 1,
            ..ShadowCounters::default()
        })
    );
    assert_eq!(without.counters, None);

    // Both refusals were heard, the same on both.
    let refused = |outcome: &Outcome| {
        outcome
            .events
            .iter()
            .filter(|event| matches!(event, Event::Refused(..)))
            .count()
    };
    assert_eq!(
        refused(&with),
        2,
        "the pending-key block and the repeated block"
    );
    let verdicts: Vec<_> = with
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Refused(_, verdict, code) => Some((*verdict, *code)),
            _ => None,
        })
        .collect();
    assert_eq!(
        verdicts[0],
        (Verdict::InvalidBlock, Some("set_hash_mismatch"))
    );
    let count = |outcome: &Outcome, pick: fn(&Event) -> bool| {
        outcome.events.iter().filter(|event| pick(event)).count()
    };
    assert_eq!(
        count(&with, |e| matches!(e, Event::Applied(..))),
        scenario.blocks.len() + removed as usize,
        "every block is applied, the removed ones twice"
    );
    assert_eq!(count(&with, |e| matches!(e, Event::Reverted(..))), 1);
    assert_eq!(with.heights, without.heights, "the tip after every step");
    assert_eq!(with.events.len(), without.events.len(), "the events heard");
    for (index, (a, b)) in with.events.iter().zip(&without.events).enumerate() {
        assert!(a == b, "event {index} differs: {a:?} against {b:?}");
    }
    for ((label, a), (_, b)) in with.store.iter().zip(&without.store) {
        assert!(a == b, "the stored {label} differ");
    }
    assert_eq!(with.store.len(), without.store.len());
}

/// The lines the process logged, kept by a subscriber installed once for the test process (the
/// node's thread logs, so a capture by thread would not see them).
static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct Message(String);

impl tracing::field::Visit for Message {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

struct Capture;

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut message = Message(String::new());
        event.record(&mut message);
        LINES.lock().expect("the lines").push(message.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn capture_lines() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        tracing::subscriber::set_global_default(Capture).expect("the process's only subscriber");
        tracing::callsite::rebuild_interest_cache();
    });
}

fn lines_with(part: &str) -> Vec<String> {
    LINES
        .lock()
        .expect("the lines")
        .iter()
        .filter(|line| line.contains(part))
        .cloned()
        .collect()
}

#[test]
fn a_header_with_another_prevoted_height_is_counted_once_and_stores_the_same_bytes() {
    capture_lines();
    let net = Arc::new(lifted::net());
    let mut chain = Lifted::new(&net);
    let mut steps = Vec::new();
    for slot in 1..=3 {
        steps.push(Step::Block(chain.accept(slot, &[])));
    }
    // Slot 4, the block at height 5 (the genesis block is height 1): the header carries one more
    // than the expected prevoted height (2). The rules do not judge it before finality is
    // enforced, so the builder's own state takes it.
    let odd = chain.forge_with(4, &[], SetHash::Round, |expected| expected + 1);
    chain
        .apply(odd.clone())
        .expect("the rules accept the block");
    steps.push(Step::Block(odd));
    for slot in 5..=7 {
        steps.push(Step::Block(chain.accept(slot, &[])));
    }

    let with = run(&net, "fin25-odd-with", true, &steps);
    let without = run(&net, "fin25-odd-without", false, &steps);

    assert_eq!(
        with.counters,
        Some(ShadowCounters {
            prevote_unexpected: 1,
            ..ShadowCounters::default()
        })
    );
    assert_eq!(without.counters, None);
    // One line, from the node with the recorder, names the block, its height and the two values;
    // the node without the recorder wrote none (the ids are the same on both stores).
    let id = with.block_ids[4]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(with.block_ids, without.block_ids);
    assert_eq!(
        lines_with(&id),
        [format!(
            "Shadow finality: block {id} at height 5 carries prevoted height 3 where 2 was expected"
        )]
    );
    assert_eq!(lines_with("carries prevoted height").len(), 1);

    // The same events, the same tip after every step and the same bytes in the stores.
    assert_eq!(with.heights, without.heights);
    assert_eq!(with.events, without.events);
    assert_eq!(with.store, without.store);
    assert_eq!(with.heights.last(), Some(&8));
}

/// The stored text of a 32-byte value, as the recorder writes it in its lines.
fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A chain of the first round (three blocks) and the first slots of the second, where the
/// producer scheduled in the slot of the `forged` block has made a block already; the blocks
/// before that slot are honest. Answers the steps so far, the slot and the producer of the block
/// to make, and the chain, ready to make it.
fn up_to_a_repeating_producer(net: &common::Net) -> (Vec<Step>, u32, Lifted<'_>) {
    let mut chain = Lifted::new(net);
    let mut steps = Vec::new();
    for slot in 1..=3 {
        steps.push(Step::Block(chain.accept(slot, &[])));
    }
    let mut slot = 4;
    while chain.latest_of(&chain.scheduled(slot)) == 0 {
        steps.push(Step::Block(chain.accept(slot, &[])));
        slot += 1;
    }
    assert!(
        chain.latest_of(&chain.scheduled(slot)) >= 2,
        "the producer's earlier block is above the genesis block"
    );
    (steps, slot, chain)
}

#[test]
fn a_header_naming_a_block_below_the_producers_latest_is_counted_once_and_stores_the_same_bytes() {
    capture_lines();
    let net = Arc::new(lifted::net());
    // The control runs here, not as a test of its own: both read the lines of the whole process,
    // so a failure of the control is reported under this test's name (the panic line points into it).
    a_header_naming_the_producers_latest_block_is_not_counted(&net);

    let (mut steps, slot, mut chain) = up_to_a_repeating_producer(&net);
    let producer = chain.scheduled(slot);
    let latest = chain.latest_of(&producer);
    // The producer's next block names the block before its latest one: the rules accept it before
    // finality is enforced, so the builder's own state takes it.
    let odd = chain.forge_fields(
        slot,
        &[],
        SetHash::Round,
        |expected| expected,
        |latest| latest - 1,
    );
    chain
        .apply(odd.clone())
        .expect("the rules accept the block");
    let odd_height = chain.state.height();
    steps.push(Step::Block(odd.clone()));
    for next in slot + 1..=slot + 3 {
        steps.push(Step::Block(chain.accept(next, &[])));
    }
    let tip = chain.state.height();

    let before = lines_with("below the producer's latest block").len();
    let with = run(&net, "fin25-below-with", true, &steps);
    let without = run(&net, "fin25-below-without", false, &steps);

    // Counter (e) reads one. The header's prevoted height is the expected one, no branches were
    // compared and the tip never went below the finalized height; counter (c) reads one as well,
    // because the pair of the producer's earlier block and this one meets the second condition of
    // the evidence predicate (the later header claims a previous block below the earlier one's
    // height), the same fact seen as a pair.
    assert_eq!(
        with.counters,
        Some(ShadowCounters {
            contradicting_pairs: 1,
            previous_forged_below_latest: 1,
            ..ShadowCounters::default()
        })
    );
    assert_eq!(without.counters, None);

    // The block stored is the one made: the producer's, naming the height before its latest block.
    let at = odd_height as usize - 1;
    assert_eq!(with.forged_heights[at], latest - 1);
    assert_eq!(with.producers[at], *producer.as_bytes());
    assert_eq!(with.block_ids, without.block_ids);
    assert_eq!(with.forged_heights, without.forged_heights);

    // One line, from the node with the recorder, names the block, its height and producer, the
    // value it carries and the producer's latest block with its height; the node without the
    // recorder wrote none.
    let id = hex32(&with.block_ids[at]);
    let line = format!(
        "Shadow finality: block {id} at height {odd_height} by {} carries previously forged height {} below the producer's latest block {} at height {latest}",
        hex32(&with.producers[at]),
        latest - 1,
        hex32(&with.block_ids[latest as usize - 1]),
    );
    let named = |part: &str| -> Vec<String> {
        lines_with(&id)
            .into_iter()
            .filter(|line| line.contains(part))
            .collect()
    };
    assert_eq!(named("previously forged height"), [line]);
    assert_eq!(
        named("contradict"),
        [format!(
            "Shadow finality: blocks {} (height {latest}) and {id} (height {odd_height}) of one producer contradict (overlapping votes)",
            hex32(&with.block_ids[latest as usize - 1]),
        )]
    );
    assert_eq!(
        lines_with("below the producer's latest block").len() - before,
        1,
        "one line over the two nodes"
    );

    // The same events, the same tip after every step and the same bytes in the stores.
    assert_eq!(with.heights, without.heights);
    assert_eq!(with.events, without.events);
    assert_eq!(with.store, without.store);
    assert_eq!(with.heights.last(), Some(&tip));

    // The block removed and given again is counted again, with its line: the counters count
    // applications, as the count of a prevoted height other than the expected one does, while the
    // pair of headers (counter (c)) is remembered and counted once.
    let removed = tip - odd_height + 1;
    let mut again = steps.clone();
    again.push(Step::Remove(removed));
    again.extend(steps[steps.len() - removed as usize..].iter().cloned());
    let before = (
        named("previously forged height").len(),
        named("contradict").len(),
    );
    let with = run(&net, "fin25-below-again-with", true, &again);
    let without = run(&net, "fin25-below-again-without", false, &again);
    assert_eq!(
        with.counters,
        Some(ShadowCounters {
            contradicting_pairs: 1,
            previous_forged_below_latest: 2,
            ..ShadowCounters::default()
        })
    );
    assert_eq!(without.counters, None);
    assert_eq!(named("previously forged height").len() - before.0, 2);
    assert_eq!(
        named("contradict").len() - before.1,
        1,
        "the pair of the run's own node is written once, not again when the block is applied again"
    );
    assert_eq!(with.heights, without.heights);
    assert_eq!(with.events, without.events);
    assert_eq!(with.store, without.store);
    assert_eq!(with.block_ids, without.block_ids);
    assert_eq!(with.heights.last(), Some(&tip));
}

/// The control: a header naming the producer's latest block is not counted (run first by the test
/// below, since both read the lines of the whole process and so must not run side by side).
fn a_header_naming_the_producers_latest_block_is_not_counted(net: &Arc<common::Net>) {
    let (mut steps, slot, mut chain) = up_to_a_repeating_producer(net);
    let latest = chain.latest_of(&chain.scheduled(slot));
    // The control: the same block as the honest forger's, with the height of the producer's latest
    // block given as a plain value.
    let control = chain.forge_fields(slot, &[], SetHash::Round, |expected| expected, |_| latest);
    chain
        .apply(control.clone())
        .expect("the rules accept the block");
    steps.push(Step::Block(control));
    for next in slot + 1..=slot + 3 {
        steps.push(Step::Block(chain.accept(next, &[])));
    }

    let before = lines_with("below the producer's latest block").len();
    let with = run(net, "fin25-control-with", true, &steps);
    let without = run(net, "fin25-control-without", false, &steps);
    assert_eq!(with.counters, Some(ShadowCounters::default()));
    assert_eq!(without.counters, None);
    assert_eq!(
        lines_with("below the producer's latest block").len(),
        before,
        "no line"
    );
    assert_eq!(with.block_ids, without.block_ids);
    assert_eq!(with.events, without.events);
    assert_eq!(with.store, without.store);
}
