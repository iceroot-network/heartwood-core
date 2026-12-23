//! The node thread, through its handle: blocks applied through the queue, committed, published,
//! the store reopened to the same state, blocks removed, the bounds of the queue, a block held for
//! a later slot, the verdicts of refusals, the pool as the thread drives it, and the conservation
//! stop.
//!
//! Every block is built by the production builders and signed by the validator whose slot it is;
//! the processor is the real one, or a double that answers a plain `ProcessError` value (nothing
//! of a block is changed). The store is a real file in a temporary directory.

mod common;

use std::collections::VecDeque;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Waker};
use std::time::Duration;

use common::{Knobs, Limits, Net, Scratch};
use heartwood_blockchain::{
    BlockProcess, BlockProcessor, BlockSink, ChainRules, ChainStore, ConservationStop,
    IncomingBlock, Node, NodeConfig, NodeError, NodeEvent, NodeFatal, NodeHandle, NodeListener,
    NodeParts, PoolSteps, ProcessContext, ProcessError, Processed, QueueLimits, Refused,
    RestorePath, RevertRefusal, Verdict, restore,
};
use heartwood_crypto::Milestones;
use heartwood_crypto::transactions::TransactionId;
use heartwood_kernel::ManualClock;
use heartwood_pool::{
    AddError, BatchResult, Changes, Collated, Entry, Options, Pool, PoolContext, Source,
};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{AnySecretKey, KeyRole};
use heartwood_state::{ApplyContext, State};

/// The rules of a network, shared between the test (which builds blocks) and the node thread.
struct Rules(Arc<Net>);

impl ChainRules for Rules {
    fn milestones(&self) -> &Milestones {
        self.0.milestones()
    }

    fn genesis_context(&self) -> ApplyContext<'_> {
        self.0.genesis_context()
    }

    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        self.0.block_context(height)
    }
}

/// The clock reading, in milliseconds, that is past every slot the tests build.
const LATE_MS: i64 = 10_000_000;

#[derive(Default)]
struct Events(Mutex<Vec<NodeEvent>>);

impl NodeListener for Events {
    fn committed(&self, events: &[NodeEvent]) {
        self.0.lock().unwrap().extend_from_slice(events);
    }
}

impl Events {
    fn all(&self) -> Vec<NodeEvent> {
        self.0.lock().unwrap().clone()
    }
}

type RefusalRecord = (Vec<u8>, bool, Verdict, Option<&'static str>);

#[derive(Default)]
struct Refusals(Mutex<Vec<RefusalRecord>>);

impl BlockSink for Refusals {
    fn refused(&self, refused: Refused<'_>) {
        self.0.lock().unwrap().push((
            refused.block.bytes.clone(),
            refused.from_forger,
            refused.verdict,
            refused.code,
        ));
    }
}

/// The real processor behind a script: each call takes the next entry, which is either an error
/// value to answer or nothing (process for real). Past the script, every call is real.
struct Scripted {
    script: Mutex<VecDeque<Option<ProcessError>>>,
    calls: AtomicUsize,
    /// When set, the first call waits at this gate.
    gate: Option<Arc<Gated>>,
}

impl Scripted {
    fn new(script: Vec<Option<ProcessError>>) -> Scripted {
        Scripted {
            script: Mutex::new(script.into()),
            calls: AtomicUsize::new(0),
            gate: None,
        }
    }

    fn behind(mut self, gate: &Arc<Gated>) -> Scripted {
        self.gate = Some(Arc::clone(gate));
        self
    }
}

/// A double the test keeps a handle on while the node thread owns the other.
struct Shared<T>(Arc<T>);

impl BlockProcess for Shared<Scripted> {
    fn process(
        &self,
        state: &mut State,
        ctx: &ProcessContext<'_>,
        block: &IncomingBlock,
    ) -> Result<Processed, ProcessError> {
        if self.0.calls.fetch_add(1, Ordering::SeqCst) == 0
            && let Some(gate) = &self.0.gate
        {
            gate.pass();
        }
        match self.0.script.lock().unwrap().pop_front().flatten() {
            Some(error) => Err(error),
            None => BlockProcessor.process(state, ctx, block),
        }
    }
}

/// The real processor that waits at its first call until the test lets it go.
struct Gated {
    gate: Mutex<bool>,
    opened: Condvar,
    entered: AtomicUsize,
}

impl Gated {
    fn new() -> Arc<Gated> {
        Arc::new(Gated {
            gate: Mutex::new(false),
            opened: Condvar::new(),
            entered: AtomicUsize::new(0),
        })
    }

    fn open(&self) {
        *self.gate.lock().unwrap() = true;
        self.opened.notify_all();
    }

    /// Stop here until the gate is opened.
    fn pass(&self) {
        self.entered.fetch_add(1, Ordering::SeqCst);
        let mut open = self.gate.lock().unwrap();
        while !*open {
            open = self.opened.wait(open).unwrap();
        }
    }
}

impl BlockProcess for Shared<Gated> {
    fn process(
        &self,
        state: &mut State,
        ctx: &ProcessContext<'_>,
        block: &IncomingBlock,
    ) -> Result<Processed, ProcessError> {
        self.0.pass();
        BlockProcessor.process(state, ctx, block)
    }
}

/// What the recording pool double saw.
#[derive(Default)]
struct PoolLog {
    restored: usize,
    posted_at: Vec<u32>,
    forged: Vec<Vec<TransactionId>>,
    readded: Vec<Vec<Vec<u8>>>,
    /// The size of `exclude` of each validated collation.
    collated: Vec<usize>,
    /// The version the online record gave for the validator `[5; 32]` at each post.
    online_seen: Vec<Option<String>>,
    /// The source each batch was posted as.
    sources: Vec<Source>,
}

struct RecordingPool(Arc<Mutex<PoolLog>>);

impl PoolSteps for RecordingPool {
    fn restore(&mut self, _ctx: &mut PoolContext<'_>) -> Result<Changes, AddError> {
        self.0.lock().unwrap().restored += 1;
        Ok(Changes::default())
    }

    fn add_batch(
        &mut self,
        entries: &[Entry],
        ctx: &mut PoolContext<'_>,
    ) -> Result<BatchResult, AddError> {
        let mut log = self.0.lock().unwrap();
        log.posted_at.push(ctx.apply.height);
        log.online_seen
            .push(ctx.online.version(&[5; 32]).map(str::to_owned));
        Ok(BatchResult {
            accepted: entries.iter().map(|_| TransactionId([9; 32])).collect(),
            ..BatchResult::default()
        })
    }

    fn add_batch_from(
        &mut self,
        source: Source,
        entries: &[Entry],
        ctx: &mut PoolContext<'_>,
    ) -> Result<BatchResult, AddError> {
        self.0.lock().unwrap().sources.push(source);
        self.add_batch(entries, ctx)
    }

    fn collate(
        &mut self,
        _ctx: &mut PoolContext<'_>,
        exclude: &[TransactionId],
    ) -> Result<Collated, AddError> {
        self.0.lock().unwrap().collated.push(exclude.len());
        Ok(Collated {
            candidates: vec![vec![exclude.len() as u8]],
            ..Collated::default()
        })
    }

    fn unconfirmed(
        &self,
        _exclude: &[TransactionId],
        _params: &heartwood_crypto::Params,
    ) -> Vec<Vec<u8>> {
        Vec::new()
    }

    fn remove_forged(
        &mut self,
        forged: &[TransactionId],
        _ctx: &mut PoolContext<'_>,
    ) -> Result<Changes, AddError> {
        self.0.lock().unwrap().forged.push(forged.to_vec());
        Ok(Changes::default())
    }

    fn readd(
        &mut self,
        entries: &[Entry],
        _ctx: &mut PoolContext<'_>,
    ) -> Result<Changes, AddError> {
        self.0
            .lock()
            .unwrap()
            .readded
            .push(entries.iter().map(|e| e.bytes.clone()).collect());
        Ok(Changes::default())
    }

    fn size(&self) -> usize {
        0
    }

    fn by_arrival(&self, _offset: usize, _limit: usize) -> Vec<TransactionId> {
        Vec::new()
    }

    fn get(&self, _id: &TransactionId) -> Option<Vec<u8>> {
        None
    }

    fn highest_nonce(&self, _sender: &[u8; 32]) -> Option<u64> {
        None
    }
}

/// A network, a scratch store and a clock, and the blocks of the chain the network builds.
struct Fixture {
    net: Arc<Net>,
    scratch: Scratch,
    clock: Arc<ManualClock>,
    events: Arc<Events>,
    refusals: Arc<Refusals>,
}

impl Fixture {
    fn new(name: &str) -> Fixture {
        Fixture::with_net(name, Net::new(3, 4, Limits::default()))
    }

    fn with_net(name: &str, net: Net) -> Fixture {
        Fixture {
            net: Arc::new(net),
            scratch: Scratch::new(name),
            clock: Arc::new(ManualClock::new(LATE_MS)),
            events: Arc::new(Events::default()),
            refusals: Arc::new(Refusals::default()),
        }
    }

    /// The chain's next `count` blocks: their bytes, and the state after each (index 0 is the
    /// genesis state, index `n` the state at height `n + 1`).
    fn chain(&self, count: usize) -> (Vec<Vec<u8>>, Vec<State>) {
        let mut state = self.net.genesis_state();
        let mut states = vec![state.clone()];
        let mut blocks = Vec::new();
        for _ in 0..count {
            blocks.extend(self.net.grow(&mut state, 1));
            states.push(state.clone());
        }
        (blocks, states)
    }

    fn config(&self, limits: QueueLimits, journal_budget: usize) -> NodeConfig<Rules> {
        NodeConfig {
            rules: Rules(Arc::clone(&self.net)),
            pinned: self.net.pinned.clone(),
            genesis_bytes: self.net.genesis.bytes.clone(),
            settings: self.scratch.settings(),
            epoch_seconds: 0,
            limits,
            journal_budget,
        }
    }

    fn parts(&self) -> NodeParts {
        let mut parts = NodeParts::new(self.clock.clone());
        parts.listener = self.events.clone();
        parts.sink = self.refusals.clone();
        parts
    }

    fn spawn(&self) -> Node {
        self.spawn_with(self.parts(), BlockProcessor)
    }

    fn spawn_with<P: BlockProcess + Send + 'static>(&self, parts: NodeParts, processor: P) -> Node {
        Node::spawn(
            self.config(QueueLimits::default(), 256 * 1024 * 1024),
            parts,
            processor,
        )
        .expect("the node starts")
    }
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    // Sixty seconds, in steps of ten milliseconds (the tests do not read the system clock).
    for _ in 0..6_000 {
        if done() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for {what}");
}

fn wait_height(handle: &NodeHandle, height: u32) {
    wait_until(&format!("height {height}"), || {
        handle.status().expect("a status").height >= height
    });
}

fn feed(handle: &NodeHandle, blocks: &[Vec<u8>]) {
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
}

#[test]
fn blocks_through_the_queue_are_applied_committed_published_and_heard() {
    let fixture = Fixture::new("applied");
    let (blocks, states) = fixture.chain(4);
    let node = fixture.spawn();
    assert_eq!(node.restore_path(), RestorePath::FirstStart);
    let handle = node.handle();
    let first = handle.status().expect("a status");
    assert_eq!(first.height, 1);
    assert_eq!(first.id.as_bytes(), &fixture.net.pinned.genesis_hash);

    feed(&handle, &blocks);
    wait_height(&handle, 5);

    let tip = states[4].tip();
    let status = handle.status().expect("a status");
    assert_eq!((status.height, status.id), (tip.height, tip.id));
    let committed = handle.committed();
    assert_eq!(committed.tip, *tip);
    assert_eq!(
        *committed.validators,
        *states[4].ledger().validators(),
        "the shared validator set is the ledger's after every block of the job"
    );
    assert_eq!(committed.round.number(), states[4].round().number());
    let heights: Vec<u32> = committed
        .last_blocks
        .iter()
        .map(|b| b.block.height)
        .collect();
    assert_eq!(
        heights,
        [1, 2, 3, 4, 5],
        "the newest blocks (the genesis block read at the start), tip last"
    );
    let heard: Vec<u32> = fixture
        .events
        .all()
        .iter()
        .filter_map(|event| match event {
            NodeEvent::BlockApplied { height, .. } => Some(*height),
            _ => None,
        })
        .collect();
    assert_eq!(heard, [2, 3, 4, 5], "one event per block, in order");

    node.stop().expect("a clean stop");
    let mut store = fixture.scratch.open();
    let restored = restore(
        &mut store,
        &*fixture.net,
        &fixture.net.pinned,
        &fixture.net.genesis.bytes,
    )
    .expect("a start");
    assert_eq!(restored.path, RestorePath::FromRecords);
    assert_eq!(
        restored.state, states[4],
        "the store holds the state the node had"
    );
}

#[test]
fn a_restart_reopens_the_same_state_and_goes_on() {
    let fixture = Fixture::new("restart");
    let (blocks, states) = fixture.chain(5);
    let node = fixture.spawn();
    feed(&node.handle(), &blocks[..3]);
    wait_height(&node.handle(), 4);
    node.stop().expect("a clean stop");

    let node = fixture.spawn();
    assert_eq!(node.restore_path(), RestorePath::FromRecords);
    let handle = node.handle();
    let status = handle.status().expect("a status");
    assert_eq!((status.height, status.id), (4, states[3].tip().id));
    assert_eq!(
        handle.committed().round.number(),
        states[3].round().number()
    );

    feed(&handle, &blocks[3..]);
    wait_height(&handle, 6);
    assert_eq!(handle.status().expect("a status").id, states[5].tip().id);
    node.stop().expect("a clean stop");
}

#[test]
fn removing_blocks_takes_them_back_in_the_state_the_store_and_the_view() {
    let fixture = Fixture::new("remove");
    let (blocks, states) = fixture.chain(5);
    let log = Arc::new(Mutex::new(PoolLog::default()));
    let mut parts = fixture.parts();
    parts.pool = Some(Box::new(RecordingPool(Arc::clone(&log))));
    // A journal budget of one byte keeps only the newest undo record in memory: every removal after
    // the first takes its record from the store.
    let node = Node::spawn(
        fixture.config(QueueLimits::default(), 1),
        parts,
        BlockProcessor,
    )
    .expect("the node starts");
    let handle = node.handle();
    feed(&handle, &blocks);
    wait_height(&handle, 6);

    assert_eq!(handle.remove_blocks_blocking(0), Ok(0));
    assert_eq!(handle.remove_blocks_blocking(3), Ok(3));
    let status = handle.status().expect("a status");
    assert_eq!((status.height, status.id), (3, states[2].tip().id));
    let committed = handle.committed();
    assert_eq!(committed.tip, *states[2].tip());
    assert_eq!(
        *committed.validators,
        *states[2].ledger().validators(),
        "the validator set follows a removal"
    );
    assert!(
        committed.last_blocks.iter().all(|b| b.block.height <= 3),
        "blocks above the tip are not in the view"
    );
    assert_eq!(
        committed.last_blocks.last().map(|b| b.block.height),
        Some(3)
    );

    let reverted: Vec<u32> = fixture
        .events
        .all()
        .iter()
        .filter_map(|event| match event {
            NodeEvent::BlockReverted { height } => Some(*height),
            _ => None,
        })
        .collect();
    assert_eq!(reverted, [6, 5, 4]);
    {
        let log = log.lock().unwrap();
        assert_eq!(log.restored, 1);
        assert_eq!(log.readded.len(), 1, "one re-add for the whole removal");
        assert_eq!(
            log.readded[0].len(),
            3,
            "a transfer from each removed block"
        );
        // The oldest removed block (height 4) first, then 5, then 6: each entry is the transfer
        // inside blocks[2], blocks[3] and blocks[4] in turn (the block at height h is blocks[h - 2]),
        // and in no other of the three.
        let inside = |block: &[u8], entry: &[u8]| block.windows(entry.len()).any(|w| w == entry);
        for (n, entry) in log.readded[0].iter().enumerate() {
            for (m, block) in blocks[2..5].iter().enumerate() {
                assert_eq!(
                    inside(block, entry),
                    n == m,
                    "re-added entry {n} belongs to the removed block at height {}",
                    4 + n
                );
            }
        }
        let forged: usize = log.forged.iter().map(Vec::len).sum();
        assert_eq!(
            forged, 5,
            "the transactions of the five blocks, each reported once"
        );
    }

    // The same blocks can be handed again.
    feed(&handle, &blocks[2..]);
    wait_height(&handle, 6);
    assert_eq!(handle.status().expect("a status").id, states[5].tip().id);

    // Two more removed, then the store is what a restart reads.
    assert_eq!(handle.remove_blocks_blocking(2), Ok(2));
    node.stop().expect("a clean stop");
    let mut store = fixture.scratch.open();
    let restored = restore(
        &mut store,
        &*fixture.net,
        &fixture.net.pinned,
        &fixture.net.genesis.bytes,
    )
    .expect("a start");
    assert_eq!(restored.state, states[3]);
}

#[test]
fn removing_more_blocks_than_the_chain_has_stops_at_the_genesis_block() {
    let fixture = Fixture::new("remove-all");
    let (blocks, states) = fixture.chain(2);
    let node = fixture.spawn();
    let handle = node.handle();
    assert_eq!(
        handle.remove_blocks_blocking(1),
        Err(NodeError::Revert(RevertRefusal::NothingToRemove))
    );
    feed(&handle, &blocks);
    wait_height(&handle, 3);
    let answer = handle.remove_blocks_blocking(100);
    assert!(
        matches!(
            answer,
            Err(NodeError::Revert(RevertRefusal::Partial {
                count: 100,
                removed: 2,
                ..
            }))
        ),
        "{answer:?}"
    );
    let status = handle.status().expect("a status");
    assert_eq!((status.height, status.id), (1, states[0].tip().id));
    node.stop().expect("a clean stop");
}

#[test]
fn a_full_queue_answers_busy_and_blames_nobody() {
    let fixture = Fixture::new("busy");
    let (blocks, states) = fixture.chain(4);
    let gate = Gated::new();
    let node = Node::spawn(
        fixture.config(
            QueueLimits {
                max_blocks: 2,
                ..QueueLimits::default()
            },
            256 * 1024 * 1024,
        ),
        fixture.parts(),
        Shared(Arc::clone(&gate)),
    )
    .expect("the node starts");
    let handle = node.handle();
    feed(&handle, &blocks[..1]);
    // The first block is taken as a job and waits in the processor: the queue is empty again.
    wait_until("the first job", || gate.entered.load(Ordering::SeqCst) == 1);
    feed(&handle, &blocks[1..3]);
    let answer = handle.handle_incoming_block(
        IncomingBlock {
            bytes: blocks[3].clone(),
        },
        false,
    );
    assert!(matches!(answer, Err(NodeError::Busy(_))), "{answer:?}");
    assert_eq!(handle.queue_status().borrow().queued, 2);

    gate.open();
    wait_height(&handle, 4);
    feed(&handle, &blocks[3..]);
    wait_height(&handle, 5);
    assert_eq!(handle.status().expect("a status").id, states[4].tip().id);
    assert!(
        fixture.refusals.0.lock().unwrap().is_empty(),
        "a busy node refuses nobody's block"
    );
    node.stop().expect("a clean stop");
}

#[test]
fn the_byte_bound_of_the_queue_answers_busy() {
    let fixture = Fixture::new("busy-bytes");
    let (blocks, _states) = fixture.chain(3);
    let gate = Gated::new();
    let bound = blocks[1].len() + blocks[2].len() - 1;
    let node = Node::spawn(
        fixture.config(
            QueueLimits {
                max_bytes: bound,
                ..QueueLimits::default()
            },
            256 * 1024 * 1024,
        ),
        fixture.parts(),
        Shared(Arc::clone(&gate)),
    )
    .expect("the node starts");
    let handle = node.handle();
    feed(&handle, &blocks[..1]);
    wait_until("the first job", || gate.entered.load(Ordering::SeqCst) == 1);
    feed(&handle, &blocks[1..2]);
    // The third block does not fit beside the second, which the queue holds.
    let answer = handle.handle_incoming_block(
        IncomingBlock {
            bytes: blocks[2].clone(),
        },
        false,
    );
    assert_eq!(
        answer,
        Err(NodeError::Busy("the block queue holds its most bytes"))
    );
    assert_eq!(handle.queue_status().borrow().queued, 1);
    gate.open();
    wait_height(&handle, 3);
    feed(&handle, &blocks[2..]);
    wait_height(&handle, 4);
    node.stop().expect("a clean stop");
}

#[test]
fn a_block_of_a_later_slot_is_held_and_judged_when_its_slot_starts() {
    let fixture = Fixture::new("later");
    // The next block is in the slot three after the first free one: its slot starts at 32 s.
    let mut mirror = fixture.net.genesis_state();
    let transaction = fixture
        .net
        .transfer(&mirror, 0, fixture.net.others[1].address, 1_000);
    let bytes = fixture.net.forge(
        &mirror,
        &[transaction],
        &Knobs {
            skip: 3,
            ..Knobs::default()
        },
    );
    fixture
        .net
        .process(&mut mirror, bytes.clone(), u32::MAX)
        .expect("a valid block");

    fixture.clock.set(8_000);
    let node = fixture.spawn();
    let handle = node.handle();
    feed(&handle, &[bytes]);
    wait_until("the block to be held", || {
        handle.queue_status().borrow().held == 1
    });
    assert_eq!(handle.status().expect("a status").height, 1);
    assert!(
        fixture.refusals.0.lock().unwrap().is_empty(),
        "nobody is blamed for a slot to come"
    );

    fixture.clock.set(40_000);
    handle.wake();
    wait_height(&handle, 2);
    assert_eq!(handle.status().expect("a status").id, mirror.tip().id);
    assert_eq!(handle.queue_status().borrow().held, 0);
    node.stop().expect("a clean stop");
}

#[test]
fn refusals_reach_the_sink_with_their_verdicts_and_the_node_goes_on() {
    let fixture = Fixture::new("verdicts");
    let (blocks, states) = fixture.chain(3);
    // The double answers plain values for the first calls: a block refusal, a body refusal, and
    // then an unavailable verifier twice (so the second answer stands). Real after that.
    let scripted = Arc::new(Scripted::new(vec![
        Some(ProcessError::Block("bad_block_signature")),
        Some(ProcessError::BadBody("bad_payload_root")),
        Some(ProcessError::NotJudged("the verifier is unavailable")),
        None,
    ]));
    let node = fixture.spawn_with(fixture.parts(), Shared(Arc::clone(&scripted)));
    let handle = node.handle();

    let record = |n: usize| fixture.refusals.0.lock().unwrap().len() == n;
    feed(&handle, &blocks[..1]);
    wait_until("the first refusal", || record(1));
    feed(&handle, &blocks[..1]);
    wait_until("the second refusal", || record(2));
    {
        let seen = fixture.refusals.0.lock().unwrap();
        assert_eq!(seen[0].2, Verdict::InvalidBlock);
        assert_eq!(seen[0].3, Some("bad_block_signature"));
        assert_eq!(seen[1].2, Verdict::BadBody);
        assert_eq!(seen[1].3, Some("bad_payload_root"));
        assert_eq!(seen[0].0, blocks[0]);
        assert!(!seen[0].1, "the block came from a peer");
    }
    assert_eq!(
        handle.status().expect("a status").height,
        1,
        "nothing was applied"
    );

    // A block that could not be judged is tried once more without blame, then applied.
    feed(&handle, &blocks[..1]);
    wait_height(&handle, 2);
    assert_eq!(fixture.refusals.0.lock().unwrap().len(), 2);
    assert_eq!(scripted.calls.load(Ordering::SeqCst), 4, "tried once more");
    feed(&handle, &blocks[1..]);
    wait_height(&handle, 4);
    assert_eq!(handle.status().expect("a status").id, states[3].tip().id);
    node.stop().expect("a clean stop");
}

#[test]
fn a_block_that_could_not_be_judged_twice_is_reported_without_blame_in_the_verdict() {
    let fixture = Fixture::new("unjudged");
    let (blocks, _states) = fixture.chain(1);
    let scripted = Arc::new(Scripted::new(vec![
        Some(ProcessError::NotJudged("the verifier is unavailable")),
        Some(ProcessError::NotJudged("the verifier is unavailable")),
    ]));
    let node = fixture.spawn_with(fixture.parts(), Shared(Arc::clone(&scripted)));
    let handle = node.handle();
    feed(&handle, &blocks);
    wait_until("the report", || {
        fixture.refusals.0.lock().unwrap().len() == 1
    });
    assert_eq!(fixture.refusals.0.lock().unwrap()[0].2, Verdict::NotJudged);
    assert_eq!(handle.status().expect("a status").height, 1);
    node.stop().expect("a clean stop");
}

#[test]
fn a_forged_block_is_marked_as_the_node_own() {
    let fixture = Fixture::new("forged");
    let (blocks, _states) = fixture.chain(1);
    let scripted = Arc::new(Scripted::new(vec![Some(ProcessError::Block(
        "bad_block_signature",
    ))]));
    let node = fixture.spawn_with(fixture.parts(), Shared(Arc::clone(&scripted)));
    node.handle()
        .handle_incoming_block(
            IncomingBlock {
                bytes: blocks[0].clone(),
            },
            true,
        )
        .expect("queued");
    wait_until("the report", || {
        fixture.refusals.0.lock().unwrap().len() == 1
    });
    assert!(fixture.refusals.0.lock().unwrap()[0].1, "from the forger");
    node.stop().expect("a clean stop");
}

#[test]
fn a_conservation_stop_commits_nothing_of_its_job_ends_the_thread_and_maps_to_exit_code_70() {
    let fixture = Fixture::new("conservation");
    let (blocks, states) = fixture.chain(3);
    // The double answers the value the processor answers when the supply counters do not balance,
    // at the third block. The first block is a job of its own (the double holds it at the gate
    // while the other two are queued), so the second and the third are one job.
    let stop = ConservationStop {
        height: 4,
        detail: "ROOT: minted 1, burned 0".to_owned(),
    };
    let gate = Gated::new();
    let scripted = Arc::new(
        Scripted::new(vec![
            None,
            None,
            Some(ProcessError::Conservation(stop.clone())),
        ])
        .behind(&gate),
    );
    let node = fixture.spawn_with(fixture.parts(), Shared(Arc::clone(&scripted)));
    let handle = node.handle();
    let mut fatal = node.fatal();
    feed(&handle, &blocks[..1]);
    wait_until("the first job", || gate.entered.load(Ordering::SeqCst) == 1);
    feed(&handle, &blocks[1..]);
    gate.open();
    wait_until("the thread to end", || fatal.borrow_and_update().is_some());

    let ended = fatal.borrow().clone();
    assert_eq!(ended, Some(NodeFatal::Conservation(stop)));
    assert_eq!(ended.expect("an error").exit_code(), 70);
    assert_eq!(ConservationStop::EXIT_CODE, 70);

    // The first job is committed and published; the second, with the second block applied in
    // memory before the stop, is not: the view, the listener and the store are at height 2.
    assert_eq!(handle.status().expect("a status").height, 2);
    assert_eq!(
        fixture.events.all(),
        [NodeEvent::BlockApplied {
            height: 2,
            round_started: None
        }]
    );
    assert!(matches!(
        handle.handle_incoming_block(
            IncomingBlock {
                bytes: blocks[0].clone()
            },
            false
        ),
        Err(NodeError::Stopped(_))
    ));
    assert!(matches!(
        handle.remove_blocks_blocking(1),
        Err(NodeError::Stopped(_))
    ));
    assert!(matches!(node.join(), Err(NodeFatal::Conservation(_))));

    let mut store: ChainStore = fixture.scratch.open();
    let restored = restore(
        &mut store,
        &*fixture.net,
        &fixture.net.pinned,
        &fixture.net.genesis.bytes,
    )
    .expect("a start");
    assert_eq!(restored.path, RestorePath::FromRecords);
    assert_eq!(restored.state, states[1]);
}

#[test]
fn a_node_without_a_pool_answers_that_the_pool_is_disabled() {
    let fixture = Fixture::new("no-pool");
    let node = fixture.spawn();
    let handle = node.handle();
    let transaction = fixture.net.transfer(
        &fixture.net.genesis_state(),
        0,
        fixture.net.others[1].address,
        1_000,
    );
    let entry = Entry {
        bytes: transaction.bytes().to_vec(),
    };
    assert_eq!(
        handle.post_transactions_blocking(vec![entry]),
        Err(NodeError::PoolDisabled)
    );
    assert_eq!(
        handle.collate_blocking(true, Vec::new()),
        Err(NodeError::PoolDisabled)
    );
    node.stop().expect("a clean stop");
}

#[test]
fn the_pool_admits_collates_loses_what_a_block_forged_and_gets_it_back_on_removal() {
    let fixture = Fixture::new("real-pool");
    let net = &fixture.net;
    let pool = Pool::open(
        Options::defaults(&fixture.scratch.dir.join("node"), 2),
        None,
    )
    .expect("a pool");
    let mut parts = fixture.parts();
    parts.pool = Some(Box::new(pool));
    let node = fixture.spawn_with(parts, BlockProcessor);
    let handle = node.handle();

    let mut mirror = net.genesis_state();
    let transaction = net.transfer(&mirror, 0, net.others[1].address, 1_000);
    let entry = Entry {
        bytes: transaction.bytes().to_vec(),
    };
    let posted = handle
        .post_transactions_blocking(vec![entry])
        .expect("a post");
    assert_eq!(posted.accepted, [transaction.id()]);
    assert!(posted.refused.is_empty(), "{:?}", posted.refused);
    assert_eq!(
        handle
            .collate_blocking(true, Vec::new())
            .expect("a collation"),
        vec![transaction.bytes().to_vec()]
    );
    assert_eq!(
        handle
            .collate_blocking(false, Vec::new())
            .expect("the held ones"),
        vec![transaction.bytes().to_vec()]
    );
    assert!(
        handle
            .collate_blocking(true, vec![transaction.id().0])
            .expect("a collation")
            .is_empty()
    );

    // The block that forges it takes it out of the pool.
    let bytes = net.forge(
        &mirror,
        std::slice::from_ref(&transaction),
        &Knobs::default(),
    );
    net.process(&mut mirror, bytes.clone(), u32::MAX)
        .expect("a valid block");
    feed(&handle, &[bytes]);
    wait_height(&handle, 2);
    assert!(
        handle
            .collate_blocking(true, Vec::new())
            .expect("a collation")
            .is_empty()
    );

    // Removing the block puts the transaction back, in the pool and so in a candidate.
    assert_eq!(handle.remove_blocks_blocking(1), Ok(1));
    assert_eq!(
        handle
            .collate_blocking(true, Vec::new())
            .expect("a collation"),
        vec![transaction.bytes().to_vec()]
    );
    node.stop().expect("a clean stop");
}

#[test]
fn the_round_orders_the_view_answers_are_the_forging_orders() {
    let fixture = Fixture::with_net("orders", Net::new(7, 4, Limits::default()));
    let (blocks, states) = fixture.chain(8);
    let node = fixture.spawn();
    let handle = node.handle();
    feed(&handle, &blocks);
    wait_height(&handle, 9);
    let state = &states[8];
    let round = state.round();
    let order = handle
        .round_validators(round.number())
        .expect("the current round");
    assert_eq!(order.len(), 7);
    let committed = handle.committed();
    assert_eq!(committed.round_order(round.number()), Some(order.clone()));
    // The entry at slot mod seats is the producer of the slot, as the state says.
    for slot in 0..30_u64 {
        let seats = u64::try_from(order.len()).expect("a small count");
        let index = usize::try_from(slot % seats).expect("an index");
        assert_eq!(
            Some(&order[index]),
            round.scheduled(slot).map(|a| a.as_bytes()),
            "slot {slot}"
        );
    }
    assert_eq!(
        handle.round_validators(9_999),
        Err(NodeError::UnknownRound(9_999))
    );
    node.stop().expect("a clean stop");
}

#[test]
fn a_post_waiting_for_the_thread_gets_its_turn_after_the_running_job() {
    let fixture = Fixture::new("pool-turn");
    let (blocks, _states) = fixture.chain(3);
    let gate = Gated::new();
    let log = Arc::new(Mutex::new(PoolLog::default()));
    let mut parts = fixture.parts();
    parts.pool = Some(Box::new(RecordingPool(Arc::clone(&log))));
    let node = fixture.spawn_with(parts, Shared(Arc::clone(&gate)));
    let handle = node.handle();

    // The first block is a job that waits in the processor; two more are queued behind it.
    feed(&handle, &blocks[..1]);
    wait_until("the first job", || gate.entered.load(Ordering::SeqCst) == 1);
    feed(&handle, &blocks[1..]);
    // Polling the post once hands it to the thread's inbox; the thread cannot answer it yet.
    let entry = Entry {
        bytes: fixture
            .net
            .transfer(
                &fixture.net.genesis_state(),
                0,
                fixture.net.others[1].address,
                1,
            )
            .bytes()
            .to_vec(),
    };
    let mut post = pin!(handle.post_transactions(vec![entry]));
    let mut context = Context::from_waker(Waker::noop());
    assert!(post.as_mut().poll(&mut context).is_pending());

    gate.open();
    wait_until("the post", || post.as_mut().poll(&mut context).is_ready());
    wait_height(&handle, 4);
    // The pool call ran between the first job (tip at height 2) and the job of the other two:
    // the rules it was given are those of the block at height 3.
    assert_eq!(log.lock().unwrap().posted_at, [3]);
    node.stop().expect("a clean stop");
}

#[test]
fn the_shared_validator_set_follows_a_block_that_changed_a_validator_and_its_removal() {
    let fixture = Fixture::new("validator-change");
    let net = &fixture.net;
    // A validator replaces its node key: a block that touches a validator record.
    let mut mirror = net.genesis_state();
    let validator = &net.validators[0];
    let new_node_key = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let update = net.signed(&mirror, &validator.account, &|b| {
        b.validator_update(
            KeyRole::Node,
            b.prove(KeyRole::Node, &new_node_key).expect("a proof"),
        )
        .expect("an update")
    });
    let first = net.forge(&mirror, &[update], &Knobs::default());
    net.process(&mut mirror, first.clone(), u32::MAX)
        .expect("a valid block");
    let after_update = mirror.clone();
    let rest = net.grow(&mut mirror, 2);

    let node = fixture.spawn();
    let handle = node.handle();
    feed(&handle, &[first]);
    wait_height(&handle, 2);
    assert_eq!(
        *handle.committed().validators,
        *after_update.ledger().validators(),
        "the set changed with the block"
    );
    assert_ne!(
        *handle.committed().validators,
        *net.genesis_state().ledger().validators()
    );
    feed(&handle, &rest);
    wait_height(&handle, 4);
    assert_eq!(
        *handle.committed().validators,
        *mirror.ledger().validators()
    );
    // Removing the three blocks brings the genesis set back.
    assert_eq!(handle.remove_blocks_blocking(3), Ok(3));
    assert_eq!(
        *handle.committed().validators,
        *net.genesis_state().ledger().validators()
    );
    node.stop().expect("a clean stop");
}

#[test]
fn the_candidates_of_the_next_block_are_built_ahead_for_a_linked_forger_and_kept_until_the_pool_changes()
 {
    let fixture = Fixture::new("prebuild");
    let (blocks, _) = fixture.chain(3);
    let log = Arc::new(Mutex::new(PoolLog::default()));
    let mut parts = fixture.parts();
    parts.pool = Some(Box::new(RecordingPool(Arc::clone(&log))));
    let node = fixture.spawn_with(parts, BlockProcessor);
    let handle = node.handle();
    let collated = || log.lock().unwrap().collated.clone();

    // No forger linked: nothing is built at a commit; the first request builds the list and the
    // second is served from it.
    feed(&handle, &blocks[..1]);
    wait_height(&handle, 2);
    assert_eq!(handle.collate_blocking(true, Vec::new()), Ok(vec![vec![0]]));
    assert_eq!(collated(), [0]);
    assert_eq!(handle.collate_blocking(true, Vec::new()), Ok(vec![vec![0]]));
    assert_eq!(collated(), [0]);

    // A request that excludes something is never served from the list, and does not replace it.
    assert_eq!(
        handle.collate_blocking(true, vec![[7; 32]]),
        Ok(vec![vec![1]])
    );
    assert_eq!(collated(), [0, 1]);
    assert_eq!(handle.collate_blocking(true, Vec::new()), Ok(vec![vec![0]]));
    assert_eq!(collated(), [0, 1]);

    // A post that the pool admitted changes the pool: the list is built again, once.
    let posted = handle.post_transactions_blocking(vec![Entry { bytes: vec![1] }]);
    assert_eq!(posted.map(|batch| batch.accepted.len()), Ok(1));
    assert_eq!(handle.collate_blocking(true, Vec::new()), Ok(vec![vec![0]]));
    assert_eq!(collated(), [0, 1, 0]);
    assert_eq!(handle.collate_blocking(true, Vec::new()), Ok(vec![vec![0]]));
    assert_eq!(collated(), [0, 1, 0]);

    // With a forger linked, the commit of a block builds the list for the next one before anyone
    // asks; the held transactions are not a validated list and leave it alone.
    handle.set_forger_linked(true);
    feed(&handle, &blocks[1..2]);
    wait_height(&handle, 3);
    assert_eq!(handle.collate_blocking(false, Vec::new()), Ok(Vec::new()));
    assert_eq!(collated(), [0, 1, 0, 0]);
    assert_eq!(handle.collate_blocking(true, Vec::new()), Ok(vec![vec![0]]));
    assert_eq!(collated(), [0, 1, 0, 0]);
    node.stop().expect("a clean stop");
}

#[test]
fn the_pool_reads_the_online_record_the_process_shares() {
    let fixture = Fixture::new("online");
    let log = Arc::new(Mutex::new(PoolLog::default()));
    let online = Arc::new(Mutex::new(heartwood_pool::ValidatorVersions::new()));
    let mut parts = fixture.parts();
    parts.pool = Some(Box::new(RecordingPool(Arc::clone(&log))));
    parts.online = Arc::clone(&online);
    let node = fixture.spawn_with(parts, BlockProcessor);
    let handle = node.handle();
    let entry = || Entry { bytes: vec![1] };
    assert!(handle.post_transactions_blocking(vec![entry()]).is_ok());
    // An attestation arrives on another thread: the next post sees the validator online.
    online.lock().unwrap().set([5; 32], 1, "4.3.1".to_owned());
    assert!(handle.post_transactions_blocking(vec![entry()]).is_ok());
    assert_eq!(
        log.lock().unwrap().online_seen,
        [None, Some("4.3.1".to_owned())]
    );
    node.stop().expect("a clean stop");
}
#[test]
fn a_batch_reaches_the_pool_with_the_source_it_was_posted_from() {
    let fixture = Fixture::new("sources");
    let log = Arc::new(Mutex::new(PoolLog::default()));
    let mut parts = fixture.parts();
    parts.pool = Some(Box::new(RecordingPool(Arc::clone(&log))));
    let node = fixture.spawn_with(parts, BlockProcessor);
    let handle = node.handle();
    let entry = || Entry { bytes: vec![1] };
    let peer = Source::Peer(std::net::IpAddr::from([192, 0, 2, 7]));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    runtime
        .block_on(handle.post_transactions_from(peer, vec![entry()]))
        .expect("a post");
    runtime
        .block_on(handle.post_transactions(vec![entry()]))
        .expect("a post");
    assert!(handle.post_transactions_blocking(vec![entry()]).is_ok());
    assert_eq!(
        log.lock().unwrap().sources,
        [peer, Source::Local, Source::Local]
    );
    node.stop().expect("a clean stop");
}

#[test]
fn the_online_record_forgets_an_announcement_five_rounds_after_its_round_at_a_round_start() {
    let fixture = Fixture::new("online-expiry");
    let (blocks, states) = fixture.chain(24);
    let online = Arc::new(Mutex::new(heartwood_pool::ValidatorVersions::new()));
    let mut parts = fixture.parts();
    parts.online = Arc::clone(&online);
    let node = fixture.spawn_with(parts, BlockProcessor);
    let handle = node.handle();
    // A forger announced in round 1 and stopped; another announced in round 2.
    online.lock().unwrap().set([5; 32], 1, "4.3.1".to_owned());
    online.lock().unwrap().set([6; 32], 2, "4.3.1".to_owned());
    // The tip of the last block of round 6 still holds both (1 + 5 >= 6).
    let last_of = |round: u32| {
        (0..states.len())
            .rev()
            .find(|&at| states[at].round().number() == round)
            .expect("the chain reaches the round")
    };
    let six = last_of(6);
    feed(&handle, &blocks[..six]);
    wait_height(&handle, states[six].tip().height);
    assert_eq!(handle.committed().round.number(), 6);
    assert!(online.lock().unwrap().version(&[5; 32]).is_some());
    assert!(online.lock().unwrap().version(&[6; 32]).is_some());
    // The block that starts round 7 forgets the announcement of round 1 and keeps that of round 2.
    feed(&handle, &blocks[six..six + 1]);
    wait_height(&handle, states[six + 1].tip().height);
    assert_eq!(handle.committed().round.number(), 7);
    assert_eq!(online.lock().unwrap().version(&[5; 32]), None);
    assert!(online.lock().unwrap().version(&[6; 32]).is_some());
    node.stop().expect("a clean stop");
}

#[test]
fn the_online_record_learns_the_seats_at_the_start_and_at_each_commit() {
    use heartwood_transactions::pool_query::OnlineValidators;
    let fixture = Fixture::new("online-seats");
    let (blocks, states) = fixture.chain(24);
    let online = Arc::new(Mutex::new(heartwood_pool::ValidatorVersions::new()));
    let mut parts = fixture.parts();
    parts.online = Arc::clone(&online);
    let node = fixture.spawn_with(parts, BlockProcessor);
    let handle = node.handle();
    let outsider = [250; 32];
    // At the start the record holds the seats of the state's round and of the round after it.
    let committed = handle.committed();
    let seats = committed.seated_now_or_next();
    assert!(!seats.is_empty());
    assert!(!seats.contains(&outsider));
    for account in committed.round.seated() {
        assert!(seats.contains(account.as_bytes()));
    }
    {
        let record = online.lock().unwrap();
        assert!(seats.iter().all(|seat| record.expects_online(seat)));
        assert!(!record.expects_online(&outsider));
    }
    // Cleared by hand, the next commit tells it again: after a round-crossing commit it holds the
    // seats of the new view.
    online
        .lock()
        .unwrap()
        .set_seated(std::collections::BTreeSet::new());
    let last_of = |round: u32| {
        (0..states.len())
            .rev()
            .find(|&at| states[at].round().number() == round)
            .expect("the chain reaches the round")
    };
    let six = last_of(6);
    feed(&handle, &blocks[..six + 1]);
    wait_height(&handle, states[six + 1].tip().height);
    let committed = handle.committed();
    assert_eq!(committed.round.number(), 7);
    let seats = committed.seated_now_or_next();
    let record = online.lock().unwrap();
    assert!(seats.iter().all(|seat| record.expects_online(seat)));
    assert!(!record.expects_online(&outsider));
    drop(record);
    node.stop().expect("a clean stop");
}

#[test]
fn vote_admission_follows_the_producer_on_the_committed_branch() {
    use heartwood_transactions::pool_query::OnlineValidators;

    let fixture = Fixture::with_net("vote-branch", Net::new(20, 2, Limits::default()));
    let net = &fixture.net;
    let state = net.genesis_state();
    let mut parts = fixture.parts();
    let online = Arc::clone(&parts.online);
    let pool = Pool::open(
        Options::defaults(&fixture.scratch.dir.join("node"), 2),
        None,
    )
    .expect("a pool");
    parts.pool = Some(Box::new(pool));
    let node = fixture.spawn_with(parts, BlockProcessor);
    let handle = node.handle();

    // A vote for all twenty seats. Only the first lacks an attestation.
    let target = net.validators[0].account.address;
    let names: Vec<_> = (0..20).map(common::validator_name).collect();
    let entries: Vec<_> = names.iter().map(|n| (n.as_str(), 500)).collect();
    let vote =
        |voter: usize| net.signed(&state, &net.others[voter], &|b| b.vote(&entries).unwrap());
    let post = |bytes: &[u8]| {
        handle
            .post_transactions_blocking(vec![Entry {
                bytes: bytes.to_vec(),
            }])
            .unwrap()
    };
    let offline = || {
        let view = handle.committed();
        let record = view.validators.get(&target).unwrap();
        let online = online.lock().unwrap();
        assert!(online.expects_online(target.as_bytes()));
        assert!(!online.is_online(target.as_bytes()));
        online.vote_offline_at(view.tip.id.as_bytes(), record)
    };
    for other in &net.validators[1..] {
        online
            .lock()
            .unwrap()
            .set(*other.account.address.as_bytes(), 1, "0.1.0".into());
    }
    let first = vote(0);
    assert_eq!(offline(), Some(true));
    let refused = post(first.bytes());
    assert!(refused.accepted.is_empty());
    assert_eq!(refused.refused[0].refusal.reason, "validator_offline");

    let slot = net.slot_of_validator(&state, &target);
    let block = net.forge(
        &state,
        &[],
        &Knobs {
            slot: Some(slot),
            ..Knobs::default()
        },
    );
    feed(&handle, &[block]);
    wait_height(&handle, 2);
    let produced = handle.committed();
    assert_eq!(offline(), Some(false));
    assert_eq!(post(first.bytes()).accepted, [first.id()]);

    // Undo the only production credit. A different sender makes a fresh admission attempt.
    assert_eq!(handle.remove_blocks_blocking(1), Ok(1));
    assert_eq!(offline(), Some(true));
    let second = vote(1);
    assert_eq!(
        post(second.bytes()).refused[0].refusal.reason,
        "validator_offline"
    );

    // Another producer's valid block can include that refused vote at the same height.
    let slot = net.slot_of_validator(&state, &net.validators[1].account.address);
    let replacement = net.forge(
        &state,
        &[second],
        &Knobs {
            slot: Some(slot),
            ..Knobs::default()
        },
    );
    feed(&handle, &[replacement]);
    wait_height(&handle, 2);
    assert_eq!(offline(), Some(true));
    let old = produced.validators.get(&target).unwrap();
    assert_eq!(
        online
            .lock()
            .unwrap()
            .vote_offline_at(produced.tip.id.as_bytes(), old),
        None
    );
    node.stop().unwrap();
}

#[test]
fn vote_evidence_beyond_the_block_cache_survives_restart_and_expires_by_tip_round() {
    use heartwood_transactions::pool_query::OnlineValidators;

    let fixture = Fixture::with_net("vote-history", Net::new(53, 2, Limits::default()));
    let net = &fixture.net;
    let mut state = net.genesis_state();
    let target = *state.round().scheduled(1).unwrap();
    let mut blocks = Vec::new();
    // The target produces block 2 and misses every subsequent assignment.
    for slot in 1..=200 {
        if slot > 1 && state.round().scheduled(slot) == Some(&target) {
            continue;
        }
        let bytes = net.forge(
            &state,
            &[],
            &Knobs {
                slot: Some(slot),
                ..Knobs::default()
            },
        );
        net.process(&mut state, bytes.clone(), common::LATE)
            .unwrap();
        blocks.push(bytes);
        if state.height() == 160 {
            break;
        }
    }
    let opener = blocks.pop().unwrap();
    assert_eq!(state.height(), 160);
    let start = || {
        let parts = fixture.parts();
        let online = Arc::clone(&parts.online);
        (fixture.spawn_with(parts, BlockProcessor), online)
    };
    let (node, online) = start();
    feed(&node.handle(), &blocks);
    wait_height(&node.handle(), 159);
    let view = node.handle().committed();
    assert!(view.last_blocks.iter().all(|b| b.block.height > 2));
    let record = view.validators.get(&target).unwrap();
    let id = view.tip.id.as_bytes();
    assert_eq!(
        online.lock().unwrap().vote_offline_at(id, record),
        Some(false)
    );
    node.stop().unwrap();

    // In height rounds the state already schedules round 4 at block 159. Only block 160
    // advances the tip to round 4, when block 2 is three rounds old.
    let (node, online) = start();
    assert_eq!(node.restore_path(), RestorePath::FromRecords);
    let handle = node.handle();
    assert_eq!(handle.committed().tip, view.tip);
    assert_eq!(
        online.lock().unwrap().vote_offline_at(id, record),
        Some(false)
    );
    feed(&handle, &[opener]);
    wait_height(&handle, 160);
    let next = handle.committed();
    assert_eq!(
        online.lock().unwrap().vote_offline_at(
            next.tip.id.as_bytes(),
            next.validators.get(&target).unwrap()
        ),
        Some(true)
    );
    assert_eq!(handle.remove_blocks_blocking(1), Ok(1));
    assert_eq!(
        online.lock().unwrap().vote_offline_at(id, record),
        Some(false)
    );
    node.stop().unwrap();
}

// ---- fix round: well-formed blocks only ----

#[test]
fn a_refusal_in_a_job_does_not_drop_the_blocks_after_it() {
    let fixture = Fixture::new("tail");
    let (blocks, _states) = fixture.chain(2);
    let gate = Gated::new();
    let node = fixture.spawn_with(fixture.parts(), Shared(Arc::clone(&gate)));
    let handle = node.handle();
    // Job 1 is block 2, held at the gate; job 2 is [block 2 again, block 3].
    feed(&handle, &blocks[..1]);
    wait_until("job 1", || gate.entered.load(Ordering::SeqCst) == 1);
    feed(&handle, &[blocks[0].clone(), blocks[1].clone()]);
    gate.open();
    wait_until("the refusal of the repeated block", || {
        fixture.refusals.0.lock().unwrap().len() == 1
    });
    // The valid block 3 was queued behind the repeated one and is judged all the same.
    wait_height(&handle, 3);
    node.stop().unwrap();
}

#[test]
fn removing_more_blocks_than_the_view_holds_refills_it_from_the_store() {
    let fixture = Fixture::new("view");
    let (blocks, _states) = fixture.chain(106);
    let node = fixture.spawn();
    let handle = node.handle();
    for chunk in blocks.chunks(20) {
        feed(&handle, chunk);
        let want = handle.status().unwrap().height;
        let _ = want;
    }
    wait_height(&handle, 107);
    assert_eq!(handle.remove_blocks_blocking(100), Ok(100));
    let committed = handle.committed();
    assert_eq!(committed.tip.height, 7);
    assert_eq!(
        committed.last_blocks.last().map(|b| b.block.height),
        Some(7),
        "the view holds {} blocks and none is the tip",
        committed.last_blocks.len()
    );
    node.stop().unwrap();
}

#[test]
fn the_real_pool_leaves_the_state_as_it_found_it() {
    let fixture = Fixture::new("pool-chain");
    let net = &fixture.net;
    let pool = Pool::open(
        Options::defaults(&fixture.scratch.dir.join("node"), 2),
        None,
    )
    .unwrap();
    let mut parts = fixture.parts();
    parts.pool = Some(Box::new(pool));
    let node = fixture.spawn_with(parts, BlockProcessor);
    let handle = node.handle();

    let mut m1 = net.genesis_state();
    let tx1 = net.transfer(&m1, 0, net.others[1].address, 1_000);
    let mut m2 = m1.clone();
    let b1 = net.forge(&m2, std::slice::from_ref(&tx1), &Knobs::default());
    net.process(&mut m2, b1, u32::MAX).unwrap();
    let tx2 = net.transfer(&m2, 0, net.others[2].address, 500);
    let tx3 = net.transfer(&m1, 3, net.others[2].address, 7);
    for tx in [&tx1, &tx2, &tx3] {
        let posted = handle
            .post_transactions_blocking(vec![Entry {
                bytes: tx.bytes().to_vec(),
            }])
            .unwrap();
        assert_eq!(posted.accepted, [tx.id()], "{:?}", posted.refused);
        let _ = handle.collate_blocking(true, Vec::new()).unwrap();
    }
    let candidates = handle.collate_blocking(true, Vec::new()).unwrap();
    assert_eq!(candidates.len(), 3);
    let bytes = net.forge(&m1, &[tx1, tx2, tx3], &Knobs::default());
    net.process(&mut m1, bytes.clone(), u32::MAX).unwrap();
    feed(&handle, &[bytes]);
    wait_height(&handle, 2);
    node.stop().unwrap();
    let mut store = fixture.scratch.open();
    let restored = restore(&mut store, &**net, &net.pinned, &net.genesis.bytes).unwrap();
    assert_eq!(restored.state, m1);
}

#[test]
fn the_pool_can_be_read_by_arrival_by_id_and_by_sender_and_a_forged_block_empties_it() {
    let fixture = Fixture::new("pool-reads");
    let net = &fixture.net;
    let pool = Pool::open(
        Options::defaults(&fixture.scratch.dir.join("node"), 2),
        None,
    )
    .unwrap();
    let mut parts = fixture.parts();
    parts.pool = Some(Box::new(pool));
    let node = fixture.spawn_with(parts, BlockProcessor);
    let handle = node.handle();
    assert_eq!(handle.pool_by_arrival_blocking(0, 10), Ok(Vec::new()));
    assert_eq!(handle.pool_highest_nonce_blocking([7; 32]), Ok(None));

    let mut m1 = net.genesis_state();
    let tx1 = net.transfer(&m1, 0, net.others[1].address, 1_000);
    let mut m2 = m1.clone();
    let b1 = net.forge(&m2, std::slice::from_ref(&tx1), &Knobs::default());
    net.process(&mut m2, b1, u32::MAX).unwrap();
    let tx2 = net.transfer(&m2, 0, net.others[2].address, 500);
    let tx3 = net.transfer(&m1, 3, net.others[2].address, 7);
    for tx in [&tx1, &tx2, &tx3] {
        let posted = handle
            .post_transactions_blocking(vec![Entry {
                bytes: tx.bytes().to_vec(),
            }])
            .unwrap();
        assert_eq!(posted.accepted, [tx.id()], "{:?}", posted.refused);
    }
    let ids = [tx1.id().0, tx2.id().0, tx3.id().0];
    assert_eq!(handle.pool_by_arrival_blocking(0, 10), Ok(ids.to_vec()));
    assert_eq!(handle.pool_by_arrival_blocking(1, 1), Ok(vec![ids[1]]));
    assert_eq!(handle.pool_by_arrival_blocking(3, 10), Ok(Vec::new()));
    // One call never reads more than the page bound, whatever is asked.
    assert_eq!(
        handle
            .pool_by_arrival_blocking(0, usize::MAX)
            .map(|ids| ids.len()),
        Ok(3)
    );
    assert_eq!(
        handle.pool_transaction_blocking(ids[1]),
        Ok(Some(tx2.bytes().to_vec()))
    );
    assert_eq!(handle.pool_transaction_blocking([0xAB; 32]), Ok(None));
    // The first sender has two transactions held, the nonces after its genesis nonce.
    let nonce_of = |state: &heartwood_state::State, index: usize| {
        state
            .ledger()
            .account(&net.others[index].address)
            .map_or(0, |account| account.nonce())
    };
    let genesis = net.genesis_state();
    assert_eq!(
        handle.pool_highest_nonce_blocking(*net.others[0].address.as_bytes()),
        Ok(Some(nonce_of(&genesis, 0) + 2))
    );
    assert_eq!(
        handle.pool_highest_nonce_blocking(*net.others[3].address.as_bytes()),
        Ok(Some(nonce_of(&genesis, 3) + 1))
    );
    assert_eq!(
        handle.pool_highest_nonce_blocking(*net.others[1].address.as_bytes()),
        Ok(None)
    );
    // A read changes nothing: the pool still collates the same candidates.
    assert_eq!(handle.collate_blocking(false, Vec::new()).unwrap().len(), 3);

    // The block that forges the three takes them out of the pool.
    let bytes = net.forge(&m1, &[tx1, tx2, tx3], &Knobs::default());
    net.process(&mut m1, bytes.clone(), u32::MAX).unwrap();
    feed(&handle, &[bytes]);
    wait_height(&handle, 2);
    assert_eq!(handle.pool_by_arrival_blocking(0, 10), Ok(Vec::new()));
    assert_eq!(handle.pool_transaction_blocking(ids[0]), Ok(None));
    node.stop().unwrap();
}

#[test]
fn a_node_without_a_pool_answers_the_pool_reads_that_the_pool_is_disabled() {
    let fixture = Fixture::new("no-pool-reads");
    let node = fixture.spawn();
    let handle = node.handle();
    assert_eq!(
        handle.pool_by_arrival_blocking(0, 1),
        Err(NodeError::PoolDisabled)
    );
    assert_eq!(
        handle.pool_transaction_blocking([1; 32]),
        Err(NodeError::PoolDisabled)
    );
    assert_eq!(
        handle.pool_highest_nonce_blocking([1; 32]),
        Err(NodeError::PoolDisabled)
    );
    node.stop().unwrap();
}

#[test]
fn the_blocks_behind_a_block_of_a_later_slot_are_held_with_it() {
    let fixture = Fixture::new("later-tail");
    let mut mirror = fixture.net.genesis_state();
    let mut forged = Vec::new();
    for skip in [0, 5, 0] {
        let bytes = fixture.net.forge(
            &mirror,
            &[],
            &Knobs {
                skip,
                ..Knobs::default()
            },
        );
        fixture
            .net
            .process(&mut mirror, bytes.clone(), u32::MAX)
            .expect("a valid block");
        forged.push(bytes);
    }
    // The clock is at the first slot: block 2 is due, blocks 3 and 4 are not.
    fixture.clock.set(8_000);
    let gate = Gated::new();
    let node = fixture.spawn_with(fixture.parts(), Shared(Arc::clone(&gate)));
    let handle = node.handle();
    feed(&handle, &forged[..1]);
    wait_until("job 1", || gate.entered.load(Ordering::SeqCst) == 1);
    // Blocks 3 and 4 wait in one job: both name slots to come.
    feed(&handle, &forged[1..]);
    gate.open();
    wait_until("both blocks to be held", || {
        handle.queue_status().borrow().held == 2
    });
    assert_eq!(handle.status().expect("a status").height, 2);
    assert!(
        fixture.refusals.0.lock().unwrap().is_empty(),
        "nobody is blamed for slots to come"
    );
    fixture.clock.set(LATE_MS);
    handle.wake();
    wait_height(&handle, 4);
    assert_eq!(handle.status().expect("a status").id, mirror.tip().id);
    node.stop().expect("a clean stop");
}

#[test]
fn a_removal_stops_at_the_byte_budget_of_the_transactions_it_keeps_for_the_pool() {
    let fixture = Fixture::new("budget");
    let (blocks, states) = fixture.chain(4);
    let mut parts = fixture.parts();
    // One byte: the first block taken back is always taken, the second would pass the budget.
    parts.readd_bytes = 1;
    let node = fixture.spawn_with(parts, BlockProcessor);
    let handle = node.handle();
    feed(&handle, &blocks);
    wait_height(&handle, 5);
    let refused = handle.remove_blocks_blocking(3).unwrap_err();
    let NodeError::Revert(RevertRefusal::Partial {
        count,
        removed,
        why,
    }) = refused
    else {
        panic!("a partial removal, not {refused:?}");
    };
    assert_eq!((count, removed), (3, 1));
    assert!(why.contains("would pass the budget"), "{why}");
    // The block it took back is gone from the view and the state; the rest stands.
    let committed = handle.committed();
    assert_eq!(committed.tip, *states[3].tip());
    assert_eq!(
        committed.last_blocks.last().map(|b| b.block.height),
        Some(4)
    );
    // A second call takes one more, so a caller that asks again gets there.
    assert_eq!(handle.remove_blocks_blocking(1), Ok(1));
    assert_eq!(handle.status().unwrap().height, 3);
    node.stop().unwrap();
}

#[test]
fn the_sink_hears_of_each_applied_block_in_order_after_the_view_shows_it() {
    use std::sync::OnceLock;

    #[derive(Default)]
    struct Matches {
        heard: Mutex<Vec<(heartwood_crypto::blocks::BlockId, u32)>>,
        node: OnceLock<NodeHandle>,
    }
    impl BlockSink for Matches {
        fn refused(&self, _refused: Refused<'_>) {}

        fn matched(&self, id: &heartwood_crypto::blocks::BlockId) {
            let tip = self.node.get().unwrap().status().unwrap().height;
            self.heard.lock().unwrap().push((*id, tip));
        }
    }

    let fixture = Fixture::new("matched");
    let (blocks, states) = fixture.chain(5);
    let matches = Arc::new(Matches::default());
    let mut parts = fixture.parts();
    parts.sink = matches.clone();
    let node = fixture.spawn_with(parts, BlockProcessor);
    let handle = node.handle();
    let _ = matches.node.set(handle.clone());
    feed(&handle, &blocks);
    wait_height(&handle, 6);
    wait_until("the sink hears of every block", || {
        matches.heard.lock().unwrap().len() == 5
    });
    let heard = matches.heard.lock().unwrap().clone();
    let ids: Vec<_> = heard.iter().map(|(id, _)| *id).collect();
    let want: Vec<_> = states[1..].iter().map(|s| s.tip().id).collect();
    assert_eq!(ids, want, "one call per applied block, in order");
    for (n, (_, tip)) in heard.iter().enumerate() {
        assert!(
            *tip >= u32::try_from(n).unwrap() + 2,
            "the view shows block {} before the sink hears of it",
            n + 2
        );
    }
    node.stop().unwrap();
}

#[test]
fn the_newest_blocks_read_back_from_the_store_come_in_windows_and_stop_at_the_bounds() {
    use heartwood_blockchain::committed::{LAST_BLOCKS, recent_blocks};

    let fixture = Fixture::new("recent");
    let (blocks, _states) = fixture.chain(LAST_BLOCKS + 6);
    let node = fixture.spawn();
    let handle = node.handle();
    for chunk in blocks.chunks(20) {
        feed(&handle, chunk);
    }
    let tip = u32::try_from(blocks.len()).unwrap() + 1;
    wait_height(&handle, tip);
    node.stop().unwrap();
    let store = fixture.scratch.open();
    let heights = |tip: u32| -> Vec<u32> {
        recent_blocks(store.database(), tip)
            .expect("blocks")
            .iter()
            .map(|b| b.block.height)
            .collect()
    };
    // More than the four blocks a read takes, fewer than the view keeps: all of them, oldest first.
    assert_eq!(heights(10), (1..=10).collect::<Vec<u32>>());
    // A tip past the view's count: the newest 100, the tip last.
    let newest = heights(tip);
    assert_eq!(newest.len(), LAST_BLOCKS);
    assert_eq!(newest.last(), Some(&tip));
    assert_eq!(
        newest.first(),
        Some(&(tip - u32::try_from(LAST_BLOCKS).unwrap() + 1))
    );
    assert!(newest.windows(2).all(|pair| pair[1] == pair[0] + 1));
}

#[test]
fn the_queue_status_shows_a_running_job_from_the_moment_it_is_taken_to_the_end_of_its_commit() {
    let fixture = Fixture::new("running");
    let (blocks, _states) = fixture.chain(2);
    let gate = Gated::new();
    let node = fixture.spawn_with(fixture.parts(), Shared(Arc::clone(&gate)));
    let handle = node.handle();
    let queue = handle.queue_status();
    assert!(!queue.borrow().running);

    feed(&handle, &blocks[..1]);
    wait_until("the job", || gate.entered.load(Ordering::SeqCst) == 1);
    {
        // The job is taken and being judged: nothing is queued, and the node is not idle.
        let seen = *queue.borrow();
        assert_eq!((seen.queued, seen.running), (0, true));
    }
    gate.open();
    wait_height(&handle, 2);
    // The view shows the block before the job is reported as finished, and then it is.
    wait_until("the job ends", || {
        let seen = *queue.borrow();
        !seen.running && seen.queued == 0
    });
    assert_eq!(handle.status().unwrap().height, 2);
    node.stop().unwrap();
}
