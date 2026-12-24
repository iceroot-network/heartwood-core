//! The take-in of a second block of a slot (docs/finality.md section 7, Demotion): the rows 0 to 7
//! that the node's block at the same height on the same parent settles are judged before a copy of
//! the state is taken back to the parent, and give the verdict the copy gives.
//!
//! The chain is the lifted chain by slot of the demotion tests, with finality enforced (four
//! seats, eight-second slots), its blocks made by the production builders and signed with valid
//! keys. The second blocks here are those blocks with header fields or witness bytes changed after
//! they were built, or a genuine double sign. Each is handed to two nodes: one whose processor
//! judges before the copy, as the node does, and one whose processor leaves every judgement to
//! the copy, as the node did before. The processor records the height of every state it is run
//! on: one below the tip is a copy.

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::lifted::{Rules, forge, forge_with, milestones, prefix};
use common::{LATE, Net, Scratch};
use heartwood_blockchain::processor::Twin;
use heartwood_blockchain::sink::{BlockSink, Refused};
use heartwood_blockchain::{
    BAD_BLOCK_SIGNATURE, BlockProcess, BlockProcessor, IncomingBlock, Node, NodeConfig, NodeParts,
    ProcessContext, ProcessError, Processed, QueueLimits, Verdict,
};
use heartwood_crypto::blocks::{BlockHeader, HEADER_V1_LEN, decode_block, encode_header};
use heartwood_kernel::ManualClock;
use heartwood_state::State;

/// The node's clock, in milliseconds: long after every slot of the tests.
const NOW_MS: i64 = 10_000_000;

/// The height of the node's tip when the second blocks arrive.
const TIP: u32 = 6;

/// The real processor; `early` says whether it judges before the copy. Every state it processes
/// a block on has its height recorded.
struct Recording {
    early: bool,
    heights: Arc<Mutex<Vec<u32>>>,
}

impl BlockProcess for Recording {
    fn process(
        &self,
        state: &mut State,
        ctx: &ProcessContext<'_>,
        block: &IncomingBlock,
    ) -> Result<Processed, ProcessError> {
        self.heights.lock().unwrap().push(state.height());
        BlockProcessor.process(state, ctx, block)
    }

    fn refusal_before_copy(
        &self,
        ctx: &ProcessContext<'_>,
        block: &IncomingBlock,
        twin: &Twin<'_>,
    ) -> Option<ProcessError> {
        match self.early {
            true => BlockProcessor.refusal_before_copy(ctx, block, twin),
            false => None,
        }
    }
}

/// A refusal as the sink hears it.
type Heard = (Vec<u8>, Verdict, Option<&'static str>);

#[derive(Default)]
struct Refusals(Mutex<Vec<Heard>>);

impl BlockSink for Refusals {
    fn refused(&self, refused: Refused<'_>) {
        let heard = (refused.block.bytes.clone(), refused.verdict, refused.code);
        self.0.lock().unwrap().push(heard);
    }
}

/// A node, what its sink heard and the heights of the states its processor ran on.
struct Probe {
    node: Node,
    heard: Arc<Refusals>,
    heights: Arc<Mutex<Vec<u32>>>,
    _scratch: Scratch,
}

impl Probe {
    fn new(net: &Arc<Net>, name: &str, early: bool) -> Probe {
        let scratch = Scratch::new(&format!("{name}-{early}"));
        let config = NodeConfig {
            rules: Rules(Arc::clone(net)),
            pinned: net.pinned.clone(),
            genesis_bytes: net.genesis.bytes.clone(),
            settings: scratch.settings(),
            epoch_seconds: 0,
            limits: QueueLimits::default(),
            journal_budget: 256 * 1024 * 1024,
        };
        let heard = Arc::new(Refusals::default());
        let heights = Arc::new(Mutex::new(Vec::new()));
        let mut parts = NodeParts::new(Arc::new(ManualClock::new(NOW_MS)));
        parts.sink = heard.clone();
        let processor = Recording {
            early,
            heights: Arc::clone(&heights),
        };
        let node = Node::spawn(config, parts, processor).expect("the node starts");
        Probe {
            node,
            heard,
            heights,
            _scratch: scratch,
        }
    }

    /// Hand `bytes` from a peer and wait until the node judged them; answers what the sink heard
    /// of them and how many copies of the state the processor ran on.
    fn hand(&self, bytes: &[u8]) -> (Vec<(Verdict, Option<&'static str>)>, usize) {
        let heard_before = self.heard.0.lock().unwrap().len();
        let runs_before = self.heights.lock().unwrap().len();
        let handle = self.node.handle();
        let block = IncomingBlock {
            bytes: bytes.to_vec(),
        };
        handle.handle_incoming_block(block, false).expect("queued");
        let status = handle.queue_status();
        let mut settled = false;
        for _ in 0..6_000 {
            let queue = *status.borrow();
            if queue.queued == 0 && !queue.running {
                settled = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(settled, "the node did not settle");
        let heard = self.heard.0.lock().unwrap()[heard_before..]
            .iter()
            .map(|(_, verdict, code)| (*verdict, *code))
            .collect();
        let copies = (self.heights.lock().unwrap()[runs_before..].iter())
            .filter(|height| **height < TIP)
            .count();
        (heard, copies)
    }

    fn height(&self) -> u32 {
        self.node.handle().status().expect("a status").height
    }
}

/// The lifted chain with finality enforced: the honest blocks of slots 1 to 4 (heights 2 to 5),
/// the two blocks of the producer of slot 5 on height 5 (one empty, one with a transfer), and the
/// state at height 5 with each producer's last height.
struct Chain {
    net: Arc<Net>,
    prefix: Vec<Vec<u8>>,
    first: Vec<u8>,
    second: Vec<u8>,
}

fn chain() -> Chain {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (prefix, state, last_own) = prefix(&net, 1..=4);
    let first = forge(&net, &state, 5, &last_own);
    let to = net.others[1].address;
    let transfer = net.transfer(&state, 0, to, 1_000);
    let second = forge_with(&net, &state, (5, None), &last_own, &[transfer]);
    // Both blocks are valid on height 5.
    for block in [&first, &second] {
        let mut copy = state.clone();
        net.process(&mut copy, block.clone(), LATE)
            .expect("a valid block");
    }
    Chain {
        net,
        prefix,
        first,
        second,
    }
}

impl Chain {
    /// A node on the prefix with `first` as its tip at height 6.
    fn probe(&self, name: &str, early: bool) -> Probe {
        let probe = Probe::new(&self.net, name, early);
        for block in self.prefix.iter().chain([&self.first]) {
            let (heard, _) = probe.hand(block);
            assert!(heard.is_empty(), "{heard:?}");
        }
        assert_eq!(probe.height(), TIP);
        probe
    }
}

fn header_of(bytes: &[u8]) -> BlockHeader {
    decode_block(bytes, |_, _| true, true)
        .expect("a block")
        .header
}

/// `bytes` with its header changed by `change` (and so its id); the witness and the body stay.
fn altered(bytes: &[u8], change: impl FnOnce(&mut BlockHeader)) -> Vec<u8> {
    let mut header = header_of(bytes);
    change(&mut header);
    let mut out = encode_header(&header).expect("a header");
    out.extend_from_slice(&bytes[HEADER_V1_LEN..]);
    out
}

/// The second blocks of the table, each refused, and judged before the copy: a name and the block.
fn cases(chain: &Chain) -> Vec<(&'static str, Vec<u8>)> {
    let first = &chain.first;
    let older = &chain.prefix[2];
    let mut flipped = chain.second.clone();
    flipped[HEADER_V1_LEN + 100] ^= 1;
    let mut longer = chain.second.clone();
    longer.push(0);
    vec![
        (
            "economics hash",
            altered(first, |h| h.economics_hash[0] ^= 1),
        ),
        ("reward", altered(first, |h| h.reward += 1)),
        ("a byte of the signature", flipped),
        (
            "timestamp in the slot",
            altered(first, |h| h.timestamp += 1),
        ),
        ("payload root", altered(first, |h| h.payload_root[0] ^= 1)),
        ("total fee", altered(first, |h| h.total_fee += 1)),
        (
            "transaction count",
            altered(first, |h| h.number_of_transactions += 1),
        ),
        (
            "count over the limit",
            altered(first, |h| h.number_of_transactions = 1_000_000),
        ),
        ("set hash", altered(first, |h| h.validator_set_hash[0] ^= 1)),
        (
            "previous forged at the height",
            altered(first, |h| h.max_height_previously_forged = h.height),
        ),
        (
            "previous forged lower",
            altered(first, |h| h.max_height_previously_forged = 0),
        ),
        (
            "previous forged higher",
            altered(first, |h| h.max_height_previously_forged += 1),
        ),
        ("prevoted", altered(first, |h| h.max_height_prevoted += 1)),
        ("genuine header, longer body", longer),
        (
            "an older block of the chain",
            altered(older, |h| h.economics_hash[0] ^= 1),
        ),
    ]
}

#[test]
fn a_second_block_whose_witness_does_not_verify_is_refused_without_a_copy_of_the_state() {
    let chain = chain();
    let probe = chain.probe("take-in-junk", true);
    let junk = altered(&chain.first, |h| h.economics_hash[0] ^= 1);
    let (heard, copies) = probe.hand(&junk);
    assert_eq!(
        heard,
        vec![(Verdict::InvalidBlock, Some(BAD_BLOCK_SIGNATURE))]
    );
    assert_eq!(
        copies, 0,
        "the state was copied for a block the witness refuses"
    );
    assert_eq!(probe.height(), TIP);
    probe.node.stop().expect("a clean stop");
}

#[test]
fn each_refused_second_block_gets_the_verdict_of_the_copy_without_a_copy() {
    let chain = chain();
    let early = chain.probe("take-in-early", true);
    let copied = chain.probe("take-in-copied", false);
    let mut judged = BTreeMap::new();
    for (name, bytes) in cases(&chain) {
        let (heard, copies) = early.hand(&bytes);
        let (heard_then, copies_then) = copied.hand(&bytes);
        assert_eq!(heard, heard_then, "{name}: the verdict differs");
        assert_eq!(heard.len(), 1, "{name}: {heard:?}");
        assert_eq!((copies, copies_then), (0, 1), "{name}: copies of the state");
        *judged.entry(format!("{:?}", heard[0].0)).or_insert(0) += 1;
    }
    // The table reaches both verdicts the take-in tells: invalid blocks, and bad bodies (a rule 2
    // or 3 refusal with a witness that does not verify, a genuine header over another body).
    assert!(judged.get("InvalidBlock") >= Some(&8), "{judged:?}");
    assert!(judged.get("BadBody") >= Some(&2), "{judged:?}");
    assert_eq!((early.height(), copied.height()), (TIP, TIP));
    early.node.stop().expect("a clean stop");
    copied.node.stop().expect("a clean stop");
}

#[test]
fn a_genuine_second_block_is_judged_on_the_copy_and_demotes_the_tip_as_before() {
    let chain = chain();
    let early = chain.probe("take-in-genuine-early", true);
    let copied = chain.probe("take-in-genuine-copied", false);
    let (heard, copies) = early.hand(&chain.second);
    let (heard_then, copies_then) = copied.hand(&chain.second);
    assert_eq!((heard.clone(), copies), (heard_then, copies_then));
    assert!(heard.is_empty(), "{heard:?}");
    assert_eq!(copies, 1);
    assert_eq!((early.height(), copied.height()), (TIP - 1, TIP - 1));
    early.node.stop().expect("a clean stop");
    copied.node.stop().expect("a clean stop");
}
