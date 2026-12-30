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

use common::lifted::{
    Rules, forge, forge_by, forge_keyed, forge_with, milestones, milestones_text, prefix, round_for,
};
use common::{LATE, Net, Scratch};
use heartwood_blockchain::processor::{Signer, Twin};
use heartwood_blockchain::sink::{BlockSink, Refused};
use heartwood_blockchain::{
    BAD_BLOCK_SIGNATURE, BlockProcess, BlockProcessor, IncomingBlock, Node, NodeConfig, NodeParts,
    ProcessContext, ProcessError, Processed, QueueLimits, Verdict,
};
use heartwood_crypto::blocks::{
    BLOCK_WITNESS_LEN, BlockHeader, BlockId, HEADER_V1_LEN, decode_block, encode_header,
};
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_kernel::ManualClock;
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, Amount, AnySecretKey, KeyRole};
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

    fn unsigned_before_copy(
        &self,
        ctx: &ProcessContext<'_>,
        block: &IncomingBlock,
        signer: &Signer<'_>,
    ) -> Option<ProcessError> {
        match self.early {
            true => BlockProcessor.unsigned_before_copy(ctx, block, signer),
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
        let (heard, heights) = self.hand_heights(bytes);
        (
            heard,
            heights.iter().filter(|height| **height < TIP).count(),
        )
    }

    /// As [`Probe::hand`], with the heights of every state the processor ran on: for a block that
    /// a job holds back, each is a copy of the state (one on the tip too).
    fn hand_heights(&self, bytes: &[u8]) -> (Vec<(Verdict, Option<&'static str>)>, Vec<u32>) {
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
        (heard, self.heights.lock().unwrap()[runs_before..].to_vec())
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
    chain_with(true)
}

/// [`chain`], with finality enforced or (`enforced` false) its fields lifted only.
fn chain_with(enforced: bool) -> Chain {
    chain_of(milestones(enforced))
}

/// [`chain`] under `milestones`.
fn chain_of(milestones: heartwood_crypto::Milestones) -> Chain {
    let net = Arc::new(Net::with_milestones(4, 2, milestones));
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

/// The id of the block `bytes`.
fn id_of(bytes: &[u8]) -> [u8; 32] {
    *BlockId::of_header_bytes(&bytes[..HEADER_V1_LEN]).as_bytes()
}

impl Chain {
    /// The node's block at `height` (2 to 6).
    fn at(&self, height: u32) -> &[u8] {
        match height {
            TIP => &self.first,
            _ => &self.prefix[usize::try_from(height - 2).expect("an index")],
        }
    }

    /// The tip's block put at `height` on the node's block below it, changed by `change`: its slot,
    /// producer and timestamp stay, and its witness is no longer the producer's.
    fn moved(&self, height: u32, change: impl FnOnce(&mut BlockHeader)) -> Vec<u8> {
        let parent = id_of(self.at(height - 1));
        altered(&self.first, |h| {
            h.height = height;
            h.previous_block = parent;
            change(h);
        })
    }

    /// A block of the producer of slot 5 for slot 5, signed with its key, at `height` on the
    /// node's block below it: a genuine second block of the tip's slot.
    fn genuine_at(&self, height: u32) -> Vec<u8> {
        let (_, state, last_own) = prefix(&self.net, 1..=height - 2);
        let producer = Address::from_bytes(header_of(&self.first).producer);
        forge_by(&self.net, &state, (5, Some(producer)), &last_own)
    }
}

/// The verdicts the sink heard and the copies of the state, for one block or a run of them.
type Row = (Vec<(Verdict, Option<&'static str>)>, usize);

fn hand_all(probe: &Probe, blocks: &[Vec<u8>]) -> Row {
    let mut row: Row = (Vec::new(), 0);
    for bytes in blocks {
        let (heard, heights) = probe.hand_heights(bytes);
        row.0.extend(heard);
        row.1 += heights.len();
    }
    row
}

#[test]
fn a_forged_second_block_at_another_height_costs_no_copy_of_the_state() {
    let chain = chain();
    let early = chain.probe("take-in-moved-early", true);
    let copied = chain.probe("take-in-moved-copied", false);
    let mut rows: Vec<(String, Vec<Vec<u8>>)> = Vec::new();
    for height in [5, 4, 3] {
        rows.push((
            format!("forged, height {height}"),
            vec![chain.moved(height, |_| {})],
        ));
    }
    let twenty = |height| {
        (0..20)
            .map(|n| chain.moved(height, |h| h.reward += n))
            .collect()
    };
    rows.push(("forged, 20 at height 5".to_owned(), twenty(5)));
    rows.push(("forged, 20 on the tip".to_owned(), twenty(TIP + 1)));
    for height in [5, 4, 3] {
        let mut flipped = chain.genuine_at(height);
        flipped[HEADER_V1_LEN + 100] ^= 1;
        rows.push((
            format!("genuine, witness byte changed, height {height}"),
            vec![flipped],
        ));
    }
    let mut table = Vec::new();
    for (name, blocks) in &rows {
        let (heard, copies) = hand_all(&early, blocks);
        let (heard_then, copies_then) = hand_all(&copied, blocks);
        eprintln!("{name}: copies {copies_then} -> {copies}; heard {heard_then:?} -> {heard:?}");
        table.push((name, blocks.len(), heard, copies, copies_then));
    }
    for (name, count, heard, copies, copies_then) in table {
        assert_eq!(copies_then, count, "{name}: the copy judges each");
        assert_eq!(copies, 0, "{name}: copies of the state");
        // Where finality is enforced the copy could have refused it as a bad object (rule 2 or
        // 3 under a witness that does not verify): it is held as one, never worse.
        let refused = (Verdict::BadBody, Some(BAD_BLOCK_SIGNATURE));
        assert_eq!(heard, vec![refused; count], "{name}");
    }
    // Row 0 comes first on the copy too: its refusals stay what they were, without the copy.
    let mut longer = chain.moved(4, |_| {});
    longer.push(0);
    for (name, bytes) in [
        (
            "count over the limit",
            chain.moved(4, |h| h.number_of_transactions = 1_000_000),
        ),
        ("trailing byte", longer),
    ] {
        let (heard, copies) = hand_all(&early, std::slice::from_ref(&bytes));
        let (heard_then, copies_then) = hand_all(&copied, std::slice::from_ref(&bytes));
        assert_eq!((&heard, copies, copies_then), (&heard_then, 0, 1), "{name}");
        assert_eq!(heard[0].0, Verdict::InvalidBlock, "{name}");
    }
    assert_eq!((early.height(), copied.height()), (TIP, TIP));
    early.node.stop().expect("a clean stop");
    copied.node.stop().expect("a clean stop");
}

#[test]
fn a_genuine_second_block_at_another_height_is_taken_as_before() {
    let chain = chain();
    for height in [5, 4, 3] {
        let genuine = chain.genuine_at(height);
        let early = chain.probe(&format!("take-in-genuine-{height}-early"), true);
        let copied = chain.probe(&format!("take-in-genuine-{height}-copied"), false);
        let (heard, heights) = early.hand_heights(&genuine);
        let (heard_then, heights_then) = copied.hand_heights(&genuine);
        eprintln!(
            "genuine, height {height}: {heard_then:?} {heights_then:?} -> {heard:?} {heights:?}"
        );
        assert_eq!(
            (&heard, &heights),
            (&heard_then, &heights_then),
            "height {height}"
        );
        assert!(heard.is_empty(), "height {height}: {heard:?}");
        assert_eq!(
            heights,
            vec![height - 1],
            "height {height}: one copy, at the parent"
        );
        // Taken as the second block of the tip's slot: the tip is demoted.
        assert_eq!(
            (early.height(), copied.height()),
            (TIP - 1, TIP - 1),
            "height {height}"
        );
        early.node.stop().expect("a clean stop");
        copied.node.stop().expect("a clean stop");
    }
}

/// A chain on which the producer of slot 4 replaced its consensus key by a transaction in the
/// block of slot 1 (height 2): the new key is in force from round 2 (slot 4) on, and the chain's
/// blocks of that producer from then on are signed with it.
struct Rotated {
    net: Arc<Net>,
    /// The blocks of the chain from height 2 on.
    blocks: Vec<Vec<u8>>,
    /// The state after each height from the genesis block on, with each producer's last height.
    states: Vec<(State, BTreeMap<Address, u32>)>,
    producer: Address,
    /// The producer's new key.
    keys: BTreeMap<Address, AnySecretKey>,
}

/// A key update by `account` on `state` replacing its consensus key with `fresh`.
fn key_update(
    net: &Net,
    state: &State,
    account: &Address,
    fresh: &AnySecretKey,
) -> Transaction<Operation> {
    let nonce = state.ledger().account(account).map_or(0, |a| a.nonce()) + 1;
    let builder = Builder::new(
        *account,
        nonce,
        Amount::ZERO,
        &net.chain_scope,
        &net.tx_rules,
    );
    let proven = builder.prove(KeyRole::Consensus, fresh).expect("a proof");
    net.signed(state, &net.validator_of(account).account, &|b| {
        b.validator_update(KeyRole::Consensus, proven.clone())
            .expect("an update")
    })
}

fn rotated(slots: impl IntoIterator<Item = u32>) -> Rotated {
    rotated_by(slots, 4)
}

/// [`rotated`], the key replaced by the producer its round schedules for slot `by` (4 or later).
fn rotated_by(slots: impl IntoIterator<Item = u32>, by: u32) -> Rotated {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let mut state = net.genesis_state();
    let producer = round_for(&net, &state, by).order()[usize::try_from(by % 4).expect("an index")];
    let fresh = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let update = key_update(&net, &state, &producer, &fresh);
    let mut fresh = Some(fresh);
    let (mut keys, mut last_own) = (BTreeMap::new(), BTreeMap::new());
    let mut states = vec![(state.clone(), last_own.clone())];
    let mut blocks = Vec::new();
    for slot in slots {
        if slot == 4 {
            keys.extend(fresh.take().map(|key| (producer, key)));
        }
        let txs = match slot {
            1 => vec![update.clone()],
            _ => Vec::new(),
        };
        let bytes = forge_keyed(&net, &state, (slot, None), &last_own, &txs, &keys);
        let processed = (net.process(&mut state, bytes.clone(), LATE))
            .unwrap_or_else(|error| panic!("slot {slot}: {error}"));
        let signer = Address::from_bytes(processed.block.block.producer);
        if slot == by {
            assert_eq!(
                signer, producer,
                "slot {by} is the producer's, with its new key"
            );
        }
        last_own.insert(signer, state.height());
        blocks.push(bytes);
        states.push((state.clone(), last_own.clone()));
    }
    Rotated {
        net,
        blocks,
        states,
        producer,
        keys,
    }
}

impl Rotated {
    /// A node on the chain.
    fn probe(&self, name: &str, early: bool) -> Probe {
        let probe = Probe::new(&self.net, name, early);
        for block in &self.blocks {
            let (heard, _) = probe.hand(block);
            assert!(heard.is_empty(), "{heard:?}");
        }
        probe
    }

    /// The block at `height` (2 on).
    fn at(&self, height: u32) -> &[u8] {
        &self.blocks[usize::try_from(height - 2).expect("an index")]
    }

    /// The block of slot 4 (height 5, signed with the new key) put at `height` on the chain's
    /// block below it: its witness is no longer the producer's.
    fn moved(&self, height: u32) -> Vec<u8> {
        let parent = id_of(self.at(height - 1));
        altered(self.at(5), |h| {
            h.height = height;
            h.previous_block = parent;
        })
    }
}

#[test]
fn a_genuine_second_block_signed_with_the_key_the_parent_holds_is_taken_after_a_key_update() {
    // The key was carried by height 2. A block that opens round 2 straight after height 2 is still
    // verified under the old key (the update's block is then the last of its round); the chain's
    // opener of round 2 came later and enacted the new key, which signed the block of slot 4.
    let chain = rotated([1, 2, 3, 4]);
    let (state, last_own) = &chain.states[1];
    let genuine = forge_with(&chain.net, state, (4, Some(chain.producer)), last_own, &[]);
    net_takes(&chain.net, state, &genuine);
    let early = chain.probe("take-in-rotated-early", true);
    let copied = chain.probe("take-in-rotated-copied", false);
    let (heard, heights) = early.hand_heights(&genuine);
    let (heard_then, heights_then) = copied.hand_heights(&genuine);
    assert_eq!((&heard, &heights), (&heard_then, &heights_then));
    assert!(heard.is_empty(), "{heard:?}");
    assert_eq!(heights, vec![2], "one copy, at the parent");
    // Taken: the block of slot 4 at the tip is demoted.
    assert_eq!((early.height(), copied.height()), (4, 4));
    early.node.stop().expect("a clean stop");
    copied.node.stop().expect("a clean stop");
}

#[test]
fn after_a_key_update_a_forged_block_costs_a_copy_only_within_two_rounds_of_the_update() {
    // Heights 2 to 10 (slots 1 to 9): round 1 to height 4, round 2 heights 5 to 8, round 3 from 9.
    let chain = rotated(1..=9);
    let early = chain.probe("take-in-rotated-moved-early", true);
    let copied = chain.probe("take-in-rotated-moved-copied", false);
    // A parent in round 3, two rounds after the update's round: the tip's keys are the parent's.
    for height in [10, 11] {
        let forged = chain.moved(height);
        let (heard, heights) = early.hand_heights(&forged);
        let (_, heights_then) = copied.hand_heights(&forged);
        let refused = (Verdict::BadBody, Some(BAD_BLOCK_SIGNATURE));
        assert_eq!(heard, vec![refused], "height {height}");
        assert_eq!(
            (heights.len(), heights_then.len()),
            (0, 1),
            "height {height}"
        );
    }
    // A parent in round 2: the key the parent holds may be the old one, so the copy judges it, as
    // before.
    let forged = chain.moved(7);
    let (heard, heights) = early.hand_heights(&forged);
    let (heard_then, heights_then) = copied.hand_heights(&forged);
    assert_eq!((heard, heights.len()), (heard_then, heights_then.len()));
    assert_eq!((early.height(), copied.height()), (10, 10));
    early.node.stop().expect("a clean stop");
    copied.node.stop().expect("a clean stop");
}

/// `bytes` is valid on `state`.
fn net_takes(net: &Net, state: &State, bytes: &[u8]) {
    let mut copy = state.clone();
    net.process(&mut copy, bytes.to_vec(), LATE)
        .expect("a valid block");
}

#[test]
fn where_finality_is_not_enforced_a_forged_second_block_is_refused_as_the_block_s() {
    let chain = chain_with(false);
    let early = chain.probe("take-in-unenforced-early", true);
    let copied = chain.probe("take-in-unenforced-copied", false);
    let forged = chain.moved(5, |_| {});
    let (heard, copies) = hand_all(&early, std::slice::from_ref(&forged));
    let (heard_then, copies_then) = hand_all(&copied, std::slice::from_ref(&forged));
    let refused = (Verdict::InvalidBlock, Some(BAD_BLOCK_SIGNATURE));
    assert_eq!((heard, copies), (vec![refused], 0));
    assert_eq!((heard_then, copies_then), (vec![refused], 1));
    early.node.stop().expect("a clean stop");
    copied.node.stop().expect("a clean stop");
}

#[test]
fn a_genuine_second_block_is_taken_one_and_two_rounds_after_its_producer_s_key_update() {
    // Heights 2 to 12 (slots 1 to 11): round 1 to height 4, round 2 heights 5 to 8, round 3
    // heights 9 to 12. The producer of slot 11 replaced its key at height 2 (round 1); its block
    // of slot 11 (height 12) is signed with the new key. A second block of slot 11 by it, signed
    // with that key, on a parent in round 2 (one round after the update: the tip's keys may not
    // be the parent's, so the copy judges it) and in round 3 (two rounds after: they are, and the
    // witness verifies under one of them, so the copy judges it too), is taken.
    let chain = rotated_by(1..=11, 11);
    for parent in [8, 10] {
        let (state, last_own) = &chain.states[usize::try_from(parent - 1).expect("an index")];
        let slot = (11, Some(chain.producer));
        let genuine = forge_keyed(&chain.net, state, slot, last_own, &[], &chain.keys);
        net_takes(&chain.net, state, &genuine);
        let early = chain.probe(&format!("take-in-rotated-{parent}-early"), true);
        let copied = chain.probe(&format!("take-in-rotated-{parent}-copied"), false);
        let (heard, heights) = early.hand_heights(&genuine);
        let (heard_then, heights_then) = copied.hand_heights(&genuine);
        assert_eq!(
            (&heard, &heights),
            (&heard_then, &heights_then),
            "parent {parent}"
        );
        assert!(heard.is_empty(), "parent {parent}: {heard:?}");
        assert_eq!(
            heights,
            vec![parent],
            "parent {parent}: one copy, at the parent"
        );
        assert_eq!(
            (early.height(), copied.height()),
            (11, 11),
            "parent {parent}"
        );
        early.node.stop().expect("a clean stop");
        copied.node.stop().expect("a clean stop");
    }
}

/// [`chain`] with finality enforced under `block.maxTransactions` `max_tx` and
/// `block.maxPayload` `max_payload`.
fn chain_limited(max_tx: u32, max_payload: u32) -> Chain {
    let text = milestones_text(true, "")
        .replace(
            "\"block.maxTransactions\": 150",
            &format!("\"block.maxTransactions\": {max_tx}"),
        )
        .replace(
            "\"block.maxPayload\": 4194304",
            &format!("\"block.maxPayload\": {max_payload}"),
        );
    let loaded = heartwood_crypto::Milestones::load(&text, heartwood_primitives::Hrp::Tice);
    chain_of(loaded.expect("the milestones"))
}

impl Chain {
    /// A block of the tip's producer for slot 5 on height 4, signed with its key, over transfers
    /// of `amounts`.
    fn signed_over(&self, amounts: impl IntoIterator<Item = u128>) -> Vec<u8> {
        let (_, state, last_own) = prefix(&self.net, 1..=3);
        let to = self.net.others[1].address;
        let txs: Vec<_> = (amounts.into_iter().enumerate())
            .map(|(n, amount)| self.net.transfer(&state, n % 2, to, amount))
            .collect();
        let producer = Address::from_bytes(header_of(&self.first).producer);
        forge_with(&self.net, &state, (5, Some(producer)), &last_own, &txs)
    }
}

#[test]
fn twenty_blocks_over_a_limit_ask_for_no_more_fetches_than_twenty_bad_bodies() {
    // A refusal held like a bad body sets the sender aside and asks for the block again: the
    // fetches are the bad-body verdicts the sink hears. Twenty blocks over `block.maxTransactions`
    // (witness byte changed), and twenty genuine headers over another body within the limits.
    let chain = chain_limited(2, 4_194_304);
    let early = chain.probe("take-in-fetches-early", true);
    let copied = chain.probe("take-in-fetches-copied", false);
    let over: Vec<Vec<u8>> = (0..20)
        .map(|n| {
            let mut bytes = chain.signed_over([1_000 + n, 2_000 + n, 3_000 + n]);
            bytes[HEADER_V1_LEN + 100] ^= 1;
            bytes
        })
        .collect();
    let head = HEADER_V1_LEN + BLOCK_WITNESS_LEN;
    let bad_bodies: Vec<Vec<u8>> = (0..20)
        .map(|n| {
            let mut bytes = chain.signed_over([1_000 + n])[..head].to_vec();
            bytes.extend_from_slice(&chain.signed_over([5_000 + n])[head..]);
            bytes
        })
        .collect();
    let fetches = |probe: &Probe, blocks: &[Vec<u8>]| {
        let (heard, _) = hand_all(probe, blocks);
        assert_eq!(heard.len(), blocks.len(), "{heard:?}");
        (heard.iter())
            .filter(|(verdict, _)| *verdict == Verdict::BadBody)
            .count()
    };
    let (now, now_bodies) = (fetches(&early, &over), fetches(&early, &bad_bodies));
    let (then, then_bodies) = (fetches(&copied, &over), fetches(&copied, &bad_bodies));
    eprintln!("fetches: over a limit {then} -> {now}; bad bodies {then_bodies} -> {now_bodies}");
    assert_eq!((now, now_bodies, then, then_bodies), (20, 20, 0, 20));
    assert_eq!((early.height(), copied.height()), (TIP, TIP));
    early.node.stop().expect("a clean stop");
    copied.node.stop().expect("a clean stop");
}

#[test]
fn a_second_block_over_a_limit_of_row_6_is_held_no_worse_than_the_copy_holds_it() {
    // Finality enforced, with small limits: a block of the tip's producer for slot 5 on height 4,
    // over `block.maxTransactions` (3 of 2) or `block.maxPayload` (two transfers, of 6,000 bytes).
    // With a changed witness byte the copy refuses the limit; with `MHP` one higher it refuses
    // rule 2 first, under a witness that does not verify, as a bad object. Without the copy the
    // limit is held as a bad object in both: never more than the copy gives.
    for (max_tx, max_payload, count) in [(2, 4_194_304, 3), (150, 6_000, 2)] {
        let chain = chain_limited(max_tx, max_payload);
        let early = chain.probe(&format!("take-in-limit-{max_tx}-early"), true);
        let copied = chain.probe(&format!("take-in-limit-{max_tx}-copied"), false);
        let over = chain.signed_over((0..count).map(|n| 1_000 + n));
        let limit = match max_tx {
            2 => "too_many_transactions",
            _ => "payload_too_large",
        };
        let mut flipped = over.clone();
        flipped[HEADER_V1_LEN + 100] ^= 1;
        let prevoted = altered(&over, |h| h.max_height_prevoted += 1);
        for (bytes, then) in [
            (flipped, (Verdict::InvalidBlock, Some(limit))),
            (
                prevoted,
                (Verdict::BadBody, Some("max_height_prevoted_unexpected")),
            ),
        ] {
            let (heard, copies) = hand_all(&early, std::slice::from_ref(&bytes));
            let (heard_then, copies_then) = hand_all(&copied, std::slice::from_ref(&bytes));
            assert_eq!((heard_then, copies_then), (vec![then], 1), "{limit}");
            assert_eq!(
                (heard, copies),
                (vec![(Verdict::BadBody, Some(limit))], 0),
                "{limit}"
            );
        }
        assert_eq!((early.height(), copied.height()), (TIP, TIP));
        early.node.stop().expect("a clean stop");
        copied.node.stop().expect("a clean stop");
    }
}
