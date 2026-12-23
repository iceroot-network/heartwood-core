//! The relay's finality view at a slot whose round start applies a recovery record
//! (`docs/finality.md` section 14.2 and section 5, rule 2), every part in its production form: the
//! relay's node (a real store and the processor), the view the relay's own services answer a forger
//! with for the slot their clock is in (`RelayServices::finality_view` over the published view and
//! the store, the answer of `getFinalityView`), and the forger's own block assembly
//! (`heartwood_forger::block`).
//!
//! A network of four seats that enforces finality runs to the end of round 4 under the milestones
//! without a record; a release appends a record of round 5 that anchors below the tally's expected
//! prevoted height. A relay of the release takes the blocks. In a slot of the round it stands in,
//! its view carries the tally's expected height and the round's sequence; in every slot from
//! round 5 on, the record's anchor and its set id.
//!
//! The block of the first slot of round 5 is the one the producer's forger makes from what the
//! relay answers: the two heights are the forger's decision (`restart::forge_decision`) on the
//! producer's signing record of its last block, its own latest height of the view and the view's
//! `MHP`; the set hash is that of the round answer's seats and keys with the view's set sequence.
//! Where the anchor is at or above the prevoted height the producer last signed, the forger signs
//! and the node takes the block and decides the record at it; where the anchor is below it, the
//! forger skips the slot and signs nothing (section 12, never contradict).
//!
//! A node whose milestones do not hold the record (the release before) refuses the release's
//! crossing block with the code of the set hash, a refusal that gives its sender no offence, keeps
//! its tip and takes the opener its own rules make. Where a record that is not applicable leaves a
//! slot's round unplanned, the relay's warning for the slot is read from the lines its services
//! write on the test's thread. Nothing here alters a byte or a signature.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../blockchain/tests/common/mod.rs"]
mod common;
#[path = "../../blockchain/tests/lifted/mod.rs"]
mod lifted;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{LATE, Net, Scratch};
use heartwood_blockchain::{
    BlockProcessor, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts, QueueLimits, Verdict,
    restore,
};
use heartwood_core::app::announce::Announcements;
use heartwood_core::app::chain::{NodeView, Published};
use heartwood_core::app::own_latest::{finality_view, finality_view_in_slot};
use heartwood_core::app::posted_codes::needs_no_local_state;
use heartwood_core::app::services::{BlockSources, Links, RelayServices};
use heartwood_crypto::Network;
use heartwood_crypto::blocks::{BlockId, decode_block, validator_set_hash};
use heartwood_database::{ChainRead, ReaderPool};
use heartwood_finality::HeaderVotes;
use heartwood_forger::block::{BlockRules, SlotFacts, assemble, seal};
use heartwood_forger::restart::{Decided, Skip, forge_decision, would_contradict};
use heartwood_forger::seams::Signed;
use heartwood_forger::signing_record_by_validator::SigningRecordByValidator;
use heartwood_kernel::ManualClock;
use heartwood_kernel::bus::EventBus;
use heartwood_kernel::log::__private::tracing;
use heartwood_p2p::chain::ChainBlock;
use heartwood_p2p::node_services::NodeServices;
use heartwood_p2p_wire::internal::finality_view::FinalityView;
use heartwood_primitives::signing::sign;
use heartwood_primitives::{Address, KeyId, SigningTag};
use lifted::{
    BLOCK_TIME, Lifted, Rules, SetHash, milestones_enforced, milestones_enforced_released,
    net_enforced, producer_in,
};

/// The election check every 24 rounds: none in the rounds these chains run.
const CADENCE: u32 = 24;
/// The last slot of round 4 (four seats; round `1 + slot / 4`).
const LAST_OF_ROUND_FOUR: u32 = 15;
/// The height of a release's entry that the chain here never reaches.
const FAR: u32 = 100_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Half a second into `slot`, in milliseconds after the epoch.
fn at_slot(slot: u32) -> i64 {
    i64::from(slot * BLOCK_TIME) * 1000 + 500
}

/// The log lines written on one thread: (severity, message).
type Lines = Arc<Mutex<Vec<(String, String)>>>;

#[derive(Default)]
struct Line {
    severity: String,
    message: String,
}

impl tracing::field::Visit for Line {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "severity" {
            value.clone_into(&mut self.severity);
        }
    }
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        }
    }
}

/// A subscriber that keeps every line written on the thread it is the default of.
struct Capture(Lines);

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
        let mut line = Line::default();
        event.record(&mut line);
        let mut lines = self.0.lock().unwrap();
        lines.push((line.severity, line.message));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Where a release's record anchors.
#[derive(Clone, Copy)]
enum Anchor {
    /// At the chain's finalized block: below the prevoted height the validators last signed.
    Finalized,
    /// At the prevoted height of the tip's header: no header of the chain carries a higher one, so
    /// it is at or above the prevoted height every validator last signed.
    TipPrevoted,
}

/// The chain to the end of round 4 without a record, and its release whose record of round 5
/// (set id 2, the genesis set) anchors at `pick`. Answers the release, the blocks and the anchor's
/// height.
fn released(pick: Anchor) -> (Arc<Net>, Vec<Vec<u8>>, u32) {
    released_with(pick, None)
}

/// [`released`] with, when `second` names a round, a second record of that round (set id 3) whose
/// anchor is at the height of the tip of round 4 and names the id of the block below it: a block
/// that is not the chain's block at that height, so the record is not applicable on this chain.
fn released_with(pick: Anchor, second: Option<u32>) -> (Arc<Net>, Vec<Vec<u8>>, u32) {
    let base = net_enforced(CADENCE);
    let (blocks, anchor) = {
        let mut chain = Lifted::new(&base);
        for slot in 1..=LAST_OF_ROUND_FOUR {
            chain.accept(slot, &[]);
        }
        let anchor = match pick {
            Anchor::Finalized => chain.state.finalized_height().expect("a tally"),
            Anchor::TipPrevoted => {
                let tip = chain.blocks.last().expect("a tip");
                let header = decode_block(tip, |version, _| version == 1, true)
                    .expect("a block")
                    .header;
                header.max_height_prevoted
            }
        };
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
    let mut later = format!(
        r#", {{"height": {FAR}, "finality.recovery": {{"round": 5, "setId": 2,
        "anchor": {{"height": {anchor}, "blockId": "{}"}}, "validators": [{}]}}}}"#,
        hex(&id),
        list.join(", ")
    );
    if let Some(round) = second {
        let tip = blocks.len() as u32 + 1;
        let below = producer_in(&base, &blocks, tip - 1).expect("a block").id;
        later.push_str(&format!(
            r#", {{"height": {}, "finality.recovery": {{"round": {round}, "setId": 3,
            "anchor": {{"height": {tip}, "blockId": "{}"}}, "validators": [{}]}}}}"#,
            FAR + 1,
            hex(&below),
            list.join(", ")
        ));
    }
    let net = base.released(milestones_enforced_released(CADENCE, &later));
    (Arc::new(net), blocks, anchor)
}

/// A relay's node of the release on a store of its own, with the readers its view reads.
struct Relay {
    node: Node,
    handle: NodeHandle,
    readers: Arc<ReaderPool>,
    clock: Arc<ManualClock>,
    scratch: Scratch,
}

impl Relay {
    fn start(net: &Arc<Net>, name: &str) -> Relay {
        let scratch = Scratch::new(name);
        let config = NodeConfig {
            rules: Rules(Arc::clone(net)),
            pinned: net.pinned.clone(),
            genesis_bytes: net.genesis.bytes.clone(),
            settings: scratch.settings(),
            epoch_seconds: 0,
            limits: QueueLimits::default(),
            journal_budget: 256 * 1024 * 1024,
        };
        let clock = Arc::new(ManualClock::new(at_slot(1)));
        let parts = NodeParts::new(Arc::clone(&clock) as Arc<dyn heartwood_kernel::Clock>);
        let node = Node::spawn(config, parts, BlockProcessor).expect("the node starts");
        let handle = node.handle();
        let readers = Arc::new(ReaderPool::open(&scratch.settings(), 2).expect("readers"));
        Relay {
            node,
            handle,
            readers,
            clock,
            scratch,
        }
    }

    fn height(&self) -> u32 {
        self.handle.status().expect("a status").height
    }

    /// Hand the node `bytes` with the clock in the block's slot, and wait until it judged them.
    async fn hand(&self, slot: u32, bytes: &[u8]) {
        self.clock.set(at_slot(slot));
        self.handle
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.to_vec(),
                },
                false,
            )
            .expect("queued");
        let status = self.handle.queue_status();
        // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
        for _ in 0..6_000 {
            let queue = *status.borrow();
            if queue.queued == 0 && !queue.running {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the node did not settle");
    }

    /// The node's published view over its tip `tip`.
    fn published(&self, tip: &[u8]) -> Published {
        let committed = self.handle.committed();
        let block = Arc::new(ChainBlock::decode(tip).expect("the tip's block"));
        assert_eq!(block.id, committed.tip.id, "the tip's bytes");
        Published::new(committed, vec![block]).expect("a published view")
    }

    /// The finality view the relay answers `validator`'s forger with when its clock is in `slot`.
    fn view_in(&self, net: &Net, validator: &Address, tip: &[u8], slot: u32) -> FinalityView {
        let published = self.published(tip);
        let asked = (&net.milestones, i64::from(slot));
        tokio::task::block_in_place(|| {
            finality_view_in_slot(&published, self.readers.as_ref(), &[*validator], asked)
                .expect("a view")
        })
    }

    /// The relay's services over the node's published view at the tip `tip`, the store's readers
    /// and a clock of their own half a second into `slot`: what answers a forger's requests.
    fn services(&self, net: &Net, tip: &[u8], slot: u32) -> RelayServices {
        let published = Arc::new(self.published(tip));
        let (_sender, snapshots) = tokio::sync::watch::channel(published);
        let (_queue_sender, queue) = tokio::sync::watch::channel(Default::default());
        let chain = &net.chain_scope.chain;
        let network = Network {
            name: "fin41".into(),
            chain_id: chain.chain_id,
            hrp: chain.hrp,
            genesis_hash: Some(chain.genesis_hash),
            epoch: "1970-01-01T00:00:00Z".into(),
            epoch_seconds: 0,
            token: false,
            slip44: None,
            ports: None,
        };
        let clock: Arc<dyn heartwood_kernel::Clock> = Arc::new(ManualClock::new(at_slot(slot)));
        RelayServices {
            node: Arc::new(self.handle.clone()),
            view: Arc::new(NodeView {
                snapshots,
                milestones: Arc::new(net.milestones.clone()),
                network: Arc::new(network),
                store: Arc::clone(&self.readers) as Arc<dyn heartwood_core::app::chain::Store>,
                node: None,
            }),
            links: Arc::new(Links::default()),
            sources: Arc::new(BlockSources::default()),
            queue,
            bus: EventBus::new(),
            clock: Arc::clone(&clock),
            announce: Arc::new(Announcements::new(clock, 40)),
            activations: Arc::default(),
        }
    }

    /// The finality view the relay's services answer `validator`'s forger with when their clock
    /// is in `slot`.
    fn served_in(&self, net: &Net, validator: &Address, tip: &[u8], slot: u32) -> FinalityView {
        let services = self.services(net, tip, slot);
        tokio::task::block_in_place(|| services.finality_view(&[*validator]).expect("a view"))
    }
}

/// The signing record `validator`'s forger holds after the last block it made on `chain`: the
/// block with its height, slot and id and the two heights of its header, under the key `key_id`.
fn record_of(
    net: &Net,
    chain: &Lifted<'_>,
    validator: &Address,
    key_id: KeyId,
) -> SigningRecordByValidator {
    let height = chain.latest_of(validator);
    let bytes = chain.blocks[usize::try_from(height - 2).expect("an index")].clone();
    let header = decode_block(&bytes, |version, _| version == 1, true)
        .expect("a block")
        .header;
    assert_eq!(
        (header.height, header.producer),
        (height, *validator.as_bytes())
    );
    let id = producer_in(net, &chain.blocks, height).expect("a block").id;
    let record = SigningRecordByValidator {
        chain_id: net.chain_scope.chain.chain_id,
        genesis_hash: net.chain_scope.chain.genesis_hash,
        validator: *validator,
        key_id,
        last: Signed {
            height,
            slot: i64::from(header.timestamp / BLOCK_TIME),
            id: BlockId::from_bytes(id),
            bytes,
        },
        max_height_previously_forged: header.max_height_previously_forged,
        max_height_prevoted: header.max_height_prevoted,
        confirmed_at: None,
    };
    record.check().expect("a record the forger writes");
    record
}

/// The round answer's seats with the consensus key each holds, as the forger reads them, when the
/// relay's clock is in `slot`.
fn seats_in(services: &RelayServices, net: &Net, slot: u32) -> Vec<(Address, KeyId)> {
    let round = tokio::task::block_in_place(|| services.current_round(at_slot(slot)))
        .expect("a round answer");
    let hrp = net.chain_scope.chain.hrp;
    (round.validators.iter())
        .map(|wallet| {
            (
                wallet.address(hrp).expect("an address"),
                wallet
                    .enacted_consensus_key_id()
                    .expect("a key id")
                    .expect("a key in force"),
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_view_of_a_crossing_slot_carries_the_anchor_and_the_forger_s_block_crosses_on_it() {
    let (net, blocks, anchor) = released(Anchor::TipPrevoted);
    let relay = Relay::start(&net, "fin41-crossing-view");
    for (index, bytes) in blocks.iter().enumerate() {
        relay.hand(index as u32 + 1, bytes).await;
    }
    assert_eq!(relay.height(), blocks.len() as u32 + 1);
    let mut chain = Lifted::new(&net);
    for bytes in &blocks {
        chain.apply(bytes.clone()).expect("a block of the chain");
    }
    let tip = blocks.last().expect("a tip");
    let crossing_slot = LAST_OF_ROUND_FOUR + 1;
    let producer = chain.scheduled(crossing_slot);

    // The tally's expected height after the tip is not the anchor: a forger that wrote it into
    // the crossing block would be refused by rule 2.
    let facts = relay.handle.committed().finality.expect("a tally");
    assert_ne!(facts.expected_max_height_prevoted, anchor);
    assert!(facts.finalized_height <= anchor);

    // In a slot of the round the chain stands in the view is the tally's, as the view without a
    // slot is.
    let plain = {
        let published = relay.published(tip);
        tokio::task::block_in_place(|| {
            finality_view(&published, relay.readers.as_ref(), &[producer], 0).expect("a view")
        })
    };
    let own = relay.view_in(&net, &producer, tip, LAST_OF_ROUND_FOUR);
    assert_eq!(own, plain);
    assert_eq!(
        own.expected_max_height_prevoted(),
        facts.expected_max_height_prevoted
    );
    assert_eq!(own.set_sequence(), 0);

    // From the first slot of round 5 on (the record stays due until a block crosses it), the view
    // carries the record's anchor and its set id; the rest of the view is the tip's.
    for slot in [
        crossing_slot,
        crossing_slot + 3,
        crossing_slot + 4,
        crossing_slot + 9,
    ] {
        let view = relay.view_in(&net, &producer, tip, slot);
        assert_eq!(view.expected_max_height_prevoted(), anchor, "slot {slot}");
        assert_eq!(view.set_sequence(), 2, "slot {slot}");
        assert_eq!(view.finalized_height(), facts.finalized_height);
        assert_eq!(
            (view.tip_height(), view.tip_id()),
            (own.tip_height(), own.tip_id())
        );
        assert_eq!(view.own_latest_of(&producer), own.own_latest_of(&producer));
        // The relay's services answer that view when their clock is in the slot: the anchor, not
        // the tally's expected height with the slot's sequence.
        let served = relay.served_in(&net, &producer, tip, slot);
        assert_eq!(served.expected_max_height_prevoted(), anchor, "slot {slot}");
        assert_eq!(served, view, "slot {slot}");
    }
    // In a slot of the round the chain stands in, the services answer the tally's view.
    let served = relay.served_in(&net, &producer, tip, LAST_OF_ROUND_FOUR);
    assert_eq!(served, own);

    // The forger's block of the crossing slot on what the relay's services answer: the facts of
    // the slot (its height, time, parent and reward, plain values of the block the chain's builder
    // makes for the slot); the two heights the forger decides from the producer's signing record,
    // its own latest height of the view and the view's `MHP`; the set hash of the round answer's
    // seats and keys with the view's set sequence; assembled and sealed by the forger's own code
    // and signed once with the producer's key in force.
    let services = relay.services(&net, tip, crossing_slot);
    let view = tokio::task::block_in_place(|| services.finality_view(&[producer])).expect("a view");
    let seats = seats_in(&services, &net, crossing_slot);
    let key_id = (seats.iter())
        .find(|(account, _)| *account == producer)
        .expect("the producer is seated")
        .1;
    let held = record_of(&net, &chain, &producer, key_id);
    // The anchor is not below the prevoted height the producer last signed: the forger signs, and
    // its header carries the view's height, the anchor.
    assert!(held.max_height_prevoted <= anchor);
    let own_latest = view.own_latest_of(&producer).expect("an entry");
    assert_eq!(own_latest, held.last.height);
    let height = view.tip_height() + 1;
    let view_mhp = view.expected_max_height_prevoted();
    let decided = forge_decision(Some(&held), own_latest, height, view_mhp)
        .expect("the forger signs the crossing slot");
    assert_eq!(
        decided,
        Decided {
            prev: own_latest,
            prevoted: anchor
        }
    );
    let identity = &net.chain_scope.chain;
    let set_hash = validator_set_hash(
        identity.chain_id,
        &identity.genesis_hash,
        view.set_sequence(),
        &seats,
    );
    let honest = chain.forge(crossing_slot, &[], SetHash::Round);
    let header = decode_block(&honest, |version, _| version == 1, true)
        .expect("a block")
        .header;
    let slot_facts = SlotFacts {
        height: header.height,
        timestamp: header.timestamp,
        previous_block: header.previous_block,
        producer: *producer.as_bytes(),
        reward: header.reward,
        withheld: false,
    };
    let rules = BlockRules::from_params(net.milestones.at(header.height)).expect("block rules");
    let mut block = assemble(&slot_facts, &rules, &[]).expect("an unsigned block");
    assert_eq!(header.height, height);
    block.header.max_height_previously_forged = decided.prev;
    block.header.max_height_prevoted = decided.prevoted;
    block.header.validator_set_hash = set_hash;
    let id = block.id().expect("an id");
    // The check before signing: the header does not contradict the producer's record.
    let candidate = HeaderVotes {
        height,
        producer,
        max_height_previously_forged: decided.prev,
        max_height_prevoted: decided.prevoted,
        block_id: id,
    };
    assert_eq!(would_contradict(Some(&held), &candidate), None);
    let round = chain.round_for(crossing_slot).number();
    let signature = sign(
        chain.key_in(&producer, round),
        &net.chain_scope.message(SigningTag::Block, id.as_bytes()),
    )
    .expect("a signature");
    let forged = seal(&block, signature.as_bytes()).expect("a sealed block");

    // The node takes it: the record is decided at it, and the view after it is the new tally's.
    let before = relay.height();
    relay.hand(crossing_slot, &forged.bytes).await;
    assert_eq!(relay.height(), before + 1);
    let committed = relay.handle.committed();
    assert_eq!(committed.tip.id, id);
    assert_eq!(committed.set_sequence, 2);
    let after = relay.view_in(&net, &producer, &forged.bytes, crossing_slot + 1);
    assert_eq!(after.set_sequence(), 2);
    assert_eq!(after.own_latest_of(&producer), Some(before + 1));
    assert_eq!(
        Some(after.expected_max_height_prevoted()),
        committed.finality.map(|f| f.expected_max_height_prevoted)
    );
    let Relay {
        node,
        readers,
        scratch,
        ..
    } = relay;
    drop(readers);
    node.stop().expect("a clean stop");
    let mut store = scratch.open();
    restore(&mut store, &*net, &net.pinned, &net.genesis.bytes).expect("the store starts");
    let rows = store.database().recovery_decisions().expect("read");
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (
            rows[0].round,
            rows[0].set_id,
            rows[0].applied,
            rows[0].height
        ),
        (5, 2, true, before + 1)
    );
}

/// A record that anchors below the prevoted height a validator last signed: the relay's services
/// answer the anchor in the crossing slot, and that validator's forger skips the slot and signs
/// nothing, because the header would take back a prevoted height it has signed. The release
/// procedure checks the anchor against the signing records of the validators it counts on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forger_whose_record_is_above_the_anchor_skips_the_crossing_slot() {
    let (net, blocks, anchor) = released(Anchor::Finalized);
    let relay = Relay::start(&net, "fin41-crossing-skip");
    for (index, bytes) in blocks.iter().enumerate() {
        relay.hand(index as u32 + 1, bytes).await;
    }
    assert_eq!(relay.height(), blocks.len() as u32 + 1);
    let mut chain = Lifted::new(&net);
    for bytes in &blocks {
        chain.apply(bytes.clone()).expect("a block of the chain");
    }
    let tip = blocks.last().expect("a tip");
    let crossing_slot = LAST_OF_ROUND_FOUR + 1;
    let producer = chain.scheduled(crossing_slot);
    let services = relay.services(&net, tip, crossing_slot);
    let view = tokio::task::block_in_place(|| services.finality_view(&[producer])).expect("a view");
    assert_eq!(view.expected_max_height_prevoted(), anchor);
    assert_eq!(view.set_sequence(), 2);
    let seats = seats_in(&services, &net, crossing_slot);
    let key_id = (seats.iter())
        .find(|(account, _)| *account == producer)
        .expect("the producer is seated")
        .1;
    let held = record_of(&net, &chain, &producer, key_id);
    assert!(held.max_height_prevoted > anchor);
    let own_latest = view.own_latest_of(&producer).expect("an entry");
    let height = view.tip_height() + 1;
    assert_eq!(
        forge_decision(Some(&held), own_latest, height, anchor),
        Err(Skip::PrevotedDecreased {
            view: anchor,
            recorded: held.max_height_prevoted
        })
    );
    let Relay { node, readers, .. } = relay;
    drop(readers);
    node.stop().expect("a clean stop");
}

/// A release with a second record, of round 7, that is not applicable on the chain: the relay
/// crosses the first record (the chain's sequence is then its set id, 2). In a slot of round 6 its
/// services answer the round and the view as usual. In every slot from round 7 on no round is
/// planned: the round answer refuses the slot, and the view carries the sequence and the expected
/// prevoted height of the tip, the values the chain holds, with which nothing is signed. The relay
/// writes one warning line for each such slot, however often the slot is asked, naming the record
/// and the reason, and none for a slot whose round is planned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_view_of_a_slot_whose_round_cannot_be_planned_carries_the_tip_s_sequence_and_height() {
    let (net, blocks, _) = released_with(Anchor::TipPrevoted, Some(7));
    let relay = Relay::start(&net, "fin41-crossing-unplanned");
    for (index, bytes) in blocks.iter().enumerate() {
        relay.hand(index as u32 + 1, bytes).await;
    }
    let mut chain = Lifted::new(&net);
    for bytes in &blocks {
        chain.apply(bytes.clone()).expect("a block of the chain");
    }
    let crossing_slot = LAST_OF_ROUND_FOUR + 1;
    let crossing = chain.accept(crossing_slot, &[]);
    relay.hand(crossing_slot, &crossing).await;
    assert_eq!(relay.height(), blocks.len() as u32 + 2);
    let committed = relay.handle.committed();
    assert_eq!(committed.set_sequence, 2);
    let facts = committed.finality.expect("a tally");
    assert_ne!(facts.expected_max_height_prevoted, 0);
    let producer = chain.scheduled(crossing_slot + 1);
    // The lines the relay's services write on this thread from here on.
    let lines: Lines = Arc::default();
    let _capture = tracing::subscriber::set_default(Capture(Arc::clone(&lines)));

    // Round 6 (slots 20 to 23): planned as usual, with the sequence the chain holds.
    let services = relay.services(&net, &crossing, 20);
    tokio::task::block_in_place(|| services.current_round(at_slot(20))).expect("a round answer");
    let usual = relay.served_in(&net, &producer, &crossing, 20);
    assert_eq!(usual.set_sequence(), 2);
    assert_eq!(
        usual.expected_max_height_prevoted(),
        facts.expected_max_height_prevoted
    );

    // From round 7 on (slot 24): no round answer, and the view is the tip's in every member.
    for slot in [24, 27, 28, 45] {
        let services = relay.services(&net, &crossing, slot);
        let round = tokio::task::block_in_place(|| services.current_round(at_slot(slot)));
        assert!(round.is_err(), "slot {slot}: a round was answered");
        let again = tokio::task::block_in_place(|| services.current_round(at_slot(slot)));
        assert!(again.is_err(), "slot {slot}: a round was answered");
        let served = relay.served_in(&net, &producer, &crossing, slot);
        assert_eq!(served.set_sequence(), 2, "slot {slot}");
        assert_eq!(
            served.expected_max_height_prevoted(),
            facts.expected_max_height_prevoted,
            "slot {slot}"
        );
        assert_eq!(served, usual, "slot {slot}");
    }
    let unplanned: Vec<(String, String)> = (lines.lock().unwrap().iter())
        .filter(|(_, message)| message.starts_with("No round is planned"))
        .cloned()
        .collect();
    let expected: Vec<(String, String)> = [24, 27, 28, 45]
        .iter()
        .map(|slot| {
            (
                "warning".to_owned(),
                format!(
                    "No round is planned for slot {slot}: the recovery record for round 7 (set 3) \
                     is not applicable: the anchor is not an ancestor of the parent"
                ),
            )
        })
        .collect();
    assert_eq!(unplanned, expected);
    let Relay { node, readers, .. } = relay;
    drop(readers);
    node.stop().expect("a clean stop");
}

/// A node of the release before, whose milestones hold no record, is handed the release's
/// crossing block: its own round 5 has the sequence of round 4, so the block's set hash is not the
/// one it computes. It refuses the block as invalid with `set_hash_mismatch`, a code that reads
/// the node's own state: by the table of the posted codes a peer that posted the block is given
/// neither the violation nor the offence. Its tip and its state stay, and it takes the opener of
/// round 5 that a node without the record makes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_without_the_record_refuses_the_release_s_crossing_block_and_keeps_its_tip() {
    let (net, blocks, _) = released(Anchor::TipPrevoted);
    let crossing_slot = LAST_OF_ROUND_FOUR + 1;
    // The release's crossing block, made by the chain's builder under the release's milestones.
    let crossing = {
        let mut chain = Lifted::new(&net);
        for bytes in &blocks {
            chain.apply(bytes.clone()).expect("a block of the chain");
        }
        let crossing = chain.forge(crossing_slot, &[], SetHash::Round);
        chain
            .apply(crossing.clone())
            .expect("the release takes its crossing block");
        assert_eq!(chain.state.set_sequence(), 2);
        crossing
    };
    // The same network under the milestones the chain was built with, which hold no record.
    let net = Arc::try_unwrap(net).ok().expect("the release's one holder");
    let before = Arc::new(net.released(milestones_enforced(CADENCE)));
    // The same blocks under them, and that node's own opener.
    let mut own = Lifted::new(&before);
    for bytes in &blocks {
        own.apply(bytes.clone()).expect("a block of the chain");
    }
    let opener = own.forge(crossing_slot, &[], SetHash::Round);
    assert_ne!(opener, crossing);

    // The processor's answer: an invalid block by the code of the set hash, the state untouched;
    // the code needs the node's state, so a posted block refused with it is held against nobody.
    let mut probe = own.state.clone();
    let refused = (before.process(&mut probe, crossing.clone(), LATE)).expect_err("refused");
    assert_eq!(refused.code(), Some("set_hash_mismatch"), "{refused}");
    assert_eq!(refused.verdict(), Verdict::InvalidBlock);
    assert_eq!(probe, own.state);
    assert!(!needs_no_local_state(refused.code()));

    // The node: handed the block, it keeps its tip; handed its own opener, it takes it.
    let relay = Relay::start(&before, "fin41-crossing-before");
    for (index, bytes) in blocks.iter().enumerate() {
        relay.hand(index as u32 + 1, bytes).await;
    }
    let height = blocks.len() as u32 + 1;
    assert_eq!(relay.height(), height);
    let tip = relay.handle.committed().tip;
    relay.hand(crossing_slot, &crossing).await;
    assert_eq!(relay.height(), height);
    let committed = relay.handle.committed();
    assert_eq!(committed.tip, tip);
    assert_eq!(committed.set_sequence, 0);
    relay.hand(crossing_slot, &opener).await;
    assert_eq!(relay.height(), height + 1);
    assert_eq!(relay.handle.committed().set_sequence, 0);
    let Relay {
        node,
        readers,
        scratch,
        ..
    } = relay;
    drop(readers);
    node.stop().expect("a clean stop");
    let mut store = scratch.open();
    restore(&mut store, &*before, &before.pinned, &before.genesis.bytes).expect("the store starts");
    assert!((store.database().recovery_decisions().expect("read")).is_empty());
}
