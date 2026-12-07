//! A chain whose milestone sets `finality.fieldsFrom`, through the real processor and the store:
//! every block from the lift carries the finality fields an honest forger writes and the set hash
//! of its round, signed with the producer's valid key. After every block the store is closed and
//! opened again, and the start must read the state back from the records (the tally from the tip's
//! chain record, checked by the digest), put back the FULL journal of undo records across the lift
//! (each record read with the lift of its own height), and hold the tally that a fresh replay from
//! the anchor over the stored blocks gives. Then the restored state is taken back block by block
//! through the undo records the store kept, and a node whose journal keeps only the newest undo
//! record removes blocks across the lift with the records read from the store.
//!
//! No byte of a block is changed after it was made and no signature is altered.

mod common;

use common::{BURN_MINIMUM, LATE, Net, SECONDARY, Scratch, TIERS};
use std::sync::Arc;
use std::time::Duration;

use heartwood_blockchain::chain_state::params_for_next;
use heartwood_blockchain::committed::TipFinality;
use heartwood_blockchain::{
    BlockProcessor, ChainRules, ChainStore, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts,
    QueueLimits, RestorePath, Restored, ShadowCounters, restore,
};
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{
    BlockHeader, BlockWitness, BodyEntry, economics_hash, encode_block, header_id, summarise_body,
    validator_set_hash,
};
use heartwood_crypto::transactions::public_key_of;
use heartwood_database::ChainRead;
use heartwood_kernel::ManualClock;
use heartwood_primitives::signing::sign;
use heartwood_primitives::{Address, Amount, Hrp, KeyId, SigningTag};
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::round_state::{RewardRules, RoundState, plan_round};
use heartwood_state::slot_rounds::RoundRules;
use heartwood_state::tally_glue::{HeaderVotes, Tally, chain_finality};
use heartwood_state::{ApplyContext, State};

const SEATS: u32 = 4;
const BLOCK_TIME: u32 = 8;

/// Four seats, rounds by slot from height 1 and `finality.fieldsFrom` in the first entry.
fn milestones() -> Milestones {
    milestones_with_key(true)
}

/// The same milestones, with `finality.fieldsFrom` set to `lifted`.
fn milestones_with_key(lifted: bool) -> Milestones {
    let text = format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {SEATS}, "blockTime": {BLOCK_TIME},
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85}}, "names.listVersion": 1,
        "burn.minimumAmount": "{BURN_MINIMUM}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500,
        "finality.roundsBySlot": true, "finality.fieldsFrom": {lifted},
        "donations": [{{"address": "{}", "basisPoints": 500}}]}}]}}"#,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
    );
    Milestones::load(&text, Hrp::Tice).expect("the test milestones")
}

fn rules(net: &Net, state: &State) -> RoundRules {
    heartwood_blockchain::chain_state::round_rules(&net.milestones, state.height() + 1)
        .expect("rules")
}

/// The round the block in `slot` is in: the state's own, or the one the block opens.
fn round_for(net: &Net, state: &State, slot: u32) -> RoundState {
    let number = 1 + slot / SEATS;
    if number > state.round().number() {
        let params = params_for_next(
            &net.milestones,
            &rules(net, state),
            state,
            slot * BLOCK_TIME,
        )
        .expect("the values in force");
        return plan_round(state.ledger(), number, params).expect("a planned round");
    }
    state.round().clone()
}

/// The block in `slot` by the producer its round schedules, with the fields an honest forger
/// writes: `MHPF` its previous height on the chain, `MHP` the expected prevoted height, and the set
/// hash of the round with the registered consensus keys.
fn forge(
    net: &Net,
    state: &State,
    slot: u32,
    last_own: &std::collections::BTreeMap<Address, u32>,
) -> Vec<u8> {
    let tip = *state.tip();
    let round = round_for(net, state, slot);
    let producer = round.order()[usize::try_from(slot % SEATS).expect("an index")];
    let params = params_for_next(
        &net.milestones,
        &rules(net, state),
        state,
        slot * BLOCK_TIME,
    )
    .expect("the values in force");
    let rewards = RewardRules::from_params_in(&rules(net, state), params).expect("reward rules");
    let reward = rewards
        .tier_amount(round.rank_of(&producer).expect("a seated producer"))
        .expect("a tier")
        .units();
    let economics = block_economics(
        &EconomicsRules::from_params(params).expect("economics rules"),
        producer,
        Amount::new(reward),
        &[],
    )
    .expect("economic results");
    let entries: Vec<BodyEntry<'_>> = Vec::new();
    let summary = summarise_body(&entries).expect("a summary");
    let seats: Vec<(Address, KeyId)> = (round.seated().iter())
        .map(|v| (*v, public_key_of(&net.validator_of(v).consensus).key_id()))
        .collect();
    let chain = &net.chain_scope.chain;
    let header = BlockHeader {
        version: 1,
        timestamp: slot * BLOCK_TIME,
        height: tip.height + 1,
        previous_block: *tip.id.as_bytes(),
        number_of_transactions: summary.count,
        total_fee: 0,
        reward,
        payload_length: summary.payload_length,
        payload_root: summary.payload_root,
        witness_root: summary.witness_root,
        economics_hash: economics_hash(&economics.results()).expect("a hash"),
        producer: *producer.as_bytes(),
        max_height_previously_forged: last_own.get(&producer).copied().unwrap_or(0),
        max_height_prevoted: state
            .tally()
            .expect("a tally")
            .expected_max_height_prevoted(),
        validator_set_hash: validator_set_hash(chain.chain_id, &chain.genesis_hash, 0, &seats),
    };
    let id = header_id(&header).expect("an id");
    let signature = sign(
        &net.validator_of(&producer).consensus,
        &net.chain_scope.message(SigningTag::Block, id.as_bytes()),
    )
    .expect("a signature");
    encode_block::<&[u8]>(&header, &BlockWitness::Signature(signature), &[]).expect("a block")
}

fn start(net: &Net, scratch: &Scratch) -> (ChainStore, Restored) {
    let mut store = scratch.open();
    let restored = restore(&mut store, net, &net.pinned, &net.genesis.bytes).expect("a start");
    (store, restored)
}

/// The oracle: a fresh replay from the anchor over the stored blocks' producers and `MHPF`s (the
/// seated set of this chain never changes).
fn replay(net: &Net, store: &ChainStore, tip: u32) -> Tally {
    let params = chain_finality(&net.milestones)
        .expect("the parameters")
        .expect("a chain with the key");
    let genesis = net.genesis_state();
    let mut t = Tally::anchored(&params, 1, genesis.round().seated()).expect("anchored");
    let rows = store
        .database()
        .blocks(2, tip, tip)
        .expect("the stored blocks");
    assert_eq!(rows.len() as u32, tip.saturating_sub(1));
    for row in rows {
        t.apply(&HeaderVotes {
            height: row.block.height,
            producer: Address::from_bytes(row.block.producer),
            max_height_previously_forged: row.block.max_height_previously_forged,
            max_height_prevoted: row.block.max_height_prevoted,
            block_id: heartwood_crypto::blocks::BlockId::from_bytes(row.block.id),
        })
        .expect("a stored header");
    }
    t
}

#[test]
fn a_store_with_the_key_restarts_with_its_tally_and_its_full_journal_across_the_lift() {
    let net = Net::with_milestones(4, 2, milestones());
    let scratch = Scratch::new("fin24-tally-store");
    let (mut store, first) = start(&net, &scratch);
    assert_eq!(first.path, RestorePath::FirstStart);
    let mut state = first.state;
    assert!(
        state.tally().is_some(),
        "the tally is anchored at the genesis block"
    );
    let mut states = vec![state.clone()];
    let mut last_own = std::collections::BTreeMap::new();
    // Eighteen blocks over six rounds of four slots, with slots 6, 11, 12, 17 and 21 left empty.
    let slots = (1..24).filter(|s| ![6, 11, 12, 17, 21].contains(s));
    for slot in slots {
        let bytes = forge(&net, &state, slot, &last_own);
        let processed = net
            .process(&mut state, bytes, LATE)
            .unwrap_or_else(|error| panic!("slot {slot}: {error}"));
        last_own.insert(
            Address::from_bytes(processed.block.block.producer),
            state.height(),
        );
        let mut writer = store.begin().expect("a chunk");
        writer
            .write_applied(&processed.block, &state, &processed.applied)
            .expect("the block's rows");
        writer.commit().expect("the chunk");
        states.push(state.clone());
        drop(store);
        let (reopened, restored) = start(&net, &scratch);
        store = reopened;
        let height = state.height();
        assert_eq!(restored.path, RestorePath::FromRecords, "height {height}");
        assert_eq!(restored.reason, None, "height {height}");
        assert_eq!(restored.state, state, "height {height}");
        // Every undo record above the genesis block is back, below and from the lift alike.
        assert_eq!(
            restored.state.journal().len() as u32,
            height - 1,
            "the journal at height {height}"
        );
        assert_eq!(
            restored.state.tally(),
            Some(&replay(&net, &store, height)),
            "the replay at height {height}"
        );
    }
    let tally = state.tally().expect("a tally");
    assert!(tally.finalized_height() > 1, "finality advanced");
    assert!(state.height() > 10);
    // The restored state goes back to the genesis block through the stored undo records.
    let (_store, restored) = start(&net, &scratch);
    let mut back = restored.state;
    for height in (2..=state.height()).rev() {
        back.revert_last_block()
            .unwrap_or_else(|error| panic!("the revert of {height}: {error}"));
        assert_eq!(back, states[height as usize - 2], "reverted below {height}");
    }
}

/// The committed view holds the finality facts of the tip on a chain with the key, and none on a
/// chain without it.
#[test]
fn the_committed_view_holds_the_finality_facts_of_the_tally() {
    use heartwood_blockchain::Committed;
    use heartwood_blockchain::committed::TipFinality;

    let net = Net::with_milestones(4, 2, milestones());
    let mut state = net.genesis_state();
    let mut last_own = std::collections::BTreeMap::new();
    for slot in 1..14 {
        let bytes = forge(&net, &state, slot, &last_own);
        let processed = net.process(&mut state, bytes, LATE).expect("a block");
        last_own.insert(
            Address::from_bytes(processed.block.block.producer),
            state.height(),
        );
    }
    let tally = state.tally().expect("a tally");
    let view = Committed::from_state(&state, &net.milestones, Vec::new()).expect("a view");
    assert_eq!(
        view.finality,
        Some(TipFinality {
            finalized_height: tally.finalized_height(),
            expected_max_height_prevoted: tally.expected_max_height_prevoted(),
        })
    );
    assert!(tally.finalized_height() > 1);
    let advanced = view
        .advance(&state, &net.milestones, Vec::new(), false)
        .expect("a view");
    assert_eq!(advanced.finality, view.finality);

    let plain = Net::new(4, 2, common::Limits::default());
    let state = plain.genesis_state();
    assert!(state.tally().is_none());
    let view = Committed::from_state(&state, &plain.milestones, Vec::new()).expect("a view");
    assert_eq!(view.finality, None);
}

/// The round a block opens, asked of a copy of the state without its journal: every undo record is
/// read from the store with the lift of its height, and the copy taken back through them gives the
/// answer the journal gives.
#[test]
fn the_round_after_an_earlier_block_reads_the_lifted_undo_records_from_the_store() {
    use heartwood_blockchain::fork_round::{Records, round_after};

    let net = Net::with_milestones(4, 2, milestones());
    let scratch = Scratch::new("fin24-round-after");
    let (mut store, first) = start(&net, &scratch);
    let mut state = first.state;
    let mut last_own = std::collections::BTreeMap::new();
    let mut ids = Vec::new();
    for slot in (1..20).filter(|s| ![7, 10].contains(s)) {
        let bytes = forge(&net, &state, slot, &last_own);
        let processed = net.process(&mut state, bytes, LATE).expect("a block");
        last_own.insert(
            Address::from_bytes(processed.block.block.producer),
            state.height(),
        );
        let mut writer = store.begin().expect("a chunk");
        writer
            .write_applied(&processed.block, &state, &processed.applied)
            .expect("the block's rows");
        writer.commit().expect("the chunk");
        ids.push((state.height(), state.tip().id));
    }
    let forms = heartwood_state::persist::StoreForms::of(&net.milestones).expect("the forms");
    let database = store.database();
    let (height, id) = ids[ids.len() - 8];
    let round = state.round().number() + 1;
    let from_journal = round_after(&state, &net.milestones, (height, id), round, |_, _| {
        Err("the journal holds every record".to_owned())
    })
    .expect("the answer from the journal");
    let bare = state.clone_without_journal();
    let from_store = round_after(&bare, &net.milestones, (height, id), round, |at, round| {
        database.undo_of(at, round, &forms)
    })
    .expect("the answer from the store");
    assert_eq!(from_store, from_journal);
}

/// The rules of the network, owned by the node thread.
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

/// A node on the scratch store whose journal budget of one byte keeps only the newest undo record
/// in memory, the clock past every slot of the chain.
fn spawn_node(net: &Arc<Net>, scratch: &Scratch) -> Node {
    let config = NodeConfig {
        rules: Rules(Arc::clone(net)),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: 1,
    };
    let clock = Arc::new(ManualClock::new(10_000_000));
    Node::spawn(config, NodeParts::new(clock), BlockProcessor).expect("the node starts")
}

fn wait_height(handle: &NodeHandle, height: u32) {
    // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
    for _ in 0..6_000 {
        if handle.status().expect("a status").height >= height {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for height {height}");
}

/// Removals deeper than the in-memory journal on a chain with the key: every undo record but the
/// newest comes from the store and is read with the lift of its height. After each removal the
/// view's tip and finality facts are those of the earlier state, and a start on the store reads
/// back that state, its tally included; the node then starts again on the same store.
#[test]
fn removals_deeper_than_the_journal_read_the_lifted_undo_records_from_the_store() {
    let net = Arc::new(Net::with_milestones(4, 2, milestones()));
    let scratch = Scratch::new("fin24-remove");
    let mut state = net.genesis_state();
    let mut states = vec![state.clone()];
    let mut blocks = Vec::new();
    let mut last_own = std::collections::BTreeMap::new();
    // Thirteen blocks over four rounds of four slots, with slots 5 and 9 left empty.
    for slot in (1..16).filter(|s| ![5, 9].contains(s)) {
        let bytes = forge(&net, &state, slot, &last_own);
        let processed = net
            .process(&mut state, bytes.clone(), LATE)
            .unwrap_or_else(|error| panic!("slot {slot}: {error}"));
        last_own.insert(
            Address::from_bytes(processed.block.block.producer),
            state.height(),
        );
        blocks.push(bytes);
        states.push(state.clone());
    }
    let tip = state.height();
    assert_eq!(tip, 14);
    assert!(state.tally().expect("a tally").finalized_height() > 1);

    let node = spawn_node(&net, &scratch);
    let handle = node.handle();
    for bytes in &blocks {
        handle
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            )
            .expect("queued");
    }
    wait_height(&handle, tip);
    assert_eq!(handle.status().expect("a status").id, state.tip().id);
    node.stop().expect("a clean stop");

    let mut height = tip;
    for count in [3_u32, 4, 2, 4] {
        let node = spawn_node(&net, &scratch);
        let handle = node.handle();
        assert_eq!(
            handle.remove_blocks_blocking(count),
            Ok(count),
            "from {height}"
        );
        height -= count;
        let expected = &states[height as usize - 1];
        let committed = handle.committed();
        assert_eq!(committed.tip, *expected.tip(), "the view at {height}");
        let tally = expected.tally().expect("a tally");
        assert_eq!(
            committed.finality,
            Some(TipFinality {
                finalized_height: tally.finalized_height(),
                expected_max_height_prevoted: tally.expected_max_height_prevoted(),
            }),
            "the finality facts at {height}"
        );
        node.stop().expect("a clean stop");
        let (_store, restored) = start(&net, &scratch);
        assert_eq!(restored.state, *expected, "the store at {height}");
    }
    assert_eq!(height, 1, "every block above the genesis block was removed");
}

/// The honest chain of the removal test (thirteen blocks over four rounds, slots 5 and 9 empty)
/// applied to a node whose journal keeps one record; answers the node, the tip and the finalized
/// height the tally holds at the tip.
fn node_on_the_honest_chain(scratch: &Scratch) -> (Node, u32, u32) {
    let (_net, node, tip, finalized) = net_and_node_on_the_honest_chain(scratch);
    (node, tip, finalized)
}

/// [`node_on_the_honest_chain`], and the network it runs on, for a start on the same store.
fn net_and_node_on_the_honest_chain(scratch: &Scratch) -> (Arc<Net>, Node, u32, u32) {
    let net = Arc::new(Net::with_milestones(4, 2, milestones()));
    let mut state = net.genesis_state();
    let mut blocks = Vec::new();
    let mut last_own = std::collections::BTreeMap::new();
    for slot in (1..16).filter(|s| ![5, 9].contains(s)) {
        let bytes = forge(&net, &state, slot, &last_own);
        let processed = net
            .process(&mut state, bytes.clone(), LATE)
            .unwrap_or_else(|error| panic!("slot {slot}: {error}"));
        last_own.insert(
            Address::from_bytes(processed.block.block.producer),
            state.height(),
        );
        blocks.push(bytes);
    }
    let tip = state.height();
    let finalized = state.tally().expect("a tally").finalized_height();
    assert!(
        1 < finalized && finalized < tip,
        "the chain finalizes part of itself"
    );
    let node = spawn_node(&net, scratch);
    for bytes in blocks {
        node.handle()
            .handle_incoming_block(IncomingBlock { bytes }, false)
            .expect("queued");
    }
    wait_height(&node.handle(), tip);
    (net, node, tip, finalized)
}

/// The recorder of a chain with the key counts nothing on an honest chain, and nothing for a
/// removal that leaves the tip at the finalized height; a chain without the key has no recorder.
#[test]
fn the_shadow_recorder_counts_nothing_on_an_honest_chain_or_a_removal_to_the_finalized_height() {
    let scratch = Scratch::new("fin28-honest");
    let (node, tip, finalized) = node_on_the_honest_chain(&scratch);
    let reader = node
        .handle()
        .shadow_reader()
        .expect("a recorder on a chain with the key");
    assert_eq!(reader.counters(), ShadowCounters::default());
    let count = tip - finalized;
    assert_eq!(node.handle().remove_blocks_blocking(count), Ok(count));
    assert_eq!(node.handle().status().expect("a status").height, finalized);
    assert_eq!(reader.counters(), ShadowCounters::default());
    node.stop().expect("a clean stop");

    let bare = Arc::new(Net::with_milestones(4, 2, milestones_with_key(false)));
    let scratch = Scratch::new("fin28-inert");
    let node = spawn_node(&bare, &scratch);
    assert!(node.handle().shadow_reader().is_none());
    node.stop().expect("a clean stop");
}

/// A removal that leaves the tip one block below the finalized height is one would-be safety
/// event, and nothing else is counted.
#[test]
fn a_removal_below_the_finalized_height_is_counted() {
    let scratch = Scratch::new("fin28-below");
    let (node, tip, finalized) = node_on_the_honest_chain(&scratch);
    let reader = node.handle().shadow_reader().expect("a recorder");
    let count = tip - finalized + 1;
    assert_eq!(node.handle().remove_blocks_blocking(count), Ok(count));
    assert_eq!(
        reader.counters(),
        ShadowCounters {
            tip_below_finalized: 1,
            ..ShadowCounters::default()
        }
    );
    node.stop().expect("a clean stop");
}

/// A descent below the finalized height in two removals is one would-be safety event: the first
/// removal stops at the finalized height (nothing counted), the second takes the tip one below it.
/// The tally's own finalized height falls with the blocks, so the second removal alone does not
/// cross it.
#[test]
fn a_descent_below_the_finalized_height_in_two_removals_is_counted_once() {
    let scratch = Scratch::new("fin28-two");
    let (node, tip, finalized) = node_on_the_honest_chain(&scratch);
    let reader = node.handle().shadow_reader().expect("a recorder");
    let first = tip - finalized;
    assert_eq!(node.handle().remove_blocks_blocking(first), Ok(first));
    assert_eq!(reader.counters(), ShadowCounters::default());
    assert_eq!(node.handle().remove_blocks_blocking(1), Ok(1));
    assert_eq!(
        node.handle().status().expect("a status").height,
        finalized - 1
    );
    assert_eq!(
        reader.counters(),
        ShadowCounters {
            tip_below_finalized: 1,
            ..ShadowCounters::default()
        }
    );
    // Further removals start below the finalized height already: the same descent.
    assert_eq!(node.handle().remove_blocks_blocking(2), Ok(2));
    assert_eq!(reader.counters().tip_below_finalized, 1);
    node.stop().expect("a clean stop");
}

/// The same descent on a node that was started on the stored chain: the finalized height held at
/// the start is the mark, although the node applied no block itself.
#[test]
fn a_descent_below_the_finalized_height_in_two_removals_after_a_restart_is_counted_once() {
    let scratch = Scratch::new("fin28-restart");
    let (net, node, tip, finalized) = net_and_node_on_the_honest_chain(&scratch);
    node.stop().expect("a clean stop");
    let node = spawn_node(&net, &scratch);
    assert_eq!(node.handle().status().expect("a status").height, tip);
    let reader = node.handle().shadow_reader().expect("a recorder");
    assert_eq!(reader.counters(), ShadowCounters::default());
    let first = tip - finalized;
    assert_eq!(node.handle().remove_blocks_blocking(first), Ok(first));
    assert_eq!(reader.counters(), ShadowCounters::default());
    assert_eq!(node.handle().remove_blocks_blocking(1), Ok(1));
    assert_eq!(reader.counters().tip_below_finalized, 1);
    node.stop().expect("a clean stop");
}
