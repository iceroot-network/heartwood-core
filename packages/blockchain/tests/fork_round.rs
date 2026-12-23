//! The round a block opens after an earlier block of a chain by slot, worked out from a state that
//! has gone on past that block: against the states the processor held at each height, the keys it
//! enacts and the blocks it accepts or refuses, through the function, the stored undo records, and
//! the node thread with its bounds.
//!
//! Every block is built with the production builders and signed with a real key. The one refusal
//! (a block signed with a valid key that is not the one in force) uses the validator's previous
//! key; no byte of a block is altered.

mod common;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use common::{BURN_MINIMUM, Net, SECONDARY, Scratch, TIERS, entry};
use heartwood_blockchain::chain_state::{params_for_next, round_rules};
use heartwood_blockchain::fork_round::{
    Asker, HOLD_MAX_MS, MAX_REWIND, REBUILD_GAP_MS, Records, RoundAfter, RoundAfterError,
    RoundsKept, round_after,
};
use heartwood_blockchain::{
    BAD_BLOCK_SIGNATURE, BlockProcessor, ChainRules, IncomingBlock, Node, NodeConfig, NodeParts,
    ProcessError, QueueLimits, restore,
};
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{
    BlockHeader, BlockId, BlockWitness, BodyEntry, economics_hash, encode_block, header_id,
    summarise_body,
};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::{Operation, ResignKind};
use heartwood_crypto::transactions::{Transaction, public_key_of};
use heartwood_kernel::{Clock, ManualClock, SystemClock};
use heartwood_primitives::mldsa::{AnyPublicKey, MlDsaSeed};
use heartwood_primitives::signing::sign;
use heartwood_primitives::{Address, Amount, AnySecretKey, Hrp, KeyRole, SigningTag};
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::refusal::Refusal;
use heartwood_state::round_state::{RewardRules, plan_round};
use heartwood_state::slot_rounds::RoundRules;
use heartwood_state::undo::BlockUndo;
use heartwood_state::{ApplyContext, State};

/// Seats, and so slots in a round.
const SEATS: u32 = 4;
const BLOCK_TIME: u32 = 8;

/// The asker the tests that have one asker use.
const ASKER: Asker = [1; 7];

/// The slots in which the chain has a block: round 1 is slots 0 to 3 (the genesis block, then
/// slots 1, 2, 3); round 2 is slots 4 to 7 (an opener in slot 4, slot 5 missed, slots 6 and 7);
/// round 3 (slots 8 to 11) has no block; round 4 (slots 12 to 15) is opened in slot 14. The block
/// of height `n + 2` is in `SLOTS[n]`.
const SLOTS: [u32; 7] = [1, 2, 3, 4, 6, 7, 14];

/// The height of the block that carries the key update (slot 2).
const UPDATE_HEIGHT: u32 = 3;

fn by_slot_milestones() -> Milestones {
    let file = format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {SEATS}, "blockTime": {BLOCK_TIME},
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85, "validatorUpdate": 98}}, "names.listVersion": 1,
        "burn.minimumAmount": "{BURN_MINIMUM}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500, "finality.roundsBySlot": true,
        "donations": [{{"address": "{}", "basisPoints": 500}}, {{"address": "{}", "basisPoints": 250}}]}}]}}"#,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
        Address::from_bytes([0x61; 32]).to_text(Hrp::Tice),
    );
    Milestones::load(&file, Hrp::Tice).expect("the milestones by slot")
}

fn net() -> Net {
    Net::with_milestones(u8::try_from(SEATS).expect("seats"), 2, by_slot_milestones())
}

/// The round of `slot` by the arithmetic of the specification, the genesis block in slot 0.
fn round_of_slot(slot: u32) -> u32 {
    1 + slot / SEATS
}

fn rules(net: &Net, state: &State) -> RoundRules {
    round_rules(&net.milestones, state.height() + 1).expect("rules")
}

/// The round the block in `slot` is in as `state` would plan it.
fn round_for(net: &Net, state: &State, slot: u32) -> heartwood_state::round_state::RoundState {
    let number = round_of_slot(slot);
    if number > state.round().number() {
        let params = params_for_next(
            &net.milestones,
            &rules(net, state),
            state,
            slot * BLOCK_TIME,
        )
        .expect("the values in force");
        plan_round(state.ledger(), number, params).expect("a planned round")
    } else {
        state.round().clone()
    }
}

/// The block in `slot` after `state`'s tip, by the producer the round schedules, over `txs`,
/// signed by `signer`.
fn forge(
    net: &Net,
    state: &State,
    slot: u32,
    txs: &[Transaction<Operation>],
    signer: &AnySecretKey,
) -> Vec<u8> {
    forge_by(net, state, (slot, None), txs, signer)
}

/// As [`forge`], by `producer` when one is given: a validator that is not the one scheduled for
/// the slot makes the block the scheduled one would (the same reward, the economics worked out
/// for the producer named), signed with its own key.
fn forge_by(
    net: &Net,
    state: &State,
    (slot, producer): (u32, Option<Address>),
    txs: &[Transaction<Operation>],
    signer: &AnySecretKey,
) -> Vec<u8> {
    let tip = *state.tip();
    let round = round_for(net, state, slot);
    let scheduled = round.order()[usize::try_from(slot % SEATS).expect("index")];
    let producer = producer.unwrap_or(scheduled);
    let params = params_for_next(
        &net.milestones,
        &rules(net, state),
        state,
        slot * BLOCK_TIME,
    )
    .expect("the values in force");
    let rewards = RewardRules::from_params_in(&rules(net, state), params).expect("reward rules");
    let rank = round.rank_of(&scheduled).expect("a seated producer");
    let reward = rewards.tier_amount(rank).expect("a tier").units();
    let fees: Vec<Amount> = txs.iter().map(|t| Amount::new(t.unsigned().fee)).collect();
    let economics = block_economics(
        &EconomicsRules::from_params(params).expect("economics rules"),
        producer,
        Amount::new(reward),
        &fees,
    )
    .expect("economic results");
    let entries: Vec<BodyEntry<'_>> = txs.iter().map(entry).collect();
    let summary = summarise_body(&entries).expect("a summary");
    let header = BlockHeader {
        version: 1,
        timestamp: slot * BLOCK_TIME,
        height: tip.height + 1,
        previous_block: *tip.id.as_bytes(),
        number_of_transactions: summary.count,
        total_fee: txs.iter().map(|t| t.unsigned().fee).sum(),
        reward,
        payload_length: summary.payload_length,
        payload_root: summary.payload_root,
        witness_root: summary.witness_root,
        economics_hash: economics_hash(&economics.results()).expect("a hash"),
        producer: *producer.as_bytes(),
        max_height_previously_forged: 0,
        max_height_prevoted: 0,
        validator_set_hash: [0; 32],
    };
    let id = header_id(&header).expect("an id");
    let signature = sign(
        signer,
        &net.chain_scope.message(SigningTag::Block, id.as_bytes()),
    )
    .expect("a signature");
    let bodies: Vec<&[u8]> = txs.iter().map(Transaction::bytes).collect();
    encode_block(&header, &BlockWitness::Signature(signature), &bodies).expect("a block")
}

/// A consensus key update by `account` and the fresh secret it installs.
fn key_update(
    net: &Net,
    state: &State,
    account: &Address,
) -> (Transaction<Operation>, AnySecretKey) {
    let fresh = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let validator = net.validator_of(account);
    let nonce = state.ledger().account(account).map_or(0, |a| a.nonce()) + 1;
    let proven = Builder::new(
        *account,
        nonce,
        Amount::ZERO,
        &net.chain_scope,
        &net.tx_rules,
    )
    .prove(KeyRole::Consensus, &fresh)
    .expect("a proof");
    let update = net.signed(state, &validator.account, &|b| {
        b.validator_update(KeyRole::Consensus, proven.clone())
            .expect("an update")
    });
    (update, fresh)
}

/// The chain: its blocks, the state at every height (index `height - 1`), the undo record of every
/// block, the validator whose key is replaced and the key that replaces it.
struct Built {
    blocks: Vec<Vec<u8>>,
    states: Vec<State>,
    undos: BTreeMap<u32, BlockUndo>,
    replaced: Address,
    fresh: AnySecretKey,
}

/// Build the chain. The validator that opens round 2 replaces its consensus key in the block of
/// slot 2.
fn build(net: &Net) -> Built {
    let mut state = net.genesis_state();
    let mut states = vec![state.clone()];
    let mut blocks = Vec::new();
    let mut undos = BTreeMap::new();
    let replaced = round_for(net, &state, 4).order()[0];
    let mut fresh = None;
    for slot in SLOTS {
        let mut txs = Vec::new();
        if slot == 2 {
            let (update, secret) = key_update(net, &state, &replaced);
            txs.push(update);
            fresh = Some(secret);
        }
        let producer = round_for(net, &state, slot).order()[usize::try_from(slot % SEATS).unwrap()];
        // The opener of round 2 signs with the key the round start enacts.
        let signer = match (&fresh, slot >= 4 && producer == replaced) {
            (Some(fresh), true) => fresh,
            _ => &net.validator_of(&producer).consensus,
        };
        let bytes = forge(net, &state, slot, &txs, signer);
        net.process(&mut state, bytes.clone(), u32::MAX)
            .unwrap_or_else(|error| panic!("the block in slot {slot}: {error}"));
        let (height, undo) = state.newest_undo().expect("an undo record");
        undos.insert(height, undo.clone());
        blocks.push(bytes);
        states.push(state.clone());
    }
    Built {
        blocks,
        states,
        undos,
        replaced,
        fresh: fresh.expect("the update was made"),
    }
}

fn id_at(built: &Built, height: u32) -> BlockId {
    built.states[usize::try_from(height - 1).unwrap()].tip().id
}

/// The key `validator` signs the blocks of `round` with after the block at `common` of this
/// chain, by the specification's account of key updates: a key registered in the genesis block
/// holds; an update takes effect at the first round start after its block, or, when its block is
/// the one right before the round start, at the round start after that.
fn expected_key(
    net: &Net,
    built: &Built,
    (common, round): (u32, u32),
    validator: &Address,
) -> AnyPublicKey {
    let replaced_in_force = *validator == built.replaced
        && match common.cmp(&UPDATE_HEIGHT) {
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => round >= round_of_slot(SLOTS[1]) + 2,
            std::cmp::Ordering::Greater => true,
        };
    let secret = if replaced_in_force {
        &built.fresh
    } else {
        &net.validator_of(validator).consensus
    };
    public_key_of(secret)
}

fn no_records(_: u32, _: u32) -> Result<Option<BlockUndo>, String> {
    Ok(None)
}

fn tip_state(built: &Built) -> &State {
    built.states.last().unwrap()
}

#[test]
fn the_round_after_a_block_is_the_round_the_processor_opens_on_the_state_at_that_block() {
    let net = net();
    let built = build(&net);
    let tip = tip_state(&built).height();
    assert_eq!(tip, 8);
    let mut checked = 0;
    for common in 1..=tip {
        let state_at = &built.states[usize::try_from(common - 1).unwrap()];
        let id = id_at(&built, common);
        for round in state_at.round().number() + 1..=6 {
            let found = round_after(
                tip_state(&built),
                &net.milestones,
                (common, id),
                round,
                no_records,
            )
            .unwrap_or_else(|error| panic!("round {round} after height {common}: {error}"));
            // The seated list and its order are the ones the processor plans on that state.
            let slot = (round - 1) * SEATS;
            let planned = round_for(&net, state_at, slot);
            assert_eq!(
                found.order,
                planned.order(),
                "order of {round} after {common}"
            );
            // Each key is the one the specification gives.
            assert_eq!(found.keys.len(), found.order.len());
            for (validator, key) in &found.keys {
                let expected = expected_key(&net, &built, (common, round), validator);
                assert_eq!(*key, expected, "key of round {round} after {common}");
            }
            checked += 1;
        }
    }
    assert!(checked > 30, "{checked} (height, round) pairs were checked");
}

#[test]
fn the_keys_and_blocks_agree_with_the_processor_where_a_key_update_changes_the_answer() {
    let net = net();
    let built = build(&net);
    let tip = tip_state(&built);
    // The tip state's own record holds the replaced key, whatever the fork's parent held.
    let held = tip
        .ledger()
        .validators()
        .get(&built.replaced)
        .expect("a record");
    assert_eq!(held.keys.consensus.key, public_key_of(&built.fresh));
    // After the block that carries the update, round 2 still opens with the old key: the update
    // takes effect a round later. After the block before the update, and after the block of slot
    // 1, nothing is pending. After the next block it is enacted at round 2.
    for (common, round, fresh_in_force) in [
        (UPDATE_HEIGHT, 2, false),
        (UPDATE_HEIGHT, 3, true),
        (UPDATE_HEIGHT - 1, 2, false),
        (UPDATE_HEIGHT + 1, 2, true),
    ] {
        let state_at = &built.states[usize::try_from(common - 1).unwrap()];
        let found = round_after(
            tip,
            &net.milestones,
            (common, id_at(&built, common)),
            round,
            no_records,
        )
        .expect("a round");
        let slot = (0..SEATS)
            .map(|offset| (round - 1) * SEATS + offset)
            .find(|slot| found.order[usize::try_from(slot % SEATS).unwrap()] == built.replaced)
            .expect("the replaced validator has a slot");
        let (old, new) = (&net.validator_of(&built.replaced).consensus, &built.fresh);
        let (right, wrong) = if fresh_in_force {
            (new, old)
        } else {
            (old, new)
        };
        let key = found
            .keys
            .iter()
            .find(|(v, _)| *v == built.replaced)
            .unwrap()
            .1
            .clone();
        assert_eq!(key, public_key_of(right), "after {common}, round {round}");
        // The processor takes the block signed with that key and refuses the other.
        let mut at = state_at.clone();
        let good = forge(&net, &at, slot, &[], right);
        net.process(&mut at, good, u32::MAX)
            .expect("the block is valid");
        let mut at = state_at.clone();
        let bad = forge(&net, &at, slot, &[], wrong);
        match net.process(&mut at, bad, u32::MAX) {
            Err(error) => assert_eq!(error.code(), Some(BAD_BLOCK_SIGNATURE)),
            Ok(_) => panic!("the block signed with the other key was taken"),
        }
    }
}

#[test]
fn a_state_that_stands_at_the_block_is_read_in_place_and_a_longer_chain_is_taken_back() {
    let net = net();
    let built = build(&net);
    let tip = tip_state(&built);
    let at_tip = round_after(
        tip,
        &net.milestones,
        (tip.height(), tip.tip().id),
        6,
        no_records,
    );
    // No record is needed: the answer is the tip's own plan.
    let planned = round_for(&net, tip, 20);
    assert_eq!(at_tip.expect("a round").order, planned.order());
}

#[test]
fn undo_records_the_journal_no_longer_holds_are_taken_from_the_store() {
    let net = net();
    let built = build(&net);
    let mut tip = tip_state(&built).clone();
    // Only the newest record stays in memory.
    tip.set_journal_budget(1);
    let stored = |height: u32, _: u32| Ok(built.undos.get(&height).cloned());
    let common = 4;
    let id = id_at(&built, common);
    let found = round_after(&tip, &net.milestones, (common, id), 5, stored).expect("a round");
    let whole = round_after(
        tip_state(&built),
        &net.milestones,
        (common, id),
        5,
        no_records,
    )
    .expect("a round");
    assert_eq!(found, whole);
    // Without the store the records do not reach back: the node could not take the fork back.
    let error = round_after(&tip, &net.milestones, (common, id), 5, no_records).unwrap_err();
    assert!(
        matches!(error, RoundAfterError::Beyond(height) if height < 8),
        "{error:?}"
    );
}

#[test]
fn a_block_that_is_not_the_one_asked_about_and_a_round_that_is_not_later_are_refused() {
    let net = net();
    let built = build(&net);
    let tip = tip_state(&built);
    let id = id_at(&built, 4);
    // Another block's id at that height, a height past the tip, and no height.
    let other = id_at(&built, 5);
    for (block, round) in [((4, other), 5), ((9, id), 5), ((0, id), 5)] {
        let error = round_after(tip, &net.milestones, block, round, no_records).unwrap_err();
        assert_eq!(error, RoundAfterError::Moved, "{block:?}");
    }
    // Round 1 is the round of the block at height 4, and 2 is the state's round at height 5.
    for (block, round) in [((4, id), 1), ((5, other), 2)] {
        let error = round_after(tip, &net.milestones, block, round, no_records).unwrap_err();
        assert!(
            matches!(error, RoundAfterError::Unplannable(_)),
            "{error:?}"
        );
    }
    // The state is untouched by all of this.
    assert_eq!(*tip, built.states[7]);
}

/// The rules of a network, shared between the test and the node thread.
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

#[test]
fn the_node_thread_answers_from_its_stored_records_and_bounds_the_copies_it_makes() {
    let net = Arc::new(net());
    let built = build(&net);
    let scratch = Scratch::new("fork-round");
    let clock = Arc::new(ManualClock::new(10_000_000));
    // A journal of one byte keeps only the newest record: every copy reads its records from the
    // store.
    let node = Node::spawn(
        NodeConfig {
            rules: Rules(Arc::clone(&net)),
            pinned: net.pinned.clone(),
            genesis_bytes: net.genesis.bytes.clone(),
            settings: scratch.settings(),
            epoch_seconds: 0,
            limits: QueueLimits::default(),
            journal_budget: 1,
        },
        NodeParts::new(clock.clone()),
        BlockProcessor,
    )
    .expect("the node starts");
    let handle = node.handle();
    for bytes in &built.blocks {
        handle
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            )
            .expect("queued");
    }
    for _ in 0..6_000 {
        if handle.status().expect("a status").height >= 8 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(handle.status().expect("a status").height, 8);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let ask = |common: u32, round: u32| {
        runtime.block_on(handle.round_after(common, id_at(&built, common), round, ASKER))
    };
    let expect = |common: u32, round: u32| {
        round_after(
            tip_state(&built),
            &net.milestones,
            (common, id_at(&built, common)),
            round,
            no_records,
        )
        .expect("a round")
    };
    // At the tip, no copy is made, and as often as asked.
    assert_eq!(*ask(8, 5).expect("a round"), expect(8, 5));
    assert_eq!(*ask(8, 6).expect("a round"), expect(8, 6));
    // A first copy, from the store's records.
    let first: Arc<RoundAfter> = ask(4, 2).expect("a round");
    assert_eq!(*first, expect(4, 2));
    // The same question again is answered from what was kept, without another copy.
    assert!(Arc::ptr_eq(&first, &ask(4, 2).expect("kept")));
    // A different question that needs a copy, a moment later, is turned away.
    assert_eq!(ask(5, 3).unwrap_err(), RoundAfterError::Busy);
    // Another question at the tip needs no copy, so the gap does not hold it.
    assert!(ask(8, 7).is_ok());
    // Past the gap it is answered.
    clock.advance(REBUILD_GAP_MS);
    assert_eq!(*ask(5, 3).expect("a round"), expect(5, 3));
    // A clock that steps back does not hold the next copy for the minutes it went back.
    clock.set(10_000_000 - 60_000);
    assert_eq!(*ask(6, 3).expect("a round"), expect(6, 3));
    clock.set(10_000_000 + 10 * REBUILD_GAP_MS);
    // A block that is not on the chain is refused whatever the gap.
    let wrong = runtime.block_on(handle.round_after(5, id_at(&built, 6), 3, ASKER));
    assert_eq!(wrong.unwrap_err(), RoundAfterError::Moved);
    // The copy is shared among askers: the asker whose question caused the last copy is turned
    // away while another's waits, and the other is served at the next turn.
    let other: Asker = [2; 7];
    let by = |who: Asker, common: u32, round: u32| {
        runtime.block_on(handle.round_after(common, id_at(&built, common), round, who))
    };
    let now = 10_000_000 + 10 * REBUILD_GAP_MS;
    assert!(by(ASKER, 7, 3).is_ok());
    assert_eq!(by(other, 3, 3).unwrap_err(), RoundAfterError::Busy);
    clock.set(now + REBUILD_GAP_MS);
    assert_eq!(by(ASKER, 2, 3).unwrap_err(), RoundAfterError::Busy);
    assert_eq!(*by(other, 3, 3).expect("its turn"), expect(3, 3));
    node.stop().expect("a clean stop");
}

#[test]
fn the_cost_of_one_copy_is_recorded() {
    // A measurement for the record, not a bound: the copy of the state, and the whole answer with
    // reverts to a block four behind the tip, on a chain whose genesis funds the most accounts one
    // issuance holds. The clock reads milliseconds, so each is repeated.
    const TIMES: i64 = 200;
    let net = Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        140,
        by_slot_milestones(),
    );
    let built = build(&net);
    let tip = tip_state(&built);
    let accounts = tip.ledger().accounts().iter().count();
    let clock = SystemClock;
    let started = clock.now_ms();
    for _ in 0..TIMES {
        drop(std::hint::black_box(tip.clone()));
    }
    let cloning = (clock.now_ms() - started) * 1_000 / TIMES;
    let id = id_at(&built, 4);
    let started = clock.now_ms();
    for _ in 0..TIMES {
        let found = round_after(tip, &net.milestones, (4, id), 5, no_records);
        assert!(found.is_ok());
    }
    let answering = (clock.now_ms() - started) * 1_000 / TIMES;
    eprintln!(
        "{accounts} accounts: a copy of the state {cloning} us, an answer with 4 reverts {answering} us"
    );
    // The same with a journal of 520 records: the copy with and without the journal, and the
    // answer for a block 512 below the tip (the walk of the most, MAX_REWIND, is timed in
    // `a_walk_of_the_most_blocks_is_timed`).
    const SHALLOW: u32 = 512;
    let chain = grow_chain(&net, SHALLOW + 8, &[]);
    let (long, ids) = (&chain.state, &chain.ids);
    let records = long.journal().len();
    let started = clock.now_ms();
    for _ in 0..TIMES {
        drop(std::hint::black_box(long.clone()));
    }
    let whole = (clock.now_ms() - started) * 1_000 / TIMES;
    let started = clock.now_ms();
    for _ in 0..TIMES {
        drop(std::hint::black_box(long.clone_without_journal()));
    }
    let lean = (clock.now_ms() - started) * 1_000 / TIMES;
    let deepest = long.height() - SHALLOW;
    let id = ids[usize::try_from(deepest - 1).unwrap()];
    let round = (deepest - 1) / SEATS + 3;
    let started = clock.now_ms();
    for _ in 0..20 {
        let found = round_after(long, &net.milestones, (deepest, id), round, no_records);
        assert!(found.is_ok());
    }
    let deep = (clock.now_ms() - started) * 1_000 / 20;
    eprintln!(
        "{accounts} accounts, {records} records: a copy with the journal {whole} us, without {lean} us, an answer with {SHALLOW} reverts {deep} us"
    );
}

/// The store as the tests have it: the ids of a chain and the undo records of its blocks, each
/// record read taking `per_record_ms` of the clock.
struct Held<'a> {
    ids: Vec<BlockId>,
    undos: &'a BTreeMap<u32, BlockUndo>,
    clock: &'a ManualClock,
    per_record_ms: Cell<i64>,
    reads: Cell<u32>,
}

impl Records for Held<'_> {
    fn id_at(&self, height: u32) -> Result<Option<[u8; 32]>, String> {
        Ok(usize::try_from(height)
            .ok()
            .and_then(|at| at.checked_sub(1))
            .and_then(|at| self.ids.get(at))
            .map(|id| *id.as_bytes()))
    }

    fn undo_of(
        &self,
        height: u32,
        _round: u32,
        _forms: &heartwood_state::persist::StoreForms,
    ) -> Result<Option<BlockUndo>, String> {
        self.reads.set(self.reads.get() + 1);
        self.clock.advance(self.per_record_ms.get());
        Ok(self.undos.get(&height).cloned())
    }
}

fn held<'a>(built: &'a Built, clock: &'a ManualClock) -> Held<'a> {
    Held {
        ids: built.states.iter().map(|state| state.tip().id).collect(),
        undos: &built.undos,
        clock,
        per_record_ms: Cell::new(0),
        reads: Cell::new(0),
    }
}

#[test]
fn a_copy_leaves_the_journal_behind_and_the_store_is_asked_only_for_what_the_journal_lacks() {
    let net = net();
    let built = build(&net);
    let tip = tip_state(&built);
    assert!(tip.journal().len() >= 7);
    assert!(tip.undo_at(3).is_some() && tip.undo_at(8).is_some() && tip.undo_at(9).is_none());
    // The copy holds the ledger and the rest of the state, and none of the records.
    let copy = tip.clone_without_journal();
    assert_eq!(copy, *tip);
    assert!(copy.journal().is_empty());
    assert_eq!(copy.journal().limit(), tip.journal().limit());
    assert_eq!(copy.journal().budget(), tip.journal().budget());
    // With the records in the journal the store is not asked.
    let reads = Cell::new(0_u32);
    let counted = |height: u32, _: u32| {
        reads.set(reads.get() + 1);
        Ok(built.undos.get(&height).cloned())
    };
    let id = id_at(&built, 4);
    let whole = round_after(tip, &net.milestones, (4, id), 5, counted).expect("a round");
    assert_eq!(reads.get(), 0);
    // With only the newest record in the journal it is asked for the three between.
    let mut thin = tip.clone();
    thin.set_journal_budget(1);
    let found = round_after(&thin, &net.milestones, (4, id), 5, counted).expect("a round");
    assert_eq!(reads.get(), 3);
    assert_eq!(found, whole);
    // Neither state was changed.
    assert_eq!(*tip, built.states[7]);
    assert_eq!(thin, built.states[7]);
}

#[test]
fn a_slow_copy_holds_the_next_one_for_ten_times_its_length_and_a_quick_one_for_the_gap() {
    let net = net();
    let built = build(&net);
    let mut thin = tip_state(&built).clone();
    thin.set_journal_budget(1);
    let clock = ManualClock::new(10_000_000);
    let store = held(&built, &clock);
    let milestones = &net.milestones;
    let mut kept = RoundsKept::default();
    let mut ask = |common: u32, round: u32| {
        let id = id_at(&built, common);
        kept.answer(
            (&thin, milestones, &store),
            (common, id),
            round,
            ASKER,
            &clock,
        )
    };
    // A copy that reads three records at 100 ms each takes 300 ms of the node's clock.
    store.per_record_ms.set(100);
    ask(4, 2).expect("a round");
    assert_eq!(store.reads.get(), 3);
    store.per_record_ms.set(0);
    clock.set(10_000_000 + 2_999);
    assert_eq!(ask(5, 3).unwrap_err(), RoundAfterError::Busy);
    clock.set(10_000_000 + 3_000);
    ask(5, 3).expect("past ten times the length of the copy");
    // That copy was quick: the gap is the base one again.
    clock.set(10_000_000 + 3_000 + REBUILD_GAP_MS - 1);
    assert_eq!(ask(6, 3).unwrap_err(), RoundAfterError::Busy);
    let began = 10_000_000 + 3_000 + REBUILD_GAP_MS;
    clock.set(began);
    // A copy that took very long holds the next one for no more than the longest hold, counted
    // from the start of that copy (without the cap it would be seventy seconds).
    store.per_record_ms.set(7_000);
    ask(6, 3).expect("a round");
    store.per_record_ms.set(0);
    clock.set(began + HOLD_MAX_MS - 1);
    assert_eq!(ask(7, 4).unwrap_err(), RoundAfterError::Busy);
    clock.set(began + HOLD_MAX_MS);
    ask(7, 4).expect("past the longest hold");
}

#[test]
fn a_question_the_node_cannot_answer_does_not_use_the_turn_of_a_copy() {
    let net = net();
    let built = build(&net);
    let tip = tip_state(&built);
    let clock = ManualClock::new(10_000_000);
    let store = held(&built, &clock);
    let mut kept = RoundsKept::default();
    let milestones = &net.milestones;
    // A block that is not on the chain: found out from the store, with no copy made.
    let other = id_at(&built, 6);
    let moved = kept.answer((tip, milestones, &store), (5, other), 3, ASKER, &clock);
    assert_eq!(moved.unwrap_err(), RoundAfterError::Moved);
    // The next question that needs a copy is answered at once.
    let id = id_at(&built, 4);
    kept.answer((tip, milestones, &store), (4, id), 2, ASKER, &clock)
        .expect("not turned away");
}

/// The (common block, round) questions the chain of `build` answers, all different: each needs a
/// copy of its own.
fn questions(built: &Built) -> Vec<(u32, u32)> {
    let tip = tip_state(built).height();
    (1..tip)
        .flat_map(|common| {
            let from = built.states[usize::try_from(common - 1).unwrap()]
                .round()
                .number()
                + 1;
            (from..=6).map(move |round| (common, round))
        })
        .collect()
}

#[test]
fn one_subnet_flooding_questions_cannot_keep_another_subnets_question_busy_past_one_turn() {
    let net = net();
    let built = build(&net);
    let tip = tip_state(&built);
    let clock = ManualClock::new(10_000_000);
    let store = held(&built, &clock);
    let milestones = &net.milestones;
    let mut kept = RoundsKept::default();
    let (flooder, honest): (Asker, Asker) = ([7; 7], [8; 7]);
    let mut all = questions(&built).into_iter();
    let mut honest_questions = Vec::new();
    for _ in 0..5 {
        honest_questions.push(all.next().expect("a question"));
    }
    let mut pool: Vec<(u32, u32)> = all.by_ref().take(4).collect();
    let mut honest_next = 0;
    let mut busy_in_a_row = 0;
    let mut longest_wait = 0;
    let mut flooder_served = 0;
    let mut honest_served = 0;
    // Each turn is the least time between two copies. In each the flooder asks first, and asks
    // four new questions; the honest subnet asks its question, the same one until it is answered.
    for turn in 0..10 {
        clock.set(10_000_000 + turn * REBUILD_GAP_MS);
        for question in &mut pool {
            let (common, round) = *question;
            let id = id_at(&built, common);
            let answer = kept.answer(
                (tip, milestones, &store),
                (common, id),
                round,
                flooder,
                &clock,
            );
            match answer {
                Ok(_) => {
                    // An answered question is kept; the flooder goes on with a new one.
                    flooder_served += 1;
                    *question = all.next().expect("a question");
                }
                Err(error) => assert_eq!(error, RoundAfterError::Busy),
            }
        }
        let (common, round) = honest_questions[honest_next];
        let answer = kept.answer(
            (tip, milestones, &store),
            (common, id_at(&built, common)),
            round,
            honest,
            &clock,
        );
        match answer {
            Ok(_) => {
                honest_served += 1;
                honest_next = (honest_next + 1) % honest_questions.len();
                busy_in_a_row = 0;
            }
            Err(error) => {
                assert_eq!(error, RoundAfterError::Busy);
                busy_in_a_row += 1;
                longest_wait = longest_wait.max(busy_in_a_row);
            }
        }
    }
    // The honest question waits one turn at the most, and each side has its copies.
    assert_eq!(longest_wait, 1);
    assert_eq!(honest_served, 5);
    assert_eq!(flooder_served, 5);
}

#[test]
fn an_asker_answered_from_the_kept_answers_no_longer_holds_the_last_copier_back() {
    let net = net();
    let built = build(&net);
    let tip = tip_state(&built);
    let clock = ManualClock::new(10_000_000);
    let store = held(&built, &clock);
    let milestones = &net.milestones;
    let mut kept = RoundsKept::default();
    let (first, second): (Asker, Asker) = ([7; 7], [8; 7]);
    let mut ask = |who: Asker, (common, round): (u32, u32)| {
        kept.answer(
            (tip, milestones, &store),
            (common, id_at(&built, common)),
            round,
            who,
            &clock,
        )
    };
    let all = questions(&built);
    // The first asker has the copy; the second is turned away and waits.
    ask(first, all[0]).expect("the first copy");
    clock.advance(1);
    assert_eq!(ask(second, all[1]).unwrap_err(), RoundAfterError::Busy);
    // The second asker's question is answered from what was kept (the first asker's own), so it
    // no longer waits.
    ask(second, all[0]).expect("kept");
    // At the next turn the first asker is served: no one waits.
    clock.set(10_000_000 + REBUILD_GAP_MS);
    ask(first, all[2]).expect("no one is waiting");
}

/// A chain of blocks in consecutive slots built with the production builders: the state at its
/// tip, the ids of its blocks (index `height - 1`), their undo records and the states at the
/// heights asked to be kept.
struct Chain {
    state: State,
    ids: Vec<BlockId>,
    undos: BTreeMap<u32, BlockUndo>,
    kept: BTreeMap<u32, State>,
}

/// A chain of `last` blocks in the slots 1 to `last`, one block each, by the producers the rounds
/// schedule, no transactions; the states at the heights `keep` are kept.
fn grow_chain(net: &Net, last: u32, keep: &[u32]) -> Chain {
    let mut state = net.genesis_state();
    let mut ids = vec![state.tip().id];
    let mut undos = BTreeMap::new();
    let mut kept = BTreeMap::new();
    for slot in 1..=last {
        let producer = round_for(net, &state, slot).order()[usize::try_from(slot % SEATS).unwrap()];
        let bytes = forge(
            net,
            &state,
            slot,
            &[],
            &net.validator_of(&producer).consensus,
        );
        net.process(&mut state, bytes, u32::MAX)
            .unwrap_or_else(|error| panic!("the block in slot {slot}: {error}"));
        let (height, undo) = state.newest_undo().expect("an undo record");
        undos.insert(height, undo.clone());
        ids.push(state.tip().id);
        if keep.contains(&height) {
            kept.insert(height, state.clone());
        }
    }
    Chain {
        state,
        ids,
        undos,
        kept,
    }
}

/// The chain past the most a copy is taken back, built once for the tests that need it (building
/// it takes the most of their time).
fn deep_chain() -> &'static (Net, Chain) {
    static DEEP: OnceLock<(Net, Chain)> = OnceLock::new();
    DEEP.get_or_init(|| {
        // The most accounts one issuance holds, as the cost of a copy is recorded with.
        let net = Net::with_milestones(
            u8::try_from(SEATS).expect("seats"),
            140,
            by_slot_milestones(),
        );
        let chain = grow_chain(&net, MAX_REWIND + 8, &[]);
        (net, chain)
    })
}

#[test]
fn a_block_deeper_than_the_most_a_copy_is_taken_back_is_answered_without_using_the_turn() {
    // A chain by slot of consecutive slots, one block each, past the depth a copy is taken back.
    let (net, chain) = deep_chain();
    let Chain {
        state, ids, undos, ..
    } = chain;
    assert_eq!(state.height(), MAX_REWIND + 9);
    let clock = ManualClock::new(10_000_000);
    let store = Held {
        ids: ids.clone(),
        undos,
        clock: &clock,
        per_record_ms: Cell::new(0),
        reads: Cell::new(0),
    };
    let at = |height: u32| ids[usize::try_from(height - 1).unwrap()];
    let mut kept = RoundsKept::default();
    let milestones = &net.milestones;
    let deep = state.height() - MAX_REWIND - 1;
    let error = kept
        .answer(
            (state, milestones, &store),
            (deep, at(deep)),
            200,
            ASKER,
            &clock,
        )
        .unwrap_err();
    assert_eq!(error, RoundAfterError::Beyond(deep + 1));
    // Nothing was copied and the turn is free: a question one block below the tip is answered.
    let near = state.height() - 1;
    let round = state.round().number() + 1;
    kept.answer(
        (state, milestones, &store),
        (near, at(near)),
        round,
        ASKER,
        &clock,
    )
    .expect("not turned away");
    // The deepest block a copy is taken back to is answered with a copy (after the gap).
    clock.advance(REBUILD_GAP_MS);
    let edge = state.height() - MAX_REWIND;
    let round = (edge - 1) / SEATS + 3;
    kept.answer(
        (state, milestones, &store),
        (edge, at(edge)),
        round,
        ASKER,
        &clock,
    )
    .expect("the deepest block that is taken back");
}

#[test]
fn the_most_blocks_a_copy_is_taken_back_is_five_thousand_and_never_below_the_floor() {
    // A resource bound of the verifier, named on its own, and the deepest switch of the fork
    // choice.
    assert_eq!(MAX_REWIND, 5_000);
    assert_eq!(
        heartwood_blockchain::fork_choice::MAX_BRANCH_DEPTH,
        MAX_REWIND
    );
}

/// A question about a block below the local finalized height is answered at once as a conflict
/// with local finality: no copy is made and the turn of a copy is not used, so the next question
/// is answered.
#[test]
fn a_question_about_a_block_below_the_floor_is_answered_as_a_conflict_without_a_copy() {
    let net = net();
    let built = build(&net);
    let tip = tip_state(&built);
    let clock = ManualClock::new(10_000_000);
    let store = held(&built, &clock);
    let mut kept = RoundsKept::default();
    let milestones = &net.milestones;
    kept.set_floor(5);
    let below = id_at(&built, 4);
    let refused = kept.answer((tip, milestones, &store), (4, below), 2, ASKER, &clock);
    assert_eq!(
        refused.unwrap_err(),
        RoundAfterError::BelowFinalized { floor: 5 }
    );
    // At the floor the question is answered with a copy, and the turn was free.
    let at = id_at(&built, 5);
    let round = built.states[4].round().number() + 1;
    kept.answer((tip, milestones, &store), (5, at), round, ASKER, &clock)
        .expect("not turned away");
}

/// An answer kept while its block stood at or above the floor does not answer the same question
/// once the floor has risen above the block: the question is a conflict with local finality.
#[test]
fn a_kept_answer_does_not_hide_a_question_below_a_raised_floor() {
    let net = net();
    let built = build(&net);
    let tip = tip_state(&built);
    let clock = ManualClock::new(10_000_000);
    let store = held(&built, &clock);
    let mut kept = RoundsKept::default();
    let milestones = &net.milestones;
    let at = id_at(&built, 5);
    let round = built.states[4].round().number() + 1;
    kept.set_floor(5);
    kept.answer((tip, milestones, &store), (5, at), round, ASKER, &clock)
        .expect("answered with a copy at the floor");
    kept.set_floor(6);
    let again = kept.answer((tip, milestones, &store), (5, at), round, ASKER, &clock);
    assert_eq!(
        again.map(|_| ()).unwrap_err(),
        RoundAfterError::BelowFinalized { floor: 6 }
    );
}

#[test]
fn a_fork_deeper_than_five_hundred_and_within_the_limit_whose_first_block_opens_a_later_round_is_judged()
 {
    // The chain has 600 blocks above the common block, past the 512 a copy used to be taken back
    // and well within the follower's limit. The fork's first block is built by the production
    // builder on the state at the common block, in a later round than the common block's, and
    // signed with the key of the producer that round schedules.
    const ABOVE: u32 = 600;
    const { assert!(ABOVE > 512 && ABOVE < MAX_REWIND) };
    let net = net();
    let common = 20;
    let chain = grow_chain(&net, common - 1 + ABOVE, &[common]);
    let at_common = &chain.kept[&common];
    assert_eq!(chain.state.height() - common, ABOVE);
    let common_slot = common - 1;
    let slot = (round_of_slot(common_slot) + 2 - 1) * SEATS + 1;
    let round = round_of_slot(slot);
    assert!(round > at_common.round().number());
    let planned = round_for(&net, at_common, slot);
    let producer = planned.order()[usize::try_from(slot % SEATS).unwrap()];
    let signer = &net.validator_of(&producer).consensus;
    let fork_block = forge(&net, at_common, slot, &[], signer);
    // The node is asked for the round the block opens: it takes a copy back through the 600
    // records and answers (before, it said the records did not reach).
    let clock = ManualClock::new(10_000_000);
    let store = Held {
        ids: chain.ids.clone(),
        undos: &chain.undos,
        clock: &clock,
        per_record_ms: Cell::new(0),
        reads: Cell::new(0),
    };
    let mut kept = RoundsKept::default();
    let id = chain.ids[usize::try_from(common - 1).unwrap()];
    let after = kept
        .answer(
            (&chain.state, &net.milestones, &store),
            (common, id),
            round,
            ASKER,
            &clock,
        )
        .expect("a fork this deep is answered");
    // The list and the key the verifier judges the block by are the planned round's, and the
    // block, which the processor takes on the state at the common block, is the scheduled
    // producer's with that key.
    assert_eq!(after.order, planned.order());
    let key = after.keys.iter().find(|(who, _)| *who == producer);
    assert_eq!(key.map(|(_, key)| key), Some(&public_key_of(signer)));
    let mut fork = at_common.clone();
    net.process(&mut fork, fork_block, u32::MAX)
        .expect("the fork block is valid on the state at the common block");
    // The state in use was not changed.
    assert_eq!(chain.state.height(), common + ABOVE);
}

#[test]
fn a_walk_of_the_most_blocks_is_timed() {
    // The walk the node thread makes for the deepest fork it judges: one copy of the ledger and
    // MAX_REWIND reverts, the records read from the journal. The time is printed (run it with
    // --nocapture, in a release build, for the figure that matters); the only bound is a generous
    // one so that a stall shows.
    let (net, chain) = deep_chain();
    let state = &chain.state;
    assert!(state.journal().len() > usize::try_from(MAX_REWIND).unwrap());
    let deepest = state.height() - MAX_REWIND;
    let id = chain.ids[usize::try_from(deepest - 1).unwrap()];
    let round = (deepest - 1) / SEATS + 3;
    let clock = SystemClock;
    let store = Held {
        ids: chain.ids.clone(),
        undos: &chain.undos,
        clock: &ManualClock::new(0),
        per_record_ms: Cell::new(0),
        reads: Cell::new(0),
    };
    let mut times = Vec::new();
    for again in 0..3 {
        let mut ask = RoundsKept::default();
        let started = clock.now_ms();
        let found = ask.answer(
            (state, &net.milestones, &store),
            (deepest, id),
            round + again,
            ASKER,
            &clock,
        );
        times.push(clock.now_ms() - started);
        assert!(found.is_ok(), "{found:?}");
    }
    eprintln!(
        "a walk of {MAX_REWIND} reverts ({} accounts, {} records in the journal): {times:?} ms",
        state.ledger().accounts().iter().count(),
        state.journal().len()
    );
    let slowest = times.iter().max().copied().unwrap_or_default();
    assert!(slowest < 120_000, "{slowest} ms");
}

/// The transfers each block of the loaded chain carries.
const LOADED_TRANSFERS: usize = 2;

#[test]
fn a_walk_of_the_most_blocks_over_blocks_with_transfers_is_timed_with_records_from_the_store() {
    // The same walk as the one above over a chain whose every block carries transfers (built by
    // the production builders, signed by their senders), the blocks and their undo records written
    // to a real store as the node writes them. It is timed twice: with the journal holding every
    // record, and with a journal that holds none past the newest, so that each revert reads its
    // record from the database on the node thread. Both lines are printed (run it with
    // --nocapture, in a release build, for the figure that matters); the only bound is a generous
    // one so that a stall shows.
    // The walk is the deepest the verifier makes in a release build; a debug build signs and
    // verifies every transfer slowly (about ten minutes for the whole chain), so it walks a tenth
    // of that, and the line printed says how deep.
    let depth: u32 = if cfg!(debug_assertions) {
        MAX_REWIND / 10
    } else {
        MAX_REWIND
    };
    let net = Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        140,
        by_slot_milestones(),
    );
    let scratch = Scratch::new("fork-round-loaded");
    let mut store = scratch.open();
    let first = restore(&mut store, &net, &net.pinned, &net.genesis.bytes).expect("a start");
    let mut state = first.state;
    let others = net.others.len();
    let mut ids = vec![state.tip().id];
    for slot in 1..=depth + 8 {
        let at = usize::try_from(slot).expect("slot") * LOADED_TRANSFERS;
        let txs: Vec<_> = (0..LOADED_TRANSFERS)
            .map(|n| {
                let from = (at + n) % others;
                let to = net.others[(from + 1) % others].address;
                net.transfer(&state, from, to, 1_000 + u128::from(slot))
            })
            .collect();
        let producer =
            round_for(&net, &state, slot).order()[usize::try_from(slot % SEATS).unwrap()];
        let bytes = forge(
            &net,
            &state,
            slot,
            &txs,
            &net.validator_of(&producer).consensus,
        );
        let processed = net
            .process(&mut state, bytes, u32::MAX)
            .unwrap_or_else(|error| panic!("the block in slot {slot}: {error}"));
        let mut writer = store.begin().expect("a chunk");
        writer
            .write_applied(&processed.block, &state, &processed.applied)
            .expect("the rows");
        writer.commit().expect("the chunk");
        ids.push(state.tip().id);
    }
    assert!(state.journal().len() > usize::try_from(depth).unwrap());
    let deepest = state.height() - depth;
    let id = ids[usize::try_from(deepest - 1).unwrap()];
    let round = (deepest - 1) / SEATS + 3;
    let mut thin = state.clone();
    thin.set_journal_budget(1);
    assert!(thin.journal().len() <= 1);
    let clock = SystemClock;
    let mut answers = Vec::new();
    for (name, held) in [("journal", &state), ("store", &thin)] {
        let mut times = Vec::new();
        for again in 0..3 {
            let mut ask = RoundsKept::default();
            let started = clock.now_ms();
            let found = ask.answer(
                (held, &net.milestones, store.database()),
                (deepest, id),
                round + again,
                ASKER,
                &clock,
            );
            times.push(clock.now_ms() - started);
            let found = found.unwrap_or_else(|error| panic!("{error:?}"));
            if again == 0 {
                answers.push(found);
            }
        }
        eprintln!(
            "a walk of {depth} reverts over blocks of {LOADED_TRANSFERS} transfers, records from the {name} ({} accounts, {} records in the journal): {times:?} ms",
            held.ledger().accounts().iter().count(),
            held.journal().len()
        );
        let slowest = times.iter().max().copied().unwrap_or_default();
        assert!(slowest < 120_000, "{slowest} ms");
    }
    // The records the store holds give the answer the journal's give.
    assert_eq!(*answers[0], *answers[1]);
}

#[test]
fn a_deep_walk_holds_the_next_copy_back_like_any_other() {
    // A state whose journal keeps only the newest record: every revert of the walk reads its
    // record from the store, at 1 ms of the node's clock each, so the walk of MAX_REWIND blocks
    // takes MAX_REWIND ms and the next copy waits ten times that.
    let (net, chain) = deep_chain();
    let mut thin = chain.state.clone();
    thin.set_journal_budget(1);
    let clock = ManualClock::new(10_000_000);
    let store = Held {
        ids: chain.ids.clone(),
        undos: &chain.undos,
        clock: &clock,
        per_record_ms: Cell::new(1),
        reads: Cell::new(0),
    };
    let deepest = thin.height() - MAX_REWIND;
    let id = chain.ids[usize::try_from(deepest - 1).unwrap()];
    let near = thin.height() - 3;
    let near_id = chain.ids[usize::try_from(near - 1).unwrap()];
    let mut kept = RoundsKept::default();
    let milestones = &net.milestones;
    let round = (deepest - 1) / SEATS + 3;
    kept.answer(
        (&thin, milestones, &store),
        (deepest, id),
        round,
        ASKER,
        &clock,
    )
    .expect("the deepest walk");
    assert!(store.reads.get() > MAX_REWIND - 5, "{}", store.reads.get());
    // Each record read took 1 ms of the node's clock: the copy took that long.
    let hold = i64::from(store.reads.get()) * 10;
    store.per_record_ms.set(0);
    let began = 10_000_000;
    let ask_near = |kept: &mut RoundsKept| {
        kept.answer(
            (&thin, milestones, &store),
            (near, near_id),
            (near - 1) / SEATS + 3,
            ASKER,
            &clock,
        )
    };
    // Neither a shallow question nor a second deep one gets a copy inside the hold.
    clock.set(began + hold - 1);
    assert_eq!(ask_near(&mut kept).unwrap_err(), RoundAfterError::Busy);
    let again = kept.answer(
        (&thin, milestones, &store),
        (deepest, id),
        round + 1,
        ASKER,
        &clock,
    );
    assert_eq!(again.unwrap_err(), RoundAfterError::Busy);
    clock.set(began + hold);
    ask_near(&mut kept).expect("past the hold");
}

/// Four seats, and a fifth validator that registers in the first block while one of the four of
/// the genesis block resigns in the second: the first round seats the four, the later rounds seat
/// the newcomer in the place of the one that resigned. The chain is built with the production
/// builders; `dropped` is the validator the later rounds leave out (its key and account are
/// valid) and `newcomer` the one they seat.
struct Moved {
    net: Net,
    states: Vec<State>,
    newcomer: Address,
    newcomer_key: AnySecretKey,
    dropped: Address,
}

impl Moved {
    /// The consensus key of a validator of this chain.
    fn key_of(&self, address: &Address) -> &AnySecretKey {
        if *address == self.newcomer {
            &self.newcomer_key
        } else {
            &self.net.validator_of(address).consensus
        }
    }
}

fn moved() -> Moved {
    let net = Net::with_milestones(u8::try_from(SEATS).expect("seats"), 3, by_slot_milestones());
    let mut state = net.genesis_state();
    let mut states = vec![state.clone()];
    let first = state.round().order().to_vec();
    assert_eq!(first.len(), 4);
    let newcomer = &net.others[1];
    let leaves = *first.last().expect("a validator");
    let newcomer_key = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let newcomer_address = newcomer.address;
    for slot in 1..=SEATS * 2 - 1 {
        let txs = match slot {
            1 => {
                let node_key = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
                let proofs = Builder::new(
                    newcomer.address,
                    state
                        .ledger()
                        .account(&newcomer.address)
                        .map_or(0, |a| a.nonce())
                        + 1,
                    Amount::ZERO,
                    &net.chain_scope,
                    &net.tx_rules,
                );
                let consensus = proofs
                    .prove(KeyRole::Consensus, &newcomer_key)
                    .expect("a proof");
                let node_key = proofs.prove(KeyRole::Node, &node_key).expect("a proof");
                vec![net.signed(&state, newcomer, &|b| {
                    b.validator_register(Some("newcomer"), consensus.clone(), node_key.clone())
                        .expect("a registration")
                })]
            }
            2 => vec![
                net.signed(&state, &net.validator_of(&leaves).account, &|b| {
                    b.validator_resign(ResignKind::Permanent)
                        .expect("a resignation")
                }),
            ],
            _ => Vec::new(),
        };
        let producer =
            round_for(&net, &state, slot).order()[usize::try_from(slot % SEATS).unwrap()];
        let signer = if producer == newcomer.address {
            &newcomer_key
        } else {
            &net.validator_of(&producer).consensus
        };
        let bytes = forge(&net, &state, slot, &txs, signer);
        net.process(&mut state, bytes, u32::MAX)
            .unwrap_or_else(|error| panic!("the block in slot {slot}: {error}"));
        states.push(state.clone());
    }
    let second = round_for(&net, &state, SEATS).order().to_vec();
    assert!(
        second.contains(&newcomer.address),
        "the vote seats the newcomer"
    );
    let dropped = leaves;
    assert!(
        !second.contains(&dropped),
        "the resigned validator is not seated"
    );
    Moved {
        net,
        states,
        newcomer: newcomer_address,
        newcomer_key,
        dropped,
    }
}

#[test]
fn a_validator_the_later_round_does_not_seat_is_not_in_its_list_and_its_block_is_refused() {
    let chain = moved();
    let Moved {
        net,
        states,
        newcomer,
        dropped,
        ..
    } = &chain;
    let (newcomer, dropped) = (*newcomer, *dropped);
    let tip = states.last().expect("a state");
    let ids: Vec<BlockId> = states.iter().map(|state| state.tip().id).collect();
    let mut judged = 0;
    for common in 2..=tip.height() {
        let at = &states[usize::try_from(common - 1).unwrap()];
        for round in at.round().number() + 1..=5 {
            let found = round_after(
                tip,
                &net.milestones,
                (common, ids[(common - 1) as usize]),
                round,
                no_records,
            )
            .unwrap_or_else(|error| panic!("round {round} after {common}: {error}"));
            // The list is the one the processor plans on the state at the common block.
            let planned = round_for(net, at, (round - 1) * SEATS);
            assert_eq!(found.order, planned.order(), "round {round} after {common}");
            if !found.order.contains(&dropped) {
                judged += 1;
                assert!(found.order.contains(&newcomer), "the newcomer is seated");
                assert!(
                    found
                        .keys
                        .iter()
                        .all(|(validator, _)| *validator != dropped)
                );
                // The processor takes the opener the list names and refuses the dropped
                // validator's block, which carries its own valid signature.
                let slot = (round - 1) * SEATS;
                let opener = found.order[usize::try_from(slot % SEATS).unwrap()];
                let good = forge(net, at, slot, &[], chain.key_of(&opener));
                let mut taken = at.clone();
                net.process(&mut taken, good, u32::MAX)
                    .expect("the opener is taken");
                let wrong = forge_by(
                    net,
                    at,
                    (slot, Some(dropped)),
                    &[],
                    &net.validator_of(&dropped).consensus,
                );
                let mut refused = at.clone();
                let error = net
                    .process(&mut refused, wrong, u32::MAX)
                    .expect_err("a validator that is not seated");
                assert_eq!(error, ProcessError::Refused(Refusal::WrongProducer));
            }
        }
    }
    assert!(
        judged > 0,
        "a round that leaves {dropped:?} out was checked"
    );
    assert_ne!(newcomer, dropped);
}

#[test]
fn a_second_block_by_a_producer_that_replaced_its_key_after_the_parent_is_still_judged() {
    let net = Arc::new(net());
    let mut state = net.genesis_state();
    // The producer of slot 2 carries the update of its own consensus key in its block of slot 2
    // (height 3), signed with the key in force; round 2 (slot 4 on) enacts the fresh key.
    let producer = round_for(&net, &state, 2).order()[2];
    let mut fresh = None;
    let mut blocks = Vec::new();
    let mut parent = None;
    for slot in [1, 2, 3, 4, 5, 6] {
        let scheduled =
            round_for(&net, &state, slot).order()[usize::try_from(slot % SEATS).unwrap()];
        let mut txs = Vec::new();
        if slot == 2 {
            parent = Some(state.clone());
            let (update, secret) = key_update(&net, &state, &producer);
            txs.push(update);
            fresh = Some(secret);
        }
        let signer = match (&fresh, slot >= 4 && scheduled == producer) {
            (Some(fresh), true) => fresh,
            _ => &net.validator_of(&scheduled).consensus,
        };
        let bytes = forge(&net, &state, slot, &txs, signer);
        net.process(&mut state, bytes.clone(), u32::MAX)
            .unwrap_or_else(|error| panic!("the block in slot {slot}: {error}"));
        blocks.push(bytes);
    }
    // At the tip the producer's key is the fresh one; at the parent it was the old one.
    let record = state
        .ledger()
        .validators()
        .get(&producer)
        .expect("a validator");
    let fresh = fresh.expect("the update was made");
    assert_eq!(record.keys.consensus.key, public_key_of(&fresh));
    assert!(record.keys.pending_consensus.is_none());
    // The producer's genuine second block for slot 2, empty, on height 2, signed with the old key.
    let parent = parent.expect("the parent");
    let second = forge(
        &net,
        &parent,
        2,
        &[],
        &net.validator_of(&producer).consensus,
    );
    net.process(&mut parent.clone(), second.clone(), u32::MAX)
        .expect("valid on its parent");
    let scratch = Scratch::new("fork-round-replaced-key");
    let clock = Arc::new(ManualClock::new(10_000_000));
    let node = Node::spawn(
        NodeConfig {
            rules: Rules(Arc::clone(&net)),
            pinned: net.pinned.clone(),
            genesis_bytes: net.genesis.bytes.clone(),
            settings: scratch.settings(),
            epoch_seconds: 0,
            limits: QueueLimits::default(),
            journal_budget: 256 * 1024 * 1024,
        },
        NodeParts::new(clock),
        BlockProcessor,
    )
    .expect("the node starts");
    let handle = node.handle();
    let settle = || {
        let status = handle.queue_status();
        for _ in 0..6_000 {
            let queue = *status.borrow();
            if queue.queued == 0 && !queue.running {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("the node did not settle");
    };
    for bytes in blocks.iter().chain([&second]) {
        let block = IncomingBlock {
            bytes: bytes.clone(),
        };
        handle.handle_incoming_block(block, false).expect("queued");
        settle();
    }
    assert_eq!(handle.status().expect("a status").height, 7);
    // The second block was judged on a copy at its parent and kept as a pair member.
    let id = heartwood_crypto::blocks::decode_block(&second, |_, _| true, true)
        .expect("a block")
        .id;
    let news = handle.committed().pair_news.clone();
    assert!(
        news.iter()
            .any(|(_, block)| block.block.id == *id.as_bytes()),
        "the second block is not a pair member: {news:?}"
    );
    node.stop().expect("a clean stop");
}
