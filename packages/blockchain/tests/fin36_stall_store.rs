//! A chain whose milestone sets `finality.rulesFrom` with the stall alert at 1 round and the pause
//! at 2, through the real processor and the store: every block carries the finality fields an
//! honest forger writes and the set hash of its round, signed with the producer's valid key. In
//! rounds 1 to 3 only two of the four validators produce, so the finalized height stays at the
//! anchor and the chain is paused from round 3; then every validator produces and finality
//! resumes. After every block the store is closed and opened again: a chain that enforces finality
//! starts from its stored records (the chain record's rules part holds the record of the last
//! advance), so the restored state equals the running one, its record included. Then the restored
//! state is taken back block by block through the undo records the store put back, and a replay
//! from the genesis block over the stored blocks gives the same state: a restart, a revert and a
//! replay agree.
//!
//! The pause the pool's admission and the forger's collation read is judged with the round of the
//! clock's slot, never below the tip's round, on the same chain.
//!
//! No byte of a block is changed after it was made and no signature is altered; the blocks carry no
//! transaction.

mod common;

use common::{BURN_MINIMUM, LATE, Net, SECONDARY, Scratch, TIERS};

use heartwood_blockchain::chain_state::{params_for_next, pause_after_tip, round_of_timestamp};
use heartwood_blockchain::{ChainStore, ReplayReason, RestorePath, Restored, restore, rollback};
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{
    BlockHeader, BlockWitness, BodyEntry, economics_hash, encode_block, header_id, summarise_body,
    validator_set_hash,
};
use heartwood_crypto::transactions::public_key_of;
use heartwood_database::ChainRead;
use heartwood_primitives::signing::sign;
use heartwood_primitives::{Address, Amount, Hrp, KeyId, SigningTag};
use heartwood_state::State;
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::finality::stall::{LastAdvance, Level, Pause};
use heartwood_state::round_state::{RewardRules, RoundState, plan_round};
use heartwood_state::slot_rounds::RoundRules;

const SEATS: u32 = 4;
const BLOCK_TIME: u32 = 8;

/// Four seats, rounds by slot from height 1, and `finality.fieldsFrom` and, when `enforcing`,
/// `finality.rulesFrom` with the stall thresholds of a gate network in the first entry.
fn milestones(enforcing: bool) -> Milestones {
    let rules = if enforcing {
        r#""finality.rulesFrom": true, "finality.stallAlertRounds": 1,
        "finality.stallPauseRounds": 2,"#
    } else {
        ""
    };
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
        "finality.roundsBySlot": true, "finality.fieldsFrom": true, {rules}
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

#[test]
fn a_store_of_an_enforcing_chain_restarts_with_the_record_of_the_last_advance() {
    let net = Net::with_milestones(4, 2, milestones(true));
    let scratch = Scratch::new("fin36-stall-store");
    let (mut store, first) = start(&net, &scratch);
    assert_eq!(first.path, RestorePath::FirstStart);
    let mut state = first.state;
    assert_eq!(state.last_advance(), Some(LastAdvance::at_anchor(1, 1)));
    let few: Vec<Address> = state.round().seated()[..2].to_vec();
    let mut states = vec![state.clone()];
    let mut last_own = std::collections::BTreeMap::new();
    let mut levels = Vec::new();
    for slot in 1..40 {
        let round = round_for(&net, &state, slot);
        let producer = round.order()[usize::try_from(slot % SEATS).expect("an index")];
        if slot < 12 && !few.contains(&producer) {
            continue;
        }
        let bytes = forge(&net, &state, slot, &last_own);
        let processed = net
            .process(&mut state, bytes, LATE)
            .unwrap_or_else(|error| panic!("slot {slot}: {error}"));
        last_own.insert(producer, state.height());
        let mut writer = store.begin().expect("a chunk");
        writer
            .write_applied(&processed.block, &state, &processed.applied)
            .expect("the block's rows");
        writer.commit().expect("the chunk");
        states.push(state.clone());
        levels.push(state.stall_status().expect("a status").level);
        drop(store);
        let (reopened, restored) = start(&net, &scratch);
        store = reopened;
        let height = state.height();
        assert_eq!(restored.path, RestorePath::FromRecords, "height {height}");
        assert_eq!(restored.reason, None, "height {height}");
        assert_eq!(restored.state, state, "height {height}");
        assert_eq!(
            restored.state.last_advance(),
            state.last_advance(),
            "height {height}"
        );
    }
    assert!(levels.contains(&Level::Stalled) && levels.contains(&Level::Paused));
    let record = state.last_advance().expect("a record");
    assert!(record.height > 1, "finality advanced");
    assert_eq!(state.stall_status().map(|s| s.level), Some(Level::Ok));
    // With the state tables cleared, a start replays the stored blocks to the same state.
    let (mut store, _) = start(&net, &scratch);
    let mut writer = store.begin().expect("a chunk");
    writer.delete_state().expect("the state tables cleared");
    writer.commit().expect("the chunk");
    drop(store);
    let (_store, replayed) = start(&net, &scratch);
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(replayed.reason, Some(ReplayReason::NoState));
    assert_eq!(replayed.state, state);
    // The state a start reads back goes back to the genesis block.
    let (_store, restored) = start(&net, &scratch);
    assert_eq!(restored.path, RestorePath::FromRecords);
    let mut back = restored.state;
    for height in (2..=state.height()).rev() {
        back.revert_last_block()
            .unwrap_or_else(|error| panic!("the revert of {height}: {error}"));
        let want = &states[height as usize - 2];
        assert_eq!(&back, want, "reverted below {height}");
        assert_eq!(back.last_advance(), want.last_advance());
    }
}

/// `state clear` on the store of a chain that enforces finality: the store step the relay's start
/// runs for the command's marker ([`rollback::clear_state`]) deletes the state tables and keeps the
/// blocks and the applied milestone entries. The next start, through the node's start path
/// ([`restore`]), compares the kept entries with the configured ones (the same here), replays the
/// stored blocks from the genesis block to the state the chain had, and writes the configured
/// entries again; the start after it reads the records back.
#[test]
fn a_store_of_an_enforcing_chain_cleared_by_state_clear_replays_at_the_next_start() {
    let net = Net::with_milestones(4, 2, milestones(true));
    let scratch = Scratch::new("fin36-stall-clear");
    let (mut store, first) = start(&net, &scratch);
    let mut state = first.state;
    let mut last_own = std::collections::BTreeMap::new();
    for slot in 1..9 {
        let round = round_for(&net, &state, slot);
        let producer = round.order()[usize::try_from(slot % SEATS).expect("an index")];
        let bytes = forge(&net, &state, slot, &last_own);
        let processed = net
            .process(&mut state, bytes, LATE)
            .unwrap_or_else(|error| panic!("slot {slot}: {error}"));
        last_own.insert(producer, state.height());
        let mut writer = store.begin().expect("a chunk");
        writer
            .write_applied(&processed.block, &state, &processed.applied)
            .expect("the block's rows");
        writer.commit().expect("the chunk");
    }
    assert!(state.height() > 2 && state.rules().is_some());
    let entries = store.database().milestone_entries().expect("the entries");
    assert!(!entries.is_empty(), "the store holds the applied entries");

    rollback::clear_state(store.database_mut()).expect("the clear");
    assert_eq!(
        store.database().milestone_entries().expect("read"),
        entries,
        "the clear keeps the applied entries"
    );
    assert!(
        (store.database().state_records().expect("read").chain).is_empty(),
        "no state records"
    );
    assert_eq!(
        store.database().tip_height().expect("read"),
        Some(state.height())
    );
    drop(store);

    let mut store = scratch.open();
    let replayed = restore(&mut store, &net, &net.pinned, &net.genesis.bytes)
        .unwrap_or_else(|error| panic!("the start after state clear: {error:?}"));
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(replayed.reason, Some(ReplayReason::NoState));
    assert_eq!(replayed.state, state);
    assert_eq!(
        store.database().milestone_entries().expect("read"),
        entries,
        "the replay wrote the configured entries again"
    );
    drop(store);

    let (_store, again) = start(&net, &scratch);
    assert_eq!(again.path, RestorePath::FromRecords);
    assert_eq!(again.reason, None);
    assert_eq!(again.state, state);
}

/// The blocks of `slots` on `state` by the producers the rounds schedule, of whom only `few`
/// produce: the finalized height stays at the anchor. `last_own` holds each producer's last height.
fn produce(
    net: &Net,
    state: &mut State,
    few: &[Address],
    last_own: &mut std::collections::BTreeMap<Address, u32>,
    slots: std::ops::Range<u32>,
) {
    for slot in slots {
        let round = round_for(net, state, slot);
        let producer = round.order()[usize::try_from(slot % SEATS).expect("an index")];
        if !few.contains(&producer) {
            continue;
        }
        let bytes = forge(net, state, slot, last_own);
        net.process(state, bytes, LATE)
            .unwrap_or_else(|error| panic!("slot {slot}: {error}"));
        last_own.insert(producer, state.height());
    }
}

/// The pause of the block after the tip (the pool's admission, the collation for the forger and
/// the key of the prebuilt list) is judged with the round of the clock's slot, and with the tip's
/// round when the clock is behind it; a chain without `finality.rulesFrom` is never paused. The
/// pause is at 2 rounds after the round of the last advance, the genesis block's (round 1).
#[test]
fn the_pause_after_the_tip_is_judged_with_the_round_of_the_clock_s_slot() {
    let clock = |slot: u32| slot * BLOCK_TIME;
    for enforcing in [true, false] {
        let net = Net::with_milestones(4, 2, milestones(enforcing));
        let scratch = Scratch::new(if enforcing {
            "fin36-stall-clock"
        } else {
            "fin36-stall-clock-lifted"
        });
        let (_store, first) = start(&net, &scratch);
        let mut state = first.state;
        let few: Vec<Address> = state.round().seated()[..2].to_vec();
        let mut last_own = std::collections::BTreeMap::new();
        for (slot, round) in [(0, 1), (3, 1), (4, 2), (7, 2), (8, 3), (11, 3), (12, 4)] {
            assert_eq!(
                round_of_timestamp(&net.milestones, clock(slot)),
                Some(round)
            );
        }
        let pause = |state: &State, slot: u32| pause_after_tip(&net.milestones, state, clock(slot));
        // The tip in round 2, the record at the genesis block.
        produce(&net, &mut state, &few, &mut last_own, 1..8);
        assert_eq!(state.round().number(), 2);
        if enforcing {
            assert_eq!(state.last_advance(), Some(LastAdvance::at_anchor(1, 1)));
            for slot in 0..8 {
                assert_eq!(pause(&state, slot), Pause::Free, "a clock in slot {slot}");
            }
            for slot in 8..16 {
                assert_eq!(pause(&state, slot), Pause::Paused, "a clock in slot {slot}");
            }
        }
        // The tip in round 3: a clock behind it judges with the tip's round.
        produce(&net, &mut state, &few, &mut last_own, 8..12);
        assert_eq!(state.round().number(), 3);
        if enforcing {
            assert_eq!(state.last_advance(), Some(LastAdvance::at_anchor(1, 1)));
            for slot in 0..16 {
                assert_eq!(pause(&state, slot), Pause::Paused, "a clock in slot {slot}");
            }
        } else {
            assert_eq!(state.last_advance(), None);
            for slot in 0..40 {
                assert_eq!(pause(&state, slot), Pause::Free, "a clock in slot {slot}");
            }
        }
    }
}
