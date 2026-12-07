//! A recovery record at the round start, through the real processor and the store
//! (`docs/finality.md` section 14.2, as ruled for the record): a network of four seats that
//! enforces finality from its lift, built to the end of round 4 by the production builders with
//! valid signatures under the milestones without a record. A release then appends an entry with a
//! record of round 5 as a plain configuration value of the milestone file; a node of the release
//! takes the same blocks again (the record is not due before round 5).
//!
//! The opener of round 5 made by a node of the release applies the record: the processor accepts
//! it with the record's set id in its set hash and the record's anchor as its expected prevoted
//! height, and the store keeps the decision with the block; a restart reads it back, a replay over
//! the stored blocks writes the same decision again, and a rollback below the block deletes it. The
//! opener a node without the record made is refused by the node of the release; where the record
//! is not applicable on the chain (its anchor id is not the block at its height), with the code
//! `recovery_not_applicable`. Nothing here alters a byte, a block or a signature: the refused
//! blocks are blocks of the chain a node without the record makes.

mod common;
mod lifted;

use common::{LATE, Net, Scratch};
use heartwood_blockchain::rollback::{plan_on, roll_back};
use heartwood_blockchain::{ChainStore, Processed, ReplayReason, RestorePath, Restored, restore};
use heartwood_crypto::blocks::{BlockId, validator_set_hash};
use heartwood_database::{ChainRead, RecoveryRow};
use heartwood_primitives::{Address, KeyId};
use heartwood_state::State;
use heartwood_state::finality::recovery::Crossing;
use lifted::{Lifted, SetHash, milestones_enforced_released, net_enforced, producer_in};

/// The election check every 24 rounds: none in the rounds these chains run.
const CADENCE: u32 = 24;
/// The last slot of round 4 (four seats; round `1 + slot / 4`).
const LAST_OF_ROUND_FOUR: u32 = 15;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The entry of a release at `height` with the record of `round`, `set_id`, the anchor at
/// `anchor` with id `id` and the accounts `validators`, as a later entry of the milestone file.
fn entry(
    height: u32,
    (round, set_id): (u32, u32),
    (anchor, id): (u32, [u8; 32]),
    validators: &[Address],
) -> String {
    let mut sorted = validators.to_vec();
    sorted.sort();
    let list: Vec<String> = sorted
        .iter()
        .map(|a| format!("\"{}\"", hex(a.as_bytes())))
        .collect();
    format!(
        r#", {{"height": {height}, "finality.recovery": {{"round": {round}, "setId": {set_id},
        "anchor": {{"height": {anchor}, "blockId": "{}"}}, "validators": [{}]}}}}"#,
        hex(&id),
        list.join(", ")
    )
}

/// The chain of a network without the record to the end of round 4: its blocks, the state after
/// them, and the opener of round 5 a node of that network makes.
fn without_record(net: &Net) -> (Vec<Vec<u8>>, State, Vec<u8>) {
    let mut chain = Lifted::new(net);
    for slot in 1..=LAST_OF_ROUND_FOUR {
        chain.accept(slot, &[]);
    }
    let opener = chain.forge(LAST_OF_ROUND_FOUR + 1, &[], SetHash::Round);
    (chain.blocks.clone(), chain.state.clone(), opener)
}

fn id_at(net: &Net, blocks: &[Vec<u8>], at: u32) -> [u8; 32] {
    producer_in(net, blocks, at).expect("a block there").id
}

fn genesis_set(net: &Net) -> Vec<Address> {
    net.validators.iter().map(|v| v.account.address).collect()
}

fn start(net: &Net, scratch: &Scratch) -> (ChainStore, Restored) {
    let mut store = scratch.open();
    let restored = restore(&mut store, net, &net.pinned, &net.genesis.bytes).expect("a start");
    (store, restored)
}

fn write(store: &mut ChainStore, processed: &Processed, state: &State) {
    let mut writer = store.begin().expect("a chunk");
    writer
        .write_applied(&processed.block, state, &processed.applied)
        .expect("the block's rows");
    writer.commit().expect("the chunk");
}

/// The set hash of the round the state is in, with the set sequence `sequence`.
fn set_hash(net: &Net, state: &State, sequence: u32) -> [u8; 32] {
    let seats: Vec<(Address, KeyId)> = (state.round_keys())
        .expect("a key table")
        .seats()
        .iter()
        .map(|seat| (seat.validator, seat.consensus_key))
        .collect();
    let chain = &net.chain_scope.chain;
    validator_set_hash(chain.chain_id, &chain.genesis_hash, sequence, &seats)
}

#[test]
fn a_node_of_the_release_applies_the_record_at_its_crossing_block_and_keeps_the_decision_with_it() {
    let net = net_enforced(CADENCE);
    let (blocks, before, previous_opener) = without_record(&net);
    let anchor = before.finalized_height().expect("a tally");
    assert!(anchor > 1);
    let id = id_at(&net, &blocks, anchor);
    let set = genesis_set(&net);
    let height = before.height() + 1;
    let net = net.released(milestones_enforced_released(
        CADENCE,
        &entry(height, (5, 2), (anchor, id), &set),
    ));
    let scratch = Scratch::new("fin41-crossing-apply");
    let (mut store, first) = start(&net, &scratch);
    assert_eq!(first.path, RestorePath::FirstStart);
    let mut state = first.state;
    let mut chain = Lifted::new(&net);
    for bytes in &blocks {
        let processed = (net.process(&mut state, bytes.clone(), LATE))
            .unwrap_or_else(|error| panic!("a block of the chain before the record: {error}"));
        write(&mut store, &processed, &state);
        chain.apply(bytes.clone()).expect("the same block");
    }
    assert_eq!(state, before);
    assert!(
        (store.database().recovery_decisions().expect("read")).is_empty(),
        "nothing decided before the record's round"
    );

    // The opener a node without the record made is refused by a node of the release.
    let mut probe = state.clone();
    let refused = (net.process(&mut probe, previous_opener, LATE)).expect_err("refused");
    assert!(refused.code().is_some(), "{refused}");
    assert_ne!(refused.code(), Some("recovery_not_applicable"));
    assert_eq!(probe, state);

    // The opener of the release applies the record.
    let crossing = chain.forge(LAST_OF_ROUND_FOUR + 1, &[], SetHash::Round);
    let processed = (net.process(&mut state, crossing.clone(), LATE))
        .unwrap_or_else(|error| panic!("the crossing block: {error}"));
    chain.apply(crossing).expect("the same block");
    assert_eq!(chain.state, state);
    let header = &processed.block.block;
    assert_eq!(header.max_height_prevoted, anchor);
    assert_ne!(
        before
            .tally()
            .expect("a tally")
            .expected_max_height_prevoted(),
        anchor
    );
    assert_eq!(state.set_sequence(), 2);
    assert_eq!(header.validator_set_hash, set_hash(&net, &state, 2));
    let decided = &processed.applied.recovery;
    assert_eq!(decided.len(), 1);
    assert!(decided[0].applied);
    assert_eq!(state.tally().expect("a tally").anchor(), anchor);
    write(&mut store, &processed, &state);
    let row = RecoveryRow {
        round: 5,
        set_id: 2,
        record_hash: decided[0].hash,
        applied: true,
        height,
    };
    assert_ne!(row.record_hash, [0; 32]);
    assert_eq!(
        store.database().recovery_decisions().expect("read"),
        vec![row]
    );
    // The record's set forges on; nothing more is decided.
    for slot in LAST_OF_ROUND_FOUR + 2..=LAST_OF_ROUND_FOUR + 8 {
        let bytes = chain.forge(slot, &[], SetHash::Round);
        let processed = (net.process(&mut state, bytes.clone(), LATE))
            .unwrap_or_else(|error| panic!("slot {slot}: {error}"));
        assert!(processed.applied.recovery.is_empty());
        write(&mut store, &processed, &state);
        chain.apply(bytes).expect("the same block");
    }
    assert!(state.finalized_height().expect("a tally") > anchor);

    // A restart reads the state and the decision back.
    drop(store);
    let (store, restored) = start(&net, &scratch);
    assert_eq!(restored.path, RestorePath::FromRecords);
    assert_eq!(restored.state, state);
    assert_eq!(
        store.database().recovery_decisions().expect("read"),
        vec![row]
    );
    drop(store);

    // With the state tables cleared the decision of a block the store keeps stays; a start replays
    // the stored blocks, the crossing block's round start reading the ids of the stored chain, and
    // writes the same decision again.
    let (mut store, _) = start(&net, &scratch);
    let mut writer = store.begin().expect("a chunk");
    writer.delete_state().expect("the state tables cleared");
    writer.commit().expect("the chunk");
    assert_eq!(
        store.database().recovery_decisions().expect("read"),
        vec![row]
    );
    drop(store);
    let (store, replayed) = start(&net, &scratch);
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(replayed.reason, Some(ReplayReason::NoState));
    assert_eq!(replayed.state, state);
    assert_eq!(
        store.database().recovery_decisions().expect("read"),
        vec![row]
    );
    drop(store);

    // A rollback to the round before the crossing block's deletes the decision with the block; the
    // next start replays the blocks left to the state before the crossing.
    let (mut store, _) = start(&net, &scratch);
    let plan = plan_on(
        store.database(),
        (Some(i64::from(height)), None),
        state.height(),
        &net.milestones,
    )
    .expect("a plan");
    assert_eq!(plan.target, height - 1);
    roll_back(&mut store, &plan).expect("the rollback");
    assert!((store.database().recovery_decisions().expect("read")).is_empty());
    drop(store);
    let (store, after) = start(&net, &scratch);
    assert_eq!(after.path, RestorePath::Replayed);
    assert_eq!(after.state, before);
    assert!((store.database().recovery_decisions().expect("read")).is_empty());
}

#[test]
fn a_node_of_the_release_refuses_the_opener_of_a_chain_the_record_is_not_applicable_on_by_its_code()
{
    let net = net_enforced(CADENCE);
    let (blocks, before, previous_opener) = without_record(&net);
    let anchor = before.finalized_height().expect("a tally");
    // The id of the block below the anchor height, named at the anchor height.
    let other = id_at(&net, &blocks, anchor - 1);
    let height = before.height() + 1;
    let set = genesis_set(&net);
    let net = net.released(milestones_enforced_released(
        CADENCE,
        &entry(height, (5, 2), (anchor, other), &set),
    ));
    let mut chain = Lifted::new(&net);
    for bytes in &blocks {
        chain.apply(bytes.clone()).expect("a block of the chain");
    }
    assert_eq!(chain.state, before);
    let mut probe = chain.state.clone();
    let refused = (net.process(&mut probe, previous_opener, LATE)).expect_err("refused");
    assert_eq!(refused.code(), Some("recovery_not_applicable"), "{refused}");
    assert_eq!(probe, chain.state);
    // The release's planner plans no round 5 on this chain: the node forges no opener.
    let crossing: Crossing = chain.crossing(5);
    assert_eq!(
        crossing,
        Crossing::none().with(
            anchor,
            Some(BlockId::from_bytes(id_at(&net, &blocks, anchor)))
        )
    );
    let params = net.milestones.at(height);
    let rules =
        heartwood_blockchain::chain_state::round_rules(&net.milestones, height).expect("the rules");
    assert!(
        chain
            .state
            .plan_opening_at(&rules, &crossing, 5, params)
            .is_err()
    );
}

/// The reader a demotion or a replay gives the processor holds the stored chain above the parent of
/// the block it judges: a record whose anchor is the block at a height above that parent is not
/// applicable whatever the reader holds there.
#[test]
fn an_anchor_above_the_parent_refuses_the_opener_also_where_the_reader_holds_a_longer_chain() {
    use heartwood_blockchain::processor::finality_rules::ChainBlock;
    use heartwood_blockchain::{BlockProcess, BlockProcessor, IncomingBlock, ProcessContext};

    let net = net_enforced(CADENCE);
    let mut chain = Lifted::new(&net);
    for slot in 1..=LAST_OF_ROUND_FOUR + 2 {
        chain.accept(slot, &[]);
    }
    let blocks = chain.blocks.clone();
    drop(chain);
    let parent = LAST_OF_ROUND_FOUR + 1;
    let opener_height = parent + 1;
    let anchor_id = id_at(&net, &blocks, opener_height);
    let set = genesis_set(&net);
    let net = net.released(milestones_enforced_released(
        CADENCE,
        &entry(opener_height, (5, 2), (opener_height, anchor_id), &set),
    ));
    let mut state = net.genesis_state();
    for bytes in &blocks[..usize::try_from(parent - 1).expect("a count")] {
        net.process(&mut state, bytes.clone(), LATE)
            .expect("a block of the chain");
    }
    assert_eq!(state.height(), parent);
    let opener = blocks[usize::try_from(opener_height - 2).expect("an index")].clone();
    let longer = |at: u32| Ok(producer_in(&net, &blocks, at));
    let bounded = |at: u32| -> Result<Option<ChainBlock>, String> {
        Ok(producer_in(&net, &blocks, at).filter(|_| at <= parent))
    };
    for reader in [
        &longer as &dyn Fn(u32) -> Result<Option<ChainBlock>, String>,
        &bounded,
    ] {
        let mut probe = state.clone();
        let ctx = ProcessContext::new(&net, opener_height, LATE).with_chain(reader);
        let refused = BlockProcessor
            .process(
                &mut probe,
                &ctx,
                &IncomingBlock {
                    bytes: opener.clone(),
                },
            )
            .expect_err("refused");
        assert_eq!(refused.code(), Some("recovery_not_applicable"), "{refused}");
        assert_eq!(probe, state);
    }
}
