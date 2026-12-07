//! A recovery record at the node's planner and start (`docs/finality.md` section 14.2, as ruled for
//! the record): the committed view and the fork verifier's round plan the round a crossing block
//! opens as the processor judges it, the pool's view of the pause frees a crossing slot, a key update
//! due at the crossing round is enacted before the round's key table is taken, a restart between the
//! crossing block and the next goes on, and a start compares the decided records with the release's
//! before the state is read back, and checks the records still to come before it accepts a block.
//! Where a record keeps a round from being planned, the view answers the tip's sequence, also past a
//! next round that enacts a gated change.
//!
//! Every block comes from the production builders with valid signatures; every record is a plain
//! value of a release's milestone file (a later entry), the class of input ruled headless and legal.
//! A record whose entry lies above the stored tip leaves the applied entries unchanged, so the start
//! compares the record itself.

mod common;
mod lifted;

use common::{LATE, Net, Scratch};
use heartwood_blockchain::chain_state::pause_after_tip;
use heartwood_blockchain::committed::Committed;
use heartwood_blockchain::fork_round::{RoundAfterError, round_after, round_after_at};
use heartwood_blockchain::{ChainStore, Processed, RestorePath, Restored, StartError, restore};
use heartwood_database::ChainRead;
use heartwood_primitives::Address;
use heartwood_state::State;
use heartwood_state::finality::stall::Pause;
use lifted::{
    BLOCK_TIME, Lifted, SEATS, SetHash, milestones, milestones_enforced,
    milestones_enforced_released, milestones_enforced_released_with, net_enforced, producer_in,
};

/// The election check every 24 rounds: none in the rounds these chains run.
const CADENCE: u32 = 24;
/// The last slot of round 4 (four seats; round `1 + slot / 4`).
const LAST_OF_ROUND_FOUR: u32 = 15;
/// The height of a release's entry that the chains here never reach.
const FAR: u32 = 100_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The entry of a release at `height` with the record of `round`, `set_id`, the anchor at
/// `anchor` with id `id` and the accounts `validators`.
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

fn id_at(net: &Net, blocks: &[Vec<u8>], at: u32) -> [u8; 32] {
    producer_in(net, blocks, at).expect("a block there").id
}

fn genesis_set(net: &Net) -> Vec<Address> {
    net.validators.iter().map(|v| v.account.address).collect()
}

/// The chain to the end of round 4 under the milestones without a record.
fn to_round_four(net: &Net) -> (Vec<Vec<u8>>, State) {
    let mut chain = Lifted::new(net);
    for slot in 1..=LAST_OF_ROUND_FOUR {
        chain.accept(slot, &[]);
    }
    (chain.blocks.clone(), chain.state.clone())
}

/// The release of `net` with the later entries `later`.
fn release(net: Net, later: &str) -> Net {
    net.released(milestones_enforced_released(CADENCE, later))
}

/// `net` under the milestones of the release with the later entries `later` (the same keys and
/// genesis block, the blocks it took kept: they are blocks of the same chain).
fn swap(net: &mut Net, later: &str) {
    net.milestones = match later {
        "" => milestones_enforced(CADENCE),
        _ => milestones_enforced_released(CADENCE, later),
    };
}

/// A builder of the release's chain holding `blocks`.
fn holding<'a>(net: &'a Net, blocks: &[Vec<u8>]) -> Lifted<'a> {
    let mut chain = Lifted::new(net);
    for bytes in blocks {
        chain.apply(bytes.clone()).expect("a block of the chain");
    }
    chain
}

fn start(net: &Net, scratch: &Scratch) -> Result<(ChainStore, Restored), StartError> {
    let mut store = scratch.open();
    let restored = restore(&mut store, net, &net.pinned, &net.genesis.bytes)?;
    Ok((store, restored))
}

fn write(store: &mut ChainStore, processed: &Processed, state: &State) {
    let mut writer = store.begin().expect("a chunk");
    writer
        .write_applied(&processed.block, state, &processed.applied)
        .expect("the block's rows");
    writer.commit().expect("the chunk");
}

/// A store of `net`'s chain holding `blocks`, written through the processor, with the state after
/// them.
fn stored(net: &Net, scratch: &Scratch, blocks: &[Vec<u8>]) -> State {
    let (mut store, first) = start(net, scratch).expect("a first start");
    assert_eq!(first.path, RestorePath::FirstStart);
    let mut state = first.state;
    for bytes in blocks {
        let processed = (net.process(&mut state, bytes.clone(), LATE))
            .unwrap_or_else(|error| panic!("a block of the chain: {error}"));
        write(&mut store, &processed, &state);
    }
    state
}

/// The ids of `blocks` as a reader of the committed view.
fn ids_of<'a>(
    net: &'a Net,
    blocks: &'a [Vec<u8>],
) -> impl FnMut(u32) -> Result<Option<[u8; 32]>, String> + 'a {
    move |at| Ok(producer_in(net, blocks, at).map(|block| block.id))
}

#[test]
fn the_committed_view_and_the_fork_verifier_plan_the_crossing_round_as_the_processor_judges_it() {
    let base = net_enforced(CADENCE);
    let (blocks, before) = to_round_four(&base);
    let anchor = before.finalized_height().expect("a tally");
    let expected_before = (before.tally().expect("a tally")).expected_max_height_prevoted();
    assert_ne!(anchor, expected_before);
    let id = id_at(&base, &blocks, anchor);
    let set = genesis_set(&base);
    let net = release(base, &entry(FAR, (5, 2), (anchor, id), &set));
    let mut chain = holding(&net, &blocks);
    let state = chain.state.clone();

    // Without the ids of the chain the plan fails closed.
    assert!(Committed::from_state(&state, &net.milestones, Vec::new()).is_err());
    let view = Committed::from_state_at(
        &state,
        &net.milestones,
        Vec::new(),
        &mut ids_of(&net, &blocks),
    )
    .expect("a view");
    let planned = view.round_for_slot(5).expect("round 5 planned");
    assert_eq!(view.set_sequence_of(5), 2);
    assert_eq!(view.expected_prevoted_of(5), Some(anchor));
    assert_eq!(view.expected_prevoted_of(4), Some(expected_before));
    assert_eq!(view.set_sequence_of(4), 0);
    // The rounds after it: the same seated set in its own order, the same sequence and height.
    let later = view.round_for_slot(6).expect("round 6 planned");
    assert_eq!(later.seated(), planned.seated());
    assert_eq!(view.set_sequence_of(6), 2);
    assert_eq!(view.expected_prevoted_of(6), Some(anchor));
    // By slot, as the relay reads them for the slot its clock is in: the tally's values in the
    // slots of round 4 and before, the record's from the first slot of round 5 on.
    let ms = &net.milestones;
    for slot in [0, 12, LAST_OF_ROUND_FOUR] {
        let slot = i64::from(slot);
        assert_eq!(
            view.expected_prevoted_in_slot(ms, slot),
            Some(expected_before)
        );
        assert_eq!(view.set_sequence_in_slot(ms, slot), 0);
    }
    for slot in [LAST_OF_ROUND_FOUR + 1, LAST_OF_ROUND_FOUR + 4, 100] {
        let slot = i64::from(slot);
        assert_eq!(view.expected_prevoted_in_slot(ms, slot), Some(anchor));
        assert_eq!(view.set_sequence_in_slot(ms, slot), 2);
    }
    // On the network without the record every slot reads the tally's expected height.
    let plain = Committed::from_state(&before, &milestones_enforced(CADENCE), Vec::new())
        .expect("the view without a record");
    for slot in [
        0,
        i64::from(LAST_OF_ROUND_FOUR),
        i64::from(LAST_OF_ROUND_FOUR) + 1,
        100,
    ] {
        let read = plain.expected_prevoted_in_slot(&milestones_enforced(CADENCE), slot);
        assert_eq!(read, Some(expected_before));
    }

    // The fork verifier's plan of the round after the tip.
    let tip = (state.height(), state.tip().id);
    let none =
        |_: u32, _: u32| -> Result<Option<heartwood_state::undo::BlockUndo>, String> { Ok(None) };
    let after = round_after_at(&state, &net.milestones, tip, 5, none, ids_of(&net, &blocks))
        .expect("the round after the tip");
    assert_eq!(after.order, planned.order().to_vec());
    assert!(matches!(
        round_after(&state, &net.milestones, tip, 5, none),
        Err(RoundAfterError::Unplannable(_))
    ));

    // The block forged in the round's first slot opens the planned round and applies the record.
    let crossing = chain.forge(LAST_OF_ROUND_FOUR + 1, &[], SetHash::Round);
    let mut judged = state.clone();
    let processed = (net.process(&mut judged, crossing.clone(), LATE))
        .unwrap_or_else(|error| panic!("the crossing block: {error}"));
    chain.apply(crossing).expect("the same block");
    assert_eq!(judged.round().seated(), planned.seated());
    assert_eq!(judged.round().order(), planned.order());
    assert_eq!(judged.set_sequence(), 2);
    assert_eq!(processed.block.block.max_height_prevoted, anchor);
    assert!(processed.applied.recovery.iter().all(|d| d.applied));
}

#[test]
fn the_committed_view_plans_no_round_from_one_whose_record_is_not_applicable_and_the_rounds_before_it_as_usual()
 {
    let mut net = net_enforced(CADENCE);
    let (blocks, before) = to_round_four(&net);
    let anchor = before.finalized_height().expect("a tally");
    let set = genesis_set(&net);
    let id = id_at(&net, &blocks, anchor);
    // A record of round 5 that names another block at its anchor height: no round from 5 on.
    let other = id_at(&net, &blocks, anchor - 1);
    swap(&mut net, &entry(FAR, (5, 2), (anchor, other), &set));
    let state = holding(&net, &blocks).state;
    let view = Committed::from_state_at(
        &state,
        &net.milestones,
        Vec::new(),
        &mut ids_of(&net, &blocks),
    )
    .expect("a view");
    assert_eq!(view.next_round, None);
    assert_eq!(view.round_for_slot(5), None);
    assert_eq!(view.round_for_slot(7), None);
    // No round is planned: the sequence and the expected prevoted height are the tip's.
    assert_eq!(view.set_sequence_of(5), state.set_sequence());
    assert_eq!(
        view.expected_prevoted_of(5),
        view.finality
            .map(|facts| facts.expected_max_height_prevoted)
    );
    // The view names the record and the reason for every slot from round 5 on, and none before.
    let refused = view.unplanned_in_slot(&net.milestones, i64::from(LAST_OF_ROUND_FOUR) + 1);
    let (record, why) = refused.expect("the record that is not applicable");
    assert_eq!((record.round, record.set_id), (5, 2));
    assert_eq!(
        why,
        heartwood_finality::recovery::NotApplicable::AnchorNotAncestor
    );
    assert_eq!(view.unplanned_in_slot(&net.milestones, 30), refused);
    let in_round_four = i64::from(LAST_OF_ROUND_FOUR);
    assert_eq!(view.unplanned_in_slot(&net.milestones, in_round_four), None);

    // A record of round 7 that is applicable: rounds 5 and 6 as without it, round 7 the record's.
    swap(&mut net, &entry(FAR, (7, 2), (anchor, id), &set));
    let state = holding(&net, &blocks).state;
    let view = Committed::from_state_at(
        &state,
        &net.milestones,
        Vec::new(),
        &mut ids_of(&net, &blocks),
    )
    .expect("a view");
    let plain = Committed::from_state_at(
        &before,
        &milestones_enforced(CADENCE),
        Vec::new(),
        &mut ids_of(&net, &blocks),
    )
    .expect("the view without the record");
    for number in [5, 6] {
        assert_eq!(view.round_for_slot(number), plain.round_for_slot(number));
        assert_eq!(view.set_sequence_of(number), 0);
        assert_eq!(
            view.expected_prevoted_of(number),
            plain.expected_prevoted_of(number)
        );
    }
    assert!(view.round_for_slot(7).is_some());
    assert_eq!(view.set_sequence_of(7), 2);
    assert_eq!(view.expected_prevoted_of(7), Some(anchor));
    for slot in [16, 23, 24, 40] {
        assert_eq!(view.unplanned_in_slot(&net.milestones, slot), None);
    }
    // By slot: the tally's expected height through round 6 (slots 16 to 23), the anchor from the
    // first slot of round 7.
    let tally = plain.expected_prevoted_of(5);
    assert_ne!(tally, Some(anchor));
    for (slot, want) in [
        (16, tally),
        (23, tally),
        (24, Some(anchor)),
        (40, Some(anchor)),
    ] {
        assert_eq!(view.expected_prevoted_in_slot(&net.milestones, slot), want);
    }
}

/// A chain that crossed a record holds its set id as its sequence. A second record of the release
/// that is not applicable there leaves its round unplanned, as the next round after the tip and as
/// a later one: for every round from the record's on, the view answers the sequence and the
/// expected prevoted height of the tip (not 0), by round and by slot, and names the record.
#[test]
fn the_committed_view_answers_the_tip_s_sequence_and_expected_height_where_no_round_is_planned() {
    let base = net_enforced(CADENCE);
    let (blocks, before) = to_round_four(&base);
    let anchor = before.finalized_height().expect("a tally");
    let set = genesis_set(&base);
    let first = entry(FAR, (5, 2), (anchor, id_at(&base, &blocks, anchor)), &set);
    let mut net = release(base, &first);
    let (blocks, state) = {
        let mut chain = holding(&net, &blocks);
        chain.accept(LAST_OF_ROUND_FOUR + 1, &[]);
        (chain.blocks.clone(), chain.state.clone())
    };
    assert_eq!((state.round().number(), state.set_sequence()), (5, 2));
    // The second record anchors at the tip of round 4 and names the block below it.
    let at = state.height() - 1;
    let other = id_at(&net, &blocks, at - 1);
    for round in [6, 7] {
        let second = entry(FAR + 1, (round, 3), (at, other), &set);
        swap(&mut net, &format!("{first}{second}"));
        let ms = &net.milestones;
        let view = Committed::from_state_at(&state, ms, Vec::new(), &mut ids_of(&net, &blocks))
            .expect("a view");
        let tip = (view.finality.expect("a tally")).expected_max_height_prevoted;
        assert_ne!(tip, 0);
        assert_eq!(view.next_round.is_none(), round == 6, "round {round}");
        // The rounds before the record's: planned, with the chain's sequence.
        for number in 6..round {
            assert!(view.round_for_slot(number).is_some());
            assert_eq!(view.set_sequence_of(number), 2);
        }
        for number in [round, round + 1, round + 4] {
            assert_eq!(view.round_for_slot(number), None, "round {number}");
            assert_eq!(view.set_sequence_of(number), 2, "round {number}");
            assert_eq!(view.expected_prevoted_of(number), Some(tip));
        }
        let opening = i64::from((round - 1) * SEATS);
        for slot in [opening, opening + 3, opening + 9] {
            assert_eq!(view.set_sequence_in_slot(ms, slot), 2, "slot {slot}");
            assert_eq!(view.expected_prevoted_in_slot(ms, slot), Some(tip));
            let (record, _) = view.unplanned_in_slot(ms, slot).expect("the record");
            assert_eq!((record.round, record.set_id), (round, 3));
        }
        assert_eq!(view.unplanned_in_slot(ms, opening - 1), None);
    }
}

/// Where the next round enacts a gated change, the next round's sequence is not the tip's. A
/// record of the round after it that is not applicable leaves that round unplanned: the view
/// answers the next round's sequence for the next round, and the tip's, not the next round's,
/// from the record's round on, by round and by slot.
#[test]
fn past_a_next_round_that_enacts_a_gated_change_an_unplanned_round_answers_the_tip_s_sequence() {
    // An election check every round: a validator registered and voted for enters by a gated
    // change, which moves the sequence from 0 to 1 at a round start.
    let mut net = net_enforced(1);
    let mut chain = Lifted::new(&net);
    let register = chain.register(0, "extraseat");
    chain.accept(1, &[register]);
    let vote = chain.vote(1, "extraseat");
    chain.accept(2, &[vote]);
    let mut slot = 3;
    let next = loop {
        let view = Committed::from_state(&chain.state, &net.milestones, Vec::new())
            .expect("the view without a record");
        let next = chain.state.round().number() + 1;
        if view.set_sequence_of(next) != chain.state.set_sequence() {
            break next;
        }
        chain.accept(slot, &[]);
        slot += 1;
        assert!(slot < 60, "the change is planned");
    };
    let (blocks, state) = (chain.blocks.clone(), chain.state.clone());
    drop(chain);
    let tip_sequence = state.set_sequence();
    assert_eq!(tip_sequence, 0);
    // A record of the round after the next that names another block at the finalized height.
    let anchor = state.finalized_height().expect("a tally");
    assert!(anchor > 2, "finality advanced");
    let other = id_at(&net, &blocks, anchor - 1);
    let later = entry(FAR, (next + 1, 5), (anchor, other), &genesis_set(&net));
    net.milestones = milestones_enforced_released(1, &later);
    let ms = &net.milestones;
    let view = Committed::from_state_at(&state, ms, Vec::new(), &mut ids_of(&net, &blocks))
        .expect("a view");
    assert!(view.next_round.is_some());
    assert_eq!(view.next_set_sequence, tip_sequence + 1);
    assert_eq!(view.set_sequence_of(next), tip_sequence + 1);
    for number in [next + 1, next + 2, next + 5] {
        assert_eq!(view.round_for_slot(number), None, "round {number}");
        assert_eq!(view.set_sequence_of(number), tip_sequence, "round {number}");
    }
    let opening = i64::from(next * SEATS);
    assert_eq!(view.set_sequence_in_slot(ms, opening - 1), tip_sequence + 1);
    for slot in [opening, opening + 3, opening + 9] {
        assert_eq!(
            view.set_sequence_in_slot(ms, slot),
            tip_sequence,
            "slot {slot}"
        );
        let (record, _) = view.unplanned_in_slot(ms, slot).expect("the record");
        assert_eq!((record.round, record.set_id), (next + 1, 5));
    }
}

#[test]
fn a_key_update_due_at_the_crossing_round_is_enacted_before_the_round_s_key_table_is_taken() {
    let base = net_enforced(CADENCE);
    let mut chain = Lifted::new(&base);
    for slot in 1..=LAST_OF_ROUND_FOUR - 4 {
        chain.accept(slot, &[]);
    }
    // A listed validator updates its consensus key in round 4: the update is due at round 5.
    let rotated = genesis_set(&base)[0];
    let update = chain.rotate(&rotated);
    chain.accept(LAST_OF_ROUND_FOUR - 3, &[update]);
    for slot in LAST_OF_ROUND_FOUR - 2..=LAST_OF_ROUND_FOUR {
        chain.accept(slot, &[]);
    }
    let blocks = chain.blocks.clone();
    let before_keys = chain.state.round_keys().expect("a key table");
    let anchor = chain.state.finalized_height().expect("a tally");
    let id = id_at(&base, &blocks, anchor);
    let set = genesis_set(&base);
    let held = chain.into_held();
    let mut net = base;
    swap(&mut net, &entry(FAR, (5, 2), (anchor, id), &set));
    let mut chain = Lifted::from_held(&net, held);
    let mut state = chain.state.clone();
    let crossing = chain.forge(LAST_OF_ROUND_FOUR + 1, &[], SetHash::Round);
    let processed = (net.process(&mut state, crossing.clone(), LATE))
        .unwrap_or_else(|error| panic!("the crossing block: {error}"));
    chain.apply(crossing).expect("the same block");
    assert!(processed.applied.recovery.iter().all(|d| d.applied));
    let key_of = |table: &heartwood_state::round_keys::RoundKeyTable| {
        (table.seats().iter())
            .find(|seat| seat.validator == rotated)
            .map(|seat| seat.consensus_key)
    };
    let after_keys = state.round_keys().expect("a key table");
    assert_ne!(key_of(&after_keys), key_of(&before_keys));
    assert!(key_of(&after_keys).is_some());
    // The block after the crossing block, signed with the enacted key, is accepted.
    let next = chain.forge(LAST_OF_ROUND_FOUR + 2, &[], SetHash::Round);
    (net.process(&mut state, next, LATE)).expect("the next block");
}

#[test]
fn a_restart_between_the_crossing_block_and_the_next_reads_the_decision_back_and_goes_on() {
    let base = net_enforced(CADENCE);
    let (blocks, before) = to_round_four(&base);
    let anchor = before.finalized_height().expect("a tally");
    let id = id_at(&base, &blocks, anchor);
    let set = genesis_set(&base);
    let net = release(base, &entry(FAR, (5, 2), (anchor, id), &set));
    let scratch = Scratch::new("fin41-start-between");
    let mut state = stored(&net, &scratch, &blocks);
    let mut chain = holding(&net, &blocks);
    let crossing = chain.forge(LAST_OF_ROUND_FOUR + 1, &[], SetHash::Round);
    {
        let (mut store, _) = start(&net, &scratch).expect("a start");
        let processed = (net.process(&mut state, crossing.clone(), LATE))
            .unwrap_or_else(|error| panic!("the crossing block: {error}"));
        write(&mut store, &processed, &state);
    }
    chain.apply(crossing).expect("the same block");
    let (store, restarted) = start(&net, &scratch).expect("the restart after the crossing block");
    assert_eq!(restarted.path, RestorePath::FromRecords);
    assert_eq!(restarted.state, state);
    assert_eq!(
        (store.database().recovery_decisions().expect("read")).len(),
        1
    );
    // The view of the restarted node plans round 6 with the record's set and sequence.
    let mut ids = |at| (store.database().block_id_at(at)).map_err(|error| error.to_string());
    let view = Committed::from_state_at(&restarted.state, &net.milestones, Vec::new(), &mut ids)
        .expect("a view");
    assert_eq!(view.set_sequence_of(6), 2);
    let mut state = restarted.state;
    let next = chain.forge(LAST_OF_ROUND_FOUR + 2, &[], SetHash::Round);
    (net.process(&mut state, next, LATE)).expect("the block after the restart");
}

#[test]
fn a_start_refuses_a_decided_record_the_release_changed_or_dropped_naming_its_height() {
    let base = net_enforced(CADENCE);
    let (blocks, before) = to_round_four(&base);
    let anchor = before.finalized_height().expect("a tally");
    let set = genesis_set(&base);
    let id = id_at(&base, &blocks, anchor);
    let below = id_at(&base, &blocks, anchor - 1);
    let net = release(base, &entry(FAR, (5, 2), (anchor, id), &set));
    let scratch = Scratch::new("fin41-start-changed");
    let mut state = stored(&net, &scratch, &blocks);
    let chain = holding(&net, &blocks);
    let crossing = chain.forge(LAST_OF_ROUND_FOUR + 1, &[], SetHash::Round);
    let height = state.height() + 1;
    {
        let (mut store, _) = start(&net, &scratch).expect("a start");
        let processed = (net.process(&mut state, crossing, LATE)).expect("the crossing block");
        write(&mut store, &processed, &state);
    }
    let changed = StartError::RecoveryChanged {
        round: 5,
        set_id: 2,
        height,
    };
    // The same record with another anchor: another hash.
    let mut net = net;
    swap(&mut net, &entry(FAR, (5, 2), (anchor - 1, below), &set));
    assert_eq!(start(&net, &scratch).err(), Some(changed.clone()));
    // Another set id: the decided record is gone from the release.
    swap(&mut net, &entry(FAR, (5, 3), (anchor, id), &set));
    assert_eq!(start(&net, &scratch).err(), Some(changed.clone()));
    // No record at all.
    swap(&mut net, "");
    assert_eq!(start(&net, &scratch).err(), Some(changed));
    // The release itself still starts.
    swap(&mut net, &entry(FAR, (5, 2), (anchor, id), &set));
    assert!(start(&net, &scratch).is_ok());
}

/// A release whose first entry drops `finality.rulesFrom`, over a store that holds a decided
/// recovery record: the start compares the applied entry at height 1 before it reads the
/// enforcement key, so it is refused at height 1 and never skips the comparison of the decided
/// rows; nothing is written (the decided row stays, and the release itself still starts).
#[test]
fn a_release_dropping_the_enforcement_key_over_a_store_with_decided_rows_is_refused() {
    let base = net_enforced(CADENCE);
    let (blocks, before) = to_round_four(&base);
    let anchor = before.finalized_height().expect("a tally");
    let set = genesis_set(&base);
    let id = id_at(&base, &blocks, anchor);
    let record = entry(FAR, (5, 2), (anchor, id), &set);
    let net = release(base, &record);
    let scratch = Scratch::new("fin41-start-dropped-rules");
    let mut state = stored(&net, &scratch, &blocks);
    let chain = holding(&net, &blocks);
    let crossing = chain.forge(LAST_OF_ROUND_FOUR + 1, &[], SetHash::Round);
    {
        let (mut store, _) = start(&net, &scratch).expect("a start");
        let processed = (net.process(&mut state, crossing, LATE)).expect("the crossing block");
        assert!(processed.applied.recovery.iter().all(|d| d.applied));
        write(&mut store, &processed, &state);
    }
    let decided = || {
        let store = scratch.open();
        (store.database().recovery_decisions()).expect("read").len()
    };
    assert_eq!(decided(), 1);
    let mut net = net;
    net.milestones = milestones();
    assert_eq!(
        start(&net, &scratch).err(),
        Some(StartError::Milestones { height: 1 })
    );
    assert_eq!(decided(), 1);
    // A second start is refused alike.
    assert_eq!(
        start(&net, &scratch).err(),
        Some(StartError::Milestones { height: 1 })
    );
    swap(&mut net, &record);
    assert!(start(&net, &scratch).is_ok());
    assert_eq!(decided(), 1);
}

#[test]
fn a_start_refuses_a_record_at_or_below_the_tip_s_round_that_the_node_never_decided() {
    let base = net_enforced(CADENCE);
    let mut chain = Lifted::new(&base);
    for slot in 1..=LAST_OF_ROUND_FOUR {
        chain.accept(slot, &[]);
    }
    let first_of_round_five = chain.state.height() + 1;
    for slot in LAST_OF_ROUND_FOUR + 1..=LAST_OF_ROUND_FOUR + 2 {
        chain.accept(slot, &[]);
    }
    let blocks = chain.blocks.clone();
    drop(chain);
    let scratch = Scratch::new("fin41-start-undecided");
    let tip_state = stored(&base, &scratch, &blocks);
    assert_eq!(tip_state.round().number(), 5);
    let anchor = tip_state.finalized_height().expect("a tally");
    let id = id_at(&base, &blocks, anchor);
    let set = genesis_set(&base);
    // The chain crossed round 5 under the milestones without the record.
    let mut net = base;
    swap(&mut net, &entry(FAR, (5, 2), (anchor, id), &set));
    assert_eq!(
        start(&net, &scratch).err(),
        Some(StartError::RecoveryNotDecided {
            round: 5,
            set_id: 2,
            height: first_of_round_five,
        })
    );
    // A record of a later round is not judged by the restart check.
    swap(&mut net, &entry(FAR, (7, 2), (anchor, id), &set));
    assert!(start(&net, &scratch).is_ok());
}

#[test]
fn a_start_checks_the_records_still_to_come_for_installation() {
    let mut net = net_enforced(CADENCE);
    let (blocks, _) = to_round_four(&net);
    let scratch = Scratch::new("fin41-start-install");
    let state = stored(&net, &scratch, &blocks);
    let (tip, local) = (state.height(), state.finalized_height().expect("a tally"));
    assert!(local > 2 && local < tip, "finality lags the tip");
    let set = genesis_set(&net);
    let ids: Vec<[u8; 32]> = (0..=tip)
        .map(|at| producer_in(&net, &blocks, at).map_or([0; 32], |b| b.id))
        .collect();
    let id = |at: u32| ids[usize::try_from(at).expect("an index")];
    let mut listed = set.clone();
    listed[0] = net.others[0].address;
    let mut refused = |later: &str| {
        swap(&mut net, later);
        match start(&net, &scratch) {
            Err(StartError::RecoveryInstall { round, check, .. }) => Some((round, check)),
            Err(other) => panic!("another refusal: {other}"),
            Ok(_) => None,
        }
    };
    // At the local finalized height, the id of another block: a conflicting finalized block.
    assert_eq!(
        refused(&entry(FAR, (7, 2), (local, id(local - 1)), &set)),
        Some((7, "conflicting_finalized_block"))
    );
    // Below the local finalized height, with its own id.
    assert_eq!(
        refused(&entry(FAR, (7, 2), (local - 1, id(local - 1)), &set)),
        Some((7, "anchor_below_finality"))
    );
    // Above the local finalized height, on the stored chain, the id of another block.
    assert_eq!(
        refused(&entry(FAR, (7, 2), (tip, id(local)), &set)),
        Some((7, "anchor_mismatch"))
    );
    // A listed account that is not a validator.
    assert_eq!(
        refused(&entry(FAR, (7, 2), (tip, id(tip)), &listed)),
        Some((7, "listed_not_registered"))
    );
    // Accepted: an anchor on the stored chain at or above the local finalized height; and one
    // above the stored tip, whose checks wait for the node to sync to it.
    assert_eq!(refused(&entry(FAR, (7, 2), (local, id(local)), &set)), None);
    assert_eq!(refused(&entry(FAR, (7, 2), (tip + 3, [7; 32]), &set)), None);
}

#[test]
fn a_start_refuses_a_record_whose_set_id_is_not_above_the_sequence_of_the_tip() {
    // An election check every round: a validator registered and voted for enters by a gated
    // change, which moves the sequence to 1.
    let mut net = Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        20,
        milestones_enforced(1),
    );
    let mut chain = Lifted::new(&net);
    let first = chain.register(0, "spareone");
    let second = chain.register(1, "sparetwo");
    chain.accept(1, &[first, second]);
    let votes: Vec<_> = (2..6).map(|voter| chain.vote(voter, "spareone")).collect();
    chain.accept(2, &votes);
    let mut slot = 3;
    while chain.state.set_sequence() == 0 {
        chain.accept(slot, &[]);
        slot += 1;
        assert!(slot < 60, "the change is enacted");
    }
    let blocks = chain.blocks.clone();
    drop(chain);
    let scratch = Scratch::new("fin41-start-sequence");
    let state = stored(&net, &scratch, &blocks);
    assert_eq!(state.set_sequence(), 1);
    let set: Vec<Address> = state.round().seated().to_vec();
    let (tip, tip_id) = (state.height(), *state.tip().id.as_bytes());
    let round = state.round().number() + 2;
    let mut release = |set_id| {
        let later = entry(FAR, (round, set_id), (tip, tip_id), &set);
        net.milestones = milestones_enforced_released(1, &later);
        start(&net, &scratch).err()
    };
    assert_eq!(
        release(1),
        Some(StartError::RecoveryInstall {
            round,
            set_id: 1,
            check: "set_id_not_above_current_sequence",
        })
    );
    // The check of the round that took the change in may record the second validator's change (the
    // accounts, hence the ranking, differ from run to run). With it pending at the tip, one above the
    // sequence is the sequence it reaches and two above installs; with none, one above installs.
    if (state.rules()).is_some_and(|rules| rules.set_change().pending.is_some()) {
        assert_eq!(
            release(2),
            Some(StartError::RecoveryInstall {
                round,
                set_id: 2,
                check: "set_id_reached_by_pending_change",
            })
        );
        assert_eq!(release(3), None);
    } else {
        assert_eq!(release(2), None);
    }
}

/// A set change pending at the tip (recorded, not yet in effect) asks a synced node for a set id at
/// least the current sequence plus 2: the change can take effect before the record's round while
/// finality stays at or below the anchor, and a record one above the sequence would then be not
/// applicable. The start names `set_id_reached_by_pending_change`; one more installs.
#[test]
fn a_start_refuses_a_record_whose_set_id_a_pending_change_reaches() {
    // An election check every round: a validator registered and voted for is elected, and the
    // chain stops while the change is pending.
    let mut net = Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        20,
        milestones_enforced(1),
    );
    let mut chain = Lifted::new(&net);
    let first = chain.register(0, "spareone");
    let second = chain.register(1, "sparetwo");
    chain.accept(1, &[first, second]);
    let votes: Vec<_> = (2..6).map(|voter| chain.vote(voter, "spareone")).collect();
    chain.accept(2, &votes);
    let pending = |state: &State| (state.rules()).and_then(|rules| rules.set_change().pending);
    let mut slot = 3;
    while pending(&chain.state).is_none() {
        chain.accept(slot, &[]);
        slot += 1;
        assert!(slot < 60, "a change is recorded");
    }
    let blocks = chain.blocks.clone();
    drop(chain);
    let scratch = Scratch::new("fin41-start-pending");
    let state = stored(&net, &scratch, &blocks);
    assert_eq!(state.set_sequence(), 0);
    assert!(
        pending(&state).is_some(),
        "the change is pending at the tip"
    );
    let set: Vec<Address> = state.round().seated().to_vec();
    let (tip, tip_id) = (state.height(), *state.tip().id.as_bytes());
    let round = state.round().number() + 2;
    let mut release = |set_id| {
        let later = entry(FAR, (round, set_id), (tip, tip_id), &set);
        net.milestones = milestones_enforced_released(1, &later);
        start(&net, &scratch).err()
    };
    assert_eq!(
        release(1),
        Some(StartError::RecoveryInstall {
            round,
            set_id: 1,
            check: "set_id_reached_by_pending_change",
        })
    );
    assert_eq!(release(2), None);
}

/// The milestones of a network whose stall alert comes after 1 round and its pause after 2, with
/// the later entries `later`.
fn stalling(later: &str) -> heartwood_crypto::Milestones {
    const STALL: &str = r#""finality.stallAlertRounds": 1, "finality.stallPauseRounds": 2,"#;
    milestones_enforced_released_with(CADENCE, STALL, later)
}

#[test]
fn the_pool_s_view_of_a_paused_crossing_slot_is_free_where_the_record_applies() {
    let mut net = Net::with_milestones(u8::try_from(SEATS).expect("seats"), 20, stalling(""));
    let set = genesis_set(&net);
    let mut chain = Lifted::new(&net);
    for slot in 1..8 {
        chain.accept(slot, &[]);
    }
    let few = [set[0], set[1]];
    let mut slot = 8;
    let opener = loop {
        let clock = slot * BLOCK_TIME;
        let paused = pause_after_tip(&net.milestones, &chain.state, clock) == Pause::Paused;
        if slot % SEATS == 0 && paused {
            break slot;
        }
        if few.contains(&chain.scheduled(slot)) {
            chain.accept(slot, &[]);
        }
        slot += 1;
        assert!(slot < 80, "the pause comes");
    };
    let blocks = chain.blocks.clone();
    let state = chain.state.clone();
    drop(chain);
    let round = 1 + opener / SEATS;
    let finalized = state.finalized_height().expect("a tally");
    assert!(finalized > 1, "finality advanced before the stall");
    let clock = opener * BLOCK_TIME;
    let (at, below) = (
        id_at(&net, &blocks, finalized),
        id_at(&net, &blocks, finalized - 1),
    );
    let mut pause_with = |later: &str| {
        net.milestones = stalling(later);
        pause_after_tip(&net.milestones, &state, clock)
    };
    assert_eq!(
        pause_with(&entry(FAR, (round, 1), (finalized, at), &set)),
        Pause::Free
    );
    // A void record leaves the slot paused, and so does a record of a later round.
    assert_eq!(
        pause_with(&entry(FAR, (round, 1), (finalized - 1, below), &set)),
        Pause::Paused
    );
    assert_eq!(
        pause_with(&entry(FAR, (round + 1, 1), (finalized, at), &set)),
        Pause::Paused
    );
    // The processor judges the block of that slot as the pool's view does: it carries a transfer
    // and applies the record.
    net.milestones = stalling(&entry(FAR, (round, 1), (finalized, at), &set));
    let builder = holding(&net, &blocks);
    let transfer = builder.transfer(0, 1, 1);
    let bytes = builder.forge(opener, &[transfer], SetHash::Round);
    let mut judged = state.clone();
    let processed = (net.process(&mut judged, bytes, LATE))
        .unwrap_or_else(|error| panic!("the crossing block: {error}"));
    assert!(processed.applied.recovery.iter().all(|d| d.applied));
    assert_eq!(judged.pause_at(round), Pause::Free);
}

/// A record two rounds past the next one that seats a registered validator the base plan does not
/// seat: the committed view plans the rounds before it as the base plan and its round with the
/// record's set, sequence and anchor, and the block that crosses it after two empty rounds opens
/// the round the view planned.
#[test]
fn a_later_record_with_a_set_of_its_own_is_planned_as_the_processor_judges_it() {
    let base = net_enforced(CADENCE);
    let mut chain = Lifted::new(&base);
    let spare = chain.register(0, "spareone");
    chain.accept(1, &[spare]);
    for slot in 2..=LAST_OF_ROUND_FOUR {
        chain.accept(slot, &[]);
    }
    let blocks = chain.blocks.clone();
    let anchor = chain.state.finalized_height().expect("a tally");
    let id = id_at(&base, &blocks, anchor);
    let mut set = genesis_set(&base);
    let dropped = set[0];
    set[0] = base.others[0].address;
    let held = chain.into_held();
    let mut net = base;
    swap(&mut net, &entry(FAR, (7, 2), (anchor, id), &set));
    let chain = Lifted::from_held(&net, held);
    let view = Committed::from_state_at(
        &chain.state,
        &net.milestones,
        Vec::new(),
        &mut ids_of(&net, &blocks),
    )
    .expect("a view");
    let mut want = set.clone();
    want.sort();
    // Rounds 5 and 6: the base plan, which seats the validator the record drops.
    for number in [5, 6] {
        let planned = view
            .round_for_slot(number)
            .expect("a round of the base plan");
        assert!(planned.seated().contains(&dropped));
        assert!(!planned.seated().contains(&set[0]));
        assert_eq!(view.set_sequence_of(number), 0);
    }
    // Round 7: the record's set, sequence and anchor.
    let seven = view.round_for_slot(7).expect("round 7");
    let mut seated = seven.seated().to_vec();
    seated.sort();
    assert_eq!(seated, want);
    assert_eq!(view.set_sequence_of(7), 2);
    assert_eq!(view.expected_prevoted_of(7), Some(anchor));
    // Rounds 5 and 6 left empty: the block in round 7's first slot opens it as planned.
    let first_of_seven = 6 * SEATS;
    let crossing = chain.forge(first_of_seven, &[], SetHash::Round);
    let mut judged = chain.state.clone();
    let processed = (net.process(&mut judged, crossing, LATE))
        .unwrap_or_else(|error| panic!("the crossing block: {error}"));
    assert!(processed.applied.recovery.iter().all(|d| d.applied));
    assert_eq!(judged.round().number(), 7);
    assert_eq!(judged.round().order(), seven.order());
    assert_eq!(judged.set_sequence(), 2);
    assert_eq!(processed.block.block.max_height_prevoted, anchor);
}
