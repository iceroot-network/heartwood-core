//! A recovery record at the round start (`docs/finality.md` sections 11, 13 and 14.2, as ruled for
//! the record), on chains by slot built of real blocks: the production builders, valid
//! signatures, the real handlers, the finality fields an honest forger writes. A network of four
//! seats enforces finality from its lift; two spare accounts register as validators; a release then
//! appends an entry with a record, as a plain configuration value of the milestone file.
//!
//! The block that opens the record's round (or the first round after it that holds a block)
//! decides it on its parent's state: applied, the seated set becomes the record's accounts with its
//! set id as the sequence, the tally is re-anchored at the anchor, the record of the last advance is
//! the block's own and the block's undo record keeps the parent's tally (form 2), so the block is
//! taken back exactly, from memory and from the stored record; void, nothing changes; not
//! applicable, the block is refused `recovery_not_applicable` before its producer is judged.
//! Nothing here alters a byte, a block or a signature: the refused blocks are blocks of the chain a
//! node without the record makes.
//!
//! One test reaches the revert's second refusal of a tally part of form 2 at a block that opened
//! no round, which every reader of a stored record refuses first: it puts an undo record into the
//! journal as an in-memory value made by the production constructors (no byte written by hand, no
//! signature, nothing changed after a signature) and calls the revert directly. It shows the line,
//! not a chain that reaches it.

mod fin12_world;

use std::collections::BTreeSet;

use fin12_world::{POLICY, World, actor, milestones_text};
use heartwood_crypto::blocks::BlockId;
use heartwood_finality::recovery::{NotApplicable, RecordId};
use heartwood_finality::set_change::CheckOutcome;
use heartwood_finality::stall::LastAdvance;
use heartwood_primitives::Address;
use heartwood_state::State;
use heartwood_state::errors::ApplyError;
use heartwood_state::finality::recovery::{Crossing, DecidedRecord};
use heartwood_state::finality::stall::Pause;
use heartwood_state::persist::{
    StoreForms, decode_block_undo, decode_block_undo_at, encode_block_undo,
};
use heartwood_state::validators::ValidatorStatus;
use heartwood_state::{Refusal, StateError};
use heartwood_transactions::Handlers;

/// The election check every 24 rounds: none in the rounds these chains run, so the seated set
/// changes only by the record.
const CADENCE: u32 = 24;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The entry of a release at `height` with the record of `round`, `set_id`, the anchor at
/// `anchor` with id `id` and the accounts `validators`, as a later entry of the milestone file.
fn entry(
    height: u32,
    (round, set_id): (u32, u32),
    (anchor, id): (u32, BlockId),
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
        hex(id.as_bytes()),
        list.join(", ")
    )
}

/// An enforcing chain of four seats where two spare accounts registered as validators in slots 1
/// and 2, built to slot `last` (round 4 ends with slot 15).
fn prefix(last: u32) -> World {
    let mut world = World::enforced(4, 0, 2, CADENCE);
    let first = world.register(0, "sparea");
    world.step(1, vec![first]);
    let second = world.register(1, "spareb");
    world.step(2, vec![second]);
    for slot in 3..=last {
        world.step(slot, Vec::new());
    }
    world
}

fn set_of(list: &[Address]) -> BTreeSet<Address> {
    list.iter().copied().collect()
}

/// The record's set: two validators of the genesis set and the two registered later.
fn recovered_set(world: &World) -> Vec<Address> {
    vec![
        world.validators[0].address,
        world.validators[1].address,
        world.spare[0].address,
        world.spare[1].address,
    ]
}

/// Take the tip's block back from memory and from its stored undo record; both give `before`.
fn revert_both_ways(world: &World, before: &State) {
    let mut back = world.state.clone();
    back.revert_last_block().expect("revert from memory");
    assert_eq!(&back, before);
    let (height, undo) = world.state.newest_undo().expect("an undo record");
    let bytes = encode_block_undo(undo).expect("encoded");
    let forms = StoreForms::of(&world.milestones).expect("forms");
    let round = world.state.round().number();
    let read = decode_block_undo_at(&bytes, height, &forms, round).expect("decoded");
    assert_eq!(&read, undo);
    // A block that applied a record opened its round, and its record holds the round before it.
    // Read as the record of a block that opened no round (the record's own round), or by the
    // reader that is told no round, the tally part of form 2 is refused.
    assert_ne!(undo.round.number(), round);
    let form_two = undo.tally.as_ref().is_some_and(|part| part.is_reanchor());
    let same_round = decode_block_undo_at(&bytes, height, &forms, undo.round.number());
    let untold = decode_block_undo(&bytes, height, &forms);
    if form_two {
        use heartwood_state::persist::PersistError::Malformed;
        let no_round = "a part of form 2 at a block that opened no round";
        assert_eq!(same_round.err(), Some(Malformed(no_round)));
        assert_eq!(untold.err(), Some(Malformed("an unknown form of the part")));
    } else {
        assert_eq!(same_round.as_ref(), Ok(undo));
        assert_eq!(untold.as_ref(), Ok(undo));
    }
    let mut stored = world.state.clone_without_journal();
    stored.push_undo(height, read).expect("put back");
    stored.revert_last_block().expect("revert from the store");
    assert_eq!(&stored, before);
}

#[test]
fn an_applied_record_seats_its_set_with_its_set_id_and_re_anchors_the_tally_at_its_anchor() {
    let mut world = prefix(15);
    let anchor = world.state.finalized_height().expect("a tally");
    assert!(anchor > 1 && world.state.set_sequence() == 0);
    let set = recovered_set(&world);
    let id = world.id_at(anchor).expect("the block at the anchor");
    world.release(CADENCE, &entry(17, (5, 2), (anchor, id), &set));
    let record = world
        .milestones
        .recoveries()
        .next()
        .cloned()
        .expect("the record");
    let before = world.state.clone();
    assert_eq!(
        before.recovery_not_applicable_at(&world.rules, &world.crossing_for(5), 5),
        Ok(None)
    );
    // The block of slot 16 opens round 5: the record is due and applies.
    let applied = world.step(16, Vec::new());
    let height = world.state.height();
    assert_eq!(
        applied.recovery,
        vec![DecidedRecord {
            hash: record.hash(27_668, &fin12_world::GENESIS_ID),
            record,
            applied: true
        }]
    );
    let started = applied.round_started.as_ref().expect("a round opened");
    assert_eq!(set_of(started.seated()), set_of(&set));
    assert_eq!(
        world.state.set_sequence(),
        2,
        "the record's set id, a skip from 0"
    );
    let rules = world.state.rules().expect("enforced");
    assert_eq!(rules.set_change().pending, None);
    let tally = world.state.tally().expect("a tally");
    assert_eq!(tally.anchor(), anchor);
    assert!(tally.finalized_height() >= anchor);
    let members: Vec<Address> = tally.validators().map(|(a, _)| *a).collect();
    assert_eq!(set_of(&members), set_of(&set));
    assert_eq!(
        world.state.last_advance(),
        Some(LastAdvance { round: 5, height })
    );
    let (_, undo) = world.state.newest_undo().expect("an undo record");
    assert!(undo.tally.as_ref().is_some_and(|part| part.is_reanchor()));
    assert_eq!(
        undo.tally.as_ref().map(|part| part.finalized()),
        before.finalized_height()
    );
    revert_both_ways(&world, &before);
    // The record's set forges the next rounds and finality passes the anchor.
    for slot in 17..=31 {
        let applied = world.step(slot, Vec::new());
        assert!(applied.recovery.is_empty());
        let producer = world.blocks.last().expect("a block").header.producer;
        assert!(set.contains(&Address::from_bytes(producer)));
    }
    assert!(world.state.finalized_height().expect("a tally") > anchor);
    assert_eq!(world.state.set_sequence(), 2);
    // A replay of the whole chain from the genesis state under the release gives the same state.
    let mut replay = world.genesis.clone();
    for block in &world.blocks {
        let crossing = Crossing::gather(
            world.rules.recoveries(),
            replay.round().number(),
            world.round_of_slot(block.slot()),
            |h| Ok::<_, ()>(world.id_at(h)),
        )
        .expect("ids");
        replay
            .apply_block_at(
                &world.rules,
                &crossing,
                &Handlers,
                world.milestones.at(block.header.height),
                &world.scope,
                &POLICY,
                &block.input(),
            )
            .expect("the replay");
    }
    assert_eq!(replay, world.state);
}

/// The revert's second line: the block after the one that applied a record opened no round, and an
/// undo record whose tally part is of form 2 at that block is refused by the revert itself, before
/// anything changes. The part is made as the production code makes one (a re-anchor of the parent's
/// tally at its finalized height with the seated set, the block's own header on it, then
/// [`BlockTallyUndo::from_ops`] and [`BlockTallyUndo::with_reanchor`]); every other part of the
/// record is the block's own. No chain writes it: its bytes, from the production encoder, are
/// refused by the reader of a block that opened no round, so the test puts the value into the
/// journal itself. The block's own record, put back the same way, takes the block back.
#[test]
fn the_revert_refuses_a_part_of_form_2_at_a_block_that_opened_no_round() {
    use heartwood_finality::{BlockTallyUndo, HeaderVotes};
    use heartwood_state::errors::RevertError;
    use heartwood_state::persist::PersistError::Malformed;
    use heartwood_state::undo::BlockUndo;

    let mut world = prefix(15);
    let anchor = world.state.finalized_height().expect("a tally");
    let id = world.id_at(anchor).expect("the block at the anchor");
    world.release(
        CADENCE,
        &entry(17, (5, 2), (anchor, id), &recovered_set(&world)),
    );
    let applied = world.step(16, Vec::new());
    assert!(applied.recovery.iter().all(|decided| decided.applied));
    let parent_state = world.state.clone();
    // The block of slot 17 is the second of round 5: it opens no round.
    world.step(17, Vec::new());
    let height = world.state.height();
    let (_, own) = world.state.newest_undo().expect("an undo record");
    let own = own.clone();
    assert_eq!(own.round.number(), world.state.round().number());
    assert!(own.tally.as_ref().is_some_and(|part| !part.is_reanchor()));

    let parent = parent_state.tally().expect("a tally").clone();
    let seated = world.state.round().seated().to_vec();
    let mut reanchored =
        (parent.reanchored(parent.finalized_height(), &seated)).expect("re-anchor");
    let block = world.blocks.last().expect("the block");
    let votes = HeaderVotes {
        height,
        producer: Address::from_bytes(block.header.producer),
        max_height_previously_forged: block.header.max_height_previously_forged,
        max_height_prevoted: block.header.max_height_prevoted,
        block_id: block.id,
    };
    let header = reanchored.apply(&votes).expect("the block's header");
    let part = (BlockTallyUndo::from_ops(&[header]))
        .and_then(|part| part.with_reanchor(parent.clone(), height))
        .expect("a part of form 2");
    let undo = BlockUndo {
        tally: Some(part),
        ..own.clone()
    };

    // The first line: the reader of the block's stored record refuses the part.
    let forms = StoreForms::of(&world.milestones).expect("forms");
    let bytes = encode_block_undo(&undo).expect("encoded");
    let round = world.state.round().number();
    assert_eq!(
        decode_block_undo_at(&bytes, height, &forms, round).err(),
        Some(Malformed(
            "a part of form 2 at a block that opened no round"
        ))
    );

    // The second line: the revert refuses the value put into the journal, and nothing changes.
    let mut state = world.state.clone_without_journal();
    state.push_undo(height, undo.clone()).expect("put back");
    assert_eq!(
        state.revert_last_block(),
        Err(RevertError::State(StateError::Invariant(
            "the undo record of a block that opened no round re-anchors the tally"
        )))
    );
    assert_eq!(state, world.state);
    assert_eq!(state.tally(), world.state.tally());
    assert_eq!(state.undo_at(height), Some(&undo));

    // The block's own record takes the block back to its parent's state.
    let mut state = world.state.clone_without_journal();
    state.push_undo(height, own).expect("put back");
    state.revert_last_block().expect("the block's own record");
    assert_eq!(state, parent_state);
}

#[test]
fn a_void_record_changes_nothing_at_its_round_start() {
    let mut world = prefix(15);
    let finalized = world.state.finalized_height().expect("a tally");
    let plain_rules = world.rules.clone();
    let anchor = finalized - 1;
    let id = world.id_at(anchor).expect("the block at the anchor");
    world.release(
        CADENCE,
        &entry(17, (5, 2), (anchor, id), &recovered_set(&world)),
    );
    let before = world.state.clone();
    let applied = world.step(16, Vec::new());
    assert_eq!(applied.recovery.len(), 1);
    assert!(!applied.recovery[0].applied);
    // The same block under the rules without the record gives the same state.
    let block = world.blocks.last().expect("the block").clone();
    let mut plain = before.clone();
    plain
        .apply_block_in(
            &plain_rules,
            &Handlers,
            world.milestones.at(block.header.height),
            &world.scope,
            &POLICY,
            &block.input(),
        )
        .expect("the block without the record");
    assert_eq!(plain, world.state);
    assert_eq!(world.state.set_sequence(), 0);
    let (_, undo) = world.state.newest_undo().expect("an undo record");
    assert!(undo.tally.as_ref().is_some_and(|part| !part.is_reanchor()));
}

/// The block of slot 16, made by the node of the previous release (the chain without the record),
/// and the state before it, on a release whose record is not applicable on this chain.
fn refused_case(
    world: &mut World,
    record: impl Fn(&World) -> String,
) -> (fin12_world::Stored, State) {
    let block = world.block_at(16, Vec::new());
    let later = record(world);
    world.release(CADENCE, &later);
    (block, world.state.clone())
}

fn assert_refused(
    world: &World,
    block: &fin12_world::Stored,
    before: &State,
    reason: NotApplicable,
) {
    let crossing = world.crossing_for(5);
    let params = world.milestones.at(block.header.height);
    // The record and the reason the node names in its log.
    assert_eq!(
        before.recovery_not_applicable_at(&world.rules, &crossing, 5),
        Ok(Some((
            RecordId {
                round: 5,
                set_id: 2
            },
            reason
        )))
    );
    let refused = StateError::Refused(Refusal::RecoveryNotApplicable);
    assert_eq!(
        before.judge_header_at(&world.rules, &crossing, params, &block.header),
        Err(refused.clone())
    );
    assert_eq!(
        before
            .plan_opening_at(&world.rules, &crossing, 5, params)
            .map(|_| ()),
        Err(refused)
    );
    let mut state = before.clone();
    let result = state.apply_block_at(
        &world.rules,
        &crossing,
        &Handlers,
        params,
        &world.scope,
        &POLICY,
        &block.input(),
    );
    assert!(matches!(
        result,
        Err(ApplyError::Refused(Refusal::RecoveryNotApplicable))
    ));
    assert_eq!(&state, before);
    assert_eq!(
        Refusal::RecoveryNotApplicable.code(),
        "recovery_not_applicable"
    );
}

#[test]
fn a_record_whose_anchor_is_not_on_the_chain_refuses_the_block_that_would_apply_it() {
    let mut world = prefix(15);
    let (block, before) = refused_case(&mut world, |world| {
        let anchor = world.state.finalized_height().expect("a tally");
        // The id of the block below the anchor height, named at the anchor height.
        let other = world.id_at(anchor - 1).expect("a block");
        entry(17, (5, 2), (anchor, other), &recovered_set(world))
    });
    assert_refused(&world, &block, &before, NotApplicable::AnchorNotAncestor);
}

#[test]
fn a_record_that_lists_an_account_that_is_not_a_validator_refuses_the_block_that_would_apply_it() {
    let mut world = prefix(15);
    let stranger = actor().address;
    let (block, before) = refused_case(&mut world, |world| {
        let anchor = world.state.finalized_height().expect("a tally");
        let id = world.id_at(anchor).expect("a block");
        let mut set = recovered_set(world);
        set[3] = stranger;
        entry(17, (5, 2), (anchor, id), &set)
    });
    assert_refused(&world, &block, &before, NotApplicable::ListedNotRegistered);
}

#[test]
fn a_round_start_with_a_due_record_and_no_ids_of_the_chain_is_an_error_of_the_node() {
    let mut world = prefix(15);
    let anchor = world.state.finalized_height().expect("a tally");
    let id = world.id_at(anchor).expect("a block");
    world.release(
        CADENCE,
        &entry(17, (5, 2), (anchor, id), &recovered_set(&world)),
    );
    let params = world.milestones.at(17);
    assert!(matches!(
        world.state.plan_opening(&world.rules, 5, params),
        Err(StateError::Invariant(_))
    ));
    // A block of the record's own round that does not open it has nothing due.
    assert_eq!(
        Crossing::heights_due(world.rules.recoveries(), 5, 5),
        Vec::<u32>::new()
    );
    assert_eq!(
        Crossing::heights_due(world.rules.recoveries(), 4, 6),
        vec![anchor]
    );
}

#[test]
fn two_records_crossed_by_one_block_after_an_empty_round_apply_in_order() {
    let mut world = prefix(15);
    let first_anchor = world.state.finalized_height().expect("a tally");
    let second_anchor = world.state.height();
    let first = recovered_set(&world);
    let second = vec![
        world.validators[2].address,
        world.validators[3].address,
        world.spare[0].address,
        world.spare[1].address,
    ];
    let later = entry(
        17,
        (5, 2),
        (first_anchor, world.id_at(first_anchor).expect("a block")),
        &first,
    ) + &entry(
        18,
        (6, 3),
        (second_anchor, world.id_at(second_anchor).expect("a block")),
        &second,
    );
    world.release(CADENCE, &later);
    let before = world.state.clone();
    // Round 5 (slots 16 to 19) holds no block; the block of slot 20 opens round 6.
    let applied = world.step(20, Vec::new());
    assert_eq!(applied.recovery.len(), 2);
    assert!(applied.recovery.iter().all(|decided| decided.applied));
    let started = applied.round_started.as_ref().expect("a round opened");
    assert_eq!(set_of(started.seated()), set_of(&second));
    assert_eq!(world.state.set_sequence(), 3);
    assert_eq!(
        world.state.tally().expect("a tally").anchor(),
        second_anchor
    );
    // The four slots of round 5 are charged to the parent round's set.
    assert_eq!(applied.missed.len(), 4);
    revert_both_ways(&world, &before);
}

#[test]
fn an_anchor_above_the_parent_is_not_an_ancestor_even_where_the_caller_holds_a_longer_chain() {
    // The chain runs two blocks past the end of round 4 under the rules without a record; a
    // release then names the block of slot 16 (the opener of round 5, one height above its own
    // parent) as the anchor of a record of round 5.
    let mut world = prefix(15);
    let parent = world.state.height();
    world.step(16, Vec::new());
    world.step(17, Vec::new());
    let anchor = parent + 1;
    let id = world.id_at(anchor).expect("the opener of round 5");
    world.release(
        CADENCE,
        &entry(anchor, (5, 2), (anchor, id), &recovered_set(&world)),
    );
    let before = world.history[usize::try_from(parent - 1).expect("an index")].clone();
    assert_eq!(before.height(), parent);
    let block = world.blocks[usize::try_from(anchor - 2).expect("an index")].clone();
    assert_eq!(block.id, id);
    let params = world.milestones.at(anchor);
    let refused = StateError::Refused(Refusal::RecoveryNotApplicable);
    // The reader of a stored chain above the parent (a demotion or a replay) and the reader of the
    // chain up to the parent judge alike.
    let long = Crossing::gather(world.rules.recoveries(), 4, 5, |h| {
        Ok::<_, ()>(world.id_at(h))
    })
    .expect("ids");
    let bounded = Crossing::gather(world.rules.recoveries(), 4, 5, |h| {
        Ok::<_, ()>(world.id_at(h).filter(|_| h <= parent))
    })
    .expect("ids");
    assert_ne!(long, bounded);
    for crossing in [&long, &bounded] {
        assert_eq!(
            before.recovery_not_applicable_at(&world.rules, crossing, 5),
            Ok(Some((
                RecordId {
                    round: 5,
                    set_id: 2
                },
                NotApplicable::AnchorNotAncestor
            )))
        );
        assert_eq!(
            before.judge_header_at(&world.rules, crossing, params, &block.header),
            Err(refused.clone())
        );
        assert_eq!(
            before
                .plan_opening_at(&world.rules, crossing, 5, params)
                .map(|_| ()),
            Err(refused.clone())
        );
        assert_eq!(
            before
                .expected_prevoted_at(&world.rules, crossing, 5, params)
                .map(|_| ()),
            Err(refused.clone())
        );
        let mut state = before.clone();
        let result = state.apply_block_at(
            &world.rules,
            crossing,
            &Handlers,
            params,
            &world.scope,
            &POLICY,
            &block.input(),
        );
        assert!(
            matches!(
                result,
                Err(ApplyError::Refused(Refusal::RecoveryNotApplicable))
            ),
            "{result:?}"
        );
        assert_eq!(state, before);
    }
}

#[test]
fn the_expected_prevoted_height_of_the_block_that_applies_a_record_is_the_record_s_anchor() {
    let mut world = prefix(15);
    let anchor = world.state.finalized_height().expect("a tally");
    let parent_expected = (world.state.tally())
        .expect("a tally")
        .expected_max_height_prevoted();
    assert_ne!(parent_expected, anchor, "the case tells the two apart");
    let id = world.id_at(anchor).expect("the block at the anchor");
    world.release(
        CADENCE,
        &entry(17, (5, 2), (anchor, id), &recovered_set(&world)),
    );
    let params = world.milestones.at(17);
    let crossing = world.crossing_for(5);
    assert_eq!(
        world
            .state
            .expected_prevoted_at(&world.rules, &crossing, 5, params),
        Ok(Some(anchor))
    );
    // A block of the tip's round opens no round: nothing is due and the tally's value stands.
    assert_eq!(
        world
            .state
            .expected_prevoted_at(&world.rules, &Crossing::none(), 4, params),
        Ok(Some(parent_expected))
    );
    let block = world.block_at(16, Vec::new());
    assert_eq!(block.header.max_height_prevoted, anchor);
    let applied = world.step_block(block);
    assert!(applied.recovery.iter().all(|decided| decided.applied));
    // After the crossing block the next header of its round reads the re-anchored tally.
    let after = (world.state.tally())
        .expect("a tally")
        .expected_max_height_prevoted();
    assert_eq!(
        world.state.expected_prevoted_at(
            &world.rules,
            &world.crossing_for(5),
            5,
            world.milestones.at(17)
        ),
        Ok(Some(after))
    );
}

/// The stall thresholds of the gate devnets: the alert at 1 round, the pause at 2.
const ALERT: u32 = 1;
const PAUSE: u32 = 2;

/// The first entry's keys of an enforcing chain with those thresholds.
fn stall_keys() -> String {
    format!(
        r#""finality.fieldsFrom": true, "finality.rulesFrom": true,
        "finality.stallAlertRounds": {ALERT}, "finality.stallPauseRounds": {PAUSE},"#
    )
}

/// An enforcing chain of four seats and one voter: every validator forges rounds 1 and 2, then
/// two of them forge (no height reaches the threshold) until the round of the next slot that opens
/// one is paused. Answers the world and that slot.
fn stalled() -> (World, u32) {
    let mut world = World::enforcing(4, 1, 0, ALERT, PAUSE);
    for slot in 1..8 {
        world.step(slot, Vec::new());
    }
    let few = [world.validators[0].address, world.validators[1].address];
    let mut slot = 8;
    loop {
        let round = world.round_of_slot(slot);
        if slot.is_multiple_of(4) && world.state.pause_at(round) == Pause::Paused {
            return (world, slot);
        }
        if few.contains(&world.producer_of(slot)) {
            world.step(slot, Vec::new());
        }
        slot += 1;
        assert!(slot < 80, "the pause comes within the rounds the chain has");
    }
}

/// The release of the stalled chain `world` with the record of `round` and set id 1 that seats
/// the genesis set again, anchored at `anchor`.
fn stall_release(world: &mut World, round: u32, anchor: u32) {
    let id = world.id_at(anchor).expect("the block at the anchor");
    let set: Vec<Address> = world.validators.iter().map(|v| v.address).collect();
    let later = entry(world.state.height() + 1, (round, 1), (anchor, id), &set);
    world.release_file(&milestones_text(world.seats, &stall_keys(), &later));
}

/// The vote of the one voter: not of the pause list, so a paused block that carries it is refused.
fn off_list(
    world: &World,
) -> heartwood_crypto::transactions::Transaction<heartwood_crypto::transactions::types::Operation> {
    let name = world.name_of(&world.validators[2].address);
    world.vote(0, &name)
}

fn assert_paused(world: &World, block: &fin12_world::Stored) {
    let mut state = world.state.clone();
    let result = world.apply_to(&mut state, block);
    assert!(
        matches!(
            &result,
            Err(ApplyError::Transaction { index: 0, error }) if error.code() == Some("paused")
        ),
        "{result:?}"
    );
    assert_eq!(state, world.state);
}

#[test]
fn the_block_that_applies_a_record_in_a_paused_round_is_free_of_the_pause() {
    let (mut world, opener) = stalled();
    let round = world.round_of_slot(opener);
    let finalized = world.state.finalized_height().expect("a tally");
    assert!(finalized > 1, "finality advanced before the stall");
    // Without the record the vote is refused in this round.
    assert_paused(&world, &world.block_at(opener, vec![off_list(&world)]));
    stall_release(&mut world, round, finalized);
    let vote = off_list(&world);
    let applied = world.step(opener, vec![vote]);
    assert_eq!(applied.recovery.len(), 1);
    assert!(applied.recovery[0].applied);
    assert_eq!(world.state.set_sequence(), 1);
    assert_eq!(
        world.state.last_advance(),
        Some(LastAdvance {
            round,
            height: world.state.height()
        })
    );
    assert_eq!(world.state.pause_at(round), Pause::Free);
}

#[test]
fn a_void_record_in_a_paused_round_leaves_the_block_under_the_pause() {
    let (mut world, opener) = stalled();
    let round = world.round_of_slot(opener);
    let finalized = world.state.finalized_height().expect("a tally");
    assert!(finalized > 1, "finality advanced before the stall");
    stall_release(&mut world, round, finalized - 1);
    assert_paused(&world, &world.block_at(opener, vec![off_list(&world)]));
    // The same round start without the vote decides the record void and stays paused.
    let applied = world.step(opener, Vec::new());
    assert_eq!(applied.recovery.len(), 1);
    assert!(!applied.recovery[0].applied);
    assert_eq!(world.state.set_sequence(), 0);
    assert_eq!(world.state.pause_at(round), Pause::Paused);
}

#[test]
fn an_applied_record_drops_the_pending_change_and_its_round_start_checks_the_record_s_set() {
    // An election check every round: two spare validators register and one is voted for, so the
    // check of round 2 records a change.
    let mut world = World::enforced(4, 3, 2, 1);
    let first = world.register(0, "spareone");
    let second = world.register(1, "sparetwo");
    world.step(1, vec![first, second]);
    let vote = world.vote(0, "spareone");
    world.step(2, vec![vote]);
    for slot in 3..8 {
        world.step(slot, Vec::new());
    }
    let pending = (world.state.rules())
        .and_then(|rules| rules.set_change().pending)
        .expect("a change recorded in round 2");
    assert_eq!(pending.entering, world.spare[0].address);
    let parent_set = world.state.round().seated().to_vec();
    // The record seats the first four eligible validators of the ranking: the check of round 3
    // finds nothing to change on that set, and a change on the parent's.
    let ranking = world.expected_ranking(&world.state);
    let active = |a: &Address| {
        world.state.ledger().validators().get(a).map(|r| r.status) == Some(ValidatorStatus::Active)
    };
    let set: Vec<Address> = ranking.into_iter().filter(|a| active(a)).take(4).collect();
    assert_ne!(set_of(&set), set_of(&parent_set));
    let anchor = world.state.finalized_height().expect("a tally");
    let id = world.id_at(anchor).expect("the block at the anchor");
    world.release(
        1,
        &entry(world.state.height() + 1, (3, 2), (anchor, id), &set),
    );
    let applied = world.step(8, Vec::new());
    assert!(applied.recovery.iter().all(|decided| decided.applied));
    assert_eq!(applied.recovery.len(), 1);
    let outcome = applied
        .set_change
        .expect("a round start of an enforced chain");
    assert_eq!(outcome.effect, None, "the pending change was dropped");
    assert_eq!(outcome.check, CheckOutcome::Unchanged);
    let started = applied.round_started.as_ref().expect("a round opened");
    assert_eq!(set_of(started.seated()), set_of(&set));
    assert_eq!(world.state.set_sequence(), 2);
    assert_eq!(
        world
            .state
            .rules()
            .and_then(|rules| rules.set_change().pending),
        None
    );
}

// ===== proptest fuzz: revert invariants =====
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]

    #[test]
    fn revert_preserves_tip_agreement(reverts in 1u32..8) {
        let world = prefix(10);
        let mut state = world.state.clone();
        let mut left = reverts.min(state.height().saturating_sub(1));
        while left > 0 {
            let before_id = state.tip().id;
            let before_height = state.height();
            state.revert_last_block().expect("revert");
            prop_assert_eq!(state.height(), before_height.saturating_sub(1));
            prop_assert_ne!(state.tip().id, before_id);
            if let Some((h, undo)) = state.newest_undo() {
                prop_assert_eq!(h, state.height());
                prop_assert_eq!(undo.block, state.tip().id);
            }
            left = left.saturating_sub(1);
        }
    }

    #[test]
    fn revert_then_check_never_fails(reverts in 0u32..8) {
        let world = prefix(10);
        let mut state = world.state.clone();
        state.check().expect("initial check");
        let mut left = reverts.min(state.height().saturating_sub(1));
        while left > 0 {
            state.revert_last_block().expect("revert");
            state.check().expect("check after revert");
            left = left.saturating_sub(1);
        }
    }
}

// ===== proptest fuzz: undo decoder invariants =====
proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]

    #[test]
    fn decode_block_undo_never_panics_on_arbitrary_bytes(
        bytes in proptest::collection::vec(any::<u8>(), 0..2048),
        height in 2u32..100_000,
    ) {
        let world = prefix(10);
        let forms = StoreForms::of(&world.milestones).expect("forms");
        let _ = decode_block_undo(&bytes, height, &forms);
    }

    #[test]
    fn decode_block_undo_at_never_panics_on_arbitrary_bytes(
        bytes in proptest::collection::vec(any::<u8>(), 0..2048),
        height in 2u32..100_000,
        round in 0u32..10_000,
    ) {
        let world = prefix(10);
        let forms = StoreForms::of(&world.milestones).expect("forms");
        let _ = decode_block_undo_at(&bytes, height, &forms, round);
    }

    #[test]
    fn encode_decode_roundtrip_on_valid_undo(height_offset in 0u32..10) {
        let world = prefix(10);
        let (height, undo) = world.state.newest_undo().expect("undo");
        let forms = StoreForms::of(&world.milestones).expect("forms");
        let bytes = encode_block_undo(undo).expect("encode");
        let decoded = decode_block_undo(&bytes, height, &forms).expect("decode");
        prop_assert_eq!(&decoded, undo);
        let _ = decode_block_undo(&bytes, height.saturating_add(height_offset), &forms);
    }

    #[test]
    fn corrupted_valid_bytes_never_panic(
        mutations in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..5),
    ) {
        let world = prefix(10);
        let (height, undo) = world.state.newest_undo().expect("undo");
        let forms = StoreForms::of(&world.milestones).expect("forms");
        let bytes = encode_block_undo(undo).expect("encode");
        if bytes.is_empty() { return Ok(()); }
        for (idx, byte) in &mutations {
            let mut mutated = bytes.clone();
            let i = idx.checked_rem(mutated.len()).unwrap_or(0);
            mutated[i] = *byte;
            let _ = decode_block_undo(&mutated, height, &forms);
            let _ = decode_block_undo_at(&mutated, height, &forms, world.state.round().number());
        }
    }

    #[test]
    fn truncated_valid_bytes_never_panic(keep in 0usize..2048) {
        let world = prefix(10);
        let (height, undo) = world.state.newest_undo().expect("undo");
        let forms = StoreForms::of(&world.milestones).expect("forms");
        let bytes = encode_block_undo(undo).expect("encode");
        let cut = keep.min(bytes.len());
        let _ = decode_block_undo(&bytes[..cut], height, &forms);
    }

    #[test]
    fn decode_with_wrong_round_never_panics(wrong_round in 0u32..10_000) {
        let world = prefix(10);
        let (height, undo) = world.state.newest_undo().expect("undo");
        let forms = StoreForms::of(&world.milestones).expect("forms");
        let bytes = encode_block_undo(undo).expect("encode");
        let _ = decode_block_undo_at(&bytes, height, &forms, wrong_round);
    }

    #[test]
    fn reencode_stability_on_valid_bytes(_dummy in 0u8..1) {
        let world = prefix(10);
        let (height, undo) = world.state.newest_undo().expect("undo");
        let forms = StoreForms::of(&world.milestones).expect("forms");
        let bytes = encode_block_undo(undo).expect("encode");
        let decoded = decode_block_undo(&bytes, height, &forms).expect("decode");
        let reencoded = encode_block_undo(&decoded).expect("re-encode");
        let redecoded = decode_block_undo(&reencoded, height, &forms).expect("re-decode");
        prop_assert_eq!(&redecoded, &decoded);
    }
}
