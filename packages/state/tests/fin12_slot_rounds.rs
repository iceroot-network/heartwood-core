//! Group 1.2 of the finality release: the state under rounds by slot. A chain of real blocks
//! (valid signatures, the real handlers) is built in chosen slots, with slots left empty, a whole
//! round left empty, votes that move the ranking and key updates in the first, middle, last and
//! only block of a round. After every block the state is compared with a second computation made
//! in `fin12_world` from the specification: the round of the block, the opening of a round, the
//! seated list and forging order of the round start, the reward of the seated rank, the slots
//! missed and who they are assigned to, and the record of the round's slots. Then the chain is taken
//! back, replayed and restarted from its records, and the digests are compared.
//!
//! No signature is altered and no field of a block is changed to be refused.

mod fin12_world;

use fin12_world::{BLOCK_TIME, TIERS, World, tier_amount};
use heartwood_crypto::transactions::public_key_of;
use heartwood_primitives::Address;
use heartwood_state::digest::{ChainDigest, csd2};
use heartwood_state::errors::ApplyError;
use heartwood_state::persist::StoreForms;
use heartwood_state::persist::{export_records, import_records};
use std::collections::BTreeMap;

/// Slots of a network of 12 seats (rounds of 12 slots; round `r` is slots `12 (r - 1)` to `12 r - 1`,
/// the genesis block in slot 0). The slots in which blocks are made, with a gap inside round 1, an
/// opener late in round 2 (slots 12 to 14 empty), a full round 3, a whole round 4 left empty and an
/// opener late in round 5.
fn twelve_seat_layout() -> Vec<u32> {
    let mut slots: Vec<u32> = (1..12).filter(|s| *s != 4 && *s != 5).collect();
    slots.extend((15..24).filter(|s| *s != 20));
    slots.extend(24..36);
    slots.extend(55..60);
    slots
}

/// A chain of 12 seats over five rounds (see [`twelve_seat_layout`]) with votes that move the
/// ranking at the start of round 3.
fn build_chain() -> World {
    let mut world = World::new(12, 3, 0);
    // The validator with the highest account is last in the ranking while nobody has voted.
    let last = *world
        .expected_ranking(&world.state)
        .last()
        .expect("ranking");
    let last_name = world.name_of(&last);
    let second_to_last = world.expected_ranking(&world.state)[10];
    let layout = twelve_seat_layout();
    for slot in layout {
        let mut txs = Vec::new();
        // In round 2 two voters name the validator that was last, and a third names another one.
        if slot == 17 {
            txs.push(world.vote(0, &last_name));
            txs.push(world.vote(1, &last_name));
        }
        if slot == 18 {
            txs.push(world.vote(2, &world.name_of(&second_to_last)));
        }
        world.step(slot, txs);
        world.check_slot_record();
    }
    world
}

#[test]
fn rounds_open_by_slot_and_pay_the_seated_rank_across_missed_slots_and_an_empty_round() {
    let world = build_chain();
    // The milestone has no `reward.secondary`: it is read by no block (every block above passed).
    assert_eq!(world.params().reward_secondary, None);
    // Rounds 1, 2, 3 and 5 opened; round 4 had no block and opened nothing.
    let rounds: Vec<u32> = world.orders.keys().copied().collect();
    assert_eq!(rounds, vec![1, 2, 3, 5]);
    assert_eq!(world.state.round().number(), 5);
    // The vote moved the ranking at the start of round 3, not earlier: the validator that was
    // last is rank 1 of round 3, and its reward in that round is the first tier's.
    let last = *world.orders[&2].0.last().expect("seated");
    let seated3 = &world.orders[&3].0;
    assert_eq!(seated3[0], last, "two votes make it first");
    assert_eq!(
        seated3[1], world.orders[&2].0[10],
        "one vote makes the next first among the rest"
    );
    for block in &world.blocks {
        let producer = Address::from_bytes(block.header.producer);
        let round = world.round_of_slot(block.slot());
        let (seated, _) = &world.orders[&round];
        let rank = seated.iter().position(|a| *a == producer).expect("seated") + 1;
        assert_eq!(
            block.header.reward,
            tier_amount(rank),
            "slot {}",
            block.slot()
        );
    }
    // The validator that was last paid the second tier in round 2 and pays the first from round 3.
    assert_eq!(tier_amount(12), TIERS[1]);
    assert_eq!(tier_amount(1), TIERS[0]);
    for block in &world.blocks {
        if Address::from_bytes(block.header.producer) == last {
            let round = world.round_of_slot(block.slot());
            let expected = if round >= 3 { TIERS[0] } else { TIERS[1] };
            assert_eq!(block.header.reward, expected, "round {round}");
        }
    }
}

/// Every seated validator is assigned one slot in every complete round, whether it forged in it
/// or missed it, and the genesis block's slot is the genesis block's.
#[test]
fn every_seated_validator_has_one_slot_in_each_complete_round() {
    let world = build_chain();
    let mut assigned: BTreeMap<u32, BTreeMap<Address, u32>> = BTreeMap::new();
    // Forged slots: the block's producer; missed slots: the assignment the state reported.
    let mut state = world.genesis.clone();
    for block in &world.blocks {
        let applied = world.apply_to(&mut state, block).expect("a block");
        let round = world.round_of_slot(block.slot());
        *assigned
            .entry(round)
            .or_default()
            .entry(Address::from_bytes(block.header.producer))
            .or_default() += 1;
        for missed in &applied.missed {
            let slot = missed.start_time / BLOCK_TIME;
            *assigned
                .entry(world.round_of_slot(slot))
                .or_default()
                .entry(missed.account)
                .or_default() += 1;
        }
    }
    // Rounds 2 to 4 are complete (round 5 is still running; round 1 holds the genesis block).
    for round in 2..=4u32 {
        let counts = &assigned[&round];
        assert_eq!(counts.len(), 12, "round {round}");
        assert!(
            counts.values().all(|n| *n == 1),
            "round {round}: {counts:?}"
        );
    }
    // Round 1: eleven validators other than the genesis slot's.
    let one = &assigned[&1];
    assert_eq!(one.len(), 11);
    assert!(one.values().all(|n| *n == 1));
}

/// The record of the slots of a round: one entry per seat in forging order, the genesis block's
/// slot, forged for the slots of blocks, missed for the slots that passed, open for the rest.
#[test]
fn the_record_of_a_rounds_slots_follows_the_blocks() {
    use heartwood_state::slot_rounds::SlotOutcome::{Forged, Genesis, Missed, Open};
    let mut world = World::new(5, 0, 0);
    world.check_slot_record();
    world.step(1, vec![]);
    world.step(3, vec![]);
    world.check_slot_record();
    let record = world.state.slot_record(&world.rules, 8).expect("a record");
    let outcomes: Vec<_> = record.iter().map(|e| e.outcome).collect();
    assert_eq!(outcomes, vec![Genesis, Forged, Missed, Forged, Open]);
    // A block in the last slot of the round, then the block that opens the next round.
    world.step(4, vec![]);
    world.check_slot_record();
    world.step(5, vec![]);
    world.check_slot_record();
    assert_eq!(world.state.round().number(), 2);
    let record = world.state.slot_record(&world.rules, 8).expect("a record");
    let outcomes: Vec<_> = record.iter().map(|e| e.outcome).collect();
    assert_eq!(outcomes, vec![Forged, Open, Open, Open, Open]);
    // By height there is no slot per seat.
    let by_height = heartwood_state::slot_rounds::RoundRules::by_height(5).expect("rules");
    assert!(
        world
            .state
            .slot_record(&by_height, 8)
            .expect("a record")
            .is_empty()
    );
}

/// The rewards of a round are at most 106 ROOT and a full round pays exactly that, on the
/// networks of 53 seats.
#[test]
fn a_round_of_53_pays_at_most_106_root() {
    let mut world = World::new(53, 0, 0);
    let mut sums: BTreeMap<u32, u128> = BTreeMap::new();
    for slot in 1..106u32 {
        // A slot of round 1 is left empty.
        if slot == 20 {
            continue;
        }
        world.step(slot, vec![]);
        *sums.entry(world.round_of_slot(slot)).or_default() +=
            world.blocks.last().expect("a block").header.reward;
    }
    let root = 1_000_000_000_000_000_000u128;
    assert!(
        sums[&1] <= 106 * root,
        "round 1 holds 51 blocks by 51 validators"
    );
    assert_eq!(
        sums[&2],
        106 * root,
        "a full round pays the sum of the five tiers"
    );
    assert_eq!(world.state.round().number(), 2);
}

/// The ranking changes the seated set at a round start: validators registered after the genesis
/// block take seats by vote weight, the ones pushed out lose them, and the seated list is
/// that of the specification at every round start.
#[test]
fn registered_validators_take_seats_by_vote_weight_at_the_round_start() {
    let mut world = World::new(5, 3, 2);
    let first = world.register(0, "spareone");
    let second = world.register(1, "sparetwo");
    world.step(1, vec![first, second]);
    // Round 1 keeps its five seats.
    assert_eq!(world.state.round().seated().len(), 5);
    assert_eq!(world.state.ledger().validators().iter().count(), 7);
    // Two voters name the first spare validator, one names the second.
    let votes = vec![
        world.vote(0, "spareone"),
        world.vote(1, "spareone"),
        world.vote(2, "sparetwo"),
    ];
    world.step(2, votes);
    // The next round's start seats the top five by weight: the two spares and three of the rest.
    let applied = world.step(5, vec![]);
    let started = applied.round_started.expect("opened");
    assert_eq!(started.seated().len(), 5);
    assert_eq!(world.names[&started.seated()[0]], "spareone");
    assert_eq!(world.names[&started.seated()[1]], "sparetwo");
    // Two of the original validators are out: they are not in the forging order.
    let order: std::collections::BTreeSet<_> = started.order().iter().collect();
    let out = world
        .validators
        .iter()
        .filter(|v| !order.contains(&v.address))
        .count();
    assert_eq!(out, 2);
    // The key table of the round names exactly the seated validators.
    let table = applied.round_keys.expect("a table");
    assert_eq!(table.len(), 5);
    for account in started.seated() {
        assert!(table.key_of(account).is_some());
    }
}

// ---- the key table ----------------------------------------------------------------------------

/// Where a key update sits among the blocks of its round.
#[derive(Clone, Copy, Debug)]
enum Place {
    First,
    Middle,
    Last,
}

/// Run a network of 5 seats (rounds of 5 slots) in which the validator with the lowest account has
/// its consensus key replaced by a transaction in the block of `place` among the blocks of round 2
/// (made in `carrier_slots`), and return the round in which the new key first stands in the round's
/// key table.
///
/// Round 1 holds slots 1 to 4; `empty_rounds` rounds after round 2 have no block; from there each
/// round up to round 6 has one block, in its first slot, which opens it. Before each such block the
/// state says which key the block is verified against for the updating validator; after it the
/// round's key table must say the same.
fn enactment_round(carrier_slots: &[u32], place: Place, empty_rounds: u32) -> u32 {
    let mut world = World::new(5, 0, 0);
    for slot in 1..5 {
        world.step(slot, vec![]);
    }
    let updater = world.validators[0].address;
    let (update, fresh) = world.key_update(&updater);
    let new_key = public_key_of(&fresh);
    let old_key = world
        .state
        .ledger()
        .validators()
        .get(&updater)
        .expect("a validator")
        .keys
        .consensus
        .key
        .clone();
    let carrier = match place {
        Place::First => carrier_slots[0],
        Place::Middle => carrier_slots[carrier_slots.len() / 2],
        Place::Last => *carrier_slots.last().expect("slots"),
    };
    let mut update = Some(update);
    for &slot in carrier_slots {
        let txs = if slot == carrier {
            update.take().into_iter().collect()
        } else {
            vec![]
        };
        world.step(slot, txs);
    }
    // The key in force is the old one for the whole of round 2 whoever carried the update.
    let record = world
        .state
        .ledger()
        .validators()
        .get(&updater)
        .expect("a validator");
    assert_eq!(record.keys.consensus.key, old_key);
    assert!(record.keys.pending_consensus.is_some());
    assert_eq!(
        world.state.round_keys().expect("a table").key_of(&updater),
        Some(old_key.key_id())
    );
    let mut result = None;
    for round in 3 + empty_rounds..=6 {
        let slot = (round - 1) * 5;
        let lookup = world
            .state
            .consensus_key_for_next(&world.rules, 8, slot * 8 + 3, &updater)
            .expect("a key")
            .expect("a validator");
        let applied = world.step(slot, vec![]);
        let table = applied.round_keys.as_ref().expect("an opener");
        let in_table = table.key_of(&updater).expect("seated");
        assert_eq!(
            lookup.key_id(),
            in_table,
            "round {round}: the lookup before the block and the table after it agree"
        );
        if in_table == new_key.key_id() && result.is_none() {
            result = Some(round);
        }
        // Once enacted, the new key stands in every later round.
        if result.is_some() {
            assert_eq!(in_table, new_key.key_id());
        }
        assert_eq!(&world.state.round_keys().expect("a table"), table);
    }
    result.expect("the new key is enacted")
}

/// The enactment rounds of the reference (`finality-ref`, `authchain.gen_chain`, 5 seats): an
/// update in the first block of round 2 stands from round 3; in the last block, or in the only
/// block, of round 2 from round 4; in the last block of round 2 followed by an empty round 3, from
/// round 4 (the opener of round 4 has the carrying block as its parent but a whole round lies in
/// between); in the first block followed by an empty round, from round 4 (the first round start
/// after round 3). The reference places events in the first or the last block only: the middle
/// block follows the plan's text ("the next round").
#[test]
fn an_update_takes_effect_at_the_round_start_the_reference_gives() {
    // First block of round 2 (slots 5 to 9), then round 3 opens at slot 10.
    assert_eq!(enactment_round(&[5, 6, 7, 8, 9], Place::First, 0), 3);
    // A middle block.
    assert_eq!(enactment_round(&[5, 6, 7, 8, 9], Place::Middle, 0), 3);
    // The last block of round 2: round 3 starts after it with the carrying block as its parent.
    assert_eq!(enactment_round(&[5, 6, 7, 8, 9], Place::Last, 0), 4);
    // The only block of round 2 is the first and the last.
    assert_eq!(enactment_round(&[7], Place::First, 0), 4);
    assert_eq!(enactment_round(&[7], Place::Last, 0), 4);
    // A round that is not the last of the round but the last block made, followed by an empty round.
    assert_eq!(enactment_round(&[5, 6, 7, 8, 9], Place::Last, 1), 4);
    assert_eq!(enactment_round(&[5, 6, 7, 8, 9], Place::First, 1), 4);
}

/// A second update while one is pending is still refused, and an update in the same block as a
/// round's opener (its first block) is enacted at the next round start.
#[test]
fn a_second_pending_update_is_refused_and_an_opener_can_carry_one() {
    let mut world = World::new(5, 0, 0);
    let updater = world.validators[1].address;
    let (first, _) = world.key_update(&updater);
    // Round 2 opens with a block that carries the update.
    for slot in 1..5 {
        world.step(slot, vec![]);
    }
    world.step(6, vec![first]);
    assert!(
        world
            .state
            .ledger()
            .validators()
            .get(&updater)
            .expect("a validator")
            .keys
            .pending_consensus
            .is_some()
    );
    let (second, _) = world.key_update(&updater);
    let block = world.block_at(7, vec![second]);
    let mut state = world.state.clone();
    let refused = world.apply_to(&mut state, &block);
    assert!(
        matches!(
            refused,
            Err(ApplyError::Transaction { index: 0, ref error }) if error.code() == Some("update_pending")
        ),
        "{:?}",
        refused.map(|_| ())
    );
    assert_eq!(
        state, world.state,
        "a refused block leaves the state as it was"
    );
}

// ---- replay, restart, revert and the digest ---------------------------------------------------

#[test]
fn the_chain_reverts_replays_and_restarts_to_the_same_state_and_digest() {
    let world = build_chain();
    // The digest of every height as the chain was built.
    let digests: Vec<_> = world
        .history
        .iter()
        .map(|state| csd2(state).expect("a digest"))
        .collect();
    // Replay from the genesis block: same states, same digests, same running digest.
    let mut replay = world.genesis.clone();
    let mut running = ChainDigest::new();
    running.update(&replay).expect("digest");
    for (index, block) in world.blocks.iter().enumerate() {
        world.apply_to(&mut replay, block).expect("a block");
        assert_eq!(replay, world.history[index + 1]);
        assert_eq!(csd2(&replay).expect("digest"), digests[index + 1]);
        running.update(&replay).expect("digest");
    }
    assert_eq!(replay, world.state);
    // The same running digest from a second replay.
    let mut again = world.genesis.clone();
    let mut second = ChainDigest::new();
    second.update(&again).expect("digest");
    for block in &world.blocks {
        world.apply_to(&mut again, block).expect("a block");
        second.update(&again).expect("digest");
    }
    assert_eq!(running.current(), second.current());

    // Revert block by block to the genesis block and forward again, comparing at every height.
    let mut state = world.state.clone();
    let mut reverted_rounds = Vec::new();
    for index in (0..world.blocks.len()).rev() {
        let reverted = state.revert_last_block().expect("a revert");
        if let Some(number) = reverted.round_reverted {
            reverted_rounds.push(number);
        }
        assert_eq!(
            state,
            world.history[index],
            "after reverting block {}",
            index + 1
        );
        assert_eq!(csd2(&state).expect("digest"), digests[index]);
        state.check().expect("consistent");
    }
    assert_eq!(state, world.genesis);
    // The blocks that opened rounds 5, 3 and 2 were reverted (newest first), and no other.
    assert_eq!(reverted_rounds, vec![5, 3, 2]);
    for (index, block) in world.blocks.iter().enumerate() {
        world.apply_to(&mut state, block).expect("a block");
        assert_eq!(csd2(&state).expect("digest"), digests[index + 1]);
    }
    assert_eq!(state, world.state);

    // Restart from the records in the middle of round 3 and finish the chain.
    let middle = world
        .blocks
        .iter()
        .position(|b| world.round_of_slot(b.slot()) == 3 && b.slot() >= 30)
        .expect("a block in round 3");
    let mut restarted = import_records(
        &export_records(&world.history[middle + 1]).expect("export"),
        &StoreForms::tally(None),
    )
    .expect("import");
    assert_eq!(restarted, world.history[middle + 1]);
    assert_eq!(csd2(&restarted).expect("digest"), digests[middle + 1]);
    assert_eq!(
        restarted.round_keys().expect("a table"),
        world.history[middle + 1].round_keys().expect("a table")
    );
    for (index, block) in world.blocks.iter().enumerate().skip(middle + 1) {
        world.apply_to(&mut restarted, block).expect("a block");
        assert_eq!(csd2(&restarted).expect("digest"), digests[index + 1]);
    }
    assert_eq!(restarted, world.state);
}

fn key_id_of(world: &World, who: &Address) -> heartwood_primitives::KeyId {
    world
        .state
        .round_keys()
        .expect("a table")
        .key_of(who)
        .expect("seated")
}

/// One seat by slot: every block opens a round and pays tier 1, and the only block of a round
/// that carries a key update waits one round start (the reference: round r + 2, an empty round
/// counts).
#[test]
fn a_chain_of_one_seat_enacts_a_key_two_rounds_after_the_carrying_round() {
    // The carrier is in slot 2 (round 3); the next blocks are in slots 3 (round 4) and 5 (round 6).
    let mut world = World::new(1, 0, 0);
    let validator = world.validators[0].address;
    let first = world.step(1, vec![]);
    assert!(first.round_started.is_some());
    assert_eq!(first.economics.reward.units(), TIERS[0]);
    let (update, fresh) = world.key_update(&validator);
    let new_id = public_key_of(&fresh).key_id();
    let old_id = key_id_of(&world, &validator);
    world.step(2, vec![update]);
    let in_round_4 = world.step(3, vec![]);
    assert_eq!(world.state.round().number(), 4);
    assert_eq!(
        in_round_4.round_keys.expect("a table").key_of(&validator),
        Some(old_id),
        "round 4 keeps the old key"
    );
    let in_round_6 = world.step(5, vec![]);
    assert_eq!(world.state.round().number(), 6);
    assert_eq!(in_round_6.missed.len(), 1);
    assert_eq!(in_round_6.missed[0].account, validator);
    assert_eq!(
        in_round_6.round_keys.expect("a table").key_of(&validator),
        Some(new_id),
        "round 6 has the new key"
    );
    for block in &world.blocks {
        assert_eq!(block.header.reward, TIERS[0]);
    }

    // The carrier is in slot 2 (round 3), round 4 stays empty, the next block is in slot 4
    // (round 5): the key is in force there.
    let mut world = World::new(1, 0, 0);
    let validator = world.validators[0].address;
    world.step(1, vec![]);
    let (update, fresh) = world.key_update(&validator);
    let new_id = public_key_of(&fresh).key_id();
    world.step(2, vec![update]);
    let looked_up = world
        .state
        .consensus_key_for_next(&world.rules, 8, 4 * BLOCK_TIME + 3, &validator)
        .expect("a lookup")
        .expect("a registered validator");
    let applied = world.step(4, vec![]);
    assert_eq!(world.state.round().number(), 5);
    assert_eq!(
        applied.round_keys.expect("a table").key_of(&validator),
        Some(new_id)
    );
    assert_eq!(looked_up.key_id(), new_id);
}

/// An opener whose round start enacts a pending key: a refused opener takes the enactment back,
/// an accepted one is reverted to the pending key and the old table, and a restart in the middle
/// of a round with two pending keys gives the same state and digest.
#[test]
fn an_opener_that_enacts_a_key_is_refused_reverted_and_restarted_like_any_block() {
    let mut world = World::new(5, 0, 0);
    for slot in 1..5 {
        world.step(slot, vec![]);
    }
    let x = world.validators[0].address;
    let y = world.validators[1].address;
    let y_old = key_id_of(&world, &y);
    let (y_update, y_fresh) = world.key_update(&y);
    let y_new = public_key_of(&y_fresh).key_id();
    world.step(5, vec![]);
    world.step(6, vec![y_update]);
    world.step(7, vec![]);
    world.step(8, vec![]);
    let (x_update, _) = world.key_update(&x);
    world.step(9, vec![x_update]); // the last block of round 2 carries x's update
    let restarted = import_records(
        &export_records(&world.state).expect("records"),
        &StoreForms::tally(None),
    )
    .expect("import");
    assert_eq!(restarted, world.state);
    assert_eq!(
        csd2(&restarted).expect("a digest"),
        csd2(&world.state).expect("a digest")
    );

    // An opener of round 3 that carries a second update of x: x's key is still pending (carried
    // by the parent), so the block is refused and y's enactment goes back with it.
    let (second, _) = world.key_update(&x);
    let block = world.block_at(10, vec![second]);
    let before = world.state.clone();
    let mut state = world.state.clone();
    let refused = world.apply_to(&mut state, &block);
    assert!(
        matches!(refused, Err(ApplyError::Transaction { index: 0, ref error }) if error.code() == Some("update_pending")),
        "{:?}",
        refused.map(|_| ())
    );
    assert_eq!(state, before, "a refused opener leaves the state as it was");
    assert!(
        state
            .ledger()
            .validators()
            .get(&y)
            .expect("a record")
            .keys
            .pending_consensus
            .is_some()
    );

    // The opener without it enacts y's key and leaves x's pending.
    let applied = world.step(10, vec![]);
    assert_eq!(applied.round_keys.expect("a table").key_of(&y), Some(y_new));
    let pending = |world: &World, who: &Address| {
        world
            .state
            .ledger()
            .validators()
            .get(who)
            .expect("a record")
            .keys
            .pending_consensus
            .is_some()
    };
    assert!(pending(&world, &x));
    assert!(!pending(&world, &y));
    // y may carry a fresh update in round 3 now that nothing of its own is pending.
    let (y_again, _) = world.key_update(&y);
    world.step(11, vec![y_again]);
    // Reverting both blocks gives back the state before the opener, y's pending key and old table.
    let mut state = world.state.clone();
    state.revert_last_block().expect("a revert");
    let reverted = state.revert_last_block().expect("a revert");
    assert_eq!(reverted.round_reverted, Some(3));
    assert_eq!(state, before);
    assert_eq!(state.round_keys().expect("a table").key_of(&y), Some(y_old));
    assert_eq!(
        csd2(&state).expect("a digest"),
        csd2(&before).expect("a digest")
    );
    state.check().expect("consistent");
}
