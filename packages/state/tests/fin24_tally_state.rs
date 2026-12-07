//! The tally inside the state on a chain whose milestone sets `finality.fieldsFrom`, built of real
//! blocks by slot (valid signatures, the real handlers): validators registered after the genesis
//! block take seats at a round start (seat changes of the tally), slots and a whole round are left
//! empty, and every block carries the finality fields an honest forger writes.
//!
//! At every height:
//! - the state's tally equals a fresh replay from the anchor (the genesis block) over the stored
//!   blocks' producers and `MHPF`s and the seated set of each block's round: the test oracle of a
//!   restart, not the start path;
//! - the state read back from its records equals the state, its tally included (a restart), and its
//!   digest holds the finality section from the lift and not at the genesis block;
//! - the tip's chain record ends with the tally part from the lift, and is the record without the
//!   finality release at the genesis block;
//! - the block's undo record, stored and read back with the lift of its height, takes the block
//!   back, and its bytes are the record without the part followed by the part's own bytes.
//!
//! Then the chain is taken back to the genesis block through its stored undo records and applied
//! again, and the state's tally is compared with the finality reference's at every height
//! (`tools/finality-ref` through the script of `difftest finality compare`). The same checks run on
//! one scripted chain and on chains of seeded slot schedules. Nothing here alters a byte or a
//! signature.

mod fin12_world;

use heartwood_state::persist::StoreForms;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use fin12_world::World;
use heartwood_finality::{HeaderVotes, Tally};
use heartwood_primitives::Address;
use heartwood_state::State;
use heartwood_state::digest::{csd2, height_digest};
use heartwood_state::persist::{
    decode_block_undo, encode_block_undo, encode_chain, export_records, import_records,
};
use heartwood_state::tally_glue::{FinalityParams, chain_finality};
use serde_json::{Value, json};

/// Five seats (rounds of five slots, `T = 4`, `W = 14`), three voters and two spare accounts that
/// register in round 1 and take seats at the start of round 2. Slots 5 and 8 stay empty, round 4
/// (slots 15 to 19) has no block, and round 6 opens late.
fn build() -> World {
    let mut world = World::lifted(5, 3, 2);
    let first = world.register(0, "spareone");
    let second = world.register(1, "sparetwo");
    world.step(1, vec![first, second]);
    let votes = vec![
        world.vote(0, "spareone"),
        world.vote(1, "spareone"),
        world.vote(2, "sparetwo"),
    ];
    world.step(2, votes);
    let slots = [
        3, 4, 6, 7, 9, 10, 11, 12, 13, 14, 20, 21, 22, 23, 24, 27, 28, 29, 30, 31,
    ];
    for slot in slots {
        world.step(slot, vec![]);
    }
    world
}

/// A small deterministic generator (SplitMix64) for the seeded schedules.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u32) -> u32 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        u32::try_from((z ^ (z >> 31)) % u64::from(n)).expect("below n")
    }
}

/// A seeded schedule over seven rounds of five slots: `spareone` registers in round 1 or 2 and
/// `sparetwo` one or two rounds later, each named by a vote one or two slots after its
/// registration in the same round, so each takes a seat at a later round start; one round after
/// the second registration has no block, and every other slot is left empty one time in four.
fn build_seeded(seed: u64) -> World {
    let mut r = Rng(seed);
    let mut world = World::lifted(5, 3, 2);
    let registration = |r: &mut Rng, round: u32| {
        let base = 5 * (round - 1);
        let slot = if round == 1 {
            base + 1 + r.below(2)
        } else {
            base + r.below(3)
        };
        (slot, slot + 1 + r.below(2))
    };
    let first_round = 1 + r.below(2);
    let second_round = first_round + 1 + r.below(2);
    let (first, first_vote) = registration(&mut r, first_round);
    let (second, second_vote) = registration(&mut r, second_round);
    let empty_round = second_round + 1 + r.below(6 - second_round);
    for slot in 1..35 {
        let transactions = if slot == first {
            vec![world.register(0, "spareone")]
        } else if slot == first_vote {
            vec![world.vote(0, "spareone")]
        } else if slot == second {
            vec![world.register(1, "sparetwo")]
        } else if slot == second_vote {
            vec![world.vote(1, "sparetwo")]
        } else if world.round_of_slot(slot) == empty_round || r.below(4) == 0 {
            continue;
        } else {
            vec![]
        };
        world.step(slot, transactions);
    }
    world
}

fn finality(world: &World) -> FinalityParams {
    chain_finality(&world.milestones)
        .expect("the finality parameters")
        .expect("a chain with the key")
}

/// The oracle: the tally of a fresh replay from the anchor over the first `upto` blocks, with the
/// seated set of each block's round read from the state after it (the stored round), the
/// accounts that left and entered paired in ascending order.
fn replay(world: &World, upto: usize) -> Tally {
    let params = finality(world);
    let mut t = Tally::anchored(&params, 1, world.genesis.round().seated()).expect("anchored");
    for (i, block) in world.blocks[..upto].iter().enumerate() {
        let h = block.header.height;
        let seated: BTreeSet<Address> = world.history[i + 1]
            .round()
            .seated()
            .iter()
            .copied()
            .collect();
        let held: BTreeSet<Address> = t.validators().map(|(a, _)| *a).collect();
        let leaving: Vec<&Address> = held.difference(&seated).collect();
        let entering: Vec<&Address> = seated.difference(&held).collect();
        assert_eq!(leaving.len(), entering.len());
        for (out, inn) in leaving.iter().zip(&entering) {
            t.seat_change(**out, **inn, h).expect("a seat change");
        }
        t.apply(&HeaderVotes {
            height: h,
            producer: Address::from_bytes(block.header.producer),
            max_height_previously_forged: block.header.max_height_previously_forged,
            max_height_prevoted: block.header.max_height_prevoted,
            block_id: block.id,
        })
        .expect("a header");
    }
    t
}

#[test]
fn the_tally_of_a_lifted_chain_is_a_replay_from_the_anchor_at_every_height() {
    let world = build();
    // The chain changed seats, missed slots and finalized blocks.
    let first_round = world.orders[&1].0.clone();
    assert!(
        world
            .orders
            .values()
            .any(|(seated, _)| *seated != first_round),
        "a seat change"
    );
    assert!(world.history.iter().any(|s| !s.missed().is_empty()));
    let last = world.state.tally().expect("a tally");
    assert!(last.finalized_height() > 1, "finality advanced");
    replay_restart_digest_and_records(&world);
}

/// At every height of `world`: the replay oracle, the restart, the digest's finality section, the
/// chain record's part and the block's undo record.
fn replay_restart_digest_and_records(world: &World) {
    let params = finality(world);
    for (i, state) in world.history.iter().enumerate() {
        let height = state.height();
        let tally = state.tally().expect("a tally at every height");
        assert_eq!(tally, &replay(world, i), "the replay at height {height}");
        assert_eq!(state.finalized_height(), Some(tally.finalized_height()));

        // The restart: the state read back from its records, the tally included.
        let records = export_records(state).expect("the records");
        let read = import_records(&records, &StoreForms::tally(Some(&params)))
            .expect("the records import");
        assert_eq!(&read, state, "the restart at height {height}");
        assert_eq!(read.tally(), Some(tally));

        // The digest: the finality section from the lift only.
        let digest = csd2(state).expect("a digest");
        let eight = height_digest(height, &digest.section_hashes);
        if height == 1 {
            assert_eq!(digest.finality, None);
            assert_eq!(digest.height_digest, eight);
        } else {
            assert!(digest.finality.is_some());
            assert_ne!(digest.height_digest, eight);
        }

        // The chain record: the record without the finality release at the genesis block, the
        // tally part after it from the lift.
        let plain = encode_chain(
            state.tip(),
            state.missed(),
            &digest.height_digest,
            None,
            None,
        )
        .expect("the record without the part");
        if height == 1 {
            assert_eq!(records.chain, plain);
        } else {
            let mut part = vec![1u8];
            part.extend_from_slice(&tally.record());
            assert_eq!(&records.chain[..plain.len()], plain.as_slice());
            assert_eq!(&records.chain[plain.len()..], part.as_slice());
        }

        // The block's undo record, stored and read back with the lift of its own height.
        if height >= 2 {
            let undo = state.undo_at(height).expect("the block's undo record");
            assert!(undo.tally.is_some(), "the part at height {height}");
            let bytes = encode_block_undo(undo).expect("the bytes");
            let back = decode_block_undo(&bytes, height, &StoreForms::tally(Some(&params)))
                .expect("it reads");
            assert_eq!(&back, undo);
            let mut plain = undo.clone();
            let part = plain.tally.take().expect("the part");
            let mut tail = encode_block_undo(&plain).expect("the record without the part");
            part.encode(&mut tail);
            assert_eq!(bytes, tail, "the record and its part at height {height}");
        }
    }
}

#[test]
fn the_chain_goes_back_to_the_genesis_block_through_its_stored_undo_records_and_forward_again() {
    back_and_forward(&build());
}

fn back_and_forward(world: &World) {
    let params = finality(world);
    let stored: BTreeMap<u32, Vec<u8>> = world.history[1..]
        .iter()
        .map(|s| {
            let undo = s.undo_at(s.height()).expect("an undo record");
            (s.height(), encode_block_undo(undo).expect("the bytes"))
        })
        .collect();
    // A state read back from the tip's records holds no journal: the records come from the store.
    let records = export_records(&world.state).expect("the records");
    let mut state =
        import_records(&records, &StoreForms::tally(Some(&params))).expect("the import");
    for (height, bytes) in stored.iter().rev() {
        let undo = decode_block_undo(bytes, *height, &StoreForms::tally(Some(&params)))
            .expect("the record");
        state.push_undo(*height, undo).expect("put back");
        state.revert_last_block().expect("a revert");
        let index = usize::try_from(*height).expect("a height") - 2;
        assert_eq!(state, world.history[index], "reverted below {height}");
        state.check().expect("consistent");
    }
    assert_eq!(state, world.genesis);
    for block in &world.blocks {
        world.apply_to(&mut state, block).expect("a block");
    }
    assert_eq!(state, world.state);
    assert_eq!(
        csd2(&state).expect("a digest"),
        csd2(&world.state).expect("a digest")
    );
}

/// The state's tally against the finality reference's after every block: the finalized height,
/// the expected prevoted height and the full digest of `docs/finality.md` section 6.1, the
/// accounts numbered in their byte order.
#[test]
fn the_tally_of_the_state_is_the_reference_s_at_every_height() {
    against_the_reference(&build());
}

fn against_the_reference(world: &World) {
    let params = finality(world);
    let mut accounts: BTreeSet<Address> = world.validators.iter().map(|a| a.address).collect();
    accounts.extend(world.spare.iter().map(|a| a.address));
    let ids: BTreeMap<Address, u32> = accounts.iter().zip(0u32..).map(|(a, i)| (*a, i)).collect();
    let id = |a: &Address| ids[a];
    let mut steps = Vec::new();
    let mut held: BTreeSet<Address> = world.genesis.round().seated().iter().copied().collect();
    let mut applies = Vec::new();
    for (i, block) in world.blocks.iter().enumerate() {
        let h = block.header.height;
        let seated: BTreeSet<Address> = world.history[i + 1]
            .round()
            .seated()
            .iter()
            .copied()
            .collect();
        let leaving: Vec<&Address> = held.difference(&seated).collect();
        let entering: Vec<&Address> = seated.difference(&held).collect();
        for (out, inn) in leaving.iter().zip(&entering) {
            steps.push(json!(["seat", id(out), id(inn), h]));
        }
        held = seated;
        applies.push(steps.len());
        steps.push(json!([
            "apply",
            id(&Address::from_bytes(block.header.producer)),
            block.header.max_height_previously_forged,
            block.header.max_height_prevoted
        ]));
    }
    let members: Vec<u32> = world.genesis.round().seated().iter().map(id).collect();
    let request = json!({"chains": [{
        "name": "lifted",
        "params": {"seats": params.seats, "reach": params.reach, "round_slots": params.round_slots},
        "anchor": 1,
        "members": members,
        "steps": steps,
    }]});
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tools/difftest/src/lockstep/finality_compare.py");
    let mut child = Command::new("python3")
        .args(["-I", "-B"])
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("python3 runs the reference");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(request.to_string().as_bytes())
        .expect("the request");
    let output = child.wait_with_output().expect("the reference's answer");
    let answer: Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert_eq!(answer["ok"], json!(true), "{answer}");
    let after = answer["chains"][0]["steps"].as_array().expect("steps");
    assert_eq!(after.len(), steps.len());
    for (i, at) in applies.iter().enumerate() {
        let state: &State = &world.history[i + 1];
        let tally = state.tally().expect("a tally");
        let reference = &after[*at];
        assert_eq!(reference[0], json!(tally.finalized_height()), "block {i}");
        assert_eq!(
            reference[1],
            json!(tally.expected_max_height_prevoted()),
            "block {i}"
        );
        let digest = tally
            .vector_digest(|a| ids.get(a).copied())
            .expect("a digest");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(reference[2], json!(hex), "block {i}");
        // An honest header carries the expected prevoted height.
        assert_eq!(reference[3], json!(true), "block {i}");
    }
}

/// Four seeded slot schedules (registrations in different rounds, random empty slots and an empty
/// round), each with every check above: the replay, the restart, the digest and the records at
/// every height, the way back and forward through the stored undo records, and the reference.
#[test]
fn chains_of_seeded_slot_schedules_pass_every_check_at_every_height() {
    for seed in [3_u64, 17, 2_026, 90_210] {
        let world = build_seeded(seed);
        // Each spare account took a seat at its own round start, and slots were missed.
        let seated: BTreeSet<&Vec<Address>> = world.orders.values().map(|(s, _)| s).collect();
        assert!(seated.len() >= 3, "two seat changes with seed {seed}");
        assert!(
            world.history.iter().any(|s| !s.missed().is_empty()),
            "missed slots with seed {seed}"
        );
        replay_restart_digest_and_records(&world);
        back_and_forward(&world);
        against_the_reference(&world);
    }
}
