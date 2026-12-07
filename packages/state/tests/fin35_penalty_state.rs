//! The penalties' part of the state of an enforced chain (`docs/finality.md` 9.1 and 9.3,
//! `economics.md`): the withheld block's economics on plain values, and the key history kept from
//! a chain of real blocks by slot (valid signatures, the real handlers, a legal `VALIDATOR_UPDATE`).
//! Nothing here alters a byte or a signature.

mod fin12_world;

use std::fs;
use std::path::Path;

use fin12_world::World;
use heartwood_crypto::blocks::economics_hash;
use heartwood_primitives::{Address, Amount};
use heartwood_state::block_state::payout_effects;
use heartwood_state::economics::BlockEconomics;
use heartwood_state::finality::penalties::{KeyAt, KeyHistory};
use serde_json::Value;

fn amount(v: &Value) -> u128 {
    v.as_str().expect("an amount").parse().expect("a u128")
}

/// The economics of a block of `reward` paying `donations` to accounts 1, 2, ... and fees of
/// `fee` of which `burned` is burned, produced by account 9.
fn economics(reward: u128, donations: &[u128], fee: u128, burned: u128) -> BlockEconomics {
    let donated: u128 = donations.iter().sum();
    BlockEconomics {
        reward: Amount::new(reward),
        total_fee: Amount::new(fee),
        burned_fees: Amount::new(burned),
        donations: (donations.iter().enumerate())
            .map(|(i, d)| (Address::from_bytes([i as u8 + 1; 32]), Amount::new(*d)))
            .collect(),
        producer: Address::from_bytes([9; 32]),
        forger_payout: Amount::new(reward - donated + fee - burned),
        withheld: Amount::ZERO,
    }
}

/// A withheld block pays its donations and its fees as any block; the producer's share of the
/// reward leaves the payout for the burned counter, and the issued counter takes the full reward.
#[test]
fn withhold_moves_the_share_from_the_payout_to_the_burned_counter() {
    let plain = economics(1_000, &[100, 50], 40, 36);
    let withheld = plain.clone().withhold().expect("withheld");
    assert_eq!(withheld.withheld, Amount::new(850));
    assert_eq!(withheld.forger_payout, Amount::new(4));
    let (before, after) = (
        payout_effects(&plain).expect("effects"),
        payout_effects(&withheld).expect("effects"),
    );
    assert_eq!(before.issued, after.issued);
    assert_eq!(after.issued, Amount::new(1_000));
    assert_eq!(before.burned, Amount::new(36));
    assert_eq!(after.burned, Amount::new(36 + 850));
    assert_eq!(before.donated, after.donated);
    assert_eq!(after.credits[0], (plain.producer, Amount::new(4)));
    assert_eq!(after.credits[1..], before.credits[1..]);
    // A withheld block with no fee credits the producer nothing: the credit of 0 is left out.
    let empty = economics(1_000, &[], 0, 0).withhold().expect("withheld");
    assert_eq!(payout_effects(&empty).expect("effects").credits, []);
}

/// Every `withheld_split` record of V-F5: the share burned and the donations paid are the
/// reference's, and the economic-results hash of the withheld block has the preimage of any block,
/// with the smaller payout.
#[test]
fn a_withheld_hash_has_the_preimage_of_any_block() {
    let file =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/finality-ref/vectors/vf5.jsonl");
    let text = fs::read_to_string(file).expect("the V-F5 vectors");
    let mut run = 0;
    for line in text.lines() {
        let record: Value = serde_json::from_str(line).expect("a record");
        if record["op"] != "withheld_split" {
            continue;
        }
        let reward = amount(&record["input"]["reward"]);
        let donations: Vec<u128> = (record["input"]["donations"].as_array().expect("donations"))
            .iter()
            .map(amount)
            .collect();
        let plain = economics(reward, &donations, 7_000, 6_300);
        let withheld = plain.clone().withhold().expect("withheld");
        assert_eq!(
            withheld.withheld.units(),
            amount(&record["output"]["burned_share"])
        );
        let paid: u128 = withheld.donations.iter().map(|(_, d)| d.units()).sum();
        assert_eq!(paid, amount(&record["output"]["donations_paid"]));
        assert_eq!(withheld.forger_payout, Amount::new(700));
        let (a, b) = (plain.results(), withheld.results());
        assert_eq!(
            (a.burned_fees, &a.donations, a.producer),
            (b.burned_fees, &b.donations, b.producer)
        );
        assert_eq!(b.forger_payout, 700);
        assert_ne!(
            economics_hash(&a).expect("hash"),
            economics_hash(&b).expect("hash")
        );
        run += 1;
    }
    assert_eq!(run, 33, "V-F5's withheld_split records");
}

/// A chain of four seats with an election check every round: validator 0 updates its consensus key
/// in round 1; the opening block of round 2 enacts it. The key history then holds the replaced
/// key with its rounds (1 to 1) and the new key in force from round 2.
fn rotated() -> (World, Address, heartwood_primitives::AnyPublicKey) {
    let mut world = World::enforced(4, 3, 0, 1);
    let validator = world.validators[0].address;
    let old = (world.genesis.ledger().validators().get(&validator))
        .expect("a validator")
        .keys
        .consensus
        .key
        .clone();
    let (update, _fresh) = world.key_update(&validator);
    world.step(1, vec![update]);
    world.step(2, Vec::new());
    (world, validator, old)
}

#[test]
fn the_key_history_records_the_replaced_key_at_the_enacting_round_start() {
    let (mut world, validator, old) = rotated();
    let rules = world.state.rules().expect("an enforced chain");
    let genesis = KeyHistory {
        since_round: 1,
        entries: Vec::new(),
    };
    // Every validator of the genesis block has its key history from round 1.
    assert_eq!(rules.penalties().history_of(&validator), Some(&genesis));
    let applied = world.step(4, Vec::new());
    assert_eq!(applied.round_started.map(|r| r.number()), Some(2));
    let rules = world.state.rules().expect("an enforced chain");
    let history = rules.penalties().history_of(&validator).expect("a history");
    assert_eq!(history.since_round, 2);
    assert_eq!(history.entries.len(), 1);
    assert_eq!(
        (
            &history.entries[0].key,
            history.entries[0].first,
            history.entries[0].last
        ),
        (&old, 1, 1)
    );
    assert_eq!(history.key_at(1), KeyAt::Replaced(&old));
    assert_eq!(history.key_at(2), KeyAt::Current);
    let current = (world.state.ledger().validators().get(&validator))
        .expect("a validator")
        .keys
        .consensus
        .key
        .clone();
    assert_ne!(current, old);
    // Every other validator keeps its history of the genesis block.
    for other in &world.validators[1..] {
        assert_eq!(rules.penalties().history_of(&other.address), Some(&genesis));
    }
    // The state replayed from the genesis block is the same, its history included.
    let mut replayed = world.genesis.clone();
    for block in &world.blocks {
        world.apply_to(&mut replayed, block).expect("replayed");
    }
    assert_eq!(replayed, world.state);
}

#[test]
fn a_revert_of_the_enacting_block_removes_the_history_entry() {
    let (mut world, validator, _) = rotated();
    let before = world.state.clone();
    world.step(4, Vec::new());
    let mut state = world.state.clone();
    state.revert_last_block().expect("reverted");
    assert_eq!(state, before);
    let rules = state.rules().expect("an enforced chain");
    let history = rules.penalties().history_of(&validator).expect("a history");
    assert_eq!((history.since_round, history.entries.len()), (1, 0));
}

/// A block that opens no round, read back from its stored undo record, is reverted on an enforced
/// chain through the rules part the record holds, as from the record held in memory.
#[test]
fn an_enforced_chain_reverts_a_block_through_its_stored_undo_record() {
    use heartwood_state::persist::{StoreForms, decode_block_undo, encode_block_undo};
    let (world, _, _) = rotated();
    let state = &world.state;
    assert_eq!(state.round().number(), 1, "the tip opened no round");
    let forms = StoreForms::of(&world.milestones).expect("the forms");
    let (height, undo) = state.newest_undo().expect("a record");
    let bytes = encode_block_undo(undo).expect("encoded");
    let read = decode_block_undo(&bytes, height, &forms).expect("decoded");
    assert_eq!(&read, undo, "the stored record holds the rules part");
    let mut bare = state.clone_without_journal();
    bare.push_undo(height, read).expect("put back");
    bare.revert_last_block()
        .expect("a revert through the stored record");
    assert_eq!(bare, world.history[world.history.len() - 2]);
    // The record held in memory reverts it.
    let mut held = state.clone();
    held.revert_last_block().expect("reverted");
    assert_eq!(held, world.history[world.history.len() - 2]);
}
