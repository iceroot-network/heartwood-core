//! The migration drill on a chain by slot (feature `migration-drill`; the file is empty without
//! it): an entry above height 1 that starts the migration runs it at the first block at or after
//! the entry's height that opens a round, once, and not at the entry's position by height.
//!
//! Four seats make a round of four slots. The entry lies at height 6. The chain makes heights 2 to
//! 6 in slots 1 to 5 (round 2 holds heights 5 and 6), misses slots 6 and 7, and makes height 7 in
//! slot 8, which opens round 3: that block is the first at or after height 6 that opens a round.
//! By height the entry's position is height 9. Every block is built by the production builders and
//! signed by the validator whose slot it is; nothing is altered.
//!
//! Two more chains: a flagged entry followed by a plain one that lands at the same round start
//! still migrates there, once; a flagged entry that lies exactly at a round's first block
//! migrates there, once, and not again at the next round start.

#![cfg(feature = "migration-drill")]
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod fin12_world;

use fin12_world::{POLICY, World};
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::{Hrp, Name};
use heartwood_state::drill;
use heartwood_state::machine::State;
use heartwood_transactions::Handlers;

const SEATS: u8 = 4;
const ENTRY_HEIGHT: u32 = 6;

/// The milestones of the by-slot world with an entry at [`ENTRY_HEIGHT`] that starts the
/// migration.
fn drill_milestones() -> Milestones {
    drill_milestones_with(&format!(
        r#"{{"height": {ENTRY_HEIGHT}, "drill.migration": true}}"#
    ))
}

/// The milestones of the by-slot world with the entries `after`, a comma-separated list of
/// entries above height 1.
fn drill_milestones_with(after: &str) -> Milestones {
    let plain = fin12_world::milestones(SEATS);
    let first = plain.at(1);
    let text = format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {SEATS}, "blockTime": {},
        "finality.roundsBySlot": true,
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": {},
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85, "validatorUpdate": 0, "validatorRegistration": 8000000, "vote": 98}},
        "names.listVersion": 1,
        "burn.minimumAmount": "20000000000000000",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"],
        "voteWeight.supplyThresholdBasisPoints": 500,
        "donations": []}},
        {after}]}}"#,
        first.block_time.expect("blockTime"),
        first.fee_basis_points.expect("feeBasisPoints"),
        fin12_world::TIERS[0],
        fin12_world::TIERS[1],
        fin12_world::TIERS[2],
        fin12_world::TIERS[3],
        fin12_world::TIERS[4],
    );
    Milestones::load(&text, Hrp::Tice).expect("the drill milestones")
}

/// The values of the entry that is in force for a block of a round opened at `opened`.
fn params_of_round(milestones: &Milestones, opened: u32) -> &Params {
    milestones
        .all()
        .iter()
        .rev()
        .find(|params| params.height() <= opened)
        .expect("an entry")
}

fn count_of(state: &State, name: &str) -> u32 {
    state
        .ledger()
        .names()
        .get(&Name::new(name).expect("a name"))
        .expect("the name is registered")
        .transfer_count
}

/// Builds the chain of `slots` under `milestones` with the production builders and returns the
/// height of each block with the transfer count of the first validator's name after it, the
/// blocks being judged under the entry of the round they are in.
fn run(milestones: Milestones, slots: &[u32]) -> Vec<(u32, u32)> {
    let mut world = World::new(SEATS, 1, 0);
    world.milestones = milestones;
    let name = world
        .names
        .values()
        .next()
        .expect("a validator name")
        .clone();
    let mut opened = 1_u32;
    let mut round = 1_u32;
    let mut counts = Vec::new();
    for &slot in slots {
        let block = world.block_at(slot, Vec::new());
        let height = block.header.height;
        if world.round_of_slot(slot) > round {
            round = world.round_of_slot(slot);
            opened = height;
        }
        let params = params_of_round(&world.milestones, opened);
        let mut state = world.state.clone();
        state
            .apply_block_in(
                &world.rules,
                &Handlers,
                params,
                &world.scope,
                &POLICY,
                &block.input(),
            )
            .unwrap_or_else(|error| panic!("the block in slot {slot}: {error}"));
        world.state = state;
        counts.push((height, count_of(&world.state, &name)));
    }
    counts
}

#[test]
fn the_migration_runs_once_at_the_block_that_opens_the_first_round_at_or_after_the_entry() {
    // The slots of the blocks: heights 2 to 6 in slots 1 to 5, then slot 8 (height 7), 9 (height
    // 8), 10 (height 9) and 11 (height 10).
    let counts = run(drill_milestones(), &[1, 2, 3, 4, 5, 8, 9, 10, 11]);
    // The entry takes effect at height 7: the name is migrated there, once.
    let want: Vec<(u32, u32)> = vec![
        (2, 0),
        (3, 0),
        (4, 0),
        (5, 0),
        (6, 0),
        (7, 1),
        (8, 1),
        (9, 1),
        (10, 1),
    ];
    assert_eq!(counts, want);
    // By height the entry's position is height 9, which the migration must not follow.
    assert!(drill::is_due(drill_milestones().at(9), 9));
}

#[test]
fn a_flagged_entry_and_a_plain_one_that_land_at_one_round_start_migrate_there_once() {
    // Round 3 opens at height 7 (slot 8) and round 4 at height 11 (slot 12). The flagged entry at
    // height 8 and the plain one at height 10 both take effect at 11; by height they take effect
    // at 9 and 13, so the entry in force at 11 does not itself set the key.
    let milestones = drill_milestones_with(
        r#"{"height": 8, "drill.migration": true}, {"height": 10, "block.maxTransactions": 149}"#,
    );
    let counts = run(milestones, &[1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13]);
    assert_eq!(counts[8], (10, 0), "{counts:?}");
    assert_eq!(counts[9], (11, 1), "{counts:?}");
    assert_eq!(counts[10], (12, 1), "{counts:?}");
}

#[test]
fn two_flagged_entries_that_land_at_one_round_start_migrate_there_once() {
    let milestones = drill_milestones_with(
        r#"{"height": 8, "drill.migration": true}, {"height": 10, "drill.migration": true}"#,
    );
    let counts = run(milestones, &[1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13]);
    assert_eq!(counts[8], (10, 0), "{counts:?}");
    assert_eq!(counts[9], (11, 1), "{counts:?}");
    assert_eq!(counts[10], (12, 1), "{counts:?}");
}

#[test]
fn an_entry_at_the_first_block_of_a_round_migrates_there_and_not_at_the_next_round_start() {
    // Round 2 opens at height 5 (slot 4), round 3 at height 7 (slot 8) and round 4 at height 11
    // (slot 12): the flagged entry at height 5 takes effect at 5 and not again at 7 or 11.
    let milestones = drill_milestones_with(r#"{"height": 5, "drill.migration": true}"#);
    let counts = run(milestones, &[1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13]);
    let want: Vec<(u32, u32)> = vec![
        (2, 0),
        (3, 0),
        (4, 0),
        (5, 1),
        (6, 1),
        (7, 1),
        (8, 1),
        (9, 1),
        (10, 1),
        (11, 1),
        (12, 1),
    ];
    assert_eq!(counts, want);
}
