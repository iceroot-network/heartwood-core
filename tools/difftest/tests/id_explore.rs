//! The bounded explorer of the state rules: its helpers, its invariant checkers on states that
//! break them, and a bounded pass over the real handlers.
//!
//! The checks that change a ledger or apply a block run on the state machine and the ledger's
//! mutators.
//!
//! The size of a pass is set by the environment, so the same test is the smoke pass and the full
//! run: `HW_EXPLORE_DEPTH` (blocks, default 2), `HW_EXPLORE_BLOCK_ACTIONS` (1 or 2, default 1),
//! `HW_EXPLORE_SET` (`small` or `full`, default `small`), `HW_EXPLORE_PROFILE` (`rounds4` or `seats1`), `HW_EXPLORE_SECONDS` (a time limit) and
//! `HW_EXPLORE_MAX_EXPANDED`. With `HW_EXPLORE_REQUIRE_EXHAUSTED` set the pass must also have searched
//! its whole bound. Every signature in the pass is valid.

use std::time::Duration;

use heartwood_difftest::explore::action::{ActionSet, authorizations, block_actions};
use heartwood_difftest::explore::invariants;
use heartwood_difftest::explore::universe::{ENOUGH, Profile, Universe};
use heartwood_difftest::explore::{Config, run};
use heartwood_primitives::{Address, Amount, AssetId, Name};
use heartwood_state::Ledger;
use heartwood_state::key_index::{Membership, MembershipRole};
use heartwood_state::round_state::enactment_round;

fn env_number(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

fn address(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

#[test]
fn the_due_height_is_the_end_of_the_round_before_the_one_the_state_enacts_at() {
    // The explorer's own formula against the state's: round n starts at height (n - 1) * L + 1,
    // made by the block that ends round n - 1, which is the block at height (n - 1) * L.
    let rounds = 4u32;
    for carried in 1..=60u32 {
        let enacted = enactment_round(carried, 4).expect("a round");
        let ends = (enacted - 1) * rounds;
        assert_eq!(
            invariants::due_height(carried, rounds),
            ends,
            "carried at {carried}"
        );
    }
}

#[test]
fn the_universe_builds_and_the_action_lists_have_their_planned_size() {
    let universe = Universe::new(Profile::Rounds4).expect("the universe");
    assert_eq!(universe.pool.len(), 16);
    let full = block_actions(ActionSet::Full);
    let small = block_actions(ActionSet::Small);
    assert!(small.len() < full.len());
    assert_eq!(authorizations().len(), 8);
    let mut sorted = full.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), full.len(), "no action twice");
    // Every kind of the plan's list is among them.
    for kind in [
        "NAME_REGISTER",
        "NAME_CLAIM",
        "VALIDATOR_REGISTER",
        "VALIDATOR_UPDATE",
        "KEY_ROTATE",
        "MULTISIG_REGISTER",
        "VALIDATOR_RESIGN",
        "VOTE",
        "BURN",
        "SHARE_DECLARE",
    ] {
        assert!(full.iter().any(|a| a.kind() == kind), "{kind}");
    }
}

#[test]
fn the_genesis_state_satisfies_every_invariant() {
    let universe = Universe::new(Profile::Rounds4).expect("the universe");
    let ledger = universe.genesis_ledger().expect("genesis");
    invariants::i1_names(&ledger).expect("I1");
    invariants::i2_validators_do_not_vote(&ledger).expect("I2");
    invariants::i3_validator_names(&ledger, &Default::default()).expect("I3");
    invariants::i8_conservation(&ledger, 1).expect("I8");
    invariants::i9_key_index(&ledger).expect("I9");
    invariants::state_checks(&ledger, 4).expect("SELF");
}

/// The claim checkers refuse the cases the rules exist to stop.
#[test]
fn the_per_transaction_checkers_catch_what_they_are_for() {
    assert!(invariants::i4_claim(0, 1).is_ok());
    assert!(
        invariants::i4_claim(1, 2).is_err(),
        "a claim by an account that had sent"
    );
    assert!(invariants::i4_claim(0, 2).is_err());
    assert!(invariants::i5_authorization(3, 3, false).is_ok());
    assert!(
        invariants::i5_authorization(3, 4, false).is_err(),
        "after another transaction"
    );
    assert!(
        invariants::i5_authorization(3, 3, true).is_err(),
        "a second time"
    );
    let record = |count: u32, at: u32, holder: Address| heartwood_state::names::NameRecord {
        holder,
        registered_at: 2,
        transfer_count: count,
        last_claim_at: at,
    };
    let (a, b) = (address(1), address(2));
    assert!(
        invariants::i7_claim_record(Some(&record(0, 0, a)), Some(&record(1, 5, b)), 5, &b).is_ok()
    );
    assert!(
        invariants::i7_claim_record(Some(&record(0, 0, a)), Some(&record(2, 5, b)), 5, &b).is_err()
    );
    assert!(
        invariants::i7_claim_record(Some(&record(0, 0, a)), Some(&record(1, 4, b)), 5, &b).is_err()
    );
}

/// States that break an invariant, made with the ledger's mutators, are found by the checkers.
#[test]
fn the_state_checkers_catch_broken_states() {
    let universe = Universe::new(Profile::Rounds4).expect("the universe");
    let good = universe.genesis_ledger().expect("genesis");

    // I1: the account says it holds a name the registry does not know.
    let mut ledger = good.clone();
    let name = Name::new("alpha").expect("name");
    ledger
        .modify_account(universe.accounts[0], |a| {
            a.set_name(Some(name.clone()));
            Ok(())
        })
        .expect("modify");
    assert_eq!(invariants::i1_names(&ledger).map_err(|f| f.0), Err("I1"));

    // I8: money that was never issued.
    let mut ledger = good.clone();
    ledger
        .credit(address(9), AssetId::ROOT, Amount::new(5))
        .expect("credit");
    assert_eq!(
        invariants::i8_conservation(&ledger, 2).map_err(|f| f.0),
        Err("I8")
    );

    // I9: an entry no record supports.
    let mut ledger = good.clone();
    ledger
        .add_membership(
            universe.pool[0].id,
            Membership::new(MembershipRole::Second, universe.accounts[1]),
        )
        .expect("add");
    assert_eq!(
        invariants::i9_key_index(&ledger).map_err(|f| f.0),
        Err("I9")
    );
    // Back to the good state: the ledger values are equal after a restore.
    let mut scoped = good.clone();
    scoped.begin_scope();
    scoped
        .credit(address(9), AssetId::ROOT, Amount::new(5))
        .expect("credit");
    let log = scoped.end_scope();
    scoped.restore(&log).expect("restore");
    assert_eq!(scoped, good);
    let _: Ledger = scoped;
    let _ = ENOUGH;
}

/// A bounded pass over the real handlers: every invariant holds, and the pass reaches the
/// operations it should.
#[test]
fn a_bounded_pass_finds_no_broken_invariant() {
    let full = std::env::var("HW_EXPLORE_SET").is_ok_and(|v| v == "full");
    let config = Config {
        depth: u32::try_from(env_number("HW_EXPLORE_DEPTH").unwrap_or(2)).expect("depth"),
        block_actions: usize::try_from(env_number("HW_EXPLORE_BLOCK_ACTIONS").unwrap_or(1))
            .expect("block actions"),
        actions: if full {
            ActionSet::Full
        } else {
            ActionSet::Small
        },
        profile: if std::env::var("HW_EXPLORE_PROFILE").is_ok_and(|v| v == "seats1") {
            Profile::Seats1
        } else {
            Profile::Rounds4
        },
        max_expanded: env_number("HW_EXPLORE_MAX_EXPANDED"),
        time_limit: env_number("HW_EXPLORE_SECONDS").map(Duration::from_secs),
        stop_on_violation: true,
    };
    let report = run(&config).expect("the pass runs");
    println!("{}", report.summary());
    if let Ok(code) = std::env::var("HW_EXPLORE_SHOW") {
        println!("{code}: {:?}", report.refusal_examples.get(&code));
    }
    assert!(report.violations.is_empty(), "{}", report.summary());
    assert!(report.states() > 1, "the pass moved");
    if std::env::var("HW_EXPLORE_REQUIRE_EXHAUSTED").is_ok() {
        assert!(report.exhausted, "the bound was not searched whole");
    }
    for kind in ["NAME_REGISTER", "BURN"] {
        assert!(
            report.accepted.contains_key(kind),
            "{kind} was never accepted"
        );
    }
}

/// A holder that rotated its key signs with the new one, and the claim is accepted: the explorer
/// follows the ledger's record for the keys it signs with.
#[test]
fn a_claim_after_the_holders_key_rotation_is_accepted() {
    use heartwood_difftest::explore::action::Action;
    use heartwood_difftest::explore::build::Factory;
    use heartwood_difftest::explore::world::{BlockVerdict, World};
    let universe = Universe::new(Profile::Seats1).expect("the universe");
    let factory = Factory::new(&universe);
    let mut world = World::genesis(&universe).expect("genesis");
    for action in [
        Action::NameRegister { who: 0, name: 0 },
        Action::KeyRotate { who: 0, key: 4 },
    ] {
        let (next, verdict) = world
            .step_block(&universe, &factory, &[action])
            .expect("the step runs")
            .expect("no invariant broken");
        assert!(
            matches!(verdict, BlockVerdict::Applied(_)),
            "{action:?}: {verdict:?}"
        );
        world = next;
    }
    let issue = Action::Authorize {
        holder: 0,
        name: 0,
        claimant: 1,
    };
    let world = world
        .authorize(&factory, &issue)
        .expect("signs")
        .expect("issued");
    let claim = Action::Claim {
        claimant: 1,
        name: 0,
        holder: 0,
    };
    let (_, verdict) = world
        .step_block(&universe, &factory, &[claim])
        .expect("the step runs")
        .expect("no invariant broken");
    assert!(matches!(verdict, BlockVerdict::Applied(_)), "{verdict:?}");
}
