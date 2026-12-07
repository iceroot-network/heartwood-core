//! The vote weight rule on the balances of the distribution profile (DRAFT): the Community pool
//! of 5,000,000 ROOT is not above `floor(S x 500 / 10,000)` and its vote counts at the snapshot,
//! while every larger pool (Security 30,000,000, Team 20,000,000, Developer 15,000,000,
//! Campaigns 10,000,000, the reserve) counts nothing.
//!
//! The Team pool is taken as it is in the genesis block: 20,000,000 liquid ROOT, so it carries no
//! weight. The team lock is not part of the genesis block; once the time-locked transfer type
//! moves 18,000,000 of it into the lock, 2,000,000 liquid ROOT stay in the Team account, under the
//! threshold, and its vote counts. The Team case below changes then and is to be rewritten with
//! that transfer type (see `POOLS`).
//!
//! Plain values only: a ledger with the pool balances, twenty validators and recorded votes, read
//! through `take_snapshot`. The same cases run on the reference's model in
//! `tools/idref/tests/test_genesis_distribution.py` (`PoolVotesTest`).

use heartwood_primitives::{Address, Amount, AnyPublicKey, AssetId, Name, SchemeId};
use heartwood_state::Ledger;
use heartwood_state::accounts::{VoteEntry, VoteWeightRules};
use heartwood_state::dpos::take_snapshot;
use heartwood_state::validators::{KeyRecord, ValidatorKeys, ValidatorRecord, ValidatorStatus};

const ONE: u128 = 10u128.pow(18);
const RULES: VoteWeightRules = VoteWeightRules {
    supply_threshold_basis_points: 500,
};
/// The pools that hold an account, with the whole ROOT each holds when nothing is bound to the
/// participation pool (its 10,000,000 go to the reserve).
const POOLS: [(&str, u128); 6] = [
    ("security", 30_000_000),
    // Genesis balance; 2,000,000 once the team lock has been placed (the vote then counts).
    ("team", 20_000_000),
    ("developer", 15_000_000),
    ("campaigns", 10_000_000),
    ("reserve", 20_000_000),
    ("community", 5_000_000),
];
const VALIDATORS: usize = 20;

fn label(index: usize) -> String {
    format!("v{}", char::from(b'a' + u8::try_from(index).unwrap()))
}

fn name(label: &str) -> Name {
    Name::from_bytes(label.as_bytes()).unwrap()
}

fn pool_address(pool: &str) -> Address {
    let at = POOLS.iter().position(|(p, _)| *p == pool).unwrap();
    Address::from_bytes([10 + u8::try_from(at).unwrap(); 32])
}

fn key(byte: u8) -> KeyRecord {
    let mut bytes = vec![byte; 1952];
    bytes[40] = 1;
    KeyRecord {
        key: AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).unwrap(),
        since: 1,
    }
}

fn validator(index: usize) -> ValidatorRecord {
    let byte = 200 + u8::try_from(index).unwrap();
    ValidatorRecord {
        account: Address::from_bytes([byte; 32]),
        name: name(&label(index)),
        keys: ValidatorKeys {
            consensus: key(byte),
            node: key(byte.wrapping_add(50)),
            pending_consensus: None,
        },
        status: ValidatorStatus::Active,
        resigned: 0,
        terms: None,
        registered: 1,
        production: Default::default(),
    }
}

/// The ledger after the distribution genesis: the six pool accounts hold their pools, twenty
/// validators are registered, and the supply is 10^26 base units.
fn genesis_ledger() -> Ledger {
    let mut ledger = Ledger::new();
    for index in 0..VALIDATORS {
        ledger.insert_validator(validator(index)).unwrap();
    }
    for (pool, whole) in POOLS {
        let amount = Amount::new(whole * ONE);
        ledger.record_issued(AssetId::ROOT, amount).unwrap();
        ledger
            .credit(pool_address(pool), AssetId::ROOT, amount)
            .unwrap();
    }
    // Nothing else is issued: the six pools above hold the whole supply.
    ledger
}

fn vote_all(ledger: &mut Ledger, pool: &str) {
    let entries: Vec<VoteEntry> = (0..VALIDATORS)
        .map(|index| VoteEntry {
            validator: name(&label(index)),
            basis_points: 500,
        })
        .collect();
    ledger
        .modify_account(pool_address(pool), |account| {
            account.set_vote(Some(entries));
            Ok(())
        })
        .unwrap();
}

#[test]
fn the_genesis_pools_hold_their_amounts_and_the_supply_is_ten_to_the_26() {
    let ledger = genesis_ledger();
    let snapshot = take_snapshot(&ledger, &RULES).unwrap();
    assert_eq!(snapshot.supply, Amount::new(10u128.pow(26)));
    assert_eq!(snapshot.threshold, Amount::new(5_000_000 * ONE));
}

#[test]
fn the_community_vote_counts_in_full_at_the_threshold_and_larger_pools_change_nothing() {
    let mut ledger = genesis_ledger();
    assert!(take_snapshot(&ledger, &RULES).unwrap().weights.is_empty());
    vote_all(&mut ledger, "community");
    let alone = take_snapshot(&ledger, &RULES).unwrap().weights;
    // Twenty entries of 500 basis points share the 5,000,000 ROOT of the pool equally.
    assert_eq!(alone.len(), VALIDATORS);
    assert!(alone.values().all(|w| *w == Amount::new(250_000 * ONE)));
    for (pool, _) in POOLS.iter().filter(|(pool, _)| *pool != "community") {
        vote_all(&mut ledger, pool);
        let snapshot = take_snapshot(&ledger, &RULES).unwrap();
        assert_eq!(snapshot.weights, alone, "the {pool} pool");
    }
}

#[test]
fn a_pool_above_the_threshold_by_one_unit_counts_nothing() {
    let mut ledger = genesis_ledger();
    vote_all(&mut ledger, "community");
    // One base unit more in the pool: the supply is 10^26 + 1 and the threshold is unchanged.
    ledger.record_issued(AssetId::ROOT, Amount::new(1)).unwrap();
    ledger
        .credit(pool_address("community"), AssetId::ROOT, Amount::new(1))
        .unwrap();
    let snapshot = take_snapshot(&ledger, &RULES).unwrap();
    assert_eq!(snapshot.threshold, Amount::new(5_000_000 * ONE));
    assert!(snapshot.weights.is_empty());
}
