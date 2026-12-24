//! The vote weight rule on the balances of the distribution profile, version 2 (DRAFT): each of the
//! six pools holds more than `floor(S x 500 / 10,000)` = 5,000,000 ROOT in the genesis block, so the
//! vote of a pool account counts nothing, while the vote of an account of exactly 5,000,000 ROOT
//! counts in full. That account is a participant's here, credited from the participation pool.
//!
//! Plain values only: a ledger with these balances, twenty validators and recorded votes, read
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
/// The accounts of the genesis with the whole ROOT each holds: the six pools, and the participant
/// whose line of 5,000,000 ROOT is charged to the participation pool of 20,000,000.
const ACCOUNTS: [(&str, u128); 7] = [
    ("security", 30_000_000),
    ("developer", 20_000_000),
    ("participation", 15_000_000),
    ("campaigns", 10_000_000),
    ("reserve", 10_000_000),
    ("community", 10_000_000),
    (PARTICIPANT, 5_000_000),
];
const PARTICIPANT: &str = "participant";
const VALIDATORS: usize = 20;

fn label(index: usize) -> String {
    format!("v{}", char::from(b'a' + u8::try_from(index).unwrap()))
}

fn name(label: &str) -> Name {
    Name::from_bytes(label.as_bytes()).unwrap()
}

fn address(account: &str) -> Address {
    let at = ACCOUNTS.iter().position(|(a, _)| *a == account).unwrap();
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
        activity: Default::default(),
        terms: None,
        registered: 1,
        production: Default::default(),
    }
}

/// The ledger after the distribution genesis: the accounts hold their issuance, twenty validators are
/// registered, and the supply is 10^26 base units.
fn genesis_ledger() -> Ledger {
    let mut ledger = Ledger::new();
    for index in 0..VALIDATORS {
        ledger.insert_validator(validator(index)).unwrap();
    }
    for (account, whole) in ACCOUNTS {
        let amount = Amount::new(whole * ONE);
        ledger.record_issued(AssetId::ROOT, amount).unwrap();
        ledger
            .credit(address(account), AssetId::ROOT, amount)
            .unwrap();
    }
    // Nothing else is issued: the accounts above hold the whole supply.
    ledger
}

fn vote_all(ledger: &mut Ledger, account: &str) {
    let entries: Vec<VoteEntry> = (0..VALIDATORS)
        .map(|index| VoteEntry {
            validator: name(&label(index)),
            basis_points: 500,
        })
        .collect();
    ledger
        .modify_account(address(account), |account| {
            account.set_vote(Some(entries));
            Ok(())
        })
        .unwrap();
}

#[test]
fn the_supply_is_ten_to_the_26_and_every_pool_is_above_the_threshold() {
    let ledger = genesis_ledger();
    let snapshot = take_snapshot(&ledger, &RULES).unwrap();
    assert_eq!(snapshot.supply, Amount::new(10u128.pow(26)));
    assert_eq!(snapshot.threshold, Amount::new(5_000_000 * ONE));
    for (account, whole) in ACCOUNTS {
        let above = Amount::new(whole * ONE) > snapshot.threshold;
        assert_eq!(above, account != PARTICIPANT, "{account}");
    }
}

#[test]
fn a_vote_counts_in_full_at_the_threshold_and_the_votes_of_the_pools_change_nothing() {
    let mut ledger = genesis_ledger();
    let pools = ACCOUNTS.iter().map(|(account, _)| *account);
    for pool in pools.filter(|account| *account != PARTICIPANT) {
        vote_all(&mut ledger, pool);
        let snapshot = take_snapshot(&ledger, &RULES).unwrap();
        assert!(snapshot.weights.is_empty(), "the {pool} pool");
    }
    vote_all(&mut ledger, PARTICIPANT);
    let weights = take_snapshot(&ledger, &RULES).unwrap().weights;
    // Twenty entries of 500 basis points share the 5,000,000 ROOT of the account equally.
    assert_eq!(weights.len(), VALIDATORS);
    assert!(weights.values().all(|w| *w == Amount::new(250_000 * ONE)));
}

#[test]
fn an_account_above_the_threshold_by_one_unit_counts_nothing() {
    let mut ledger = genesis_ledger();
    vote_all(&mut ledger, PARTICIPANT);
    // One base unit more in the account: the supply is 10^26 + 1 and the threshold is unchanged.
    ledger.record_issued(AssetId::ROOT, Amount::new(1)).unwrap();
    ledger
        .credit(address(PARTICIPANT), AssetId::ROOT, Amount::new(1))
        .unwrap();
    let snapshot = take_snapshot(&ledger, &RULES).unwrap();
    assert_eq!(snapshot.threshold, Amount::new(5_000_000 * ONE));
    assert!(snapshot.weights.is_empty());
}
