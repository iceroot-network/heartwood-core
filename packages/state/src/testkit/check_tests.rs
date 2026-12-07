//! `State::check` finds each kind of broken state: a state of the test kit passes, and the same
//! state with one record changed behind the ledger's back does not.

use heartwood_primitives::{Address, Amount, AssetId, KeyId, Name};

use super::{Parts, Rng, random_parts};
use crate::accounts::Account;
use crate::errors::StateError;
use crate::key_index::{Membership, MembershipRole};
use crate::supply::SupplyLedger;

/// A kit state with validators, accounts that hold names and voters, from the first seed that has
/// them.
fn rich_parts(seed: u64) -> Parts {
    let mut rng = Rng::new(seed);
    loop {
        let parts = random_parts(&mut rng, 10);
        let ledger = &parts.ledger;
        if ledger.validators().len() >= 3
            && ledger.vote_weights().iter().next().is_some()
            && !parts.round.produced().is_empty()
            && parts.missed.len() >= 2
        {
            return parts;
        }
    }
}

fn invariant(parts: Parts) -> &'static str {
    match parts.into_state().check() {
        Err(StateError::Invariant(text)) => text,
        other => panic!("expected an invariant error, got {other:?}"),
    }
}

#[test]
fn a_consistent_state_passes() {
    for seed in 0..40 {
        rich_parts(seed).into_state().check().expect("consistent");
    }
}

#[test]
fn a_validator_without_its_memberships_is_found() {
    let mut parts = rich_parts(1);
    let record = parts
        .ledger
        .validators()
        .iter()
        .next()
        .cloned()
        .expect("one");
    let key = record.keys.consensus.key.key_id();
    parts.ledger.parts_mut().key_index.remove(
        &key,
        &Membership::new(MembershipRole::Consensus, record.account),
    );
    assert_eq!(
        invariant(parts),
        "a validator's consensus key has no membership"
    );
}

#[test]
fn a_current_membership_that_no_account_carries_is_found() {
    let mut parts = rich_parts(2);
    let holder = *parts
        .ledger
        .accounts()
        .iter()
        .next()
        .map(|(a, _)| a)
        .expect("one");
    parts.ledger.parts_mut().key_index.add(
        KeyId([0xEE; 32]),
        Membership::new(MembershipRole::Second, holder),
    );
    assert_eq!(
        invariant(parts),
        "the key index holds a current membership that no account record carries"
    );
}

#[test]
fn an_account_key_without_its_membership_is_found() {
    let mut parts = rich_parts(3);
    let (address, key) = parts
        .ledger
        .accounts()
        .iter()
        .find_map(|(a, account)| account.auth().account_key().map(|k| (*a, k.key_id())))
        .expect("an account with a key");
    parts
        .ledger
        .parts_mut()
        .key_index
        .remove(&key, &Membership::new(MembershipRole::Account, address));
    assert_eq!(
        invariant(parts),
        "an account's key has no membership in the key index"
    );
}

#[test]
fn counters_that_do_not_balance_are_found() {
    let mut parts = rich_parts(4);
    let mut counters: Vec<_> = parts
        .ledger
        .supply()
        .iter()
        .map(|(asset, counter)| (*asset, *counter))
        .collect();
    let root = counters
        .iter_mut()
        .find(|(asset, _)| *asset == AssetId::ROOT)
        .expect("ROOT");
    root.1.burned = root.1.burned.checked_add(Amount::new(1)).expect("room");
    *parts.ledger.parts_mut().supply = SupplyLedger::from_counters(counters).expect("counters");
    match parts.into_state().check() {
        Err(StateError::Conservation(error)) => assert_eq!(error.asset, AssetId::ROOT),
        other => panic!("expected a conservation error, got {other:?}"),
    }
}

#[test]
fn a_balance_that_hosted_does_not_count_is_found() {
    let mut parts = rich_parts(5);
    // Move one unit into the hosted counter and the issued counter: they balance, the balances
    // no longer sum to hosted.
    let mut counters: Vec<_> = parts
        .ledger
        .supply()
        .iter()
        .map(|(asset, counter)| (*asset, *counter))
        .collect();
    let root = counters
        .iter_mut()
        .find(|(asset, _)| *asset == AssetId::ROOT)
        .expect("ROOT");
    root.1.issued = root.1.issued.checked_add(Amount::new(1)).expect("room");
    root.1.hosted = root.1.hosted.checked_add(Amount::new(1)).expect("room");
    *parts.ledger.parts_mut().supply = SupplyLedger::from_counters(counters).expect("counters");
    assert_eq!(
        invariant(parts),
        "the balances do not sum to the hosted counter"
    );
}

#[test]
fn subtotals_out_of_order_are_found() {
    let mut parts = rich_parts(6);
    let mut counters: Vec<_> = parts
        .ledger
        .supply()
        .iter()
        .map(|(asset, counter)| (*asset, *counter))
        .collect();
    let root = counters
        .iter_mut()
        .find(|(asset, _)| *asset == AssetId::ROOT)
        .expect("ROOT");
    let subtotals = root.1.root.as_mut().expect("subtotals");
    subtotals.block_rewards = root.1.issued.checked_add(Amount::new(1)).expect("room");
    *parts.ledger.parts_mut().supply = SupplyLedger::from_counters(counters).expect("counters");
    assert_eq!(invariant(parts), "block rewards exceed issued");
}

#[test]
fn a_name_without_its_holder_is_found() {
    let mut parts = rich_parts(7);
    let name = parts
        .ledger
        .names()
        .iter()
        .next()
        .map(|(n, _)| n.clone())
        .expect("a name");
    parts.ledger.parts_mut().names.set(name, None);
    assert_eq!(
        invariant(parts),
        "an account holds a name that is not recorded for it"
    );
}

#[test]
fn a_round_that_is_not_a_permutation_of_its_seats_is_found() {
    let mut parts = rich_parts(8);
    let seats = parts.round.seated().to_vec();
    let mut order = seats.clone();
    order.pop();
    parts.round = crate::round_state::RoundState::from_parts(
        parts.round.number(),
        seats,
        order,
        Default::default(),
    );
    assert_eq!(
        invariant(parts),
        "the forging order is not a permutation of the seats"
    );
}

#[test]
fn a_producer_that_is_not_seated_is_found() {
    let mut parts = rich_parts(9);
    let seats = parts.round.seated().to_vec();
    let order = parts.round.order().to_vec();
    let mut produced = parts.round.produced().clone();
    produced.insert(Address::from_bytes([0xCD; 32]), 1);
    parts.round =
        crate::round_state::RoundState::from_parts(parts.round.number(), seats, order, produced);
    assert_eq!(
        invariant(parts),
        "a validator that is not seated has produced"
    );
}

#[test]
fn missed_slots_that_do_not_ascend_are_found() {
    let mut parts = rich_parts(10);
    let first = parts.missed[0];
    parts.missed.push(first);
    assert_eq!(invariant(parts), "the missed slots do not ascend");
}

#[test]
fn a_seat_that_is_not_a_validator_is_found() {
    let mut parts = rich_parts(11);
    let seat = *parts.round.seated().first().expect("a seat");
    parts.ledger.parts_mut().validators.remove(&seat);
    // The validator's memberships and the seat now disagree with the records; either is a finding.
    assert!(parts.into_state().check().is_err());
}

#[test]
fn a_validator_renamed_behind_the_ledger_is_found() {
    let mut parts = rich_parts(12);
    let mut record = parts
        .ledger
        .validators()
        .iter()
        .next()
        .cloned()
        .expect("one");
    record.name = Name::new("zzrenamed").expect("a name");
    parts.ledger.parts_mut().validators.put(record);
    assert_eq!(
        invariant(parts),
        "a validator's name is not its account's name"
    );
}

#[test]
fn a_validator_account_without_the_flag_is_found() {
    let mut parts = rich_parts(13);
    let address = parts
        .ledger
        .validators()
        .iter()
        .next()
        .map(|record| record.account)
        .expect("one");
    let old = parts.ledger.account(&address).cloned().expect("account");
    let mut unflagged = Account::empty(address);
    unflagged.set_nonce(old.nonce());
    for (asset, amount) in old.balances() {
        unflagged.credit(*asset, *amount).expect("room");
    }
    unflagged.set_auth(old.auth().clone());
    unflagged.set_name(old.name().cloned());
    unflagged.set_vote(old.vote().map(<[_]>::to_vec));
    assert!(!unflagged.ever_validator());
    parts
        .ledger
        .parts_mut()
        .accounts
        .put(unflagged)
        .expect("put");
    assert_eq!(
        invariant(parts),
        "a validator's account does not carry the validator flag"
    );
}

#[test]
fn a_flagged_account_without_a_validator_record_is_found() {
    let mut parts = rich_parts(15);
    let address = *parts
        .ledger
        .accounts()
        .iter()
        .find(|(a, account)| {
            !account.ever_validator() && parts.ledger.validators().get(a).is_none()
        })
        .map(|(a, _)| a)
        .expect("an ordinary account");
    let mut flagged = parts.ledger.account(&address).cloned().expect("account");
    flagged.mark_validator();
    parts.ledger.parts_mut().accounts.put(flagged).expect("put");
    assert_eq!(
        invariant(parts),
        "an account carries the validator flag but has no validator record"
    );
}
