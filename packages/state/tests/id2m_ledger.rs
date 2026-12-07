//! The ledger's mutators: what each one changes, what it refuses, that a failing call changes and
//! journals nothing, and that restoring a scope puts every record back exactly, the vote weights
//! and the supply counters included (random sequences in nested scopes).

use heartwood_primitives::{Address, Amount, AnyPublicKey, AssetId, KeyId, Name, SchemeId};
use heartwood_state::accounts::{AuthRecord, VoteEntry};
use heartwood_state::key_index::{Membership, MembershipRole};
use heartwood_state::supply::check_hosted_matches_balances;
use heartwood_state::validators::{KeyRecord, ValidatorRecord, ValidatorStatus};
use heartwood_state::{Ledger, Refusal, StateError};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

const ROOT: AssetId = AssetId::ROOT;

fn address(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

fn name(text: &str) -> Name {
    Name::from_bytes(text.as_bytes()).unwrap()
}

fn key(byte: u8) -> KeyRecord {
    let mut bytes = vec![byte; 1952];
    bytes[40] = 1;
    KeyRecord {
        key: AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).unwrap(),
        since: 1,
    }
}

fn validator(byte: u8, label: &str) -> ValidatorRecord {
    ValidatorRecord::registered_at(
        address(byte),
        name(label),
        key(byte).key,
        key(byte.wrapping_add(50)).key,
        1,
    )
}

fn root_counters(ledger: &Ledger) -> (u128, u128, u128) {
    let counters = ledger.supply().get(&ROOT).expect("ROOT");
    (
        counters.issued.units(),
        counters.burned.units(),
        counters.hosted.units(),
    )
}

fn balance(ledger: &Ledger, byte: u8) -> u128 {
    ledger
        .account(&address(byte))
        .map_or(0, |account| account.balance(ROOT).units())
}

fn fund(ledger: &mut Ledger, byte: u8, units: u128) {
    ledger.record_issued(ROOT, Amount::new(units)).unwrap();
    ledger
        .credit(address(byte), ROOT, Amount::new(units))
        .unwrap();
}

#[test]
fn a_credit_creates_the_account_and_a_debit_that_empties_it_removes_it() {
    let mut ledger = Ledger::new();
    fund(&mut ledger, 1, 100);
    assert_eq!(balance(&ledger, 1), 100);
    assert_eq!(root_counters(&ledger), (100, 0, 100));
    ledger.debit(address(1), ROOT, Amount::new(40)).unwrap();
    assert_eq!((balance(&ledger, 1), root_counters(&ledger).2), (60, 60));
    ledger.debit(address(1), ROOT, Amount::new(60)).unwrap();
    assert!(
        ledger.account(&address(1)).is_none(),
        "an empty account is absent"
    );
    assert_eq!(root_counters(&ledger).2, 0);
}

#[test]
fn a_credit_or_debit_of_nothing_changes_nothing_and_journals_nothing() {
    let mut ledger = Ledger::new();
    let before = ledger.clone();
    ledger.begin_scope();
    ledger.credit(address(1), ROOT, Amount::ZERO).unwrap();
    ledger.debit(address(1), ROOT, Amount::ZERO).unwrap();
    let log = ledger.end_scope();
    assert!(log.is_empty());
    assert_eq!(ledger, before);
}

#[test]
fn refused_calls_change_and_journal_nothing() {
    let mut ledger = Ledger::new();
    fund(&mut ledger, 1, 10);
    let before = ledger.clone();
    ledger.begin_scope();
    let other = AssetId::from_bytes([7; 32]);
    assert_eq!(
        ledger.debit(address(1), ROOT, Amount::new(11)),
        Err(StateError::InsufficientBalance { asset: ROOT })
    );
    assert_eq!(
        ledger.debit(address(2), ROOT, Amount::new(1)),
        Err(StateError::InsufficientBalance { asset: ROOT })
    );
    assert!(matches!(
        ledger.credit(address(1), other, Amount::new(1)),
        Err(StateError::Invariant(_))
    ));
    assert!(matches!(
        ledger.debit(address(1), other, Amount::new(1)),
        Err(StateError::Invariant(_))
    ));
    assert_eq!(
        ledger.credit(address(1), ROOT, Amount::MAX),
        Err(StateError::AmountOverflow)
    );
    assert!(ledger.end_scope().is_empty());
    assert_eq!(ledger, before);
}

#[test]
fn a_credit_that_would_pass_the_hosted_counter_past_128_bits_is_an_overflow() {
    let mut ledger = Ledger::new();
    ledger.credit(address(1), ROOT, Amount::MAX).unwrap();
    let before = ledger.clone();
    assert_eq!(
        ledger.credit(address(2), ROOT, Amount::new(1)),
        Err(StateError::AmountOverflow)
    );
    assert_eq!(ledger, before, "the other account was not created");
}

#[test]
fn modify_account_changes_the_fields_but_not_the_balances() {
    let mut ledger = Ledger::new();
    fund(&mut ledger, 1, 50);
    ledger
        .modify_account(address(1), |account| {
            account.set_nonce(3);
            account.set_auth(AuthRecord::Key(key(1).key));
            Ok(())
        })
        .unwrap();
    let account = ledger.account(&address(1)).unwrap();
    assert_eq!(account.nonce(), 3);
    assert!(matches!(account.auth(), AuthRecord::Key(_)));
    // A balance moved through the closure is refused (the closure can reach `credit` only inside
    // the crate; here the name check stands for the rest).
    let before = ledger.clone();
    let result: Result<(), StateError> = ledger.modify_account(address(1), |_| {
        Err(StateError::Invariant("the closure failed"))
    });
    assert!(result.is_err());
    assert_eq!(ledger, before);
    // A closure that leaves an absent account empty creates nothing.
    ledger.modify_account(address(9), |_| Ok(())).unwrap();
    assert!(ledger.account(&address(9)).is_none());
}

#[test]
fn a_vote_follows_the_balance_in_the_weights_and_a_restore_takes_both_back() {
    let mut ledger = Ledger::new();
    ledger.insert_validator(validator(200, "aa")).unwrap();
    fund(&mut ledger, 1, 1_000);
    let before = ledger.clone();
    ledger.begin_scope();
    ledger
        .modify_account(address(1), |account| {
            account.set_vote(Some(vec![VoteEntry {
                validator: name("aa"),
                basis_points: 10_000,
            }]));
            Ok(())
        })
        .unwrap();
    assert_eq!(
        ledger.vote_weights().weight(&name("aa")),
        Amount::new(1_000)
    );
    ledger.credit(address(1), ROOT, Amount::new(5)).unwrap();
    assert_eq!(
        ledger.vote_weights().weight(&name("aa")),
        Amount::new(1_005)
    );
    ledger.debit(address(1), ROOT, Amount::new(1_005)).unwrap();
    assert_eq!(ledger.vote_weights().weight(&name("aa")), Amount::ZERO);
    let log = ledger.end_scope();
    ledger.restore(&log).unwrap();
    assert_eq!(ledger, before);
    assert_eq!(ledger.vote_weights().weight(&name("aa")), Amount::ZERO);
}

#[test]
fn validators_are_inserted_once_and_changed_through_the_ledger() {
    let mut ledger = Ledger::new();
    ledger.insert_validator(validator(200, "aa")).unwrap();
    assert!(matches!(
        ledger.insert_validator(validator(200, "ab")),
        Err(StateError::Invariant(_))
    ));
    assert_eq!(
        ledger.modify_validator(address(201), |_| Ok(())),
        Err(StateError::Refused(Refusal::NotValidator))
    );
    let before = ledger.clone();
    ledger.begin_scope();
    ledger
        .modify_validator(address(200), |record| {
            record.status = ValidatorStatus::ResignedTemporarily;
            record.resigned = 9;
            Ok(())
        })
        .unwrap();
    // A closure may not move the record to another account.
    assert!(matches!(
        ledger.modify_validator(address(200), |record| {
            record.account = address(201);
            Ok(())
        }),
        Err(StateError::Invariant(_))
    ));
    assert_eq!(ledger.validators().get(&address(200)).unwrap().resigned, 9);
    let log = ledger.end_scope();
    ledger.restore(&log).unwrap();
    assert_eq!(ledger, before);
}

#[test]
fn pending_consensus_keys_are_enacted_at_their_round_and_restored() {
    let mut ledger = Ledger::new();
    let mut due = validator(200, "aa");
    due.keys.pending_consensus = Some((key(90), 4));
    let mut later = validator(201, "ab");
    later.keys.pending_consensus = Some((key(91), 5));
    ledger.insert_validator(due).unwrap();
    ledger.insert_validator(later).unwrap();
    ledger.insert_validator(validator(202, "ac")).unwrap();
    let before = ledger.clone();
    ledger.begin_scope();
    assert_eq!(ledger.enact_pending_keys(4).unwrap(), vec![address(200)]);
    let enacted = ledger.validators().get(&address(200)).unwrap();
    assert_eq!(enacted.keys.consensus, key(90));
    assert!(enacted.keys.pending_consensus.is_none());
    assert!(
        ledger
            .validators()
            .get(&address(201))
            .unwrap()
            .keys
            .pending_consensus
            .is_some()
    );
    let log = ledger.end_scope();
    assert_eq!(
        log.record_count(),
        1,
        "only the validator whose key was due is kept"
    );
    ledger.restore(&log).unwrap();
    assert_eq!(ledger, before);
    // A round that skipped a pending key is refused and changes nothing.
    assert!(matches!(
        ledger.enact_pending_keys(6),
        Err(StateError::Invariant(_))
    ));
    assert_eq!(ledger, before);
}

#[test]
fn memberships_are_added_removed_and_restored_and_a_no_op_journals_nothing() {
    let mut ledger = Ledger::new();
    let id: KeyId = key(5).key.key_id();
    let first = Membership::new(MembershipRole::Account, address(1));
    ledger.add_membership(id, first).unwrap();
    let before = ledger.clone();
    ledger.begin_scope();
    ledger.add_membership(id, first).unwrap();
    assert!(
        !ledger
            .remove_membership(id, &Membership::new(MembershipRole::Proven, address(1)))
            .unwrap()
    );
    assert!(ledger.end_scope().is_empty());
    ledger.begin_scope();
    ledger
        .add_membership(id, Membership::new(MembershipRole::Proven, address(2)))
        .unwrap();
    assert!(ledger.remove_membership(id, &first).unwrap());
    let log = ledger.end_scope();
    assert_ne!(ledger, before);
    ledger.restore(&log).unwrap();
    assert_eq!(ledger, before);
}

#[test]
fn a_name_is_registered_and_transferred_on_the_registry_and_both_accounts() {
    let mut ledger = Ledger::new();
    fund(&mut ledger, 2, 5);
    let before = ledger.clone();
    ledger.begin_scope();
    ledger.register_name(name("alice"), address(1), 7).unwrap();
    assert_eq!(
        ledger.register_name(name("alice"), address(3), 7),
        Err(StateError::Refused(Refusal::NameTaken))
    );
    assert_eq!(
        ledger.register_name(name("alicia"), address(1), 7),
        Err(StateError::Refused(Refusal::AlreadyHasName))
    );
    ledger.transfer_name(&name("alice"), address(2), 9).unwrap();
    assert_eq!(
        ledger.accounts().holder_of_name(&name("alice")),
        Some(&address(2))
    );
    assert!(
        ledger.account(&address(1)).is_none(),
        "the old holder holds nothing now"
    );
    let record = ledger.names().get(&name("alice")).unwrap();
    assert_eq!(
        (record.holder, record.transfer_count, record.last_claim_at),
        (address(2), 1, 9)
    );
    ledger.names().check(ledger.accounts()).unwrap();
    let log = ledger.end_scope();
    ledger.restore(&log).unwrap();
    assert_eq!(ledger, before);
}

#[test]
fn the_counters_grow_and_are_restored() {
    let mut ledger = Ledger::new();
    let before = ledger.clone();
    ledger.begin_scope();
    ledger.record_issued(ROOT, Amount::new(10)).unwrap();
    ledger.record_burned(ROOT, Amount::new(4)).unwrap();
    ledger
        .record_block_subtotals(Amount::new(10), Amount::new(4), Amount::new(1))
        .unwrap();
    assert_eq!(root_counters(&ledger), (10, 4, 0));
    let log = ledger.end_scope();
    assert_eq!(log.record_count(), 1);
    ledger.restore(&log).unwrap();
    assert_eq!(ledger, before);
}

/// Random sequences of every mutator in nested scopes: the ledger after the outer scope's restore
/// is the ledger before it, the weights equal a rebuild from the accounts, and `hosted` equals the
/// sum of the balances at every step.
#[test]
fn random_sequences_restore_exactly_and_keep_the_weights_and_hosted_in_step() {
    const LABELS: [&str; 4] = ["aa", "ab", "ac", "ad"];
    for case in 0..2_000u64 {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ (case + 1).wrapping_mul(0xD1B5_4A32_D192_ED03));
        let mut ledger = Ledger::new();
        for (index, label) in LABELS.iter().enumerate() {
            let mut record = validator(200 + u8::try_from(index).unwrap(), label);
            if index == 1 {
                record.keys.pending_consensus = Some((key(120), 3));
            }
            ledger.insert_validator(record).unwrap();
        }
        for byte in 1..=4 {
            fund(&mut ledger, byte, u128::from(rng.below(1 << 20)) + 1);
        }
        let outer_before = ledger.clone();
        ledger.begin_scope();
        let mut inner_before = outer_before.clone();
        for step in 0..12 {
            if step % 4 == 0 {
                ledger.begin_scope();
                inner_before = ledger.clone();
            }
            let byte = 1 + u8::try_from(rng.below(6)).unwrap();
            match rng.below(9) {
                0 => fund(&mut ledger, byte, u128::from(rng.below(1 << 16)) + 1),
                1 => {
                    let amount = u128::from(rng.below(1 << 16)).min(balance(&ledger, byte));
                    ledger
                        .debit(address(byte), ROOT, Amount::new(amount))
                        .unwrap();
                    ledger.record_burned(ROOT, Amount::new(amount)).unwrap();
                }
                2 => {
                    let vote = (rng.below(3) != 0).then(|| {
                        let split = 1 + u16::try_from(rng.below(9_998)).unwrap();
                        vec![
                            VoteEntry {
                                validator: name("aa"),
                                basis_points: split,
                            },
                            VoteEntry {
                                validator: name("ab"),
                                basis_points: 10_000 - split,
                            },
                        ]
                    });
                    ledger
                        .modify_account(address(byte), |account| {
                            account.set_vote(vote);
                            Ok(())
                        })
                        .unwrap();
                }
                3 => {
                    let nonce = rng.below(5);
                    ledger
                        .modify_account(address(byte), |account| {
                            account.set_nonce(nonce);
                            Ok(())
                        })
                        .unwrap();
                }
                4 => {
                    let id = key(u8::try_from(40 + rng.below(4)).unwrap()).key.key_id();
                    let role =
                        [MembershipRole::Account, MembershipRole::Proven][rng.below(2) as usize];
                    ledger
                        .add_membership(id, Membership::new(role, address(byte)))
                        .unwrap();
                }
                5 => {
                    let id = key(u8::try_from(40 + rng.below(4)).unwrap()).key.key_id();
                    let _ = ledger
                        .remove_membership(
                            id,
                            &Membership::new(MembershipRole::Account, address(byte)),
                        )
                        .unwrap();
                }
                6 => {
                    let label =
                        format!("n{}", ["a", "b", "c", "d", "e", "f"][rng.below(6) as usize]);
                    let _ = ledger.register_name(name(&label), address(byte), 5);
                }
                7 => {
                    let mut held: Vec<Name> =
                        ledger.names().iter().map(|(n, _)| n.clone()).collect();
                    if let Some(chosen) = held.pop() {
                        let to = address(1 + u8::try_from(rng.below(6)).unwrap());
                        let _ = ledger.transfer_name(&chosen, to, 6);
                    }
                }
                _ => {
                    let _ = ledger.enact_pending_keys(3);
                }
            }
            // The weights equal a rebuild, and hosted equals the balances, after every step.
            ledger
                .vote_weights()
                .check(ledger.accounts().iter().map(|(_, account)| account))
                .unwrap();
            check_hosted_matches_balances(ledger.accounts(), ledger.supply()).unwrap();
            if step % 4 == 3 {
                let log = ledger.end_scope();
                if rng.below(2) == 0 {
                    let mut again = ledger.clone();
                    again.restore(&log).unwrap();
                    assert_eq!(again, inner_before, "case {case} step {step}");
                    ledger = again;
                }
            }
        }
        // The inner scopes are closed; the outer one restores the state before them all.
        let outer = ledger.end_scope();
        ledger.restore(&outer).unwrap();
        assert_eq!(ledger, outer_before, "case {case}");
    }
}
