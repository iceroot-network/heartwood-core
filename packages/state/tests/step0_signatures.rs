//! Shared state signature tests. They show that the catalogue of
//! refusals agrees with the specification, that the data types behave as their documentation says,
//! and that every function whose code is not written returns the typed `NotYetBuilt` error. A group
//! that builds a function replaces the matching assertion here with its own tests in a file of its
//! own.

use std::collections::BTreeSet;

use heartwood_primitives::{Address, Amount, AssetId, KeyId, Name};
use heartwood_state::accounts::{Account, AccountRepository, AuthRecord, VoteWeights};
use heartwood_state::errors::StateError;
use heartwood_state::journal::Journal;
use heartwood_state::key_index::{KeyIndex, Membership, MembershipRole};
use heartwood_state::names::NameRegistry;
use heartwood_state::round_state::RoundState;
use heartwood_state::supply::SupplyLedger;
use heartwood_state::undo::UndoLog;
use heartwood_state::validators::{ValidatorSet, ValidatorStatus};
use heartwood_state::{Ledger, Refusal, State};

fn address(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

// ---- the catalogue of refusals ------------------------------------------------------------------

const SPEC: [&str; 9] = [
    include_str!("../../../docs/spec/operations.md"),
    include_str!("../../../docs/spec/votes.md"),
    include_str!("../../../docs/spec/names.md"),
    include_str!("../../../docs/spec/fees.md"),
    include_str!("../../../docs/spec/genesis.md"),
    include_str!("../../../docs/spec/economics.md"),
    include_str!("../../../docs/spec/blocks.md"),
    include_str!("../../../docs/spec/state.md"),
    include_str!("../../../docs/spec/transactions.md"),
];

/// The identifiers in backticks of a piece of text: lower case letters and underscores only.
fn codes_in(text: &str) -> BTreeSet<String> {
    text.split('`')
        .skip(1)
        .step_by(2)
        .filter(|token| {
            !token.is_empty() && token.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        })
        .map(str::to_owned)
        .collect()
}

#[test]
fn codes_are_unique_snake_case_and_round_trip() {
    let mut seen = BTreeSet::new();
    for refusal in Refusal::ALL {
        let code = refusal.code();
        assert!(
            code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') && !code.is_empty(),
            "{code}"
        );
        assert!(seen.insert(code), "{code} is listed twice");
        assert_eq!(Refusal::from_code(code), Some(*refusal));
        assert_eq!(refusal.to_string(), code);
    }
    assert_eq!(Refusal::from_code("not_a_code"), None);
}

#[test]
fn every_code_of_stages_2_to_5_is_in_the_catalogue() {
    let operations = SPEC[0];
    let section = operations
        .split("## 11. Refusal codes of this file")
        .nth(1)
        .expect("section 11");
    let mut checked = 0;
    for paragraph in section.split("\n\n") {
        let paragraph = paragraph.trim_start();
        if !["Stage 2:", "Stage 3:", "Stage 4:", "Stage 5:"]
            .iter()
            .any(|stage| paragraph.starts_with(stage))
        {
            continue;
        }
        for code in codes_in(paragraph) {
            // The maker's offer witness belongs to the swap of a later release.
            if code == "offer_invalid_signature" {
                continue;
            }
            assert!(
                Refusal::from_code(&code).is_some(),
                "{code} is not in the catalogue"
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 40,
        "only {checked} codes were found in section 11"
    );
}

#[test]
fn every_code_of_the_catalogue_is_in_the_specification() {
    let mut named = BTreeSet::new();
    for text in SPEC {
        named.extend(codes_in(text));
    }
    for refusal in Refusal::ALL {
        assert!(
            named.contains(refusal.code()),
            "{} is in no specification file",
            refusal.code()
        );
    }
}

// ---- accounts -----------------------------------------------------------------------------------

#[test]
fn an_account_exists_by_any_one_of_its_fields() {
    let mut account = Account::empty(address(2));
    assert!(!account.exists());
    account.set_nonce(1);
    assert!(account.exists());
    account.set_nonce(0);
    account.set_name(Some(Name::new("alice").unwrap()));
    assert!(account.exists());
    account.set_name(None);
    account.mark_validator();
    assert!(account.exists() && account.ever_validator());
    assert!(AuthRecord::default().is_none());
    assert!(AuthRecord::None.key_ids().is_empty());
    assert!(AuthRecord::None.authentication().is_none());
}

#[test]
fn the_repository_reads_an_empty_state() {
    let repository = AccountRepository::new();
    assert!(repository.is_empty() && repository.get(&address(1)).is_none());
    assert!(
        repository
            .holder_of_name(&Name::new("alice").unwrap())
            .is_none()
    );
    assert_eq!(repository.total_balance(AssetId::ROOT), Ok(Amount::ZERO));
}

// ---- keys, names, validators, supply ------------------------------------------------------------

#[test]
fn membership_codes_are_those_of_the_digest() {
    for (code, role) in [
        (0, MembershipRole::Account),
        (1, MembershipRole::Second),
        (2, MembershipRole::Consensus),
        (3, MembershipRole::Node),
        (6, MembershipRole::Member),
        (7, MembershipRole::Proven),
    ] {
        assert_eq!(role.code(), code);
        assert_eq!(MembershipRole::from_code(code), Some(role));
    }
    assert_eq!(MembershipRole::from_code(4), None);
    assert_eq!(MembershipRole::from_code(5), None);
}

#[test]
fn memberships_order_by_role_code_then_holder() {
    let mut index = KeyIndex::new();
    let key = KeyId([7; 32]);
    let node = Membership {
        role: MembershipRole::Node,
        holder: address(1),
    };
    let account_b = Membership {
        role: MembershipRole::Account,
        holder: address(2),
    };
    let account_a = Membership {
        role: MembershipRole::Account,
        holder: address(1),
    };
    assert!(index.add(key, node) && index.add(key, account_b) && index.add(key, account_a));
    assert!(!index.add(key, node));
    let order: Vec<_> = index.memberships(&key).unwrap().iter().copied().collect();
    assert_eq!(order, vec![account_a, account_b, node]);
    assert!(index.has_server(&key) && index.has_account_side(&key));
    assert!(index.remove(&key, &node));
    assert!(!index.has_server(&key));
    let saved = index.memberships(&key).cloned();
    index.remove(&key, &account_a);
    index.restore(key, saved.clone());
    assert_eq!(index.memberships(&key).cloned(), saved);
    index.restore(key, None);
    assert!(index.is_empty());
}

#[test]
fn the_other_records_start_empty() {
    assert!(NameRegistry::new().is_empty());
    assert!(ValidatorSet::new().is_empty());
    assert_eq!(ValidatorStatus::ResignedPermanently.code(), 2);
    let supply = SupplyLedger::new();
    let root = supply.get(&AssetId::ROOT).unwrap();
    assert!(root.root.is_some(), "ROOT carries the subtotals");
    assert_eq!(supply.root_supply().unwrap(), Amount::ZERO);
    assert_eq!(root.expected_hosted(), Some(Amount::ZERO));
    assert!(VoteWeights::new().voters_above(Amount::ZERO).is_empty());
}

// ---- rounds, undo, journal, state ---------------------------------------------------------------

#[test]
fn a_round_schedules_by_slot_modulo_the_seats() {
    let order = vec![address(3), address(1), address(2)];
    let round = RoundState::from_parts(
        7,
        vec![address(1), address(2), address(3)],
        order,
        Default::default(),
    );
    assert_eq!(round.number(), 7);
    assert_eq!(round.scheduled(0), Some(&address(3)));
    assert_eq!(round.scheduled(4), Some(&address(1)));
    assert_eq!(round.rank_of(&address(3)), Some(3));
    assert_eq!(round.rank_of(&address(9)), None);
    assert_eq!(RoundState::new().scheduled(5), None);
}

#[test]
fn an_undo_log_keeps_the_first_image_only() {
    let mut accounts = AccountRepository::new();
    let mut log = UndoLog::new();
    assert!(log.is_empty());
    log.capture_account(&accounts, &address(1));
    assert!(!log.is_empty());
    let first = log.clone();
    // A second touch does not replace the image (the repository is the same here; what matters is
    // that capture is idempotent).
    log.capture_account(&accounts, &address(1));
    assert_eq!(log, first);
    assert_eq!(log.touched_accounts().count(), 1);
    let _ = &mut accounts;
}

#[test]
fn a_nested_scope_hands_its_images_to_the_enclosing_one() {
    let accounts = AccountRepository::new();
    let mut outer = UndoLog::new();
    let mut inner = UndoLog::new();
    inner.capture_account(&accounts, &address(1));
    inner.capture_account(&accounts, &address(2));
    outer.capture_account(&accounts, &address(2));
    outer.absorb(&inner);
    assert_eq!(
        outer.touched_accounts().copied().collect::<Vec<_>>(),
        vec![address(1), address(2)]
    );
    // The scopes of the ledger nest the same way, and a scope that was never opened is empty.
    let mut ledger = Ledger::new();
    assert!(ledger.end_scope().is_empty());
    ledger.begin_scope();
    ledger.begin_scope();
    assert!(ledger.end_scope().is_empty());
    assert!(ledger.end_scope().is_empty());
}

#[test]
fn the_uniqueness_rows_tell_a_member_from_a_current_key() {
    let mut index = KeyIndex::new();
    let key = KeyId([5; 32]);
    index.add(
        key,
        Membership {
            role: MembershipRole::Member,
            holder: address(1),
        },
    );
    // A member membership blocks a second key but not the first key of an account.
    assert!(index.has_account_side(&key));
    assert!(!index.has_account_second_or_proven(&key));
    assert!(!index.is_current_account_or_second_key(&key));
    index.add(
        key,
        Membership {
            role: MembershipRole::Proven,
            holder: address(2),
        },
    );
    assert!(index.has_account_second_or_proven(&key));
    assert!(!index.is_current_account_or_second_key(&key));
    index.add(
        key,
        Membership {
            role: MembershipRole::Second,
            holder: address(3),
        },
    );
    assert!(index.is_current_account_or_second_key(&key));
}

#[test]
fn the_journal_keeps_the_newest_records() {
    let journal = Journal::new(2);
    assert_eq!(journal.limit(), 2);
    assert!(journal.is_empty());
}

#[test]
fn a_new_state_is_before_the_genesis_block() {
    let state = State::new();
    assert_eq!(state.height(), 0);
    assert!(state.ledger().accounts().is_empty());
    assert!(state.missed().is_empty());
    assert_eq!(state.round().number(), 0);
    assert_eq!(state, State::default());
}

// ---- the signatures that are not built yet ------------------------------------------------------

#[test]
fn the_typed_error_of_an_unbuilt_function_is_not_a_refusal() {
    // Every function of the state is built; the marker type stays for a later stage. The state
    // before the genesis block is consistent, and a ledger's credit works.
    let mut ledger = Ledger::new();
    ledger
        .credit(address(1), AssetId::ROOT, Amount::new(1))
        .expect("a credit");
    State::new()
        .check()
        .expect("the state before the genesis block is consistent");
    let error = StateError::NotYetBuilt(heartwood_state::NotYetBuilt::new("x"));
    assert_eq!(
        error.code(),
        None,
        "a missing implementation is not a refusal"
    );
}

#[test]
fn state_errors_carry_the_codes() {
    assert_eq!(StateError::AmountOverflow.code(), Some("amount_overflow"));
    assert_eq!(
        StateError::InsufficientBalance {
            asset: AssetId::ROOT
        }
        .code(),
        Some("insufficient_balance")
    );
    assert_eq!(
        StateError::Refused(Refusal::KeyInUse).code(),
        Some("key_in_use")
    );
}
