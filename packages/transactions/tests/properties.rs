//! Properties of the rules of this group (P-ID1 to P-ID17 of the plan, the parts these rules own),
//! at sizes that depend on no gate: 2,000 cases each.
//!
//! - the sums of `TRANSFER` and `GENESIS_ISSUE` are checked `u128` sums, and `BURN` judges
//!   `amount >= burn.minimumAmount` and nothing else (no ledger);
//! - conservation under random transfers and burns, against a plain model of the balances (ledger);
//! - the key index agrees with the accounts' authentication records after every step of random
//!   `SECOND_KEY_REGISTER`, `KEY_ROTATE` and `MULTISIG_REGISTER` (ledger and `check_introduction`).
//!
//! The tests marked ignored need the ledger's glue and `KeyIndex::check_introduction`; run them with
//! `cargo test -p heartwood-transactions --test properties -- --include-ignored`.

mod common;

use std::collections::BTreeMap;

use common::{Actor, BURN_MINIMUM, fixture, run_unproven};
use heartwood_crypto::transactions::types::{
    Burn, GenesisIssue, IssueLine, KeyRotation, MultisigRegistration, ProvenKey, RotateTarget,
    Transfer, TransferLine,
};
use heartwood_primitives::{Address, Amount, AnyPublicKey, AssetId, KeyId};
use heartwood_state::Ledger;
use heartwood_state::accounts::AuthRecord;
use heartwood_state::key_index::MembershipRole;
use heartwood_transactions::handlers::core::second_key_registration::SecondKeyRule;
use heartwood_transactions::handlers::core::transfer::TransferRule;
use heartwood_transactions::handlers::genesis_issue::{GenesisIssueRule, issued_total};
use heartwood_transactions::handlers::group2::burn::BurnRule;
use heartwood_transactions::handlers::keys::key_rotate::KeyRotateRule;
use heartwood_transactions::handlers::keys::multisig_register::MultisigRegisterRule;
use heartwood_transactions::handlers::{OperationRule, TxEnv};
use proptest::prelude::*;

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 2_000,
        ..ProptestConfig::default()
    }
}

/// Amounts that cover small values, values near the top of `u128` and the boundary of the burn.
fn amount_strategy() -> impl Strategy<Value = u128> {
    prop_oneof![
        1u128..1_000,
        (BURN_MINIMUM - 3)..(BURN_MINIMUM + 3),
        (u128::MAX - 10)..=u128::MAX,
        any::<u128>(),
    ]
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn the_sums_are_checked_u128_sums(amounts in prop::collection::vec(amount_strategy(), 1..12)) {
        let model = amounts.iter().try_fold(0u128, |sum, a| sum.checked_add(*a));
        let transfer = Transfer {
            asset_id: [0; 32],
            lines: amounts.iter().enumerate().map(|(i, amount)| TransferLine {
                amount: *amount,
                recipient: [u8::try_from(i).unwrap(); 32],
            }).collect(),
        };
        let issue = GenesisIssue::root(amounts.iter().enumerate().map(|(i, amount)| IssueLine {
            recipient: [u8::try_from(i).unwrap(); 32],
            amount: *amount,
        }).collect());
        match model {
            Some(sum) => {
                prop_assert_eq!(TransferRule::root_moved(&transfer).unwrap(), Amount::new(sum));
                prop_assert_eq!(issued_total(&issue).unwrap(), Amount::new(sum));
            }
            None => {
                prop_assert_eq!(TransferRule::root_moved(&transfer).unwrap_err().code(), Some("amount_overflow"));
                prop_assert_eq!(issued_total(&issue).unwrap_err().code(), Some("amount_overflow"));
            }
        }
    }

    #[test]
    fn a_burn_is_judged_by_the_minimum_alone(amount in amount_strategy(), height in 1u32..5_000) {
        let fixture = fixture();
        let env = fixture.chain.env(height, &fixture.transaction);
        let body = Burn { asset_id: [0; 32], amount };
        let result = BurnRule::check(&env, &Ledger::new(), &body);
        if amount >= BURN_MINIMUM {
            prop_assert!(result.is_ok());
        } else {
            prop_assert_eq!(result.unwrap_err().code(), Some("burn_below_minimum"));
        }
        prop_assert_eq!(BurnRule::root_moved(&body).unwrap(), Amount::new(amount));
    }

    #[test]
    fn an_issuance_is_judged_by_the_height_alone(height in 1u32..5_000) {
        let fixture = fixture();
        let env = fixture.chain.env(height, &fixture.transaction);
        let body = GenesisIssue::root(vec![IssueLine { recipient: [1; 32], amount: 1 }]);
        let result = GenesisIssueRule::check(&env, &Ledger::new(), &body);
        if height == 1 {
            prop_assert!(result.is_ok());
        } else {
            prop_assert_eq!(result.unwrap_err().code(), Some("genesis_only"));
        }
    }
}

// ---- conservation under transfers and burns ----------------------------------------------------

const ACCOUNTS: usize = 5;

#[derive(Debug, Clone)]
enum Step {
    Transfer {
        from: usize,
        lines: Vec<(usize, u128)>,
    },
    Burn {
        from: usize,
        amount: u128,
    },
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    let line = (0..ACCOUNTS, 1u128..2_000);
    let step = prop_oneof![
        (0..ACCOUNTS, prop::collection::vec(line, 1..6))
            .prop_map(|(from, lines)| Step::Transfer { from, lines }),
        (0..ACCOUNTS, (BURN_MINIMUM / 2)..(BURN_MINIMUM * 40))
            .prop_map(|(from, amount)| Step::Burn { from, amount }),
    ];
    prop::collection::vec(step, 1..25)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2_000, ..ProptestConfig::default() })]

    #[test]
    fn transfers_and_burns_conserve_the_supply(steps in steps()) {
        let fixture = fixture();
        let base = fixture.chain.env(2, &fixture.transaction);
        let addresses: Vec<Address> = (0..ACCOUNTS).map(|i| Address::from_bytes([u8::try_from(i).unwrap() + 1; 32])).collect();
        let funds = 100 * BURN_MINIMUM;
        let mut ledger = Ledger::new();
        let mut model: BTreeMap<Address, u128> = BTreeMap::new();
        ledger.record_issued(AssetId::ROOT, Amount::new(funds * ACCOUNTS as u128)).unwrap();
        for address in &addresses {
            ledger.credit(*address, AssetId::ROOT, Amount::new(funds)).unwrap();
            model.insert(*address, funds);
        }
        let mut burned = 0u128;
        for step in steps {
            match step {
                Step::Transfer { from, lines } => {
                    let sender = addresses[from];
                    let body = Transfer {
                        asset_id: [0; 32],
                        lines: lines.iter().map(|(to, amount)| TransferLine {
                            amount: *amount,
                            recipient: *addresses[*to].as_bytes(),
                        }).collect(),
                    };
                    let total: u128 = lines.iter().map(|l| l.1).sum();
                    // Stage 4 is the balance rule; the effects run only for a transfer it passes.
                    if model[&sender] >= total {
                        let env = TxEnv { sender, ..base };
                        TransferRule::effects(&env, &mut ledger, &body).unwrap();
                        *model.get_mut(&sender).unwrap() -= total;
                        for (to, amount) in &lines {
                            *model.get_mut(&addresses[*to]).unwrap() += amount;
                        }
                    }
                }
                Step::Burn { from, amount } => {
                    let sender = addresses[from];
                    let body = Burn { asset_id: [0; 32], amount };
                    let env = TxEnv { sender, ..base };
                    let judged = BurnRule::check(&env, &ledger, &body);
                    prop_assert_eq!(judged.is_ok(), amount >= BURN_MINIMUM);
                    if judged.is_ok() && model[&sender] >= amount {
                        BurnRule::effects(&env, &mut ledger, &body).unwrap();
                        *model.get_mut(&sender).unwrap() -= amount;
                        burned += amount;
                    }
                }
            }
            for address in &addresses {
                let have = ledger.account(address).map_or(0, |a| a.balance(AssetId::ROOT).units());
                prop_assert_eq!(have, model[address]);
            }
            let root = ledger.supply().get(&AssetId::ROOT).unwrap();
            let total: u128 = model.values().sum();
            prop_assert_eq!(root.hosted.units(), total);
            prop_assert_eq!(root.burned.units(), burned);
            prop_assert_eq!(root.issued.units() - root.burned.units(), total);
        }
    }
}

// ---- the key index follows the accounts --------------------------------------------------------

const HOLDERS: usize = 3;
const POOL: usize = 10;

#[derive(Debug, Clone)]
enum KeyStep {
    Second {
        who: usize,
        key: usize,
    },
    Rotate {
        who: usize,
        second: bool,
        key: usize,
    },
    Multisig {
        who: usize,
        threshold: u8,
        members: Vec<usize>,
    },
}

fn key_steps() -> impl Strategy<Value = Vec<KeyStep>> {
    // Keys 0 to HOLDERS - 1 of the universe are the holders' own first keys, the rest the pool.
    let any_key = 0..(HOLDERS + POOL);
    let step = prop_oneof![
        (0..HOLDERS, any_key.clone()).prop_map(|(who, key)| KeyStep::Second { who, key }),
        (0..HOLDERS, any::<bool>(), any_key.clone())
            .prop_map(|(who, second, key)| KeyStep::Rotate { who, second, key }),
        (
            0..HOLDERS,
            2usize..=5,
            prop::collection::vec(any_key, 5),
            1u8..=5
        )
            .prop_map(|(who, count, members, threshold)| {
                let mut distinct = Vec::new();
                for member in members {
                    if !distinct.contains(&member) {
                        distinct.push(member);
                    }
                }
                distinct.truncate(count.max(2));
                let threshold = threshold.min(u8::try_from(distinct.len()).unwrap_or(2));
                KeyStep::Multisig {
                    who,
                    threshold,
                    members: distinct,
                }
            }),
    ];
    prop::collection::vec(step, 1..30)
}

fn id_of(key: &AnyPublicKey) -> KeyId {
    key.key_id()
}

/// The index and the records agree: every key of a record has its membership, and every
/// `account`, `second` and `member` membership is a key of its holder's record.
fn index_follows_accounts(ledger: &Ledger) -> Result<(), String> {
    for (address, account) in ledger.accounts().iter() {
        let has = |key: &AnyPublicKey, role: MembershipRole| {
            ledger
                .key_index()
                .memberships(&id_of(key))
                .is_some_and(|set| set.iter().any(|m| m.role == role && m.holder == *address))
        };
        match account.auth() {
            AuthRecord::None => {}
            AuthRecord::Key(key) => {
                if !has(key, MembershipRole::Account) {
                    return Err(format!("{address:?}: no account membership"));
                }
            }
            AuthRecord::KeyAndSecond {
                account: first,
                second,
            } => {
                if !has(first, MembershipRole::Account) {
                    return Err("no account membership".into());
                }
                if !has(second, MembershipRole::Second) || !has(second, MembershipRole::Proven) {
                    return Err("no second or proven membership".into());
                }
            }
            AuthRecord::Multisig { members, .. } => {
                for member in members {
                    if !has(member, MembershipRole::Member) {
                        return Err("no member membership".into());
                    }
                }
            }
        }
    }
    for (kid, set) in ledger.key_index().iter() {
        for membership in set {
            let Some(account) = ledger.account(&membership.holder) else {
                return Err(format!("{kid:?}: a membership of a missing account"));
            };
            let current = match membership.role {
                MembershipRole::Account => account.auth().account_key().map(id_of) == Some(*kid),
                MembershipRole::Second => account.auth().second_key().map(id_of) == Some(*kid),
                MembershipRole::Member => {
                    matches!(account.auth(), AuthRecord::Multisig { members, .. }
                    if members.iter().any(|m| id_of(m) == *kid))
                }
                MembershipRole::Proven => true,
                MembershipRole::Consensus | MembershipRole::Node => false,
            };
            if !current {
                return Err(format!("{kid:?}: a stale {:?} membership", membership.role));
            }
        }
        // A key is the account key or second key of one account at most.
        let current = set
            .iter()
            .filter(|m| matches!(m.role, MembershipRole::Account | MembershipRole::Second))
            .count();
        if current > 1 {
            return Err(format!("{kid:?}: current key of {current} accounts"));
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2_000, ..ProptestConfig::default() })]

    #[test]
    fn the_key_index_follows_the_accounts(steps in key_steps()) {
        let fixture = fixture();
        let universe = Actor::universe(HOLDERS + POOL);
        let proof = &fixture.proven;
        let base = fixture.chain.env(2, &fixture.transaction);
        let mut ledger = Ledger::new();
        for holder in universe.iter().take(HOLDERS) {
            ledger.record_issued(AssetId::ROOT, Amount::new(10)).unwrap();
            ledger.credit(holder.address, AssetId::ROOT, Amount::new(10)).unwrap();
        }
        for step in steps {
            let who = match &step {
                KeyStep::Second { who, .. } | KeyStep::Rotate { who, .. } | KeyStep::Multisig { who, .. } => *who,
            };
            let holder = &universe[who];
            let nonce = ledger.account(&holder.address).map_or(0, |a| a.nonce()) + 1;
            let env = TxEnv {
                sender: holder.address,
                nonce,
                carried_key: (nonce == 1).then_some(&holder.key),
                ..base
            };
            let before = ledger.clone();
            let result = match &step {
                KeyStep::Second { key, .. } => {
                    let body = heartwood_crypto::transactions::types::SecondKey {
                        key: ProvenKey { key: universe[*key].key.clone(), proof: proof.proof.clone() },
                    };
                    run_unproven::<SecondKeyRule>(&env, &mut ledger, &body)
                }
                KeyStep::Rotate { second, key, .. } => {
                    let body = KeyRotation {
                        target: if *second { RotateTarget::Second } else { RotateTarget::Account },
                        key: ProvenKey { key: universe[*key].key.clone(), proof: proof.proof.clone() },
                    };
                    run_unproven::<KeyRotateRule>(&env, &mut ledger, &body)
                }
                KeyStep::Multisig { threshold, members, .. } => {
                    let body = MultisigRegistration {
                        threshold: *threshold,
                        members: members.iter().map(|m| universe[*m].key.clone()).collect(),
                    };
                    run_unproven::<MultisigRegisterRule>(&env, &mut ledger, &body)
                }
            };
            if let Err(error) = &result {
                prop_assert!(error.code().is_some(), "{error:?}");
                // A refused operation of an account that has sent before changes nothing; a first
                // transaction's refusal happens before the carried key is bound.
                prop_assert_eq!(&ledger, &before);
            }
            if let Err(why) = index_follows_accounts(&ledger) {
                return Err(TestCaseError::fail(why));
            }
        }
    }
}
