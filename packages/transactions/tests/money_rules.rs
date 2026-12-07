//! `TRANSFER`, `BURN` and `GENESIS_ISSUE`: the rules that read no record (BU-1, GI-1, the checked
//! sums), and the effects on the ledger.
//!
//! The effects tests need the ledger's glue (`credit`, `debit`, `record_issued`, `record_burned`,
//! which the integrator writes after the record groups merge) and are ignored until then; run them
//! with `cargo test -p heartwood-transactions --test money_rules -- --include-ignored`.

mod common;

use common::{Actor, BURN_MINIMUM, Chain, run};
use heartwood_crypto::transactions::builders::{assemble_genesis, genesis_issue};
use heartwood_crypto::transactions::types::{
    Burn, GenesisIssue, IssueLine, Operation, Transfer, TransferLine,
};
use heartwood_primitives::{Address, Amount, AssetId};
use heartwood_state::Ledger;
use heartwood_transactions::errors::TxError;
use heartwood_transactions::handlers::OperationRule;
use heartwood_transactions::handlers::core::transfer::TransferRule;
use heartwood_transactions::handlers::genesis_issue::{GenesisIssueRule, issued_total};
use heartwood_transactions::handlers::group2::burn::BurnRule;

fn burn_of(
    chain: &Chain,
    actor: &Actor,
    amount: u128,
) -> heartwood_crypto::transactions::Transaction<Operation> {
    let builder = chain.builder(actor.address, 2);
    let unsigned = builder.burn(Amount::new(amount)).unwrap();
    builder.sign(&unsigned, &[actor.member(0)]).unwrap()
}

#[test]
fn a_burn_below_the_minimum_is_refused_and_the_minimum_itself_is_burnt() {
    let chain = Chain::new();
    let alice = Actor::new();
    let ledger = Ledger::new();
    for (amount, want) in [
        (1, Some("burn_below_minimum")),
        (BURN_MINIMUM - 1, Some("burn_below_minimum")),
        (BURN_MINIMUM, None),
        (BURN_MINIMUM + 1, None),
        (u128::MAX, None),
    ] {
        let transaction = burn_of(&chain, &alice, amount);
        let env = chain.env(2, &transaction);
        let result = BurnRule::check(
            &env,
            &ledger,
            &Burn {
                asset_id: [0; 32],
                amount,
            },
        );
        assert_eq!(result.err().and_then(|e| e.code()), want, "amount {amount}");
    }
}

#[test]
fn a_burn_moves_its_amount_in_root() {
    let body = Burn {
        asset_id: [0; 32],
        amount: 12_345,
    };
    assert_eq!(BurnRule::root_moved(&body).unwrap(), Amount::new(12_345));
}

fn transfer_of(lines: &[(u8, u128)]) -> Transfer {
    Transfer {
        asset_id: [0; 32],
        lines: lines
            .iter()
            .map(|(recipient, amount)| TransferLine {
                amount: *amount,
                recipient: [*recipient; 32],
            })
            .collect(),
    }
}

#[test]
fn a_transfer_moves_the_checked_sum_of_its_lines() {
    let body = transfer_of(&[(1, 100), (1, 50), (2, 7)]);
    assert_eq!(TransferRule::root_moved(&body).unwrap(), Amount::new(157));
    let body = transfer_of(&[(1, u128::MAX - 1), (2, 1)]);
    assert_eq!(TransferRule::root_moved(&body).unwrap(), Amount::MAX);
    let body = transfer_of(&[(1, u128::MAX), (2, 1)]);
    let error = TransferRule::root_moved(&body).unwrap_err();
    assert_eq!(error.code(), Some("amount_overflow"));
}

#[test]
fn a_transfer_has_no_rule_before_the_balance_rule() {
    let chain = Chain::new();
    let alice = Actor::new();
    let transaction = burn_of(&chain, &alice, BURN_MINIMUM);
    let env = chain.env(2, &transaction);
    // Any recipient is valid, the zero address and the sender included.
    let body = Transfer {
        asset_id: [0; 32],
        lines: vec![
            TransferLine {
                amount: 1,
                recipient: [0; 32],
            },
            TransferLine {
                amount: 1,
                recipient: *alice.address.as_bytes(),
            },
        ],
    };
    TransferRule::check(&env, &Ledger::new(), &body).unwrap();
}

fn issuance(lines: &[(u8, u128)]) -> GenesisIssue {
    GenesisIssue::root(
        lines
            .iter()
            .map(|(recipient, amount)| IssueLine {
                recipient: [*recipient; 32],
                amount: *amount,
            })
            .collect(),
    )
}

#[test]
fn an_issuance_is_judged_at_height_1_only() {
    let chain = Chain::new();
    let alice = Actor::new();
    let transaction = burn_of(&chain, &alice, BURN_MINIMUM);
    let body = issuance(&[(1, 5)]);
    for (height, want) in [
        (1, None),
        (2, Some("genesis_only")),
        (1_000, Some("genesis_only")),
    ] {
        let env = chain.env(height, &transaction);
        let result = GenesisIssueRule::check(&env, &Ledger::new(), &body);
        assert_eq!(result.err().and_then(|e| e.code()), want, "height {height}");
    }
}

#[test]
fn the_total_of_a_record_is_a_checked_sum() {
    assert_eq!(
        issued_total(&issuance(&[(1, 10), (2, 20), (3, 30)])).unwrap(),
        Amount::new(60)
    );
    let error = issued_total(&issuance(&[(1, u128::MAX), (2, 1)])).unwrap_err();
    assert_eq!(error.code(), Some("amount_overflow"));
}

fn code_of(result: Result<(), TxError>) -> Option<&'static str> {
    result.err().and_then(|e| e.code())
}

#[test]
fn a_transfer_debits_the_sender_and_credits_each_line_in_order() {
    let chain = Chain::new();
    let (alice, bob, carol) = (Actor::new(), Actor::new(), Actor::new());
    let mut ledger = Ledger::new();
    ledger
        .record_issued(AssetId::ROOT, Amount::new(1_000))
        .unwrap();
    ledger
        .credit(alice.address, AssetId::ROOT, Amount::new(1_000))
        .unwrap();

    let builder = chain.builder(alice.address, 1);
    // A recipient twice, the sender among the recipients, and a recipient never seen.
    let unsigned = builder
        .transfer(&[
            (bob.address, Amount::new(100)),
            (bob.address, Amount::new(50)),
            (alice.address, Amount::new(10)),
            (carol.address, Amount::new(5)),
        ])
        .unwrap();
    let transaction = builder.sign(&unsigned, &[alice.member(0)]).unwrap();
    let Operation::Transfer(body) = &transaction.unsigned().operation else {
        panic!("not a transfer")
    };
    run::<TransferRule>(&chain.env(2, &transaction), &mut ledger, body).unwrap();

    let balance = |who: &Actor| {
        ledger
            .account(&who.address)
            .map_or(Amount::ZERO, |a| a.balance(AssetId::ROOT))
    };
    assert_eq!(balance(&alice), Amount::new(845));
    assert_eq!(balance(&bob), Amount::new(150));
    assert_eq!(balance(&carol), Amount::new(5));
    // Money moved, none was made: the hosted counter still equals the issued one.
    let root = ledger.supply().get(&AssetId::ROOT).unwrap();
    assert_eq!(root.hosted, Amount::new(1_000));
    assert_eq!(root.issued, Amount::new(1_000));
}

#[test]
fn a_transfer_past_the_balance_is_refused_by_the_ledger() {
    let chain = Chain::new();
    let (alice, bob) = (Actor::new(), Actor::new());
    let mut ledger = Ledger::new();
    ledger
        .record_issued(AssetId::ROOT, Amount::new(10))
        .unwrap();
    ledger
        .credit(alice.address, AssetId::ROOT, Amount::new(10))
        .unwrap();
    let builder = chain.builder(alice.address, 1);
    let unsigned = builder.transfer(&[(bob.address, Amount::new(11))]).unwrap();
    let transaction = builder.sign(&unsigned, &[alice.member(0)]).unwrap();
    let Operation::Transfer(body) = &transaction.unsigned().operation else {
        panic!("not a transfer")
    };
    let env = chain.env(2, &transaction);
    assert_eq!(
        code_of(TransferRule::effects(&env, &mut ledger, body)),
        Some("insufficient_balance")
    );
}

#[test]
fn a_burn_debits_the_sender_and_counts_the_amount_as_burned() {
    let chain = Chain::new();
    let alice = Actor::new();
    let mut ledger = Ledger::new();
    let funds = 10 * BURN_MINIMUM;
    ledger
        .record_issued(AssetId::ROOT, Amount::new(funds))
        .unwrap();
    ledger
        .credit(alice.address, AssetId::ROOT, Amount::new(funds))
        .unwrap();

    let builder = chain.builder(alice.address, 1);
    let unsigned = builder.burn(Amount::new(3 * BURN_MINIMUM)).unwrap();
    let transaction = builder.sign(&unsigned, &[alice.member(0)]).unwrap();
    let Operation::Burn(body) = &transaction.unsigned().operation else {
        panic!("not a burn")
    };
    run::<BurnRule>(&chain.env(2, &transaction), &mut ledger, body).unwrap();

    let account = ledger.account(&alice.address).unwrap();
    assert_eq!(
        account.balance(AssetId::ROOT),
        Amount::new(7 * BURN_MINIMUM)
    );
    let root = ledger.supply().get(&AssetId::ROOT).unwrap();
    assert_eq!(root.burned, Amount::new(3 * BURN_MINIMUM));
    // hosted = issued - burned, the identity the conservation rule keeps.
    assert_eq!(root.hosted, Amount::new(7 * BURN_MINIMUM));

    // The whole balance can go.
    let builder = chain.builder(alice.address, 2);
    let unsigned = builder.burn(Amount::new(7 * BURN_MINIMUM)).unwrap();
    let transaction = builder.sign(&unsigned, &[alice.member(0)]).unwrap();
    let Operation::Burn(body) = &transaction.unsigned().operation else {
        panic!("not a burn")
    };
    run::<BurnRule>(&chain.env(3, &transaction), &mut ledger, body).unwrap();
    assert_eq!(
        ledger.supply().get(&AssetId::ROOT).unwrap().hosted,
        Amount::ZERO
    );
}

#[test]
fn an_issuance_credits_the_recipients_and_grows_issued() {
    let chain = Chain::new();
    let recipients: Vec<Actor> = (0..3).map(|_| Actor::new()).collect();
    let lines: Vec<(Address, Amount)> = recipients
        .iter()
        .zip([40u128, 35, 25])
        .map(|(who, amount)| (who.address, Amount::new(amount)))
        .collect();
    let unsigned = genesis_issue(&lines, &chain.rules).unwrap();
    let transaction = assemble_genesis(&unsigned, &chain.rules).unwrap();
    let Operation::GenesisIssue(body) = &transaction.unsigned().operation else {
        panic!("not an issuance")
    };
    let mut ledger = Ledger::new();
    let env = chain.env(1, &transaction);
    GenesisIssueRule::check(&env, &ledger, body).unwrap();
    GenesisIssueRule::effects(&env, &mut ledger, body).unwrap();

    for (who, amount) in &lines {
        assert_eq!(ledger.account(who).unwrap().balance(AssetId::ROOT), *amount);
        // The recipient is only credited: no nonce, no key.
        assert_eq!(ledger.account(who).unwrap().nonce(), 0);
    }
    let root = ledger.supply().get(&AssetId::ROOT).unwrap();
    assert_eq!(
        (root.issued, root.hosted, root.burned),
        (Amount::new(100), Amount::new(100), Amount::ZERO)
    );
    // The zero address is the sender of the record and has no account.
    assert!(ledger.account(&Address::ZERO).is_none());
}
