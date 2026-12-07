//! `/account/balance` and `/account/all-balances` of the indexer (`api.md` sections 4.10 and 4.11,
//! `indexer.md` section 1), compared with the examples of the specification, and the history of a
//! balance and a nonce on a chain of real signed transfers.

mod example;
mod support;

use example::*;
use serde_json::{Value, json};
use support::*;

use heartwood_primitives::{Address, Amount, Hrp};

// ---- /account/balance, /account/all-balances -----------------------------------------------------

fn root_currency() -> Value {
    example("### 4.10 ", 0)["balances"][0]["currency"].clone()
}

#[test]
fn the_balance_is_the_example() {
    let chain = example_chain("balance", false);
    let expected = example("### 4.10 ", 0);
    let reply = chain.ask(
        "/account/balance",
        json!({ "account_identifier": { "address": ALICE } }),
    );
    assert_same(answered(&reply), &expected);
    // The upper-case form of the address names the same account.
    let reply = chain.ask(
        "/account/balance",
        json!({ "account_identifier": { "address": ALICE.to_uppercase() } }),
    );
    assert_same(answered(&reply), &expected);
}

#[test]
fn the_balance_at_a_block_is_the_sum_of_the_account_s_operations_up_to_it() {
    let chain = example_chain("balance-history", false);
    let producer = example("### 4.6 ", 1)["block"]["metadata"]["producer"].clone();
    let ask = |address: &Value, block: Value| {
        chain.ask(
            "/account/balance",
            json!({ "account_identifier": { "address": address }, "block_identifier": block }),
        )
    };
    // The producer was credited by block 2 only: nothing at block 1, the payout at block 2.
    let before = ask(&producer, json!({ "index": 1 }));
    let body = answered(&before);
    assert_eq!(body["balances"][0]["value"], "0");
    assert_eq!(body["metadata"], json!({ "nonce": "0", "exists": false }));
    assert_eq!(body["block_identifier"]["index"], 1);
    assert_eq!(body["timestamp"], 1_767_225_600_000_u64);
    let after = ask(&producer, json!({ "index": 2 }));
    let body = answered(&after);
    assert_eq!(body["balances"][0]["value"], "1710000000000000000");
    assert_eq!(body["metadata"], json!({ "nonce": "0", "exists": true }));
    // Alice's balance is the same at both blocks, and the stamp is the block's.
    let alice = json!(ALICE);
    let at_one = ask(&alice, json!({ "index": 1 }));
    let at_two = ask(&alice, json!({}));
    assert_eq!(answered(&at_one)["balances"], answered(&at_two)["balances"]);
    assert_eq!(answered(&at_one)["block_identifier"]["index"], 1);
    assert_eq!(answered(&at_two)["block_identifier"]["index"], 2);
}

#[test]
fn an_account_never_credited_does_not_exist() {
    let chain = example_chain("balance-absent", false);
    let nobody = Address::from_bytes([9; 32]).to_text(Hrp::Tice);
    let reply = chain.ask(
        "/account/balance",
        json!({ "account_identifier": { "address": nobody } }),
    );
    let body = answered(&reply);
    assert_eq!(
        body["balances"],
        json!([{ "value": "0", "currency": root_currency() }])
    );
    assert_eq!(body["metadata"], json!({ "nonce": "0", "exists": false }));
}

#[test]
fn currencies_name_the_balances_in_request_order() {
    let chain = example_chain("balance-currencies", false);
    let reply = chain.ask(
        "/account/balance",
        json!({ "account_identifier": { "address": BOB }, "currencies": [root_currency(), root_currency()] }),
    );
    let body = answered(&reply);
    let amount = json!({ "value": "40000000000000000000000000", "currency": root_currency() });
    assert_eq!(body["balances"], json!([amount, amount]));
}

#[test]
fn a_balance_request_the_indexer_cannot_answer_is_refused() {
    let chain = example_chain("balance-errors", false);
    let ask = |extra: Value| {
        let mut body = json!({ "account_identifier": { "address": ALICE } });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        chain.ask("/account/balance", body)
    };
    let behind = ask(json!({ "block_identifier": { "index": 3 } }));
    refused(&behind, 503, "indexer_behind");
    assert_eq!(behind.body["retriable"], true);
    refused(
        &ask(json!({ "block_identifier": { "index": 0 } })),
        404,
        "block_not_found",
    );
    let other =
        json!({ "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": "11".repeat(32) } });
    refused(
        &ask(json!({ "currencies": [other] })),
        400,
        "currency_unknown",
    );
    let wrong =
        json!({ "symbol": "ROOT", "decimals": 6, "metadata": { "asset_id": "00".repeat(32) } });
    refused(
        &ask(json!({ "currencies": [wrong] })),
        400,
        "currency_mismatch",
    );
    let renamed =
        json!({ "symbol": "TOKEN", "decimals": 18, "metadata": { "asset_id": "00".repeat(32) } });
    refused(
        &ask(json!({ "currencies": [renamed] })),
        400,
        "currency_mismatch",
    );
    let sub = chain.ask(
        "/account/balance",
        json!({ "account_identifier": { "address": ALICE, "sub_account": { "address": "x" } } }),
    );
    refused(&sub, 400, "sub_account_unknown");
    refused_with(
        &chain.ask("/account/balance", json!({})),
        400,
        "invalid_request",
        "missing_field",
    );
    let elsewhere = Address::from_bytes([1; 32]).to_text(Hrp::Ice);
    refused_with(
        &chain.ask(
            "/account/balance",
            json!({ "account_identifier": { "address": elsewhere } }),
        ),
        400,
        "invalid_request",
        "wrong_network",
    );
    // The block above the tip is judged before the currency.
    refused(
        &ask(json!({ "block_identifier": { "index": 3 }, "currencies": [other] })),
        503,
        "indexer_behind",
    );
}

#[test]
fn all_balances_are_the_example() {
    let chain = example_chain("all-balances", false);
    let mut expected = example("### 4.11 ", 0);
    // The model of `api.md` section 2 gives every entry a `metadata` object; the example leaves
    // it out and the relay writes an empty one.
    expected["account_balances"][0]["metadata"] = json!({});
    let reply = chain.ask(
        "/account/all-balances",
        json!({ "account_identifier": { "address": BOB } }),
    );
    assert_same(answered(&reply), &expected);
    // Any block up to the tip, none above.
    let reply = chain.ask(
        "/account/all-balances",
        json!({ "account_identifier": { "address": BOB }, "block_identifier": { "index": 1 } }),
    );
    assert_eq!(answered(&reply)["block_identifier"]["index"], 1);
    let behind = chain.ask(
        "/account/all-balances",
        json!({ "account_identifier": { "address": BOB }, "block_identifier": { "index": 9 } }),
    );
    refused(&behind, 503, "indexer_behind");
}

#[test]
fn the_nonce_and_the_balance_follow_the_transactions_the_account_sent() {
    let mut fixture = Fixture::new("nonce");
    let (alice, bob, producer) = (actor(), actor(), actor());
    let val = *producer.address.as_bytes();
    fixture.push(&BlockSpec::new(
        1,
        val,
        vec![genesis_transaction(&[
            (&alice, 1_000_000_000),
            (&bob, 1_000),
        ])],
    ));
    let pay = sign(&alice, &alice.secret, 1, 10, "", |b| {
        b.transfer(&[(bob.address, Amount::new(7))])
            .expect("a transfer")
    });
    let again = sign(&alice, &alice.secret, 2, 10, "", |b| {
        b.transfer(&[(bob.address, Amount::new(5))])
            .expect("a transfer")
    });
    fixture.push(&BlockSpec::new(2, val, vec![pay]));
    fixture.push(&BlockSpec::new(3, val, vec![again]));
    let ask = |who: &Actor, block: u64| {
        fixture.ask(
            "/account/balance",
            json!({ "account_identifier": { "address": text(&who.address) }, "block_identifier": { "index": block } }),
        )
    };
    let nonce_at = |who: &Actor, block: u64| answered(&ask(who, block))["metadata"].clone();
    let value_at =
        |who: &Actor, block: u64| answered(&ask(who, block))["balances"][0]["value"].clone();
    // The nonce is the number of transactions sent up to the block.
    assert_eq!(nonce_at(&alice, 1), json!({ "nonce": "0", "exists": true }));
    assert_eq!(nonce_at(&alice, 2), json!({ "nonce": "1", "exists": true }));
    assert_eq!(nonce_at(&alice, 3), json!({ "nonce": "2", "exists": true }));
    assert_eq!(nonce_at(&bob, 3), json!({ "nonce": "0", "exists": true }));
    // Balances: the transfer and its fee debit the sender; the recipient gains the amount.
    assert_eq!(value_at(&alice, 1), json!("1000000000"));
    assert_eq!(value_at(&alice, 2), json!("999999983"));
    assert_eq!(value_at(&alice, 3), json!("999999968"));
    assert_eq!(value_at(&bob, 1), json!("1000"));
    assert_eq!(value_at(&bob, 2), json!("1007"));
    assert_eq!(value_at(&bob, 3), json!("1012"));
}

#[test]
fn a_credit_of_nothing_does_not_make_an_account_exist() {
    let mut fixture = Fixture::new("zero-credit");
    let (alice, producer, nobody) = (actor(), actor(), actor());
    let val = *producer.address.as_bytes();
    fixture.push(&BlockSpec::new(
        1,
        val,
        vec![genesis_transaction(&[(&alice, 100)])],
    ));
    // A donation too small to pay anything leaves an operation of zero, and a balance row of zero.
    let mut spec = BlockSpec::new(2, val, Vec::new());
    spec.donations = vec![(*nobody.address.as_bytes(), 0)];
    spec.payout = 10;
    fixture.push(&spec);
    // The premise: the index does hold a row of zero for the account.
    let connection = rusqlite::Connection::open(&fixture.path).expect("the index file");
    let rows: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM balances WHERE address = ?1 AND balance = ?2",
            rusqlite::params![
                nobody.address.as_bytes().as_slice(),
                0_u128.to_be_bytes().as_slice()
            ],
            |row| row.get(0),
        )
        .expect("a count");
    assert_eq!(rows, 1, "the premise of the test: a balance row of zero");
    let reply = fixture.ask(
        "/account/balance",
        json!({ "account_identifier": { "address": text(&nobody.address) } }),
    );
    let body = answered(&reply);
    assert_eq!(body["balances"][0]["value"], "0");
    assert_eq!(body["metadata"], json!({ "nonce": "0", "exists": false }));
    let reply = fixture.ask(
        "/account/balance",
        json!({ "account_identifier": { "address": text(&producer.address) } }),
    );
    assert_eq!(answered(&reply)["metadata"]["exists"], true);
}

#[test]
fn an_account_that_spent_everything_still_exists_through_its_nonce() {
    let mut fixture = Fixture::new("spent-all");
    let (alice, bob, producer) = (actor(), actor(), actor());
    let val = *producer.address.as_bytes();
    fixture.push(&BlockSpec::new(
        1,
        val,
        vec![genesis_transaction(&[(&alice, 1_000)])],
    ));
    // Alice sends everything but the fee of 10: her balance is zero and her nonce is 1.
    let spend = sign(&alice, &alice.secret, 1, 10, "", |b| {
        b.transfer(&[(bob.address, Amount::new(990))])
            .expect("a transfer")
    });
    fixture.push(&BlockSpec::new(2, val, vec![spend]));
    let ask = |block: u64| {
        fixture.ask(
            "/account/balance",
            json!({ "account_identifier": { "address": text(&alice.address) }, "block_identifier": { "index": block } }),
        )
    };
    let after = ask(2);
    let body = answered(&after);
    assert_eq!(body["balances"][0]["value"], "0");
    assert_eq!(body["metadata"], json!({ "nonce": "1", "exists": true }));
    // The same account one block earlier held the whole sum.
    assert_eq!(answered(&ask(1))["balances"][0]["value"], "1000");
}
