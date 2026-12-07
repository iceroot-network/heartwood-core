//! `/block` and `/block/transaction` of the indexer (`api.md` sections 4.6 and 4.7), compared with
//! the examples of the specification, and the operation bound of `/block` on a block of real
//! signed transfers.

mod example;
mod support;

use example::*;
use serde_json::{Value, json};
use support::*;

use heartwood_primitives::{Address, Amount};

// ---- /block, /block/transaction ------------------------------------------------------------------

#[test]
fn the_blocks_are_the_examples() {
    let chain = example_chain("blocks", false);
    let genesis = example("### 4.6 ", 0);
    let second = example("### 4.6 ", 1);
    assert_same(
        answered(&chain.ask("/block", json!({ "block_identifier": { "index": 1 } }))),
        &genesis,
    );
    assert_same(
        answered(&chain.ask("/block", json!({ "block_identifier": { "index": 2 } }))),
        &second,
    );
    // By hash, by both, and the tip with an empty identifier.
    let hash = second["block"]["block_identifier"]["hash"].clone();
    assert_same(
        answered(&chain.ask("/block", json!({ "block_identifier": { "hash": hash } }))),
        &second,
    );
    assert_same(
        answered(&chain.ask(
            "/block",
            json!({ "block_identifier": { "index": 2, "hash": hash } }),
        )),
        &second,
    );
    assert_same(
        answered(&chain.ask("/block", json!({ "block_identifier": {} }))),
        &second,
    );
}

#[test]
fn a_block_with_include_raw_carries_the_bytes_of_its_transactions() {
    let chain = example_chain("blocks-raw", false);
    let plain = chain.ask("/block", json!({ "block_identifier": { "index": 1 } }));
    let raw = chain.ask(
        "/block",
        json!({ "block_identifier": { "index": 1 }, "include_raw": true }),
    );
    let mut expected = answered(&plain).clone();
    let mut bytes = hex_bytes(&fenced(&spec_text(), "### 4.6 ", "text", 0));
    bytes.push(0);
    expected["block"]["transactions"][0]["metadata"]["raw"] =
        json!(heartwood_primitives::hex::encode(&bytes));
    assert_same(answered(&raw), &expected);
    // The block-level transaction has no bytes and no `raw`.
    let raw = chain.ask(
        "/block",
        json!({ "block_identifier": { "index": 2 }, "include_raw": true }),
    );
    assert_same(answered(&raw), &example("### 4.6 ", 1));
}

#[test]
fn a_block_the_indexer_has_not_reached_or_that_does_not_exist_is_refused() {
    let chain = example_chain("blocks-errors", false);
    let second_hash = example("### 4.6 ", 1)["block"]["block_identifier"]["hash"].clone();
    let ask = |identifier: Value| chain.ask("/block", json!({ "block_identifier": identifier }));
    // Above the indexed tip: the indexer has not reached it (retriable).
    let behind = ask(json!({ "index": 3 }));
    refused(&behind, 503, "indexer_behind");
    assert_eq!(behind.body["retriable"], true);
    refused(&ask(json!({ "index": 0 })), 404, "block_not_found");
    refused(
        &ask(json!({ "hash": "ab".repeat(32) })),
        404,
        "block_not_found",
    );
    // Index and hash that name different blocks.
    refused(
        &ask(json!({ "index": 1, "hash": second_hash })),
        400,
        "block_identifier_conflict",
    );
    refused(
        &ask(json!({ "index": 1, "hash": "ab".repeat(32) })),
        400,
        "block_identifier_conflict",
    );
    // An index the indexer has not reached is `indexer_behind` whatever the hash names.
    refused(
        &ask(json!({ "index": 5, "hash": second_hash })),
        503,
        "indexer_behind",
    );
    // The block identifier is required, and a hash is lowercase hexadecimal of 64 digits.
    refused_with(
        &chain.ask("/block", json!({})),
        400,
        "invalid_request",
        "missing_field",
    );
    refused_with(
        &ask(json!({ "hash": "AB".repeat(32) })),
        400,
        "invalid_request",
        "bad_hex",
    );
    refused_with(
        &ask(json!({ "hash": "ab" })),
        400,
        "invalid_request",
        "bad_length",
    );
}

#[test]
fn a_transaction_of_a_block_is_the_example() {
    let chain = example_chain("transaction", false);
    let request = example("### 4.7 ", 0);
    let reply = chain.call("/block/transaction", &request);
    let expected =
        json!({ "transaction": example("### 4.6 ", 0)["block"]["transactions"][0].clone() });
    assert_same(answered(&reply), &expected);
    // The block-level transaction is read by giving the block's own hash.
    let second = example("### 4.6 ", 1);
    let hash = second["block"]["block_identifier"]["hash"].clone();
    let reply = chain.ask(
        "/block/transaction",
        json!({
            "block_identifier": { "index": 2, "hash": hash },
            "transaction_identifier": { "hash": hash },
        }),
    );
    assert_same(
        answered(&reply),
        &json!({ "transaction": second["block"]["transactions"][0].clone() }),
    );
}

#[test]
fn a_transaction_the_block_does_not_hold_or_a_block_not_reached_is_refused() {
    let chain = example_chain("transaction-errors", false);
    let first = example("### 4.7 ", 0);
    let second_hash = example("### 4.6 ", 1)["block"]["block_identifier"]["hash"].clone();
    // The issuance is in block 1, not in block 2.
    let elsewhere = chain.ask(
        "/block/transaction",
        json!({
            "block_identifier": { "index": 2, "hash": second_hash },
            "transaction_identifier": first["transaction_identifier"],
        }),
    );
    refused(&elsewhere, 404, "transaction_not_found");
    let behind = chain.ask(
        "/block/transaction",
        json!({
            "block_identifier": { "index": 3, "hash": "ab".repeat(32) },
            "transaction_identifier": first["transaction_identifier"],
        }),
    );
    refused(&behind, 503, "indexer_behind");
    // An index above the indexed tip is not reached, whatever the hash names.
    let behind = chain.ask(
        "/block/transaction",
        json!({
            "block_identifier": { "index": 5, "hash": second_hash },
            "transaction_identifier": first["transaction_identifier"],
        }),
    );
    refused(&behind, 503, "indexer_behind");
    // A hash at another height than the index is no block of the chain.
    let wrong = chain.ask(
        "/block/transaction",
        json!({
            "block_identifier": { "index": 1, "hash": second_hash },
            "transaction_identifier": first["transaction_identifier"],
        }),
    );
    refused(&wrong, 404, "block_not_found");
    // Both parts of the block identifier and the transaction identifier are required.
    refused_with(
        &chain.ask(
            "/block/transaction",
            json!({ "block_identifier": { "index": 1 }, "transaction_identifier": first["transaction_identifier"] }),
        ),
        400,
        "invalid_request",
        "missing_field",
    );
    refused_with(
        &chain.ask(
            "/block/transaction",
            json!({ "block_identifier": first["block_identifier"] }),
        ),
        400,
        "invalid_request",
        "missing_field",
    );
}

#[test]
fn a_block_over_the_operation_bound_names_the_transactions_left_out() {
    let mut fixture = Fixture::new("bound");
    let (alice, bob, producer) = (actor(), actor(), actor());
    let val = *producer.address.as_bytes();
    fixture.push(&BlockSpec::new(
        1,
        val,
        vec![genesis_transaction(&[(&alice, 1_000_000_000_000)])],
    ));
    // Eleven transfers of 100 outputs: 201 operations each (the fee, a debit and a credit per
    // output), 2,211 in all.
    let outputs: Vec<(Address, Amount)> = (0..100).map(|_| (bob.address, Amount::new(1))).collect();
    let transactions: Vec<_> = (1..=11)
        .map(|nonce| {
            sign(&alice, &alice.secret, nonce, 10, "", |b| {
                b.transfer(&outputs).expect("a transfer")
            })
        })
        .collect();
    let ids: Vec<String> = transactions.iter().map(|t| hex(&t.id().0)).collect();
    fixture.push(&BlockSpec::new(2, val, transactions));
    let reply = fixture.ask("/block", json!({ "block_identifier": { "index": 2 } }));
    let body = answered(&reply);
    // Nine transactions fit (1,809 operations); the tenth would make 2,010.
    let shown: Vec<String> = body["block"]["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            t["transaction_identifier"]["hash"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(shown, ids[..9].to_vec());
    let left: Vec<String> = body["other_transactions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["hash"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(left, ids[9..].to_vec());
    // The ones left out are read with /block/transaction, in order.
    let block_hash = body["block"]["block_identifier"]["hash"].clone();
    for id in &ids[9..] {
        let one = fixture.ask(
            "/block/transaction",
            json!({ "block_identifier": { "index": 2, "hash": block_hash }, "transaction_identifier": { "hash": id } }),
        );
        assert_eq!(
            answered(&one)["transaction"]["transaction_identifier"]["hash"],
            *id
        );
    }
}
