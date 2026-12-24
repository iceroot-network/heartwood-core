//! `/network/options` and `/network/fees` of the indexer (`api.md` sections 4.3 and 4.5,
//! `indexer.md` section 1), compared with the examples of the specification.

mod example;
mod support;

use example::*;
use serde_json::{Value, json};
use support::Fixture;

// ---- /network/options, /network/fees -------------------------------------------------------------

#[test]
fn the_options_are_the_example_with_the_differences_of_the_indexer() {
    let chain = example_chain("options", false);
    let reply = chain.ask("/network/options", json!({}));
    let mut actual = answered(&reply).clone();
    let mut expected = example("### 4.3 ", 0);
    // The example shows two of the errors and one of the operations: each is in the answer, and
    // the answer holds the whole table and every operation of the registry.
    let errors = actual["allow"]["errors"].as_array().unwrap().clone();
    // The errors are the table of section 3, row by row and in its order.
    let table = spec_error_table();
    assert_eq!(table.len(), 24);
    let listed: Vec<(u64, String, bool)> = errors
        .iter()
        .map(|error| {
            (
                error["code"].as_u64().unwrap(),
                error["message"].as_str().unwrap().to_owned(),
                error["retriable"].as_bool().unwrap(),
            )
        })
        .collect();
    let wanted: Vec<(u64, String, bool)> = table
        .iter()
        .map(|(code, message, _, retriable)| (*code, message.clone(), *retriable))
        .collect();
    assert_eq!(listed, wanted);
    assert_eq!(errors.len(), 24);
    for shown in expected["allow"]["errors"].as_array().unwrap() {
        assert!(errors.contains(shown), "{shown} is not in the answer");
    }
    let operations = actual["metadata"]["operations"].as_array().unwrap().clone();
    assert_eq!(operations.len(), 13);
    for shown in expected["metadata"]["operations"].as_array().unwrap() {
        assert!(operations.contains(shown), "{shown} is not in the answer");
    }
    actual["allow"].as_object_mut().unwrap().remove("errors");
    actual["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("operations");
    expected["allow"].as_object_mut().unwrap().remove("errors");
    expected["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("operations");
    // The table of differences: the history is kept, and the indexer's own version is stated.
    expected["allow"]["historical_balance_lookup"] = json!(true);
    expected["version"]["middleware_version"] = json!("0.2.1");
    assert_same(&actual, &expected);
}

#[test]
fn the_fees_are_the_example_read_at_the_indexed_tip() {
    let chain = example_chain("fees", true);
    let expected = example("### 4.5 ", 0);
    let reply = chain.ask(
        "/network/fees",
        json!({ "estimates": [{ "operation": "TRANSFER", "size": 5426, "signatures": 1 }] }),
    );
    assert_same(answered(&reply), &expected);
    let burn = chain.ask(
        "/network/fees",
        json!({
            "estimates": [{"operation": "BURN", "size": 3428, "signatures": 1}]
        }),
    );
    assert_eq!(answered(&burn)["estimates"][0]["fee_units"], 0);
    assert_eq!(answered(&burn)["estimates"][0]["fee"], "0");
    // Without estimates the answer has none.
    let reply = chain.ask("/network/fees", json!({}));
    let mut without = expected.clone();
    without.as_object_mut().unwrap().remove("estimates");
    assert_same(answered(&reply), &without);
}

#[test]
fn the_fees_refuse_an_estimate_the_rules_do_not_allow() {
    let chain = example_chain("fees-errors", true);
    let ask = |estimate: Value| chain.ask("/network/fees", json!({ "estimates": [estimate] }));
    let claim = |signatures: u8| {
        ask(json!({ "operation": "NAME_CLAIM", "size": 28000, "signatures": signatures }))
    };
    for signatures in [5, 6, 7, 8, 9] {
        let reply = claim(signatures);
        let estimate = &answered(&reply)["estimates"][0];
        assert_eq!(estimate["signatures"], signatures);
        assert!(estimate["fee"].is_string());
    }
    refused_with(&claim(10), 400, "invalid_request", "bad_number");
    refused_with(
        &ask(json!({ "operation": "NOT_AN_OPERATION", "size": 100, "signatures": 1 })),
        400,
        "invalid_request",
        "unknown_type",
    );
    refused_with(
        &ask(json!({ "operation": "TRANSFER", "size": 32_769, "signatures": 1 })),
        400,
        "invalid_request",
        "tx_too_large",
    );
    refused_with(
        &ask(json!({ "operation": "TRANSFER", "size": 100 })),
        400,
        "invalid_request",
        "missing_field",
    );
    let many: Vec<Value> = (0..21)
        .map(|_| json!({ "operation": "TRANSFER", "size": 100, "signatures": 1 }))
        .collect();
    refused_with(
        &chain.ask("/network/fees", json!({ "estimates": many })),
        400,
        "invalid_request",
        "bad_number",
    );
}

#[test]
fn the_options_do_not_need_a_block() {
    // A relay answers `/network/options` before it has applied a block, from the values in force
    // at height 1; so does an index with no block yet.
    let fixture = Fixture::new("options-empty");
    let reply = fixture.ask("/network/options", json!({}));
    let body = answered(&reply);
    assert_eq!(body["allow"]["historical_balance_lookup"], true);
    assert_eq!(body["version"]["api_version"], "2");
}

#[test]
fn the_fees_are_those_of_the_next_block_and_the_configuration_those_of_the_tip() {
    use heartwood_crypto::Milestones;
    use heartwood_primitives::Hrp;
    use std::sync::Arc;

    // The index holds blocks 1 and 2. A second milestone begins at height 3, the block after the
    // indexed tip: it sets another minimum fee. (The options read the same height, but the only header
    // version and transaction format there is is 1, so no legal milestone makes them differ yet.)
    let mut chain = example_chain("next-block", true);
    let configuration = example("### 4.4 ", 0);
    let mut first = configuration["milestone"].clone();
    first["height"] = json!(1);
    first["burn.minimumAmount"] = example("### 4.5 ", 0)["fees"]["burn_minimum"].clone();
    let second = json!({ "height": 3, "dynamicFees.minFee": "62500000000000" });
    chain.context.milestones = Arc::new(
        Milestones::load(
            &json!({ "milestones": [first, second] }).to_string(),
            Hrp::Tice,
        )
        .expect("milestones"),
    );
    let fees = chain.ask("/network/fees", json!({}));
    assert_eq!(answered(&fees)["fees"]["min_fee"], "62500000000000");
    assert_eq!(answered(&fees)["block_identifier"]["index"], 2);
    // The configuration shows the milestone in force at the indexed tip, and announces the next.
    let shown = chain.ask("/network/configuration", json!({}));
    let body = answered(&shown);
    assert_eq!(body["milestone"]["dynamicFees.minFee"], "31250000000000");
    assert_eq!(body["next_milestone"], json!({ "height": 3 }));
}
