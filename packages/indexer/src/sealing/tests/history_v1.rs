//! Replay the same transactions against both storage layouts.
#[path = "../../../../api/tests/support_b/vectors.rs"]
mod vectors;

use super::{BlockSpec, Fixture, Pair, pair_for};
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_primitives::hex;
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn pinned_pair(name: &str, legacy: bool) -> Pair {
    let input = vectors::input("indexer.json");
    let producer = hex::decode_array(input["producer"].as_str().unwrap()).unwrap();
    let decode = |text: &Value| {
        let bytes = hex::decode(text.as_str().unwrap()).unwrap();
        Transaction::decode(&bytes, &TxRules::default()).unwrap()
    };
    let genesis = BlockSpec::new(1, producer, vec![decode(&input["genesis"])]);
    let rows = input["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .map(decode)
        .collect();
    let mut pair = pair_for(name, legacy, genesis, BlockSpec::new(2, producer, rows));
    pair.fixture.context.software_version = vectors::VERSION.into();
    // Supply the indexed tally read by the routes. The relay fixtures also cover absent finality.
    pair.fixture
        .index
        .connection()
        .execute(
            "INSERT INTO finality_heights (height, finalized) VALUES (2, 2)",
            [],
        )
        .unwrap();
    pair
}

fn ask(fixture: &Fixture, path: &str, fields: Value, status: u16) -> Value {
    let reply = fixture.ask(path, fields);
    assert_eq!(reply.status, status, "{path}: {}", reply.body);
    reply.body
}

fn responses(name: &str, legacy: bool) -> BTreeMap<&'static str, Value> {
    let mut pair = pinned_pair(name, legacy);
    let f = &pair.fixture;
    let block = json!({"block_identifier":{"index":2}, "include_raw":true, "history_version":1});
    let page = json!({"min_block":2, "history_version":1});
    let options = ask(f, "/network/options", json!({}), 200);
    assert_eq!(options["history_versions"], json!([1]));
    let full = ask(f, "/block", block.clone(), 200);
    let before = ask(f, "/search/transactions", page.clone(), 200);
    pair.advance();
    let lag = ask(f, "/indexer/status", json!({}), 200);
    assert_eq!(lag["sealing"]["lag"], 1);
    let mixed = ask(f, "/block", block.clone(), 200);
    let rows = &mixed["block"]["transactions"];
    assert_eq!(rows[2], full["block"]["transactions"][2]);
    assert_eq!(rows[2]["metadata"]["witness_status"], "full");
    let lookup = json!({
        "block_identifier":mixed["block"]["block_identifier"],
        "transaction_identifier":rows[1]["transaction_identifier"],
        "include_raw":true, "history_version":1
    });
    let single = ask(f, "/block/transaction", lookup, 200);
    assert_eq!(single["transaction"], rows[1]);
    let metadata = &single["transaction"]["metadata"];
    assert_eq!(metadata["witness_status"], "sealed");
    for field in ["raw", "size", "witness", "carried_key"] {
        assert!(metadata.get(field).is_none(), "{field}");
    }
    let required = ask(f, "/search/transactions", json!({"min_block":2}), 400);
    assert_eq!(required["details"]["refusal"], "history_version_required");
    assert!(required.get("transactions").is_none());
    let all = ask(f, "/search/transactions", page.clone(), 200);
    let sealed = ask(
        f,
        "/search/transactions",
        json!({
            "transaction_identifier":rows[0]["transaction_identifier"], "history_version":1
        }),
        200,
    );
    assert_eq!(sealed["transactions"][0]["transaction"], rows[0]);
    assert_eq!(rows[0]["metadata"]["finalized"], true);
    assert!(
        pair.candidate()
            .commit(&mut pair.fixture.index.connection)
            .unwrap()
    );
    let f = &pair.fixture;
    assert_eq!(ask(f, "/block", block, 200), mixed);
    assert_eq!(ask(f, "/search/transactions", page, 200), all);
    let status = ask(f, "/indexer/status", json!({}), 200);
    assert_eq!(status["sealing"]["lag"], 0);
    assert!(pair.fixture.index.begin_rebuild(true).unwrap());
    let unavailable = ask(&pair.fixture, "/indexer/status", json!({}), 503);
    BTreeMap::from([
        ("options.history.indexer", options),
        ("block.mixed-full", full),
        ("block.mixed", mixed),
        ("block-transaction.sealed-unknown-size", single),
        ("search.full-negotiated", before),
        ("search.mixed", all),
        ("search.sealed", sealed),
        ("error-search-history-version-required", required),
        ("error-indexer-unavailable", unavailable),
        ("indexer-status.lag", lag),
        ("indexer-status.sealing", status),
    ])
}

#[test]
fn history_v1_vectors() {
    let mut off = Fixture::new("vectors-off");
    off.context.software_version = vectors::VERSION.into();
    let options = ask(&off, "/network/options", json!({}), 200);
    assert!(options.get("history_versions").is_none());
    vectors::check("options.unconfigured.indexer", &options);
    let unknown = ask(
        &off,
        "/search/transactions",
        json!({"history_version":1}),
        400,
    );
    assert_eq!(unknown["details"]["refusal"], "unknown_field");
    vectors::check("error-search-unknown-field", &unknown);
    let split = responses("vectors-split", false);
    assert_eq!(split, responses("vectors-inline", true));
    for (name, body) in split {
        vectors::check(name, &body);
    }
}
