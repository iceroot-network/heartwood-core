//! Replay a fixed four-block chain through the relay router with and without history.

mod support_b;
#[path = "support_b/vectors.rs"]
mod vectors;

use axum::body::{Body, to_bytes};
use axum::http::Request;
use heartwood_blockchain::PinnedGenesis;
use heartwood_crypto::blocks::{BuiltBlock, decode_block_head};
use heartwood_primitives::{SigningContext, hex, mldsa::selftest};
use heartwood_transactions::pool_query::tx_rules;
use serde_json::{Value, json};
use std::path::Path;
use support_b::net::{CEREMONY, Limits, Net, milestones, scope};
use support_b::{Served, Setup};
use tower::ServiceExt;

async fn replay(name: &str, through: Option<u32>) -> Served {
    selftest::run().unwrap();
    let input = vectors::input("relay.json");
    let mut blocks = input
        .as_array()
        .unwrap()
        .iter()
        .map(|v| hex::decode(v.as_str().unwrap()).unwrap());
    let bytes = blocks.next().unwrap();
    let head = decode_block_head(&bytes, |version, _| version == 1, true).unwrap();
    let genesis_hash = *head.id.as_bytes();
    let milestones = milestones(1, Limits::default(), 5);
    let net = Net {
        genesis: BuiltBlock {
            id: head.id,
            header: head.header,
            bytes,
        },
        pinned: PinnedGenesis {
            genesis_hash,
            ceremony_id: CEREMONY,
        },
        genesis_scope: scope(SigningContext::Ceremony(CEREMONY), [0; 32]),
        chain_scope: scope(SigningContext::Chain, genesis_hash),
        tx_rules: tx_rules(milestones.at(1)),
        milestones,
        validators: vec![],
        others: vec![],
    };
    let mut setup = Setup::new(0);
    setup.history = through;
    setup.software_version = vectors::VERSION;
    let served = Served::start_with(name, net, setup).await;
    for (height, bytes) in (2..).zip(blocks) {
        served.feed(bytes, height).await;
    }
    served
}

// Keep the original status, headers and raw JSON together, including field order.
async fn unchanged(served: &Served, n: usize, path: &str, fields: Value) -> Value {
    let body = if path == "/network/list" {
        fields
    } else {
        served.body(fields)
    };
    let request = Request::post(format!("/api{path}"))
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let response = served.router.clone().oneshot(request).await.unwrap();
    let mut actual = format!("{} {:?}\n", response.status(), response.headers()).into_bytes();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    actual.extend_from_slice(&bytes);
    let saved = Path::new(vectors::ROOT).join(format!("unchanged-off/api-{n}"));
    assert!(actual == std::fs::read(saved).unwrap(), "api-{n} {path}");
    serde_json::from_slice(&bytes).unwrap()
}

async fn off() {
    let served = replay("vectors-off", None).await;
    unchanged(&served, 0, "/network/list", json!({})).await;
    let options = unchanged(&served, 1, "/network/options", json!({})).await;
    assert!(options.get("history_versions").is_none());
    vectors::check("options.unconfigured.relay", &options);
    unchanged(&served, 2, "/network/status", json!({})).await;
    unchanged(&served, 3, "/mempool", json!({})).await;
    let mut n = 4;
    for height in 1..=4 {
        let body = unchanged(
            &served,
            n,
            "/block",
            json!({
                "block_identifier":{"index":height}, "include_raw":true
            }),
        )
        .await;
        n += 1;
        let block = &body["block"];
        for row in block["transactions"].as_array().unwrap() {
            unchanged(
                &served,
                n,
                "/block/transaction",
                json!({
                    "block_identifier":block["block_identifier"],
                    "transaction_identifier":row["transaction_identifier"], "include_raw":true
                }),
            )
            .await;
            n += 1;
        }
    }
    assert_eq!(n, 16);
    let error = unchanged(
        &served,
        n,
        "/block",
        json!({
            "block_identifier":{"index":2}, "history_version":1
        }),
    )
    .await;
    assert_eq!(error["details"]["refusal"], "unknown_field");
    vectors::check("error-unknown-field", &error);
    served.node.stop().unwrap();
}

async fn ask(served: &Served, path: &str, fields: Value, expected: u16) -> Value {
    let (status, body) = served.ask(path, fields).await;
    assert_eq!(status.as_u16(), expected, "{path}: {body}");
    body
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn history_v1_vectors() {
    off().await;
    let served = replay("vectors-sealed", Some(2)).await;
    let options = ask(&served, "/network/options", json!({}), 200).await;
    assert_eq!(options["history_versions"], json!([1]));
    vectors::check("options.history.relay", &options);
    let error = ask(
        &served,
        "/block",
        json!({"block_identifier":{"index":2}}),
        400,
    )
    .await;
    assert_eq!(error["details"]["refusal"], "history_version_required");
    vectors::check("error-history-version-required", &error);
    let query = json!({"block_identifier":{"index":2}, "history_version":1, "include_raw":true});
    let block = ask(&served, "/block", query.clone(), 200).await;
    vectors::check("block.sealed", &block);
    let row = &block["block"]["transactions"][0];
    let lookup = json!({
        "block_identifier":block["block"]["block_identifier"],
        "transaction_identifier":row["transaction_identifier"],
        "include_raw":true, "history_version":1
    });
    let sealed = ask(&served, "/block/transaction", lookup.clone(), 200).await;
    assert_eq!(sealed["transaction"], *row);
    vectors::check("block-transaction.sealed", &sealed);
    served.node.stop().unwrap();

    // Read the same transaction at the same tip, with the cursor still at genesis.
    let served = replay("vectors-full", Some(1)).await;
    let block = ask(&served, "/block", query, 200).await;
    vectors::check("block.full-negotiated", &block);
    let full = ask(&served, "/block/transaction", lookup, 200).await;
    assert_eq!(full["transaction"], block["block"]["transactions"][0]);
    vectors::check("block-transaction.full-negotiated", &full);
    let mut expected = full;
    let metadata = expected["transaction"]["metadata"].as_object_mut().unwrap();
    assert_eq!(metadata["witness_status"], "full");
    assert!(metadata.remove("raw").is_some());
    assert!(metadata.remove("witness").is_some());
    metadata.insert("witness_status".into(), json!("sealed"));
    assert_eq!(expected, sealed);
    served.node.stop().unwrap();
}
