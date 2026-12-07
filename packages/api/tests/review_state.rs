//! Ordinary tests added by the independent review of the state routes: they pin what the routes
//! do today at points where the specification's example and the code can differ.
//!
//! The chain: 3 seats, genesis and two empty blocks, so the tip (height 3) is the last block of
//! round 1.

mod common;

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use common::served::{NETWORK, Served};
use heartwood_api::ApiConfig;
use heartwood_api::server::router;
use serde_json::{Value, json};
use tower::ServiceExt;

async fn call(served: &Arc<Served>, path: &str, mut body: Value) -> (StatusCode, Value) {
    body["network_identifier"] = json!({ "blockchain": "iceroot", "network": NETWORK });
    let app = router(served.context(ApiConfig::new(([127, 0, 0, 1], 0).into())));
    let request = Request::builder()
        .method("POST")
        .uri(format!("/api{path}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("a request");
    let response = app.oneshot(request).await.expect("an answer");
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, usize::MAX).await.expect("a body");
    (
        parts.status,
        serde_json::from_slice(&bytes).expect("a JSON answer"),
    )
}

fn at_the_end_of_round_one() -> Arc<Served> {
    let mut served = Served::genesis(3, 4);
    served.add_block(&[]);
    served.add_block(&[]);
    Arc::new(served)
}

/// At the last block of a round the state has already started the next round. `/round/validators`
/// answers that round (the one the next block belongs to, no block produced yet) while
/// `/network/status` answers the round of the tip block. This test records both answers; the
/// specification's example for `/round/validators` shows the round of the tip block.
#[tokio::test]
async fn at_the_last_block_of_a_round_the_two_routes_name_different_rounds() {
    let served = at_the_end_of_round_one();
    let (status, chain) = call(&served, "/network/status", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{chain}");
    assert_eq!(chain["current_block_identifier"]["index"], 3);
    assert_eq!(chain["metadata"]["round"], 1, "{chain}");

    let (status, round) = call(&served, "/round/validators", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{round}");
    assert_eq!(round["block_identifier"]["index"], 3);
    assert_eq!(round["round"], 2, "{round}");
    assert_eq!(round["first_height"], 4, "{round}");
    let produced: u64 = round["validators"]
        .as_array()
        .expect("validators")
        .iter()
        .map(|v| v["blocks_produced"].as_u64().unwrap_or(u64::MAX))
        .sum();
    assert_eq!(produced, 0, "{round}");
}

/// A validator list asked for the statuses in a different order, or with a status twice, is the
/// same list (the filter is a set).
#[tokio::test]
async fn the_status_filter_is_a_set() {
    let served = at_the_end_of_round_one();
    let (_, once) = call(&served, "/validator/list", json!({ "status": ["active"] })).await;
    let (_, twice) = call(
        &served,
        "/validator/list",
        json!({ "status": ["active", "active"] }),
    )
    .await;
    assert_eq!(once, twice);
    assert_eq!(once["total_count"], 3);
}
