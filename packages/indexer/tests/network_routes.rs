//! `/network/list`, `/network/configuration` and `/network/status` of the indexer
//! (`indexer.md` section 1): each is asked with the request of `api.md` and its answer is compared,
//! field by field, with the example of the specification (the differences of the indexer's table
//! applied to the expected value). Every request is well formed; the error cases are ordinary
//! requests the indexer refuses (another network, a missing field, an index with no block).

mod example;
mod support;

use example::*;
use serde_json::json;
use support::*;

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use heartwood_indexer::server::{ServerConfig, router};
use serde_json::Value;
use tower::ServiceExt;

// ---- /network/list, /network/configuration, /network/status -------------------------------------

#[test]
fn the_list_is_the_example_and_takes_no_network() {
    let chain = example_chain("list", false);
    let expected = example("### 4.1 ", 0);
    assert_same(
        answered(&chain.call("/network/list", &json!({}))),
        &expected,
    );
    assert_same(
        answered(&chain.call("/network/list", &json!({ "metadata": {} }))),
        &expected,
    );
    // The request names no network: a request that does is a request with a field the route does
    // not list, and metadata is an object.
    refused_with(
        &chain.call(
            "/network/list",
            &json!({ "network_identifier": example_network() }),
        ),
        400,
        "invalid_request",
        "unknown_field",
    );
    refused_with(
        &chain.call("/network/list", &json!({ "metadata": 1 })),
        400,
        "invalid_request",
        "bad_json",
    );
}

#[test]
fn the_configuration_is_the_example() {
    let chain = example_chain("configuration", false);
    let reply = chain.ask("/network/configuration", json!({}));
    assert_same(answered(&reply), &example("### 4.4 ", 0));
    // Another network, a network not named, a field the route does not list.
    let other = chain.call(
        "/network/configuration",
        &json!({ "network_identifier": { "blockchain": "iceroot", "network": "elsewhere" } }),
    );
    refused(&other, 400, "network_mismatch");
    refused_with(
        &chain.call("/network/configuration", &json!({})),
        400,
        "invalid_request",
        "missing_field",
    );
    refused_with(
        &chain.ask("/network/configuration", json!({ "metadata": {} })),
        400,
        "invalid_request",
        "unknown_field",
    );
}

#[test]
fn the_configuration_lists_the_milestones_up_to_the_tip_and_names_the_next_one() {
    let chain = example_chain("configuration-next", false);
    // The fingerprint of the example is the one `config.md` defines over the entry.
    let fingerprint = chain.context.milestones.entries()[0].fingerprint;
    assert_eq!(
        heartwood_primitives::hex::encode(&fingerprint),
        example("### 4.4 ", 0)["milestones"][0]["fingerprint"]
            .as_str()
            .unwrap()
    );
    // A second entry above the indexed tip is not applied: it is the next milestone.
    let configuration = example("### 4.4 ", 0);
    let mut first = configuration["milestone"].clone();
    first["height"] = json!(1);
    let mut later = configuration["milestone"].clone();
    later["height"] = json!(50);
    later["blockTime"] = json!(4);
    let milestones = heartwood_crypto::Milestones::load(
        &json!({ "milestones": [first, later] }).to_string(),
        heartwood_primitives::Hrp::Tice,
    )
    .expect("milestones");
    let context = heartwood_indexer::routes::Context {
        network: Arc::clone(&chain.context.network),
        milestones: Arc::new(milestones),
        software_version: env!("CARGO_PKG_VERSION").into(),
        release: None,
        reader: heartwood_indexer::reader::Reader::open(&chain.path, 2).expect("a reader"),
        wake: None,
    };
    let reply = call(
        &context,
        "/network/configuration",
        &json!({ "network_identifier": example_network() }),
    );
    let body = answered(&reply);
    assert_eq!(body["milestones"].as_array().map(Vec::len), Some(1));
    assert_eq!(body["next_milestone"], json!({ "height": 50 }));
    assert_eq!(body["milestone"]["blockTime"], 8);
}

#[test]
fn the_configuration_states_the_rounds_by_slot_switch_as_the_milestone_sets_it() {
    let chain = example_chain("configuration-slots", false);
    let configuration = example("### 4.4 ", 0);
    // The milestone of a chain by slot sets the switch at height 1; one that never sets it, and
    // so counts its rounds by height, shows nothing; a file may also set it to false.
    let shown = |switch: Option<bool>| {
        let mut entry = configuration["milestone"].clone();
        entry["height"] = json!(1);
        if let Some(switch) = switch {
            entry["finality.roundsBySlot"] = json!(switch);
        }
        let milestones = heartwood_crypto::Milestones::load(
            &json!({ "milestones": [entry] }).to_string(),
            heartwood_primitives::Hrp::Tice,
        )
        .expect("milestones");
        let context = heartwood_indexer::routes::Context {
            network: Arc::clone(&chain.context.network),
            milestones: Arc::new(milestones),
            software_version: env!("CARGO_PKG_VERSION").into(),
            release: None,
            reader: heartwood_indexer::reader::Reader::open(&chain.path, 2).expect("a reader"),
            wake: None,
        };
        let reply = call(
            &context,
            "/network/configuration",
            &json!({ "network_identifier": example_network() }),
        );
        answered(&reply)["milestone"]
            .get("finality.roundsBySlot")
            .cloned()
    };
    assert_eq!(shown(Some(true)), Some(json!(true)));
    assert_eq!(shown(Some(false)), Some(json!(false)));
    assert_eq!(shown(None), None);
}

#[test]
fn the_status_is_the_example_with_the_differences_of_the_indexer() {
    let chain = example_chain("status", false);
    let reply = chain.ask("/network/status", json!({}));
    // `indexed_lag` is the relay's tip minus the indexed tip, a number.
    let mut expected = example("### 4.2 ", 0);
    expected["metadata"]["indexed_lag"] = json!(0);
    assert_same(answered(&reply), &expected);
    assert_same(
        answered(&chain.ask("/network/status", json!({ "metadata": {} }))),
        &expected,
    );
    refused(
        &chain.call(
            "/network/status",
            &json!({ "network_identifier": { "blockchain": "iceroot", "network": "elsewhere" } }),
        ),
        400,
        "network_mismatch",
    );
    refused_with(
        &chain.ask("/network/status", json!({ "metadata": [] })),
        400,
        "invalid_request",
        "bad_json",
    );
}

#[test]
fn both_status_routes_report_the_indexers_own_release_only_when_stamped() {
    let mut chain = example_chain("status-release", false);
    for release in [None, Some("v0.2.0-testnet.1")] {
        chain.context.release = release;
        let network = chain.ask("/network/status", json!({}));
        let indexer = chain.ask("/indexer/status", json!({}));
        for version in [&answered(&network)["metadata"], answered(&indexer)] {
            assert_eq!(version["software_version"], "0.2.1");
            assert_eq!(version.get("release"), release.map(Value::from).as_ref());
        }
    }
}

#[test]
fn the_status_states_the_target_and_the_lag_of_an_indexer_that_is_behind() {
    let chain = example_chain("status-behind", false);
    chain.index.set_relay(5, false).expect("the relay's tip");
    let reply = chain.ask("/network/status", json!({}));
    let body = answered(&reply);
    assert_eq!(body["current_block_identifier"]["index"], 2);
    assert_eq!(
        body["sync_status"],
        json!({ "current_index": 2, "target_index": 5, "stage": "syncing", "synced": false })
    );
    assert_eq!(body["metadata"]["indexed_lag"], 3);
}

#[test]
fn a_fresh_relay_needs_both_a_synced_follower_and_an_index_at_the_tip() {
    let chain = example_chain("status-fresh", false);
    for (target, synced, expected) in [
        (2, true, "following"),
        (3, true, "catching_up"),
        (2, false, "catching_up"),
        (2, true, "following"),
    ] {
        chain.index.set_relay(target, synced).unwrap();
        let status = chain.ask("/indexer/status", json!({}));
        assert_eq!(answered(&status)["state"], expected);
        assert_eq!(answered(&status)["relay"]["tip_index"], target);
        let network = chain.ask("/network/status", json!({}));
        assert_eq!(
            answered(&network)["sync_status"]["synced"],
            expected == "following"
        );
        assert_eq!(answered(&network)["metadata"]["indexed_lag"], target - 2);
    }
}

#[test]
fn the_status_of_an_indexer_that_never_reached_its_relay_has_no_target_and_is_not_synced() {
    let mut fixture = Fixture::new("status-no-relay");
    let actor = actor();
    fixture.push(&BlockSpec::new(
        1,
        *actor.address.as_bytes(),
        vec![genesis_transaction(&[(&actor, 5)])],
    ));
    let reply = fixture.ask("/network/status", json!({}));
    let body = answered(&reply);
    // An indexer that has not heard its relay is catching up, not current.
    assert_eq!(
        body["sync_status"],
        json!({ "current_index": 1, "stage": "syncing", "synced": false })
    );
    assert!(body["metadata"].get("indexed_lag").is_none());
}

#[test]
fn a_halted_indexer_is_neither_synced_nor_syncing() {
    let mut fixture = Fixture::new("status-halted");
    let actor = actor();
    fixture.push(&BlockSpec::new(
        1,
        *actor.address.as_bytes(),
        vec![genesis_transaction(&[(&actor, 5)])],
    ));
    fixture.index.set_relay(1, true).expect("the relay's tip");
    fixture
        .index
        .halt("bad_economics", 2, &[0x77; 32])
        .expect("a halt");
    let reply = fixture.ask("/network/status", json!({}));
    assert_eq!(
        answered(&reply)["sync_status"],
        json!({ "current_index": 1, "target_index": 1, "stage": "idle", "synced": false })
    );
}

#[test]
fn an_index_with_no_block_is_unavailable_for_the_routes_that_read_the_chain() {
    let fixture = Fixture::new("empty");
    refused(
        &fixture.ask("/network/status", json!({})),
        503,
        "unavailable",
    );
    refused(
        &fixture.ask("/network/configuration", json!({})),
        503,
        "unavailable",
    );
    // The list needs no block.
    answered(&fixture.call("/network/list", &json!({})));
}

// ---- over the HTTP router ------------------------------------------------------------------------

async fn post(app: &axum::Router, path: &str, body: &Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("a request");
    let response = app.clone().oneshot(request).await.expect("an answer");
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, usize::MAX).await.expect("a body");
    (
        parts.status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn the_calls_of_a_client_that_connects_are_served_by_the_router() {
    let chain = example_chain("router", false);
    let config = ServerConfig::new(([127, 0, 0, 1], 0).into());
    let app = router(Arc::new(chain.context), &config);
    // The sequence of the SDK's connect: the list, the configuration, then the status.
    let (status, body) = post(&app, "/api/network/list", &json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_same(&body, &example("### 4.1 ", 0));
    let request = json!({ "network_identifier": example_network() });
    let (status, body) = post(&app, "/api/network/configuration", &request).await;
    assert_eq!(status, StatusCode::OK);
    assert_same(&body, &example("### 4.4 ", 0));
    let (status, body) = post(&app, "/api/network/status", &request).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["current_block_identifier"]["index"], 2);
    // A route of the relay is still answered with the process that serves it.
    let (status, body) = post(&app, "/api/validator/list", &request).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(body["details"]["served_by"], "relay");
}

#[test]
fn restarting_at_the_same_height_waits_for_a_fresh_relay_answer() {
    let chain = example_chain("relay-restart", false);
    let check = |online: bool| {
        let status = chain.ask("/indexer/status", json!({}));
        let status = answered(&status);
        assert_eq!(status.get("relay").is_some(), online);
        assert_eq!(
            status["state"],
            if online { "following" } else { "catching_up" }
        );
        let network = chain.ask("/network/status", json!({}));
        let network = answered(&network);
        assert_eq!(network["sync_status"]["current_index"], 2);
        assert_eq!(network["sync_status"]["synced"], online);
        assert_eq!(network["sync_status"].get("target_index").is_some(), online);
        assert_eq!(network["metadata"].get("indexed_lag").is_some(), online);
    };
    check(true);
    let pin = chain.index.pinned().unwrap().unwrap();
    let reopened = heartwood_indexer::follower::open(&chain.path, &pin).unwrap();
    check(false);
    reopened.lock().unwrap().set_relay(2, true).unwrap();
    check(true);
    reopened.lock().unwrap().clear_relay().unwrap();
    check(false);
}
