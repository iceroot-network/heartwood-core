//! The route `/finality/status` over a fake source of the node's tally.

use std::net::SocketAddr;
use std::sync::Arc;

use heartwood_crypto::blocks::BlockId;
use heartwood_database::records::StoredBlock;
use heartwood_state::machine::Tip;
use heartwood_state::round_state::RoundState;
use heartwood_state::validators::ValidatorSet;
use serde_json::{Value, json};

use super::{MEMBERS, MODE_ENFORCED, MODE_SHADOW};
use crate::routes::{Method, ROUTES, Route};
use crate::seam::{Gateway, PlainRequest};
use crate::server::ApiConfig;
use crate::testkit::{NETWORK, OneBlockChain, context_over, plain_milestones};
use crate::views::{
    BoxFuture, ChainView, FinalityStatusSource, FinalityTally, Read, ShadowCounters, ViewError,
};

/// The tip of the fake chain: a long way above the one block it holds.
fn tip() -> Tip {
    Tip {
        height: 300,
        id: BlockId::from_bytes([9; 32]),
        timestamp: 2400,
    }
}

/// The figures a node with a tally might hold at [`tip`].
fn tally() -> FinalityTally {
    FinalityTally {
        tip: tip(),
        finalized_height: 190,
        expected_max_height_prevoted: 195,
        anchor: 100,
        counters: None,
    }
}

/// What the fake source answers.
enum Reading {
    Figures(FinalityTally),
    Nothing,
    Stopped,
}

impl FinalityStatusSource for Reading {
    fn finality_status(&self) -> Read<Option<FinalityTally>> {
        match self {
            Reading::Figures(tally) => Ok(Some(*tally)),
            Reading::Nothing => Ok(None),
            Reading::Stopped => Err(ViewError::Stopped),
        }
    }
}

/// A chain that holds one block, reports [`tip`] and supplies a source or none.
struct Chain {
    inner: OneBlockChain,
    source: Option<Reading>,
    at: Tip,
}

impl ChainView for Chain {
    fn tip(&self) -> Tip {
        self.at
    }
    fn round(&self) -> RoundState {
        self.inner.round()
    }
    fn validators(&self) -> Arc<ValidatorSet> {
        self.inner.validators()
    }
    fn block_at(&self, height: u32) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
        self.inner.block_at(height)
    }
    fn block_by_id(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
        self.inner.block_by_id(id)
    }
    fn finality_source(&self) -> Option<&dyn FinalityStatusSource> {
        self.source
            .as_ref()
            .map(|source| source as &dyn FinalityStatusSource)
    }
}

fn gateway(source: Option<Reading>, milestones: &Value) -> Gateway {
    gateway_at(source, milestones, tip())
}

fn gateway_at(source: Option<Reading>, milestones: &Value, at: Tip) -> Gateway {
    let chain = Chain {
        inner: OneBlockChain::new(),
        source,
        at,
    };
    let config = ApiConfig::new(([127, 0, 0, 1], 0).into());
    Gateway::new(context_over(config, Arc::new(chain), milestones))
}

fn client() -> SocketAddr {
    ([203, 0, 113, 7], 4000).into()
}

fn post(target: &str, body: &Value) -> PlainRequest {
    PlainRequest {
        method: "POST".into(),
        target: target.into(),
        headers: vec![("content-type".into(), "application/json".into())],
        body: body.to_string().into_bytes(),
        client: client(),
    }
}

fn identified() -> Value {
    json!({ "network_identifier": { "blockchain": "iceroot", "network": NETWORK } })
}

/// The status and the parsed body of `/finality/status`.
async fn ask(gateway: &Gateway, body: &Value) -> (u16, Value) {
    let response = gateway.respond(post("/api/finality/status", body)).await;
    let parsed = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    (response.status, parsed)
}

/// The first entry of a lifted chain: rounds by slot and the lift together, as the loader asks.
fn lifted() -> Value {
    json!({"milestones": [{
        "height": 1, "activeValidators": 1, "blockTime": 8,
        "finality.roundsBySlot": true, "finality.fieldsFrom": true
    }]})
}

/// The first entry of a chain that enforces finality: the lift and `finality.rulesFrom` together.
fn enforcing() -> Value {
    json!({"milestones": [{
        "height": 1, "activeValidators": 1, "blockTime": 8,
        "finality.roundsBySlot": true, "finality.fieldsFrom": true, "finality.rulesFrom": true
    }]})
}

#[tokio::test(flavor = "current_thread")]
async fn a_node_that_supplies_no_source_answers_unavailable() {
    let gateway = gateway(None, &plain_milestones());
    let (status, body) = ask(&gateway, &identified()).await;
    assert_eq!(status, 503);
    assert_eq!(body["message"], "unavailable");
}

#[tokio::test(flavor = "current_thread")]
async fn a_source_with_no_tally_or_a_stopped_node_answers_unavailable() {
    for reading in [Reading::Nothing, Reading::Stopped] {
        let gateway = gateway(Some(reading), &plain_milestones());
        let (status, body) = ask(&gateway, &identified()).await;
        assert_eq!((status, &body["message"]), (503, &json!("unavailable")));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_figures_are_served_in_shadow_mode_with_the_lag_of_the_tip() {
    let gateway = gateway(Some(Reading::Figures(tally())), &plain_milestones());
    let (status, body) = ask(&gateway, &identified()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["mode"], MODE_SHADOW);
    assert_eq!(body["mode"], "shadow");
    assert_eq!(body["block_identifier"]["index"], 300);
    assert_eq!(body["block_identifier"]["hash"], "09".repeat(32));
    assert_eq!(body["finalized_height"], 190);
    assert_eq!(body["expected_max_height_prevoted"], 195);
    assert_eq!(body["anchor"], 100);
    assert_eq!(body["window_lag"], 110);
    for member in MEMBERS {
        assert!(body.get(member).is_some(), "{member}");
    }
    // the stamp and the members, and nothing else
    assert_eq!(
        body.as_object().map(serde_json::Map::len),
        Some(MEMBERS.len() + 2)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_metadata_object_is_accepted() {
    let gateway = gateway(Some(Reading::Figures(tally())), &plain_milestones());
    let mut request = identified();
    request["metadata"] = json!({});
    assert_eq!(ask(&gateway, &request).await.0, 200);
}

#[tokio::test(flavor = "current_thread")]
async fn without_the_lift_the_fields_are_off_and_the_lift_height_is_null() {
    let gateway = gateway(Some(Reading::Figures(tally())), &plain_milestones());
    let (_, body) = ask(&gateway, &identified()).await;
    assert_eq!(body["fields_from"], false);
    assert_eq!(body["fields_from_height"], Value::Null);
}

#[tokio::test(flavor = "current_thread")]
async fn on_a_lifted_chain_the_fields_are_on_from_the_height_of_the_entry_that_sets_the_key() {
    let gateway = gateway(Some(Reading::Figures(tally())), &lifted());
    let (status, body) = ask(&gateway, &identified()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["fields_from"], true);
    assert_eq!(body["fields_from_height"], 1);
}

#[tokio::test(flavor = "current_thread")]
async fn on_a_lifted_chain_the_fields_are_off_at_height_one_and_on_at_height_two() {
    for (height, expected) in [(1, false), (2, true)] {
        let at = Tip {
            height,
            id: BlockId::from_bytes([1; 32]),
            timestamp: 0,
        };
        let figures = FinalityTally {
            tip: at,
            finalized_height: 1,
            expected_max_height_prevoted: 1,
            anchor: 1,
            counters: None,
        };
        let gateway = gateway_at(Some(Reading::Figures(figures)), &lifted(), at);
        let (status, body) = ask(&gateway, &identified()).await;
        assert_eq!(status, 200, "height {height}: {body}");
        assert_eq!(body["fields_from"], expected, "height {height}");
        assert_eq!(body["fields_from_height"], 1, "height {height}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_node_still_at_the_genesis_block_answers_unavailable_so_the_lift_is_never_reported_there()
{
    let genesis = Tip {
        height: 0,
        id: BlockId::from_bytes([1; 32]),
        timestamp: 0,
    };
    let figures = FinalityTally {
        tip: genesis,
        finalized_height: 0,
        expected_max_height_prevoted: 0,
        anchor: 0,
        counters: None,
    };
    let gateway = gateway_at(Some(Reading::Figures(figures)), &lifted(), genesis);
    let (status, body) = ask(&gateway, &identified()).await;
    assert_eq!((status, &body["message"]), (503, &json!("unavailable")));
    assert!(body.get("fields_from").is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn the_counters_are_null_until_a_recorder_supplies_them() {
    let gateway = gateway(Some(Reading::Figures(tally())), &plain_milestones());
    let (_, body) = ask(&gateway, &identified()).await;
    assert_eq!(body["counters"], Value::Null);
    let mut counted = tally();
    counted.counters = Some(ShadowCounters {
        tip_below_finalized: 0,
        prevote_unexpected: 2,
        contradicting_pairs: 0,
        branch_verdict_differs: 1,
        previous_forged_below_latest: 3,
    });
    let gateway = gateway_with(counted);
    let (_, body) = ask(&gateway, &identified()).await;
    assert_eq!(
        body["counters"],
        json!({
            "tip_below_finalized": 0, "prevote_unexpected": 2,
            "contradicting_pairs": 0, "branch_verdict_differs": 1,
            "previous_forged_below_latest": 3
        })
    );
}

fn gateway_with(tally: FinalityTally) -> Gateway {
    gateway(Some(Reading::Figures(tally)), &plain_milestones())
}

#[tokio::test(flavor = "current_thread")]
async fn figures_of_another_tip_are_unavailable_and_a_final_height_above_the_tip_is_a_fault() {
    let mut other = tally();
    other.tip.height = 299;
    let (status, body) = ask(&gateway_with(other), &identified()).await;
    assert_eq!((status, &body["message"]), (503, &json!("unavailable")));
    let mut above = tally();
    above.finalized_height = 301;
    let (status, body) = ask(&gateway_with(above), &identified()).await;
    assert_eq!((status, &body["message"]), (500, &json!("internal_error")));
}

#[tokio::test(flavor = "current_thread")]
async fn the_route_is_a_post_of_the_relay_and_names_the_network() {
    let spec = ROUTES
        .iter()
        .find(|spec| spec.path == "/finality/status")
        .expect("the route is in the table");
    assert_eq!(spec.route, Route::FinalityStatus);
    assert_eq!(spec.method, Method::Post);
    assert!(spec.network);
    assert_eq!(spec.required, &["network_identifier"]);
}

/// A frozen answer is the same bytes whether or not the node supplies finality figures: the
/// route is the only place they appear.
#[tokio::test(flavor = "current_thread")]
async fn the_frozen_answers_are_the_same_bytes_with_and_without_a_source() {
    let bare = gateway(None, &plain_milestones());
    let served = gateway(Some(Reading::Figures(tally())), &plain_milestones());
    for (path, body) in [
        ("/api/network/status", identified()),
        ("/api/network/configuration", identified()),
        ("/api/network/options", identified()),
        ("/api/network/list", json!({ "metadata": {} })),
        (
            "/api/block",
            json!({ "network_identifier": identified()["network_identifier"],
                "block_identifier": { "index": 1 } }),
        ),
    ] {
        let without = bare.respond(post(path, &body)).await;
        let with = served.respond(post(path, &body)).await;
        assert_eq!(without.status, with.status, "{path}");
        assert_eq!(without.body, with.body, "{path}");
        assert!(!with.body.is_empty(), "{path}");
        let text = String::from_utf8_lossy(&with.body);
        assert!(!text.contains("finalized"), "{path}: {text}");
        assert!(!text.contains("fieldsFrom"), "{path}: {text}");
    }
}

/// The OpenAPI document describes the members the controller writes, no more and no fewer.
#[test]
fn the_openapi_document_lists_the_members_of_the_answer() {
    let document: Value = serde_json::from_str(include_str!("../../../assets/api.json"))
        .expect("the document is JSON");
    let schema = &document["components"]["schemas"]["FinalityStatusResponse"];
    let mut listed: Vec<&str> = schema["properties"]
        .as_object()
        .expect("properties")
        .keys()
        .map(String::as_str)
        .filter(|name| *name != "block_identifier" && *name != "timestamp")
        .collect();
    let mut written = MEMBERS.to_vec();
    listed.sort_unstable();
    written.sort_unstable();
    assert_eq!(listed, written);
    assert_eq!(
        schema["required"].as_array().map(Vec::len),
        Some(MEMBERS.len() + 2)
    );
    let path = &document["paths"]["/finality/status"]["post"];
    assert_eq!(path["tags"], json!(["Finality"]));
}

/// The OpenAPI document describes the five counters the controller writes, as required integers.
#[test]
fn the_openapi_document_lists_the_counters_of_the_answer() {
    let document: Value = serde_json::from_str(include_str!("../../../assets/api.json"))
        .expect("the document is JSON");
    let counters =
        &document["components"]["schemas"]["FinalityStatusResponse"]["properties"]["counters"];
    let mut listed: Vec<&str> = counters["properties"]
        .as_object()
        .expect("properties")
        .keys()
        .map(String::as_str)
        .collect();
    let mut required: Vec<&str> = counters["required"]
        .as_array()
        .expect("required")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let mut written = vec![
        "tip_below_finalized",
        "prevote_unexpected",
        "contradicting_pairs",
        "branch_verdict_differs",
        "previous_forged_below_latest",
    ];
    listed.sort_unstable();
    required.sort_unstable();
    written.sort_unstable();
    assert_eq!(listed, written);
    assert_eq!(required, written);
}

#[tokio::test(flavor = "current_thread")]
async fn the_counters_object_names_exactly_the_five_counters_and_the_recorder_s_default_is_zero() {
    let mut counted = tally();
    counted.counters = Some(ShadowCounters::default());
    let (_, body) = ask(&gateway_with(counted), &identified()).await;
    let names: Vec<&str> = body["counters"]
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(names.len(), 5);
    assert_eq!(body["counters"]["previous_forged_below_latest"], json!(0));
}

#[tokio::test(flavor = "current_thread")]
async fn an_enforcing_network_answers_enforced_at_every_tip_the_genesis_block_included() {
    for height in [1, 2, 300] {
        let at = Tip {
            height,
            id: BlockId::from_bytes([1; 32]),
            timestamp: 0,
        };
        let figures = FinalityTally {
            tip: at,
            finalized_height: 1,
            expected_max_height_prevoted: 1,
            anchor: 1,
            // A source that still hands counters: the enforced mode writes none.
            counters: Some(ShadowCounters::default()),
        };
        let gateway = gateway_at(Some(Reading::Figures(figures)), &enforcing(), at);
        let (status, body) = ask(&gateway, &identified()).await;
        assert_eq!(status, 200, "height {height}: {body}");
        assert_eq!(body["mode"], MODE_ENFORCED, "height {height}");
        assert_eq!(body["mode"], "enforced");
        assert_eq!(body["counters"], Value::Null, "height {height}");
        assert_eq!(body["fields_from"], height > 1, "height {height}");
        assert_eq!(
            body.as_object().map(serde_json::Map::len),
            Some(MEMBERS.len() + 2)
        );
    }
    // A lifted network without the key stays in the shadow mode.
    let (_, body) = ask(&gateway_with(tally()), &identified()).await;
    assert_eq!(body["mode"], MODE_SHADOW);
}

/// The OpenAPI document names both modes of the answer.
#[test]
fn the_openapi_document_names_the_shadow_and_the_enforced_mode() {
    let document: Value = serde_json::from_str(include_str!("../../../assets/api.json"))
        .expect("the document is JSON");
    let mode = &document["components"]["schemas"]["FinalityStatusResponse"]["properties"]["mode"];
    assert_eq!(mode["enum"], json!([MODE_SHADOW, MODE_ENFORCED]));
}
