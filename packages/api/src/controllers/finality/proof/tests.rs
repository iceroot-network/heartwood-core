//! `/finality/proof` over a fake chain of 300 stored rows and a fake builder: plain values only.
//! The proof bytes the fake builder hands back are a plain byte string the route must send as it
//! is (hexadecimal); no proof is decoded or verified here (the real node's test does that).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use heartwood_crypto::blocks::BlockId;
use heartwood_database::StoredBlock;
use heartwood_database::records::BlockRow;
use heartwood_state::machine::Tip;
use heartwood_state::round_state::RoundState;
use heartwood_state::validators::ValidatorSet;
use serde_json::{Value, json};

use super::{
    PROOF_CROSSES_RECOVERY, PROOF_MEMBERS, SEGMENT_OVER_LIMIT, TOO_MANY_SILENT_SEATS,
    TRUSTED_ABOVE_TARGET,
};
use crate::routes::{Method, ROUTES, Route};
use crate::seam::{Gateway, PlainRequest};
use crate::server::ApiConfig;
use crate::testkit::{NETWORK, context_over, plain_milestones};
use crate::text::hex_text;
use crate::views::{
    BlockAt, BoxFuture, BuiltProof, ChainView, FinalityProofSource, ProofOutcome, ProofQuery,
    ProofRead, Read, ViewError,
};

const TOP: u32 = 300;

/// The id of the fake block at `height`.
fn id(height: u32) -> [u8; 32] {
    let mut id = [0x5a; 32];
    id[..4].copy_from_slice(&height.to_le_bytes());
    id
}

fn row(height: u32) -> StoredBlock {
    StoredBlock {
        block: BlockRow {
            height,
            id: id(height),
            version: 1,
            timestamp: height * 8,
            previous_block: id(height.saturating_sub(1)),
            number_of_transactions: 0,
            total_fee: 0,
            reward: 0,
            payload_length: 0,
            payload_root: [0; 32],
            witness_root: [0; 32],
            economics_hash: [0; 32],
            producer: [0; 32],
            max_height_previously_forged: 0,
            max_height_prevoted: 0,
            validator_set_hash: [0; 32],
            witness: vec![0, 0, 0],
        },
        transactions: Vec::new(),
    }
}

fn tip() -> Tip {
    Tip {
        height: TOP,
        id: BlockId::from_bytes(id(TOP)),
        timestamp: TOP * 8,
    }
}

fn block(height: u32) -> BlockAt {
    BlockAt {
        height,
        id: id(height),
    }
}

/// What the fake builder answers, and the queries it was asked.
struct Builder {
    answer: Read<ProofRead>,
    asked: Mutex<Vec<ProofQuery>>,
}

impl FinalityProofSource for Builder {
    fn finality_proof(&self, query: ProofQuery) -> BoxFuture<'_, Read<ProofRead>> {
        self.asked.lock().expect("the lock").push(query);
        let answer = self.answer.clone();
        Box::pin(async move { answer })
    }
}

/// A chain of the rows 1 to [`TOP`] that supplies a builder or none.
struct Chain {
    rows: Vec<Arc<StoredBlock>>,
    builder: Option<Arc<Builder>>,
}

impl ChainView for Chain {
    fn tip(&self) -> Tip {
        tip()
    }
    fn round(&self) -> RoundState {
        RoundState::new()
    }
    fn validators(&self) -> Arc<ValidatorSet> {
        Arc::new(ValidatorSet::default())
    }
    fn block_at(&self, height: u32) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
        let found = (height.checked_sub(1)).and_then(|at| self.rows.get(at as usize).cloned());
        Box::pin(async move { Ok(found) })
    }
    fn block_by_id(&self, wanted: [u8; 32]) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
        let found = (self.rows.iter())
            .find(|row| row.block.id == wanted)
            .cloned();
        Box::pin(async move { Ok(found) })
    }
    fn finality_proofs(&self) -> Option<&dyn FinalityProofSource> {
        (self.builder.as_deref()).map(|builder| builder as &dyn FinalityProofSource)
    }
}

/// The first entry of a network of 53 seats that enforces finality.
fn enforcing() -> Value {
    json!({ "milestones": [{
        "height": 1, "activeValidators": 53, "blockTime": 8,
        "finality.roundsBySlot": true, "finality.fieldsFrom": true, "finality.rulesFrom": true
    }]})
}

/// The first entry of a lifted network that does not enforce finality.
fn lifted() -> Value {
    json!({ "milestones": [{
        "height": 1, "activeValidators": 53, "blockTime": 8,
        "finality.roundsBySlot": true, "finality.fieldsFrom": true
    }]})
}

fn builder(answer: Read<ProofRead>) -> Arc<Builder> {
    Arc::new(Builder {
        answer,
        asked: Mutex::new(Vec::new()),
    })
}

fn read(outcome: ProofOutcome) -> Read<ProofRead> {
    Ok(ProofRead {
        tip: tip(),
        finalized_height: 200,
        outcome,
    })
}

fn built(target: u32, complete: bool, successor: bool) -> ProofOutcome {
    ProofOutcome::Proof(BuiltProof {
        target: block(target),
        finalizing_height: target + 80,
        complete,
        successor,
        bytes: vec![1, 0, 0xfe, 0x7f],
    })
}

fn gateway(builder: Option<Arc<Builder>>, milestones: &Value) -> Gateway {
    let chain = Chain {
        rows: (1..=TOP).map(|height| Arc::new(row(height))).collect(),
        builder,
    };
    let config = ApiConfig::new(([127, 0, 0, 1], 0).into());
    Gateway::new(context_over(config, Arc::new(chain), milestones))
}

fn named(height: u32) -> Value {
    json!({ "index": height, "hash": hex_text(&id(height)) })
}

/// A request for `target` from `trusted`, with the members of `extra`.
fn request(target: Value, trusted: Value, extra: &Value) -> Value {
    let mut body = json!({
        "network_identifier": { "blockchain": "iceroot", "network": NETWORK },
        "block_identifier": target,
        "trusted_block_identifier": trusted,
    });
    for (member, value) in extra.as_object().expect("an object") {
        body[member] = value.clone();
    }
    body
}

async fn ask(gateway: &Gateway, body: &Value) -> (u16, Value) {
    let request = PlainRequest {
        method: "POST".into(),
        target: "/api/finality/proof".into(),
        headers: vec![("content-type".into(), "application/json".into())],
        body: body.to_string().into_bytes(),
        client: SocketAddr::from(([203, 0, 113, 7], 4000)),
    };
    let response = gateway.respond(request).await;
    let parsed = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    (response.status, parsed)
}

fn members(body: &Value) -> Vec<String> {
    let mut names: Vec<String> = (body.as_object().expect("an object").keys())
        .filter(|name| *name != "block_identifier" && *name != "timestamp")
        .cloned()
        .collect();
    names.sort_unstable();
    names
}

fn sorted(names: &[&str]) -> Vec<String> {
    let mut names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    names.sort_unstable();
    names
}

fn refusal(body: &Value) -> (&str, &str, &str) {
    (
        body["message"].as_str().unwrap_or(""),
        body["details"]["refusal"].as_str().unwrap_or(""),
        body["details"]["field"].as_str().unwrap_or(""),
    )
}

fn asked(builder: &Builder) -> Vec<ProofQuery> {
    builder.asked.lock().expect("the lock").clone()
}

#[tokio::test(flavor = "current_thread")]
async fn a_final_block_is_answered_with_every_member_and_the_proof_in_hexadecimal() {
    for successor in [false, true] {
        let source = builder(read(built(150, true, successor)));
        let gateway = gateway(Some(Arc::clone(&source)), &enforcing());
        let body = request(
            json!({ "index": 150 }),
            named(1),
            &json!({ "successor": successor }),
        );
        let (status, answer) = ask(&gateway, &body).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(members(&answer), sorted(&PROOF_MEMBERS), "{answer}");
        assert_eq!(answer["block_identifier"], named(TOP));
        assert_eq!(answer["enforced"], true);
        assert_eq!(answer["target"], named(150));
        assert_eq!(answer["trusted"], named(1));
        assert_eq!(answer["final"], true);
        assert_eq!(answer["finalized_height"], 200);
        assert_eq!(answer["finalizing_index"], 230);
        assert_eq!(answer["complete"], true);
        assert_eq!(answer["successor"], successor);
        assert_eq!(answer["proof"], "0100fe7f");
        // The builder was asked once, at the stamp's tip, for the blocks the request named.
        let query = ProofQuery {
            tip: tip(),
            target: block(150),
            trusted: block(1),
            successor,
        };
        assert_eq!(asked(&source), vec![query]);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_block_above_the_finalized_height_is_final_false_without_a_proof() {
    let source = builder(read(ProofOutcome::NotFinal));
    let gateway = gateway(Some(source), &enforcing());
    let body = request(json!({ "hash": hex_text(&id(250)) }), named(1), &json!({}));
    let (status, answer) = ask(&gateway, &body).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(members(&answer), sorted(&PROOF_MEMBERS[..5]), "{answer}");
    assert_eq!(answer["final"], false);
    assert_eq!(answer["finalized_height"], 200);
    assert_eq!(answer["target"], named(250));
    assert_eq!(answer["trusted"], named(1));
}

#[tokio::test(flavor = "current_thread")]
async fn a_proof_that_stops_at_a_limit_names_the_block_it_reaches() {
    let source = builder(read(built(120, false, false)));
    let gateway = gateway(Some(source), &enforcing());
    let body = request(named(190), named(2), &json!({}));
    let (status, answer) = ask(&gateway, &body).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["final"], true);
    assert_eq!(answer["complete"], false);
    assert_eq!(answer["target"], named(120));
    assert_eq!(answer["finalizing_index"], 200);
}

#[tokio::test(flavor = "current_thread")]
async fn a_network_that_does_not_enforce_answers_enforced_false_and_never_asks_the_builder() {
    for milestones in [plain_milestones(), lifted()] {
        let source = builder(read(built(150, true, false)));
        let gateway = gateway(Some(Arc::clone(&source)), &milestones);
        let body = request(named(150), named(1), &json!({ "successor": true }));
        let (status, answer) = ask(&gateway, &body).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer["enforced"], false);
        assert_eq!(
            answer.as_object().map(serde_json::Map::len),
            Some(3),
            "{answer}"
        );
        assert!(asked(&source).is_empty());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_blocks_and_their_order_are_judged_on_every_network() {
    let other = hex_text(&[0x11; 32]);
    let cases = [
        // A target above the tip, or that no block of the chain has, is not found.
        (
            json!({ "index": TOP + 1 }),
            named(1),
            ("block_not_found", "", ""),
        ),
        (json!({ "index": 0 }), named(1), ("block_not_found", "", "")),
        (
            json!({ "hash": other }),
            named(1),
            ("block_not_found", "", ""),
        ),
        (
            json!({ "index": 150, "hash": hex_text(&id(151)) }),
            named(1),
            ("block_identifier_conflict", "", ""),
        ),
        // The same of the trusted block.
        (
            named(150),
            json!({ "index": TOP + 1, "hash": other }),
            ("block_not_found", "", ""),
        ),
        (
            named(150),
            json!({ "index": 2, "hash": hex_text(&id(3)) }),
            ("block_identifier_conflict", "", ""),
        ),
        // The trusted block must lie below the target.
        (
            named(150),
            named(150),
            (
                "invalid_request",
                TRUSTED_ABOVE_TARGET,
                "trusted_block_identifier",
            ),
        ),
        (
            named(150),
            named(151),
            (
                "invalid_request",
                TRUSTED_ABOVE_TARGET,
                "trusted_block_identifier",
            ),
        ),
        // The tip as the target (an empty identifier) above a later trusted block.
        (
            json!({}),
            named(TOP),
            (
                "invalid_request",
                TRUSTED_ABOVE_TARGET,
                "trusted_block_identifier",
            ),
        ),
    ];
    for milestones in [enforcing(), lifted()] {
        let source = builder(read(built(150, true, false)));
        let gateway = gateway(Some(Arc::clone(&source)), &milestones);
        for (target, trusted, expected) in &cases {
            let body = request(target.clone(), trusted.clone(), &json!({}));
            let (status, answer) = ask(&gateway, &body).await;
            assert_eq!(refusal(&answer), *expected, "{body} -> {answer}");
            let want = if expected.0 == "block_not_found" {
                404
            } else {
                400
            };
            assert_eq!(status, want, "{answer}");
        }
        assert!(asked(&source).is_empty());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_request_s_fields_are_judged_before_any_lookup() {
    let trusted = "trusted_block_identifier";
    let cases = [
        (
            json!({ trusted: { "index": 1 } }),
            ("missing_field", "trusted_block_identifier.hash"),
        ),
        (
            json!({ trusted: { "hash": hex_text(&id(1)) } }),
            ("missing_field", "trusted_block_identifier.index"),
        ),
        (
            json!({ trusted: { "index": 1, "hash": hex_text(&id(1)), "round": 1 } }),
            ("unknown_field", "trusted_block_identifier.round"),
        ),
        (
            json!({ trusted: "00" }),
            ("bad_json", "trusted_block_identifier"),
        ),
        (
            json!({ trusted: { "index": 1, "hash": "AB".repeat(32) } }),
            ("bad_hex", "trusted_block_identifier.hash"),
        ),
        (
            json!({ trusted: { "index": 1, "hash": "ab".repeat(31) } }),
            ("bad_length", "trusted_block_identifier.hash"),
        ),
        (
            json!({ trusted: { "index": 1.5, "hash": hex_text(&id(1)) } }),
            ("bad_number", "trusted_block_identifier.index"),
        ),
        (json!({ "successor": "yes" }), ("bad_json", "successor")),
        (
            json!({ "block_identifier": [] }),
            ("bad_json", "block_identifier"),
        ),
        (json!({ "also": 1 }), ("unknown_field", "also")),
    ];
    for milestones in [enforcing(), lifted()] {
        let source = builder(read(built(150, true, false)));
        let gateway = gateway(Some(Arc::clone(&source)), &milestones);
        for (changed, (expected, field)) in &cases {
            let body = request(named(150), named(1), changed);
            let (status, answer) = ask(&gateway, &body).await;
            assert_eq!(status, 400, "{body} -> {answer}");
            assert_eq!(
                refusal(&answer),
                ("invalid_request", *expected, *field),
                "{body}"
            );
        }
        for missing in ["block_identifier", trusted] {
            let mut body = request(named(150), named(1), &json!({}));
            body.as_object_mut().map(|object| object.remove(missing));
            let (status, answer) = ask(&gateway, &body).await;
            assert_eq!(status, 400, "{answer}");
            assert_eq!(
                refusal(&answer),
                ("invalid_request", "missing_field", missing)
            );
        }
        assert!(asked(&source).is_empty());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_span_the_builder_cannot_prove_is_refused_with_its_height_or_round() {
    for (outcome, expected, member, value) in [
        (
            ProofOutcome::CrossesRecovery { round: 7 },
            PROOF_CROSSES_RECOVERY,
            "round",
            7,
        ),
        (
            ProofOutcome::SegmentOverLimit { height: 33 },
            SEGMENT_OVER_LIMIT,
            "height",
            33,
        ),
    ] {
        let gateway = gateway(Some(builder(read(outcome))), &enforcing());
        let (status, answer) = ask(&gateway, &request(named(150), named(1), &json!({}))).await;
        assert_eq!(status, 400, "{answer}");
        assert_eq!(refusal(&answer), ("invalid_request", expected, ""));
        assert_eq!(answer["details"][member], value);
        assert_eq!(answer["retriable"], false);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_count_with_too_many_silent_seats_has_its_own_answer_and_not_final_false() {
    let outcome = ProofOutcome::TooManySilentSeats {
        silent: 2,
        margin: 1,
    };
    let gateway = gateway(Some(builder(read(outcome))), &enforcing());
    let (status, answer) = ask(&gateway, &request(named(150), named(1), &json!({}))).await;
    assert_eq!(status, 400, "{answer}");
    assert_eq!(
        refusal(&answer),
        ("invalid_request", TOO_MANY_SILENT_SEATS, "")
    );
    assert_eq!(answer["details"]["silent"], 2);
    assert_eq!(answer["details"]["margin"], 1);
    assert_eq!(answer["retriable"], false);
    assert!(answer.get("final").is_none(), "{answer}");
}

#[tokio::test(flavor = "current_thread")]
async fn no_builder_a_read_of_another_tip_or_a_busy_node_is_unavailable() {
    let moved = ProofRead {
        tip: Tip {
            height: TOP + 1,
            id: BlockId::from_bytes(id(TOP + 1)),
            timestamp: (TOP + 1) * 8,
        },
        finalized_height: 200,
        outcome: built(150, true, false),
    };
    for source in [
        None,
        Some(builder(Ok(moved))),
        Some(builder(Err(ViewError::Busy))),
        Some(builder(Err(ViewError::Stopped))),
    ] {
        let gateway = gateway(source, &enforcing());
        let (status, answer) = ask(&gateway, &request(named(150), named(1), &json!({}))).await;
        assert_eq!(
            (status, answer["message"].as_str()),
            (503, Some("unavailable"))
        );
    }
    let failed = builder(Err(ViewError::Failed("the store".into())));
    let gateway = gateway(Some(failed), &enforcing());
    let (status, answer) = ask(&gateway, &request(named(150), named(1), &json!({}))).await;
    assert_eq!(
        (status, answer["message"].as_str()),
        (500, Some("internal_error"))
    );
}

#[test]
fn the_route_is_a_post_of_the_relay_that_names_the_network() {
    let spec = ROUTES
        .iter()
        .find(|spec| spec.path == "/finality/proof")
        .expect("a route");
    assert_eq!(
        (spec.method, spec.route),
        (Method::Post, Route::FinalityProof)
    );
    assert_eq!(
        spec.allowed,
        [
            "network_identifier",
            "block_identifier",
            "trusted_block_identifier",
            "successor"
        ]
    );
    assert_eq!(
        spec.required,
        [
            "network_identifier",
            "block_identifier",
            "trusted_block_identifier"
        ]
    );
    assert!(spec.network);
}

/// The OpenAPI document describes the members the controller writes and the request it takes.
#[test]
fn the_openapi_document_lists_the_members_of_the_answer_and_the_request() {
    let document: Value = serde_json::from_str(include_str!("../../../../assets/api.json"))
        .expect("the document is JSON");
    let schemas = &document["components"]["schemas"];
    let listed: Vec<&str> = (schemas["FinalityProofResponse"]["properties"].as_object())
        .expect("properties")
        .keys()
        .map(String::as_str)
        .filter(|name| *name != "block_identifier" && *name != "timestamp")
        .collect();
    assert_eq!(sorted(&listed), sorted(&PROOF_MEMBERS));
    let request: Vec<&str> = (schemas["FinalityProofRequest"]["properties"].as_object())
        .expect("properties")
        .keys()
        .map(String::as_str)
        .collect();
    let spec = ROUTES
        .iter()
        .find(|spec| spec.path == "/finality/proof")
        .expect("a route");
    assert_eq!(sorted(&request), sorted(spec.allowed));
    assert_eq!(
        document["paths"]["/finality/proof"]["post"]["tags"],
        json!(["Finality"])
    );
}
