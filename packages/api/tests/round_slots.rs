//! `/round/validators` on a chain whose rounds are counted by slot, over a served in-process chain
//! built with the production builders and applied by the block processor.
//!
//! The chain: 3 seats (rounds of 3 slots), 3 validators, 25 funded accounts (each below the supply threshold). The genesis block is
//! in slot 0 (round 1). Block 2 is in slot 1: `others[0]` votes 60 % / 40 % for `validatora` and
//! `validatorb`. Slot 2 stays empty. Block 3 is in slot 3 and opens round 2: `others[1]` votes
//! for `validatora`. A chain by height with the same seats answers as it did before.

mod common;

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use common::served::{NETWORK, Served, ranking_of};
use heartwood_api::ApiConfig;
use heartwood_api::server::router;
use heartwood_crypto::transactions::builders::Builder;
use heartwood_primitives::hex;
use serde_json::{Value, json};
use tower::ServiceExt;

const NEW_FIELDS: [&str; 3] = ["consensus_key_id", "vote_weight", "ranking_rank"];

/// The chain by slot with its tip in round 2, and the ranking that round took.
struct Slots {
    served: Arc<Served>,
    /// The weights of `validatora`, `validatorb` and `validatorc` the round took at its start.
    snapshot: [u128; 3],
    /// The weights the state holds after the block that opened the round.
    after_opener: [u128; 3],
}

fn weights(served: &Served) -> [u128; 3] {
    let ranking = ranking_of(&served.state, served.net.params(served.state.height() + 1));
    ["validatora", "validatorb", "validatorc"].map(|name| {
        ranking
            .entries
            .iter()
            .find(|entry| entry.name.as_str() == name)
            .map_or(0, |entry| entry.vote_weight)
    })
}

fn by_slot_chain() -> Slots {
    let mut served = Served::genesis_by_slot(3, 25);
    let vote = {
        let net = &served.net;
        net.signed(&served.state, &net.others[0], &|b: &Builder<'_>| {
            b.vote(&[("validatora", 6_000), ("validatorb", 4_000)])
                .expect("a vote")
        })
    };
    served.add_block_in(&[vote], 1);
    assert_eq!(served.state.round().number(), 1);
    let snapshot = weights(&served);
    let vote = {
        let net = &served.net;
        net.signed(&served.state, &net.others[1], &|b: &Builder<'_>| {
            b.vote(&[("validatora", 10_000)]).expect("a vote")
        })
    };
    served.add_block_in(&[vote], 3);
    assert_eq!(served.state.round().number(), 2);
    let after_opener = weights(&served);
    Slots {
        served: Arc::new(served),
        snapshot,
        after_opener,
    }
}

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

#[tokio::test]
async fn a_round_by_slot_names_its_opener_and_gives_each_seat_its_key_weight_and_ranks() {
    let chain = by_slot_chain();
    let served = &chain.served;
    let (status, body) = call(served, "/round/validators", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Round 2 holds slots 3 to 5; the block of slot 3 (height 3) opened it, after an empty slot.
    assert_eq!(body["round"], 2);
    assert_eq!(body["first_height"], 3);
    assert_eq!(body["seats"], 3);
    let seats = body["validators"].as_array().expect("validators");
    assert_eq!(seats.len(), 3);
    let order = served.state.round().order().to_vec();
    let mut produced = 0;
    for (index, seat) in seats.iter().enumerate() {
        let name = seat["name"].as_str().expect("a name");
        assert_eq!(seat["rank"], index + 1);
        // The key in force for the round: the id of the validator's consensus key.
        let validator = served
            .net
            .validators
            .iter()
            .find(|v| v.account.address.to_text(heartwood_primitives::Hrp::Tice) == seat["address"])
            .expect("a validator of the network");
        let key = heartwood_crypto::transactions::public_key_of(&validator.consensus);
        assert_eq!(seat["consensus_key_id"], hex::encode(&key.key_id().0));
        // The weight the round took at its start and the rank that ranking gave.
        let letter = name.strip_prefix("validator").expect("a validator name");
        let slot = usize::from(letter.as_bytes()[0] - b'a');
        assert_eq!(
            seat["vote_weight"],
            chain.snapshot[slot].to_string(),
            "{name}"
        );
        assert_eq!(seat["ranking_rank"], index + 1, "{name}");
        let position = order
            .iter()
            .position(|a| *a == validator.account.address)
            .expect("seated");
        assert_eq!(seat["forging_position"], position);
        produced += seat["blocks_produced"].as_u64().unwrap_or(0);
    }
    // One slot per seat: the opener's block is the one block of the round so far.
    assert_eq!(produced, 1);
    // The round took its snapshot on the state before the block that opened it, so the vote of
    // that block is not in the weights.
    assert_ne!(chain.snapshot, chain.after_opener);
    assert!(chain.snapshot[0] > 0 && chain.snapshot[1] > 0);
    // The round named is the same answer; round 1 is gone.
    let (_, named) = call(served, "/round/validators", json!({ "round": 2 })).await;
    assert_eq!(named, body);
    let (status, gone) = call(served, "/round/validators", json!({ "round": 1 })).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{gone}");
    assert_eq!(gone["details"]["current_round"], 2);
}

#[tokio::test]
async fn a_ranking_of_another_round_is_not_shown_as_the_rounds() {
    let mut chain = by_slot_chain();
    let served = Arc::get_mut(&mut chain.served).expect("one holder");
    served.ranking.round = 1;
    let (status, body) = call(&chain.served, "/round/validators", json!({})).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.get("validators").is_none(), "{body}");
}

#[tokio::test]
async fn the_ranking_rank_is_the_one_the_rounds_ranking_gives_not_the_place_of_the_seat() {
    // Before the set of seats can differ from the ranking the two ranks are equal for every seat;
    // the table of the served double is given another rank for one validator (a plain number of
    // a view, no key and no signed byte) so that the answer can show which one it carries.
    let mut chain = by_slot_chain();
    let served = Arc::get_mut(&mut chain.served).expect("one holder");
    let entry = served
        .ranking
        .entries
        .iter_mut()
        .find(|entry| entry.name.as_str() == "validatorb")
        .expect("a ranked validator");
    let seated_rank = entry.rank.expect("a ranked validator");
    entry.rank = Some(seated_rank + 7);
    let (status, body) = call(&chain.served, "/round/validators", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let seats = body["validators"].as_array().expect("validators");
    let seat = seats
        .iter()
        .find(|seat| seat["name"] == "validatorb")
        .expect("a seat");
    assert_eq!(seat["ranking_rank"], seated_rank + 7);
    assert_ne!(seat["ranking_rank"], seat["rank"]);
}

#[tokio::test]
async fn a_chain_by_height_answers_without_the_new_fields() {
    let mut served = Served::genesis(3, 2);
    served.add_block(&[]);
    let served = Arc::new(served);
    let (status, body) = call(&served, "/round/validators", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let seats = body["validators"].as_array().expect("validators");
    assert_eq!(seats.len(), 3);
    for seat in seats {
        let mut names: Vec<&str> = seat
            .as_object()
            .expect("a seat")
            .keys()
            .map(String::as_str)
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "address",
                "blocks_produced",
                "forging_position",
                "name",
                "rank"
            ]
        );
        for field in NEW_FIELDS {
            assert!(seat.get(field).is_none(), "{field}");
        }
    }
}

#[tokio::test]
async fn the_configuration_states_the_rounds_by_slot_switch_of_the_chain() {
    let by_slot = Arc::new(Served::genesis_by_slot(3, 2));
    let (status, body) = call(&by_slot, "/network/configuration", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["milestone"]["finality.roundsBySlot"], json!(true));
    assert_eq!(body["milestone"]["activeValidators"], 3);
    // A chain by height never sets the switch, and the answer does not mention it.
    let by_height = Arc::new(Served::genesis(3, 2));
    let (status, body) = call(&by_height, "/network/configuration", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["milestone"].get("finality.roundsBySlot").is_none());
}
