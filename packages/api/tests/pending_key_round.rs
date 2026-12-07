//! The round a pending consensus key takes effect from, as `/validator` and `/validator/list`
//! show it (`active_from_round` of `docs/spec/api.md` section 4.14), over served in-process chains
//! built with the production builders and applied by the block processor.
//!
//! On a chain that counts its rounds by height the answer is the round the state stored when the
//! update was carried, and the whole `Validator` object is exactly what it was before the figure
//! was read from the slot rounds.

mod common;

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use common::served::{NETWORK, Served};
use common::validator_name;
use heartwood_api::ApiConfig;
use heartwood_api::server::router;
use heartwood_kernel::{RoundScheme, SlotOrigin};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{AnySecretKey, Hrp, KeyRole};
use heartwood_state::milestone_values::params_after_tip;
use heartwood_state::round_state::plan_round_with;
use heartwood_state::slot_rounds::RoundRules;
use serde_json::{Value, json};
use tower::ServiceExt;

fn new_key() -> AnySecretKey {
    AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"))
}

/// The block after the tip of `served`, carrying the consensus key update of validator `index`.
fn update_block(served: &mut Served, index: usize, slot: Option<u64>) {
    let key = new_key();
    let update = {
        let net = &served.net;
        net.signed(&served.state, &net.validators[index].account, &|b| {
            b.validator_update(
                KeyRole::Consensus,
                b.prove(KeyRole::Consensus, &key).expect("proof"),
            )
            .expect("an update")
        })
    };
    match slot {
        Some(slot) => served.add_block_in(&[update], slot),
        None => served.add_block(&[update]),
    }
}

/// A block over a plain transfer, in the next slot or in `slot`.
fn transfer_block(served: &mut Served, slot: Option<u64>) {
    let transfer = {
        let net = &served.net;
        net.transfer(&served.state, 0, net.others[1].address, 1_000)
    };
    match slot {
        Some(slot) => served.add_block_in(&[transfer], slot),
        None => served.add_block(&[transfer]),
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

/// The `Validator` object of validator `index` as the route showed it before the figure was read
/// from the slot rounds: built from the record the state holds, with the round the state stored.
fn validator_as_before(served: &Served, index: usize, include_keys: bool) -> Value {
    let account = served.net.validators[index].account.address;
    let record = served
        .committed
        .validators
        .get(&account)
        .expect("a registered validator")
        .clone();
    let key = |record: &heartwood_state::validators::KeyRecord| {
        let mut object = json!({
            "key_id": heartwood_primitives::hex::encode(&record.key_id().0),
            "since_height": record.since,
        });
        if include_keys {
            object["public_key"] = json!(heartwood_primitives::hex::encode(record.key.as_bytes()));
        }
        object
    };
    let mut keys =
        json!({ "consensus": key(&record.keys.consensus), "node": key(&record.keys.node) });
    if let Some((pending, round)) = &record.keys.pending_consensus {
        let mut object = key(pending);
        object["active_from_round"] = json!(round);
        keys["pending_consensus"] = object;
    }
    let ranking = &served.ranking;
    let entry = ranking
        .entries
        .iter()
        .find(|entry| entry.name == record.name)
        .expect("ranked");
    json!({
        "name": record.name.as_str(),
        "address": account.to_text(Hrp::Tice),
        "status": "active",
        "registration_height": record.registered,
        "keys": keys,
        "ranking": {
            "round": ranking.round,
            "rank": entry.rank,
            "seated": entry.seated,
            "vote_weight": entry.vote_weight.to_string(),
            "voters": entry.voters,
        },
    })
}

/// The round that `enactment_round` gives an update carried at `height` on a chain of `seats`
/// seats by height: the next round, or the one after it for the last block of a round.
fn by_height_round(height: u32, seats: u32) -> u32 {
    let round = height.div_ceil(seats);
    round + if round * seats == height { 2 } else { 1 }
}

#[tokio::test]
async fn on_a_chain_by_height_the_validator_object_is_what_it_was() {
    // Three seats. Block 3 is the last of round 1 and carries the update of validator 0; block 4
    // is in round 2 and carries the update of validator 1; the tip is block 5, in round 2.
    let mut served = Served::genesis(3, 25);
    transfer_block(&mut served, None);
    update_block(&mut served, 0, None);
    update_block(&mut served, 1, None);
    transfer_block(&mut served, None);
    assert_eq!(served.state.tip().height, 5);
    assert_eq!(served.state.round().number(), 2);
    let served = Arc::new(served);
    let record = |index: usize| {
        let account = served.net.validators[index].account.address;
        served.committed.validators.get(&account).unwrap().clone()
    };
    for (index, height) in [(0, 3), (1, 4)] {
        let (pending, stored) = record(index).keys.pending_consensus.expect("pending");
        assert_eq!(pending.since, height);
        assert_eq!(stored, by_height_round(height, 3), "validator {index}");
    }
    assert!(record(2).keys.pending_consensus.is_none());
    for include_keys in [false, true] {
        let mut listed = Vec::new();
        for index in 0..3 {
            let name = validator_name(index);
            let (status, body) = call(
                &served,
                "/validator",
                json!({ "validator_identifier": { "name": name }, "include_keys": include_keys }),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let expected = validator_as_before(&served, index, include_keys);
            assert_eq!(
                serde_json::to_string(&body["validator"]).unwrap(),
                serde_json::to_string(&expected).unwrap(),
                "validator {index}, include_keys {include_keys}"
            );
            listed.push(expected);
        }
        let (status, body) = call(
            &served,
            "/validator/list",
            json!({ "include_keys": include_keys }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mut got: Vec<String> = body["validators"]
            .as_array()
            .expect("a list")
            .iter()
            .map(|v| serde_json::to_string(v).unwrap())
            .collect();
        let mut want: Vec<String> = listed
            .iter()
            .map(|v| serde_json::to_string(v).unwrap())
            .collect();
        got.sort();
        want.sort();
        assert_eq!(got, want, "include_keys {include_keys}");
    }
}

// ---------------------------------------------------------------------------------------------
// Rounds by slot: 3 seats, so round 1 holds slots 0 to 2 (the genesis block is in slot 0), round 2
// slots 3 to 5, round 3 slots 6 to 8 and round 4 slots 9 to 11.
// ---------------------------------------------------------------------------------------------

/// The validator the rules schedule for `slot`, for the block after the tip, planned on the state
/// as it stands (the ranking of these chains does not change between the blocks of a test: nobody
/// votes).
fn scheduled_in(served: &Served, slot: u64) -> heartwood_primitives::Address {
    let net = &served.net;
    let state = &served.state;
    let tip = *state.tip();
    let height = tip.height + 1;
    let timestamp = u32::try_from(slot * u64::from(net.block_time())).expect("a timestamp");
    let scheme = RoundScheme::in_force(&net.milestones, height, SlotOrigin::FRESH_GENESIS);
    let seats = net.milestones.seats();
    let rules = RoundRules::new(scheme, seats).expect("round rules");
    let number = rules
        .round_of_block(height, u32::try_from(slot).expect("a slot"))
        .expect("a round");
    let params = params_after_tip(&net.milestones, state.round(), tip.height, Some(timestamp));
    let round = if number == state.round().number() {
        state.round().clone()
    } else {
        plan_round_with(
            state.ledger(),
            number,
            u8::try_from(seats).expect("seats"),
            params,
        )
        .expect("a planned round")
    };
    *round.scheduled_in(&scheme, slot).expect("a forging order")
}

/// A validator that does not produce the block of `slot`: the one whose key update the test
/// carries, when the block of `slot` enacts it (the blocks are signed with the key the net holds,
/// the old one).
fn updater_other_than_producer_of(served: &Served, slot: u64) -> usize {
    let producer = scheduled_in(served, slot);
    served
        .net
        .validators
        .iter()
        .position(|v| v.account.address != producer)
        .expect("a validator that is not the producer")
}

/// The stored round and the figure `/validator` shows for validator `index`, and the figure the
/// list shows.
async fn stored_and_shown(served: &Arc<Served>, index: usize) -> (u32, u64) {
    let account = served.net.validators[index].account.address;
    let (_, stored) = served
        .committed
        .validators
        .get(&account)
        .expect("a validator")
        .keys
        .pending_consensus
        .clone()
        .expect("a pending key");
    let (status, body) = call(
        served,
        "/validator",
        json!({ "validator_identifier": { "name": validator_name(index) } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let shown = body["validator"]["keys"]["pending_consensus"]["active_from_round"]
        .as_u64()
        .expect("a round");
    let (_, list) = call(served, "/validator/list", json!({})).await;
    let listed = list["validators"]
        .as_array()
        .expect("a list")
        .iter()
        .find(|v| v["name"] == validator_name(index))
        .expect("listed");
    assert_eq!(
        listed["keys"]["pending_consensus"]["active_from_round"].as_u64(),
        Some(shown),
        "the list and the single route agree"
    );
    (stored, shown)
}

/// The pending key carried by the block at `height` has been enacted: validator `index` holds it
/// as its consensus key and has nothing pending.
fn enacted_at(served: &Served, index: usize, height: u32) {
    let account = served.net.validators[index].account.address;
    let record = served
        .committed
        .validators
        .get(&account)
        .expect("a validator");
    assert!(record.keys.pending_consensus.is_none(), "enacted");
    assert_eq!(record.keys.consensus.since, height);
}

#[tokio::test]
async fn a_key_carried_mid_round_takes_effect_in_the_next_round_after_missed_slots() {
    let mut served = Served::genesis_by_slot(3, 25);
    // The key is enacted by the block of slot 9 (round 4); its producer is not the updater.
    let updater = updater_other_than_producer_of(&served, 9);
    transfer_block(&mut served, Some(1));
    transfer_block(&mut served, Some(3));
    // Block 4, in slot 6 (round 3); slots 7 and 8 follow with a block in slot 7.
    update_block(&mut served, updater, Some(6));
    transfer_block(&mut served, Some(7));
    assert_eq!(served.state.round().number(), 3);
    let served = Arc::new(served);
    let (stored, shown) = stored_and_shown(&served, updater).await;
    // By height block 4 lies in round 2 and the stored round is 3; by slot it lies in round 3 and
    // the key takes effect from round 4.
    assert_eq!(stored, 3);
    assert_eq!(shown, 4);
    // The state agrees: the block that opens round 4 enacts the key.
    let mut served = Arc::into_inner(served).expect("the only handle");
    transfer_block(&mut served, Some(9));
    assert_eq!(served.state.round().number(), 4);
    enacted_at(&served, updater, 4);
}

#[tokio::test]
async fn a_key_carried_by_the_last_block_of_a_round_takes_effect_two_rounds_on_when_the_next_round_held_a_block()
 {
    let mut served = Served::genesis_by_slot(3, 25);
    // The key is enacted by the block of slot 9; its producer is not the updater.
    let updater = updater_other_than_producer_of(&served, 9);
    transfer_block(&mut served, Some(1));
    // Block 3 in slot 3 opens round 2 and carries the update; block 4 in slot 6 opens round 3, so
    // block 3 is the last of round 2 and round 3 (r + 1) holds a block.
    update_block(&mut served, updater, Some(3));
    transfer_block(&mut served, Some(6));
    assert_eq!(served.state.round().number(), 3);
    let served = Arc::new(served);
    let (stored, shown) = stored_and_shown(&served, updater).await;
    assert_eq!(stored, 3);
    assert_eq!(shown, 4);
    // Round 3 did not enact the key; the block that opens round 4 does.
    assert!(
        served
            .committed
            .validators
            .get(&served.net.validators[updater].account.address)
            .expect("a validator")
            .keys
            .pending_consensus
            .is_some()
    );
    let mut served = Arc::into_inner(served).expect("the only handle");
    transfer_block(&mut served, Some(9));
    assert_eq!(served.state.round().number(), 4);
    enacted_at(&served, updater, 3);
}

#[tokio::test]
async fn a_key_carried_by_the_last_block_of_a_round_takes_effect_two_rounds_on_when_the_next_round_is_empty()
 {
    // Block 3 in slot 5, the last slot of round 2, carries the update. Round 3 stays empty and the
    // block of slot 9 opens round 4, which is where the key takes effect; the figure is read
    // before that block, the only time a pending key is shown, and does not wait for it.
    let mut served = Served::genesis_by_slot(3, 25);
    let updater = updater_other_than_producer_of(&served, 9);
    transfer_block(&mut served, Some(1));
    update_block(&mut served, updater, Some(5));
    assert_eq!(served.state.round().number(), 2);
    let served = Arc::new(served);
    let (stored, shown) = stored_and_shown(&served, updater).await;
    assert_eq!(stored, 3);
    assert_eq!(shown, 4);
    let mut served = Arc::into_inner(served).expect("the only handle");
    transfer_block(&mut served, Some(9));
    assert_eq!(served.state.round().number(), 4);
    enacted_at(&served, updater, 3);
}

#[tokio::test]
async fn a_key_carried_by_the_tip_is_read_from_the_slot_and_then_from_the_next_block() {
    // Block 4 in slot 6 (round 3, which holds slots 6 to 8) carries the update and is the tip, after
    // missed slots: it is not known whether a block follows in round 3, and the figure is the one
    // for a block that is not the last of its round, round 4 (the stored round is 3).
    let mut served = Served::genesis_by_slot(3, 25);
    let updater = updater_other_than_producer_of(&served, 9);
    transfer_block(&mut served, Some(1));
    transfer_block(&mut served, Some(3));
    update_block(&mut served, updater, Some(6));
    let served = Arc::new(served);
    let (stored, shown) = stored_and_shown(&served, updater).await;
    assert_eq!((stored, shown), (3, 4));
    // A block in the last slot of round 3 is in the same round: block 4 is not the last block of
    // round 3, and the figure stays.
    let mut served = Arc::into_inner(served).expect("the only handle");
    transfer_block(&mut served, Some(8));
    let served = Arc::new(served);
    let (_, shown) = stored_and_shown(&served, updater).await;
    assert_eq!(shown, 4);
    // The block of slot 9 opens round 4, which enacts the key.
    let mut served = Arc::into_inner(served).expect("the only handle");
    transfer_block(&mut served, Some(9));
    assert_eq!(served.state.round().number(), 4);
    enacted_at(&served, updater, 4);
}
