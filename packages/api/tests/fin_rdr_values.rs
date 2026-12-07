//! The routes on a chain by slot with a milestone entry above height 1 and missed slots: the fee
//! floor of the next block, the values at the tip and the transactions of a stored block are read
//! from the entry that is in force for the block's round, not from the entry's position by height.
//!
//! Four seats make a round of four slots. Round 1 holds heights 1 to 4, round 2 holds heights 5 to 7
//! (slot 7 is missed), round 3 holds heights 8 to 11 and round 4 opens at height 12. The entry at
//! height 9 doubles the minimum fee, caps a transaction at 100 bytes and lowers the first donation
//! from 500 to 400 basis points, which every block shows in its block-level transaction. By height it would be in
//! force from height 9; by slot from height 12. A transfer in the block at height 10 is longer than
//! 100 bytes and was valid under the first entry. Every block is built by the production builders
//! and applied by the block processor.

mod common;

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use common::served::{NETWORK, Served};
use common::{Limits, Net, milestones_by_height_with, milestones_by_slot_with};
use heartwood_api::ApiConfig;
use heartwood_api::server::router;
use heartwood_kernel::Clock;
use heartwood_primitives::{Address, Hrp};
use serde_json::{Value, json};
use tower::ServiceExt;

const SEATS: u8 = 4;
const BLOCK_TIME: i64 = 8;
const FIRST_FEE: &str = "31250000000000";
const NEW_FEE: &str = "62500000000000";
const FIRST_DONATION: u128 = 500;
const NEW_DONATION: u128 = 400;

/// The slots of the blocks at heights 2 to 12.
const SLOTS: [u64; 11] = [1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12];

/// A clock the test sets.
struct SetClock(std::sync::atomic::AtomicI64);

impl Clock for SetClock {
    fn now_ms(&self) -> i64 {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// The chain up to the block at `height`, a transfer in the block at height 10.
fn chain_to(height: u32) -> Arc<Served> {
    Arc::new(build_chain(height))
}

/// [`chain_to`] before it is shared.
fn build_chain(height: u32) -> Served {
    let (first, second) = (
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
        Address::from_bytes([0x61; 32]).to_text(Hrp::Tice),
    );
    let later = format!(
        r#", {{"height": 9, "dynamicFees.minFee": "{NEW_FEE}", "block.maxTransactionBytes": 100,
        "donations": [{{"address": "{first}", "basisPoints": {NEW_DONATION}}},
        {{"address": "{second}", "basisPoints": 250}}]}}"#
    );
    let milestones = milestones_by_slot_with(SEATS, Limits::default(), 5, &later);
    let net = Net::with_milestones(SEATS, 3, milestones);
    let mut served = Served::from_net(net);
    for (index, slot) in SLOTS.iter().enumerate() {
        if served.state.height() >= height {
            break;
        }
        let transactions = match served.state.height() + 1 {
            10 => {
                let to = served.net.others[1].address;
                vec![served.net.transfer(&served.state, 0, to, 1_000)]
            }
            _ => Vec::new(),
        };
        let _ = index;
        served.add_block_in(&transactions, *slot);
    }
    assert_eq!(served.state.height(), height);
    served
}

async fn call(
    served: &Arc<Served>,
    clock_slot: i64,
    path: &str,
    mut body: Value,
) -> (StatusCode, Value) {
    body["network_identifier"] = json!({ "blockchain": "iceroot", "network": NETWORK });
    let epoch = i64::from(
        served
            .context(ApiConfig::new(([127, 0, 0, 1], 0).into()))
            .network
            .epoch_seconds,
    );
    let clock = SetClock(std::sync::atomic::AtomicI64::new(
        (epoch + clock_slot * BLOCK_TIME) * 1_000,
    ));
    let context = served.context_at(ApiConfig::new(([127, 0, 0, 1], 0).into()), Arc::new(clock));
    let request = Request::builder()
        .method("POST")
        .uri(format!("/api{path}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("a request");
    let response = router(context).oneshot(request).await.expect("an answer");
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, usize::MAX).await.expect("a body");
    (
        parts.status,
        serde_json::from_slice(&bytes).expect("a JSON answer"),
    )
}

#[tokio::test]
async fn the_fee_floor_of_the_next_block_is_that_of_the_round_the_clocks_slot_is_in() {
    let served = chain_to(11);
    // By height the block at height 12 is under the entry; by slot it is when it opens round 4.
    assert_eq!(
        served.net.milestones.at(12).min_fee.map(|f| f.to_string()),
        Some(NEW_FEE.into())
    );
    let min_fee = |body: &Value| body["fees"]["min_fee"].as_str().map(str::to_owned);
    // The clock is in slot 11, in round 3: the first entry.
    let (status, body) = call(&served, 11, "/network/fees", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(min_fee(&body).as_deref(), Some(FIRST_FEE), "{body}");
    // Slot 12 opens round 4, which takes the entry.
    let (_, body) = call(&served, 12, "/network/fees", json!({})).await;
    assert_eq!(min_fee(&body).as_deref(), Some(NEW_FEE), "{body}");
}

#[tokio::test]
async fn the_values_at_the_tip_and_the_applied_entries_follow_the_round_of_the_tip() {
    // The tip at height 10 is in round 3 (opened at height 8): the entry at height 9 is not applied.
    let served = chain_to(10);
    assert!(
        served
            .net
            .milestones
            .at(10)
            .min_fee
            .is_some_and(|f| f.to_string() == NEW_FEE)
    );
    let (status, body) = call(&served, 10, "/network/configuration", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["milestones"].as_array().map(Vec::len),
        Some(1),
        "{body}"
    );
    assert_eq!(body["next_milestone"]["height"], 9, "{body}");
    assert_eq!(body["milestone"]["dynamicFees.minFee"], FIRST_FEE, "{body}");
    // Round 4 opened at height 12: both entries are applied and the new fee shows.
    let served = chain_to(12);
    let (_, body) = call(&served, 12, "/network/configuration", json!({})).await;
    assert_eq!(
        body["milestones"].as_array().map(Vec::len),
        Some(2),
        "{body}"
    );
    assert_eq!(body["milestone"]["dynamicFees.minFee"], NEW_FEE, "{body}");
}

#[tokio::test]
async fn a_stored_block_is_read_under_the_entry_of_its_round() {
    let served = chain_to(12);
    // The transfer of the block at height 10 is longer than the new cap of 100 bytes, and the block
    // is in round 3, which the entry does not reach.
    let (status, body) = call(
        &served,
        12,
        "/block",
        json!({ "block_identifier": { "index": 10 } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let transactions = body["block"]["transactions"]
        .as_array()
        .expect("transactions");
    assert!(
        transactions
            .iter()
            .any(|t| t["metadata"]["type_name"] == "TRANSFER"),
        "{body}"
    );
    // The donation of the block is the reward at the basis points of the entry in force for the
    // block's round: the first entry's at heights 10 and 11 (round 3), the new one at height 12.
    for (height, basis_points) in [
        (10, FIRST_DONATION),
        (11, FIRST_DONATION),
        (12, NEW_DONATION),
    ] {
        let (status, body) = call(
            &served,
            12,
            "/block",
            json!({ "block_identifier": { "index": height } }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let reward: u128 = body["block"]["metadata"]["reward"]
            .as_str()
            .and_then(|text| text.parse().ok())
            .expect("a reward");
        assert_eq!(
            first_donation(&body),
            Some(reward * basis_points / 10_000),
            "height {height}: {body}"
        );
    }
}

/// The amount of the first `DONATION` of the block-level transaction in a `/block` answer.
fn first_donation(body: &Value) -> Option<u128> {
    let transactions = body["block"]["transactions"].as_array()?;
    let block_level = transactions
        .iter()
        .find(|each| each["metadata"]["kind"] == "block")?;
    let donation = block_level["operations"]
        .as_array()?
        .iter()
        .find(|operation| operation["type"] == "DONATION")?;
    donation["amount"]["value"].as_str()?.parse().ok()
}

#[tokio::test]
async fn on_a_chain_by_height_the_fee_floor_is_that_of_the_next_height() {
    // The entry at height 9 doubles the minimum fee and, with four seats, takes effect at height 9.
    // The block after the tip at height 8 is the block at height 9: the new floor, though the tip
    // itself was judged under the first.
    let later = format!(r#", {{"height": 9, "dynamicFees.minFee": "{NEW_FEE}"}}"#);
    let milestones = milestones_by_height_with(SEATS, Limits::default(), 5, &later);
    let mut served = Served::from_net(Net::with_milestones(SEATS, 1, milestones));
    let min_fee = |body: &Value| body["fees"]["min_fee"].as_str().map(str::to_owned);
    while served.state.height() < 8 {
        served.add_block(&[]);
    }
    let served = Arc::new(served);
    let (status, body) = call(&served, 0, "/network/fees", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(min_fee(&body).as_deref(), Some(NEW_FEE), "{body}");
    // The tip at height 7: the next block is the block at height 8, under the first entry.
    let mut served = Served::from_net(Net::with_milestones(
        SEATS,
        1,
        milestones_by_height_with(SEATS, Limits::default(), 5, &later),
    ));
    while served.state.height() < 7 {
        served.add_block(&[]);
    }
    let served = Arc::new(served);
    let (_, body) = call(&served, 0, "/network/fees", json!({})).await;
    assert_eq!(min_fee(&body).as_deref(), Some(FIRST_FEE), "{body}");
}

#[tokio::test]
async fn a_pooled_transaction_is_shown_across_the_start_of_a_round_under_another_entry() {
    // The pool admitted a transfer under the first entry (round 3). The tip is at height 11, in
    // round 3, and the clock is in slot 12, which opens round 4 under the entry that caps a
    // transaction at 100 bytes: the transfer is longer, and is still shown.
    let mut served = build_chain(11);
    let to = served.net.others[0].address;
    let pooled = served.net.transfer(&served.state, 1, to, 1_000);
    assert!(pooled.bytes().len() > 100);
    let id = pooled.id().0;
    served.pool_bytes.insert(id, pooled.bytes().to_vec());
    let served = Arc::new(served);
    for slot in [11, 12] {
        let (status, body) = call(
            &served,
            slot,
            "/mempool/transaction",
            json!({ "transaction_identifier": { "hash": heartwood_primitives::hex::encode(&id) } }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "slot {slot}: {body}");
        assert_eq!(body["transaction"]["metadata"]["kind"], "transaction");
    }
}
