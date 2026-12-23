//! The state routes over a served in-process chain: the genesis block and four more blocks
//! built with the production builders, signed with real keys and applied by the block
//! processor, then read through the router in process (no socket, no process).
//!
//! The chain: 3 seats, 3 validators and 25 funded accounts.
//! Block 2: `others[0]` votes 60 % / 40 % for `validatora` / `validatorb`, `others[1]` registers
//! the name `holdername`, `others[2]` registers a second key, `others[3]` becomes a 2-of-3
//! multisig account, `validatorb` declares reward terms, and `others[6]` sends 2,000,000 ROOT to
//! `others[5]`, which puts it above 5 % of the supply.
//! Block 3 (the last of round 1): `others[5]` votes for `validatora`. Block 4: `validatorc`
//! updates its consensus key. Block 5: a transfer. The tip is block 5, in round 2.

mod common;

use std::sync::{Arc, OnceLock};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use common::served::{NETWORK, Served};
use heartwood_api::ApiConfig;
use heartwood_api::server::router;
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::public_key_of;
use heartwood_pool::VersionEntry;
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, AnySecretKey, AssetId, Hrp, KeyRole};
use serde_json::{Value, json};
use tower::ServiceExt;

const ROOT: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The chain and the keys the tests compare with.
struct Scenario {
    served: Arc<Served>,
    second: AnySecretKey,
    new_consensus: AnySecretKey,
    multisig: Vec<AnySecretKey>,
    /// The ROOT balance of `others[0]` when round 2 started.
    voter_balance_at_snapshot: u128,
}

fn key() -> AnySecretKey {
    AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"))
}

fn build() -> Scenario {
    let mut served = Served::genesis(3, 25);
    let net_validators: Vec<Address> = served
        .net
        .validators
        .iter()
        .map(|v| v.account.address)
        .collect();
    let second = key();
    let multisig = vec![key(), key(), key()];
    let new_consensus = key();
    let hrp_payout = served.net.others[4].address;

    // Block 2.
    let transactions = {
        let net = &served.net;
        let state = &served.state;
        let vote = net.signed(state, &net.others[0], &|b: &Builder<'_>| {
            b.vote(&[("validatora", 6_000), ("validatorb", 4_000)])
                .expect("a vote")
        });
        let name = net.signed(state, &net.others[1], &|b| {
            b.name_register("holdername").expect("a name")
        });
        let register_second = net.signed(state, &net.others[2], &|b| {
            b.second_key_register(b.prove(KeyRole::Second, &second).expect("proof"))
                .expect("a second key")
        });
        let members: Vec<_> = multisig.iter().map(public_key_of).collect();
        let register_multisig = net.signed(state, &net.others[3], &|b| {
            b.multisig_register(2, &members).expect("a multisig")
        });
        let terms = net.signed(state, &net.validators[1].account, &|b| {
            b.share_declare(2_500, 7, hrp_payout).expect("terms")
        });
        let big = net.transfer(
            state,
            6,
            net.others[5].address,
            2_000_000_000_000_000_000_000_000,
        );
        vec![vote, name, register_second, register_multisig, terms, big]
    };
    served.add_block(&transactions);

    // Block 3, the last block of round 1.
    let transactions = {
        let net = &served.net;
        let state = &served.state;
        let big_vote = net.signed(state, &net.others[5], &|b| {
            b.vote(&[("validatora", 10_000)]).expect("a vote")
        });
        let transfer = net.transfer(state, 0, net.others[1].address, 1_000);
        vec![big_vote, transfer]
    };
    served.add_block(&transactions);
    let voter_balance_at_snapshot = served
        .state
        .ledger()
        .account(&served.net.others[0].address)
        .map(|a| a.balance(AssetId::ROOT).units())
        .expect("the voter");
    assert_eq!(served.state.round().number(), 2);

    // Block 4.
    let transactions = {
        let net = &served.net;
        let update = net.signed(&served.state, &net.validators[2].account, &|b| {
            b.validator_update(
                KeyRole::Consensus,
                b.prove(KeyRole::Consensus, &new_consensus).expect("proof"),
            )
            .expect("an update")
        });
        vec![update]
    };
    served.add_block(&transactions);

    // Block 5.
    let transactions = {
        let net = &served.net;
        vec![net.transfer(&served.state, 0, net.others[1].address, 2_000)]
    };
    served.add_block(&transactions);

    served.attestations.insert(
        net_validators[0],
        VersionEntry {
            validator: *net_validators[0].as_bytes(),
            round: 2,
            version: "0.2.0".into(),
        },
    );
    let pooled_sender = served.net.others[4].address;
    served.pooled.insert(pooled_sender, 3);
    Scenario {
        served: Arc::new(served),
        second,
        new_consensus,
        multisig,
        voter_balance_at_snapshot,
    }
}

fn scenario() -> &'static Scenario {
    static SCENARIO: OnceLock<Scenario> = OnceLock::new();
    SCENARIO.get_or_init(build)
}

fn app() -> Router {
    router(
        scenario()
            .served
            .context(ApiConfig::new(([127, 0, 0, 1], 0).into())),
    )
}

fn network() -> Value {
    json!({ "blockchain": "iceroot", "network": NETWORK })
}

/// `body` with the network named, posted to `path`.
async fn call(path: &str, body: Value) -> (StatusCode, Value) {
    call_on(app(), path, body).await
}

async fn call_on(router: Router, path: &str, mut body: Value) -> (StatusCode, Value) {
    body["network_identifier"] = network();
    let request = Request::builder()
        .method("POST")
        .uri(format!("/api{path}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("a request");
    let response = router.oneshot(request).await.expect("an answer");
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, usize::MAX).await.expect("a body");
    (
        parts.status,
        serde_json::from_slice(&bytes).expect("a JSON answer"),
    )
}

fn address_text(address: &Address) -> String {
    address.to_text(Hrp::Tice)
}

fn other(index: usize) -> String {
    address_text(&scenario().served.net.others[index].address)
}

fn validator_address(index: usize) -> String {
    address_text(&scenario().served.net.validators[index].account.address)
}

fn key_id_of(secret: &AnySecretKey) -> String {
    heartwood_primitives::hex::encode(&public_key_of(secret).key_id().0)
}

fn tip_hash() -> String {
    heartwood_primitives::hex::encode(scenario().served.committed.tip.id.as_bytes())
}

fn balance_of(index: usize) -> u128 {
    let served = &scenario().served;
    served
        .state
        .ledger()
        .account(&served.net.others[index].address)
        .map(|a| a.balance(AssetId::ROOT).units())
        .expect("an account")
}

/// The refusal and the field of an `invalid_request` answer.
fn refusal(body: &Value) -> (&str, &str) {
    (
        body["details"]["refusal"].as_str().unwrap_or(""),
        body["details"]["field"].as_str().unwrap_or(""),
    )
}

fn account(index: usize) -> Value {
    json!({ "address": other(index) })
}

fn assert_stamp(body: &Value) {
    assert_eq!(body["block_identifier"]["index"], 5, "{body}");
    assert_eq!(body["block_identifier"]["hash"], tip_hash(), "{body}");
    // The epoch of the test network is 2026-01-01T00:00:00Z; block 5 is in slot 5 or later.
    let seconds = scenario().served.committed.tip.timestamp;
    assert_eq!(
        body["timestamp"],
        (1_767_225_600_u64 + u64::from(seconds)) * 1000,
        "{body}"
    );
}

// ---------------------------------------------------------------- /account/balance

#[tokio::test]
async fn the_balance_of_an_account_is_its_root_in_base_units_with_the_nonce() {
    let (status, body) = call(
        "/account/balance",
        json!({ "account_identifier": account(0) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_stamp(&body);
    let balances = body["balances"].as_array().expect("balances");
    assert_eq!(balances.len(), 1);
    assert_eq!(balances[0]["value"], balance_of(0).to_string());
    assert_eq!(balances[0]["currency"]["symbol"], "ROOT");
    assert_eq!(balances[0]["currency"]["decimals"], 18);
    assert_eq!(balances[0]["currency"]["metadata"]["asset_id"], ROOT);
    // The vote, and two transfers.
    assert_eq!(body["metadata"], json!({ "nonce": "3", "exists": true }));
}

#[tokio::test]
async fn at_most_one_hundred_currencies_may_be_asked_for() {
    let root = json!({ "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": ROOT } });
    let (status, body) = call(
        "/account/balance",
        json!({ "account_identifier": account(0), "currencies": vec![root.clone(); 100] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["balances"].as_array().map(Vec::len), Some(100));
    let (status, body) = call(
        "/account/balance",
        json!({ "account_identifier": account(0), "currencies": vec![root; 101] }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(refusal(&body), ("bad_number", "currencies"));
}

#[tokio::test]
async fn an_address_that_was_never_credited_has_a_zero_root_balance_and_does_not_exist() {
    let stranger = address_text(&common::actor().address);
    let (status, body) = call(
        "/account/balance",
        json!({ "account_identifier": { "address": stranger } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["balances"][0]["value"], "0");
    assert_eq!(body["metadata"], json!({ "nonce": "0", "exists": false }));
}

#[tokio::test]
async fn the_requested_currencies_are_answered_in_request_order() {
    let root = json!({ "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": ROOT } });
    let (status, body) = call(
        "/account/balance",
        json!({ "account_identifier": account(0), "currencies": [root.clone(), root] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["balances"].as_array().map(Vec::len), Some(2));
    // An empty list asks for nothing.
    let (_, body) = call(
        "/account/balance",
        json!({ "account_identifier": account(0), "currencies": [] }),
    )
    .await;
    assert_eq!(body["balances"], json!([]));
}

#[tokio::test]
async fn a_currency_that_is_unknown_or_differs_from_the_asset_is_refused() {
    let unknown =
        json!({ "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": "11".repeat(32) } });
    let (status, body) = call(
        "/account/balance",
        json!({ "account_identifier": account(0), "currencies": [unknown] }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], 1005);
    for currency in [
        json!({ "symbol": "ROOT", "decimals": 8, "metadata": { "asset_id": ROOT } }),
        json!({ "symbol": "ICE", "decimals": 18, "metadata": { "asset_id": ROOT } }),
    ] {
        let (status, body) = call(
            "/account/balance",
            json!({ "account_identifier": account(0), "currencies": [currency] }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], 1006, "{body}");
    }
    // A currency without its asset id is a missing field.
    let (_, body) = call(
        "/account/balance",
        json!({ "account_identifier": account(0), "currencies": [{ "symbol": "ROOT", "decimals": 18 }] }),
    )
    .await;
    assert_eq!(refusal(&body), ("missing_field", "currencies[0].metadata"));
}

#[tokio::test]
async fn the_relay_reads_the_tip_and_says_so_for_any_other_block() {
    let served = &scenario().served;
    let block4 = served
        .committed
        .last_blocks
        .iter()
        .find(|b| b.block.height == 4)
        .expect("block 4");
    let hash4 = heartwood_primitives::hex::encode(&block4.block.id);
    // The tip by index, by hash, and by both.
    for block in [
        json!({ "index": 5 }),
        json!({ "hash": tip_hash() }),
        json!({ "index": 5, "hash": tip_hash() }),
    ] {
        let (status, body) = call(
            "/account/balance",
            json!({ "account_identifier": account(0), "block_identifier": block }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    // An earlier block of the chain: no history on the relay.
    for block in [
        json!({ "index": 4 }),
        json!({ "hash": hash4 }),
        json!({ "index": 1 }),
    ] {
        let (status, body) = call(
            "/account/balance",
            json!({ "account_identifier": account(0), "block_identifier": block }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], 1008, "{body}");
    }
    // A block that is not on the chain.
    for block in [
        json!({ "index": 6 }),
        json!({ "index": 0 }),
        json!({ "hash": "22".repeat(32) }),
    ] {
        let (status, body) = call(
            "/account/balance",
            json!({ "account_identifier": account(0), "block_identifier": block }),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["code"], 2000, "{body}");
    }
    // Two identifiers that name different blocks.
    let (status, body) = call(
        "/account/balance",
        json!({ "account_identifier": account(0), "block_identifier": { "index": 5, "hash": hash4 } }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], 1004, "{body}");
}

#[tokio::test]
async fn an_address_of_another_network_and_a_sub_account_are_refused() {
    let address = scenario().served.net.others[0].address;
    let (status, body) = call(
        "/account/balance",
        json!({ "account_identifier": { "address": address.to_text(Hrp::Ice) } }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        refusal(&body),
        ("wrong_network", "account_identifier.address")
    );
    let (status, body) = call(
        "/account/balance",
        json!({ "account_identifier": { "address": other(0), "sub_account": { "address": "x" } } }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], 1007, "{body}");
}

// ---------------------------------------------------------------- /account/all-balances

#[tokio::test]
async fn all_balances_lists_the_spendable_balances() {
    let (status, body) = call(
        "/account/all-balances",
        json!({ "account_identifier": account(0) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_stamp(&body);
    let lists = body["account_balances"].as_array().expect("a list");
    assert_eq!(lists.len(), 1);
    assert_eq!(lists[0]["balance_type"], "spendable");
    assert_eq!(lists[0]["balances"][0]["value"], balance_of(0).to_string());
    assert_eq!(lists[0]["metadata"], json!({}));
    // A block before the tip is refused as for the balance.
    let (_, body) = call(
        "/account/all-balances",
        json!({ "account_identifier": account(0), "block_identifier": { "index": 2 } }),
    )
    .await;
    assert_eq!(body["code"], 1008, "{body}");
}

// ---------------------------------------------------------------- /account/details

#[tokio::test]
async fn the_details_of_an_account_with_a_key_a_vote_and_a_name() {
    let (status, body) = call(
        "/account/details",
        json!({ "account_identifier": account(0) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_stamp(&body);
    assert_eq!(body["address"], other(0));
    assert_eq!(body["exists"], true);
    assert_eq!(body["nonce"], "3");
    assert_eq!(body["mempool_nonce"], "3");
    let secret = &scenario().served.net.others[0].secret;
    assert_eq!(
        body["authentication"],
        json!({ "state": "key", "key_id": key_id_of(secret) })
    );
    assert_eq!(
        body["vote"],
        json!([
            { "validator": "validatora", "basis_points": 6000 },
            { "validator": "validatorb", "basis_points": 4000 },
        ])
    );
    assert_eq!(body["ever_validator"], false);
    assert!(body.get("name").is_none() && body.get("validator").is_none());
    // With the keys.
    let (_, body) = call(
        "/account/details",
        json!({ "account_identifier": account(0), "include_keys": true }),
    )
    .await;
    assert_eq!(
        body["authentication"]["key"],
        heartwood_primitives::hex::encode(public_key_of(secret).as_bytes())
    );
    // The name.
    let (_, body) = call(
        "/account/details",
        json!({ "account_identifier": account(1) }),
    )
    .await;
    assert_eq!(body["name"], "holdername");
}

#[tokio::test]
async fn the_authentication_states_of_the_other_accounts() {
    let scenario = scenario();
    let (_, body) = call(
        "/account/details",
        json!({ "account_identifier": account(2) }),
    )
    .await;
    assert_eq!(body["authentication"]["state"], "key_and_second");
    assert_eq!(
        body["authentication"]["second_key_id"],
        key_id_of(&scenario.second)
    );
    assert!(body["authentication"].get("second_key").is_none());
    let (_, body) = call(
        "/account/details",
        json!({ "account_identifier": account(2), "include_keys": true }),
    )
    .await;
    assert_eq!(
        body["authentication"]["second_key"],
        heartwood_primitives::hex::encode(public_key_of(&scenario.second).as_bytes())
    );
    let (_, body) = call(
        "/account/details",
        json!({ "account_identifier": account(3) }),
    )
    .await;
    assert_eq!(body["authentication"]["state"], "multisig");
    assert_eq!(body["authentication"]["threshold"], 2);
    let members = body["authentication"]["members"]
        .as_array()
        .expect("members");
    assert_eq!(members.len(), 3);
    for (index, member) in members.iter().enumerate() {
        assert_eq!(member["member"], index);
        assert_eq!(member["key_id"], key_id_of(&scenario.multisig[index]));
        assert!(member.get("public_key").is_none());
    }
    // An account that only received has no key on record, and the pool's nonce is shown.
    let (_, body) = call(
        "/account/details",
        json!({ "account_identifier": account(4) }),
    )
    .await;
    assert_eq!(body["exists"], true);
    assert_eq!(body["nonce"], "0");
    assert_eq!(body["mempool_nonce"], "3");
    assert_eq!(body["authentication"], json!({ "state": "none" }));
}

#[tokio::test]
async fn a_validator_account_shows_its_validator_and_a_stranger_does_not_exist() {
    let (_, body) = call(
        "/account/details",
        json!({ "account_identifier": { "address": validator_address(0) } }),
    )
    .await;
    assert_eq!(
        body["validator"],
        json!({ "name": "validatora", "status": "active" })
    );
    assert_eq!(body["ever_validator"], true);
    assert_eq!(body["name"], "validatora");
    let stranger = address_text(&common::actor().address);
    let (status, body) = call(
        "/account/details",
        json!({ "account_identifier": { "address": stranger } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["exists"], false);
    assert_eq!(body["nonce"], "0");
    assert_eq!(body["mempool_nonce"], "0");
    assert_eq!(body["authentication"], json!({ "state": "none" }));
    assert_eq!(body["ever_validator"], false);
    // A missing identifier is refused.
    let (_, body) = call("/account/details", json!({})).await;
    assert_eq!(refusal(&body), ("missing_field", "account_identifier"));
}

// ---------------------------------------------------------------- /validator/list and /validator

/// The shares of a 60 % / 40 % vote by the split rule of the specification: each entry gets the
/// floor of its part, and the units left over go one each to the first entries.
fn split_6040(balance: u128) -> (u128, u128) {
    let first = balance * 6_000 / 10_000;
    let second = balance * 4_000 / 10_000;
    let leftover = balance - first - second;
    assert!(leftover < 2);
    (first + leftover, second)
}

fn weight_split(balance: u128, basis_points: u128) -> u128 {
    let (first, second) = split_6040(balance);
    if basis_points == 6_000 { first } else { second }
}

#[tokio::test]
async fn the_validators_are_listed_by_rank_with_keys_terms_ranking_and_attestation() {
    let scenario = scenario();
    let (status, body) = call("/validator/list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_stamp(&body);
    assert_eq!(body["total_count"], 3);
    assert!(body.get("next_offset").is_none());
    let list = body["validators"].as_array().expect("validators");
    let names: Vec<&str> = list
        .iter()
        .map(|v| v["name"].as_str().unwrap_or(""))
        .collect();
    // validatora holds 60 % of one voter's balance, validatorb 40 %, validatorc nothing.
    assert_eq!(names, ["validatora", "validatorb", "validatorc"]);
    let weight_a = weight_split(scenario.voter_balance_at_snapshot, 6_000);
    let weight_b = weight_split(scenario.voter_balance_at_snapshot, 4_000);
    assert_eq!(
        list[0]["ranking"],
        json!({ "round": 2, "rank": 1, "within_cutoff": true, "seated": true, "vote_weight": weight_a.to_string(), "voters": 1 })
    );
    assert_eq!(
        list[1]["ranking"],
        json!({ "round": 2, "rank": 2, "within_cutoff": true, "seated": true, "vote_weight": weight_b.to_string(), "voters": 1 })
    );
    assert_eq!(
        list[2]["ranking"],
        json!({ "round": 2, "rank": 3, "within_cutoff": true, "seated": true, "vote_weight": "0", "voters": 0 })
    );
    for (index, entry) in list.iter().enumerate() {
        assert_eq!(entry["address"], validator_address(index));
        assert_eq!(entry["status"], "active");
        assert_eq!(entry["registration_height"], 1);
        let validator = &scenario.served.net.validators[index];
        assert_eq!(
            entry["keys"]["consensus"],
            json!({ "key_id": key_id_of(&validator.consensus), "since_height": 1 })
        );
        assert_eq!(entry["keys"]["node"]["since_height"], 1);
        assert_eq!(
            entry["keys"]["node"]["key_id"].as_str().map(str::len),
            Some(64)
        );
        assert!(entry["keys"]["consensus"].get("public_key").is_none());
    }
    // The pending consensus key of validatorc and the terms of validatorb.
    assert!(list[0]["keys"].get("pending_consensus").is_none());
    assert_eq!(
        list[2]["keys"]["pending_consensus"],
        json!({ "key_id": key_id_of(&scenario.new_consensus), "since_height": 4, "active_from_round": 3 })
    );
    assert!(list[0].get("terms").is_none());
    assert_eq!(
        list[1]["terms"],
        json!({
            "share_basis_points": 2500, "interval_days": 7,
            "payout_address": other(4), "change_height": 2,
        })
    );
    // Only the first validator has an attestation.
    assert_eq!(
        list[0]["attestation"],
        json!({ "round": 2, "software_version": "0.2.0" })
    );
    assert!(list[1].get("attestation").is_none());
    // This view has no pool policy. It can report the attestation but cannot predict refusal.
    assert!(list.iter().all(|v| v.get("vote_offline").is_none()));
}

#[tokio::test]
async fn a_validator_reports_its_own_release_independently_of_the_serving_node() {
    let mut served = Served::genesis(2, 0);
    for (validator, version) in served
        .net
        .validators
        .iter()
        .zip(["0.1.0+hw.v0.1.0-testnet.7", "0.1.0"])
    {
        let account = validator.account.address;
        served.attestations.insert(
            account,
            VersionEntry {
                validator: *account.as_bytes(),
                round: 1,
                version: version.into(),
            },
        );
    }
    let mut context = Arc::new(served).context(ApiConfig::new(([127, 0, 0, 1], 0).into()));
    Arc::get_mut(&mut context).unwrap().release = Some("v0.2.0-testnet.1");
    let app = router(context);
    let (_, status) = call_on(app.clone(), "/network/status", json!({})).await;
    assert_eq!(status["metadata"]["software_version"], "0.2.1");
    assert_eq!(status["metadata"]["release"], "v0.2.0-testnet.1");
    let (_, options) = call_on(app.clone(), "/network/options", json!({})).await;
    assert_eq!(options["version"]["node_version"], "0.2.1");
    let (_, list) = call_on(app.clone(), "/validator/list", json!({})).await;
    let tagged = json!({ "round": 1, "software_version": "0.1.0", "release": "v0.1.0-testnet.7" });
    assert_eq!(list["validators"][0]["attestation"], tagged);
    assert_eq!(
        list["validators"][1]["attestation"],
        json!({ "round": 1, "software_version": "0.1.0" })
    );
    let (_, one) = call_on(
        app,
        "/validator",
        json!({ "validator_identifier": { "name": "validatora" } }),
    )
    .await;
    assert_eq!(one["validator"]["attestation"], tagged);
    assert!(one["validator"].get("vote_offline").is_none());
}

#[tokio::test]
async fn the_keys_are_shown_when_asked_for() {
    let scenario = scenario();
    let (_, body) = call("/validator/list", json!({ "include_keys": true })).await;
    let first = &body["validators"][0]["keys"];
    let consensus = &scenario.served.net.validators[0].consensus;
    assert_eq!(
        first["consensus"]["public_key"],
        heartwood_primitives::hex::encode(public_key_of(consensus).as_bytes())
    );
    assert_eq!(
        first["node"]["public_key"].as_str().map(str::len),
        Some(1952 * 2)
    );
    let pending = &body["validators"][2]["keys"]["pending_consensus"];
    assert_eq!(
        pending["public_key"],
        heartwood_primitives::hex::encode(public_key_of(&scenario.new_consensus).as_bytes())
    );
}

#[tokio::test]
async fn the_list_filters_by_status_and_pages() {
    let (_, body) = call("/validator/list", json!({ "status": ["active"] })).await;
    assert_eq!(body["total_count"], 3);
    let (status, body) = call(
        "/validator/list",
        json!({ "status": ["resigned_temporary", "resigned_permanent"] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["total_count"], 0);
    assert_eq!(body["validators"], json!([]));
    // An empty filter is every status.
    let (_, body) = call("/validator/list", json!({ "status": [] })).await;
    assert_eq!(body["total_count"], 3);
    let (_, body) = call("/validator/list", json!({ "limit": 2 })).await;
    assert_eq!(body["validators"].as_array().map(Vec::len), Some(2));
    assert_eq!(body["total_count"], 3);
    assert_eq!(body["next_offset"], 2);
    let (_, body) = call("/validator/list", json!({ "limit": 2, "offset": 2 })).await;
    assert_eq!(body["validators"].as_array().map(Vec::len), Some(1));
    assert_eq!(body["validators"][0]["name"], "validatorc");
    assert!(body.get("next_offset").is_none());
    let (_, body) = call("/validator/list", json!({ "offset": 50 })).await;
    assert_eq!(body["validators"], json!([]));
    assert_eq!(body["total_count"], 3);
}

#[tokio::test]
async fn a_page_size_over_the_limit_is_refused() {
    for (field, value) in [("limit", 101), ("limit", 0), ("offset", 1_000_001)] {
        let (status, body) = call("/validator/list", json!({ field: value })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(refusal(&body), ("bad_number", field));
    }
}

#[tokio::test]
async fn one_validator_by_name_or_by_address() {
    let (status, by_name) = call(
        "/validator",
        json!({ "validator_identifier": { "name": "validatorb" } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_name}");
    assert_stamp(&by_name);
    assert_eq!(by_name["validator"]["name"], "validatorb");
    assert_eq!(by_name["validator"]["address"], validator_address(1));
    let (_, by_address) = call(
        "/validator",
        json!({ "validator_identifier": { "address": validator_address(1) } }),
    )
    .await;
    assert_eq!(by_address["validator"], by_name["validator"]);
    // The same object as in the list.
    let (_, list) = call("/validator/list", json!({})).await;
    assert_eq!(list["validators"][1], by_name["validator"]);
}

#[tokio::test]
async fn an_unknown_validator_and_a_malformed_identifier_are_refused() {
    // A well-formed name and the address of an account that is not a validator.
    for identifier in [json!({ "name": "nobody" }), json!({ "address": other(0) })] {
        let (status, body) =
            call("/validator", json!({ "validator_identifier": identifier })).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["code"], 2002);
    }
    let (_, body) = call(
        "/validator",
        json!({ "validator_identifier": { "name": "Bad" } }),
    )
    .await;
    assert_eq!(refusal(&body), ("bad_name", "validator_identifier.name"));
    // Neither, and both.
    let (_, body) = call("/validator", json!({ "validator_identifier": {} })).await;
    assert_eq!(
        refusal(&body),
        ("missing_field", "validator_identifier.name")
    );
    let (_, body) = call(
        "/validator",
        json!({ "validator_identifier": { "name": "validatora", "address": validator_address(0) } }),
    )
    .await;
    assert_eq!(
        refusal(&body),
        ("unknown_field", "validator_identifier.address")
    );
}

// ---------------------------------------------------------------- /validator/voters

#[tokio::test]
async fn the_voters_of_a_validator_are_ordered_by_weight_and_show_who_counts() {
    let (status, body) = call(
        "/validator/voters",
        json!({ "validator_identifier": { "name": "validatora" } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_stamp(&body);
    assert_eq!(body["total_count"], 2);
    let voters = body["voters"].as_array().expect("voters");
    // others[5] is above 5 % of the supply: its whole balance is its share, and it does not count.
    assert_eq!(
        voters[0],
        json!({
            "address": other(5), "balance": balance_of(5).to_string(), "basis_points": 10_000,
            "weight": balance_of(5).to_string(), "counts": false,
        })
    );
    assert_eq!(
        voters[1],
        json!({
            "address": other(0), "balance": balance_of(0).to_string(), "basis_points": 6_000,
            "weight": weight_split(balance_of(0), 6_000).to_string(), "counts": true,
        })
    );
    let (_, body) = call(
        "/validator/voters",
        json!({ "validator_identifier": { "address": validator_address(1) } }),
    )
    .await;
    assert_eq!(body["total_count"], 1);
    assert_eq!(body["voters"][0]["address"], other(0));
    assert_eq!(body["voters"][0]["basis_points"], 4_000);
    assert_eq!(
        body["voters"][0]["weight"],
        weight_split(balance_of(0), 4_000).to_string()
    );
}

#[tokio::test]
async fn a_validator_without_voters_has_an_empty_list_and_the_list_pages() {
    let (status, body) = call(
        "/validator/voters",
        json!({ "validator_identifier": { "name": "validatorc" } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["voters"], json!([]));
    assert_eq!(body["total_count"], 0);
    let (_, body) = call(
        "/validator/voters",
        json!({ "validator_identifier": { "name": "validatora" }, "limit": 1 }),
    )
    .await;
    assert_eq!(body["voters"].as_array().map(Vec::len), Some(1));
    assert_eq!(body["next_offset"], 1);
    assert_eq!(body["total_count"], 2);
}

#[tokio::test]
async fn the_voters_of_an_unknown_validator_and_a_page_over_the_limit_are_refused() {
    let (status, body) = call(
        "/validator/voters",
        json!({ "validator_identifier": { "name": "nobody" } }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], 2002);
    let (status, body) = call(
        "/validator/voters",
        json!({ "validator_identifier": { "name": "validatora" }, "limit": 101 }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refusal(&body), ("bad_number", "limit"));
    let (_, body) = call("/validator/voters", json!({})).await;
    assert_eq!(refusal(&body), ("missing_field", "validator_identifier"));
}

// ---------------------------------------------------------------- /round/validators

#[tokio::test]
async fn the_round_shows_the_seated_validators_in_rank_order_with_their_forging_positions() {
    let served = &scenario().served;
    let (status, body) = call("/round/validators", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_stamp(&body);
    assert_eq!(body["round"], 2);
    // Round 2 is heights 4 to 6 on three seats; blocks 4 and 5 are in.
    assert_eq!(body["first_height"], 4);
    assert_eq!(body["seats"], 3);
    let seated = body["validators"].as_array().expect("validators");
    let names: Vec<&str> = seated
        .iter()
        .map(|v| v["name"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(names, ["validatora", "validatorb", "validatorc"]);
    let order = served.state.round().order().to_vec();
    let mut produced = 0;
    for (index, entry) in seated.iter().enumerate() {
        assert_eq!(entry["rank"], index + 1);
        assert_eq!(entry["address"], validator_address(index));
        let account = served.net.validators[index].account.address;
        let position = order.iter().position(|a| *a == account).expect("seated");
        assert_eq!(entry["forging_position"], position);
        produced += entry["blocks_produced"].as_u64().unwrap_or(0);
    }
    assert_eq!(produced, 2);
    // The current round named is the same answer.
    let (_, named) = call("/round/validators", json!({ "round": 2 })).await;
    assert_eq!(named, body);
}

#[tokio::test]
async fn a_round_other_than_the_current_one_is_not_found_with_the_current_round() {
    for round in [1, 3, 0] {
        let (status, body) = call("/round/validators", json!({ "round": round })).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["code"], 2005);
        assert_eq!(body["details"]["current_round"], 2);
    }
    let (status, body) = call("/round/validators", json!({ "round": 4_294_967_296_u64 })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refusal(&body), ("bad_number", "round"));
}

// ---------------------------------------------------------------- /name

#[tokio::test]
async fn a_name_shows_its_holder_and_its_history() {
    let (status, body) = call("/name", json!({ "name": "holdername" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_stamp(&body);
    assert_eq!(
        body["name"],
        json!({
            "name": "holdername", "holder": other(1), "registration_height": 2,
            "transfer_count": 0, "last_claim_height": 0, "validator": false,
        })
    );
    // The name of a validator never moves.
    let (_, body) = call("/name", json!({ "name": "validatora" })).await;
    assert_eq!(body["name"]["holder"], validator_address(0));
    assert_eq!(body["name"]["registration_height"], 1);
    assert_eq!(body["name"]["validator"], true);
}

#[tokio::test]
async fn a_name_that_is_not_held_and_one_that_is_not_a_name_are_refused() {
    let (status, body) = call("/name", json!({ "name": "nobodyhere" })).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], 2003);
    for name in ["Holder", "", "holder1", "abcdefghijklmnopqrstu"] {
        let (status, body) = call("/name", json!({ "name": name })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(refusal(&body), ("bad_name", "name"), "{name}");
    }
    let (_, body) = call("/name", json!({})).await;
    assert_eq!(refusal(&body), ("missing_field", "name"));
}

// ---------------------------------------------------------------- /asset/list and /asset

fn assert_root_asset(asset: &Value) {
    let supply = &scenario().served.state.ledger().supply();
    let counters = supply.get(&AssetId::ROOT).expect("ROOT");
    assert_eq!(asset["currency"]["symbol"], "ROOT");
    assert_eq!(asset["currency"]["metadata"]["asset_id"], ROOT);
    assert_eq!(
        asset["counters"]["issued"],
        counters.issued.units().to_string()
    );
    assert_eq!(
        asset["counters"]["burned"],
        counters.burned.units().to_string()
    );
    assert_eq!(asset["counters"]["migrated_out"], "0");
    assert_eq!(
        asset["counters"]["hosted"],
        counters.hosted.units().to_string()
    );
    // supply = issued - burned - migrated_out, which is hosted.
    let issued = counters.issued.units();
    let burned = counters.burned.units();
    assert_eq!(asset["supply"], (issued - burned).to_string());
    assert_eq!(asset["supply"], asset["counters"]["hosted"]);
    let root = counters.root.expect("ROOT subtotals");
    assert_eq!(
        asset["root"],
        json!({
            "block_rewards": root.block_rewards.units().to_string(),
            "burned_fees": root.burned_fees.units().to_string(),
            "donations": root.donations.units().to_string(),
        })
    );
    // Five blocks were produced after the genesis block, so ROOT was issued as rewards.
    assert_ne!(asset["root"]["block_rewards"], "0");
}

#[tokio::test]
async fn the_asset_list_and_the_asset_show_the_counters_of_root() {
    let (status, body) = call("/asset/list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_stamp(&body);
    assert_eq!(body["total_count"], 1);
    assert!(body.get("next_offset").is_none());
    assert_root_asset(&body["assets"][0]);
    let (status, body) = call("/asset", json!({ "asset_id": ROOT })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_stamp(&body);
    assert_root_asset(&body["asset"]);
    let (_, body) = call("/asset/list", json!({ "offset": 1 })).await;
    assert_eq!(body["assets"], json!([]));
    assert_eq!(body["total_count"], 1);
}

#[tokio::test]
async fn an_unknown_asset_and_a_page_over_the_limit_are_refused() {
    let (status, body) = call("/asset", json!({ "asset_id": "11".repeat(32) })).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], 2004);
    let (_, body) = call("/asset/list", json!({ "limit": 101 })).await;
    assert_eq!(refusal(&body), ("bad_number", "limit"));
}

// ---------------------------------------------------------------- the network

#[tokio::test]
async fn a_request_for_another_network_is_refused_by_the_state_routes_without_other_fields() {
    for path in ["/validator/list", "/round/validators", "/asset/list"] {
        let request = Request::builder()
            .method("POST")
            .uri(format!("/api{path}"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "network_identifier": { "blockchain": "iceroot", "network": "iceroot-other" } })
                    .to_string(),
            ))
            .expect("a request");
        let response = app().oneshot(request).await.expect("an answer");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("a body");
        let body: Value = serde_json::from_slice(&bytes).expect("a JSON answer");
        assert_eq!(body["code"], 1001, "{path}: {body}");
    }
}
