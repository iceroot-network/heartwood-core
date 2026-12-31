//! The chain and configuration routes over a chain served in process: the network routes, the
//! block routes, the pool routes and the submission, the edge's rate limit with a trusted proxy,
//! and the OpenAPI document. Every transaction is built by the production builders with valid
//! signatures; every refusal is the ordinary refusal of a well-formed request.

mod support_b;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use heartwood_api::ApiConfig;
use heartwood_api::routes::{ROUTES, Route, Served as ServedBy};
use heartwood_api::views::{PeerRecord, SyncView, UnknownActivation};
use heartwood_blockchain::ChainRules;
use heartwood_crypto::transactions::json::to_submit_json;
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_primitives::hex;
use heartwood_primitives::{Address, Hrp};
use serde_json::{Value, json};
use support_b::net::{CEREMONY, Limits, Net, SUPPLY};
use support_b::{Served, Setup};

const ROOT: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn refusal(body: &Value) -> (&str, &str) {
    let details = &body["details"];
    (
        details["refusal"].as_str().unwrap_or(""),
        details["field"].as_str().unwrap_or(""),
    )
}

fn amounts_sum(operations: &Value) -> i128 {
    operations
        .as_array()
        .expect("operations")
        .iter()
        .filter_map(|operation| operation.get("amount"))
        .map(|amount| {
            amount["value"]
                .as_str()
                .expect("a value")
                .parse::<i128>()
                .expect("a number")
        })
        .sum()
}

// ---- the network routes -------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_list_and_the_options_name_the_network_and_what_it_allows() {
    let served = Served::start("list-options", Setup::new(2)).await;
    let (status, _, body) = served.post("/network/list", &json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["network_identifiers"], json!([served.id()]));
    // `/network/list` needs no network identifier and takes an empty metadata object.
    let (status, _, body) = served
        .post("/network/list", &json!({ "metadata": {} }))
        .await;
    assert_eq!(
        (status, &body["network_identifiers"]),
        (StatusCode::OK, &json!([served.id()]))
    );

    let (status, body) = served.ask("/network/options", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["version"],
        json!({ "api_version": "2", "node_version": "0.2.3" })
    );
    let allow = &body["allow"];
    let types: Vec<&str> = allow["operation_types"]
        .as_array()
        .expect("types")
        .iter()
        .map(|each| each.as_str().expect("a type"))
        .collect();
    assert_eq!(types.len(), 16);
    assert_eq!(
        &types[..3],
        ["GENESIS_ISSUE", "SECOND_KEY_REGISTER", "VALIDATOR_REGISTER"]
    );
    assert_eq!(&types[13..], ["FEE", "REWARD", "DONATION"]);
    assert_eq!(allow["errors"].as_array().expect("errors").len(), 24);
    assert_eq!(allow["historical_balance_lookup"], false);
    assert_eq!(allow["block_hash_case"], "lower_case");
    assert_eq!(body["metadata"]["transaction_formats"], json!([1]));
    assert_eq!(body["metadata"]["header_versions"], json!([1]));
    let operations = body["metadata"]["operations"]
        .as_array()
        .expect("operations");
    // The example network does not enforce finality: no EVIDENCE.
    assert_eq!(operations.len(), OperationKind::ALL.len() - 1);
    assert!(operations.contains(&json!({ "type_group": 1, "type": 6, "type_name": "TRANSFER" })));
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_status_names_the_tip_the_genesis_block_and_the_sync_state() {
    let served = Served::start("status", Setup::new(3)).await;
    let tip = served.handle.committed().tip;
    let (status, body) = served.ask("/network/status", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["current_block_identifier"],
        json!({ "index": 4, "hash": hex::encode(tip.id.as_bytes()) })
    );
    assert_eq!(
        body["genesis_block_identifier"],
        json!({ "index": 1, "hash": hex::encode(&served.net.pinned.genesis_hash) })
    );
    assert_eq!(
        body["current_block_timestamp"],
        (1_767_225_600_u64 + u64::from(tip.timestamp)) * 1000
    );
    assert_eq!(
        body["sync_status"],
        json!({ "current_index": 4, "stage": "idle", "synced": true })
    );
    assert_eq!(
        body["metadata"],
        json!({
            "chain_id": 27_668, "protocol_version": 1, "software_version": "0.2.3",
            "round": 4, "seats": 1,
        })
    );
    assert!(
        body.get("peers").is_none(),
        "peer disclosure is off by default"
    );

    served.peers.set_sync(SyncView {
        syncing: true,
        target_height: Some(9),
        far_behind: false,
        unknown_activation: None,
    });
    let (_, body) = served
        .ask("/network/status", json!({ "metadata": {} }))
        .await;
    assert_eq!(
        body["sync_status"],
        json!({ "current_index": 4, "target_index": 9, "stage": "syncing", "synced": false })
    );

    // Level with the peers that are left, while the node's own tip is not current: peers that
    // left for an activation this node does not know leave only peers as stuck as it is. Not
    // synced, and the activation the seats announce is named with its count.
    served.peers.set_sync(SyncView {
        syncing: true,
        target_height: Some(4),
        far_behind: false,
        unknown_activation: Some(UnknownActivation {
            height: 36_000,
            protocol_version: 3,
            seats: 40,
            of: 53,
            quorum: 36,
            upgrade_required: false,
        }),
    });
    let (_, body) = served
        .ask("/network/status", json!({ "metadata": {} }))
        .await;
    assert_eq!(
        body["sync_status"],
        json!({ "current_index": 4, "target_index": 4, "stage": "syncing", "synced": false })
    );
    assert_eq!(
        body["metadata"]["unknown_activation"],
        json!({
            "height": 36_000, "protocol_version": 3, "seats": 40, "of": 53, "quorum": 36,
            "upgrade_required": false,
        })
    );

    // Held for it: not synced and stage `upgrade_required`, even level with the peers and idle.
    served.peers.set_sync(SyncView {
        syncing: false,
        target_height: Some(4),
        far_behind: false,
        unknown_activation: Some(UnknownActivation {
            height: 5,
            protocol_version: 3,
            seats: 36,
            of: 53,
            quorum: 36,
            upgrade_required: true,
        }),
    });
    let (_, body) = served
        .ask("/network/status", json!({ "metadata": {} }))
        .await;
    assert_eq!(
        body["sync_status"],
        json!({ "current_index": 4, "target_index": 4, "stage": "upgrade_required", "synced": false })
    );
    assert_eq!(
        body["metadata"]["unknown_activation"]["upgrade_required"],
        json!(true)
    );
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_status_lists_the_peers_only_when_the_operator_switched_it_on() {
    let mut api = ApiConfig::new(([127, 0, 0, 1], 0).into());
    api.disclose_peers = true;
    let mut setup = Setup::new(1);
    setup.api = api;
    let served = Served::start("status-peers", setup).await;
    served.peers.set_peers(vec![
        PeerRecord {
            node_id: [2; 32],
            version: Some("0.1.0".into()),
            height: Some(7),
        },
        PeerRecord {
            node_id: [1; 32],
            version: None,
            height: None,
        },
    ]);
    let (_, body) = served.ask("/network/status", json!({})).await;
    assert_eq!(
        body["peers"],
        json!([
            { "peer_id": "01".repeat(32), "metadata": {} },
            { "peer_id": "02".repeat(32), "metadata": { "version": "0.1.0", "height": 7 } },
        ])
    );
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_configuration_names_the_chain_the_genesis_block_and_the_milestones() {
    let served = Served::start("configuration", Setup::new(2)).await;
    let (status, body) = served.ask("/network/configuration", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["chain_id"], 27_668);
    assert_eq!(body["network"], "iceroot-devnet");
    assert_eq!(body["hrp"], "tice");
    assert_eq!(body["epoch"], "2026-01-01T00:00:00Z");
    assert_eq!(body["epoch_unix"], 1_767_225_600_u64);
    assert_eq!(
        body["genesis_hash"],
        hex::encode(&served.net.pinned.genesis_hash)
    );
    assert_eq!(body["ceremony_id"], hex::encode(&CEREMONY));
    assert_eq!(body["token"], json!({ "symbol": "ROOT", "decimals": 18 }));
    assert_eq!(
        body["crypto"],
        json!({
            "signature_scheme": "ml-dsa-65", "scheme_id": 2, "public_key_bytes": 1952,
            "signature_bytes": 3309, "address_bytes": 32,
        })
    );
    let entries = served.net.milestones.entries();
    assert_eq!(
        body["milestones"],
        json!([{ "height": 1, "fingerprint": hex::encode(&entries[0].fingerprint) }])
    );
    assert!(body.get("next_milestone").is_none());
    let milestone = &body["milestone"];
    assert_eq!(milestone["activeValidators"], 1);
    assert_eq!(milestone["blockTime"], 8);
    assert_eq!(milestone["dynamicFees.minFee"], "31250000000000");
    assert_eq!(
        milestone["dynamicFees.witnessAllowance"],
        json!({ "ml-dsa-65": 3000 })
    );
    assert_eq!(milestone["block.maxTransactions"], 150);
    assert_eq!(milestone["transaction.formats"], json!([1]));
    assert_eq!(
        milestone["donations"].as_array().expect("donations").len(),
        2
    );
    assert_eq!(milestone["donations"][0]["basisPoints"], 500);
    assert_eq!(
        milestone["donations"][0]["address"],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice)
    );
    assert!(
        milestone.get("protocolVersion").is_none(),
        "network-scope keys are left out"
    );
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_milestone_above_the_tip_is_the_next_one_and_is_not_applied_yet() {
    let mut file: Value =
        serde_json::from_str(&support_b::net::milestone_text(1, Limits::default(), 5))
            .expect("json");
    let list = file["milestones"].as_array_mut().expect("entries");
    list.push(json!({ "height": 50, "feeBasisPoints": 8000 }));
    let milestones =
        heartwood_crypto::Milestones::load(&file.to_string(), Hrp::Tice).expect("two entries");
    let net = Net::with_milestones(1, 4, milestones);
    let served = Served::start_with("configuration-next", net, Setup::new(1)).await;
    let (_, body) = served.ask("/network/configuration", json!({})).await;
    assert_eq!(body["milestones"].as_array().expect("milestones").len(), 1);
    assert_eq!(body["next_milestone"], json!({ "height": 50 }));
    assert_eq!(body["milestone"]["feeBasisPoints"], 9000);
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_fees_are_those_of_the_next_block_and_the_estimates_follow_the_floor() {
    let served = Served::start("fees", Setup::new(2)).await;
    let (status, body) = served.ask("/network/fees", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["block_identifier"]["index"], 3);
    let fees = &body["fees"];
    assert_eq!(fees["min_fee"], "31250000000000");
    assert_eq!(fees["witness_allowance"], json!({ "ml-dsa-65": 3000 }));
    assert_eq!(fees["fee_basis_points"], 9000);
    assert_eq!(fees["burn_minimum"], "20000000000000000");
    let add_ons = &fees["add_on_bytes"];
    assert_eq!(add_ons.as_object().expect("add-ons").len(), 13);
    assert_eq!(add_ons["TRANSFER"], 85);
    assert_eq!(add_ons["BURN"], 0);
    assert_eq!(add_ons["GENESIS_ISSUE"], 0);
    assert!(body.get("estimates").is_none());

    let estimates = json!([
        { "operation": "TRANSFER", "size": 5426, "signatures": 1 },
        { "operation": "BURN", "size": 5000, "signatures": 1 },
    ]);
    let (_, body) = served
        .ask("/network/fees", json!({ "estimates": estimates }))
        .await;
    assert_eq!(
        body["estimates"],
        json!([
            { "operation": "TRANSFER", "size": 5426, "signatures": 1,
              "fee_units": 1298, "fee": "40562500000000000" },
            { "operation": "BURN", "size": 5000, "signatures": 1, "fee_units": 0, "fee": "0" },
        ])
    );

    // A kind-only BURN quote covers ROOT. The issued-asset floor uses the returned size allowance.
    let (_, quote) = served
        .ask(
            "/network/fees",
            json!({
                "estimates": [{"operation": "BURN", "size": 3428, "signatures": 1}]
            }),
        )
        .await;
    let ctx = served.net.block_context(4);
    let floor = |asset_id| {
        use heartwood_crypto::transactions::types::{Burn, Operation};
        heartwood_crypto::utils::fee_floor::minimum_fee_of(
            &Operation::Burn(Burn {
                asset_id,
                amount: 1,
            }),
            3428,
            1,
            4,
            ctx.params,
        )
        .expect("burn fee")
    };
    assert_eq!(quote["estimates"][0]["fee_units"], 0);
    assert_eq!(quote["estimates"][0]["fee"], floor([0; 32]).to_string());
    let allowance = quote["fees"]["witness_allowance"]["ml-dsa-65"]
        .as_u64()
        .unwrap();
    let rate: u128 = quote["fees"]["min_fee"].as_str().unwrap().parse().unwrap();
    let units = 3428_u64.saturating_sub(allowance).div_ceil(2);
    assert_eq!(units, 214);
    assert_eq!(floor([1; 32]), u128::from(units) * rate);

    // The estimate of a real transaction is the floor the pool holds it to.
    let transaction = served
        .net
        .transfer(&served.mirror, 0, served.net.others[1].address, 5);
    let ask = json!([{ "operation": "TRANSFER", "size": transaction.len(), "signatures": 1 }]);
    let (_, body) = served
        .ask("/network/fees", json!({ "estimates": ask }))
        .await;
    let floor = {
        let ctx = served.net.block_context(served.mirror.height() + 1);
        heartwood_transactions::handlers::transaction::fee_floor(&ctx, &transaction)
            .expect("a floor")
    };
    assert_eq!(body["estimates"][0]["fee"], floor.to_string());
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_fee_estimates_refuse_an_unknown_operation_a_large_size_and_too_many_entries() {
    let served = Served::start("fees-refused", Setup::new(1)).await;
    for signatures in [5, 6, 7] {
        let estimates =
            json!([{ "operation": "NAME_CLAIM", "size": 28000, "signatures": signatures }]);
        let (status, body) = served
            .ask("/network/fees", json!({ "estimates": estimates }))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["estimates"][0]["signatures"], signatures);
        assert!(body["estimates"][0]["fee"].is_string());
    }
    let cases = [
        (
            json!([{ "operation": "NAME_CLAIM", "size": 28000, "signatures": 8 }]),
            "bad_number",
            "estimates[0].signatures",
        ),
        (
            json!([{ "operation": "SWAP", "size": 100, "signatures": 1 }]),
            "unknown_type",
            "estimates[0].operation",
        ),
        (
            json!([{ "operation": "TRANSFER", "size": 32_769, "signatures": 1 }]),
            "tx_too_large",
            "estimates[0].size",
        ),
        (
            json!([{ "operation": "TRANSFER", "size": 0, "signatures": 1 }]),
            "bad_number",
            "estimates[0].size",
        ),
        (
            json!([{ "operation": "TRANSFER", "size": 100 }]),
            "missing_field",
            "estimates[0].signatures",
        ),
        (
            json!([{ "operation": "TRANSFER", "size": 100, "signatures": 1, "fee": 1 }]),
            "unknown_field",
            "estimates[0].fee",
        ),
    ];
    for (estimates, code, field) in cases {
        let (status, body) = served
            .ask("/network/fees", json!({ "estimates": estimates }))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], 1000);
        assert_eq!(refusal(&body), (code, field), "{estimates}");
    }
    let many: Vec<Value> = (0..21)
        .map(|_| json!({ "operation": "TRANSFER", "size": 100, "signatures": 1 }))
        .collect();
    let (status, body) = served
        .ask("/network/fees", json!({ "estimates": many }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refusal(&body), ("bad_number", "estimates"));
    served.node.stop().expect("a clean stop");
}

// ---- the block routes ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_genesis_block_is_its_own_parent_and_holds_the_issuance() {
    let served = Served::start("block-genesis", Setup::new(2)).await;
    let (status, body) = served
        .ask("/block", json!({ "block_identifier": { "index": 1 } }))
        .await;
    assert_eq!(status, StatusCode::OK);
    let block = &body["block"];
    let genesis = hex::encode(&served.net.pinned.genesis_hash);
    assert_eq!(
        block["block_identifier"],
        json!({ "index": 1, "hash": genesis })
    );
    assert_eq!(
        block["parent_block_identifier"],
        json!({ "index": 1, "hash": genesis })
    );
    assert_eq!(block["timestamp"], 1_767_225_600_000_u64);
    assert_eq!(block["metadata"]["previous_block"], hex::encode(&CEREMONY));
    assert_eq!(block["metadata"]["round"], 1);
    assert_eq!(block["metadata"]["confirmations"], 3);
    assert_eq!(block["metadata"]["timestamp_seconds"], 0);
    assert_eq!(block["metadata"]["size"], served.net.genesis.bytes.len());
    assert_eq!(block["metadata"]["reward"], "0");
    assert_eq!(block["metadata"]["burned_fees"], "0");
    assert_eq!(block["metadata"]["forger_payout"], "0");
    assert!(body.get("other_transactions").is_none());

    // The funded accounts: one issuance operation each, and no block-level transaction.
    let transactions = block["transactions"].as_array().expect("transactions");
    let funded = served.net.validators.len() + served.net.others.len();
    let issuance = transactions
        .iter()
        .find(|each| each["metadata"]["type_name"] == "GENESIS_ISSUE")
        .expect("the issuance");
    assert_eq!(
        issuance["operations"].as_array().expect("operations").len(),
        funded
    );
    assert_eq!(amounts_sum(&issuance["operations"]), SUPPLY as i128);
    assert_eq!(issuance["metadata"]["position"], 0);
    assert_eq!(issuance["metadata"]["nonce"], "0");
    assert!(
        transactions
            .iter()
            .all(|each| each["metadata"]["kind"] == "transaction")
    );
    // The registrations of the validators are the other transactions: one operation each.
    let registrations = transactions
        .iter()
        .filter(|each| each["metadata"]["type_name"] == "VALIDATOR_REGISTER")
        .count();
    assert_eq!(registrations, served.net.validators.len());
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_shows_its_transfer_as_operations_and_its_credits_as_the_block_level_transaction() {
    let served = Served::start("block-credits", Setup::new(3)).await;
    let tip = served.handle.committed().tip;
    let (status, body) = served
        .ask("/block", json!({ "block_identifier": {} }))
        .await;
    assert_eq!(status, StatusCode::OK);
    let block = &body["block"];
    assert_eq!(block["block_identifier"]["index"], 4);
    assert_eq!(
        block["block_identifier"]["hash"],
        hex::encode(tip.id.as_bytes())
    );
    let parent = served.handle.committed().last_blocks[2].block.id;
    assert_eq!(
        block["parent_block_identifier"],
        json!({ "index": 3, "hash": hex::encode(&parent) })
    );
    let metadata = &block["metadata"];
    assert_eq!(metadata["confirmations"], 1);
    assert_eq!(metadata["number_of_transactions"], 1);
    assert_eq!(metadata["header_version"], 1);
    assert_eq!(metadata["round"], 4);

    let transactions = block["transactions"].as_array().expect("transactions");
    assert_eq!(
        transactions.len(),
        2,
        "one transfer and the block-level transaction"
    );
    let transfer = &transactions[0];
    let operations = transfer["operations"].as_array().expect("operations");
    assert_eq!(operations.len(), 3);
    assert_eq!(operations[0]["type"], "FEE");
    assert_eq!(operations[1]["type"], "TRANSFER");
    assert_eq!(operations[2]["type"], "TRANSFER");
    assert_eq!(operations[2]["related_operations"], json!([{ "index": 1 }]));
    for (n, operation) in operations.iter().enumerate() {
        assert_eq!(operation["operation_identifier"]["index"], n);
        assert_eq!(operation["status"], "SUCCESS");
        assert_eq!(
            operation["amount"]["currency"]["metadata"]["asset_id"],
            ROOT
        );
    }
    assert!(
        operations[0]["amount"]["value"]
            .as_str()
            .expect("fee")
            .starts_with('-')
    );
    assert!(
        operations[1]["amount"]["value"]
            .as_str()
            .expect("debit")
            .starts_with('-')
    );
    assert_eq!(
        amounts_sum(&json!([operations[1].clone(), operations[2].clone()])),
        0,
        "a transfer moves, it does not create"
    );
    assert_eq!(transfer["metadata"]["position"], 0);
    assert_eq!(transfer["metadata"]["type_name"], "TRANSFER");
    assert_eq!(transfer["metadata"]["confirmations"], 1);
    assert!(transfer["metadata"].get("raw").is_none());

    // The block-level transaction: its id is the block's, its credits balance the block's economics.
    let block_level = &transactions[1];
    assert_eq!(
        block_level["transaction_identifier"]["hash"],
        hex::encode(tip.id.as_bytes())
    );
    assert_eq!(
        block_level["metadata"],
        json!({ "kind": "block", "position": 1 })
    );
    let credits = block_level["operations"].as_array().expect("credits");
    let kinds: Vec<&str> = credits
        .iter()
        .map(|each| each["type"].as_str().expect("a type"))
        .collect();
    assert_eq!(kinds, ["DONATION", "DONATION", "REWARD"]);
    let reward: i128 = metadata["reward"]
        .as_str()
        .expect("reward")
        .parse()
        .expect("a number");
    let total_fee: i128 = metadata["total_fee"]
        .as_str()
        .expect("fee")
        .parse()
        .expect("a number");
    let burned: i128 = metadata["burned_fees"]
        .as_str()
        .expect("burned")
        .parse()
        .expect("a number");
    let payout: i128 = metadata["forger_payout"]
        .as_str()
        .expect("payout")
        .parse()
        .expect("a number");
    assert_eq!(
        amounts_sum(&block_level["operations"]),
        reward + total_fee - burned,
        "C5"
    );
    assert_eq!(credits[2]["amount"]["value"], payout.to_string());
    assert_eq!(credits[2]["account"]["address"], metadata["producer"]);
    assert_eq!(
        amounts_sum(&json!([operations[0].clone()])),
        -total_fee,
        "the fee operations sum to minus the total fee"
    );
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_commit_during_lookup_refreshes_block_and_transaction_confirmations() {
    for (path, key) in [("/block", "block"), ("/block/transaction", "transaction")] {
        let served = Served::start(key, Setup::new(2)).await;
        let block = served.handle.committed().last_blocks[1].clone();
        let mut fields =
            json!({"block_identifier": {"index": 2, "hash": hex::encode(&block.block.id)}});
        if key == "transaction" {
            fields["transaction_identifier"] =
                json!({"hash": hex::encode(&block.transactions[0].id)});
        }
        served.commit_during_lookup();
        let (status, body) = served.ask(path, fields).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(served.handle.committed().tip.height, 4);
        assert_eq!(body[key]["metadata"]["confirmations"], 3, "{path}");
        served.node.stop().expect("a clean stop");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_is_found_by_index_by_hash_or_by_both_and_raw_is_the_whole_transaction() {
    let served = Served::start("block-lookup", Setup::new(3)).await;
    let second = served.handle.committed().last_blocks[1].clone();
    let hash = hex::encode(&second.block.id);
    let (_, by_index) = served
        .ask("/block", json!({ "block_identifier": { "index": 2 } }))
        .await;
    let (_, by_hash) = served
        .ask("/block", json!({ "block_identifier": { "hash": hash } }))
        .await;
    let (_, by_both) = served
        .ask(
            "/block",
            json!({ "block_identifier": { "index": 2, "hash": hash } }),
        )
        .await;
    assert_eq!(by_index, by_hash);
    assert_eq!(by_index, by_both);
    assert_eq!(by_index["block"]["block_identifier"]["index"], 2);
    assert_eq!(by_index["block"]["metadata"]["confirmations"], 3);

    let (_, raw) = served
        .ask(
            "/block",
            json!({ "block_identifier": { "index": 2 }, "include_raw": true }),
        )
        .await;
    let shown = hex::encode(&second.transactions[0].bytes);
    assert_eq!(raw["block"]["transactions"][0]["metadata"]["raw"], shown);
    assert_eq!(
        raw["block"]["transactions"][0]["metadata"]["size"],
        second.transactions[0].bytes.len()
    );

    // C7: the same block read twice has the same content.
    let (_, again) = served
        .ask("/block", json!({ "block_identifier": { "hash": hash } }))
        .await;
    assert_eq!(by_hash, again);
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_that_is_not_on_the_chain_or_named_twice_differently_is_refused_in_order() {
    let served = Served::start("block-refused", Setup::new(2)).await;
    let first = hex::encode(&served.net.pinned.genesis_hash);
    let (status, body) = served
        .ask("/block", json!({ "block_identifier": { "index": 99 } }))
        .await;
    assert_eq!(
        (status, body["code"].clone(), body["retriable"].clone()),
        (StatusCode::NOT_FOUND, json!(2000), json!(true))
    );
    let (status, body) = served
        .ask("/block", json!({ "block_identifier": { "index": 0 } }))
        .await;
    assert_eq!(
        (status, body["code"].clone()),
        (StatusCode::NOT_FOUND, json!(2000))
    );
    let (status, body) = served
        .ask(
            "/block",
            json!({ "block_identifier": { "hash": "ab".repeat(32) } }),
        )
        .await;
    assert_eq!(
        (status, body["code"].clone()),
        (StatusCode::NOT_FOUND, json!(2000))
    );
    let (status, body) = served
        .ask(
            "/block",
            json!({ "block_identifier": { "index": 2, "hash": first } }),
        )
        .await;
    assert_eq!(
        (status, body["code"].clone()),
        (StatusCode::BAD_REQUEST, json!(1004))
    );
    let (status, body) = served.ask("/block", json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refusal(&body), ("missing_field", "block_identifier"));
    let (_, body) = served
        .ask("/block", json!({ "block_identifier": { "height": 2 } }))
        .await;
    assert_eq!(refusal(&body), ("unknown_field", "block_identifier.height"));
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_over_the_operation_bound_leaves_the_rest_to_the_transaction_route() {
    let net = Net::new(1, 5, Limits::default());
    let mut served = Served::start_with("block-bound", net, Setup::new(0)).await;
    // Four transfers of 256 outputs: 513 operations each, so three fit under 2,000 and the
    // fourth and the block-level transaction are left out.
    let transactions: Vec<_> = (0..4)
        .map(|sender| served.net.spread(&served.mirror, sender, 256))
        .collect();
    let (height, block_bytes) = served.forge(&transactions).await;
    let tip = served.handle.committed().tip;
    let (status, body) = served
        .ask("/block", json!({ "block_identifier": { "index": height } }))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["block"]["metadata"]["size"], block_bytes.len());
    let shown = body["block"]["transactions"]
        .as_array()
        .expect("transactions");
    assert_eq!(shown.len(), 3);
    let operations: usize = shown
        .iter()
        .map(|each| each["operations"].as_array().expect("ops").len())
        .sum();
    assert_eq!(operations, 3 * 513);
    let others = body["other_transactions"].as_array().expect("left out");
    assert_eq!(
        others,
        &[
            json!({ "hash": hex::encode(&transactions[3].id().0) }),
            json!({ "hash": hex::encode(tip.id.as_bytes()) }),
        ]
    );
    // Reading what was left out gives the rest of the block, in order.
    let block_identifier = json!({ "index": height, "hash": hex::encode(tip.id.as_bytes()) });
    let (status, body) = served
        .ask(
            "/block/transaction",
            json!({ "block_identifier": block_identifier, "transaction_identifier": others[0] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["transaction"]["metadata"]["position"], 3);
    assert_eq!(
        body["transaction"]["operations"]
            .as_array()
            .expect("ops")
            .len(),
        513
    );
    let (_, body) = served
        .ask(
            "/block/transaction",
            json!({ "block_identifier": block_identifier, "transaction_identifier": others[1] }),
        )
        .await;
    assert_eq!(body["transaction"]["metadata"]["kind"], "block");
    assert_eq!(body["transaction"]["metadata"]["position"], 4);
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transaction_of_a_block_is_read_by_its_id_and_the_block_level_one_by_the_blocks() {
    let served = Served::start("block-transaction", Setup::new(2)).await;
    let block = served.handle.committed().last_blocks[1].clone();
    let identifier = json!({ "index": 2, "hash": hex::encode(&block.block.id) });
    let id = hex::encode(&block.transactions[0].id);
    let (status, body) = served
        .ask(
            "/block/transaction",
            json!({ "block_identifier": identifier, "transaction_identifier": { "hash": id },
                    "include_raw": true }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let transaction = &body["transaction"];
    assert_eq!(transaction["transaction_identifier"]["hash"], id);
    assert_eq!(
        transaction["metadata"]["raw"],
        hex::encode(&block.transactions[0].bytes)
    );
    assert_eq!(transaction["metadata"]["position"], 0);
    assert_eq!(transaction["metadata"]["confirmations"], 2);
    assert_eq!(transaction["metadata"]["kind"], "transaction");

    let (_, as_block) = served
        .ask("/block", json!({ "block_identifier": { "index": 2 } }))
        .await;
    assert_eq!(
        transaction["operations"],
        as_block["block"]["transactions"][0]["operations"]
    );

    let (status, body) = served
        .ask(
            "/block/transaction",
            json!({ "block_identifier": identifier,
                    "transaction_identifier": { "hash": hex::encode(&block.block.id) } }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["transaction"], as_block["block"]["transactions"][1]);

    // A transaction that the block does not hold, and one that a block of the chain holds elsewhere.
    let elsewhere = hex::encode(&served.handle.committed().last_blocks[2].transactions[0].id);
    for hash in [elsewhere, "cd".repeat(32)] {
        let (status, body) = served
            .ask(
                "/block/transaction",
                json!({ "block_identifier": identifier, "transaction_identifier": { "hash": hash } }),
            )
            .await;
        assert_eq!(
            (status, body["code"].clone(), body["retriable"].clone()),
            (StatusCode::NOT_FOUND, json!(2001), json!(true))
        );
    }
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_transaction_route_needs_a_full_block_identifier_that_is_on_the_chain() {
    let served = Served::start("block-transaction-refused", Setup::new(2)).await;
    let block = served.handle.committed().last_blocks[1].clone();
    let id = hex::encode(&block.transactions[0].id);
    let ask = |identifier: Value| {
        served.ask(
            "/block/transaction",
            json!({ "block_identifier": identifier, "transaction_identifier": { "hash": id } }),
        )
    };
    let (status, body) = ask(json!({ "index": 2 })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refusal(&body), ("missing_field", "block_identifier.hash"));
    let (status, body) = ask(json!({ "hash": hex::encode(&block.block.id) })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refusal(&body), ("missing_field", "block_identifier.index"));
    // Index and hash of different blocks: that identifier is not on the chain.
    let (status, body) = ask(json!({ "index": 1, "hash": hex::encode(&block.block.id) })).await;
    assert_eq!(
        (status, body["code"].clone()),
        (StatusCode::NOT_FOUND, json!(2000))
    );
    let (status, body) = ask(json!({ "index": 40, "hash": "ab".repeat(32) })).await;
    assert_eq!(
        (status, body["code"].clone()),
        (StatusCode::NOT_FOUND, json!(2000))
    );
    served.node.stop().expect("a clean stop");
}

// ---- the pool routes and the submission ---------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_submission_is_accepted_by_bytes_and_by_the_typed_form_and_shows_in_the_pool() {
    let served = Served::start("submit", Setup::new(1)).await;
    let by_bytes = served
        .net
        .transfer(&served.mirror, 0, served.net.others[1].address, 1_000);
    let by_form = served
        .net
        .transfer(&served.mirror, 1, served.net.others[2].address, 2_000);
    let typed = to_submit_json(&by_form, Hrp::Tice);
    let (status, body) = served
        .ask(
            "/transaction/submit",
            json!({ "transactions": [
                { "signed_transaction": hex::encode(by_bytes.bytes()) },
                { "transaction": typed },
            ] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids = json!([{ "hash": hex::encode(&by_bytes.id().0) }, { "hash": hex::encode(&by_form.id().0) }]);
    assert_eq!(body["accepted"], ids);
    assert_eq!(body["broadcast"], ids);
    assert_eq!(body["excess"], json!([]));
    assert_eq!(body["invalid"], json!([]));

    // The pool shows both, by id and in pages.
    let (_, listing) = served.ask("/mempool", json!({})).await;
    assert_eq!(listing["total_count"], 2);
    let mut listed: Vec<String> = listing["transaction_identifiers"]
        .as_array()
        .expect("ids")
        .iter()
        .map(|each| each["hash"].as_str().expect("a hash").to_owned())
        .collect();
    listed.sort();
    let mut expected = vec![hex::encode(&by_bytes.id().0), hex::encode(&by_form.id().0)];
    expected.sort();
    assert_eq!(listed, expected);
    assert!(listing.get("next_offset").is_none());
    let (_, first) = served.ask("/mempool", json!({ "limit": 1 })).await;
    assert_eq!(
        first["transaction_identifiers"]
            .as_array()
            .expect("ids")
            .len(),
        1
    );
    assert_eq!(
        (first["total_count"].clone(), first["next_offset"].clone()),
        (json!(2), json!(1))
    );
    let (_, second) = served
        .ask("/mempool", json!({ "offset": 1, "limit": 1 }))
        .await;
    assert_eq!(
        second["transaction_identifiers"]
            .as_array()
            .expect("ids")
            .len(),
        1
    );
    assert!(second.get("next_offset").is_none());
    assert_ne!(
        first["transaction_identifiers"],
        second["transaction_identifiers"]
    );

    let (status, body) = served
        .ask(
            "/mempool/transaction",
            json!({ "transaction_identifier": { "hash": hex::encode(&by_bytes.id().0) },
                    "include_raw": true }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let pooled = &body["transaction"];
    let metadata = &pooled["metadata"];
    assert_eq!(metadata["kind"], "transaction");
    assert_eq!(metadata["raw"], hex::encode(by_bytes.bytes()));
    for absent in ["position", "confirmations"] {
        assert!(metadata.get(absent).is_none(), "{absent}");
    }
    let operations = pooled["operations"].as_array().expect("operations");
    assert_eq!(operations.len(), 3);
    assert!(operations.iter().all(|each| each.get("status").is_none()));
    assert_eq!(operations[0]["type"], "FEE");
    let (status, body) = served
        .ask(
            "/mempool/transaction",
            json!({ "transaction_identifier": { "hash": "ef".repeat(32) } }),
        )
        .await;
    assert_eq!(
        (status, body["code"].clone()),
        (StatusCode::NOT_FOUND, json!(2001))
    );
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_submission_names_each_transaction_and_the_status_is_422_when_none_is_taken() {
    let served = Served::start("submit-refused", Setup::new(1)).await;
    let good = served
        .net
        .transfer(&served.mirror, 0, served.net.others[1].address, 1_000);
    let hex_good = hex::encode(good.bytes());
    // An unregistered type pair in a well-formed typed object.
    let unknown = json!({
        "format": 1, "type_group": 9, "type": 9, "type_name": "SWAP", "nonce": "1",
        "sender": Address::from_bytes([1; 32]).to_text(Hrp::Tice), "fee": "0", "memo": "",
        "body": {}, "witness": [],
    });
    let (status, body) = served
        .ask(
            "/transaction/submit",
            json!({ "transactions": [
                { "signed_transaction": hex_good },
                { "transaction": unknown },
                { "signed_transaction": hex_good },
            ] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "one is accepted: {body}");
    assert_eq!(
        body["accepted"],
        json!([{ "hash": hex::encode(&good.id().0) }])
    );
    let invalid = body["invalid"].as_array().expect("invalid");
    assert_eq!(invalid.len(), 2);
    assert_eq!(invalid[0]["index"], 1);
    assert!(
        invalid[0].get("transaction_identifier").is_none(),
        "it could not be decoded"
    );
    assert_eq!(invalid[0]["error"]["code"], 3000);
    assert_eq!(invalid[0]["error"]["message"], "transaction_refused");
    assert_eq!(invalid[0]["error"]["retriable"], false);
    assert_eq!(invalid[0]["error"]["details"]["refusal"], "unknown_type");
    assert_eq!(
        invalid[1]["index"], 2,
        "the position in the request, not in the pool's batch"
    );
    assert_eq!(
        invalid[1]["transaction_identifier"]["hash"],
        hex::encode(&good.id().0)
    );
    assert_eq!(invalid[1]["error"]["details"]["refusal"], "already_in_pool");

    // Nothing accepted: HTTP 422 with the same body form.
    let (status, body) = served
        .ask(
            "/transaction/submit",
            json!({ "transactions": [{ "signed_transaction": hex_good }] }),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["accepted"], json!([]));
    assert_eq!(
        body["invalid"][0]["error"]["details"]["refusal"],
        "already_in_pool"
    );
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fee_below_the_floor_and_a_transaction_already_on_the_chain_are_refused_by_name() {
    let mut served = Served::start("submit-fee", Setup::new(1)).await;
    let cheap = served
        .net
        .transfer_paying(0, 2, 1, served.net.others[1].address, 1_000);
    let (status, body) = served
        .ask(
            "/transaction/submit",
            json!({ "transactions": [{ "signed_transaction": hex::encode(cheap.bytes()) }] }),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        body["invalid"][0]["transaction_identifier"]["hash"],
        hex::encode(&cheap.id().0)
    );
    assert_eq!(
        body["invalid"][0]["error"]["details"]["refusal"],
        "fee_too_low"
    );

    // A transaction that a block holds is refused as confirmed, not as a bad nonce.
    let confirmed = served
        .net
        .transfer(&served.mirror, 1, served.net.others[2].address, 7);
    let _ = served.forge(std::slice::from_ref(&confirmed)).await;
    let (status, body) = served
        .ask(
            "/transaction/submit",
            json!({ "transactions": [{ "signed_transaction": hex::encode(confirmed.bytes()) }] }),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        body["invalid"][0]["error"]["details"]["refusal"],
        "already_confirmed"
    );
    assert_eq!(
        body["invalid"][0]["transaction_identifier"]["hash"],
        hex::encode(&confirmed.id().0)
    );
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transaction_over_the_row_limit_is_told_in_words_to_be_split_and_no_other_refusal_changes()
 {
    let mut setup = Setup::new(1);
    setup.pool = |options| options.max_touched_balance_rows = 1;
    let served = Served::start("submit-rows", setup).await;
    // Two credits of an account that holds one balance, under a limit of one.
    let line = (
        served.net.others[1].address,
        heartwood_primitives::Amount::new(5),
    );
    let sender = &served.net.others[0];
    let twice = (served.net).signed_with_nonce(&served.mirror, sender, 1, &|b| {
        b.transfer(&[line, line]).expect("a transfer")
    });
    let gap = (served.net).signed_with_nonce(&served.mirror, sender, 3, &|b| {
        b.transfer(&[line]).expect("a transfer")
    });
    let (status, body) = served
        .ask(
            "/transaction/submit",
            json!({ "transactions": [
                { "signed_transaction": hex::encode(twice.bytes()) },
                { "signed_transaction": hex::encode(gap.bytes()) },
            ] }),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        body["invalid"][0]["error"],
        json!({
            "code": 3000,
            "message": "transaction_refused",
            "description": "too_many_balance_rows: the transaction has to be split into several with fewer credits each: every credit counts all the balances of the account it pays, and together they pass the limit of 1",
            "retriable": false,
            "details": { "refusal": "too_many_balance_rows" },
        })
    );
    // Any other refusal keeps its answer to the byte.
    assert_eq!(
        body["invalid"][1].to_string(),
        format!(
            r#"{{"index":1,"transaction_identifier":{{"hash":"{}"}},"error":{{"code":3000,"message":"transaction_refused","retriable":false,"details":{{"refusal":"bad_nonce"}}}}}}"#,
            hex::encode(&gap.id().0)
        )
    );
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_valid_transaction_the_pool_has_no_room_for_is_an_excess_and_not_an_invalid_one() {
    let mut setup = Setup::new(1);
    setup.pool = |options| options.max_transactions_per_sender = 1;
    let served = Served::start("submit-excess", setup).await;
    let first = served
        .net
        .transfer(&served.mirror, 0, served.net.others[1].address, 1_000);
    let second = served
        .net
        .signed_with_nonce(&served.mirror, &served.net.others[0], 3, &|b| {
            b.transfer(&[(
                served.net.others[2].address,
                heartwood_primitives::Amount::new(5),
            )])
            .expect("a transfer")
        });
    let (status, body) = served
        .ask(
            "/transaction/submit",
            json!({ "transactions": [
                { "signed_transaction": hex::encode(first.bytes()) },
                { "signed_transaction": hex::encode(second.bytes()) },
            ] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["accepted"],
        json!([{ "hash": hex::encode(&first.id().0) }])
    );
    assert_eq!(body["invalid"], json!([]));
    assert_eq!(
        body["excess"],
        json!([{ "transaction_identifier": { "hash": hex::encode(&second.id().0) },
                 "reason": "sender_pool_limit" }])
    );
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_submission_over_the_pools_count_or_to_a_node_far_behind_is_refused_whole() {
    let served = Served::start("submit-whole", Setup::new(1)).await;
    let good = served
        .net
        .transfer(&served.mirror, 0, served.net.others[1].address, 1_000);
    let entry = json!({ "signed_transaction": hex::encode(good.bytes()) });
    let forty: Vec<Value> = (0..40).map(|_| entry.clone()).collect();
    let (status, body) = served
        .ask("/transaction/submit", json!({ "transactions": forty }))
        .await;
    assert_eq!(status, StatusCode::OK, "forty is within the count");
    assert_eq!(body["accepted"].as_array().expect("accepted").len(), 1);
    assert_eq!(body["invalid"].as_array().expect("invalid").len(), 39);

    let forty_one: Vec<Value> = (0..41).map(|_| entry.clone()).collect();
    let (status, body) = served
        .ask("/transaction/submit", json!({ "transactions": forty_one }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], 1000);
    assert_eq!(refusal(&body), ("submission_too_large", "transactions"));
    let (status, body) = served
        .ask("/transaction/submit", json!({ "transactions": [] }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refusal(&body), ("bad_number", "transactions"));

    served.peers.set_sync(SyncView {
        syncing: true,
        target_height: Some(500),
        far_behind: true,
        unknown_activation: None,
    });
    let (status, body) = served
        .ask("/transaction/submit", json!({ "transactions": [entry] }))
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        (
            body["code"].clone(),
            body["message"].clone(),
            body["retriable"].clone()
        ),
        (json!(4000), json!("node_syncing"), json!(true))
    );
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_entries_of_a_submission_name_exactly_one_form() {
    let served = Served::start("submit-forms", Setup::new(1)).await;
    let good = served
        .net
        .transfer(&served.mirror, 0, served.net.others[1].address, 1_000);
    let bytes = hex::encode(good.bytes());
    let typed = to_submit_json(&good, Hrp::Tice);
    let cases = [
        (
            json!([{}]),
            "missing_field",
            "transactions[0].signed_transaction",
        ),
        (
            json!([{ "signed_transaction": bytes, "transaction": typed }]),
            "unknown_field",
            "transactions[0].transaction",
        ),
        (
            json!([{ "hex": bytes }]),
            "unknown_field",
            "transactions[0].hex",
        ),
    ];
    for (transactions, code, field) in cases {
        let (status, body) = served
            .ask(
                "/transaction/submit",
                json!({ "transactions": transactions }),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(refusal(&body), (code, field));
    }
    served.node.stop().expect("a clean stop");
}

// ---- the edge, the document, and the relay's routes ----------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_over_the_limit_is_answered_429_and_a_trusted_proxy_tells_clients_apart() {
    let mut api = ApiConfig::new(([127, 0, 0, 1], 0).into());
    api.rate_limit.requests = 2;
    api.trusted_proxies = vec!["10.0.0.1".parse().expect("an address")];
    let mut setup = Setup::new(1);
    setup.api = api;
    let served = Served::start("rate-limit", setup).await;
    let request = |forwarded: Option<&str>| {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/api/network/list")
            .header("content-type", "application/json");
        if let Some(list) = forwarded {
            builder = builder.header("x-forwarded-for", list);
        }
        builder.body(Body::from("{}")).expect("a request")
    };
    let direct = |from: &str| -> std::net::SocketAddr {
        format!("{from}:4000").parse().expect("an address")
    };

    // A client that is no proxy: its own address counts, whatever it writes in the header.
    for _ in 0..2 {
        let (status, _, _) = served
            .send_from(request(Some("198.51.100.1")), direct("203.0.113.9"))
            .await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, headers, body) = served
        .send_from(request(Some("198.51.100.77")), direct("203.0.113.9"))
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["code"], 5000);
    assert_eq!(body["message"], "rate_limited");
    assert!(
        body["description"]
            .as_str()
            .expect("a text")
            .contains("on ice")
    );
    let wait = body["details"]["retry_after_seconds"]
        .as_u64()
        .expect("seconds");
    assert!((1..=60).contains(&wait));
    assert_eq!(
        headers.get("retry-after").and_then(|v| v.to_str().ok()),
        Some(wait.to_string().as_str())
    );
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // Behind the trusted proxy each reported address has its own window.
    for client in ["198.51.100.1", "198.51.100.2"] {
        for _ in 0..2 {
            let (status, _, _) = served
                .send_from(request(Some(client)), direct("10.0.0.1"))
                .await;
            assert_eq!(status, StatusCode::OK, "{client}");
        }
        let (status, _, _) = served
            .send_from(request(Some(client)), direct("10.0.0.1"))
            .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{client}");
    }
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_openapi_document_describes_every_relay_route_and_marks_history_routes() {
    let served = Served::start("api-json", Setup::new(1)).await;
    let request = Request::builder()
        .method("GET")
        .uri("/api/api.json")
        .body(Body::empty())
        .expect("a request");
    let (status, headers, document) = served.send(request).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers["content-type"]
            .to_str()
            .expect("a type")
            .starts_with("application/json")
    );
    assert!(
        document["openapi"]
            .as_str()
            .expect("a version")
            .starts_with("3.0")
    );
    assert_eq!(document["info"]["version"], "2");
    let paths = document["paths"].as_object().expect("paths");
    let mut relay_paths = 0;
    for spec in ROUTES {
        if spec.route == Route::Unsupported(ServedBy::Nobody) {
            assert!(
                !paths.contains_key(spec.path),
                "{} is not served anywhere",
                spec.path
            );
            continue;
        }
        let item = paths
            .get(spec.path)
            .unwrap_or_else(|| panic!("{} is documented", spec.path));
        match spec.route {
            Route::Unsupported(_) => {
                let summary = item
                    .as_object()
                    .expect("an item")
                    .values()
                    .next()
                    .expect("a method");
                assert!(
                    summary["description"]
                        .as_str()
                        .expect("a text")
                        .starts_with("Served by the indexer"),
                    "{}",
                    spec.path
                );
            }
            _ => {
                relay_paths += 1;
                let method = if spec.path == "/api.json" {
                    "get"
                } else {
                    "post"
                };
                assert!(item.get(method).is_some(), "{} has {method}", spec.path);
            }
        }
    }
    assert_eq!(relay_paths, 31);
    // The relay answers no history route: every route of the indexer is `not_supported` here.
    for spec in ROUTES {
        if spec.path.starts_with("/search")
            || spec.path.starts_with("/events")
            || spec.path.starts_with("/indexer")
        {
            assert_eq!(
                spec.route,
                Route::Unsupported(ServedBy::Indexer),
                "{}",
                spec.path
            );
        }
    }
    let (status, body) = served.ask("/search/transactions", json!({})).await;
    assert_eq!(
        (
            status,
            body["code"].clone(),
            body["details"]["served_by"].clone()
        ),
        (StatusCode::NOT_IMPLEMENTED, json!(5003), json!("indexer"))
    );
    served.node.stop().expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn history_requires_negotiation_and_never_presents_a_projection_as_signed_bytes() {
    use heartwood_crypto::blocks::merkle::witness_leaf;
    use heartwood_crypto::transactions::Transaction;
    use heartwood_crypto::transactions::types::Operation;
    let off = Served::start("unconfigured-history", Setup::new(1)).await;
    let (_, options) = off.ask("/network/options", json!({})).await;
    assert!(options.get("history_versions").is_none());
    let query = json!({"block_identifier":{"index":2},"include_raw":true,"history_version":1});
    let (_, rejected) = off.ask("/block", query.clone()).await;
    assert_eq!(refusal(&rejected), ("unknown_field", "history_version"));
    let (_, full) = off
        .ask(
            "/block",
            json!({"block_identifier":{"index":2},"include_raw":true}),
        )
        .await;
    let before = &full["block"]["transactions"][0]["metadata"];
    assert!(before.get("raw").is_some() && before.get("witness_status").is_none());
    off.node.stop().unwrap();

    let mut setup = Setup::new(2);
    setup.history = Some(2);
    let served = Served::start("history", setup).await;
    let (_, options) = served.ask("/network/options", json!({})).await;
    assert_eq!(options["history_versions"], json!([1]));
    let (_, rejected) = served
        .ask("/block", json!({"block_identifier":{"index":2}}))
        .await;
    assert_eq!(
        refusal(&rejected),
        ("history_version_required", "history_version")
    );
    let (status, answer) = served.ask("/block", query).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let block = &answer["block"];
    let tx = &block["transactions"][0];
    let metadata = &tx["metadata"];
    assert!(metadata.get("raw").is_none() && metadata.get("witness").is_none());
    assert_eq!(metadata["witness_status"], "sealed");
    let view = served.handle.committed();
    let original = view
        .last_blocks
        .iter()
        .find(|b| b.block.height == 2)
        .unwrap();
    let signed =
        Transaction::<Operation>::decode(&original.transactions[0].bytes, &served.net.tx_rules)
            .unwrap();
    assert_eq!(metadata["unsigned"], hex::encode(signed.unsigned_bytes()));
    assert_eq!(
        metadata["witness_digest"],
        hex::encode(&witness_leaf(signed.witness_bytes()))
    );
    assert_eq!(metadata["size"], signed.len());
    assert_eq!(
        metadata["carried_key"],
        hex::encode(signed.carried_key().unwrap().as_bytes())
    );
    assert_eq!(
        block["metadata"]["size"],
        heartwood_api::render::block_size(original)
    );
    let unversioned = |id: &Value| {
        json!({
            "block_identifier": block["block_identifier"],
            "transaction_identifier":{"hash":id}
        })
    };
    let (_, unavailable) = served
        .ask(
            "/block/transaction",
            unversioned(&tx["transaction_identifier"]["hash"]),
        )
        .await;
    assert_eq!(
        refusal(&unavailable),
        ("history_version_required", "history_version")
    );
    let (_, missing) = served
        .ask("/block/transaction", unversioned(&json!(ROOT)))
        .await;
    assert_eq!(missing["code"], 2001);
    let (status, credit) = served
        .ask(
            "/block/transaction",
            unversioned(&block["block_identifier"]["hash"]),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        credit["transaction"]["transaction_identifier"]["hash"],
        block["block_identifier"]["hash"]
    );
    for item in block["transactions"].as_array().unwrap() {
        let (_, lookup) = served
            .ask(
                "/block/transaction",
                json!({
                    "block_identifier": block["block_identifier"],
                    "transaction_identifier": item["transaction_identifier"],
                    "include_raw":true, "history_version":1
                }),
            )
            .await;
        assert_eq!(&lookup["transaction"], item);
    }
    let (_, full) = served
        .ask(
            "/block",
            json!({"history_version":1,"include_raw":true,"block_identifier":{"index":3}}),
        )
        .await;
    let metadata = &full["block"]["transactions"][0]["metadata"];
    assert_eq!(metadata["witness_status"], "full");
    assert!(metadata.get("raw").is_some() && metadata.get("witness").is_some());
    served.node.stop().unwrap();
}

#[test]
fn original_lengths_need_one_feasible_result_per_row() {
    use heartwood_crypto::transactions::codec::{MAX_WITNESS_ENTRIES, WITNESS_SIGNATURE_LEN};
    use heartwood_database::sealing::signed_sizes;
    let net = Net::new(1, 2, Limits::default());
    let rows: Vec<_> = (1..=3)
        .map(|nonce| net.transfer_paying(0, nonce, 10_000, net.others[1].address, 10))
        .collect();
    let entry = 6 + WITNESS_SIGNATURE_LEN;
    let most = (usize::from(MAX_WITNESS_ENTRIES) - 1) * entry;
    let least: usize = rows.iter().map(|tx| tx.len()).sum();
    let sizes = |total| signed_sizes(&rows, u32::try_from(total).unwrap());
    assert_eq!(
        sizes(least).unwrap(),
        [
            Some(rows[0].len()),
            Some(rows[1].len()),
            Some(rows[2].len())
        ]
    );
    assert_eq!(
        sizes(least + entry).unwrap(),
        [Some(rows[0].len()), None, None]
    );
    assert_eq!(
        sizes(least + 2 * most).unwrap(),
        [
            Some(rows[0].len()),
            Some(rows[1].len() + most),
            Some(rows[2].len() + most)
        ]
    );
    for impossible in [least - 1, least + 1, least + 2 * most + entry] {
        assert!(sizes(impossible).is_err());
    }
}
