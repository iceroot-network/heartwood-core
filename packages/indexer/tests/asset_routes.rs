//! `/asset/list`, `/asset`, `/asset/exits`, `/lock` and `/account/locks` are the relay's routes (`docs/spec/indexer.md` section 1): the
//! indexer answers them `not_supported` with `details.served_by` set to `relay`, on every network.
//! Where a feature of the asset release is in force, `/network/options` and `/network/configuration`
//! give the relay's answers: `lock_not_found` in `allow.errors` and the `seedbed` member.

mod example;
mod support;

use example::*;
use serde_json::{Value, json};
use support::*;

/// A fixture with block 1 indexed, on the network `seedbed` says: with the asset release or without.
fn one_block(name: &str, seedbed: bool) -> Fixture {
    let mut fixture = match seedbed {
        true => Fixture::seedbed(name),
        false => Fixture::new(name),
    };
    let alice = actor();
    fixture.push(&BlockSpec::new(
        1,
        [0xee; 32],
        vec![genesis_transaction(&[(&alice, 1_000)])],
    ));
    fixture
}

fn messages(options: &Value) -> Vec<String> {
    options["allow"]["errors"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|row| row["message"].as_str().unwrap_or_default().to_string())
        .collect()
}

#[test]
fn the_asset_routes_are_the_relays_on_every_network() {
    for seedbed in [false, true] {
        let fixture = one_block(
            if seedbed {
                "relay-only-on"
            } else {
                "relay-only-off"
            },
            seedbed,
        );
        for (path, body) in [
            ("/asset/list", json!({})),
            ("/asset/list", json!({ "offset": 1, "limit": 10 })),
            ("/asset", json!({ "asset_id": "00".repeat(32) })),
            ("/asset", json!({})),
            ("/asset/exits", json!({ "asset_id": "00".repeat(32) })),
            ("/lock", json!({ "lock_id": "00".repeat(32) })),
            ("/account/locks", json!({})),
        ] {
            let reply = fixture.ask(path, body);
            refused(&reply, 501, "not_supported");
            assert_eq!(reply.body["details"]["served_by"], "relay", "{path}");
        }
        // The route table does not hold them, whatever the method.
        for method in ["POST", "GET"] {
            for path in [
                "/asset",
                "/asset/list",
                "/asset/exits",
                "/lock",
                "/account/locks",
            ] {
                let found = heartwood_indexer::routes::find(path, method)
                    .err()
                    .expect("no route");
                assert_eq!(
                    found.code,
                    heartwood_indexer::routes::errors::ApiCode::NotSupported
                );
            }
        }
    }
}

#[test]
fn the_history_routes_of_an_asset_are_still_the_indexers() {
    let fixture = one_block("history-stays", true);
    for path in ["/asset/transactions", "/asset/holders"] {
        let reply = fixture.ask(path, json!({ "asset_id": "00".repeat(32) }));
        assert_ne!(reply.body["message"], "not_supported", "{path}");
    }
}

#[test]
fn where_the_release_is_in_force_the_options_list_lock_not_found_after_round_not_found() {
    let fixture = one_block("options-on", true);
    let reply = fixture.ask("/network/options", json!({}));
    let list = messages(answered(&reply));
    assert_eq!(list.len(), 25);
    let at = list
        .iter()
        .position(|m| m == "round_not_found")
        .expect("a row");
    assert_eq!(list[at + 1], "lock_not_found");
    let row = &answered(&reply)["allow"]["errors"][at + 1];
    assert_eq!(
        row,
        &json!({ "code": 2006, "message": "lock_not_found", "retriable": false })
    );
}

#[test]
fn without_the_release_the_options_list_the_table_as_before() {
    let fixture = one_block("options-off", false);
    let reply = fixture.ask("/network/options", json!({}));
    let list = messages(answered(&reply));
    assert_eq!(list.len(), 24);
    assert!(!list.iter().any(|m| m == "lock_not_found"));
}

#[test]
fn the_configuration_has_the_seedbed_member_only_where_a_feature_is_in_force() {
    let on = one_block("configuration-on", true);
    let reply = on.ask("/network/configuration", json!({}));
    assert_eq!(
        answered(&reply)["seedbed"],
        json!({ "assets": true, "time_locks": true, "htlc": true, "swaps": true })
    );
    let off = one_block("configuration-off", false);
    let reply = off.ask("/network/configuration", json!({}));
    assert!(answered(&reply).get("seedbed").is_none());
}

#[test]
fn a_swap_estimate_takes_the_offer_signatures_too_where_swaps_are_in_force() {
    let estimate = |operation: &str, signatures: u8| {
        let item = json!({ "operation": operation, "size": 30_042, "signatures": signatures });
        json!({ "estimates": [item] })
    };
    let on = one_block("fees-swap-on", true);
    // Five signatures on one side and four on the other: the largest swap that fits.
    for signatures in [8, 9] {
        let reply = on.ask("/network/fees", estimate("SWAP", signatures));
        let answer = &answered(&reply)["estimates"][0];
        assert_eq!(answer["signatures"], signatures);
        assert!(answer["fee"].is_string());
    }
    for (operation, signatures) in [("SWAP", 10), ("TRANSFER", 8)] {
        let reply = on.ask("/network/fees", estimate(operation, signatures));
        refused_with(&reply, 400, "invalid_request", "bad_number");
    }
    // The example chain of the specification has no feature of the asset release in force.
    let off = example_chain("fees-swap-off", true);
    let reply = off.ask("/network/fees", estimate("SWAP", 8));
    refused_with(&reply, 400, "invalid_request", "unknown_type");
}
