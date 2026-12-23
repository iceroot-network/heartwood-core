//! The indexer's routes over a real index file: a small chain whose transactions are built by the
//! production builders and signed with real keys, read through the same path a request takes
//! (`routes::respond`). Every request is well formed, or an ordinary refusal of one.

mod support;

use heartwood_indexer::effects::{RegistrationRow, RoundRow};
use heartwood_indexer::routes::{Reply, Request, respond};
use heartwood_primitives::{Amount, KeyRole};
use serde_json::{Value, json};
use support::*;

struct Chain {
    fixture: Fixture,
    alice: Actor,
    alice2: Actor,
    bob: Actor,
    bob2: Actor,
    carol: Actor,
    alpha: Actor,
}

const ROOT: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn names() -> Vec<String> {
    let mut names = vec!["alpha".to_owned()];
    names.extend(('a'..='s').map(|letter| format!("x{letter}")));
    names
}

/// Four blocks. Block 1 issues ROOT; block 2 has two transfers, a donation and a reward; block 3
/// has a vote, a rotation of alice's key and a second key for bob; block 4 follows two missed slots
/// and burns some of alice's ROOT with her new key.
fn chain(name: &str) -> Chain {
    let mut fixture = Fixture::new(name);
    let (alice, alice2, bob, bob2, carol, alpha) =
        (actor(), actor(), actor(), actor(), actor(), actor());
    let val = *alpha.address.as_bytes();

    let issue = genesis_transaction(&[(&alice, 1_000_000_000), (&bob, 1_000_000_000)]);
    let mut spec = BlockSpec::new(1, val, vec![issue]);
    spec.registrations = vec![RegistrationRow {
        position: 0,
        address: val,
        name: "alpha".into(),
    }];
    spec.rounds = vec![RoundRow {
        round: 1,
        validator: val,
        rank: 1,
        seated: true,
        vote_weight: 0,
        voters: 0,
        consensus_key: None,
        snapshot_height: 1,
    }];
    fixture.push(&spec);

    let pay = sign(&alice, &alice.secret, 1, 10, "hello", |b| {
        b.transfer(&[(bob.address, Amount::new(7))])
            .expect("a transfer")
    });
    let back = sign(&bob, &bob.secret, 1, 10, "", |b| {
        b.transfer(&[(alice.address, Amount::new(3))])
            .expect("a transfer")
    });
    let mut spec = BlockSpec::new(2, val, vec![pay, back]);
    spec.donations = vec![(*carol.address.as_bytes(), 5)];
    spec.payout = 90;
    fixture.push(&spec);

    let shares: Vec<(String, u16)> = names().into_iter().map(|name| (name, 500)).collect();
    let shares: Vec<(&str, u16)> = shares.iter().map(|(n, s)| (n.as_str(), *s)).collect();
    let vote = sign(&alice, &alice.secret, 2, 10, "", |b| {
        b.vote(&shares).expect("a vote")
    });
    let rotate = sign(&alice, &alice.secret, 3, 10, "", |b| {
        let key = proven(&alice, 3, KeyRole::Account, &alice2.secret);
        b.key_rotate(RotateTarget::Account, key)
            .expect("a rotation")
    });
    let second = sign(&bob, &bob.secret, 2, 10, "", |b| {
        let key = proven(&bob, 2, KeyRole::Second, &bob2.secret);
        b.second_key_register(key).expect("a second key")
    });
    let mut spec = BlockSpec::new(3, val, vec![vote, rotate, second]);
    spec.payout = 90;
    spec.rounds = vec![RoundRow {
        round: 2,
        validator: val,
        rank: 1,
        seated: false,
        vote_weight: 2_000,
        voters: 3,
        consensus_key: None,
        snapshot_height: 3,
    }];
    fixture.push(&spec);

    let burn = sign(&alice, &alice2.secret, 4, 0, "", |b| {
        b.burn(Amount::new(20_000_000)).expect("a burn")
    });
    let mut spec = BlockSpec::new(4, val, vec![burn]);
    spec.timestamp = Some(40);
    spec.missed = vec![(24, val), (32, val)];
    spec.payout = 90;
    fixture.push(&spec);

    Chain {
        fixture,
        alice,
        alice2,
        bob,
        bob2,
        carol,
        alpha,
    }
}

fn ok(reply: &Reply) -> &Value {
    assert_eq!(reply.status, 200, "{}", reply.body);
    &reply.body
}

fn refusal(reply: &Reply) -> (u16, &str) {
    (reply.status, reply.body["message"].as_str().unwrap_or(""))
}

fn heights(reply: &Reply, list: &str, key: &str) -> Vec<u64> {
    listed(reply, list)
        .iter()
        .map(|entry| entry[key]["index"].as_u64().unwrap_or(0))
        .collect()
}

#[test]
fn the_edge_refuses_with_the_stable_codes() {
    let c = chain("edge");
    let context = &c.fixture.context;
    let post = |path: &str, kind: Option<&str>, body: &[u8]| {
        respond(
            context,
            Request {
                path,
                method: "POST",
                content_type: kind,
                body,
            },
        )
    };
    assert_eq!(
        refusal(&post("/search/nothing", Some("application/json"), b"{}")),
        (404, "route_not_found")
    );
    let get = respond(
        context,
        Request {
            path: "/search/blocks",
            method: "GET",
            content_type: None,
            body: b"",
        },
    );
    assert_eq!(refusal(&get), (405, "method_not_allowed"));
    assert_eq!(
        refusal(&post("/search/blocks", Some("text/plain"), b"{}")),
        (415, "unsupported_media_type")
    );
    // The routes of the relay are answered with the process that serves them.
    let served = post("/validator/list", Some("application/json"), b"{}");
    assert_eq!(refusal(&served), (501, "not_supported"));
    assert_eq!(served.body["details"]["served_by"], "relay");
    for route in ["/asset/list", "/asset"] {
        let served = post(route, Some("application/json"), b"{}");
        assert_eq!(refusal(&served), (501, "not_supported"), "{route}");
        assert_eq!(served.body["details"]["served_by"], "relay", "{route}");
    }
    // A request that names another network, one with a field the route does not list, and one
    // without the required field.
    let other = c.fixture.call(
        "/search/blocks",
        &json!({ "network_identifier": { "blockchain": "iceroot", "network": "elsewhere" } }),
    );
    assert_eq!(refusal(&other), (400, "network_mismatch"));
    let unknown = c.fixture.ask("/search/blocks", json!({ "colour": 1 }));
    assert_eq!(refusal(&unknown), (400, "invalid_request"));
    assert_eq!(unknown.body["details"]["refusal"], "unknown_field");
    let missing = c.fixture.ask("/account/received", json!({}));
    assert_eq!(missing.body["details"]["refusal"], "missing_field");
    let big = c.fixture.ask("/search/blocks", json!({ "limit": 101 }));
    assert_eq!(big.body["details"]["refusal"], "bad_number");
}

#[test]
fn blocks_come_newest_first_with_their_economics_and_a_stamp() {
    let c = chain("blocks");
    let reply = c.fixture.ask("/search/blocks", json!({}));
    let body = ok(&reply);
    assert_eq!(body["block_identifier"]["index"], 4);
    assert_eq!(body["total_count"], 4);
    assert_eq!(heights(&reply, "blocks", "block_identifier"), [4, 3, 2, 1]);
    let two = &listed(&reply, "blocks")[2];
    assert_eq!(two["producer"], text(&c.alpha.address));
    assert_eq!(two["number_of_transactions"], 2);
    assert_eq!(two["total_fee"], "20");
    assert_eq!(two["reward"], "100");
    assert_eq!(two["forger_payout"], "90");
    assert_eq!(two["timestamp"], (EPOCH + 8) * 1000);

    // Paging, the validator filter and the heights.
    let page = c
        .fixture
        .ask("/search/blocks", json!({ "limit": 2, "offset": 1 }));
    assert_eq!(heights(&page, "blocks", "block_identifier"), [3, 2]);
    assert_eq!(page.body["next_offset"], 3);
    let by_name = c.fixture.ask(
        "/search/blocks",
        json!({ "validator_identifier": { "name": "alpha" }, "min_block": 3 }),
    );
    assert_eq!(heights(&by_name, "blocks", "block_identifier"), [4, 3]);
    let by_address = c.fixture.ask(
        "/search/blocks",
        json!({ "validator_identifier": { "address": text(&c.alpha.address) }, "max_block": 2 }),
    );
    assert_eq!(by_address.body["total_count"], 2);
    let timed = c.fixture.ask(
        "/search/blocks",
        json!({ "min_time_ms": (EPOCH + 16) * 1000, "max_time_ms": (EPOCH + 30) * 1000 }),
    );
    assert_eq!(heights(&timed, "blocks", "block_identifier"), [3]);

    let behind = c.fixture.ask("/search/blocks", json!({ "max_block": 5 }));
    assert_eq!(refusal(&behind), (503, "indexer_behind"));
    let stranger = c.fixture.ask(
        "/search/blocks",
        json!({ "validator_identifier": { "address": text(&c.carol.address) } }),
    );
    assert_eq!(refusal(&stranger), (404, "validator_not_found"));
    let both = c.fixture.ask(
        "/search/blocks",
        json!({ "validator_identifier": { "name": "alpha", "address": text(&c.carol.address) } }),
    );
    assert_eq!(both.body["details"]["refusal"], "unknown_field");
}

#[test]
fn missed_slots_name_the_scheduled_validator_and_the_block_after_the_gap() {
    let c = chain("missed");
    let reply = c.fixture.ask("/search/missed-slots", json!({}));
    let body = ok(&reply);
    assert_eq!(body["total_count"], 2);
    let slots = listed(&reply, "missed_slots");
    // Newest slot first: slots 4 and 3 of an 8 second slot.
    assert_eq!(slots[0]["slot"], 4);
    assert_eq!(slots[1]["slot"], 3);
    assert_eq!(slots[0]["time_seconds"], 32);
    assert_eq!(slots[0]["time_ms"], (EPOCH + 32) * 1000);
    assert_eq!(slots[0]["validator"]["name"], "alpha");
    assert_eq!(slots[0]["validator"]["address"], text(&c.alpha.address));
    assert_eq!(slots[0]["next_block_identifier"]["index"], 4);
    let none = c
        .fixture
        .ask("/search/missed-slots", json!({ "max_block": 3 }));
    assert_eq!(none.body["total_count"], 0);
    let one = c.fixture.ask(
        "/search/missed-slots",
        json!({ "min_time_ms": (EPOCH + 30) * 1000 }),
    );
    assert_eq!(one.body["total_count"], 1);
}

#[test]
fn votes_list_the_validators_a_vote_names_and_filter_by_voter_and_validator() {
    let c = chain("votes");
    let reply = c.fixture.ask("/search/votes", json!({}));
    let body = ok(&reply);
    assert_eq!(body["total_count"], 1);
    let vote = &listed(&reply, "votes")[0];
    assert_eq!(vote["voter"], text(&c.alice.address));
    assert_eq!(vote["position"], 0);
    assert_eq!(vote["block_identifier"]["index"], 3);
    assert_eq!(vote["votes"].as_array().map(Vec::len), Some(20));
    assert_eq!(
        vote["votes"][0],
        json!({ "validator": "alpha", "basis_points": 500 })
    );
    let by_voter = c.fixture.ask(
        "/search/votes",
        json!({ "voter": text(&c.alice.address), "validator_identifier": { "name": "alpha" } }),
    );
    assert_eq!(by_voter.body["total_count"], 1);
    let other = c
        .fixture
        .ask("/search/votes", json!({ "voter": text(&c.bob.address) }));
    assert_eq!(other.body["total_count"], 0);
}

#[test]
fn transactions_are_found_by_sender_recipient_memo_and_the_operations_they_hold() {
    let c = chain("transactions");
    // With no condition: every transaction, the block-level ones included, newest first.
    let all = c.fixture.ask("/search/transactions", json!({}));
    let body = ok(&all);
    // 1 issue + 2 transfers + 3 + 1 transactions, and the block-level transactions of blocks 2,
    // 3 and 4 (a reward each; block 2 also a donation).
    assert_eq!(body["total_count"], 10);
    let first = &listed(&all, "transactions")[0];
    assert_eq!(first["block_identifier"]["index"], 4);
    assert_eq!(first["transaction"]["metadata"]["kind"], "block");
    assert_eq!(first["transaction"]["metadata"]["position"], 1);

    let by_sender = c.fixture.ask(
        "/search/transactions",
        json!({ "sender": text(&c.alice.address), "limit": 2 }),
    );
    assert_eq!(by_sender.body["total_count"], 4);
    let newest = &listed(&by_sender, "transactions")[0]["transaction"];
    assert_eq!(newest["metadata"]["type_name"], "BURN");
    assert_eq!(newest["metadata"]["confirmations"], 1);
    assert_eq!(newest["metadata"]["nonce"], "4");
    assert_eq!(by_sender.body["next_offset"], 2);

    let by_memo = c
        .fixture
        .ask("/search/transactions", json!({ "memo": "hello" }));
    assert_eq!(by_memo.body["total_count"], 1);
    let hello = &listed(&by_memo, "transactions")[0];
    assert_eq!(hello["block_identifier"]["index"], 2);
    assert_eq!(
        hello["transaction"]["metadata"]["body"]["outputs"][0]["amount"],
        "7"
    );
    // The transaction is returned whole: its fee, its debit and its credit.
    assert_eq!(
        hello["transaction"]["operations"].as_array().map(Vec::len),
        Some(3)
    );

    let by_recipient = c.fixture.ask(
        "/search/transactions",
        json!({ "recipient": text(&c.bob.address) }),
    );
    // The issue at the genesis block and alice's transfer.
    assert_eq!(
        heights(&by_recipient, "transactions", "block_identifier"),
        [2, 1]
    );
    // A donation is not transaction-borne, so carol is the recipient of no transaction.
    let donated = c.fixture.ask(
        "/search/transactions",
        json!({ "recipient": text(&c.carol.address) }),
    );
    assert_eq!(donated.body["total_count"], 0);

    // One single operation must satisfy every operation condition when the operator is `and`.
    let and = c.fixture.ask(
        "/search/transactions",
        json!({ "address": text(&c.bob.address), "type": "FEE" }),
    );
    assert_eq!(heights(&and, "transactions", "block_identifier"), [3, 2]);
    let or = c.fixture.ask(
        "/search/transactions",
        json!({ "operator": "or", "address": text(&c.bob.address), "type": "FEE", "limit": 100 }),
    );
    assert!(or.body["total_count"].as_u64().unwrap_or(0) > 2);
    let reward = c
        .fixture
        .ask("/search/transactions", json!({ "type": "REWARD" }));
    assert_eq!(
        heights(&reward, "transactions", "block_identifier"),
        [4, 3, 2]
    );
    let by_id = c.fixture.ask(
        "/search/transactions",
        json!({ "transaction_identifier": { "hash": hex(&block_id(3)) } }),
    );
    assert_eq!(by_id.body["total_count"], 1);
    assert_eq!(
        listed(&by_id, "transactions")[0]["transaction"]["metadata"]["kind"],
        "block"
    );

    // Success true is every applied transaction, success false none, and a currency narrows the
    // operations to that asset.
    let success = c.fixture.ask(
        "/search/transactions",
        json!({ "success": true, "type": "BURN" }),
    );
    assert_eq!(success.body["total_count"], 1);
    let failed = c
        .fixture
        .ask("/search/transactions", json!({ "success": false }));
    assert_eq!(failed.body["total_count"], 0);
    let currency = json!({ "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": ROOT } });
    let root = c.fixture.ask(
        "/search/transactions",
        json!({ "currency": currency, "type": "BURN" }),
    );
    assert_eq!(root.body["total_count"], 1);
    let wrong = json!({ "symbol": "ROOT", "decimals": 6, "metadata": { "asset_id": ROOT } });
    let mismatch = c
        .fixture
        .ask("/search/transactions", json!({ "currency": wrong }));
    assert_eq!(refusal(&mismatch), (400, "currency_mismatch"));
    let sub = c.fixture.ask(
        "/search/transactions",
        json!({ "account_identifier": { "address": text(&c.bob.address), "sub_account": {} } }),
    );
    assert_eq!(refusal(&sub), (400, "sub_account_unknown"));
}

#[test]
fn the_received_table_lists_credits_newest_first_by_kind() {
    let c = chain("received");
    let bob = c.fixture.ask(
        "/account/received",
        json!({ "account_identifier": { "address": text(&c.bob.address) } }),
    );
    ok(&bob);
    // The default is the transaction-borne kinds: the transfer of block 2 and the genesis issue.
    let rows = listed(&bob, "rows");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["kind"], "transfer");
    assert_eq!(rows[0]["sender"], text(&c.alice.address));
    assert_eq!(rows[0]["amount"]["value"], "7");
    assert_eq!(rows[0]["index"], 0);
    assert_eq!(rows[1]["kind"], "issue");
    assert!(rows[1].get("sender").is_none());
    let carol = c.fixture.ask(
        "/account/received",
        json!({
            "account_identifier": { "address": text(&c.carol.address) },
            "kinds": ["donation"],
        }),
    );
    let rows = listed(&carol, "rows");
    assert_eq!(rows.len(), 1);
    // A block-level row names the block as its transaction.
    assert_eq!(rows[0]["transaction_identifier"]["hash"], hex(&block_id(2)));
    assert_eq!(rows[0]["kind"], "donation");
    let producer = c.fixture.ask(
        "/account/received",
        json!({
            "account_identifier": { "address": text(&c.alpha.address) },
            "kinds": ["reward"], "min_block": 3,
        }),
    );
    assert_eq!(heights(&producer, "rows", "block_identifier"), [4, 3]);
    let nothing = c.fixture.ask(
        "/account/received",
        json!({ "account_identifier": { "address": text(&c.carol.address) } }),
    );
    assert_eq!(nothing.body["total_count"], 0);
    let bad = c.fixture.ask(
        "/account/received",
        json!({ "account_identifier": { "address": text(&c.bob.address) }, "kinds": ["gift"] }),
    );
    assert_eq!(bad.body["details"]["field"], "kinds[0]");
}

#[test]
fn the_key_history_replays_the_events_into_the_authentication_record() {
    let c = chain("keys");
    let key_id = |a: &Actor| {
        hex(&heartwood_crypto::transactions::public_key_of(&a.secret)
            .key_id()
            .0)
    };
    let alice = c.fixture.ask(
        "/account/keys",
        json!({ "account_identifier": { "address": text(&c.alice.address) }, "include_keys": true }),
    );
    let body = ok(&alice);
    let events = listed(&alice, "events");
    let kinds: Vec<&str> = events.iter().filter_map(|e| e["event"].as_str()).collect();
    assert_eq!(kinds, ["account_key_carried", "account_key_rotated"]);
    assert_eq!(events[0]["key_id"], key_id(&c.alice));
    assert_eq!(events[0]["block_identifier"]["index"], 2);
    assert_eq!(events[1]["key_id"], key_id(&c.alice2));
    assert_eq!(events[1]["replaced_key_id"], key_id(&c.alice));
    assert!(
        events[1]["public_key"]
            .as_str()
            .is_some_and(|k| !k.is_empty())
    );
    assert_eq!(body["authentication"]["state"], "key");
    assert_eq!(body["authentication"]["key_id"], key_id(&c.alice2));
    assert!(body["authentication"]["key"].is_string());

    let bob = c.fixture.ask(
        "/account/keys",
        json!({ "account_identifier": { "address": text(&c.bob.address) } }),
    );
    let body = ok(&bob);
    assert_eq!(body["authentication"]["state"], "key_and_second");
    assert_eq!(body["authentication"]["second_key_id"], key_id(&c.bob2));
    assert!(body["authentication"].get("key").is_none());
    assert!(listed(&bob, "events")[0].get("public_key").is_none());

    // The range narrows the events and not the record.
    let early = c.fixture.ask(
        "/account/keys",
        json!({ "account_identifier": { "address": text(&c.alice.address) }, "max_block": 2 }),
    );
    assert_eq!(listed(&early, "events").len(), 1);
    assert_eq!(early.body["authentication"]["key_id"], key_id(&c.alice2));
    // An account that never sent a transaction has none.
    let carol = c.fixture.ask(
        "/account/keys",
        json!({ "account_identifier": { "address": text(&c.carol.address) } }),
    );
    assert_eq!(carol.body["authentication"], json!({ "state": "none" }));
    assert_eq!(listed(&carol, "events").len(), 0);
}

#[test]
fn the_round_history_lists_the_rank_and_weight_at_each_snapshot() {
    let c = chain("rounds");
    let reply = c.fixture.ask(
        "/validator/rounds",
        json!({ "validator_identifier": { "name": "alpha" } }),
    );
    ok(&reply);
    let rounds = listed(&reply, "rounds");
    assert_eq!(rounds.len(), 2);
    assert_eq!(rounds[0]["round"], 2);
    assert_eq!(rounds[0]["snapshot_block_identifier"]["index"], 3);
    assert_eq!(rounds[0]["snapshot_time_seconds"], 16);
    assert_eq!(rounds[0]["snapshot_time_ms"], (EPOCH + 16) * 1000);
    assert_eq!(rounds[0]["within_cutoff"], false);
    assert_eq!(rounds[0]["seated"], false);
    assert_eq!(rounds[0]["vote_weight"], "2000");
    assert_eq!(rounds[0]["voters"], 3);
    assert_eq!(rounds[1]["round"], 1);
    assert_eq!(rounds[1]["within_cutoff"], true);
    assert_eq!(rounds[1]["seated"], true);
    assert_eq!(rounds[1]["snapshot_block_identifier"]["index"], 1);
    // A chain by height includes both cutoff aliases and omits the two fields by slot.
    let names = |row: &Value| {
        let mut names: Vec<String> = row.as_object().unwrap().keys().cloned().collect();
        names.sort();
        names
    };
    assert_eq!(names(&rounds[0]), names(&rounds[1]));
    assert_eq!(names(&rounds[0]).len(), 9);
    assert!(rounds[0].get("ranking_rank").is_none() && rounds[0].get("consensus_key_id").is_none());
    let spec = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/spec/indexer.md"
    ))
    .unwrap();
    let section = spec.split("### 2.9 ").nth(1).unwrap();
    let example = section
        .split("```json\n")
        .nth(1)
        .unwrap()
        .split("\n```")
        .next()
        .unwrap();
    let example: Value = serde_json::from_str(example).unwrap();
    assert_eq!(names(&example["rounds"][0]), names(&rounds[0]));
    let late = c.fixture.ask(
        "/validator/rounds",
        json!({ "validator_identifier": { "name": "alpha" }, "min_round": 2 }),
    );
    assert_eq!(late.body["total_count"], 1);
    let missing = c.fixture.ask(
        "/validator/rounds",
        json!({ "validator_identifier": { "name": "nobody" } }),
    );
    assert_eq!(refusal(&missing), (404, "validator_not_found"));
}

#[test]
fn the_status_and_the_block_event_log_are_read_from_the_index() {
    let c = chain("status");
    let status = c.fixture.ask("/indexer/status", json!({}));
    let body = ok(&status);
    assert_eq!(body["chain_id"], 27_668);
    assert_eq!(body["genesis_hash"], "44".repeat(32));
    assert_eq!(body["ceremony_id"], "55".repeat(32));
    assert_eq!(body["indexed_block_identifier"]["index"], 4);
    assert_eq!(body["state"], "catching_up");
    assert_eq!(body["software_version"], "0.2.1");
    assert_eq!(body["events"]["oldest_id"], 1);
    c.fixture.index.set_relay(4, true).expect("a relay tip");
    let status = c.fixture.ask("/indexer/status", json!({}));
    assert_eq!(status.body["state"], "following");
    assert_eq!(
        status.body["relay"],
        json!({ "tip_index": 4, "synced": true })
    );

    // The last events by default, from an offset otherwise, in sequence order.
    let last = c.fixture.ask("/events/blocks", json!({ "limit": 2 }));
    let body = ok(&last);
    assert_eq!(body["max_sequence"], 3);
    let events = listed(&last, "events");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["sequence"], 2);
    assert_eq!(events[1]["block_identifier"]["index"], 4);
    assert_eq!(events[1]["type"], "block_added");
    let first = c
        .fixture
        .ask("/events/blocks", json!({ "offset": 0, "limit": 100 }));
    assert_eq!(listed(&first, "events").len(), 4);
    let above = c.fixture.ask("/events/blocks", json!({ "offset": 99 }));
    assert_eq!(listed(&above, "events").len(), 0);
}

#[test]
fn the_measurement_routes_answer_for_a_validator_with_no_terms_and_no_declaration() {
    let c = chain("measure-empty");
    let request = json!({ "validator_identifier": { "name": "alpha" } });
    let terms = c.fixture.ask("/validator/terms", request.clone());
    let body = ok(&terms);
    assert!(body.get("in_force").is_none());
    assert_eq!(body["terms"], json!([]));
    assert_eq!(body["total_count"], 0);
    assert_eq!(body["block_identifier"]["index"], 4);
    let sharing = c.fixture.ask("/validator/sharing", request.clone());
    let body = ok(&sharing);
    assert_eq!(body["intervals"], json!([]));
    assert_eq!(body["summary"]["closed_intervals"], 0);
    assert_eq!(body["summary"]["ratio_ppm"], 1_000_000);
    let declarations = c.fixture.ask("/validator/declarations", request.clone());
    let body = ok(&declarations);
    assert!(body.get("current").is_none());
    assert_eq!(body["declarations"], json!([]));
    let funding = c.fixture.ask("/validator/funding", request.clone());
    assert_eq!(
        ok(&funding)["funding"],
        json!({ "snapshot_round": 2, "vote_weight": "2000", "self_funded_weight": "0",
                "self_funded_bp": 0, "funded_voters": 0 })
    );
    let reliability = c.fixture.ask("/validator/reliability", request);
    let body = ok(&reliability);
    assert_eq!(body["as_of_seconds"], 40);
    let windows = body["windows"].as_array().expect("windows");
    assert_eq!(windows.len(), 3);
    assert_eq!(windows[0]["days"], 30);
    assert_eq!(windows[0]["produced"], 3);
    assert_eq!(windows[0]["missed"], 2);
    assert_eq!(windows[0]["reason"], "insufficient_history");
    let snapshot = c.fixture.ask("/validator/snapshot", json!({}));
    let body = ok(&snapshot);
    assert_eq!(body["source"], "indexer");
    assert_eq!(body["window_days"], 30);
    let record = &body["validators"][0];
    assert_eq!(record["name"], "alpha");
    assert_eq!(record["status"], "active");
    assert_eq!(record["rank"], 1);
    assert_eq!(record["seated"], false);
    assert_eq!(record["vote_weight"], "2000");
    assert_eq!(record["voters"], 3);
    assert_eq!(record["production"], json!({ "forged": 3, "assigned": 5 }));
    assert!(record.get("payouts").is_none());
    assert!(record.get("declarations").is_none());
    assert_eq!(record["self_funded_bp"], 0);
}

#[test]
fn the_measurement_routes_refuse_what_they_cannot_answer() {
    let c = chain("measure-refuse");
    let unknown = json!({ "validator_identifier": { "name": "nobody" } });
    for path in [
        "/validator/terms",
        "/validator/sharing",
        "/validator/declarations",
        "/validator/funding",
        "/validator/reliability",
    ] {
        let reply = c.fixture.ask(path, unknown.clone());
        assert_eq!(refusal(&reply), (404, "validator_not_found"), "{path}");
    }
    let bad_window = c.fixture.ask(
        "/validator/sharing",
        json!({ "validator_identifier": { "name": "alpha" }, "window_days": 31 }),
    );
    assert_eq!(bad_window.status, 400);
    assert_eq!(bad_window.body["details"]["refusal"], "bad_number");
    let behind = c.fixture.ask(
        "/validator/funding",
        json!({ "validator_identifier": { "name": "alpha" }, "block_identifier": { "index": 99 } }),
    );
    assert_eq!(refusal(&behind), (503, "indexer_behind"));
    let earlier = c.fixture.ask(
        "/validator/reliability",
        json!({ "validator_identifier": { "name": "alpha" }, "block_identifier": { "index": 2 },
                "windows": [30] }),
    );
    let body = ok(&earlier);
    assert_eq!(body["block_identifier"]["index"], 2);
    assert_eq!(body["windows"][0]["produced"], 1);
    assert_eq!(body["windows"][0]["missed"], 0);
    let bad_list = c.fixture.ask(
        "/validator/reliability",
        json!({ "validator_identifier": { "name": "alpha" }, "windows": [7] }),
    );
    assert_eq!(bad_list.body["details"]["refusal"], "bad_number");
    let missing = c.fixture.ask("/validator/terms", json!({}));
    assert_eq!(missing.status, 400);
}

#[test]
fn terms_sharing_and_declarations_are_read_at_the_block_a_request_names() {
    let c = chain("measure-as-of");
    for path in [
        "/validator/terms",
        "/validator/sharing",
        "/validator/declarations",
    ] {
        let tip = c
            .fixture
            .ask(path, json!({ "validator_identifier": { "name": "alpha" } }));
        assert_eq!(ok(&tip)["block_identifier"]["index"], 4, "{path}");
        let earlier = c.fixture.ask(
            path,
            json!({ "validator_identifier": { "name": "alpha" },
                    "block_identifier": { "index": 2 } }),
        );
        let body = ok(&earlier);
        assert_eq!(body["block_identifier"]["index"], 2, "{path}");
        assert_eq!(
            body["timestamp"],
            c.fixture
                .ask(
                    "/validator/reliability",
                    json!({ "validator_identifier": { "name": "alpha" },
                            "block_identifier": { "index": 2 } }),
                )
                .body["timestamp"],
            "{path}"
        );
        let behind = c.fixture.ask(
            path,
            json!({ "validator_identifier": { "name": "alpha" },
                    "block_identifier": { "index": 99 } }),
        );
        assert_eq!(refusal(&behind), (503, "indexer_behind"), "{path}");
    }
}

#[test]
fn a_revert_takes_back_the_key_events_and_the_round_snapshots_with_the_blocks() {
    let mut c = chain("revert");
    c.fixture.index.revert_to(2).expect("a revert");
    let alice = c.fixture.ask(
        "/account/keys",
        json!({ "account_identifier": { "address": text(&c.alice.address) } }),
    );
    let body = ok(&alice);
    assert_eq!(body["block_identifier"]["index"], 2);
    assert_eq!(listed(&alice, "events").len(), 1);
    assert_eq!(body["authentication"]["state"], "key");
    let bob = c.fixture.ask(
        "/account/keys",
        json!({ "account_identifier": { "address": text(&c.bob.address) } }),
    );
    assert_eq!(bob.body["authentication"]["state"], "key");
    let rounds = c.fixture.ask(
        "/validator/rounds",
        json!({ "validator_identifier": { "name": "alpha" } }),
    );
    assert_eq!(rounds.body["total_count"], 1);
    // The votes of the removed block are gone and the log keeps the removals.
    assert_eq!(
        c.fixture.ask("/search/votes", json!({})).body["total_count"],
        0
    );
    let events = c.fixture.ask("/events/blocks", json!({ "offset": 0 }));
    let kinds: Vec<&str> = listed(&events, "events")
        .iter()
        .filter_map(|e| e["type"].as_str().map(|_| "x"))
        .collect();
    assert_eq!(kinds.len(), 6);
    assert_eq!(listed(&events, "events")[4]["type"], "block_removed");
}

#[test]
fn more_readers_than_connections_wait_for_one_instead_of_failing() {
    let c = chain("pool");
    let reader = &c.fixture.context.reader;
    // The fixture's reader has two connections; five reads at once all get one in turn.
    let answered: Vec<bool> = std::thread::scope(|scope| {
        let reads: Vec<_> = (0..5)
            .map(|_| {
                scope.spawn(|| {
                    reader
                        .read(|snapshot| {
                            std::thread::sleep(std::time::Duration::from_millis(150));
                            Ok(snapshot.tip.map(|tip| tip.height))
                        })
                        .expect("a read")
                        .is_some_and(|height| height == Some(4))
                })
            })
            .collect();
        reads
            .into_iter()
            .map(|read| read.join().expect("a thread"))
            .collect()
    });
    assert_eq!(answered, [true; 5]);
}

#[test]
fn a_search_that_names_an_earlier_block_is_answered_as_if_that_block_were_the_tip() {
    let c = chain("as-of");
    // Alice's transfer is in block 2; at the tip (4) it has 3 confirmations, as of block 2 it has 1.
    let sender = text(&c.alice.address);
    let now = c.fixture.ask(
        "/search/transactions",
        json!({ "sender": sender, "type": "TRANSFER" }),
    );
    ok(&now);
    assert_eq!(now.body["block_identifier"]["index"], 4);
    assert_eq!(
        listed(&now, "transactions")[0]["transaction"]["metadata"]["confirmations"],
        3
    );
    let then = c.fixture.ask(
        "/search/transactions",
        json!({ "sender": sender, "type": "TRANSFER", "max_block": 2 }),
    );
    ok(&then);
    assert_eq!(then.body["block_identifier"]["index"], 2);
    assert_eq!(
        then.body["block_identifier"]["hash"],
        listed(&then, "transactions")[0]["block_identifier"]["hash"]
    );
    assert_eq!(
        listed(&then, "transactions")[0]["transaction"]["metadata"]["confirmations"],
        1
    );
    assert_eq!(then.body["timestamp"], (EPOCH + 8) * 1000);
    // The other searches take the same stamp.
    for path in ["/search/blocks", "/search/missed-slots", "/search/votes"] {
        let reply = c.fixture.ask(path, json!({ "max_block": 3 }));
        ok(&reply);
        assert_eq!(reply.body["block_identifier"]["index"], 3, "{path}");
    }
    // A block above the tip is still `indexer_behind`, and a `max_block` of 0 names no block: the
    // answer is empty and stamped with the tip.
    let behind = c.fixture.ask("/search/blocks", json!({ "max_block": 5 }));
    assert_eq!(refusal(&behind).1, "indexer_behind");
    let zero = c.fixture.ask("/search/blocks", json!({ "max_block": 0 }));
    ok(&zero);
    assert_eq!(zero.body["block_identifier"]["index"], 4);
    assert_eq!(zero.body["total_count"], 0);
}

#[test]
fn a_kind_named_twice_is_one_kind() {
    let c = chain("kinds-twice");
    let once = c.fixture.ask(
        "/account/received",
        json!({
            "account_identifier": { "address": text(&c.bob.address) },
            "kinds": ["issue", "transfer"],
        }),
    );
    let many = c.fixture.ask(
        "/account/received",
        json!({
            "account_identifier": { "address": text(&c.bob.address) },
            "kinds": ["issue", "transfer", "issue", "issue", "transfer"],
        }),
    );
    assert_eq!(ok(&once), ok(&many));
}

#[test]
fn a_read_that_spends_its_time_is_stopped_and_the_connection_serves_the_next_read() {
    use heartwood_indexer::reader::Reader;
    let c = chain("budget");
    let reader = Reader::open(&c.fixture.path, 1)
        .expect("a reader")
        .with_budget(std::time::Duration::from_millis(50));
    // A statement that counts to a hundred million takes far longer than the budget.
    let slow = reader
        .read(|snapshot| {
            Ok(snapshot.connection.query_row(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100000000)
                 SELECT COUNT(*) FROM n",
                [],
                |row| row.get::<_, i64>(0),
            ))
        })
        .expect("a read")
        .expect("a connection");
    assert!(
        matches!(
            slow,
            Err(rusqlite::Error::SqliteFailure(ref failure, _))
                if failure.code == rusqlite::ErrorCode::OperationInterrupted
        ),
        "{slow:?}"
    );
    // The one connection is back, and the next read has a budget of its own.
    let next = reader
        .read(|snapshot| Ok(snapshot.tip.map(|tip| tip.height)))
        .expect("a read");
    assert_eq!(next, Some(Some(4)));
}

#[test]
fn a_validator_read_stopped_at_its_time_answers_unavailable() {
    use heartwood_indexer::reader::Reader;
    let mut fixture = Fixture::new("validator-budget");
    let producer = actor();
    let val = *producer.address.as_bytes();
    let mut spec = BlockSpec::new(1, val, Vec::new());
    // Enough registrations that listing them takes more than one look at the clock.
    spec.registrations = (0..800_u32)
        .map(|n| {
            let mut address = [0_u8; 32];
            address[..4].copy_from_slice(&n.to_be_bytes());
            RegistrationRow {
                position: n,
                address,
                name: format!("v{n:04}"),
            }
        })
        .collect();
    spec.rounds = vec![RoundRow {
        round: 1,
        validator: val,
        rank: 1,
        seated: true,
        vote_weight: 0,
        voters: 0,
        consensus_key: None,
        snapshot_height: 1,
    }];
    fixture.push(&spec);
    // The control: with the default time the snapshot is read.
    ok(&fixture.ask("/validator/snapshot", json!({})));
    // With no time at all the read is stopped: `unavailable` (retriable), as on every other route.
    fixture.context.reader = Reader::open(&fixture.path, 1)
        .expect("a reader")
        .with_budget(std::time::Duration::ZERO);
    let stopped = fixture.ask("/validator/snapshot", json!({}));
    assert_eq!(stopped.status, 503, "{}", stopped.body);
    assert_eq!(stopped.body["code"], 6001, "{}", stopped.body);
    assert_eq!(stopped.body["retriable"], true, "{}", stopped.body);
}

#[test]
fn indexer_requests_built_from_required_schema_fields_reach_the_controller() {
    let c = chain("schema");
    let document: Value =
        serde_json::from_str(include_str!("../../api/assets/api.json")).expect("schema");
    for (path, list) in [
        ("/account/keys", "events"),
        ("/validator/rounds", "rounds"),
        ("/name/list", "names"),
    ] {
        let reference =
            document["paths"][path]["post"]["requestBody"]["content"]["application/json"]["schema"]
                ["$ref"]
                .as_str()
                .expect("request reference");
        let model = document
            .pointer(reference.strip_prefix('#').expect("local"))
            .expect("request");
        let mut body = json!({});
        for field in model["required"].as_array().expect("required fields") {
            let key = field.as_str().expect("field");
            body[key] = match model["properties"][key]["$ref"].as_str() {
                Some("#/components/schemas/NetworkIdentifier") => {
                    json!({"blockchain":"iceroot", "network": NETWORK})
                }
                Some("#/components/schemas/AccountIdentifier") => {
                    json!({"address":text(&c.alice.address)})
                }
                Some("#/components/schemas/ValidatorIdentifier") => json!({"name":"alpha"}),
                other => panic!("unexpected request member {other:?}"),
            };
        }
        let reply = c.fixture.call(path, &body);
        assert!(!listed(&reply, list).is_empty(), "{path}");
    }
}

#[test]
fn a_search_at_an_earlier_block_does_not_find_a_validator_registered_after_it() {
    let late = actor();
    let val = *late.address.as_bytes();
    // The same blocks, `late` registered in block 3: four of them, and only the first two.
    let build = |name: &str, blocks: u32| {
        let mut fixture = Fixture::new(name);
        for height in 1..=blocks {
            let mut spec = BlockSpec::new(height, val, Vec::new());
            if height == 3 {
                spec.registrations = vec![RegistrationRow {
                    position: 0,
                    address: val,
                    name: "late".into(),
                }];
            }
            fixture.push(&spec);
        }
        fixture
    };
    let (four, two) = (build("late-four", 4), build("late-two", 2));
    let keys = [
        json!({ "name": "late" }),
        json!({ "address": text(&late.address) }),
    ];
    for path in ["/search/blocks", "/search/missed-slots", "/search/votes"] {
        for key in &keys {
            for max in [1, 2] {
                let asked = json!({ "validator_identifier": key, "max_block": max });
                let then = four.ask(path, asked.clone());
                assert_eq!(
                    refusal(&then),
                    (404, "validator_not_found"),
                    "{path} {key} {max}"
                );
                let tip = two.ask(path, asked);
                assert_eq!(
                    refusal(&tip),
                    (404, "validator_not_found"),
                    "{path} {key} {max}"
                );
            }
            for max in [3, 4] {
                let asked = json!({ "validator_identifier": key, "max_block": max });
                ok(&four.ask(path, asked));
            }
        }
    }
}
