//! The history of the asset release at the writer and at the routes (`indexer.md` sections 2.19 to
//! 2.22 and 3): a small chain of real transactions (a creation, a time lock and a hash lock and
//! their claims, a swap and a refund), derived as the follower derives them, saved in a real index
//! file and read back through `/asset/transactions`, `/asset/holders`, `/lock/list`, `/swap/list`,
//! `/account/received`, `/block` and the balances routes. Every input is a legal transaction.

mod support;

use heartwood_crypto::assets::{EscrowId, SwapOffer, hash_lock, native_asset_id};
use heartwood_indexer::routes::Reply;
use heartwood_primitives::{AssetId, Hrp};
use serde_json::{Value, json};
use support::*;

const SECRET: [u8; 32] = [7; 32];
const OTHER_SECRET: [u8; 32] = [8; 32];

struct World {
    fixture: Fixture,
    creator: Actor,
    alice: Actor,
    bob: Actor,
    gold: [u8; 32],
    time_lock: EscrowId,
    first_hash_lock: EscrowId,
    second_hash_lock: EscrowId,
    offer: SwapOffer,
}

fn answered(reply: &Reply) -> &Value {
    assert_eq!(reply.status, 200, "{}", reply.body);
    &reply.body
}

fn refused(reply: &Reply, status: u16, message: &str) {
    assert_eq!(
        (reply.status, reply.body["message"].as_str()),
        (status, Some(message)),
        "{}",
        reply.body
    );
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn text_of(actor: &Actor) -> String {
    actor.address.to_text(Hrp::Tice)
}

/// The chain: block 1 issues ROOT; block 2 creates the asset GLD (supply 1,000: 300 to alice, 200
/// to bob, 500 to the creator); block 3 opens a time lock (100 to bob) and a hash lock (40 to bob)
/// of alice's; block 4 has bob claim both; block 5 opens a second hash lock (20) and has alice take
/// bob's offer (10 GLD for 25 ROOT); block 6 refunds the second hash lock.
fn world(name: &str) -> World {
    let mut fixture = Fixture::seedbed(name);
    let (creator, alice, bob) = (actor(), actor(), actor());
    let producer = [0xee; 32];
    let issuance = genesis_transaction(&[(&creator, 1_000_000), (&alice, 1_000), (&bob, 1_000)]);
    fixture.push(&BlockSpec::new(1, producer, vec![issuance]));

    let created = sign_assets(&creator, 1, 10, |b| {
        b.asset_create(
            "Gold",
            "GLD",
            6,
            1_000,
            None,
            &[(alice.address, 300), (bob.address, 200)],
        )
        .unwrap()
    });
    let gold = *native_asset_id(27_668, &[0x44; 32], &creator.address, 1).as_bytes();
    fixture.push_assets(&BlockSpec::new(2, producer, vec![created]));

    let asset = AssetId::from_bytes(gold);
    let time_locked = sign_assets(&alice, 1, 0, |b| {
        b.time_lock_transfer(asset, &[(bob.address, 100, 10)])
            .unwrap()
    });
    let time_lock = EscrowId::time_lock(&time_locked.id(), 0);
    let hash_locked = sign_assets(&alice, 2, 0, |b| {
        b.htlc_lock(asset, bob.address, 40, hash_lock(&SECRET), 100)
            .unwrap()
    });
    let first_hash_lock = EscrowId::htlc(&hash_locked.id());
    fixture.push_assets(&BlockSpec::new(3, producer, vec![time_locked, hash_locked]));

    let claimed = sign_assets(&bob, 1, 0, |b| {
        b.time_lock_claim(asset, &[time_lock]).unwrap()
    });
    let claimed_hash = sign_assets(&bob, 2, 0, |b| {
        b.htlc_claim(asset, first_hash_lock, SECRET).unwrap()
    });
    fixture.push_assets(&BlockSpec::new(4, producer, vec![claimed, claimed_hash]));

    let second = sign_assets(&alice, 3, 0, |b| {
        b.htlc_lock(asset, bob.address, 20, hash_lock(&OTHER_SECRET), 50)
            .unwrap()
    });
    let second_hash_lock = EscrowId::htlc(&second.id());
    let offer = SwapOffer::new(bob.address, asset, 10, AssetId::ROOT, 25, 500, 3).unwrap();
    let swapped = sign_assets(&alice, 4, 0, |b| {
        let witness = witness_of(b, &offer, &bob);
        b.swap(offer, witness).unwrap()
    });
    fixture.push_assets(&BlockSpec::new(5, producer, vec![second, swapped]));

    let refunded = sign_assets(&alice, 5, 0, |b| {
        b.htlc_refund(asset, second_hash_lock).unwrap()
    });
    fixture.push_assets(&BlockSpec::new(6, producer, vec![refunded]));

    World {
        fixture,
        creator,
        alice,
        bob,
        gold,
        time_lock,
        first_hash_lock,
        second_hash_lock,
        offer,
    }
}

#[test]
fn the_holders_of_an_asset_are_ordered_by_balance_and_read_at_any_block() {
    let w = world("history-holders");
    let gold = hex_of(&w.gold);
    let reply = w.fixture.ask("/asset/holders", json!({ "asset_id": gold }));
    let body = answered(&reply);
    assert_eq!(body["asset_id"], gold);
    assert_eq!(body["total_count"], 3);
    // Creator 500; bob 200 + 100 + 40 - 10 = 330; alice 300 - 100 - 40 - 20 + 10 + 20 = 170.
    let holders: Vec<(String, String)> = body["holders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|each| {
            (
                each["address"].as_str().unwrap().to_owned(),
                each["balance"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        holders,
        [
            (text_of(&w.creator), "500".to_owned()),
            (text_of(&w.bob), "330".to_owned()),
            (text_of(&w.alice), "170".to_owned()),
        ]
    );
    // At block 3 the two locks hold 140 of alice's units: they belong to no holder.
    let reply = w.fixture.ask(
        "/asset/holders",
        json!({ "asset_id": gold, "block_identifier": { "index": 3 } }),
    );
    let body = answered(&reply);
    let balances: Vec<&str> = body["holders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|each| each["balance"].as_str().unwrap())
        .collect();
    assert_eq!(balances, ["500", "200", "160"]);
    assert_eq!(body["block_identifier"]["index"], 3);
    // Before the creation there is no holder, and a page past the end is empty.
    let reply = w.fixture.ask(
        "/asset/holders",
        json!({ "asset_id": gold, "block_identifier": { "index": 1 } }),
    );
    assert_eq!(answered(&reply)["total_count"], 0);
    let reply = w.fixture.ask(
        "/asset/holders",
        json!({ "asset_id": gold, "offset": 2, "limit": 5 }),
    );
    assert_eq!(answered(&reply)["holders"].as_array().unwrap().len(), 1);
    // An asset the index has not seen is not found.
    refused(
        &w.fixture
            .ask("/asset/holders", json!({ "asset_id": "ab".repeat(32) })),
        404,
        "asset_not_found",
    );
}

#[test]
fn the_holders_are_paged_in_one_order_and_the_total_follows_the_tip() {
    let mut w = world("history-holders-paged");
    let gold = hex_of(&w.gold);
    let page = |w: &World, limit: u64, offset: u64| {
        let reply = w.fixture.ask(
            "/asset/holders",
            json!({ "asset_id": gold, "limit": limit, "offset": offset }),
        );
        answered(&reply).clone()
    };
    let whole = page(&w, 50, 0);
    let all = whole["holders"].as_array().unwrap().clone();
    assert_eq!(all.len(), 3);
    assert_eq!(whole["total_count"], 3);
    // Pages of two, from 0, 2 and 4: together they are the whole list, the total is the same on
    // each, and `next_offset` is set only where more follows.
    let mut together = Vec::new();
    for offset in [0, 2, 4] {
        let body = page(&w, 2, offset);
        assert_eq!(body["total_count"], 3, "offset {offset}");
        together.extend(body["holders"].as_array().unwrap().iter().cloned());
        match offset {
            0 => assert_eq!(body["next_offset"], 2),
            _ => assert_eq!(body["next_offset"], Value::Null, "offset {offset}"),
        }
    }
    assert_eq!(together, all);
    // A request again at the same tip answers the same.
    assert_eq!(page(&w, 2, 0), page(&w, 2, 0));
    // A new block with a new holder: the total is counted again, and a read at the old block still
    // gives the old total.
    let newcomer = actor();
    let sent = sign_assets(&w.creator, 2, 0, |b| {
        b.transfer_asset(
            AssetId::from_bytes(w.gold),
            &[(newcomer.address, heartwood_primitives::Amount::new(5))],
        )
        .unwrap()
    });
    w.fixture
        .push_assets(&BlockSpec::new(7, [0xee; 32], vec![sent]));
    let body = page(&w, 2, 0);
    assert_eq!(body["total_count"], 4);
    assert_eq!(body["next_offset"], 2);
    let reply = w.fixture.ask(
        "/asset/holders",
        json!({ "asset_id": gold, "block_identifier": { "index": 6 } }),
    );
    assert_eq!(answered(&reply)["total_count"], 3);
}

#[test]
fn a_deep_offset_on_a_list_gives_an_empty_page_and_the_same_total() {
    let w = world("history-deep-offset");
    let gold = hex_of(&w.gold);
    for (path, extra, list) in [
        (
            "/asset/transactions",
            json!({ "asset_id": gold }),
            "transactions",
        ),
        ("/lock/list", json!({}), "locks"),
        ("/swap/list", json!({}), "swaps"),
        ("/finality/rounds", json!({}), "rounds"),
        (
            "/account/received",
            json!({ "account_identifier": { "address": text_of(&w.bob) } }),
            "rows",
        ),
    ] {
        let mut shallow = extra.clone();
        shallow["offset"] = json!(0);
        let mut deep = extra.clone();
        deep["offset"] = json!(1_000);
        let first = answered(&w.fixture.ask(path, shallow)).clone();
        let last = answered(&w.fixture.ask(path, deep)).clone();
        assert_eq!(last["total_count"], first["total_count"], "{path}");
        assert_eq!(last[list], json!([]), "{path}");
        assert_eq!(last["next_offset"], Value::Null, "{path}");
    }
}

#[test]
fn a_remembered_total_is_the_total_at_the_block_the_request_reads() {
    let w = world("history-total-at-block");
    let gold = hex_of(&w.gold);
    let total = |request: Value| {
        let reply = w.fixture.ask("/asset/transactions", request);
        answered(&reply)["total_count"].as_u64().unwrap()
    };
    // The same request over and over, and then the same asset at an earlier block: each total is
    // that of its own range.
    for _ in 0..2 {
        assert_eq!(total(json!({ "asset_id": gold })), 8);
        assert_eq!(total(json!({ "asset_id": gold, "max_block": 3 })), 3);
        assert_eq!(total(json!({ "asset_id": gold, "max_block": 2 })), 1);
    }
    let swaps = |request: Value| {
        let reply = w.fixture.ask("/swap/list", request);
        answered(&reply)["total_count"].as_u64().unwrap()
    };
    for _ in 0..2 {
        assert_eq!(swaps(json!({})), 1);
        assert_eq!(swaps(json!({ "max_block": 4 })), 0);
    }
}

#[test]
fn the_history_of_an_asset_lists_the_transactions_that_name_or_move_it_newest_first() {
    let w = world("history-transactions");
    let gold = hex_of(&w.gold);
    let reply = w
        .fixture
        .ask("/asset/transactions", json!({ "asset_id": gold }));
    let body = answered(&reply);
    let names: Vec<(u64, &str)> = body["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|each| {
            (
                each["block_identifier"]["index"].as_u64().unwrap(),
                each["type_name"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        names,
        [
            (6, "HTLC_REFUND"),
            (5, "SWAP"),
            (5, "HTLC_LOCK"),
            (4, "HTLC_CLAIM"),
            (4, "TIME_LOCK_CLAIM"),
            (3, "HTLC_LOCK"),
            (3, "TIME_LOCK_TRANSFER"),
            (2, "ASSET_CREATE"),
        ]
    );
    assert_eq!(body["total_count"], 8);
    assert_eq!(body["transactions"][0]["sender"], text_of(&w.alice));
    // A bound on the blocks, and ROOT's history, which is kept from the first block in which the
    // release is in force (the issuance of block 1 is before it).
    let reply = w.fixture.ask(
        "/asset/transactions",
        json!({ "asset_id": gold, "min_block": 4, "max_block": 5 }),
    );
    assert_eq!(answered(&reply)["total_count"], 4);
    let reply = w.fixture.ask(
        "/asset/transactions",
        json!({ "asset_id": "00".repeat(32) }),
    );
    let root: Vec<&str> = answered(&reply)["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|each| each["type_name"].as_str().unwrap())
        .collect();
    assert_eq!(root, ["SWAP"]);
    refused(
        &w.fixture.ask(
            "/asset/transactions",
            json!({ "asset_id": "ab".repeat(32) }),
        ),
        404,
        "asset_not_found",
    );
}

#[test]
fn the_lock_list_shows_open_and_closed_locks_with_the_secret_a_claim_revealed() {
    let w = world("history-locks");
    let reply = w.fixture.ask("/lock/list", json!({}));
    let body = answered(&reply);
    assert_eq!(body["total_count"], 3);
    let locks = body["locks"].as_array().unwrap();
    // Newest creation first: the second hash lock (block 5), then block 3's hash lock, then its
    // time lock.
    let ids: Vec<&str> = locks
        .iter()
        .map(|each| each["lock_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [
            w.second_hash_lock.to_hex(),
            w.first_hash_lock.to_hex(),
            w.time_lock.to_hex()
        ]
    );
    let states: Vec<&str> = locks
        .iter()
        .map(|each| each["state"].as_str().unwrap())
        .collect();
    assert_eq!(states, ["refunded", "claimed", "claimed"]);

    let refunded = &locks[0];
    assert_eq!(refunded["kind"], "htlc");
    assert_eq!(refunded["amount"], "20");
    assert_eq!(refunded["currency"]["symbol"], "GLD");
    assert_eq!(refunded["currency"]["decimals"], 6);
    assert_eq!(
        refunded["currency"]["metadata"]["asset_id"],
        hex_of(&w.gold)
    );
    assert_eq!(refunded["sender"], text_of(&w.alice));
    assert_eq!(refunded["recipient"], text_of(&w.bob));
    assert_eq!(refunded["created"]["height"], 5);
    assert_eq!(refunded["closed"]["height"], 6);
    assert_eq!(refunded["secret"], Value::Null);
    assert_eq!(refunded["hash_lock"], hex_of(&hash_lock(&OTHER_SECRET)));
    assert_eq!(refunded["expiry_height"], 50);
    assert_eq!(refunded["safe_claim_until_height"], 50);
    assert_eq!(refunded["expiry_final"], false);

    // The claim of the first hash lock revealed its secret; a time lock has a slot and a time.
    assert_eq!(locks[1]["secret"], hex_of(&SECRET));
    assert_eq!(locks[1]["closed"]["height"], 4);
    assert_eq!(locks[2]["kind"], "time-lock");
    assert_eq!(locks[2]["unlock_slot"], 10);
    assert_eq!(locks[2]["unlock_time"], 80);
    assert_eq!(locks[2]["secret"], Value::Null);
    assert!(locks[2].get("hash_lock").is_none());

    // The filters.
    let count =
        |filter: Value| answered(&w.fixture.ask("/lock/list", filter))["total_count"].clone();
    assert_eq!(count(json!({ "state": "open" })), 0);
    assert_eq!(count(json!({ "state": "claimed" })), 2);
    assert_eq!(count(json!({ "state": "refunded" })), 1);
    assert_eq!(count(json!({ "kind": "time-lock" })), 1);
    assert_eq!(count(json!({ "kind": "htlc" })), 2);
    assert_eq!(count(json!({ "sender": text_of(&w.alice) })), 3);
    assert_eq!(count(json!({ "sender": text_of(&w.bob) })), 0);
    assert_eq!(count(json!({ "recipient": text_of(&w.bob) })), 3);
    assert_eq!(count(json!({ "asset_id": hex_of(&w.gold) })), 3);
    assert_eq!(count(json!({ "min_block": 4 })), 1);
    assert_eq!(count(json!({ "max_block": 3 })), 2);
    refused(
        &w.fixture
            .ask("/lock/list", json!({ "asset_id": "ab".repeat(32) })),
        404,
        "asset_not_found",
    );
    let reply = w.fixture.ask("/lock/list", json!({ "state": "burned" }));
    assert_eq!(reply.status, 400, "{}", reply.body);
}

#[test]
fn a_revert_takes_back_the_closures_and_then_the_locks() {
    let mut w = world("history-revert");
    // Back to block 3: the claims of block 4 are gone, so both locks of block 3 are open again,
    // and block 5's lock and the swap are gone.
    w.fixture.index.revert_to(3).unwrap();
    let reply = w.fixture.ask("/lock/list", json!({}));
    let body = answered(&reply);
    let states: Vec<&str> = body["locks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|each| each["state"].as_str().unwrap())
        .collect();
    assert_eq!(states, ["open", "open"]);
    assert_eq!(body["locks"][0]["secret"], Value::Null);
    let swaps = w.fixture.ask("/swap/list", json!({}));
    assert_eq!(answered(&swaps)["total_count"], 0);
    // Back to block 1: the asset, its history and its locks are gone.
    w.fixture.index.revert_to(1).unwrap();
    for table in [
        "native_assets",
        "asset_transactions",
        "locks",
        "lock_closures",
        "swaps",
    ] {
        assert_eq!(w.fixture.index.count(table).unwrap(), 0, "{table}");
    }
    refused(
        &w.fixture
            .ask("/asset/holders", json!({ "asset_id": hex_of(&w.gold) })),
        404,
        "asset_not_found",
    );
}

#[test]
fn the_swap_list_shows_each_executed_swap_by_offer_id() {
    let w = world("history-swaps");
    let reply = w.fixture.ask("/swap/list", json!({}));
    let body = answered(&reply);
    assert_eq!(body["total_count"], 1);
    let swap = &body["swaps"][0];
    assert_eq!(swap["offer_id"], w.offer.id().to_hex());
    assert_eq!(swap["maker"], text_of(&w.bob));
    assert_eq!(swap["taker"], text_of(&w.alice));
    assert_eq!(swap["block_identifier"]["index"], 5);
    assert_eq!(swap["gave"]["value"], "10");
    assert_eq!(swap["gave"]["currency"]["symbol"], "GLD");
    assert_eq!(swap["wanted"]["value"], "25");
    assert_eq!(swap["wanted"]["currency"]["symbol"], "ROOT");
    let by_offer =
        |filter: Value| answered(&w.fixture.ask("/swap/list", filter))["total_count"].clone();
    assert_eq!(by_offer(json!({ "offer_id": w.offer.id().to_hex() })), 1);
    assert_eq!(by_offer(json!({ "offer_id": "ab".repeat(32) })), 0);
    assert_eq!(by_offer(json!({ "maker": text_of(&w.bob) })), 1);
    assert_eq!(by_offer(json!({ "taker": text_of(&w.bob) })), 0);
    assert_eq!(by_offer(json!({ "min_block": 6 })), 0);
}

/// The swap list with `max_block` is stamped with that block, as if it were the tip, as
/// `/asset/transactions` is; the received rows keep the indexed tip's stamp (`indexer.md` section 1).
#[test]
fn the_swap_list_is_stamped_with_its_max_block_and_the_received_rows_with_the_tip() {
    let w = world("history-max-block");
    let stamp = |path: &str, request: Value| {
        let reply = w.fixture.ask(path, request);
        answered(&reply)["block_identifier"]["index"].clone()
    };
    assert_eq!(stamp("/swap/list", json!({})), 6);
    assert_eq!(stamp("/swap/list", json!({ "max_block": 4 })), 4);
    let bob = json!({ "address": text_of(&w.bob) });
    let received = json!({ "account_identifier": bob, "max_block": 3 });
    assert_eq!(stamp("/account/received", received), 6);
    assert_eq!(
        stamp("/account/received", json!({ "account_identifier": bob })),
        6
    );
}

#[test]
fn the_received_table_holds_the_asset_group_rows_with_the_currency_of_each_asset() {
    let w = world("history-received");
    let reply = w.fixture.ask(
        "/account/received",
        json!({ "account_identifier": { "address": text_of(&w.bob) } }),
    );
    let body = answered(&reply);
    let rows: Vec<(&str, String, String)> = body["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|each| {
            (
                each["kind"].as_str().unwrap(),
                each["amount"]["value"].as_str().unwrap().to_owned(),
                each["amount"]["currency"]["symbol"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            )
        })
        .collect();
    // Newest first: the swap's maker row (25 ROOT), the two claims of block 4 (the later
    // transaction first), the creation's list row, the issuance.
    assert_eq!(
        rows,
        [
            ("swap", "25".to_owned(), "ROOT".to_owned()),
            ("htlc_claim", "40".to_owned(), "GLD".to_owned()),
            ("time_lock_claim", "100".to_owned(), "GLD".to_owned()),
            ("asset_create", "200".to_owned(), "GLD".to_owned()),
            ("issue", "1000".to_owned(), "ROOT".to_owned()),
        ]
    );
    assert_eq!(body["rows"][0]["sender"], text_of(&w.alice));
    assert_eq!(body["rows"][1]["sender"], text_of(&w.alice));
    // A kind of the asset group can be asked for by name, and a currency of a native asset names
    // the asset.
    let reply = w.fixture.ask(
        "/account/received",
        json!({
            "account_identifier": { "address": text_of(&w.alice) },
            "kinds": ["htlc_refund", "swap"],
            "currency": {
                "symbol": "GLD", "decimals": 6, "metadata": { "asset_id": hex_of(&w.gold) }
            },
        }),
    );
    let kinds: Vec<&str> = answered(&reply)["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|each| each["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["htlc_refund", "swap"]);
    // A symbol that is not the asset's is a mismatch, an unknown asset is unknown.
    let reply = w.fixture.ask(
        "/account/received",
        json!({
            "account_identifier": { "address": text_of(&w.alice) },
            "currency": {
                "symbol": "XXX", "decimals": 6, "metadata": { "asset_id": hex_of(&w.gold) }
            },
        }),
    );
    refused(&reply, 400, "currency_mismatch");
    let reply = w.fixture.ask(
        "/account/received",
        json!({
            "account_identifier": { "address": text_of(&w.alice) },
            "currency": {
                "symbol": "GLD", "decimals": 6, "metadata": { "asset_id": "ab".repeat(32) }
            },
        }),
    );
    refused(&reply, 400, "currency_unknown");
}

#[test]
fn the_balances_list_every_asset_the_account_holds_and_judge_a_native_currency() {
    let w = world("history-balances");
    let reply = w.fixture.ask(
        "/account/all-balances",
        json!({ "account_identifier": { "address": text_of(&w.alice) } }),
    );
    let balances = &answered(&reply)["account_balances"][0]["balances"];
    let shown: Vec<(&str, &str)> = balances
        .as_array()
        .unwrap()
        .iter()
        .map(|each| {
            (
                each["currency"]["symbol"].as_str().unwrap(),
                each["value"].as_str().unwrap(),
            )
        })
        .collect();
    // ROOT: 1,000 less the 25 of the swap.
    assert_eq!(shown, [("ROOT", "975"), ("GLD", "170")]);
    // Asked for by currency, at an earlier block.
    let reply = w.fixture.ask(
        "/account/balance",
        json!({
            "account_identifier": { "address": text_of(&w.alice) },
            "block_identifier": { "index": 3 },
            "currencies": [{
                "symbol": "GLD", "decimals": 6, "metadata": { "asset_id": hex_of(&w.gold) }
            }],
        }),
    );
    assert_eq!(answered(&reply)["balances"][0]["value"], "160");
    let reply = w.fixture.ask(
        "/account/balance",
        json!({
            "account_identifier": { "address": text_of(&w.alice) },
            "currencies": [{
                "symbol": "GLD", "decimals": 2, "metadata": { "asset_id": hex_of(&w.gold) }
            }],
        }),
    );
    refused(&reply, 400, "currency_mismatch");
}

#[test]
fn a_balance_read_with_no_time_left_answers_unavailable() {
    use heartwood_indexer::reader::Reader;
    let mut w = world("history-balances-budget");
    // With no time at all the walk over the assets the account ever held is stopped at its first
    // look at the clock: `unavailable` (retriable), as a long statement is.
    w.fixture.context.reader = Reader::open(&w.fixture.path, 1)
        .expect("a reader")
        .with_budget(std::time::Duration::ZERO);
    let account = json!({ "account_identifier": { "address": text_of(&w.alice) } });
    for route in ["/account/all-balances", "/account/balance"] {
        let stopped = w.fixture.ask(route, account.clone());
        assert_eq!(stopped.status, 503, "{route}: {}", stopped.body);
        assert_eq!(stopped.body["code"], 6001, "{route}: {}", stopped.body);
        assert_eq!(stopped.body["retriable"], true, "{route}: {}", stopped.body);
    }
}

/// `/account/all-balances` adds the locks of the account after `spendable`, read at the block the
/// request names: at block 3 alice holds 140 GLD in two open locks and bob may claim the 40 of the
/// hash lock (the time lock opens at slot 10); at block 5 one hash lock of 20 is open; at the tip
/// every lock is closed and only `spendable` is written.
#[test]
fn all_balances_add_the_open_locks_of_the_account_at_the_block_read() {
    let w = world("history-locked-balances");
    let entries = |actor: &Actor, block: Option<u32>| -> Vec<Value> {
        let mut request = json!({ "account_identifier": { "address": text_of(actor) } });
        if let Some(index) = block {
            request["block_identifier"] = json!({ "index": index });
        }
        let reply = w.fixture.ask("/account/all-balances", request);
        answered(&reply)["account_balances"]
            .as_array()
            .unwrap()
            .clone()
    };
    let gold = |value: &str| {
        json!([{
            "value": value,
            "currency": { "symbol": "GLD", "decimals": 6, "metadata": { "asset_id": hex_of(&w.gold) } },
        }])
    };
    let sender = entries(&w.alice, Some(3));
    assert_eq!(sender.len(), 2);
    assert_eq!(sender[0]["balance_type"], "spendable");
    assert_eq!(
        sender[1],
        json!({ "balance_type": "locked_as_sender", "balances": gold("140"), "metadata": {} })
    );
    let recipient = entries(&w.bob, Some(3));
    assert_eq!(
        recipient[1],
        json!({
            "balance_type": "locked_as_recipient",
            "balances": gold("140"),
            "metadata": { "claimable_now": gold("40") },
        })
    );
    assert_eq!(entries(&w.alice, Some(5))[1]["balances"], gold("20"));
    assert_eq!(
        entries(&w.bob, Some(5))[1]["metadata"]["claimable_now"],
        gold("20")
    );
    for actor in [&w.alice, &w.bob, &w.creator] {
        let tip = entries(actor, None);
        assert_eq!(tip.len(), 1, "{tip:?}");
        assert_eq!(tip[0]["balance_type"], "spendable");
    }
}

#[test]
fn a_block_shows_the_operations_of_the_asset_group_with_their_metadata_and_totals() {
    let w = world("history-blocks");
    let block = |index: u32| {
        let reply = w
            .fixture
            .ask("/block", json!({ "block_identifier": { "index": index } }));
        answered(&reply)["block"].clone()
    };
    // Block 4: the two claims credit bob with the lock ids named in the operations' metadata.
    let four = block(4);
    let claim = &four["transactions"][0];
    assert_eq!(claim["metadata"]["type_name"], "TIME_LOCK_CLAIM");
    let operation = &claim["operations"][0];
    assert_eq!(operation["type"], "TIME_LOCK_CLAIM");
    assert_eq!(operation["account"]["address"], text_of(&w.bob));
    assert_eq!(operation["amount"]["value"], "100");
    assert_eq!(operation["amount"]["currency"]["symbol"], "GLD");
    assert_eq!(operation["metadata"]["lock_id"], w.time_lock.to_hex());
    assert_eq!(
        claim["metadata"]["asset_totals"][0]["inflow"], "100",
        "{claim}"
    );
    let hash_claim = &four["transactions"][1];
    assert_eq!(
        hash_claim["operations"][0]["metadata"]["lock_id"],
        w.first_hash_lock.to_hex()
    );
    // The block's own totals: GLD inflow of 140, nothing issued or burned.
    let totals = &four["metadata"]["asset_totals"];
    assert_eq!(totals.as_array().unwrap().len(), 1);
    assert_eq!(totals[0]["currency"]["symbol"], "GLD");
    assert_eq!(totals[0]["inflow"], "140");
    assert_eq!(totals[0]["issued"], "0");
    assert_eq!(totals[0]["outflow"], "0");

    // Block 2: the creation issued the supply, in the new asset.
    let two = block(2);
    let creation = &two["transactions"][0];
    assert_eq!(creation["operations"][0]["type"], "FEE");
    assert_eq!(
        creation["operations"][1]["amount"]["currency"]["symbol"],
        "GLD"
    );
    assert_eq!(two["metadata"]["asset_totals"][0]["issued"], "1000");
    assert_eq!(two["metadata"]["asset_totals"][0]["inflow"], "1000");

    // Block 3: the locks carry their metadata.
    let three = block(3);
    let lock = &three["transactions"][0]["operations"][0];
    assert_eq!(lock["metadata"]["lock_id"], w.time_lock.to_hex());
    assert_eq!(lock["metadata"]["unlock_slot"], 10);
    assert_eq!(lock["metadata"]["recipient"], text_of(&w.bob));
    let hash = &three["transactions"][1]["operations"][0];
    assert_eq!(hash["metadata"]["hash_lock"], hex_of(&hash_lock(&SECRET)));
    assert_eq!(three["metadata"]["asset_totals"][0]["outflow"], "140");

    // Block 5: the swap's four operations name the offer.
    let five = block(5);
    let swap = &five["transactions"][1];
    assert_eq!(swap["operations"].as_array().unwrap().len(), 4);
    assert_eq!(
        swap["operations"][0]["metadata"]["offer_id"],
        w.offer.id().to_hex()
    );
    let totals = five["metadata"]["asset_totals"].as_array().unwrap();
    assert_eq!(totals.len(), 2, "{totals:?}");
}

#[test]
fn a_network_without_the_release_serves_none_of_the_new_routes_and_shows_no_totals() {
    let mut fixture = Fixture::new("history-off");
    let alice = actor();
    let issuance = genesis_transaction(&[(&alice, 1_000)]);
    fixture.push(&BlockSpec::new(1, [0xee; 32], vec![issuance]));
    for (path, body) in [
        (
            "/asset/transactions",
            json!({ "asset_id": "00".repeat(32) }),
        ),
        ("/asset/holders", json!({ "asset_id": "00".repeat(32) })),
        ("/lock/list", json!({})),
        ("/swap/list", json!({})),
    ] {
        refused(&fixture.ask(path, body), 404, "route_not_found");
    }
    let reply = fixture.ask("/block", json!({ "block_identifier": { "index": 1 } }));
    let block = &answered(&reply)["block"];
    assert!(block["metadata"].get("asset_totals").is_none());
    assert!(
        block["transactions"][0]["metadata"]
            .get("asset_totals")
            .is_none()
    );
}

#[test]
fn a_balance_whose_milestone_values_cannot_be_read_is_an_internal_error() {
    // Two entries on a chain by slot: the values in force at the tip depend on the rounds of the
    // block and of the block before the second entry, which the index no longer holds.
    let mut later = seedbed_entry();
    later["height"] = json!(3);
    later["feeBasisPoints"] = json!(9500);
    let mut fixture = Fixture::seedbed_over("history-params", &[seedbed_entry(), later]);
    let alice = actor();
    let issuance = genesis_transaction(&[(&alice, 1_000)]);
    fixture.push(&BlockSpec::new(1, [0xee; 32], vec![issuance]));
    fixture.push(&BlockSpec::new(2, [0xee; 32], Vec::new()));
    fixture.push(&BlockSpec::new(3, [0xee; 32], Vec::new()));
    fixture.push(&BlockSpec::new(4, [0xee; 32], Vec::new()));
    let body = json!({ "account_identifier": { "address": text_of(&alice) } });
    assert_eq!(fixture.ask("/account/balance", body.clone()).status, 200);
    let connection = rusqlite::Connection::open(&fixture.path).expect("the file");
    connection
        .execute("UPDATE blocks SET round = -1 WHERE height = 2", [])
        .expect("an update");
    refused(
        &fixture.ask("/account/balance", body),
        500,
        "internal_error",
    );
}

/// A swap raises the maker's nonce and binds the key its offer carried, and a name claim raises the
/// holder's nonce, although neither account sent the transaction: the indexer answers the nonce and
/// the key the relay answers (`assets.md`, the swap and the claim; `api.md` 4.10).
#[test]
fn a_swap_and_a_name_claim_raise_the_nonce_of_the_maker_and_the_holder() {
    use heartwood_crypto::transactions::MemberKey;
    let mut fixture = Fixture::seedbed("nonce-of-holders");
    let (creator, maker, taker, holder, claimer) = (actor(), actor(), actor(), actor(), actor());
    let producer = [0xee; 32];
    let issuance = genesis_transaction(&[
        (&creator, 1_000_000),
        (&taker, 1_000),
        (&holder, 1_000),
        (&claimer, 1_000),
    ]);
    fixture.push(&BlockSpec::new(1, producer, vec![issuance]));
    // The maker only receives: GLD from its creator.
    let created = sign_assets(&creator, 1, 10, |b| {
        b.asset_create("Gold", "GLD", 6, 1_000, None, &[(maker.address, 300)])
            .unwrap()
    });
    let gold =
        AssetId::from_bytes(*native_asset_id(27_668, &[0x44; 32], &creator.address, 1).as_bytes());
    let registered = sign(&holder, &holder.secret, 1, 10, "", |b| {
        b.name_register("holdername").unwrap()
    });
    fixture.push_assets(&BlockSpec::new(2, producer, vec![created, registered]));
    // The taker takes the maker's offer (bound to its nonce 0, carrying its key), and the claimer
    // takes the holder's name with the holder's authorization (bound to its nonce 1).
    let offer = SwapOffer::new(maker.address, gold, 10, AssetId::ROOT, 25, 500, 0).unwrap();
    let swapped = sign_assets(&taker, 1, 0, |b| {
        let witness = witness_of(b, &offer, &maker);
        b.swap(offer, witness).unwrap()
    });
    let claimed = sign(&claimer, &claimer.secret, 1, 10, "", |b| {
        let keys = [MemberKey {
            member: 0,
            secret: &holder.secret,
        }];
        let authorization = b
            .authorize_name_claim("holdername", holder.address, 1, 500, &keys)
            .unwrap();
        b.name_claim("holdername", holder.address, 1, 500, authorization)
            .unwrap()
    });
    fixture.push_assets(&BlockSpec::new(3, producer, vec![swapped, claimed]));

    let nonce = |actor: &Actor| {
        let reply = fixture.ask(
            "/account/balance",
            json!({ "account_identifier": { "address": text_of(actor) } }),
        );
        answered(&reply)["metadata"].clone()
    };
    assert_eq!(nonce(&maker), json!({ "nonce": "1", "exists": true }));
    assert_eq!(nonce(&holder), json!({ "nonce": "2", "exists": true }));
    // The senders: their own transactions give their nonces.
    assert_eq!(nonce(&taker), json!({ "nonce": "1", "exists": true }));
    assert_eq!(nonce(&claimer), json!({ "nonce": "1", "exists": true }));
    // Read at the block before the swap, the maker's nonce is still 0.
    let before = fixture.ask(
        "/account/balance",
        json!({ "account_identifier": { "address": text_of(&maker) },
                "block_identifier": { "index": 2 } }),
    );
    assert_eq!(answered(&before)["metadata"]["nonce"], "0");

    // The key the offer carried is the maker's key from the swap on.
    let keys = fixture.ask(
        "/account/keys",
        json!({ "account_identifier": { "address": text_of(&maker) } }),
    );
    let body = answered(&keys);
    let key_id = hex_of(
        &heartwood_crypto::transactions::public_key_of(&maker.secret)
            .key_id()
            .0,
    );
    assert_eq!(body["authentication"]["state"], "key", "{body}");
    assert_eq!(body["authentication"]["key_id"], key_id, "{body}");
    let events = body["events"].as_array().expect("events");
    assert_eq!(events.len(), 1, "{body}");
    assert_eq!(events[0]["event"], "account_key_carried");
    assert_eq!(events[0]["block_identifier"]["index"], 3);
    // The taker carried its own key in its first transaction, as before.
    let taker_keys = fixture.ask(
        "/account/keys",
        json!({ "account_identifier": { "address": text_of(&taker) } }),
    );
    assert_eq!(answered(&taker_keys)["authentication"]["state"], "key");
}
