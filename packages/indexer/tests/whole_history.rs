//! The routes that read the rows of one account or validator from its first to its last: the
//! terms and the declarations of a validator hold their page and no other row, and give the page,
//! the entry in force and the total that the whole list gives; the key history replays every event
//! and holds those of the range that was asked for.

mod support;

use heartwood_indexer::source;
use heartwood_indexer::terms;
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use support::*;

const VALIDATOR: [u8; 32] = [0xb1; 32];
const ACCOUNT: [u8; 32] = [0xa1; 32];
/// The height the validator resigned for good at: later memos are no declarations.
const RESIGNED: u32 = 260;
const BLOCKS: u32 = 300;

/// A name of 32 bytes for the thing `tag` at the block `height`.
fn id(tag: u8, height: u32) -> [u8; 32] {
    let mut out = [tag; 32];
    out[..4].copy_from_slice(&height.to_be_bytes());
    out
}

fn time(height: u32) -> u32 {
    height * 5_000
}

fn memo(height: u32) -> String {
    match height % 5 {
        0 => String::new(),
        1 => format!("payout {height}"),
        2 => "iceroot:decl:v1 country=de".into(),
        3 => "iceroot:decl:v1".into(),
        _ => format!("iceroot:decl:v1 operator=Op%20{height} host=H country=DE"),
    }
}

/// An index of [`BLOCKS`] blocks: in each, two transactions of the validator with a memo and new
/// terms, and one that gives the account a new key.
fn history(name: &str) -> (Fixture, Connection) {
    let fixture = Fixture::new(name);
    let mut connection = Connection::open(&fixture.path).unwrap();
    let write = connection.transaction().unwrap();
    for height in 1..=BLOCKS {
        write
            .execute(
                "INSERT INTO blocks VALUES (?1, ?2, ?3, ?4, 1, zeroblob(32), 1, 3, 0, 0,
                     zeroblob(16), zeroblob(16), zeroblob(16), zeroblob(16), zeroblob(32),
                     zeroblob(32), zeroblob(32))",
                params![height, id(1, height), id(1, height - 1), time(height)],
            )
            .unwrap();
        for position in 0..3_u32 {
            let sender = if position == 2 { ACCOUNT } else { VALIDATOR };
            let text = if position == 2 {
                String::new()
            } else {
                memo(height + position)
            };
            write
                .execute(
                    "INSERT INTO transactions VALUES (?1, ?2, ?3, 1, 6, 'TRANSFER', ?4,
                         zeroblob(8), zeroblob(16), ?5, 0, x'00')",
                    params![
                        height,
                        position,
                        id(2 + position as u8, height),
                        sender,
                        text
                    ],
                )
                .unwrap();
            if position < 2 {
                let days = if (height + position) % 3 == 0 { 7 } else { 1 };
                write
                    .execute(
                        "INSERT INTO share_terms VALUES (?1, ?2, ?3, ?4, ?5, ?6, zeroblob(32))",
                        params![height, position, VALIDATOR, time(height), height, days],
                    )
                    .unwrap();
            }
        }
        let event = if height == 1 {
            "account_key_carried"
        } else {
            "account_key_rotated"
        };
        write
            .execute(
                "INSERT INTO key_events VALUES (?1, 2, 0, ?2, ?3, ?4, zeroblob(1952), NULL, NULL)",
                params![height, ACCOUNT, event, id(9, height)],
            )
            .unwrap();
    }
    write
        .execute(
            "INSERT INTO validator_registrations VALUES (3, 0, ?1, 'alpha')",
            [VALIDATOR],
        )
        .unwrap();
    write
        .execute(
            "INSERT INTO validator_status VALUES (?1, 0, ?2, 2)",
            params![RESIGNED, VALIDATOR],
        )
        .unwrap();
    write.commit().unwrap();
    (fixture, connection)
}

/// The answer of `path` for the validator as of the block `at`, a page of `limit` from `offset`.
fn page(fixture: &Fixture, path: &str, at: u32, offset: usize, limit: usize) -> Value {
    let reply = fixture.ask(
        path,
        json!({
            "validator_identifier": { "name": "alpha" }, "block_identifier": { "index": at },
            "offset": offset, "limit": limit,
        }),
    );
    assert_eq!(reply.status, 200, "{}", reply.body);
    reply.body
}

/// Check a page of `list` against the whole list `all`, one text for each entry (`text` makes it of
/// an entry of the answer).
fn check(
    answer: &Value,
    list: &str,
    all: &[String],
    offset: usize,
    limit: usize,
    text: fn(&Value) -> String,
) {
    let shown: Vec<String> = answer[list].as_array().unwrap().iter().map(text).collect();
    let from = offset.min(all.len());
    let to = (offset + limit).min(all.len());
    assert_eq!(shown, all[from..to], "{list} from {offset}");
    assert_eq!(answer["total_count"], all.len(), "{list}");
    let next = (offset + shown.len() < all.len()).then_some(offset + shown.len());
    assert_eq!(
        answer.get("next_offset"),
        next.map(Value::from).as_ref(),
        "{list}"
    );
}

const PAGES: [(usize, usize); 7] = [
    (0, 1),
    (0, 100),
    (1, 10),
    (99, 7),
    (400, 100),
    (480, 100),
    (5_000, 3),
];

#[test]
fn a_page_of_the_terms_is_the_page_of_the_whole_timeline() {
    let (fixture, connection) = history("whole-terms");
    let text = |item: &Value| {
        format!(
            "{} {} {} {}",
            item["block_identifier"]["index"],
            item["transaction_identifier"]["hash"].as_str().unwrap(),
            item["interval_days"],
            item["effective_from_seconds"],
        )
    };
    let mut without = 0;
    for at in [3, 20, 21, 37, 150, 299, BLOCKS] {
        let all = source::terms_of(&connection, &VALIDATOR, at).unwrap();
        assert_eq!(all.len(), usize::try_from(at * 2).unwrap());
        let plain: Vec<_> = all.iter().map(|item| item.declaration).collect();
        let whole: Vec<String> = all
            .iter()
            .map(|item| {
                let terms = item.declaration;
                let (days, from) = (terms.interval_days, terms.effective_from());
                format!("{} {} {days} {from}", terms.height, hex(&item.transaction))
            })
            .collect();
        let expected = terms::in_force(&plain, i64::from(time(at)))
            .and_then(|found| plain.iter().position(|item| item == found))
            .map(|entry| whole[entry].clone());
        without += usize::from(expected.is_none());
        for (offset, limit) in PAGES {
            let answer = page(&fixture, "/validator/terms", at, offset, limit);
            check(&answer, "terms", &whole, offset, limit, text);
            assert_eq!(answer.get("in_force").map(text), expected, "at {at}");
        }
    }
    assert!((1..7).contains(&without), "{without}");
}

#[test]
fn a_page_of_the_declarations_is_the_page_of_all_memos_newest_first() {
    let (fixture, _connection) = history("whole-declarations");
    let text = |item: &Value| {
        let memo = item["memo"].as_str().unwrap();
        format!(
            "{} {memo} {}",
            item["block_identifier"]["index"], item["parsed"]
        )
    };
    for at in [3, 4, 40, RESIGNED, BLOCKS] {
        // From the registration (block 3) to the resignation, the later position first.
        let whole: Vec<String> = (3..=at.min(RESIGNED))
            .rev()
            .flat_map(|height| [(height, memo(height + 1)), (height, memo(height))])
            .filter(|(_, memo)| !memo.is_empty())
            .map(|(height, memo)| {
                let parsed = memo.starts_with("iceroot") && !memo.ends_with("de");
                format!("{height} {memo} {parsed}")
            })
            .collect();
        let expected = whole.iter().find(|item| item.ends_with("true"));
        for (offset, limit) in PAGES {
            let answer = page(&fixture, "/validator/declarations", at, offset, limit);
            check(&answer, "declarations", &whole, offset, limit, text);
            assert_eq!(
                answer.get("current").map(text).as_ref(),
                expected,
                "at {at}"
            );
        }
    }
}

#[test]
fn a_range_of_the_key_history_is_that_part_of_the_whole() {
    let (fixture, _connection) = history("whole-keys");
    let ask = |more: Value| {
        let address = text(&heartwood_primitives::Address::from_bytes(ACCOUNT));
        let mut body = json!({ "account_identifier": { "address": address } });
        (body.as_object_mut().unwrap()).extend(more.as_object().unwrap().clone());
        let reply = fixture.ask("/account/keys", body);
        assert_eq!(reply.status, 200, "{}", reply.body);
        reply.body
    };
    for keys in [false, true] {
        let whole = ask(json!({ "include_keys": keys }));
        let events = whole["events"].as_array().unwrap();
        assert_eq!(events.len(), usize::try_from(BLOCKS).unwrap());
        assert_eq!(events[0]["public_key"].is_string(), keys);
        for (min, max) in [(1, 1), (1, 300), (17, 41), (300, 300)] {
            let part = ask(json!({ "include_keys": keys, "min_block": min, "max_block": max }));
            assert_eq!(part["events"].as_array().unwrap(), &events[min - 1..max]);
            assert_eq!(part["authentication"], whole["authentication"]);
        }
    }
}

#[test]
fn a_page_of_the_key_history_and_the_first_thousand_without_one() {
    let (fixture, connection) = history("whole-keys-paged");
    let ask = |more: Value| {
        let address = text(&heartwood_primitives::Address::from_bytes(ACCOUNT));
        let mut body = json!({ "account_identifier": { "address": address } });
        (body.as_object_mut().unwrap()).extend(more.as_object().unwrap().clone());
        fixture.ask("/account/keys", body).body
    };
    let whole = ask(json!({}));
    assert!(whole.get("total_count").is_none() && whole.get("next_offset").is_none());
    let events = whole["events"].as_array().unwrap().clone();
    let page = ask(json!({ "offset": 40, "limit": 7, "min_block": 11 }));
    assert_eq!(page["events"].as_array().unwrap(), &events[50..57]);
    assert_eq!(
        (&page["total_count"], &page["next_offset"]),
        (&json!(290), &json!(47))
    );
    assert_eq!(page["authentication"], whole["authentication"]);
    connection
        .execute_batch(
            "INSERT INTO transactions SELECT height, position + 10 * n, randomblob(32), 1, 6, 'X', sender,
                 nonce, fee, memo, 0, bytes FROM transactions,
                 (SELECT 1 n UNION SELECT 2 UNION SELECT 3) WHERE position = 2;
             INSERT INTO key_events SELECT height, position + 10 * n, 0, account, 'account_key_rotated',
                 key_id, public_key, NULL, NULL FROM key_events, (SELECT 1 n UNION SELECT 2 UNION SELECT 3);",
        )
        .unwrap();
    let cut = ask(json!({}));
    assert_eq!(cut["events"].as_array().unwrap().len(), 1_000);
    assert_eq!(
        (&cut["total_count"], &cut["next_offset"]),
        (&json!(1_200), &json!(1_000))
    );
}
