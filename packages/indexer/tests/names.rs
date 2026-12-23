//! The name directory follows the indexed chain, including claims and validator registrations.

mod support;

use std::collections::BTreeMap;

use heartwood_crypto::transactions::{MemberKey, Transaction, types::Operation};
use heartwood_indexer::effects::RegistrationRow;
use heartwood_primitives::Address;
use serde_json::{Value, json};
use support::*;

const ROUTE: &str = "/name/list";

fn names(fixture: &Fixture, body: Value) -> Value {
    let reply = fixture.ask(ROUTE, body);
    assert_eq!(reply.status, 200, "{}", reply.body);
    reply.body
}

/// Follow the account sequences as transactions are added to the fixture. A claim uses the
/// holder's current sequence for the authorization, then advances both accounts (names.md).
#[derive(Default)]
struct Accounts {
    sequences: BTreeMap<Address, u64>,
}

impl Accounts {
    fn advance(&mut self, actor: &Actor) -> u64 {
        let sequence = self.sequences.entry(actor.address).or_default();
        *sequence += 1;
        *sequence
    }

    fn register(&mut self, actor: &Actor, name: &str) -> Transaction<Operation> {
        let nonce = self.advance(actor);
        sign(actor, &actor.secret, nonce, 0, "name", |builder| {
            builder.name_register(name).unwrap()
        })
    }

    fn claim(&mut self, from: &Actor, to: &Actor, name: &str) -> Transaction<Operation> {
        let holder_nonce = self.sequences[&from.address];
        assert!(!self.sequences.contains_key(&to.address));
        self.advance(from);
        sign(to, &to.secret, self.advance(to), 0, "", |builder| {
            let witness = builder
                .authorize_name_claim(
                    name,
                    from.address,
                    holder_nonce,
                    100,
                    &[MemberKey {
                        member: 0,
                        secret: &from.secret,
                    }],
                )
                .unwrap();
            builder
                .name_claim(name, from.address, holder_nonce, 100, witness)
                .unwrap()
        })
    }
}

fn row(name: &str, holder: &Actor, height: u32, validator: bool) -> Value {
    json!({"name":name, "holder":text(&holder.address), "registration_height":height, "validator":validator})
}

#[test]
fn claims_registration_and_pinned_pages_follow_the_same_snapshot() {
    let mut f = Fixture::new("name-claims");
    let mut accounts = Accounts::default();
    let (v, original, middle, recipient) = (actor(), actor(), actor(), actor());
    let producer = *v.address.as_bytes();
    let mut genesis = BlockSpec::new(1, producer, vec![]);
    genesis.registrations.push(RegistrationRow {
        position: 0,
        address: producer,
        name: "alpine".into(),
    });
    f.push(&genesis);
    f.push(&BlockSpec::new(
        2,
        producer,
        vec![accounts.register(&original, "al")],
    ));
    let first = names(&f, json!({"prefix":"al", "limit":1}));
    assert_eq!(first["names"], json!([row("al", &original, 2, false)]));
    assert_eq!(first["total_count"], 2);
    assert_eq!(first["next_offset"], 1);
    assert_eq!(first["block_identifier"]["index"], 2);
    assert_eq!(first["timestamp"], (EPOCH + 8) * 1000);

    // Transfer twice in one block. The former holder registers another name, before the page boundary.
    f.push(&BlockSpec::new(
        3,
        producer,
        vec![
            accounts.claim(&original, &middle, "al"),
            accounts.claim(&middle, &recipient, "al"),
            accounts.register(&original, "alba"),
        ],
    ));
    assert_eq!(accounts.sequences[&original.address], 3);
    assert_eq!(accounts.sequences[&middle.address], 2);
    assert_eq!(accounts.sequences[&recipient.address], 1);
    let now = names(&f, json!({}));
    assert_eq!(
        now["names"],
        json!([
            row("al", &recipient, 2, false),
            row("alba", &original, 3, false),
            row("alpine", &v, 1, true)
        ])
    );
    let second = names(
        &f,
        json!({"prefix":"al", "limit":1, "offset":first["next_offset"],
        "block_identifier":first["block_identifier"]}),
    );
    assert_eq!(second["block_identifier"], first["block_identifier"]);
    assert_eq!(second["names"], json!([row("alpine", &v, 1, true)]));
    assert_eq!(second["total_count"], 2);
    assert!(second.get("next_offset").is_none());

    // Register as a validator with the claimed name. Its original registration height is unchanged.
    let mut validator = BlockSpec::new(4, producer, vec![]);
    validator.registrations.push(RegistrationRow {
        position: 0,
        address: *recipient.address.as_bytes(),
        name: "al".into(),
    });
    f.push(&validator);
    let current = names(&f, json!({"limit":1}));
    assert_eq!(current["names"], json!([row("al", &recipient, 2, true)]));
    assert_eq!(current["total_count"], 3);
    let prefix = names(&f, json!({"prefix":"alb"}));
    assert_eq!(prefix["names"], json!([row("alba", &original, 3, false)]));
    assert_eq!(prefix["total_count"], 1);
    assert_eq!(names(&f, json!({"block_identifier":{"index":3}})), now);
    assert_eq!(f.index.revert_to(2).unwrap(), 2);
    assert_eq!(names(&f, json!({"prefix":"al","limit":1})), first);
}

#[test]
fn replacing_a_block_at_the_same_height_discards_cached_holders() {
    let mut f = Fixture::new("name-replacement");
    let mut accounts = Accounts::default();
    let (a, b) = (actor(), actor());
    let producer = *a.address.as_bytes();
    f.push(&BlockSpec::new(1, producer, vec![]));
    f.push(&BlockSpec::new(
        2,
        producer,
        vec![accounts.register(&a, "pine")],
    ));
    let first = names(&f, json!({}));
    assert_eq!(first["names"], json!([row("pine", &a, 2, false)]));
    f.index.revert_to(1).unwrap();
    let mut accounts = Accounts::default();
    let mut other = record(&BlockSpec::new(
        2,
        producer,
        vec![accounts.register(&b, "pine")],
    ));
    other.id = [0x55; 32];
    f.index.apply(&other, |_| Ok(())).unwrap();
    let replacement = names(&f, json!({}));
    assert_eq!(replacement["names"], json!([row("pine", &b, 2, false)]));
    assert_ne!(first["block_identifier"], replacement["block_identifier"]);
    assert_eq!(
        f.ask(ROUTE, json!({"block_identifier":first["block_identifier"]}))
            .body["message"],
        "block_identifier_conflict"
    );
}

#[test]
fn prefix_and_paging_are_strict_and_empty_pages_keep_their_count() {
    let mut f = Fixture::new("name-bounds");
    assert_eq!(f.ask(ROUTE, json!({})).status, 503);
    let mut genesis = BlockSpec::new(1, [1; 32], vec![]);
    for position in 0_u8..101 {
        let suffix = char::from(b'a' + position % 26);
        let start = char::from(b'a' + position / 26);
        genesis.registrations.push(RegistrationRow {
            position: u32::from(position),
            address: [position; 32],
            name: format!("{start}{suffix}"),
        });
    }
    f.push(&genesis);
    let all = names(&f, json!({}));
    assert_eq!(all["names"].as_array().unwrap().len(), 100);
    assert_eq!(all["total_count"], 101);
    assert_eq!(all["next_offset"], 100);
    let last = names(&f, json!({"offset":100}));
    assert_eq!(last["names"].as_array().unwrap().len(), 1);
    assert!(last.get("next_offset").is_none());
    for (query, total) in [
        (json!({"offset":1_000_000}), 101),
        (json!({"prefix":"z".repeat(20)}), 0),
    ] {
        let page = names(&f, query);
        assert_eq!(page["total_count"], total);
        assert_eq!(page["names"], json!([]));
        assert!(page.get("next_offset").is_none());
    }
    for prefix in ["", "A", "name1", "é", "%", "_", "abcdefghijklmnopqrstu"] {
        let reply = f.ask(ROUTE, json!({"prefix":prefix}));
        assert_eq!(reply.status, 400);
        assert_eq!(
            reply.body["details"],
            json!({"field":"prefix","refusal":"bad_name"})
        );
    }
    for request in [
        json!({"offset":1_000_001}),
        json!({"limit":0}),
        json!({"limit":101}),
        json!({"prefix":null}),
        json!({"unknown":false}),
    ] {
        assert_eq!(f.ask(ROUTE, request).status, 400);
    }
    assert_eq!(
        f.ask(ROUTE, json!({"block_identifier":{"index":2}})).body["message"],
        "indexer_behind"
    );
}

#[test]
fn a_failed_refresh_cannot_leave_a_partly_updated_registry() {
    let mut f = Fixture::new("name-failed-refresh");
    let mut accounts = Accounts::default();
    let (a, b) = (actor(), actor());
    let producer = *a.address.as_bytes();
    f.push(&BlockSpec::new(1, producer, vec![]));
    let first = names(&f, json!({}));
    // Only the first name can be read. Neither should appear at the old tip.
    let mut block = record(&BlockSpec::new(
        2,
        producer,
        vec![accounts.register(&a, "oak"), accounts.register(&b, "ash")],
    ));
    block.transactions[1].bytes[0] ^= 0xff;
    f.index.apply(&block, |_| Ok(())).unwrap();
    assert_eq!(f.ask(ROUTE, json!({})).status, 500);
    assert_eq!(names(&f, json!({"block_identifier":{"index":1}})), first);
    assert_eq!(f.ask(ROUTE, json!({})).status, 500);
}
