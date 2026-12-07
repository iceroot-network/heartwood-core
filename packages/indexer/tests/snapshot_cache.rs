//! `/validator/snapshot` measures the history of every validator of the page it returns. The
//! record is a function of the block it is read at, so a page asked again at the same block is not
//! measured again, and a new block starts the memory again.
//!
//! The test changes a stored name behind the index's back, at the same tip, to tell an answer that
//! was measured from one that was remembered.

mod support;

use heartwood_indexer::effects::{RegistrationRow, RoundRow};
use serde_json::json;
use support::*;

fn rename(fixture: &Fixture, to: &str) {
    let connection = rusqlite::Connection::open(&fixture.path).expect("the index file");
    connection
        .busy_timeout(std::time::Duration::from_secs(5))
        .expect("a busy time");
    connection
        .execute("UPDATE validator_registrations SET name = ?1", [to])
        .expect("a rename");
}

fn name_of(fixture: &Fixture, extra: serde_json::Value) -> (u64, Option<String>) {
    let reply = fixture.ask("/validator/snapshot", extra);
    assert_eq!(reply.status, 200, "{}", reply.body);
    let name = reply.body["validators"][0]["name"]
        .as_str()
        .map(str::to_owned);
    (
        reply.body["block_identifier"]["index"]
            .as_u64()
            .unwrap_or(0),
        name,
    )
}

#[test]
fn a_second_snapshot_request_at_the_same_tip_measures_nothing_again() {
    let mut fixture = Fixture::new("snapshot-cache");
    let producer = actor();
    let val = *producer.address.as_bytes();
    let mut spec = BlockSpec::new(1, val, Vec::new());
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

    assert_eq!(name_of(&fixture, json!({})), (1, Some("alpha".into())));
    rename(&fixture, "beta");
    // The same page at the same block is the one that was measured.
    assert_eq!(name_of(&fixture, json!({})), (1, Some("alpha".into())));
    // Another page of the same block is its own measurement.
    assert_eq!(
        name_of(&fixture, json!({ "offset": 0, "limit": 5 })),
        (1, Some("beta".into()))
    );
    // A new block is read again.
    fixture.push(&BlockSpec::new(2, val, Vec::new()));
    assert_eq!(name_of(&fixture, json!({})), (2, Some("beta".into())));
}
