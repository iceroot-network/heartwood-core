//! Ordinary tests of the fixes that followed the independent reviews of the routes: the
//! OpenAPI document carries the operation types and the error table of the specification, and a
//! configuration value in the unsigned range is listed.

mod support_b;

use heartwood_api::controllers::node::milestone_values;
use heartwood_api::errors::{ERROR_TABLE, LOCK_NOT_FOUND};
use heartwood_api::render::operation_types;
use heartwood_crypto::Milestones;
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_primitives::Hrp;
use serde_json::{Value, json};
use support_b::net::{Limits, milestone_text};

fn document() -> Value {
    serde_json::from_str(include_str!("../assets/api.json")).expect("the document is JSON")
}

#[test]
fn the_document_lists_the_operation_types_of_the_specification() {
    let document = document();
    let listed = &document["components"]["schemas"]["Operation"]["properties"]["type"]["enum"];
    // The document is one for every network: it lists the types of a network that enforces
    // finality, so a missing or an extra type fails here.
    let text = milestone_text(3, Limits::default(), 106).replacen(
        "\"names.listVersion\": 1,",
        "\"names.listVersion\": 1, \"finality.roundsBySlot\": true, \"finality.fieldsFrom\": true, \
         \"finality.rulesFrom\": true,",
        1,
    );
    let enforcing = Milestones::load(&text, Hrp::Tice).expect("the file loads");
    let enforcing_types = operation_types(enforcing.at(2));
    assert!(enforcing_types.contains(&"EVIDENCE"));
    // Then the asset types, which a network lists from the block at which their feature is in force.
    let assets = OperationKind::ASSETS.map(OperationKind::name);
    let every: Vec<&str> = enforcing_types.iter().copied().chain(assets).collect();
    assert_eq!(*listed, json!(every));
    // A network that does not enforce finality lists the same types without EVIDENCE.
    let plain = Milestones::load(&milestone_text(3, Limits::default(), 106), Hrp::Tice)
        .expect("the file loads");
    let without: Vec<&str> = enforcing_types
        .iter()
        .copied()
        .filter(|name| *name != "EVIDENCE")
        .collect();
    assert_eq!(operation_types(plain.at(2)), without);
    let described = &document["components"]["schemas"]["Operation"]["properties"]["type"];
    assert!(
        described["description"]
            .as_str()
            .is_some_and(|text| text.contains("on a network that enforces finality")),
        "the document says where EVIDENCE is listed"
    );
}

#[test]
fn the_document_carries_the_error_table() {
    let document = document();
    let error = &document["components"]["schemas"]["Error"];
    // The table, with the row of `lock_not_found` after `round_not_found` as a network of the asset
    // release lists it: the document is one for every network.
    let mut table: Vec<_> = ERROR_TABLE.iter().map(|(_, row)| *row).collect();
    let after = table
        .iter()
        .position(|row| row.code == 2005)
        .expect("round_not_found");
    table.insert(after + 1, LOCK_NOT_FOUND);
    let rows: Vec<Value> = table
        .iter()
        .map(|row| {
            json!({
                "code": row.code,
                "message": row.message,
                "status": row.status,
                "retriable": row.retriable,
            })
        })
        .collect();
    assert_eq!(error["x-errors"], json!(rows));
    let codes: Vec<Value> = table.iter().map(|row| json!(row.code)).collect();
    let messages: Vec<Value> = table.iter().map(|row| json!(row.message)).collect();
    assert_eq!(error["properties"]["code"]["enum"], json!(codes));
    assert_eq!(error["properties"]["message"]["enum"], json!(messages));
}

#[test]
fn the_round_of_a_request_may_be_zero_and_is_answered_round_not_found() {
    let document = document();
    let round = &document["components"]["schemas"]["RoundValidatorsRequest"]["properties"]["round"];
    assert_eq!(round["minimum"], 0);
}

#[test]
fn a_parameter_above_the_signed_range_is_listed_as_the_unsigned_number_it_is() {
    let text = milestone_text(3, Limits::default(), 106);
    let text = text.replacen(
        "\"names.listVersion\": 1,",
        "\"names.listVersion\": 1, \"timeLocks.minEntryWholeUnits\": 9223372036854775808,",
        1,
    );
    let milestones = Milestones::load(&text, Hrp::Tice).expect("the file loads");
    let values = milestone_values(milestones.at(1), Hrp::Tice);
    assert_eq!(
        values.get("timeLocks.minEntryWholeUnits"),
        Some(&json!(9_223_372_036_854_775_808_u64))
    );
}

#[test]
fn the_document_bounds_both_balance_filters() {
    let schemas = &document()["components"]["schemas"];
    for request in ["AccountBalanceRequest", "AccountAllBalancesRequest"] {
        assert_eq!(
            schemas[request]["properties"]["currencies"]["maxItems"],
            100
        );
    }
}
