//! `/network/options` (`docs/spec/api.md` section 4.3, `docs/spec/indexer.md` section 1): the
//! relay's answer with `historical_balance_lookup` true and the indexer's own version as
//! `middleware_version`.

use heartwood_crypto::transactions::registry::OperationKind;
use serde_json::{Map, Value, json};

use super::errors::allow_errors_with;
use super::network::check_metadata;
use super::render;
use super::request::Fields;
use super::{Answer, Context};

/// The API version `/network/options` reports.
const API_VERSION: &str = "2";

/// `/network/options` (section 4.3), read at the indexed tip.
pub fn options(context: &Context, fields: &Fields) -> Answer {
    check_metadata(fields)?;
    // The values in force for the next block; an index with no block yet is at height 0, as on a
    // relay that has not applied one.
    // The indexer has no clock: on a chain by slot these are the values of the indexed tip's round.
    let params = context.read(|snapshot| match snapshot.tip {
        Some(tip) => render::params_after_indexed(context, snapshot.connection, tip.height),
        None => Ok(context.milestones.at(1)),
    })?;
    let listed = OperationKind::listed_in(
        heartwood_state::finality::enforces(params),
        &params.seedbed_features(),
    );
    let operations: Vec<Value> = (listed.iter())
        .map(|kind| {
            json!({
                "type_group": kind.group(),
                "type": kind.type_id(),
                "type_name": kind.name(),
            })
        })
        .collect();
    let mut types: Vec<&str> = listed.into_iter().map(OperationKind::name).collect();
    types.extend(["FEE", "REWARD", "DONATION"]);
    let mut answer = Map::new();
    answer.insert(
        "version".into(),
        json!({
            "api_version": API_VERSION,
            "node_version": context.software_version.as_str(),
            "middleware_version": context.software_version.as_str(),
        }),
    );
    answer.insert(
        "allow".into(),
        json!({
            "operation_statuses": [{ "status": "SUCCESS", "successful": true }],
            "operation_types": types,
            "errors": allow_errors_with(params.seedbed_features().any()),
            "historical_balance_lookup": true,
            "call_methods": [],
            "balance_exemptions": [],
            "mempool_coins": false,
            "block_hash_case": "lower_case",
            "transaction_hash_case": "lower_case",
        }),
    );
    answer.insert(
        "metadata".into(),
        json!({
            "transaction_formats": params.transaction_formats.clone().unwrap_or_default(),
            "header_versions": params.header_versions.clone().unwrap_or_default(),
            "operations": operations,
        }),
    );
    if context.reader.activation.is_some() {
        answer.insert("history_versions".into(), json!([1]));
    }
    Ok(answer)
}
