//! Network routes: the list, the options, the configuration, the fees, and the OpenAPI document.
//!
//! Written by group B of the API; the other group does not edit this file.
//! Every function below is the controller of one route (`docs/spec/api.md` section 4). The
//! route table (`routes.rs`) calls them after the dispatcher has judged the shape of the request
//! and its `network_identifier`.

use heartwood_crypto::Params;
use heartwood_crypto::transactions::codec::{
    MAX_WITNESS_ENTRIES, WITNESS_KEY_LEN, WITNESS_SIGNATURE_LEN,
};
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::utils::fee_floor::{addon_key, fee_units_times, floor_by_name, minimum_fee};
use heartwood_primitives::SchemeId;
use heartwood_state::milestone_values::{opened_by_slot, params_at_tip};
use heartwood_state::round_state::RoundState;
use serde_json::{Map, Value, json};

use crate::context::ApiContext;
use crate::errors::{ApiError, allow_errors_with};
use crate::items::Item;
use crate::render;
use crate::request::Fields;
use crate::response::{Answer, Body, Reply, network_identifier, stamp_at};
use crate::text;

/// The OpenAPI 3.0 document of this version of the API.
const API_JSON: &str = include_str!("../../assets/api.json");

/// The most entries `estimates` of `/network/fees` may hold.
const ESTIMATES_MAX: usize = 20;

/// The API version `/network/options` reports.
const API_VERSION: &str = "2";

/// The protocol version reported when no milestone sets `protocolVersion`.
const PROTOCOL_VERSION_DEFAULT: u16 = 1;

/// A `metadata` field that a route takes and does not read: any JSON object.
pub fn check_metadata(fields: &Fields) -> Result<(), ApiError> {
    match fields.get("metadata") {
        None | Some(Value::Object(_)) => Ok(()),
        Some(_) => Err(fields.bad_json("metadata")),
    }
}

/// The protocol version that applies at the tip (`wire.md`): `tip` is its height and `round` the
/// round the state is in there.
pub fn protocol_version(context: &ApiContext, round: &RoundState, tip: u32) -> u16 {
    params_at_tip(&context.milestones, round, tip)
        .protocol_version
        .unwrap_or(PROTOCOL_VERSION_DEFAULT)
}

/// `/network/list`.
pub async fn list(context: &ApiContext, fields: &Fields) -> Answer {
    check_metadata(fields)?;
    let mut answer = Map::new();
    answer.insert(
        "network_identifiers".into(),
        json!([network_identifier(context)]),
    );
    Ok(Reply::ok(answer))
}

/// `/network/options`.
pub async fn options(context: &ApiContext, fields: &Fields) -> Answer {
    check_metadata(fields)?;
    let (tip, round) = render::head(context);
    let params = render::next_params(context, &round, tip.height);
    let operations: Vec<Value> = render::registry_of(params)
        .map(|kind| {
            json!({
                "type_group": kind.group(),
                "type": kind.type_id(),
                "type_name": kind.name(),
            })
        })
        .collect();
    let mut answer = Map::new();
    answer.insert(
        "version".into(),
        json!({ "api_version": API_VERSION, "node_version": context.software_version }),
    );
    answer.insert(
        "allow".into(),
        json!({
            "operation_statuses": [{ "status": "SUCCESS", "successful": true }],
            "operation_types": render::operation_types(params),
            "errors": allow_errors_with(params.seedbed_features().any()),
            "historical_balance_lookup": false,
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
    Ok(Reply::ok(answer))
}

/// The consensus values of `params` with the spelling and the value formats of
/// `milestones.json` (`config.md`); the network-scope keys are not included.
pub fn milestone_values(params: &Params, hrp: heartwood_primitives::Hrp) -> Value {
    let mut out = Map::new();
    if let Some(versions) = &params.header_versions {
        out.insert("block.headerVersions".into(), json!(versions));
    }
    if let Some(formats) = &params.transaction_formats {
        out.insert("transaction.formats".into(), json!(formats));
    }
    if let Some(seats) = params.active_validators {
        out.insert("activeValidators".into(), json!(seats));
    }
    if let Some(time) = params.block_time {
        out.insert("blockTime".into(), json!(time));
    }
    if let Some(tiers) = &params.reward_tiers {
        let tiers: Vec<String> = tiers.iter().map(u128::to_string).collect();
        out.insert("reward.tiers".into(), json!(tiers));
    }
    if let Some(secondary) = params.reward_secondary {
        out.insert("reward.secondary".into(), json!(secondary.to_string()));
    }
    if let Some(donations) = &params.donations {
        let donations: Vec<Value> = donations
            .iter()
            .map(|donation| {
                json!({
                    "address": text::address_text(
                        &heartwood_primitives::Address::from_bytes(donation.address), hrp),
                    "basisPoints": donation.basis_points,
                })
            })
            .collect();
        out.insert("donations".into(), json!(donations));
    }
    if let Some(basis_points) = params.fee_basis_points {
        out.insert("feeBasisPoints".into(), json!(basis_points));
    }
    if let Some(rate) = params.min_fee {
        out.insert("dynamicFees.minFee".into(), json!(rate.to_string()));
    }
    if let Some(allowance) = params.witness_allowance {
        out.insert(
            "dynamicFees.witnessAllowance".into(),
            json!({ "ml-dsa-65": allowance }),
        );
    }
    if let Some(names) = &params.addon_bytes {
        out.insert("dynamicFees.addonBytes".into(), json!(names));
    }
    if let Some(minimum) = params.burn_minimum_amount {
        out.insert("burn.minimumAmount".into(), json!(minimum.to_string()));
    }
    if let Some(delay) = params.revoke_delay {
        out.insert("validator.revokeDelay".into(), json!(delay));
    }
    if let Some(vote) = &params.vote {
        out.insert(
            "vote".into(),
            json!({
                "minEntries": vote.min_entries,
                "maxEntries": vote.max_entries,
                "maxBasisPointsPerValidator": vote.max_basis_points_per_validator,
                "maxContentBytes": vote.max_content_bytes,
            }),
        );
    }
    if let Some(threshold) = params.supply_threshold_basis_points {
        out.insert(
            "voteWeight.supplyThresholdBasisPoints".into(),
            json!(threshold),
        );
    }
    if let Some(version) = params.names_list_version {
        out.insert("names.listVersion".into(), json!(version));
    }
    if let Some(count) = params.max_transactions {
        out.insert("block.maxTransactions".into(), json!(count));
    }
    if let Some(bytes) = params.max_payload {
        out.insert("block.maxPayload".into(), json!(bytes));
    }
    if let Some(bytes) = params.max_transaction_bytes {
        out.insert("block.maxTransactionBytes".into(), json!(bytes));
    }
    if let Some(keys) = params.multisig_max_keys {
        out.insert("multisig.maxKeys".into(), json!(keys));
    }
    for (key, value) in [
        ("seedbed.assets", params.seedbed_assets),
        ("seedbed.timeLocks", params.seedbed_time_locks),
        ("seedbed.htlc", params.seedbed_htlc),
        ("seedbed.swaps", params.seedbed_swaps),
        ("finality.roundsBySlot", params.rounds_by_slot),
    ] {
        if let Some(value) = value {
            out.insert(key.into(), json!(value));
        }
    }
    for (key, value) in [
        ("timeLocks.maxEntries", params.time_locks_max_entries),
        (
            "timeLocks.minEntryWholeUnits",
            params.time_locks_min_entry_whole_units,
        ),
        ("htlc.minLockBlocks", params.htlc_min_lock_blocks),
    ] {
        // The loader keeps an integer from -2^63 to 2^64 - 1: the signed form when it fits, else
        // the unsigned one, so no legal value is left out.
        if let Some(value) = value {
            if let Ok(signed) = i64::try_from(value) {
                out.insert(key.into(), json!(signed));
            } else if let Ok(unsigned) = u64::try_from(value) {
                out.insert(key.into(), json!(unsigned));
            }
        }
    }
    Value::Object(out)
}

/// `/network/configuration`.
pub async fn configuration(context: &ApiContext, _fields: &Fields) -> Answer {
    let (tip, round) = render::head(context);
    if tip.height == 0 {
        return Err(ApiError::unavailable());
    }
    let genesis = context
        .chain
        .block_at(1)
        .await?
        .ok_or_else(ApiError::unavailable)?;
    let network = &context.network;
    // An entry has taken effect once the tip is at its height; on a chain by slot once the round of
    // the tip opened at or after it (`config.md`, `api.md` 4.4).
    let reached = opened_by_slot(&context.milestones, &round, tip.height).unwrap_or(tip.height);
    let applied: Vec<Value> = context
        .milestones
        .entries()
        .iter()
        .filter(|entry| entry.height <= reached)
        .map(|entry| {
            json!({
                "height": entry.height,
                "fingerprint": text::hex_text(&entry.fingerprint),
            })
        })
        .collect();
    let next = context
        .milestones
        .entries()
        .iter()
        .find(|entry| entry.height > reached);
    let mut answer = Map::new();
    answer.insert("chain_id".into(), json!(network.chain_id));
    answer.insert("network".into(), json!(network.name));
    answer.insert("hrp".into(), json!(network.hrp.as_str()));
    answer.insert("epoch".into(), json!(network.epoch));
    answer.insert("epoch_unix".into(), json!(network.epoch_seconds));
    answer.insert(
        "genesis_hash".into(),
        json!(text::hex_text(&genesis.block.id)),
    );
    answer.insert(
        "ceremony_id".into(),
        json!(text::hex_text(&genesis.block.previous_block)),
    );
    answer.insert(
        "token".into(),
        json!({ "symbol": crate::response::ROOT_SYMBOL, "decimals": heartwood_primitives::asset::ROOT_DECIMALS }),
    );
    answer.insert(
        "crypto".into(),
        json!({
            "signature_scheme": "ml-dsa-65",
            "scheme_id": SchemeId::MlDsa65.wire_value(),
            "public_key_bytes": WITNESS_KEY_LEN,
            "signature_bytes": WITNESS_SIGNATURE_LEN,
            "address_bytes": 32,
        }),
    );
    answer.insert("milestones".into(), Value::Array(applied));
    if let Some(next) = next {
        answer.insert("next_milestone".into(), json!({ "height": next.height }));
    }
    answer.insert(
        "milestone".into(),
        milestone_values(
            params_at_tip(&context.milestones, &round, tip.height),
            network.hrp,
        ),
    );
    // The switches of the asset release as the pool judges them for the next block; the member is
    // written only where one is in force.
    let features = render::next_params(context, &round, tip.height).seedbed_features();
    if features.any() {
        answer.insert(
            "seedbed".into(),
            json!({
                "assets": features.assets,
                "time_locks": features.time_locks,
                "htlc": features.htlc,
                "swaps": features.swaps,
            }),
        );
    }
    Ok(Reply::ok(answer))
}

/// One `estimates` entry: the operation, the length of the whole transaction and the number of
/// signatures, judged in that order.
fn estimate(params: &Params, height: u32, item: &Item<'_>) -> Result<Value, ApiError> {
    // `units` is a field of an estimate only where a feature of the asset release is in force.
    let allowed: &[&str] = match params.seedbed_features().any() {
        true => &["operation", "size", "signatures", "units"],
        false => &["operation", "size", "signatures"],
    };
    item.shape(allowed, &["operation", "size", "signatures"])?;
    let name = item.text("operation")?.unwrap_or_default();
    let kind = render::registry_of(params)
        .find(|kind| kind.name() == name)
        .ok_or_else(|| ApiError::invalid("unknown_type", Some(&item.path_of("operation"))))?;
    let size = item.number("size", 1, u64::from(u32::MAX))?.unwrap_or(1);
    let signatures = item
        .number("signatures", 0, u64::from(MAX_WITNESS_ENTRIES))?
        .unwrap_or(0);
    let limit = params
        .max_transaction_bytes
        .ok_or_else(ApiError::internal)?;
    if size > u64::from(limit) {
        return Err(ApiError::invalid(
            "tx_too_large",
            Some(&item.path_of("size")),
        ));
    }
    let length = usize::try_from(size).map_err(|_| ApiError::internal())?;
    let count = usize::try_from(signatures).map_err(|_| ApiError::internal())?;
    let most = match kind {
        OperationKind::TimeLockTransfer => params
            .time_lock_params()
            .map_or(1, |bounds| u64::from(bounds.max_entries())),
        _ => 1,
    };
    let given = item.number("units", 1, most)?;
    let times = u128::from(given.unwrap_or(1));
    let fee = match (given, addon_key(kind)) {
        (Some(_), Some(key)) => floor_by_name(key, times, length, count, height, params),
        _ => minimum_fee(kind, length, count, height, params),
    }
    .map_err(|error| {
        heartwood_kernel::error!("API: the fee floor of an estimate: {error}");
        ApiError::internal()
    })?;
    let units = match (addon_key(kind), params.witness_allowance) {
        (Some(key), Some(allowance)) => fee_units_times(
            size,
            signatures,
            u64::from(allowance),
            u128::from(params.addon_bytes(key).unwrap_or(0)),
            times,
        )
        .map_err(|_| ApiError::internal())?,
        _ => 0,
    };
    let mut answer = json!({
        "operation": name,
        "size": size,
        "signatures": signatures,
        "fee_units": u64::try_from(units).map_err(|_| ApiError::internal())?,
        "fee": text::amount_text(fee),
    });
    if let (Some(given), Value::Object(object)) = (given, &mut answer) {
        object.insert("units".into(), Value::from(given));
    }
    Ok(answer)
}

/// `/network/fees`.
pub async fn fees(context: &ApiContext, fields: &Fields) -> Answer {
    // One tip: the stamp and the height the floor is read at name the same block.
    let (tip, round) = render::head(context);
    let mut answer = stamp_at(context, tip)?;
    let height = tip.height.saturating_add(1);
    let params = render::next_params(context, &round, tip.height);
    let (Some(min_fee), Some(allowance), Some(basis_points), Some(burn_minimum)) = (
        params.min_fee,
        params.witness_allowance,
        params.fee_basis_points,
        params.burn_minimum_amount,
    ) else {
        return Err(ApiError::internal());
    };
    let mut add_ons = Map::new();
    for kind in render::registry_of(params) {
        let bytes = addon_key(kind)
            .and_then(|key| params.addon_bytes(key))
            .unwrap_or(0);
        add_ons.insert(kind.name().into(), json!(bytes));
    }
    // The estimates are judged before the answer is built, in list order.
    let estimates = match fields.list("estimates")? {
        None => None,
        Some(items) => {
            if items.len() > ESTIMATES_MAX {
                return Err(ApiError::invalid(
                    "bad_number",
                    Some(&fields.path_of("estimates")),
                ));
            }
            let mut out = Vec::with_capacity(items.len());
            for (index, value) in items.iter().enumerate() {
                let item = Item::of(value, "estimates", index)?;
                out.push(estimate(params, height, &item)?);
            }
            Some(out)
        }
    };
    answer.insert(
        "fees".into(),
        json!({
            "min_fee": text::amount_text(min_fee),
            "witness_allowance": { "ml-dsa-65": allowance },
            "fee_basis_points": basis_points,
            "burn_minimum": text::amount_text(burn_minimum),
            "add_on_bytes": Value::Object(add_ons),
        }),
    );
    if let Some(estimates) = estimates {
        answer.insert("estimates".into(), Value::Array(estimates));
    }
    Ok(Reply::ok(answer))
}

/// `GET /api.json`: the OpenAPI 3.0 document of this version of the API, the same for every
/// network and every height.
pub async fn api_json(_context: &ApiContext) -> Answer {
    Ok(Reply {
        status: 200,
        body: Body::Text(API_JSON.to_owned()),
    })
}

#[cfg(test)]
mod tests {
    use heartwood_crypto::Milestones;
    use heartwood_primitives::Hrp;
    use serde_json::json;

    use super::milestone_values;

    /// The finality switch of a milestone entry is a consensus value, so `/network/configuration`
    /// shows it under the entry's own spelling, as `true` or `false`, and shows nothing for an
    /// entry that never set it.
    #[test]
    fn the_rounds_by_slot_switch_is_in_the_milestone_values() {
        let loaded = Milestones::load(
            &json!({"milestones": [
                {"height": 1},
                {"height": 5, "finality.roundsBySlot": false},
                {"height": 9, "finality.roundsBySlot": true},
            ]})
            .to_string(),
            Hrp::Tice,
        )
        .expect("loads");
        let shown = |height: u32| milestone_values(loaded.at(height), Hrp::Tice);
        assert_eq!(shown(1).get("finality.roundsBySlot"), None);
        assert_eq!(shown(5)["finality.roundsBySlot"], json!(false));
        assert_eq!(shown(9)["finality.roundsBySlot"], json!(true));
    }
}
