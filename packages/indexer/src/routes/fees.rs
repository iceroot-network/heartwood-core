//! `/network/fees` (`docs/spec/api.md` section 4.5, `docs/spec/indexer.md` section 1): the values
//! in force for the block after the indexed tip, with the stamp of the indexed tip.

use heartwood_crypto::Params;
use heartwood_crypto::transactions::codec::{MAX_SWAP_SIGNATURES, MAX_TX_SIGNATURES};
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::utils::fee_floor::{addon_key, fee_units_times, floor_by_name, minimum_fee};
use heartwood_state::finality::enforces;
use serde_json::{Map, Value, json};

use super::errors::ApiError;
use super::request::Fields;
use super::{Answer, Context, render, text};

/// The most entries `estimates` of `/network/fees` may hold.
const ESTIMATES_MAX: usize = 20;

/// One `estimates` entry: the operation, the length of the whole transaction and the number of
/// signatures, judged in that order.
fn estimate(
    params: &Params,
    height: u32,
    fields: &Fields,
    index: usize,
    item: &Value,
) -> Result<Value, ApiError> {
    // `units` is a field of an estimate only where a feature of the asset release is in force.
    let allowed: &[&str] = match params.seedbed_features().any() {
        true => &["operation", "size", "signatures", "units"],
        false => &["operation", "size", "signatures"],
    };
    let item = fields.element(
        "estimates",
        index,
        item,
        allowed,
        &["operation", "size", "signatures"],
    )?;
    let name = item.text("operation")?.unwrap_or_default();
    let kind = (OperationKind::listed_in(enforces(params), &params.seedbed_features()).into_iter())
        .find(|kind| kind.name() == name)
        .ok_or_else(|| ApiError::invalid("unknown_type", Some(&item.path_of("operation"))))?;
    let size = item.number("size", 1, u64::from(u32::MAX))?.unwrap_or(1);
    // A swap counts its offer's signatures too; SWAP is listed only where swaps are in force.
    let most_signatures = match kind {
        OperationKind::Swap => MAX_SWAP_SIGNATURES,
        _ => MAX_TX_SIGNATURES,
    };
    let signatures = item
        .number("signatures", 0, u64::from(most_signatures))?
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
        heartwood_kernel::error!("Indexer: the fee floor of an estimate: {error}");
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

/// `/network/fees` (section 4.5): the values in force for the block after the indexed tip, with
/// the stamp of the indexed tip.
pub fn fees(context: &Context, fields: &Fields) -> Answer {
    // The stamp is the indexed tip, so an index with no block yet has nothing to answer with. The
    // indexer has no clock: it answers with the values in force for the indexed tip's round.
    let (tip, params) = context.read(|snapshot| {
        let tip = snapshot.tip.ok_or_else(ApiError::unavailable)?;
        let params = render::params_after_indexed(context, snapshot.connection, tip.height)?;
        Ok((tip, params))
    })?;
    let height = tip.height.saturating_add(1);
    let (Some(min_fee), Some(allowance), Some(basis_points), Some(burn_minimum)) = (
        params.min_fee,
        params.witness_allowance,
        params.fee_basis_points,
        params.burn_minimum_amount,
    ) else {
        return Err(ApiError::internal());
    };
    let mut add_ons = Map::new();
    for kind in OperationKind::listed_in(enforces(params), &params.seedbed_features()) {
        let bytes = addon_key(kind)
            .and_then(|key| params.addon_bytes(key))
            .unwrap_or(0);
        add_ons.insert(kind.name().into(), json!(bytes));
    }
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
            for (index, item) in items.iter().enumerate() {
                out.push(estimate(params, height, fields, index, item)?);
            }
            Some(out)
        }
    };
    let mut answer = render::stamp(context, tip);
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
    Ok(answer)
}
