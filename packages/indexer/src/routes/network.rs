//! The network routes the indexer shares with the relay (`docs/spec/api.md` sections 4.1, 4.2 and
//! 4.4, `docs/spec/indexer.md` section 1): the list, the status and the configuration, read from
//! the index and from the network's files. The options and the fees are in [`super::options`] and
//! [`super::fees`].
//!
//! These are the relay's controllers written again for the indexer (it has no edge to the API
//! crate), with the differences of the table of `indexer.md` section 1: the tip is the indexed tip,
//! `sync_status.target_index` is the relay's tip as last seen, and `metadata` gains `indexed_lag`.

use heartwood_crypto::Params;
use heartwood_crypto::transactions::codec::{WITNESS_KEY_LEN, WITNESS_SIGNATURE_LEN};
use heartwood_primitives::{Address, Hrp, SchemeId};
use heartwood_state::milestone_values::round_rules;
use serde_json::{Map, Value, json};

use super::errors::ApiError;
use super::request::Fields;
use super::{Answer, Context, network_identifier, render, text};
use crate::writer::{IndexState, status_of};

/// The protocol version reported when no milestone sets `protocolVersion`.
const PROTOCOL_VERSION_DEFAULT: u16 = 1;

/// A `metadata` field that a route takes and does not read: any JSON object.
pub(super) fn check_metadata(fields: &Fields) -> Result<(), ApiError> {
    match fields.get("metadata") {
        None | Some(Value::Object(_)) => Ok(()),
        Some(_) => Err(fields.bad_json("metadata")),
    }
}

/// The protocol version that applies at the indexed tip (`wire.md`), whose milestone values are
/// `params`.
fn protocol_version(params: &Params) -> u16 {
    params.protocol_version.unwrap_or(PROTOCOL_VERSION_DEFAULT)
}

/// `/network/list` (section 4.1): the one network this indexer serves. The request does not name
/// a network, since it asks which there are.
pub fn list(context: &Context, fields: &Fields) -> Answer {
    check_metadata(fields)?;
    let mut answer = Map::new();
    answer.insert(
        "network_identifiers".into(),
        json!([network_identifier(context)]),
    );
    Ok(answer)
}

/// `/network/status` (section 4.2): the indexed tip as the tip, the relay's tip as last seen as
/// the target, and `indexed_lag` in the metadata.
pub fn status(context: &Context, fields: &Fields) -> Answer {
    check_metadata(fields)?;
    context.read(|snapshot| {
        let tip = snapshot.tip.ok_or_else(ApiError::unavailable)?;
        let stored = status_of(snapshot.connection)?;
        let pin = stored.pin.ok_or_else(ApiError::unavailable)?;
        let round: i64 = snapshot.connection.query_row(
            "SELECT round FROM blocks WHERE height = ?1",
            [i64::from(tip.height)],
            |row| row.get(0),
        )?;
        let seats = context
            .milestones
            .at(tip.height)
            .active_validators
            .ok_or_else(ApiError::internal)?;
        // The relay's tip as last seen: none while the relay was never reached, and then there is
        // no target and no lag to state.
        let target = stored.relay.map(|relay| relay.tip_index);
        // `following` is the only state that is current with the relay: behind it, or with the
        // relay not heard yet, the indexer is catching up; halted or on the wrong chain it is
        // neither current nor catching up.
        let following = stored.state == IndexState::Following;
        let syncing = stored.state == IndexState::CatchingUp;
        let mut sync_status = Map::new();
        sync_status.insert("current_index".into(), json!(tip.height));
        if let Some(target) = target {
            sync_status.insert("target_index".into(), json!(target));
        }
        sync_status.insert(
            "stage".into(),
            json!(if syncing { "syncing" } else { "idle" }),
        );
        sync_status.insert("synced".into(), json!(following));
        let mut metadata = Map::new();
        metadata.insert("chain_id".into(), json!(context.network.chain_id));
        metadata.insert(
            "protocol_version".into(),
            json!(protocol_version(render::params_of_indexed(
                context,
                snapshot.connection,
                tip.height
            )?)),
        );
        metadata.insert(
            "software_version".into(),
            json!(context.software_version.as_str()),
        );
        metadata.insert("round".into(), json!(round));
        metadata.insert("seats".into(), json!(seats));
        if let Some(finalized) = render::finalized_at(snapshot.connection, tip.height)? {
            metadata.insert("finalized_height".into(), json!(finalized));
        }
        if let Some(target) = target {
            metadata.insert(
                "indexed_lag".into(),
                json!(target.saturating_sub(tip.height)),
            );
        }
        let mut answer = Map::new();
        answer.insert(
            "current_block_identifier".into(),
            render::block_identifier(tip.height, &tip.id),
        );
        answer.insert(
            "current_block_timestamp".into(),
            json!(text::unix_ms(context.network.epoch_seconds, tip.timestamp)),
        );
        answer.insert(
            "genesis_block_identifier".into(),
            render::block_identifier(1, &pin.genesis_hash),
        );
        answer.insert("sync_status".into(), Value::Object(sync_status));
        answer.insert("metadata".into(), Value::Object(metadata));
        Ok(answer)
    })
}

/// The consensus values of `params` with the spelling and the value formats of
/// `milestones.json` (`config.md`); the network-scope keys are not included.
fn milestone_values(params: &Params, hrp: Hrp) -> Value {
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
                    "address": text::address_text(&Address::from_bytes(donation.address), hrp),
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

/// `/network/configuration` (section 4.4): the chain the indexer is bound to and the consensus
/// values in force at the indexed tip.
pub fn configuration(context: &Context, _fields: &Fields) -> Answer {
    context.read(|snapshot| {
        let tip = snapshot.tip.ok_or_else(ApiError::unavailable)?;
        let pin = status_of(snapshot.connection)?
            .pin
            .ok_or_else(ApiError::unavailable)?;
        let network = &context.network;
        // An entry has taken effect once the tip is at its height; on a chain by slot once the
        // round of the tip opened at or after it, which is the height of the entry in force
        // (`config.md`, `api.md` 4.4).
        let params = render::params_of_indexed(context, snapshot.connection, tip.height)?;
        let by_slot = round_rules(&context.milestones, tip.height.saturating_add(1))
            .is_ok_and(|rules| rules.is_by_slot());
        let reached = if by_slot { params.height() } else { tip.height };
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
            json!(text::hex_text(&pin.genesis_hash)),
        );
        answer.insert(
            "ceremony_id".into(),
            json!(text::hex_text(&pin.ceremony_id)),
        );
        answer.insert(
            "token".into(),
            json!({ "symbol": render::ROOT_SYMBOL, "decimals": heartwood_primitives::asset::ROOT_DECIMALS }),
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
            milestone_values(params, network.hrp),
        );
        // The switches of the asset release as the relay judges them for the next block, here
        // from the values after the indexed tip; the member is written only where one is in force.
        let features = render::params_after_indexed(context, snapshot.connection, tip.height)?
            .seedbed_features();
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
        Ok(answer)
    })
}
