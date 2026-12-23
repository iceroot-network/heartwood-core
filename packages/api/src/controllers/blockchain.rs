//! The chain's status: the tip, the genesis block, the sync status.
//!
//! Written by group B of the API; the other group does not edit this file.
//! The controller is that of `/network/status` (`docs/spec/api.md` section 4.2).

use serde_json::{Map, Value, json};

use crate::context::ApiContext;
use crate::controllers::{finality, node, peers};
use crate::errors::ApiError;
use crate::render;
use crate::request::Fields;
use crate::response::{Answer, Reply, block_identifier};
use crate::text;

/// The genesis block's identifier: the hash the network file pins, else the block read back.
async fn genesis_identifier(context: &ApiContext) -> Result<Value, ApiError> {
    if let Some(hash) = context.network.genesis_hash {
        return Ok(block_identifier(1, &hash));
    }
    let genesis = context
        .chain
        .block_at(1)
        .await?
        .ok_or_else(ApiError::unavailable)?;
    Ok(block_identifier(1, &genesis.block.id))
}

/// `/network/status`.
pub async fn status(context: &ApiContext, fields: &Fields) -> Answer {
    node::check_metadata(fields)?;
    let (tip, _, finalized) = finality::head_finalized(context)?;
    if tip.height == 0 {
        return Err(ApiError::unavailable());
    }
    let sync = context.peers.sync();
    // Level with the peers is not enough: peers that left for an activation this node does not
    // know leave only peers as stuck as it is, so the node's own word on its tip counts too.
    let level = sync.target_height.is_none_or(|target| tip.height >= target);
    // A node that holds for an activation its software does not know is not synced, whatever its
    // peers say.
    let held = sync
        .unknown_activation
        .is_some_and(|unknown| unknown.upgrade_required);
    let synced = level && !sync.syncing && !held;
    let mut sync_status = Map::new();
    sync_status.insert("current_index".into(), json!(tip.height));
    if let Some(target) = sync.target_height {
        sync_status.insert("target_index".into(), json!(target));
    }
    sync_status.insert(
        "stage".into(),
        json!(match (held, sync.syncing) {
            (true, _) => "upgrade_required",
            (false, true) => "syncing",
            (false, false) => "idle",
        }),
    );
    sync_status.insert("synced".into(), json!(synced));
    let seats = context
        .milestones
        .at(tip.height)
        .active_validators
        .ok_or_else(ApiError::internal)?;

    let mut answer = Map::new();
    answer.insert(
        "current_block_identifier".into(),
        block_identifier(tip.height, tip.id.as_bytes()),
    );
    answer.insert(
        "current_block_timestamp".into(),
        json!(text::unix_ms(context.network.epoch_seconds, tip.timestamp)),
    );
    answer.insert(
        "genesis_block_identifier".into(),
        genesis_identifier(context).await?,
    );
    answer.insert("sync_status".into(), Value::Object(sync_status));
    if let Some(peers) = peers::peers(context) {
        answer.insert("peers".into(), peers);
    }
    let mut metadata = json!({
        "chain_id": context.network.chain_id,
        "protocol_version": context.milestones.protocol_at(tip.height),
        "software_version": context.software_version,
        "round": render::round_at(context, tip.height, tip.timestamp)?,
        "seats": seats,
    });
    if let (Some(tag), Value::Object(map)) = (context.release, &mut metadata) {
        map.insert("release".into(), json!(tag));
    }
    // On a network that enforces finality: the finalized height of the tally at the stamped tip.
    if let (Some(finalized), Value::Object(map)) = (finalized, &mut metadata) {
        map.insert("finalized_height".into(), json!(finalized));
    }
    if let (Some(unknown), Value::Object(map)) = (sync.unknown_activation, &mut metadata) {
        let announced = json!({
            "height": unknown.height,
            "protocol_version": unknown.protocol_version,
            "seats": unknown.seats,
            "of": unknown.of,
            "quorum": unknown.quorum,
            "upgrade_required": unknown.upgrade_required,
        });
        map.insert("unknown_activation".into(), announced);
    }
    answer.insert("metadata".into(), metadata);
    Ok(Reply::ok(answer))
}
