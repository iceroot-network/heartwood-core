//! Writing an answer: the models every route shares (`docs/spec/api.md` section 2) and the stamp
//! of an answer that reads the chain state.

use heartwood_primitives::AssetId;
use heartwood_primitives::asset::ROOT_DECIMALS;
use heartwood_state::machine::Tip;
use serde_json::{Map, Value, json};

use crate::context::ApiContext;
use crate::errors::ApiError;
use crate::text;

/// The symbol of ROOT.
pub const ROOT_SYMBOL: &str = "ROOT";

/// The `Currency` of `asset`. ROOT is the only asset until further assets are specified, so any
/// other asset id has no currency here (`None`): the caller answers `currency_unknown` or
/// `asset_not_found`.
pub fn currency(asset: &AssetId) -> Option<Value> {
    asset.is_root().then(|| {
        json!({
            "symbol": ROOT_SYMBOL,
            "decimals": ROOT_DECIMALS,
            "metadata": { "asset_id": asset.to_hex() },
        })
    })
}

/// A `BlockIdentifier`.
pub fn block_identifier(index: u32, id: &[u8; 32]) -> Value {
    json!({ "index": index, "hash": text::hex_text(id) })
}

/// A `TransactionIdentifier`.
pub fn transaction_identifier(hash: &[u8; 32]) -> Value {
    json!({ "hash": text::hex_text(hash) })
}

/// The `NetworkIdentifier` of the node.
pub fn network_identifier(context: &ApiContext) -> Value {
    json!({ "blockchain": text::BLOCKCHAIN, "network": context.network.name })
}

/// The stamp of an answer that reads the chain state: the `block_identifier` and `timestamp` of
/// the tip, in milliseconds since 1970. An answer built from the stamp's fields and the route's
/// own starts from this object. Before the genesis block there is no tip to stamp: the API
/// answers `unavailable`.
pub fn stamp(context: &ApiContext) -> Result<Map<String, Value>, ApiError> {
    stamp_at(context, context.chain.tip())
}

/// [`stamp`] for a tip the caller has read once and uses for the rest of its answer, so the stamp
/// and the data name the same height.
pub fn stamp_at(context: &ApiContext, tip: Tip) -> Result<Map<String, Value>, ApiError> {
    if tip.height == 0 {
        return Err(ApiError::unavailable());
    }
    let mut stamp = Map::new();
    stamp.insert(
        "block_identifier".into(),
        block_identifier(tip.height, tip.id.as_bytes()),
    );
    stamp.insert(
        "timestamp".into(),
        Value::from(text::unix_ms(context.network.epoch_seconds, tip.timestamp)),
    );
    Ok(stamp)
}

/// What a controller answers with.
#[derive(Debug, Clone, PartialEq)]
pub struct Reply {
    /// The HTTP status: 200, or 422 for a submission in which no transaction was accepted.
    pub status: u16,
    /// The body.
    pub body: Body,
}

/// The body of a reply.
#[derive(Debug, Clone, PartialEq)]
pub enum Body {
    /// A JSON value, written as `application/json; charset=utf-8`.
    Json(Value),
    /// A document that is already JSON text (the OpenAPI document of `GET /api.json`).
    Text(String),
}

impl Reply {
    /// An HTTP 200 answer holding the JSON object `answer`.
    pub fn ok(answer: Map<String, Value>) -> Reply {
        Reply {
            status: 200,
            body: Body::Json(Value::Object(answer)),
        }
    }

    /// An answer of `status` holding the JSON object `answer`.
    pub fn with_status(status: u16, answer: Map<String, Value>) -> Reply {
        Reply {
            status,
            body: Body::Json(Value::Object(answer)),
        }
    }
}

/// What every controller returns.
pub type Answer = Result<Reply, ApiError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_is_the_only_currency_and_has_eighteen_decimals() {
        let root = currency(&AssetId::ROOT).unwrap_or(Value::Null);
        assert_eq!(root["symbol"], "ROOT");
        assert_eq!(root["decimals"], 18);
        assert_eq!(root["metadata"]["asset_id"], "0".repeat(64));
        assert!(currency(&AssetId::from_bytes([1; 32])).is_none());
    }

    #[test]
    fn identifiers_have_the_fields_of_the_models() {
        assert_eq!(
            block_identifier(2, &[0xaa; 32]),
            json!({ "index": 2, "hash": "aa".repeat(32) })
        );
        assert_eq!(
            transaction_identifier(&[1; 32]),
            json!({ "hash": "01".repeat(32) })
        );
    }

    #[test]
    fn the_stamp_is_the_tip_with_its_time_in_milliseconds() {
        let context = crate::testkit::context();
        let stamp = stamp(&context).unwrap();
        assert_eq!(stamp["block_identifier"]["index"], 1);
        assert_eq!(stamp["block_identifier"]["hash"], "07".repeat(32));
        // The test network's epoch is 2026-01-01T00:00:00Z and the tip's timestamp is 0.
        assert_eq!(stamp["timestamp"], 1_767_225_600_000_u64);
    }
}
