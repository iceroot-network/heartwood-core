//! The `peers` list of `/network/status`, shown only when the operator has switched peer
//! disclosure on (`docs/spec/api.md` sections 2 and 8). It is not a route of its own.
//!
//! Written by group B of the API; the other group does not edit this file.

use serde_json::{Map, Value, json};

use crate::context::ApiContext;
use crate::text;

/// The `peers` member of the status answer: `None` while the operator has not switched
/// disclosure on, else one `Peer` per connected peer (its node id and, when it announced them,
/// its version and tip height), ordered by node id.
pub fn peers(context: &ApiContext) -> Option<Value> {
    if !context.config.disclose_peers {
        return None;
    }
    let mut connected = context.peers.peers();
    connected.sort_by_key(|peer| peer.node_id);
    let list = connected
        .into_iter()
        .map(|peer| {
            let mut metadata = Map::new();
            if let Some(version) = peer.version {
                metadata.insert("version".into(), json!(version));
            }
            if let Some(height) = peer.height {
                metadata.insert("height".into(), json!(height));
            }
            json!({
                "peer_id": text::hex_text(&peer.node_id),
                "metadata": Value::Object(metadata),
            })
        })
        .collect();
    Some(Value::Array(list))
}
