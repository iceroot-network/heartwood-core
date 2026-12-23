//! The peer controller: getPeers (the repository's peers but the caller and the hidden ones, by
//! latency, at most 2,000, as `{ip, port, nodeId}`), getCommonBlocks (the highest stored or
//! in-memory block among the ids; the reference's `lastBlockHeight` is not in the message and is
//! not written) and getStatus (the served status).
//!
//! Every entry of a getPeers reply carries the node id the handshake with the peer proved
//! (`docs/spec/wire.md`, route catalogue), and a reader refuses a reply with an entry that has
//! none, so a peer with no proven id is left out. The caller is left out by its address and by
//! its node id.
//!
//! The reference also leaves out peers with port -1, which a peer's port here cannot be.

use heartwood_crypto::blocks::BlockId;
use heartwood_p2p_wire::codecs::peer::{
    get_common_blocks_decode_request, get_common_blocks_encode_response, get_peers_encode_response,
};
use heartwood_p2p_wire::limits;
use heartwood_p2p_wire::messages::peer::{Common, GetCommonBlocksResponse, Peer as Listed};
use heartwood_primitives::hex;

use super::{ControllerParts, internal, invalid};
use crate::peer::Peer;
use crate::server::seams::{ServerRefusal, ServerRequest};

/// The most peers a getPeers answer lists.
pub const MAX_PEERS: usize = limits::MAX_PEERS;

/// getPeers.
pub async fn get_peers(
    parts: &ControllerParts,
    request: &ServerRequest,
) -> Result<Vec<u8>, ServerRefusal> {
    // A peer is listed with the id its handshake proved; one with none is left out, as the entry
    // would carry no id. The caller is not told of itself, by address or by id.
    let mut peers: Vec<(Peer, [u8; 32])> = (parts.peers.peers().into_iter())
        .filter(|peer| peer.ip != request.ip && !parts.hidden.hides(peer.ip))
        .filter_map(|peer| parts.peers.node_id_of(peer.ip).map(|id| (peer, id)))
        .filter(|(_, id)| request.node_id != Some(*id))
        .collect();
    // A stable sort, as the reference's; a peer the repository holds always has a latency.
    peers.sort_by_key(|(peer, _)| peer.latency.unwrap_or(u32::MAX));
    let listed: Vec<Listed> = (peers.iter().take(MAX_PEERS))
        .map(|(peer, id)| Listed {
            ip: Some(peer.ip.to_string()),
            port: Some(u32::from(peer.port)),
            node_id: Some(id.to_vec()),
            ..Listed::default()
        })
        .collect();
    Ok(get_peers_encode_response(&listed))
}

/// getCommonBlocks. The ids are matched as text, as the reference matches them: an id in
/// capitals names no block.
pub async fn get_common_blocks(
    parts: &ControllerParts,
    request: &ServerRequest,
) -> Result<Vec<u8>, ServerRefusal> {
    let asked = get_common_blocks_decode_request(&request.payload).map_err(invalid)?;
    // One to ten ids (the server's validation checks it too).
    if !(1..=limits::MAX_COMMON_BLOCK_IDS).contains(&asked.ids.len()) {
        return Err(invalid(()));
    }
    let lowercase = |id: &&String| !id.bytes().any(|byte| byte.is_ascii_uppercase());
    let ids: Vec<BlockId> = (asked.ids.iter().filter(lowercase))
        .filter_map(|id| hex::decode_array::<32>(id).ok())
        .map(BlockId::from_bytes)
        .collect();
    let blocks = (parts.node.common_blocks(&ids, asked.ids.len())).map_err(internal)?;
    let highest = (blocks.iter().enumerate()).max_by_key(|(index, block)| (block.height, *index));
    let common = highest.map(|(_, block)| Common {
        height: Some(block.height),
        id: Some(hex::encode(block.id.as_bytes())),
        ..Common::default()
    });
    Ok(get_common_blocks_encode_response(
        &GetCommonBlocksResponse {
            common,
            ..GetCommonBlocksResponse::default()
        },
    ))
}

/// getStatus. A peer's request (not a forger link's) is noted: it is how the relay knows that
/// another node holds it as a peer.
pub async fn get_status(
    parts: &ControllerParts,
    request: &ServerRequest,
) -> Result<Vec<u8>, ServerRefusal> {
    if !request.from_forger {
        parts.status.asked_by_peer();
    }
    parts.status.get_status().await
}
