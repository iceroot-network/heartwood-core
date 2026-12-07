//! The codecs of the peer routes: getPeers, getCommonBlocks and getStatus.

use crate::errors::DecodeError;
use crate::limits::MAX_ACTIVE_VALIDATORS;
use crate::list;
use crate::messages::Proto;
use crate::messages::peer::{
    GetCommonBlocksRequest, GetCommonBlocksResponse, GetPeersRequest, GetPeersResponse,
    GetStatusRequest, GetStatusResponse, Peer,
};

/// The getPeers request: the message as decoded.
pub fn get_peers_decode_request(bytes: &[u8]) -> Result<GetPeersRequest, DecodeError> {
    GetPeersRequest::decode(bytes)
}

/// The getPeers response: `{peers}`.
pub fn get_peers_encode_response(peers: &[Peer]) -> Vec<u8> {
    GetPeersResponse {
        peers: peers.to_vec(),
        ..GetPeersResponse::default()
    }
    .encode()
}

/// The getPeers response: the decoded message's `peers`.
pub fn get_peers_decode_response(bytes: &[u8]) -> Result<Vec<Peer>, DecodeError> {
    GetPeersResponse::decode(bytes).map(|response| response.peers)
}

/// The getCommonBlocks request: the message as decoded.
pub fn get_common_blocks_decode_request(
    bytes: &[u8],
) -> Result<GetCommonBlocksRequest, DecodeError> {
    GetCommonBlocksRequest::decode(bytes)
}

/// The getCommonBlocks response: the message.
pub fn get_common_blocks_encode_response(response: &GetCommonBlocksResponse) -> Vec<u8> {
    response.encode()
}

/// The getCommonBlocks response: the message as decoded.
pub fn get_common_blocks_decode_response(
    bytes: &[u8],
) -> Result<GetCommonBlocksResponse, DecodeError> {
    GetCommonBlocksResponse::decode(bytes)
}

/// The getStatus request: the message as decoded.
pub fn get_status_decode_request(bytes: &[u8]) -> Result<GetStatusRequest, DecodeError> {
    GetStatusRequest::decode(bytes)
}

/// A getStatus response: the tip header and the attestation objects, both opaque here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatusReply {
    /// The tip header, in the encoding of the block specification.
    pub header: Vec<u8>,
    /// The attestation objects of the online attestation specification.
    pub attestations: Vec<Vec<u8>>,
}

/// The getStatus response: the header and the attestations as a length-prefixed list.
pub fn get_status_encode_response(reply: &StatusReply) -> Vec<u8> {
    GetStatusResponse {
        header: Some(reply.header.clone()),
        attestations: Some(list::encode(&reply.attestations)),
        ..GetStatusResponse::default()
    }
    .encode()
}

/// The getStatus response: [`DecodeError::MissingHeader`] without a header.
pub fn get_status_decode_response(bytes: &[u8]) -> Result<StatusReply, DecodeError> {
    let message = GetStatusResponse::decode(bytes)?;
    let header = message.header.ok_or(DecodeError::MissingHeader)?;
    let attestations = list::decode(
        &message.attestations.unwrap_or_default(),
        MAX_ACTIVE_VALIDATORS,
    );
    Ok(StatusReply {
        header,
        attestations,
    })
}
