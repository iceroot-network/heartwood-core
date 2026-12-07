//! The messages of the peer routes: getPeers, getCommonBlocks and getStatus.

use super::shared::Headers;
use crate::proto::message;

message! {
    /// The getPeers request.
    GetPeersRequest {
        /// The client's headers.
        1 headers "headers": message(Headers),
    }
}

message! {
    /// The getPeers response.
    GetPeersResponse {
        /// The peers.
        1 peers "peers": messages(Peer),
    }
}

message! {
    /// A peer of a getPeers response (`GetPeersResponse.Peer`).
    Peer {
        /// The peer's IP address.
        1 ip "ip": string,
        /// The peer's peer-to-peer port.
        2 port "port": u32,
        /// The peer's node id (32 bytes).
        3 node_id "nodeId": bytes,
    }
}

message! {
    /// The getCommonBlocks request.
    GetCommonBlocksRequest {
        /// Block ids, in hex.
        1 ids "ids": strings,
        /// The client's headers.
        2 headers "headers": message(Headers),
    }
}

message! {
    /// The getCommonBlocks response.
    GetCommonBlocksResponse {
        /// The highest block of the request's ids that the server has, if any.
        1 common "common": message(Common),
    }
}

message! {
    /// A common block (`GetCommonBlocksResponse.Common`).
    Common {
        /// The block's height.
        1 height "height": u32,
        /// The block's id, in hex.
        2 id "id": string,
    }
}

message! {
    /// The getStatus request.
    GetStatusRequest {
        /// The client's headers.
        1 headers "headers": message(Headers),
    }
}

message! {
    /// The getStatus response: the tip header and the newest attestation per validator the
    /// node holds.
    GetStatusResponse {
        /// The tip header, in the encoding of the block specification (249 bytes).
        1 header "header": bytes,
        /// The attestation objects of the online attestation specification, as a
        /// length-prefixed list (see [`crate::list`]).
        2 attestations "attestations": bytes,
    }
}
