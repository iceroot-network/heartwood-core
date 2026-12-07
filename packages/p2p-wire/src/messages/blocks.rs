//! The messages of `blocks.proto`: getBlocks and postBlock.

use super::shared::Headers;
use crate::proto::message;

message! {
    /// The getBlocks request.
    GetBlocksRequest {
        /// The height after which blocks are wanted.
        1 last_block_height "lastBlockHeight": u32,
        /// The most blocks wanted.
        2 block_limit "blockLimit": u32,
        /// Whether only the headers are wanted.
        3 headers_only "headersOnly": bool,
        /// Whether transactions are wanted in their serialised form.
        4 serialised "serialised": bool,
        /// The client's headers.
        5 headers "headers": message(Headers),
    }
}

message! {
    /// The getBlocks response message. The route does not use it: its response is a list of
    /// blocks (see [`crate::codecs::blocks`]).
    GetBlocksResponse {
        /// The blocks.
        1 blocks "blocks": bytes,
    }
}

message! {
    /// The postBlock request.
    PostBlockRequest {
        /// The serialised block.
        1 block "block": bytes,
        /// The client's headers.
        2 headers "headers": message(Headers),
    }
}

message! {
    /// The postBlock response.
    PostBlockResponse {
        /// Whether the server took the block.
        1 status "status": bool,
        /// The server's height.
        2 height "height": u32,
    }
}
