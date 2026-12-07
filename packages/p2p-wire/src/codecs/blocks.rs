//! The codecs of the block routes: getBlocks and postBlock.
//!
//! A block travels as opaque bytes in the encoding of the block specification (header, witness
//! and transactions); this module neither reads nor writes inside one. The getBlocks response is
//! a list ([`crate::list`]) of blocks.

use crate::errors::DecodeError;
use crate::limits::{ITEM_PREFIX_BYTES, MAX_BLOCKS};
use crate::list;
use crate::messages::Proto;
use crate::messages::blocks::{GetBlocksRequest, PostBlockRequest, PostBlockResponse};

/// The field number of `PostBlockRequest.block`.
const BLOCK: u32 = 1;

/// One block of a getBlocks response, as the bytes the block specification defines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListedBlock {
    /// The encoded block.
    pub block: Vec<u8>,
}

/// The blocks a getBlocks reply holds out of `blocks`, in order: as many as fit `limit` bytes, each
/// counted with its list prefix, and at most [`MAX_BLOCKS`]. The first block goes whatever its
/// size, so a request is always answered with the block it asks for; every later block goes only if
/// the sum stays within the limit. `blocks` is read no further than the reply needs.
pub fn cut_to_limit<I>(blocks: I, limit: usize) -> Vec<ListedBlock>
where
    I: IntoIterator<Item = ListedBlock>,
{
    let (mut sent, mut used) = (Vec::new(), 0_usize);
    for listed in blocks {
        let size = listed.block.len().saturating_add(ITEM_PREFIX_BYTES);
        if !sent.is_empty() && used.saturating_add(size) > limit {
            break;
        }
        used = used.saturating_add(size);
        sent.push(listed);
        if used >= limit || sent.len() >= MAX_BLOCKS {
            break;
        }
    }
    sent
}

/// The getBlocks request: the message as decoded.
pub fn get_blocks_decode_request(bytes: &[u8]) -> Result<GetBlocksRequest, DecodeError> {
    GetBlocksRequest::decode(bytes)
}

/// The getBlocks response: the blocks as a length-prefixed list.
pub fn get_blocks_encode_response(blocks: &[ListedBlock]) -> Vec<u8> {
    let items: Vec<&[u8]> = blocks
        .iter()
        .map(|listed| listed.block.as_slice())
        .collect();
    list::encode(&items)
}

/// The getBlocks response: at most 401 blocks (see [`list::decode`]).
pub fn get_blocks_decode_response(bytes: &[u8]) -> Result<Vec<ListedBlock>, DecodeError> {
    Ok(list::decode(bytes, MAX_BLOCKS)
        .into_iter()
        .map(|block| ListedBlock { block })
        .collect())
}

/// The postBlock request, where an absent block is empty. The block is always `Some`, and noted
/// in the wire order.
pub fn post_block_decode_request(bytes: &[u8]) -> Result<PostBlockRequest, DecodeError> {
    let mut request = PostBlockRequest::decode(bytes)?;
    request.block.get_or_insert_default();
    request.wire_order.note(BLOCK);
    Ok(request)
}

/// The postBlock response: the message.
pub fn post_block_encode_response(response: &PostBlockResponse) -> Vec<u8> {
    response.encode()
}

/// The postBlock response: the message as decoded.
pub fn post_block_decode_response(bytes: &[u8]) -> Result<PostBlockResponse, DecodeError> {
    PostBlockResponse::decode(bytes)
}

#[cfg(test)]
mod tests;
