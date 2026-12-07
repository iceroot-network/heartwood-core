//! Making blocks: ids of headers and the genesis block from its transactions.

use super::block::{BlockHeader, BlockId, BlockWitness, BodyEntry, summarise_body};
use super::errors::EncodeError;
use super::serialiser::{encode_block, encode_header};

/// The id of a header: the tagged hash of its unsigned bytes.
pub fn header_id(header: &BlockHeader) -> Result<BlockId, EncodeError> {
    Ok(BlockId::of_header_bytes(&encode_header(header)?))
}

/// A block made by the factory: its header, id and bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltBlock {
    /// The header.
    pub header: BlockHeader,
    /// The block id; for the genesis block it is the network's genesis hash.
    pub id: BlockId,
    /// The block's bytes.
    pub bytes: Vec<u8>,
}

/// The genesis block of the ceremony `ceremony_id` over `body` (the transactions in block order):
/// the fixed header, the roots of the body, the empty block witness and the body.
pub fn build_genesis_block(
    ceremony_id: [u8; 32],
    body: &[BodyEntry<'_>],
) -> Result<BuiltBlock, EncodeError> {
    let header = BlockHeader::genesis(ceremony_id, &summarise_body(body)?);
    let transactions: Vec<&[u8]> = body.iter().map(|entry| entry.transaction).collect();
    let bytes = encode_block(&header, &BlockWitness::Genesis, &transactions)?;
    Ok(BuiltBlock {
        id: header_id(&header)?,
        header,
        bytes,
    })
}
