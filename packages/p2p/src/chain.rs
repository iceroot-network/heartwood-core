//! The chain objects the client moves: blocks and transactions as the bytes of the block and
//! transaction specifications, with what the client reads of them.
//!
//! A block is held as its encoded bytes together with its header, its id and its witness, read
//! once. A transaction is held as its bytes `T = U || W` with its id. The client neither builds
//! nor judges either: the processor and the pool do.

use heartwood_crypto::blocks::{
    BlockError, BlockHeader, BlockId, BlockWitness, HEADER_VERSION_1, decode_block,
    decode_block_head,
};
pub use heartwood_crypto::transactions::TransactionId;

/// A block the client holds or received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainBlock {
    /// The header.
    pub header: BlockHeader,
    /// The id of the header's bytes.
    pub id: BlockId,
    /// The block witness.
    pub witness: BlockWitness,
    /// The whole block: header, witness and body.
    pub bytes: Vec<u8>,
}

impl ChainBlock {
    /// The block in `bytes`: the format check of the block specification (the header version 1,
    /// the layout, no byte left over). Whether the header's version is listed at its height, and
    /// every other rule, is the processor's to judge.
    pub fn decode(bytes: &[u8]) -> Result<ChainBlock, BlockError> {
        let block = decode_block(bytes, |version, _| version == HEADER_VERSION_1, true)?;
        Ok(ChainBlock {
            header: block.header,
            id: block.id,
            witness: block.witness,
            bytes: bytes.to_vec(),
        })
    }

    /// The block in `bytes` as far as its head: the header (version 1) and the block witness are
    /// read, the body is not. A body whose framing disagrees with the header (`truncated`,
    /// `trailing_bytes`) is a bad copy that the node's processor refuses and the node judges (the
    /// peer is scored only once a body that fits the header is held), so a reader of the wire
    /// holds such a block and does not score the peer for it. A head that does not read is an
    /// invalid block.
    pub fn read(bytes: &[u8]) -> Result<ChainBlock, BlockError> {
        let head = decode_block_head(bytes, |version, _| version == HEADER_VERSION_1, true)?;
        Ok(ChainBlock {
            header: head.header,
            id: head.id,
            witness: head.witness,
            bytes: bytes.to_vec(),
        })
    }

    /// The block's height.
    pub fn height(&self) -> u32 {
        self.header.height
    }

    /// The transactions' bytes (`T = U || W` each), in block order.
    pub fn transactions(&self) -> Vec<&[u8]> {
        decode_block(&self.bytes, |version, _| version == HEADER_VERSION_1, true)
            .map(|block| block.transactions)
            .unwrap_or_default()
    }
}

/// A transaction the client holds or received: its id and its bytes `T = U || W`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainTransaction {
    /// The transaction id.
    pub id: TransactionId,
    /// The transaction's bytes.
    pub bytes: Vec<u8>,
}

impl ChainTransaction {
    /// The transaction's bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The size of the transaction in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the transaction has no bytes.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use heartwood_crypto::blocks::{BodySummary, encode_block};

    use super::*;

    /// A whole block of the genesis form with `count` transactions of two bytes each, written by
    /// the production encoder.
    fn whole_block(count: u32) -> Vec<u8> {
        let transactions: Vec<Vec<u8>> = (0..count)
            .map(|n| vec![u8::try_from(n).unwrap_or(0); 2])
            .collect();
        let body = BodySummary {
            count,
            payload_length: count * 2,
            payload_root: [1; 32],
            witness_root: [2; 32],
        };
        let header = BlockHeader::genesis([7; 32], &body);
        encode_block(&header, &BlockWitness::Genesis, &transactions).unwrap()
    }

    #[test]
    fn the_head_of_a_whole_block_is_the_block_decoded() {
        for count in [0, 1, 5] {
            let bytes = whole_block(count);
            let (read, decoded) = (ChainBlock::read(&bytes), ChainBlock::decode(&bytes));
            assert!(decoded.is_ok());
            assert_eq!(read, decoded, "{count} transactions");
        }
    }
}
