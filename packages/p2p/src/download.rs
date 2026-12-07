//! A downloaded block: a block of a getBlocks reply that passed the reply check and whose bytes
//! satisfy the block specification's format.
//!
//! The communicator reads each block of a reply with [`read_listed`]: the bytes decode as a block
//! (header version 1, the witness form of its height, a body that fills the rest) or the download
//! from that peer fails ([`DownloadError`]). Whether the block is valid is the processor's to
//! judge, not this module's.

use std::net::IpAddr;

use heartwood_crypto::Milestones;
use heartwood_p2p_wire::codecs::blocks::ListedBlock;
use heartwood_p2p_wire::limits::{self, BlockParams};

use crate::chain::{ChainBlock, TransactionId};
use crate::errors::DownloadError;

/// A block of a getBlocks reply that passed the reply check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedBlock {
    /// The block, read from its bytes.
    pub block: ChainBlock,
    /// The address of the peer the block came from.
    pub ip: IpAddr,
}

impl DownloadedBlock {
    /// A block posted to this node, or served from the node's own chain, as a downloaded block of
    /// the peer or forger at `ip`.
    pub fn from_block(block: ChainBlock, ip: IpAddr) -> DownloadedBlock {
        DownloadedBlock { block, ip }
    }

    /// The block's height.
    pub fn height(&self) -> u32 {
        self.block.header.height
    }

    /// How many transactions the block holds.
    pub fn transaction_count(&self) -> usize {
        usize::try_from(self.block.header.number_of_transactions).unwrap_or(usize::MAX)
    }
}

/// A block of a checked getBlocks reply from the peer at `ip`: [`DownloadError::Block`] when the
/// bytes do not start with a block's header and witness. The body is not judged here: the node's
/// processor does, and the peer is scored by the node (see [`ChainBlock::read`]).
pub fn read_listed(listed: &ListedBlock, ip: IpAddr) -> Result<DownloadedBlock, DownloadError> {
    ChainBlock::read(&listed.block)
        .map(|block| DownloadedBlock { block, ip })
        .map_err(|source| DownloadError::Block { source })
}

/// What the node remembers of a transaction it was listed: its id.
pub type ListedKey = TransactionId;

/// Whether a reply of `blocks` to a request for `asked` blocks holds fewer than asked and could
/// have held another block of the largest size the milestones allow: the peer stopped early, it
/// was not the byte limit that cut the reply.
pub fn stopped_early(blocks: &[DownloadedBlock], asked: u32, milestones: &Milestones) -> bool {
    if usize::try_from(asked).is_ok_and(|asked| blocks.len() >= asked) {
        return false;
    }
    let params = BlockParams::largest(milestones);
    let most = limits::max_block_bytes(params.max_payload, params.max_transactions);
    let each = |bytes: usize| u64::try_from(bytes).unwrap_or(u64::MAX).saturating_add(4);
    let held = (blocks.iter())
        .map(|block| each(block.block.bytes.len()))
        .fold(0_u64, u64::saturating_add);
    let room = u64::try_from(limits::block_reply_limit(most)).unwrap_or(u64::MAX);
    room.saturating_sub(held) >= most.saturating_add(4)
}
