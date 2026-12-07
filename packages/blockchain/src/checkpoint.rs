//! The release checkpoint on the node (`docs/finality.md` section 14.1): a block of the network's
//! chain, named by its height and id in the optional `checkpoint.json` of the release, that a
//! node's chain must carry at that height.
//!
//! - At the start, after the persisted finality anchor's judgement, a stored chain whose block at
//!   the checkpoint's height has another id stops the start and names the height
//!   ([`StartError::CheckpointMismatch`]).
//! - On the node thread, a block at the checkpoint's height with another id is taken back off the
//!   state before it is written and refused as a block that conflicts with the local finality,
//!   whatever its source; the node stays up and goes on syncing. The candidate branch's copy
//!   refuses it the same way, before anything live changes.
//!
//! - A node whose finalized chain leaves the checkpoint's chain at or below its local finalized
//!   height cannot reach the checkpoint: when the follower is offered the checkpoint's block on a
//!   parent that is not the tip, it fetches that block's ancestors from the same peer down to the
//!   local finalized height ([`ProbeLink`]), and the node judges them ([`judge`]): an answer that
//!   links to the checkpoint's id by the blocks' hashes and does not hold the node's finalized
//!   block stops the node ([`crate::NodeFatal::CheckpointUnreachable`]); any other answer changes
//!   nothing.
//!
//! The checkpoint is an assertion about a chain, never a starting state: every block is still
//! validated, and a node without a checkpoint behaves as before.

use heartwood_crypto::Checkpoint;
use heartwood_crypto::blocks::{BlockId, decode_block_head};
use heartwood_database::ChainRead;

use crate::errors::{StartError, StoreError};
use crate::finality_anchor::hex;

/// The line of a stored chain whose block at `height` is `stored`, where the release checkpoint
/// (or the checkpoint's chain, for the block at a floor) names `expected`.
pub fn differs(height: u32, stored: &BlockId, expected: &BlockId) -> String {
    let (stored, expected) = (hex(stored.as_bytes()), hex(expected.as_bytes()));
    format!(
        "checkpoint: the stored block at height {height} is {stored}, the release checkpoint names {expected}; resync from a trusted source"
    )
}

/// The line of a block at `height` with the id `id` that was not written because the release
/// checkpoint names `expected` there.
pub fn not_written(height: u32, id: &BlockId, expected: &BlockId) -> String {
    let (id, expected) = (hex(id.as_bytes()), hex(expected.as_bytes()));
    format!(
        "checkpoint: refused a block at height {height} with id {id}: the release checkpoint names {expected}"
    )
}

/// The line of a chain that holds the release checkpoint's block at `height`.
pub fn held(height: u32) -> String {
    format!("checkpoint: the chain holds the release checkpoint at height {height}")
}

/// Judge the stored chain of `database`, whose tip is at `tip`, against `checkpoint`: a chain
/// that does not reach the checkpoint's height passes (its block is judged when it is applied); a
/// chain whose block there is the checkpoint's passes with the line of [`held`]; another block
/// stops the start with the line of [`differs`].
pub fn start(
    database: &impl ChainRead,
    checkpoint: &Checkpoint,
    tip: u32,
) -> Result<(), StartError> {
    let height = checkpoint.height;
    if height > tip {
        return Ok(());
    }
    let stored = (database.block_id_at(height))
        .map_err(StoreError::from)?
        .map(BlockId::from_bytes);
    match checkpoint.check(stored) {
        Some(true) => {
            heartwood_kernel::info!("{}", held(height));
            Ok(())
        }
        Some(false) => {
            let stored = stored.unwrap_or(checkpoint.block_id);
            heartwood_kernel::error!("{}", differs(height, &stored, &checkpoint.block_id));
            Err(StartError::CheckpointMismatch {
                height,
                stored: hex(stored.as_bytes()),
                expected: hex(checkpoint.block_id.as_bytes()),
            })
        }
        None => Err(StartError::Store(StoreError::Corrupt(format!(
            "the store holds no block at height {height} below its tip {tip}"
        )))),
    }
}

/// Whether a block at `height` with the id `id` may be written under `checkpoint`: false only for
/// a block at the checkpoint's height with another id.
pub(crate) fn allows(checkpoint: Option<&Checkpoint>, height: u32, id: &BlockId) -> bool {
    checkpoint.is_none_or(|checkpoint| checkpoint.height != height || checkpoint.block_id == *id)
}

/// One block of a probe's answer, as its bytes give it: its height, the id of its header's bytes
/// and its parent's id. Only the release's own block has the checkpoint's id, so an answer whose
/// blocks link by these ids up to the checkpoint is the checkpoint's chain, with no signature
/// needed for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeLink {
    /// The block's height.
    pub height: u32,
    /// The id of the block's header.
    pub id: BlockId,
    /// The parent's id the header names.
    pub previous: BlockId,
}

impl ProbeLink {
    /// The link of the block whose bytes are `bytes`, when they start with a block's head.
    pub fn of(bytes: &[u8]) -> Option<ProbeLink> {
        let head = decode_block_head(bytes, |_, _| true, true).ok()?;
        Some(ProbeLink {
            height: head.header.height,
            id: head.id,
            previous: BlockId::from_bytes(head.header.previous_block),
        })
    }
}

/// What the node made of a probe's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeVerdict {
    /// The answer does not link from a height at or below the local finalized height to the
    /// checkpoint's block, or the node has no checkpoint or does not enforce finality: nothing
    /// changes, and another peer may be asked.
    NotLinked,
    /// The checkpoint's chain holds the node's finalized block at the local finalized height:
    /// the divergence lies above it, which the fork choice decides.
    Above,
    /// The checkpoint's chain does not hold the node's block at `floor`, the local finalized
    /// height: the node stops.
    Unreachable {
        /// The height of the node's finalized block that the checkpoint's chain does not hold.
        floor: u32,
    },
}

/// Judge `links`, a probe's answer, against `checkpoint` for a node whose local finalized height is
/// `floor` and whose stored block at a height is `own_at(height)`: the answer counts only when it
/// starts at a height from 2 to `floor`, each block's height is the one before it plus one and
/// its parent is the block before it, and the last block is the checkpoint's block at its height.
/// The answer's block at the local finalized height (at its last height, when that is lower) is
/// then judged against the node's own there.
pub fn judge(
    checkpoint: &Checkpoint,
    links: &[ProbeLink],
    floor: u32,
    own_at: impl FnOnce(u32) -> Option<BlockId>,
) -> ProbeVerdict {
    let (Some(first), Some(last)) = (links.first(), links.last()) else {
        return ProbeVerdict::NotLinked;
    };
    let chained = links.windows(2).all(|pair| match pair {
        [before, after] => {
            after.height == before.height.saturating_add(1) && after.previous == before.id
        }
        _ => false,
    });
    let reaches = (last.height, last.id) == (checkpoint.height, checkpoint.block_id);
    if !(2..=floor).contains(&first.height) || !chained || !reaches {
        return ProbeVerdict::NotLinked;
    }
    let at = floor.min(last.height);
    match links.iter().find(|link| link.height == at) {
        Some(link) if own_at(at) == Some(link.id) => ProbeVerdict::Above,
        Some(_) => ProbeVerdict::Unreachable { floor: at },
        None => ProbeVerdict::NotLinked,
    }
}

/// The line of a probe from the local finalized height `floor` to the checkpoint at `height`.
pub fn probing(height: u32, floor: u32) -> String {
    format!(
        "checkpoint: the release checkpoint's block at height {height} does not extend the tip; probing the chain from the floor {floor}"
    )
}
