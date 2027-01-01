//! What a node reads of the network to judge blocks: the milestones, and the contexts a block is
//! judged and applied in.
//!
//! The contexts carry the chain's signing scope (the chain id and the genesis hash above height
//! 1, the ceremony id inside the genesis block) and the cross-check policy of the signature
//! verifier. They are built by whoever starts the node, from `network.json` and the pinned
//! genesis; this crate only asks for them.

use heartwood_crypto::{Milestones, Params};
use heartwood_state::ApplyContext;

/// The rules of one network, as the start and the processor read them.
pub trait ChainRules {
    /// Explicit network selection. A store, a role or a peer cannot turn this on.
    fn sealing_height(&self) -> Option<u32> {
        heartwood_crypto::managers::config::SEALING_HEIGHT
    }

    /// Ordered, locally authenticated successors for this history. A peer cannot
    /// supply any of these points. Each still needs a matching finalized replay.
    fn history_refresh(&self) -> &[crate::sealing::Refresh] {
        &[]
    }

    /// Capacity and available bytes on the chain volume. An unknown result defers
    /// optional work. Only a configured store ever asks.
    fn history_volume(&self, _path: &std::path::Path) -> Option<(u64, u64)> {
        None
    }

    /// The network's milestones.
    fn milestones(&self) -> &Milestones;

    /// The context of the genesis block: height 1, the milestone at height 1, and the ceremony
    /// id as the signing context.
    fn genesis_context(&self) -> ApplyContext<'_>;

    /// The context of the block at `height` above 1: the milestone at that height and the
    /// genesis hash as the signing context.
    fn block_context(&self, height: u32) -> ApplyContext<'_>;

    /// The context of the block at `height` under the milestone values `params`, for a caller that
    /// knows which entry is in force (a chain by slot, where the entry that takes effect at a
    /// height depends on the slots that were missed and not on the height alone).
    fn block_context_in<'a>(&'a self, height: u32, params: &'a Params) -> ApplyContext<'a> {
        ApplyContext {
            params,
            ..self.block_context(height)
        }
    }
}
