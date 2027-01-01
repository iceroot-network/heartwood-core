//! The probe toward the release checkpoint (`docs/finality.md` section 14.1). A download that
//! does not follow the node's tip, from a tip one below the checkpoint's height, whose first
//! block is the checkpoint's block (its header's id is the checkpoint's id), shows a chain that
//! reaches the checkpoint on another parent. The follower then asks the peer that served that
//! block for the blocks after the local finalized height less one, over the same page fetch as a
//! branch, page by page up to the checkpoint's height, and keeps of each block only its height,
//! the id of its header and its parent's id ([`ProbeLink`]). The node judges them
//! ([`crate::NodeHandle::checkpoint_probe`]): only blocks that link by their hashes to the
//! checkpoint's block count, so a peer cannot make the node stop without the release's own
//! blocks. One probe is asked of each peer for each local finalized height, of at most
//! `PROBED_PEERS` peers.

use heartwood_kernel::warning;

use super::{Follower, FollowerError, Handoff, Link, Network, Page, PeerBlock};
use crate::checkpoint::{self, ProbeLink};
use crate::errors::NodeError;

/// The peers asked for a probe at one local finalized height, at most.
pub(super) const PROBED_PEERS: usize = 64;

impl<N: Network, H: Handoff> Follower<N, H> {
    /// The probe for the download `blocks`, which does not follow `from`, when they show the
    /// checkpoint's block on another parent (see the module's description).
    pub(super) async fn probe_checkpoint(
        &mut self,
        from: Link,
        blocks: &[PeerBlock],
    ) -> Result<(), FollowerError> {
        let (Some(release), Some(first)) = (self.p.node.checkpoint(), blocks.first()) else {
            return Ok(());
        };
        let shown = ProbeLink::of(&first.bytes).filter(|link| {
            (link.height, link.id) == (release.height, release.block_id)
                && link.height == from.height.saturating_add(1)
                && link.previous != from.id
        });
        let floor = self.p.node.floor();
        if shown.is_none() || floor < 2 {
            return Ok(());
        }
        if self.probed.0 != floor {
            self.probed = (floor, Vec::new());
        }
        let asked = &mut self.probed.1;
        if asked.contains(&first.ip) || asked.len() >= PROBED_PEERS {
            return Ok(());
        }
        asked.push(first.ip);
        if self.probe_told != Some(floor) {
            self.probe_told = Some(floor);
            warning!("{}", checkpoint::probing(release.height, floor));
        }
        let mut links: Vec<ProbeLink> = Vec::new();
        let mut after = floor.saturating_sub(1);
        while after < release.height && !self.stopped() {
            let limit = (self.p.options.chunk_blocks).min(release.height.saturating_sub(after));
            let page = match self.p.network.fetch_page(first.ip, after, limit).await {
                Page::Blocks(page) | Page::Last(page) => page,
                Page::Wait(wait) => {
                    self.pause(wait).await;
                    continue;
                }
                Page::Unavailable => return Ok(()),
            };
            let before = links.len();
            for block in &page {
                let Some(link) = ProbeLink::of(&block.bytes) else {
                    return Ok(());
                };
                let linked = links.last().is_none_or(|last| link.previous == last.id);
                if link.height != after.saturating_add(1) || !linked {
                    return Ok(());
                }
                links.push(link);
                after = link.height;
                if after >= release.height {
                    break;
                }
            }
            if links.len() == before {
                return Ok(());
            }
        }
        match self.p.node.checkpoint_probe(links).await {
            Err(NodeError::Stopped(_)) => Err(FollowerError::NodeStopped),
            Ok(_) | Err(_) => Ok(()),
        }
    }
}
