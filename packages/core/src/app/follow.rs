//! The follower's two seams, made over what the relay has: the peer-to-peer side over the network
//! monitor ([`MonitorNetwork`]) and the hand-over to the node thread that notes where each block
//! came from ([`NodeHandoff`]).
//!
//! The follower ([`heartwood_blockchain::follower`]) has no edge to the peer-to-peer layer. It
//! asks a [`Network`] to boot, to refresh the peers, to download blocks after a height, to say the
//! height the peers claim, to name the tips the verified peers claim and fetch a page of a peer's
//! branch, and to broadcast a block, and it gives each downloaded block to a [`Handoff`]. This
//! module is what the relay passes it.
//!
//! A relay with no seeds on a development network, or told to start a new network, starts alone
//! with a warning and asks for its seeds again every second while it has fewer peers than the
//! minimum: its peers can find it, and a chain with one node (a network's first relay) must be
//! able to start. On any other network an empty seed list is a mistake and ends the follower with
//! the error, as does a seed list that cannot be read at all. PROVISIONAL: a policy of the node.

use std::net::IpAddr;
use std::sync::{Arc, PoisonError};

use heartwood_blockchain::follower::{
    BootError, FollowerHandle, Handoff, HandoffError, Network, Page, PeerBlock, Refresh, Request,
};
use heartwood_blockchain::fork_choice::TipClaim;
use heartwood_database::StoredBlock;
use heartwood_kernel::ChainLink;
use heartwood_p2p::chain::{ChainBlock, TransactionId};
use heartwood_p2p::download::DownloadedBlock;
use heartwood_p2p::errors::SeedError;
use heartwood_p2p::monitor::{CleanseOptions, NetworkMonitor, PageRefused};
use heartwood_p2p::seams::{PeerAcceptor, PeerClient, PeerRules};

use super::chain::block_bytes;
use super::faults::Refetch;
use super::services::{BlockSources, Links, copy_of};

/// The follower's peer-to-peer side: the relay's network monitor.
pub struct MonitorNetwork<C, A, R> {
    /// The monitor.
    pub monitor: Arc<NetworkMonitor<C, A, R>>,
    /// Whether the relay may start with no seed: a development network, or a new network.
    pub may_start_alone: bool,
}

impl<C, A, R> Network for MonitorNetwork<C, A, R>
where
    C: PeerClient + 'static,
    A: PeerAcceptor + 'static,
    R: PeerRules + 'static,
{
    async fn boot(&self) -> Result<(), BootError> {
        match self.monitor.boot().await {
            Ok(()) => Ok(()),
            Err(SeedError::NoSeeds) if self.may_start_alone => {
                heartwood_kernel::warning!(
                    "No seeds are configured: the relay starts alone and waits for peers to find it"
                );
                Ok(())
            }
            Err(error) => Err(BootError(error.to_string())),
        }
    }

    async fn refresh(&self, what: Refresh) {
        match what {
            // The follower's re-seed keeps held seeds (the reference forgets them): boot and the
            // monitor's 60 s refresh keep the forget, which would empty the peer table under the
            // polls that read it. With no seed there is nothing to accept; the start said so.
            Refresh::Reseed => self.monitor.accept_missing_seeds().await,
            Refresh::Discover => {
                if self.monitor.discover_peers(false, true, true).await {
                    self.monitor.cleanse_peers(CleanseOptions::default()).await;
                }
            }
            Refresh::AfterFork => self.monitor.refresh_peers_after_fork().await,
            Refresh::Reverify => {
                let forced = CleanseOptions {
                    force_ping: true,
                    ..CleanseOptions::default()
                };
                self.monitor.cleanse_peers(forced).await;
            }
        }
    }

    async fn download(&self, from: u32, request: Request) -> Vec<PeerBlock> {
        let downloaded = self
            .monitor
            .download_blocks_from_height(
                from,
                request.parallel,
                request.quiet,
                request.timeout,
                request.skip_throttled,
            )
            .await;
        downloaded.into_iter().map(peer_block).collect()
    }

    fn network_height(&self) -> u32 {
        self.monitor.network_height()
    }

    fn has_minimum_peers(&self) -> bool {
        self.monitor.has_minimum_peers(true)
    }

    fn claims(&self) -> Vec<TipClaim> {
        let claims = self.monitor.tip_claims();
        (claims.into_iter())
            .map(|claim| TipClaim {
                peer: claim.ip,
                id: claim.id,
                height: claim.header.height,
                max_height_prevoted: claim.header.max_height_prevoted,
                timestamp: claim.header.timestamp,
                common: claim.common,
                received_at: claim.received_ms,
            })
            .collect()
    }

    async fn fetch_page(&self, peer: IpAddr, after: u32, limit: u32) -> Page {
        match self.monitor.fetch_page(peer, after, limit).await {
            Ok(blocks) => Page::Blocks(blocks.into_iter().map(peer_block).collect()),
            Err(PageRefused::Wait(wait)) => Page::Wait(wait),
            Err(PageRefused::Unavailable(why)) => {
                heartwood_kernel::debug!("No page of the branch of {peer} after {after}: {why}");
                Page::Unavailable
            }
        }
    }

    async fn broadcast(&self, block: Arc<StoredBlock>) {
        let decoded = block_bytes(&block)
            .map_err(|error| error.to_string())
            .and_then(|bytes| ChainBlock::decode(&bytes).map_err(|error| error.to_string()));
        match decoded {
            Ok(block) => self.monitor.broadcast_block(&block).await,
            Err(error) => {
                heartwood_kernel::warning!("A block could not be broadcast: {error}");
            }
        }
    }

    fn synced(&self) {
        self.monitor.synced();
    }

    async fn unconfirmed(&self, exclude: &[[u8; 32]]) -> Vec<Vec<u8>> {
        let exclude: Vec<TransactionId> = exclude.iter().copied().map(TransactionId).collect();
        self.monitor.download_transactions(&exclude).await
    }

    async fn unconfirmed_from(&self, exclude: &[[u8; 32]]) -> Vec<(Option<IpAddr>, Vec<u8>)> {
        let exclude: Vec<TransactionId> = exclude.iter().copied().map(TransactionId).collect();
        let served = self.monitor.download_transactions_from(&exclude).await;
        served
            .into_iter()
            .map(|(ip, bytes)| (Some(ip), bytes))
            .collect()
    }

    fn refused_transaction(&self, ip: IpAddr) {
        self.monitor.refused_transaction(ip);
    }

    fn conflicting(&self, ip: IpAddr, claimed: heartwood_crypto::blocks::BlockId) {
        // The claim rests on the peer's last full verification: the monitor verifies the peer
        // again, and only that verification sanctions it.
        let _ = self.monitor.claim_conflicts(ip, claimed);
    }

    fn bad_object(&self, ip: IpAddr) {
        self.monitor.refused_candidate_object(ip);
    }

    fn bad_branch(&self, ip: IpAddr) {
        self.monitor.refused_candidate_branch(ip);
    }

    fn release_transactions(&self, bytes: &[Vec<u8>], keep: std::time::Duration) {
        let seconds = i64::try_from(keep.as_secs()).unwrap_or(i64::MAX);
        self.monitor.release_transactions(bytes, seconds);
    }
}

/// A block a peer served, as the follower takes it.
fn peer_block(served: DownloadedBlock) -> PeerBlock {
    PeerBlock {
        id: served.block.id,
        previous: heartwood_crypto::blocks::BlockId::from_bytes(served.block.header.previous_block),
        height: served.block.header.height,
        timestamp: served.block.header.timestamp,
        bytes: served.block.bytes,
        ip: served.ip,
    }
}

/// Where the follower's blocks go: the node thread's queue, after the block's source is noted (so
/// that a refusal of it can be held against the peer that served that copy) and the block is
/// recorded as the last one downloaded (the next block a peer posts must chain to it).
pub struct NodeHandoff {
    /// The node thread.
    pub node: heartwood_blockchain::NodeHandle,
    /// Where blocks came from.
    pub sources: Arc<BlockSources>,
    /// The record of the last block handed over.
    pub links: Arc<Links>,
}

impl Handoff for NodeHandoff {
    fn push(&self, block: &PeerBlock) -> Result<(), HandoffError> {
        self.sources
            .note(*block.id.as_bytes(), copy_of(&block.bytes), block.ip);
        let link = ChainLink {
            id: *block.id.as_bytes(),
            previous_block: *block.previous.as_bytes(),
            height: block.height,
            timestamp: block.timestamp,
        };
        let queued = self.node.push(block);
        if queued.is_ok() {
            *(self.links.downloaded)
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(link);
        }
        queued
    }

    fn forget(&self) {
        *(self.links.downloaded)
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }
}

impl Refetch for FollowerHandle {
    fn refetch(&self) {
        FollowerHandle::refetch(self);
    }
}
