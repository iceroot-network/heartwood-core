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
            Ok(blocks) => {
                let last = self.monitor.page_stopped_early(&blocks, limit);
                let blocks = blocks.into_iter().map(peer_block).collect();
                if last {
                    Page::Last(blocks)
                } else {
                    Page::Blocks(blocks)
                }
            }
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

/// Verify history from a peer into an isolated state. The caller supplies the upper
/// bound and the expected tip independently. No file or live view is replaced.
/// Keep only the producer and id for each applied height, plus a single bounded page.
/// The pinned genesis is always local, and the stream starts at its first child.
pub async fn stage_history<T, S, R>(
    client: &heartwood_p2p::Communicator<T, S, R>,
    peer: &heartwood_p2p::SharedPeer,
    files: &heartwood_kernel::config::crypto::CryptoFiles,
    expected: heartwood_p2p_wire::codecs::history::Point,
) -> Result<heartwood_blockchain::sealing::Stage, String>
where
    T: heartwood_p2p::seams::PeerTransport + 'static,
    S: heartwood_p2p::seams::StateCheck + 'static,
    R: PeerRules + 'static,
{
    use heartwood_blockchain::processor::finality_rules::ChainBlock as Producer;
    use heartwood_blockchain::sealing::Stage;
    use heartwood_p2p_wire::codecs::history;
    let activation =
        heartwood_crypto::managers::config::SEALING_HEIGHT.ok_or("history disabled")?;
    let (pin, genesis) = super::network::pinned_genesis(files)?;
    let rules = super::network::NetworkRules::new(files, &pin);
    let preset = history::preset(&files.milestones, activation);
    let mut stage = Stage::new(&rules, &pin, &genesis)?;
    let mut blocks = vec![Producer {
        id: pin.genesis_hash,
        producer: [0; 32],
    }];
    // A page can be shorter than the distance to the cursor. Remember each
    // distinct boundary until its id can be checked against replayed ancestry.
    let mut boundaries = std::collections::BTreeMap::new();
    let mut first_finalized = None;
    let mut through = 0;
    while stage.state().height() < expected.0 {
        let tip = stage.state().tip();
        let parent = (tip.height, *tip.id.as_bytes());
        let count = expected.0.saturating_sub(parent.0).min(400);
        let page = client
            .history_page(peer, parent, count)
            .await
            .ok_or_else(|| format!("history unavailable after height {}", parent.0))?;
        if page.preset != preset
            || page.tip.0 < expected.0
            || (first_finalized.is_none() && page.tip != expected)
        {
            return Err("history settings or endpoint mismatch".into());
        }
        let finalized = *first_finalized.get_or_insert(page.finalized);
        let (line, id) = page.cursor;
        if boundaries
            .last_key_value()
            .is_some_and(|(&h, &hash)| h > line || (h == line && hash != id))
            || line
                > finalized
                    .0
                    .saturating_sub(heartwood_database::sealing::MARGIN)
            || page.finalized.0 < finalized.0
            || (page.finalized.0 == finalized.0 && page.finalized != finalized)
            || (page.tip.0 == expected.0 && (page.tip != expected || page.finalized != finalized))
        {
            return Err("history endpoints changed, retry".into());
        }
        boundaries.insert(line, id);
        let sealed = parent.0 < line;
        // The peer may seal rows already independently verified in full.
        // A gap between two sealed segments needs a fresh contiguous pass.
        if sealed && parent.0 > through.max(1) {
            return Err(format!(
                "history line overtook the full tail at {}, retry",
                parent.0
            ));
        }
        for bytes in page.blocks {
            let lookup = |at: u32| -> Result<_, String> {
                let index = usize::try_from(at).map_err(|_| "history index")?;
                Ok(index.checked_sub(1).and_then(|i| blocks.get(i)).copied())
            };
            stage.push(&rules, &bytes, sealed, &lookup)?;
            let header = heartwood_crypto::blocks::decode_block_head(&bytes, |v, _| v == 1, true)
                .map_err(|err| err.to_string())?;
            blocks
                .try_reserve(1)
                .map_err(|_| "history memory exhausted")?;
            blocks.push(Producer {
                id: *header.id.as_bytes(),
                producer: header.header.producer,
            });
            if sealed {
                through = header.header.height;
            }
        }
        tokio::task::yield_now().await;
    }
    let finalized = first_finalized.ok_or("empty history")?;
    let id = |height: u32| {
        if height == 0 {
            return Some(pin.ceremony_id);
        }
        let index = usize::try_from(height).ok()?.checked_sub(1)?;
        blocks.get(index).map(|record| record.id)
    };
    if id(expected.0) != Some(expected.1)
        || boundaries.into_iter().any(|(h, hash)| id(h) != Some(hash))
        || id(finalized.0) != Some(finalized.1)
        || stage.state().finalized_height().unwrap_or_default() != finalized.0
        || (through > 1 && finalized.0 < activation)
    {
        return Err("history proof or endpoint mismatch".into());
    }
    stage.verify(through)?;
    Ok(stage)
}
