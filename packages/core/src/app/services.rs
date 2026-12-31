//! The node as the peer-to-peer server reads it and asks it for work: [`NodeServices`] over the
//! node's view, the node thread's calls and the store ([`RelayServices`]), and [`PeerSide`] over
//! the network monitor, its repository and its acceptance ([`MonitorSide`]).
//!
//! The node thread is asked through [`NodeCalls`], which [`heartwood_blockchain::NodeHandle`]
//! implements by forwarding; the tests answer it with a fake. A block handed to the node is
//! remembered with the address it came from ([`BlockSources`]), so that when the node refuses it
//! for a fault no honest peer makes, the peer that served it is the one held to it
//! ([`super::faults::BlockFaults`] reports to [`NetworkMonitor::refused_block`]); a refusal that
//! says nothing of the sender (a slot not yet started, a verifier that could not judge, a node
//! that stops) blames nobody, and a body that does not match its header blames nobody until a
//! body that does has been applied.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use futures_util::future::BoxFuture;
use heartwood_blockchain::follower::DriverStatus;
use heartwood_blockchain::{NodeError, NodeHandle};
use heartwood_crypto::blocks::{BlockHeader, BlockId};
use heartwood_kernel::bus::EventBus;
use heartwood_kernel::{ChainLink, Clock, Event, RoundInfo, calculate_round};
use heartwood_p2p::chain::{ChainBlock, TransactionId};
use heartwood_p2p::errors::LookupError;
use heartwood_p2p::monitor::CleanseOptions;
use heartwood_p2p::node_services::{
    Collation, ForgerEvent, NodeUnavailable, PostedTransactions, QueueState,
};
use heartwood_p2p::scoring::{self, Source, Violation};
use heartwood_p2p::seams::{PeerAcceptor, PeerClient, PeerRules, VerifiedKeys};
use heartwood_p2p::server::seams::SessionId;
use heartwood_p2p::view::{BlockLookup, BlockPing, BlockRef};
use heartwood_p2p::{
    AcceptOptions, ChainView, NetworkMonitor, NodeServices, Peer, PeerRepository, PeerSide,
    SharedPeer,
};
use heartwood_p2p_wire::codecs::blocks::ListedBlock;
use heartwood_p2p_wire::internal::CurrentRound;
use heartwood_p2p_wire::internal::finality_view::FinalityView;
use heartwood_p2p_wire::replies::PeerAddress;
use heartwood_pool::{BatchResult, Entry, Source as PoolSource};
use heartwood_primitives::{Address, AnyPublicKey};
use tokio::runtime::Handle;
use tokio::sync::{Notify, watch};

use super::announce::Announcements;
use super::chain::{NodeView, block_bytes};
use super::rounds;

/// The block sources remembered, at most; the oldest goes first. More than the node's queue holds
/// (1,000 blocks) and its held blocks (64), so that a source is not forgotten before the node has
/// judged the block.
pub const SOURCES_CAPACITY: usize = 2_048;

/// The posted blocks one address may have on record at once, as many as the node holds back (64);
/// a new post of an address that has them all replaces its oldest, so that one address cannot push
/// the sources of other peers' blocks out of the table.
pub const POSTED_PER_ADDRESS: usize = 64;

/// What the services ask of the node thread.
pub trait NodeCalls: Send + Sync {
    /// Hand the node the block `bytes`, from its forger or from the peer at `ip`.
    fn handle_incoming_block(
        &self,
        bytes: Vec<u8>,
        from_forger: bool,
        ip: Option<IpAddr>,
    ) -> Result<(), NodeError>;

    /// Admit `entries` to the pool on the node thread.
    fn post_transactions(
        &self,
        entries: Vec<Entry>,
    ) -> BoxFuture<'_, Result<BatchResult, NodeError>>;

    /// [`NodeCalls::post_transactions`] for entries that came from `source`: the pool bounds the
    /// checks it runs to refuse a peer's entries for each peer. A node that does not tell sources
    /// apart (a double) admits them as its own.
    fn post_transactions_as(
        &self,
        _source: PoolSource,
        entries: Vec<Entry>,
    ) -> BoxFuture<'_, Result<BatchResult, NodeError>> {
        self.post_transactions(entries)
    }

    /// The pool's transactions for a block candidate at the tip plus one, without those of
    /// `exclude`: validated for a forger when `validate`, within the limits of a block either
    /// way.
    fn collate(
        &self,
        validate: bool,
        exclude: Vec<[u8; 32]>,
    ) -> BoxFuture<'_, Result<Vec<Vec<u8>>, NodeError>>;

    /// The height of the persisted finality anchor the node's chain is still below: until it
    /// applies the anchored block again the node does not forge. None by default.
    fn below_anchor(&self) -> Option<u32> {
        None
    }
}

impl NodeCalls for NodeHandle {
    fn handle_incoming_block(
        &self,
        bytes: Vec<u8>,
        from_forger: bool,
        _ip: Option<IpAddr>,
    ) -> Result<(), NodeError> {
        let block = heartwood_blockchain::IncomingBlock { bytes };
        NodeHandle::handle_incoming_block(self, block, from_forger)
    }

    fn post_transactions(
        &self,
        entries: Vec<Entry>,
    ) -> BoxFuture<'_, Result<BatchResult, NodeError>> {
        Box::pin(NodeHandle::post_transactions(self, entries))
    }

    fn post_transactions_as(
        &self,
        source: PoolSource,
        entries: Vec<Entry>,
    ) -> BoxFuture<'_, Result<BatchResult, NodeError>> {
        Box::pin(NodeHandle::post_transactions_from(self, source, entries))
    }

    fn collate(
        &self,
        validate: bool,
        exclude: Vec<[u8; 32]>,
    ) -> BoxFuture<'_, Result<Vec<Vec<u8>>, NodeError>> {
        Box::pin(NodeHandle::collate(self, validate, exclude))
    }

    fn below_anchor(&self) -> Option<u32> {
        NodeHandle::below_anchor(self)
    }
}

/// The monitor and the node's start, linked in once made: what the server reads of the node's
/// boot and first sync, the wake-up the forger asks for, and the last block ping.
#[derive(Default)]
pub struct Links {
    /// Whether the blockchain has booted (the follower's boot, when there is a follower).
    pub booted: AtomicBool,
    /// What the follower publishes of itself, once it exists.
    pub follower: OnceLock<watch::Receiver<DriverStatus>>,
    /// The last block the follower handed to the node, until the node's tip passes it, the node
    /// refuses it or the follower forgets it.
    pub downloaded: Mutex<Option<ChainLink>>,
    /// Whether the node has applied a block that a peer served or posted (the node's own
    /// forger's blocks are not one).
    pub outside_applied: AtomicBool,
    /// When the node first reported itself synced, on the node's monotonic clock.
    pub first_synced: OnceLock<i64>,
    /// The blockchain's wake-up: the forger asks for it, the node thread waits on it.
    pub wakeup: Notify,
    /// The last block the node was told of, and how often.
    pub pings: PingBoard,
}

/// The last block ping: the block, how often the node has been told of it, and when. A block
/// the node receives is the new last ping; telling the node of it again counts.
#[derive(Debug, Default)]
pub struct PingBoard {
    last: Mutex<Option<(BlockPing, Option<[u8; 32]>)>>,
}

impl PingBoard {
    /// The last ping.
    pub fn get(&self) -> Option<BlockPing> {
        let last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        last.as_ref().map(|(ping, _)| ping.clone())
    }

    /// The node received the block `id` at `height` (the copy whose digest is `copy`): it is the
    /// last ping now, first heard of at `now_ms`.
    pub fn received(
        &self,
        id: BlockId,
        height: u32,
        copy: Option<[u8; 32]>,
        from_forger: bool,
        now_ms: i64,
    ) {
        let ping = BlockPing {
            id,
            height,
            first_ms: now_ms,
            last_ms: now_ms,
            from_forger,
        };
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some((ping, copy));
    }

    /// Another receipt of the block `id` at `height`, when it is the last ping (and, when `copy`
    /// is given, the same copy of it); whether it was.
    pub fn ping(&self, id: &BlockId, height: u32, copy: Option<[u8; 32]>, now_ms: i64) -> bool {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        match last.as_mut() {
            Some((ping, held)) if ping.id == *id && ping.height == height => {
                if copy.is_some() && *held != copy {
                    return false;
                }
                ping.last_ms = now_ms;
                true
            }
            _ => false,
        }
    }
}

/// A block id, the copy of it that was received, and the address it came from.
type Noted = ([u8; 32], [u8; 32], IpAddr, Origin);

/// How the node was handed a block: by a download the node's own follower made, or by a peer that
/// posted it (postBlock). A posted block that the node refuses with a code that needs no local
/// state (`posted_codes`) is held against the sender at once; one refused for a fault that depends
/// on the node's view, and a downloaded one, only score the peer that served it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Served to the follower in answer to its getBlocks.
    Download,
    /// Posted to the node by the peer at the entry's address; `node_id` is the id of the key its
    /// handshake verified, if it verified one, and `session` the socket the block came on.
    Posted {
        /// The verified node id of the sender.
        node_id: Option<[u8; 32]>,
        /// The socket the block was posted on.
        session: SessionId,
    },
}

/// When a block that the node was too busy to take was last logged (milliseconds, Unix).
static LAST_BUSY_WARNING_MS: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// How often a refusal to hand a block over is logged: a flood of blocks is one line in ten
/// seconds, whatever the refusal.
const BUSY_WARNING_EVERY_MS: i64 = 10_000;

/// Log that a block could not be handed to the node, at most once in [`BUSY_WARNING_EVERY_MS`].
fn warn_not_handed(error: &NodeError, now_ms: i64) {
    if warning_due(&LAST_BUSY_WARNING_MS, now_ms) {
        heartwood_kernel::warning!("A block could not be handed to the node: {error}");
    }
}

/// Whether a warning last given at `last` is due again at `now_ms`: it is, once in
/// [`BUSY_WARNING_EVERY_MS`], and the caller that finds it due takes the turn.
fn warning_due(last: &std::sync::atomic::AtomicI64, now_ms: i64) -> bool {
    let before = last.load(std::sync::atomic::Ordering::Relaxed);
    now_ms.saturating_sub(before) >= BUSY_WARNING_EVERY_MS
        && last
            .compare_exchange(
                before,
                now_ms,
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
            )
            .is_ok()
}

/// The identity of one received copy of a block: the SHA-256 of its whole bytes. The block id
/// covers the header only, so two copies of one id can differ in the body.
pub fn copy_of(bytes: &[u8]) -> [u8; 32] {
    heartwood_primitives::hash::sha256(bytes)
}

/// Where the blocks the node was handed came from, by block id and copy: a refusal blames the
/// peer that served the copy that was refused, not the peer that served another copy of the same
/// id.
#[derive(Debug, Default)]
pub struct BlockSources {
    sources: Mutex<VecDeque<Noted>>,
}

impl BlockSources {
    /// Remember that the copy `copy` (see [`copy_of`]) of the block `id` came from `ip`.
    pub fn note(&self, id: [u8; 32], copy: [u8; 32], ip: IpAddr) {
        self.note_from(id, copy, ip, Origin::Download);
    }

    /// Remember that the copy `copy` of the block `id` was posted to the node by `ip` (whose
    /// verified node id, if any, is `node_id`) on the socket `session`.
    ///
    /// The entry is kept on trial: it pushes no other address's entry out ([`BlockSources::settle`]
    /// does that once the node has taken the block) and an address that has [`POSTED_PER_ADDRESS`]
    /// of them loses its own oldest. A hand-over the node refuses takes it back
    /// ([`BlockSources::release`]).
    pub fn note_posted(
        &self,
        id: [u8; 32],
        copy: [u8; 32],
        ip: IpAddr,
        node_id: Option<[u8; 32]>,
        session: SessionId,
    ) {
        let mut sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        sources.retain(|(held, held_copy, ..)| !(*held == id && *held_copy == copy));
        let posted_by_ip =
            |entry: &Noted| entry.2 == ip && matches!(entry.3, Origin::Posted { .. });
        if sources.iter().filter(|entry| posted_by_ip(entry)).count() >= POSTED_PER_ADDRESS
            && let Some(oldest) = sources.iter().position(posted_by_ip)
        {
            sources.remove(oldest);
        }
        sources.push_back((id, copy, ip, Origin::Posted { node_id, session }));
    }

    /// Take back the entry of the copy `copy` of the block `id`, which the node did not take.
    pub fn release(&self, id: &[u8; 32], copy: &[u8; 32]) {
        let mut sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        sources.retain(|(held, held_copy, ..)| !(held == id && held_copy == copy));
    }

    /// The node took a block that was noted with [`BlockSources::note_posted`]: the oldest entries
    /// go while the table is over [`SOURCES_CAPACITY`].
    pub fn settle(&self) {
        let mut sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        while sources.len() > SOURCES_CAPACITY {
            sources.pop_front();
        }
    }

    fn note_from(&self, id: [u8; 32], copy: [u8; 32], ip: IpAddr, origin: Origin) {
        let mut sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        sources.retain(|(held, held_copy, ..)| !(*held == id && *held_copy == copy));
        if sources.len() >= SOURCES_CAPACITY {
            sources.pop_front();
        }
        sources.push_back((id, copy, ip, origin));
    }

    /// Whether some copy of the block `id` has a source on record: the node was handed it and has
    /// not refused that copy.
    pub fn holds(&self, id: &[u8; 32]) -> bool {
        let sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        sources.iter().any(|(held, ..)| held == id)
    }

    /// Who the copy `copy` came from, whatever the block's id, without forgetting it.
    pub fn peek_copy(&self, copy: &[u8; 32]) -> Option<IpAddr> {
        let sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        sources
            .iter()
            .find(|(_, held, ..)| held == copy)
            .map(|(_, _, ip, _)| *ip)
    }

    /// Who the copy `copy` came from, whatever the block's id, once: the source is forgotten as
    /// it is read.
    #[cfg(test)]
    pub fn take_copy(&self, copy: &[u8; 32]) -> Option<IpAddr> {
        self.take_copy_origin(copy).map(|(ip, _)| ip)
    }

    /// Who the copy came from, with how the node was handed the copy.
    pub fn take_copy_origin(&self, copy: &[u8; 32]) -> Option<(IpAddr, Origin)> {
        let mut sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        let at = sources.iter().position(|(_, held, ..)| held == copy)?;
        sources.remove(at).map(|(_, _, ip, origin)| (ip, origin))
    }

    /// Who the copy `copy` of the block `id` came from, once: the source is forgotten as it is
    /// read.
    #[cfg(test)]
    pub fn take(&self, id: &[u8; 32], copy: &[u8; 32]) -> Option<IpAddr> {
        let mut sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        let at = sources
            .iter()
            .position(|(held, held_copy, ..)| held == id && held_copy == copy)?;
        sources.remove(at).map(|(_, _, ip, _)| ip)
    }
}

/// The peer events the client reports, put on the node's event bus.
pub struct BusEvents(pub EventBus);

impl heartwood_p2p::PeerEvents for BusEvents {
    fn emit(&self, event: Event) {
        self.0.emit(event);
    }
}

/// The node's services for the server.
pub struct RelayServices {
    /// The node thread.
    pub node: Arc<dyn NodeCalls>,
    /// The node as the client reads it.
    pub view: Arc<NodeView>,
    /// The boot, the first sync, the wake-up and the block ping.
    pub links: Arc<Links>,
    /// Where the blocks handed to the node came from.
    pub sources: Arc<BlockSources>,
    /// The machine's `newBlock` state and the queue's running state, kept current.
    pub queue: watch::Receiver<QueueState>,
    /// The node's event bus, where the forger's events go.
    pub bus: EventBus,
    /// The wall clock.
    pub clock: Arc<dyn Clock>,
    /// The transactions the pool accepted, to be offered to the peers.
    pub announce: Arc<Announcements>,
    /// The activations seated validators announce that the node's software does not know, and
    /// the hold they make.
    pub activations: Arc<heartwood_p2p::activation_record::ActivationRecord>,
}

/// The slot whose unplanned round the relay last named in its log.
static UNPLANNED_LOGGED: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(-1);

/// Where no round is planned for a block in `slot` because a due recovery record is not applicable
/// on the node's chain (`docs/finality.md` section 14.2), say so once for the slot, with the record
/// and the reason: the relay answers its forgers no round there.
fn log_unplanned(
    committed: &heartwood_blockchain::Committed,
    milestones: &heartwood_crypto::Milestones,
    slot: i64,
) {
    let Some((record, why)) = committed.unplanned_in_slot(milestones, slot) else {
        return;
    };
    if UNPLANNED_LOGGED.swap(slot, std::sync::atomic::Ordering::Relaxed) != slot {
        heartwood_kernel::warning!(
            "No round is planned for slot {}: the recovery record for round {} (set {}) is not applicable: {}",
            slot,
            record.round,
            record.set_id,
            why.reason()
        );
    }
}

fn unavailable<T>(result: Result<T, NodeError>) -> Result<T, NodeUnavailable> {
    result.map_err(|_| NodeUnavailable)
}

impl RelayServices {
    fn published(&self) -> Arc<super::chain::Published> {
        self.view.published()
    }

    /// Offer `transactions` to the pool; what it accepts is queued for the peers other than
    /// `from`, the one that posted them (none: no peer).
    fn post_batch(
        &self,
        from: Option<IpAddr>,
        transactions: Vec<Vec<u8>>,
    ) -> BoxFuture<'_, Result<PostedTransactions, NodeUnavailable>> {
        Box::pin(async move {
            let entries: Vec<Entry> = transactions
                .into_iter()
                .map(|bytes| Entry { bytes })
                .collect();
            // A peer's posts are the pool's per peer; the node's own API and CLI are its own.
            let source = from.map_or(PoolSource::Local, PoolSource::Peer);
            let result = unavailable(
                self.node
                    .post_transactions_as(source, entries.clone())
                    .await,
            )?;
            self.announce.record(from, &entries, &result);
            let failures = (result.refused.iter())
                .filter(|refused| refused.refusal.attributable)
                .map(|refused| {
                    let id = refused.id.map_or_else(String::new, |id| format!("{id} "));
                    format!("Transaction {id}was refused ({})", refused.refusal.message)
                })
                .collect();
            Ok(PostedTransactions {
                accepted: result.accepted,
                failures,
            })
        })
    }
}

impl NodeServices for RelayServices {
    fn forging_held(&self) -> bool {
        let tip = heartwood_p2p::ChainView::network_tip(self.view.as_ref()).0;
        self.node.below_anchor().is_some() || self.activations.holds_after(tip)
    }

    fn holds_after(&self, tip: u32) -> bool {
        self.activations.holds_after(tip)
    }

    fn is_booted(&self) -> bool {
        self.links.booted.load(Ordering::Acquire)
            || (self.links.follower.get()).is_some_and(|status| status.borrow().booted)
    }

    fn first_synced_ms(&self) -> Option<i64> {
        self.links.first_synced.get().copied()
    }

    fn queue_state(&self) -> watch::Receiver<QueueState> {
        self.queue.clone()
    }

    fn chain(&self) -> Arc<dyn ChainView> {
        self.view.clone()
    }

    fn last_downloaded_block(&self) -> ChainLink {
        let published = self.published();
        if let Some(link) = published.last_downloaded {
            return link;
        }
        // A block handed to the node and not yet applied is the last block a block posted next
        // must chain to; once the tip has passed it, the tip is.
        let tip = published.committed.tip.height;
        let handed = *self
            .links
            .downloaded
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // A block the node has refused or the follower has forgotten is not one the next block
        // chains to: its source is gone from the table.
        if let Some(link) = handed.filter(|link| link.height > tip && self.sources.holds(&link.id))
        {
            return link;
        }
        match published.tip() {
            Some(tip) => ChainLink {
                id: *tip.id.as_bytes(),
                previous_block: tip.header.previous_block,
                height: tip.header.height,
                timestamp: tip.header.timestamp,
            },
            None => ChainLink {
                id: [0; 32],
                previous_block: [0; 32],
                height: 0,
                timestamp: 0,
            },
        }
    }

    fn ping_block(&self, header: &heartwood_crypto::blocks::BlockHeader) -> bool {
        let Ok(unsigned) = heartwood_crypto::blocks::encode_header(header) else {
            return false;
        };
        let id = BlockId::of_header_bytes(&unsigned);
        self.links
            .pings
            .ping(&id, header.height, None, self.clock.now_ms())
    }

    fn ping_block_id(&self, id: &BlockId, height: u32, copy: [u8; 32]) -> bool {
        self.links
            .pings
            .ping(id, height, Some(copy), self.clock.now_ms())
    }

    fn handle_incoming_block(
        &self,
        block: ChainBlock,
        from_forger: bool,
        from: Source,
        session: SessionId,
    ) {
        let (ip, now) = (from.ip, self.clock.now_ms());
        let (id, copy) = (*block.id.as_bytes(), copy_of(&block.bytes));
        let (block_id, height) = (block.id, block.height());
        if !from_forger {
            self.sources
                .note_posted(id, copy, ip, from.node_id, session);
        }
        let source = (!from_forger).then_some(ip);
        match self
            .node
            .handle_incoming_block(block.bytes, from_forger, source)
        {
            Ok(()) => {
                self.sources.settle();
                // The block is the last ping once the node has it, with the digest of the copy it
                // was handed: a post of another copy of the id is another block (the node judges
                // it), and a block the node did not take pings nothing.
                (self.links.pings).received(block_id, height, Some(copy), from_forger, now);
            }
            Err(error) => {
                // A block the node did not take has no source to blame and holds no place.
                if !from_forger {
                    self.sources.release(&id, &copy);
                }
                warn_not_handed(&error, now);
            }
        }
    }

    fn validator_rank(&self, name: &str) -> Option<u32> {
        let (published, milestones) = (self.published(), &self.view.milestones);
        // Without a seat in the state's round, the roster of the slot the clock is in, the one the
        // forger is given: the producer of a block that opens the next round may be seated there.
        let (tip, now) = (published.committed.tip.height, self.clock.now_ms());
        let slot = rounds::slot_number(milestones, &self.view.network, tip, None, now);
        rounds::rank_of_name(&published.committed, milestones, slot, name)
    }

    fn producer_key(&self, header: &BlockHeader) -> Option<AnyPublicKey> {
        let producer = Address::from_bytes(header.producer);
        let (published, milestones) = (self.published(), &self.view.milestones);
        let (chain, height) = (&published.committed, header.height);
        let block_time = milestones.at(height).block_time?;
        let slot = header.timestamp.checked_div(u32::from(block_time))?;
        let round = rounds::round_of_block(chain, milestones, height, slot)?;
        let by_slot = rounds::by_slot(chain, milestones);
        // A round by slot after the tip's is planned from the tip; the others are kept.
        let order = if by_slot && round > chain.round.number() {
            let planned = rounds::roster_round(chain, milestones, i64::from(slot)).ok()?;
            planned.order().to_vec()
        } else {
            let round = RoundInfo {
                round: u64::from(round),
                ..calculate_round(height, milestones.as_ref())
            };
            self.view.round_validators(round).ok()?
        };
        if !order.contains(&producer) {
            return None;
        }
        if by_slot {
            self.view.consensus_key_for_round(&producer, round)
        } else {
            self.view.block_key(&producer, height)
        }
    }

    fn already_forged(&self, height: u32, name: &str) -> Result<bool, LookupError> {
        let milestones = &self.view.milestones;
        rounds::already_forged(&self.published().committed, milestones, height, name)
    }

    fn active_validators_next_round(&self) -> Result<Vec<Address>, LookupError> {
        let published = self.published();
        let (milestones, network) = (&self.view.milestones, &self.view.network);
        // By slot the roster is that of the slot the clock is in; by height the slot is not read.
        let slot = rounds::slot_number(
            milestones,
            network,
            published.committed.tip.height,
            None,
            self.clock.now_ms(),
        );
        rounds::active_validators_next_round(&published.committed, milestones, slot)
    }

    fn finality_view(&self, validators: &[Address]) -> Result<FinalityView, LookupError> {
        let published = self.published();
        let (milestones, network) = (&self.view.milestones, &self.view.network);
        // By slot the round of the block after the tip is that of the slot the clock is in, as for
        // the round answer's roster; by height the slot is not read.
        let tip = published.committed.tip.height;
        let slot = rounds::slot_number(milestones, network, tip, None, self.clock.now_ms());
        let store = self.view.store.as_ref();
        let asked = (milestones.as_ref(), slot);
        super::own_latest::finality_view_in_slot(&published, store, validators, asked)
    }

    fn own_latest(&self, validator: &Address) -> Result<u32, LookupError> {
        super::own_latest::own_latest(&self.published(), self.view.store.as_ref(), validator)
    }

    fn seal_cursor(&self) -> Result<u32, LookupError> {
        self.view.store.seal_cursor()
    }

    fn history_page(&self, from: u32, limit: u32) -> Result<Vec<u8>, LookupError> {
        let unavailable = || LookupError("history unavailable".into());
        let activation =
            heartwood_crypto::managers::config::SEALING_HEIGHT.ok_or_else(unavailable)?;
        let published = self.published();
        let tip = published.committed.tip;
        let finalized = published
            .committed
            .finality
            .ok_or_else(unavailable)?
            .finalized_height;
        let mut page = self.view.store.history_page(
            from,
            limit,
            (tip.height, *tip.id.as_bytes()),
            finalized,
        )?;
        page.preset =
            heartwood_p2p_wire::codecs::history::preset(&self.view.milestones, activation);
        let identity = self.view.chain_identity().ok_or_else(unavailable)?;
        page.encode(&identity).ok_or_else(unavailable)
    }

    fn blocks_for_download(
        &self,
        from: u32,
        limit: u32,
        _headers_only: bool,
    ) -> Result<Vec<ListedBlock>, LookupError> {
        // The block specification's getBlocks has no headers-only form: every block comes whole.
        read_blocks(self.view.store.as_ref(), from, limit)
    }

    fn common_blocks(&self, ids: &[BlockId], asked: usize) -> Result<Vec<BlockRef>, LookupError> {
        let published = self.published();
        let memory: Vec<BlockRef> = (published.last_blocks.iter())
            .filter(|block| ids.contains(&block.id))
            .map(|block| BlockRef::of_header(&block.header, block.id))
            .collect();
        if memory.len() >= asked {
            return Ok(memory);
        }
        self.view.store.blocks_by_ids(ids)
    }

    fn pool_size(&self) -> usize {
        self.published().pool_size
    }

    fn collate(
        &self,
        validate: bool,
        exclude: Vec<TransactionId>,
    ) -> BoxFuture<'_, Result<Collation, NodeUnavailable>> {
        Box::pin(async move {
            let exclude = exclude.into_iter().map(|id| id.0).collect();
            let transactions = unavailable(self.node.collate(validate, exclude).await)?;
            // Whatever the node thread gives, a reply never holds more than a block can.
            let (now, epoch) = (
                self.clock.now_ms(),
                i64::from(self.view.network.epoch_seconds),
            );
            let params =
                (self.published().committed).params_after_tip_at(&self.view.milestones, now, epoch);
            let transactions = within_block_limits(transactions, params);
            Ok(Collation {
                pool_size: self.pool_size(),
                transactions,
            })
        })
    }

    fn post_transactions(
        &self,
        transactions: Vec<Vec<u8>>,
    ) -> BoxFuture<'_, Result<Vec<TransactionId>, NodeUnavailable>> {
        Box::pin(async move {
            let posted = self.post_transactions_charged(transactions).await?;
            Ok(posted.accepted)
        })
    }

    fn post_transactions_charged(
        &self,
        transactions: Vec<Vec<u8>>,
    ) -> BoxFuture<'_, Result<PostedTransactions, NodeUnavailable>> {
        self.post_batch(None, transactions)
    }

    fn post_transactions_from(
        &self,
        from: IpAddr,
        transactions: Vec<Vec<u8>>,
    ) -> BoxFuture<'_, Result<PostedTransactions, NodeUnavailable>> {
        self.post_batch(Some(from), transactions)
    }

    fn current_round(&self, now_ms: i64) -> Result<CurrentRound, LookupError> {
        let published = self.published();
        let tip = published
            .tip()
            .ok_or_else(|| LookupError("the chain has no block yet".into()))?;
        let (milestones, network) = (&self.view.milestones, &self.view.network);
        let answer = rounds::current_round(&published.committed, tip, milestones, network, now_ms);
        if answer.is_err() {
            let slot = rounds::slot_number(milestones, network, tip.height(), None, now_ms);
            log_unplanned(&published.committed, milestones, slot);
        }
        answer
    }

    fn slot_number(&self, timestamp: Option<i64>, now_ms: i64) -> i64 {
        let tip = self.published().committed.tip.height;
        rounds::slot_number(
            &self.view.milestones,
            &self.view.network,
            tip,
            timestamp,
            now_ms,
        )
    }

    fn force_wakeup(&self) {
        self.links.wakeup.notify_one();
    }

    fn forger_event(&self, event: ForgerEvent) {
        self.bus.emit(match event {
            ForgerEvent::Started(_) => Event::ForgerStarted,
            ForgerEvent::Failed(_) => Event::ForgerFailed,
            ForgerEvent::BlockForged(_) => Event::BlockForged,
            ForgerEvent::TransactionForged(_) => Event::TransactionForged,
        });
    }
}

/// Remove `validators` from every peer's attested validators, until each peer's next attestation:
/// the validators on this node, which the analysis of the network state counts as a local peer and
/// not again as a remote one.
pub fn drop_validators(repository: &PeerRepository, validators: &[Address]) {
    for peer in repository.peers() {
        peer.with(|peer| peer.validators.retain(|held| !validators.contains(held)));
    }
}

/// The blocks a getBlocks reply is cut from are read a few at a time and the read stops once it
/// holds this many bytes: the reply is cut at the message limit, and a peer that asks for 400 full
/// blocks must not make the node read gigabytes to send twenty megabytes.
pub const READ_BUDGET: usize = 20 * 1024 * 1024;

/// How many blocks one read of the store takes.
const READ_BATCH: u32 = 8;

/// Up to `limit` stored blocks from height `from` as the bytes a peer is served, in order. Each
/// batch of the store is a chain segment of its own (`Store::blocks`); the batches must join, the
/// first block of one naming the last of the one before, or the chain changed under the read and
/// it is refused.
pub fn read_blocks(
    store: &dyn super::chain::Store,
    from: u32,
    limit: u32,
) -> Result<Vec<ListedBlock>, LookupError> {
    read_blocks_within(store, from, limit, READ_BUDGET)
}

/// [`read_blocks`] stopping once the blocks read hold `budget` bytes.
pub fn read_blocks_within(
    store: &dyn super::chain::Store,
    from: u32,
    limit: u32,
    budget: usize,
) -> Result<Vec<ListedBlock>, LookupError> {
    let mut listed: Vec<ListedBlock> = Vec::new();
    let (mut next, mut left, mut used) = (from, limit, 0_usize);
    let mut last: Option<[u8; 32]> = None;
    while left > 0 && used < budget {
        let take = left.min(READ_BATCH);
        let Some(end) = next.checked_add(take.saturating_sub(1)) else {
            break;
        };
        let batch = store.blocks(next, end)?;
        let (Some(first), Some(tail)) = (batch.first(), batch.last()) else {
            break;
        };
        if last.is_some_and(|id| first.block.previous_block != id) {
            return Err(LookupError(
                "the stored blocks changed while they were read".into(),
            ));
        }
        for stored in &batch {
            let block = block_bytes(stored)?;
            used = used.saturating_add(block.len());
            listed.push(ListedBlock { block });
        }
        last = Some(tail.block.id);
        let read = u32::try_from(batch.len()).unwrap_or(u32::MAX);
        if read < take {
            break;
        }
        left = left.saturating_sub(read);
        next = match next.checked_add(read) {
            Some(next) => next,
            None => break,
        };
    }
    Ok(listed)
}

/// The first of `transactions`, in order, that a block of the milestone `params` can hold: at most
/// `block.maxTransactions` of them and `block.maxPayload` bytes, a transaction that would pass
/// either limit ending the list (the sender's later transactions would arrive without it).
pub fn within_block_limits(
    transactions: Vec<Vec<u8>>,
    params: &heartwood_crypto::Params,
) -> Vec<Vec<u8>> {
    let most = params
        .max_transactions
        .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
    let bytes = params
        .max_payload
        .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
    let mut size = 0_usize;
    let mut kept = Vec::new();
    for transaction in transactions {
        size = size.saturating_add(transaction.len());
        if kept.len() >= most || size > bytes {
            break;
        }
        kept.push(transaction);
    }
    kept
}

/// The node id the last `wss://` handshake with `ip` verified, as bytes; none when it verified
/// none.
pub(super) fn proven_node_id(keys: &dyn VerifiedKeys, ip: IpAddr) -> Option<[u8; 32]> {
    let key = keys.verified_key(ip)?;
    heartwood_p2p::tls::NodeId::from_hex(&key.node_id).map(|id| id.0)
}

/// The network monitor, its repository and its acceptance, as the server's peer side.
pub struct MonitorSide<C, A, R> {
    /// The network monitor.
    pub monitor: Arc<NetworkMonitor<C, A, R>>,
    /// The peers.
    pub repository: Arc<PeerRepository>,
    /// The acceptance of new peers.
    pub acceptor: Arc<A>,
    /// The keys the peers' handshakes verified, which name the peers getPeers lists.
    pub keys: Arc<dyn VerifiedKeys>,
    /// The wall clock.
    pub clock: Arc<dyn Clock>,
    /// The runtime of the acceptances.
    pub runtime: Handle,
}

impl<C, A, R> PeerSide for MonitorSide<C, A, R>
where
    C: PeerClient + 'static,
    A: PeerAcceptor + 'static,
    R: PeerRules + 'static,
{
    fn accept(&self, ip: IpAddr, port: u16) {
        let (acceptor, ip) = (Arc::clone(&self.acceptor), ip.to_string());
        let accepted = async move {
            let options = AcceptOptions::default();
            acceptor
                .validate_and_accept(PeerAddress { ip, port }, options)
                .await;
        };
        self.runtime.spawn(accepted);
    }

    fn is_peer(&self, ip: IpAddr) -> bool {
        self.repository.has(ip)
    }

    fn is_trusted(&self, ip: IpAddr) -> bool {
        let peer = self.repository.get(ip);
        peer.is_some_and(|peer| peer.with(|peer| peer.dialled))
    }

    fn record_version(&self, ip: IpAddr, version: &str) {
        let peer = self.repository.get(ip);
        peer.inspect(|peer| peer.with(|peer| peer.version = Some(version.to_owned())));
    }

    fn mark_stale(&self, ip: IpAddr) {
        let peer = self.repository.get(ip);
        peer.inspect(|peer| peer.with(|peer| peer.stale = true));
    }

    fn record_violation(&self, ip: IpAddr, violation: Violation) {
        let (repository, now) = (&self.repository, self.clock.monotonic_ms());
        match (repository.get(ip)).or_else(|| repository.get_pending(ip)) {
            Some(peer) => scoring::record(&peer, violation, now),
            // An address that is no peer yet keeps the violation in the repository, so it is not
            // accepted while the violation is in its window.
            None => scoring::record_address(repository, ip, violation, now),
        }
    }

    fn record_hello_refusal(&self, ip: IpAddr, code: &'static str) {
        let now = self.clock.monotonic_ms();
        self.repository.note_hello_refused(ip, code, now);
    }

    fn posted_claim(
        &self,
        ip: IpAddr,
        block: (&BlockHeader, BlockId),
        common: u32,
        received_ms: i64,
    ) {
        self.monitor
            .note_posted_claim(ip, block, common, received_ms);
    }

    fn peers(&self) -> Vec<Peer> {
        self.repository
            .peers()
            .iter()
            .map(SharedPeer::snapshot)
            .collect()
    }

    fn node_id_of(&self, ip: IpAddr) -> Option<[u8; 32]> {
        proven_node_id(self.keys.as_ref(), ip)
    }

    fn remove_validators(&self, validators: &[Address]) {
        drop_validators(&self.repository, validators);
    }

    fn is_cold_start(&self) -> bool {
        self.monitor.is_cold_start()
    }

    fn complete_cold_start(&self) {
        self.monitor.complete_cold_start();
    }

    fn cleanse(&self, options: CleanseOptions) -> BoxFuture<'_, ()> {
        Box::pin(self.monitor.cleanse_peers(options))
    }
}

#[cfg(all(test, feature = "difftest"))]
mod callback;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::testing::{Node, address, node};
    use heartwood_kernel::SystemClock;
    use heartwood_p2p::attestation::AttestationStore;
    use heartwood_p2p::network_state::{AnalyzeInput, analyze};
    use heartwood_p2p_wire::internal::NetworkStateStatus;
    use heartwood_p2p_wire::replies::DiscoveryCandidate;
    use heartwood_pool::{PoolCode, Refusal as PoolRefusal};
    use std::collections::HashSet;

    /// A block handed to the node: its bytes, whether its forger sent it, and the peer's address.
    type Handed = (Vec<u8>, bool, Option<IpAddr>);

    /// The node thread of a test: records what it is handed and answers as it was told to.
    #[derive(Default)]
    struct FakeNode {
        blocks: Mutex<Vec<Handed>>,
        batch: Mutex<BatchResult>,
        pool: Mutex<Vec<Vec<u8>>>,
        /// The source each batch was posted as.
        sources: Mutex<Vec<PoolSource>>,
        collated: Mutex<Vec<(bool, Vec<[u8; 32]>)>>,
        below_anchor: Option<u32>,
        /// Refuse every block handed over, as a full queue does.
        refuse_blocks: std::sync::atomic::AtomicBool,
    }

    impl NodeCalls for FakeNode {
        fn handle_incoming_block(
            &self,
            bytes: Vec<u8>,
            from_forger: bool,
            ip: Option<IpAddr>,
        ) -> Result<(), NodeError> {
            if self
                .refuse_blocks
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                return Err(NodeError::Busy("the queue is full"));
            }
            self.blocks.lock().unwrap().push((bytes, from_forger, ip));
            Ok(())
        }

        fn post_transactions(
            &self,
            _entries: Vec<Entry>,
        ) -> BoxFuture<'_, Result<BatchResult, NodeError>> {
            Box::pin(async { Ok(self.batch.lock().unwrap().clone()) })
        }

        fn post_transactions_as(
            &self,
            source: PoolSource,
            _entries: Vec<Entry>,
        ) -> BoxFuture<'_, Result<BatchResult, NodeError>> {
            self.sources.lock().unwrap().push(source);
            Box::pin(async { Ok(self.batch.lock().unwrap().clone()) })
        }

        fn collate(
            &self,
            validate: bool,
            exclude: Vec<[u8; 32]>,
        ) -> BoxFuture<'_, Result<Vec<Vec<u8>>, NodeError>> {
            self.collated.lock().unwrap().push((validate, exclude));
            Box::pin(async { Ok(self.pool.lock().unwrap().clone()) })
        }

        fn below_anchor(&self) -> Option<u32> {
            self.below_anchor
        }
    }

    fn services(node: &Node, calls: &Arc<FakeNode>) -> RelayServices {
        let (_sender, queue) = watch::channel(QueueState::default());
        RelayServices {
            node: calls.clone(),
            view: Arc::new(NodeView {
                snapshots: node.view.snapshots.clone(),
                milestones: Arc::clone(&node.view.milestones),
                network: Arc::clone(&node.view.network),
                store: Arc::clone(&node.view.store),
                node: None,
            }),
            links: Arc::new(Links::default()),
            sources: Arc::new(BlockSources::default()),
            queue,
            bus: EventBus::new(),
            clock: Arc::new(SystemClock),
            announce: Arc::new(Announcements::new(Arc::new(SystemClock), 40)),
            activations: Arc::default(),
        }
    }

    fn ip(n: u8) -> IpAddr {
        format!("203.0.113.{n}").parse().unwrap()
    }

    #[test]
    fn a_block_ping_counts_the_block_it_is_for_and_no_other() {
        let board = PingBoard::default();
        assert!(board.get().is_none());
        let (a, b) = (BlockId::from_bytes([1; 32]), BlockId::from_bytes([2; 32]));
        assert!(!board.ping(&a, 5, None, 10));
        board.received(a, 5, Some([7; 32]), false, 100);
        assert!(board.ping(&a, 5, None, 150));
        assert_eq!(
            board.get().map(|p| (p.first_ms, p.last_ms)),
            Some((100, 150))
        );
        // Another height, another block, or another copy of the block is not the same ping.
        assert!(!board.ping(&a, 6, None, 160));
        assert!(!board.ping(&b, 5, None, 160));
        assert!(!board.ping(&a, 5, Some([8; 32]), 160));
        assert!(board.ping(&a, 5, Some([7; 32]), 170));
        // A new block is the new last ping.
        board.received(b, 6, None, true, 200);
        assert!(!board.ping(&a, 5, None, 210));
        assert_eq!(board.get().map(|p| (p.id, p.from_forger)), Some((b, true)));
    }

    #[test]
    fn a_refusal_to_hand_a_block_over_is_logged_once_in_ten_seconds_whatever_it_is() {
        let last = std::sync::atomic::AtomicI64::new(0);
        assert!(warning_due(&last, 20_000));
        assert!(!warning_due(&last, 25_000));
        assert!(!warning_due(&last, 29_999));
        assert!(warning_due(&last, 30_000));
    }

    #[test]
    fn the_block_sources_are_capped_and_the_oldest_goes_first() {
        let sources = BlockSources::default();
        for n in 0..=SOURCES_CAPACITY {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&u64::try_from(n).unwrap().to_le_bytes());
            sources.note(id, [0; 32], ip(1));
        }
        let mut first = [0u8; 32];
        first[..8].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(sources.take(&first, &[0; 32]), None);
        let mut second = [0u8; 32];
        second[..8].copy_from_slice(&1u64.to_le_bytes());
        assert_eq!(sources.take(&second, &[0; 32]), Some(ip(1)));
    }

    #[test]
    fn the_block_sources_hold_every_block_the_nodes_queue_and_held_blocks_can_hold() {
        let limits = heartwood_blockchain::QueueLimits::default();
        assert!(SOURCES_CAPACITY >= limits.max_blocks + limits.held_blocks);
        // A run as long as the queue: the source of its first block is still there when the node
        // judges it, and a refusal can blame the peer, set it aside and ask again.
        let sources = BlockSources::default();
        let first = [200u8; 32];
        sources.note(first, [1; 32], ip(2));
        for n in 0..limits.max_blocks {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&u64::try_from(n).unwrap().to_le_bytes());
            sources.note(id, [0; 32], ip(1));
        }
        assert_eq!(sources.take_copy(&[1; 32]), Some(ip(2)));
    }

    #[test]
    fn the_last_block_handed_is_what_the_next_block_chains_to_only_while_the_node_has_not_refused_it()
     {
        let node = node("handed-link");
        let services = services(&node, &Arc::default());
        let tip = services.last_downloaded_block();
        let handed = ChainLink {
            id: [9; 32],
            previous_block: tip.id,
            height: tip.height + 1,
            timestamp: tip.timestamp + 8,
        };
        *services.links.downloaded.lock().unwrap() = Some(handed);
        // Handed to the node, with its source on record: the next block chains to it.
        services.sources.note(handed.id, [3; 32], ip(1));
        assert_eq!(services.last_downloaded_block(), handed);
        // The node refused it (its source is read and gone): the next block chains to the tip.
        assert_eq!(services.sources.take_copy(&[3; 32]), Some(ip(1)));
        assert_eq!(services.last_downloaded_block(), tip);
    }

    #[test]
    fn a_block_from_a_peer_is_handed_to_the_node_with_its_address_and_a_forgers_without() {
        let node = node("incoming");
        let calls = Arc::new(FakeNode::default());
        let services = services(&node, &calls);
        let block = (*node.genesis.block).clone();
        let from = |n| Source::address(ip(n));
        services.handle_incoming_block(block.clone(), false, from(5), SessionId(15));
        services.handle_incoming_block(block.clone(), true, from(6), SessionId(16));
        let handed = calls.blocks.lock().unwrap().clone();
        assert_eq!(handed.len(), 2);
        assert_eq!(handed[0], (block.bytes.clone(), false, Some(ip(5))));
        assert_eq!(handed[1], (block.bytes.clone(), true, None));
        // The peer's address is remembered for a refusal, with the way the block came; the
        // forger's is not.
        assert_eq!(
            services.sources.take_copy_origin(&copy_of(&block.bytes)),
            Some((
                ip(5),
                Origin::Posted {
                    node_id: None,
                    session: SessionId(15)
                }
            ))
        );
        assert_eq!(services.sources.take_copy(&copy_of(&block.bytes)), None);
        // The block is the last ping now, so a second receipt of it counts.
        assert!(services.ping_block(&block.header));
        // A copy that the board was not told of is another block to ping.
        assert!(!services.ping_block_id(&block.id, block.height(), [0; 32]));
    }

    /// `block` with its body changed by `n`: another copy of the same id.
    fn copy_number(block: &ChainBlock, n: usize) -> ChainBlock {
        let mut other = block.clone();
        other.bytes.extend_from_slice(&n.to_le_bytes());
        other
    }

    #[test]
    fn a_posted_block_is_pinged_with_its_copy_so_another_copy_of_the_id_is_handed_over() {
        let node = node("ping-copy");
        let calls = Arc::new(FakeNode::default());
        let services = services(&node, &calls);
        let block = (*node.genesis.block).clone();
        let bad = copy_number(&block, 1);
        services.handle_incoming_block(bad.clone(), false, Source::address(ip(5)), SessionId(1));
        // The copy that was handed over is the ping; another copy of the same id is not.
        assert!(services.ping_block_id(&bad.id, bad.height(), copy_of(&bad.bytes)));
        assert!(!services.ping_block_id(&block.id, block.height(), copy_of(&block.bytes)));
    }

    #[test]
    fn a_refused_hand_over_leaves_no_source_and_pushes_no_older_source_out() {
        let node = node("refused-sources");
        let calls = Arc::new(FakeNode::default());
        let services = services(&node, &calls);
        let block = (*node.genesis.block).clone();
        // The source of a block that is queued.
        services.sources.note([9; 32], [8; 32], ip(2));
        calls
            .refuse_blocks
            .store(true, std::sync::atomic::Ordering::Relaxed);
        for n in 0..SOURCES_CAPACITY + 8 {
            let posted = copy_number(&block, n);
            services.handle_incoming_block(posted, false, Source::address(ip(5)), SessionId(1));
        }
        assert_eq!(services.sources.take_copy(&[8; 32]), Some(ip(2)));
        let refused = copy_number(&block, 3);
        assert_eq!(services.sources.peek_copy(&copy_of(&refused.bytes)), None);
    }

    #[test]
    fn one_address_cannot_push_every_other_source_out_by_posting() {
        let node = node("per-address-sources");
        let calls = Arc::new(FakeNode::default());
        let services = services(&node, &calls);
        let block = (*node.genesis.block).clone();
        services.sources.note([9; 32], [8; 32], ip(2));
        for n in 0..SOURCES_CAPACITY + 8 {
            let posted = copy_number(&block, n);
            services.handle_incoming_block(posted, false, Source::address(ip(5)), SessionId(1));
        }
        assert_eq!(services.sources.take_copy(&[8; 32]), Some(ip(2)));
        // The newest copies of the address are the ones kept.
        let newest = copy_number(&block, SOURCES_CAPACITY + 7);
        assert_eq!(
            services.sources.peek_copy(&copy_of(&newest.bytes)),
            Some(ip(5))
        );
    }

    #[test]
    fn the_peers_are_served_the_stored_blocks_whole_and_a_range_past_the_tip_is_empty() {
        let node = node("download");
        let services = services(&node, &Arc::default());
        let listed = services.blocks_for_download(1, 400, false).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].block, node.genesis.block.bytes);
        // The same answer whatever the flag says: the specification has no headers-only form.
        assert_eq!(services.blocks_for_download(1, 400, true).unwrap(), listed);
        assert!(
            services
                .blocks_for_download(2, 400, false)
                .unwrap()
                .is_empty()
        );
        assert!(
            services
                .blocks_for_download(1, 0, false)
                .unwrap()
                .is_empty()
        );
        assert!(
            services
                .blocks_for_download(u32::MAX, 400, false)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn common_blocks_come_from_memory_when_it_holds_as_many_as_were_asked() {
        let node = node("common");
        let services = services(&node, &Arc::default());
        let known = node.genesis.block.id;
        let strange = BlockId::from_bytes([42; 32]);
        let found = services.common_blocks(&[known, strange], 1).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, known);
        // Asked for two and holding one in memory, the store is read: the same block.
        let found = services.common_blocks(&[known, strange], 2).unwrap();
        assert_eq!(found.len(), 1);
    }

    #[tokio::test]
    async fn transactions_a_peer_posts_are_handed_to_the_pool_and_only_its_own_faults_are_charged()
    {
        let node = node("post");
        let calls = Arc::new(FakeNode::default());
        let id = |n: u8| heartwood_crypto::transactions::TransactionId([n; 32]);
        *calls.batch.lock().unwrap() = BatchResult {
            accepted: vec![id(1)],
            refused: vec![
                PoolRefusal::new(PoolCode::BadWitness, "bad_signature", "bad_signature: no")
                    .attributed(true),
                PoolRefusal::new(PoolCode::LowFee, "fee_too_low", "fee_too_low: 1")
                    .attributed(false),
            ]
            .into_iter()
            .zip([2u8, 3])
            .enumerate()
            .map(|(index, (refusal, n))| heartwood_pool::pool::Refused {
                index,
                id: Some(id(n)),
                refusal,
            })
            .collect(),
            ..BatchResult::default()
        };
        let services = services(&node, &calls);
        let posted = services
            .post_transactions_charged(vec![vec![1], vec![2], vec![3]])
            .await
            .unwrap();
        assert_eq!(posted.accepted, vec![id(1)]);
        assert_eq!(posted.failures.len(), 1);
        assert!(
            posted.failures[0].contains("bad_signature"),
            "{:?}",
            posted.failures
        );
        let ids = services.post_transactions(vec![vec![1]]).await.unwrap();
        assert_eq!(ids, vec![id(1)]);
    }

    #[tokio::test]
    async fn what_the_pool_accepts_from_a_peer_is_queued_for_the_other_peers_and_a_refusal_is_not()
    {
        let tid = |n: u8| heartwood_crypto::transactions::TransactionId([n; 32]);
        let node = node("announce");
        let calls = Arc::new(FakeNode::default());
        let (accepted, refused) = (tid(1), tid(2));
        *calls.batch.lock().unwrap() = BatchResult {
            accepted: vec![accepted],
            broadcast: vec![accepted],
            refused: vec![heartwood_pool::pool::Refused {
                index: 1,
                id: Some(refused),
                refusal: PoolRefusal::new(PoolCode::LowFee, "fee_too_low", "fee_too_low: 1"),
            }],
            ..BatchResult::default()
        };
        let services = services(&node, &calls);
        services
            .post_transactions_from(ip(7), vec![vec![1, 1], vec![2, 2]])
            .await
            .unwrap();
        assert_eq!(
            services.announce.ids(),
            [accepted.0],
            "the refused one is not queued"
        );
        assert_eq!(
            services.announce.next_for(ip(7)),
            None,
            "not back to its sender"
        );
        assert_eq!(services.announce.next_for(ip(8)), Some(vec![vec![1, 1]]));
        // A post with no source is offered to every peer.
        *calls.batch.lock().unwrap() = BatchResult {
            accepted: vec![tid(3)],
            broadcast: vec![tid(3)],
            ..BatchResult::default()
        };
        services
            .post_transactions_charged(vec![vec![3]])
            .await
            .unwrap();
        assert_eq!(
            services.announce.next_for(ip(7)).map(|batch| batch.len()),
            Some(1)
        );
    }

    #[tokio::test]
    async fn a_peers_posts_reach_the_pool_as_that_peers_and_the_nodes_own_do_not() {
        let node = node("sources");
        let calls = Arc::new(FakeNode::default());
        let services = services(&node, &calls);
        services
            .post_transactions_from(ip(7), vec![vec![1]])
            .await
            .unwrap();
        services
            .post_transactions_charged(vec![vec![2]])
            .await
            .unwrap();
        services.post_transactions(vec![vec![3]]).await.unwrap();
        assert_eq!(
            *calls.sources.lock().unwrap(),
            vec![
                PoolSource::Peer(ip(7)),
                PoolSource::Local,
                PoolSource::Local
            ]
        );
    }

    #[tokio::test]
    async fn a_collation_carries_the_pools_size_and_asks_the_node_for_the_forger_or_the_peer() {
        let node = node("collate");
        let calls = Arc::new(FakeNode::default());
        *calls.pool.lock().unwrap() = vec![vec![1, 2], vec![3]];
        let services = services(&node, &calls);
        let id = heartwood_crypto::transactions::TransactionId([4; 32]);
        let collation = services.collate(true, vec![id]).await.unwrap();
        assert_eq!(collation.transactions, vec![vec![1, 2], vec![3]]);
        assert_eq!(collation.pool_size, 0);
        let _ = services.collate(false, Vec::new()).await.unwrap();
        let asked = calls.collated.lock().unwrap().clone();
        assert_eq!(asked, vec![(true, vec![[4; 32]]), (false, Vec::new())]);
    }

    #[test]
    fn a_start_flag_and_the_first_sync_are_what_the_server_reads_of_the_boot() {
        let node = node("links");
        let services = services(&node, &Arc::default());
        assert!(!services.is_booted() && services.first_synced_ms().is_none());
        services.links.booted.store(true, Ordering::Release);
        let _ = services.links.first_synced.set(1234);
        assert!(services.is_booted());
        assert_eq!(services.first_synced_ms(), Some(1234));
        services.force_wakeup();
    }

    /// The forging gate: the validators the relay counts online against the roster of the next
    /// block, which the services name.
    fn gate(node: &Node, attested: usize, cold_start: bool) -> (NetworkStateStatus, u32) {
        held_gate(node, attested, cold_start, false)
    }

    /// [`gate`] for a relay that holds its forgers back (`held`) or not.
    fn held_gate(
        node: &Node,
        attested: usize,
        cold_start: bool,
        held: bool,
    ) -> (NetworkStateStatus, u32) {
        let services = services(node, &Arc::default());
        let roster = services.active_validators_next_round().unwrap();
        let attested: Vec<Address> = roster.iter().take(attested).copied().collect();
        let chain = services.chain();
        let store = AttestationStore::new();
        let analysis = analyze(&AnalyzeInput {
            chain: chain.as_ref(),
            peers: &[],
            store: &store,
            attested: &attested,
            active_next_round: &roster,
            port: 27668,
            now_ms: 0,
            cold_start,
            held,
            minimum_validator_reach: None,
        });
        (
            analysis.state.status,
            analysis.state.quorum_details.has_quorum,
        )
    }

    #[test]
    fn the_forging_gate_opens_at_27_of_53_validators_and_not_at_26() {
        let node = node("gate");
        assert_eq!(gate(&node, 27, false), (NetworkStateStatus::Default, 27));
        assert_eq!(gate(&node, 53, false), (NetworkStateStatus::Default, 53));
        assert_eq!(
            gate(&node, 26, false).0,
            NetworkStateStatus::BelowMinimumValidators
        );
        assert_eq!(
            gate(&node, 0, false).0,
            NetworkStateStatus::BelowMinimumValidators
        );
        assert_eq!(gate(&node, 53, true).0, NetworkStateStatus::ColdStart);
    }

    #[test]
    fn a_relay_below_its_finality_anchor_answers_that_forging_is_not_allowed() {
        let node = node("gate-held");
        assert_eq!(
            held_gate(&node, 53, false, true),
            (NetworkStateStatus::BelowMinimumValidators, 0)
        );
        assert_eq!(
            held_gate(&node, 53, true, true).0,
            NetworkStateStatus::ColdStart
        );
        assert_eq!(
            held_gate(&node, 53, false, false),
            (NetworkStateStatus::Default, 53)
        );
        // The relay holds its forgers back while its node is below the anchor, and only then.
        assert!(!services(&node, &Arc::default()).forging_held());
        let below = Arc::new(FakeNode {
            below_anchor: Some(40),
            ..FakeNode::default()
        });
        assert!(services(&node, &below).forging_held());
    }

    #[test]
    fn the_gate_names_each_validator_once_whoever_attests_for_it() {
        let node = node("gate-once");
        let services = services(&node, &Arc::default());
        let roster = services.active_validators_next_round().unwrap();
        // Twice the first 14: still 14, and a stranger on the list counts for nothing.
        let mut attested: Vec<Address> = roster.iter().take(14).copied().collect();
        attested.extend(attested.clone());
        attested.push(address(200));
        let chain = services.chain();
        let store = AttestationStore::new();
        let analysis = analyze(&AnalyzeInput {
            chain: chain.as_ref(),
            peers: &[],
            store: &store,
            attested: &attested,
            active_next_round: &roster,
            port: 27668,
            now_ms: 0,
            cold_start: false,
            held: false,
            minimum_validator_reach: None,
        });
        assert_eq!(analysis.on_this_node.len(), 14);
        assert_eq!(
            analysis.on_this_node.iter().collect::<HashSet<_>>().len(),
            14
        );
    }

    #[test]
    fn a_reply_of_transactions_holds_no_more_than_a_block_can() {
        let genesis = crate::app::testing::genesis(5);
        let params = genesis.milestones.at(2);
        let most = usize::try_from(params.max_transactions.unwrap()).unwrap();
        let payload = usize::try_from(params.max_payload.unwrap()).unwrap();
        // Many small ones: the count is the limit.
        let small: Vec<Vec<u8>> = (0..most + 25)
            .map(|n| vec![u8::try_from(n % 251).unwrap(); 10])
            .collect();
        let kept = within_block_limits(small.clone(), params);
        assert_eq!(kept.len(), most.min(payload / 10));
        assert_eq!(kept[..], small[..kept.len()]);
        // A few large ones: the bytes are the limit, and the list ends at the first that passes it.
        let large: Vec<Vec<u8>> = (0..4).map(|n| vec![n; payload / 3 + 1]).collect();
        let kept = within_block_limits(large.clone(), params);
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[..], large[..2]);
        assert!(within_block_limits(Vec::new(), params).is_empty());
    }

    #[tokio::test]
    async fn a_collation_the_node_thread_over_fills_is_cut_to_a_block() {
        let node = node("collate-cut");
        let calls = Arc::new(FakeNode::default());
        let params = node.genesis.milestones.at(2);
        let most = usize::try_from(params.max_transactions.unwrap()).unwrap();
        *calls.pool.lock().unwrap() = (0..most + 10).map(|_| vec![1u8; 4]).collect();
        let services = services(&node, &calls);
        let collation = services.collate(false, Vec::new()).await.unwrap();
        assert!(collation.transactions.len() <= most);
    }

    #[tokio::test]
    async fn a_collation_is_cut_to_the_block_of_the_round_the_clocks_slot_is_in() {
        use crate::app::testing::by_slot_view;
        use heartwood_kernel::ManualClock;
        // The tip is the last block of round 3, which opened at height 8: the entry at height 9,
        // which caps a block at 3 transactions (150 before), is not in force until a block opens a
        // round, although by height it already is for the block after height 10.
        let calls = Arc::new(FakeNode::default());
        *calls.pool.lock().unwrap() = (0..10).map(|_| vec![1u8; 4]).collect();
        let view = Arc::new(by_slot_view(10, 3, 3));
        let at_slot = |slot: i64| (i64::from(view.network.epoch_seconds) + slot * 8) * 1_000;
        let clock = Arc::new(ManualClock::new(at_slot(11)));
        let services = RelayServices {
            view: Arc::clone(&view),
            clock: clock.clone(),
            ..services(&node("collate-by-slot"), &calls)
        };
        // Slot 11 is in round 3: the block is cut to 150, the pool's 10 pass.
        let kept = services.collate(false, Vec::new()).await.unwrap();
        assert_eq!(kept.transactions.len(), 10);
        // Slot 12 opens round 4, under the entry.
        clock.set(at_slot(12));
        let kept = services.collate(false, Vec::new()).await.unwrap();
        assert_eq!(kept.transactions.len(), 3);
    }

    #[test]
    fn a_validator_seated_from_the_next_round_is_ranked_for_the_block_that_opens_it() {
        use crate::app::testing::{genesis, genesis_by_slot, plain_block};
        use heartwood_kernel::ManualClock;
        use heartwood_state::machine::Tip;
        use heartwood_state::round_state::RoundState;
        // Five seats: the tip is height 5, the last block of round 1 (by slot, slot 4). One seat
        // changes for round 2: a registered validator without a seat takes the place of the last
        // seated one, and the opening block of round 2 is its block.
        for by_slot in [false, true] {
            let genesis = match by_slot {
                true => genesis_by_slot(5, "2026-01-01T00:00:00Z"),
                false => genesis(5),
            };
            let mut committed = (*genesis.committed).clone();
            let block = plain_block(5, address(0));
            let (id, timestamp) = (block.id, block.header.timestamp);
            committed.tip = Tip {
                height: 5,
                id,
                timestamp,
            };
            let seated = committed.round.seated().to_vec();
            // Two registered validators without a seat in round 1: the newcomer and an outsider.
            let mut set = (*committed.validators).clone();
            let template = set.get(&seated[0]).unwrap().clone();
            let (newcomer, outside) = (address(200), address(201));
            for (account, text) in [(newcomer, "newcomer"), (outside, "outsider")] {
                let name = heartwood_primitives::Name::new(text).unwrap();
                set.put(heartwood_state::validators::ValidatorRecord {
                    account,
                    name,
                    ..template.clone()
                });
            }
            let validators = Arc::new(set);
            committed.validators = Arc::clone(&validators);
            let left = *seated.last().unwrap();
            let mut next = seated.clone();
            *next.last_mut().unwrap() = newcomer;
            let mut order = vec![newcomer];
            order.extend(next.iter().copied().filter(|a| *a != newcomer));
            let next_round = RoundState::from_parts(2, next, order, Default::default());
            committed.next_round = Some(next_round);
            let (first_round, later) = (committed.round.clone(), committed.clone());
            let published =
                super::super::chain::Published::new(Arc::new(committed), vec![block]).unwrap();
            let node = node("rank-next-round");
            let view = Arc::new(NodeView {
                snapshots: super::super::chain::channel(published).1,
                milestones: Arc::new(genesis.milestones.clone()),
                network: Arc::new(genesis.network.clone()),
                store: Arc::clone(&node.view.store),
                node: None,
            });
            // The clock is in slot 5, the first slot of round 2.
            let epoch_ms = i64::from(genesis.network.epoch_seconds) * 1_000;
            let clock = Arc::new(ManualClock::new(epoch_ms + 5 * 8_000 + 500));
            let calls = Arc::new(FakeNode::default());
            let services = RelayServices {
                view,
                clock,
                ..services(&node, &calls)
            };
            let name =
                |account: &Address| validators.get(account).unwrap().name.as_str().to_owned();
            // The newcomer holds the fifth seat of round 2; the one it replaced keeps its rank of
            // round 1, and a validator seated in neither round has none.
            assert_eq!(
                services.validator_rank(&name(&newcomer)),
                Some(5),
                "{by_slot}"
            );
            assert_eq!(services.validator_rank(&name(&left)), Some(5), "{by_slot}");
            let first = name(seated.first().unwrap());
            assert_eq!(services.validator_rank(&first), Some(1), "{by_slot}");
            assert_eq!(services.validator_rank(&name(&outside)), None, "{by_slot}");
            // The key of a block's producer is given for a seat in the block's own round: the
            // newcomer's in round 2 only, the one it replaced in round 1 only, the first one's in
            // both, the outsider's in none.
            let key = |services: &RelayServices, height: u32, producer: Address| {
                let mut header = plain_block(height, producer).header;
                header.timestamp = (height - 1) * 8;
                services.producer_key(&header).is_some()
            };
            let seats_of = |services: &RelayServices| {
                [newcomer, left, seated[0], outside]
                    .map(|producer| (key(services, 5, producer), key(services, 6, producer)))
            };
            let expected = [(false, true), (true, false), (true, true), (false, false)];
            assert_eq!(seats_of(&services), expected, "{by_slot}");
            // The same once the node's tip is in round 2: the round of a block below the tip.
            let block = plain_block(6, newcomer);
            let mut later = later;
            later.tip = Tip {
                height: 6,
                id: block.id,
                timestamp: 40,
            };
            later.round = later.next_round.take().unwrap();
            let order = |round: &RoundState| -> Arc<[[u8; 32]]> {
                round.order().iter().map(|a| *a.as_bytes()).collect()
            };
            later.orders = vec![(1, order(&first_round)), (2, order(&later.round))];
            let published =
                super::super::chain::Published::new(Arc::new(later), vec![block]).unwrap();
            let view = Arc::new(NodeView {
                snapshots: super::super::chain::channel(published).1,
                milestones: Arc::clone(&services.view.milestones),
                network: Arc::clone(&services.view.network),
                store: Arc::clone(&services.view.store),
                node: None,
            });
            let services = RelayServices { view, ..services };
            assert_eq!(seats_of(&services), expected, "{by_slot}");
        }
    }

    #[test]
    fn get_peers_names_a_peer_by_the_id_its_handshake_verified() {
        use heartwood_p2p::tls::{NodeId, PeerKey, PeerKeys, Standing};
        let keys = PeerKeys::new();
        let known: IpAddr = "203.0.113.1".parse().unwrap();
        let unknown: IpAddr = "203.0.113.2".parse().unwrap();
        let key = PeerKey {
            node_id: NodeId([7; 32]),
            standing: Standing::Pinned,
            inbound: false,
        };
        keys.record(known, key);
        assert_eq!(proven_node_id(&keys, known), Some([7; 32]));
        assert_eq!(proven_node_id(&keys, unknown), None);
    }

    /// A peer client with a fixed discovery reply and no network I/O.
    #[derive(Default)]
    struct TestClient(Vec<DiscoveryCandidate>);

    impl PeerClient for TestClient {
        async fn ping(
            &self,
            _peer: &SharedPeer,
            _timeout: std::time::Duration,
            _attest: bool,
            _force: bool,
            _skip_common_blocks: bool,
        ) -> Result<Option<heartwood_p2p::PeerState>, heartwood_p2p::errors::PingError> {
            Ok(None)
        }
        async fn get_peers(
            &self,
            _peer: &SharedPeer,
            _silent: bool,
        ) -> Option<Vec<DiscoveryCandidate>> {
            Some(self.0.clone())
        }
        async fn has_common_blocks(
            &self,
            _peer: &SharedPeer,
            _ids: &[BlockId],
            _timeout: std::time::Duration,
        ) -> Option<heartwood_p2p_wire::replies::CommonBlock> {
            None
        }
        async fn get_peer_blocks(
            &self,
            _peer: &SharedPeer,
            _request: heartwood_p2p::BlocksRequest,
        ) -> Result<Vec<heartwood_p2p::DownloadedBlock>, heartwood_p2p::errors::DownloadError>
        {
            Ok(Vec::new())
        }
        async fn get_unconfirmed_transactions(
            &self,
            _peer: &SharedPeer,
            _exclude: &[TransactionId],
        ) -> Vec<Vec<u8>> {
            Vec::new()
        }
        async fn post_block(&self, _peer: &SharedPeer, _block: &ChainBlock) {}
        fn post_transactions(&self, _peer: &SharedPeer, _transactions: Arc<Vec<Vec<u8>>>) {}
        fn would_throttle(&self, _ip: IpAddr, _route: heartwood_p2p_wire::RouteId) -> bool {
            false
        }
        fn disconnect(&self, _ip: IpAddr) {}
        fn remove_peer(&self, _ip: IpAddr) {}
    }

    /// Run a checked reply through the real monitor, pending table and dial cache.
    async fn discover(
        known: Arc<crate::app::transport::KnownIds>,
        repository: Arc<PeerRepository>,
        options: heartwood_p2p::P2pOptions,
        entries: Vec<heartwood_p2p_wire::messages::peer::Peer>,
    ) {
        use crate::app::testing::FakeChain;
        use heartwood_p2p::diversity::Sampler;
        use heartwood_p2p::utils::rules::Rules;
        use heartwood_p2p::view::NoEvents;
        use heartwood_p2p::{MonitorParts, PeerProcessor, ProcessorParts};

        let rules = Arc::new(Rules::from_options(&options));
        let options = Arc::new(options);
        let client = Arc::new(TestClient(rules.check_peers(&entries).unwrap()));
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let acceptor = PeerProcessor::new(ProcessorParts {
            client: client.clone(),
            rules: rules.clone(),
            repository: repository.clone(),
            events: Arc::new(NoEvents),
            options: options.clone(),
            interfaces: vec![],
            clock: clock.clone(),
        })
        .with_discovery_ids(known);
        let monitor = NetworkMonitor::new(MonitorParts {
            client,
            acceptor: Arc::new(acceptor),
            rules,
            repository,
            chain: Arc::new(FakeChain::new()),
            events: Arc::new(NoEvents),
            options,
            clock,
            sampler: Sampler::from_os().unwrap(),
            runtime: Handle::current(),
        });
        assert!(monitor.discover_peers(true, false, true).await);
    }

    fn listed(ip: &str, id: Option<u8>) -> heartwood_p2p_wire::messages::peer::Peer {
        heartwood_p2p_wire::messages::peer::Peer {
            ip: Some(ip.to_owned()),
            port: Some(7668),
            node_id: id.map(|byte| vec![byte; 32]),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn unsampled_entries_of_a_full_reply_do_not_evict_a_learned_id() {
        use crate::app::transport::{KnownIds, LEARNED_CAPACITY, Source};
        use heartwood_p2p::tls::NodeId;
        use heartwood_p2p_wire::limits::MAX_PEERS;

        let known = Arc::new(KnownIds::new());
        let repository = Arc::new(PeerRepository::new());
        repository.set(SharedPeer::new(Peer::new(ip(1), 7668)));
        // Leave room for exactly one sample. Each entry names a different subnet.
        for n in 0..LEARNED_CAPACITY - 50 {
            let addr = format!("22.0.{}.{}", n / 250, n % 250 + 1);
            known.learn(addr.parse().unwrap(), NodeId([1; 32]));
        }
        let reply = (0..MAX_PEERS)
            .map(|n| listed(&format!("23.{}.{}.1", n / 250, n % 250), Some(7)))
            .collect();
        discover(known.clone(), repository, Default::default(), reply).await;
        assert_eq!(known.len(), LEARNED_CAPACITY);
        assert_eq!(
            known.get("22.0.0.1".parse().unwrap()),
            Some((NodeId([1; 32]), Source::Learned))
        );
    }

    #[tokio::test]
    async fn only_new_public_candidates_that_win_a_pending_slot_teach_ids() {
        use crate::app::transport::{KnownIds, Source};
        use heartwood_p2p::tls::NodeId;
        let known = Arc::new(KnownIds::new());
        let repository = Arc::new(PeerRepository::new());
        let peer = |n| SharedPeer::new(Peer::new(IpAddr::from([23, 1, 1, n]), 7668));
        repository.set(peer(1));
        repository.set_pending(peer(2));
        known.list(peer(3).ip(), NodeId([9; 32]));
        let reply = vec![
            listed("23.1.1.1", Some(1)),
            listed("::ffff:23.1.1.2", Some(2)),
            listed("23.1.1.3", Some(3)),
            listed("23.1.1.4", None),
            listed("23.1.1.5", Some(5)),
            listed("::ffff:23.1.1.6", Some(6)),
            listed("10.0.0.1", Some(7)),
            listed("fc00::1", Some(8)),
            listed("127.0.0.1", Some(9)),
        ];
        let options = heartwood_p2p::P2pOptions {
            allow_private_ip_ranges: true,
            blacklist: vec!["23.1.1.5".into()],
            ..Default::default()
        };
        discover(known.clone(), repository.clone(), options, reply).await;
        assert!(repository.has("10.0.0.1".parse().unwrap()));
        assert!(repository.has("fc00::1".parse().unwrap()));
        assert!(!repository.has(peer(5).ip()));
        assert_eq!(
            known.get(peer(3).ip()),
            Some((NodeId([9; 32]), Source::Listed))
        );
        assert_eq!(
            known.get(peer(6).ip()),
            Some((NodeId([6; 32]), Source::Learned))
        );
        assert_eq!(known.len(), 2);
    }

    /// An acceptor that accepts nothing.
    struct IdleAcceptor;

    impl PeerAcceptor for IdleAcceptor {
        fn validate_peer_ip(&self, _peer: &mut PeerAddress, _options: AcceptOptions) -> bool {
            false
        }
        async fn validate_and_accept(&self, _peer: PeerAddress, _options: AcceptOptions) {}
    }

    #[tokio::test]
    async fn the_peer_side_names_a_listed_peer_by_the_key_its_handshake_recorded() {
        use crate::app::testing::FakeChain;
        use heartwood_p2p::diversity::Sampler;
        use heartwood_p2p::options::P2pOptions;
        use heartwood_p2p::tls::{NodeId, PeerKey, PeerKeys, Standing};
        use heartwood_p2p::utils::rules::Rules;
        use heartwood_p2p::view::NoEvents;
        use heartwood_p2p::{MonitorParts, PeerSide};
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let repository = Arc::new(PeerRepository::new());
        let known = ip(1);
        repository.set(SharedPeer::new(Peer::new(known, 27668)));
        repository.set(SharedPeer::new(Peer::new(ip(2), 27668)));
        let keys = Arc::new(PeerKeys::new());
        keys.record(
            known,
            PeerKey {
                node_id: NodeId([7; 32]),
                standing: Standing::Pinned,
                inbound: false,
            },
        );
        let monitor = Arc::new(NetworkMonitor::new(MonitorParts {
            client: Arc::new(TestClient::default()),
            acceptor: Arc::new(IdleAcceptor),
            rules: Arc::new(Rules::new(100, 25)),
            repository: Arc::clone(&repository),
            chain: Arc::new(FakeChain::new()),
            events: Arc::new(NoEvents),
            options: Arc::new(P2pOptions::default()),
            clock: Arc::clone(&clock),
            sampler: Sampler::from_os().unwrap(),
            runtime: Handle::current(),
        }));
        let side = MonitorSide {
            monitor,
            repository: Arc::clone(&repository),
            acceptor: Arc::new(IdleAcceptor),
            keys: keys as Arc<dyn VerifiedKeys>,
            clock,
            runtime: Handle::current(),
        };
        // The repository records no node id of its own: the keys are the only source.
        assert_eq!(repository.node_id_of(known), None);
        assert_eq!(side.peers().len(), 2);
        assert_eq!(side.node_id_of(known), Some([7; 32]));
        assert_eq!(side.node_id_of(ip(2)), None);
    }

    #[test]
    fn the_validators_on_this_node_are_taken_off_every_peers_attested_list() {
        use heartwood_p2p::PeerRepository;
        let repository = PeerRepository::new();
        let (a, b, c) = (address(1), address(2), address(3));
        for (n, held) in [vec![a, b], vec![b, c], vec![c]].into_iter().enumerate() {
            let ip: IpAddr = format!("203.0.113.{}", n + 1).parse().unwrap();
            let mut peer = Peer::new(ip, 27668);
            peer.validators = held;
            repository.set(SharedPeer::new(peer));
        }
        drop_validators(&repository, &[b, address(9)]);
        let mut held: Vec<Vec<Address>> = repository
            .peers()
            .iter()
            .map(|p| p.snapshot().validators)
            .collect();
        held.sort();
        assert_eq!(held, vec![vec![a], vec![c], vec![c]]);
    }

    /// A store that has a chain of blocks with no transactions and the genesis witness, each row's
    /// id the id of the header it states.
    struct Chain {
        rows: Vec<heartwood_database::StoredBlock>,
        reads: Mutex<Vec<(u32, u32)>>,
    }

    impl Chain {
        fn new(height: u32) -> Chain {
            let mut rows: Vec<heartwood_database::StoredBlock> = Vec::new();
            let mut previous = [0u8; 32];
            for at in 1..=height {
                let header = heartwood_crypto::blocks::BlockHeader {
                    version: 1,
                    timestamp: at * 8,
                    height: at,
                    previous_block: previous,
                    number_of_transactions: 0,
                    total_fee: 0,
                    reward: 0,
                    payload_length: 0,
                    payload_root: [0; 32],
                    witness_root: [0; 32],
                    economics_hash: [0; 32],
                    producer: [1; 32],
                    max_height_previously_forged: 0,
                    max_height_prevoted: 0,
                    validator_set_hash: [0; 32],
                };
                let unsigned = heartwood_crypto::blocks::encode_header(&header).unwrap();
                let id = *BlockId::of_header_bytes(&unsigned).as_bytes();
                rows.push(heartwood_database::StoredBlock {
                    block: heartwood_database::BlockRow {
                        height: at,
                        id,
                        version: 1,
                        timestamp: header.timestamp,
                        previous_block: previous,
                        number_of_transactions: 0,
                        total_fee: 0,
                        reward: 0,
                        payload_length: 0,
                        payload_root: [0; 32],
                        witness_root: [0; 32],
                        economics_hash: [0; 32],
                        producer: [1; 32],
                        max_height_previously_forged: 0,
                        max_height_prevoted: 0,
                        validator_set_hash: [0; 32],
                        witness: heartwood_crypto::blocks::encode_block_witness(
                            &heartwood_crypto::blocks::BlockWitness::Genesis,
                        ),
                    },
                    transactions: Vec::new(),
                });
                previous = id;
            }
            Chain {
                rows,
                reads: Mutex::default(),
            }
        }
    }

    impl super::super::chain::Store for Chain {
        fn block_id_at(&self, _height: u32) -> Result<Option<[u8; 32]>, LookupError> {
            Ok(None)
        }
        fn round(&self, _round: u32) -> Result<Option<Vec<Address>>, LookupError> {
            Ok(None)
        }
        fn blocks(
            &self,
            from: u32,
            to: u32,
        ) -> Result<Vec<heartwood_database::StoredBlock>, LookupError> {
            self.reads.lock().unwrap().push((from, to));
            Ok(self
                .rows
                .iter()
                .filter(|row| (from..=to).contains(&row.block.height))
                .cloned()
                .collect())
        }
        fn blocks_by_ids(&self, _ids: &[BlockId]) -> Result<Vec<BlockRef>, LookupError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn a_range_of_blocks_is_read_a_few_at_a_time_and_ends_at_the_tip() {
        let chain = Chain::new(30);
        let listed = read_blocks(&chain, 3, 400).unwrap();
        assert_eq!(listed.len(), 28, "heights 3 to 30");
        let reads = chain.reads.lock().unwrap().clone();
        assert_eq!(reads.first(), Some(&(3, 10)));
        assert!(reads.iter().all(|(from, to)| to - from < READ_BATCH));
        // The bytes are the blocks' own, in order.
        assert_eq!(listed[0].block, block_bytes(&chain.rows[2]).unwrap());
        assert_eq!(listed[27].block, block_bytes(&chain.rows[29]).unwrap());
        // A limit smaller than the range ends there; a range past the tip is empty.
        assert_eq!(read_blocks(&chain, 1, 5).unwrap().len(), 5);
        assert!(read_blocks(&chain, 31, 400).unwrap().is_empty());
        assert!(read_blocks(&chain, 1, 0).unwrap().is_empty());
        assert!(read_blocks(&chain, u32::MAX, 400).unwrap().is_empty());
    }

    #[test]
    fn a_read_stops_once_it_holds_what_a_reply_can_carry() {
        // Blocks of 252 bytes and a budget of 1,000: the batch that reaches it is the last.
        let chain = Chain::new(60);
        let listed = read_blocks_within(&chain, 1, 400, 1_000).unwrap();
        let bytes: usize = listed.iter().map(|b| b.block.len()).sum();
        assert!(bytes >= 1_000);
        assert_eq!(listed.len(), usize::try_from(READ_BATCH).unwrap());
        assert_eq!(chain.reads.lock().unwrap().len(), 1);
        // With the node's budget the same range is read to its end.
        assert_eq!(read_blocks(&chain, 1, 400).unwrap().len(), 60);
    }

    /// The relay's services over the by-slot genesis chain `genesis` with its tally published,
    /// the set sequences `(round, next)` in its view, and a clock at `now_ms`.
    fn view_services(
        node: &Node,
        genesis: &crate::app::testing::Genesis,
        (round, next): (u32, u32),
        now_ms: i64,
    ) -> RelayServices {
        use heartwood_blockchain::committed::TipFinality;
        let mut committed = (*genesis.committed).clone();
        let facts = TipFinality {
            finalized_height: 1,
            expected_max_height_prevoted: 1,
        };
        committed.finality = Some(facts);
        (committed.set_sequence, committed.next_set_sequence) = (round, next);
        let blocks = vec![Arc::clone(&genesis.block)];
        let published = super::super::chain::Published::new(Arc::new(committed), blocks);
        let (_sender, snapshots) = watch::channel(Arc::new(published.expect("a view")));
        let mut services = services(node, &Arc::default());
        services.view = Arc::new(NodeView {
            snapshots,
            milestones: Arc::new(genesis.milestones.clone()),
            network: Arc::new(genesis.network.clone()),
            store: Arc::clone(&node.view.store),
            node: None,
        });
        services.clock = Arc::new(heartwood_kernel::ManualClock::new(now_ms));
        services
    }

    #[test]
    fn the_finality_view_carries_the_set_sequence_of_the_round_of_the_clock_s_slot() {
        use crate::app::testing::genesis_by_slot;
        let node = node("view-sequence");
        // Five seats of 8 seconds from the epoch: round 1 holds slots 0 to 4, round 2 slots 5 to 9.
        let genesis = genesis_by_slot(5, "2026-01-01T00:00:00Z");
        let epoch_ms = i64::from(genesis.network.epoch_seconds) * 1000;
        let at = |slot: i64| epoch_ms + slot * 8_000 + 500;
        let asked = [address(1), address(2)];
        // A chain that does not enforce finality: 0 in every slot, nothing withheld.
        for slot in [1, 4, 5, 30] {
            let view = view_services(&node, &genesis, (0, 0), at(slot));
            let view = view.finality_view(&asked).expect("a view");
            assert_eq!(view.set_sequence(), 0, "slot {slot}");
        }
        // A round with sequence 1 whose next round start applies a change: the state's round in
        // its own slots, the next one's from the first slot past it.
        for (slot, expected) in [(1, 1), (4, 1), (5, 2), (9, 2), (30, 2)] {
            let services = view_services(&node, &genesis, (1, 2), at(slot));
            let view = services.finality_view(&asked).expect("a view");
            assert_eq!(view.set_sequence(), expected, "slot {slot}");
            for account in &asked {
                assert_eq!(view.withheld_until_round_of(account), Some(0));
            }
        }
    }
}
