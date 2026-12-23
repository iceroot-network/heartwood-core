//! What the node API reads, over the node: [`ApiViews`] implements the views of `heartwood-api`
//! (`ChainView`, `StateView`, `PoolView`, `Submitter` and `NetworkView`) from the committed view
//! the node thread publishes, a bounded pool of read-only store connections and the node handle.
//!
//! Nothing here touches the node thread's state, and nothing waits for a commit:
//!
//! - The tip, the round, the validator set and the ranking table are the [`Committed`] view
//!   (`Arc`s, no copy).
//! - The newest blocks are in the committed view; an older block is read from the store by a
//!   blocking task, on a reader of the pool, and counts only up to the tip of the committed view.
//! - A record of the state (an account, a name, the supply, the voters) is read on a reader's
//!   snapshot, and only when the snapshot is of the committed tip: the store holds the commit
//!   before the view is published, so a snapshot started after the view was read is at its tip
//!   or ahead; when it is ahead (a commit not yet published) the read waits a moment and
//!   starts again, and when the chain keeps moving the answer is `Busy` (the API's `unavailable`).
//! - The pool is asked through the node thread ([`NodeHandle::pool_by_arrival`] and its
//!   siblings), a bounded read that waits its turn in the pool's lane.
//!
//! The voters of a validator are found by walking the accounts one row at a time (the store has
//! no index of votes); the sorted rows of the last validator asked for are kept for the tip they
//! were read at, so paging through them costs one walk.
//!
//! A finality proof is built on a reader's snapshot at the tip the route asked at, never on the
//! node thread, and at most two at once; a snapshot of another tip, a build that waits too long for
//! its turn and one that passes its work budget answer `Busy`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use heartwood_api::plugins::rate_limit::ClientKey;
use heartwood_api::views::{
    AssetCreated, AssetPage, AssetQuery, BlockAt, BoxFuture, BuiltProof, ChainView, EnforcedTip,
    EvidencePage, EvidencePlace, EvidenceRow, ExitPage, ExitRow, FinalityProofSource,
    FinalityRulesSource, FinalityStatusSource, FinalityTally, LockEvent, LockKind, LockPage,
    LockQuery, LockRecord, LockRole, LockState, NetworkView, PeerRecord, PoolView, ProofOutcome,
    ProofQuery, ProofRead, RankEntry, Ranking, Read, ShadowCounters, StartRanking, StateView,
    Submitter, SyncView, UnknownActivation, ValidatorLiveness, ViewError, VoterPage, VoterRow,
    page_of_voters, voter_row,
};
use heartwood_blockchain::finality_proof::{Built, ProofBuilder, pending_of, proof_params};
use heartwood_blockchain::{Committed, NodeError, NodeHandle};
use heartwood_crypto::Milestones;
use heartwood_crypto::assets::{EscrowId, TimeLockBounds};
use heartwood_crypto::managers::SeedbedFeatures;
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_database::{
    AssetFilter, ChainRead, DatabaseError, ESCROW_CLAIMED, ESCROW_HTLC, ESCROW_OPEN,
    ESCROW_REFUNDED, ESCROW_TIME_LOCK, EscrowFilter, EscrowIndexRow, EscrowRole, ReaderPool,
    Snapshot, StateRead, StoredBlock,
};
use heartwood_pool::{BatchResult, Entry, ValidatorVersions, VersionEntry};
use heartwood_primitives::{Address, AssetId, Name};
use heartwood_state::accounts::Account;
use heartwood_state::assets::record::AssetRecord;
use heartwood_state::dpos::RankTable;
use heartwood_state::escrow::EscrowKind;
use heartwood_state::machine::Tip;
use heartwood_state::names::NameRecord;
use heartwood_state::persist::{
    decode_account, decode_asset_record, decode_escrow_record, decode_layers, decode_name_record,
    decode_supply,
};
use heartwood_state::round_state::RoundState;
use heartwood_state::supply::SupplyCounters;
use heartwood_state::tally_glue::ANCHOR;
use heartwood_state::validators::{ValidatorRecord, ValidatorSet};
use heartwood_transactions::pool_query::OnlineValidators;

use heartwood_p2p::activation_record::ActivationRecord;
use heartwood_p2p::hidden::HiddenPeers;
use heartwood_p2p::monitor::{PeerInfo, median_height};

use super::announce::Announcements;
use super::chain::NodeView;
use super::relay::Monitor;
use tokio::sync::watch;
use tokio::time::Instant;

/// How many readers the pool holds by default: the walks and the builds that may run at once leave
/// two for the point reads.
pub const READERS: usize = WALKS + BUILDS + 2;

/// How long a read waits for a free reader before it answers `Busy`.
const READER_WAIT: Duration = Duration::from_millis(2_000);

/// How many times a state read starts again because the store was not at the committed tip, and
/// the pause between the starts.
const ATTEMPTS: usize = 40;
const PAUSE: Duration = Duration::from_millis(5);

/// How many walks over the accounts run at once (the pool holds [`READERS`] readers).
const WALKS: usize = 2;

/// How many finality proofs are built at once; the others wait (as long as a read waits for a
/// reader), and the readers stay free for the point reads.
const BUILDS: usize = 2;

/// The work one finality proof's build may do, a unit for each stored row it reads and each header
/// it counts, before it gives up and the read answers `Busy`: about twelve passes over a proof of
/// 1,100 headers whose blocks hold 150 transactions each.
const BUILD_WORK: usize = 2_000_000;

/// How long one walk over the accounts may run before it gives up and the read answers `Busy`.
const WALK_BUDGET: Duration = Duration::from_secs(30);

/// How many accounts a walk reads between two looks at the clock.
const WALK_CLOCK_EVERY: u32 = 1_024;

/// How many submissions of the API may be outstanding at the node thread at once, counting those
/// whose request gave up: well below the 256 places of the pool's lane, so that the API cannot
/// crowd out the transactions the peers post. One more is answered `Busy` without being queued.
const API_POSTS: usize = 64;

/// How many of the [`API_POSTS`] places one client may hold (the client of the API's rate limit),
/// so that one client cannot take them all: one more of its submissions is answered `Busy`
/// without being queued, and the other clients still find places.
const API_POSTS_PER_CLIENT: usize = API_POSTS / 8;

/// How long a pool read or a submission waits for the node thread before it answers `Busy`.
const NODE_WAIT: Duration = Duration::from_secs(5);

/// A node refuses submissions when the median peer height, capped by the clock, is more than
/// this many blocks above its own tip.
pub const FAR_BEHIND_BLOCKS: u32 = 10;

/// The peers and the follower's sync state, as the API reads them.
pub trait PeerSource: Send + Sync {
    /// The connected peers available for disclosure on the status route.
    fn peers(&self) -> Vec<PeerRecord>;
    /// The median of known, nonzero heights reported by connected peers, before the clock cap.
    /// Returns `None` when no peer reports such a height.
    fn robust_target_height(&self) -> Option<u32>;
    /// Whether the node is catching up (its follower says it is not synced).
    fn syncing(&self) -> bool;
    /// The activation seated validators announce that the node does not know, the one the most
    /// seats announce; none by default.
    fn unknown_activation(&self) -> Option<UnknownActivation> {
        None
    }
}

/// A node with no peers to report.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoPeers;

impl PeerSource for NoPeers {
    fn peers(&self) -> Vec<PeerRecord> {
        Vec::new()
    }

    fn robust_target_height(&self) -> Option<u32> {
        None
    }

    fn syncing(&self) -> bool {
        false
    }
}

/// What the views are made of.
pub struct ViewParts {
    /// The committed view as the node thread publishes it.
    pub committed: watch::Receiver<Arc<Committed>>,
    /// The node thread.
    pub node: NodeHandle,
    /// The read-only readers of the node's store.
    pub readers: Arc<ReaderPool>,
    /// The record of online validators, which holds the attestations.
    pub online: Arc<Mutex<ValidatorVersions>>,
    /// The most transactions one submission carries (the pool's per-request count).
    pub max_per_request: usize,
    /// The peers and the sync status.
    pub peers: Arc<dyn PeerSource>,
    /// Where the transactions the pool accepted are queued for the peers.
    pub announce: Arc<Announcements>,
}

/// The sorted rows of the voters of every validator that has any, at one tip.
type VotersByName = BTreeMap<Name, Arc<Vec<VoterRow>>>;

/// The voters of every validator at one tip.
struct VoterCache {
    tip: [u8; 32],
    by_name: VotersByName,
}

/// The voters of the validators, kept for the tip they were read at. One walk over the accounts
/// reads the voters of every validator, so a request for another validator finds its rows kept,
/// and only one walk runs at a time: a request that finds the cache stale waits for the walk that
/// is running (and finds its rows) instead of starting another.
struct VoterIndex {
    kept: Mutex<Option<VoterCache>>,
    flight: Arc<tokio::sync::Mutex<()>>,
}

impl VoterIndex {
    fn new() -> VoterIndex {
        VoterIndex {
            kept: Mutex::new(None),
            flight: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// The sorted rows of the voters of `name` (none for a validator nobody votes for) when the rows
    /// kept are those of `tip`.
    fn kept(&self, tip: [u8; 32], name: &Name) -> Option<Arc<Vec<VoterRow>>> {
        let held = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        held.as_ref()
            .filter(|held| held.tip == tip)
            .map(|held| held.by_name.get(name).cloned().unwrap_or_default())
    }

    /// The rows of the voters of `name` at the tip `tip()` reads: the kept ones, or the ones the
    /// `walk` reads. `walk` gets the guard of the one walk at a time and keeps it as long as its
    /// reader is busy; it answers the tip it read at and the voters of every validator. A request
    /// that waits more than `wait` for the walk that is running answers `Busy`.
    async fn rows<W, F>(
        &self,
        tip: impl Fn() -> [u8; 32],
        name: &Name,
        wait: Duration,
        walk: W,
    ) -> Read<Arc<Vec<VoterRow>>>
    where
        W: FnOnce(tokio::sync::OwnedMutexGuard<()>) -> F,
        F: std::future::Future<Output = Read<([u8; 32], VotersByName)>>,
    {
        if let Some(rows) = self.kept(tip(), name) {
            return Ok(rows);
        }
        let waiting = Arc::clone(&self.flight).lock_owned();
        let guard = tokio::time::timeout(wait, waiting)
            .await
            .map_err(|_| ViewError::Busy)?;
        if let Some(rows) = self.kept(tip(), name) {
            return Ok(rows);
        }
        let (at, by_name) = walk(guard).await?;
        let rows = by_name.get(name).cloned().unwrap_or_default();
        // Kept under the tip the snapshot was at, which a commit may have changed since.
        let mut held = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        *held = Some(VoterCache { tip: at, by_name });
        Ok(rows)
    }
}

/// The API's ranking built from the table of a round, kept while the table is the same one.
struct RankingCache {
    table: Arc<RankTable>,
    ranking: Arc<Ranking>,
}

/// The node, as the node API reads it.
pub struct ApiViews {
    committed: watch::Receiver<Arc<Committed>>,
    node: NodeHandle,
    readers: Arc<ReaderPool>,
    online: Arc<Mutex<ValidatorVersions>>,
    max_per_request: usize,
    peers: Arc<dyn PeerSource>,
    announce: Arc<Announcements>,
    voters: VoterIndex,
    /// The walks over the accounts that may run at once: the others wait, and the readers stay
    /// free for the point reads.
    walks: Arc<tokio::sync::Semaphore>,
    ranking: Mutex<Option<RankingCache>>,
    /// The milestones and the chain id the proofs are built for: `None` where the views build none.
    proofs: Option<(Arc<Milestones>, u64)>,
    builds: Arc<tokio::sync::Semaphore>,
    /// The greatest possible chain height according to this host's clock, if there is a bound.
    ceiling: Option<HeightCeiling>,
    /// The units locked per asset, kept for the tip they were summed at.
    locked: Mutex<LockedTotals>,
    /// The places for the API's submissions outstanding at the node thread.
    posts: Arc<PostPlaces>,
}

/// The places of the API's submissions outstanding at the node thread, by client (a client that
/// holds none has no entry): [`API_POSTS`] over all clients, [`API_POSTS_PER_CLIENT`] per client.
type PostPlaces = Mutex<std::collections::HashMap<ClientKey, usize>>;

/// A place for a submission of `client`, or `None` when all are taken or the client holds its
/// share.
fn take_post_place(places: &Arc<PostPlaces>, client: ClientKey) -> Option<PostPlace> {
    let mut held = places.lock().unwrap_or_else(PoisonError::into_inner);
    let have = held.get(&client).copied().unwrap_or(0);
    if have >= API_POSTS_PER_CLIENT || held.values().sum::<usize>() >= API_POSTS {
        return None;
    }
    held.insert(client, have + 1);
    Some(PostPlace(Arc::clone(places), client))
}

/// A place of a submission; given back on drop.
struct PostPlace(Arc<PostPlaces>, ClientKey);

impl Drop for PostPlace {
    fn drop(&mut self) {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        held.entry(self.1).and_modify(|have| *have -= 1);
        held.retain(|_, have| *have > 0);
    }
}

/// The most totals kept for one tip.
const LOCKED_KEPT: usize = 4_096;

/// The units open locks hold, by asset, at one tip.
#[derive(Default)]
struct LockedTotals {
    tip: [u8; 32],
    totals: std::collections::HashMap<[u8; 32], u128>,
}

/// Where the clock's bound on the chain's height comes from.
type HeightCeiling = Box<dyn Fn() -> Option<u32> + Send + Sync>;

impl ApiViews {
    /// The views over `parts`.
    pub fn new(parts: ViewParts) -> Arc<ApiViews> {
        ApiViews::building(parts, None)
    }

    /// The views over `parts` that build the finality proofs of the chain of `proofs` (its
    /// milestones and its chain id) when its milestones keep a tally and count time.
    pub fn building(parts: ViewParts, proofs: Option<(Arc<Milestones>, u64)>) -> Arc<ApiViews> {
        ApiViews::bounded(parts, proofs, None)
    }

    /// [`ApiViews::building`] with the clock's bound on the chain height. The status route and
    /// the submission gate apply it to the median peer height.
    pub fn bounded(
        parts: ViewParts,
        proofs: Option<(Arc<Milestones>, u64)>,
        ceiling: Option<HeightCeiling>,
    ) -> Arc<ApiViews> {
        Arc::new(ApiViews {
            committed: parts.committed,
            node: parts.node,
            readers: parts.readers,
            online: parts.online,
            max_per_request: parts.max_per_request,
            peers: parts.peers,
            announce: parts.announce,
            voters: VoterIndex::new(),
            walks: Arc::new(tokio::sync::Semaphore::new(WALKS)),
            ranking: Mutex::new(None),
            proofs: proofs.filter(|(milestones, _)| proof_params(milestones).is_some()),
            builds: Arc::new(tokio::sync::Semaphore::new(BUILDS)),
            ceiling,
            locked: Mutex::new(LockedTotals::default()),
            posts: Arc::new(PostPlaces::default()),
        })
    }

    fn view(&self) -> Arc<Committed> {
        Arc::clone(&self.committed.borrow())
    }

    /// Run `read` on a reader's snapshot, as a blocking task.
    async fn on_reader<T, F>(&self, read: F) -> Read<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut heartwood_database::Reader) -> Result<T, DatabaseError> + Send + 'static,
    {
        let readers = Arc::clone(&self.readers);
        let joined = tokio::task::spawn_blocking(move || readers.with(READER_WAIT, read)).await;
        match joined {
            Ok(result) => result.map_err(view_error),
            Err(error) => Err(ViewError::Failed(format!("a read did not finish: {error}"))),
        }
    }

    /// Run `read` on a snapshot of the committed tip. The view is read first; a snapshot that is
    /// not at its tip is dropped and the read starts again.
    async fn at_tip<T, F>(&self, read: F) -> Read<T>
    where
        T: Send + 'static,
        F: Fn(&Snapshot<'_>) -> Result<T, DatabaseError> + Send + Sync + 'static,
    {
        let read = Arc::new(read);
        for _ in 0..ATTEMPTS {
            let committed = self.view();
            let tip = (committed.tip.height, *committed.tip.id.as_bytes());
            let read = Arc::clone(&read);
            let found = self
                .on_reader(move |reader| {
                    let snapshot = reader.snapshot()?;
                    if snapshot.state_tip()? == Some(tip) {
                        read(&snapshot).map(Some)
                    } else {
                        Ok(None)
                    }
                })
                .await?;
            if let Some(found) = found {
                return Ok(found);
            }
            tokio::time::sleep(PAUSE).await;
        }
        Err(ViewError::Busy)
    }

    /// The block at `height` from the store, read on a snapshot of the committed tip: the block
    /// is on the chain of the view, and a height above the tip is no block.
    async fn stored_block(&self, height: u32) -> Read<Option<Arc<StoredBlock>>> {
        if height == 0 || height > self.view().tip.height {
            return Ok(None);
        }
        let found = self
            .at_tip(move |snapshot| snapshot.block_at(height))
            .await?;
        Ok(found.map(Arc::new))
    }
}

/// A store error as the API sees it.
fn view_error(error: DatabaseError) -> ViewError {
    match error {
        DatabaseError::Busy => ViewError::Busy,
        other => ViewError::Failed(other.to_string()),
    }
}

/// A node error as the API sees it.
fn node_error(error: NodeError) -> ViewError {
    match error {
        NodeError::Stopped(_) => ViewError::Stopped,
        NodeError::Busy(_) => ViewError::Busy,
        other => ViewError::Failed(other.to_string()),
    }
}

fn corrupt(error: impl std::fmt::Display) -> DatabaseError {
    DatabaseError::CorruptRow {
        table: "state",
        detail: error.to_string(),
    }
}

/// The reads of the escrow index that the views of the locks make.
trait EscrowReads {
    /// A page by offset, with the count of the rows the filter matches.
    fn page(
        &self,
        filter: &EscrowFilter,
        offset: u32,
        limit: u32,
    ) -> Result<(Vec<EscrowIndexRow>, u64), DatabaseError>;
    /// Up to `limit` rows after a place, with no count and no offset.
    fn after(
        &self,
        filter: &EscrowFilter,
        after: Option<(u32, [u8; 32])>,
        limit: u32,
    ) -> Result<Vec<EscrowIndexRow>, DatabaseError>;
}

impl EscrowReads for Snapshot<'_> {
    fn page(
        &self,
        filter: &EscrowFilter,
        offset: u32,
        limit: u32,
    ) -> Result<(Vec<EscrowIndexRow>, u64), DatabaseError> {
        self.escrow_index_page(filter, offset, limit)
    }

    fn after(
        &self,
        filter: &EscrowFilter,
        after: Option<(u32, [u8; 32])>,
        limit: u32,
    ) -> Result<Vec<EscrowIndexRow>, DatabaseError> {
        self.escrow_index_after(filter, after, limit)
    }
}

/// The units of `asset` that open locks hold, summed over the open rows of the index a page at a
/// time, each page read after the last row of the one before: every row is read once, and no page
/// counts or skips.
fn open_locked_total(reads: &impl EscrowReads, asset: &[u8; 32]) -> Result<u128, DatabaseError> {
    let filter = EscrowFilter {
        account: None,
        kind: None,
        state: Some(ESCROW_OPEN),
        asset: Some(*asset),
    };
    let mut held = 0_u128;
    let mut after = None;
    loop {
        let rows = reads.after(&filter, after, LOCK_SCAN_PAGE)?;
        for row in &rows {
            held = held
                .checked_add(row.amount)
                .ok_or_else(|| corrupt("open locks that overflow"))?;
        }
        match rows.last() {
            Some(last) if rows.len() == LOCK_SCAN_PAGE as usize => {
                after = Some((last.opened_height, last.escrow_id));
            }
            _ => return Ok(held),
        }
    }
}

/// The page of `query` of the open locks of its account, in the order the store keeps (the block
/// that opened the lock, then its id; a lock of both roles as sender first), and the number of such
/// locks in all.
fn account_lock_rows(
    reads: &impl EscrowReads,
    query: &LockQuery,
) -> Result<(Vec<(LockRole, EscrowIndexRow)>, usize), DatabaseError> {
    let roles: &[LockRole] = match query.role {
        Some(LockRole::Sender) => &[LockRole::Sender],
        Some(LockRole::Recipient) => &[LockRole::Recipient],
        None => &[LockRole::Sender, LockRole::Recipient],
    };
    let filters: Vec<(LockRole, EscrowFilter)> = roles
        .iter()
        .map(|role| {
            let side = match role {
                LockRole::Sender => EscrowRole::Sender,
                LockRole::Recipient => EscrowRole::Recipient,
            };
            let filter = EscrowFilter {
                account: Some((*query.address.as_bytes(), side)),
                kind: query
                    .htlc
                    .map(|htlc| if htlc { ESCROW_HTLC } else { ESCROW_TIME_LOCK }),
                state: Some(ESCROW_OPEN),
                asset: None,
            };
            (*role, filter)
        })
        .collect();
    // The count first: a page that starts past the last lock reads no row.
    let mut total = 0_usize;
    for (_, filter) in &filters {
        let (_, count) = reads.page(filter, 0, 0)?;
        total = total.saturating_add(usize::try_from(count).unwrap_or(usize::MAX));
    }
    let mut page = Vec::new();
    if query.offset >= total {
        return Ok((page, total));
    }
    // Per role: the rows read and not merged yet, and the place to read after next (`None` once
    // the role's rows are all read). Each role is read a batch at a time, and only the rows of the
    // page are kept: what one request holds is bounded by the batches and the page, not the offset.
    let mut ahead: Vec<_> = (filters.iter())
        .map(|(role, filter)| (*role, filter, Vec::new().into_iter().peekable(), Some(None)))
        .collect();
    let mut skip = query.offset;
    while page.len() < query.limit {
        for (_, filter, rows, next) in &mut ahead {
            if let (None, Some(after)) = (rows.peek(), *next) {
                let read = reads.after(filter, after, LOCK_SCAN_PAGE)?;
                *next = (read.len() == LOCK_SCAN_PAGE as usize)
                    .then(|| read.last().map(|row| (row.opened_height, row.escrow_id)));
                *rows = read.into_iter().peekable();
            }
        }
        // The least next row; on a tie (a lock of both roles) the first role's, the sender's.
        let least = (ahead.iter_mut().enumerate())
            .filter_map(|(at, (role, _, rows, _))| {
                let key = rows.peek().map(|row| (row.opened_height, row.escrow_id))?;
                Some(((key, at), *role, rows))
            })
            .min_by_key(|(key, ..)| *key);
        let Some(row) = least.and_then(|(_, role, rows)| rows.next().map(|row| (role, row))) else {
            break;
        };
        if skip > 0 {
            skip -= 1;
        } else {
            page.push(row);
        }
    }
    Ok((page, total))
}

/// How many index rows one page of a scan of the open locks of an asset, or one batch of a role of
/// the page of an account's locks, reads.
const LOCK_SCAN_PAGE: u32 = 1_000;

/// Bound each read during a filtered count.
const ASSET_SCAN_PAGE: u32 = 256;

/// Authority follows the live record, even when its holder has never received the asset.
/// Walk records by id in a single snapshot, retaining just the requested window.
fn authority_page(snapshot: &Snapshot<'_>, query: &AssetQuery) -> Result<AssetPage, DatabaseError> {
    let mut page = AssetPage::default();
    let mut after = None;
    loop {
        let rows = snapshot.asset_records_page(after.as_ref(), ASSET_SCAN_PAGE)?;
        if rows.is_empty() {
            return Ok(page);
        }
        for (id, bytes) in rows {
            after = Some(id);
            let asset = AssetId::from_bytes(id);
            let record = decode_asset_record(asset, &bytes).map_err(corrupt)?;
            if !query.matches_record(&record) {
                continue;
            }
            if let Some(who) = query.creator
                && snapshot
                    .asset_index_row(&id)?
                    .is_none_or(|row| row.creator != *who.as_bytes())
            {
                continue;
            }
            if page.total >= query.offset && page.assets.len() < query.limit {
                page.assets.push(asset);
            }
            page.total += 1;
        }
    }
}

/// A lock from its index row, with the terms that release it.
fn lock_record(snapshot: &Snapshot<'_>, row: &EscrowIndexRow) -> Result<LockRecord, DatabaseError> {
    let state = match row.state {
        ESCROW_OPEN => LockState::Open,
        ESCROW_CLAIMED => LockState::Claimed,
        ESCROW_REFUNDED => LockState::Refunded,
        _ => return Err(corrupt("a lock in a state that does not exist")),
    };
    Ok(LockRecord {
        id: row.escrow_id,
        kind: lock_terms(snapshot, row)?,
        asset: AssetId::from_bytes(row.asset_id),
        amount: row.amount,
        sender: Address::from_bytes(row.sender),
        recipient: Address::from_bytes(row.recipient),
        state,
        created: LockEvent {
            transaction_id: row.opened_transaction,
            height: row.opened_height,
        },
        closed: row
            .closed_transaction
            .zip(row.closed_height)
            .map(|(transaction_id, height)| LockEvent {
                transaction_id,
                height,
            }),
        secret: row.secret,
    })
}

/// What releases a lock: for an open one its state record, for a closed one the terms in the
/// transaction that opened it (the rules the chain already judged, so the bounds read are the widest).
fn lock_terms(snapshot: &Snapshot<'_>, row: &EscrowIndexRow) -> Result<LockKind, DatabaseError> {
    if row.state == ESCROW_OPEN
        && let Some(record) = snapshot.escrow_record(&row.escrow_id)?
    {
        return Ok(match decode_escrow_record(&record).map_err(corrupt)?.kind {
            EscrowKind::TimeLock { unlock_slot } => LockKind::TimeLock { unlock_slot },
            EscrowKind::Htlc {
                hash_lock,
                expiry_height,
            } => LockKind::Htlc {
                hash_lock,
                expiry_height,
            },
        });
    }
    let (block, sealed) = if heartwood_crypto::managers::config::SEALING_HEIGHT.is_some() {
        snapshot
            .history_at(row.opened_height)?
            .map(|block| (block.stored, block.sealed))
    } else {
        snapshot
            .block_at(row.opened_height)?
            .map(|block| (block, false))
    }
    .ok_or_else(|| corrupt("a lock opened in a block the store does not hold"))?;
    let stored = block
        .transactions
        .iter()
        .find(|stored| stored.id == row.opened_transaction)
        .ok_or_else(|| corrupt("a lock opened by a transaction its block does not hold"))?;
    let rules = TxRules {
        seedbed: SeedbedFeatures {
            assets: true,
            time_locks: true,
            htlc: true,
            swaps: true,
        },
        time_locks: Some(TimeLockBounds {
            max_entries: u16::MAX,
            last_slot: u32::MAX,
        }),
        max_transaction_bytes: usize::MAX,
        max_witness_entries: u8::MAX,
        ..TxRules::default()
    };
    let transaction = if sealed {
        heartwood_database::sealing::decode_row(&stored.bytes, &rules)
            .map_err(corrupt)?
            .0
    } else {
        Transaction::<Operation>::decode(&stored.bytes, &rules).map_err(corrupt)?
    };
    let id = transaction.id();
    match &transaction.unsigned().operation {
        Operation::TimeLockTransfer(lock) => lock
            .entries()
            .iter()
            .enumerate()
            .find(|(index, _)| {
                u16::try_from(*index)
                    .is_ok_and(|index| *EscrowId::time_lock(&id, index).as_bytes() == row.escrow_id)
            })
            .map(|(_, entry)| LockKind::TimeLock {
                unlock_slot: entry.unlock_slot(),
            })
            .ok_or_else(|| corrupt("a time lock its transaction does not hold")),
        Operation::HtlcLock(lock) if *EscrowId::htlc(&id).as_bytes() == row.escrow_id => {
            Ok(LockKind::Htlc {
                hash_lock: lock.hash_lock,
                expiry_height: lock.expiry_height,
            })
        }
        _ => Err(corrupt("a lock its transaction does not open")),
    }
}

impl ChainView for ApiViews {
    fn tip(&self) -> Tip {
        self.view().tip
    }

    fn round(&self) -> RoundState {
        self.view().round.clone()
    }

    fn validators(&self) -> Arc<ValidatorSet> {
        Arc::clone(&self.view().validators)
    }

    fn block_at(&self, height: u32) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
        Box::pin(async move {
            let committed = self.view();
            if let Some(block) = committed
                .last_blocks
                .iter()
                .find(|block| block.block.height == height)
            {
                return Ok(Some(Arc::clone(block)));
            }
            self.stored_block(height).await
        })
    }

    fn block_by_id(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
        Box::pin(async move {
            let committed = self.view();
            if let Some(block) = committed
                .last_blocks
                .iter()
                .find(|block| block.block.id == id)
            {
                return Ok(Some(Arc::clone(block)));
            }
            let found = self
                .at_tip(move |snapshot| snapshot.block_by_id(&id))
                .await?;
            Ok(found.map(Arc::new))
        })
    }

    fn history_enabled(&self) -> bool {
        heartwood_crypto::managers::config::SEALING_HEIGHT.is_some()
    }

    fn history(
        &self,
        height: u32,
        id: Option<[u8; 32]>,
    ) -> BoxFuture<'_, Read<Option<heartwood_api::views::History>>> {
        Box::pin(async move {
            if !self.history_enabled() {
                let stored = match id {
                    Some(id) => self.block_by_id(id).await?,
                    None => self.block_at(height).await?,
                };
                return Ok(stored.map(|block| (block, false)));
            }
            let found = self
                .at_tip(move |snapshot| match id {
                    Some(id) => snapshot.history_by_id(&id),
                    None => snapshot.history_at(height),
                })
                .await?;
            Ok(found.map(|block| (Arc::new(block.stored), block.sealed)))
        })
    }

    fn finality_source(&self) -> Option<&dyn FinalityStatusSource> {
        Some(self)
    }

    fn finality_rules(&self) -> Option<&dyn FinalityRulesSource> {
        Some(self)
    }

    fn finality_proofs(&self) -> Option<&dyn FinalityProofSource> {
        self.proofs
            .as_ref()
            .map(|_| self as &dyn FinalityProofSource)
    }
}

impl FinalityProofSource for ApiViews {
    /// The builder's answer on a snapshot of the query's tip, with the committed view's finalized
    /// height and pending election at that tip; `Busy` when the view or the snapshot is at another
    /// tip, or when no reader comes free in time.
    fn finality_proof(&self, query: ProofQuery) -> BoxFuture<'_, Read<ProofRead>> {
        Box::pin(async move {
            let (milestones, chain_id) = self.proofs.clone().ok_or(ViewError::Busy)?;
            let committed = self.view();
            let finalized = committed.finality.map(|facts| facts.finalized_height);
            let (Some(finalized), true) = (finalized, committed.tip == query.tip) else {
                return Err(ViewError::Busy);
            };
            let pending = (committed.rules.as_deref())
                .and_then(|rules| pending_of(rules, &committed.validators));
            let params = proof_params(&milestones).ok_or(ViewError::Busy)?;
            let permit = Arc::clone(&self.builds).acquire_owned();
            let permit =
                (tokio::time::timeout(READER_WAIT, permit).await).map_err(|_| ViewError::Busy)?;
            let permit = permit.map_err(|_| ViewError::Stopped)?;
            let tip = (query.tip.height, *query.tip.id.as_bytes());
            let built = self
                .on_reader(move |reader| {
                    let _held = &permit;
                    let snapshot = reader.snapshot()?;
                    if snapshot.state_tip()? != Some(tip) {
                        return Ok(None);
                    }
                    let builder = ProofBuilder {
                        milestones: &milestones,
                        read: &snapshot,
                        chain: (chain_id, snapshot.block_id_at(1)?.unwrap_or_default()),
                        params,
                        finalized,
                        pending,
                        work: BUILD_WORK,
                    };
                    let (trusted, target) = (query.trusted, query.target);
                    let at = |block: BlockAt| (block.height, block.id);
                    (builder.build(at(trusted), at(target), query.successor)).map(Some)
                })
                .await?;
            let outcome = match built.ok_or(ViewError::Busy)? {
                Built::NotFinal => ProofOutcome::NotFinal,
                Built::Proof {
                    target: (height, id),
                    finalizing,
                    complete,
                    successor,
                    bytes,
                } => ProofOutcome::Proof(BuiltProof {
                    target: BlockAt { height, id },
                    finalizing_height: finalizing,
                    complete,
                    successor,
                    bytes,
                }),
                Built::CrossesRecovery(round) => ProofOutcome::CrossesRecovery { round },
                Built::CrossesMilestone(height) => ProofOutcome::CrossesMilestone { height },
                Built::SegmentOverLimit(height) => ProofOutcome::SegmentOverLimit { height },
                Built::TooManySilentSeats { silent, margin } => {
                    ProofOutcome::TooManySilentSeats { silent, margin }
                }
            };
            Ok(ProofRead {
                tip: query.tip,
                finalized_height: finalized,
                outcome,
            })
        })
    }
}

impl FinalityRulesSource for ApiViews {
    /// The rules state, the stall figures, the round, the validators, the round-start ranking and
    /// the tally's finalized height of the committed view at its tip, read from one published view
    /// (shared, not copied); a chain that does not enforce finality has none.
    fn enforced_tip(&self) -> Read<Option<EnforcedTip>> {
        let committed = self.view();
        Ok(
            match (&committed.rules, committed.stall, committed.finality) {
                (Some(rules), Some(stall), Some(tally)) => Some(EnforcedTip {
                    tip: committed.tip,
                    round: committed.round.clone(),
                    rules: Arc::clone(rules),
                    stall,
                    validators: Arc::clone(&committed.validators),
                    start: (committed.start_ranking()).map(|start| StartRanking {
                        round: start.round,
                        ranked: Arc::clone(&start.ranked),
                        eligible: Arc::clone(&start.eligible),
                    }),
                    finalized_height: tally.finalized_height,
                }),
                _ => None,
            },
        )
    }
}

impl FinalityStatusSource for ApiViews {
    /// The tally's facts as the committed view holds them at its tip, and the recorder's five
    /// counters as they are at the moment of the read (they may count blocks of a job still being
    /// committed above the stamp); a chain that keeps no tally has none. Nothing is awaited, and no
    /// lock is held beyond the read of the published view.
    fn finality_status(&self) -> Read<Option<FinalityTally>> {
        let committed = self.view();
        Ok(committed.finality.map(|facts| FinalityTally {
            tip: committed.tip,
            finalized_height: facts.finalized_height,
            expected_max_height_prevoted: facts.expected_max_height_prevoted,
            // Every tally of the node is anchored on the genesis block.
            anchor: ANCHOR,
            counters: self.node.shadow_reader().map(|reader| {
                let seen = reader.counters();
                ShadowCounters {
                    tip_below_finalized: seen.tip_below_finalized,
                    prevote_unexpected: seen.prevote_unexpected,
                    contradicting_pairs: seen.contradicting_pairs,
                    branch_verdict_differs: seen.branch_verdict_differs,
                    previous_forged_below_latest: seen.previous_forged_below_latest,
                }
            }),
        }))
    }
}

impl StateView for ApiViews {
    fn account(&self, address: Address) -> BoxFuture<'_, Read<Option<Account>>> {
        Box::pin(async move {
            self.at_tip(move |snapshot| {
                snapshot
                    .account_record(address.as_bytes())?
                    .map(|record| decode_account(address, &record).map_err(corrupt))
                    .transpose()
            })
            .await
        })
    }

    fn name(&self, name: Name) -> BoxFuture<'_, Read<Option<NameRecord>>> {
        Box::pin(async move {
            self.at_tip(move |snapshot| {
                snapshot
                    .name_record(name.as_bytes())?
                    .map(|record| decode_name_record(&record).map_err(corrupt))
                    .transpose()
            })
            .await
        })
    }

    fn assets(&self) -> BoxFuture<'_, Read<Vec<AssetId>>> {
        Box::pin(async move {
            self.at_tip(|snapshot| {
                let Some(record) = snapshot.supply_record()? else {
                    return Ok(Vec::new());
                };
                let ledger = decode_supply(&record).map_err(corrupt)?;
                Ok(ledger.iter().map(|(id, _)| *id).collect())
            })
            .await
        })
    }

    fn supply(&self, asset: AssetId) -> BoxFuture<'_, Read<Option<SupplyCounters>>> {
        Box::pin(async move {
            self.at_tip(move |snapshot| {
                let Some(record) = snapshot.supply_record()? else {
                    return Ok(None);
                };
                let ledger = decode_supply(&record).map_err(corrupt)?;
                Ok(ledger.get(&asset).copied())
            })
            .await
        })
    }

    fn voters(&self, name: Name, offset: usize, limit: usize) -> BoxFuture<'_, Read<VoterPage>> {
        Box::pin(async move {
            let rows = self
                .voters
                .rows(
                    || *self.view().tip.id.as_bytes(),
                    &name,
                    READER_WAIT,
                    |guard| async move {
                        // One walk at a time, and a permit of the walks: both travel into the
                        // blocking walk. A client that goes away drops this future, but the walk
                        // keeps its reader until it ends, and its places with it.
                        let permit = walk_permit(&self.walks, READER_WAIT).await?;
                        let hold = Arc::new((permit, guard));
                        let (at, found) = self
                            .at_tip(move |snapshot| {
                                let _ = &hold;
                                walk_voters(snapshot, WALK_BUDGET)
                            })
                            .await?;
                        Ok((at, found?))
                    },
                )
                .await?;
            let total = rows.len();
            let start = offset.min(total);
            let end = start.saturating_add(limit).min(total);
            Ok(VoterPage {
                rows: rows.get(start..end).unwrap_or_default().to_vec(),
                total,
            })
        })
    }

    fn ranking(&self) -> BoxFuture<'_, Read<Arc<Ranking>>> {
        Box::pin(async move {
            let committed = self.view();
            let table = committed.ranking().ok_or_else(|| {
                ViewError::Failed("the committed view holds no ranking table".to_owned())
            })?;
            let mut held = self.ranking.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(held) = held.as_ref().filter(|held| Arc::ptr_eq(&held.table, table)) {
                return Ok(Arc::clone(&held.ranking));
            }
            let ranking = Arc::new(Ranking {
                round: table.round,
                entries: table
                    .rows
                    .iter()
                    .map(|row| RankEntry {
                        name: row.name.clone(),
                        rank: Some(row.rank),
                        seated: row.seated,
                        vote_weight: row.weight,
                        voters: row.voters,
                    })
                    .collect(),
                over_threshold: table.over_threshold.clone(),
            });
            *held = Some(RankingCache {
                table: Arc::clone(table),
                ranking: Arc::clone(&ranking),
            });
            Ok(ranking)
        })
    }

    fn attestation(&self, account: Address) -> BoxFuture<'_, Read<Option<VersionEntry>>> {
        Box::pin(async move {
            let round = self.view().round.number();
            let online = self.online.lock().unwrap_or_else(PoisonError::into_inner);
            Ok(valid_attestation(&online, &account, round))
        })
    }

    fn liveness(&self, record: &ValidatorRecord) -> BoxFuture<'_, Read<ValidatorLiveness>> {
        let view = self.view();
        let online = self.online.lock().unwrap_or_else(PoisonError::into_inner);
        let status = ValidatorLiveness {
            attestation: valid_attestation(&online, &record.account, view.round.number()),
            vote_offline: online.vote_offline_at(view.tip.id.as_bytes(), record),
        };
        Box::pin(async move { Ok(status) })
    }

    fn asset_layer(&self) -> BoxFuture<'_, Read<bool>> {
        Box::pin(async move {
            self.at_tip(|snapshot| {
                let marker = snapshot.layers_marker()?;
                if marker.is_empty() {
                    return Ok(false);
                }
                Ok(decode_layers(&marker)
                    .map_err(corrupt)?
                    .assets_since
                    .is_some())
            })
            .await
        })
    }

    fn asset_record(&self, asset: AssetId) -> BoxFuture<'_, Read<Option<AssetRecord>>> {
        Box::pin(async move {
            if asset.is_root() {
                return Ok(None);
            }
            self.at_tip(move |snapshot| {
                snapshot
                    .asset_record(asset.as_bytes())?
                    .map(|record| decode_asset_record(asset, &record).map_err(corrupt))
                    .transpose()
            })
            .await
        })
    }

    fn asset_page(&self, query: AssetQuery) -> BoxFuture<'_, Read<Option<AssetPage>>> {
        Box::pin(async move {
            self.at_tip(move |snapshot| {
                if query.filters_authority() {
                    return authority_page(snapshot, &query).map(Some);
                }
                // ROOT has no index row and sorts first.
                let root = usize::from(query.includes_root());
                let first = root == 1 && query.offset == 0 && query.limit > 0;
                let at = |n| u32::try_from(n).unwrap_or(u32::MAX);
                let offset = at(query.offset.saturating_sub(root));
                let limit = at(query.limit - usize::from(first));
                let read = |filter| snapshot.asset_index_id_page(&filter, offset, limit);
                let (rows, total) = match (&query.creator, &query.symbol) {
                    (None, None) => read(AssetFilter::All)?,
                    (Some(who), None) => read(AssetFilter::Creator(*who.as_bytes()))?,
                    (None, Some(name)) => read(AssetFilter::Symbol(name.as_bytes().to_vec()))?,
                    (Some(who), Some(name)) => read(AssetFilter::CreatorSymbol(
                        *who.as_bytes(),
                        name.as_bytes().to_vec(),
                    ))?,
                };
                let assets = first
                    .then_some(AssetId::ROOT)
                    .into_iter()
                    .chain(
                        rows.into_iter()
                            .map(|row| AssetId::from_bytes(row.asset_id)),
                    )
                    .collect();
                let total = usize::try_from(total)
                    .unwrap_or(usize::MAX)
                    .saturating_add(root);
                Ok(Some(AssetPage { assets, total }))
            })
            .await
        })
    }

    fn asset_created(&self, asset: AssetId) -> BoxFuture<'_, Read<Option<AssetCreated>>> {
        Box::pin(async move {
            self.at_tip(move |snapshot| {
                Ok(snapshot
                    .asset_index_row(asset.as_bytes())?
                    .map(|row| AssetCreated {
                        transaction_id: row.transaction_id,
                        height: row.height,
                        creator: Address::from_bytes(row.creator),
                    }))
            })
            .await
        })
    }

    fn asset_exits(
        &self,
        asset: AssetId,
        offset: usize,
        limit: usize,
    ) -> BoxFuture<'_, Read<ExitPage>> {
        Box::pin(async move {
            let offset = u32::try_from(offset).unwrap_or(u32::MAX);
            let limit = u32::try_from(limit).unwrap_or(u32::MAX);
            self.at_tip(move |snapshot| {
                let (rows, total) = snapshot.asset_exits(asset.as_bytes(), offset, limit)?;
                Ok(ExitPage {
                    rows: rows
                        .into_iter()
                        .map(|row| ExitRow {
                            transaction_id: row.transaction_id,
                            height: row.height,
                            sender: Address::from_bytes(row.sender),
                            amount: row.amount,
                            memo: row.memo,
                        })
                        .collect(),
                    total: usize::try_from(total).unwrap_or(usize::MAX),
                })
            })
            .await
        })
    }

    fn asset_locked(&self, asset: AssetId) -> BoxFuture<'_, Read<u128>> {
        Box::pin(async move {
            let key = *asset.as_bytes();
            let tip = *self.view().tip.id.as_bytes();
            let kept = {
                let held = self.locked.lock().unwrap_or_else(PoisonError::into_inner);
                (held.tip == tip)
                    .then(|| held.totals.get(&key).copied())
                    .flatten()
            };
            if let Some(total) = kept {
                return Ok(total);
            }
            let (at, total) = self
                .at_tip(move |snapshot| {
                    let at = snapshot.state_tip()?.map_or([0; 32], |(_, id)| id);
                    open_locked_total(snapshot, &key).map(|total| (at, total))
                })
                .await?;
            // Kept under the tip the snapshot was at.
            let mut held = self.locked.lock().unwrap_or_else(PoisonError::into_inner);
            if held.tip != at {
                *held = LockedTotals {
                    tip: at,
                    ..LockedTotals::default()
                };
            }
            if held.totals.len() < LOCKED_KEPT {
                held.totals.insert(key, total);
            }
            Ok(total)
        })
    }

    fn lock(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<LockRecord>>> {
        Box::pin(async move {
            self.at_tip(move |snapshot| {
                snapshot
                    .escrow_index_row(&id)?
                    .map(|row| lock_record(snapshot, &row))
                    .transpose()
            })
            .await
        })
    }

    fn account_locks(&self, query: LockQuery) -> BoxFuture<'_, Read<LockPage>> {
        Box::pin(async move {
            self.at_tip(move |snapshot| {
                let (page, total) = account_lock_rows(snapshot, &query)?;
                let rows = page
                    .iter()
                    .map(|(role, row)| lock_record(snapshot, row).map(|lock| (*role, lock)))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(LockPage { rows, total })
            })
            .await
        })
    }

    fn finalized_height(&self) -> BoxFuture<'_, Read<Option<u32>>> {
        let finality = self.view().finality;
        Box::pin(async move { Ok(finality.map(|facts| facts.finalized_height)) })
    }

    fn evidence_rows(
        &self,
        after: Option<EvidencePlace>,
        limit: usize,
    ) -> BoxFuture<'_, Read<EvidencePage>> {
        // The EVIDENCE transactions are the stored rows of their type from the zero sender, read
        // a page after the place the caller gives.
        let kind = OperationKind::Evidence;
        let count = u32::try_from(limit).unwrap_or(u32::MAX);
        Box::pin(async move {
            self.at_tip(move |snapshot| {
                let rows = snapshot.transactions_by_sender_type(
                    Address::ZERO.as_bytes(),
                    kind.group(),
                    kind.type_id(),
                    after.map(|place| (place.height, place.sequence)),
                    count,
                )?;
                // A page that holds as many rows as were asked for may be followed by another.
                let full = u32::try_from(rows.len()).is_ok_and(|read| read >= count);
                let next = (full && count > 0)
                    .then(|| rows.last())
                    .flatten()
                    .map(|row| EvidencePlace {
                        height: row.block_height,
                        sequence: row.sequence,
                    });
                Ok(EvidencePage {
                    rows: rows
                        .into_iter()
                        .map(|row| EvidenceRow {
                            height: row.block_height,
                            id: row.id,
                            bytes: row.bytes,
                        })
                        .collect(),
                    next,
                })
            })
            .await
        })
    }
}

/// The tip `snapshot` is at and the rows of the voters of every validator on it, one account at a
/// time, each validator's rows sorted. A failure of the walk is returned inside the read's own
/// result, so a vote that cannot be split is not taken for a store failure.
fn walk_voters(
    snapshot: &Snapshot<'_>,
    budget: Duration,
) -> Result<([u8; 32], Read<VotersByName>), DatabaseError> {
    let tip = snapshot.state_tip()?.map_or([0; 32], |(_, id)| id);
    let mut found: BTreeMap<Name, Vec<VoterRow>> = BTreeMap::new();
    let mut failure: Option<ViewError> = None;
    let started = Instant::now();
    let mut seen = 0_u32;
    snapshot.each_account(&mut |address, record| {
        // The walk gives up when its budget is spent: the read answers `Busy`, and the reader
        // and the snapshot (which keeps the log from being recycled) are let go.
        seen = seen.wrapping_add(1);
        if seen.is_multiple_of(WALK_CLOCK_EVERY) && started.elapsed() > budget {
            failure = Some(ViewError::Busy);
            return false;
        }
        let account = match decode_account(Address::from_bytes(*address), record) {
            Ok(account) => account,
            Err(error) => {
                failure = Some(ViewError::Failed(format!(
                    "an account cannot be read: {error}"
                )));
                return false;
            }
        };
        let Some(vote) = account.vote() else {
            return true;
        };
        for entry in vote {
            match voter_row(&account, &entry.validator) {
                Ok(Some(row)) => found.entry(entry.validator.clone()).or_default().push(row),
                Ok(None) => {}
                Err(error) => {
                    failure = Some(error);
                    return false;
                }
            }
        }
        true
    })?;
    if let Some(failure) = failure {
        return Ok((tip, Err(failure)));
    }
    // Sorted once, here: a page is a slice of the kept rows.
    let sorted = found
        .into_iter()
        .map(|(name, rows)| (name, Arc::new(page_of_voters(rows, 0, usize::MAX).rows)))
        .collect();
    Ok((tip, Ok(sorted)))
}

/// A permit for one walk over the accounts. The walks wait for it with the clock: a request that
/// finds both permits taken for `wait` answers `Busy`, as the proof build does, so a queue of walks
/// cannot hold the edge's work places (each waiting request holds one) until the connection's idle
/// time ends it.
async fn walk_permit(
    walks: &Arc<tokio::sync::Semaphore>,
    wait: Duration,
) -> Read<tokio::sync::OwnedSemaphorePermit> {
    let permit = Arc::clone(walks).acquire_owned();
    let permit = tokio::time::timeout(wait, permit).await;
    permit
        .map_err(|_| ViewError::Busy)?
        .map_err(|_| ViewError::Stopped)
}

/// Post a batch and offer what the pool accepted to the peers, whoever is still waiting. The post
/// is queued for the node thread, which admits the transactions whether or not the request that
/// asked is still there, so the announcement is made by a task that owns the reply and outlives
/// the request: a request that gives up after `wait` (answering `Busy`) or is dropped (the client
/// went away) does not leave admitted transactions unannounced.
async fn post_and_announce(
    post: impl std::future::Future<Output = Result<BatchResult, NodeError>> + Send + 'static,
    announce: Arc<Announcements>,
    entries: Vec<Entry>,
    wait: Duration,
    place: Option<PostPlace>,
) -> Read<BatchResult> {
    let (reply, answer) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        // The place is the submission's until the node thread has answered it, whoever waits.
        let _place = place;
        let result = post.await;
        if let Ok(admitted) = &result {
            // What the pool accepted is offered to every peer; a refusal is not.
            announce.record(None, &entries, admitted);
        }
        // The request may be gone; the announcement above does not depend on it.
        let _ = reply.send(result);
    });
    let answered = within_for(wait, answer).await?;
    answered
        .map_err(|_| ViewError::Stopped)?
        .map_err(node_error)
}

/// [`post_and_announce`] for a submission of the API from `client`: at most [`API_POSTS`] are
/// outstanding at the node thread, [`API_POSTS_PER_CLIENT`] of one client; one more is answered
/// `Busy` without being queued.
async fn queue_post(
    places: &Arc<PostPlaces>,
    client: ClientKey,
    post: impl std::future::Future<Output = Result<BatchResult, NodeError>> + Send + 'static,
    announce: Arc<Announcements>,
    entries: Vec<Entry>,
    wait: Duration,
) -> Read<BatchResult> {
    // The place is taken before the post is queued and goes with it: it is given back when the
    // node thread has answered, not when the request stops waiting.
    let place = take_post_place(places, client).ok_or(ViewError::Busy)?;
    post_and_announce(post, announce, entries, wait, Some(place)).await
}

async fn within_for<T>(
    wait: Duration,
    call: impl std::future::Future<Output = T>,
) -> Result<T, ViewError> {
    tokio::time::timeout(wait, call)
        .await
        .map_err(|_| ViewError::Busy)
}

/// Wait for the node thread for [`NODE_WAIT`] at most; a request that waits longer (the thread
/// is in a long job) answers `Busy`, so it does not keep one of the edge's slots from the cheap
/// routes.
async fn within<T>(call: impl std::future::Future<Output = T>) -> Result<T, ViewError> {
    tokio::time::timeout(NODE_WAIT, call)
        .await
        .map_err(|_| ViewError::Busy)
}

impl PoolView for ApiViews {
    fn size(&self) -> usize {
        self.node.pool_size()
    }

    fn by_arrival(&self, offset: usize, limit: usize) -> BoxFuture<'_, Read<Vec<[u8; 32]>>> {
        Box::pin(async move {
            // An offset past the pool is an empty page: the node thread is not asked to skip
            // more entries than the pool holds.
            let offset = offset.min(self.node.pool_size());
            match within(self.node.pool_by_arrival(offset, limit)).await? {
                Ok(ids) => Ok(ids),
                Err(NodeError::PoolDisabled) => Ok(Vec::new()),
                Err(error) => Err(node_error(error)),
            }
        })
    }

    fn get(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<Vec<u8>>>> {
        Box::pin(async move {
            match within(self.node.pool_transaction(id)).await? {
                Ok(bytes) => Ok(bytes),
                Err(NodeError::PoolDisabled) => Ok(None),
                Err(error) => Err(node_error(error)),
            }
        })
    }

    fn highest_nonce(&self, sender: Address) -> BoxFuture<'_, Read<Option<u64>>> {
        Box::pin(async move {
            match within(self.node.pool_highest_nonce(*sender.as_bytes())).await? {
                Ok(nonce) => Ok(nonce),
                Err(NodeError::PoolDisabled) => Ok(None),
                Err(error) => Err(node_error(error)),
            }
        })
    }

    fn dropped(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<String>>> {
        Box::pin(async move {
            match within(self.node.pool_dropped(id)).await? {
                Ok(code) => Ok(code.map(str::to_owned)),
                Err(NodeError::PoolDisabled) => Ok(None),
                Err(error) => Err(node_error(error)),
            }
        })
    }
}

impl Submitter for ApiViews {
    fn max_per_request(&self) -> usize {
        self.max_per_request
    }

    fn submit(&self, client: ClientKey, entries: Vec<Entry>) -> BoxFuture<'_, Read<BatchResult>> {
        let node = self.node.clone();
        let sent = entries.clone();
        let post = async move { node.post_transactions(sent).await };
        Box::pin(queue_post(
            &self.posts,
            client,
            post,
            Arc::clone(&self.announce),
            entries,
            NODE_WAIT,
        ))
    }

    fn confirmed(&self, id: [u8; 32]) -> BoxFuture<'_, Read<bool>> {
        Box::pin(async move {
            let found = self
                .at_tip(move |snapshot| snapshot.transaction(&id))
                .await?;
            Ok(found.is_some())
        })
    }
}

impl NetworkView for ApiViews {
    fn sync(&self) -> SyncView {
        let ceiling = self.ceiling.as_ref().and_then(|ceiling| ceiling());
        let target = capped_target(self.peers.robust_target_height(), ceiling);
        let tip = self.view().tip.height;
        SyncView {
            syncing: self.peers.syncing(),
            target_height: target,
            far_behind: far_behind(tip, target),
            unknown_activation: self.peers.unknown_activation(),
        }
    }

    fn peers(&self) -> Vec<PeerRecord> {
        self.peers.peers()
    }
}

/// The peers and the sync status of a relay: the network monitor's peers that proved a node id
/// on the wire and that the relay does not hide (the `hiddenPeers` option), and the follower's
/// word on whether the node is caught up.
pub struct RelayPeers {
    /// The network monitor.
    pub monitor: Arc<Monitor>,
    /// The node as the client reads it.
    pub view: Arc<NodeView>,
    /// The peers the relay never names.
    pub hidden: Arc<HiddenPeers>,
    /// The activations seated validators announce in their hellos.
    pub activations: Arc<ActivationRecord>,
}

/// The peer median used by the node's sync logic. Returns `None` without a known, nonzero height.
fn robust_target(peers: &[PeerInfo]) -> Option<u32> {
    let height = median_height(peers.iter().map(|peer| peer.height));
    (height != 0).then_some(height)
}

/// The shared sync target for status and submissions, capped at the clock bound when available.
fn capped_target(target: Option<u32>, ceiling: Option<u32>) -> Option<u32> {
    target.map(|target| ceiling.map_or(target, |ceiling| target.min(ceiling)))
}

/// Whether the capped peer target is more than [`FAR_BEHIND_BLOCKS`] above `tip`.
fn far_behind(tip: u32, target: Option<u32>) -> bool {
    target.is_some_and(|target| target > tip.saturating_add(FAR_BEHIND_BLOCKS))
}

/// The records of the peers of `peers` that proved a node id and that `hidden` does not hide, by
/// the address or the node id.
fn listed(peers: Vec<PeerInfo>, hidden: &HiddenPeers) -> Vec<PeerRecord> {
    peers
        .into_iter()
        .filter(|peer| {
            let node_id = peer.key.as_ref().map(|key| key.node_id.as_str());
            !hidden.hides_peer(peer.ip, node_id)
        })
        .filter_map(|peer| {
            let node_id = heartwood_primitives::hex::decode_array::<32>(&peer.key?.node_id).ok()?;
            Some(PeerRecord {
                node_id,
                version: peer.version,
                height: peer.height,
            })
        })
        .collect()
}

impl PeerSource for RelayPeers {
    fn peers(&self) -> Vec<PeerRecord> {
        listed(self.monitor.peers(), &self.hidden)
    }

    fn robust_target_height(&self) -> Option<u32> {
        robust_target(&self.monitor.peers())
    }

    fn syncing(&self) -> bool {
        !self.view.published().synced
    }

    fn unknown_activation(&self) -> Option<UnknownActivation> {
        let chain = self.view.as_ref();
        let tip = heartwood_p2p::ChainView::network_tip(chain).0;
        // The hold is judged again on each read, so the answer follows the seats and the tip.
        let (found, quorum, held) = match self.activations.assess(chain) {
            Some(hold) => (
                hold.announced,
                hold.quorum,
                tip.saturating_add(1) >= hold.height(),
            ),
            None => {
                let found = self.activations.leading(chain)?;
                (
                    found,
                    heartwood_blockchain::activation_quorum(found.of),
                    false,
                )
            }
        };
        Some(UnknownActivation {
            height: found.height,
            protocol_version: found.protocol_version,
            seats: found.seats,
            of: found.of,
            quorum,
            upgrade_required: held,
        })
    }
}

/// A source of peers that is filled in once the relay's parts exist: the API starts with the
/// node, the monitor is made after it.
#[derive(Default)]
pub struct LatePeers {
    inner: std::sync::OnceLock<Arc<dyn PeerSource>>,
}

impl LatePeers {
    /// Say where the peers come from.
    pub fn set(&self, source: Arc<dyn PeerSource>) {
        let _ = self.inner.set(source);
    }
}

impl PeerSource for LatePeers {
    fn peers(&self) -> Vec<PeerRecord> {
        self.inner
            .get()
            .map_or_else(Vec::new, |source| source.peers())
    }

    fn robust_target_height(&self) -> Option<u32> {
        self.inner
            .get()
            .and_then(|source| source.robust_target_height())
    }

    fn syncing(&self) -> bool {
        self.inner.get().is_some_and(|source| source.syncing())
    }

    fn unknown_activation(&self) -> Option<UnknownActivation> {
        self.inner.get()?.unknown_activation()
    }
}

/// What the API's server is made of.
pub struct ApiStart {
    /// The API's options.
    pub config: heartwood_api::ApiConfig,
    /// The views' parts.
    pub views: ViewParts,
    /// The network.
    pub network: Arc<heartwood_crypto::Network>,
    /// The milestones.
    pub milestones: Arc<heartwood_crypto::Milestones>,
    /// The wall clock.
    pub clock: Arc<dyn heartwood_kernel::Clock>,
    /// The software version the API reports.
    pub software_version: String,
    /// The optional release stamp of this process.
    pub release: Option<&'static str>,
}

/// The context of the API over `start`'s node.
pub fn context_of(start: ApiStart) -> Arc<heartwood_api::ApiContext> {
    let proofs = (Arc::clone(&start.milestones), start.network.chain_id);
    let ceiling: HeightCeiling = {
        let milestones = Arc::clone(&start.milestones);
        let clock = Arc::clone(&start.clock);
        let epoch_ms = i64::from(start.network.epoch_seconds).saturating_mul(1000);
        Box::new(move || {
            heartwood_forger::chain_read::height_ceiling(&milestones, clock.now_ms(), epoch_ms)
        })
    };
    let views = ApiViews::bounded(start.views, Some(proofs), Some(ceiling));
    Arc::new(heartwood_api::ApiContext {
        config: start.config,
        network: start.network,
        milestones: start.milestones,
        software_version: start.software_version,
        release: start.release,
        chain: views.clone(),
        state: views.clone(),
        pool: views.clone(),
        submitter: views.clone(),
        peers: views,
        clock: start.clock,
    })
}

/// The attestation of the validator at `account` that `/validator` shows: the record's entry while
/// the node's round (the round of its tip) is the entry's round or the next (`wire.md`, signer and
/// validity; `api.md`, "the newest valid attestation"). The record itself keeps an entry for five
/// rounds, for the pool's offline rule, so an entry past its window is held but not shown.
fn valid_attestation(
    record: &ValidatorVersions,
    account: &Address,
    round: u32,
) -> Option<VersionEntry> {
    record
        .entry(account.as_bytes())
        .filter(|entry| entry.round <= round && round <= entry.round.saturating_add(1))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use heartwood_p2p::hidden::HiddenEntry;
    use heartwood_p2p::seams::VerifiedKey;

    use super::*;

    fn peer(ip: &str, id: u8) -> PeerInfo {
        PeerInfo {
            ip: ip.parse::<IpAddr>().unwrap(),
            port: 4000,
            version: Some("1.0.0".to_owned()),
            height: Some(7),
            latency: None,
            key: Some(VerifiedKey {
                node_id: format!("{id:02x}").repeat(32),
                pinned: false,
            }),
            hello_refused: None,
        }
    }

    fn peer_at(id: u8, height: Option<u32>) -> PeerInfo {
        PeerInfo {
            height,
            ..peer(&format!("192.0.2.{id}"), id)
        }
    }

    #[test]
    fn one_peer_claiming_a_far_higher_tip_does_not_close_submissions() {
        let tip = 100;
        let heights = |claims: &[u32]| -> Vec<PeerInfo> {
            (1..)
                .zip(claims)
                .map(|(id, height)| peer_at(id, Some(*height)))
                .collect()
        };
        let gate = |claims: &[u32], ceiling: Option<u32>| {
            far_behind(tip, capped_target(robust_target(&heights(claims)), ceiling))
        };
        // Four peers, one of them a thousand blocks ahead: the median is the honest figure.
        assert!(!gate(&[100, 101, 100, 1_100], None));
        // A single peer, or two, can say what it likes: the clock bounds the claim.
        assert!(!gate(&[1_100], Some(102)));
        assert!(!gate(&[101, 1_100], Some(102)));
        // A node that is far behind the honest peers still refuses to take submissions.
        assert!(gate(&[500, 500, 501, 500], Some(501)));
        assert!(gate(&[500], None));
        // No peer with a known height, no claim.
        assert!(!far_behind(tip, robust_target(&[peer_at(1, None)])));
    }

    fn voter(byte: u8, weight: u128) -> VoterRow {
        VoterRow {
            address: Address::from_bytes([byte; 32]),
            balance: weight,
            basis_points: 10_000,
            weight,
        }
    }

    #[tokio::test]
    async fn alternating_voter_requests_for_two_validators_walk_the_accounts_once_per_tip() {
        use std::cell::Cell;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let names = [
            Name::new("exampleone").unwrap(),
            Name::new("exampletwo").unwrap(),
        ];
        let index = VoterIndex::new();
        let walks = AtomicUsize::new(0);
        let tip = Cell::new([1_u8; 32]);
        // A request for `name`; a walk reads the voters of both validators.
        async fn ask(
            index: &VoterIndex,
            walks: &AtomicUsize,
            tip: &Cell<[u8; 32]>,
            names: &[Name; 2],
            name: &Name,
        ) -> usize {
            let rows = index
                .rows(
                    || tip.get(),
                    name,
                    Duration::from_millis(50),
                    |guard| {
                        walks.fetch_add(1, Ordering::SeqCst);
                        let now = tip.get();
                        let [a, b] = names.clone();
                        async move {
                            let _guard = guard;
                            let mut by_name = VotersByName::new();
                            by_name.insert(a, Arc::new(vec![voter(1, 5)]));
                            by_name.insert(b, Arc::new(vec![voter(2, 7), voter(3, 6)]));
                            Ok((now, by_name))
                        }
                    },
                )
                .await;
            rows.unwrap().len()
        }
        // The two validators asked for in turn: one walk serves both.
        for _ in 0..3 {
            assert_eq!(ask(&index, &walks, &tip, &names, &names[0]).await, 1);
            assert_eq!(ask(&index, &walks, &tip, &names, &names[1]).await, 2);
        }
        assert_eq!(walks.load(Ordering::SeqCst), 1);
        // A block commits: the next request walks again, once for both.
        tip.set([2; 32]);
        assert_eq!(ask(&index, &walks, &tip, &names, &names[1]).await, 2);
        assert_eq!(ask(&index, &walks, &tip, &names, &names[0]).await, 1);
        assert_eq!(walks.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_request_that_finds_a_walk_running_waits_for_it_and_does_not_start_another() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let name = Name::new("exampleone").unwrap();
        let index = Arc::new(VoterIndex::new());
        let walks = Arc::new(AtomicUsize::new(0));
        let ask = |index: Arc<VoterIndex>, walks: Arc<AtomicUsize>, name: Name| async move {
            let asked = name.clone();
            index
                .rows(
                    || [1; 32],
                    &name,
                    Duration::from_secs(5),
                    |guard| {
                        walks.fetch_add(1, Ordering::SeqCst);
                        async move {
                            let _guard = guard;
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            let mut by_name = VotersByName::new();
                            by_name.insert(asked, Arc::new(Vec::new()));
                            Ok(([1; 32], by_name))
                        }
                    },
                )
                .await
        };
        let (one, two) = tokio::join!(
            ask(Arc::clone(&index), Arc::clone(&walks), name.clone()),
            ask(Arc::clone(&index), Arc::clone(&walks), name.clone()),
        );
        assert!(one.is_ok() && two.is_ok());
        assert_eq!(walks.load(Ordering::SeqCst), 1);
    }

    /// An escrow index in memory that counts what a read costs the way the store does: a page by
    /// offset counts the rows the filter matches, skips the offset and reads the page; a read after
    /// a place reads the rows it returns.
    struct Index {
        rows: Vec<EscrowIndexRow>,
        cost: std::cell::Cell<u64>,
        returned: std::cell::Cell<u64>,
        /// The most rows one read returned.
        largest: std::cell::Cell<u64>,
    }

    impl Index {
        fn new(mut rows: Vec<EscrowIndexRow>) -> Index {
            rows.sort_by_key(|row| (row.opened_height, row.escrow_id));
            Index {
                rows,
                cost: std::cell::Cell::new(0),
                returned: std::cell::Cell::new(0),
                largest: std::cell::Cell::new(0),
            }
        }

        fn matching(&self, filter: &EscrowFilter) -> Vec<EscrowIndexRow> {
            let side = |row: &EscrowIndexRow| match &filter.account {
                None => true,
                Some((account, EscrowRole::Sender)) => &row.sender == account,
                Some((account, EscrowRole::Recipient)) => &row.recipient == account,
                Some((account, EscrowRole::Either)) => {
                    &row.sender == account || &row.recipient == account
                }
            };
            self.rows
                .iter()
                .filter(|row| side(row))
                .filter(|row| filter.kind.is_none_or(|kind| row.kind == kind))
                .filter(|row| filter.state.is_none_or(|state| row.state == state))
                .filter(|row| filter.asset.is_none_or(|asset| row.asset_id == asset))
                .cloned()
                .collect()
        }

        fn charge(&self, cost: usize, returned: usize) {
            self.cost.set(self.cost.get() + cost as u64);
            self.returned.set(self.returned.get() + returned as u64);
            self.largest.set(self.largest.get().max(returned as u64));
        }
    }

    impl EscrowReads for Index {
        fn page(
            &self,
            filter: &EscrowFilter,
            offset: u32,
            limit: u32,
        ) -> Result<(Vec<EscrowIndexRow>, u64), DatabaseError> {
            let all = self.matching(filter);
            let page: Vec<_> = all
                .iter()
                .skip(offset as usize)
                .take(limit as usize)
                .cloned()
                .collect();
            self.charge(
                all.len() + (offset as usize).min(all.len()) + page.len(),
                page.len(),
            );
            Ok((page, all.len() as u64))
        }

        fn after(
            &self,
            filter: &EscrowFilter,
            after: Option<(u32, [u8; 32])>,
            limit: u32,
        ) -> Result<Vec<EscrowIndexRow>, DatabaseError> {
            let page: Vec<_> = self
                .matching(filter)
                .into_iter()
                .filter(|row| after.is_none_or(|place| (row.opened_height, row.escrow_id) > place))
                .take(limit as usize)
                .collect();
            self.charge(page.len(), page.len());
            Ok(page)
        }
    }

    fn lock_row(id: u32, asset: u8, sender: u8, recipient: u8) -> EscrowIndexRow {
        let mut escrow_id = [0_u8; 32];
        escrow_id[..4].copy_from_slice(&id.to_be_bytes());
        EscrowIndexRow {
            escrow_id,
            kind: ESCROW_TIME_LOCK,
            asset_id: [asset; 32],
            sender: [sender; 32],
            recipient: [recipient; 32],
            amount: u128::from(id) + 1,
            opened_height: 1 + id / 7,
            opened_transaction: [0; 32],
            state: ESCROW_OPEN,
            closed_height: None,
            closed_transaction: None,
            secret: None,
        }
    }

    #[test]
    fn the_locked_total_of_an_asset_reads_each_open_lock_once() {
        let count: u32 = 5_000;
        let mut rows: Vec<_> = (0..count).map(|id| lock_row(id, 0xA0, 1, 2)).collect();
        // Locks of another asset and a closed lock are not part of the total.
        rows.extend((count..count + 50).map(|id| lock_row(id, 0xB0, 1, 2)));
        let mut closed = lock_row(count + 60, 0xA0, 1, 2);
        closed.state = heartwood_database::ESCROW_CLAIMED;
        closed.closed_height = Some(99);
        rows.push(closed);
        let index = Index::new(rows);
        let total = open_locked_total(&index, &[0xA0; 32]).unwrap();
        assert_eq!(total, (1..=u128::from(count)).sum::<u128>());
        // The rows are read once, and the cost is the rows: not a count and a skip for each page.
        assert!(
            index.returned.get() <= u64::from(count),
            "{}",
            index.returned.get()
        );
        assert!(
            index.cost.get() <= 2 * u64::from(count),
            "{}",
            index.cost.get()
        );
    }

    #[test]
    fn an_offset_past_the_open_locks_of_an_account_reads_no_rows() {
        let rows: Vec<_> = (0..100)
            .map(|id| lock_row(id, 0xA0, 1, 9))
            .chain((100..140).map(|id| lock_row(id, 0xA0, 9, 2)))
            .collect();
        let index = Index::new(rows);
        let query = |offset, limit| LockQuery {
            address: Address::from_bytes([9; 32]),
            role: None,
            htlc: None,
            offset,
            limit,
        };
        let (merged, total) = account_lock_rows(&index, &query(1_000_000, 50)).unwrap();
        assert_eq!((merged.len(), total), (0, 140));
        assert_eq!(index.returned.get(), 0);
        // A page inside the locks still reads them, and holds only the rows of the page.
        let (merged, total) = account_lock_rows(&index, &query(120, 50)).unwrap();
        assert_eq!(total, 140);
        assert_eq!(merged.len(), 20);
    }

    /// The page of `query` the slow way: every matching row of each role, sender rows first,
    /// sorted (stably) in the order the store keeps, then sliced.
    fn reference_lock_page(
        rows: &[EscrowIndexRow],
        query: &LockQuery,
    ) -> (Vec<(LockRole, [u8; 32])>, usize) {
        let account = *query.address.as_bytes();
        let kind = query
            .htlc
            .map(|htlc| if htlc { ESCROW_HTLC } else { ESCROW_TIME_LOCK });
        let mut all = Vec::new();
        for role in [LockRole::Sender, LockRole::Recipient] {
            if query.role.is_some_and(|asked| asked != role) {
                continue;
            }
            all.extend(
                rows.iter()
                    .filter(|row| row.state == ESCROW_OPEN)
                    .filter(|row| kind.is_none_or(|kind| row.kind == kind))
                    .filter(|row| match role {
                        LockRole::Sender => row.sender == account,
                        LockRole::Recipient => row.recipient == account,
                    })
                    .map(|row| (role, (row.opened_height, row.escrow_id))),
            );
        }
        all.sort_by_key(|(_, key)| *key);
        let total = all.len();
        let page = all
            .into_iter()
            .skip(query.offset)
            .take(query.limit)
            .map(|(role, (_, id))| (role, id))
            .collect();
        (page, total)
    }

    #[test]
    fn a_page_of_the_locks_of_an_account_is_the_merged_page_and_holds_only_bounded_reads() {
        // Account 9 sends 2,600 locks and receives 1,300 (unequal lengths, many heights shared
        // by several locks), 40 of them to itself (both roles), with hash locks among them,
        // closed locks and the locks of other accounts mixed in.
        let mut rows = Vec::new();
        for id in 0..4_200_u32 {
            let (sender, recipient) = match id % 3 {
                _ if id < 40 => (9, 9),
                0 | 1 => (9, 2),
                _ => (3, 9),
            };
            let mut row = lock_row(id, 0xA0, sender, recipient);
            if id % 5 == 0 {
                row.kind = ESCROW_HTLC;
            }
            if id % 11 == 0 {
                row.state = heartwood_database::ESCROW_CLAIMED;
            }
            rows.push(row);
        }
        rows.extend((5_000..5_300).map(|id| lock_row(id, 0xA0, 4, 5)));
        let index = Index::new(rows.clone());
        let mut queries = Vec::new();
        for role in [None, Some(LockRole::Sender), Some(LockRole::Recipient)] {
            for htlc in [None, Some(true), Some(false)] {
                for (offset, limit) in [
                    (0, 1),
                    (0, 100),
                    (39, 3),
                    (999, 2),
                    (1_000, 100),
                    (1_997, 7),
                    (2_950, 100),
                    (3_400, 100),
                    (3_600, 100),
                    (1_000_000, 100),
                ] {
                    queries.push(LockQuery {
                        address: Address::from_bytes([9; 32]),
                        role,
                        htlc,
                        offset,
                        limit,
                    });
                }
            }
        }
        for query in &queries {
            let (merged, total) = account_lock_rows(&index, query).unwrap();
            let got: Vec<_> = merged
                .iter()
                .map(|(role, row)| (*role, row.escrow_id))
                .collect();
            assert_eq!((got, total), reference_lock_page(&rows, query), "{query:?}");
        }
        // No read returned more than one batch, whatever the offset.
        assert!(
            index.largest.get() <= u64::from(LOCK_SCAN_PAGE),
            "{}",
            index.largest.get()
        );
    }

    #[tokio::test]
    async fn api_posts_queued_for_the_node_thread_are_capped_below_the_pool_lane() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        // The pool's lane holds 256 places.
        const { assert!(API_POSTS < 256) };
        let announce = Arc::new(Announcements::new(
            Arc::new(heartwood_kernel::ManualClock::new(1_000_000)),
            40,
        ));
        let places = Arc::new(PostPlaces::default());
        let queued = Arc::new(AtomicUsize::new(0));
        let mut answers = Vec::new();
        // The node thread is away: no post is ever answered, and each request gives up. Each post
        // comes from a client of its own, so no client's share is what refuses it.
        for index in 0..API_POSTS + 10 {
            let [_, _, c, d] = u32::try_from(index).unwrap_or(u32::MAX).to_be_bytes();
            let key = ClientKey::V4(std::net::Ipv4Addr::new(203, 0, c, d));
            let queued = Arc::clone(&queued);
            let post = async move {
                queued.fetch_add(1, Ordering::SeqCst);
                std::future::pending::<Result<BatchResult, NodeError>>().await
            };
            let waited = Duration::from_millis(5);
            let answer = queue_post(
                &places,
                key,
                post,
                Arc::clone(&announce),
                Vec::new(),
                waited,
            );
            answers.push(answer.await);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            answers
                .iter()
                .all(|answer| matches!(answer, Err(ViewError::Busy)))
        );
        assert_eq!(queued.load(Ordering::SeqCst), API_POSTS);
    }

    #[tokio::test]
    async fn one_client_holds_at_most_its_share_of_the_api_posts_and_others_still_queue() {
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering};
        const { assert!(API_POSTS_PER_CLIENT < API_POSTS) };
        let announce = Arc::new(Announcements::new(
            Arc::new(heartwood_kernel::ManualClock::new(1_000_000)),
            40,
        ));
        let places = Arc::new(PostPlaces::default());
        let queued = Arc::new(AtomicUsize::new(0));
        let client = |last: u8| ClientKey::V4(Ipv4Addr::new(198, 51, 100, last));
        // The node thread is away: no post is ever answered, and each request gives up.
        let post_for = |key: ClientKey| {
            let queued = Arc::clone(&queued);
            let post = async move {
                queued.fetch_add(1, Ordering::SeqCst);
                std::future::pending::<Result<BatchResult, NodeError>>().await
            };
            let waited = Duration::from_millis(5);
            queue_post(
                &places,
                key,
                post,
                Arc::clone(&announce),
                Vec::new(),
                waited,
            )
        };
        // One client posts far more than its share: only its share is queued.
        for _ in 0..API_POSTS + 10 {
            assert!(matches!(post_for(client(1)).await, Err(ViewError::Busy)));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(queued.load(Ordering::SeqCst), API_POSTS_PER_CLIENT);
        // Another client still has places of its own.
        assert!(matches!(post_for(client(2)).await, Err(ViewError::Busy)));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(queued.load(Ordering::SeqCst), API_POSTS_PER_CLIENT + 1);
        // Many clients together still queue at most the whole cap.
        for last in 3..=200 {
            let _ = post_for(client(last)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(queued.load(Ordering::SeqCst), API_POSTS);
    }

    #[tokio::test]
    async fn a_walk_that_finds_both_permits_taken_answers_busy_after_its_wait_and_not_never() {
        let walks = Arc::new(tokio::sync::Semaphore::new(WALKS));
        let held: Vec<_> = (0..WALKS).map(|_| walks.try_acquire().unwrap()).collect();
        let waited = Duration::from_millis(50);
        let asked = tokio::time::timeout(Duration::from_secs(5), walk_permit(&walks, waited));
        let answer = asked.await.expect("the wait ends by itself");
        assert!(matches!(answer, Err(ViewError::Busy)), "{answer:?}");
        // With a permit free the walk gets it at once.
        drop(held);
        assert!(walk_permit(&walks, waited).await.is_ok());
    }

    #[tokio::test]
    async fn a_submission_whose_wait_ends_early_is_still_announced_as_the_pool_admitted_it() {
        use heartwood_crypto::transactions::TransactionId;
        use heartwood_kernel::ManualClock;
        let announce = Arc::new(Announcements::new(
            Arc::new(ManualClock::new(1_000_000)),
            40,
        ));
        let entries = vec![Entry { bytes: vec![5; 3] }];
        let id = TransactionId([5; 32]);
        // The node thread admits the entry at once and delivers its reply after the wait.
        let admitted = BatchResult {
            accepted: vec![id],
            broadcast: vec![id],
            refused: Vec::new(),
            evicted: Vec::new(),
        };
        let slow = async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            Ok(admitted)
        };
        let waited = Duration::from_millis(20);
        let answer = post_and_announce(slow, Arc::clone(&announce), entries, waited, None).await;
        assert!(matches!(answer, Err(ViewError::Busy)), "{answer:?}");
        // The caller was told unavailable, and what the pool admitted is announced all the same.
        for _ in 0..100 {
            if !announce.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(announce.ids(), [[5; 32]]);
    }

    #[test]
    fn a_hidden_peer_is_not_listed_and_a_normal_one_is() {
        let entries =
            ["10.0.0.0/24", &"cd".repeat(32)].map(|text| HiddenEntry::parse(text).unwrap());
        let hidden = HiddenPeers::new(entries);
        let peers = vec![
            peer("10.0.0.7", 0xab),
            peer("192.0.2.9", 0xcd),
            peer("192.0.2.10", 0xef),
        ];
        let records = listed(peers, &hidden);
        let ids: Vec<u8> = records.iter().map(|record| record.node_id[0]).collect();
        assert_eq!(
            ids,
            [0xef],
            "hidden by address and by node id, the other listed"
        );
        let everyone = listed(vec![peer("10.0.0.7", 0xab)], &HiddenPeers::default());
        assert_eq!(everyone.len(), 1);
    }

    #[test]
    fn a_stopped_forgers_attestation_is_shown_for_two_rounds_and_the_record_keeps_it_for_five() {
        // The forger posts the attestation of round 3 and stops: no later one comes.
        let account = Address::from_bytes([7; 32]);
        let mut record = ValidatorVersions::new();
        record.set([7; 32], 3, "1.0.0".to_owned());
        record.set([8; 32], 6, "1.0.0".to_owned());
        let shown = |record: &ValidatorVersions, round| {
            valid_attestation(record, &account, round).map(|entry| entry.round)
        };
        let online = |record: &ValidatorVersions| record.version(&[7; 32]).is_some();
        // The node starts each round as its tip reaches it, and expires the record then.
        for (round, want_shown, want_online) in [
            (3, Some(3), true),
            (4, Some(3), true),
            (5, None, true),
            (8, None, true),
            (9, None, false),
        ] {
            record.expire(round);
            assert_eq!(shown(&record, round), want_shown, "round {round}");
            assert_eq!(online(&record), want_online, "round {round}");
        }
        // Another validator's entry is not taken for this one's, and a round before the entry's is
        // not its window either.
        assert_eq!(valid_attestation(&record, &account, 9), None);
        let other = Address::from_bytes([8; 32]);
        assert_eq!(valid_attestation(&record, &other, 5), None);
        assert_eq!(
            valid_attestation(&record, &other, 7).map(|e| e.round),
            Some(6)
        );
    }
}
