//! The node thread and its handle: the one holder of the state, the store and the pool.
//!
//! [`Node::spawn`] starts the node: it restores the state from the store (or writes the genesis
//! block on a first start), judges the stored chain against the persisted finality anchor of a
//! relay on a network that enforces finality and then against the release checkpoint, puts the
//! pool back, publishes the first
//! [`Committed`] view and starts the thread (the `runtime` module). The [`NodeHandle`] is what the rest of the process holds:
//! cheap to clone, it reads the committed view without waiting (`status`, `round_validators`),
//! queues blocks without waiting (`handle_incoming_block`, which answers `Busy` when the queue is
//! full and blames nobody) and asks the thread for the rest (`post_transactions`, `collate`,
//! `remove_blocks`, `choose`, `offer_branch`) through a reply the caller awaits (or blocks on, in
//! the `_blocking` forms).
//!
//! A fatal error ends the thread and is published on [`Node::fatal`]; [`NodeFatal::exit_code`] is
//! the status a process that stops on it exits with (70 for a conservation violation).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use heartwood_crypto::Checkpoint;
use heartwood_crypto::blocks::BlockId;
use heartwood_database::{ChainRead, Settings};
use heartwood_kernel::Clock;
use heartwood_pool::{BatchResult, Entry, Source, ValidatorVersions};
use tokio::sync::{oneshot, watch};

use crate::activation_hold::ActivationHold;
use crate::checkpoint::{ProbeLink, ProbeVerdict};
use crate::commit::ChainStore;
use crate::committed::{Committed, recent_blocks};
use crate::demotion::Pairs;
use crate::dropped::Dropped;
use crate::errors::{NodeError, NodeFatal, NodeStopped, StartError, StoreError};
use crate::events::{CommitObserver, NoListener, NoObserver, NodeListener};
use crate::evidence_observer::Observer;
use crate::finality_anchor::{self, Standing};
use crate::fork_choice::{BranchOffer, Choice, Floor, ReceiptFlags, SwitchOutcome, TipClaim};
use crate::fork_round::{Asker, RoundAfter, RoundAfterError, RoundsKept, stored_undo};
use crate::genesis::PinnedGenesis;
use crate::inbox::{Own, PoolFound, PoolQuery, PoolWork, Shared};
use crate::pool_steps::PoolSteps;
use crate::processor::{BlockProcess, IncomingBlock};
use crate::queue::{QueueLimits, QueueStatus, QueuedBlock};
use crate::restore::{RestorePath, restore_for_node};
use crate::rules::ChainRules;
use crate::runtime::{READD_BYTES, Runtime, with_pool};
use crate::shadow::{Shadow, ShadowReader};
use crate::sink::{BlockSink, NoSink};

/// The most ids one read of the pool by arrival returns.
pub const POOL_PAGE_MAX: usize = 100;

/// The wire bytes of the transactions of a block candidate, in block order.
pub type Candidates = Vec<Vec<u8>>;

/// The chain's tip, as published after each commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainStatus {
    /// The tip's height.
    pub height: u32,
    /// The tip's id.
    pub id: BlockId,
    /// The tip's timestamp.
    pub timestamp: u32,
}

mod prepared;
pub use prepared::{CheckedStart, CheckedView, Launch};

/// What a node starts from.
pub struct NodeConfig<R> {
    /// The network's rules.
    pub rules: R,
    /// The genesis block the network pins.
    pub pinned: PinnedGenesis,
    /// The genesis block's bytes.
    pub genesis_bytes: Vec<u8>,
    /// Where the store is.
    pub settings: Settings,
    /// The network's epoch, in seconds since the Unix epoch: block times count from it.
    pub epoch_seconds: i64,
    /// The block queue's bounds.
    pub limits: QueueLimits,
    /// The approximate bytes of undo records the state keeps in memory.
    pub journal_budget: usize,
}

/// What the node reports to and reads from the rest of the process.
pub struct NodeParts {
    /// The pool, when the node runs one.
    pub pool: Option<Box<dyn PoolSteps>>,
    /// Who sees every state change on the node thread.
    pub observer: Box<dyn CommitObserver>,
    /// Who hears the events of each commit.
    pub listener: Arc<dyn NodeListener>,
    /// Who hears of the blocks the node refused.
    pub sink: Arc<dyn BlockSink>,
    /// The bytes of transactions one removal of blocks keeps in memory for the pool, at most
    /// (default [`READD_BYTES`]).
    pub readd_bytes: usize,
    /// The clock the node judges blocks against.
    pub clock: Arc<dyn Clock>,
    /// The record of online validators that the attestations update and the pool reads for
    /// `ERR_OFFLINE`; the node's own when it is not shared.
    pub online: Arc<Mutex<ValidatorVersions>>,
    /// The persisted finality anchor file, for a relay: on a network that enforces finality it is
    /// read and judged at the start, and written at the start and after each commit while the local
    /// finalized height is above the file's ([`crate::finality_anchor`]).
    /// `None` (the default) reads and writes no file: the indexer's node, the tests' nodes.
    pub anchor_path: Option<PathBuf>,
    /// The release checkpoint of the network ([`crate::checkpoint`]), judged at the start after the
    /// anchor and before each block at its height is written. `None` (the default): no checkpoint.
    pub checkpoint: Option<Checkpoint>,
    /// The hold for an activation seated validators announce and the node's software does not know,
    /// for a relay: while it holds, no block at or above its height is applied
    /// ([`crate::ProcessError::HeldForActivation`]). `None` (the default) holds nothing.
    pub activations: Option<Arc<dyn ActivationHold>>,
    /// Test seam: the node thread runs without the shadow recorder.
    #[cfg(feature = "recorder-switch")]
    without_recorder: bool,
}

impl NodeParts {
    /// Parts with no pool, no observer, no listener and no sink, reading `clock`.
    pub fn new(clock: Arc<dyn Clock>) -> NodeParts {
        NodeParts {
            pool: None,
            observer: Box::new(NoObserver),
            listener: Arc::new(NoListener),
            sink: Arc::new(NoSink),
            readd_bytes: READD_BYTES,
            clock,
            online: Arc::default(),
            anchor_path: None,
            checkpoint: None,
            activations: None,
            #[cfg(feature = "recorder-switch")]
            without_recorder: false,
        }
    }

    /// Test seam: parts for a node whose shadow recorder is inert even on a chain with the finality
    /// fields key.
    #[cfg(feature = "recorder-switch")]
    pub fn without_recorder(mut self) -> NodeParts {
        self.without_recorder = true;
        self
    }
}

/// A handle to the node thread. Cloning it is cheap.
#[derive(Clone)]
pub struct NodeHandle {
    shared: Arc<Shared>,
    checkpoint: Option<Checkpoint>,
    activations: Option<Arc<dyn ActivationHold>>,
    committed: watch::Receiver<Arc<Committed>>,
    queue: watch::Receiver<QueueStatus>,
    shadow: Option<ShadowReader>,
    clock: Arc<dyn Clock>,
    epoch_seconds: i64,
}

impl std::fmt::Debug for NodeHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeHandle").finish_non_exhaustive()
    }
}

/// The reply a call to the thread waits for.
fn stopped<T>(received: Result<T, oneshot::error::RecvError>) -> Result<T, NodeError> {
    received.map_err(|_| NodeError::Stopped(NodeStopped))
}

impl NodeHandle {
    /// A reader of the shadow recorder's counters, on a chain whose milestone values set
    /// `finality.fieldsFrom`; `None` on every other chain. The counters are in memory and start at
    /// zero at every start of the node.
    pub fn shadow_reader(&self) -> Option<ShadowReader> {
        self.shadow.clone()
    }

    /// The tip as of the last commit.
    pub fn status(&self) -> Result<ChainStatus, NodeError> {
        let committed = self.committed.borrow();
        Ok(ChainStatus {
            height: committed.tip.height,
            id: committed.tip.id,
            timestamp: committed.tip.timestamp,
        })
    }

    /// The committed view as of the last commit.
    pub fn committed(&self) -> Arc<Committed> {
        Arc::clone(&self.committed.borrow())
    }

    /// A receiver of the committed view, to wait for the next commit.
    pub fn subscribe(&self) -> watch::Receiver<Arc<Committed>> {
        self.committed.clone()
    }

    /// What the block queue holds, and whether a job runs.
    pub fn queue_status(&self) -> watch::Receiver<QueueStatus> {
        self.queue.clone()
    }

    /// Hand the node a block, from its forger or from a peer. It is queued, not judged: the call
    /// does not wait. A full queue answers [`NodeError::Busy`]; nobody is blamed for that.
    pub fn handle_incoming_block(
        &self,
        block: IncomingBlock,
        from_forger: bool,
    ) -> Result<(), NodeError> {
        let now = crate::runtime::now_secs(self.clock.as_ref(), self.epoch_seconds);
        self.shared
            .push_block(QueuedBlock::new(block, from_forger).received_at(now))
    }

    /// Admit a batch of transactions to the pool on the node thread, as this node's own.
    pub async fn post_transactions(&self, entries: Vec<Entry>) -> Result<BatchResult, NodeError> {
        self.post_transactions_from(Source::Local, entries).await
    }

    /// As [`NodeHandle::post_transactions`], for a batch that came from `source`: the pool bounds
    /// the checks it runs to refuse a peer's entries for each peer.
    pub async fn post_transactions_from(
        &self,
        source: Source,
        entries: Vec<Entry>,
    ) -> Result<BatchResult, NodeError> {
        stopped(self.post(source, entries)?.await)?
    }

    /// As [`NodeHandle::post_transactions`], blocking the calling thread (not for use on an async
    /// worker).
    pub fn post_transactions_blocking(
        &self,
        entries: Vec<Entry>,
    ) -> Result<BatchResult, NodeError> {
        stopped(self.post(Source::Local, entries)?.blocking_recv())?
    }

    fn post(
        &self,
        source: Source,
        entries: Vec<Entry>,
    ) -> Result<oneshot::Receiver<Result<BatchResult, NodeError>>, NodeError> {
        let (reply, receiver) = oneshot::channel();
        self.shared.push_pool(PoolWork::Post {
            source,
            entries,
            reply,
        })?;
        Ok(receiver)
    }

    /// The transactions of a block candidate at the tip plus one without those of `exclude`:
    /// validated for a forger when `validate` (each applied with the rules of a block, in this
    /// order), else the held transactions within a block's limits.
    pub async fn collate(
        &self,
        validate: bool,
        exclude: Vec<[u8; 32]>,
    ) -> Result<Candidates, NodeError> {
        stopped(self.collation(validate, exclude)?.await)?
    }

    /// As [`NodeHandle::collate`], blocking the calling thread.
    pub fn collate_blocking(
        &self,
        validate: bool,
        exclude: Vec<[u8; 32]>,
    ) -> Result<Candidates, NodeError> {
        stopped(self.collation(validate, exclude)?.blocking_recv())?
    }

    fn collation(
        &self,
        validate: bool,
        exclude: Vec<[u8; 32]>,
    ) -> Result<oneshot::Receiver<Result<Candidates, NodeError>>, NodeError> {
        let (reply, receiver) = oneshot::channel();
        self.shared.push_pool(PoolWork::Collate {
            validate,
            exclude,
            reply,
        })?;
        Ok(receiver)
    }

    /// `limit` ids of the pooled transactions in the order of arrival, from `offset`; at most
    /// [`POOL_PAGE_MAX`] are read in one call. The read waits its turn on the node thread behind
    /// the pool calls already waiting, and changes nothing.
    pub async fn pool_by_arrival(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<[u8; 32]>, NodeError> {
        Ok(self.pool_page(offset, limit).await?.0)
    }

    /// As [`NodeHandle::pool_by_arrival`], with the number of transactions the pool held in the
    /// same moment: one job of the node thread reads both, so a block or an arrival cannot come
    /// between them.
    pub async fn pool_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<[u8; 32]>, usize), NodeError> {
        let limit = limit.min(POOL_PAGE_MAX);
        match self
            .pool_read(PoolQuery::ByArrival { offset, limit })
            .await?
        {
            PoolFound::Page(ids, total) => Ok((ids, total)),
            _ => Err(NodeError::Stopped(NodeStopped)),
        }
    }

    /// The wire bytes of the pooled transaction `id`, when it is held.
    pub async fn pool_transaction(&self, id: [u8; 32]) -> Result<Option<Vec<u8>>, NodeError> {
        match self.pool_read(PoolQuery::Get(id)).await? {
            PoolFound::Bytes(bytes) => Ok(bytes),
            _ => Err(NodeError::Stopped(NodeStopped)),
        }
    }

    /// The highest nonce `sender` has among the pooled transactions.
    pub async fn pool_highest_nonce(&self, sender: [u8; 32]) -> Result<Option<u64>, NodeError> {
        match self.pool_read(PoolQuery::HighestNonce(sender)).await? {
            PoolFound::Nonce(nonce) => Ok(nonce),
            _ => Err(NodeError::Stopped(NodeStopped)),
        }
    }

    /// The refusal code the pool took the transaction `id` out with because the tip moved under
    /// it (a time lock whose unlock slot passed, a hash lock whose expiry became final, a swap
    /// whose maker's nonce moved), when the node's log of such evictions holds it.
    pub async fn pool_dropped(&self, id: [u8; 32]) -> Result<Option<&'static str>, NodeError> {
        match self.pool_read(PoolQuery::Dropped(id)).await? {
            PoolFound::Dropped(code) => Ok(code),
            _ => Err(NodeError::Stopped(NodeStopped)),
        }
    }

    /// As [`NodeHandle::pool_by_arrival`], blocking the calling thread.
    pub fn pool_by_arrival_blocking(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<[u8; 32]>, NodeError> {
        let limit = limit.min(POOL_PAGE_MAX);
        match self.pool_read_blocking(PoolQuery::ByArrival { offset, limit })? {
            PoolFound::Page(ids, _) => Ok(ids),
            _ => Err(NodeError::Stopped(NodeStopped)),
        }
    }

    /// As [`NodeHandle::pool_transaction`], blocking the calling thread.
    pub fn pool_transaction_blocking(&self, id: [u8; 32]) -> Result<Option<Vec<u8>>, NodeError> {
        match self.pool_read_blocking(PoolQuery::Get(id))? {
            PoolFound::Bytes(bytes) => Ok(bytes),
            _ => Err(NodeError::Stopped(NodeStopped)),
        }
    }

    /// As [`NodeHandle::pool_highest_nonce`], blocking the calling thread.
    pub fn pool_highest_nonce_blocking(&self, sender: [u8; 32]) -> Result<Option<u64>, NodeError> {
        match self.pool_read_blocking(PoolQuery::HighestNonce(sender))? {
            PoolFound::Nonce(nonce) => Ok(nonce),
            _ => Err(NodeError::Stopped(NodeStopped)),
        }
    }

    fn pool_read_blocking(&self, query: PoolQuery) -> Result<PoolFound, NodeError> {
        let (reply, receiver) = oneshot::channel();
        self.shared.push_pool(PoolWork::Read { query, reply })?;
        stopped(receiver.blocking_recv())?
    }

    async fn pool_read(&self, query: PoolQuery) -> Result<PoolFound, NodeError> {
        let (reply, receiver) = oneshot::channel();
        self.shared.push_pool(PoolWork::Read { query, reply })?;
        stopped(receiver.await)?
    }

    /// Remove the last `count` blocks from the chain (the state and the store), re-adding their
    /// transactions to the pool; the number removed. Fewer than asked is an error that says how
    /// many were removed.
    pub async fn remove_blocks(&self, count: u32) -> Result<u32, NodeError> {
        stopped(self.removal(count)?.await)?
    }

    /// As [`NodeHandle::remove_blocks`], blocking the calling thread.
    pub fn remove_blocks_blocking(&self, count: u32) -> Result<u32, NodeError> {
        stopped(self.removal(count)?.blocking_recv())?
    }

    fn removal(&self, count: u32) -> Result<oneshot::Receiver<Result<u32, NodeError>>, NodeError> {
        let (reply, receiver) = oneshot::channel();
        self.shared.push_own(Own::Remove { count, reply })?;
        Ok(receiver)
    }

    /// The claim of another tip, among `claims` (the tips the peers name), that the node would
    /// fetch first: one whose branch holds the local finalized block and that the comparison of
    /// docs/finality.md section 7 prefers to the node's tip (see [`crate::fork_choice::choose`]).
    /// The peers whose claimed branch conflicts with local finality are named in the answer. A
    /// candidate branch still being replayed is dropped.
    pub async fn choose(&self, claims: Vec<TipClaim>) -> Result<Choice, NodeError> {
        let (reply, receiver) = oneshot::channel();
        self.shared.push_own(Own::Choose { claims, reply })?;
        stopped(receiver.await)
    }

    /// Offer a page of a candidate branch: the page is replayed on an isolated copy of the state
    /// taken back to the common block, with the same processor, and nothing live changes before a
    /// validated prefix wins the comparison with the node's tip; the node then switches to it in
    /// one commit (never below the local finalized height), and a switch refused on its live pass
    /// restores the old chain from undo records. A page that continues the branch being replayed
    /// goes on from its last block; see [`SwitchOutcome`].
    pub async fn offer_branch(&self, offer: BranchOffer) -> Result<SwitchOutcome, NodeError> {
        let (reply, receiver) = oneshot::channel();
        self.shared.push_own(Own::Offer { offer, reply })?;
        stopped(receiver.await)?
    }

    /// The release checkpoint the node judges its chain against, when it has one.
    pub fn checkpoint(&self) -> Option<Checkpoint> {
        self.checkpoint
    }

    /// Judge `links`, the answer of a probe toward the release checkpoint (see
    /// [`crate::checkpoint::judge`]): when they show that the node's finalized chain leaves the
    /// checkpoint's chain, the node stops ([`NodeFatal::CheckpointUnreachable`]) and the call
    /// answers that it stopped.
    pub async fn checkpoint_probe(&self, links: Vec<ProbeLink>) -> Result<ProbeVerdict, NodeError> {
        let (reply, receiver) = oneshot::channel();
        self.shared.push_own(Own::Probe { links, reply })?;
        stopped(receiver.await)?
    }

    /// The round `round` as the state after the block `id` at `height` opens it, for the judgement
    /// of a block that follows that block and opens `round` (see [`crate::fork_round`]). The
    /// state is copied and taken back to the block when the chain went on, at most once in a
    /// second and shared among askers (`asker` is the key of the asker's subnet); a call that
    /// finds the thread asked too often, or a copy made a moment ago, answers
    /// [`RoundAfterError::Busy`].
    pub async fn round_after(
        &self,
        height: u32,
        id: BlockId,
        round: u32,
        asker: Asker,
    ) -> Result<Arc<RoundAfter>, RoundAfterError> {
        let (reply, receiver) = oneshot::channel();
        let block = (height, id);
        self.shared.push_round(Own::Round {
            block,
            round,
            asker,
            reply,
        })?;
        receiver.await.map_err(|_| RoundAfterError::Stopped)?
    }

    /// The validators seated in `round`, in forging order (the entry at `slot mod seats` is the
    /// producer of the slot), as account addresses: the round the state is in, the round the next
    /// block opens, or one the state was in at one of the last commits. Older rounds are in the
    /// store.
    pub fn round_validators(&self, round: u32) -> Result<Vec<[u8; 32]>, NodeError> {
        self.committed()
            .round_order(round)
            .ok_or(NodeError::UnknownRound(round))
    }

    /// Look at the clock again (held blocks whose slot has started are offered): for a clock
    /// that is set by hand.
    pub fn wake(&self) {
        self.shared.notify();
    }

    /// The height of the persisted finality anchor the chain is still below: the node started with
    /// its stored chain below the anchor and has not applied the anchored block again. Until then
    /// the node does not forge. `None` on every other node.
    pub fn below_anchor(&self) -> Option<u32> {
        self.shared.below_anchor()
    }

    /// Whether the node holds the block after `tip` for an activation its software does not know
    /// and enough seats announce: it holds, and that block is at or above the hold's height.
    pub fn held_after(&self, tip: u32) -> bool {
        (self.activations.as_ref())
            .and_then(|hold| hold.hold_height())
            .is_some_and(|height| tip.saturating_add(1) >= height)
    }

    /// The local finalized height (the floor of the fork choice): the tally's finalized height,
    /// or the persisted finality anchor's height when the chain holds the anchored block and the
    /// tally finalizes less, or the height a marker of an owed anchor write held at the start
    /// when the stored chain held a block there and that is higher; 1 on a network that does not
    /// enforce finality. As of the last commit, and never above a height the relay has recorded
    /// in the anchor file or a marker.
    pub fn floor(&self) -> u32 {
        self.shared.floor()
    }

    /// The number of transactions in the pool, as of the end of the last pool call.
    pub fn pool_size(&self) -> usize {
        self.shared.pool_size()
    }

    /// Say whether a forger is linked to this node: when one is, the candidates of the next block
    /// are collated after each commit, ahead of the forger's request.
    pub fn set_forger_linked(&self, linked: bool) {
        self.shared.set_forger_linked(linked);
    }

    /// Ask the thread to stop after the job it runs.
    pub fn stop(&self) {
        self.shared.request_stop();
    }
}

/// Read the persisted finality anchor file `file` of the network of `config` and judge the stored
/// chain of `store`, whose tip is at `tip`, against it (a chain below the anchor is named in a
/// warning); the standing, the node thread's writer of the file and the height its markers of an
/// owed write hold when that is above the file's and the stored chain holds a block there (the
/// floor the start raises to, so that its write is at least that height). A marker that cannot
/// be read stops the start, naming it and the system's error; one whose height is unknown is
/// named in a warning and left; a height the stored chain holds no block at is named in an error,
/// and its marker is left.
fn anchor_start<R: ChainRules>(
    config: &NodeConfig<R>,
    store: &ChainStore,
    file: PathBuf,
    tip: u32,
) -> Result<(Standing, finality_anchor::Writer, Option<u32>), StartError> {
    let chain = (
        config.rules.genesis_context().scope.chain.chain_id,
        config.pinned.genesis_hash,
    );
    let record = finality_anchor::read(&file, chain.0, &chain.1).map_err(|refused| {
        StartError::AnchorFile {
            path: refused.path,
            reason: refused.reason,
        }
    })?;
    let standing = finality_anchor::standing(store.database(), record, tip)?;
    if let Standing::Below(anchor) = &standing {
        heartwood_kernel::warning!("{}", finality_anchor::start_below(tip, anchor));
    }
    let store_file = &config.settings.path;
    let writer = finality_anchor::Writer::new(file, store_file, chain, standing.record());
    let (highest, unknown) = writer
        .owed()
        .map_err(|(marker, error)| StartError::AnchorMarker {
            path: marker.to_owned(),
            reason: error.to_string(),
        })?;
    if let Some(marker) = unknown {
        heartwood_kernel::warning!(
            "The marker {} of an owed finality anchor write holds no height: a start does not remove it, and the rollback is refused until it is deleted by hand",
            marker.display()
        );
    }
    let mut owed = None;
    if let Some((height, marker)) = highest.filter(|(height, _)| *height > writer.written()) {
        let stored = if height <= tip {
            (store.database().block_id_at(height)).map_err(StoreError::from)?
        } else {
            None
        };
        if stored.is_some() {
            owed = Some(height);
        } else {
            heartwood_kernel::error!(
                "The marker {} of an owed finality anchor write holds the finalized height {height}, and the stored chain (tip {tip}) has no block there: the marker is left",
                marker.display()
            );
        }
    }
    Ok((standing, writer, owed))
}

/// What happens when the node thread ends, however it ends: later calls hear that the node
/// stopped (the work waiting is dropped), and a fatal error, or a panic, is published.
struct Ending {
    shared: Arc<Shared>,
    fatal: watch::Sender<Option<NodeFatal>>,
    finished: bool,
}

impl Ending {
    fn finish(&mut self, ended: &Result<(), NodeFatal>) {
        self.finished = true;
        self.shared.close();
        if let Err(error) = ended {
            self.fatal.send_replace(Some(error.clone()));
        }
    }
}

impl Drop for Ending {
    fn drop(&mut self) {
        if !self.finished {
            self.shared.close();
            self.fatal.send_replace(Some(NodeFatal::Internal(
                "the node thread panicked".to_owned(),
            )));
        }
    }
}

/// A running node.
pub struct Node {
    handle: NodeHandle,
    join: Option<JoinHandle<Result<(), NodeFatal>>>,
    fatal: watch::Receiver<Option<NodeFatal>>,
    path: RestorePath,
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Node {
    /// Start the node: restore the state, put the pool back, publish the first view, start the
    /// thread.
    pub fn spawn<R, P>(
        config: NodeConfig<R>,
        parts: NodeParts,
        processor: P,
    ) -> Result<Node, StartError>
    where
        R: ChainRules + Send + 'static,
        P: BlockProcess + Send + 'static,
    {
        let mut store = crate::restore::open_for_restore(
            &config.settings,
            &config.rules,
            &config.pinned,
            &config.genesis_bytes,
        )?;
        // The start checked the store through `restore` a moment before: this is the node's own
        // read, and its lines say so.
        let restored = restore_for_node(
            &mut store,
            &config.rules,
            &config.pinned,
            &config.genesis_bytes,
        )?;
        Self::from_restored(config, parts, processor, store, restored)
    }

    fn from_restored<R, P>(
        config: NodeConfig<R>,
        parts: NodeParts,
        processor: P,
        store: ChainStore,
        restored: crate::Restored,
    ) -> Result<Node, StartError>
    where
        R: ChainRules + Send + 'static,
        P: BlockProcess + Send + 'static,
    {
        let path = restored.path;
        let mut state = restored.state;
        state.set_journal_budget(config.journal_budget);
        let enforced = config.rules.milestones().enforces_finality_rules_at(2);
        let (standing, anchor, owed) = match parts.anchor_path.filter(|_| enforced) {
            Some(file) => {
                let (standing, writer, owed) = anchor_start(&config, &store, file, state.height())?;
                (standing, Some(writer), owed)
            }
            None => (Standing::Genesis, None, None),
        };
        let runtime_checkpoint = parts.checkpoint;
        if let Some(checkpoint) = &runtime_checkpoint {
            crate::checkpoint::start(store.database(), checkpoint, state.height())?;
        }

        let rows = recent_blocks(store.database(), state.height())
            .map_err(|error| StartError::Store(StoreError::from(error)))?;
        let ids = &mut |at| (store.database().block_id_at(at)).map_err(|error| error.to_string());
        let milestones = config.rules.milestones();
        let stored = &|at, round| stored_undo(store.database(), milestones, at, round);
        let committed = Committed::from_state_with(&state, milestones, rows, (ids, stored))
            .map_err(|error| StartError::Store(StoreError::from(error)))?;

        let online = parts.online;
        committed.update_vote_view(&online, store.database(), &config.rules, &state);
        let mut pool = parts.pool;
        if let Some(pool) = pool.as_mut() {
            let now = crate::runtime::now_secs(parts.clock.as_ref(), config.epoch_seconds);
            let restored = with_pool(&config.rules, &mut state, &online, now, false, |ctx| {
                pool.restore(ctx)
            })
            .map_err(|error| StartError::PoolRestore(error.to_string()))?;
            restored.map_err(|error| match error {
                heartwood_pool::AddError::Storage(storage) => StartError::Pool(storage),
                other => StartError::PoolRestore(other.to_string()),
            })?;
        }
        let mut observer = parts.observer;
        observer.restarted(&state);

        #[cfg(feature = "recorder-switch")]
        let shadow = if parts.without_recorder {
            Shadow::inert()
        } else {
            Shadow::for_state(&state)
        };
        #[cfg(not(feature = "recorder-switch"))]
        let shadow = Shadow::for_state(&state);
        let shadow_reader = shadow.reader();
        let finalized = state.tally().map_or(0, |tally| tally.finalized_height());
        let mut floor = Floor::seeded(enforced, finalized, &standing);
        if store.database().activation().is_some() {
            floor.raise_to(store.database().history_floor().map_err(StoreError::from)?);
        }
        // A marker's owed height the stored chain holds: the start writes at least that height.
        if let Some(height) = owed {
            floor.raise_to(height);
        }
        let (shared, queue) = Shared::new(config.limits);
        let shared = Arc::new(shared);
        shared.set_pool_size(pool.as_ref().map_or(0, |pool| pool.size()));
        shared.set_below_anchor(floor.pending().map(|(height, _)| height));
        shared.set_floor(floor.height());
        let committed = Arc::new(committed);
        let (published, committed_rx) = watch::channel(Arc::clone(&committed));
        let (fatal_tx, fatal) = watch::channel(None);
        let maintenance = store
            .database()
            .activation()
            .map(|_| {
                crate::sealing::Maintenance::new(
                    &config.rules,
                    &config.pinned,
                    &config.genesis_bytes,
                )
            })
            .transpose()
            .map_err(StartError::Identity)?;
        let mut runtime = Runtime {
            rules: config.rules,
            processor,
            state,
            store,
            pool,
            online,
            observer,
            listener: parts.listener,
            sink: parts.sink,
            clock: Arc::clone(&parts.clock),
            epoch_seconds: config.epoch_seconds,
            shared: Arc::clone(&shared),
            committed,
            published,
            prebuilt: None,
            readd_bytes: parts.readd_bytes,
            pool_revision: 0,
            dropped: Dropped::default(),
            rounds: RoundsKept::default(),
            shadow,
            stall_level: heartwood_state::finality::stall::Level::Ok,
            floor,
            anchor,
            checkpoint: runtime_checkpoint,
            activations: parts.activations.clone(),
            receipts: ReceiptFlags::default(),
            session: None,
            pairs: Pairs::default(),
            evidence: Observer::default(),
        };
        // The node holds the newest blocks of its chain: a second block for one of their slots
        // makes a pair after a restart too.
        let newest = runtime.committed.last_blocks.clone();
        (runtime.pairs).note_applied(runtime.rules.milestones(), &newest);
        runtime.pairs.forget_to(runtime.floor.height());
        // A floor above the anchor file's height (a write that failed, or that a crash cut off
        // after the store's commit) is written before the node serves it; then the markers whose
        // height the file holds are removed. A floor recorded nowhere (the file not written and
        // no marker made) stops the start.
        runtime.write_anchor()??;
        if let Some(writer) = runtime.anchor.as_ref() {
            writer.settle();
        }
        let mut ending = Ending {
            shared: Arc::clone(&shared),
            fatal: fatal_tx,
            finished: false,
        };
        let join = std::thread::Builder::new()
            .name("node".to_owned())
            .spawn(move || {
                let ended = runtime.run(maintenance);
                ending.finish(&ended);
                ended
            })
            .map_err(|error| {
                StartError::Identity(format!("the node thread did not start: {error}"))
            })?;
        Ok(Node {
            handle: NodeHandle {
                shared,
                checkpoint: runtime_checkpoint,
                activations: parts.activations,
                committed: committed_rx,
                queue,
                shadow: shadow_reader,
                clock: parts.clock,
                epoch_seconds: config.epoch_seconds,
            },
            join: Some(join),
            fatal,
            path,
        })
    }

    /// A handle to the node thread.
    pub fn handle(&self) -> NodeHandle {
        self.handle.clone()
    }

    /// How the node got its state at start.
    pub fn restore_path(&self) -> RestorePath {
        self.path
    }

    /// Changes to the fatal error that ends the thread; `None` until it ends on one.
    pub fn fatal(&self) -> watch::Receiver<Option<NodeFatal>> {
        self.fatal.clone()
    }

    /// Ask the thread to stop after the job it runs, and wait for it: `Ok` for a stop that was
    /// asked for, the fatal error for a thread that ended on one.
    pub fn stop(self) -> Result<(), NodeFatal> {
        self.handle.stop();
        self.join()
    }

    /// Wait for the thread to end.
    pub fn join(mut self) -> Result<(), NodeFatal> {
        match self.join.take().map(JoinHandle::join) {
            Some(Ok(ended)) => ended,
            Some(Err(_)) => Err(NodeFatal::Internal("the node thread panicked".to_owned())),
            None => Ok(()),
        }
    }
}
