//! A chain served in process for the tests of the chain and configuration routes: the node thread
//! of `heartwood-blockchain` over a store in a temporary directory, the real pool, blocks built by
//! the production builders and signed with real keys, and the views of `heartwood-api` over the
//! node's handle. Requests go through the router in process (`tower::ServiceExt::oneshot`): no
//! socket and no process.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc
)]

pub mod net;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode};
use heartwood_api::plugins::rate_limit::ClientKey;
use heartwood_api::views::{
    BoxFuture, ChainView, NetworkView, PeerRecord, PoolView, Read, Submitter, SyncView, ViewError,
};
use heartwood_api::{ApiConfig, ApiContext, server};
use heartwood_blockchain::{
    BlockProcessor, ChainRules, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts, QueueLimits,
};
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::{Milestones, Network};
use heartwood_database::records::StoredBlock;
use heartwood_kernel::ManualClock;
use heartwood_pool::{BatchResult, Entry, Options, Pool};
use heartwood_state::machine::Tip;
use heartwood_state::round_state::RoundState;
use heartwood_state::validators::ValidatorSet;
use heartwood_state::{ApplyContext, State};
use heartwood_transactions::pool_query::tx_rules;
use net::{Knobs, LATE, Limits, Net, Scratch};
use serde_json::{Value, json};
use tower::ServiceExt;

pub use net::NETWORK_NAME;

/// The rules of a network, shared between the test (which builds blocks) and the node thread.
struct Rules(Arc<Net>);

impl ChainRules for Rules {
    fn milestones(&self) -> &Milestones {
        self.0.milestones()
    }

    fn genesis_context(&self) -> ApplyContext<'_> {
        self.0.genesis_context()
    }

    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        self.0.block_context(height)
    }
}

/// The clock reading, in milliseconds, that is past every slot the tests build.
const LATE_MS: i64 = 10_000_000;

/// The committed view of the node, as the API reads the chain.
type NextCommit = Arc<Mutex<Option<(Vec<u8>, u32)>>>;

struct Chain(NodeHandle, NextCommit, Option<u32>);

impl Chain {
    // A normal commit after the controller has read its response stamp.
    async fn before_lookup(&self) {
        let next = self.1.lock().expect("commit queue").take();
        if let Some((bytes, height)) = next {
            self.0
                .handle_incoming_block(IncomingBlock { bytes }, false)
                .expect("queued");
            wait_height(&self.0, height).await;
        }
    }
}

impl ChainView for Chain {
    fn history_enabled(&self) -> bool {
        self.2.is_some()
    }
    fn history(
        &self,
        height: u32,
        id: Option<[u8; 32]>,
    ) -> BoxFuture<'_, Read<Option<heartwood_api::views::History>>> {
        Box::pin(async move {
            let found = match id {
                Some(id) => self.block_by_id(id).await?,
                None => self.block_at(height).await?,
            };
            let Some(block) = found else {
                return Ok(None);
            };
            if block.block.height <= 1 || !self.2.is_some_and(|h| block.block.height <= h) {
                return Ok(Some((block, false)));
            }
            let mut block = (*block).clone();
            let rows = block
                .transactions
                .iter()
                .map(|row| row.bytes.clone())
                .collect::<Vec<_>>();
            let split = heartwood_database::sealing::split(&rows, &Default::default())
                .map_err(ViewError::Failed)?;
            for (row, permanent) in block.transactions.iter_mut().zip(split.rows) {
                row.bytes = permanent;
            }
            Ok(Some((Arc::new(block), true)))
        })
    }
    fn tip(&self) -> Tip {
        self.0.committed().tip
    }

    fn round(&self) -> RoundState {
        self.0.committed().round.clone()
    }

    fn validators(&self) -> Arc<ValidatorSet> {
        Arc::clone(&self.0.committed().validators)
    }

    fn block_at(&self, height: u32) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
        Box::pin(async move {
            self.before_lookup().await;
            Ok(self
                .0
                .committed()
                .last_blocks
                .iter()
                .find(|block| block.block.height == height)
                .cloned())
        })
    }

    fn block_by_id(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
        Box::pin(async move {
            self.before_lookup().await;
            Ok(self
                .0
                .committed()
                .last_blocks
                .iter()
                .find(|block| block.block.id == id)
                .cloned())
        })
    }
}

/// The pool as the node thread holds it: the held transactions are read with a collation that
/// validates nothing, which answers them in the pool's priority order.
struct Pooled {
    handle: NodeHandle,
    net: Arc<Net>,
}

impl Pooled {
    async fn held(&self) -> Result<Vec<Vec<u8>>, ViewError> {
        self.handle
            .collate(false, Vec::new())
            .await
            .map_err(|error| ViewError::Failed(error.to_string()))
    }

    fn ids(&self, held: &[Vec<u8>]) -> Vec<[u8; 32]> {
        let next = self.handle.committed().tip.height + 1;
        let rules = tx_rules(self.net.params(next));
        held.iter()
            .map(|bytes| {
                Transaction::<Operation>::decode(bytes, &rules)
                    .expect("a pooled transaction decodes")
                    .id()
                    .0
            })
            .collect()
    }
}

impl PoolView for Pooled {
    fn size(&self) -> usize {
        self.handle.pool_size()
    }

    fn by_arrival(&self, offset: usize, limit: usize) -> BoxFuture<'_, Read<Vec<[u8; 32]>>> {
        Box::pin(async move {
            let held = self.held().await?;
            Ok(self
                .ids(&held)
                .into_iter()
                .skip(offset)
                .take(limit)
                .collect())
        })
    }

    fn get(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<Vec<u8>>>> {
        Box::pin(async move {
            let held = self.held().await?;
            let ids = self.ids(&held);
            Ok(ids
                .iter()
                .position(|each| *each == id)
                .and_then(|at| held.get(at).cloned()))
        })
    }

    fn highest_nonce(
        &self,
        _sender: heartwood_primitives::Address,
    ) -> BoxFuture<'_, Read<Option<u64>>> {
        Box::pin(async { Ok(None) })
    }
}

impl Submitter for Pooled {
    fn max_per_request(&self) -> usize {
        40
    }

    fn submit(&self, _client: ClientKey, entries: Vec<Entry>) -> BoxFuture<'_, Read<BatchResult>> {
        Box::pin(async move {
            self.handle
                .post_transactions(entries)
                .await
                .map_err(|error| ViewError::Failed(error.to_string()))
        })
    }

    fn confirmed(&self, id: [u8; 32]) -> BoxFuture<'_, Read<bool>> {
        let confirmed = self
            .handle
            .committed()
            .last_blocks
            .iter()
            .any(|block| block.transactions.iter().any(|row| row.id == id));
        Box::pin(async move { Ok(confirmed) })
    }
}

/// The peers and the sync status, set by the test.
pub struct Peers {
    sync: Mutex<SyncView>,
    list: Mutex<Vec<PeerRecord>>,
}

impl Peers {
    /// Replace the sync status.
    pub fn set_sync(&self, sync: SyncView) {
        *self.sync.lock().expect("a lock") = sync;
    }

    /// Replace the connected peers.
    pub fn set_peers(&self, peers: Vec<PeerRecord>) {
        *self.list.lock().expect("a lock") = peers;
    }
}

impl NetworkView for Peers {
    fn sync(&self) -> SyncView {
        *self.sync.lock().expect("a lock")
    }

    fn peers(&self) -> Vec<PeerRecord> {
        self.list.lock().expect("a lock").clone()
    }
}

/// A node serving a chain, and the router in front of it.
pub struct Served {
    pub net: Arc<Net>,
    pub node: Node,
    pub handle: NodeHandle,
    /// The state of the chain as the test built it (the blocks the node was fed).
    pub mirror: State,
    pub peers: Arc<Peers>,
    pub context: Arc<ApiContext>,
    pub router: Router,
    next_commit: NextCommit,
    _scratch: Scratch,
}

/// What a test sets before the node starts.
pub struct Setup {
    pub history: Option<u32>,
    pub software_version: &'static str,
    pub seats: u8,
    pub others: usize,
    /// Blocks after the genesis block, one transfer each.
    pub blocks: usize,
    pub api: ApiConfig,
    pub pool: fn(&mut Options),
}

impl Setup {
    pub fn new(blocks: usize) -> Setup {
        Setup {
            history: None,
            software_version: env!("CARGO_PKG_VERSION"),
            seats: 1,
            others: 4,
            blocks,
            api: ApiConfig::new(([127, 0, 0, 1], 0).into()),
            pool: |_| {},
        }
    }
}

pub async fn wait_height(handle: &NodeHandle, height: u32) {
    for _ in 0..6_000 {
        if handle.status().expect("a status").height >= height {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for height {height}");
}

impl Served {
    pub async fn start(name: &str, setup: Setup) -> Served {
        Served::start_with(
            name,
            Net::new(setup.seats, setup.others, Limits::default()),
            setup,
        )
        .await
    }

    pub async fn start_with(name: &str, net: Net, setup: Setup) -> Served {
        let net = Arc::new(net);
        let scratch = Scratch::new(name);
        let mut options = Options::defaults(&scratch.dir.join("node"), 2);
        (setup.pool)(&mut options);
        let pool = Pool::open(options, None).expect("a pool");
        let clock = Arc::new(ManualClock::new(LATE_MS));
        let mut parts = NodeParts::new(clock);
        parts.pool = Some(Box::new(pool));
        let node = Node::spawn(
            NodeConfig {
                rules: Rules(Arc::clone(&net)),
                pinned: net.pinned.clone(),
                genesis_bytes: net.genesis.bytes.clone(),
                settings: scratch.settings(),
                epoch_seconds: 0,
                limits: QueueLimits::default(),
                journal_budget: 256 * 1024 * 1024,
            },
            parts,
            BlockProcessor,
        )
        .expect("the node starts");
        let handle = node.handle();

        let mut mirror = net.genesis_state();
        let blocks = net.grow(&mut mirror, setup.blocks);
        for bytes in &blocks {
            handle
                .handle_incoming_block(
                    IncomingBlock {
                        bytes: bytes.clone(),
                    },
                    false,
                )
                .expect("queued");
        }
        wait_height(&handle, 1 + u32::try_from(setup.blocks).expect("a count")).await;

        let network = Network::load(
            &json!({
                "name": NETWORK_NAME, "chainId": net::CHAIN_ID, "hrp": "tice",
                "genesisHash": heartwood_primitives::hex::encode(&net.pinned.genesis_hash),
                "epoch": "2026-01-01T00:00:00Z",
            })
            .to_string(),
        )
        .expect("the network file loads");
        let peers = Arc::new(Peers {
            sync: Mutex::new(SyncView {
                syncing: false,
                target_height: None,
                far_behind: false,
                unknown_activation: None,
            }),
            list: Mutex::new(Vec::new()),
        });
        let pooled = Arc::new(Pooled {
            handle: handle.clone(),
            net: Arc::clone(&net),
        });
        let next_commit = NextCommit::default();
        let context = Arc::new(ApiContext {
            config: setup.api,
            network: Arc::new(network),
            milestones: Arc::new(net.milestones.clone()),
            software_version: setup.software_version.into(),
            release: None,
            chain: Arc::new(Chain(
                handle.clone(),
                Arc::clone(&next_commit),
                setup.history,
            )),
            state: Arc::new(NoState),
            pool: Arc::clone(&pooled) as Arc<dyn PoolView>,
            submitter: pooled,
            peers: Arc::clone(&peers) as Arc<dyn NetworkView>,
            clock: Arc::new(ManualClock::new(1_000_000)),
        });
        let router = server::router(Arc::clone(&context));
        Served {
            net,
            node,
            handle,
            mirror,
            peers,
            context,
            router,
            next_commit,
            _scratch: scratch,
        }
    }

    /// The network identifier every request carries.
    pub fn id(&self) -> Value {
        json!({ "blockchain": "iceroot", "network": NETWORK_NAME })
    }

    /// A request body of `fields` with the network identifier.
    pub fn body(&self, fields: Value) -> Value {
        let mut body = fields;
        if let Some(object) = body.as_object_mut() {
            object.insert("network_identifier".into(), self.id());
        }
        body
    }

    /// `POST /api/<path>` of `body`; the status, the headers and the JSON answer.
    pub async fn post(&self, path: &str, body: &Value) -> (StatusCode, HeaderMap, Value) {
        let request = Request::builder()
            .method("POST")
            .uri(format!("/api{path}"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(body).expect("a body")))
            .expect("a request");
        self.send(request).await
    }

    /// As [`Served::post`] with the network identifier added to `fields`.
    pub async fn ask(&self, path: &str, fields: Value) -> (StatusCode, Value) {
        let (status, _, body) = self.post(path, &self.body(fields)).await;
        (status, body)
    }

    /// Send `request` from the connection address `from`.
    pub async fn send_from(
        &self,
        mut request: Request<Body>,
        from: SocketAddr,
    ) -> (StatusCode, HeaderMap, Value) {
        request.extensions_mut().insert(ConnectInfo(from));
        self.send(request).await
    }

    pub async fn send(&self, request: Request<Body>) -> (StatusCode, HeaderMap, Value) {
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("the router answers");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("a body");
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, body)
    }

    pub fn commit_during_lookup(&self) {
        let bytes = self.net.forge(&self.mirror, &[], &Knobs::default());
        *self.next_commit.lock().expect("commit queue") = Some((bytes, self.mirror.height() + 1));
    }

    /// Feed the node a block and wait for it.
    pub async fn feed(&self, bytes: Vec<u8>, height: u32) {
        self.handle
            .handle_incoming_block(IncomingBlock { bytes }, false)
            .expect("queued");
        wait_height(&self.handle, height).await;
    }

    /// The next block over `txs`, built on the mirror (which advances with it), fed to the node:
    /// its height and its bytes.
    pub async fn forge(&mut self, txs: &[Transaction<Operation>]) -> (u32, Vec<u8>) {
        let bytes = self.net.forge(&self.mirror, txs, &Knobs::default());
        self.net
            .process(&mut self.mirror, bytes.clone(), LATE)
            .expect("a valid block");
        let height = self.mirror.height();
        self.feed(bytes.clone(), height).await;
        (height, bytes)
    }
}

/// The state routes are not under test here.
struct NoState;

impl heartwood_api::views::StateView for NoState {
    fn account(
        &self,
        _address: heartwood_primitives::Address,
    ) -> BoxFuture<'_, Read<Option<heartwood_state::accounts::Account>>> {
        Box::pin(async { Ok(None) })
    }
    fn name(
        &self,
        _name: heartwood_primitives::Name,
    ) -> BoxFuture<'_, Read<Option<heartwood_state::names::NameRecord>>> {
        Box::pin(async { Ok(None) })
    }
    fn assets(&self) -> BoxFuture<'_, Read<Vec<heartwood_primitives::AssetId>>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn supply(
        &self,
        _asset: heartwood_primitives::AssetId,
    ) -> BoxFuture<'_, Read<Option<heartwood_state::supply::SupplyCounters>>> {
        Box::pin(async { Ok(None) })
    }
    fn voters(
        &self,
        _name: heartwood_primitives::Name,
        _offset: usize,
        _limit: usize,
    ) -> BoxFuture<'_, Read<heartwood_api::views::VoterPage>> {
        Box::pin(async { Ok(heartwood_api::views::VoterPage::default()) })
    }
    fn ranking(&self) -> BoxFuture<'_, Read<std::sync::Arc<heartwood_api::views::Ranking>>> {
        Box::pin(async { Ok(std::sync::Arc::new(heartwood_api::views::Ranking::default())) })
    }
    fn attestation(
        &self,
        _account: heartwood_primitives::Address,
    ) -> BoxFuture<'_, Read<Option<heartwood_pool::VersionEntry>>> {
        Box::pin(async { Ok(None) })
    }
}
