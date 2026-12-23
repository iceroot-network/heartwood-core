//! In-memory views for the unit tests of this crate: a one-block chain, an empty state, an empty
//! pool, no peers. A test that needs more builds its own views from the traits of
//! [`crate::views`]; the tests over a served chain build one with the production builders and
//! live under `tests/`.

use std::sync::Arc;

use heartwood_crypto::blocks::BlockId;
use heartwood_crypto::{Milestones, Network};
use heartwood_database::records::{BlockRow, StoredBlock};
use heartwood_kernel::Clock;
use heartwood_pool::{BatchResult, Entry, VersionEntry};
use heartwood_primitives::{Address, AssetId, Name};
use heartwood_state::accounts::Account;
use heartwood_state::machine::Tip;
use heartwood_state::names::NameRecord;
use heartwood_state::round_state::RoundState;
use heartwood_state::supply::SupplyCounters;
use heartwood_state::validators::ValidatorSet;
use serde_json::json;

use crate::context::ApiContext;
use crate::plugins::rate_limit::ClientKey;
use crate::server::ApiConfig;
use crate::views::{
    BoxFuture, ChainView, NetworkView, PeerRecord, PoolView, Ranking, Read, StateView, Submitter,
    SyncView, VoterPage,
};

/// The name of the network of these tests.
pub const NETWORK: &str = "iceroot-devnet";

/// A clock that stands still.
pub struct StillClock(pub i64);

impl Clock for StillClock {
    fn now_ms(&self) -> i64 {
        self.0
    }
}

/// A chain of one block, the genesis block.
pub struct OneBlockChain {
    block: Arc<StoredBlock>,
}

impl OneBlockChain {
    /// The chain.
    pub fn new() -> OneBlockChain {
        let row = BlockRow {
            height: 1,
            id: [7; 32],
            version: 1,
            timestamp: 0,
            previous_block: [0; 32],
            number_of_transactions: 0,
            total_fee: 0,
            reward: 0,
            payload_length: 0,
            payload_root: [0; 32],
            witness_root: [0; 32],
            economics_hash: [0; 32],
            producer: [0; 32],
            max_height_previously_forged: 0,
            max_height_prevoted: 0,
            validator_set_hash: [0; 32],
            witness: vec![0, 0, 0],
        };
        OneBlockChain {
            block: Arc::new(StoredBlock {
                block: row,
                transactions: Vec::new(),
            }),
        }
    }
}

impl ChainView for OneBlockChain {
    fn tip(&self) -> Tip {
        Tip {
            height: 1,
            id: BlockId::from_bytes(self.block.block.id),
            timestamp: 0,
        }
    }
    fn round(&self) -> RoundState {
        RoundState::new()
    }
    fn validators(&self) -> Arc<ValidatorSet> {
        Arc::new(ValidatorSet::default())
    }
    fn block_at(&self, height: u32) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
        let found = (height == 1).then(|| Arc::clone(&self.block));
        Box::pin(async move { Ok(found) })
    }
    fn block_by_id(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
        let found = (id == self.block.block.id).then(|| Arc::clone(&self.block));
        Box::pin(async move { Ok(found) })
    }
}

/// A state with no account, name or supply.
pub struct EmptyState;

impl StateView for EmptyState {
    fn account(&self, _address: Address) -> BoxFuture<'_, Read<Option<Account>>> {
        Box::pin(async { Ok(None) })
    }
    fn name(&self, _name: Name) -> BoxFuture<'_, Read<Option<NameRecord>>> {
        Box::pin(async { Ok(None) })
    }
    fn assets(&self) -> BoxFuture<'_, Read<Vec<AssetId>>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn supply(&self, _asset: AssetId) -> BoxFuture<'_, Read<Option<SupplyCounters>>> {
        Box::pin(async { Ok(None) })
    }
    fn voters(&self, _name: Name, _offset: usize, _limit: usize) -> BoxFuture<'_, Read<VoterPage>> {
        Box::pin(async { Ok(VoterPage::default()) })
    }
    fn ranking(&self) -> BoxFuture<'_, Read<Arc<Ranking>>> {
        Box::pin(async { Ok(Arc::new(Ranking::default())) })
    }
    fn attestation(&self, _account: Address) -> BoxFuture<'_, Read<Option<VersionEntry>>> {
        Box::pin(async { Ok(None) })
    }
}

/// An empty pool that accepts nothing.
pub struct EmptyPool;

impl PoolView for EmptyPool {
    fn size(&self) -> usize {
        0
    }
    fn by_arrival(&self, _offset: usize, _limit: usize) -> BoxFuture<'_, Read<Vec<[u8; 32]>>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn get(&self, _id: [u8; 32]) -> BoxFuture<'_, Read<Option<Vec<u8>>>> {
        Box::pin(async { Ok(None) })
    }
    fn highest_nonce(&self, _sender: Address) -> BoxFuture<'_, Read<Option<u64>>> {
        Box::pin(async { Ok(None) })
    }
}

impl Submitter for EmptyPool {
    fn max_per_request(&self) -> usize {
        40
    }
    fn submit(&self, _client: ClientKey, _entries: Vec<Entry>) -> BoxFuture<'_, Read<BatchResult>> {
        Box::pin(async { Ok(BatchResult::default()) })
    }
    fn confirmed(&self, _id: [u8; 32]) -> BoxFuture<'_, Read<bool>> {
        Box::pin(async { Ok(false) })
    }
}

/// A node with no peer that is not syncing.
pub struct NoPeers;

impl NetworkView for NoPeers {
    fn sync(&self) -> SyncView {
        SyncView {
            syncing: false,
            target_height: None,
            far_behind: false,
            unknown_activation: None,
        }
    }
    fn peers(&self) -> Vec<PeerRecord> {
        Vec::new()
    }
}

/// The milestone file of these tests: one seat, a block time of 8 seconds.
pub fn plain_milestones() -> serde_json::Value {
    json!({"milestones": [{ "height": 1, "activeValidators": 1, "blockTime": 8 }]})
}

/// A context over these views with `config`.
pub fn context_with(config: ApiConfig) -> Arc<ApiContext> {
    context_over(config, Arc::new(OneBlockChain::new()), &plain_milestones())
}

/// A context over `chain` and the milestone file `milestones`, the other views as above.
pub fn context_over(
    config: ApiConfig,
    chain: Arc<dyn ChainView>,
    milestones: &serde_json::Value,
) -> Arc<ApiContext> {
    context_over_state(config, chain, Arc::new(EmptyState), milestones)
}

/// A context over `chain`, `state` and the milestone file `milestones`, the other views as above.
pub fn context_over_state(
    config: ApiConfig,
    chain: Arc<dyn ChainView>,
    state: Arc<dyn StateView>,
    milestones: &serde_json::Value,
) -> Arc<ApiContext> {
    let network = Network::load(
        &json!({
            "name": NETWORK, "chainId": 27_668, "hrp": "tice",
            "genesisHash": "ab".repeat(32), "epoch": "2026-01-01T00:00:00Z",
        })
        .to_string(),
    )
    .unwrap_or_else(|error| panic!("the test network loads: {error}"));
    let milestones = Milestones::load(&milestones.to_string(), network.hrp)
        .unwrap_or_else(|error| panic!("the test milestones load: {error}"));
    let pool = Arc::new(EmptyPool);
    Arc::new(ApiContext {
        config,
        network: Arc::new(network),
        milestones: Arc::new(milestones),
        software_version: env!("CARGO_PKG_VERSION").into(),
        release: None,
        chain,
        state,
        pool: Arc::clone(&pool) as Arc<dyn PoolView>,
        submitter: pool,
        peers: Arc::new(NoPeers),
        clock: Arc::new(StillClock(1_000_000)),
    })
}

/// A context over these views with the default options on a loopback address.
pub fn context() -> Arc<ApiContext> {
    context_with(ApiConfig::new(([127, 0, 0, 1], 0).into()))
}
