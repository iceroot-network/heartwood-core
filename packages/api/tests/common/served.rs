//! A chain served to the routes: the block processor's state behind the committed view, the
//! state views and a small pool, as the traits of `heartwood_api::views`.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc
)]

use std::collections::BTreeMap;
use std::sync::Arc;

use heartwood_api::plugins::rate_limit::ClientKey;
use heartwood_api::views::{
    BoxFuture, ChainView, NetworkView, PeerRecord, PoolView, RankEntry, Ranking, Read, StateView,
    Submitter, SyncView, VoterPage, voter_page,
};
use heartwood_api::{ApiConfig, ApiContext};
use heartwood_blockchain::Committed;
use heartwood_crypto::Network;
use heartwood_database::StoredBlock;
use heartwood_kernel::{Clock, RoundScheme, SlotOrigin};
use heartwood_pool::{BatchResult, Entry, VersionEntry};
use heartwood_primitives::{Address, AssetId, Name};
use heartwood_state::State;
use heartwood_state::accounts::{Account, VoteWeightRules};
use heartwood_state::dpos::{rank_by_weight, take_snapshot};
use heartwood_state::machine::Tip;
use heartwood_state::names::NameRecord;
use heartwood_state::round_state::RoundState;
use heartwood_state::supply::SupplyCounters;
use heartwood_state::validators::{ValidatorSet, ValidatorStatus};
use serde_json::json;

use super::{LATE, Limits, Net, milestones_by_slot};

/// The name of the network of the tests.
pub const NETWORK: &str = "iceroot-devnet";

/// A clock that stands still.
pub struct StillClock;

impl Clock for StillClock {
    fn now_ms(&self) -> i64 {
        1_000_000
    }
}

/// A chain, its state and the facts a node publishes beside them.
pub struct Served {
    pub net: Net,
    pub state: State,
    pub committed: Committed,
    pub ranking: Ranking,
    pub attestations: BTreeMap<Address, VersionEntry>,
    pub pooled: BTreeMap<Address, u64>,
    /// The bytes of the transactions the pool holds, by id.
    pub pool_bytes: BTreeMap<[u8; 32], Vec<u8>>,
}

impl Served {
    /// The chain after the genesis block of a network of `seats` seats and `others` funded
    /// accounts that are not validators.
    pub fn genesis(seats: u8, others: usize) -> Served {
        Served::from_net(Net::new(seats, others, Limits::default()))
    }

    /// The chain after the genesis block of a network whose rounds are counted by slot.
    pub fn genesis_by_slot(seats: u8, others: usize) -> Served {
        let milestones = milestones_by_slot(seats, Limits::default(), 5);
        Served::from_net(Net::with_milestones(seats, others, milestones))
    }

    /// The chain after the genesis block of `net`.
    pub fn from_net(net: Net) -> Served {
        let genesis =
            heartwood_blockchain::state_from_genesis(&net, &net.pinned, &net.genesis.bytes)
                .expect("the genesis path");
        let committed = Committed::from_state(
            &genesis.state,
            &net.milestones,
            vec![Arc::new(genesis.block)],
        )
        .expect("a view");
        let ranking = ranking_of(&genesis.state, net.params(1));
        Served {
            net,
            state: genesis.state,
            committed,
            ranking,
            attestations: BTreeMap::new(),
            pooled: BTreeMap::new(),
            pool_bytes: BTreeMap::new(),
        }
    }

    /// Apply the next block over `transactions`, produced by the validator of its slot.
    pub fn add_block(
        &mut self,
        transactions: &[heartwood_crypto::transactions::Transaction<
            heartwood_crypto::transactions::types::Operation,
        >],
    ) {
        let block_time = u64::from(self.net.block_time());
        let slot = u64::from(self.state.tip().timestamp) / block_time + 1;
        self.add_block_in(transactions, slot);
    }

    /// Apply the next block over `transactions` in `slot`, produced by the validator scheduled for
    /// it. Slots between the tip's and this one stay empty.
    pub fn add_block_in(
        &mut self,
        transactions: &[heartwood_crypto::transactions::Transaction<
            heartwood_crypto::transactions::types::Operation,
        >],
        slot: u64,
    ) {
        let bytes = self.net.forge_in(&self.state, transactions, slot);
        let before = self.state.clone();
        let round = self.state.round().number();
        let processed = self
            .net
            .process(&mut self.state, bytes, LATE)
            .expect("a valid block");
        self.committed = self
            .committed
            .advance(
                &self.state,
                &self.net.milestones,
                vec![Arc::new(processed.block)],
                true,
            )
            .expect("a view");
        if self.state.round().number() != round {
            // A round started: by height its snapshot is the state as the last block left it; by
            // slot the block that opened it ranks on the state after its parent.
            let by_slot = matches!(
                RoundScheme::in_force(&self.net.milestones, 1, SlotOrigin::FRESH_GENESIS),
                RoundScheme::BySlot { .. }
            );
            let at = if by_slot { &before } else { &self.state };
            self.ranking = ranking_of(at, self.net.params(at.height() + 1));
            self.ranking.round = self.state.round().number();
        }
    }

    /// The context of the API over this chain.
    pub fn context(self: &Arc<Served>, config: ApiConfig) -> Arc<ApiContext> {
        self.context_at(config, Arc::new(StillClock))
    }

    /// [`Served::context`] with the API's clock `clock`.
    pub fn context_at(
        self: &Arc<Served>,
        config: ApiConfig,
        clock: Arc<dyn Clock>,
    ) -> Arc<ApiContext> {
        let network = Network::load(
            &json!({
                "name": NETWORK, "chainId": 27_668, "hrp": "tice",
                "genesisHash": hex_of(self.net.genesis.id.as_bytes()),
                "epoch": "2026-01-01T00:00:00Z",
            })
            .to_string(),
        )
        .expect("the network");
        Arc::new(ApiContext {
            config,
            network: Arc::new(network),
            milestones: Arc::new(self.net.milestones.clone()),
            software_version: env!("CARGO_PKG_VERSION").into(),
            release: None,
            chain: Arc::clone(self) as Arc<dyn ChainView>,
            state: Arc::clone(self) as Arc<dyn StateView>,
            pool: Arc::clone(self) as Arc<dyn PoolView>,
            submitter: Arc::clone(self) as Arc<dyn Submitter>,
            peers: Arc::clone(self) as Arc<dyn NetworkView>,
            clock,
        })
    }
}

fn hex_of(bytes: &[u8; 32]) -> String {
    heartwood_primitives::hex::encode(bytes)
}

/// The ranking of the round the state is in, from the state as it stands (the snapshot of a round
/// is the state after the block that ended the one before it).
pub fn ranking_of(state: &State, params: &heartwood_crypto::Params) -> Ranking {
    let ledger = state.ledger();
    let rules = VoteWeightRules::from_params(params).expect("rules");
    let snapshot = take_snapshot(ledger, &rules).expect("a snapshot");
    let ranked = rank_by_weight(ledger.validators(), &snapshot.weights);
    let seats = usize::from(params.active_validators.expect("seats"));
    let over = ledger.vote_weights().voters_above(snapshot.threshold);
    let entries = ranked
        .iter()
        .enumerate()
        .map(|(index, ranked)| {
            let voters = ledger
                .accounts()
                .iter()
                .filter(|(address, account)| {
                    !over.contains(address)
                        && ledger
                            .validators()
                            .get(address)
                            .is_none_or(|v| v.status == ValidatorStatus::ResignedPermanently)
                        && account.balance(AssetId::ROOT).units() > 0
                        && account
                            .vote()
                            .is_some_and(|vote| vote.iter().any(|e| e.validator == ranked.name))
                })
                .count();
            RankEntry {
                name: ranked.name.clone(),
                rank: Some(u32::try_from(index + 1).expect("a rank")),
                seated: index < seats,
                vote_weight: ranked.weight.units(),
                voters: u32::try_from(voters).expect("a count"),
            }
        })
        .collect();
    Ranking {
        round: state.round().number(),
        entries,
        over_threshold: over,
    }
}

impl ChainView for Served {
    fn tip(&self) -> Tip {
        self.committed.tip
    }
    fn round(&self) -> RoundState {
        self.committed.round.clone()
    }
    fn validators(&self) -> Arc<ValidatorSet> {
        Arc::clone(&self.committed.validators)
    }
    fn block_at(&self, height: u32) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
        let found = self
            .committed
            .last_blocks
            .iter()
            .find(|block| block.block.height == height)
            .cloned();
        Box::pin(async move { Ok(found) })
    }
    fn block_by_id(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
        let found = self
            .committed
            .last_blocks
            .iter()
            .find(|block| block.block.id == id)
            .cloned();
        Box::pin(async move { Ok(found) })
    }
}

impl StateView for Served {
    fn account(&self, address: Address) -> BoxFuture<'_, Read<Option<Account>>> {
        let found = self.state.ledger().account(&address).cloned();
        Box::pin(async move { Ok(found) })
    }
    fn name(&self, name: Name) -> BoxFuture<'_, Read<Option<NameRecord>>> {
        let found = self.state.ledger().names().get(&name).cloned();
        Box::pin(async move { Ok(found) })
    }
    fn assets(&self) -> BoxFuture<'_, Read<Vec<AssetId>>> {
        let found = self
            .state
            .ledger()
            .supply()
            .iter()
            .map(|(id, _)| *id)
            .collect();
        Box::pin(async move { Ok(found) })
    }
    fn supply(&self, asset: AssetId) -> BoxFuture<'_, Read<Option<SupplyCounters>>> {
        let found = self.state.ledger().supply().get(&asset).copied();
        Box::pin(async move { Ok(found) })
    }
    fn voters(&self, name: Name, offset: usize, limit: usize) -> BoxFuture<'_, Read<VoterPage>> {
        let found = voter_page(
            self.state
                .ledger()
                .accounts()
                .iter()
                .map(|(_, account)| account),
            &name,
            offset,
            limit,
        );
        Box::pin(async move { found })
    }
    fn ranking(&self) -> BoxFuture<'_, Read<Arc<Ranking>>> {
        let found = Arc::new(self.ranking.clone());
        Box::pin(async move { Ok(found) })
    }
    fn attestation(&self, account: Address) -> BoxFuture<'_, Read<Option<VersionEntry>>> {
        let found = self.attestations.get(&account).cloned();
        Box::pin(async move { Ok(found) })
    }
}

impl PoolView for Served {
    fn by_arrival(
        &self,
        _offset: usize,
        _limit: usize,
    ) -> BoxFuture<'_, Read<(Vec<[u8; 32]>, usize)>> {
        let total = self.pooled.len();
        Box::pin(async move { Ok((Vec::new(), total)) })
    }
    fn get(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<Vec<u8>>>> {
        let found = self.pool_bytes.get(&id).cloned();
        Box::pin(async move { Ok(found) })
    }
    fn highest_nonce(&self, sender: Address) -> BoxFuture<'_, Read<Option<u64>>> {
        let found = self.pooled.get(&sender).copied();
        Box::pin(async move { Ok(found) })
    }
}

impl Submitter for Served {
    fn max_per_request(&self) -> usize {
        40
    }
    fn submit(&self, _client: ClientKey, _entries: Vec<Entry>) -> BoxFuture<'_, Read<BatchResult>> {
        Box::pin(async { Ok(BatchResult::default()) })
    }
    fn confirmed(&self, id: [u8; 32]) -> BoxFuture<'_, Read<bool>> {
        let confirmed = self
            .committed
            .last_blocks
            .iter()
            .any(|block| block.transactions.iter().any(|row| row.id == id));
        Box::pin(async move { Ok(confirmed) })
    }
}

impl NetworkView for Served {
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
