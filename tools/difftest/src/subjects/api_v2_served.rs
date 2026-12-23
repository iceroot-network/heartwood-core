//! A stored chain served to the routes of the node API.
//!
//! The chain is one of the stored chains of `vectors/id` (`genesis/<name>.json` and
//! `chains/<name>.json`): the genesis block goes through the processor's genesis path and every
//! other block through the block processor, as a node that follows the chain would process them,
//! and the committed view, the state views and an empty pool are published after each block, as the
//! node publishes them. The derived table of a round (the ranking) is rebuilt from the state at
//! each round start, the way the node must keep it. Nothing here makes or changes a byte: the
//! blocks come with the signatures their maker gave them.
//!
//! The harness's own values (the software version, the attestations) come from the corpus file.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use heartwood_api::plugins::rate_limit::ClientKey;
use heartwood_api::views::{
    BoxFuture, ChainView, NetworkView, PeerRecord, PoolView, RankEntry, Ranking, Read, StateView,
    Submitter, SyncView, ValidatorLiveness, VoterPage, voter_page,
};
use heartwood_api::{ApiConfig, ApiContext, RateLimitConfig};
use heartwood_blockchain::{
    BlockProcess, BlockProcessor, ChainRules, Committed, IncomingBlock, PinnedGenesis,
    ProcessContext, state_from_genesis,
};
use heartwood_crypto::{Milestones, Network};
use heartwood_database::StoredBlock;
use heartwood_kernel::Clock;
use heartwood_pool::{BatchResult, Entry, ValidatorVersions, VersionEntry};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, Sampling, selftest};
use heartwood_primitives::{
    Address, AssetId, ChainIdentity, Hrp, Name, SigningContext, SigningScope, hex,
};
use heartwood_state::accounts::{Account, VoteWeightRules};
use heartwood_state::dpos::{rank_by_weight, take_snapshot};
use heartwood_state::machine::Tip;
use heartwood_state::names::NameRecord;
use heartwood_state::round_state::RoundState;
use heartwood_state::supply::SupplyCounters;
use heartwood_state::validators::{ValidatorRecord, ValidatorSet, ValidatorStatus};
use heartwood_state::{ApplyContext, State};
use heartwood_transactions::pool_query::{OnlineValidators, VoteProduction};
use serde_json::{Value, json};

use crate::id_model_world::milestone_text;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

/// The address prefix of the stored chains.
const HRP: Hrp = Hrp::Tice;

/// A clock far past every slot of a stored chain.
const LATE: u32 = u32::MAX;

/// The software version a relay of the corpus reports.
pub const DEFAULT_SOFTWARE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The rules a stored chain is judged under.
pub struct StoredRules {
    milestones: Milestones,
    genesis_scope: SigningScope,
    chain_scope: SigningScope,
}

impl ChainRules for StoredRules {
    fn milestones(&self) -> &Milestones {
        &self.milestones
    }

    fn genesis_context(&self) -> ApplyContext<'_> {
        ApplyContext {
            height: 1,
            params: self.milestones.at(1),
            scope: &self.genesis_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }

    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        ApplyContext {
            height,
            params: self.milestones.at(height),
            scope: &self.chain_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }
}

/// A clock that stands still.
struct StillClock;

impl Clock for StillClock {
    fn now_ms(&self) -> i64 {
        1_000_000
    }
}

/// The values of the relay that are not the chain's.
#[derive(Debug, Clone, Default)]
pub struct HarnessValues {
    /// The software version the relay reports.
    pub software_version: String,
    /// The newest attestation the relay holds of some validators.
    pub attestations: BTreeMap<Address, VersionEntry>,
}

impl HarnessValues {
    /// The values the corpus file's meta line names.
    pub fn from_meta(harness: &Value) -> Result<HarnessValues, String> {
        let software_version = harness
            .get("software_version")
            .and_then(Value::as_str)
            .ok_or("the harness has no software_version")?
            .to_string();
        let mut attestations = BTreeMap::new();
        for entry in harness
            .get("attestations")
            .and_then(Value::as_array)
            .ok_or("the harness has no attestations")?
        {
            let validator = hex::decode_array::<32>(
                entry
                    .get("validator")
                    .and_then(Value::as_str)
                    .ok_or("an attestation without validator")?,
            )
            .map_err(|_| "an attestation's validator is not 32 bytes of hex".to_string())?;
            let round = entry
                .get("round")
                .and_then(Value::as_u64)
                .and_then(|r| u32::try_from(r).ok())
                .ok_or("an attestation without round")?;
            let version = entry
                .get("software_version")
                .and_then(Value::as_str)
                .ok_or("an attestation without software_version")?
                .to_string();
            attestations.insert(
                Address::from_bytes(validator),
                VersionEntry {
                    validator,
                    round,
                    version,
                },
            );
        }
        if harness
            .get("peers")
            .and_then(Value::as_array)
            .is_none_or(|peers| !peers.is_empty())
            || harness
                .get("pool")
                .and_then(Value::as_array)
                .is_none_or(|pool| !pool.is_empty())
        {
            return Err("the corpus harness has peers or pooled transactions: not served".into());
        }
        Ok(HarnessValues {
            software_version,
            attestations,
        })
    }
}

/// A stored chain, its state and the facts a node publishes beside them.
pub struct Served {
    /// The name of the stored chain.
    pub name: String,
    /// The network's name.
    pub network_name: String,
    /// The chain id.
    pub chain_id: u64,
    /// The epoch, seconds since 1970.
    pub epoch: u32,
    /// The genesis block's id.
    pub genesis_hash: [u8; 32],
    /// The ceremony id.
    pub ceremony_id: [u8; 32],
    /// The milestone text the chain runs under.
    pub milestone_text: String,
    /// The state at the tip.
    pub state: State,
    /// The committed view at the tip.
    pub committed: Committed,
    /// The ranking of the current round.
    pub ranking: Ranking,
    /// The harness's values.
    pub values: HarnessValues,
    /// The vote admission view at the tip of the replay.
    online: ValidatorVersions,
    /// Every block of the chain, from the genesis block: the store a node reads old blocks from (the
    /// committed view holds only a window of the newest).
    pub blocks: Vec<Arc<StoredBlock>>,
}

fn read_json(path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("no text {key}"))
}

fn whole(value: &Value, key: &str) -> Result<u64, String> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("no number {key}"))
}

fn bytes32(value: &str) -> Result<[u8; 32], String> {
    hex::decode_array::<32>(value).map_err(|_| format!("{value} is not 32 bytes of hex"))
}

fn scope(chain_id: u64, genesis_hash: [u8; 32], context: SigningContext) -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id,
            genesis_hash,
            hrp: HRP,
        },
        context,
    }
}

/// A stored chain as the files hold it: the rules it is judged under, the genesis block it pins
/// and the blocks after it, with the facts of its network.
pub struct StoredChain {
    /// The name of the stored chain.
    pub name: String,
    /// The network's name.
    pub network_name: String,
    /// The chain id.
    pub chain_id: u64,
    /// The epoch, seconds since 1970.
    pub epoch: u32,
    /// The genesis block's id.
    pub genesis_hash: [u8; 32],
    /// The ceremony id.
    pub ceremony_id: [u8; 32],
    /// The milestone text the chain runs under.
    pub milestone_text: String,
    /// The rules the chain is judged under.
    pub rules: StoredRules,
    /// The genesis block the network pins.
    pub pinned: PinnedGenesis,
    /// The genesis block's bytes.
    pub genesis_bytes: Vec<u8>,
    /// The blocks after the genesis block, as the chain file holds them.
    pub blocks: Vec<Vec<u8>>,
}

impl StoredChain {
    /// Read the stored chain `name` from the directory `vectors` (`vectors/id`).
    pub fn read(vectors: &Path, name: &str) -> Result<StoredChain, String> {
        selftest::run().map_err(|e| format!("the verifier's self-test failed: {e:?}"))?;
        let genesis_file = read_json(&vectors.join("genesis").join(format!("{name}.json")))?;
        let chain_file = read_json(&vectors.join("chains").join(format!("{name}.json")))?;
        let config = genesis_file.get("config").ok_or("no config")?;
        let chain_id = whole(&genesis_file, "chain_id")?;
        let ceremony_id = bytes32(text(&genesis_file, "ceremony_id")?)?;
        let genesis_hash = bytes32(text(&genesis_file, "genesis_hash")?)?;
        let genesis_bytes = hex::decode(text(&genesis_file, "block")?)
            .map_err(|_| "the genesis block is not hex".to_string())?;
        let milestone_text = milestone_text(config)?;
        let rules = StoredRules {
            milestones: Milestones::load(&milestone_text, HRP)
                .map_err(|e| format!("the milestone file is refused: {e:?}"))?,
            genesis_scope: scope(chain_id, [0; 32], SigningContext::Ceremony(ceremony_id)),
            chain_scope: scope(chain_id, genesis_hash, SigningContext::Chain),
        };
        let mut blocks = Vec::new();
        for block in chain_file
            .get("blocks")
            .and_then(Value::as_array)
            .ok_or("no blocks")?
        {
            blocks.push(
                hex::decode(block.as_str().ok_or("a block is not text")?)
                    .map_err(|_| "a block is not hex".to_string())?,
            );
        }
        Ok(StoredChain {
            name: name.to_string(),
            network_name: text(&genesis_file, "network_name")?.to_string(),
            chain_id,
            epoch: u32::try_from(whole(&genesis_file, "epoch")?).map_err(|_| "epoch")?,
            genesis_hash,
            ceremony_id,
            milestone_text,
            rules,
            pinned: PinnedGenesis {
                genesis_hash,
                ceremony_id,
            },
            genesis_bytes,
            blocks,
        })
    }

    /// The network of the chain, as the API's context names it.
    pub fn network(&self) -> Result<Network, String> {
        Network::load(
            &json!({
                "name": self.network_name,
                "chainId": self.chain_id,
                "hrp": "tice",
                "genesisHash": hex::encode(&self.genesis_hash),
                "epoch": iso_text(self.epoch),
            })
            .to_string(),
        )
        .map_err(|e| format!("the network: {e:?}"))
    }
}

impl Served {
    /// Replay the stored chain `name` from the directory `vectors` (`vectors/id`).
    pub fn load(vectors: &Path, name: &str, values: HarnessValues) -> Result<Served, String> {
        let chain = StoredChain::read(vectors, name)?;
        let StoredChain {
            rules,
            pinned,
            genesis_bytes,
            ..
        } = &chain;
        let (rules, pinned, genesis_bytes) = (rules, pinned.clone(), genesis_bytes.clone());
        let genesis = state_from_genesis(rules, &pinned, &genesis_bytes)
            .map_err(|e| format!("the genesis block: {e}"))?;
        let mut state = genesis.state;
        let genesis_block = Arc::new(genesis.block);
        let mut all = vec![Arc::clone(&genesis_block)];
        let mut committed = Committed::from_state(&state, &rules.milestones, vec![genesis_block])
            .map_err(|e| format!("the committed view: {e}"))?;
        let mut ranking = ranking_of(&state, rules.milestones.at(1))?;
        // Under rounds by slot a round's ranking is taken on the state before the block that opens it
        // (the state after its parent), so the table of a round is the one made before that block.
        let by_slot = rules.milestones.at(1).rounds_by_slot == Some(true);
        for (index, bytes) in chain.blocks.iter().enumerate() {
            let height = state.height() + 1;
            let round = state.round().number();
            let before = if by_slot {
                Some(ranking_of(&state, rules.milestones.at(height))?)
            } else {
                None
            };
            let ctx = ProcessContext::new(rules, height, LATE);
            let processed = BlockProcessor
                .process(
                    &mut state,
                    &ctx,
                    &IncomingBlock {
                        bytes: bytes.clone(),
                    },
                )
                .map_err(|e| format!("block {height} (entry {index}) is refused: {e}"))?;
            let block = Arc::new(processed.block);
            all.push(Arc::clone(&block));
            committed = committed
                .advance(&state, &rules.milestones, vec![block], true)
                .map_err(|e| format!("the committed view: {e}"))?;
            if state.round().number() != round {
                ranking = match before {
                    Some(before) => Ranking {
                        round: state.round().number(),
                        ..before
                    },
                    None => ranking_of(&state, rules.milestones.at(state.height() + 1))?,
                };
            }
        }
        let count = VoteProduction::ROUNDS.saturating_mul(rules.milestones.seats());
        let start = committed.tip.height.saturating_sub(count);
        let rows = all
            .iter()
            .skip_while(|b| b.block.height < start)
            .map(|block| {
                let row = &block.block;
                (
                    row.height,
                    row.timestamp,
                    row.producer,
                    row.id,
                    row.witness.as_slice(),
                )
            });
        let production = VoteProduction::new(
            &rules.milestones,
            committed.tip,
            state.ledger().validators(),
            &rules.block_context(committed.tip.height.max(2)),
            rows,
        );
        let mut online = ValidatorVersions::from_entries(values.attestations.values().cloned());
        online.expire(committed.round.number());
        online.set_vote_view(committed.seated_now_or_next(), production);
        Ok(Served {
            name: chain.name.clone(),
            network_name: chain.network_name.clone(),
            chain_id: chain.chain_id,
            epoch: chain.epoch,
            genesis_hash: chain.genesis_hash,
            ceremony_id: chain.ceremony_id,
            milestone_text: chain.milestone_text.clone(),
            state,
            committed,
            ranking,
            values,
            online,
            blocks: all,
        })
    }

    /// The context of the API over this chain, with the rate limit off (the corpus is a few
    /// hundred requests from one client).
    pub fn context(self: &Arc<Served>) -> Result<Arc<ApiContext>, String> {
        let network = Network::load(
            &json!({
                "name": self.network_name,
                "chainId": self.chain_id,
                "hrp": "tice",
                "genesisHash": hex::encode(&self.genesis_hash),
                "epoch": iso_text(self.epoch),
            })
            .to_string(),
        )
        .map_err(|e| format!("the network: {e:?}"))?;
        let mut config = ApiConfig::new("127.0.0.1:0".parse().map_err(|_| "address")?);
        config.rate_limit = RateLimitConfig {
            enabled: false,
            ..RateLimitConfig::default()
        };
        Ok(Arc::new(ApiContext {
            config,
            network: Arc::new(network),
            milestones: Arc::new(
                Milestones::load(&self.milestone_text, HRP)
                    .map_err(|e| format!("the milestone file is refused: {e:?}"))?,
            ),
            software_version: self.values.software_version.clone(),
            release: None,
            chain: Arc::clone(self) as Arc<dyn ChainView>,
            state: Arc::clone(self) as Arc<dyn StateView>,
            pool: Arc::clone(self) as Arc<dyn PoolView>,
            submitter: Arc::clone(self) as Arc<dyn Submitter>,
            peers: Arc::clone(self) as Arc<dyn NetworkView>,
            clock: Arc::new(StillClock),
        }))
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` of seconds since 1970 (the proleptic Gregorian calendar).
fn iso_text(seconds: u32) -> String {
    let days = i64::from(seconds) / 86_400;
    let rest = i64::from(seconds) % 86_400;
    // days since 1970-01-01 to a civil date (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

/// The ranking of the round the state is in, from the state as it stands (the snapshot of a round
/// is the state after the block that ended the one before it).
fn ranking_of(state: &State, params: &heartwood_crypto::Params) -> Result<Ranking, String> {
    let ledger = state.ledger();
    let rules = VoteWeightRules::from_params(params).map_err(|e| format!("vote rules: {e:?}"))?;
    let snapshot = take_snapshot(ledger, &rules).map_err(|e| format!("snapshot: {e:?}"))?;
    let ranked = rank_by_weight(ledger.validators(), &snapshot.weights);
    let seats = usize::from(params.active_validators.ok_or("no seat count")?);
    let over = ledger.vote_weights().voters_above(snapshot.threshold);
    let mut entries = Vec::new();
    for (index, ranked) in ranked.iter().enumerate() {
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
        entries.push(RankEntry {
            name: ranked.name.clone(),
            rank: Some(u32::try_from(index + 1).map_err(|_| "rank")?),
            seated: index < seats,
            vote_weight: ranked.weight.units(),
            voters: u32::try_from(voters).map_err(|_| "voters")?,
        });
    }
    Ok(Ranking {
        round: state.round().number(),
        entries,
        over_threshold: over,
    })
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
            .blocks
            .iter()
            .find(|block| block.block.height == height)
            .cloned();
        Box::pin(async move { Ok(found) })
    }
    fn block_by_id(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
        let found = self
            .blocks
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
        let round = self.committed.round.number();
        let found = self
            .online
            .entry(account.as_bytes())
            .filter(|e| e.round <= round && round <= e.round.saturating_add(1));
        Box::pin(async move { Ok(found) })
    }
    fn liveness(&self, record: &ValidatorRecord) -> BoxFuture<'_, Read<ValidatorLiveness>> {
        let entry = self.attestation(record.account);
        let vote_offline = self
            .online
            .vote_offline_at(self.committed.tip.id.as_bytes(), record);
        Box::pin(async move {
            Ok(ValidatorLiveness {
                attestation: entry.await?,
                vote_offline,
            })
        })
    }
}

impl PoolView for Served {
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

#[cfg(test)]
mod tests {
    use super::iso_text;

    #[test]
    fn the_epoch_of_the_stored_chains_reads_as_the_first_of_january_2026() {
        assert_eq!(iso_text(1_767_225_600), "2026-01-01T00:00:00Z");
        assert_eq!(iso_text(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_text(951_827_696), "2000-02-29T12:34:56Z");
    }
}
