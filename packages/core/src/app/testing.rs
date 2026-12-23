//! What the composition's tests build their nodes from: a devnet network, a chain of plain blocks
//! (the bytes of a block are never read by these tests), and a chain view over them.

use std::sync::Arc;

use super::chain::{NodeView, Published, channel};
use heartwood_blockchain::{ChainStore, Committed};
use heartwood_crypto::blocks::{BlockHeader, BlockId, BlockWitness};
use heartwood_crypto::{Milestones, Network};
use heartwood_database::StoredBlock;
use heartwood_database::{Database, Settings};
use heartwood_p2p::chain::{ChainBlock, TransactionId};
use heartwood_p2p::view::{BlockPing, ChainView, ValidatorInfo};
use heartwood_primitives::mldsa::AnyPublicKey;
use heartwood_primitives::{Address, ChainIdentity};
use heartwood_state::State;
use serde_json::json;
use std::sync::Mutex;

/// The seats of a round in these tests.
pub const SEATS: u8 = 5;

/// A devnet network and milestones with `SEATS` seats and 8-second blocks.
pub fn devnet() -> (Milestones, Network) {
    let network = Network::load(
        &json!({
            "name": "devnet", "chainId": 27_668, "hrp": "tice",
            "genesisHash": "ab".repeat(32), "epoch": "2026-01-01T00:00:00Z",
        })
        .to_string(),
    )
    .unwrap();
    let milestones = json!({"milestones": [{
        "height": 1, "activeValidators": SEATS, "blockTime": 8,
        "p2p.minimumVersions": [">=0.1.0"],
    }]});
    let milestones = Milestones::load(&milestones.to_string(), network.hrp).unwrap();
    (milestones, network)
}

/// The address of validator `index`.
pub fn address(index: u8) -> Address {
    Address::from_bytes([index.wrapping_add(1); 32])
}

/// A block of `height` by `producer`, with the id `[height; 32]` and no body: the tests that use
/// it never decode it.
pub fn plain_block(height: u32, producer: Address) -> Arc<ChainBlock> {
    let header = BlockHeader {
        version: 1,
        timestamp: height.saturating_mul(8),
        height,
        previous_block: [0; 32],
        number_of_transactions: 0,
        total_fee: 0,
        reward: 0,
        payload_length: 0,
        payload_root: [0; 32],
        witness_root: [0; 32],
        economics_hash: [0; 32],
        producer: *producer.as_bytes(),
        max_height_previously_forged: 0,
        max_height_prevoted: 0,
        validator_set_hash: [0; 32],
    };
    let id = BlockId::from_bytes([u8::try_from(height % 251).unwrap_or(0); 32]);
    Arc::new(ChainBlock {
        header,
        id,
        witness: BlockWitness::Genesis,
        bytes: Vec::new(),
    })
}

/// A chain view that holds one block and no validators.
pub struct FakeChain {
    block: Arc<ChainBlock>,
    milestones: Milestones,
    network: Network,
}

impl FakeChain {
    /// A chain at height 1.
    pub fn new() -> FakeChain {
        let (milestones, network) = devnet();
        FakeChain {
            block: plain_block(1, address(0)),
            milestones,
            network,
        }
    }
}

impl FakeChain {
    /// A chain at height 1 whose milestones also set a protocol version at each (height, version).
    pub fn with_activations(activations: &[(u32, u16)]) -> FakeChain {
        let (_, network) = devnet();
        let mut list = vec![json!({"height": 1, "activeValidators": SEATS, "blockTime": 8})];
        list.extend(
            activations
                .iter()
                .map(|(h, v)| json!({"height": h, "protocolVersion": v})),
        );
        let text = json!({ "milestones": list }).to_string();
        FakeChain {
            milestones: Milestones::load(&text, network.hrp).unwrap(),
            ..FakeChain::new()
        }
    }
}

impl ChainView for FakeChain {
    fn last_block(&self) -> Arc<ChainBlock> {
        Arc::clone(&self.block)
    }
    fn last_blocks(&self) -> Vec<Arc<ChainBlock>> {
        vec![Arc::clone(&self.block)]
    }
    fn milestones(&self) -> &Milestones {
        &self.milestones
    }
    fn network(&self) -> &Network {
        &self.network
    }
    fn chain_identity(&self) -> Option<ChainIdentity> {
        Some(ChainIdentity {
            chain_id: self.network.chain_id,
            genesis_hash: self.network.genesis_hash?,
            hrp: self.network.hrp,
        })
    }
    fn validator_by_address(&self, _address: &Address) -> Option<ValidatorInfo> {
        None
    }
    fn block_key(&self, _producer: &Address, _height: u32) -> Option<AnyPublicKey> {
        None
    }
    fn consensus_key_for_round(&self, _validator: &Address, _round: u32) -> Option<AnyPublicKey> {
        None
    }
    fn node_keys_of(&self, _validator: &Address) -> Vec<AnyPublicKey> {
        Vec::new()
    }
    fn active_validators(&self) -> Vec<Address> {
        Vec::new()
    }
    fn transaction_id(&self, _bytes: &[u8]) -> Option<TransactionId> {
        None
    }
    fn is_synced(&self) -> bool {
        true
    }
    fn is_idle(&self) -> bool {
        false
    }
    fn block_ping(&self) -> Option<BlockPing> {
        None
    }
}

/// The development genesis of the builder over the public seed fixture, applied by the ordinary
/// path: a real state after the genesis block (round 1 seated and ordered), the block as a node
/// holds it, and the block as the store keeps it.
pub struct Genesis {
    /// The state after the genesis block.
    pub state: Arc<State>,
    /// The committed view of that state, with the genesis block as its newest block.
    pub committed: Arc<Committed>,
    /// The genesis block.
    pub block: Arc<ChainBlock>,
    /// The rows of the genesis block.
    pub stored: StoredBlock,
    /// The network, with the genesis hash set.
    pub network: Network,
    /// The milestones.
    pub milestones: Milestones,
    /// The ceremony id.
    pub ceremony_id: [u8; 32],
    /// The text of `milestones.json`.
    pub milestones_text: String,
    /// The text of the genesis manifest the build made.
    pub manifest_text: String,
    /// The public seed fixture the genesis was built from.
    pub seeds: heartwood_crypto::genesis::devnet::DevnetSeeds,
}

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tools/devnet-fixtures/devnet-seeds.json"
);

/// Build and apply the development genesis of `seats` validators, with the epoch of the
/// development network.
pub fn genesis(seats: u8) -> Genesis {
    genesis_at(seats, "2026-01-01T00:00:00Z")
}

/// [`genesis`] with the network's epoch at `epoch` (ISO 8601, UTC).
pub fn genesis_at(seats: u8, epoch: &str) -> Genesis {
    genesis_shaped(seats, epoch, &Shape::default())
}

/// How a test's milestones differ from the development profile's: only through the builder's own
/// valid values.
#[derive(Debug, Clone, Default)]
pub struct Shape {
    /// The seconds per slot, when it is not the profile's 8.
    pub block_time: Option<u8>,
    /// Milestone entries that set only a protocol version, as (height, version): each one is an
    /// activation of `protocolVersion`.
    pub activations: Vec<(u32, u16)>,
}

/// [`genesis_at`] over the milestones of `shape`: the development profile's milestone document,
/// edited through the builder's values (the block time of the first entry, the entries of
/// protocol versions after it), loaded and used to build the genesis block.
pub fn genesis_shaped(seats: u8, epoch: &str, shape: &Shape) -> Genesis {
    genesis_with(seats, epoch, shape, false)
}

/// [`genesis_at`] for a chain whose rounds are counted by slot from the genesis block.
pub fn genesis_by_slot(seats: u8, epoch: &str) -> Genesis {
    genesis_with(seats, epoch, &Shape::default(), true)
}

fn genesis_with(seats: u8, epoch: &str, shape: &Shape, by_slot: bool) -> Genesis {
    use heartwood_crypto::blocks::decode_genesis_block;
    use heartwood_crypto::genesis::devnet::{self, DevnetSeeds, DevnetSpec};
    use heartwood_crypto::genesis::{GenesisInputs, GenesisProfile, build};
    use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, Sampling, selftest};
    use heartwood_primitives::{Hrp, SigningContext, SigningScope};
    use heartwood_state::ApplyContext;
    use heartwood_state::machine::BlockInput;

    selftest::run().unwrap();
    let seeds = DevnetSeeds::parse(&std::fs::read_to_string(FIXTURE).unwrap()).unwrap();
    let fixture = seeds.clone();
    let network = Network::load(&format!(
        r#"{{"name": "devnet", "chainId": 27668, "hrp": "tice", "genesisHash": null,
        "epoch": "{epoch}", "token": {{"symbol": "ROOT", "decimals": 18}},
        "slip44": 1, "ports": {{"p2p": 27668, "api": 27669, "indexer": 27670}}}}"#
    ))
    .unwrap();
    let text = devnet::milestones_json(&seeds, Hrp::Tice, seats).unwrap();
    let text = shaped_milestones(&text, shape, by_slot);
    let milestones = Milestones::load(&text, Hrp::Tice).unwrap();
    let inputs = GenesisInputs {
        network: network.clone(),
        milestones: milestones.clone(),
        profile: GenesisProfile::Devnet(DevnetSpec { seeds }),
        ceremony_nonce: [0x5a; 32],
        validator_requests: Vec::new(),
        pool_conversions: Vec::new(),
        names: Vec::new(),
        excluded_keys: None,
    };
    let output = build(&inputs).unwrap();
    let listed = |version: u8, _height: u32| version == 1;
    let decoded = decode_genesis_block(&output.block.bytes, listed).unwrap();
    let rules = heartwood_crypto::transactions::TxRules::default().for_genesis();
    let transactions: Vec<_> = decoded
        .transactions
        .iter()
        .map(|bytes| {
            heartwood_crypto::transactions::Transaction::<
                heartwood_crypto::transactions::types::Operation,
            >::decode(bytes, &rules)
            .unwrap()
        })
        .collect();
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id: network.chain_id,
            genesis_hash: [0; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Ceremony(output.ceremony_id),
    };
    let policy = CrossCheckPolicy {
        transactions: Sampling { every: 1 },
        consensus_objects: AfterAccept,
    };
    let ctx = ApplyContext {
        height: 1,
        params: milestones.at(1),
        scope: &scope,
        policy: &policy,
        slot: 0,
        finalized_height: None,
    };
    let input = BlockInput {
        header: &decoded.header,
        id: decoded.id,
        transactions: &transactions,
    };
    let state = State::from_genesis(&heartwood_transactions::Handlers, &ctx, &input).unwrap();
    let stored = heartwood_blockchain::stored_block(
        &decoded.header,
        decoded.id,
        &decoded.witness,
        &transactions,
    )
    .unwrap();
    let block = Arc::new(ChainBlock::decode(&output.block.bytes).unwrap());
    let mut network = network;
    network.genesis_hash = Some(output.genesis_hash);
    let committed =
        Committed::from_state(&state, &milestones, vec![Arc::new(stored.clone())]).unwrap();
    Genesis {
        committed: Arc::new(committed),
        state: Arc::new(state),
        block,
        stored,
        network,
        milestones,
        ceremony_id: output.ceremony_id,
        milestones_text: text,
        manifest_text: output.manifest.to_json().unwrap(),
        seeds: fixture,
    }
}

/// The milestone document `text` with the block time and the protocol-version entries of `shape`.
fn shaped_milestones(text: &str, shape: &Shape, by_slot: bool) -> String {
    let mut document: serde_json::Value = serde_json::from_str(text).unwrap();
    let list = document["milestones"].as_array_mut().unwrap();
    if let Some(seconds) = shape.block_time {
        list[0]["blockTime"] = json!(seconds);
    }
    if by_slot {
        list[0]["finality.roundsBySlot"] = json!(true);
    }
    for (height, version) in &shape.activations {
        list.push(json!({"height": height, "protocolVersion": version}));
    }
    let mut text = serde_json::to_string_pretty(&document).unwrap();
    text.push('\n');
    text
}

/// Where the tests make their scratch directories: the temp directory, unless the trust rule of the
/// marker files ([`heartwood_cli::recovery::ancestors_trust`]) refuses the directories above a
/// directory made in it, as it does under a shared temp directory that every user may write and
/// that is not a sticky directory of root. Then a directory of the build's own beside the test
/// binary (`target/<profile>/scratch`), so that a marker test judges its marker and not the
/// machine's temp directory. Chosen once per test binary.
pub fn scratch_base() -> std::path::PathBuf {
    static BASE: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    BASE.get_or_init(|| {
        let temp = std::env::temp_dir();
        if trusted_base(&temp) {
            return temp;
        }
        let exe = std::env::current_exe().expect("the test binary's path");
        // target/<profile>/deps/<binary>: two levels up is the profile's directory.
        let profile = exe.parent().and_then(std::path::Path::parent);
        let own = profile.expect("the build's directory").join("scratch");
        std::fs::create_dir_all(&own).expect("the build's scratch directory");
        own
    })
    .clone()
}

/// Whether a directory made in `base` has only directories above it that the marker trust rule
/// accepts for the user who made it.
fn trusted_base(base: &std::path::Path) -> bool {
    use heartwood_cli::recovery::{Meta, Trust, ancestors_trust};
    use std::os::unix::fs::MetadataExt;
    let Ok(base) = base.canonicalize() else {
        return false;
    };
    let probe = base.join(format!("heartwood-core-probe-{}", std::process::id()));
    if std::fs::create_dir_all(&probe).is_err() {
        return false;
    }
    let owner = std::fs::metadata(&probe).map(|meta| meta.uid());
    let _ = std::fs::remove_dir(&probe);
    owner.is_ok_and(|owner| {
        ancestors_trust(&probe, owner, &|path| Meta::of(path).ok()) == Trust::Trusted
    })
}

/// A scratch directory of the test's own, removed when it is dropped.
pub struct Scratch(pub std::path::PathBuf);

impl Scratch {
    /// A new empty directory named for `name` and the process.
    pub fn new(name: &str) -> Scratch {
        let dir = scratch_base().join(format!("heartwood-core-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    /// The directory.
    pub fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A node over the development genesis of 53 validators, its store holding the genesis block.
pub struct Node {
    /// The view.
    pub view: Arc<NodeView>,
    /// The genesis.
    pub genesis: Genesis,
    /// The store's settings.
    pub settings: Settings,
    /// The directory the store is in; removed with the node.
    #[allow(dead_code)]
    pub dir: Scratch,
}

pub fn node(name: &str) -> Node {
    let genesis = genesis(53);
    let dir = Scratch::new(name);
    let settings = Settings::in_data_dir(dir.path());
    let mut store = ChainStore::open(&settings).unwrap();
    let mut chunk = store.begin().unwrap();
    chunk
        .write_genesis(&genesis.stored, &genesis.state)
        .unwrap();
    chunk.commit().unwrap();
    drop(store);
    let reader = Mutex::new(Database::open(&settings).unwrap());
    let published = Published::new(
        Arc::clone(&genesis.committed),
        vec![Arc::clone(&genesis.block)],
    );
    let (_sender, snapshots) = channel(published.unwrap());
    // The sender is dropped: the receiver keeps the last value, which is all a view reads.
    let view = Arc::new(NodeView {
        snapshots,
        milestones: Arc::new(genesis.milestones.clone()),
        network: Arc::new(genesis.network.clone()),
        store: Arc::new(reader),
        node: None,
    });
    Node {
        view,
        genesis,
        settings,
        dir,
    }
}

/// A block handed to the node: its bytes, whether its forger sent it, and the peer's address.
pub type Handed = (Vec<u8>, bool, Option<std::net::IpAddr>);

/// The node thread of a test: records what it is handed and answers as it was told to.
#[derive(Default)]
pub struct FakeCalls {
    /// The blocks handed to the node.
    pub blocks: Mutex<Vec<Handed>>,
}

impl super::services::NodeCalls for FakeCalls {
    fn handle_incoming_block(
        &self,
        bytes: Vec<u8>,
        from_forger: bool,
        ip: Option<std::net::IpAddr>,
    ) -> Result<(), heartwood_blockchain::NodeError> {
        self.blocks.lock().unwrap().push((bytes, from_forger, ip));
        Ok(())
    }

    fn post_transactions(
        &self,
        _entries: Vec<heartwood_pool::Entry>,
    ) -> futures_util::future::BoxFuture<
        '_,
        Result<heartwood_pool::BatchResult, heartwood_blockchain::NodeError>,
    > {
        Box::pin(async { Ok(heartwood_pool::BatchResult::default()) })
    }

    fn collate(
        &self,
        _validate: bool,
        _exclude: Vec<[u8; 32]>,
    ) -> futures_util::future::BoxFuture<'_, Result<Vec<Vec<u8>>, heartwood_blockchain::NodeError>>
    {
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// A relay's directories for `prepare`: the crypto files of the development genesis, a relay
/// profile, `peers.json`, and the process variables that point every directory into the
/// scratch root.
pub struct Tree {
    pub root: Scratch,
    pub genesis: Genesis,
}

impl Tree {
    /// A tree over the development genesis of 53 validators.
    pub fn new(name: &str) -> Tree {
        Tree::of(name, genesis(53))
    }

    /// A tree over `genesis`.
    pub fn of(name: &str, genesis: Genesis) -> Tree {
        let root = Scratch::new(name);
        let tree = Tree { root, genesis };
        let crypto = tree.config().join("crypto");
        std::fs::create_dir_all(&crypto).unwrap();
        let id = hex(tree.genesis.block.id.as_bytes());
        let document = serde_json::json!({
            "format": "heartwood-genesis/1",
            "id": id,
            "ceremonyId": hex(&tree.genesis.ceremony_id),
            "block": hex(&tree.genesis.block.bytes),
        });
        std::fs::write(
            crypto.join("network.json"),
            tree.genesis.network.to_json().to_string(),
        )
        .unwrap();
        std::fs::write(
            crypto.join("milestones.json"),
            &tree.genesis.milestones_text,
        )
        .unwrap();
        std::fs::write(crypto.join("genesisBlock.json"), document.to_string()).unwrap();
        std::fs::write(crypto.join("exceptions.json"), "{}").unwrap();
        let package = |name: &str| serde_json::json!({"package": format!("heartwood-{name}")});
        let relay = serde_json::json!([
            package("logger"),
            package("state"),
            package("database"),
            package("transactions"),
            package("pool"),
            package("p2p"),
            package("blockchain"),
        ]);
        let app = serde_json::json!({"core": {"plugins": []}, "relay": {"plugins": relay}, "forger": {"plugins": []}});
        std::fs::write(tree.config().join("app.json"), app.to_string()).unwrap();
        std::fs::write(tree.config().join(".env"), "").unwrap();
        tree.peers(&[]);
        tree
    }

    pub fn config(&self) -> std::path::PathBuf {
        self.root.path().join("config")
    }

    pub fn peers(&self, list: &[serde_json::Value]) {
        let peers = serde_json::json!({ "list": list });
        std::fs::write(self.config().join("peers.json"), peers.to_string()).unwrap();
    }

    pub fn load(&self) -> crate::config::RelayConfig {
        self.load_as(heartwood_kernel::config::Role::Relay)
    }

    /// The configuration of the process of `role`.
    pub fn load_as(&self, role: heartwood_kernel::config::Role) -> crate::config::RelayConfig {
        self.try_load_as(role).unwrap()
    }

    /// [`Tree::load_as`] for a configuration that may be refused.
    pub fn try_load_as(
        &self,
        role: heartwood_kernel::config::Role,
    ) -> Result<crate::config::RelayConfig, crate::app::RelayError> {
        let vars: Vec<(String, String)> = ["CONFIG", "DATA", "CACHE", "LOG", "TEMP"]
            .iter()
            .map(|kind| {
                let dir = self.root.path().join(kind.to_lowercase());
                (format!("HEARTWOOD_PATH_{kind}"), dir.display().to_string())
            })
            .collect();
        let run = crate::commands::relay::RelayRun {
            token: Some("t".into()),
            network: Some("devnet".into()),
            ..crate::commands::relay::RelayRun::default()
        };
        let home = self.root.path().join("home");
        crate::config::RelayConfig::load_as(role, &run, &vars, &home, self.root.path())
    }
}

pub fn hex(bytes: &[u8]) -> String {
    heartwood_primitives::hex::encode(bytes)
}

/// The milestones of a chain by slot with four seats and an entry at height 9 that caps a block
/// at 3 transactions (150 before) and a transaction at 100 bytes (32,768 before). By height the
/// entry would be in force from height 9; by slot from the first block at or after height 9
/// that opens a round.
pub fn capped_by_slot() -> Milestones {
    use heartwood_primitives::Hrp;
    let text = serde_json::json!({"milestones": [
        {"height": 1, "activeValidators": 4, "blockTime": 8, "finality.roundsBySlot": true,
         "block.maxTransactions": 150, "block.maxTransactionBytes": 32768},
        {"height": 9, "block.maxTransactions": 3, "block.maxTransactionBytes": 100},
    ]});
    Milestones::load(&text.to_string(), Hrp::Tice).unwrap()
}

/// A view whose tip is the block at `tip` in the round `number`, which has `blocks` blocks.
pub fn by_slot_view(tip: u32, number: u32, blocks: u8) -> NodeView {
    use heartwood_state::machine::Tip;
    use heartwood_state::round_state::RoundState;
    let base = node("by-slot-view");
    let block = plain_block(tip, address(0));
    let mut committed = (*base.genesis.committed).clone();
    committed.tip = Tip {
        height: tip,
        id: block.id,
        timestamp: block.header.timestamp,
    };
    let produced = (0..blocks).map(|n| (address(n), 1)).collect();
    committed.round = RoundState::from_parts(number, Vec::new(), Vec::new(), produced);
    let published = Published::new(Arc::new(committed), vec![block]).unwrap();
    NodeView {
        snapshots: channel(published).1,
        milestones: Arc::new(capped_by_slot()),
        network: Arc::clone(&base.view.network),
        store: Arc::clone(&base.view.store),
        node: None,
    }
}
