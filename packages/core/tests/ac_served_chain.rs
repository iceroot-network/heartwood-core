//! The asset routes of the node API over a served chain that holds real asset operations
//! (`docs/spec/api.md` 4.10 to 4.12, 4.19, 4.29 and section 5): the relay's own views
//! (`context_of` over the node's store and its pool) answer from a populated store.
//!
//! The node is the blockchain crate's own (a real store, a real node thread taking the blocks the
//! rules schedule, and a real pool). The network has four seats and enforces finality from its
//! first block; a later entry puts the asset layer, the time locks and the hash locks in force.
//! Past the entry the chain holds a creation with a distribution, a transfer of the new asset, a
//! time-locked transfer of two entries, an exit with a memo, two hash-locked locks, a claim of one
//! of them with its secret and a claim of one time-lock entry. Every transaction is built by the
//! production builders, signed with a test key and forged into a block by the producer the rules
//! schedule; nothing is altered after it is built. Every answer is read back from the routes and
//! compared with the state the test holds beside the node, then a time-locked transfer is
//! posted to the pool, left there until its unlock slot passes and read again.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../blockchain/tests/common/mod.rs"]
mod common;
#[path = "../../blockchain/tests/lifted/mod.rs"]
mod lifted;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::{Net, Scratch};
use heartwood_api::seam::{Gateway, PlainRequest};
use heartwood_api::views::{AssetPage, AssetQuery, PeerRecord};
use heartwood_api::{ApiConfig, ApiContext};
use heartwood_blockchain::{
    BlockProcessor, ChainRules, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts, QueueLimits,
};
use heartwood_core::app::announce::Announcements;
use heartwood_core::app::api_views::{ApiStart, NoPeers, PeerSource, ViewParts, context_of};
use heartwood_crypto::Network;
use heartwood_crypto::assets::{EscrowId, hash_lock};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction, UnsignedTransaction};
use heartwood_database::ReaderPool;
use heartwood_kernel::ManualClock;
use heartwood_pool::{Entry, Options, Pool};
use heartwood_primitives::{Amount, AssetId, Hrp};
use heartwood_state::State;
use heartwood_transactions::handlers::transaction::fee_floor;
use heartwood_transactions::pool_query::tx_rules;
use lifted::{BLOCK_TIME, Lifted, Rules, milestones_enforced_released_with};
use serde_json::{Value, json};

const NETWORK: &str = "devnet";
/// The height of the entry that puts the asset release in force; the block at which it takes
/// effect is found by reading the milestones.
const ENTRY: u32 = 6;
const SUPPLY_OF_ASSET: u128 = 10_000_000;
const ONE_UNIT: u128 = 1_000_000;
/// The holders of the new asset by index into the funded accounts.
const CREATOR: usize = 0;
const HOLDER: usize = 1;
const FIRST_TAKER: usize = 2;
const SECOND_TAKER: usize = 3;
const ANYONE: usize = 4;
const POOLED: usize = 5;

/// The later entry of the release: the layer, the time locks and the hash locks, with the fees of
/// their kinds.
fn later() -> String {
    format!(
        r#", {{"height": {ENTRY}, "seedbed.assets": true, "seedbed.timeLocks": true,
        "seedbed.htlc": true, "timeLocks.maxEntries": 256, "timeLocks.minEntryWholeUnits": 1,
        "htlc.minLockBlocks": 10,
        "dynamicFees.addonBytes": {{"transfer": 85, "validatorUpdate": 98,
        "validatorRegistration": 98, "vote": 98, "assetCreate": 2400000,
        "assetMetadataUpdate": 32000, "authorityPropose": 32000, "authorityAccept": 32000,
        "authorityCancel": 32000, "authorityRenounce": 32000, "assetExit": 0,
        "timeLockTransfer": 32000, "timeLockClaim": 0, "htlcLock": 32000, "htlcClaim": 0,
        "htlcRefund": 0}}}}"#
    )
}

fn net() -> Arc<Net> {
    let milestones = milestones_enforced_released_with(24, "", &later());
    Arc::new(Net::with_milestones(
        u8::try_from(lifted::SEATS).expect("seats"),
        lifted::OTHERS,
        milestones,
    ))
}

/// The height of the first block at which the layer is in force.
fn activation(net: &Net) -> u32 {
    (2..200)
        .find(|height| net.params(*height).seedbed_features().assets)
        .expect("the switch takes effect")
}

/// A transaction of `net.others[who]` for the block after `state`, built under the rules of that
/// block (so that the asset kinds are active) at the fee floor.
fn signed(
    net: &Net,
    state: &State,
    who: usize,
    memo: Option<&str>,
    build: &dyn Fn(&Builder<'_>) -> UnsignedTransaction<Operation>,
) -> Transaction<Operation> {
    let sender = &net.others[who];
    let height = state.height() + 1;
    let rules = tx_rules(net.params(height));
    let ctx = net.block_context(height);
    let nonce = state
        .ledger()
        .account(&sender.address)
        .map_or(0, |a| a.nonce())
        + 1;
    let mut fee = 0u128;
    for _ in 0..4 {
        let mut builder = Builder::new(
            sender.address,
            nonce,
            Amount::new(fee),
            &net.chain_scope,
            &rules,
        );
        if let Some(text) = memo {
            builder = builder.with_memo(text).expect("a memo");
        }
        let unsigned = build(&builder);
        let transaction = builder
            .sign(
                &unsigned,
                &[MemberKey {
                    member: 0,
                    secret: &sender.secret,
                }],
            )
            .expect("signed");
        let floor = fee_floor(&ctx, &transaction).expect("a fee floor");
        if fee >= floor {
            return transaction;
        }
        fee = floor;
    }
    panic!("the fee did not settle");
}

fn network(net: &Net) -> Network {
    Network::load(
        &json!({
            "name": NETWORK, "chainId": common::CHAIN_ID, "hrp": "tice",
            "genesisHash": hex(&net.pinned.genesis_hash),
            "epoch": "2026-01-01T00:00:00Z", "token": { "symbol": "ROOT", "decimals": 18 },
            "slip44": 1, "ports": { "p2p": 27668, "api": 27669, "indexer": 27670 },
        })
        .to_string(),
    )
    .expect("a network")
}

/// Half a second into `slot`, in milliseconds after the epoch.
fn at_slot(slot: u32) -> i64 {
    i64::from(slot * BLOCK_TIME) * 1000 + 500
}

/// A node on a store of its own with a pool, and the relay's API over it.
struct Served {
    context: Arc<ApiContext>,
    node: Node,
    handle: NodeHandle,
    gateway: Gateway,
    clock: Arc<ManualClock>,
    _scratch: Scratch,
}

impl Served {
    fn start(net: &Arc<Net>, name: &str) -> Served {
        Self::start_with_peers(net, name, Arc::new(NoPeers))
    }

    fn start_with_peers(net: &Arc<Net>, name: &str, peers: Arc<dyn PeerSource>) -> Served {
        let scratch = Scratch::new(name);
        let config = NodeConfig {
            rules: Rules(Arc::clone(net)),
            pinned: net.pinned.clone(),
            genesis_bytes: net.genesis.bytes.clone(),
            settings: scratch.settings(),
            epoch_seconds: 0,
            limits: QueueLimits::default(),
            journal_budget: 256 * 1024 * 1024,
        };
        let clock = Arc::new(ManualClock::new(at_slot(1)));
        let mut parts = NodeParts::new(clock.clone());
        let pool =
            Pool::open(Options::defaults(&scratch.dir.join("pool"), 2), None).expect("a pool");
        parts.pool = Some(Box::new(pool));
        let node = Node::spawn(config, parts, BlockProcessor).expect("the node starts");
        let handle = node.handle();
        let readers = Arc::new(ReaderPool::open(&scratch.settings(), 2).expect("readers"));
        let context: Arc<ApiContext> = context_of(ApiStart {
            config: ApiConfig::new(([127, 0, 0, 1], 0).into()),
            views: ViewParts {
                committed: handle.subscribe(),
                node: handle.clone(),
                readers,
                online: Arc::default(),
                max_per_request: 40,
                peers,
                announce: Arc::new(Announcements::new(clock.clone(), 40)),
            },
            network: Arc::new(network(net)),
            milestones: Arc::new(net.milestones.clone()),
            clock: clock.clone(),
            software_version: "0.0.0".to_owned(),
            release: None,
        });
        Served {
            gateway: Gateway::new(Arc::clone(&context)),
            context,
            node,
            handle,
            clock,
            _scratch: scratch,
        }
    }

    /// Give the node `bytes` and wait until it is the tip.
    async fn feed(&self, bytes: &[u8]) {
        let height = self.handle.status().expect("a status").height + 1;
        self.handle
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.to_vec(),
                },
                false,
            )
            .expect("queued");
        for _ in 0..6_000 {
            if self.handle.status().expect("a status").height >= height {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(self.handle.status().expect("a status").height, height);
        // The pool's clean-up at the new tip runs on the node thread before the answer reads.
        for _ in 0..6_000 {
            let status = self.handle.queue_status();
            let queue = *status.borrow();
            if queue.queued == 0 && !queue.running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Forge the next block of `chain` over `txs` in the next slot, with the clock in that slot,
    /// and give it to the node.
    async fn block(&self, chain: &mut Lifted<'_>, txs: &[Transaction<Operation>]) {
        let slot = chain.next_slot();
        self.clock.set(at_slot(slot));
        let bytes = chain.accept(slot, txs);
        self.feed(&bytes).await;
    }

    fn stop(self) {
        drop(self.gateway);
        self.node.stop().expect("a clean stop");
    }

    /// The status and the parsed body of `path` with `fields` and the network identifier.
    async fn ask(&self, path: &str, fields: Value) -> (u16, Value) {
        let mut body = fields;
        body["network_identifier"] = json!({ "blockchain": "iceroot", "network": NETWORK });
        let response = self
            .gateway
            .respond(PlainRequest {
                method: "POST".into(),
                target: format!("/api{path}"),
                headers: vec![("content-type".into(), "application/json".into())],
                body: body.to_string().into_bytes(),
                client: SocketAddr::from(([203, 0, 113, 7], 4000)),
            })
            .await;
        let value = serde_json::from_slice(&response.body).expect("a JSON answer");
        (response.status, value)
    }

    /// An answer that must be a success.
    async fn ok(&self, path: &str, fields: Value) -> Value {
        let (status, body) = self.ask(path, fields).await;
        assert_eq!(status, 200, "{path}: {body}");
        body
    }
}

struct ReportedHeights([u32; 4]);

impl PeerSource for ReportedHeights {
    fn peers(&self) -> Vec<PeerRecord> {
        Vec::new()
    }

    fn robust_target_height(&self) -> Option<u32> {
        Some(heartwood_p2p::monitor::median_height(self.0.map(Some)))
    }

    fn syncing(&self) -> bool {
        false
    }
}

#[tokio::test]
async fn network_status_reports_the_peer_median_capped_by_the_clock() {
    let net = net();
    let tip = 1;
    let ceiling = 2;
    let high = tip + 1_000;
    for (heights, target, synced) in [
        ([tip, tip, tip, high], tip, true),
        ([tip, tip, high, high], ceiling, false),
    ] {
        let served =
            Served::start_with_peers(&net, "status-median", Arc::new(ReportedHeights(heights)));
        let epoch_ms = i64::from(served.context.network.epoch_seconds) * 1000;
        served.clock.set(epoch_ms + at_slot(1));
        let body = served.ok("/network/status", json!({})).await;
        assert_eq!(
            body["sync_status"],
            json!({ "current_index": tip, "target_index": target, "stage": "idle", "synced": synced }),
        );
        served.stop();
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn text(net: &Net, who: usize) -> String {
    net.others[who].address.to_text(Hrp::Tice)
}

fn account(net: &Net, who: usize) -> Value {
    json!({ "address": text(net, who) })
}

fn currency(asset: AssetId) -> Value {
    json!({ "symbol": "TST", "decimals": 6, "metadata": { "asset_id": hex(asset.as_bytes()) } })
}

/// The decimal string of the balance of `asset` in the answer of `/account/balance`.
fn balance_of(answer: &Value) -> String {
    answer["balances"][0]["value"]
        .as_str()
        .unwrap_or_else(|| panic!("a balance in {answer}"))
        .to_owned()
}

/// The balance the state holds for `who` in `asset`.
fn held(net: &Net, state: &State, who: usize, asset: AssetId) -> u128 {
    state
        .ledger()
        .account(&net.others[who].address)
        .map_or(0, |account| account.balance(asset).units())
}

/// The operations of the transaction `id` in the block at `height`.
async fn operations(served: &Served, height: u32, id: [u8; 32]) -> Vec<Value> {
    let block = served
        .ok("/block", json!({ "block_identifier": { "index": height } }))
        .await;
    let hash = block["block"]["block_identifier"]["hash"].clone();
    let answer = served
        .ok(
            "/block/transaction",
            json!({ "block_identifier": { "index": height, "hash": hash },
                    "transaction_identifier": { "hash": hex(&id) } }),
        )
        .await;
    answer["transaction"]["operations"]
        .as_array()
        .unwrap_or_else(|| panic!("operations in {answer}"))
        .clone()
}

fn of_type<'a>(operations: &'a [Value], kind: &str) -> Vec<&'a Value> {
    operations
        .iter()
        .filter(|operation| operation["type"] == kind)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_asset_routes_read_a_served_chain_with_real_asset_operations() {
    let net = net();
    let act = activation(&net);
    let mut chain = Lifted::new(&net);
    let served = Served::start(&net, "ac-served-chain");
    let ones = |who: usize| net.others[who].address;

    // Before the layer: ROOT alone, no lock routes, the options of before.
    served.block(&mut chain, &[]).await;
    assert!(chain.state.height() < act, "the layer starts later");
    let list = served.ok("/asset/list", json!({})).await;
    assert_eq!(list["total_count"], 1, "{list}");
    assert_eq!(list["assets"][0]["currency"]["symbol"], "ROOT");
    assert!(list["assets"][0].get("name").is_none(), "{list}");
    for path in ["/lock", "/account/locks", "/asset/exits"] {
        let (status, body) = served
            .ask(
                path,
                json!({ "lock_id": "00".repeat(32), "asset_id": "00".repeat(32) }),
            )
            .await;
        assert_eq!(
            (status, body["code"].as_u64()),
            (404, Some(5001)),
            "{path}: {body}"
        );
    }
    let options = served.ok("/network/options", json!({})).await;
    // Sixteen kinds of the release before and the evidence of a network that enforces finality.
    let types_before = options["allow"]["operation_types"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(types_before, 17, "{options}");
    assert_eq!(options["allow"]["errors"].as_array().unwrap().len(), 24);

    // The layer comes into being at its block.
    while chain.state.height() < act {
        served.block(&mut chain, &[]).await;
    }
    let list = served.ok("/asset/list", json!({})).await;
    assert_eq!(
        list["total_count"], 1,
        "the layer holds no asset yet: {list}"
    );
    // The kinds of the layer (seven of the assets, two time locks, three hash locks; no swap) and
    // the error of the lock route are listed from there.
    let options = served.ok("/network/options", json!({})).await;
    assert_eq!(
        options["allow"]["operation_types"]
            .as_array()
            .unwrap()
            .len(),
        types_before + 12,
        "{options}"
    );
    assert_eq!(
        options["allow"]["errors"].as_array().unwrap().len(),
        25,
        "{options}"
    );

    // The creation, with a distribution to two holders.
    let creation = signed(&net, &chain.state, CREATOR, None, &|b| {
        b.asset_create(
            "Test asset",
            "TST",
            6,
            SUPPLY_OF_ASSET,
            None,
            &[(ones(HOLDER), 2 * ONE_UNIT), (ones(POOLED), 2 * ONE_UNIT)],
        )
        .expect("a creation")
    });
    served
        .block(&mut chain, std::slice::from_ref(&creation))
        .await;
    let created_at = chain.state.height();
    let asset = *chain
        .state
        .ledger()
        .assets()
        .expect("the asset layer exists")
        .iter()
        .next()
        .expect("one asset")
        .0;
    let id = hex(asset.as_bytes());
    let list = served.ok("/asset/list", json!({})).await;
    assert_eq!(list["total_count"], 2, "{list}");
    let one = served.ok("/asset", json!({ "asset_id": id })).await;
    let native = &one["asset"];
    assert_eq!(native["currency"], currency(asset), "{one}");
    assert_eq!(native["name"], "Test asset");
    assert_eq!(native["supply_policy"], "fixed");
    assert_eq!(native["counters"]["issued"], SUPPLY_OF_ASSET.to_string());
    assert_eq!(native["supply"], SUPPLY_OF_ASSET.to_string());
    assert_eq!(native["locked"], "0");
    assert_eq!(native["created"]["height"], created_at, "{one}");
    assert_eq!(native["created"]["creator"], text(&net, CREATOR));
    assert_eq!(
        native["created"]["transaction_identifier"]["hash"],
        hex(&creation.id().0)
    );
    let by_symbol = served.ok("/asset/list", json!({ "symbol": "TST" })).await;
    assert_eq!(by_symbol["total_count"], 1, "{by_symbol}");
    let by_creator = served
        .ok("/asset/list", json!({ "creator": text(&net, CREATOR) }))
        .await;
    assert_eq!(by_creator["total_count"], 1, "{by_creator}");
    let none = served
        .ok("/asset/list", json!({ "creator": text(&net, HOLDER) }))
        .await;
    assert_eq!(none["total_count"], 0, "{none}");
    // The balances by asset, from the state the node holds.
    for (who, expected) in [
        (CREATOR, 6 * ONE_UNIT),
        (HOLDER, 2 * ONE_UNIT),
        (POOLED, 2 * ONE_UNIT),
    ] {
        let balance = served
            .ok(
                "/account/balance",
                json!({ "account_identifier": account(&net, who), "currencies": [currency(asset)] }),
            )
            .await;
        assert_eq!(balance_of(&balance), expected.to_string(), "{balance}");
        assert_eq!(held(&net, &chain.state, who, asset), expected);
    }
    let all = served
        .ok(
            "/account/all-balances",
            json!({ "account_identifier": account(&net, HOLDER) }),
        )
        .await;
    let spendable = all["account_balances"][0]["balances"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        spendable
            .iter()
            .any(|amount| amount["currency"] == currency(asset) && amount["value"] == "2000000"),
        "{all}"
    );
    let details = served
        .ok(
            "/account/details",
            json!({ "account_identifier": account(&net, HOLDER) }),
        )
        .await;
    assert!(
        details["balances"]
            .as_array()
            .unwrap()
            .iter()
            .any(|amount| amount["currency"] == currency(asset)),
        "{details}"
    );
    let unknown = served
        .ask(
            "/account/balance",
            json!({ "account_identifier": account(&net, HOLDER),
                    "currencies": [currency(AssetId::from_bytes([0x5a; 32]))] }),
        )
        .await;
    assert_eq!(
        (unknown.0, unknown.1["code"].as_u64()),
        (400, Some(1005)),
        "{}",
        unknown.1
    );
    let operations_of_creation = operations(&served, created_at, creation.id().0).await;
    let credits = of_type(&operations_of_creation, "ASSET_CREATE");
    assert_eq!(credits.len(), 3, "{operations_of_creation:?}");
    assert!(
        credits
            .iter()
            .all(|operation| operation["amount"]["currency"] == currency(asset))
    );

    // A transfer of the new asset.
    let transfer = signed(&net, &chain.state, CREATOR, None, &|b| {
        b.transfer_asset(asset, &[(ones(FIRST_TAKER), Amount::new(ONE_UNIT))])
            .expect("a transfer of the asset")
    });
    served.block(&mut chain, &[transfer]).await;
    let balance = served
        .ok(
            "/account/balance",
            json!({ "account_identifier": account(&net, FIRST_TAKER), "currencies": [currency(asset)] }),
        )
        .await;
    assert_eq!(balance_of(&balance), ONE_UNIT.to_string());

    // A time-locked transfer of two entries.
    let unlock = chain.next_slot() + 3;
    let time_lock = signed(&net, &chain.state, CREATOR, None, &|b| {
        b.time_lock_transfer(
            asset,
            &[
                (ones(HOLDER), ONE_UNIT, unlock),
                (ones(HOLDER), ONE_UNIT, unlock),
            ],
        )
        .expect("a time-locked transfer")
    });
    served
        .block(&mut chain, std::slice::from_ref(&time_lock))
        .await;
    let locked_at = chain.state.height();
    let first = hex(EscrowId::time_lock(&time_lock.id(), 0).as_bytes());
    let second = hex(EscrowId::time_lock(&time_lock.id(), 1).as_bytes());
    let answer = served.ok("/lock", json!({ "lock_id": first })).await;
    let lock = &answer["lock"];
    assert_eq!(lock["kind"], "time-lock", "{answer}");
    assert_eq!(lock["state"], "open");
    assert_eq!(lock["amount"], ONE_UNIT.to_string());
    assert_eq!(lock["currency"], currency(asset));
    assert_eq!(lock["sender"], text(&net, CREATOR));
    assert_eq!(lock["recipient"], text(&net, HOLDER));
    assert_eq!(lock["unlock_slot"], unlock);
    assert_eq!(lock["created"]["height"], locked_at);
    assert_eq!(lock["closed"], Value::Null);
    let missing = served
        .ask("/lock", json!({ "lock_id": "ee".repeat(32) }))
        .await;
    assert_eq!(
        (missing.0, missing.1["code"].as_u64()),
        (404, Some(2006)),
        "{}",
        missing.1
    );
    let as_recipient = served
        .ok(
            "/account/locks",
            json!({ "account_identifier": account(&net, HOLDER), "role": "recipient" }),
        )
        .await;
    assert_eq!(as_recipient["total_count"], 2, "{as_recipient}");
    // The entries of one transaction were opened in one block: the order of the lock ids.
    let mut ordered = [first.clone(), second.clone()];
    ordered.sort();
    assert_eq!(as_recipient["locks"][0]["lock_id"], ordered[0]);
    assert_eq!(as_recipient["locks"][1]["lock_id"], ordered[1]);
    let as_sender = served
        .ok(
            "/account/locks",
            json!({ "account_identifier": account(&net, CREATOR), "kind": "htlc" }),
        )
        .await;
    assert_eq!(as_sender["total_count"], 0, "{as_sender}");
    let both = served
        .ok(
            "/account/locks",
            json!({ "account_identifier": account(&net, CREATOR), "kind": "time-lock" }),
        )
        .await;
    assert_eq!(both["total_count"], 2, "{both}");
    let one = served.ok("/asset", json!({ "asset_id": id })).await;
    assert_eq!(one["asset"]["locked"], (2 * ONE_UNIT).to_string(), "{one}");
    // The units in a lock are in neither balance until a claim credits them.
    let balance = served
        .ok(
            "/account/balance",
            json!({ "account_identifier": account(&net, HOLDER), "currencies": [currency(asset)] }),
        )
        .await;
    assert_eq!(balance_of(&balance), (2 * ONE_UNIT).to_string());
    let all = served
        .ok(
            "/account/all-balances",
            json!({ "account_identifier": account(&net, CREATOR) }),
        )
        .await;
    let kinds: Vec<&str> = all["account_balances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["balance_type"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["spendable", "locked_as_sender"], "{all}");
    let operations_of_lock = operations(&served, locked_at, time_lock.id().0).await;
    assert_eq!(of_type(&operations_of_lock, "TIME_LOCK_TRANSFER").len(), 2);

    // An exit with a memo.
    let exit = signed(&net, &chain.state, HOLDER, Some("exit1"), &|b| {
        b.asset_exit(asset, ONE_UNIT / 2).expect("an exit")
    });
    served.block(&mut chain, std::slice::from_ref(&exit)).await;
    let exited_at = chain.state.height();
    let exits = served.ok("/asset/exits", json!({ "asset_id": id })).await;
    assert_eq!(exits["total_count"], 1, "{exits}");
    assert_eq!(exits["migrated_out"], (ONE_UNIT / 2).to_string());
    assert_eq!(exits["exits"][0]["height"], exited_at);
    assert_eq!(exits["exits"][0]["sender"], text(&net, HOLDER));
    assert_eq!(exits["exits"][0]["amount"], (ONE_UNIT / 2).to_string());
    assert_eq!(exits["exits"][0]["memo"]["text"], "exit1");
    assert_eq!(exits["exits"][0]["memo"]["hex"], hex(b"exit1"));
    assert_eq!(
        exits["exits"][0]["transaction_identifier"]["hash"],
        hex(&exit.id().0)
    );
    let one = served.ok("/asset", json!({ "asset_id": id })).await;
    assert_eq!(
        one["asset"]["counters"]["migrated_out"],
        (ONE_UNIT / 2).to_string()
    );
    assert_eq!(
        one["asset"]["supply"],
        (SUPPLY_OF_ASSET - ONE_UNIT / 2).to_string()
    );

    // Two hash-locked locks.
    let (secret_one, secret_two) = ([7_u8; 32], [9_u8; 32]);
    let expiry = chain.state.height() + 500;
    let first_htlc = signed(&net, &chain.state, CREATOR, None, &|b| {
        b.htlc_lock(
            asset,
            ones(FIRST_TAKER),
            ONE_UNIT / 2,
            hash_lock(&secret_one),
            expiry,
        )
        .expect("a lock")
    });
    served
        .block(&mut chain, std::slice::from_ref(&first_htlc))
        .await;
    let second_htlc = signed(&net, &chain.state, CREATOR, None, &|b| {
        b.htlc_lock(
            asset,
            ones(SECOND_TAKER),
            ONE_UNIT / 2,
            hash_lock(&secret_two),
            expiry,
        )
        .expect("a lock")
    });
    served
        .block(&mut chain, std::slice::from_ref(&second_htlc))
        .await;
    let htlc_one = EscrowId::htlc(&first_htlc.id());
    let htlc_two = EscrowId::htlc(&second_htlc.id());
    let answer = served
        .ok("/lock", json!({ "lock_id": hex(htlc_one.as_bytes()) }))
        .await;
    let lock = &answer["lock"];
    assert_eq!(lock["kind"], "htlc", "{answer}");
    assert_eq!(lock["state"], "open");
    assert_eq!(lock["hash_lock"], hex(&hash_lock(&secret_one)));
    assert_eq!(lock["expiry_height"], expiry);
    assert_eq!(lock["safe_claim_until_height"], expiry);
    assert_eq!(lock["expiry_final"], false);
    assert_eq!(lock["secret"], Value::Null);
    let htlcs = served
        .ok(
            "/account/locks",
            json!({ "account_identifier": account(&net, CREATOR), "kind": "htlc", "role": "sender" }),
        )
        .await;
    assert_eq!(htlcs["total_count"], 2, "{htlcs}");
    assert_eq!(htlcs["locks"][0]["lock_id"], hex(htlc_one.as_bytes()));
    assert_eq!(htlcs["locks"][1]["lock_id"], hex(htlc_two.as_bytes()));
    assert!(htlcs["locks"][0].get("claimable_now").is_some(), "{htlcs}");

    // A claim of the first one with its secret, by an account that is not the recipient.
    let claim = signed(&net, &chain.state, ANYONE, None, &|b| {
        b.htlc_claim(asset, htlc_one, secret_one).expect("a claim")
    });
    served.block(&mut chain, std::slice::from_ref(&claim)).await;
    let claimed_at = chain.state.height();
    let answer = served
        .ok("/lock", json!({ "lock_id": hex(htlc_one.as_bytes()) }))
        .await;
    let lock = &answer["lock"];
    assert_eq!(lock["state"], "claimed", "{answer}");
    assert_eq!(lock["closed"]["height"], claimed_at);
    assert_eq!(
        lock["closed"]["transaction_identifier"]["hash"],
        hex(&claim.id().0)
    );
    assert_eq!(lock["secret"], hex(&secret_one));
    let balance = served
        .ok(
            "/account/balance",
            json!({ "account_identifier": account(&net, FIRST_TAKER), "currencies": [currency(asset)] }),
        )
        .await;
    assert_eq!(balance_of(&balance), (ONE_UNIT + ONE_UNIT / 2).to_string());
    assert_eq!(
        held(&net, &chain.state, FIRST_TAKER, asset),
        ONE_UNIT + ONE_UNIT / 2
    );
    // The operations of the claim name the accounts and amounts of the closed lock.
    let claim_operations = operations(&served, claimed_at, claim.id().0).await;
    let credits = of_type(&claim_operations, "HTLC_CLAIM");
    assert_eq!(credits.len(), 1, "{claim_operations:?}");
    assert_eq!(credits[0]["account"]["address"], text(&net, FIRST_TAKER));
    assert_eq!(credits[0]["amount"]["value"], (ONE_UNIT / 2).to_string());
    assert_eq!(credits[0]["metadata"]["lock_id"], hex(htlc_one.as_bytes()));
    let open = served
        .ok(
            "/account/locks",
            json!({ "account_identifier": account(&net, CREATOR), "kind": "htlc" }),
        )
        .await;
    assert_eq!(
        open["total_count"], 1,
        "a closed lock is not listed: {open}"
    );

    // A claim of the first time-lock entry once its slot has come.
    while chain.next_slot() < unlock {
        served.block(&mut chain, &[]).await;
    }
    let entry_claim = signed(&net, &chain.state, HOLDER, None, &|b| {
        b.time_lock_claim(asset, &[EscrowId::time_lock(&time_lock.id(), 0)])
            .expect("a claim")
    });
    served
        .block(&mut chain, std::slice::from_ref(&entry_claim))
        .await;
    let entry_claimed_at = chain.state.height();
    let answer = served.ok("/lock", json!({ "lock_id": first })).await;
    assert_eq!(answer["lock"]["state"], "claimed", "{answer}");
    assert_eq!(answer["lock"]["closed"]["height"], entry_claimed_at);
    assert_eq!(answer["lock"]["unlock_slot"], unlock);
    let answer = served.ok("/lock", json!({ "lock_id": second })).await;
    assert_eq!(answer["lock"]["state"], "open", "{answer}");
    let entry_operations = operations(&served, entry_claimed_at, entry_claim.id().0).await;
    let credits = of_type(&entry_operations, "TIME_LOCK_CLAIM");
    assert_eq!(credits.len(), 1, "{entry_operations:?}");
    assert_eq!(credits[0]["account"]["address"], text(&net, HOLDER));
    assert_eq!(credits[0]["amount"]["value"], ONE_UNIT.to_string());
    // What is still locked: the second entry and the second hash lock.
    let one = served.ok("/asset", json!({ "asset_id": id })).await;
    assert_eq!(
        one["asset"]["locked"],
        (ONE_UNIT + ONE_UNIT / 2).to_string(),
        "{one}"
    );
    let as_recipient = served
        .ok(
            "/account/locks",
            json!({ "account_identifier": account(&net, HOLDER), "role": "recipient" }),
        )
        .await;
    assert_eq!(as_recipient["total_count"], 1, "{as_recipient}");
    assert_eq!(as_recipient["locks"][0]["lock_id"], second);
    // The state the test holds beside the node says the same of every holder.
    for who in [CREATOR, HOLDER, FIRST_TAKER, POOLED] {
        let balance = served
            .ok(
                "/account/balance",
                json!({ "account_identifier": account(&net, who), "currencies": [currency(asset)] }),
            )
            .await;
        assert_eq!(
            balance_of(&balance),
            held(&net, &chain.state, who, asset).to_string(),
            "holder {who}: {balance}"
        );
    }

    // A time-locked transfer in the pool, until its unlock slot passes under the tip.
    let unlock = chain.next_slot() + 4;
    let pooled = signed(&net, &chain.state, POOLED, None, &|b| {
        b.time_lock_transfer(asset, &[(ones(HOLDER), ONE_UNIT, unlock)])
            .expect("a time-locked transfer")
    });
    let batch = served
        .handle
        .post_transactions(vec![Entry {
            bytes: pooled.bytes().to_vec(),
        }])
        .await
        .expect("a batch");
    assert_eq!(batch.accepted.len(), 1, "{:?}", batch.refused);
    let held_id = hex(&pooled.id().0);
    let answer = served
        .ok(
            "/mempool/transaction",
            json!({ "transaction_identifier": { "hash": held_id } }),
        )
        .await;
    assert_eq!(
        answer["transaction"]["transaction_identifier"]["hash"],
        held_id
    );
    while chain.next_slot() + 1 < unlock {
        served.block(&mut chain, &[]).await;
        let (status, _) = served
            .ask(
                "/mempool/transaction",
                json!({ "transaction_identifier": { "hash": held_id } }),
            )
            .await;
        assert_eq!(
            status, 200,
            "the transaction stays while its unlock slot is ahead"
        );
    }
    served.block(&mut chain, &[]).await;
    served.block(&mut chain, &[]).await;
    let (status, body) = served
        .ask(
            "/mempool/transaction",
            json!({ "transaction_identifier": { "hash": held_id } }),
        )
        .await;
    assert_eq!((status, body["code"].as_u64()), (404, Some(2001)), "{body}");
    assert_eq!(body["details"]["dropped"], "unlock_not_in_future", "{body}");
    let (status, body) = served
        .ask(
            "/mempool/transaction",
            json!({ "transaction_identifier": { "hash": hex(&[0x77; 32]) } }),
        )
        .await;
    assert_eq!((status, body["code"].as_u64()), (404, Some(2001)), "{body}");
    assert!(body["details"].get("dropped").is_none(), "{body}");
    let pool = served.ok("/mempool", json!({})).await;
    assert_eq!(pool["transaction_identifiers"], json!([]), "{pool}");
    served.stop();
}

/// The page `/asset/list` is cut from, as the node's view reads it: `None` when the view has no
/// paged read.
async fn page_of(
    served: &Served,
    creator: Option<heartwood_primitives::Address>,
    symbol: Option<&str>,
    offset: usize,
    limit: usize,
) -> Option<AssetPage> {
    let query = AssetQuery {
        creator,
        symbol: symbol.map(str::to_owned),
        holder: None,
        pending: None,
        offset,
        limit,
    };
    served
        .context
        .state
        .asset_page(query)
        .await
        .expect("the page reads")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_node_cuts_the_asset_list_in_the_store_in_the_order_of_the_asset_id() {
    let net = net();
    let act = activation(&net);
    let mut chain = Lifted::new(&net);
    let served = Served::start(&net, "ac-asset-page");
    while chain.state.height() < act {
        served.block(&mut chain, &[]).await;
    }
    // Four assets of two creators, two with one symbol, created one to a block. The asset ids are
    // not chosen: when the four come out in the order of their ids, which no page could tell from
    // the creation order, more assets (of fresh symbols) are created until they do not.
    let mut made: Vec<(AssetId, usize, &str)> = Vec::new();
    for (who, name, symbol) in [
        (CREATOR, "Alpha", "AAA"),
        (HOLDER, "Bravo", "BBB"),
        (CREATOR, "Charlie", "CCC"),
        (HOLDER, "Delta", "AAA"),
        (CREATOR, "Echo", "EEE"),
        (HOLDER, "Foxtrot", "FFF"),
        (CREATOR, "Golf", "GGG"),
        (HOLDER, "Hotel", "HHH"),
        (CREATOR, "India", "III"),
        (HOLDER, "Juliet", "JJJ"),
        (CREATOR, "Kilo", "KKK"),
        (HOLDER, "Lima", "LLL"),
    ] {
        if made.len() >= 4 && made.windows(2).any(|pair| pair[0].0 > pair[1].0) {
            break;
        }
        let creation = signed(&net, &chain.state, who, None, &|b| {
            b.asset_create(name, symbol, 6, ONE_UNIT, None, &[])
                .expect("a creation")
        });
        served
            .block(&mut chain, std::slice::from_ref(&creation))
            .await;
        let id = *chain
            .state
            .ledger()
            .assets()
            .expect("the asset layer exists")
            .iter()
            .map(|(id, _)| id)
            .find(|id| made.iter().all(|(known, _, _)| known != *id))
            .expect("the new asset");
        made.push((id, who, symbol));
    }
    let creators = |who: usize| net.others[who].address;
    let mut model: Vec<(AssetId, Option<usize>, &str)> = made
        .iter()
        .map(|(id, who, symbol)| (*id, Some(*who), *symbol))
        .collect();
    model.push((AssetId::ROOT, None, "ROOT"));
    model.sort_by_key(|(id, _, _)| *id);
    let created: Vec<AssetId> = made.iter().map(|(id, _, _)| *id).collect();
    let by_id: Vec<AssetId> = model.iter().map(|(id, _, _)| *id).collect();
    assert_eq!(by_id[0], AssetId::ROOT);
    assert_ne!(
        created,
        by_id[1..],
        "the creation order is not the order of the asset id"
    );
    let queries: [(Option<usize>, Option<&str>, usize, usize); 10] = [
        (None, None, 0, 100),
        (None, None, 0, 1),
        (None, None, 1, 2),
        (None, None, 4, 10),
        (None, None, 5, 10),
        (Some(CREATOR), None, 0, 100),
        (Some(HOLDER), None, 1, 1),
        (None, Some("AAA"), 0, 100),
        (None, Some("ROOT"), 0, 100),
        (Some(CREATOR), Some("AAA"), 0, 100),
    ];
    for (creator, symbol, offset, limit) in queries {
        let passes: Vec<AssetId> = model
            .iter()
            .filter(|(_, who, name)| {
                creator.is_none_or(|wanted| *who == Some(wanted))
                    && symbol.is_none_or(|wanted| *name == wanted)
            })
            .map(|(id, _, _)| *id)
            .collect();
        let page = page_of(&served, creator.map(creators), symbol, offset, limit)
            .await
            .expect("the node's view has a paged read");
        let expected: Vec<AssetId> = passes.iter().copied().skip(offset).take(limit).collect();
        assert_eq!(
            (page.assets, page.total),
            (expected, passes.len()),
            "{creator:?} {symbol:?} {offset} {limit}"
        );
    }
    // The route answers the same through the page.
    let list = served
        .ok("/asset/list", json!({ "offset": 1, "limit": 2 }))
        .await;
    assert_eq!(list["total_count"], made.len() + 1, "{list}");
    let ids: Vec<&str> = list["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|asset| asset["currency"]["metadata"]["asset_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [hex(by_id[1].as_bytes()), hex(by_id[2].as_bytes())],
        "{list}"
    );
    check_authority_pages(&net, &served, &mut chain, [made[0], made[1]]).await;
    served.stop();
}

/// The proposed account neither issued nor received any units of these assets.
async fn check_authority_pages(
    net: &Net,
    served: &Served,
    chain: &mut Lifted<'_>,
    mut pair: [(AssetId, usize, &str); 2],
) {
    let account = text(net, ANYONE);
    pair.sort_by_key(|entry| entry.0);
    for (id, issuer, _) in pair {
        let proposal = signed(net, &chain.state, issuer, None, &|b| {
            b.authority_propose(id, net.others[ANYONE].address).unwrap()
        });
        served.block(chain, &[proposal]).await;
        assert_eq!(held(net, &chain.state, ANYONE, id), 0);
    }
    for (offset, (id, issuer, _)) in pair.iter().enumerate() {
        let request = json!({"pending": account, "offset": offset, "limit": 1});
        let page = served.ok("/asset/list", request).await;
        assert_eq!(page["total_count"], 2);
        assert_eq!(page["next_offset"].as_u64(), (offset == 0).then_some(1));
        assert_eq!(page["assets"].as_array().unwrap().len(), 1);
        let row = &page["assets"][0];
        assert_eq!(row["currency"]["metadata"]["asset_id"], hex(id.as_bytes()));
        assert_eq!(row["created"]["creator"], text(net, *issuer));
        assert_eq!(row["authorities"]["asset"]["pending"], account);
        assert_eq!(row["authorities"]["asset"]["holder"], text(net, *issuer));
    }
    for field in ["creator", "holder"] {
        let page = served.ok("/asset/list", json!({field: account})).await;
        assert_eq!(page["total_count"], 0);
    }
    let (accepted, issuer, symbol) = pair[0];
    let accept = signed(net, &chain.state, ANYONE, None, &|b| {
        b.authority_accept(accepted).unwrap()
    });
    served.block(chain, &[accept]).await;
    assert_eq!(held(net, &chain.state, ANYONE, accepted), 0);
    for (request, id) in [
        (json!({"holder":account}), accepted),
        (json!({"pending":account}), pair[1].0),
        (
            json!({"holder":account,"symbol":symbol,"creator":text(net,issuer)}),
            accepted,
        ),
    ] {
        let page = served.ok("/asset/list", request).await;
        assert_eq!(page["total_count"], 1);
        assert_eq!(
            page["assets"][0]["currency"]["metadata"]["asset_id"],
            hex(id.as_bytes())
        );
    }
    let old = served
        .ok("/asset/list", json!({"holder":text(net,issuer)}))
        .await;
    assert!(
        old["assets"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["currency"]["metadata"]["asset_id"] != hex(accepted.as_bytes()))
    );
    let cancel = signed(net, &chain.state, pair[1].1, None, &|b| {
        b.authority_cancel(pair[1].0).unwrap()
    });
    served.block(chain, &[cancel]).await;
    let pending = served.ok("/asset/list", json!({"pending":account})).await;
    assert_eq!(pending["total_count"], 0);
    // The current holder keeps the authority until the next account accepts.
    let next = text(net, FIRST_TAKER);
    let transfer = signed(net, &chain.state, ANYONE, None, &|b| {
        b.authority_propose(accepted, net.others[FIRST_TAKER].address)
            .unwrap()
    });
    served.block(chain, &[transfer]).await;
    let offered = served
        .ok("/asset/list", json!({"holder":account, "pending":next}))
        .await;
    assert_eq!(offered["total_count"], 1);
    let take = signed(net, &chain.state, FIRST_TAKER, None, &|b| {
        b.authority_accept(accepted).unwrap()
    });
    served.block(chain, &[take]).await;
    for (request, count) in [
        (json!({"holder":account}), 0),
        (json!({"pending":next}), 0),
        (json!({"holder":next}), 1),
    ] {
        let page = served.ok("/asset/list", request).await;
        assert_eq!(page["total_count"], count);
    }
    assert_eq!(held(net, &chain.state, FIRST_TAKER, accepted), 0);
    let renounce = signed(net, &chain.state, FIRST_TAKER, None, &|b| {
        b.authority_renounce(accepted).unwrap()
    });
    served.block(chain, &[renounce]).await;
    let managed = served.ok("/asset/list", json!({"holder": next})).await;
    assert_eq!(managed["total_count"], 0);
    let issued = served
        .ok(
            "/asset/list",
            json!({"creator":text(net, issuer), "symbol":symbol}),
        )
        .await;
    assert_eq!(issued["total_count"], 1);
    assert_eq!(issued["assets"][0]["authorities"]["asset"], "renounced");
}
