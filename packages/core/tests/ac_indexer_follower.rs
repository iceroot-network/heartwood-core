//! The indexer's follower over a served chain that holds real asset operations (`indexer.md` 2.19
//! to 2.22 and 3): the blocks are forged by the production builders over transactions the
//! production builders sign, applied by a node's state through the processor, and each block is
//! given to the indexer's observer with the state it left and its bytes, as the node's commit
//! hook gives them. What the index then answers on `/asset/holders`, `/asset/transactions` and
//! `/lock/list` is compared with the state the node holds. The chain has four seats and enforces
//! finality; a later entry puts the asset layer, the time locks and the hash locks in force, and
//! past it the chain holds a creation with a distribution, a transfer, a time-locked transfer of
//! two entries, an exit with a memo, two hash-locked locks, a claim of one of them with its
//! secret and a claim of one time-lock entry. Nothing is altered after it is built.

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

use std::path::PathBuf;
use std::sync::Arc;

use common::{LATE, Net};
use heartwood_blockchain::{ChainRules, CommitObserver};
use heartwood_crypto::Network;
use heartwood_crypto::assets::{EscrowId, hash_lock};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction, UnsignedTransaction};
use heartwood_indexer::reader::Reader;
use heartwood_indexer::routes::{Context, Request, respond};
use heartwood_indexer::{ChainPin, Health, IndexerObserver, Ingest};
use heartwood_primitives::{Amount, Hrp};
use heartwood_state::State;
use heartwood_transactions::handlers::transaction::fee_floor;
use heartwood_transactions::pool_query::tx_rules;
use lifted::{Lifted, milestones_enforced_released_with};
use serde_json::{Value, json};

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

/// A scratch directory removed at the end of the test.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// An index of its own following the chain of `net`, with the indexer's routes over it, and the
/// node's state that applies the blocks the follower is given.
struct Following {
    _scratch: Scratch,
    observer: IndexerObserver,
    health: Health,
    context: Context,
    node: State,
}

impl Following {
    fn new(net: &Net) -> Following {
        let dir =
            std::env::temp_dir().join(format!("heartwood-ac-follower-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a directory");
        let file = dir.join("index.sqlite");
        let chain = &net.chain_scope.chain;
        let pin = ChainPin {
            chain_id: chain.chain_id,
            genesis_hash: net.pinned.genesis_hash,
            ceremony_id: net.pinned.ceremony_id,
        };
        let index = heartwood_indexer::follower::open(&file, &pin).expect("an index");
        let health = Health::new();
        let milestones = Arc::new(net.milestones.clone());
        let mut observer = IndexerObserver::new(
            index,
            Ingest::new(Arc::clone(&milestones)),
            net.genesis.bytes.clone(),
            health.clone(),
        );
        observer.restarted(&net.genesis_state());
        let network = Network::load(
            &json!({
                "name": "iceroot-devnet", "chainId": chain.chain_id, "hrp": "tice",
                "genesisHash": hex(&net.pinned.genesis_hash), "epoch": "2026-01-01T00:00:00Z",
            })
            .to_string(),
        )
        .expect("the network");
        let context = Context {
            network: Arc::new(network),
            milestones,
            software_version: "0.1.0".into(),
            reader: Reader::open(&file, 2).expect("a reader"),
            wake: None,
        };
        Following {
            _scratch: Scratch(dir),
            observer,
            health,
            context,
            node: net.genesis_state(),
        }
    }

    /// Give the follower the block the builder forged over `txs` in the next slot: the node's
    /// state applies the bytes, the observer reads the state it left.
    fn block(&mut self, net: &Net, chain: &mut Lifted<'_>, txs: &[Transaction<Operation>]) {
        let slot = chain.next_slot();
        let bytes = chain.accept(slot, txs);
        let processed = net
            .process(&mut self.node, bytes.clone(), LATE)
            .unwrap_or_else(|error| panic!("the node takes the block of slot {slot}: {error}"));
        self.observer
            .applied(&self.node, &bytes, &processed.applied);
        assert_eq!(self.health.failure(), None, "the indexer stopped");
        assert_eq!(self.node.height(), chain.state.height());
    }

    fn ask(&self, path: &str, extra: &Value) -> Value {
        let mut body = json!({
            "network_identifier": { "blockchain": "iceroot", "network": "iceroot-devnet" }
        });
        body.as_object_mut()
            .expect("an object")
            .extend(extra.as_object().expect("an object").clone());
        let bytes = serde_json::to_vec(&body).expect("a body");
        let reply = respond(
            &self.context,
            Request {
                path,
                method: "POST",
                content_type: Some("application/json"),
                body: &bytes,
            },
        );
        assert_eq!(reply.status, 200, "{path} {body}: {}", reply.body);
        reply.body
    }
}

fn text(net: &Net, who: usize) -> String {
    net.others[who].address.to_text(Hrp::Tice)
}

/// The type names of the transactions `/asset/transactions` lists, newest first, with their heights.
fn history(answer: &Value) -> Vec<(u64, String)> {
    answer["transactions"]
        .as_array()
        .unwrap_or_else(|| panic!("transactions in {answer}"))
        .iter()
        .map(|each| {
            (
                each["block_identifier"]["index"].as_u64().unwrap(),
                each["type_name"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[test]
fn the_follower_reads_a_served_chain_with_real_asset_operations() {
    let net = net();
    let act = activation(&net);
    let mut chain = Lifted::new(&net);
    let mut follower = Following::new(&net);
    let ones = |who: usize| net.others[who].address;

    // Up to the block that puts the layer in force, then the creation with a distribution.
    follower.block(&net, &mut chain, &[]);
    while chain.state.height() < act {
        follower.block(&net, &mut chain, &[]);
    }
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
    follower.block(&net, &mut chain, std::slice::from_ref(&creation));
    let created_at = u64::from(chain.state.height());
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

    let transfer = signed(&net, &chain.state, CREATOR, None, &|b| {
        b.transfer_asset(asset, &[(ones(FIRST_TAKER), Amount::new(ONE_UNIT))])
            .expect("a transfer of the asset")
    });
    follower.block(&net, &mut chain, &[transfer]);
    let transferred_at = u64::from(chain.state.height());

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
    follower.block(&net, &mut chain, std::slice::from_ref(&time_lock));
    let locked_at = u64::from(chain.state.height());

    let exit = signed(&net, &chain.state, HOLDER, Some("exit1"), &|b| {
        b.asset_exit(asset, ONE_UNIT / 2).expect("an exit")
    });
    follower.block(&net, &mut chain, std::slice::from_ref(&exit));
    let exited_at = u64::from(chain.state.height());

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
    follower.block(&net, &mut chain, std::slice::from_ref(&first_htlc));
    let first_htlc_at = u64::from(chain.state.height());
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
    follower.block(&net, &mut chain, std::slice::from_ref(&second_htlc));
    let second_htlc_at = u64::from(chain.state.height());
    let htlc_one = EscrowId::htlc(&first_htlc.id());
    let htlc_two = EscrowId::htlc(&second_htlc.id());

    let claim = signed(&net, &chain.state, ANYONE, None, &|b| {
        b.htlc_claim(asset, htlc_one, secret_one).expect("a claim")
    });
    follower.block(&net, &mut chain, std::slice::from_ref(&claim));
    let claimed_at = u64::from(chain.state.height());

    while chain.next_slot() < unlock {
        follower.block(&net, &mut chain, &[]);
    }
    let entry_claim = signed(&net, &chain.state, HOLDER, None, &|b| {
        b.time_lock_claim(asset, &[EscrowId::time_lock(&time_lock.id(), 0)])
            .expect("a claim")
    });
    follower.block(&net, &mut chain, std::slice::from_ref(&entry_claim));
    let entry_claimed_at = u64::from(chain.state.height());

    // The index followed the node's chain block for block.
    let tip = follower.ask("/network/status", &json!({}));
    assert_eq!(
        tip["current_block_identifier"]["index"],
        chain.state.height(),
        "{tip}"
    );

    // The holders: the balances the node's state holds (locked units belong to no holder).
    let holders = follower.ask("/asset/holders", &json!({ "asset_id": id }));
    let mut seen: Vec<(String, String)> = holders["holders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|each| {
            (
                each["address"].as_str().unwrap().to_owned(),
                each["balance"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let mut expected: Vec<(String, String)> = (0..net.others.len())
        .filter_map(|who| {
            let units = chain
                .state
                .ledger()
                .account(&net.others[who].address)
                .map_or(0, |account| account.balance(asset).units());
            (units > 0).then(|| (text(&net, who), units.to_string()))
        })
        .collect();
    seen.sort();
    expected.sort();
    assert_eq!(seen, expected, "{holders}");
    assert_eq!(holders["total_count"], expected.len(), "{holders}");
    // At the block of the transfer the holders are the creator, the two of the list and the taker.
    let then = follower.ask(
        "/asset/holders",
        &json!({ "asset_id": id, "block_identifier": { "index": transferred_at } }),
    );
    let mut at: Vec<(String, String)> = then["holders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|each| {
            (
                each["address"].as_str().unwrap().to_owned(),
                each["balance"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    at.sort();
    let mut before = vec![
        (text(&net, CREATOR), (5 * ONE_UNIT).to_string()),
        (text(&net, HOLDER), (2 * ONE_UNIT).to_string()),
        (text(&net, POOLED), (2 * ONE_UNIT).to_string()),
        (text(&net, FIRST_TAKER), ONE_UNIT.to_string()),
    ];
    before.sort();
    assert_eq!(at, before, "{then}");

    // The history of the asset, newest first: what names or moves it.
    let answer = follower.ask("/asset/transactions", &json!({ "asset_id": id }));
    let names = history(&answer);
    let want: Vec<(u64, String)> = [
        (entry_claimed_at, "TIME_LOCK_CLAIM"),
        (claimed_at, "HTLC_CLAIM"),
        (second_htlc_at, "HTLC_LOCK"),
        (first_htlc_at, "HTLC_LOCK"),
        (exited_at, "ASSET_EXIT"),
        (locked_at, "TIME_LOCK_TRANSFER"),
        (transferred_at, "TRANSFER"),
        (created_at, "ASSET_CREATE"),
    ]
    .map(|(height, name)| (height, name.to_owned()))
    .to_vec();
    assert_eq!(names, want, "{answer}");
    assert_eq!(answer["transactions"][0]["sender"], text(&net, HOLDER));

    // The locks: four of them, the claimed ones closed at the claim's height, the secret revealed.
    let answer = follower.ask("/lock/list", &json!({}));
    assert_eq!(answer["total_count"], 4, "{answer}");
    let by_id = |lock: &str| -> Value {
        answer["locks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|each| each["lock_id"] == lock)
            .cloned()
            .unwrap_or_else(|| panic!("the lock {lock} in {answer}"))
    };
    let htlc = by_id(&hex(htlc_one.as_bytes()));
    assert_eq!(htlc["state"], "claimed");
    assert_eq!(htlc["kind"], "htlc");
    assert_eq!(htlc["secret"], hex(&secret_one));
    assert_eq!(htlc["closed"]["height"], claimed_at);
    assert_eq!(htlc["created"]["height"], first_htlc_at);
    assert_eq!(htlc["sender"], text(&net, CREATOR));
    assert_eq!(htlc["recipient"], text(&net, FIRST_TAKER));
    let open = by_id(&hex(htlc_two.as_bytes()));
    assert_eq!(open["state"], "open");
    assert_eq!(open["secret"], Value::Null);
    let entry_one = by_id(&hex(EscrowId::time_lock(&time_lock.id(), 0).as_bytes()));
    assert_eq!(entry_one["state"], "claimed");
    assert_eq!(entry_one["kind"], "time-lock");
    assert_eq!(entry_one["closed"]["height"], entry_claimed_at);
    assert_eq!(entry_one["unlock_slot"], unlock);
    let entry_two = by_id(&hex(EscrowId::time_lock(&time_lock.id(), 1).as_bytes()));
    assert_eq!(entry_two["state"], "open");
    assert_eq!(entry_two["created"]["height"], locked_at);
    let open_locks = follower.ask("/lock/list", &json!({ "state": "open" }));
    assert_eq!(open_locks["total_count"], 2, "{open_locks}");
}
