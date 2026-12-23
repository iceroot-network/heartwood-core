//! Transactions between two relays over loopback: one relay's API takes a transaction, the other
//! relay's pool gets it (announced by the first, or pulled by the second), the first relay's
//! forger puts it in a block and the second relay applies the block. No devnet, no long run.
//!
//! Every transaction is made by the production builder from the public seed fixture's accounts and
//! judged by the pool as any other; the one that is refused is a well-formed transaction whose fee
//! is below the floor.

use std::net::Ipv4Addr;
use std::time::Duration;

use heartwood_crypto::genesis::devnet::address_of_seed;
use heartwood_crypto::transactions::MemberKey;
use heartwood_crypto::transactions::builders::Builder;
use heartwood_database::ChainRead;
use heartwood_pool::Entry;
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling};
use heartwood_primitives::{
    Amount, AnySecretKey, ChainIdentity, Hrp, SigningContext, SigningScope,
};
use heartwood_state::ApplyContext;
use heartwood_transactions::handlers::transaction::fee_floor;
use heartwood_transactions::pool_query::tx_rules;
use zeroize::Zeroizing;

use super::{
    Shape, Tree, api_on_loopback, api_post, attach, core_profile, forger, free_port,
    genesis_shaped, iso, network_identifier, now_seconds, prepare, reach, tree_shaped, until,
};
use crate::app::relay::{Extras, Serving};
use crate::commands::relay::RelayRun;
use crate::config::RelayConfig;
use heartwood_cli::Role;

/// A transfer of 1,000 base units from the fixture's plain account `from` to account `to`, its
/// first transaction (nonce 1), for the block at `height`: the fee is the floor, or `fee` when
/// one is given.
fn transfer(tree: &Tree, from: usize, to: usize, height: u32, fee: Option<u128>) -> Vec<u8> {
    let genesis = &tree.genesis;
    let seeds = &genesis.seeds.accounts;
    let secret = AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(seeds[from].seed)));
    let (sender, recipient) = (
        address_of_seed(&seeds[from].seed),
        address_of_seed(&seeds[to].seed),
    );
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id: genesis.network.chain_id,
            genesis_hash: genesis.network.genesis_hash.expect("a genesis hash"),
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    };
    let params = genesis.milestones.at(height);
    let rules = tx_rules(params);
    let policy = CrossCheckPolicy {
        transactions: Sampling { every: 0 },
        consensus_objects: AfterAccept,
    };
    let ctx = ApplyContext {
        height,
        params,
        scope: &scope,
        policy: &policy,
        slot: 0,
        finalized_height: None,
    };
    let outputs = [(recipient, Amount::new(1_000))];
    let build = |fee: u128| {
        let builder = Builder::new(sender, 1, Amount::new(fee), &scope, &rules);
        let unsigned = builder.transfer(&outputs).expect("a transfer");
        let key = MemberKey {
            member: 0,
            secret: &secret,
        };
        builder.sign(&unsigned, &[key]).expect("a signed transfer")
    };
    if let Some(fee) = fee {
        return build(fee).bytes().to_vec();
    }
    let mut fee = 0;
    for _ in 0..4 {
        let transaction = build(fee);
        let floor = fee_floor(&ctx, &transaction).expect("a fee floor");
        if fee >= floor {
            return transaction.bytes().to_vec();
        }
        fee = floor;
    }
    panic!("the fee did not settle");
}

fn id_of(bytes: &[u8]) -> [u8; 32] {
    heartwood_crypto::transactions::Transaction::<heartwood_crypto::transactions::types::Operation>::decode(
        bytes,
        &heartwood_crypto::transactions::TxRules::default(),
    )
    .expect("a transaction")
    .id()
    .0
}

/// [`serving_at`](super::serving_at) with `extras`, and the node API served on loopback when
/// `api` is set.
async fn serving_with(
    config: &RelayConfig,
    ip: Ipv4Addr,
    port: u16,
    api: bool,
    extras: Extras,
) -> (Serving, Option<forger::Plan>) {
    let run = RelayRun::default();
    let mut prepared = prepare(config, &run).expect("a relay in order");
    if api {
        prepared.api = Some(api_on_loopback());
    }
    prepared.p2p.host = ip.into();
    prepared.p2p.port = port;
    prepared.p2p.addressing = heartwood_p2p::devnet::Addressing::Alias { address: ip.into() };
    prepared.p2p.remote_access = vec!["127.0.0.1".to_owned()];
    let plan = forger::plan(Role::Core, config, &run);
    if let Some(plan) = &plan {
        plan.prepare_relay(&mut prepared.p2p);
    }
    let serving = Serving::start_with(config, prepared, 0, extras)
        .await
        .expect("a relay that serves");
    (serving, plan)
}

/// Relay A (core role, node API, forger) and relay B following it, both on loopback; B reports
/// synced and A's forger rests, so nothing is forged while transactions travel. B's follower
/// asks the peers for transactions every `tx_poll` when that is given.
struct Pair {
    tree_a: Tree,
    /// Kept so that B's directory is not removed while B runs.
    _tree_b: Tree,
    config_a: RelayConfig,
    config_b: RelayConfig,
    a: Serving,
    b: Serving,
    address: std::net::SocketAddr,
    network: serde_json::Value,
    /// The tip of A when the forger rested.
    tip: u32,
}

async fn pair(name: &str, ips: (u8, u8), tx_poll: Option<Duration>) -> Pair {
    let epoch = iso(now_seconds() - 1);
    let shape = Shape {
        block_time: Some(8),
        ..Shape::default()
    };
    let (tree_a, _) = tree_shaped(&format!("{name}-a"), &epoch, &shape);
    let (a_ip, b_ip) = (
        Ipv4Addr::new(127, 0, 0, ips.0),
        Ipv4Addr::new(127, 0, 0, ips.1),
    );
    let (a_port, b_port) = (free_port(a_ip), free_port(b_ip));
    let config_a = core_profile(&tree_a);
    let (a, plan) = serving_with(&config_a, a_ip, a_port, true, Extras::default()).await;
    let address = a.api_addr().expect("A serves its API");
    let network = network_identifier(&config_a);
    let forging = attach(plan, &a).await;
    reach(&a, 3).await;

    // B follows A and reports synced.
    let tree_b = Tree::of(&format!("{name}-b"), genesis_shaped(1, &epoch, &shape));
    heartwood_cli::node_key::generate(&tree_b.config(), false).unwrap();
    tree_b.peers(&[serde_json::json!({
        "ip": a_ip.to_string(), "port": a_port, "nodeId": a.relay.transport.node_id.to_hex(),
    })]);
    let config_b = tree_b.load();
    let extras = Extras {
        tx_poll,
        ..Extras::default()
    };
    let (b, _) = serving_with(&config_b, b_ip, b_port, false, extras).await;
    reach(&b, 3).await;
    until("B to report synced", 30, || b.view.published().synced).await;

    // A's forger rests, so nothing is forged while the transactions travel.
    forging.stop().await;
    settle(&a).await;
    let tip = a.handle.committed().tip.height;
    Pair {
        tree_a,
        _tree_b: tree_b,
        config_a,
        config_b,
        a,
        b,
        address,
        network,
        tip,
    }
}

/// Whether the pool of `relay` holds the transaction `id`.
async fn held(relay: &Serving, id: [u8; 32]) -> bool {
    relay
        .handle
        .pool_transaction(id)
        .await
        .expect("a pool read")
        .is_some()
}

/// The height of the block that holds the transaction `id` in the store of the relay `config`
/// describes.
fn confirmed_at(config: &RelayConfig, id: &[u8; 32]) -> Option<u32> {
    let settings = heartwood_database::Settings::in_data_dir(&config.paths.data);
    let mut reader = heartwood_database::Reader::open(&settings).expect("a reader");
    let snapshot = reader.snapshot().expect("a snapshot");
    ChainRead::transaction(&snapshot, id)
        .expect("a read")
        .map(|row| row.block_height)
}

/// Wait until the node holds no block and runs no job.
async fn settle(relay: &Serving) {
    let mut queue = relay.handle.queue_status();
    tokio::time::timeout(
        Duration::from_secs(30),
        queue.wait_for(|status| status.queued == 0 && !status.running),
    )
    .await
    .expect("the queue to be idle")
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transaction_posted_to_one_relays_api_reaches_the_other_relays_pool_and_is_forged_and_applied()
 {
    let Pair {
        tree_a,
        _tree_b,
        config_a,
        config_b,
        a,
        b,
        address,
        network,
        tip,
    } = pair("tx", (13, 14), None).await;
    let next = tip + 1;

    // One goes to A's API, one is offered straight to A's pool (no announcement, no API), and one
    // is refused by A's pool for a fee below the floor: it is a well-formed transaction.
    let by_api = transfer(&tree_a, 0, 1, next, None);
    let by_pool = transfer(&tree_a, 1, 2, next, None);
    let refused = transfer(&tree_a, 2, 0, next, Some(0));
    let (status, answer) = api_post(
        address,
        "/api/transaction/submit",
        &serde_json::json!({
            "network_identifier": network,
            "transactions": [{ "signed_transaction": hex::encode(&by_api) }],
        }),
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(
        answer["accepted"].as_array().map(Vec::len),
        Some(1),
        "{answer}"
    );
    let posted = a
        .handle
        .post_transactions(vec![Entry {
            bytes: by_pool.clone(),
        }])
        .await
        .expect("a post to the pool");
    assert_eq!(posted.accepted.len(), 1);
    let (status, answer) = api_post(
        address,
        "/api/transaction/submit",
        &serde_json::json!({
            "network_identifier": network,
            "transactions": [{ "signed_transaction": hex::encode(&refused) }],
        }),
    )
    .await;
    assert_eq!(status, 422, "a refusal is answered: {answer}");
    assert_eq!(
        answer["accepted"].as_array().map(Vec::len),
        Some(0),
        "{answer}"
    );
    assert_eq!(
        answer["invalid"].as_array().map(Vec::len),
        Some(1),
        "{answer}"
    );

    // Only the API's transaction was announced; the refused one and the pool's own were not.
    let (api_id, pool_id, refused_id) = (id_of(&by_api), id_of(&by_pool), id_of(&refused));
    assert_eq!(a.relay.services.announce.ids(), [api_id]);

    // B's pool gets the API's transaction announced and the other pulled; never the refused one.
    let announced = &a.relay.services.announce;
    until("A to offer its transaction to B", 20, || {
        announced.offered() >= 1
    })
    .await;
    for _ in 0..300 {
        if held(&b, api_id).await && held(&b, pool_id).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        held(&b, api_id).await,
        "the announced transaction is in B's pool"
    );
    assert!(
        held(&b, pool_id).await,
        "the pulled transaction is in B's pool"
    );
    assert!(
        !held(&b, refused_id).await,
        "the refused transaction reached no pool"
    );
    assert!(!held(&a, refused_id).await);
    assert_eq!(
        announced.offered(),
        1,
        "one transaction, one peer, one offer"
    );

    // A's forger forges both, and B applies the block: the transactions are confirmed in B's
    // store at the same height as in A's, and B's pool lets go of them.
    let plan = forger::plan(Role::Core, &config_a, &RelayRun::default());
    let forging = attach(plan, &a).await;
    until("both transactions in A's chain", 90, || {
        [api_id, pool_id]
            .iter()
            .all(|id| confirmed_at(&config_a, id).is_some())
    })
    .await;
    // The height comes from A's store, as the wait above does: A publishes its tip a moment after
    // the block is in the store, so that tip can still be the one before.
    let top = [api_id, pool_id]
        .iter()
        .filter_map(|id| confirmed_at(&config_a, id))
        .max()
        .expect("both are in A's chain");
    reach(&b, top).await;
    for id in [api_id, pool_id] {
        let (in_a, in_b) = (confirmed_at(&config_a, &id), confirmed_at(&config_b, &id));
        assert!(in_a.is_some_and(|height| height > tip), "forged by A");
        assert_eq!(in_a, in_b, "applied by B at the same height");
        assert!(
            !held(&b, id).await,
            "B's pool let go of a confirmed transaction"
        );
    }

    // The confirmed transaction has left A's announcement queue.
    until("A's announcement queue to let go", 10, || {
        announced.ids().is_empty()
    })
    .await;

    forging.stop().await;
    b.stop(Ok(())).await.expect("a clean stop");
    a.stop(Ok(())).await.expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_announcement_alone_delivers_a_transaction_to_the_other_relays_pool() {
    // B's follower asks the peers for transactions once an hour: no transaction can reach B's
    // pool by its poll in this test.
    let Pair {
        tree_a,
        _tree_b,
        a,
        b,
        address,
        network,
        tip,
        ..
    } = pair("tx-ann", (15, 16), Some(Duration::from_secs(3_600))).await;
    let next = tip + 1;
    let by_api = transfer(&tree_a, 0, 1, next, None);
    let by_pool = transfer(&tree_a, 1, 2, next, None);
    let posted = a
        .handle
        .post_transactions(vec![Entry {
            bytes: by_pool.clone(),
        }])
        .await
        .expect("a post to the pool");
    assert_eq!(posted.accepted.len(), 1);
    let (status, answer) = api_post(
        address,
        "/api/transaction/submit",
        &serde_json::json!({
            "network_identifier": network,
            "transactions": [{ "signed_transaction": hex::encode(&by_api) }],
        }),
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    let (api_id, pool_id) = (id_of(&by_api), id_of(&by_pool));
    for _ in 0..300 {
        if held(&b, api_id).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        held(&b, api_id).await,
        "the announced transaction is in B's pool without a poll"
    );
    assert!(
        !held(&b, pool_id).await,
        "the transaction that was not announced is not there: B asks for none"
    );
    assert_eq!(a.relay.services.announce.offered(), 1);
    b.stop(Ok(())).await.expect("a clean stop");
    a.stop(Ok(())).await.expect("a clean stop");
}
