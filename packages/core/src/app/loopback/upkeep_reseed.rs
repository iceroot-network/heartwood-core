//! The idle follower's upkeep re-seed over two relays on loopback: a seed that a relay holds is
//! never absent from its peer table while the re-seed runs (the relay's pool pull and block poll
//! read that table at any moment), and a seed it does not hold is still accepted.
//!
//! The follower's own upkeep is kept quiet by `ignoreMinimumNetworkReach`, so the only re-seed
//! that runs is the one each test asks for through the relay's [`MonitorNetwork`].

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

use heartwood_blockchain::follower::{Network, Refresh};
use heartwood_p2p::identity as node_key;

use super::{Shape, Tree, free_port, genesis_shaped, iso, now_seconds, until};
use crate::app::follow::MonitorNetwork;
use crate::app::relay::{Serving, prepare};
use crate::commands::relay::RelayRun;
use crate::config::RelayConfig;

/// A tree of the one-seat chain over `epoch` for a relay that follows: a node key of its own.
fn follower_tree(name: &str, epoch: &str) -> Tree {
    let tree = Tree::of(name, genesis_shaped(1, epoch, &Shape::default()));
    heartwood_cli::node_key::generate(&tree.config(), false).unwrap();
    tree
}

/// The node id of the relay of `tree`, in hex.
fn node_id(tree: &Tree) -> String {
    match node_key::load_stored(&tree.config(), None).unwrap() {
        node_key::Stored::Plain(key) => key.node_id().to_hex(),
        node_key::Stored::Sealed(_) => panic!("a devnet tree's node key holds its seed"),
    }
}

/// A relay at `ip` and `port` (the devnet's addressing) that counts the minimum network reach as
/// met with no peer, so that its follower's upkeep never re-seeds.
async fn serving_quiet(config: &RelayConfig, ip: Ipv4Addr, port: u16) -> Serving {
    let run = RelayRun::default();
    let mut prepared = prepare(config, &run).expect("a relay in order");
    prepared.p2p.host = ip.into();
    prepared.p2p.port = port;
    prepared.p2p.addressing = heartwood_p2p::devnet::Addressing::Alias { address: ip.into() };
    prepared.p2p.remote_access = vec!["127.0.0.1".to_owned()];
    prepared.p2p.ignore_minimum_network_reach = true;
    Serving::start(config, prepared, 0)
        .await
        .expect("a relay that serves")
}

/// The entry of a relay in a `peers.json` list.
fn entry(ip: Ipv4Addr, port: u16, id: &str) -> serde_json::Value {
    serde_json::json!({ "ip": ip.to_string(), "port": port, "nodeId": id })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_seed_held_is_never_absent_from_the_peer_table_while_the_upkeep_re_seeds() {
    let epoch = iso(now_seconds() - 1);
    let (tree_a, tree_b) = (
        follower_tree("upkeep-keep-a", &epoch),
        follower_tree("upkeep-keep-b", &epoch),
    );
    let (a_ip, b_ip) = (Ipv4Addr::new(127, 0, 0, 61), Ipv4Addr::new(127, 0, 0, 62));
    let (a_port, b_port) = (free_port(a_ip), free_port(b_ip));
    tree_b.peers(&[entry(a_ip, a_port, &node_id(&tree_a))]);
    let a = serving_quiet(&tree_a.load(), a_ip, a_port).await;
    let b = serving_quiet(&tree_b.load(), b_ip, b_port).await;
    until("B to hold A", 60, || b.relay.monitor.peer_count() == 1).await;

    // Sample B's table as fast as the runtime lets a task, while B's re-seed runs, again and again.
    let network = MonitorNetwork {
        monitor: Arc::clone(&b.relay.monitor),
        may_start_alone: false,
    };
    let running = Arc::new(AtomicBool::new(true));
    let absent = Arc::new(AtomicUsize::new(0));
    let samples = Arc::new(AtomicUsize::new(0));
    let sampler = {
        let (monitor, running) = (Arc::clone(&b.relay.monitor), Arc::clone(&running));
        let (absent, samples) = (Arc::clone(&absent), Arc::clone(&samples));
        tokio::spawn(async move {
            while running.load(SeqCst) {
                samples.fetch_add(1, SeqCst);
                if monitor.peer_count() == 0 {
                    absent.fetch_add(1, SeqCst);
                }
                tokio::task::yield_now().await;
            }
        })
    };
    for _ in 0..20 {
        network.refresh(Refresh::Reseed).await;
        // A re-seed that has nothing to do ends at once: let the sampler run between them.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    running.store(false, SeqCst);
    sampler.await.unwrap();
    let (absent, samples) = (absent.load(SeqCst), samples.load(SeqCst));
    eprintln!("B's table was sampled {samples} times during 20 re-seeds, empty {absent} times");
    assert!(samples > 20, "the table was sampled during the re-seeds");
    assert_eq!(
        absent, 0,
        "the seed B holds was absent while the upkeep re-seeded"
    );
    assert_eq!(b.relay.monitor.peer_count(), 1, "B still holds A");

    b.stop(Ok(())).await.expect("a clean stop");
    a.stop(Ok(())).await.expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_seed_not_held_is_still_accepted_by_the_upkeep_re_seed() {
    let epoch = iso(now_seconds() - 1);
    let (tree_a, tree_b) = (
        follower_tree("upkeep-miss-a", &epoch),
        follower_tree("upkeep-miss-b", &epoch),
    );
    let (a_ip, b_ip) = (Ipv4Addr::new(127, 0, 0, 63), Ipv4Addr::new(127, 0, 0, 64));
    let (a_port, b_port) = (free_port(a_ip), free_port(b_ip));
    tree_b.peers(&[entry(a_ip, a_port, &node_id(&tree_a))]);
    // B starts while A is not there: its seed is missing from its table.
    let b = serving_quiet(&tree_b.load(), b_ip, b_port).await;
    assert_eq!(b.relay.monitor.peer_count(), 0, "B holds nobody");
    // A comes up, and the re-seed accepts it.
    let a = serving_quiet(&tree_a.load(), a_ip, a_port).await;
    let network = MonitorNetwork {
        monitor: Arc::clone(&b.relay.monitor),
        may_start_alone: false,
    };
    network.refresh(Refresh::Reseed).await;
    until("the re-seed to accept A", 60, || {
        b.relay.monitor.peer_count() == 1
    })
    .await;

    b.stop(Ok(())).await.expect("a clean stop");
    a.stop(Ok(())).await.expect("a clean stop");
}
