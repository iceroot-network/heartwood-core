//! A node that syncs from genesis on a chain whose milestones schedule more than one step of the
//! protocol version, on loopback. An empty store states the version at height 1 and the first
//! step (`(1, next 3 -> 2)`); a relay past that step states `(2, next 12 -> 3)`, and past the later
//! one `(3, none)`. Both run the same milestones, so the empty store is only behind on the same
//! schedule: it syncs from the relay before and after the relay crosses the later step. No devnet,
//! no long run, plain well-formed inputs only.

use std::net::Ipv4Addr;

use crate::app::relay::Serving;

use super::{
    Shape, Tree, attach, core_profile, free_port, genesis_shaped, id_at, iso, now_seconds, reach,
    serving_at, tree_shaped,
};

/// The height of the later step to protocol 3; the first, to 2, is at height 3.
const LATER: u32 = 12;

/// A relay of `serving`'s chain, with milestones of `shape` from `epoch`, that has nothing but the
/// genesis block, a node key of its own and `serving` (its relay, address and port) as its seed,
/// serving on `ip`.
async fn empty_store(
    name: &str,
    (epoch, shape): (&str, &Shape),
    serving: (&Serving, Ipv4Addr, u16),
    ip: Ipv4Addr,
) -> Serving {
    let (seed, seed_ip, seed_port) = serving;
    let tree = Tree::of(name, genesis_shaped(1, epoch, shape));
    heartwood_cli::node_key::generate(&tree.config(), false).unwrap();
    tree.peers(&[serde_json::json!({
        "ip": seed_ip.to_string(), "port": seed_port,
        "nodeId": seed.relay.transport.node_id.to_hex(),
    })]);
    let (store, _) = serving_at(&tree.load(), ip, free_port(ip)).await;
    assert_eq!(store.handle.committed().tip.height, 1, "it starts empty");
    store
}

/// Wait until `store` holds `seed`'s chain up to `seed`'s tip now, block for block.
async fn synced_from(store: &Serving, seed: &Serving) -> u32 {
    let at = seed.handle.committed().tip.height;
    reach(store, at).await;
    for height in 1..=at {
        assert_eq!(id_at(store, height), id_at(seed, height), "block {height}");
    }
    assert!(store.follower.status().downloaded > 0, "it downloaded them");
    at
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_empty_store_syncs_from_a_peer_before_and_after_a_later_scheduled_step() {
    let epoch = iso(now_seconds() - 1);
    let shape = Shape {
        block_time: Some(4),
        activations: vec![(3, 2), (LATER, 3)],
    };
    let (tree_a, _) = tree_shaped("schedule-a", &epoch, &shape);
    let a_ip = Ipv4Addr::new(127, 0, 0, 91);
    let a_port = free_port(a_ip);
    let (a, plan) = serving_at(&core_profile(&tree_a), a_ip, a_port).await;
    let forger = attach(plan, &a).await;

    // A is past the first step and below the later one.
    reach(&a, 4).await;
    let b = empty_store(
        "schedule-b",
        (&epoch, &shape),
        (&a, a_ip, a_port),
        Ipv4Addr::new(127, 0, 0, 92),
    )
    .await;
    let at = synced_from(&b, &a).await;
    assert!(
        (3..LATER).contains(&at),
        "B holds the first step's block, A is below the later one"
    );

    // A is past the later step too: a new empty store still syncs from it.
    reach(&a, LATER + 1).await;
    let c = empty_store(
        "schedule-c",
        (&epoch, &shape),
        (&a, a_ip, a_port),
        Ipv4Addr::new(127, 0, 0, 93),
    )
    .await;
    let at = synced_from(&c, &a).await;
    assert!(at > LATER, "C holds the later step's block");

    forger.stop().await;
    c.stop(Ok(())).await.expect("a clean stop");
    b.stop(Ok(())).await.expect("a clean stop");
    a.stop(Ok(())).await.expect("a clean stop");
}

/// Two steps scheduled ahead of a store that follows the relay from the start: to 2 at height
/// 6 and to 3 at height 12.
const AHEAD: [(u32, u16); 2] = [(6, 2), (12, 3)];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_following_store_keeps_its_peer_across_the_first_of_two_scheduled_steps() {
    let epoch = iso(now_seconds() - 1);
    let shape = Shape {
        block_time: Some(4),
        activations: AHEAD.to_vec(),
    };
    let (tree_a, _) = tree_shaped("in-sync-a", &epoch, &shape);
    let a_ip = Ipv4Addr::new(127, 0, 0, 94);
    let a_port = free_port(a_ip);
    let (a, plan) = serving_at(&core_profile(&tree_a), a_ip, a_port).await;
    let forger = attach(plan, &a).await;
    reach(&a, 2).await;
    let b = empty_store(
        "in-sync-b",
        (&epoch, &shape),
        (&a, a_ip, a_port),
        Ipv4Addr::new(127, 0, 0, 95),
    )
    .await;
    // B follows A below the first step: both state (1, next 6 -> 2).
    let at = synced_from(&b, &a).await;
    assert!(at < AHEAD[0].0, "B is in step with A below the first step");

    // A applies the first step and states (2, next 12 -> 3) while B, a block behind, still states
    // (1, next 6 -> 2): B keeps A as its peer and follows it across the step.
    let past = AHEAD[0].0 + 2;
    reach(&a, past).await;
    reach(&b, past).await;
    for height in at..=past {
        assert_eq!(id_at(&b, height), id_at(&a, height), "block {height}");
    }
    assert!(b.relay.monitor.peer_count() >= 1, "B still holds A");

    forger.stop().await;
    b.stop(Ok(())).await.expect("a clean stop");
    a.stop(Ok(())).await.expect("a clean stop");
}
