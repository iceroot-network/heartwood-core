//! A dead seed and the announcement of new blocks, on loopback: three relays of one chain, each
//! naming the other two as its seeds, the first forging every slot, the third stopped, and the
//! time from each block's commit on the forging relay to its commit on the second. No devnet, no
//! long run, plain well-formed inputs only.
//!
//! Every relay's minimum network reach is 27, above the two peers it can hold, as the FIN-3 drills
//! set it: each relay is below its minimum for the whole run and asks its seeds again every
//! second, the dead one included. The delays are printed (`--nocapture`).
//!
//! The bound is two seconds, a quarter of the eight-second slot. On loopback a block reaches the
//! other relay in tens of milliseconds; the next slot's producer must hold the block before its
//! slot starts, or it builds on the block before (a one-block fork), so a delay near a slot is the
//! fault, and two seconds leaves room for a loaded machine.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use heartwood_p2p::identity as node_key;
use tokio::time::Instant;

use super::{
    Shape, Tree, attach, core_profile, forger, free_port, genesis_shaped, iso, now_seconds, reach,
    tree_shaped, until,
};
use crate::app::relay::{Serving, prepare};
use crate::commands::relay::RelayRun;
use crate::config::RelayConfig;
use heartwood_cli::Role;

/// The minimum network reach of the drills: above any peer count here.
const REACH: usize = 27;

/// The longest delay allowed from a commit on the forging relay to the commit on another.
const BOUND: Duration = Duration::from_secs(2);

/// The blocks measured with the third relay stopped.
const MEASURED: u32 = 6;

/// A relay at `ip` and `port` (the devnet's addressing) with the drills' minimum network reach,
/// the forger's host allowed.
async fn serving_reach(
    config: &RelayConfig,
    ip: Ipv4Addr,
    port: u16,
) -> (Serving, Option<forger::Plan>) {
    let run = RelayRun::default();
    let mut prepared = prepare(config, &run).expect("a relay in order");
    prepared.p2p.host = ip.into();
    prepared.p2p.port = port;
    prepared.p2p.addressing = heartwood_p2p::devnet::Addressing::Alias { address: ip.into() };
    prepared.p2p.remote_access = vec!["127.0.0.1".to_owned()];
    prepared.p2p.minimum_network_reach = REACH;
    prepared.p2p.ignore_minimum_network_reach = false;
    let plan = forger::plan(Role::Core, config, &run);
    if let Some(plan) = &plan {
        plan.prepare_relay(&mut prepared.p2p);
    }
    let serving = Serving::start(config, prepared, 0)
        .await
        .expect("a relay that serves");
    (serving, plan)
}

/// The first time each height was the committed tip of a relay (or below a tip that jumped).
type Seen = Arc<Mutex<BTreeMap<u32, Instant>>>;

/// Note, in the background, when each height is first committed on `relay`.
fn watch(relay: &Serving) -> Seen {
    let seen: Seen = Arc::default();
    let mut committed = relay.handle.subscribe();
    let noted = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let tip = committed.borrow_and_update().tip.height;
            let now = Instant::now();
            {
                let mut map = noted.lock().unwrap_or_else(PoisonError::into_inner);
                let from = map.keys().next_back().map_or(tip, |last| last + 1);
                for height in from..=tip {
                    map.entry(height).or_insert(now);
                }
            }
            if committed.changed().await.is_err() {
                return;
            }
        }
    });
    seen
}

/// The delay of each height above `after` committed on both: the time from its commit on `from`
/// to its commit on `to`.
fn delays(from: &Seen, to: &Seen, after: u32) -> Vec<(u32, Duration)> {
    let (from, to) = (
        from.lock().unwrap_or_else(PoisonError::into_inner).clone(),
        to.lock().unwrap_or_else(PoisonError::into_inner).clone(),
    );
    (from.range(after + 1..))
        .filter_map(|(height, at)| {
            let other = to.get(height)?;
            Some((*height, other.saturating_duration_since(*at)))
        })
        .collect()
}

/// A tree of the one-seat chain over `epoch` for a relay that follows: a node key of its own.
fn follower_tree(name: &str, epoch: &str, shape: &Shape) -> Tree {
    let tree = Tree::of(name, genesis_shaped(1, epoch, shape));
    heartwood_cli::node_key::generate(&tree.config(), false).unwrap();
    tree
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dead_seed_does_not_hold_back_the_announcement_of_new_blocks() {
    let epoch = iso(now_seconds() - 1);
    let shape = Shape::default();
    let (tree_a, _) = tree_shaped("reseed-a", &epoch, &shape);
    let tree_b = follower_tree("reseed-b", &epoch, &shape);
    let tree_c = follower_tree("reseed-c", &epoch, &shape);
    let ips = [51, 52, 53].map(|octet| Ipv4Addr::new(127, 0, 0, octet));
    let ports = ips.map(free_port);
    // Read through the loader that takes the network's policy (none here: a devnet tree), as the
    // plaintext guard asks of the code under `src`.
    let ids = [&tree_a, &tree_b, &tree_c].map(|tree| {
        match node_key::load_stored(&tree.config(), None).unwrap() {
            node_key::Stored::Plain(key) => key.node_id().to_hex(),
            node_key::Stored::Sealed(_) => panic!("a devnet tree's node key holds its seed"),
        }
    });
    let entry = |k: usize| serde_json::json!({ "ip": ips[k].to_string(), "port": ports[k], "nodeId": ids[k] });
    // A full mesh: each relay names the other two as its seeds.
    tree_a.peers(&[entry(1), entry(2)]);
    tree_b.peers(&[entry(0), entry(2)]);
    tree_c.peers(&[entry(0), entry(1)]);

    let (a, plan) = serving_reach(&core_profile(&tree_a), ips[0], ports[0]).await;
    let forging = attach(plan, &a).await;
    reach(&a, 2).await;
    let (b, _) = serving_reach(&tree_b.load(), ips[1], ports[1]).await;
    let (c, _) = serving_reach(&tree_c.load(), ips[2], ports[2]).await;
    let (seen_a, seen_b) = (watch(&a), watch(&b));
    let at = a.handle.committed().tip.height;
    reach(&b, at).await;
    reach(&c, at).await;
    until("every relay to hold both others", 90, || {
        [&a, &b]
            .iter()
            .all(|relay| relay.relay.monitor.peer_count() == 2)
    })
    .await;
    assert!(
        !a.relay.monitor.has_minimum_peers(true),
        "A is below its reach"
    );

    // With every relay up: the delays of two blocks.
    let up = a.handle.committed().tip.height;
    reach(&a, up + 2).await;
    reach(&b, up + 2).await;
    // The watchers note a commit a moment after the waits above see it.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = delays(&seen_a, &seen_b, up);

    // The third relay is gone; its address is still a seed of the other two.
    c.stop(Ok(())).await.expect("a clean stop");
    let down = a.handle.committed().tip.height;
    let stopped = Instant::now();
    reach(&a, down + MEASURED).await;
    // Every block the first relay committed is given a full slot to reach the second.
    tokio::time::sleep(Duration::from_secs(8)).await;
    let after = delays(&seen_a, &seen_b, down);
    eprintln!(
        "reach {REACH}: with every relay up {before:?}; with the third relay stopped (for {:?}) {after:?}",
        stopped.elapsed()
    );

    forging.stop().await;
    b.stop(Ok(())).await.expect("a clean stop");
    a.stop(Ok(())).await.expect("a clean stop");

    let measured: Vec<u32> = (down + 1..=down + MEASURED).collect();
    let heights: Vec<u32> = after.iter().map(|(height, _)| *height).collect();
    assert!(
        measured.iter().all(|height| heights.contains(height)),
        "every block reached the second relay: {after:?}"
    );
    let worst = after
        .iter()
        .map(|(_, delay)| *delay)
        .max()
        .unwrap_or_default();
    assert!(
        worst < BOUND,
        "the longest delay from a commit on the forging relay to the commit on another, with a seed dead, is {worst:?} (bound {BOUND:?}): {after:?}"
    );
}
