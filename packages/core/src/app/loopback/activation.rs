//! An activation one relay schedules and another does not know, on loopback: the first relay's
//! milestones set a protocol version at a height and it hosts the seated validator; the second
//! has the same chain with milestones that end before that height (an older release). The second
//! counts the seat that announces the activation in its hellos and follows below it; one seat of
//! one is the finality supermajority, so it holds below the activation's height, keeps the hold
//! across a restart of the same software, and follows on, with nothing taken back, once it runs
//! the milestones that know the activation. No devnet, no long run, plain well-formed inputs only.

use std::net::Ipv4Addr;

use heartwood_p2p::NodeServices;
use heartwood_p2p::activation_record::Announced;

use heartwood_p2p::hidden::HiddenEntry;

use crate::app::api_views::{PeerSource, RelayPeers};
use crate::app::publish::pending_line;
use crate::app::relay::{Serving, prepare};
use crate::commands::relay::RelayRun;
use crate::config::RelayConfig;

use super::{
    Shape, Tree, attach, core_profile, free_port, genesis_shaped, id_at, iso, now_seconds, reach,
    serving_at, tree_shaped, until,
};

/// The height of the activation the first relay schedules.
const AT: u32 = 1_000;

/// The milestone document `text` without its entries at `height`.
fn without_entry(text: &str, height: u32) -> String {
    let mut document: serde_json::Value = serde_json::from_str(text).unwrap();
    let list = document["milestones"].as_array_mut().unwrap();
    list.retain(|entry| entry["height"].as_u64() != Some(u64::from(height)));
    document.to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_without_the_schedule_counts_the_seat_that_announces_it_and_follows_below_it() {
    let epoch = iso(now_seconds() - 1);
    let shape = Shape {
        block_time: Some(4),
        activations: vec![(AT, 2)],
    };
    let (tree_a, _) = tree_shaped("announce-a", &epoch, &shape);
    let (a_ip, b_ip) = (Ipv4Addr::new(127, 0, 0, 41), Ipv4Addr::new(127, 0, 0, 42));
    let (a_port, b_port) = (free_port(a_ip), free_port(b_ip));
    let config_a = core_profile(&tree_a);
    let (a, plan) = serving_at(&config_a, a_ip, a_port).await;
    let forger = attach(plan, &a).await;
    reach(&a, 3).await;

    // B holds the same chain with milestones that do not have the entry at AT.
    let genesis_b = genesis_shaped(1, &epoch, &shape);
    assert_eq!(
        genesis_b.network.genesis_hash,
        tree_a.genesis.network.genesis_hash
    );
    let tree_b = Tree::of("announce-b", genesis_b);
    let older = without_entry(&tree_a.genesis.milestones_text, AT);
    std::fs::write(tree_b.config().join("crypto/milestones.json"), older).unwrap();
    heartwood_cli::node_key::generate(&tree_b.config(), false).unwrap();
    tree_b.peers(&[serde_json::json!({
        "ip": a_ip.to_string(), "port": a_port, "nodeId": a.relay.transport.node_id.to_hex(),
    })]);
    let (b, _) = serving_at(&tree_b.load(), b_ip, b_port).await;

    // A hosts the one seat and announces (AT, 2): B counts that seat, of one.
    let counted = Announced {
        height: AT,
        protocol_version: 2,
        seats: 1,
        of: 1,
    };
    until(
        "B to count the seat that announces the activation",
        30,
        || b.relay.activations.leading(b.view.as_ref()) == Some(counted),
    )
    .await;
    // A schedules the activation itself: nothing it does not know.
    assert_eq!(a.relay.activations.leading(a.view.as_ref()), None);
    assert_eq!(pending_line(&a.relay.activations, a.view.as_ref()), None);
    // What B logs once a round while the activation is pending counts down with its tip.
    let line = (pending_line(&b.relay.activations, b.view.as_ref())).expect("a pending activation");
    assert!(line.contains("height 1000 to protocol version 2"), "{line}");
    assert!(line.contains("blocks away, about 1."), "{line}");
    assert!(line.contains("(1 of 1 seated validators"), "{line}");

    // Below AT the announcement changes nothing: B follows A block for block.
    let next = a.handle.committed().tip.height + 2;
    reach(&a, next).await;
    reach(&b, next).await;
    assert_eq!(id_at(&b, next), id_at(&a, next));

    forger.stop().await;
    b.stop(Ok(())).await.expect("a clean stop");
    a.stop(Ok(())).await.expect("a clean stop");
}

/// The height of the activation of the hold test: a few blocks in.
const NEAR: u32 = 6;

/// What `serving`'s API would say of the activation.
fn status_of(serving: &Serving) -> Option<heartwood_api::views::UnknownActivation> {
    RelayPeers {
        monitor: std::sync::Arc::clone(&serving.relay.monitor),
        view: std::sync::Arc::clone(&serving.view),
        hidden: std::sync::Arc::clone(&serving.relay.hidden),
        activations: std::sync::Arc::clone(&serving.relay.activations),
    }
    .unknown_activation()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_holds_below_an_activation_the_seats_announce_keeps_the_hold_and_follows_once_upgraded()
 {
    let epoch = iso(now_seconds() - 1);
    let shape = Shape {
        block_time: Some(4),
        activations: vec![(NEAR, 2)],
    };
    let (tree_a, _) = tree_shaped("hold-a", &epoch, &shape);
    let (a_ip, b_ip) = (Ipv4Addr::new(127, 0, 0, 43), Ipv4Addr::new(127, 0, 0, 44));
    let a_port = free_port(a_ip);
    let config_a = core_profile(&tree_a);
    let (a, plan) = serving_at(&config_a, a_ip, a_port).await;
    let forger = attach(plan, &a).await;

    let tree_b = Tree::of("hold-b", genesis_shaped(1, &epoch, &shape));
    let older = without_entry(&tree_a.genesis.milestones_text, NEAR);
    std::fs::write(tree_b.config().join("crypto/milestones.json"), older).unwrap();
    heartwood_cli::node_key::generate(&tree_b.config(), false).unwrap();
    let to_a = serde_json::json!({
        "ip": a_ip.to_string(), "port": a_port, "nodeId": a.relay.transport.node_id.to_hex(),
    });
    tree_b.peers(std::slice::from_ref(&to_a));
    let (b, _) = serving_at(&tree_b.load(), b_ip, free_port(b_ip)).await;

    // The one seat of one announces it: B holds below NEAR, and only there.
    until("B to hold for the activation", 30, || {
        b.relay.activations.hold_height() == Some(NEAR)
    })
    .await;
    reach(&b, NEAR - 1).await;
    let below = id_at(&b, NEAR - 1);
    assert_eq!(below, id_at(&a, NEAR - 1));
    reach(&a, NEAR + 2).await;
    until("B to see A's tip above the hold", 30, || {
        b.handle.committed().tip.height == NEAR - 1
    })
    .await;
    assert_eq!(
        b.handle.committed().tip.height,
        NEAR - 1,
        "B applies nothing at NEAR"
    );
    // B's forgers would be refused the round at NEAR, and its status says why it is not synced.
    assert!(b.relay.services.forging_held());
    assert!(b.relay.services.holds_after(NEAR - 1));
    // At the height the hold's own line speaks.
    assert_eq!(pending_line(&b.relay.activations, b.view.as_ref()), None);
    let status = status_of(&b).expect("the activation is named");
    assert!(status.upgrade_required);
    assert_eq!(
        (status.height, status.seats, status.of, status.quorum),
        (NEAR, 1, 1, 1)
    );
    // A knows the activation: it holds nothing.
    assert_eq!(a.relay.activations.hold_height(), None);
    b.stop(Ok(())).await.expect("a clean stop");

    // The same software again, with no peer to hear: the kept statements make the hold at once.
    tree_b.peers(&[]);
    let (b, _) = serving_at(&tree_b.load(), b_ip, free_port(b_ip)).await;
    assert_eq!(b.relay.activations.hold_height(), Some(NEAR));
    assert!(status_of(&b).is_some_and(|status| status.upgrade_required));
    assert_eq!(b.handle.committed().tip.height, NEAR - 1);
    b.stop(Ok(())).await.expect("a clean stop");

    // The release that knows the activation: no hold, nothing taken back, and B follows A on.
    std::fs::write(
        tree_b.config().join("crypto/milestones.json"),
        &tree_a.genesis.milestones_text,
    )
    .unwrap();
    tree_b.peers(std::slice::from_ref(&to_a));
    let (b, _) = serving_at(&tree_b.load(), b_ip, free_port(b_ip)).await;
    assert_eq!(b.relay.activations.hold_height(), None);
    assert_eq!(id_at(&b, NEAR - 1), below);
    let next = a.handle.committed().tip.height + 1;
    reach(&a, next).await;
    reach(&b, next).await;
    assert_eq!(id_at(&b, next), id_at(&a, next));
    assert_eq!(id_at(&b, NEAR - 1), below);
    assert!(status_of(&b).is_none_or(|status| !status.upgrade_required));

    forger.stop().await;
    b.stop(Ok(())).await.expect("a clean stop");
    a.stop(Ok(())).await.expect("a clean stop");
}

/// The height of the activation of the attested hold: late enough for the attestations of the
/// seat to have reached the second relay through the first before it.
const LATER: u32 = 12;

/// A relay of `config` at `ip:port` that never names the peers at `hidden` to another.
async fn serving_hiding(
    config: &RelayConfig,
    ip: Ipv4Addr,
    port: u16,
    hidden: &[Ipv4Addr],
) -> Serving {
    let mut prepared = prepare(config, &RelayRun::default()).expect("a relay in order");
    prepared.p2p.host = ip.into();
    prepared.p2p.port = port;
    prepared.p2p.addressing = heartwood_p2p::devnet::Addressing::Alias { address: ip.into() };
    prepared.p2p.remote_access = vec!["127.0.0.1".to_owned()];
    prepared.p2p.hidden_peers = (hidden.iter())
        .map(|ip| HiddenEntry::parse(&ip.to_string()).expect("an address"))
        .collect();
    Serving::start(config, prepared, 0)
        .await
        .expect("a relay that serves")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_holds_on_the_seats_own_attestations_that_a_relay_of_no_registered_key_carries() {
    let epoch = iso(now_seconds() - 1);
    let shape = Shape {
        block_time: Some(4),
        activations: vec![(LATER, 2)],
    };
    let (tree_a, validator) = tree_shaped("attested-a", &epoch, &shape);
    let [a_ip, c_ip, b_ip] = [47, 48, 49].map(|last| Ipv4Addr::new(127, 0, 0, last));
    let a_port = free_port(a_ip);
    let (a, plan) = serving_at(&core_profile(&tree_a), a_ip, a_port).await;
    let forger = attach(plan, &a).await;
    let at = |serving: &Serving, ip: Ipv4Addr| {
        let id = serving.relay.transport.node_id.to_hex();
        serde_json::json!({"ip": ip.to_string(), "port": serving.local_addr().port(), "nodeId": id})
    };

    // C knows the activation, presents a node key no validator registered and never names A or B
    // to the other: B hears only C, whose hellos count for nothing.
    let tree_c = Tree::of("attested-c", genesis_shaped(1, &epoch, &shape));
    let milestones = tree_c.config().join("crypto/milestones.json");
    std::fs::write(&milestones, &tree_a.genesis.milestones_text).unwrap();
    heartwood_cli::node_key::generate(&tree_c.config(), false).unwrap();
    tree_c.peers(&[at(&a, a_ip)]);
    let c = serving_hiding(&tree_c.load(), c_ip, free_port(c_ip), &[a_ip, b_ip]).await;

    let tree_b = Tree::of("attested-b", genesis_shaped(1, &epoch, &shape));
    let older = without_entry(&tree_a.genesis.milestones_text, LATER);
    std::fs::write(tree_b.config().join("crypto/milestones.json"), older).unwrap();
    heartwood_cli::node_key::generate(&tree_b.config(), false).unwrap();
    let to_c = at(&c, c_ip);
    tree_b.peers(std::slice::from_ref(&to_c));
    let (b, _) = serving_at(&tree_b.load(), b_ip, free_port(b_ip)).await;

    // The one seat of one names the activation in its own attestation, which C carries: B holds
    // below LATER on that alone.
    until("B to hold on the seat's attestation", 60, || {
        b.relay.activations.hold_height() == Some(LATER)
    })
    .await;
    assert!(b.relay.activations.entries().is_empty(), "no hello counts");
    let word = b
        .relay
        .activations
        .attested(&validator)
        .expect("the seat's word");
    assert_eq!(word.activation, Some((LATER, 2)));
    reach(&b, LATER - 1).await;
    let below = id_at(&b, LATER - 1);
    assert_eq!(below, id_at(&a, LATER - 1));
    reach(&a, LATER + 2).await;
    reach(&c, LATER + 2).await;
    assert_eq!(
        b.handle.committed().tip.height,
        LATER - 1,
        "B applies nothing at LATER"
    );
    assert!(b.relay.services.forging_held());
    let status = status_of(&b).expect("the activation is named");
    assert!(status.upgrade_required);
    assert_eq!((status.seats, status.of, status.quorum), (1, 1, 1));
    b.stop(Ok(())).await.expect("a clean stop");

    // The same software again, with no peer to hear: the kept attestation makes the hold at once.
    tree_b.peers(&[]);
    let (b, _) = serving_at(&tree_b.load(), b_ip, free_port(b_ip)).await;
    assert_eq!(b.relay.activations.hold_height(), Some(LATER));
    assert_eq!(b.handle.committed().tip.height, LATER - 1);
    b.stop(Ok(())).await.expect("a clean stop");

    // The release that knows the activation: no hold, nothing taken back, and B follows on.
    std::fs::write(
        tree_b.config().join("crypto/milestones.json"),
        &tree_a.genesis.milestones_text,
    )
    .unwrap();
    tree_b.peers(std::slice::from_ref(&to_c));
    let (b, _) = serving_at(&tree_b.load(), b_ip, free_port(b_ip)).await;
    assert_eq!(b.relay.activations.hold_height(), None);
    let next = a.handle.committed().tip.height + 1;
    reach(&a, next).await;
    reach(&b, next).await;
    assert_eq!(id_at(&b, next), id_at(&a, next));
    assert_eq!(id_at(&b, LATER - 1), below);

    forger.stop().await;
    b.stop(Ok(())).await.expect("a clean stop");
    c.stop(Ok(())).await.expect("a clean stop");
    a.stop(Ok(())).await.expect("a clean stop");
}
