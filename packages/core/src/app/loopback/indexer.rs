//! The indexer role over loopback: a relay of the core role forges, an indexer follows it from the
//! genesis block over the wire, and its history database holds the chain block for block, comes
//! back to the same state after a restart and takes blocks back with the chain. No devnet, no
//! long run; every block is the relay's forger's own.

use std::net::Ipv4Addr;
use std::time::Duration;

use heartwood_indexer::Index;
use heartwood_kernel::config::Role as ProfileRole;

use super::{
    RelayConfig, RelayRun, Shape, Tree, attach, core_profile, free_port, genesis_shaped, iso,
    now_seconds, prepare, reach, serving_at, tree_shaped, until,
};
use crate::app::indexer::{Indexing, check_one_relay, index_path};

/// The indexer's tree: the genesis of the relay's network, a node key of its own, the profile of
/// the indexer role and the relay as its only peer.
fn indexer_tree(
    name: &str,
    epoch: &str,
    shape: &Shape,
    relay: (Ipv4Addr, u16, &str),
) -> (Tree, RelayConfig) {
    let tree = Tree::of(name, genesis_shaped(1, epoch, shape));
    heartwood_cli::node_key::generate(&tree.config(), false).unwrap();
    tree.peers(&[serde_json::json!({
        "ip": relay.0.to_string(), "port": relay.1, "nodeId": relay.2,
    })]);
    let package = |name: &str| serde_json::json!({"package": format!("heartwood-{name}")});
    // An address no other test listens on: the port is free until the indexer takes it, while on
    // 127.0.0.1 another test's server could have it by then.
    let server = Ipv4Addr::new(127, 0, 1, relay.0.octets()[3]);
    let plugins = serde_json::json!([
        package("logger"),
        package("state"),
        package("database"),
        package("transactions"),
        {"package": "heartwood-p2p", "options": {"skipDiscovery": true, "ignoreMinimumNetworkReach": true}},
        package("blockchain"),
        // The server of the routes and the event stream, on a free loopback port of its own.
        {"package": "heartwood-indexer", "options": {"server": {"http": {
            "host": server.to_string(), "port": free_port(server),
        }}}},
    ]);
    let app = serde_json::json!({
        "core": {"plugins": []}, "relay": {"plugins": []}, "forger": {"plugins": []},
        "indexer": {"plugins": plugins},
    });
    std::fs::write(tree.config().join("app.json"), app.to_string()).unwrap();
    let config = tree.load_as(ProfileRole::Indexer);
    (tree, config)
}

/// The port of the indexer's server is chosen before it is taken: a server of another test that
/// takes the same port of 127.0.0.1 in between does not stand in the indexer's place.
#[test]
fn the_port_of_an_indexers_server_is_free_when_another_test_takes_it_on_the_common_address() {
    let (_tree, config) = indexer_tree(
        "indexer-own-address",
        &iso(now_seconds() - 1),
        &Shape::default(),
        (Ipv4Addr::new(127, 0, 0, 33), 1, &"ab".repeat(32)),
    );
    let entry = config.entry(crate::config::Package::Indexer);
    let server = crate::options::indexer(&entry, None).unwrap().unwrap();
    let _other = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, server.address.port()));
    let taken = std::net::TcpListener::bind(server.address);
    assert!(taken.is_ok(), "{}: {taken:?}", server.address);
}

/// What a start of the indexer at `ip:port` on loopback has prepared.
fn prepared_at(config: &RelayConfig, ip: Ipv4Addr, port: u16) -> crate::app::relay::Prepared {
    let mut prepared = prepare(config, &RelayRun::default()).expect("an indexer in order");
    prepared.p2p.host = ip.into();
    prepared.p2p.port = port;
    prepared.p2p.addressing = heartwood_p2p::devnet::Addressing::Alias { address: ip.into() };
    prepared.p2p.remote_access = vec!["127.0.0.1".to_owned()];
    prepared
}

/// The indexer started at `ip:port` on loopback.
async fn indexing_at(config: &RelayConfig, ip: Ipv4Addr, port: u16) -> Indexing {
    Indexing::start(config, prepared_at(config, ip, port))
        .await
        .expect("an indexer that follows")
}

/// Read the stream at `path` of the indexer at `address` until the text holds `needle`.
async fn read_events(address: std::net::SocketAddr, path: &str, needle: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let request = format!("GET {path} HTTP/1.1\r\nHost: {address}\r\n\r\n");
    let mut stream = tokio::net::TcpStream::connect(address)
        .await
        .expect("the indexer accepts a connection");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("a request");
    let mut text = String::new();
    let mut buffer = [0_u8; 8192];
    let reading = async {
        while !text.contains(needle) {
            let read = stream.read(&mut buffer).await.expect("a read");
            assert!(read > 0, "the stream ended before {needle:?}");
            text.push_str(&String::from_utf8_lossy(&buffer[..read]));
        }
    };
    tokio::time::timeout(Duration::from_secs(20), reading)
        .await
        .unwrap_or_else(|_| panic!("no {needle:?} in the stream: {text}"));
    text
}

/// The id the node thread of `indexing` stored at `height`.
fn node_id_at(indexing: &Indexing, height: u32) -> Option<[u8; 32]> {
    indexing.serving.view.store.block_id_at(height).unwrap()
}

fn index_id_at(indexing: &Indexing, height: u32) -> Option<[u8; 32]> {
    indexing.index.lock().unwrap().id_at(height).unwrap()
}

fn index_height(indexing: &Indexing) -> u32 {
    let index = indexing.index.lock().unwrap();
    index.tip().unwrap().map_or(0, |tip| tip.height)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_indexer_refreshes_its_relay_before_expiry_and_notices_disconnect() {
    use heartwood_indexer::IndexState::{CatchingUp, Following};
    use heartwood_kernel::{Clock, SystemClock};
    use heartwood_p2p::monitor::CleanseOptions;
    use heartwood_p2p::peer::RECENTLY_PINGED_MS;

    // Keep both nodes at the same, current genesis block.
    let epoch = iso(now_seconds() - 1);
    let shape = Shape::default();
    let (tree, _) = tree_shaped("status-relay", &epoch, &shape);
    let (ip, local) = (Ipv4Addr::new(127, 0, 0, 81), Ipv4Addr::new(127, 0, 0, 82));
    let port = free_port(ip);
    let (relay, _) = serving_at(&tree.load(), ip, port).await;
    let id = relay.relay.transport.node_id.to_hex();
    let (_tree, config) = indexer_tree("status-indexer", &epoch, &shape, (ip, port, &id));
    let indexing = indexing_at(&config, local, free_port(local)).await;
    let status = || indexing.index.lock().unwrap().status().unwrap();
    let network = &indexing.serving.relay;
    until("the indexer to follow", 10, || status().state == Following).await;
    let peer = network.repository.get(ip.into()).unwrap();
    until("the initial fast ping", 5, || {
        peer.with(|p| p.fast_verification.is_some())
    })
    .await;

    // Put the previous answer one upkeep tick short of expiry. An ordinary peer would skip
    // this ping, leaving the indexer without a relay note while the next reply is in flight.
    let previous = SystemClock.now_ms() - 90_000;
    peer.with(|p| p.last_pinged = Some(previous));
    let refresh = || network.monitor.cleanse_peers(CleanseOptions::default());
    refresh().await;
    assert!(peer.with(|p| p.recently_pinged(previous + RECENTLY_PINGED_MS)));
    assert_eq!(status().state, Following);

    // The indexer's inbound session can close while its outbound connection still works.
    peer.with(|p| p.stale = true);
    until("a fresh answer after the inbound close", 5, || {
        assert_eq!(status().state, Following);
        peer.with(|p| !p.stale)
    })
    .await;

    relay.stop(Ok(())).await.unwrap();
    refresh().await;
    until("loss of the configured relay", 5, || {
        let s = status();
        s.state == CatchingUp && s.relay.is_none()
    })
    .await;
    indexing.stop(Ok(())).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_indexer_follows_a_relay_from_genesis_restarts_to_the_same_state_and_reverts_with_the_chain()
 {
    let epoch = iso(now_seconds() - 1);
    let shape = Shape {
        block_time: Some(4),
        ..Shape::default()
    };
    let (tree_a, _) = tree_shaped("indexer-a", &epoch, &shape);
    let (a_ip, i_ip) = (Ipv4Addr::new(127, 0, 0, 21), Ipv4Addr::new(127, 0, 0, 22));
    let (a_port, i_port) = (free_port(a_ip), free_port(i_ip));
    let config_a = core_profile(&tree_a);
    let (a, plan) = serving_at(&config_a, a_ip, a_port).await;
    let forger = attach(plan, &a).await;
    reach(&a, 4).await;

    let relay_id = a.relay.transport.node_id.to_hex();
    let (_tree, config) = indexer_tree("indexer-b", &epoch, &shape, (a_ip, a_port, &relay_id));
    check_one_relay(&config).expect("one relay with its node id");
    let indexing = indexing_at(&config, i_ip, i_port).await;
    // It starts with the genesis block alone, from the node's start.
    assert!(index_height(&indexing) >= 1);

    // It follows the relay from genesis: its history holds the relay's chain block for block.
    let at = a.handle.committed().tip.height;
    until("the index to reach the relay's tip", 60, || {
        index_height(&indexing) >= at
    })
    .await;
    // The index hears a commit before the stores show the block: both are waited for.
    until("the stores to show the tip the index reached", 60, || {
        super::id_at(&a, at).is_some() && node_id_at(&indexing, at).is_some()
    })
    .await;
    for height in 1..=at {
        assert_eq!(
            index_id_at(&indexing, height),
            super::id_at(&a, height),
            "block {height}"
        );
        assert_eq!(
            index_id_at(&indexing, height),
            node_id_at(&indexing, height)
        );
    }
    {
        let index = indexing.index.lock().unwrap();
        let tip = index.tip().unwrap().unwrap().height;
        assert_eq!(index.count("blocks").unwrap(), u64::from(tip));
        // The genesis block's transactions are there, with their operations and credits.
        assert!(index.count("transactions").unwrap() >= 2);
        assert!(index.count("received").unwrap() >= 1);
        // The genesis block saved the ranking of round 1: every registered validator has a row.
        assert!(index.count("round_snapshots").unwrap() >= 1);
        assert!(index.latest_round(tip + 1).unwrap().is_some());
        // Every block above the genesis block has a reward row of the producer's payout.
        let rewards: i64 = index
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM received WHERE kind = 'reward'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(rewards, i64::from(tip) - 1);
        let status = index.status().unwrap();
        let pin = status.pin.expect("bound to the chain");
        assert_eq!(
            pin.genesis_hash,
            tree_a.genesis.network.genesis_hash.unwrap()
        );
        assert_eq!(pin.ceremony_id, tree_a.genesis.ceremony_id);
        assert_ne!(status.state, heartwood_indexer::IndexState::Halted);
        assert!(index.count("stream_events").unwrap() >= u64::from(tip));
    }
    // The state of the relay it follows is noted, and it says it follows once synced.
    until("the indexer to note a synced relay", 60, || {
        let index = indexing.index.lock().unwrap();
        index.status().unwrap().state == heartwood_indexer::IndexState::Following
    })
    .await;

    // It restarts to the same state: the same chain, no row twice, and it goes on.
    let mut queue = indexing.serving.handle.queue_status();
    tokio::time::timeout(
        Duration::from_secs(30),
        queue.wait_for(|status| status.queued == 0 && !status.running),
    )
    .await
    .expect("the indexer's queue to be idle")
    .unwrap();
    let before = index_height(&indexing);
    let before_id = index_id_at(&indexing, before);
    indexing.stop(Ok(())).await.expect("a clean stop");
    {
        // The file on its own, with the node stopped: what was saved is what was applied.
        let index = Index::open(&index_path(&config.paths.data)).unwrap();
        let tip = index.tip().unwrap().unwrap();
        assert!(tip.height >= before);
        assert_eq!(index.count("blocks").unwrap(), u64::from(tip.height));
    }
    let indexing = indexing_at(&config, i_ip, i_port).await;
    assert!(index_height(&indexing) >= before);
    assert_eq!(index_id_at(&indexing, before), before_id);
    let later = a.handle.committed().tip.height + 2;
    reach(&a, later).await;
    until("the restarted index to reach a later block", 60, || {
        index_height(&indexing) >= later
    })
    .await;
    until("the relay's store to show the later block", 60, || {
        super::id_at(&a, later).is_some()
    })
    .await;
    assert_eq!(index_id_at(&indexing, later), super::id_at(&a, later));
    {
        let index = indexing.index.lock().unwrap();
        let tip = index.tip().unwrap().unwrap().height;
        assert_eq!(index.count("blocks").unwrap(), u64::from(tip));
        // A restart saves no block twice: the block log has one entry per block saved.
        let added: i64 = index
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM block_events WHERE kind = 'block_added'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(added, i64::from(tip));
    }

    // The chain takes blocks back: the index takes them back with it, in one commit, and logs
    // the inverse events. The follower brings the same blocks again.
    // The chain goes on while this runs, so the blocks taken back are the newest two when the
    // call is served, not the two below a tip read before it: the heights are read from the log.
    let before_removal = indexing.serving.handle.committed().tip.height;
    assert_eq!(indexing.serving.handle.remove_blocks(2).await, Ok(2));
    let top = {
        let index = indexing.index.lock().unwrap();
        let removed: Vec<(i64, i64)> = index
            .connection()
            .prepare("SELECT height, sequence FROM block_events WHERE kind = 'block_removed' ORDER BY sequence")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let heights: Vec<i64> = removed.iter().map(|(height, _)| *height).collect();
        // The newest first, two blocks in a row, none below the tip read before the call.
        assert_eq!(heights.len(), 2, "{heights:?}");
        assert!(heights[0] >= i64::from(before_removal), "{heights:?}");
        assert_eq!(heights[1], heights[0] - 1, "{heights:?}");
        let reverted: i64 = index
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM stream_events WHERE name = 'block.reverted'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(reverted, 2);
        u32::try_from(heights[0]).expect("a height")
    };
    let again = a.handle.committed().tip.height;
    until("the index to follow the chain again", 60, || {
        index_height(&indexing) >= again
    })
    .await;
    until("the relay's store to show the tip again", 60, || {
        super::id_at(&a, again).is_some()
    })
    .await;
    for height in 1..=again {
        assert_eq!(
            index_id_at(&indexing, height),
            super::id_at(&a, height),
            "block {height}"
        );
    }
    {
        // The event stream carries the reorganisation in order: the removed blocks newest first,
        // each after its transactions, then the replacing blocks oldest first; no id is missing.
        use heartwood_indexer::sse::{EventReader, Kind};
        let index = indexing.index.lock().unwrap();
        let events = EventReader::open(index.path())
            .unwrap()
            .after(0, 1_000_000)
            .unwrap();
        for (at, event) in events.iter().enumerate() {
            assert_eq!(event.id, u64::try_from(at).unwrap() + 1);
        }
        let first_reverted = events
            .iter()
            .position(|event| matches!(event.kind, Kind::TransactionReverted | Kind::BlockReverted))
            .expect("inverse events");
        let blocks: Vec<(Kind, u32)> = events[first_reverted..]
            .iter()
            .filter(|event| matches!(event.kind, Kind::BlockApplied | Kind::BlockReverted))
            // The chain goes on while this is read: only the blocks up to `again` are judged.
            .filter(|event| event.kind == Kind::BlockReverted || event.height <= again)
            .map(|event| (event.kind, event.height))
            .collect();
        let mut expected = vec![(Kind::BlockReverted, top), (Kind::BlockReverted, top - 1)];
        expected.extend((top - 1..=again).map(|height| (Kind::BlockApplied, height)));
        assert_eq!(blocks, expected);
    }
    // The same log over the wire: a client that asks `GET /api/events` from the start reads the
    // events in the order the log holds them, the reorganisation among them, and the status and a
    // search answer from the same index.
    {
        use heartwood_indexer::sse::EventReader;
        let address = indexing.http_addr().expect("the indexer serves HTTP");
        let log: Vec<(u64, &'static str)> = {
            let index = indexing.index.lock().unwrap();
            EventReader::open(index.path())
                .unwrap()
                .after(0, 1_000_000)
                .unwrap()
                .iter()
                .map(|event| (event.id, event.kind.name()))
                .collect()
        };
        let last = log.last().expect("events").0;
        let text = read_events(address, "/api/events?after=0", &format!("id: {last}\n")).await;
        let got: Vec<(u64, String)> = text
            .split("\n\n")
            .filter_map(|frame| {
                let id = frame.lines().find_map(|line| line.strip_prefix("id: "))?;
                let name = frame
                    .lines()
                    .find_map(|line| line.strip_prefix("event: "))?;
                Some((id.parse().ok()?, name.to_owned()))
            })
            .take_while(|(id, _)| *id <= last)
            .collect();
        let want: Vec<(u64, String)> = log
            .iter()
            .map(|(id, name)| (*id, (*name).to_owned()))
            .collect();
        assert_eq!(got, want);
        let network = serde_json::json!({
            "blockchain": "iceroot", "network": config.crypto.network.name,
        });
        let (status, answer) = super::api_post(
            address,
            "/api/indexer/status",
            &serde_json::json!({ "network_identifier": network }),
        )
        .await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer["chain_id"], config.crypto.network.chain_id);
        let (status, answer) = super::api_post(
            address,
            "/api/name/list",
            &serde_json::json!({ "network_identifier": network, "limit": 1 }),
        )
        .await;
        assert_eq!(status, 200, "{answer}");
        let names = answer["names"].as_array().unwrap();
        assert_eq!(names.len(), 1);
        assert!(names[0]["name"].is_string() && names[0]["holder"].is_string());
        assert_eq!(names[0]["registration_height"], 1);
        assert_eq!(names[0]["validator"], true);
        let (status, answer) = super::api_post(
            address,
            "/api/search/blocks",
            &serde_json::json!({ "network_identifier": network, "limit": 1 }),
        )
        .await;
        assert_eq!(status, 200, "{answer}");
        assert!(answer["total_count"].as_u64().unwrap() >= u64::from(again));
    }
    {
        let index = indexing.index.lock().unwrap();
        let tip = index.tip().unwrap().unwrap().height;
        assert_eq!(index.count("blocks").unwrap(), u64::from(tip));
        // Every balance the index derived equals the state's: the observer checked it at each
        // block, and none halted it.
        assert_ne!(
            index.status().unwrap().state,
            heartwood_indexer::IndexState::Halted
        );
    }

    // An index that is behind the node's store (an older copy of the file, or blocks the index
    // never saved) cannot be filled in from the store: the store goes back to the index's tip and
    // the blocks come again from the relay.
    indexing.stop(Ok(())).await.expect("a clean stop");
    {
        let mut index = Index::open(&index_path(&config.paths.data)).unwrap();
        // The tip is read from the file once the indexer has stopped: the chain goes on while it
        // stops, and the index may have taken a block in between.
        let top = index.tip().unwrap().unwrap().height;
        assert_eq!(index.revert_to(top - 3).unwrap(), 3);
    }
    let indexing = indexing_at(&config, i_ip, i_port).await;
    assert!(indexing.health.failure().is_none());
    let current = a.handle.committed().tip.height;
    until("the index to catch up with the relay", 60, || {
        index_height(&indexing) >= current
    })
    .await;
    until("the stores to show the tip the index reached", 60, || {
        super::id_at(&a, current).is_some() && node_id_at(&indexing, current).is_some()
    })
    .await;
    for height in 1..=current {
        assert_eq!(
            index_id_at(&indexing, height),
            super::id_at(&a, height),
            "block {height}"
        );
        assert_eq!(
            index_id_at(&indexing, height),
            node_id_at(&indexing, height)
        );
    }
    assert!(indexing.health.failure().is_none());

    // An index that is gone while the node's store holds the chain cannot be filled in from the
    // store at all: the start finds it, says so in the status and does not follow.
    indexing.stop(Ok(())).await.expect("a clean stop");
    std::fs::remove_dir_all(config.paths.data.join("indexer")).unwrap();
    let indexing = indexing_at(&config, i_ip, i_port).await;
    {
        let index = indexing.index.lock().unwrap();
        let status = index.status().unwrap();
        assert_eq!(status.state, heartwood_indexer::IndexState::Halted);
        assert_eq!(status.halt.unwrap().code, "behind_store");
    }
    assert!(indexing.health.failure().is_some());
    // The process stays up with its history: only a signal ends it.
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            indexing.wait(std::future::pending())
        )
        .await
        .is_err()
    );
    // Follow the same path as a live process that stops fetching after a halt.
    // The status service stays up until explicitly asked to exit.
    let mut status = indexing.serving.follower.subscribe();
    indexing.serving.follower.stop();
    tokio::time::timeout(Duration::from_secs(10), async {
        while status.changed().await.is_ok() {}
    })
    .await
    .expect("the follower stopped");
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            indexing.serving.wait(std::future::pending())
        )
        .await
        .is_err()
    );
    let ended = indexing.serving.wait(async {}).await;
    indexing.stop(ended).await.expect("a clean stop");
    forger.stop().await;
    a.stop(Ok(())).await.expect("a clean stop");
}

/// A relay of the core role whose forger makes a chain, and the indexer that follows it.
struct Followed {
    _tree_a: Tree,
    _tree: Tree,
    a: super::Serving,
    forger: super::Attached,
    config: RelayConfig,
    at: (Ipv4Addr, u16),
}

/// The relay of `name` at the block 4, with its forger at work, and the indexer that is to follow
/// it, not started. The addresses end in `octets`; the relay asks its peers for their
/// transactions every `tx_poll` when that is given.
async fn followed(name: &str, octets: (u8, u8), tx_poll: Option<Duration>) -> Followed {
    let epoch = iso(now_seconds() - 1);
    let shape = Shape {
        block_time: Some(4),
        ..Shape::default()
    };
    let (tree_a, _) = tree_shaped(&format!("{name}-relay"), &epoch, &shape);
    let ip = |octet| Ipv4Addr::new(127, 0, 0, octet);
    let (a_ip, i_ip) = (ip(octets.0), ip(octets.1));
    let (a_port, i_port) = (free_port(a_ip), free_port(i_ip));
    let extras = crate::app::relay::Extras {
        tx_poll,
        ..Default::default()
    };
    let config_a = core_profile(&tree_a);
    let (a, plan) = super::transactions::serving_with(&config_a, a_ip, a_port, true, extras).await;
    let forger = attach(plan, &a).await;
    reach(&a, 4).await;
    let relay_id = a.relay.transport.node_id.to_hex();
    let (tree, config) = indexer_tree(name, &epoch, &shape, (a_ip, a_port, &relay_id));
    Followed {
        _tree_a: tree_a,
        _tree: tree,
        a,
        forger,
        config,
        at: (i_ip, i_port),
    }
}

impl Followed {
    /// The indexer started.
    async fn start(&self) -> Indexing {
        indexing_at(&self.config, self.at.0, self.at.1).await
    }

    /// Wait for the index to hold the relay's tip of now.
    async fn caught_up(&self, indexing: &Indexing) -> u32 {
        let tip = self.a.handle.committed().tip.height;
        until("the index to reach the relay's tip", 60, || {
            index_height(indexing) >= tip
        })
        .await;
        tip
    }

    async fn stop(self) {
        self.forger.stop().await;
        self.a.stop(Ok(())).await.expect("a clean stop");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_indexer_whose_index_has_no_room_ends_and_follows_again_after_a_start() {
    let chain = followed("indexer-no-room", (83, 84), None).await;
    let indexing = chain.start().await;
    chain.caught_up(&indexing).await;
    assert_eq!(indexing.health.failure(), None);
    // The index may not grow: a block to come does not fit.
    {
        let index = indexing.index.lock().unwrap();
        let number = |sql: &str| -> i64 {
            (index.connection())
                .query_row(sql, [], |row| row.get(0))
                .unwrap()
        };
        let pages = number("PRAGMA page_count");
        assert_eq!(number(&format!("PRAGMA max_page_count = {pages}")), pages);
    }
    until("a block the index has no room for", 90, || {
        indexing.health.failure().is_some()
    })
    .await;
    let ended = tokio::time::timeout(
        Duration::from_secs(10),
        indexing.wait(std::future::pending()),
    )
    .await
    .expect("an indexer whose index has no room ends, for its service manager to start it again");
    let error = indexing.stop(ended).await.expect_err("an error");
    assert!(error.to_string().contains("full"), "{error}");

    // The index has room again: the next start follows, block for block.
    let indexing = chain.start().await;
    let later = chain.a.handle.committed().tip.height + 1;
    reach(&chain.a, later).await;
    let tip = chain.caught_up(&indexing).await;
    assert_eq!(indexing.health.failure(), None);
    until("the relay's store to show its tip", 60, || {
        super::id_at(&chain.a, tip).is_some()
    })
    .await;
    for height in 1..=tip {
        assert_eq!(
            index_id_at(&indexing, height),
            super::id_at(&chain.a, height),
            "block {height}"
        );
    }
    indexing.stop(Ok(())).await.expect("a clean stop");
    chain.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_that_cannot_read_or_write_a_store_ends_and_takes_no_block_back() {
    use heartwood_blockchain::rollback;
    let chain = followed("indexer-unread", (85, 86), None).await;
    let indexing = chain.start().await;
    reach(&chain.a, 7).await;
    chain.caught_up(&indexing).await;
    let store = indexing.serving.view.store.clone();
    until("the indexer's store to show block 7", 60, || {
        store.block_id_at(7).unwrap().is_some()
    })
    .await;
    drop(store);
    indexing.stop(Ok(())).await.expect("a clean stop");
    let prepared = || prepared_at(&chain.config, chain.at.0, chain.at.1);
    let height = |prepared: &crate::app::relay::Prepared| prepared.restored.state.height();

    // The node's store is behind the index, and the index does not give the id at the store's tip.
    let node = {
        let mut prepared = prepared();
        let plan = rollback::plan_on(
            prepared.store.database(),
            (None, Some(2)),
            height(&prepared),
            &chain.config.crypto.milestones,
        )
        .expect("a rollback of two blocks");
        rollback::roll_back(prepared.chain.plain_store_mut().unwrap(), &plan)
            .expect("two blocks back");
        plan.target
    };
    let file = index_path(&chain.config.paths.data);
    let edit = |id: &[u8]| -> Vec<u8> {
        let db = rusqlite::Connection::open(&file).unwrap();
        let held = db
            .query_row("SELECT id FROM blocks WHERE height = ?1", [node], |row| {
                row.get(0)
            })
            .unwrap();
        let set = "UPDATE blocks SET id = ?1 WHERE height = ?2";
        assert_eq!(db.execute(set, rusqlite::params![id, node]).unwrap(), 1);
        held
    };
    let id = edit(&[7; 5]);
    let first = prepared();
    assert_eq!(height(&first), node);
    let ended = Indexing::start(&chain.config, first).await.map(drop);
    let left = prepared();
    assert_eq!(height(&left), node, "the store went back: {ended:?}");
    drop(left);
    let error = ended.expect_err("a start that cannot read the index");
    assert!(error.to_string().contains("malformed row"), "{error}");
    edit(&id);

    // The index is behind the store, and another process holds the store.
    assert!(Index::open(&file).unwrap().revert_to(node - 1).unwrap() >= 1);
    let second = prepared();
    let path = chain.config.paths.data.join("database/blockchain.db");
    let held = rusqlite::Connection::open(path).unwrap();
    held.execute_batch("BEGIN IMMEDIATE").unwrap();
    // The way back waits five seconds for the store. Two seconds later it can be written again.
    let released = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(7));
        held.execute_batch("ROLLBACK").unwrap();
    });
    let ended = Indexing::start(&chain.config, second).await.map(drop);
    released.join().unwrap();
    let error = ended.expect_err("a start whose store takes no write");
    assert!(error.to_string().contains("locked"), "{error}");

    // Both can be used again: the next start follows.
    let indexing = chain.start().await;
    chain.caught_up(&indexing).await;
    assert_eq!(indexing.health.failure(), None);
    indexing.stop(Ok(())).await.expect("a clean stop");
    chain.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_asks_an_indexer_for_transactions_and_offers_it_one_keeps_its_connection() {
    use heartwood_p2p::node_services::{NodeServices, NodeUnavailable};
    let poll = Duration::from_millis(300);
    let chain = followed("indexer-asked", (87, 88), Some(poll)).await;
    let indexing = chain.start().await;
    chain.caught_up(&indexing).await;
    let server = &indexing.serving.relay.server;
    let relay = std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 87));
    let sessions = || server.sessions_of(relay);
    until("the relay's connection to the indexer", 60, || {
        !sessions().is_empty()
    })
    .await;
    let before = sessions();
    // Ten times the interval at which the relay asks.
    tokio::time::sleep(poll * 10).await;
    assert_eq!(sessions(), before, "the relay asked for transactions");
    let next = chain.a.handle.committed().tip.height + 1;
    let transaction = super::transactions::transfer(&chain._tree_a, 0, 1, next, None);
    let (status, answer) = super::api_post(
        chain.a.api_addr().expect("the relay serves its API"),
        "/api/transaction/submit",
        &serde_json::json!({
            "network_identifier": super::network_identifier(&chain.config),
            "transactions": [{ "signed_transaction": hex::encode(&transaction) }],
        }),
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    let offers = &chain.a.relay.services.announce;
    until("the offer to the indexer", 20, || offers.offered() >= 1).await;
    tokio::time::sleep(poll * 10).await;
    assert_eq!(sessions(), before, "the relay offered a transaction");
    assert_eq!(server.ban_reason(relay), None);
    let id = chain.a.relay.transport.node_id.0;
    assert_eq!(server.node_ban_reason(id), None);

    // The question of a forger still fails: it must not read an empty list as an empty pool.
    let services = &indexing.serving.relay.services;
    let asked = services.collate(true, Vec::new()).await;
    assert_eq!(asked.map(drop), Err(NodeUnavailable::Stopped));
    let asked = services.collate(false, Vec::new()).await.expect("answered");
    assert_eq!((asked.pool_size, asked.transactions.len()), (0, 0));
    indexing.stop(Ok(())).await.expect("a clean stop");
    chain.stop().await;
}

#[test]
fn a_start_saves_the_genesis_block_once_and_takes_blocks_the_node_never_kept_back() {
    use heartwood_blockchain::CommitObserver;
    use heartwood_indexer::{BlockRecord, ChainPin, Health, IndexerObserver, Ingest};
    use std::sync::Arc;

    let genesis = crate::app::testing::genesis(1);
    let scratch = crate::app::testing::Scratch::new("indexer-reconcile");
    let pin = ChainPin {
        chain_id: genesis.network.chain_id,
        genesis_hash: genesis.network.genesis_hash.unwrap(),
        ceremony_id: genesis.ceremony_id,
    };
    let index = heartwood_indexer::follower::open(&scratch.path().join("i.sqlite"), &pin).unwrap();
    let health = Health::new();
    let ingest = Ingest::new(Arc::new(genesis.milestones.clone()));
    let mut observer = IndexerObserver::new(
        Arc::clone(&index),
        ingest,
        genesis.block.bytes.clone(),
        health.clone(),
    );
    // The first start saves the genesis block; a start again changes nothing.
    observer.restarted(&genesis.state);
    observer.restarted(&genesis.state);
    assert!(health.failure().is_none(), "{:?}", health.failure());
    let tip = index.lock().unwrap().tip().unwrap().unwrap();
    assert_eq!((tip.height, tip.id), (1, *genesis.block.id.as_bytes()));
    assert_eq!(index.lock().unwrap().count("block_events").unwrap(), 1);
    // A block the index saved before a crash that the node's store did not outlive is taken back.
    let ahead = BlockRecord {
        height: 2,
        id: [2; 32],
        previous: tip.id,
        timestamp: 8,
        version: 1,
        producer: [7; 32],
        round: 1,
        payload_length: 0,
        size: 300,
        total_fee: 0,
        reward: 0,
        burned_fees: 0,
        forger_payout: 0,
        payload_root: [0; 32],
        witness_root: [0; 32],
        economics_hash: [0; 32],
        missed: Vec::new(),
        transactions: Vec::new(),
        block_operations: Vec::new(),
        credits: Vec::new(),
        votes: Vec::new(),
        terms: Vec::new(),
        registrations: Vec::new(),
        keys: Vec::new(),
        nonces: Vec::new(),
        rounds: Vec::new(),
        statuses: Vec::new(),
        weights: Vec::new(),
        finality: None,
        assets: Default::default(),
    };
    index.lock().unwrap().apply(&ahead, |_| Ok(())).unwrap();
    observer.restarted(&genesis.state);
    assert!(health.failure().is_none());
    let index = index.lock().unwrap();
    assert_eq!(index.tip().unwrap().unwrap().height, 1);
    assert_eq!(index.count("blocks").unwrap(), 1);
    assert_eq!(index.count("block_events").unwrap(), 3);
}

/// What comes again at each start halts the indexer and does not end the process: the halt is
/// noted for the status, and the history is still served. An index that is behind the node's store
/// is in the test of the whole life of an indexer above.
#[test]
fn a_halt_that_a_start_finds_again_is_noted_and_does_not_end_the_process() {
    use heartwood_blockchain::{
        BlockSink, CommitObserver, IncomingBlock, NoSink, Refused, Verdict,
    };
    use heartwood_crypto::genesis::devnet::address_of_seed;
    use heartwood_indexer::{ChainPin, Health, IndexerObserver, IndexerSink, Ingest};
    use std::sync::{Arc, OnceLock};

    let genesis = crate::app::testing::genesis(1);
    let scratch = crate::app::testing::Scratch::new("indexer-halts");
    let pin = ChainPin {
        chain_id: genesis.network.chain_id,
        genesis_hash: genesis.network.genesis_hash.unwrap(),
        ceremony_id: genesis.ceremony_id,
    };
    let milestones = Arc::new(genesis.milestones.clone());
    let opened = |name: &str| {
        let file = scratch.path().join(format!("{name}.sqlite"));
        heartwood_indexer::follower::open(&file, &pin).unwrap()
    };
    let halted = |name: &str, index: &heartwood_indexer::Shared, health: &Health| {
        let failure = health.subscribe().borrow().clone().expect(name);
        assert!(!failure.storage, "{name}: {}", failure.reason);
        let noted: Vec<u8> = (index.lock().unwrap().connection())
            .query_row(
                "SELECT value FROM meta WHERE key = 'halt_code'",
                [],
                |row| row.get(0),
            )
            .expect(name);
        String::from_utf8(noted).unwrap()
    };
    // Each change is made in an index that holds nothing or, with `true`, the genesis block.
    let paid = address_of_seed(&genesis.seeds.accounts[0].seed);
    let balance = format!(
        "INSERT INTO balances VALUES (x'{}', zeroblob(32), 0, x'{:032x}')",
        hex::encode(paid.as_bytes()),
        1
    );
    let refusing = "CREATE TEMP TRIGGER refusing BEFORE INSERT ON main.blocks
                    BEGIN SELECT RAISE(ABORT, 'refused'); END";
    for (name, held, change, code) in [
        ("a broken constraint", false, refusing, "index_error"),
        ("another balance", false, balance.as_str(), "reconciliation"),
        (
            "another block",
            true,
            "UPDATE blocks SET id = zeroblob(32)",
            "diverged",
        ),
        (
            "a malformed row",
            true,
            "UPDATE blocks SET id = zeroblob(5)",
            "index_error",
        ),
    ] {
        let index = opened(name);
        let observer = |health: &Health| {
            IndexerObserver::new(
                Arc::clone(&index),
                Ingest::new(Arc::clone(&milestones)),
                genesis.block.bytes.clone(),
                health.clone(),
            )
        };
        if held {
            let health = Health::new();
            observer(&health).restarted(&genesis.state);
            assert_eq!(health.failure(), None, "{name}");
        }
        (index.lock().unwrap().connection().execute_batch(change)).unwrap();
        let health = Health::new();
        observer(&health).restarted(&genesis.state);
        assert_eq!(halted(name, &index, &health), code, "{name}");
    }

    // A block of the relay that the state rules refuse.
    let index = opened("refused");
    let (health, relay) = (Health::new(), Arc::new(OnceLock::new()));
    let sink = IndexerSink::new(
        Arc::clone(&index),
        milestones,
        health.clone(),
        Arc::new(NoSink),
        Arc::clone(&relay),
    );
    let _ = relay.set(Arc::new(|_: &[u8]| true) as heartwood_indexer::FromRelay);
    let bytes = genesis.block.bytes.clone();
    sink.refused(Refused {
        block: &IncomingBlock { bytes },
        from_forger: false,
        verdict: Verdict::InvalidBlock,
        code: Some("bad_reward"),
    });
    assert_eq!(halted("refused", &index, &health), "bad_reward");
}

#[test]
fn an_indexer_follows_exactly_one_relay_with_its_node_id() {
    let epoch = iso(now_seconds() - 1);
    let shape = Shape::default();
    let relay = (Ipv4Addr::new(127, 0, 0, 31), 1_u16, "ab".repeat(32));
    let (tree, config) = indexer_tree("indexer-one", &epoch, &shape, (relay.0, relay.1, &relay.2));
    assert!(check_one_relay(&config).is_ok());
    // No relay, or two, is a mistake that stops the start.
    tree.peers(&[]);
    let none = tree.load_as(ProfileRole::Indexer);
    assert!(check_one_relay(&none).is_err());
    let entry = |ip: &str| serde_json::json!({"ip": ip, "port": 1, "nodeId": relay.2});
    tree.peers(&[entry("127.0.0.31"), entry("127.0.0.32")]);
    assert!(check_one_relay(&tree.load_as(ProfileRole::Indexer)).is_err());
    // A relay with no node id cannot be dialed pinned.
    tree.peers(&[serde_json::json!({"ip": "127.0.0.31", "port": 1})]);
    assert!(check_one_relay(&tree.load_as(ProfileRole::Indexer)).is_err());
}

/// The indexer knows its relay by the address the dial reads, however the entry writes it, and does
/// not start with an entry that is no single address, which it could never dial.
#[test]
fn an_indexer_knows_its_relay_however_its_address_is_written() {
    let relay = Ipv4Addr::new(127, 0, 0, 31);
    let id = "ab".repeat(32);
    let (tree, _) = indexer_tree(
        "indexer-spellings",
        &iso(now_seconds() - 1),
        &Shape::default(),
        (relay, 1, &id),
    );
    let written = |ip: &str| {
        tree.peers(&[serde_json::json!({"ip": ip, "port": 1, "nodeId": id})]);
        tree.load_as(ProfileRole::Indexer)
    };
    let mut wrong = Vec::new();
    for ip in [
        "127.0.0.31",
        "127.0.0.037",
        "127.000.0.31",
        "::ffff:127.0.0.31",
        "::127.0.0.31",
        "::ffff:7f00:1f",
    ] {
        let config = written(ip);
        assert!(check_one_relay(&config).is_ok(), "{ip}");
        let read = crate::app::indexer::relay_ip(&config);
        if read != Some(relay.into()) {
            wrong.push((ip, read));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
    for ip in ["127.0.0.31/32", "127.0.0.08"] {
        let refused = check_one_relay(&written(ip)).expect_err(ip).to_string();
        assert!(refused.contains(&format!("{ip:?}")), "{refused}");
        assert!(refused.contains("write one address"), "{refused}");
    }
}

/// The indexer keeps the instance's chain store and its start runs the relay's: the marker that
/// `heartwood state clear` writes for the instance (whose directories the command resolves from
/// the token and the network, for every role) is honoured by the indexer's start as by a relay's:
/// the saved states are cleared, the marker is removed and the stored chain is replayed.
#[test]
fn the_indexers_start_honours_the_marker_of_state_clear() {
    use heartwood_blockchain::{ReplayReason, RestorePath};
    use heartwood_cli::recovery::{Marker, request};
    let epoch = iso(now_seconds() - 1);
    let relay = (Ipv4Addr::new(127, 0, 0, 31), 1_u16, "ab".repeat(32));
    let (tree, config) = indexer_tree(
        "indexer-state-clear-marker",
        &epoch,
        &Shape::default(),
        (relay.0, relay.1, &relay.2),
    );
    drop(prepare(&config, &RelayRun::default()).expect("a first start"));
    // The instance as `heartwood state clear` resolves it (the relay's), with its run directory
    // made as the process lock makes it.
    let instance = heartwood_cli::seams::Instance {
        token: config.token.clone(),
        network: config.network.clone(),
        role: heartwood_cli::Role::Relay,
        paths: config.paths.clone(),
    };
    heartwood_cli::supervisor::run_dir(&instance).unwrap();
    let marker = request(
        &instance,
        Marker::ClearSavedStates,
        true,
        &mut std::io::stdin(),
    )
    .unwrap();
    assert_eq!(marker, config.replay_marker());
    let prepared = prepare(&config, &RelayRun::default()).expect("the start");
    assert_eq!(prepared.restored.path, RestorePath::Replayed);
    assert_eq!(prepared.restored.reason, Some(ReplayReason::NoState));
    assert_eq!(prepared.restored.state, *tree.genesis.state);
    assert!(!marker.exists(), "the marker is removed");
}

/// The child of the startup test. The process has its own signals and logger.
#[test]
fn indexer_child() {
    use crate::app::indexer::{IndexerError, run_indexer};
    use crate::commands::indexer::IndexerRun;
    let Ok(mode) = std::env::var("HEARTWOOD_TEST_INDEXER_CHILD") else {
        return;
    };
    let result = run_indexer(&IndexerRun {
        token: Some("t".into()),
        network: Some("devnet".into()),
        ..IndexerRun::default()
    });
    if mode == "refuse" {
        assert!(
            matches!(
                &result,
                Err(IndexerError::Index(heartwood_indexer::IndexError::SchemaVersion { found, .. })) if found == "5"
            ),
            "{result:?}"
        );
    } else {
        result.unwrap();
    }
}

#[tokio::test]
async fn an_indexer_refuses_an_old_history_before_upgrade_and_stops_during_start_and_after_readiness()
 {
    use rusqlite::Connection;
    use std::fs;
    use std::process::{Child, Command};
    struct Process(Child);
    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    impl Process {
        fn stop(&self) {
            assert!(
                Command::new("kill")
                    .args(["-TERM", &self.0.id().to_string()])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        async fn joined(mut self) {
            until("the indexer to exit cleanly", 15, || {
                self.0.try_wait().unwrap().is_some()
            })
            .await;
            assert!(self.0.wait().unwrap().success());
        }
    }
    let (tree, config) = indexer_tree(
        "indexer-start-stop",
        &iso(now_seconds() - 1),
        &Shape::default(),
        (Ipv4Addr::new(127, 0, 0, 31), 1, &"ab".repeat(32)),
    );
    let data = &config.paths.data;
    let pid = data.join("run/indexer.pid");
    let history = index_path(data);
    let primary = heartwood_database::Settings::in_data_dir(data).path;
    let http = crate::options::indexer(&config.entry(crate::config::Package::Indexer), None)
        .unwrap()
        .unwrap()
        .address;
    let p2p = Ipv4Addr::new(127, 0, 2, 31);
    let start = |mode: &str| {
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .env_clear()
            .current_dir(tree.root.path())
            .args([
                "--exact",
                "app::loopback::indexer::indexer_child",
                "--nocapture",
            ])
            .env("HEARTWOOD_TEST_INDEXER_CHILD", mode)
            .env("HOME", tree.root.path())
            .env("TMPDIR", tree.root.path())
            .env("HEARTWOOD_P2P_HOST", p2p.to_string())
            .env("HEARTWOOD_P2P_PORT", free_port(p2p).to_string())
            .env("TOKIO_WORKER_THREADS", "2");
        for kind in ["CONFIG", "DATA", "CACHE", "LOG", "TEMP"] {
            child.env(
                format!("HEARTWOOD_PATH_{kind}"),
                tree.root.path().join(kind.to_lowercase()),
            );
        }
        Process(child.spawn().unwrap())
    };
    fs::create_dir_all(primary.parent().unwrap()).unwrap();
    fs::create_dir_all(history.parent().unwrap()).unwrap();
    let db = Connection::open(&primary).unwrap();
    let (old, _) = heartwood_database::connection::SCHEMA
        .split_once("-- @@ version 4 @@")
        .unwrap();
    db.execute_batch(old).unwrap();
    db.execute_batch("PRAGMA user_version=3").unwrap();
    drop(db);
    let chain = fs::read(&primary).unwrap();
    Connection::open(&history)
        .unwrap()
        .execute_batch("PRAGMA user_version=5")
        .unwrap();
    let previous = fs::read(&history).unwrap();
    start("refuse").joined().await;
    assert_eq!(fs::read(&history).unwrap(), previous);
    assert_eq!(fs::read(&primary).unwrap(), chain);
    fs::remove_file(&history).unwrap();

    // Keep the startup between the signal handler and the primary writer until SIGTERM.
    let blocker = Connection::open(&history).unwrap();
    blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let early = start("run");
    until("the startup lock", 15, || pid.is_file()).await;
    early.stop();
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(blocker);
    early.joined().await;
    assert!(!pid.exists());
    assert_eq!(fs::read(&primary).unwrap(), chain);

    // The very same directories now start, stop after readiness and start cleanly again.
    for attempt in 0..2 {
        if attempt == 1 {
            // The last run might have stopped with an up-to-date relay at this very height.
            let index = Index::open(&history).unwrap();
            index.set_relay(1, true).unwrap();
            assert_eq!(
                index.status().unwrap().state,
                heartwood_indexer::IndexState::Following
            );
        }
        let running = start("run");
        until("the indexer's HTTP listener", 30, || {
            std::net::TcpStream::connect(http).is_ok()
        })
        .await;
        let request = serde_json::json!({
            "network_identifier": {"blockchain":"iceroot", "network": config.crypto.network.name},
        });
        let (code, status) = super::api_post(http, "/api/indexer/status", &request).await;
        assert_eq!(code, 200, "{status}");
        assert!(status.get("relay").is_none(), "{status}");
        assert_eq!(status["state"], "catching_up");
        let (code, network) = super::api_post(http, "/api/network/status", &request).await;
        assert_eq!(code, 200, "{network}");
        assert_eq!(network["sync_status"]["synced"], false);
        assert!(network["sync_status"].get("target_index").is_none());
        running.stop();
        running.joined().await;
        assert!(!pid.exists());
    }
}
