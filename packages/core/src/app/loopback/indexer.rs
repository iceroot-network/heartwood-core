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
    let plugins = serde_json::json!([
        package("logger"),
        package("state"),
        package("database"),
        package("transactions"),
        {"package": "heartwood-p2p", "options": {"skipDiscovery": true, "ignoreMinimumNetworkReach": true}},
        package("blockchain"),
        // The server of the routes and the event stream, on a free loopback port of its own.
        {"package": "heartwood-indexer", "options": {"server": {"http": {
            "host": "127.0.0.1", "port": free_port(Ipv4Addr::LOCALHOST),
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

/// The indexer started at `ip:port` on loopback.
async fn indexing_at(config: &RelayConfig, ip: Ipv4Addr, port: u16) -> Indexing {
    let mut prepared = prepare(config, &RelayRun::default()).expect("an indexer in order");
    prepared.p2p.host = ip.into();
    prepared.p2p.port = port;
    prepared.p2p.addressing = heartwood_p2p::devnet::Addressing::Alias { address: ip.into() };
    prepared.p2p.remote_access = vec!["127.0.0.1".to_owned()];
    Indexing::start(config, prepared)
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
            .env("HEARTWOOD_P2P_HOST", "127.0.0.1")
            .env(
                "HEARTWOOD_P2P_PORT",
                free_port(Ipv4Addr::LOCALHOST).to_string(),
            )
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
