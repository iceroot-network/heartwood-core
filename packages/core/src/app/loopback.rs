//! A relay and a forger in one process over loopback, with the node thread, a store in a
//! temporary directory and the wire's TLS harness: nothing here listens on a port of its own
//! choosing, there is no devnet and no long run.
//!
//! The chain is the development genesis of one seat, so every block opens a round: the relay
//! asks for the attestation of the round after the one the forger last saw at each block, which
//! is the case that the forger's schedule must answer (it is told the round of the relay's reply
//! before the relay polls). The forger holds the validator's consensus key; the relay hosts the
//! validator and presents the node key the validator registered. The epoch of the network is a
//! second before the test starts, so the tip is current and the first slot comes within a block
//! time.

use std::net::Ipv4Addr;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use heartwood_kernel::Clock;

use heartwood_cli::config_forger::{self, ValidatorFlags};
use heartwood_crypto::genesis::devnet::address_of_seed;
use heartwood_forger::seams::{Deadline, RelayLink};
use heartwood_p2p::identity as node_key;
use heartwood_p2p_wire::internal::NetworkStateStatus;
use heartwood_primitives::{Address, Hrp};

use super::forger::{self, Attached, Plan};
use super::relay::{Serving, prepare};
use super::testing::{Shape, Tree, genesis_shaped, hex};
use crate::commands::relay::RelayRun;
use crate::config::{Package, RelayConfig};
use heartwood_cli::Role;

mod activation;
#[cfg(test)]
mod digest;
mod facts;
mod failover;
mod indexer;
mod offline;
mod posted;
mod reseed;
mod schedule;
mod transactions;
mod upkeep_reseed;

/// The date and time of `unix` seconds as ISO 8601 text in UTC.
fn iso(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let rest = unix.rem_euclid(86_400);
    // The civil date of a day count (Howard Hinnant's algorithm).
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

fn now_seconds() -> i64 {
    heartwood_kernel::SystemClock.now_ms().div_euclid(1_000)
}

#[test]
fn the_date_text_is_the_iso_date_of_the_second() {
    assert_eq!(iso(0), "1970-01-01T00:00:00Z");
    assert_eq!(iso(1_767_225_600), "2026-01-01T00:00:00Z");
    assert_eq!(iso(1_793_461_583), "2026-10-31T15:46:23Z");
}

/// The tree of a one-seat devnet whose epoch is a second ago, with the key files of its one
/// validator: the validator's consensus seed in `validators.json` and the node key it registered.
fn tree(name: &str) -> (Tree, Address) {
    tree_shaped(name, &iso(now_seconds() - 1), &Shape::default())
}

/// [`tree`] over the epoch `epoch` and the milestones of `shape`.
fn tree_shaped(name: &str, epoch: &str, shape: &Shape) -> (Tree, Address) {
    tree_seated(name, epoch, shape, 1)
}

/// [`tree_shaped`] for a network of `seats` validators: the node key is the first seat's, and the
/// tree's forger holds the consensus key of every seat, because a forger forges only when its
/// relay counts a quorum of the seated validators online, and its own are what it counts.
fn tree_seated(name: &str, epoch: &str, shape: &Shape, seats: u8) -> (Tree, Address) {
    tree_of(name, genesis_shaped(seats, epoch, shape))
}

/// The tree of `genesis`, as [`tree_seated`] makes it.
fn tree_of(name: &str, genesis: super::testing::Genesis) -> (Tree, Address) {
    let tree = Tree::of(name, genesis);
    let order = tree.genesis.state.round().order().to_vec();
    let seated = *order.first().unwrap();
    let seeds = &tree.genesis.seeds;
    let held = |who: Address| {
        (seeds.validators.iter())
            .find(|validator| address_of_seed(&validator.account) == who)
            .expect("the seated validator is one of the fixture's")
    };
    let flags: Vec<ValidatorFlags> = (order.iter())
        .map(|who| ValidatorFlags {
            address: Some(who.to_text(Hrp::Tice)),
            consensus_seed: Some(hex(&held(*who).consensus)),
            ..ValidatorFlags::default()
        })
        .collect();
    config_forger::write(&tree.config(), &flags, false).unwrap();
    node_key::write_seed(&tree.config(), &held(seated).node).unwrap();
    (tree, seated)
}

/// The configuration of the core role: the profile lists a forger entry, as a core's does.
fn core_profile(tree: &Tree) -> RelayConfig {
    let mut config = tree.load();
    config
        .entries
        .insert(Package::Forger, serde_json::json!({}));
    config
}

#[test]
fn the_core_roles_forger_opens_its_keys_with_the_unlocker_of_the_node_key() {
    let (tree, _) = tree("one-passphrase");
    let config = core_profile(&tree);
    let unlock = crate::unlock::Unlocker::new(None);
    let plan = forger::plan_with(Role::Core, &config, &unlock).expect("a core's forger");
    assert!(plan.shares(&unlock), "one unlocker, so one question");
    // The relay role has no forger to share it with.
    assert!(forger::plan_with(Role::Relay, &config, &unlock).is_none());
}

/// The relay's configuration read, its checks made, and the listener moved to loopback. The
/// forger's address is not allowed by hand: the core role's start adds it
/// ([`super::forger::Plan::prepare_relay`]), as `launch` does, from an empty list.
async fn serving(config: &RelayConfig) -> (Serving, Option<Plan>) {
    serving_api(config, None).await
}

/// [`serving`] with the node API served on `api`.
async fn serving_api(
    config: &RelayConfig,
    api: Option<heartwood_api::ApiConfig>,
) -> (Serving, Option<Plan>) {
    let run = RelayRun::default();
    let mut prepared = prepare(config, &run).expect("a relay in order");
    prepared.api = api;
    prepared.p2p.host = "127.0.0.1".parse().unwrap();
    prepared.p2p.port = 0;
    prepared.p2p.remote_access = Vec::new();
    // The server refuses a post longer than the pool's count before it reaches the pool.
    assert_eq!(
        prepared.p2p.max_transactions_per_request,
        prepared.pool.max_transactions_per_request
    );
    let plan = forger::plan(Role::Core, config, &run);
    if let Some(plan) = &plan {
        plan.prepare_relay(&mut prepared.p2p);
    }
    let serving = Serving::start(config, prepared, 0)
        .await
        .expect("a relay that serves");
    (serving, plan)
}

/// The forger of the core role, started as `launch` starts it: from its plan, on loopback, with
/// the relay's node id pinned.
async fn attach(plan: Option<Plan>, serving: &Serving) -> Attached {
    forger::attach(plan.expect("the profile lists a forger"), serving)
        .await
        .expect("a forger that starts")
}

/// Wait for the committed tip to reach `height`.
async fn reach(serving: &Serving, height: u32) {
    let mut committed = serving.handle.subscribe();
    let waiting = committed.wait_for(|view| view.tip.height >= height);
    tokio::time::timeout(Duration::from_secs(60), waiting)
        .await
        .unwrap_or_else(|_| panic!("the chain did not reach height {height} in 60 seconds"))
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_serves_a_forger_forges_and_the_node_thread_applies_and_commits_its_blocks() {
    let (tree, validator) = tree("loopback-forge");
    let config = core_profile(&tree);
    let (relay, plan) = serving(&config).await;
    let attached = attach(plan, &relay).await;

    // The forger's block is applied and committed by the relay's node thread.
    reach(&relay, 2).await;
    let view = relay.handle.committed();
    let tip = view.tip;
    let block = view.last_blocks.last().expect("the tip is kept");
    assert_eq!(block.block.height, tip.height);
    assert_eq!(block.block.id, *tip.id.as_bytes());
    assert_eq!(block.block.producer, *validator.as_bytes());
    assert_eq!(
        relay.view.store.block_id_at(tip.height).unwrap(),
        Some(*tip.id.as_bytes())
    );
    // What the client and the server read is the same tip, in the wire's form.
    let mut published = relay.view.published();
    for _ in 0..100 {
        if published.committed.tip.height >= tip.height {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        published = relay.view.published();
    }
    assert!(published.committed.tip.height >= tip.height);
    let wire_tip = published.tip().expect("a tip in the wire's form");
    assert_eq!(wire_tip.height(), published.committed.tip.height);
    assert_eq!(wire_tip.id, published.committed.tip.id);

    // getCurrentRound and getNetworkState through the real gate answer the forger.
    let round = attached.client().get_round().await.expect("a round");
    assert_eq!(round.validators.len(), 1);
    assert!(round.current >= 2, "the round after the first block");
    // The validator attests for each new round, so the gate opens a moment after a block.
    let mut state = None;
    for _ in 0..200 {
        let asked = attached
            .client()
            .get_network_state(false, Deadline::after(Duration::from_secs(10)))
            .await
            .expect("a network state");
        let open = asked.status == NetworkStateStatus::Default;
        state = Some(asked);
        if open {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let state = state.unwrap();
    assert_eq!(state.status, NetworkStateStatus::Default);
    assert_eq!(state.quorum_details.has_quorum, 1);

    // The relay asks the forger to attest the round after the one the forger last saw (every
    // block opens a round here); the forger's schedule was told the round of the relay's reply
    // before the relay polled, so it answers, and the attestation counts at the node's round.
    let chain: Arc<dyn heartwood_p2p::ChainView> = relay.view.clone();
    let mut counted = false;
    for _ in 0..300 {
        let store = relay.relay.attestation.store();
        counted = store.counts(chain.as_ref(), &validator);
        if counted {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(counted, "the validator's attestation of the round counts");
    assert!(matches!(relay.handle.status(), Ok(status) if status.height >= 2));

    attached.stop().await;
    relay.stop(Ok(())).await.expect("a clean stop");
}

/// The attestation the forger posts over its link shows the validator online in the record the
/// pool reads for `ERR_OFFLINE`, as an attestation a peer presents does: a node that hosts a
/// validator's forger would otherwise refuse every vote for that validator.
/// On a chain by slot a validator with no signing record and no block is refused until the
/// operator states that it never signed: the core role's forger takes the statement of
/// `core run` as `forger run` takes it, and forges the validator's first slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_core_role_signs_a_never_signed_validators_first_slot_on_a_chain_by_slot() {
    let genesis = super::testing::genesis_by_slot(1, &iso(now_seconds() - 1));
    let (tree, validator) = tree_of("loopback-core-never-signed", genesis);
    let mut config = core_profile(&tree);
    config.never_signed = Some(vec![validator.to_text(Hrp::Tice)]);
    let (relay, plan) = serving(&config).await;
    let attached = attach(plan, &relay).await;
    reach(&relay, 2).await;
    let view = relay.handle.committed();
    let block = view.last_blocks.last().expect("the tip is kept");
    assert_eq!(block.block.producer, *validator.as_bytes());
    attached.stop().await;
    relay.stop(Ok(())).await.expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attestation_the_forger_posts_shows_its_validator_online_in_the_nodes_record() {
    let (tree, validator) = tree("loopback-online");
    let config = core_profile(&tree);
    let (relay, plan) = serving(&config).await;
    let attached = attach(plan, &relay).await;
    reach(&relay, 2).await;

    let mut shown = false;
    for _ in 0..300 {
        shown = {
            let record = relay.online.lock().unwrap_or_else(PoisonError::into_inner);
            record.version(validator.as_bytes()).is_some()
        };
        if shown {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let chain: Arc<dyn heartwood_p2p::ChainView> = relay.view.clone();
    let kept = relay
        .relay
        .attestation
        .store()
        .counts(chain.as_ref(), &validator);
    assert!(
        shown,
        "the validator is online in the node's record (its attestation is kept by the store: {kept})"
    );

    attached.stop().await;
    relay.stop(Ok(())).await.expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_reopens_the_same_state_and_the_last_block_can_be_taken_back() {
    let (tree, _) = tree("loopback-restart");
    let config = core_profile(&tree);
    let (relay, plan) = serving(&config).await;
    let attached = attach(plan, &relay).await;
    reach(&relay, 2).await;
    attached.stop().await;
    // The forger is gone; wait until the node holds no block, then read the tip: nothing is in
    // flight, so the restart must bring back exactly this chain.
    let mut queue = relay.handle.queue_status();
    tokio::time::timeout(
        Duration::from_secs(30),
        queue.wait_for(|status| status.queued == 0 && !status.running),
    )
    .await
    .expect("the queue to be idle")
    .unwrap();
    let before = relay.handle.committed();
    let tip = before.tip;
    relay.stop(Ok(())).await.expect("a clean stop");

    // A second start on the same directories restores the stored state.
    let again = prepare(&config, &RelayRun::default()).expect("a relay in order");
    assert_eq!(again.restored.state.height(), tip.height);
    assert_eq!(again.restored.state.tip().id, tip.id);
    drop(again);
    let (relay, _) = serving(&config).await;
    let after = relay.handle.committed();
    assert_eq!(after.tip.height, relay.handle.status().unwrap().height);
    assert_eq!(after.tip.id, tip.id);
    assert_eq!(after.tip.height, tip.height);
    assert_eq!(
        relay.view.store.block_id_at(tip.height).unwrap(),
        Some(*tip.id.as_bytes())
    );

    // The last block is taken back: the state, the stored tip and the view follow.
    let top = after.tip.height;
    assert_eq!(relay.handle.remove_blocks(1).await, Ok(1));
    let removed = relay.handle.committed();
    assert_eq!(removed.tip.height, top - 1);
    assert_eq!(
        relay.view.store.block_id_at(top).unwrap(),
        None,
        "the stored tip is the earlier one"
    );
    assert_eq!(
        relay.view.store.block_id_at(top - 1).unwrap(),
        Some(*removed.tip.id.as_bytes())
    );
    relay.stop(Ok(())).await.expect("a clean stop");
}

// ---- the node API served by a relay of the core role ------------------------------------------

/// One `POST` to the API at `address`: the status and the JSON body of the answer. The request is
/// an ordinary one (the content type of the specification and a body of the route's own fields).
async fn api_post(
    address: std::net::SocketAddr,
    path: &str,
    body: &serde_json::Value,
) -> (u16, serde_json::Value) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let body = body.to_string();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = tokio::net::TcpStream::connect(address)
        .await
        .expect("the API accepts a connection");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("a request");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.expect("an answer");
    let text = String::from_utf8(answer).expect("text");
    let (head, payload) = text.split_once("\r\n\r\n").expect("a head and a body");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("a status");
    let chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let payload = if chunked {
        unchunk(payload)
    } else {
        payload.to_owned()
    };
    (
        status,
        serde_json::from_str(&payload).expect("a JSON answer"),
    )
}

/// The body of a chunked answer.
fn unchunk(payload: &str) -> String {
    let mut rest = payload;
    let mut body = String::new();
    while let Some((size, after)) = rest.split_once("\r\n") {
        let size = usize::from_str_radix(size.trim(), 16).expect("a chunk size");
        if size == 0 {
            break;
        }
        body.push_str(&after[..size]);
        rest = &after[size + 2..];
    }
    body
}

fn network_identifier(config: &RelayConfig) -> serde_json::Value {
    serde_json::json!({ "blockchain": "iceroot", "network": config.crypto.network.name })
}

/// The API on loopback, any free port, the rate limit left on.
fn api_on_loopback() -> heartwood_api::ApiConfig {
    heartwood_api::ApiConfig::new((Ipv4Addr::LOCALHOST, 0).into())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_serves_its_api_from_the_store_and_the_committed_view_and_stops_it_first() {
    let (tree, validator) = tree("loopback-api");
    let config = core_profile(&tree);
    let (relay, plan) = serving_api(&config, Some(api_on_loopback())).await;
    let address = relay.api_addr().expect("the API is served");
    let network = network_identifier(&config);
    let attached = attach(plan, &relay).await;
    reach(&relay, 3).await;

    // The status names the tip and the sync state of the relay.
    let (status, answer) = api_post(
        address,
        "/api/network/status",
        &serde_json::json!({ "network_identifier": network }),
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    let height = answer["current_block_identifier"]["index"]
        .as_u64()
        .unwrap();
    assert!(height >= 3, "{answer}");
    assert_eq!(
        answer["genesis_block_identifier"]["hash"],
        serde_json::json!(heartwood_primitives::hex::encode(
            relay.handle.committed().last_blocks[0].block.id.as_slice()
        ))
    );

    // The forger stops and the node settles: from here nothing moves, and every answer is of one
    // tip that the store and the committed view both hold.
    attached.stop().await;
    let mut queue = relay.handle.queue_status();
    tokio::time::timeout(
        Duration::from_secs(30),
        queue.wait_for(|status| status.queued == 0 && !status.running),
    )
    .await
    .expect("the queue to be idle")
    .unwrap();
    let tip = relay.handle.committed().tip;

    // The balance the API shows is the stored account's: the same record, read here on a reader
    // of the same file.
    let settings = heartwood_database::Settings::in_data_dir(&config.paths.data);
    let stored = {
        let mut reader = heartwood_database::Reader::open(&settings).expect("a reader");
        let snapshot = reader.snapshot().expect("a snapshot");
        let record = heartwood_database::StateRead::account_record(&snapshot, validator.as_bytes())
            .expect("a read")
            .expect("the validator's account");
        heartwood_state::persist::decode_account(validator, &record).expect("an account")
    };
    let (status, answer) = api_post(
        address,
        "/api/account/balance",
        &serde_json::json!({
            "network_identifier": network,
            "account_identifier": { "address": validator.to_text(Hrp::Tice) },
        }),
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["block_identifier"]["index"], tip.height);
    assert_eq!(
        answer["balances"][0]["value"],
        stored
            .balance(heartwood_primitives::AssetId::ROOT)
            .units()
            .to_string()
    );

    // A block by index and by hash, the genesis block among them, is the stored block.
    for index in 1..=tip.height {
        let expected = relay
            .view
            .store
            .block_id_at(index)
            .unwrap()
            .expect("stored");
        let (status, answer) = api_post(
            address,
            "/api/block",
            &serde_json::json!({
                "network_identifier": network,
                "block_identifier": { "index": index },
            }),
        )
        .await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(
            answer["block"]["block_identifier"]["hash"],
            heartwood_primitives::hex::encode(&expected)
        );
    }

    // The validators come with the ranking the node took at the round's snapshot.
    let (status, answer) = api_post(
        address,
        "/api/validator/list",
        &serde_json::json!({ "network_identifier": network, "offset": 0, "limit": 10 }),
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["total_count"], 1);
    assert_eq!(answer["validators"][0]["ranking"]["rank"], 1);
    assert_eq!(answer["validators"][0]["ranking"]["seated"], true);

    // The pool is read through the node thread: nothing is held.
    let (status, answer) = api_post(
        address,
        "/api/mempool",
        &serde_json::json!({ "network_identifier": network }),
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["transaction_identifiers"], serde_json::json!([]));

    // The API stops with the relay, before the rest: the port is closed afterwards.
    relay.stop(Ok(())).await.expect("a clean stop");
    assert!(
        tokio::net::TcpStream::connect(address).await.is_err(),
        "the API no longer accepts connections"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_to_the_api_that_does_nothing_is_closed_at_the_idle_time_from_the_options() {
    use tokio::io::AsyncReadExt;
    let (tree, _) = tree("loopback-api-idle");
    let config = core_profile(&tree);
    let mut api = api_on_loopback();
    api.limits.idle_timeout = Duration::from_secs(1);
    let (relay, _plan) = serving_api(&config, Some(api)).await;
    let address = relay.api_addr().expect("the API is served");
    let mut quiet = tokio::net::TcpStream::connect(address)
        .await
        .expect("the API accepts a connection");
    // The client sends nothing: the relay closes the connection once the idle time has passed.
    let mut read = [0_u8; 16];
    let closed = tokio::time::timeout(Duration::from_secs(10), quiet.read(&mut read))
        .await
        .expect("the connection to be closed within ten seconds");
    assert!(matches!(closed, Ok(0) | Err(_)), "{closed:?}");
    relay.stop(Ok(())).await.expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reads_while_the_forger_commits_are_of_one_tip_or_answer_unavailable() {
    let (tree, validator) = tree("loopback-api-race");
    let config = core_profile(&tree);
    // The test reads as fast as it can: the rate limit would answer for the node.
    let mut api = api_on_loopback();
    api.rate_limit.enabled = false;
    let (relay, plan) = serving_api(&config, Some(api)).await;
    let address = relay.api_addr().expect("the API is served");
    let network = network_identifier(&config);
    let attached = attach(plan, &relay).await;
    // Reads run from the start of the chain until it has grown by a few blocks: each answer is
    // either a 200 whose balance belongs to the block it names (one value per block, every time
    // that block is named) or the retriable `unavailable`; nothing in between.
    let mut seen: std::collections::BTreeMap<u64, String> = std::collections::BTreeMap::new();
    let mut answered = 0_u32;
    let mut last_index = 0_u64;
    let started = tokio::time::Instant::now();
    while last_index < 5 && started.elapsed() < Duration::from_secs(60) {
        let (status, answer) = api_post(
            address,
            "/api/account/balance",
            &serde_json::json!({
                "network_identifier": network,
                "account_identifier": { "address": validator.to_text(Hrp::Tice) },
            }),
        )
        .await;
        match status {
            200 => {
                answered += 1;
                let index = answer["block_identifier"]["index"].as_u64().unwrap();
                let value = answer["balances"][0]["value"].as_str().unwrap().to_owned();
                if let Some(earlier) = seen.insert(index, value.clone()) {
                    assert_eq!(earlier, value, "two balances for block {index}");
                }
                last_index = index;
            }
            503 => {
                assert_eq!(answer["retriable"], true, "{answer}");
            }
            other => panic!("status {other}: {answer}"),
        }
    }
    attached.stop().await;
    assert!(answered > 0, "no read was answered");
    assert!(last_index >= 5, "the chain did not grow while reading");
    relay.stop(Ok(())).await.expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocks_older_than_the_committed_view_keeps_come_from_the_store() {
    let (tree, _) = tree("loopback-api-old");
    let config = core_profile(&tree);
    let (relay, plan) = serving_api(&config, None).await;
    let attached = attach(plan, &relay).await;
    reach(&relay, 3).await;
    attached.stop().await;
    let mut queue = relay.handle.queue_status();
    tokio::time::timeout(
        Duration::from_secs(30),
        queue.wait_for(|status| status.queued == 0 && !status.running),
    )
    .await
    .expect("the queue to be idle")
    .unwrap();
    // A committed view that kept only the tip: every older block must be read from the store.
    let full = relay.handle.committed();
    let mut thin = (*full).clone();
    thin.last_blocks = vec![Arc::clone(full.last_blocks.last().expect("the tip"))];
    let (_sender, committed) = tokio::sync::watch::channel(Arc::new(thin));
    let settings = heartwood_database::Settings::in_data_dir(&config.paths.data);
    let views = super::api_views::ApiViews::new(super::api_views::ViewParts {
        committed,
        node: relay.handle.clone(),
        readers: Arc::new(heartwood_database::ReaderPool::open(&settings, 2).expect("readers")),
        online: Arc::default(),
        max_per_request: 40,
        peers: Arc::new(super::api_views::NoPeers),
        announce: Arc::clone(&relay.relay.services.announce),
    });
    use heartwood_api::views::ChainView;
    for stored in &full.last_blocks {
        let height = stored.block.height;
        let by_height = views.block_at(height).await.expect("a read");
        assert_eq!(
            by_height.as_deref(),
            Some(stored.as_ref()),
            "height {height}"
        );
        let by_id = views.block_by_id(stored.block.id).await.expect("a read");
        assert_eq!(by_id.as_deref(), Some(stored.as_ref()), "height {height}");
    }
    // Beyond the tip of the view, and the height 0, are not blocks.
    let beyond = full.tip.height + 1;
    assert_eq!(views.block_at(beyond).await.expect("a read"), None);
    assert_eq!(views.block_at(0).await.expect("a read"), None);
    assert_eq!(views.block_by_id([7; 32]).await.expect("a read"), None);
    relay.stop(Ok(())).await.expect("a clean stop");
}

// ---- the follower: two relays, the forger's version across activations, the seed list ----------

/// A free port on `ip`: bound and released, so the relay that takes it next finds it free.
fn free_port(ip: Ipv4Addr) -> u16 {
    std::net::TcpListener::bind((ip, 0))
        .and_then(|listener| listener.local_addr())
        .expect("a free port")
        .port()
}

/// Wait up to `seconds` for `done`.
async fn until(what: &str, seconds: u64, mut done: impl FnMut() -> bool) {
    let limit = tokio::time::Instant::now() + Duration::from_secs(seconds);
    while !done() {
        assert!(
            tokio::time::Instant::now() < limit,
            "waited {seconds} seconds for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// [`serving`] for a relay of its own address: `ip` and `port` (the devnet's addressing, so peers
/// on other loopback addresses are peers and this one is not its own peer), the forger's host
/// allowed.
async fn serving_at(config: &RelayConfig, ip: Ipv4Addr, port: u16) -> (Serving, Option<Plan>) {
    let run = RelayRun::default();
    let mut prepared = prepare(config, &run).expect("a relay in order");
    prepared.p2p.host = ip.into();
    prepared.p2p.port = port;
    prepared.p2p.addressing = heartwood_p2p::devnet::Addressing::Alias { address: ip.into() };
    prepared.p2p.remote_access = vec!["127.0.0.1".to_owned()];
    let plan = forger::plan(Role::Core, config, &run);
    if let Some(plan) = &plan {
        plan.prepare_relay(&mut prepared.p2p);
    }
    let serving = Serving::start(config, prepared, 0)
        .await
        .expect("a relay that serves");
    (serving, plan)
}

/// The id of the block at `height` in the store of `relay`.
fn id_at(relay: &Serving, height: u32) -> Option<[u8; 32]> {
    relay.view.store.block_id_at(height).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_relay_boots_empty_discovers_the_first_downloads_follows_and_restarts() {
    let epoch = iso(now_seconds() - 1);
    let shape = Shape {
        block_time: Some(4),
        ..Shape::default()
    };
    let (tree_a, _) = tree_shaped("follow-a", &epoch, &shape);
    let (a_ip, b_ip) = (Ipv4Addr::new(127, 0, 0, 11), Ipv4Addr::new(127, 0, 0, 12));
    let (a_port, b_port) = (free_port(a_ip), free_port(b_ip));
    let config_a = core_profile(&tree_a);
    let (a, plan) = serving_at(&config_a, a_ip, a_port).await;
    let forger = attach(plan, &a).await;
    reach(&a, 4).await;
    // A has met nobody: its own forger's blocks are not blocks from outside, so it has not
    // synced with a network, however current its tip is.
    until("the lone relay to be synced by its tip", 30, || {
        a.view.published().synced
    })
    .await;
    assert!(a.relay.services.links.first_synced.get().is_none());

    // B is a relay of the same network that has nothing but the genesis block, a node key of its
    // own and A's address and node id as its seed.
    let genesis_b = genesis_shaped(1, &epoch, &shape);
    assert_eq!(
        genesis_b.network.genesis_hash,
        tree_a.genesis.network.genesis_hash
    );
    let tree_b = Tree::of("follow-b", genesis_b);
    heartwood_cli::node_key::generate(&tree_b.config(), false).unwrap();
    tree_b.peers(&[serde_json::json!({
        "ip": a_ip.to_string(), "port": a_port, "nodeId": a.relay.transport.node_id.to_hex(),
    })]);
    let config_b = tree_b.load();
    let (b, _) = serving_at(&config_b, b_ip, b_port).await;
    assert_eq!(b.handle.committed().tip.height, 1, "B starts empty");

    // B discovers A, downloads, verifies, applies and commits: its chain is A's up to a common
    // height, block for block.
    let at = a.handle.committed().tip.height;
    reach(&b, at).await;
    for height in 1..=at {
        assert_eq!(id_at(&b, height), id_at(&a, height), "block {height}");
    }
    assert!(b.relay.monitor.peer_count() >= 1, "B knows A");
    assert!(
        b.follower.status().downloaded > 0,
        "the blocks were downloaded"
    );
    // B reports synced, and its first sync is armed only now: after the boot, with blocks from
    // outside.
    until("B to report synced", 30, || b.view.published().synced).await;
    until("B's first sync", 30, || {
        b.relay.services.links.first_synced.get().is_some()
    })
    .await;
    assert!(b.follower.status().booted && b.follower.status().synced);

    // A forges again: B receives the block A broadcasts (it arrives by postBlock, so it is B's
    // last block ping), and its tip follows within a few slots.
    let next = a.handle.committed().tip.height + 2;
    reach(&a, next).await;
    reach(&b, next).await;
    assert_eq!(id_at(&b, next), id_at(&a, next));
    until("B to hear a block A posted", 30, || {
        b.relay.services.links.pings.get().is_some()
    })
    .await;
    let ping = b.relay.services.links.pings.get().unwrap();
    assert!(!ping.from_forger, "a peer's block, not a forger's");
    assert_eq!(id_at(&a, ping.height), Some(*ping.id.as_bytes()));

    // B restarts on its directories: the same chain, and it keeps following.
    let mut queue = b.handle.queue_status();
    tokio::time::timeout(
        Duration::from_secs(30),
        queue.wait_for(|status| status.queued == 0 && !status.running),
    )
    .await
    .expect("B's queue to be idle")
    .unwrap();
    let before = b.handle.committed().tip;
    b.stop(Ok(())).await.expect("a clean stop");
    let (b, _) = serving_at(&config_b, b_ip, b_port).await;
    let restored = b.handle.committed().tip;
    assert!(restored.height >= before.height);
    assert_eq!(id_at(&b, before.height), Some(*before.id.as_bytes()));
    let later = a.handle.committed().tip.height + 2;
    reach(&a, later).await;
    reach(&b, later).await;
    assert_eq!(id_at(&b, later), id_at(&a, later));

    forger.stop().await;
    b.stop(Ok(())).await.expect("a clean stop");
    a.stop(Ok(())).await.expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forger_that_starts_after_two_activations_learns_the_relays_version_and_forges() {
    // Protocol versions 2, 3 and 4 take force at heights 3, 5 and 7.
    let activations = vec![(3, 2), (5, 3), (7, 4)];
    let shape = Shape {
        block_time: Some(4),
        activations: activations.clone(),
    };
    let (tree, _) = tree_shaped("activations", &iso(now_seconds() - 1), &shape);
    let config = core_profile(&tree);
    let chain = {
        let identity = tree.genesis.network.genesis_hash.unwrap();
        heartwood_primitives::ChainIdentity {
            chain_id: tree.genesis.network.chain_id,
            genesis_hash: identity,
            hrp: Hrp::Tice,
        }
    };
    let stated = |tip: u32| heartwood_forger::client::LinkFacts::at(&activations, chain, tip);

    let (relay, plan) = serving(&config).await;
    let forger = attach(plan, &relay).await;
    // The first forger states the version of height 1 and is accepted: the relay is there too.
    assert_eq!(
        forger.client().stated(0).map(|f| f.protocol_version),
        Some(1)
    );
    assert_eq!(forger.client().hello_refusals(), 0, "accepted at once");
    // It forges across the activations of versions 2 and 3 on the link it made at height 1:
    // the relay accepts a forger one activation behind, and the forger links again with the
    // relay's tip when the round is refused.
    reach(&relay, 6).await;
    forger.stop().await;
    let mut queue = relay.handle.queue_status();
    tokio::time::timeout(
        Duration::from_secs(30),
        queue.wait_for(|status| status.queued == 0 && !status.running),
    )
    .await
    .expect("the queue to be idle")
    .unwrap();
    let tip = relay.handle.committed().tip.height;
    assert!(tip >= 6 && stated(tip).protocol_version >= 3);

    // A forger that starts now states version 1 first, which the relay (at version 3 or 4, two
    // or more activations on) refuses; it goes through its milestones' versions, is accepted,
    // learns the tip and forges the next block.
    let plan = forger::plan(Role::Core, &config, &RelayRun::default());
    let again = attach(plan, &relay).await;
    reach(&relay, tip + 1).await;
    assert!(
        again.client().hello_refusals() >= 1,
        "the relay refused the first guess and the forger moved on"
    );
    until("the new link to learn the tip", 30, || {
        again
            .client()
            .stated(0)
            .is_some_and(|facts| facts.protocol_version >= 3)
    })
    .await;
    let learned = again.client().stated(0).unwrap();
    let top = relay.handle.committed().tip.height;
    assert!(
        learned == stated(top) || learned == stated(top.saturating_sub(1)),
        "the facts at the relay's tip: {learned:?} against {:?}",
        stated(top)
    );

    // A link that is lost is made again with the facts last learned (not the first guess), so
    // the relay, two or more activations ahead of the first guess, accepts it at once, and the
    // forger goes on forging.
    let refused = again.client().hello_refusals();
    relay.relay.server.close_forger_sessions();
    reach(&relay, top + 2).await;
    assert_eq!(
        again.client().hello_refusals(),
        refused,
        "the reconnect states the learned facts: no hello is refused"
    );
    assert!(
        again.client().stated(0).unwrap().protocol_version >= 3,
        "a reconnect states what the tip last said"
    );
    again.stop().await;
    relay.stop(Ok(())).await.expect("a clean stop");
}

/// A connection that fails at once.
fn failing_connect() -> crate::seed_refresh::Connect {
    Box::new(|_target| Box::pin(async { Err(std::io::Error::other("no route to the site")) }))
}

/// A connection that never answers.
fn silent_connect() -> crate::seed_refresh::Connect {
    Box::new(|_target| Box::pin(std::future::pending()))
}

/// A connection to a site that answers with the seed list `body`.
fn serving_connect(body: String) -> crate::seed_refresh::Connect {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    Box::new(move |_target| {
        let reply = format!("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{body}");
        Box::pin(async move {
            let (near, mut far) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let mut request = vec![0u8; 512];
                let _ = far.read(&mut request).await;
                let _ = far.write_all(reply.as_bytes()).await;
                let _ = far.shutdown().await;
            });
            Ok(Box::new(near) as Box<dyn heartwood_p2p::transport::Stream>)
        })
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_seed_list_that_cannot_be_fetched_changes_nothing_and_does_not_hold_the_start() {
    for (name, connect) in [
        ("fails", failing_connect()),
        ("never answers", silent_connect()),
    ] {
        let (tree, _) = tree(&format!("seeds-{}", name.replace(' ', "-")));
        // The release lists one seed (nothing listens there).
        tree.peers(&[serde_json::json!({
            "ip": "127.0.0.77", "port": 1, "nodeId": hex(&[7u8; 32]),
        })]);
        let config = core_profile(&tree);
        let started = tokio::time::Instant::now();
        let (mut relay, plan) = serving(&config).await;
        // The fetch is started once, in the background, as the relay starts.
        relay.refresh_seeds(connect, super::seed_start::SEED_LIST_URL);
        // A second request to fetch changes nothing: the fetch is made once.
        relay.refresh_seeds(failing_connect(), super::seed_start::SEED_LIST_URL);
        let attached = attach(plan, &relay).await;
        // The relay serves and forges on time with the release's seeds ...
        reach(&relay, 2).await;
        assert!(started.elapsed() < Duration::from_secs(20), "{name}");
        assert_eq!(relay.relay.monitor.peer_count(), 0, "{name}");
        // ... the failed fetch has ended with nothing; the other is still waiting.
        if name == "fails" {
            until(name, 5, || {
                relay.seed_refresh().is_some_and(|fetch| fetch.finished())
            })
            .await;
        }
        assert_eq!(
            relay.seed_refresh().is_some_and(|fetch| fetch.finished()),
            name == "fails",
            "{name}"
        );
        // ... and the release's seed is still the only seed it has.
        let mut seeds = Vec::new();
        relay
            .relay
            .monitor
            .extend_seeds(|held| {
                seeds = held.iter().map(|seed| seed.ip.clone()).collect();
                0
            })
            .await;
        assert_eq!(seeds, ["127.0.0.77"], "{name}");
        // Stop does not wait for a fetch that never answers.
        let stopping = tokio::time::Instant::now();
        attached.stop().await;
        relay.stop(Ok(())).await.expect("a clean stop");
        assert!(stopping.elapsed() < Duration::from_secs(15), "{name}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fetched_seed_list_only_adds_seeds_and_never_changes_a_pinned_one() {
    let (tree, _) = tree("seeds-added");
    let (pinned_ip, new_ip, moved_ip) = ("127.0.0.77", "127.0.0.78", "127.0.0.79");
    let pinned_id = [7u8; 32];
    tree.peers(&[serde_json::json!({
        "ip": pinned_ip, "port": 1, "nodeId": hex(&pinned_id),
    })]);
    let config = core_profile(&tree);
    let (mut relay, plan) = serving(&config).await;
    // The list names a new seed, the pinned node at another address (which is dropped) and a
    // second id for the pinned address (which is only learned).
    let body = serde_json::json!([
        {"ip": new_ip, "port": 2, "nodeId": hex(&[8u8; 32])},
        {"ip": moved_ip, "port": 3, "nodeId": hex(&pinned_id)},
        {"ip": pinned_ip, "port": 1, "nodeId": hex(&[9u8; 32])},
    ])
    .to_string();
    relay.refresh_seeds(serving_connect(body), super::seed_start::SEED_LIST_URL);
    until("the fetch to end", 20, || {
        relay.seed_refresh().is_some_and(|fetch| fetch.finished())
    })
    .await;
    let known = &relay.relay.known;
    let id_of = |ip: &str| known.get(ip.parse().unwrap()).map(|(id, _)| id.0);
    assert_eq!(id_of(new_ip), Some([8u8; 32]), "the new seed is known");
    assert_eq!(
        id_of(pinned_ip),
        Some(pinned_id),
        "the pinned seed is as it was"
    );
    assert_eq!(
        id_of(moved_ip),
        None,
        "the pinned node is not moved to another address"
    );
    let attached = attach(plan, &relay).await;
    reach(&relay, 2).await;
    attached.stop().await;
    relay.stop(Ok(())).await.expect("a clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_with_no_seed_starts_alone_only_where_a_chain_may_begin() {
    use heartwood_blockchain::follower::Network;
    let (tree, _) = tree("no-seed");
    let config = core_profile(&tree);
    let (relay, plan) = serving(&config).await;
    let attached = attach(plan, &relay).await;
    reach(&relay, 2).await;
    let monitor = Arc::clone(&relay.relay.monitor);
    // A development network, or a node told to start a new network, starts alone with a warning ...
    let alone = super::follow::MonitorNetwork {
        monitor: Arc::clone(&monitor),
        may_start_alone: true,
    };
    assert!(alone.boot().await.is_ok());
    // ... anywhere else an empty seed list is a mistake and the boot ends with the error.
    let anywhere = super::follow::MonitorNetwork {
        monitor,
        may_start_alone: false,
    };
    assert!(anywhere.boot().await.is_err());
    attached.stop().await;
    relay.stop(Ok(())).await.expect("a clean stop");
}
