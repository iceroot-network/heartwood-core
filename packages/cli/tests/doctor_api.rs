//! The relay's API read: the address rule, the request budget, the answers of the API (rate limit
//! included), and the readers against the answers the API writes (`docs/spec/api.md`, section 4).
//! The answers are the stored ones of the route corpus (the `tour` chain), plain and well formed.

mod doctor_support;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use heartwood_cli::HttpError;
use heartwood_cli::doctor::seams::{ChainFacts, RelayFacts};
use heartwood_cli::doctor::sources::api::{
    ApiActivation, ApiContext, ApiNetwork, MAX_REQUESTS, api_address, fetch, peers_of, read_block,
    read_network, read_network_configuration, read_network_status, read_node_version, status_of,
    syncing_of, tip_of,
};
use heartwood_cli::doctor::view::{Budget, Reason, Source, Unknown};
use heartwood_cli::http::Response;
use heartwood_kernel::clock::ManualClock;
use heartwood_kernel::log::Level;
use serde_json::{Value, json};

use doctor_support::{FakeApi, NOW_MS};

const LIST: &str = include_str!("fixtures/doctor/api/network-list.json");
const STATUS: &str = include_str!("fixtures/doctor/api/network-status.json");
const STATUS_PEERS: &str = include_str!("fixtures/doctor/api/network-status-peers.json");

const OPTIONS: &str = include_str!("fixtures/doctor/api/network-options.json");
const CONFIGURATION: &str = include_str!("fixtures/doctor/api/network-configuration.json");
const BLOCK_2: &str = include_str!("fixtures/doctor/api/block-2.json");
const BLOCK_NOT_FOUND: &str = include_str!("fixtures/doctor/api/block-not-found.json");

const LIST_PATH: &str = "/api/network/list";
const STATUS_PATH: &str = "/api/network/status";
const OPTIONS_PATH: &str = "/api/network/options";
const CONFIGURATION_PATH: &str = "/api/network/configuration";
const BLOCK_PATH: &str = "/api/block";

fn relay(api: Option<SocketAddr>) -> RelayFacts {
    RelayFacts {
        p2p: SocketAddr::from(([192, 0, 2, 1], 4001)),
        api,
        remote_access: Vec::new(),
        minimum_network_reach: 20,
        file_log_level: Level::Info,
        warnings: Vec::new(),
        env_names: Vec::new(),
        chain: ChainFacts {
            genesis_hash: "7d1c0b3a5e9f2468a0c1e3d5b7f92468ace02468bdf13579acef13579bdf2468"
                .to_owned(),
            chain_id: 27_668,
            epoch_ms: 1_767_225_600_000,
            block_time_s: 8,
            active_validators: 53,
            election_upgrade: None,
        },
        store_file: PathBuf::from("/nodes/node1/data/blockchain.db"),
    }
}

fn ok(body: &str) -> Result<Response, HttpError> {
    Ok(Response {
        status: 200,
        body: body.as_bytes().to_vec(),
    })
}

fn refused(code: u16, body: &str) -> Result<Response, HttpError> {
    Ok(Response {
        status: code,
        body: body.as_bytes().to_vec(),
    })
}

fn status(code: u16) -> Result<Response, HttpError> {
    Ok(Response {
        status: code,
        body: Vec::new(),
    })
}

fn network() -> ApiNetwork {
    ApiNetwork {
        network: "iceroot-devnet".to_owned(),
    }
}

/// A run: the fake API, the clock and the budget.
struct Run {
    api: FakeApi,
    clock: ManualClock,
    budget: Budget,
    address: SocketAddr,
}

impl Run {
    fn new() -> Run {
        Run {
            api: FakeApi::default(),
            clock: ManualClock::new(NOW_MS),
            budget: Budget::new(NOW_MS, Duration::from_secs(60)),
            address: SocketAddr::from(([127, 0, 0, 1], 4003)),
        }
    }

    fn answer(&mut self, path: &str, answer: Result<Response, HttpError>) {
        self.api.answers.insert(path.to_owned(), answer);
    }

    fn context(&self) -> ApiContext<'_> {
        ApiContext {
            api: &self.api,
            address: self.address,
            budget: &self.budget,
            clock: &self.clock,
        }
    }

    fn requests(&self) -> usize {
        self.api.requests.borrow().len()
    }
}

fn reason<T: std::fmt::Debug>(result: Result<T, Unknown>) -> Reason {
    let error = result.expect_err("an unknown");
    assert_eq!(error.source, Source::Api);
    error.reason
}

/// The `tour` status answer with `sync_status` replaced and `peers` set when given.
fn status_with(sync: Value, peers: Option<Value>) -> String {
    let mut answer: Value = serde_json::from_str(STATUS).expect("the stored answer");
    answer["sync_status"] = sync;
    if let Some(peers) = peers {
        answer["peers"] = peers;
    }
    answer.to_string()
}

#[test]
fn a_429_is_unknown_as_rate_limited_and_is_never_retried() {
    let mut run = Run::new();
    run.answer(STATUS_PATH, status(429));
    let read = read_network_status(&run.context(), &network());
    assert_eq!(reason(read), Reason::RateLimited);
    assert_eq!(run.requests(), 1);
    assert_eq!(run.budget.requests_taken(), 1);
    // The error that carries the status gives the same answer.
    let mut run = Run::new();
    run.answer(
        STATUS_PATH,
        Err(HttpError::Status {
            address: run.address,
            path: STATUS_PATH.to_owned(),
            status: 429,
        }),
    );
    let read = read_network_status(&run.context(), &network());
    assert_eq!(reason(read), Reason::RateLimited);
    assert_eq!(run.requests(), 1);
}

#[test]
fn every_read_takes_one_request_and_none_is_repeated_after_a_rate_limit() {
    let mut run = Run::new();
    for path in [LIST_PATH, STATUS_PATH] {
        run.answer(path, status(429));
    }
    assert_eq!(reason(read_network(&run.context())), Reason::RateLimited);
    let read = read_network_status(&run.context(), &network());
    assert_eq!(reason(read), Reason::RateLimited);
    assert_eq!(run.requests(), 2);
}

#[test]
fn a_run_sends_at_most_twelve_requests() {
    let mut run = Run::new();
    run.answer(STATUS_PATH, ok(STATUS));
    for _ in 0..MAX_REQUESTS {
        assert!(read_network_status(&run.context(), &network()).is_ok());
    }
    assert_eq!(run.requests(), MAX_REQUESTS as usize);
    for _ in 0..5 {
        let read = read_network_status(&run.context(), &network());
        assert_eq!(reason(read), Reason::ApiBudget);
        assert_eq!(
            reason(fetch(&run.context(), "/block", &json!({}))),
            Reason::ApiBudget
        );
    }
    // The refused ones were never sent.
    assert_eq!(run.requests(), 12);
    assert_eq!(run.budget.requests_taken(), 12);
}

#[test]
fn a_run_past_its_time_sends_no_request() {
    let run = Run::new();
    run.clock.set(NOW_MS + 61_000);
    let read = read_network_status(&run.context(), &network());
    assert_eq!(reason(read), Reason::RunBudget);
    assert_eq!(run.requests(), 0);
}

#[test]
fn the_network_is_asked_with_an_empty_object_and_named_in_every_later_request() {
    let mut run = Run::new();
    run.answer(LIST_PATH, ok(LIST));
    run.answer(STATUS_PATH, ok(STATUS));
    let named = read_network(&run.context()).expect("the network");
    assert_eq!(named, network());
    read_network_status(&run.context(), &named).expect("the status");
    let requests = run.api.requests.borrow();
    let paths: Vec<&str> = requests.iter().map(|(_, path)| path.as_str()).collect();
    assert_eq!(paths, [LIST_PATH, STATUS_PATH]);
    let bodies = run.api.bodies.borrow();
    let sent: Vec<Value> = bodies
        .iter()
        .map(|body| serde_json::from_str(body).expect("JSON"))
        .collect();
    assert_eq!(sent[0], json!({}));
    assert_eq!(
        sent[1],
        json!({ "network_identifier": { "blockchain": "iceroot", "network": "iceroot-devnet" } })
    );
}

#[test]
fn the_status_the_api_writes_is_read_into_the_typed_answers() {
    let mut run = Run::new();
    run.answer(STATUS_PATH, ok(STATUS));
    let read = read_network_status(&run.context(), &network()).expect("status");
    assert_eq!((read.current_index, read.target_index), (18, None));
    assert_eq!((read.synced, read.syncing), (true, false));
    assert_eq!(read.chain_id, 27_668);
    assert_eq!(
        read.tip_id,
        "f089a754b9d404c19b50cda901d47474e5c1800bc67c3b4098e82f36446a1a70"
    );
    assert_eq!(
        read.genesis_id,
        "5c97bf2648551e10290801149f85a3fdd5c874d9dc2b1522e834152fb2e6b0f5"
    );
    assert_eq!(read.peers, None);
    // A node without a peer has no target and reports itself synced.
    let status = status_of(&read);
    assert_eq!(
        (status.synced, status.now, status.blocks_count),
        (true, 18, 0)
    );
    let syncing = syncing_of(&read);
    assert_eq!(
        (syncing.syncing, syncing.blocks, syncing.height),
        (false, 0, 18)
    );
    // The tip as a block: the id and height, and the slot's second counted from the epoch.
    let tip = tip_of(&read, 1_767_225_600_000);
    assert_eq!((tip.id.as_str(), tip.height), (read.tip_id.as_str(), 18));
    assert_eq!(tip.timestamp, Some(136));
    assert_eq!((tip.name, tip.generator_public_key), (None, None));
}

#[test]
fn a_node_behind_its_peers_reports_the_blocks_left_and_that_it_is_syncing() {
    let behind = json!({
        "current_index": 18, "target_index": 30, "stage": "syncing", "synced": false
    });
    let mut run = Run::new();
    run.answer(STATUS_PATH, ok(&status_with(behind, None)));
    let read = read_network_status(&run.context(), &network()).expect("status");
    let status = status_of(&read);
    assert_eq!(
        (status.synced, status.now, status.blocks_count),
        (false, 18, 12)
    );
    let syncing = syncing_of(&read);
    assert_eq!(
        (syncing.syncing, syncing.blocks, syncing.height),
        (true, 12, 18)
    );
    // A node ahead of its highest peer has nothing left.
    let ahead = json!({
        "current_index": 18, "target_index": 15, "stage": "idle", "synced": true
    });
    run.answer(STATUS_PATH, ok(&status_with(ahead, None)));
    let read = read_network_status(&run.context(), &network()).expect("status");
    assert_eq!(status_of(&read).blocks_count, 0);
}

/// The `tour` status answer in `stage`, with the announcement a relay writes beside it: 36,000, the
/// protocol 3, 40 of 53 seats; `None` leaves it out.
fn status_held(stage: &str, announcement: Option<Value>) -> String {
    let sync = json!({ "current_index": 5, "stage": stage, "synced": false });
    let mut answer: Value = serde_json::from_str(&status_with(sync, None)).expect("the answer");
    if let Some(announced) = announcement {
        answer["metadata"]["unknown_activation"] = announced;
    }
    answer.to_string()
}

fn announced(held: bool) -> Value {
    json!({
        "height": 36_000, "protocol_version": 3, "seats": 40, "of": 53, "upgrade_required": held
    })
}

#[test]
fn a_held_relays_status_is_read_for_every_stage_it_can_write() {
    let held = ApiActivation {
        height: 36_000,
        protocol_version: 3,
        seats: 40,
        of: 53,
        held: true,
    };
    let mut run = Run::new();
    for (stage, syncing) in [
        ("idle", false),
        ("syncing", true),
        ("upgrade_required", false),
    ] {
        run.answer(STATUS_PATH, ok(&status_held(stage, Some(announced(true)))));
        let read = read_network_status(&run.context(), &network()).expect(stage);
        assert_eq!((read.synced, read.syncing), (false, syncing), "{stage}");
        assert_eq!(status_of(&read).activation, Some(held), "{stage}");
    }
}

#[test]
fn a_held_status_without_its_announcement_stays_unknown() {
    let mut run = Run::new();
    run.answer(STATUS_PATH, ok(&status_held("upgrade_required", None)));
    let read = read_network_status(&run.context(), &network());
    assert_eq!(reason(read), Reason::Unparsed);
}

#[test]
fn the_held_stage_holds_the_relay_whatever_the_announcement_says() {
    let mut run = Run::new();
    run.answer(
        STATUS_PATH,
        ok(&status_held("upgrade_required", Some(announced(false)))),
    );
    let read = read_network_status(&run.context(), &network()).expect("status");
    assert_eq!(status_of(&read).activation.map(|a| a.held), Some(true));
    // An announcement that says nothing of a hold, in a stage that holds nothing, holds nothing.
    run.answer(
        STATUS_PATH,
        ok(&status_held("idle", Some(announced(false)))),
    );
    let read = read_network_status(&run.context(), &network()).expect("status");
    assert_eq!(status_of(&read).activation.map(|a| a.held), Some(false));
}

#[test]
fn peers_are_read_when_the_node_lists_them_and_have_no_address() {
    let mut run = Run::new();
    run.answer(STATUS_PATH, ok(STATUS_PEERS));
    let read = read_network_status(&run.context(), &network()).expect("status");
    let peers = peers_of(&read).expect("peers");
    assert_eq!(peers.total_count, 3);
    let heights: Vec<Option<u32>> = peers.peers.iter().map(|peer| peer.height).collect();
    assert_eq!(heights, [Some(18), Some(17), None]);
    let versions: Vec<Option<&str>> = (peers.peers.iter())
        .map(|peer| peer.version.as_deref())
        .collect();
    assert_eq!(versions, [Some("0.1.0"), Some("0.1.1"), None]);
    assert_eq!(peers.peers[0].node_id, "aa".repeat(32));
    assert!(peers.peers.iter().all(|peer| peer.ip.is_none()));
}

#[test]
fn a_node_that_lists_no_peers_is_told_apart_from_one_that_has_none() {
    let mut run = Run::new();
    run.answer(STATUS_PATH, ok(STATUS));
    let hidden = read_network_status(&run.context(), &network()).expect("status");
    assert_eq!(reason(peers_of(&hidden)), Reason::PeersHidden);
    // Disclosure on and no peer: an empty list, which is a count of none.
    let idle = json!({ "current_index": 18, "stage": "idle", "synced": true });
    run.answer(STATUS_PATH, ok(&status_with(idle, Some(json!([])))));
    let alone = read_network_status(&run.context(), &network()).expect("status");
    let peers = peers_of(&alone).expect("peers");
    assert_eq!((peers.total_count, peers.peers.len()), (0, 0));
}

#[test]
fn the_api_address_is_loopback_as_configured_or_the_loopback_of_a_wildcard() {
    let bound = |ip: IpAddr, port| relay(Some(SocketAddr::new(ip, port)));
    // A devnet node in mode B listens on its own 127.P.(10+k) address: kept as it is.
    let mode_b = IpAddr::V4(Ipv4Addr::new(127, 240, 3, 11));
    assert_eq!(
        api_address(&bound(mode_b, 4003)).expect("an address"),
        SocketAddr::new(mode_b, 4003)
    );
    let other = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    assert_eq!(
        api_address(&bound(other, 4103)).expect("an address"),
        SocketAddr::new(other, 4103)
    );
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    assert_eq!(
        api_address(&bound(v6, 4003)).expect("an address"),
        SocketAddr::new(v6, 4003)
    );
    // A wildcard bind is reached on the loopback of its family, on the same port.
    let any4 = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    assert_eq!(
        api_address(&bound(any4, 4003)).expect("an address"),
        SocketAddr::new(other, 4003)
    );
    let any6 = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    assert_eq!(
        api_address(&bound(any6, 4005)).expect("an address"),
        SocketAddr::new(v6, 4005)
    );
}

#[test]
fn an_api_that_is_off_or_bound_to_an_address_that_is_not_loopback_is_not_read() {
    let off = api_address(&relay(None)).expect_err("off");
    assert_eq!((off.source, off.reason), (Source::Api, Reason::ApiOff));
    for address in [
        SocketAddr::from(([192, 0, 2, 5], 4003)),
        SocketAddr::from(([203, 0, 113, 9], 4003)),
        SocketAddr::new("2001:db8::1".parse().expect("an address"), 4003),
    ] {
        let refused = api_address(&relay(Some(address))).expect_err("not loopback");
        assert_eq!(refused.reason, Reason::ApiNotLoopback, "{address}");
    }
}

#[test]
fn the_fake_refuses_what_the_real_read_refuses_and_the_unknown_says_so() {
    let mut run = Run::new();
    run.address = SocketAddr::from(([192, 0, 2, 5], 4003));
    let read = read_network_status(&run.context(), &network());
    assert_eq!(reason(read), Reason::ApiNotLoopback);
}

#[test]
fn failures_of_the_request_are_told_by_their_kind() {
    let address = SocketAddr::from(([127, 0, 0, 1], 4003));
    let path = STATUS_PATH.to_owned();
    let cases: Vec<(Result<Response, HttpError>, Reason)> = vec![
        (
            Err(HttpError::Timeout {
                address,
                path: path.clone(),
            }),
            Reason::TimedOut,
        ),
        (
            Err(HttpError::Connection {
                address,
                path: path.clone(),
                message: "refused".to_owned(),
            }),
            Reason::NotRunning,
        ),
        (
            Err(HttpError::Response {
                address,
                path: path.clone(),
                reason: "too long".to_owned(),
            }),
            Reason::Unparsed,
        ),
        (
            Err(HttpError::Status {
                address,
                path: path.clone(),
                status: 500,
            }),
            Reason::Unreadable,
        ),
        (
            Err(HttpError::Status {
                address,
                path: path.clone(),
                status: 503,
            }),
            Reason::NodeUnavailable,
        ),
        (status(500), Reason::Unreadable),
        (status(503), Reason::NodeUnavailable),
        (status(404), Reason::Unreadable),
        (status(405), Reason::Unreadable),
    ];
    for (answer, expected) in cases {
        let mut run = Run::new();
        run.answer(&path, answer.clone());
        let read = read_network_status(&run.context(), &network());
        assert_eq!(reason(read), expected, "{answer:?}");
        assert_eq!(run.requests(), 1);
    }
}

#[test]
fn the_node_version_is_read_from_the_options_and_named_by_the_network() {
    let mut run = Run::new();
    run.answer(OPTIONS_PATH, ok(OPTIONS));
    let version = read_node_version(&run.context(), &network()).expect("a version");
    assert_eq!(version, env!("CARGO_PKG_VERSION"));
    let bodies = run.api.bodies.borrow();
    let sent: Value = serde_json::from_str(&bodies[0]).expect("JSON");
    assert_eq!(
        sent,
        json!({ "network_identifier": { "blockchain": "iceroot", "network": "iceroot-devnet" } })
    );
    assert_eq!(run.requests(), 1);
}

#[test]
fn the_configuration_gives_the_chain_identity_and_the_block_time_in_force() {
    let mut run = Run::new();
    run.answer(CONFIGURATION_PATH, ok(CONFIGURATION));
    let read = read_network_configuration(&run.context(), &network()).expect("a configuration");
    assert_eq!(read.chain_id, 27_668);
    assert_eq!(
        read.genesis_id,
        "5c97bf2648551e10290801149f85a3fdd5c874d9dc2b1522e834152fb2e6b0f5"
    );
    assert_eq!(read.block_time_s, 8);
}

#[test]
fn block_2_is_asked_by_its_height_and_read_as_the_api_writes_it() {
    let mut run = Run::new();
    run.answer(BLOCK_PATH, ok(BLOCK_2));
    let block = read_block(&run.context(), &network(), 2).expect("read");
    let block = block.expect("a block 2");
    assert_eq!(block.height, 2);
    assert_eq!(
        block.id,
        "396ef640de78cc53ccd9491e34092afca3c7d51829b9eff546fbf3d80c078714"
    );
    // The block's slot: one block time after the epoch.
    assert_eq!(block.timestamp, Some(8));
    let bodies = run.api.bodies.borrow();
    let sent: Value = serde_json::from_str(&bodies[0]).expect("JSON");
    assert_eq!(
        sent,
        json!({
            "network_identifier": { "blockchain": "iceroot", "network": "iceroot-devnet" },
            "block_identifier": { "index": 2 },
        })
    );
}

#[test]
fn a_height_the_chain_has_not_reached_is_no_block_and_not_an_unknown() {
    let mut run = Run::new();
    run.answer(BLOCK_PATH, refused(404, BLOCK_NOT_FOUND));
    let read = read_block(&run.context(), &network(), 19).expect("read");
    assert_eq!(read, None);
}

#[test]
fn a_process_that_does_not_serve_the_block_route_is_unreadable_and_not_no_block() {
    // A plain 404 with no body is a route that is not served; only the node's own answer for a
    // height it has not reached (code 2000) is "no block".
    let mut run = Run::new();
    run.answer(BLOCK_PATH, status(404));
    let read = read_block(&run.context(), &network(), 2);
    assert_eq!(reason(read), Reason::Unreadable);
}

#[test]
fn a_block_of_another_height_than_asked_is_not_taken_for_the_one_asked() {
    // A well-formed answer for block 2, given to a request for block 3.
    let mut run = Run::new();
    run.answer(BLOCK_PATH, ok(BLOCK_2));
    let read = read_block(&run.context(), &network(), 3);
    assert_eq!(reason(read), Reason::Unparsed);
}

#[test]
fn the_second_half_routes_give_the_real_reason_when_the_node_refuses() {
    for (code, expected) in [(429, Reason::RateLimited), (503, Reason::NodeUnavailable)] {
        let mut run = Run::new();
        for path in [OPTIONS_PATH, CONFIGURATION_PATH, BLOCK_PATH] {
            run.answer(path, status(code));
        }
        let (context, network) = (run.context(), network());
        assert_eq!(reason(read_node_version(&context, &network)), expected);
        let configuration = read_network_configuration(&context, &network);
        assert_eq!(reason(configuration), expected);
        assert_eq!(reason(read_block(&context, &network, 2)), expected);
        assert_eq!(run.requests(), 3);
    }
}

#[test]
fn a_whole_run_of_the_api_fits_the_request_budget() {
    let mut run = Run::new();
    run.answer(LIST_PATH, ok(LIST));
    run.answer(STATUS_PATH, ok(STATUS));
    run.answer(OPTIONS_PATH, ok(OPTIONS));
    run.answer(CONFIGURATION_PATH, ok(CONFIGURATION));
    run.answer(BLOCK_PATH, ok(BLOCK_2));
    let context = run.context();
    let named = read_network(&context).expect("the network");
    read_network_status(&context, &named).expect("the status");
    read_node_version(&context, &named).expect("the version");
    read_network_configuration(&context, &named).expect("the configuration");
    read_block(&context, &named, 2).expect("block 2");
    assert_eq!(run.budget.requests_taken(), 5);
}
