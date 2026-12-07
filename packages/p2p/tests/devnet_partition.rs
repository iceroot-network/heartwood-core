//! The deny file of a devnet node (`devnet.denyFile`, feature `devnet`), the seam that partitions
//! a devnet: a listed address is closed at accept before any work, it is not taken as a new peer,
//! its open inbound sessions close within a second or two, a cut holds both ways when each side
//! lists the other, the forger's addresses are never denied, and once the file is emptied the
//! peers connect again. A node that names a deny file off a devnet, or
//! without devnet addressing, does not start.
//!
//! The tests use real sockets on the addresses 127.11.7.x and plain files in the temporary
//! directory; every peer is a stock client of the crate.

#![cfg(all(feature = "devnet", feature = "difftest"))]

mod chain_support;
mod peer_fakes;
mod server_support;

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use heartwood_p2p::connector::Connector;
use heartwood_p2p::devnet::{Addressing, guard};
use heartwood_p2p::scoring::Scoring;
use heartwood_p2p::seams::PeerAcceptor;
use heartwood_p2p::server::ServerOptions;
use heartwood_p2p::utils::rules::Rules;
use heartwood_p2p::{
    AcceptOptions, P2pOptions, P2pServer, PeerProcessor, ProcessorParts, ServerParts,
};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::replies::PeerAddress;
use server_support::{Fakes, START_MS, VERSION, status_request};
use tokio::sync::watch;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// A deny file of its own for the test `name`, absent at first.
fn deny_file(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("heartwood-partition-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("partition.deny");
    let _ = std::fs::remove_file(&path);
    path
}

/// The deny file at `path` lists `addresses`, written whole by a rename, as the partition tool
/// writes it.
fn write_deny(path: &Path, addresses: &[&str]) {
    let temp = path.with_extension("tmp");
    let text: String = addresses.iter().map(|a| format!("{a}\n")).collect();
    std::fs::write(&temp, text).unwrap();
    std::fs::rename(&temp, path).unwrap();
}

fn alias(address: &str) -> Addressing {
    Addressing::Alias {
        address: ip(address),
    }
}

/// A stock client whose sockets leave from `address`.
fn client_at(address: &str) -> Connector {
    let local = alias(address).bind_address().unwrap();
    Connector::with_dial(heartwood_p2p::transport::tcp_bound(local))
}

/// A server at `host` with the forger at `forger` and the deny file `deny`, serving over TCP
/// until the sender turns true.
async fn served(
    host: &str,
    forger: &str,
    deny: &Path,
) -> (Arc<P2pServer>, Fakes, Arc<Scoring>, watch::Sender<bool>) {
    let fakes = Fakes::new();
    let scoring = Arc::new(Scoring::default());
    let options = ServerOptions {
        host: ip(host),
        remote_access: vec![ip(forger)],
        deny_file: Some(deny.to_path_buf()),
        ..server_support::options()
    };
    let parts = ServerParts {
        options,
        node: fakes.node.clone(),
        peers: fakes.peers.clone(),
        handlers: fakes.handlers.clone(),
        events: fakes.events.clone(),
        scoring: Arc::clone(&scoring),
    };
    let server = Arc::new(
        P2pServer::bind_with_clock(parts, fakes.clock.clone())
            .await
            .unwrap(),
    );
    let (stop, shutdown) = watch::channel(false);
    let serving = Arc::clone(&server);
    tokio::spawn(async move { serving.serve(shutdown).await });
    (server, fakes, scoring, stop)
}

/// A getStatus from `client` to `server`: whether it was answered.
async fn status(client: &Connector, server: &P2pServer) -> bool {
    let request = status_request(VERSION);
    let answer = client.emit(
        server.local_addr(),
        RouteId::GetStatus,
        request,
        Duration::from_secs(5),
        0,
    );
    answer.await.is_ok()
}

/// Whether the events record a session of `at` that `opened` (true) or closed (false).
fn seen(fakes: &Fakes, at: &str, opened: bool) -> bool {
    let events = fakes.events.events();
    events
        .iter()
        .any(|(_, source, open)| *open == opened && *source == ip(at))
}

/// Wait, at most `limit`, until `done` holds.
async fn within(limit: Duration, done: impl Fn() -> bool) -> bool {
    let until = tokio::time::Instant::now() + limit;
    while !done() && tokio::time::Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    done()
}

#[tokio::test]
async fn a_listed_address_is_closed_at_accept_with_no_score_ban_or_cap() {
    let deny = deny_file("accept");
    write_deny(&deny, &["127.11.7.12"]);
    let (server, fakes, scoring, stop) = served("127.11.7.11", "127.11.7.111", &deny).await;
    assert!(!status(&client_at("127.11.7.12"), &server).await);
    assert!(!seen(&fakes, "127.11.7.12", true));
    assert_eq!(server.ban_reason(ip("127.11.7.12")), None);
    assert_eq!(scoring.score(ip("127.11.7.12"), START_MS), 0);
    // Turned away again and again, the address is never banned or capped: an address not listed
    // is served beside it, and the listed one is served once the file no longer lists it.
    for _ in 0..12 {
        assert!(!status(&client_at("127.11.7.12"), &server).await);
    }
    assert!(status(&client_at("127.11.7.13"), &server).await);
    write_deny(&deny, &[]);
    assert!(status(&client_at("127.11.7.12"), &server).await);
    assert!(seen(&fakes, "127.11.7.12", true));
    let _ = stop.send(true);
}

#[tokio::test]
async fn a_listed_address_is_not_taken_as_a_new_peer() {
    let deny = deny_file("dial");
    write_deny(&deny, &["127.11.7.22"]);
    let options = P2pOptions {
        version: "4.3.1".to_owned(),
        host: ip("127.11.7.21"),
        addressing: alias("127.11.7.21"),
        remote_access: vec!["127.11.7.121".to_owned()],
        deny_file: Some(deny.clone()),
        ..P2pOptions::default()
    };
    let processor = |options: &P2pOptions| {
        let rules = Rules::from_options(options);
        let fixture = peer_fakes::Fixture::over(
            peer_fakes::Transport::default(),
            rules,
            peer_fakes::chain_at(10),
            options.clone(),
        );
        PeerProcessor::new(ProcessorParts {
            client: Arc::new(fixture.communicator),
            rules: Arc::clone(&fixture.rules),
            repository: Arc::clone(&fixture.repository),
            events: fixture.events.clone(),
            options: Arc::clone(&fixture.options),
            interfaces: Vec::new(),
            clock: fixture.clock.clone(),
        })
    };
    let dials = |processor: &PeerProcessor<_, Rules>, address: &str| {
        let mut peer = PeerAddress {
            ip: address.to_owned(),
            port: 4002,
        };
        processor.validate_peer_ip(&mut peer, AcceptOptions::default())
    };
    let partitioned = processor(&options);
    assert!(!dials(&partitioned, "127.11.7.22"));
    assert!(dials(&partitioned, "127.11.7.23"));
    write_deny(&deny, &[]);
    assert!(dials(&partitioned, "127.11.7.22"));
    let without = P2pOptions {
        deny_file: None,
        ..options
    };
    assert!(dials(&processor(&without), "127.11.7.22"));
}

#[tokio::test]
async fn the_open_sessions_of_a_listed_address_close_within_two_seconds() {
    let deny = deny_file("sweep");
    let (server, fakes, scoring, stop) = served("127.11.7.31", "127.11.7.131", &deny).await;
    let (cut, kept) = (client_at("127.11.7.32"), client_at("127.11.7.33"));
    assert!(status(&cut, &server).await && status(&kept, &server).await);
    assert_eq!(server.sessions_of(ip("127.11.7.32")).len(), 1);
    write_deny(&deny, &["127.11.7.32"]);
    let closed = within(Duration::from_millis(2_500), || {
        server.sessions_of(ip("127.11.7.32")).is_empty()
    })
    .await;
    assert!(closed && seen(&fakes, "127.11.7.32", false));
    assert_eq!(server.sessions_of(ip("127.11.7.33")).len(), 1);
    assert!(!seen(&fakes, "127.11.7.33", false));
    // The close is the partition's, not an offence: no ban and no score.
    assert_eq!(server.ban_reason(ip("127.11.7.32")), None);
    assert_eq!(scoring.score(ip("127.11.7.32"), START_MS), 0);
    let _ = stop.send(true);
}

#[tokio::test]
async fn a_cut_holds_both_ways_when_each_side_lists_the_other() {
    let (deny_a, deny_b) = (deny_file("both-a"), deny_file("both-b"));
    let (a, _, _, stop_a) = served("127.11.7.81", "127.11.7.181", &deny_a).await;
    let (b, _, _, stop_b) = served("127.11.7.82", "127.11.7.182", &deny_b).await;
    // A session each way: the one A opened to B is inbound at B, the one B opened to A inbound at A.
    let (from_a, from_b) = (client_at("127.11.7.81"), client_at("127.11.7.82"));
    assert!(status(&from_a, &b).await && status(&from_b, &a).await);
    assert_eq!(b.sessions_of(ip("127.11.7.81")).len(), 1);
    assert_eq!(a.sessions_of(ip("127.11.7.82")).len(), 1);
    // A's file alone lists B: A closes the session B opened, and the one A opened stays open, for a
    // node closes only its inbound sessions.
    write_deny(&deny_a, &["127.11.7.82"]);
    let half = within(Duration::from_millis(2_500), || {
        a.sessions_of(ip("127.11.7.82")).is_empty()
    });
    assert!(half.await);
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_eq!(b.sessions_of(ip("127.11.7.81")).len(), 1);
    // B's file lists A too, as the partition tool writes both sides: the other session closes.
    write_deny(&deny_b, &["127.11.7.81"]);
    let whole = within(Duration::from_millis(2_500), || {
        b.sessions_of(ip("127.11.7.81")).is_empty()
    });
    assert!(whole.await);
    assert!(!status(&client_at("127.11.7.81"), &b).await);
    assert!(!status(&client_at("127.11.7.82"), &a).await);
    let _ = (stop_a.send(true), stop_b.send(true));
}

#[tokio::test]
async fn a_socket_the_sweep_closes_before_its_first_request_is_not_banned() {
    let deny = deny_file("idle");
    let (server, fakes, _, stop) = served("127.11.7.71", "127.11.7.171", &deny).await;
    // A synced node bans a socket that closes without an endpoint request; a partition's close is
    // not that.
    fakes.node.set_first_synced(Some(START_MS - 600_000));
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind((ip("127.11.7.72"), 0).into()).unwrap();
    let idle = socket.connect(server.local_addr()).await.unwrap();
    let opened = within(Duration::from_secs(2), || {
        !server.sessions_of(ip("127.11.7.72")).is_empty()
    });
    assert!(opened.await);
    write_deny(&deny, &["127.11.7.72"]);
    let closed = within(Duration::from_millis(2_500), || {
        server.sessions_of(ip("127.11.7.72")).is_empty()
    });
    assert!(closed.await);
    assert_eq!(server.ban_reason(ip("127.11.7.72")), None);
    drop(idle);
    let _ = stop.send(true);
}

#[tokio::test]
async fn after_the_heal_the_peers_connect_again() {
    let deny = deny_file("heal");
    let (server, fakes, _, stop) = served("127.11.7.41", "127.11.7.141", &deny).await;
    let first = client_at("127.11.7.42");
    assert!(status(&first, &server).await);
    assert_eq!(server.sessions_of(ip("127.11.7.42")).len(), 1);
    write_deny(&deny, &["127.11.7.42"]);
    let cut = within(Duration::from_millis(2_500), || {
        server.sessions_of(ip("127.11.7.42")).is_empty()
    })
    .await;
    assert!(cut);
    assert!(!status(&client_at("127.11.7.42"), &server).await);
    // The heal empties the file: the next connection is served, and the sessions of the address
    // stay open past the sweeps that follow (the only close is the cut's).
    write_deny(&deny, &[]);
    let again = client_at("127.11.7.42");
    assert!(status(&again, &server).await);
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(!server.sessions_of(ip("127.11.7.42")).is_empty());
    let events = fakes.events.events();
    let of = |opened: bool| {
        let at = ip("127.11.7.42");
        events
            .iter()
            .filter(|(_, source, open)| *open == opened && *source == at)
            .count()
    };
    assert!(of(true) >= 2);
    assert_eq!(of(false), 1);
    drop(first);
    let _ = stop.send(true);
}

#[tokio::test]
async fn a_forger_address_is_never_denied_whatever_the_file_says() {
    let deny = deny_file("forger");
    write_deny(&deny, &["127.11.7.151", "127.11.7.52"]);
    let (server, fakes, _, stop) = served("127.11.7.51", "127.11.7.151", &deny).await;
    let forger = client_at("127.11.7.151");
    let wait = Duration::from_secs(5);
    let internal = forger.emit(
        server.local_addr(),
        RouteId::GetSlotNumber,
        b"{}".to_vec(),
        wait,
        0,
    );
    assert!(internal.await.is_ok());
    assert!(!status(&client_at("127.11.7.52"), &server).await);
    // The sweeps of the next two seconds leave the forger's session open.
    tokio::time::sleep(Duration::from_millis(2_200)).await;
    assert_eq!(server.sessions_of(ip("127.11.7.151")).len(), 1);
    assert!(!seen(&fakes, "127.11.7.151", false));
    let _ = stop.send(true);
}

#[test]
fn a_deny_file_is_refused_off_a_devnet_and_without_devnet_addressing() {
    let options = P2pOptions {
        host: ip("127.11.7.61"),
        addressing: alias("127.11.7.61"),
        remote_access: vec!["127.11.7.161".to_owned()],
        deny_file: Some("/run/devnet/node1/partition.deny".into()),
        ..P2pOptions::default()
    };
    assert_eq!(guard(&options, "devnet"), Ok(()));
    assert_eq!(guard(&options, "devnet-f"), Ok(()));
    for network in ["testnet", "mainnet", "mydevnet", "iceroot"] {
        let refused = guard(&options, network).unwrap_err().to_string();
        assert!(refused.contains("denyFile"), "{network}: {refused}");
    }
    let off = P2pOptions {
        addressing: Addressing::Off,
        ..options.clone()
    };
    assert!(guard(&off, "devnet").is_err());
    let without = P2pOptions {
        deny_file: None,
        ..options
    };
    assert_eq!(guard(&without, "devnet"), Ok(()));
}
