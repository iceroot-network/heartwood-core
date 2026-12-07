//! One session per node id over `wss://`: a newer session whose handshake proved an id replaces
//! the older one of that id, whatever the address; a connection that has not finished its handshake
//! evicts nothing, so a process at a forger's address cannot push the forger's links off a relay;
//! several ids at one address coexist; and a peer that makes a new node key for every connection
//! stays banned by its address, while a banned id is refused wherever it connects from.
//!
//! Every client here is a stock one with a valid key: nothing is crafted or malformed. A
//! connection that does nothing past its time limit stands for a process that opens a socket and
//! never speaks.

#![cfg(all(feature = "node", feature = "difftest"))]

mod server_support;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use heartwood_p2p::errors::SessionError;
use heartwood_p2p::hidden::HiddenEntry;
use heartwood_p2p::nes::{ConnectOptions, Session};
use heartwood_p2p::scoring::Scoring;
use heartwood_p2p::sentry::Role;
use heartwood_p2p::server::ServerOptions;
use heartwood_p2p::server::seams::SessionId;
use heartwood_p2p::server::wire::Wire;
use heartwood_p2p::testing::server::StubAnswer;
use heartwood_p2p::tls::{self, AnyNode, NodeIdentity, TlsProfile};
use heartwood_p2p::transport::{Dial, Stream};
use heartwood_p2p_wire::RouteId;
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use rustls::ClientConfig;
use server_support::*;
use tokio::time::sleep;
use zeroize::Zeroizing;

const LIMIT: Duration = Duration::from_secs(10);

fn start() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    });
}

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
}

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

/// A bench whose server speaks `wss://` with the node key of seed 1.
async fn bench() -> (Bench, NodeIdentity) {
    start();
    let server_id = identity(1);
    let config = TlsProfile::server(&server_id, Arc::new(AnyNode)).expect("server configuration");
    let bench = Bench::with_wire(options(), Wire::without_hello(Arc::new(config))).await;
    bench
        .fakes
        .handlers
        .answer(RouteId::GetStatus, StubAnswer::Payload(vec![7]));
    (bench, server_id)
}

/// A dial from `ip` over TLS, the client holding `client` and pinned to `server`.
fn dial_from(bench: &Bench, ip: IpAddr, client: &NodeIdentity, server: &NodeIdentity) -> Dial {
    let config: Arc<ClientConfig> = Arc::new(
        TlsProfile::client_pinned(client, server.node_id()).expect("client configuration"),
    );
    let server = Arc::clone(&bench.server);
    Arc::new(move |_| {
        let (near, served) = tokio::io::duplex(64 * 1024 * 1024);
        server.accept(Box::new(served), ip);
        let config = Arc::clone(&config);
        Box::pin(async move {
            let (stream, _) = tls::connect(config, near, LIMIT)
                .await
                .map_err(io::Error::other)?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    })
}

/// A session from `ip` for `client`, connected, or the error that kept it from opening.
async fn session_from(
    bench: &Bench,
    ip: IpAddr,
    client: &NodeIdentity,
    server: &NodeIdentity,
) -> Result<Session, SessionError> {
    let options = ConnectOptions {
        retries: 0,
        ..ConnectOptions::default()
    };
    let address = SocketAddr::new(peer(1), 4002);
    let hook = Arc::new(|_: SessionError| {});
    let dial = dial_from(bench, ip, client, server);
    let (session, connected) = Session::connect(address, options, hook, dial);
    connected.await.map(|()| session)
}

async fn status(session: &Session) -> Result<Vec<u8>, SessionError> {
    let request = status_request(VERSION);
    session
        .request(RouteId::GetStatus, request, ms(5_000), 0)
        .await
}

/// The sessions the server reported closed.
fn closed(bench: &Bench) -> Vec<SessionId> {
    let events = bench.fakes.events.events();
    events
        .iter()
        .filter(|(_, _, open)| !open)
        .map(|(session, _, _)| *session)
        .collect()
}

#[tokio::test(start_paused = true)]
async fn a_newer_session_of_a_node_id_replaces_the_older_whatever_its_address() {
    let (bench, server) = bench().await;
    let node = identity(2);
    let older = session_from(&bench, peer(2), &node, &server)
        .await
        .expect("the first session");
    assert_eq!(status(&older).await, Ok(vec![7]));
    assert!(closed(&bench).is_empty());
    // The same key from another address: its handshake finishes and the older session ends.
    let newer = session_from(&bench, peer(3), &node, &server)
        .await
        .expect("the newer session");
    sleep(ms(100)).await;
    assert_eq!(closed(&bench), [SessionId(1)]);
    assert!(status(&older).await.is_err(), "the older session is gone");
    assert_eq!(status(&newer).await, Ok(vec![7]));
    // A third one replaces the second the same way.
    let third = session_from(&bench, peer(2), &node, &server)
        .await
        .expect("the third session");
    sleep(ms(100)).await;
    assert_eq!(closed(&bench), [SessionId(1), SessionId(2)]);
    assert_eq!(status(&third).await, Ok(vec![7]));
}

#[tokio::test(start_paused = true)]
async fn several_node_ids_at_one_address_each_keep_their_session() {
    let (bench, server) = bench().await;
    let mut sessions = Vec::new();
    for n in 2..7 {
        let node = identity(n);
        sessions.push(
            session_from(&bench, peer(2), &node, &server)
                .await
                .expect("a session"),
        );
    }
    sleep(ms(100)).await;
    assert!(closed(&bench).is_empty());
    for session in &sessions {
        assert_eq!(status(session).await, Ok(vec![7]));
    }
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_never_finishes_its_handshake_evicts_no_link_of_the_forger() {
    let (bench, server) = bench().await;
    // The forger holds two consensus keys and one link for each, from its address.
    let (first, second) = (identity(2), identity(3));
    let link_1 = session_from(&bench, FORGER, &first, &server)
        .await
        .expect("the first link");
    let link_2 = session_from(&bench, FORGER, &second, &server)
        .await
        .expect("the second link");
    // A process at the forger's address opens sockets and says nothing: its connections are
    // dropped by the handshake limit, and meanwhile the links answer.
    let mut idle = Vec::new();
    for _ in 0..4 {
        let (near, served) = tokio::io::duplex(1024);
        bench.server.accept(Box::new(served), FORGER);
        idle.push(near);
    }
    sleep(ms(5_000)).await;
    assert_eq!(status(&link_1).await, Ok(vec![7]));
    assert_eq!(status(&link_2).await, Ok(vec![7]));
    sleep(ms(6_000)).await;
    assert!(closed(&bench).is_empty(), "no link was evicted");
    assert_eq!(status(&link_1).await, Ok(vec![7]));
    assert_eq!(status(&link_2).await, Ok(vec![7]));
}

#[tokio::test(start_paused = true)]
async fn a_second_link_with_the_same_consensus_key_replaces_the_first_after_its_handshake() {
    let (bench, server) = bench().await;
    let key = identity(2);
    let first = session_from(&bench, FORGER, &key, &server)
        .await
        .expect("the first link");
    // The second link's connection is open and has not spoken: the first is untouched.
    let (near, served) = tokio::io::duplex(1024);
    bench.server.accept(Box::new(served), FORGER);
    sleep(ms(1_000)).await;
    assert_eq!(status(&first).await, Ok(vec![7]));
    // The second link finishes its handshake: now the first is replaced.
    let second = session_from(&bench, FORGER, &key, &server)
        .await
        .expect("the second link");
    sleep(ms(100)).await;
    assert_eq!(closed(&bench), [SessionId(1)]);
    assert_eq!(status(&second).await, Ok(vec![7]));
    drop(near);
}

#[tokio::test(start_paused = true)]
async fn a_connection_with_the_key_that_never_becomes_a_websocket_evicts_no_session() {
    let (bench, server) = bench().await;
    let key = identity(2);
    let working = session_from(&bench, peer(2), &key, &server)
        .await
        .expect("the working session");
    // The same key completes its TLS handshake from another address and then says nothing: it
    // proved the id and finished no handshake of the WebSocket, so it holds nothing yet.
    let config =
        Arc::new(TlsProfile::client_pinned(&key, server.node_id()).expect("client configuration"));
    let (near, served) = tokio::io::duplex(64 * 1024);
    bench.server.accept(Box::new(served), peer(3));
    let half_open = tls::connect(config, near, LIMIT)
        .await
        .expect("TLS completes");
    sleep(ms(1_500)).await;
    assert!(closed(&bench).is_empty(), "the working session was evicted");
    assert_eq!(status(&working).await, Ok(vec![7]));
    // The server drops the silent connection by its own time limit, still evicting nothing.
    sleep(ms(20_000)).await;
    assert!(closed(&bench).is_empty());
    assert_eq!(status(&working).await, Ok(vec![7]));
    drop(half_open);
}

#[tokio::test(start_paused = true)]
async fn a_banned_node_id_is_refused_wherever_it_connects_from() {
    let (bench, server) = bench().await;
    let node = identity(2);
    bench.server.ban_node(node.node_id().0, "test");
    for last in [2, 3, 4] {
        let refused = session_from(&bench, peer(last), &node, &server).await;
        assert!(refused.is_err(), "the banned id connected from {last}");
    }
    assert!(bench.fakes.events.events().is_empty());
    // Another key from the same addresses is not held to the ban.
    assert!(
        session_from(&bench, peer(2), &identity(3), &server)
            .await
            .is_ok()
    );
}

/// A bench whose relay is private behind `sentries`.
async fn private_bench(sentries: &[&str], scoring: Arc<Scoring>) -> (Bench, NodeIdentity) {
    start();
    let server_id = identity(1);
    let config = TlsProfile::server(&server_id, Arc::new(AnyNode)).expect("server configuration");
    let options = ServerOptions {
        role: Role::Private,
        sentries: sentries
            .iter()
            .map(|text| HiddenEntry::parse(text).expect("an entry"))
            .collect(),
        ..options()
    };
    let bench =
        Bench::scored_over_wire(options, scoring, Wire::without_hello(Arc::new(config))).await;
    bench
        .fakes
        .handlers
        .answer(RouteId::GetStatus, StubAnswer::Payload(vec![7]));
    (bench, server_id)
}

#[tokio::test(start_paused = true)]
async fn a_private_relay_with_sentry_addresses_turns_away_any_other_address_before_any_signature() {
    let (bench, server) = private_bench(&["127.11.0.2", "198.51.100.0/24"], Arc::default()).await;
    for last in [3, 4, 5] {
        let refused = session_from(&bench, peer(last), &identity(10 + last), &server).await;
        assert!(refused.is_err(), "{last} is no sentry");
    }
    assert_eq!(
        server.signatures_made(),
        0,
        "the relay signed for no stranger"
    );
    // A sentry's address and its block connect, whatever key they hold.
    let sentry = session_from(&bench, peer(2), &identity(20), &server)
        .await
        .expect("a sentry");
    assert_eq!(status(&sentry).await, Ok(vec![7]));
    let block = IpAddr::from([198, 51, 100, 77]);
    assert!(
        session_from(&bench, block, &identity(21), &server)
            .await
            .is_ok()
    );
    // The forger's address is admitted by any role, with the key of its link.
    let link = session_from(&bench, FORGER, &identity(22), &server)
        .await
        .expect("the forger's link");
    assert_eq!(status(&link).await, Ok(vec![7]));
}

#[tokio::test(start_paused = true)]
async fn a_private_relay_with_a_sentry_node_id_admits_that_key_from_anywhere_and_scores_other_keys()
{
    let sentry_key = identity(3);
    let listed = hex_of(&sentry_key);
    let scoring = Arc::new(Scoring::default());
    let (bench, server) = private_bench(&["127.11.0.2", &listed], Arc::clone(&scoring)).await;
    // The listed key connects from an address nobody named.
    let session = session_from(&bench, peer(9), &sentry_key, &server)
        .await
        .expect("the sentry's key");
    assert_eq!(status(&session).await, Ok(vec![7]));
    // Another key from another address passes the accept (an id entry makes the address
    // undecided), completes the handshake, and is turned away; each costs it 25.
    for attempt in 1..=3_u32 {
        let refused = session_from(&bench, peer(8), &identity(30), &server).await;
        assert!(refused.is_err(), "attempt {attempt}");
        assert_eq!(scoring.score(peer(8), START_MS), attempt * 25);
    }
    // The fourth crosses the line: the address is banned, and the key with it.
    let refused = session_from(&bench, peer(8), &identity(30), &server).await;
    assert!(refused.is_err());
    assert!(bench.server.ban_reason(peer(8)).is_some());
    assert!(
        bench
            .server
            .node_ban_reason(identity(30).node_id().0)
            .is_some()
    );
    // The listed address admits any key.
    assert!(
        session_from(&bench, peer(2), &identity(31), &server)
            .await
            .is_ok()
    );
}

fn hex_of(identity: &NodeIdentity) -> String {
    identity
        .node_id()
        .0
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[tokio::test(start_paused = true)]
async fn many_sessions_with_many_node_keys_from_one_block_all_stay_open() {
    let (bench, server) = bench().await;
    // Twenty nodes of one /24, each with its own address and its own key: none evicts another.
    let block = |last: u8| IpAddr::from([198, 51, 100, last]);
    let mut sessions = Vec::new();
    for n in 0..20_u8 {
        let node = identity(40 + n);
        sessions.push(
            session_from(&bench, block(10 + n), &node, &server)
                .await
                .expect("a session of the block"),
        );
    }
    sleep(ms(100)).await;
    assert!(closed(&bench).is_empty(), "{:?}", closed(&bench));
    for session in &sessions {
        assert_eq!(status(session).await, Ok(vec![7]));
    }
}
