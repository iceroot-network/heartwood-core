//! The bans by node id, by address and by subnet over `wss://`, with stock clients: valid keys,
//! no crafted bytes. A node id is known once the handshake has shown the client's key; an address
//! and a subnet are refused at accept time. Tests that need crafted input (a handshake fuzzer, a
//! flood of half-open connections) are not here; a person runs them.

#![cfg(all(feature = "node", feature = "difftest"))]

mod server_support;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use heartwood_p2p::errors::SessionError;
use heartwood_p2p::nes::{ConnectOptions, Session};
use heartwood_p2p::server::ServerOptions;
use heartwood_p2p::server::wire::Wire;
use heartwood_p2p::tls::{self, AnyNode, NodeIdentity, TlsProfile};
use heartwood_p2p::transport::{Dial, Stream};
use heartwood_p2p_wire::RouteId;
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use rustls::{ClientConfig, ServerConfig};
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

fn server_config(identity: &NodeIdentity) -> Arc<ServerConfig> {
    Arc::new(TlsProfile::server(identity, Arc::new(AnyNode)).expect("a server configuration"))
}

fn client_config(identity: &NodeIdentity) -> Arc<ClientConfig> {
    Arc::new(TlsProfile::client_unpinned(identity).expect("a client configuration"))
}

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

/// An address of another /24 than the peers' of the tests.
fn far(last: u8) -> IpAddr {
    IpAddr::from([198, 51, 100, last])
}

fn memory_wss(
    server: &Arc<heartwood_p2p::P2pServer>,
    ip: IpAddr,
    config: Arc<ClientConfig>,
) -> Dial {
    let server = Arc::clone(server);
    Arc::new(move |_| {
        let (client, served) = tokio::io::duplex(64 * 1024 * 1024);
        server.accept(Box::new(served), ip);
        let config = Arc::clone(&config);
        Box::pin(async move {
            let (stream, _) = tls::connect(config, client, LIMIT)
                .await
                .map_err(io::Error::other)?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    })
}

async fn session_over(dial: Dial) -> Result<Session, SessionError> {
    let options = ConnectOptions {
        retries: 0,
        ..ConnectOptions::default()
    };
    let address = SocketAddr::new(peer(1), 4002);
    let hook = Arc::new(|_: SessionError| {});
    let (session, connected) = Session::connect(address, options, hook, dial);
    connected.await.map(|()| session)
}

async fn bench_of(server_id: &NodeIdentity, options: ServerOptions) -> Bench {
    Bench::with_wire(options, Wire::without_hello(server_config(server_id))).await
}

#[tokio::test(start_paused = true)]
async fn a_banned_node_id_is_refused_from_every_address_and_other_keys_are_not() {
    start();
    let (server_id, banned_id, other_id) = (identity(1), identity(2), identity(3));
    let bench = bench_of(&server_id, options()).await;
    let config = client_config(&banned_id);
    // The key connects, then it is banned: from a new address it is refused after its handshake.
    let session = session_over(memory_wss(&bench.server, peer(2), Arc::clone(&config))).await;
    assert!(session.expect("connects").is_ready());
    bench.server.ban_node(banned_id.node_id().0, "test");
    assert_eq!(
        bench
            .server
            .node_ban_reason(banned_id.node_id().0)
            .as_deref(),
        Some("test")
    );
    let opened = || bench.fakes.events.events().iter().filter(|e| e.2).count();
    let before = opened();
    for from in [peer(3), far(1), "2001:db8::7".parse().unwrap()] {
        let refused = session_over(memory_wss(&bench.server, from, Arc::clone(&config))).await;
        assert!(refused.is_err(), "{from}");
    }
    assert_eq!(opened(), before, "no session opened");
    // The id is the key and nothing else: no address was banned by it, and another key connects
    // from the address the banned one used.
    assert_eq!(bench.server.ban_reason(far(1)), None);
    let other = client_config(&other_id);
    let session = session_over(memory_wss(&bench.server, peer(3), other)).await;
    assert!(session.expect("another key connects").is_ready());
    // The ban ends with its time.
    bench.fakes.clock.advance(10_000);
    let session = session_over(memory_wss(&bench.server, far(2), config)).await;
    assert!(
        session
            .expect("the key connects once its ban has ended")
            .is_ready()
    );
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_makes_a_new_key_for_every_connection_stays_banned_by_its_address() {
    start();
    let server_id = identity(1);
    let bench = bench_of(&server_id, options()).await;
    let banned = peer(2);
    bench.server.ban(banned, "test");
    for n in 0..6_u8 {
        let fresh = identity(10 + n);
        let config = client_config(&fresh);
        let refused = session_over(memory_wss(&bench.server, banned, config)).await;
        assert!(refused.is_err());
        assert_eq!(fresh.signatures_made(), 0, "the client signed nothing");
    }
    assert_eq!(server_id.signatures_made(), 0, "the server signed nothing");
    assert!(bench.fakes.events.events().is_empty());
    // The same fresh key from an address that is not banned connects.
    let session = session_over(memory_wss(
        &bench.server,
        peer(3),
        client_config(&identity(50)),
    ))
    .await;
    assert!(session.expect("connects").is_ready());
    assert_eq!(server_id.signatures_made(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_peer_banned_for_what_it_asked_takes_its_key_with_it() {
    start();
    let (server_id, client_id) = (identity(1), identity(2));
    let wire = Wire::without_hello(server_config(&server_id));
    let bench = Bench::with_wire(options(), wire).await;
    let config = client_config(&client_id);
    // An internal route asked by a peer that is not the forger: 403, which ends the socket and
    // scores 25 against the address and the key. The fourth ask crosses the line and bans both.
    for ask in 1..=4 {
        let session = session_over(memory_wss(&bench.server, peer(2), Arc::clone(&config)))
            .await
            .expect("connects");
        let refused = session
            .request(RouteId::GetAttestationRequest, vec![], ms(5_000), 0)
            .await;
        assert!(refused.is_err());
        sleep(ms(10)).await;
        assert_eq!(
            bench.server.ban_reason(peer(2)).is_some(),
            ask == 4,
            "after {ask} refusals"
        );
    }
    let id = client_id.node_id().0;
    assert_eq!(
        bench.server.node_ban_reason(id).as_deref(),
        Some("IP unauthorised on internal route")
    );
    // Its key is refused from an address that was never banned.
    let refused = session_over(memory_wss(&bench.server, far(1), config)).await;
    assert!(refused.is_err());
}

#[tokio::test(start_paused = true)]
async fn a_banned_subnet_is_refused_at_accept_time_before_any_signature() {
    start();
    let (server_id, client_id) = (identity(1), identity(2));
    let bench = bench_of(&server_id, options()).await;
    bench
        .server
        .ban_subnet(far(9), "Too many invalid signatures");
    let config = client_config(&client_id);
    for last in [1, 9, 200] {
        let refused = session_over(memory_wss(&bench.server, far(last), Arc::clone(&config))).await;
        assert!(refused.is_err(), "{last}");
    }
    assert_eq!(server_id.signatures_made(), 0);
    assert_eq!(client_id.signatures_made(), 0);
    // The next /24 and the same key are unaffected.
    let next = IpAddr::from([198, 51, 101, 1]);
    let session = session_over(memory_wss(&bench.server, next, config)).await;
    assert!(session.expect("another block connects").is_ready());
    assert_eq!(
        bench.server.ban_reason(far(7)).as_deref(),
        Some("Too many invalid signatures")
    );
}

#[tokio::test(start_paused = true)]
async fn handshakes_under_way_hold_their_subnets_places_and_free_them_when_they_end() {
    start();
    let server_id = identity(1);
    let bench = bench_of(
        &server_id,
        ServerOptions {
            max_subnet_handshakes: 1,
            ..options()
        },
    )
    .await;
    // A connection that does nothing holds the block's one handshake until the time limit.
    let (silent, served) = tokio::io::duplex(1024);
    bench.server.accept(Box::new(served), peer(2));
    sleep(ms(100)).await;
    let refused = session_over(memory_wss(
        &bench.server,
        peer(3),
        client_config(&identity(2)),
    ))
    .await;
    assert!(refused.is_err(), "a second handshake of the /24");
    let elsewhere = session_over(memory_wss(
        &bench.server,
        far(1),
        client_config(&identity(3)),
    ))
    .await;
    assert!(elsewhere.expect("another /24").is_ready());
    // The time limit (10 s) ends the silent handshake, and the place is free.
    sleep(ms(10_500)).await;
    let session = session_over(memory_wss(
        &bench.server,
        peer(3),
        client_config(&identity(2)),
    ))
    .await;
    assert!(session.expect("the place is free").is_ready());
    drop(silent);
}

#[tokio::test(start_paused = true)]
async fn a_browser_style_request_over_tls_is_a_ban_of_the_key_as_well_as_of_the_address() {
    use heartwood_p2p::tls::connect;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    start();
    let (server_id, client_id) = (identity(1), identity(2));
    let bench = bench_of(&server_id, options()).await;
    let (near, far_end) = tokio::io::duplex(64 * 1024);
    bench.server.accept(Box::new(far_end), peer(2));
    let (mut stream, _) = connect(client_config(&client_id), near, LIMIT)
        .await
        .expect("TLS");
    // A plain GET with no upgrade: the 404 that bans "Not a websocket connection".
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: node\r\n\r\n")
        .await
        .unwrap();
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer).await;
    assert!(answer.starts_with(b"HTTP/1.1 404 "));
    sleep(ms(10)).await;
    let reason = Some("Not a websocket connection");
    assert_eq!(bench.server.ban_reason(peer(2)).as_deref(), reason);
    assert_eq!(
        bench
            .server
            .node_ban_reason(client_id.node_id().0)
            .as_deref(),
        reason
    );
}

#[tokio::test(start_paused = true)]
async fn the_node_id_a_handshake_verified_reaches_the_handler_of_every_request_of_its_socket() {
    start();
    let (server_id, client_id) = (identity(1), identity(2));
    let wire = Wire::without_hello(server_config(&server_id));
    let bench = Bench::with_wire(options(), wire).await;
    let secure = session_over(memory_wss(
        &bench.server,
        peer(2),
        client_config(&client_id),
    ))
    .await
    .expect("connects");
    let other_id = identity(3);
    let other = session_over(memory_wss(&bench.server, peer(3), client_config(&other_id)))
        .await
        .expect("connects");
    for session in [&secure, &other] {
        let asked = session.request(RouteId::GetStatus, status_request(VERSION), ms(5_000), 0);
        let _ = asked.await;
    }
    let seen: Vec<_> = bench
        .fakes
        .handlers
        .requests()
        .into_iter()
        .map(|(_, request)| (request.ip, request.node_id))
        .collect();
    assert_eq!(
        seen,
        [
            (peer(2), Some(client_id.node_id().0)),
            (peer(3), Some(other_id.node_id().0)),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_banned_node_id_refused_after_the_sync_grace_leaves_its_address_unbanned() {
    use heartwood_p2p::server::ban_hammer::SYNC_GRACE_MS;
    start();
    let (server_id, banned_id, other_id) = (identity(1), identity(2), identity(3));
    let bench = bench_of(&server_id, options()).await;
    bench
        .fakes
        .node
        .set_first_synced(Some(START_MS - SYNC_GRACE_MS));
    bench.server.ban_node(banned_id.node_id().0, "test");
    let refused = session_over(memory_wss(&bench.server, far(1), client_config(&banned_id))).await;
    assert!(refused.is_err());
    sleep(ms(50)).await;
    // The id is refused by the id: its address is not banned, and another key from it connects.
    assert_eq!(bench.server.ban_reason(far(1)), None);
    let other = session_over(memory_wss(&bench.server, far(1), client_config(&other_id))).await;
    assert!(other.expect("another key connects").is_ready());
}

#[tokio::test(start_paused = true)]
async fn a_refused_banned_key_leaves_no_verified_key_behind_for_its_address() {
    use heartwood_p2p::tls::{PeerKeys, PeerPins};
    start();
    let (server_id, client_id) = (identity(1), identity(2));
    let keys = Arc::new(PeerKeys::new());
    let wire = Wire::without_hello(server_config(&server_id))
        .with_peers(Arc::new(PeerPins::default()), Arc::clone(&keys));
    let bench = Bench::with_wire(options(), wire).await;
    let config = client_config(&client_id);
    let first = session_over(memory_wss(&bench.server, peer(2), Arc::clone(&config))).await;
    assert!(first.expect("connects").is_ready());
    assert!(keys.get(peer(2)).is_some(), "the accepted key is recorded");
    // Another key was verified at the address the banned one now comes from.
    let other = identity(3);
    let other = session_over(memory_wss(&bench.server, peer(3), client_config(&other))).await;
    assert!(other.expect("another key connects").is_ready());
    assert!(keys.get(peer(3)).is_some());
    bench.server.ban_node(client_id.node_id().0, "test");
    let refused = session_over(memory_wss(&bench.server, peer(3), config)).await;
    assert!(refused.is_err());
    assert!(
        keys.get(peer(3)).is_none(),
        "the refused connection leaves no record for the address"
    );
    assert!(
        keys.get(peer(2)).is_some(),
        "another address's record is not touched"
    );
}

#[tokio::test(start_paused = true)]
async fn a_pinned_peer_connects_while_strangers_hold_the_handshake_total() {
    use heartwood_p2p::server::handshake_limit::HandshakeLimits;
    start();
    let (server_id, trusted_id) = (identity(1), identity(2));
    let limits = HandshakeLimits {
        window_ms: 10_000,
        per_address: 2,
        per_block: u32::MAX,
        total: 4,
    };
    let wire = Wire::without_hello(server_config(&server_id)).with_limits(limits);
    let bench = Bench::with_wire(options(), wire).await;
    // Four strangers, each from a block of its own, open connections that wait: the total of the
    // window is used up.
    let mut waiting = Vec::new();
    for block in 1..=4 {
        let (silent, served) = tokio::io::duplex(1024);
        bench
            .server
            .accept(Box::new(served), IpAddr::from([198, 51, block, 1]));
        waiting.push(silent);
    }
    sleep(ms(100)).await;
    let stranger = session_over(memory_wss(
        &bench.server,
        far(1),
        client_config(&identity(3)),
    ))
    .await;
    assert!(stranger.is_err(), "a fifth stranger is over the total");
    // A peer the node trusts (a seed, or one it dialled) has a handshake budget of its own.
    bench.fakes.peers.trust(peer(2));
    let session = session_over(memory_wss(
        &bench.server,
        peer(2),
        client_config(&trusted_id),
    ))
    .await;
    assert!(session.expect("the trusted peer connects").is_ready());
    drop(waiting);
}

/// Whether the server has already closed `client`, without waiting.
fn already_closed(client: &mut tokio::io::DuplexStream) -> bool {
    use futures_util::FutureExt;
    use tokio::io::AsyncReadExt;
    let mut byte = [0u8; 1];
    matches!(client.read(&mut byte).now_or_never(), Some(Ok(0)))
}

/// A pool of 31 sockets with one kept for known peers and a handshake limit of three per source:
/// an address opens `used` connections and closes each, thirty strangers of one /24 fill the part
/// strangers may use, then the address opens eight more at once. How many of the strangers'
/// sockets the server closed.
async fn closed_for_a_burst_after(used: usize) -> usize {
    use heartwood_p2p::server::handshake_limit::HandshakeLimits;
    start();
    let limits = HandshakeLimits {
        window_ms: 10_000,
        per_address: 3,
        per_block: u32::MAX,
        total: 500,
    };
    let wire = Wire::without_hello(server_config(&identity(1))).with_limits(limits);
    let bench = Bench::with_wire(
        ServerOptions {
            max_inbound_connections: 31,
            reserved_inbound_connections: 1,
            ..options()
        },
        wire,
    )
    .await;
    for _ in 0..used {
        let (client, served) = tokio::io::duplex(1024);
        bench.server.accept(Box::new(served), far(9));
        sleep(ms(10)).await;
        drop(client);
    }
    sleep(ms(10)).await;
    let mut held = Vec::new();
    for last in 2..=31 {
        let (client, served) = tokio::io::duplex(1024);
        bench.server.accept(Box::new(served), peer(last));
        held.push(client);
    }
    sleep(ms(10)).await;
    assert!(held.iter_mut().all(|client| !already_closed(client)));
    let burst: Vec<_> = (0..8)
        .map(|_| {
            let (client, served) = tokio::io::duplex(1024);
            bench.server.accept(Box::new(served), far(9));
            client
        })
        .collect();
    sleep(ms(1_000)).await;
    drop(burst);
    (held.iter_mut())
        .map(|client| usize::from(already_closed(client)))
        .sum()
}

#[tokio::test(start_paused = true)]
async fn an_address_over_its_handshake_limit_takes_nobodys_place_in_a_full_pool() {
    // Every one of the eight is over the limit: none may close a socket of anybody else.
    assert_eq!(closed_for_a_burst_after(3).await, 0);
}

#[tokio::test(start_paused = true)]
async fn an_address_takes_no_more_places_than_it_has_handshakes_left() {
    // One handshake is left in the window: one of the eight may take a place, the rest none.
    assert!(closed_for_a_burst_after(2).await <= 1);
}
