//! The peer-to-peer transport over `wss://`: the server and the client over loopback TCP with the
//! existing framing and routes, the 10 s handshake limit and
//! the handshake rate limits per source and in total.
//!
//! Tests that need crafted input (a malformed or truncated handshake, a handshake fuzzer, a
//! flood of half-open connections) are not here; they are run separately by a person. A refused
//! address and a banned address are told by what the server does with a stock connection.

#![cfg(all(feature = "node", feature = "difftest"))]

mod server_support;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use heartwood_p2p::errors::SessionError;
use heartwood_p2p::nes::{ConnectOptions, Session};
use heartwood_p2p::server::ServerOptions;
use heartwood_p2p::server::handshake_limit::HandshakeLimits;
use heartwood_p2p::server::seams::SessionId;
use heartwood_p2p::server::wire::{NodeWire, Wire};
use heartwood_p2p::testing::server::StubAnswer;
use heartwood_p2p::tls::{self, AnyNode, NodeId, NodeIdentity, TlsProfile};
use heartwood_p2p::transport::{Dial, Stream};
use heartwood_p2p_wire::RouteId;
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use rustls::client::AlwaysResolvesClientRawPublicKeys;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self as awslc, cipher_suite, kx_group};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use server_support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout};
use zeroize::Zeroizing;

const LIMIT: Duration = Duration::from_secs(10);

fn start() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    });
}

fn seed(n: u8) -> MlDsaSeed {
    MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))
}

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::new(Arc::new(seed(n)))
}

fn server_config(identity: &NodeIdentity) -> Arc<ServerConfig> {
    Arc::new(TlsProfile::server(identity, Arc::new(AnyNode)).expect("a server configuration"))
}

fn client_config(identity: &NodeIdentity, expected: Option<NodeId>) -> Arc<ClientConfig> {
    let config = match expected {
        Some(id) => TlsProfile::client_pinned(identity, id),
        None => TlsProfile::client_unpinned(identity),
    };
    Arc::new(config.expect("a client configuration"))
}

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

/// A bench whose server takes `wire`.
async fn bench(wire: Wire) -> Bench {
    Bench::with_wire(options(), wire).await
}

/// Streams to the in-memory accept of `server` as seen from `ip`, each carried by a TLS handshake
/// under `config`.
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

/// A session over `dial` to the tests' server, retrying nothing.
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

async fn status(session: &Session) -> Result<Vec<u8>, SessionError> {
    let request = status_request(VERSION);
    session
        .request(RouteId::GetStatus, request, ms(5_000), 0)
        .await
}

#[tokio::test]
async fn a_client_and_a_server_speak_nes_over_wss_on_loopback() {
    start();
    let (server_id, client_id) = (identity(1), identity(2));
    let wire = Wire::without_hello(server_config(&server_id));
    let bench = bench(wire).await;
    bench
        .fakes
        .handlers
        .answer(RouteId::GetStatus, StubAnswer::Payload(vec![1, 2, 3]));
    let (stop, signal) = watch::channel(false);
    let serving = Arc::clone(&bench.server);
    let serving = tokio::spawn(async move { serving.serve(signal).await });
    // The client is pinned to the server's id and binds its own loopback address.
    let config = client_config(&client_id, Some(server_id.node_id()));
    let dial = tls::wss(config, Some(peer(7)));
    let address = bench.server.local_addr();
    let hook = Arc::new(|_: SessionError| {});
    let (session, connected) = Session::connect(address, ConnectOptions::default(), hook, dial);
    connected.await.expect("the session opens");
    let answer = status(&session).await;
    assert_eq!(answer, Ok(vec![1, 2, 3]));
    // The framing and the routes are the legacy ones: the handler saw an ordinary request.
    let requests = bench.fakes.handlers.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        (requests[0].0, requests[0].1.ip),
        (RouteId::GetStatus, peer(7))
    );
    assert_eq!(bench.fakes.events.events(), [(SessionId(1), peer(7), true)]);
    // Both sides took part in a handshake that signed.
    assert_eq!(server_id.signatures_made(), 1);
    assert_eq!(client_id.signatures_made(), 1);
    drop(session);
    stop.send(true).expect("the server is listening");
    serving.await.expect("the server stops");
}

#[tokio::test]
async fn the_dial_a_node_wire_makes_binds_the_nodes_own_address() {
    start();
    let (server_id, client_id) = (identity(1), identity(2));
    let bench = bench(Wire::without_hello(server_config(&server_id))).await;
    bench
        .fakes
        .handlers
        .answer(RouteId::GetStatus, StubAnswer::Payload(vec![4]));
    let (stop, signal) = watch::channel(false);
    let serving = Arc::clone(&bench.server);
    let serving = tokio::spawn(async move { serving.serve(signal).await });
    // The dial of a node in `wss` comes from its wire, with the address it was given as its own.
    let wire = NodeWire::without_hello(&client_id, Some(peer(9)), Arc::default()).expect("a wire");
    let dial = wire.dial;
    let hook = Arc::new(|_: SessionError| {});
    let address = bench.server.local_addr();
    let (session, connected) = Session::connect(address, ConnectOptions::default(), hook, dial);
    connected.await.expect("the session opens");
    assert_eq!(status(&session).await, Ok(vec![4]));
    let requests = bench.fakes.handlers.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].1.ip, peer(9));
    drop(session);
    stop.send(true).expect("the server is listening");
    serving.await.expect("the server stops");
}

#[tokio::test(start_paused = true)]
async fn a_client_pinned_to_another_node_id_does_not_connect_and_signs_nothing() {
    start();
    let (server_id, client_id) = (identity(1), identity(2));
    let bench = bench(Wire::without_hello(server_config(&server_id))).await;
    let other = identity(3).node_id();
    let config = client_config(&client_id, Some(other));
    let refused = session_over(memory_wss(&bench.server, peer(2), config)).await;
    assert!(refused.is_err());
    assert_eq!(client_id.signatures_made(), 0);
    assert!(bench.fakes.events.events().is_empty());
    // The right pin connects.
    let config = client_config(&client_id, Some(server_id.node_id()));
    let session = session_over(memory_wss(&bench.server, peer(2), config)).await;
    assert!(session.expect("connects").is_ready());
    assert_eq!(client_id.signatures_made(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_legacy_client_is_refused_by_a_server_that_takes_wss_only() {
    start();
    let bench = bench(Wire::without_hello(server_config(&identity(1)))).await;
    let refused = session_over(bench.dial(peer(2))).await;
    assert!(refused.is_err());
    assert!(bench.fakes.events.events().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_wss_client_is_refused_by_a_server_of_legacy_ws_only() {
    start();
    let bench = Bench::new().await;
    let config = client_config(&identity(2), None);
    let refused = session_over(memory_wss(&bench.server, peer(2), config)).await;
    assert!(refused.is_err());
    assert!(bench.fakes.events.events().is_empty());
}

/// A client with the stock rustls configuration, accepting any server key: the classical-only
/// peer a foreign node would be.
#[derive(Debug)]
struct AcceptAnyServer;

impl ServerCertVerifier for AcceptAnyServer {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("no TLS 1.2".into()))
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_65]
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

fn classical_only_client(identity: &NodeIdentity) -> Arc<ClientConfig> {
    let provider = Arc::new(CryptoProvider {
        cipher_suites: vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![kx_group::X25519],
        ..awslc::default_provider()
    });
    let key = tls::TlsSigningKey::new(Arc::new(seed(2)), tls::Role::Client);
    let certified = Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(tls::spki_of(identity.public_key()))],
        Arc::new(key),
    ));
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServer))
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(certified)));
    Arc::new(config)
}

#[tokio::test(start_paused = true)]
async fn a_stock_classical_only_client_is_refused_by_the_listener_before_the_server_signs() {
    start();
    let (server_id, client_id) = (identity(1), identity(2));
    let bench = bench(Wire::without_hello(server_config(&server_id))).await;
    let config = classical_only_client(&client_id);
    let refused = session_over(memory_wss(&bench.server, peer(2), config)).await;
    assert!(refused.is_err());
    assert_eq!(server_id.signatures_made(), 0);
    assert!(bench.fakes.events.events().is_empty());
}

/// Whether a connection from `ip` that sends nothing is dropped by the server at once (`false`
/// when it is left waiting), with the client's end to keep it open.
async fn dropped_at_once(bench: &Bench, ip: IpAddr) -> (bool, DuplexStream) {
    let (mut client, served) = tokio::io::duplex(1024);
    bench.server.accept(Box::new(served), ip);
    let mut byte = [0u8; 1];
    let read = timeout(ms(50), client.read(&mut byte)).await;
    (matches!(read, Ok(Ok(0))), client)
}

/// How long, in virtual time, until the server closes a connection that did nothing.
async fn closed_after(mut idle: DuplexStream) -> Duration {
    let started = Instant::now();
    let mut byte = [0u8; 1];
    assert_eq!(idle.read(&mut byte).await.expect("closed by the server"), 0);
    started.elapsed()
}

#[tokio::test(start_paused = true)]
async fn a_handshake_that_does_not_finish_in_ten_seconds_is_dropped() {
    start();
    let bench = bench(Wire::without_hello(server_config(&identity(1)))).await;
    let (idle, served) = tokio::io::duplex(1024);
    bench.server.accept(Box::new(served), peer(2));
    let elapsed = closed_after(idle).await;
    assert!(elapsed >= Duration::from_secs(10), "{elapsed:?}");
    assert!(elapsed < Duration::from_millis(10_100), "{elapsed:?}");
    assert!(bench.fakes.events.events().is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_time_limit_is_the_wires_to_set() {
    start();
    let wire = Wire::without_hello(server_config(&identity(1)))
        .with_handshake_limit(Duration::from_secs(2));
    let bench = bench(wire).await;
    let (idle, served) = tokio::io::duplex(1024);
    bench.server.accept(Box::new(served), peer(2));
    let elapsed = closed_after(idle).await;
    assert!(
        elapsed >= Duration::from_secs(2) && elapsed < ms(2_100),
        "{elapsed:?}"
    );
}

/// A stream between a client and the server's accept that forwards what the client writes in
/// the chunks it was written in, each `delay` after the one before, and changes no byte: a
/// handshake that is valid and slow.
fn slow_to_the_server(
    server: &Arc<heartwood_p2p::P2pServer>,
    ip: IpAddr,
    delay: Duration,
) -> DuplexStream {
    let (client, near) = tokio::io::duplex(64 * 1024);
    let (far, served) = tokio::io::duplex(64 * 1024);
    server.accept(Box::new(served), ip);
    let ((mut from_client, mut to_client), (mut from_server, mut to_server)) =
        (tokio::io::split(near), tokio::io::split(far));
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut from_server, &mut to_client).await;
        let _ = to_client.shutdown().await;
    });
    tokio::spawn(async move {
        let mut chunk = vec![0u8; 16 * 1024];
        loop {
            let read = from_client.read(&mut chunk).await.unwrap_or(0);
            if read == 0 {
                return;
            }
            sleep(delay).await;
            if to_server.write_all(&chunk[..read]).await.is_err() {
                return;
            }
        }
    });
    client
}

#[tokio::test(start_paused = true)]
async fn the_ten_seconds_run_from_the_connection_and_not_from_the_first_byte() {
    start();
    let (server_id, client_id) = (identity(1), identity(2));
    let bench = bench(Wire::without_hello(server_config(&server_id))).await;
    let config = client_config(&client_id, Some(server_id.node_id()));
    let address = SocketAddr::new(peer(1), 4002);
    // Each chunk of a valid handshake reaches the server 6 s after the one before: the hello at
    // 6 s, the client's last flight at 12 s. The client is done at 6 s and finds the connection
    // closed at 10 s, when the server's limit ends.
    let slow = slow_to_the_server(&bench.server, peer(2), Duration::from_secs(6));
    let started = Instant::now();
    let (stream, _) = tls::connect(Arc::clone(&config), slow, Duration::from_secs(60))
        .await
        .expect("the client side of the handshake is done at 6 s");
    let opened = heartwood_p2p::transport::open(Box::new(stream), address).await;
    assert!(opened.is_err(), "the server dropped the connection");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_secs(10) && elapsed < ms(10_100),
        "{elapsed:?}"
    );
    assert!(bench.fakes.events.events().is_empty());
    // The same handshake 3 s apart is inside the limit, and its connection serves.
    let slow = slow_to_the_server(&bench.server, peer(3), Duration::from_secs(3));
    let (stream, _) = tls::connect(config, slow, Duration::from_secs(60))
        .await
        .expect("a slow handshake inside the limit completes");
    let opened = heartwood_p2p::transport::open(Box::new(stream), address).await;
    assert!(opened.is_ok());
}

fn limits(per_address: u32, total: u32) -> HandshakeLimits {
    HandshakeLimits {
        window_ms: 10_000,
        per_address,
        per_block: u32::MAX,
        total,
    }
}

#[tokio::test(start_paused = true)]
async fn the_first_handshake_over_a_sources_limit_is_dropped_without_any_signature() {
    start();
    let (server_id, client_id) = (identity(1), identity(2));
    let wire = Wire::without_hello(server_config(&server_id)).with_limits(limits(3, 100));
    let bench = bench(wire).await;
    let config = client_config(&client_id, Some(server_id.node_id()));
    for _ in 0..3 {
        let dial = memory_wss(&bench.server, peer(2), Arc::clone(&config));
        assert!(session_over(dial).await.is_ok());
    }
    assert_eq!(server_id.signatures_made(), 3);
    // The fourth connection from the address is dropped before the server does any TLS work.
    let dial = memory_wss(&bench.server, peer(2), Arc::clone(&config));
    assert!(session_over(dial).await.is_err());
    assert_eq!(server_id.signatures_made(), 3);
    // Another source is not held to it, and the window ending lifts it.
    let dial = memory_wss(&bench.server, peer(3), Arc::clone(&config));
    assert!(session_over(dial).await.is_ok());
    bench.fakes.clock.advance(10_000);
    let dial = memory_wss(&bench.server, peer(2), config);
    assert!(session_over(dial).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn the_forgers_address_has_a_handshake_ceiling_of_ten_times_a_sources() {
    start();
    let (server_id, client_id) = (identity(1), identity(2));
    let wire = Wire::without_hello(server_config(&server_id)).with_limits(limits(2, 100));
    let bench = bench(wire).await;
    let config = client_config(&client_id, Some(server_id.node_id()));
    // Twenty connections from the forger's address in a window, where a source gets two.
    let mut sessions = Vec::new();
    for _ in 0..20 {
        let dial = memory_wss(&bench.server, FORGER, Arc::clone(&config));
        sessions.push(
            session_over(dial)
                .await
                .expect("inside the forger's ceiling"),
        );
    }
    let signatures = server_id.signatures_made();
    assert_eq!(signatures, 20);
    // The twenty-first is dropped before the server does any TLS work.
    let dial = memory_wss(&bench.server, FORGER, Arc::clone(&config));
    assert!(session_over(dial).await.is_err());
    assert_eq!(server_id.signatures_made(), signatures);
    // The forger's connections are not counted against the others' total or limits.
    let dial = memory_wss(&bench.server, peer(2), config);
    assert!(session_over(dial).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn the_first_handshake_over_the_total_is_dropped_whichever_source_it_comes_from() {
    start();
    let wire = Wire::without_hello(server_config(&identity(1))).with_limits(limits(10, 4));
    let bench = bench(wire).await;
    let mut open = Vec::new();
    for last in 2..6 {
        let (dropped, client) = dropped_at_once(&bench, peer(last)).await;
        assert!(!dropped, "connection {last} is admitted");
        open.push(client);
    }
    let (dropped, _) = dropped_at_once(&bench, peer(6)).await;
    assert!(dropped, "the fifth connection of the window is dropped");
    // The forger's address is not held to the limits.
    for _ in 0..8 {
        let (dropped, client) = dropped_at_once(&bench, FORGER).await;
        assert!(!dropped);
        open.push(client);
    }
    bench.fakes.clock.advance(10_000);
    let (dropped, _) = dropped_at_once(&bench, peer(6)).await;
    assert!(!dropped, "a new window admits again");
}

#[tokio::test(start_paused = true)]
async fn a_source_over_its_limit_does_not_use_up_the_total_of_the_others() {
    start();
    let wire = Wire::without_hello(server_config(&identity(1))).with_limits(limits(1, 3));
    let bench = bench(wire).await;
    let mut open = Vec::new();
    for _ in 0..20 {
        let (_, client) = dropped_at_once(&bench, peer(2)).await;
        open.push(client);
    }
    for last in [3, 4] {
        let (dropped, client) = dropped_at_once(&bench, peer(last)).await;
        assert!(!dropped, "source {last} still has the total's room");
        open.push(client);
    }
    let (dropped, _) = dropped_at_once(&bench, peer(5)).await;
    assert!(dropped);
}

#[tokio::test(start_paused = true)]
async fn a_connection_the_caps_refuse_does_not_use_up_the_total_of_the_others() {
    start();
    let wire = Wire::without_hello(server_config(&identity(1))).with_limits(limits(20, 3));
    let options = ServerOptions {
        max_address_connections: 1,
        ..options()
    };
    let bench = Bench::with_wire(options, wire).await;
    let mut open = Vec::new();
    let (dropped, client) = dropped_at_once(&bench, peer(2)).await;
    assert!(!dropped);
    open.push(client);
    // Twenty more from the address that holds its one socket: the cap refuses each of them, and
    // none of them is a handshake the total has to pay for.
    for _ in 0..20 {
        let (dropped, _) = dropped_at_once(&bench, peer(2)).await;
        assert!(dropped, "the address cap refuses it");
    }
    for last in [3, 4] {
        let (dropped, client) = dropped_at_once(&bench, peer(last)).await;
        assert!(!dropped, "source {last} still has the total's room");
        open.push(client);
    }
    let (dropped, _) = dropped_at_once(&bench, peer(5)).await;
    assert!(dropped, "the total of three is used by the three admitted");
}

#[tokio::test(start_paused = true)]
async fn a_banned_address_is_refused_before_it_is_counted() {
    start();
    let wire = Wire::without_hello(server_config(&identity(1))).with_limits(limits(5, 1));
    let bench = bench(wire).await;
    bench.server.ban(peer(2), "test");
    for _ in 0..5 {
        let (dropped, _) = dropped_at_once(&bench, peer(2)).await;
        assert!(dropped);
    }
    // The only connection the total allows is still free for another source.
    let (dropped, _open) = dropped_at_once(&bench, peer(3)).await;
    assert!(!dropped);
}

#[tokio::test(start_paused = true)]
async fn a_server_without_a_wire_counts_no_handshakes() {
    start();
    let bench = Bench::new().await;
    // More connections in a window than the default limit of a source (20), one after the other:
    // an address holds at most eight sockets at once, so each is closed before the next.
    for _ in 0..40 {
        let (dropped, client) = dropped_at_once(&bench, peer(2)).await;
        assert!(!dropped);
        drop(client);
        sleep(ms(10)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_address_banned_in_its_mapped_form_is_refused_in_its_plain_form() {
    start();
    let bench = bench(Wire::without_hello(server_config(&identity(1)))).await;
    let mapped: IpAddr = "::ffff:127.11.0.2".parse().unwrap();
    bench.server.ban(mapped, "test");
    assert_eq!(bench.server.ban_reason(peer(2)).as_deref(), Some("test"));
    let (dropped, _) = dropped_at_once(&bench, peer(2)).await;
    assert!(dropped);
    // The forger's address is never banned.
    bench.server.ban(FORGER, "test");
    assert_eq!(bench.server.ban_reason(FORGER), None);
    let (dropped, _open) = dropped_at_once(&bench, FORGER).await;
    assert!(!dropped);
}

#[tokio::test(start_paused = true)]
async fn the_dial_drops_a_server_that_does_not_finish_the_handshake_in_ten_seconds() {
    start();
    // A listener that takes the connection and does nothing with it.
    let listener = tokio::net::TcpListener::bind((peer(1), 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let held = tokio::spawn(async move {
        let kept = listener.accept().await;
        sleep(Duration::from_secs(3_600)).await;
        drop(kept);
    });
    let config = client_config(&identity(2), None);
    let dial = tls::wss(config, Some(peer(7)));
    let started = Instant::now();
    assert!(dial(address).await.is_err());
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_secs(10) && elapsed < ms(10_100),
        "{elapsed:?}"
    );
    held.abort();
}
