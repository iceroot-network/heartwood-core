//! The hello over `wss://`: a dialer states its hello in the first frame, the accepting side
//! judges it against its chain and the key its transport authenticated and answers with its own,
//! which the dialer judges in turn (`docs/spec/wire.md`, "The hello"). A refusal ends the socket
//! with the specification's code and scores the source; a handshake that was not the profile, or
//! did not finish in time, is scored too.
//!
//! The peers are stock nodes of other chains and keys: every hello is as its node states it, and
//! every handshake is a stock client's. Tests that need crafted input (a cut or changed hello, a frame
//! that breaks the framing rules, a handshake fuzzer) are not here; they are run separately by a
//! person.

#![cfg(all(feature = "node", feature = "difftest"))]

mod server_support;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heartwood_kernel::Clock;
use heartwood_p2p::errors::{ProtocolError, SessionError};
use heartwood_p2p::handshake::{HelloExchange, HelloIdentity, HelloRefusal, LocalHello};
use heartwood_p2p::nes::{ConnectOptions, Session};
use heartwood_p2p::node_services::NodeServices;
use heartwood_p2p::scoring::{Scoring, Violation};
use heartwood_p2p::sentry::Role;
use heartwood_p2p::server::ServerOptions;
use heartwood_p2p::server::wire::Wire;
use heartwood_p2p::testing::server::{FakeChain, FakeNode, StubAnswer};
use heartwood_p2p::tls::{self, AnyNode, NodeId, NodeIdentity, TlsProfile};
use heartwood_p2p::transport::{Dial, Received, Stream};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::nes::{Kind, Message};
use heartwood_primitives::Address;
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use rustls::crypto::aws_lc_rs::{self as awslc, cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{ClientConfig, ServerConfig};
use server_support::*;
use tokio::io::{AsyncReadExt, DuplexStream};
use tokio::time::{Instant, timeout};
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

fn client_config(identity: &NodeIdentity, expected: NodeId) -> Arc<ClientConfig> {
    let config = TlsProfile::client_pinned(identity, expected);
    Arc::new(config.expect("a client configuration"))
}

/// A server of the tests' chain, keyed `server`, that judges hellos, scoring on `scoring`.
async fn serving(server: &NodeIdentity, scoring: Arc<Scoring>, states: NodeId) -> Bench {
    let hello = HelloIdentity::new(states, 4002, "0.4.2");
    let wire = Wire::wss(server_config(server), Arc::new(hello));
    let bench = Bench::scored_over_wire(options(), scoring, wire).await;
    bench
        .fakes
        .handlers
        .answer(RouteId::GetStatus, StubAnswer::Payload(vec![1, 2, 3]));
    bench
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

/// The hello of the dialer `client` over the server's chain, changed by `change`.
fn local(bench: &Bench, client: &NodeIdentity, change: impl FnOnce(&mut LocalHello)) -> LocalHello {
    let chain = bench.fakes.node.chain();
    let mut local = HelloIdentity::new(client.node_id(), 0, "0.4.2")
        .local(&*chain)
        .expect("a hello");
    change(&mut local);
    local
}

/// A session of the dialer `client`, pinned to `server`, that states `local` and expects the
/// accepting side to be `expected`.
async fn dial(
    bench: &Bench,
    client: &NodeIdentity,
    server: &NodeIdentity,
    ip: IpAddr,
    local: LocalHello,
    expected: NodeId,
) -> Result<Session, SessionError> {
    let config = client_config(client, server.node_id());
    let exchange =
        HelloExchange::new(local, Arc::new(move || Some(expected))).expect("an exchange");
    let options = ConnectOptions {
        retries: 0,
        ..ConnectOptions::default()
    };
    let address = SocketAddr::new(peer(1), 4002);
    let hook = Arc::new(|_: SessionError| {});
    let dialing = memory_wss(&bench.server, ip, config);
    let (session, connected) =
        Session::connect_hello(address, options, Some(exchange), hook, dialing);
    connected.await.map(|()| session)
}

async fn status(session: &Session) -> Result<Vec<u8>, SessionError> {
    let request = status_request(VERSION);
    let wait = Duration::from_secs(5);
    session.request(RouteId::GetStatus, request, wait, 0).await
}

#[tokio::test]
async fn two_nodes_of_one_chain_state_and_accept_each_others_hellos() {
    start();
    let (server, client) = (identity(1), identity(2));
    let bench = serving(&server, Arc::default(), server.node_id()).await;
    let hello = local(&bench, &client, |_| {});
    let stated = hello.hello.clone();
    let session = dial(&bench, &client, &server, peer(7), hello, server.node_id())
        .await
        .expect("the hellos are accepted");
    assert_eq!(status(&session).await, Ok(vec![1, 2, 3]));
    let first = heartwood_p2p::server::seams::SessionId(1);
    assert_eq!(bench.fakes.events.events(), [(first, peer(7), true)]);
    // The server keeps what the accepted hello stated, for the routes that judge the peer by it.
    assert_eq!(bench.fakes.events.hellos(), [(first, stated)]);
}

/// The hello a node whose identity is `identity` states over the server's chain, as its node
/// builds it: nothing is changed after it is built.
fn stated(bench: &Bench, identity: &HelloIdentity) -> LocalHello {
    identity.local(&*bench.fakes.node.chain()).expect("a hello")
}

#[tokio::test]
async fn a_dialer_whose_hello_names_another_node_than_its_key_is_refused_and_scored_on_its_own_id()
{
    start();
    let (server, client, other) = (identity(1), identity(2), identity(3));
    let scoring = Arc::new(Scoring::default());
    let bench = serving(&server, Arc::clone(&scoring), server.node_id()).await;
    // The dialer's node states the id of another node, and its transport proves its own key.
    let hello = stated(&bench, &HelloIdentity::new(other.node_id(), 0, "0.4.2"));
    let refused = dial(&bench, &client, &server, peer(7), hello, server.node_id()).await;
    assert_eq!(
        refused.expect_err("the server refuses the hello"),
        SessionError::HelloRefusedByPeer(HelloRefusal::NodeId)
    );
    let now = bench.fakes.clock.now_ms();
    assert_eq!(scoring.score(peer(7), now), 25, "scored by address");
    // The score goes to the key the transport authenticated, never to the node the hello names.
    assert_eq!(scoring.node_score(client.node_id().0, now), 25);
    assert_eq!(scoring.node_score(other.node_id().0, now), 0);
    assert_eq!(
        bench.fakes.peers.hello_refusals(),
        [(peer(7), "node_id_mismatch")]
    );
    assert!(bench.fakes.events.hellos().is_empty(), "no hello was kept");
}

#[tokio::test]
async fn a_dialer_that_claims_a_validator_the_chain_does_not_know_is_refused_and_scored() {
    start();
    let (server, client, validator) = (identity(1), identity(2), identity(4));
    let scoring = Arc::new(Scoring::default());
    let bench = serving(&server, Arc::clone(&scoring), server.node_id()).await;
    // The dialer's node claims the address of a real key that the server's chain has not
    // registered as a validator: there is no node key of that validator to match.
    let claimed = Address::from_public_key(validator.public_key());
    let identity = HelloIdentity {
        validator: Some(claimed),
        ..HelloIdentity::new(client.node_id(), 0, "0.4.2")
    };
    let hello = stated(&bench, &identity);
    let refused = dial(&bench, &client, &server, peer(7), hello, server.node_id()).await;
    assert_eq!(
        refused.expect_err("the server refuses the hello"),
        SessionError::HelloRefusedByPeer(HelloRefusal::ValidatorKey)
    );
    let now = bench.fakes.clock.now_ms();
    assert_eq!(scoring.score(peer(7), now), 25, "scored by address");
    assert_eq!(scoring.node_score(client.node_id().0, now), 25);
    assert_eq!(
        bench.fakes.peers.hello_refusals(),
        [(peer(7), "validator_key_mismatch")]
    );
    assert!(bench.fakes.events.hellos().is_empty(), "no hello was kept");
}

#[tokio::test]
async fn a_server_whose_hello_names_another_node_than_its_key_is_refused_by_the_dialer() {
    start();
    let (server, client, other) = (identity(1), identity(2), identity(3));
    // The server states the id of another node; the dialer expects the node it dialled.
    let bench = serving(&server, Arc::default(), other.node_id()).await;
    let hello = local(&bench, &client, |_| {});
    let refused = dial(&bench, &client, &server, peer(7), hello, server.node_id()).await;
    let error = refused.expect_err("the dialer refuses the reply");
    assert_eq!(
        error,
        SessionError::Protocol(ProtocolError::Hello(HelloRefusal::NodeId))
    );
    // A violation of the peer, whom the connector then forgets.
    assert_eq!(Violation::of_session(&error), Some(Violation::Protocol));
}

#[tokio::test]
async fn a_dialer_that_expects_another_node_than_the_one_it_reached_refuses_the_reply() {
    start();
    let (server, client, other) = (identity(1), identity(2), identity(3));
    let bench = serving(&server, Arc::default(), server.node_id()).await;
    let hello = local(&bench, &client, |_| {});
    let refused = dial(&bench, &client, &server, peer(7), hello, other.node_id()).await;
    let error = refused.expect_err("the dialer refuses the reply");
    assert_eq!(
        error,
        SessionError::Protocol(ProtocolError::Hello(HelloRefusal::NodeId))
    );
}

/// A stock client of the one suite that offers `groups` in this order, and a key of its own.
fn stock_client(
    identity: &NodeIdentity,
    groups: Vec<&'static dyn SupportedKxGroup>,
) -> Arc<ClientConfig> {
    use rustls::client::AlwaysResolvesClientRawPublicKeys;
    use rustls::pki_types::CertificateDer;
    use rustls::sign::CertifiedKey;
    let provider = Arc::new(CryptoProvider {
        cipher_suites: vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: groups,
        ..awslc::default_provider()
    });
    let key = tls::TlsSigningKey::new(
        Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([2; 32]))),
        tls::Role::Client,
    );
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

/// Accepts any server key and any signature the profile's verification table has no use for: a
/// stock client that wants a handshake to reach the point where the server refuses it.
#[derive(Debug)]
struct AcceptAnyServer;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServer {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ML_DSA_65]
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Dial the server of `bench` from `ip` with the stock client `config`; the server's score of `ip`
/// once the refusal is in, which is 25 after one refused handshake.
async fn refused_handshake_score(
    bench: &Bench,
    scoring: &Scoring,
    ip: IpAddr,
    config: Arc<ClientConfig>,
) -> u32 {
    let dialing = memory_wss(&bench.server, ip, config);
    let address = SocketAddr::new(peer(1), 4002);
    let hook = Arc::new(|_: SessionError| {});
    let options = ConnectOptions {
        retries: 0,
        ..ConnectOptions::default()
    };
    let (_session, connected) = Session::connect(address, options, hook, dialing);
    assert!(connected.await.is_err());
    // The refusal reaches the server's score a moment after the client has seen its end.
    let now = bench.fakes.clock.now_ms();
    let scored = timeout(Duration::from_secs(5), async {
        while scoring.score(ip, now) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(scored.is_ok(), "the refusal was scored");
    scoring.score(ip, now)
}

#[tokio::test]
async fn a_stock_classical_only_client_is_refused_and_scored_by_its_address() {
    start();
    let (server, client) = (identity(1), identity(2));
    let scoring = Arc::new(Scoring::default());
    let bench = serving(&server, Arc::clone(&scoring), server.node_id()).await;
    let config = stock_client(&client, vec![kx_group::X25519]);
    assert_eq!(
        refused_handshake_score(&bench, &scoring, peer(7), config).await,
        25
    );
    assert_eq!(server.signatures_made(), 0);
}

#[tokio::test]
async fn a_stock_client_that_leads_with_the_classical_group_is_sent_a_retry_and_scored() {
    start();
    let (server, client) = (identity(1), identity(2));
    let scoring = Arc::new(Scoring::default());
    let bench = serving(&server, Arc::clone(&scoring), server.node_id()).await;
    // It offers X25519 first and the hybrid second: the server answers with a HelloRetryRequest,
    // and the profile admits no handshake with a retry.
    let config = stock_client(&client, vec![kx_group::X25519, kx_group::X25519MLKEM768]);
    assert_eq!(
        refused_handshake_score(&bench, &scoring, peer(7), config).await,
        25
    );
}

/// How long, in virtual time, until the server closes a connection that did nothing.
async fn closed_after(mut idle: DuplexStream) -> Duration {
    let started = Instant::now();
    let mut byte = [0u8; 1];
    assert_eq!(idle.read(&mut byte).await.expect("closed by the server"), 0);
    started.elapsed()
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_does_nothing_past_the_time_limit_is_scored() {
    start();
    let server = identity(1);
    let scoring = Arc::new(Scoring::default());
    let bench = serving(&server, Arc::clone(&scoring), server.node_id()).await;
    let (idle, served) = tokio::io::duplex(1024);
    bench.server.accept(Box::new(served), peer(7));
    let elapsed = closed_after(idle).await;
    assert!(elapsed >= LIMIT, "{elapsed:?}");
    // The score is written before the connection's tasks end.
    tokio::task::yield_now().await;
    assert_eq!(scoring.score(peer(7), bench.fakes.clock.now_ms()), 25);
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_upgrades_and_says_no_hello_is_scored_and_closed_in_time() {
    start();
    let (server, client) = (identity(1), identity(2));
    let scoring = Arc::new(Scoring::default());
    let bench = serving(&server, Arc::clone(&scoring), server.node_id()).await;
    let dialing = memory_wss(
        &bench.server,
        peer(7),
        client_config(&client, server.node_id()),
    );
    let address = SocketAddr::new(peer(1), 4002);
    let stream = dialing(address).await.expect("a TLS connection");
    let (mut reader, _writer) = heartwood_p2p::transport::open(stream, address)
        .await
        .expect("the upgrade");
    // Only a close ends the wait: the first heartbeat is 15 s after the server's start.
    let started = Instant::now();
    while let Received::Binary(_) = reader.next(1 << 20).await {}
    let elapsed = started.elapsed();
    assert!(
        elapsed >= LIMIT && elapsed < Duration::from_secs(15),
        "{elapsed:?}"
    );
    tokio::task::yield_now().await;
    assert_eq!(scoring.score(peer(7), bench.fakes.clock.now_ms()), 25);
    // The peer side is told the code the connection was scored with.
    assert_eq!(
        bench.fakes.peers.hello_refusals(),
        [(peer(7), "hello_too_slow")]
    );
}

#[tokio::test(start_paused = true)]
async fn a_dialer_of_another_chain_that_never_closes_is_ended_at_the_hello_limit() {
    start();
    let (server, client) = (identity(1), identity(2));
    let scoring = Arc::new(Scoring::default());
    let bench = serving(&server, Arc::clone(&scoring), server.node_id()).await;
    // The dialer's hello is the one a node of another chain states: a chain of its own, hello
    // unchanged.
    let (milestones, mut network) = devnet();
    network.chain_id += 1;
    let other = FakeNode::new(FakeChain::at(10, milestones, network).expect("a chain"));
    let hello = HelloIdentity::new(client.node_id(), 0, "0.4.2")
        .local(&*other.chain())
        .expect("a hello")
        .to_bytes()
        .expect("its bytes");
    let dialing = memory_wss(
        &bench.server,
        peer(7),
        client_config(&client, server.node_id()),
    );
    let address = SocketAddr::new(peer(1), 4002);
    let stream = dialing(address).await.expect("a TLS connection");
    let (mut reader, writer) = heartwood_p2p::transport::open(stream, address)
        .await
        .expect("the upgrade");
    let first = Message {
        payload: hello,
        ..Message::client_hello(1)
    };
    writer.binary(first.encode().expect("a frame"));
    // The refusal is answered with its code, then the server's close frame comes ...
    let Received::Binary(bytes) = reader.next(1 << 20).await else {
        panic!("the answer to the hello comes first");
    };
    let answer = Message::parse(&bytes).expect("an answer");
    assert_eq!((answer.kind, answer.id), (Kind::Hello, 1));
    assert_eq!(answer.status_code, 403);
    assert_eq!(answer.payload, b"chain_id_mismatch");
    assert!(matches!(
        reader.next(1 << 20).await,
        Received::Closed(Some(1005))
    ));
    // ... and this dialer does nothing more: no close frame of its own. The server waits for it
    // no longer than it waits for a connection that says nothing (the hello limit), not for the
    // close time of thirty seconds; the stream the dialer reads ends earlier, when the server has
    // written its close frame, so the end of the session is read from the events.
    tokio::time::sleep(LIMIT - Duration::from_secs(2)).await;
    assert!(
        closed(&bench).is_empty(),
        "still waiting for the dialer's close"
    );
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(closed(&bench).len(), 1, "ended at the hello limit");
    drop(writer);
    tokio::task::yield_now().await;
    assert_eq!(scoring.score(peer(7), bench.fakes.clock.now_ms()), 25);
}

/// The sessions the server reported closed.
fn closed(bench: &Bench) -> Vec<heartwood_p2p::server::seams::SessionId> {
    let events = bench.fakes.events.events();
    events
        .iter()
        .filter(|(_, _, open)| !open)
        .map(|(session, _, _)| *session)
        .collect()
}

#[tokio::test]
async fn a_newer_session_of_a_node_id_replaces_the_older_once_its_hello_is_accepted() {
    start();
    let (server, client) = (identity(1), identity(2));
    let bench = serving(&server, Arc::default(), server.node_id()).await;
    let hello = |bench: &Bench| local(bench, &client, |_| {});
    let older = dial(
        &bench,
        &client,
        &server,
        peer(7),
        hello(&bench),
        server.node_id(),
    )
    .await
    .expect("the first session");
    assert_eq!(status(&older).await, Ok(vec![1, 2, 3]));
    let newer = dial(
        &bench,
        &client,
        &server,
        peer(8),
        hello(&bench),
        server.node_id(),
    )
    .await
    .expect("the newer session");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(closed(&bench).len(), 1, "the older session is replaced");
    assert!(status(&older).await.is_err());
    assert_eq!(status(&newer).await, Ok(vec![1, 2, 3]));
}

/// The warnings written on this thread while the guard is held.
#[derive(Clone, Default)]
struct Warnings(Arc<Mutex<Vec<u8>>>);

impl io::Write for Warnings {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Warnings {
    type Writer = Warnings;

    fn make_writer(&'a self) -> Warnings {
        self.clone()
    }
}

impl Warnings {
    /// Collect the warnings and errors this thread logs until the guard is dropped.
    fn collect() -> (Warnings, tracing::subscriber::DefaultGuard) {
        let lines = Warnings::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(lines.clone())
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .finish();
        (lines, tracing::subscriber::set_default(subscriber))
    }

    /// The lines that name an activation the node does not know.
    fn unknown_activations(&self) -> Vec<String> {
        let bytes = self.0.lock().unwrap().clone();
        String::from_utf8(bytes)
            .expect("the lines are text")
            .lines()
            .filter(|line| line.contains("announces an activation"))
            .map(str::to_owned)
            .collect()
    }
}

#[tokio::test]
async fn an_accepting_side_warns_once_of_an_activation_it_does_not_know() {
    start();
    let (warnings, _guard) = Warnings::collect();
    let (server, client) = (identity(1), identity(2));
    let bench = serving(&server, Arc::default(), server.node_id()).await;
    // The dialer announces version 2 from height 1000; the server's chain holds no such entry.
    let hello = local(&bench, &client, |hello| hello.hello.next = Some((1000, 2)));
    let session = dial(&bench, &client, &server, peer(7), hello, server.node_id())
        .await
        .expect("the hello is accepted, with a warning only");
    assert_eq!(status(&session).await, Ok(vec![1, 2, 3]));
    let lines = warnings.unknown_activations();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let expected = format!(
        "The peer at {} announces an activation at height 1000 to protocol version 2 that this node does not know",
        peer(7)
    );
    assert!(lines[0].contains(&expected), "{}", lines[0]);
    assert_deadline(&lines[0]);
}

fn assert_deadline(line: &str) {
    assert!(line.contains("ERROR"), "{line}");
    assert!(line.contains("heartwood update --check"), "{line}");
    assert!(line.contains("upgrade before height 1000"), "{line}");
}

#[tokio::test]
async fn an_accepting_side_that_knows_the_activation_writes_no_warning() {
    start();
    let (warnings, _guard) = Warnings::collect();
    let (server, client) = (identity(1), identity(2));
    let bench = serving(&server, Arc::default(), server.node_id()).await;
    let hello = local(&bench, &client, |_| {});
    dial(&bench, &client, &server, peer(7), hello, server.node_id())
        .await
        .expect("the hello is accepted");
    assert!(warnings.unknown_activations().is_empty());
}

/// The exchange of a dialer whose hello states `ours`, expecting the node `expected`.
fn exchange(ours: &LocalHello, expected: NodeId) -> HelloExchange {
    HelloExchange::new(ours.clone(), Arc::new(move || Some(expected))).expect("an exchange")
}

#[test]
fn a_dialing_side_warns_of_an_activation_the_accepting_side_announces_and_it_does_not_know() {
    let (warnings, _guard) = Warnings::collect();
    let (server, client) = (identity(1), identity(2));
    let ours = LocalHello {
        hello: heartwood_p2p_wire::hello::Hello {
            chain_id: 27_668,
            genesis_hash: [0xab; 32],
            protocol_version: 1,
            next: None,
            node_id: client.node_id().0,
            validator: None,
            p2p_port: 0,
            api_port: 0,
            indexer_port: 0,
            version: "0.4.2".to_owned(),
        },
    };
    let mut theirs = ours.hello.clone();
    theirs.node_id = server.node_id().0;
    let check = exchange(&ours, server.node_id()).check;
    // Nothing announced: accepted, no line.
    let bytes = heartwood_p2p_wire::hello::encode(&theirs).unwrap();
    assert_eq!(check(&bytes), Ok(()));
    assert!(warnings.unknown_activations().is_empty());
    // The accepting side announces version 2 from height 1000: accepted, with one line.
    theirs.next = Some((1000, 2));
    let bytes = heartwood_p2p_wire::hello::encode(&theirs).unwrap();
    assert_eq!(check(&bytes), Ok(()));
    let lines = warnings.unknown_activations();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let expected = format!(
        "The peer {} announces an activation at height 1000 to protocol version 2 that this node does not know",
        server.node_id()
    );
    assert!(lines[0].contains(&expected), "{}", lines[0]);
    assert_deadline(&lines[0]);
    // An activation this node announces itself is known: no further line.
    let mut known = ours.clone();
    known.hello.next = Some((1000, 2));
    let check = exchange(&known, server.node_id()).check;
    assert_eq!(check(&bytes), Ok(()));
    assert_eq!(warnings.unknown_activations().len(), 1);
}

/// The validator the hello that a server of `role`, whose node is given the validator `named`,
/// answers a dialer with.
async fn answered_validator(role: Role, named: Address) -> Option<[u8; 32]> {
    start();
    let (server, client) = (identity(1), identity(2));
    let hello = HelloIdentity {
        validator: Some(named),
        ..HelloIdentity::new(server.node_id(), 4002, "0.4.2")
    };
    let wire = Wire::wss(server_config(&server), Arc::new(hello));
    let bench =
        Bench::scored_over_wire(ServerOptions { role, ..options() }, Arc::default(), wire).await;
    let local = local(&bench, &client, |_| {});
    let seen = Arc::new(Mutex::new(None));
    let record = Arc::clone(&seen);
    let expected = server.node_id();
    let exchange = HelloExchange {
        send: local.to_bytes().expect("bytes"),
        current: Arc::new(|| true),
        check: Arc::new(move |bytes: &[u8]| {
            let remote = heartwood_p2p_wire::hello::decode(bytes).expect("a hello");
            assert_eq!(remote.node_id, expected.0);
            *record.lock().unwrap() = Some(remote.validator);
            Ok(())
        }),
    };
    let config = client_config(&client, server.node_id());
    let hook = Arc::new(|_: SessionError| {});
    let dialing = memory_wss(&bench.server, peer(7), config);
    let address = SocketAddr::new(peer(1), 4002);
    let options = ConnectOptions {
        retries: 0,
        ..ConnectOptions::default()
    };
    let (_session, connected) =
        Session::connect_hello(address, options, Some(exchange), hook, dialing);
    connected.await.expect("the hellos are accepted");
    let seen = seen.lock().unwrap().take();
    seen.expect("the reply was judged")
}

#[tokio::test]
async fn a_sentry_names_no_validator_in_its_hello() {
    let named = Address::from_public_key(identity(4).public_key());
    assert_eq!(answered_validator(Role::Sentry, named).await, None);
}

#[tokio::test]
async fn a_public_relay_names_its_validator_in_its_hello() {
    let named = Address::from_public_key(identity(4).public_key());
    let seen = answered_validator(Role::Public, named).await;
    assert_eq!(seen, Some(*named.as_bytes()));
}
