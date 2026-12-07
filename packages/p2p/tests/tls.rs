//! The TLS profile of wire v2 over loopback connections between two of our nodes, and against
//! stock rustls peers: the negotiated parameters, the refusals, the node key file.
//!
//! Tests that need crafted input (a tampered signature, a malformed handshake, a handshake fuzzer)
//! are not here; they are run separately by a person.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use heartwood_p2p::identity::NodeKeyError;
use heartwood_p2p::tls::{
    self, AllowList, AnyNode, NodeId, NodeIdentity, PeerKeyPolicy, TlsError, TlsProfile, accept,
    connect, spki_of,
};
use heartwood_primitives::hex;
use heartwood_primitives::keyid::KeyId;
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{
    AlwaysResolvesClientRawPublicKeys, ClientSessionStore, ResolvesClientCert, Resumption,
    Tls12ClientSessionValue, Tls13ClientSessionValue,
};
use rustls::crypto::aws_lc_rs::{self as awslc, cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, DigitallySignedStruct, HandshakeKind, NamedGroup, ProtocolVersion, ServerConfig,
    SignatureScheme, SupportedCipherSuite,
};
use tokio::net::{TcpListener, TcpStream};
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

fn server_config(identity: &NodeIdentity, policy: Arc<dyn PeerKeyPolicy>) -> Arc<ServerConfig> {
    Arc::new(TlsProfile::server(identity, policy).expect("a server configuration"))
}

fn client_config(identity: &NodeIdentity, expected: Option<NodeId>) -> Arc<ClientConfig> {
    let config = match expected {
        Some(id) => TlsProfile::client_pinned(identity, id),
        None => TlsProfile::client_unpinned(identity),
    };
    Arc::new(config.expect("a client configuration"))
}

type Accepted = Result<NodeId, TlsError>;

/// Run one handshake between `server` and `client` over loopback TCP; each side's outcome is the
/// id it read of its peer.
async fn run(server: Arc<ServerConfig>, client: Arc<ClientConfig>) -> (Accepted, Accepted) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let serving = async move {
        let (stream, _) = listener.accept().await.expect("accept");
        accept(server, stream, LIMIT).await.map(|(_, id)| id)
    };
    let dialling = async move {
        let stream = TcpStream::connect(address).await.expect("connect");
        connect(client, stream, LIMIT).await.map(|(_, id)| id)
    };
    tokio::join!(serving, dialling)
}

#[tokio::test]
async fn two_nodes_complete_a_full_handshake_and_name_each_other() {
    start();
    let (a, b) = (identity(1), identity(2));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let server = server_config(&a, Arc::new(AnyNode));
    let client = client_config(&b, Some(a.node_id()));
    let serving = async move {
        let (stream, _) = listener.accept().await.expect("accept");
        accept(server, stream, LIMIT).await
    };
    let dialling = async move {
        let stream = TcpStream::connect(address).await.expect("connect");
        connect(client, stream, LIMIT).await
    };
    let (served, dialled) = tokio::join!(serving, dialling);
    let (served, client_id) = served.expect("the server accepts");
    let (dialled, server_id) = dialled.expect("the client connects");
    // The client names no server: the connection name is not sent.
    assert_eq!(served.get_ref().1.server_name(), None);
    assert_eq!(client_id, b.node_id());
    assert_eq!(server_id, a.node_id());
    // The parameters, read from the connections themselves and not only through the assertion.
    let (_, server_side) = served.get_ref();
    let (_, client_side) = dialled.get_ref();
    let states: [&rustls::CommonState; 2] = [server_side, client_side];
    for state in states {
        assert_eq!(state.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(state.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(
            state
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            state.negotiated_cipher_suite().map(|suite| suite.suite()),
            Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
        );
        let entries = state.peer_certificates().expect("a peer key");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].as_ref().len(), 1974);
    }
    // Each side signed once.
    assert_eq!(a.signatures_made(), 1);
    assert_eq!(b.signatures_made(), 1);
}

#[tokio::test]
async fn application_bytes_cross_the_session() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    start();
    let (a, b) = (identity(3), identity(4));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let server = server_config(&a, Arc::new(AnyNode));
    let client = client_config(&b, Some(a.node_id()));
    let serving = async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let (mut session, _) = accept(server, stream, LIMIT).await.expect("accept");
        let mut buffer = [0u8; 5];
        session.read_exact(&mut buffer).await.expect("read");
        session.write_all(&buffer).await.expect("echo");
        session.flush().await.expect("flush");
        buffer
    };
    let dialling = async move {
        let stream = TcpStream::connect(address).await.expect("connect");
        let (mut session, _) = connect(client, stream, LIMIT).await.expect("connect");
        session.write_all(b"hello").await.expect("write");
        session.flush().await.expect("flush");
        let mut buffer = [0u8; 5];
        session.read_exact(&mut buffer).await.expect("read back");
        buffer
    };
    let (served, dialled) = tokio::join!(serving, dialling);
    assert_eq!((&served, &dialled), (b"hello", b"hello"));
}

#[tokio::test]
async fn an_unpinned_client_and_an_allow_list_server_work_for_the_nodes_they_name() {
    start();
    let (a, b) = (identity(5), identity(6));
    let server = server_config(&a, Arc::new(AllowList::new([b.node_id()])));
    let (served, dialled) = run(server, client_config(&b, None)).await;
    assert_eq!(served, Ok(b.node_id()));
    assert_eq!(dialled, Ok(a.node_id()));
}

/// A client with the stock rustls configuration of a given set of groups, accepting any server
/// key: the peer a classical-only or foreign node would be.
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
        vec![SignatureScheme::ML_DSA_65, SignatureScheme::ED25519]
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

fn stock_client(groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<ClientConfig> {
    stock_client_with(vec![cipher_suite::TLS13_AES_256_GCM_SHA384], groups)
}

fn stock_client_with(
    suites: Vec<SupportedCipherSuite>,
    groups: Vec<&'static dyn SupportedKxGroup>,
) -> Arc<ClientConfig> {
    let provider = Arc::new(CryptoProvider {
        cipher_suites: suites,
        kx_groups: groups,
        ..awslc::default_provider()
    });
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServer));
    // A client key of its own, so that a refusal is about the group and not about a missing key.
    let key = certified(&identity(90), 90, tls::Role::Client);
    Arc::new(
        builder.with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(key))),
    )
}

/// The raw public key of `identity`, whose seed is the byte `n`, with a signer over the same seed.
fn certified(identity: &NodeIdentity, n: u8, role: tls::Role) -> Arc<CertifiedKey> {
    let key = tls::TlsSigningKey::new(Arc::new(seed(n)), role);
    assert_eq!(key.public_key(), identity.public_key());
    Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(spki_of(identity.public_key()))],
        Arc::new(key),
    ))
}

#[tokio::test]
async fn a_stock_client_with_only_x25519_is_refused_inside_the_handshake_before_anyone_signs() {
    start();
    let server_id = identity(10);
    let server = server_config(&server_id, Arc::new(AnyNode));
    let (served, dialled) = run(server, stock_client(vec![kx_group::X25519])).await;
    assert!(served.is_err(), "{served:?}");
    assert!(dialled.is_err(), "{dialled:?}");
    assert_eq!(server_id.signatures_made(), 0);
}

#[tokio::test]
async fn a_stock_client_offering_no_group_the_profile_supports_is_refused_before_anyone_signs() {
    start();
    for groups in [
        vec![kx_group::SECP256R1],
        vec![kx_group::SECP384R1, kx_group::X25519],
        vec![kx_group::MLKEM768],
    ] {
        let server_id = identity(11);
        let server = server_config(&server_id, Arc::new(AnyNode));
        let (served, dialled) = run(server, stock_client(groups)).await;
        assert!(served.is_err(), "{served:?}");
        assert!(dialled.is_err(), "{dialled:?}");
        assert_eq!(server_id.signatures_made(), 0);
    }
}

#[tokio::test]
async fn a_stock_client_offering_only_another_suite_or_group_is_refused_before_anyone_signs() {
    start();
    // The hybrid group with another suite, and the profile's suite with another hybrid group: the
    // profile admits one suite and one group, so each is refused inside the handshake, with no
    // signature made, and not by the assertion after it.
    let aes_128 = cipher_suite::TLS13_AES_128_GCM_SHA256;
    let chacha = cipher_suite::TLS13_CHACHA20_POLY1305_SHA256;
    let aes_256 = cipher_suite::TLS13_AES_256_GCM_SHA384;
    let cases: [(SupportedCipherSuite, &'static dyn SupportedKxGroup); 3] = [
        (aes_128, kx_group::X25519MLKEM768),
        (chacha, kx_group::X25519MLKEM768),
        (aes_256, kx_group::SECP256R1MLKEM768),
    ];
    for (suite, group) in cases {
        let server_id = identity(13);
        let server = server_config(&server_id, Arc::new(AnyNode));
        let (served, dialled) = run(server, stock_client_with(vec![suite], vec![group])).await;
        assert!(
            matches!(&served, Err(TlsError::Handshake(_))),
            "{suite:?} {served:?}"
        );
        assert!(dialled.is_err(), "{suite:?} {dialled:?}");
        assert_eq!(server_id.signatures_made(), 0, "{suite:?}");
    }
}

/// A server with our keys and our verifier whose provider offers `suites` and `groups`: a node
/// that was configured by hand and not through the profile.
fn lax_server(
    identity: &NodeIdentity,
    suites: Vec<SupportedCipherSuite>,
    groups: Vec<&'static dyn SupportedKxGroup>,
) -> Arc<ServerConfig> {
    let provider = Arc::new(CryptoProvider {
        cipher_suites: suites,
        kx_groups: groups,
        signature_verification_algorithms: tls::verification_algorithms(tls::Role::Client),
        ..awslc::default_provider()
    });
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_client_cert_verifier(Arc::new(tls::PeerKeyVerifier::new(
                Arc::new(AnyNode),
                tls::Role::Client,
            )))
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
                identity.certified_key(tls::Role::Server),
            ))),
    )
}

#[tokio::test]
async fn a_server_offering_only_another_suite_or_group_is_refused_before_anyone_signs() {
    start();
    let aes_128 = cipher_suite::TLS13_AES_128_GCM_SHA256;
    let chacha = cipher_suite::TLS13_CHACHA20_POLY1305_SHA256;
    let aes_256 = cipher_suite::TLS13_AES_256_GCM_SHA384;
    let cases: [(SupportedCipherSuite, &'static dyn SupportedKxGroup); 4] = [
        (aes_128, kx_group::X25519MLKEM768),
        (chacha, kx_group::X25519MLKEM768),
        (aes_256, kx_group::SECP256R1MLKEM768),
        (aes_256, kx_group::X25519),
    ];
    for (suite, group) in cases {
        let (server_id, client_id) = (identity(14), identity(15));
        let server = lax_server(&server_id, vec![suite], vec![group]);
        let client = client_config(&client_id, Some(server_id.node_id()));
        let (_, dialled) = run(server, client).await;
        assert!(
            matches!(&dialled, Err(TlsError::Handshake(_))),
            "{suite:?} {dialled:?}"
        );
        assert_eq!(client_id.signatures_made(), 0, "{suite:?}");
        assert_eq!(server_id.signatures_made(), 0, "{suite:?}");
    }
}

#[tokio::test]
async fn a_stock_client_that_leads_with_x25519_is_sent_a_retry_and_the_assertion_refuses_it() {
    start();
    // The client offers X25519 first and the hybrid second: rustls sends a key share for X25519
    // only, the server answers with a HelloRetryRequest, and the handshake finishes as a full
    // handshake with a retry. The profile admits none.
    let server_id = identity(12);
    let server = server_config(&server_id, Arc::new(AnyNode));
    let client = stock_client(vec![kx_group::X25519, kx_group::X25519MLKEM768]);
    let (served, _) = run(server, client).await;
    assert!(
        matches!(served, Err(TlsError::Negotiated(reason)) if reason.contains("full handshake")),
        "{served:?}"
    );
}

#[tokio::test]
async fn a_valid_but_unexpected_key_is_refused_by_a_pinned_client_before_it_signs() {
    start();
    let (server_id, client_id, other) = (identity(20), identity(21), identity(22));
    let server = server_config(&server_id, Arc::new(AnyNode));
    // The client pinned the id of another node.
    let client = client_config(&client_id, Some(other.node_id()));
    let (served, dialled) = run(server, client).await;
    let error = dialled.expect_err("the client refuses the key");
    assert!(error.to_string().contains("pinned"), "{error}");
    assert!(served.is_err(), "{served:?}");
    assert_eq!(
        client_id.signatures_made(),
        0,
        "the client signed for a key it did not expect"
    );
}

#[tokio::test]
async fn a_valid_key_that_is_not_in_the_servers_set_is_refused_by_the_server() {
    start();
    let (server_id, client_id, expected) = (identity(23), identity(24), identity(25));
    let server = server_config(&server_id, Arc::new(AllowList::new([expected.node_id()])));
    let client = client_config(&client_id, Some(server_id.node_id()));
    let (served, _) = run(server, client).await;
    // The client's handshake is over when it has sent its last flight; the server's refusal reaches
    // it as an alert on the next read.
    assert!(served.is_err(), "{served:?}");
}

/// A client that advertises raw public keys and then has none to send.
#[derive(Debug)]
struct NoClientKey;

impl ResolvesClientCert for NoClientKey {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        None
    }
    fn only_raw_public_keys(&self) -> bool {
        true
    }
    fn has_certs(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn a_client_with_no_key_and_a_client_with_no_authentication_are_refused() {
    start();
    let provider = Arc::new(CryptoProvider {
        cipher_suites: vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![kx_group::X25519MLKEM768],
        ..awslc::default_provider()
    });
    let builder = || {
        ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServer))
    };
    let empty = Arc::new(builder().with_client_cert_resolver(Arc::new(NoClientKey)));
    let none = Arc::new(builder().with_no_client_auth());
    // A client that advertises raw keys and sends none is refused when its empty Certificate
    // arrives, after the server signed its own flight; a client that does not advertise raw keys
    // is refused as incompatible before the server signs anything.
    for (client, server_signatures) in [(empty, 1), (none, 0)] {
        let server_id = identity(30);
        let server = server_config(&server_id, Arc::new(AnyNode));
        let (served, _) = run(server, client).await;
        assert!(served.is_err(), "{served:?}");
        assert_eq!(server_id.signatures_made(), server_signatures);
    }
}

#[tokio::test]
async fn a_peer_that_negotiates_x25519_is_closed_by_the_assertion_on_both_sides() {
    start();
    // Two misbuilt peers, stock rustls with our verifier and keys but a provider that also offers
    // X25519 and prefers it: the handshake completes with X25519, and the assertion that each side
    // runs after it closes the connection.
    let (server_id, client_id) = (identity(40), identity(41));
    let lax_provider = |peer| {
        Arc::new(CryptoProvider {
            cipher_suites: vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
            kx_groups: vec![kx_group::X25519, kx_group::X25519MLKEM768],
            signature_verification_algorithms: tls::verification_algorithms(peer),
            ..awslc::default_provider()
        })
    };
    let verifier = |peer| Arc::new(tls::PeerKeyVerifier::new(Arc::new(AnyNode), peer));
    let lax_server = Arc::new(
        ServerConfig::builder_with_provider(lax_provider(tls::Role::Client))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_client_cert_verifier(verifier(tls::Role::Client))
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(certified(
                &server_id,
                40,
                tls::Role::Server,
            )))),
    );
    let lax_client = Arc::new(
        ClientConfig::builder_with_provider(lax_provider(tls::Role::Server))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .dangerous()
            .with_custom_certificate_verifier(verifier(tls::Role::Server))
            .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
                certified(&client_id, 41, tls::Role::Client),
            ))),
    );
    let (served, dialled) = run(lax_server, lax_client).await;
    for outcome in [served, dialled] {
        assert!(
            matches!(outcome, Err(TlsError::Negotiated(reason)) if reason.contains("X25519MLKEM768")),
            "{outcome:?}"
        );
    }
}

#[tokio::test]
async fn a_connection_that_does_nothing_is_dropped_at_its_limit() {
    start();
    let server_id = identity(50);
    let server = server_config(&server_id, Arc::new(AnyNode));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    // A client that connects and sends nothing.
    let idle = TcpStream::connect(address).await.expect("connect");
    let (stream, _) = listener.accept().await.expect("accept");
    let started = tokio::time::Instant::now();
    let result = accept(server, stream, Duration::from_millis(300)).await;
    assert!(
        matches!(result, Err(TlsError::Timeout)),
        "{:?}",
        result.map(|(_, id)| id)
    );
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(server_id.signatures_made(), 0);
    drop(idle);
}

#[tokio::test]
async fn a_server_that_never_answers_is_dropped_at_the_clients_limit() {
    start();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let client_id = identity(51);
    let client = client_config(&client_id, None);
    let stream = TcpStream::connect(address).await.expect("connect");
    let (_held, _) = listener.accept().await.expect("accept");
    let started = tokio::time::Instant::now();
    let result = connect(client, stream, Duration::from_millis(300)).await;
    assert!(
        matches!(result, Err(TlsError::Timeout)),
        "{:?}",
        result.map(|(_, id)| id)
    );
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(client_id.signatures_made(), 0);
}

#[test]
fn the_handshake_limit_is_ten_seconds() {
    assert_eq!(tls::HANDSHAKE_LIMIT, Duration::from_secs(10));
}

// The node key file.

struct Config(PathBuf);

impl Config {
    fn new(name: &str) -> Config {
        let dir = std::env::temp_dir().join(format!("heartwood-tls-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("a directory");
        Config(dir)
    }

    fn file(&self) -> PathBuf {
        self.0.join(heartwood_p2p::identity::FILE_NAME)
    }

    fn write(&self, text: &str, mode: u32) {
        let file = self.file();
        let _ = fs::remove_file(&file);
        fs::write(&file, text).expect("write");
        fs::set_permissions(&file, fs::Permissions::from_mode(mode)).expect("mode");
    }
}

impl Drop for Config {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn key_file(n: u8) -> String {
    let id: KeyId = seed(n).public_key().key_id();
    serde_json::json!({
        "format": heartwood_p2p::identity::FORMAT,
        "seed": hex::encode(&[n; 32]),
        "keyId": hex::encode(&id.0),
    })
    .to_string()
}

#[test]
fn the_identity_of_a_node_key_file_is_the_hash_of_its_key() {
    start();
    let config = Config::new("good");
    config.write(&key_file(7), 0o600);
    let loaded = NodeIdentity::load(&config.0).expect("a key file");
    assert_eq!(loaded.node_id(), NodeId::of(&seed(7).public_key()));
    assert_eq!(loaded.node_id(), identity(7).node_id());
    assert_eq!(loaded.public_key(), &seed(7).public_key());
}

#[test]
fn a_missing_or_wrong_node_key_file_gives_no_identity() {
    let config = Config::new("bad");
    assert!(matches!(
        NodeIdentity::load(&config.0),
        Err(NodeKeyError::Missing(_))
    ));
    // Others can read it.
    for mode in [0o644, 0o640, 0o604, 0o660] {
        config.write(&key_file(8), mode);
        assert!(
            matches!(NodeIdentity::load(&config.0), Err(NodeKeyError::Unsafe(_))),
            "mode {mode:o}"
        );
    }
    // A link in its place, even to a file that is fine.
    let target = config.0.join("elsewhere.json");
    fs::write(&target, key_file(8)).expect("write");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("mode");
    let _ = fs::remove_file(config.file());
    symlink(&target, config.file()).expect("link");
    assert!(matches!(
        NodeIdentity::load(&config.0),
        Err(NodeKeyError::Unsafe(_))
    ));
    // A file that does not hold the key it names.
    config.write(
        &key_file(8).replace(&hex::encode(&[8u8; 32]), &hex::encode(&[9u8; 32])),
        0o600,
    );
    assert!(matches!(
        NodeIdentity::load(&config.0),
        Err(NodeKeyError::Malformed { .. })
    ));
    // A file that is not JSON.
    config.write("not a key", 0o600);
    assert!(matches!(
        NodeIdentity::load(&config.0),
        Err(NodeKeyError::Malformed { .. })
    ));
}

// The key log.

#[test]
fn a_configuration_is_not_built_while_a_key_log_file_is_named() {
    start();
    assert_eq!(tls::refuse_key_log_with(|_| None), Ok(()));
    for value in ["", "/tmp/keys", "0"] {
        assert_eq!(
            tls::refuse_key_log_with(|name| (name == "SSLKEYLOGFILE").then(|| value.into())),
            Err(TlsError::KeyLog)
        );
    }
    // Another variable is no matter.
    assert_eq!(
        tls::refuse_key_log_with(|name| (name == "SSLKEYLOGFILEX").then(|| "x".into())),
        Ok(())
    );
}

/// The child of the next test: builds both configurations in whatever environment it was given.
#[test]
#[ignore = "run by a_real_environment_variable_stops_the_configurations, as a child process"]
fn child_builds_both_configurations_and_expects_the_key_log_refusal() {
    start();
    let id = identity(60);
    assert_eq!(
        TlsProfile::server(&id, Arc::new(AnyNode)).err(),
        Some(TlsError::KeyLog)
    );
    assert_eq!(
        TlsProfile::client_unpinned(&id).err(),
        Some(TlsError::KeyLog)
    );
}

#[test]
fn a_real_environment_variable_stops_the_configurations() {
    static CHILDREN: AtomicUsize = AtomicUsize::new(0);
    let run_child = |key_log: Option<&str>| {
        CHILDREN.fetch_add(1, Ordering::SeqCst);
        let mut command = std::process::Command::new(std::env::current_exe().expect("this test"));
        command.args([
            "--ignored",
            "--exact",
            "child_builds_both_configurations_and_expects_the_key_log_refusal",
        ]);
        command.env_remove("SSLKEYLOGFILE");
        if let Some(value) = key_log {
            command.env("SSLKEYLOGFILE", value);
        }
        command.output().expect("the child runs").status.success()
    };
    assert!(
        run_child(Some("/nonexistent/keys.log")),
        "the child must see the refusal"
    );
    // Without the variable the child's expectation fails, so the child above did test something.
    assert!(!run_child(None));
    assert_eq!(CHILDREN.load(Ordering::SeqCst), 2);
}

#[test]
fn the_build_has_no_tls_12() {
    let versions: Vec<_> = rustls::ALL_VERSIONS.iter().map(|v| v.version).collect();
    assert_eq!(versions, vec![ProtocolVersion::TLSv1_3]);
}

/// A stock rustls peer whose key is Ed25519 (a document in the PKCS#8 form, as any stock node
/// would hold), with the hybrid group and the profile's suite.
fn ed25519_certified(seed_byte: u8) -> Arc<CertifiedKey> {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let mut document = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    document.extend_from_slice(&[seed_byte; 32]);
    let key =
        awslc::sign::any_supported_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(document)))
            .expect("an Ed25519 key");
    let spki = key.public_key().expect("a public key").as_ref().to_vec();
    Arc::new(CertifiedKey::new(vec![CertificateDer::from(spki)], key))
}

fn hybrid_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![kx_group::X25519MLKEM768],
        ..awslc::default_provider()
    })
}

#[tokio::test]
async fn a_stock_node_with_an_ed25519_key_is_refused_in_both_roles() {
    start();
    // A stock server with an Ed25519 key, dialled by our client.
    let stock_server = Arc::new(
        ServerConfig::builder_with_provider(hybrid_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_client_cert_verifier(Arc::new(tls::PeerKeyVerifier::new(
                Arc::new(AnyNode),
                tls::Role::Client,
            )))
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
                ed25519_certified(70),
            ))),
    );
    let client_id = identity(71);
    let (served, dialled) = run(stock_server, client_config(&client_id, None)).await;
    // The stock server has no signature scheme in common with a client that offers ML-DSA-65 only.
    assert!(
        matches!(&served, Err(TlsError::Handshake(reason)) if reason.contains("NoSignatureSchemesInCommon")),
        "{served:?}"
    );
    assert!(dialled.is_err(), "{dialled:?}");
    assert_eq!(client_id.signatures_made(), 0);
    // A stock client with an Ed25519 key, accepted by nobody: our server asks for ML-DSA-65.
    let stock_client = {
        let builder = ClientConfig::builder_with_provider(hybrid_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServer));
        Arc::new(builder.with_client_cert_resolver(Arc::new(
            AlwaysResolvesClientRawPublicKeys::new(ed25519_certified(72)),
        )))
    };
    let server_id = identity(73);
    let (served, _) = run(server_config(&server_id, Arc::new(AnyNode)), stock_client).await;
    // The stock client cannot sign with ML-DSA-65, so it sends no key at all.
    assert!(
        matches!(&served, Err(TlsError::Handshake(reason)) if reason.contains("no certificates")),
        "{served:?}"
    );
}

#[tokio::test]
async fn a_server_issues_no_tickets_so_a_client_that_keeps_sessions_never_has_one_to_use() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    start();
    let server_id = identity(80);
    let server = server_config(&server_id, Arc::new(AnyNode));
    // rustls's default client keeps up to 256 sessions in memory and uses a ticket when it has one.
    let mut stock = {
        let builder = ClientConfig::builder_with_provider(hybrid_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServer));
        builder.with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
            certified(&identity(81), 81, tls::Role::Client),
        )))
    };
    stock.enable_early_data = true;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(stock));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let serving = async move {
        for _ in 0..3 {
            let (stream, _) = listener.accept().await.expect("accept");
            // The assertion inside `accept` refuses anything but a full handshake.
            let (mut session, _) = accept(server.clone(), stream, LIMIT)
                .await
                .expect("a full handshake");
            session.write_all(b"k").await.expect("write");
            session.flush().await.expect("flush");
            let mut rest = Vec::new();
            let _ = session.read_to_end(&mut rest).await;
            assert!(rest.is_empty());
        }
    };
    let dialling = async move {
        for _ in 0..3 {
            let stream = TcpStream::connect(address).await.expect("connect");
            let name = ServerName::try_from("node.invalid").expect("a name");
            let mut session = connector.connect(name, stream).await.expect("connect");
            assert_eq!(
                session.get_ref().1.handshake_kind(),
                Some(HandshakeKind::Full)
            );
            let mut byte = [0u8; 1];
            session
                .read_exact(&mut byte)
                .await
                .expect("the server's byte");
            session.shutdown().await.expect("shutdown");
        }
    };
    tokio::join!(serving, dialling);
}

/// A server that is as permissive as stock rustls is by default (tickets, a session cache), with
/// our keys, our verifier and the profile's group and suite.
fn permissive_server(identity: &NodeIdentity) -> Arc<ServerConfig> {
    let provider = Arc::new(CryptoProvider {
        cipher_suites: vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![kx_group::X25519MLKEM768],
        signature_verification_algorithms: tls::verification_algorithms(tls::Role::Client),
        ..awslc::default_provider()
    });
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_client_cert_verifier(Arc::new(tls::PeerKeyVerifier::new(
            Arc::new(AnyNode),
            tls::Role::Client,
        )))
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
            identity.certified_key(tls::Role::Server),
        )));
    assert!(
        config.send_tls13_tickets > 0,
        "the stock default issues tickets"
    );
    Arc::new(config)
}

#[tokio::test]
async fn our_client_never_resumes_a_session_a_permissive_server_offers_it() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    start();
    let (server_id, client_id) = (identity(82), identity(83));
    let permissive = tokio_rustls::TlsAcceptor::from(permissive_server(&server_id));
    let client = client_config(&client_id, Some(server_id.node_id()));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let serving = async move {
        for _ in 0..3 {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut session = permissive.accept(stream).await.expect("the server accepts");
            // The server saw a full handshake each time, and sent its tickets after it.
            assert_eq!(
                session.get_ref().1.handshake_kind(),
                Some(HandshakeKind::Full)
            );
            session.write_all(b"k").await.expect("write");
            session.flush().await.expect("flush");
            let mut rest = Vec::new();
            let _ = session.read_to_end(&mut rest).await;
        }
    };
    let dialling = async move {
        for _ in 0..3 {
            let stream = TcpStream::connect(address).await.expect("connect");
            // `connect` runs the assertion, which refuses any handshake that is not a full one.
            let (mut session, _) = connect(client.clone(), stream, LIMIT)
                .await
                .expect("connect");
            let mut byte = [0u8; 1];
            session
                .read_exact(&mut byte)
                .await
                .expect("the server's byte, and its tickets");
            session.shutdown().await.expect("shutdown");
        }
    };
    tokio::join!(serving, dialling);
}

#[tokio::test]
async fn a_stock_client_holding_a_ticket_gets_a_full_handshake_from_our_server() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    start();
    let (permissive_id, our_id) = (identity(84), identity(85));
    let permissive = tokio_rustls::TlsAcceptor::from(permissive_server(&permissive_id));
    // A stock client with its default session cache, early data on, and a key of its own.
    let mut stock = {
        let builder = ClientConfig::builder_with_provider(hybrid_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServer));
        builder.with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
            certified(&identity(86), 86, tls::Role::Client),
        )))
    };
    stock.enable_early_data = true;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(stock));
    let name = || ServerName::try_from("node.invalid").expect("a name");
    // First, a permissive server hands the client a ticket for the name every node is dialled by.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let serving = async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let mut session = permissive.accept(stream).await.expect("accept");
        session.write_all(b"k").await.expect("write");
        session.flush().await.expect("flush");
        let mut rest = Vec::new();
        let _ = session.read_to_end(&mut rest).await;
    };
    let connector_first = connector.clone();
    let dialling = async move {
        let stream = TcpStream::connect(address).await.expect("connect");
        let mut session = connector_first
            .connect(name(), stream)
            .await
            .expect("connect");
        let mut byte = [0u8; 1];
        session
            .read_exact(&mut byte)
            .await
            .expect("byte and ticket");
        session.shutdown().await.expect("shutdown");
    };
    tokio::join!(serving, dialling);
    // Then our server, which cannot know that ticket, gets the same client.
    let server = server_config(&our_id, Arc::new(AnyNode));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let serving = async move {
        let (stream, _) = listener.accept().await.expect("accept");
        // The assertion inside `accept` refuses anything but a full handshake.
        accept(server, stream, LIMIT).await.map(|(_, id)| id)
    };
    let dialling = async move {
        let stream = TcpStream::connect(address).await.expect("connect");
        let session = connector.connect(name(), stream).await.expect("connect");
        session.get_ref().1.handshake_kind()
    };
    let (served, kind) = tokio::join!(serving, dialling);
    assert!(served.is_ok(), "{served:?}");
    assert_eq!(kind, Some(HandshakeKind::Full));
}

/// A client's session store that counts what a server hands it.
#[derive(Debug, Default)]
struct CountingStore {
    tickets: Mutex<Vec<u32>>,
}

impl ClientSessionStore for CountingStore {
    fn set_kx_hint(&self, _: ServerName<'static>, _: NamedGroup) {}
    fn kx_hint(&self, _: &ServerName<'_>) -> Option<NamedGroup> {
        None
    }
    fn set_tls12_session(&self, _: ServerName<'static>, _: Tls12ClientSessionValue) {}
    fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        None
    }
    fn remove_tls12_session(&self, _: &ServerName<'static>) {}
    fn insert_tls13_ticket(&self, _: ServerName<'static>, value: Tls13ClientSessionValue) {
        if let Ok(mut tickets) = self.tickets.lock() {
            tickets.push(value.max_early_data_size());
        }
    }
    fn take_tls13_ticket(&self, _: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        None
    }
}

/// The early-data allowance of each ticket `server` gives a stock client in one handshake, served
/// through the profile's `accept` when `ours` and through a plain acceptor otherwise.
async fn tickets_given(server: Arc<ServerConfig>, ours: bool) -> Vec<u32> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let store = Arc::new(CountingStore::default());
    let mut stock = {
        let builder = ClientConfig::builder_with_provider(hybrid_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServer));
        builder.with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
            certified(&identity(96), 96, tls::Role::Client),
        )))
    };
    stock.resumption = Resumption::store(store.clone());
    let connector = tokio_rustls::TlsConnector::from(Arc::new(stock));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let serving = async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let mut session = if ours {
            accept(server, stream, LIMIT).await.expect("accept").0
        } else {
            tokio_rustls::TlsAcceptor::from(server)
                .accept(stream)
                .await
                .expect("accept")
        };
        session.write_all(b"k").await.expect("write");
        session.flush().await.expect("flush");
        let mut rest = Vec::new();
        let _ = session.read_to_end(&mut rest).await;
    };
    let dialling = async move {
        let stream = TcpStream::connect(address).await.expect("connect");
        let name = ServerName::try_from("node.invalid").expect("a name");
        let mut session = connector.connect(name, stream).await.expect("connect");
        // The server's tickets come before its byte.
        let mut byte = [0u8; 1];
        session.read_exact(&mut byte).await.expect("the byte");
        session.shutdown().await.expect("shutdown");
    };
    tokio::join!(serving, dialling);
    store.tickets.lock().map(|t| t.clone()).unwrap_or_default()
}

#[tokio::test]
async fn our_server_gives_a_client_no_ticket_and_a_permissive_one_does() {
    start();
    // The control: a server with stock session handling hands this client tickets, so the count
    // below can fail.
    let permissive = tickets_given(permissive_server(&identity(97)), false).await;
    assert!(!permissive.is_empty(), "the control gets tickets");
    let ours = tickets_given(server_config(&identity(98), Arc::new(AnyNode)), true).await;
    assert_eq!(ours, Vec::<u32>::new(), "our server handed out a ticket");
}

#[test]
fn the_configurations_keep_no_session_and_take_no_early_data() {
    start();
    let id = identity(99);
    let server = TlsProfile::server(&id, Arc::new(AnyNode)).expect("a server configuration");
    assert_eq!(server.send_tls13_tickets, 0);
    assert_eq!(server.max_early_data_size, 0);
    assert!(!server.send_half_rtt_data);
    assert!(!server.session_storage.can_cache());
    for client in [
        TlsProfile::client_unpinned(&id).expect("a client configuration"),
        TlsProfile::client_pinned(&id, id.node_id()).expect("a client configuration"),
    ] {
        assert!(!client.enable_early_data);
        assert!(!client.enable_sni);
    }
}

#[tokio::test]
async fn a_verifier_built_for_the_wrong_role_refuses_the_valid_signatures_of_the_right_one() {
    start();
    // The server's verifier is built for server peers, though its peers are clients: the context
    // string of every honest client signature is then the wrong one, and the handshake fails at
    // the server. So the check of the role is live on the verifying side.
    let (server_id, client_id) = (identity(87), identity(88));
    let provider = Arc::new(CryptoProvider {
        cipher_suites: vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![kx_group::X25519MLKEM768],
        signature_verification_algorithms: tls::verification_algorithms(tls::Role::Server),
        ..awslc::default_provider()
    });
    let server = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_client_cert_verifier(Arc::new(tls::PeerKeyVerifier::new(
                Arc::new(AnyNode),
                tls::Role::Server,
            )))
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
                server_id.certified_key(tls::Role::Server),
            ))),
    );
    let (served, _) = run(server, client_config(&client_id, None)).await;
    assert!(
        matches!(&served, Err(TlsError::Handshake(reason)) if reason.contains("CertificateVerify")),
        "{served:?}"
    );
    assert_eq!(
        client_id.signatures_made(),
        1,
        "the client signed, honestly"
    );
}

/// Run the stock `openssl s_client` (classical-only: OpenSSL 3.0 has no hybrid group and no
/// ML-DSA) with `arguments` against one connection of our listener, if the program is installed.
/// Returns what the listener made of the connection, or `None` when there is no such program.
async fn stock_openssl_against(arguments: &[&str]) -> Option<(Accepted, u64)> {
    use std::process::{Command, Stdio};
    start();
    let server = identity(61);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let config = server_config(&server, Arc::new(AnyNode));
    let serving = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        accept(config, stream, LIMIT).await.map(|(_, id)| id)
    });
    let mut command = Command::new("openssl");
    command
        .arg("s_client")
        .arg("-connect")
        .arg(address.to_string())
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let Ok(mut child) = command.spawn() else {
        serving.abort();
        return None;
    };
    // Wait for this child by its handle; one that outlives ten seconds is killed through it.
    let mut waited = 0;
    while child.try_wait().ok().flatten().is_none() {
        if waited >= 100 {
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        waited += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let outcome = tokio::time::timeout(Duration::from_secs(10), serving)
        .await
        .expect("the listener finishes")
        .expect("the listener task");
    Some((outcome, server.signatures_made()))
}

#[tokio::test]
async fn a_stock_openssl_client_limited_to_tls_1_2_is_refused_before_the_server_signs() {
    let Some((outcome, signed)) = stock_openssl_against(&["-tls1_2"]).await else {
        eprintln!("openssl is not installed: skipped");
        return;
    };
    assert!(
        matches!(outcome, Err(TlsError::Handshake(_))),
        "{outcome:?}"
    );
    assert_eq!(signed, 0);
}

#[tokio::test]
async fn a_stock_openssl_client_offering_only_classical_groups_is_refused_before_the_server_signs()
{
    let arguments = ["-tls1_3", "-groups", "X25519:P-256"];
    let Some((outcome, signed)) = stock_openssl_against(&arguments).await else {
        eprintln!("openssl is not installed: skipped");
        return;
    };
    assert!(
        matches!(outcome, Err(TlsError::Handshake(_))),
        "{outcome:?}"
    );
    assert_eq!(signed, 0);
}
