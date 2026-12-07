//! What a mutual handshake of two of our nodes signs: the TLS 1.3 CertificateVerify input, in the
//! byte layout of the wire specification, built by the primitives crate's payload constructor. The
//! signers here wrap the node signer and record every message they are asked to sign; the verifiers
//! are the profile's own, so each signature is checked by the primitives crate's verifier. It is
//! alone in its file so that no other handshake of the process moves the verification count. The
//! tests that tamper with a signature are run separately by a person.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use heartwood_p2p::tls::{
    self, AnyNode, NodeId, PeerKeyVerifier, Role, TlsSigningKey, accept, connect, spki_of,
    verification_algorithms,
};
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use heartwood_primitives::signing::tls as payload;
use rustls::client::{AlwaysResolvesClientRawPublicKeys, Resumption};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self as awslc, cipher_suite, kx_group};
use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer};
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{ClientConfig, Error, ServerConfig, SignatureAlgorithm, SignatureScheme};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

type Log = Arc<Mutex<Vec<Vec<u8>>>>;

/// A node signer that records the messages it is asked to sign.
#[derive(Debug)]
struct Recording {
    inner: TlsSigningKey,
    log: Log,
}

#[derive(Debug)]
struct RecordingSigner {
    inner: Box<dyn Signer>,
    log: Log,
}

impl SigningKey for Recording {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        self.inner
            .choose_scheme(offered)
            .map(|inner| -> Box<dyn Signer> {
                Box::new(RecordingSigner {
                    inner,
                    log: self.log.clone(),
                })
            })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        SigningKey::public_key(&self.inner)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SigningKey::algorithm(&self.inner)
    }
}

impl Signer for RecordingSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        if let Ok(mut log) = self.log.lock() {
            log.push(message.to_vec());
        }
        self.inner.sign(message)
    }

    fn scheme(&self) -> SignatureScheme {
        self.inner.scheme()
    }
}

fn seed(n: u8) -> MlDsaSeed {
    MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))
}

fn recording(n: u8, role: Role, log: &Log) -> Arc<CertifiedKey> {
    let inner = TlsSigningKey::new(Arc::new(seed(n)), role);
    let spki = spki_of(inner.public_key());
    Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(spki)],
        Arc::new(Recording {
            inner,
            log: log.clone(),
        }),
    ))
}

fn provider(peer: Role) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![kx_group::X25519MLKEM768],
        signature_verification_algorithms: verification_algorithms(peer),
        ..awslc::default_provider()
    })
}

/// A configuration pair like the profile's, with recording signers over the seeds `server` and
/// `client`, and the profile's own verifiers (any well-formed key).
fn configs(server: u8, client: u8, log: &Log) -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let server_config = ServerConfig::builder_with_provider(provider(Role::Client))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_client_cert_verifier(Arc::new(PeerKeyVerifier::new(
            Arc::new(AnyNode),
            Role::Client,
        )))
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(recording(
            server,
            Role::Server,
            log,
        ))));
    let mut client_config =
        ClientConfig::builder_with_provider(provider(Role::Server))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PeerKeyVerifier::new(
                Arc::new(AnyNode),
                Role::Server,
            )))
            .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
                recording(client, Role::Client, log),
            )));
    client_config.resumption = Resumption::disabled();
    client_config.enable_early_data = false;
    client_config.enable_sni = false;
    (Arc::new(server_config), Arc::new(client_config))
}

#[tokio::test]
async fn a_mutual_handshake_signs_two_certificate_verify_inputs_in_the_specified_layout() {
    mldsa::selftest::run().expect("the self-test passes");
    let log: Log = Arc::default();
    let (server, client) = configs(41, 42, &log);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let limit = Duration::from_secs(10);
    let before = tls::signatures_verified();
    let serving = async move {
        let (stream, _) = listener.accept().await.expect("accept");
        accept(server, stream, limit).await.map(|(_, id)| id)
    };
    let dialling = async move {
        let stream = TcpStream::connect(address).await.expect("connect");
        connect(client, stream, limit).await.map(|(_, id)| id)
    };
    let (served, dialled) = tokio::join!(serving, dialling);
    let node = |n: u8| NodeId::of(&seed(n).public_key());
    assert_eq!(served, Ok(node(42)));
    assert_eq!(dialled, Ok(node(41)));
    // Each side's signature was accepted by the primitives crate's verifier.
    assert_eq!(tls::signatures_verified() - before, 2);

    let signed = log.lock().expect("the log").clone();
    assert_eq!(signed.len(), 2, "one signature each way");
    // The server signs first (its flight carries the first CertificateVerify), then the client.
    for (message, role, text) in [
        (
            signed.first(),
            payload::TlsRole::Server,
            "TLS 1.3, server CertificateVerify",
        ),
        (
            signed.get(1),
            payload::TlsRole::Client,
            "TLS 1.3, client CertificateVerify",
        ),
    ] {
        let message = message.expect("a signed message");
        // The layout of the wire specification: 64 x 0x20, the 33-byte context string, 0x00 and
        // the 48-byte transcript hash.
        assert_eq!(message.len(), 146);
        assert_eq!(message.first(), Some(&0x20));
        assert_eq!(message.get(..64), Some([0x20u8; 64].as_slice()));
        assert_eq!(message.get(64..97), Some(text.as_bytes()));
        assert_eq!(message.get(97), Some(&0));
        let hash: [u8; 48] = message
            .get(98..)
            .and_then(|hash| hash.try_into().ok())
            .expect("a 48-byte transcript hash");
        assert!(hash.iter().any(|&byte| byte != 0));
        // It is what the payload constructor builds, byte for byte.
        let built = payload::tls13_input(role, &hash);
        assert_eq!(built.as_bytes(), message.as_slice());
        let accepted = payload::tls13_certificate_verify_for(role, message).expect("accepted");
        assert_eq!(accepted, built);
    }
    // The two transcripts differ: the client's covers the server's CertificateVerify.
    assert_ne!(
        signed.first().and_then(|m| m.get(98..)),
        signed.get(1).and_then(|m| m.get(98..))
    );
}
