//! The configurations of the profile: nothing weaker than the profile can be built here.

use std::ffi::OsString;
use std::sync::Arc;

use rustls::client::{AlwaysResolvesClientRawPublicKeys, Resumption};
use rustls::crypto::aws_lc_rs::{self as awslc, cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, KeyProvider};
use rustls::pki_types::PrivateKeyDer;
use rustls::server::{AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage};
use rustls::sign::SigningKey;
use rustls::{ClientConfig, CommonState, ServerConfig};

use super::TlsError;
use super::identity::{NodeId, NodeIdentity};
use super::keys::{Role, verification_algorithms};
use super::negotiated::assert_negotiated;
use super::verifier::{AnyNode, PeerKeyPolicy, PeerKeyVerifier, Pinned};

/// Refuse to go on when the environment names a key log file.
pub fn refuse_key_log() -> Result<(), TlsError> {
    refuse_key_log_with(|name| std::env::var_os(name))
}

/// [`refuse_key_log`] reading the environment through `lookup`, so that a test can name a value
/// without changing the process's environment. A variable that is set at all, an empty one
/// included, is refused.
pub fn refuse_key_log_with(lookup: impl Fn(&str) -> Option<OsString>) -> Result<(), TlsError> {
    match lookup("SSLKEYLOGFILE") {
        Some(_) => Err(TlsError::KeyLog),
        None => Ok(()),
    }
}

/// A key provider that loads nothing: the profile's keys are Heartwood's own signers, never a
/// private key parsed by the TLS library, so AWS-LC's key decoders are not reachable through it.
#[derive(Debug)]
struct NoKeyLoading;

impl KeyProvider for NoKeyLoading {
    fn load_private_key(
        &self,
        _: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        Err(rustls::Error::General(
            "the profile loads no private key from a document".into(),
        ))
    }
}

static NO_KEY_LOADING: NoKeyLoading = NoKeyLoading;

/// The configurations of wire v2's TLS (see the module documentation).
#[derive(Debug, Clone, Copy)]
pub struct TlsProfile;

impl TlsProfile {
    /// The crypto provider: one suite, one group, one verification algorithm (for the signatures of
    /// a peer that plays `peer`).
    fn provider(peer: Role) -> Arc<CryptoProvider> {
        Arc::new(CryptoProvider {
            cipher_suites: vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
            kx_groups: vec![kx_group::X25519MLKEM768],
            signature_verification_algorithms: verification_algorithms(peer),
            secure_random: awslc::default_provider().secure_random,
            key_provider: &NO_KEY_LOADING,
        })
    }

    fn preconditions() -> Result<(), TlsError> {
        refuse_key_log()?;
        if !heartwood_primitives::mldsa::self_test_has_passed() {
            return Err(TlsError::SelfTestMissing);
        }
        Ok(())
    }

    /// The configuration of a server: every client must present a key the `policy` accepts.
    pub fn server(
        identity: &NodeIdentity,
        policy: Arc<dyn PeerKeyPolicy>,
    ) -> Result<ServerConfig, TlsError> {
        Self::preconditions()?;
        let config_error = |error: rustls::Error| TlsError::Config(error.to_string());
        let mut config = ServerConfig::builder_with_provider(Self::provider(Role::Client))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(config_error)?
            .with_client_cert_verifier(Arc::new(PeerKeyVerifier::new(policy, Role::Client)))
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
                identity.certified_key(Role::Server),
            )));
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        config.max_early_data_size = 0;
        config.send_half_rtt_data = false;
        Ok(config)
    }

    /// The configuration of a client dialling the node `expected`: it refuses any other key before
    /// it signs anything. Every dial of a node known by id (a seed entry, a peers-list entry, a
    /// relay, a registered validator) is this one.
    pub fn client_pinned(
        identity: &NodeIdentity,
        expected: NodeId,
    ) -> Result<ClientConfig, TlsError> {
        Self::client_with_policy(identity, Arc::new(Pinned(expected)))
    }

    /// The configuration of a client that accepts any well-formed ML-DSA-65 key from the server:
    /// for an operator's peer given by address alone. It authenticates nobody, so a caller that
    /// has an id for the peer must use [`TlsProfile::client_pinned`], and never fall back to this
    /// one when a lookup of the id comes back empty.
    pub fn client_unpinned(identity: &NodeIdentity) -> Result<ClientConfig, TlsError> {
        Self::client_with_policy(identity, Arc::new(AnyNode))
    }

    /// The configuration of a client that asks `policy` about the server's key.
    pub fn client_with_policy(
        identity: &NodeIdentity,
        policy: Arc<dyn PeerKeyPolicy>,
    ) -> Result<ClientConfig, TlsError> {
        Self::preconditions()?;
        let config_error = |error: rustls::Error| TlsError::Config(error.to_string());
        let mut config = ClientConfig::builder_with_provider(Self::provider(Role::Server))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(config_error)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PeerKeyVerifier::new(policy, Role::Server)))
            .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
                identity.certified_key(Role::Client),
            )));
        config.resumption = Resumption::disabled();
        config.enable_early_data = false;
        config.enable_sni = false;
        Ok(config)
    }

    /// [`assert_negotiated`].
    pub fn assert_negotiated(connection: &CommonState) -> Result<NodeId, TlsError> {
        assert_negotiated(connection)
    }
}

/// Run the self-test once in the test process, so that the verifier decides.
#[cfg(test)]
pub(super) fn ensure_self_test_for_tests() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = heartwood_primitives::mldsa::selftest::run();
    });
}
