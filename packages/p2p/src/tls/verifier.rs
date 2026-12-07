//! Who a node accepts: the peer-key policy and the verifier both sides of a connection run.
//!
//! There is no certificate authority. The one verifier ([`PeerKeyVerifier`]) serves a server (as the
//! client-certificate verifier) and a client (as the server-certificate verifier), and:
//!
//! 1. accepts exactly one entry and no intermediates, and that entry must be the canonical
//!    `SubjectPublicKeyInfo` of an ML-DSA-65 key whose t1 is not zero;
//! 2. asks the [`PeerKeyPolicy`] whether the node the key names is one to talk to (a pinned id, a
//!    set of ids, any node). A client asks before it signs anything, so a client pinned to a node
//!    never signs for another. A server cannot: TLS 1.3 has it send its CertificateVerify before
//!    it sees the client's key, so a server spends one signature (and a key exchange) on any
//!    client whose hello the profile accepts, whatever its policy; the accept-time refusals and
//!    the handshake rate limits of the listener are the defence against that cost;
//! 3. advertises and accepts the ML-DSA-65 scheme only, and has rustls check the transcript
//!    signature through its raw-key helper against the provider's one verification algorithm. A
//!    signature check is never skipped.
//!
//! A verifier is shared by every connection, so it cannot hand a connection its peer's id: the id
//! is read after the handshake from the one key rustls authenticated ([`super::assert_negotiated`]).

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

use heartwood_primitives::mldsa::AnyPublicKey;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, OtherError, PeerMisbehaved,
    SignatureScheme,
};

use super::TlsError;
use super::identity::NodeId;
use super::keys::{Role, is_certificate_verify_input, public_key_of_spki, verification_algorithms};

/// Why a policy refused a peer's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerRefusal(pub &'static str);

impl fmt::Display for PeerRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for PeerRefusal {}

/// Whether a node whose well-formed key is `key` and whose id is `id` is one to connect with.
/// Called with the key a peer presented, before the peer's signature is checked. A client has
/// signed nothing yet when this is called; a server has already signed its own flight (see the
/// module documentation).
pub trait PeerKeyPolicy: Send + Sync + fmt::Debug {
    /// `Ok` to go on with the handshake, or why not.
    fn accept(&self, key: &AnyPublicKey, id: &NodeId) -> Result<(), PeerRefusal>;
}

/// Any node with a well-formed key: a server that knows nobody in advance, a client dialling an
/// operator's peer given by address.
#[derive(Debug, Clone, Copy)]
pub struct AnyNode;

impl PeerKeyPolicy for AnyNode {
    fn accept(&self, _: &AnyPublicKey, _: &NodeId) -> Result<(), PeerRefusal> {
        Ok(())
    }
}

/// The refusal text of a client pinned to a node whose server presented another key.
pub const NOT_THE_PINNED_KEY: &str = "the peer's key is not the one its id was pinned to";

/// Exactly one node: a seed entry, a peers-list entry, a relay.
#[derive(Debug, Clone, Copy)]
pub struct Pinned(pub NodeId);

impl PeerKeyPolicy for Pinned {
    fn accept(&self, _: &AnyPublicKey, id: &NodeId) -> Result<(), PeerRefusal> {
        if *id == self.0 {
            Ok(())
        } else {
            Err(PeerRefusal(NOT_THE_PINNED_KEY))
        }
    }
}

/// A set of nodes (a registered set of keys): the check is a set lookup.
#[derive(Debug, Clone, Default)]
pub struct AllowList(HashSet<NodeId>);

impl AllowList {
    /// The set of `ids`.
    pub fn new(ids: impl IntoIterator<Item = NodeId>) -> AllowList {
        AllowList(ids.into_iter().collect())
    }
}

impl PeerKeyPolicy for AllowList {
    fn accept(&self, _: &AnyPublicKey, id: &NodeId) -> Result<(), PeerRefusal> {
        if self.0.contains(id) {
            Ok(())
        } else {
            Err(PeerRefusal("the peer's key is not one this node expects"))
        }
    }
}

/// The verifier of a peer's raw public key and handshake signature (see the module documentation).
pub struct PeerKeyVerifier {
    policy: Arc<dyn PeerKeyPolicy>,
    peer: Role,
    algorithms: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for PeerKeyVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerKeyVerifier")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

/// An error of the verifier as rustls carries it to the alert and to the caller.
fn refusal(reason: impl Into<String>) -> Error {
    Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
        TlsError::Handshake(reason.into()),
    ))))
}

impl PeerKeyVerifier {
    /// A verifier of the peers that play `peer` (a server's verifier is for clients, a client's
    /// for servers) that asks `policy` about every peer key.
    pub fn new(policy: Arc<dyn PeerKeyPolicy>, peer: Role) -> PeerKeyVerifier {
        PeerKeyVerifier {
            policy,
            peer,
            algorithms: verification_algorithms(peer),
        }
    }

    fn check_identity(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<(), Error> {
        if !intermediates.is_empty() {
            return Err(refusal("the peer sent more than one entry"));
        }
        let key =
            public_key_of_spki(end_entity.as_ref()).map_err(|error| refusal(error.to_string()))?;
        let id = NodeId::of(&key);
        self.policy
            .accept(&key, &id)
            .map_err(|error| refusal(error.to_string()))
    }

    /// Check the CertificateVerify of the peer.
    fn check_signature(
        &self,
        message: &[u8],
        entry: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        if signed.scheme != SignatureScheme::ML_DSA_65 {
            return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
        }
        if !is_certificate_verify_input(self.peer, message) {
            return Err(refusal(
                "the signed message is not the peer's CertificateVerify input",
            ));
        }
        // The key is checked again here: the entry that signed is the entry that was judged.
        public_key_of_spki(entry.as_ref()).map_err(|error| refusal(error.to_string()))?;
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(entry.as_ref()),
            signed,
            &self.algorithms,
        )
    }
}

/// The methods the server-side and the client-side trait share: no TLS 1.2, one scheme, raw keys.
macro_rules! shared_methods {
    () => {
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(Error::General("TLS 1.2 is not allowed".into()))
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            signed: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.check_signature(message, cert, signed)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ML_DSA_65]
        }

        fn requires_raw_public_keys(&self) -> bool {
            true
        }
    };
}

impl ServerCertVerifier for PeerKeyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check_identity(end_entity, intermediates)?;
        Ok(ServerCertVerified::assertion())
    }

    shared_methods!();
}

impl ClientCertVerifier for PeerKeyVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check_identity(end_entity, intermediates)?;
        Ok(ClientCertVerified::assertion())
    }

    shared_methods!();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::keys::spki_of;
    use heartwood_primitives::mldsa::MlDsaSeed;
    use zeroize::Zeroizing;

    fn key(byte: u8) -> AnyPublicKey {
        MlDsaSeed::from_bytes(Zeroizing::new([byte; 32])).public_key()
    }

    fn entry(byte: u8) -> CertificateDer<'static> {
        CertificateDer::from(spki_of(&key(byte)))
    }

    fn server_name() -> ServerName<'static> {
        ServerName::try_from("node.invalid").expect("a name")
    }

    /// What a client's verifier says of a server that presents `end_entity` and `intermediates`.
    fn judged_by_client(
        policy: Arc<dyn PeerKeyPolicy>,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<(), Error> {
        PeerKeyVerifier::new(policy, Role::Server)
            .verify_server_cert(
                end_entity,
                intermediates,
                &server_name(),
                &[],
                UnixTime::now(),
            )
            .map(|_| ())
    }

    /// The same for a server's verifier and a client.
    fn judged_by_server(
        policy: Arc<dyn PeerKeyPolicy>,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<(), Error> {
        PeerKeyVerifier::new(policy, Role::Client)
            .verify_client_cert(end_entity, intermediates, UnixTime::now())
            .map(|_| ())
    }

    #[test]
    fn one_well_formed_key_is_judged_by_the_policy_in_both_roles() {
        let pinned = Arc::new(Pinned(NodeId::of(&key(1))));
        assert!(judged_by_client(pinned.clone(), &entry(1), &[]).is_ok());
        assert!(judged_by_server(pinned.clone(), &entry(1), &[]).is_ok());
        assert!(judged_by_client(pinned.clone(), &entry(2), &[]).is_err());
        assert!(judged_by_server(pinned, &entry(2), &[]).is_err());
        let allowed = Arc::new(AllowList::new([NodeId::of(&key(3))]));
        assert!(judged_by_client(allowed.clone(), &entry(3), &[]).is_ok());
        assert!(judged_by_server(allowed.clone(), &entry(4), &[]).is_err());
        assert!(judged_by_client(Arc::new(AnyNode), &entry(5), &[]).is_ok());
    }

    #[test]
    fn a_second_entry_is_refused_whatever_the_policy_and_the_first_entry() {
        // Both entries are keys the policy would accept: it is the number of entries that is wrong.
        let all = Arc::new(AllowList::new([NodeId::of(&key(1)), NodeId::of(&key(2))]));
        for policy in [all as Arc<dyn PeerKeyPolicy>, Arc::new(AnyNode)] {
            let (first, second) = (entry(1), entry(2));
            let by_client = judged_by_client(policy.clone(), &first, std::slice::from_ref(&second));
            let by_server = judged_by_server(policy, &first, std::slice::from_ref(&second));
            for refused in [by_client, by_server] {
                assert!(
                    matches!(&refused, Err(error) if error.to_string().contains("more than one entry")),
                    "{refused:?}"
                );
            }
        }
    }

    #[test]
    fn bytes_that_are_no_key_are_refused_before_the_policy_is_asked() {
        /// A policy that fails the test when it is asked.
        #[derive(Debug)]
        struct NeverAsked;
        impl PeerKeyPolicy for NeverAsked {
            fn accept(&self, _: &AnyPublicKey, _: &NodeId) -> Result<(), PeerRefusal> {
                panic!("the policy was asked about bytes that are no key");
            }
        }
        let not_a_key = CertificateDer::from(b"not a key".to_vec());
        assert!(judged_by_client(Arc::new(NeverAsked), &not_a_key, &[]).is_err());
        assert!(judged_by_server(Arc::new(NeverAsked), &not_a_key, &[]).is_err());
    }

    #[test]
    fn a_verifier_offers_ml_dsa_65_and_requires_raw_keys_and_a_client_key() {
        let server = PeerKeyVerifier::new(Arc::new(AnyNode), Role::Client);
        let client = PeerKeyVerifier::new(Arc::new(AnyNode), Role::Server);
        let schemes = vec![SignatureScheme::ML_DSA_65];
        assert_eq!(
            ServerCertVerifier::supported_verify_schemes(&client),
            schemes
        );
        assert_eq!(
            ClientCertVerifier::supported_verify_schemes(&server),
            schemes
        );
        assert!(ServerCertVerifier::requires_raw_public_keys(&client));
        assert!(ClientCertVerifier::requires_raw_public_keys(&server));
        assert!(ClientCertVerifier::offer_client_auth(&server));
        assert!(ClientCertVerifier::client_auth_mandatory(&server));
        assert!(ClientCertVerifier::root_hint_subjects(&server).is_empty());
    }
}
