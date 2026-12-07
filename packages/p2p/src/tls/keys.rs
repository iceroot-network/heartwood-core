//! The signer and the verifier of the handshake: Heartwood's own ML-DSA-65, plugged into rustls.
//!
//! - [`TlsSigningKey`] is a rustls `SigningKey` over an ML-DSA-65 seed. It signs through the
//!   primitives crate (hedged, and checked by the authoritative verifier before it leaves), and
//!   only a message the payload constructor accepts for its role: 64 bytes of 0x20, the context
//!   string, a zero byte and a 48-byte transcript hash. The key therefore cannot be used as a
//!   signing oracle for any other message, and no signing message of the chain (which begins with
//!   a tag length and the letter `h`) has that shape.
//! - [`MlDsa65Tls`] is the one signature verification algorithm of the provider. It verifies
//!   through the primitives crate's authoritative verifier, which fails closed until the start-up
//!   self-test has passed. AWS-LC is not asked to verify an ML-DSA-65 signature of the handshake.
//!
//! The CertificateVerify shape check is the primitives crate's TLS signing payload constructor
//! (`signing::tls`): the signer and the verifier here sign and verify only the message it builds.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use heartwood_primitives::SchemeId;
use heartwood_primitives::mldsa::{
    AfterAccept, AnyPublicKey, AnySignature, CrossCheckPolicy, InputKind, PUBLIC_KEY_LEN, Sampling,
    VerifyOutcome,
};
use heartwood_primitives::signing::tls as payload;
use heartwood_primitives::signing::verify_outcome;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer,
    alg_id,
};
use rustls::sign::{Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};

use super::TlsError;
use super::identity::SeedSource;

/// The fixed bytes before an ML-DSA-65 key in its `SubjectPublicKeyInfo` (RFC 9881): a sequence of
/// 1,970 bytes holding the algorithm identifier (object identifier 2.16.840.1.101.3.4.3.18, no
/// parameters) and a bit string of 1,953 bytes whose first byte, the unused-bit count, is zero.
pub const SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];

/// The length of an ML-DSA-65 key's `SubjectPublicKeyInfo`: what a node sends as its raw public key.
pub const ML_DSA_65_SPKI_LEN: usize = 22 + PUBLIC_KEY_LEN;

/// The `SubjectPublicKeyInfo` of `key`, the bytes a raw public key carries on the wire.
pub fn spki_of(key: &AnyPublicKey) -> Vec<u8> {
    let mut spki = Vec::with_capacity(ML_DSA_65_SPKI_LEN);
    spki.extend_from_slice(&SPKI_PREFIX);
    spki.extend_from_slice(key.as_bytes());
    spki
}

/// The ML-DSA-65 key in the `SubjectPublicKeyInfo` `spki`, if the bytes are exactly the canonical
/// encoding of one: the fixed prefix, the exact length, and a key whose t1 is not all zero.
pub fn public_key_of_spki(spki: &[u8]) -> Result<AnyPublicKey, TlsError> {
    if spki.len() != ML_DSA_65_SPKI_LEN {
        return Err(TlsError::PeerKey(
            "it is not a 1,974-byte ML-DSA-65 SubjectPublicKeyInfo",
        ));
    }
    let key = spki
        .strip_prefix(SPKI_PREFIX.as_slice())
        .ok_or(TlsError::PeerKey(
            "its algorithm identifier is not ML-DSA-65's",
        ))?;
    AnyPublicKey::from_bytes(SchemeId::MlDsa65, key)
        .map_err(|_| TlsError::PeerKey("it is not a valid ML-DSA-65 key"))
}

/// The side of a connection a CertificateVerify signature is made for: the context string of
/// its input names it, so a key bound to one role signs the other's input never.
pub use heartwood_primitives::signing::tls::TlsRole as Role;

/// Whether `message` is shaped as the input of `role`'s TLS 1.3 CertificateVerify signature under
/// this profile: what the primitives crate's payload constructor accepts for that role (it judges
/// by the same function, and allocates nothing).
pub fn is_certificate_verify_input(role: Role, message: &[u8]) -> bool {
    payload::tls13_role(message) == Some(role)
}

/// A rustls signing key over an ML-DSA-65 seed, bound to one role: it signs that role's
/// CertificateVerify input and nothing else.
pub struct TlsSigningKey {
    source: Arc<dyn SeedSource>,
    role: Role,
    public: AnyPublicKey,
    spki: Vec<u8>,
    signatures: Arc<AtomicU64>,
}

impl TlsSigningKey {
    /// The key whose seed `source` holds, for `role`.
    pub fn new(source: Arc<dyn SeedSource>, role: Role) -> TlsSigningKey {
        let public = source.seed().public_key();
        TlsSigningKey::counting(source, role, public, Arc::new(AtomicU64::new(0)))
    }

    /// [`TlsSigningKey::new`] counting its signatures in `signatures`, so that the keys of one
    /// identity share a count.
    pub(super) fn counting(
        source: Arc<dyn SeedSource>,
        role: Role,
        public: AnyPublicKey,
        signatures: Arc<AtomicU64>,
    ) -> TlsSigningKey {
        let spki = spki_of(&public);
        TlsSigningKey {
            source,
            role,
            public,
            spki,
            signatures,
        }
    }

    /// The public key.
    pub fn public_key(&self) -> &AnyPublicKey {
        &self.public
    }

    /// The signatures made with this key since it was built.
    pub fn signatures_made(&self) -> u64 {
        self.signatures.load(Ordering::Relaxed)
    }
}

impl fmt::Debug for TlsSigningKey {
    /// The key's public bytes are not written, and the seed never.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsSigningKey").finish_non_exhaustive()
    }
}

impl SigningKey for TlsSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ML_DSA_65)
            .then(|| -> Box<dyn Signer> {
                Box::new(MlDsa65Signer {
                    source: self.source.clone(),
                    role: self.role,
                    signatures: self.signatures.clone(),
                })
            })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        // rustls has no value for ML-DSA; its own ML-DSA key reports this one too.
        SignatureAlgorithm::Unknown(0)
    }
}

struct MlDsa65Signer {
    source: Arc<dyn SeedSource>,
    role: Role,
    signatures: Arc<AtomicU64>,
}

impl fmt::Debug for MlDsa65Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65Signer").finish_non_exhaustive()
    }
}

impl Signer for MlDsa65Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let message = payload::tls13_certificate_verify_for(self.role, message).map_err(|_| {
            Error::General(
                "the node key signs its role's TLS 1.3 CertificateVerify input and nothing else"
                    .into(),
            )
        })?;
        let signature = payload::sign(self.role, &self.source.seed(), &message)
            .map_err(|_| Error::General("ML-DSA-65 signing failed".into()))?;
        self.signatures.fetch_add(1, Ordering::Relaxed);
        Ok(signature.as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ML_DSA_65
    }
}

/// The cross-check policy of every signature this crate verifies: the authoritative verifier
/// decides; a handshake or an attestation signature is not cross-checked by the library (AWS-LC),
/// and a block's, a consensus object, is after the verifier accepted it.
pub(crate) const CROSS_CHECK: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

static VERIFIED: AtomicU64 = AtomicU64::new(0);

/// How many handshake signatures the verifier has accepted since the process started: a handshake
/// between two of our nodes accepts two (one each way). A verifier that skips the check shows as
/// a handshake that moves this count by less.
pub fn signatures_verified() -> u64 {
    VERIFIED.load(Ordering::Relaxed)
}

/// The provider's one signature verification algorithm: ML-DSA-65 through the primitives crate's
/// authoritative verifier, for the signatures of one peer role. A key that is not a valid
/// ML-DSA-65 key, a signature of another length and a message that is not that role's TLS 1.3
/// CertificateVerify input verify nothing, and neither does any signature while the start-up
/// self-test has not passed in the process. A verifier that panics gives an invalid signature, as
/// the primitives crate rules.
///
/// A server verifies the signatures of clients and a client those of servers, so each side's
/// provider holds the algorithm of the other role, and the context string is checked once, here.
#[derive(Debug)]
pub struct MlDsa65Tls {
    peer: Role,
}

impl SignatureVerificationAlgorithm for MlDsa65Tls {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let message = payload::tls13_certificate_verify_for(self.peer, message)
            .map_err(|_| InvalidSignature)?;
        let key = AnyPublicKey::from_bytes(SchemeId::MlDsa65, public_key)
            .map_err(|_| InvalidSignature)?;
        let signature =
            AnySignature::from_bytes(SchemeId::MlDsa65, signature).map_err(|_| InvalidSignature)?;
        // A handshake signature has its own kind: it runs no cross-check and does not move the
        // process-wide counter of accepted transactions that sampling uses.
        match verify_outcome(
            &CROSS_CHECK,
            InputKind::Handshake,
            &key,
            &message,
            &signature,
        ) {
            VerifyOutcome::Accepted => {
                VERIFIED.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            // A verifier that panicked is an invalid signature, as the primitives crate rules
            // (`mldsa::health()` counts the panics). "Could not judge because the self-test has
            // not passed" cannot happen through the profile: its constructors refuse to build a
            // configuration before the self-test has passed, and it never un-passes.
            VerifyOutcome::Rejected | VerifyOutcome::Unavailable => Err(InvalidSignature),
        }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ML_DSA_65
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ML_DSA_65
    }
}

impl MlDsa65Tls {
    /// The algorithm that verifies the signatures of a peer that plays `peer`.
    pub const fn for_peer(peer: Role) -> MlDsa65Tls {
        MlDsa65Tls { peer }
    }
}

static SERVER_PEER: MlDsa65Tls = MlDsa65Tls::for_peer(Role::Server);
static CLIENT_PEER: MlDsa65Tls = MlDsa65Tls::for_peer(Role::Client);
static ALL_SERVER_PEER: [&dyn SignatureVerificationAlgorithm; 1] = [&SERVER_PEER];
static ALL_CLIENT_PEER: [&dyn SignatureVerificationAlgorithm; 1] = [&CLIENT_PEER];
static MAPPING_SERVER_PEER: [(SignatureScheme, &[&dyn SignatureVerificationAlgorithm]); 1] =
    [(SignatureScheme::ML_DSA_65, &ALL_SERVER_PEER)];
static MAPPING_CLIENT_PEER: [(SignatureScheme, &[&dyn SignatureVerificationAlgorithm]); 1] =
    [(SignatureScheme::ML_DSA_65, &ALL_CLIENT_PEER)];

/// The provider's table of verification algorithms for the signatures of a peer that plays `peer`:
/// ML-DSA-65 and nothing else.
pub fn verification_algorithms(peer: Role) -> WebPkiSupportedAlgorithms {
    match peer {
        Role::Server => WebPkiSupportedAlgorithms {
            all: &ALL_SERVER_PEER,
            mapping: &MAPPING_SERVER_PEER,
        },
        Role::Client => WebPkiSupportedAlgorithms {
            all: &ALL_CLIENT_PEER,
            mapping: &MAPPING_CLIENT_PEER,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_primitives::mldsa::{self, MlDsaSeed};
    use zeroize::Zeroizing;

    fn seed(byte: u8) -> Arc<MlDsaSeed> {
        Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([byte; 32])))
    }

    fn input(context: &[u8], hash_len: usize) -> Vec<u8> {
        let mut message = vec![0x20; 64];
        message.extend_from_slice(context);
        message.push(0);
        message.extend(std::iter::repeat_n(0x5a, hash_len));
        message
    }

    #[test]
    fn the_spki_prefix_is_the_one_rustls_builds() {
        let key = seed(7).public_key();
        let ours = spki_of(&key);
        let theirs = rustls::sign::public_key_to_spki(&alg_id::ML_DSA_65, key.as_bytes());
        assert_eq!(ours.as_slice(), theirs.as_ref());
        assert_eq!(ours.len(), 1974);
        assert_eq!(public_key_of_spki(&ours).as_ref(), Ok(&key));
    }

    #[test]
    fn a_spki_that_is_not_canonical_is_refused() {
        let key = seed(7).public_key();
        let good = spki_of(&key);
        assert!(public_key_of_spki(&good[..1973]).is_err());
        let mut longer = good.clone();
        longer.push(0);
        assert!(public_key_of_spki(&longer).is_err());
        // The key alone, with no wrapper.
        assert!(public_key_of_spki(key.as_bytes()).is_err());
        // Another algorithm identifier.
        let mut other = good.clone();
        if let Some(byte) = other.get_mut(16) {
            *byte = 0x11;
        }
        assert!(public_key_of_spki(&other).is_err());
        // A key whose t1 is zero.
        let mut weak = SPKI_PREFIX.to_vec();
        weak.extend_from_slice(&[0; PUBLIC_KEY_LEN]);
        assert!(public_key_of_spki(&weak).is_err());
    }

    #[test]
    fn only_the_certificate_verify_input_of_its_own_role_has_the_shape() {
        let (server, client) = (Role::Server, Role::Client);
        for (role, other) in [(server, client), (client, server)] {
            assert!(is_certificate_verify_input(
                role,
                &input(role.context(), 48)
            ));
            assert!(!is_certificate_verify_input(
                role,
                &input(role.context(), 32)
            ));
            assert!(!is_certificate_verify_input(
                role,
                &input(role.context(), 49)
            ));
            assert!(!is_certificate_verify_input(
                role,
                &input(other.context(), 48)
            ));
            assert!(!is_certificate_verify_input(role, &[]));
            assert!(!is_certificate_verify_input(
                role,
                &input(b"TLS 1.3, other CertificateVerify", 48)
            ));
            // The byte between the context string and the hash is zero, and only zero.
            let mut separated = input(role.context(), 48);
            if let Some(byte) = separated.get_mut(64 + role.context().len()) {
                *byte = 1;
            }
            assert!(!is_certificate_verify_input(role, &separated));
            let mut wrong_spaces = input(role.context(), 48);
            if let Some(byte) = wrong_spaces.get_mut(63) {
                *byte = 0x21;
            }
            assert!(!is_certificate_verify_input(role, &wrong_spaces));
        }
    }

    #[test]
    fn a_signature_of_the_signer_verifies_under_its_key_and_under_no_other() {
        super::super::profile::ensure_self_test_for_tests();
        let key = TlsSigningKey::new(seed(1), Role::Client);
        let other = TlsSigningKey::new(seed(2), Role::Client);
        let offered = [
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ML_DSA_65,
        ];
        let Some(signer) = key.choose_scheme(&offered) else {
            panic!("the key offers ML-DSA-65");
        };
        assert_eq!(signer.scheme(), SignatureScheme::ML_DSA_65);
        let message = input(Role::Client.context(), 48);
        let signature = signer.sign(&message).unwrap_or_default();
        assert_eq!(signature.len(), 3309);
        assert_eq!(key.signatures_made(), 1);
        assert_eq!(other.signatures_made(), 0);
        let algorithm = MlDsa65Tls::for_peer(Role::Client);
        assert!(
            algorithm
                .verify_signature(key.public_key().as_bytes(), &message, &signature)
                .is_ok()
        );
        assert!(
            algorithm
                .verify_signature(other.public_key().as_bytes(), &message, &signature)
                .is_err()
        );
        // Another message under the same signature.
        let later = input(Role::Server.context(), 48);
        assert!(
            algorithm
                .verify_signature(key.public_key().as_bytes(), &later, &signature)
                .is_err()
        );
    }

    #[cfg(feature = "node")]
    #[test]
    fn a_node_key_whose_seed_a_keeper_holds_signs_as_the_same_key_and_keeps_no_seed_of_its_own() {
        use crate::identity::NodeKey;
        use crate::seed::SeedKeeper;
        use std::path::Path;

        super::super::profile::ensure_self_test_for_tests();
        struct Keeper([u8; 32]);
        impl SeedKeeper for Keeper {
            fn copy(&self) -> MlDsaSeed {
                MlDsaSeed::from_bytes(Zeroizing::new(self.0))
            }
            fn is_locked(&self) -> bool {
                true
            }
        }
        let plain = seed(8);
        let named = plain.public_key().key_id();
        let node =
            NodeKey::from_keeper(Box::new(Keeper([8; 32])), named, Path::new("node-key.json"))
                .expect("a keeper whose seed makes the id");
        // The key is the plain key's: the same public key, and a signature that verifies under it.
        assert_eq!(node.public(), &plain.public_key());
        assert!(node.seed_is_locked());
        assert!(matches!(node.seed(), crate::seed::SeedRef::Owned(_)));
        let key = TlsSigningKey::new(Arc::new(node), Role::Client);
        let Some(signer) = key.choose_scheme(&[SignatureScheme::ML_DSA_65]) else {
            panic!("the key offers ML-DSA-65");
        };
        let message = input(Role::Client.context(), 48);
        let signature = signer.sign(&message).unwrap_or_default();
        let algorithm = MlDsa65Tls::for_peer(Role::Client);
        assert!(
            algorithm
                .verify_signature(plain.public_key().as_bytes(), &message, &signature)
                .is_ok()
        );
        // A keeper whose seed makes another key id is refused, as a seed that does is.
        let wrong =
            NodeKey::from_keeper(Box::new(Keeper([9; 32])), named, Path::new("node-key.json"));
        assert!(wrong.is_err());
        // A key that holds its seed itself is not in locked pages of a keeper's.
        let held = NodeKey::from_seed(&[8; 32], named, Path::new("node-key.json")).expect("a key");
        assert!(!held.seed_is_locked());
        assert!(matches!(held.seed(), crate::seed::SeedRef::Borrowed(_)));
    }

    #[cfg(feature = "node")]
    #[test]
    fn a_handshake_signature_with_a_kept_seed_does_not_derive_the_public_key_again() {
        use crate::identity::NodeKey;
        use crate::seed::SeedKeeper;
        use std::path::Path;

        super::super::profile::ensure_self_test_for_tests();
        struct Keeper([u8; 32]);
        impl SeedKeeper for Keeper {
            /// A copy that has derived nothing, as the keeper of a relay makes it.
            fn copy(&self) -> MlDsaSeed {
                MlDsaSeed::from_bytes(Zeroizing::new(self.0))
            }
        }
        let named = seed(12).public_key().key_id();
        let node = NodeKey::from_keeper(
            Box::new(Keeper([12; 32])),
            named,
            Path::new("node-key.json"),
        )
        .expect("a keeper whose seed makes the id");
        let key = TlsSigningKey::new(Arc::new(node), Role::Server);
        let Some(signer) = key.choose_scheme(&[SignatureScheme::ML_DSA_65]) else {
            panic!("the key offers ML-DSA-65");
        };
        // The key derived the public key once, when it was made; the handshakes derive nothing.
        mldsa::reset_call_counts();
        for _ in 0..4 {
            assert!(signer.sign(&input(Role::Server.context(), 48)).is_ok());
        }
        assert_eq!(mldsa::call_counts().signatures, 4);
        assert_eq!(mldsa::call_counts().derivations, 0);
    }

    #[test]
    fn the_algorithm_of_a_role_refuses_a_valid_signature_of_the_other_roles_input() {
        super::super::profile::ensure_self_test_for_tests();
        let seed = seed(6);
        let public = seed.public_key();
        let server_input = input(Role::Server.context(), 48);
        // A valid signature, made here with the primitives directly: the signers of this module
        // would not sign the other role's input.
        let signature = mldsa::sign_hedged(&seed, &server_input).expect("a signature");
        let for_client = MlDsa65Tls::for_peer(Role::Client);
        let for_server = MlDsa65Tls::for_peer(Role::Server);
        assert!(
            for_server
                .verify_signature(public.as_bytes(), &server_input, signature.as_bytes())
                .is_ok()
        );
        assert!(
            for_client
                .verify_signature(public.as_bytes(), &server_input, signature.as_bytes())
                .is_err()
        );
    }

    #[test]
    fn a_key_signs_its_roles_input_and_not_the_other_roles() {
        let server = TlsSigningKey::new(seed(5), Role::Server);
        let Some(signer) = server.choose_scheme(&[SignatureScheme::ML_DSA_65]) else {
            panic!("the key offers ML-DSA-65");
        };
        assert!(signer.sign(&input(Role::Client.context(), 48)).is_err());
        assert_eq!(server.signatures_made(), 0);
        assert!(signer.sign(&input(Role::Server.context(), 48)).is_ok());
        assert_eq!(server.signatures_made(), 1);
    }

    #[test]
    fn the_key_offers_no_other_scheme_and_signs_no_other_message() {
        let key = TlsSigningKey::new(seed(3), Role::Server);
        assert!(
            key.choose_scheme(&[
                SignatureScheme::ED25519,
                SignatureScheme::ECDSA_NISTP256_SHA256
            ])
            .is_none()
        );
        assert!(key.choose_scheme(&[]).is_none());
        let Some(signer) = key.choose_scheme(&[SignatureScheme::ML_DSA_65]) else {
            panic!("the key offers ML-DSA-65");
        };
        // The signing message of the chain's tags is not a TLS input.
        use heartwood_primitives::signing::{
            ChainIdentity, SigningContext, SigningScope, SigningTag,
        };
        let scope = SigningScope {
            chain: ChainIdentity {
                chain_id: 1,
                genesis_hash: [9; 32],
                hrp: heartwood_primitives::Hrp::Tice,
            },
            context: SigningContext::Chain,
        };
        for tag in SigningTag::ALL {
            let payload = scope.message(tag, &[4; 32]);
            assert!(signer.sign(payload.as_bytes()).is_err(), "{tag:?}");
        }
        assert!(signer.sign(b"anything").is_err());
        assert_eq!(key.signatures_made(), 0);
    }
}
