//! The profile builds no configuration before the ML-DSA-65 self-test has passed in the process:
//! the verifier would refuse every signature, and the failure would look like the peers' fault.
//! This test never runs the self-test.

use std::sync::Arc;

use heartwood_p2p::tls::{
    AnyNode, MlDsa65Tls, NodeIdentity, Role, TlsError, TlsProfile, TlsSigningKey,
};
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use rustls::SignatureScheme;
use rustls::pki_types::SignatureVerificationAlgorithm;
use rustls::sign::SigningKey;
use zeroize::Zeroizing;

#[test]
fn no_configuration_is_built_before_the_self_test_has_passed() {
    assert!(!mldsa::self_test_has_passed());
    let identity = NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([1; 32]))));
    assert_eq!(
        TlsProfile::server(&identity, Arc::new(AnyNode)).err(),
        Some(TlsError::SelfTestMissing)
    );
    assert_eq!(
        TlsProfile::client_unpinned(&identity).err(),
        Some(TlsError::SelfTestMissing)
    );
    assert_eq!(
        TlsProfile::client_pinned(&identity, identity.node_id()).err(),
        Some(TlsError::SelfTestMissing)
    );
    // Nor does the verification algorithm accept anything: a valid signature of the right shape,
    // made here (signing needs no self-test), is refused until the self-test has passed.
    let seed = Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([1; 32])));
    let key = TlsSigningKey::new(seed, Role::Server);
    let signer = key
        .choose_scheme(&[SignatureScheme::ML_DSA_65])
        .expect("the key offers ML-DSA-65");
    let mut message = vec![0x20; 64];
    message.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    message.push(0);
    message.extend_from_slice(&[0x5a; 48]);
    let signature = signer.sign(&message).expect("a signature");
    let algorithm = MlDsa65Tls::for_peer(Role::Server);
    assert!(
        algorithm
            .verify_signature(key.public_key().as_bytes(), &message, &signature)
            .is_err()
    );
    mldsa::selftest::run().expect("the self-test passes");
    assert!(
        algorithm
            .verify_signature(key.public_key().as_bytes(), &message, &signature)
            .is_ok(),
        "the same signature verifies once the self-test has passed"
    );
    assert!(TlsProfile::server(&identity, Arc::new(AnyNode)).is_ok());
}
