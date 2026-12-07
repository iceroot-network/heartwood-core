//! The verifier fails closed: while it has not passed its self-test (the forger role runs it at
//! its start), the verdict on a signature is "unavailable", whoever made the signature and however
//! good it is, and never "accepted". This file tests that verdict of the shared verifier on a
//! signature a key signer made; the forger's use of the verdict (its own refusal while the
//! verifier is unavailable) is not run here. This file runs no self-test, and no test in it may:
//! the verifier's state is the process's.

#[path = "support/signer_keys.rs"]
mod signer_keys;

use heartwood_forger::{KeySignError, KeySigner, KeystoreSigner, LocalSigner};
use heartwood_keystore::{KdfParams, KeyKind, Keystore, Passphrase};
use heartwood_primitives::mldsa::{InputKind, VerifyOutcome};
use heartwood_primitives::signing::{AnySecretKey, verify_outcome};
use signer_keys::*;

#[test]
fn a_key_signer_refuses_to_sign_before_the_self_test() {
    assert!(!heartwood_primitives::mldsa::self_test_has_passed());
    let passphrase = Passphrase::from_text("the test key's passphrase");
    let key = Keystore::seal(KeyKind::MlDsa65, &[7; 32], &passphrase, KdfParams::MIN).unwrap();
    let open = key.open(&passphrase).unwrap();
    let signer = KeystoreSigner::from_unlocked(&open).unwrap();
    let result = signer.sign(&block_message(0xab));
    assert!(matches!(result, Err(KeySignError::Unavailable(_))));
}

#[test]
fn a_signature_is_not_accepted_while_the_verifier_has_not_passed_its_self_test() {
    assert!(
        !heartwood_primitives::mldsa::self_test_has_passed(),
        "this file must not run the self-test"
    );
    let signer = LocalSigner::new(AnySecretKey::MlDsa65(seed(41)), public(41));
    let message = block_message(0xab);
    // Signing checks its own signature without the self-test, so the signer makes one ...
    let signature = signer.sign(&message).unwrap();
    // ... and the verification of a block's signature does not judge it.
    assert_eq!(
        verify_outcome(
            &POLICY,
            InputKind::ConsensusObject,
            &signer.public_key(),
            &message,
            &signature
        ),
        VerifyOutcome::Unavailable
    );
}
