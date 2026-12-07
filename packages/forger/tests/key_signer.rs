//! The signer trait the forging code signs through: a signer's signatures are the key's, verified
//! under the key the signer names; a signer needs no seed to be handed to the forging code, and
//! an encrypted key file's signer refuses what the key file refuses.
//!
//! The service-level check that a signature must verify under the signer's own key before a block
//! is made is in `forge_chain.rs`.

#[path = "support/signer_keys.rs"]
mod signer_keys;

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};

use heartwood_forger::{KeySignError, KeySigner, KeystoreSigner, LocalSigner};
use heartwood_keystore::{KdfParams, KeyKind, Keystore, KeystoreError, Passphrase};
use heartwood_primitives::mldsa::{AnyPublicKey, AnySignature, InputKind, VerifyOutcome, selftest};
use heartwood_primitives::signing::{AnySecretKey, SigningMessage, verify_outcome};
use signer_keys::*;

const GOOD: &str = "a passphrase for the tests";

fn pass(text: &str) -> Passphrase {
    Passphrase::from_text(text)
}

/// A key file holding the seed made of the byte `n`, in `dir`.
fn keystore_file(dir: &Config, n: u8) -> std::path::PathBuf {
    let store = Keystore::seal(KeyKind::MlDsa65, &[n; 32], &pass(GOOD), KdfParams::MIN).unwrap();
    let path = dir.0.join("seed.key");
    heartwood_keystore::file::write_new(&path, &store).unwrap();
    path
}

/// Whether `signature` signs `message` for `key`, by the verification a block gets.
fn verdict(
    key: &AnyPublicKey,
    message: &SigningMessage,
    signature: &AnySignature,
) -> VerifyOutcome {
    verify_outcome(&POLICY, InputKind::ConsensusObject, key, message, signature)
}

#[test]
fn a_keystore_signer_names_the_key_of_its_seed_and_signs_for_it() {
    selftest::run().unwrap();
    let dir = Config::new("same-key");
    let path = keystore_file(&dir, 21);
    let signer = KeystoreSigner::open(&path, &pass(GOOD)).unwrap();
    assert_eq!(signer.public_key(), public(21));
    assert_eq!(signer.key_id(), id(21));
    let message = block_message(0xab);
    let signature = signer.sign(&message).unwrap();
    assert_eq!(
        verdict(&public(21), &message, &signature),
        VerifyOutcome::Accepted
    );
    // The same signature is a valid one, by a key that is not the one asked about.
    assert_eq!(
        verdict(&public(22), &message, &signature),
        VerifyOutcome::Rejected
    );
}

#[test]
fn a_keystore_signer_keeps_its_seed_in_locked_pages_where_the_host_allows() {
    selftest::run().unwrap();
    let dir = Config::new("locked-seed");
    let path = keystore_file(&dir, 41);
    let signer = KeystoreSigner::open(&path, &pass(GOOD)).unwrap();
    // The opened seed is dropped by now; what the signer holds for the life of the process is
    // in pages of its own, or the host's refusal to lock them is on record.
    assert!(signer.is_locked() || heartwood_memlock::failure_count() > 0);
    // It still signs for its seed.
    let message = block_message(0x41);
    let signature = signer.sign(&message).unwrap();
    assert_eq!(
        verdict(&public(41), &message, &signature),
        VerifyOutcome::Accepted
    );
}

#[test]
fn a_local_signer_and_a_keystore_signer_of_one_seed_are_one_key() {
    selftest::run().unwrap();
    let dir = Config::new("local-and-keystore");
    let path = keystore_file(&dir, 31);
    let stored = KeystoreSigner::open(&path, &pass(GOOD)).unwrap();
    let local = LocalSigner::new(AnySecretKey::MlDsa65(seed(31)), public(31));
    assert_eq!(stored.public_key(), local.public_key());
    assert_eq!(stored.key_id(), local.key_id());
    let message = block_message(0x31);
    for signer in [&stored as &dyn KeySigner, &local] {
        let signature = signer.sign(&message).unwrap();
        assert_eq!(
            verdict(&signer.public_key(), &message, &signature),
            VerifyOutcome::Accepted
        );
    }
}

/// A signer that holds no seed at all: it asks another that does, as a remote signer would, and
/// counts the calls. The forging code takes it as it takes any signer.
struct Remote {
    far: LocalSigner,
    calls: AtomicUsize,
}

impl KeySigner for Remote {
    fn public_key(&self) -> AnyPublicKey {
        self.far.public_key()
    }

    fn sign(&self, message: &SigningMessage) -> Result<AnySignature, KeySignError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.far.sign(message)
    }
}

#[test]
fn a_signer_that_holds_no_seed_signs_through_the_trait_without_the_caller_changing() {
    selftest::run().unwrap();
    let remote = Remote {
        far: LocalSigner::new(AnySecretKey::MlDsa65(seed(41)), public(41)),
        calls: AtomicUsize::new(0),
    };
    let signer: &dyn KeySigner = &remote;
    let message = block_message(0x41);
    let signature = signer.sign(&message).unwrap();
    assert_eq!(remote.calls.load(Ordering::SeqCst), 1);
    assert_eq!(signer.key_id(), id(41));
    assert_eq!(
        verdict(&signer.public_key(), &message, &signature),
        VerifyOutcome::Accepted
    );
}

#[test]
fn a_keystore_signer_refuses_a_wrong_passphrase_a_file_others_can_read_and_a_link() {
    let dir = Config::new("refusals");
    let path = keystore_file(&dir, 51);
    assert!(matches!(
        KeystoreSigner::open(&path, &pass("not the passphrase")),
        Err(KeystoreError::Decrypt)
    ));
    let link = dir.0.join("link.key");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(matches!(
        KeystoreSigner::open(&link, &pass(GOOD)),
        Err(KeystoreError::Unsafe(_))
    ));
    fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
    assert!(matches!(
        KeystoreSigner::open(&path, &pass(GOOD)),
        Err(KeystoreError::Unsafe(_))
    ));
}

#[test]
fn no_signer_shows_its_seed_in_debug_text_or_errors() {
    let dir = Config::new("no-secret");
    let path = keystore_file(&dir, 0x61);
    let signer = KeystoreSigner::open(&path, &pass(GOOD)).unwrap();
    let local = LocalSigner::new(AnySecretKey::MlDsa65(seed(0x61)), public(0x61));
    let seed_hex = "61".repeat(32);
    let wrong = KeystoreSigner::open(&path, &pass("not the passphrase")).unwrap_err();
    let texts = [
        format!("{signer:?}"),
        format!("{local:?}"),
        format!("{wrong} {wrong:?}"),
        format!("{:?}", KeySignError::Unavailable("away".into())),
    ];
    for text in texts {
        assert!(!text.contains(&seed_hex), "{text}");
        assert!(!text.contains(GOOD), "{text}");
        assert!(!text.contains("not the passphrase"), "{text}");
    }
}
