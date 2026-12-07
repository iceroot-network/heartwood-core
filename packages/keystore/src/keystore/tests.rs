//! What needs the module's private parts: a file sealed honestly under the right passphrase whose
//! header names the key of another seed.

use super::*;

const GOOD: &str = "a passphrase for the tests";

/// A file sealed under `GOOD` with `secret` inside and a header that names the key of `named`.
fn sealed_naming(kind: KeyKind, secret: &[u8; SECRET_LEN], named: &[u8; SECRET_LEN]) -> Keystore {
    sealed_with_cost(kind, secret, named, KdfParams::MIN)
}

fn sealed_with_cost(
    kind: KeyKind,
    secret: &[u8; SECRET_LEN],
    named: &[u8; SECRET_LEN],
    kdf: KdfParams,
) -> Keystore {
    let passphrase = Passphrase::from_text(GOOD);
    let header = Header {
        kind,
        kdf,
        salt: [3; SALT_LEN],
        nonce: [4; NONCE_LEN],
        key_id: public_key(kind, named).unwrap().key_id(),
    };
    let header_bytes = header.encode();
    let key = derive(&passphrase, &header.salt, &header.kdf).unwrap();
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_slice()).unwrap();
    let mut sealed = secret.to_vec();
    let nonce = (&header.nonce[..]).try_into().unwrap();
    cipher
        .encrypt_in_place(&nonce, &header_bytes, &mut sealed)
        .unwrap();
    Keystore {
        header,
        header_bytes,
        sealed,
    }
}

#[test]
fn a_file_below_the_new_file_cost_is_reported_weak_on_open() {
    let passphrase = Passphrase::from_text(GOOD);
    let seed = [6; SECRET_LEN];
    let minimum = KdfParams::MIN;
    for (cost, weak) in [
        (
            KdfParams {
                memory_kib: 8,
                ..minimum
            },
            true,
        ),
        (
            KdfParams {
                iterations: 1,
                ..minimum
            },
            true,
        ),
        (minimum, false),
    ] {
        let sealed = sealed_with_cost(KeyKind::MlDsa65, &seed, &seed, cost);
        let store = Keystore::decode(&sealed.encode()).unwrap();
        let opened = store.open(&passphrase).unwrap();
        assert_eq!(&*opened.secret_bytes(), &seed);
        assert_eq!(opened.info().below_new_file_cost, weak, "{cost:?}");
        assert_eq!(opened.info(), store.info());
    }
}

#[test]
fn a_seed_that_does_not_make_the_key_the_header_names_is_refused_when_opened() {
    {
        let kind = KeyKind::MlDsa65;
        let (one, other) = ([1u8; SECRET_LEN], [2u8; SECRET_LEN]);
        let passphrase = Passphrase::from_text(GOOD);
        let mismatched = sealed_naming(kind, &one, &other);
        // The file decodes, says the other key, and decrypts under the right passphrase; the open
        // still refuses it, and refuses it as a mismatch, not as a wrong passphrase.
        let again = Keystore::decode(&mismatched.encode()).unwrap();
        assert_eq!(
            again.info().key_id,
            public_key(kind, &other).unwrap().key_id()
        );
        assert_eq!(
            again.open(&passphrase).unwrap_err(),
            KeystoreError::KeyMismatch
        );
        assert_eq!(
            again
                .change_passphrase(
                    &passphrase,
                    &Passphrase::from_text("another passphrase"),
                    KdfParams::MIN
                )
                .unwrap_err(),
            KeystoreError::KeyMismatch
        );
        // The same seed under a header that names its own key opens.
        let honest = sealed_naming(kind, &one, &one);
        assert_eq!(honest.open(&passphrase).unwrap().kind(), kind);
    }
}

/// A secret is in locked pages, or the lock was refused and the refusal was counted: a host with
/// a small limit on locked memory (a container's 64 KiB, with other tests holding pages) may
/// refuse some of the many buffers these tests make, and that is not a failure of the code.
fn locked_or_reported(locked: bool) {
    assert!(locked || heartwood_memlock::failure_count() > 0);
}

#[test]
fn an_opened_seed_and_a_passphrase_are_in_locked_pages_where_the_host_allows() {
    let passphrase = Passphrase::from_text(GOOD);
    locked_or_reported(passphrase.is_locked());
    // A passphrase moved in from a vector, and a clone, are in pages of their own too.
    locked_or_reported(Passphrase::new(GOOD.as_bytes().to_vec()).is_locked());
    locked_or_reported(passphrase.clone().is_locked());
    {
        let kind = KeyKind::MlDsa65;
        let secret = [5u8; SECRET_LEN];
        let store = sealed_naming(kind, &secret, &secret);
        let opened = store.open(&passphrase).unwrap();
        locked_or_reported(opened.is_locked());
        // The copy for a long-lived holder is in locked pages as well, with the same bytes.
        let kept = opened.secret_buf();
        locked_or_reported(kept.is_locked());
        assert_eq!(kept.as_slice(), &secret[..]);
        assert_eq!(&*opened.secret_bytes(), &secret);
    }
}

#[test]
fn a_seed_is_sealed_and_opened_whether_or_not_the_pages_could_be_locked() {
    // The lock is best effort: under a limit that refuses it (the host's, or none) the same
    // seed seals and opens and the wrong passphrase is still refused.
    let passphrase = Passphrase::from_text(GOOD);
    let secret = [9u8; SECRET_LEN];
    let store = Keystore::seal(KeyKind::MlDsa65, &secret, &passphrase, KdfParams::MIN).unwrap();
    assert_eq!(&*store.open(&passphrase).unwrap().secret_bytes(), &secret);
    assert_eq!(
        store
            .open(&Passphrase::from_text("another passphrase"))
            .unwrap_err(),
        KeystoreError::Decrypt
    );
}

#[test]
fn a_signing_key_for_the_life_of_the_process_keeps_its_seed_in_locked_pages() {
    use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, InputKind, Sampling};
    use heartwood_primitives::signing::{ChainIdentity, SigningContext, offchain_message};
    use heartwood_primitives::{Hrp, signing};
    let secret = [7u8; SECRET_LEN];
    let store = sealed_naming(KeyKind::MlDsa65, &secret, &secret);
    let opened = store.open(&Passphrase::from_text(GOOD)).unwrap();
    let key = opened.locked_key().unwrap();
    drop(opened);
    // The seed the key signs from is in pages of its own, with the seed's bytes.
    locked_or_reported(key.is_locked());
    assert_eq!(key.seed.as_slice(), &secret[..]);
    assert_eq!(key.public_key().key_id(), store.info().key_id);
    // It signs what the plain secret key signs: the signature verifies under the public key.
    let chain = ChainIdentity {
        chain_id: 1,
        genesis_hash: [3; 32],
        hrp: Hrp::Tice,
    };
    // The verifier refuses everything until its self-test has passed in the process.
    assert!(heartwood_primitives::mldsa::selftest::run().is_ok());
    let message = offchain_message(&chain, SigningContext::Chain, "locked key");
    let signature = key.sign(&message).unwrap();
    let policy = CrossCheckPolicy {
        transactions: Sampling { every: 0 },
        consensus_objects: AfterAccept,
    };
    let kind = InputKind::ConsensusObject;
    let public = key.public_key();
    assert!(signing::verify(
        &policy, kind, &public, &message, &signature
    ));
    let other = offchain_message(&chain, SigningContext::Chain, "another text");
    assert!(!signing::verify(&policy, kind, &public, &other, &signature));
    assert!(!format!("{key:?}").contains("0707"));
}
