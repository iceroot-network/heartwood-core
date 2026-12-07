//! The key behind a signature: what the forging code asks to sign, and what a key holder is.
//!
//! The forging code takes a [`KeySigner`], never a seed: it hands over the payload to sign and
//! gets a signature back. A signer holds its key however it likes. [`KeystoreSigner`] holds a seed
//! opened from an encrypted key file. A remote signer, or a separate signer process that
//! unlocks the keys once per boot, implements the same trait and the forging code does not change.

use std::fmt;
use std::path::Path;

use heartwood_keystore::{KeystoreError, LockedKey, Passphrase, Unlocked};
use heartwood_p2p::seed::SeedKeeper;

use crate::node_seed::LockedSeed;
use heartwood_primitives::errors::SigError;
use heartwood_primitives::keyid::KeyId;
use heartwood_primitives::mldsa::{self, AnyPublicKey, AnySignature};
use heartwood_primitives::signing::{self, AnySecretKey, SigningMessage};
use thiserror::Error;

/// A signature could not be made.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KeySignError {
    /// The key refused to sign.
    #[error("the key cannot sign: {0}")]
    Sign(#[from] SigError),
    /// The key is held where it cannot be reached now (a signer process that is not there, a key
    /// that has not been unlocked). The text names no secret.
    #[error("the key is not available: {0}")]
    Unavailable(String),
}

/// A key that signs payloads.
pub trait KeySigner: Send + Sync {
    /// The public key of the key that signs.
    fn public_key(&self) -> AnyPublicKey;

    /// The signature of `payload`, the signature's own scheme being the key's.
    fn sign(&self, payload: &SigningMessage) -> Result<AnySignature, KeySignError>;

    /// The id of the key that signs.
    fn key_id(&self) -> KeyId {
        self.public_key().key_id()
    }
}

/// A key held in this process, from a secret key.
pub struct LocalSigner {
    secret: AnySecretKey,
    public: AnyPublicKey,
}

impl LocalSigner {
    /// A signer for `secret`, whose public key is `public`.
    pub fn new(secret: AnySecretKey, public: AnyPublicKey) -> LocalSigner {
        LocalSigner { secret, public }
    }
}

impl fmt::Debug for LocalSigner {
    /// The key id; the secret is never written.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalSigner")
            .field("key_id", &self.public.key_id())
            .finish_non_exhaustive()
    }
}

impl KeySigner for LocalSigner {
    fn public_key(&self) -> AnyPublicKey {
        self.public.clone()
    }

    fn sign(&self, payload: &SigningMessage) -> Result<AnySignature, KeySignError> {
        Ok(signing::sign(&self.secret, payload)?)
    }
}

/// A key opened from an encrypted key file: the seed stays in locked pages of its own for the life
/// of the signer (where the platform allows) and is overwritten when the signer is dropped. Each
/// signature takes a copy for that call only and overwrites it after.
#[derive(Debug)]
pub struct KeystoreSigner(LockedKey);

impl KeystoreSigner {
    /// The signer of the seed in `unlocked`. The unlocked seed can be dropped after: the signer
    /// holds a locked copy of its own.
    pub fn from_unlocked(unlocked: &Unlocked) -> Result<KeystoreSigner, KeystoreError> {
        Ok(KeystoreSigner(unlocked.locked_key()?))
    }

    /// Whether the signer's seed is in pages locked out of swap (a report for logs and tests).
    pub fn is_locked(&self) -> bool {
        self.0.is_locked()
    }

    /// Whether the authenticated file's derivation cost is below the minimum for a new seal.
    pub fn below_new_file_cost(&self) -> bool {
        self.0.info().below_new_file_cost
    }

    /// Report a memory-protection failure once per process, and identify an unlocked consensus key.
    pub fn report_memory_lock(&self, seed: &LockedSeed, path: &Path) {
        if let Some(note) = heartwood_memlock::take_failure_note() {
            heartwood_kernel::warning!("{note}");
        }
        if !(self.is_locked() && seed.is_locked()) {
            heartwood_kernel::warning!(
                "the consensus key {} was held in unlocked memory",
                path.display()
            );
        }
    }

    /// The signer of the key file at `path`, read through the checked descriptor (a link, a file
    /// others can reach or a file of another length is refused) and opened with `passphrase`.
    pub fn open(path: &Path, passphrase: &Passphrase) -> Result<KeystoreSigner, KeystoreError> {
        let unlocked = heartwood_keystore::file::read(path)?.open(passphrase)?;
        KeystoreSigner::from_unlocked(&unlocked)
    }

    /// As [`KeystoreSigner::open`], with the seed also kept in locked pages for the TLS identity
    /// of the key's relay links, which sign with it in every handshake.
    pub fn open_with_seed(
        path: &Path,
        passphrase: &Passphrase,
    ) -> Result<(KeystoreSigner, LockedSeed), KeystoreError> {
        let unlocked = heartwood_keystore::file::read(path)?.open(passphrase)?;
        let signer = KeystoreSigner::from_unlocked(&unlocked)?;
        Ok((signer, LockedSeed::from_unlocked(&unlocked)?))
    }
}

impl KeySigner for KeystoreSigner {
    fn public_key(&self) -> AnyPublicKey {
        self.0.public_key()
    }

    fn sign(&self, payload: &SigningMessage) -> Result<AnySignature, KeySignError> {
        if !mldsa::self_test_has_passed() {
            return Err(KeySignError::Unavailable(
                "the ML-DSA-65 self-test has not passed".into(),
            ));
        }
        Ok(self.0.sign(payload)?)
    }
}
