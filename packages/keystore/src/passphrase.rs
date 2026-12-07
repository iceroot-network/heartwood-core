//! A passphrase: bytes held in memory that is overwritten when it is dropped, never written to a
//! log or an error, and never shown by `Debug`.

use std::fmt;

use heartwood_memlock::SecretBuf;

use crate::error::KeystoreError;

/// The shortest passphrase a new or changed key file takes. A key file's passphrase is the only
/// thing between a stolen copy and the seed; the Argon2id cost slows a guess, a short passphrase
/// still falls to it.
pub const MIN_LEN: usize = 8;

/// The longest passphrase.
pub const MAX_LEN: usize = 1024;

/// A passphrase. The bytes are used exactly as given (no normalisation of the text): the same
/// characters typed on another keyboard layout or composed another way are another passphrase. The
/// bytes live in pages of their own, locked out of swap where the platform allows, and a copy
/// (a clone gets pages of its own) is overwritten when dropped like the original.
#[derive(Clone)]
pub struct Passphrase(SecretBuf);

impl Passphrase {
    /// The passphrase of `bytes`. The vector is moved into locked pages and its own allocation is
    /// overwritten, so no copy is left behind.
    pub fn new(bytes: Vec<u8>) -> Passphrase {
        Passphrase(SecretBuf::from_vec(bytes))
    }

    /// The passphrase of the bytes of `text`.
    pub fn from_text(text: &str) -> Passphrase {
        Passphrase(SecretBuf::from_slice(text.as_bytes()))
    }

    /// The passphrase held in `bytes`, a buffer that was filled in place (the terminal prompt
    /// types into one, so that the keystrokes are never in ordinary memory).
    pub fn from_secret(bytes: SecretBuf) -> Passphrase {
        Passphrase(bytes)
    }

    /// Whether the bytes are in locked pages (a report for logs and tests, never the bytes).
    pub fn is_locked(&self) -> bool {
        self.0.is_locked()
    }

    /// The bytes, for the key derivation.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Whether the passphrase is long enough and not too long to seal a key file with.
    pub fn check_new(&self) -> Result<(), KeystoreError> {
        match (MIN_LEN..=MAX_LEN).contains(&self.0.len()) {
            true => Ok(()),
            false => Err(KeystoreError::PassphraseLength {
                min: MIN_LEN,
                max: MAX_LEN,
            }),
        }
    }
}

impl fmt::Debug for Passphrase {
    /// Neither the bytes nor their length.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passphrase(..)")
    }
}
