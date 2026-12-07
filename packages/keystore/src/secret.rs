//! The buffer the seal and the opening work in: a [`SecretBuf`] (locked pages where the platform
//! allows, wiped on drop) that the AEAD takes as its in-place buffer, so that a seed is never
//! decrypted into, or encrypted from, an ordinary heap vector.

use chacha20poly1305::aead::{self, Buffer};
use heartwood_memlock::SecretBuf;

/// A [`SecretBuf`] as the in-place buffer of an AEAD call.
pub(crate) struct AeadBuf(pub(crate) SecretBuf);

impl AsRef<[u8]> for AeadBuf {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl AsMut<[u8]> for AeadBuf {
    fn as_mut(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }
}

impl Buffer for AeadBuf {
    /// Appends nothing and fails when the bytes do not all fit the capacity.
    fn extend_from_slice(&mut self, other: &[u8]) -> aead::Result<()> {
        self.0.extend_from_slice(other).map_err(|_| aead::Error)
    }

    fn truncate(&mut self, len: usize) {
        self.0.truncate(len);
    }
}
