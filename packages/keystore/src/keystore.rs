//! Sealing a seed and opening it again: the passphrase through Argon2id to a key, the key and a
//! fresh nonce through XChaCha20-Poly1305, the whole header as the associated data.
//!
//! A decrypted seed is held only in a [`SecretBuf`] (pages locked out of swap where the platform
//! allows, wiped when dropped) or in [`Zeroizing`] memory for a copy that a caller asks for, and
//! no error, `Debug` text or log line of this module carries a seed, a derived key or a
//! passphrase.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305};
use heartwood_memlock::SecretBuf;
use heartwood_primitives::errors::SigError;
use heartwood_primitives::keyid::KeyId;
use heartwood_primitives::mldsa::AnySignature;
use heartwood_primitives::mldsa::{AnyPublicKey, MlDsaSeed};
use heartwood_primitives::signing::{self, AnySecretKey, SigningMessage};
use zeroize::{Zeroize, Zeroizing};

use crate::error::KeystoreError;
use crate::format::{
    FILE_LEN, HEADER_LEN, Header, KdfParams, KeyKind, NONCE_LEN, SALT_LEN, SEALED_LEN, SECRET_LEN,
    VERSION, split,
};
use crate::passphrase::Passphrase;
use crate::secret::AeadBuf;

/// A sealed key file in memory: a header and a sealed seed. Nothing in it is secret.
#[derive(Clone, PartialEq, Eq)]
pub struct Keystore {
    header: Header,
    /// The header exactly as read or written: the associated data of the seal.
    header_bytes: Vec<u8>,
    sealed: Vec<u8>,
}

impl std::fmt::Debug for Keystore {
    /// The kind and the key id; the sealed bytes are not written.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keystore")
            .field("kind", &self.header.kind)
            .field("key_id", &self.header.key_id)
            .finish_non_exhaustive()
    }
}

/// What a key file says about itself without the passphrase. The key id is the file's own claim:
/// it is checked against the seed only when the file is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyInfo {
    /// The file format's version.
    pub version: u16,
    /// What the seed is a seed of.
    pub kind: KeyKind,
    /// The key derivation's cost.
    pub kdf: KdfParams,
    /// Whether this readable file is below the minimum cost for a new seal.
    pub below_new_file_cost: bool,
    /// The id of the key the seed makes.
    pub key_id: KeyId,
}

/// An opened seed, in locked pages where the platform allows, overwritten when it is dropped.
pub struct Unlocked {
    info: KeyInfo,
    secret: SecretBuf,
    public: AnyPublicKey,
}

impl std::fmt::Debug for Unlocked {
    /// The kind and the key id; the seed is never written.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unlocked")
            .field("kind", &self.info.kind)
            .finish_non_exhaustive()
    }
}

impl Unlocked {
    /// What the seed is a seed of.
    pub fn kind(&self) -> KeyKind {
        self.info.kind
    }

    /// The authenticated key file header's public information.
    pub fn info(&self) -> KeyInfo {
        self.info
    }

    /// The public key the seed makes.
    pub fn public_key(&self) -> Result<AnyPublicKey, KeystoreError> {
        Ok(self.public.clone())
    }

    /// The seed as a fixed array, a copy that is overwritten when it is dropped (the key types
    /// take an array).
    fn secret_array(&self) -> Result<Zeroizing<[u8; SECRET_LEN]>, KeystoreError> {
        let mut copy = Zeroizing::new([0u8; SECRET_LEN]);
        match self.secret.as_slice().try_into() {
            Ok(bytes) => *copy = bytes,
            Err(_) => return Err(KeystoreError::Seed),
        }
        Ok(copy)
    }

    /// The id of the key the seed makes.
    pub fn key_id(&self) -> Result<KeyId, KeystoreError> {
        self.public_key().map(|key| key.key_id())
    }

    /// The seed's 32 bytes: a copy in ordinary memory, overwritten when it is dropped, for a
    /// holder that needs the seed in the form its own key type takes. The copy is not locked out
    /// of swap: a holder that keeps the seed for long takes [`Unlocked::secret_buf`] instead.
    pub fn secret_bytes(&self) -> Zeroizing<[u8; SECRET_LEN]> {
        let mut copy = Zeroizing::new([0u8; SECRET_LEN]);
        let length = copy.len().min(self.secret.len());
        if let (Some(into), Some(from)) = (copy.get_mut(..length), self.secret.get(..length)) {
            into.copy_from_slice(from);
        }
        copy
    }

    /// Whether the seed's pages are locked out of swap (a report for logs and tests).
    pub fn is_locked(&self) -> bool {
        self.secret.is_locked()
    }

    /// The seed's 32 bytes in a buffer of its own pages (locked where the platform allows,
    /// overwritten when dropped), for a holder that keeps the seed for the life of the process.
    pub fn secret_buf(&self) -> SecretBuf {
        self.secret.clone()
    }

    /// A signing key for a holder that signs for the life of the process: the seed stays in a
    /// buffer of its own locked pages and a copy is lent to each signature for that call only.
    pub fn locked_key(&self) -> Result<LockedKey, KeystoreError> {
        Ok(LockedKey {
            info: self.info,
            seed: self.secret.clone(),
            public: self.public_key()?,
        })
    }

    /// The seed as a secret key to sign with: a second copy, overwritten when it is dropped.
    pub fn secret_key(&self) -> Result<AnySecretKey, KeystoreError> {
        match self.kind() {
            KeyKind::MlDsa65 => Ok(AnySecretKey::MlDsa65(
                MlDsaSeed::from_bytes(self.secret_array()?)
                    .with_known_public_key(self.public.clone()),
            )),
        }
    }
}

/// A key that signs from a seed kept in locked pages (where the platform allows), overwritten when
/// the key is dropped. Each signature takes a copy of the seed in ordinary memory for the length of
/// the call and overwrites it after; no copy outlives a call. The public key is derived once.
pub struct LockedKey {
    info: KeyInfo,
    seed: SecretBuf,
    public: AnyPublicKey,
}

impl std::fmt::Debug for LockedKey {
    /// The kind and the key id; the seed is never written.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockedKey")
            .field("kind", &self.info.kind)
            .field("key_id", &self.public.key_id())
            .finish_non_exhaustive()
    }
}

impl LockedKey {
    /// The authenticated key file header's public information.
    pub fn info(&self) -> KeyInfo {
        self.info
    }

    /// The public key of the seed.
    pub fn public_key(&self) -> AnyPublicKey {
        self.public.clone()
    }

    /// Whether the seed's pages are locked out of swap (a report for logs and tests).
    pub fn is_locked(&self) -> bool {
        self.seed.is_locked()
    }

    /// The signature of `message` under the seed.
    pub fn sign(&self, message: &SigningMessage) -> Result<AnySignature, SigError> {
        let mut copy = Zeroizing::new([0u8; SECRET_LEN]);
        let bytes = self.seed.as_slice();
        copy.get_mut(..bytes.len())
            .ok_or(SigError::SigningFailed)?
            .copy_from_slice(bytes);
        match self.info.kind {
            KeyKind::MlDsa65 => {
                let seed = MlDsaSeed::from_bytes(copy).with_known_public_key(self.public.clone());
                signing::sign(&AnySecretKey::MlDsa65(seed), message)
            }
        }
    }
}

/// The public key of the seed `secret` of `kind`.
fn public_key(kind: KeyKind, secret: &[u8; SECRET_LEN]) -> Result<AnyPublicKey, KeystoreError> {
    match kind {
        KeyKind::MlDsa65 => Ok(MlDsaSeed::from_bytes(Zeroizing::new(*secret)).public_key()),
    }
}

/// `N` random bytes.
fn random<const N: usize>() -> Result<[u8; N], KeystoreError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| KeystoreError::Randomness)?;
    Ok(bytes)
}

/// The key `passphrase` and `salt` make under `kdf`.
fn derive(
    passphrase: &Passphrase,
    salt: &[u8; SALT_LEN],
    kdf: &KdfParams,
) -> Result<SecretBuf, KeystoreError> {
    kdf.check_readable()?;
    let params = Params::new(kdf.memory_kib, kdf.iterations, kdf.lanes, Some(32))
        .map_err(|_| KeystoreError::Kdf("Argon2id refuses them"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    // The derived key opens the file as the passphrase does: it lives in pages of its own too
    // until the cipher takes its own copy of it (on the stack, for the length of the call).
    let mut key = SecretBuf::with_capacity(32);
    key.extend_from_slice(&[0u8; 32])
        .map_err(|_| KeystoreError::Kdf("the key buffer is short"))?;
    argon
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut_slice())
        .map_err(|_| KeystoreError::Kdf("Argon2id failed"))?;
    Ok(key)
}

impl Keystore {
    /// The seed `secret` of `kind`, sealed under `passphrase` with the cost `kdf`, a fresh salt
    /// and a fresh nonce. The passphrase must be a new passphrase's length and `kdf` no cheaper
    /// than [`KdfParams::MIN`]; the seed must be a key of its kind.
    pub fn seal(
        kind: KeyKind,
        secret: &[u8; SECRET_LEN],
        passphrase: &Passphrase,
        kdf: KdfParams,
    ) -> Result<Keystore, KeystoreError> {
        passphrase.check_new()?;
        kdf.check_new()?;
        if secret.iter().all(|byte| *byte == 0) {
            return Err(KeystoreError::Seed);
        }
        let key_id = public_key(kind, secret)?.key_id();
        let header = Header {
            kind,
            kdf,
            salt: random::<SALT_LEN>()?,
            nonce: random::<NONCE_LEN>()?,
            key_id,
        };
        let header_bytes = header.encode();
        let key = derive(passphrase, &header.salt, &kdf)?;
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_slice())
            .map_err(|_| KeystoreError::Format("the cipher refuses its key"))?;
        // The capacity holds the tag, so the seed's bytes are never moved to a larger buffer, and
        // the seed is in locked pages while it is sealed.
        let mut buffer = AeadBuf(SecretBuf::with_capacity(SEALED_LEN));
        buffer
            .0
            .extend_from_slice(secret)
            .map_err(|_| KeystoreError::Seed)?;
        let nonce = (&header.nonce[..])
            .try_into()
            .map_err(|_| KeystoreError::Decrypt)?;
        cipher
            .encrypt_in_place(&nonce, &header_bytes, &mut buffer)
            .map_err(|_| KeystoreError::Decrypt)?;
        Ok(Keystore {
            header,
            header_bytes,
            sealed: buffer.0.as_slice().to_vec(),
        })
    }

    /// A new key of `kind` from the operating system's randomness, sealed under `passphrase`. The
    /// seed is never returned: it exists in the file and in no other place.
    pub fn generate(
        kind: KeyKind,
        passphrase: &Passphrase,
        kdf: KdfParams,
    ) -> Result<Keystore, KeystoreError> {
        loop {
            let mut seed = Zeroizing::new([0u8; SECRET_LEN]);
            getrandom::fill(seed.as_mut_slice()).map_err(|_| KeystoreError::Randomness)?;
            // Every 32 bytes are an ML-DSA-65 seed.
            if public_key(kind, &seed).is_ok() {
                let sealed = Keystore::seal(kind, &seed, passphrase, kdf);
                seed.zeroize();
                return sealed;
            }
        }
    }

    /// What the file says about itself, without the passphrase.
    pub fn info(&self) -> KeyInfo {
        KeyInfo {
            version: VERSION,
            kind: self.header.kind,
            kdf: self.header.kdf,
            below_new_file_cost: self.header.kdf.check_new().is_err(),
            key_id: self.header.key_id,
        }
    }

    /// The seed, opened with `passphrase`: refused with [`KeystoreError::Decrypt`] when the
    /// passphrase is wrong or any byte of the header or the sealed seed has changed, and with
    /// [`KeystoreError::KeyMismatch`] when the seed does not make the key id the header names.
    pub fn open(&self, passphrase: &Passphrase) -> Result<Unlocked, KeystoreError> {
        let key = derive(passphrase, &self.header.salt, &self.header.kdf)?;
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_slice())
            .map_err(|_| KeystoreError::Format("the cipher refuses its key"))?;
        // The decrypted seed appears in this buffer: locked pages, wiped when it is dropped.
        let mut buffer = AeadBuf(SecretBuf::from_slice(&self.sealed));
        let nonce = (&self.header.nonce[..])
            .try_into()
            .map_err(|_| KeystoreError::Decrypt)?;
        cipher
            .decrypt_in_place(&nonce, &self.header_bytes, &mut buffer)
            .map_err(|_| KeystoreError::Decrypt)?;
        let seed = buffer
            .0
            .as_slice()
            .try_into()
            .map_err(|_| KeystoreError::Decrypt)?;
        let public = public_key(self.header.kind, seed)?;
        if public.key_id() != self.header.key_id {
            return Err(KeystoreError::KeyMismatch);
        }
        // The same buffer, now the seed alone, is the opened seed: no second copy is made.
        Ok(Unlocked {
            info: self.info(),
            secret: buffer.0,
            public,
        })
    }

    /// The same seed sealed under `new` with the cost `kdf`, a fresh salt and a fresh nonce,
    /// opened with `old`. The file this one came from is not touched.
    pub fn change_passphrase(
        &self,
        old: &Passphrase,
        new: &Passphrase,
        kdf: KdfParams,
    ) -> Result<Keystore, KeystoreError> {
        new.check_new()?;
        kdf.check_new()?;
        let opened = self.open(old)?;
        Keystore::seal(opened.kind(), &*opened.secret_array()?, new, kdf)
    }

    /// The file's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.header_bytes.clone();
        bytes.extend_from_slice(&self.sealed);
        bytes
    }

    /// The key file in `bytes`, which must be exactly one file of version 1: a shorter or longer
    /// file, a header that is not in the one form this version writes and parameters a reader
    /// will not run are refused. Nothing is decrypted, and the decoder reads no byte as anything
    /// but data of fixed length.
    pub fn decode(bytes: &[u8]) -> Result<Keystore, KeystoreError> {
        let (head, sealed) = split(bytes)?;
        let header = Header::decode(head)?;
        // The associated data is the header as it was read; the one form makes both the same.
        if header.encode() != head || head.len() != HEADER_LEN || bytes.len() != FILE_LEN {
            return Err(KeystoreError::Format(
                "the header is not in the form of version 1",
            ));
        }
        Ok(Keystore {
            header,
            header_bytes: head.to_vec(),
            sealed: sealed.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests;
