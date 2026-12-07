//! The key file's bytes, version 1 (specified in `docs/keystore-format.md`).
//!
//! A file is exactly [`FILE_LEN`] bytes: a header of [`HEADER_LEN`] bytes, then the sealed seed
//! (32 bytes of ciphertext and the 16-byte tag). Every header byte, the reserved ones included, is
//! the associated data of the seal, so a changed header byte fails the decryption; the decoder
//! also refuses a header that is not in the one form this version writes.

use heartwood_primitives::keyid::KeyId;

use crate::error::KeystoreError;

/// The first eight bytes of every key file.
pub const MAGIC: [u8; 8] = *b"HWKEYSTR";

/// The version this build writes and reads.
pub const VERSION: u16 = 1;

/// The header's length.
pub const HEADER_LEN: usize = 98;

/// The seed's length, which is the ciphertext's.
pub const SECRET_LEN: usize = 32;

/// The authentication tag's length.
pub const TAG_LEN: usize = 16;

/// The sealed seed's length: ciphertext and tag.
pub const SEALED_LEN: usize = SECRET_LEN + TAG_LEN;

/// The file's length.
pub const FILE_LEN: usize = HEADER_LEN + SEALED_LEN;

/// The salt's length.
pub const SALT_LEN: usize = 16;

/// The nonce's length (XChaCha20-Poly1305's).
pub const NONCE_LEN: usize = 24;

/// Argon2id version 1.3, 32 bytes out: the one key derivation of version 1.
const KDF_ARGON2ID: u8 = 1;

/// XChaCha20-Poly1305: the one cipher of version 1.
const AEAD_XCHACHA20POLY1305: u8 = 1;

/// What the seed is a seed of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// An ML-DSA-65 seed (an account key, a consensus key or a node key).
    MlDsa65,
}

impl KeyKind {
    /// The kind's byte.
    fn wire(self) -> u8 {
        match self {
            KeyKind::MlDsa65 => 1,
        }
    }

    /// The kind with the byte `wire`.
    fn from_wire(wire: u8) -> Option<KeyKind> {
        match wire {
            1 => Some(KeyKind::MlDsa65),
            _ => None,
        }
    }

    /// The kind's name as the commands print it.
    pub fn name(self) -> &'static str {
        match self {
            KeyKind::MlDsa65 => "ml-dsa-65",
        }
    }
}

/// Argon2id's cost, stored in each file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub memory_kib: u32,
    /// Passes over the memory.
    pub iterations: u32,
    /// Lanes.
    pub lanes: u32,
}

impl KdfParams {
    /// What a new file is sealed with: 256 MiB, 3 passes, 1 lane.
    pub const DEFAULT: KdfParams = KdfParams {
        memory_kib: 256 * 1024,
        iterations: 3,
        lanes: 1,
    };

    /// The cheapest cost a new file may be sealed with: 19 MiB, 2 passes, 1 lane (the least
    /// OWASP's guidance names for Argon2id). Tests and nothing else should choose it.
    pub const MIN: KdfParams = KdfParams {
        memory_kib: 19 * 1024,
        iterations: 2,
        lanes: 1,
    };

    /// The most a file may ask a reader to allocate: 1 GiB.
    pub const MAX_MEMORY_KIB: u32 = 1024 * 1024;

    /// The most passes a file may ask for.
    pub const MAX_ITERATIONS: u32 = 32;

    /// The most lanes a file may ask for.
    pub const MAX_LANES: u32 = 16;

    /// Whether a file may name these parameters: within what a reader will do.
    pub fn check_readable(&self) -> Result<(), KeystoreError> {
        let lanes = (1..=Self::MAX_LANES).contains(&self.lanes);
        if !lanes {
            return Err(KeystoreError::Kdf("the lanes are outside 1 to 16"));
        }
        let least = self.lanes.saturating_mul(8);
        if self.memory_kib < least || self.memory_kib > Self::MAX_MEMORY_KIB {
            return Err(KeystoreError::Kdf(
                "the memory is outside 8 KiB per lane to 1 GiB",
            ));
        }
        if !(1..=Self::MAX_ITERATIONS).contains(&self.iterations) {
            return Err(KeystoreError::Kdf("the passes are outside 1 to 32"));
        }
        Ok(())
    }

    /// Whether a new file may be sealed with these parameters: readable and not cheaper than
    /// [`KdfParams::MIN`] in memory or passes.
    pub fn check_new(&self) -> Result<(), KeystoreError> {
        self.check_readable()?;
        if self.memory_kib < Self::MIN.memory_kib || self.iterations < Self::MIN.iterations {
            return Err(KeystoreError::Kdf("cheaper than 19 MiB and 2 passes"));
        }
        Ok(())
    }
}

/// A file's header, in the one form version 1 writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// What the seed is a seed of.
    pub kind: KeyKind,
    /// The key derivation's cost.
    pub kdf: KdfParams,
    /// The key derivation's salt, random for each file.
    pub salt: [u8; SALT_LEN],
    /// The cipher's nonce, random for each seal.
    pub nonce: [u8; NONCE_LEN],
    /// The id of the key the seed makes: public, and checked when the seed is opened.
    pub key_id: KeyId,
}

impl Header {
    /// The header's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER_LEN);
        bytes.extend_from_slice(&MAGIC);
        bytes.extend_from_slice(&VERSION.to_be_bytes());
        bytes.extend_from_slice(&[self.kind.wire(), KDF_ARGON2ID, AEAD_XCHACHA20POLY1305, 0]);
        let kdf = [self.kdf.memory_kib, self.kdf.iterations, self.kdf.lanes];
        kdf.iter()
            .for_each(|n| bytes.extend_from_slice(&n.to_be_bytes()));
        bytes.extend_from_slice(&self.salt);
        bytes.extend_from_slice(&self.nonce);
        bytes.extend_from_slice(&self.key_id.0);
        bytes
    }

    /// The header in `bytes`, which must be [`HEADER_LEN`] bytes in the one form this version
    /// writes: the magic, the version, the algorithms of version 1, a zero reserved byte and
    /// key-derivation parameters a reader will run.
    pub fn decode(bytes: &[u8]) -> Result<Header, KeystoreError> {
        let short = KeystoreError::Format("it is shorter than a header");
        let mut cursor = Cursor(bytes);
        let magic: [u8; 8] = cursor.take().ok_or(short.clone())?;
        if magic != MAGIC {
            return Err(KeystoreError::Format(
                "it does not begin with the key file's magic",
            ));
        }
        let version = u16::from_be_bytes(cursor.take().ok_or(short.clone())?);
        if version != VERSION {
            return Err(KeystoreError::Version(version));
        }
        let [kind, kdf, aead, reserved]: [u8; 4] = cursor.take().ok_or(short.clone())?;
        let kind =
            KeyKind::from_wire(kind).ok_or(KeystoreError::Format("the key kind is unknown"))?;
        if kdf != KDF_ARGON2ID {
            return Err(KeystoreError::Format("the key derivation is unknown"));
        }
        if aead != AEAD_XCHACHA20POLY1305 {
            return Err(KeystoreError::Format("the cipher is unknown"));
        }
        if reserved != 0 {
            return Err(KeystoreError::Format("a reserved byte is not zero"));
        }
        let mut number = || cursor.take().map(u32::from_be_bytes).ok_or(short.clone());
        let kdf = KdfParams {
            memory_kib: number()?,
            iterations: number()?,
            lanes: number()?,
        };
        kdf.check_readable()?;
        let salt = cursor.take().ok_or(short.clone())?;
        let nonce = cursor.take().ok_or(short.clone())?;
        let key_id = KeyId(cursor.take().ok_or(short)?);
        if !cursor.0.is_empty() {
            return Err(KeystoreError::Format("the header is longer than a header"));
        }
        Ok(Header {
            kind,
            kdf,
            salt,
            nonce,
            key_id,
        })
    }
}

/// A reader of fixed-size pieces off the front of a slice.
struct Cursor<'a>(&'a [u8]);

impl Cursor<'_> {
    /// The next `N` bytes, if there are that many.
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (piece, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*piece)
    }
}

/// A file's bytes split into its header and its sealed seed, the lengths checked: a file that is
/// shorter or longer than [`FILE_LEN`] is refused.
pub fn split(bytes: &[u8]) -> Result<(&[u8], &[u8]), KeystoreError> {
    if bytes.len() < FILE_LEN {
        return Err(KeystoreError::Format("it is shorter than a key file"));
    }
    if bytes.len() > FILE_LEN {
        return Err(KeystoreError::Format("it is longer than a key file"));
    }
    Ok(bytes.split_at(HEADER_LEN))
}
