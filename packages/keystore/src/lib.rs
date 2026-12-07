//! `heartwood-keystore`: the encrypted key file of Heartwood Core.
//!
//! A key file holds one ML-DSA-65 seed sealed under a passphrase:
//! Argon2id turns the passphrase and a random salt into a key, XChaCha20-Poly1305 seals the seed
//! under it with a random nonce, and the whole header (the format's version, the algorithms, the
//! key-derivation cost, the salt, the nonce and the id of the key the seed makes) is the
//! associated data, so a changed header byte fails the decryption. The format is specified in
//! `docs/keystore-format.md`; the file is new and local, no chain format reads it.
//!
//! - [`Keystore`]: seal a seed, generate a key, open it, change the passphrase, inspect what the
//!   file says about itself, encode and decode the bytes.
//! - [`mod@file`]: read a key file through the descriptor that was checked (no link, a regular file,
//!   nothing for the group or others), and write one beside the target and rename it, so that no
//!   truncated file is ever left in place.
//! - [`file::lock`]: the advisory lock a command holds while it reads a key file and writes it back.
//! - [`Passphrase`]: bytes in memory that is overwritten when dropped; [`Unlocked`]: an opened seed,
//!   the same. Both live in pages of their own that are locked out of swap where the platform
//!   allows (`heartwood-memlock`; a refusal to lock is not an error).
//!
//! No secret is ever in an error, a `Debug` text or a log line: the types that hold one print
//! neither it nor its length.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]

pub mod error;
pub mod file;
pub mod format;
mod keystore;
pub mod passphrase;
mod secret;

pub use crate::error::KeystoreError;
pub use crate::format::{KdfParams, KeyKind};
pub use crate::keystore::{KeyInfo, Keystore, LockedKey, Unlocked};
pub use crate::passphrase::Passphrase;
