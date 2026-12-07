//! `heartwood-primitives`: the hashes, keys and signatures of Heartwood Core.
//!
//! The byte-exact primitives every other crate builds on, kept in one small crate so that the
//! signature libraries sit behind it:
//!
//! - [`hash`]: SHA-256 of bytes and of parts.
//! - [`domain`]: the tag registry: the domain tags of Heartwood's own hashes and signing messages.
//! - [`sig`]: the signature scheme (ML-DSA-65) and the signing domains; [`role`]: the key roles.
//! - [`signing`]: what a signature signs (the signing message, the genesis ceremony id), and the
//!   signing and verification entry points;
//!   [`mldsa`]: ML-DSA-65, its backends and the start-up self-test; [`keyid`]: key ids and node ids.
//! - [`address`]: addresses and their Bech32m text ([`bech32m`]); [`amount`]: amounts;
//!   [`asset`]: asset ids and the constants of ROOT; [`name`]: the syntax of names.
//! - [`hex`]: the text encoding of keys and signatures.
//! - [`errors`]: the errors of all of the above.
//!
//! Rules for the whole crate:
//!
//! - No I/O, no clock and no global state.
//! - Untrusted bytes never cause a panic; decoders return typed errors from [`errors`].
//! - No type of the signature libraries appears in the public API: keys and signatures are the
//!   opaque types of [`mldsa`].
//!
//! Features, all test seams that a release build never has: `mldsa-deterministic` (deterministic
//! ML-DSA-65 signing for test vectors) and `difftest` (the differential tools' paths).

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod address;
pub mod amount;
pub mod asset;
pub mod bech32m;
pub mod domain;
pub mod errors;
pub mod hash;
pub mod hex;
pub mod keyid;
pub mod mldsa;
pub mod name;
pub mod role;
pub mod sig;
pub mod signing;
#[cfg(test)]
mod test_support;

pub use crate::address::{Address, Hrp};
pub use crate::amount::Amount;
pub use crate::asset::AssetId;
pub use crate::keyid::KeyId;
pub use crate::mldsa::{AnyPublicKey, AnySignature, MlDsaSeed};
pub use crate::name::Name;
pub use crate::role::KeyRole;
pub use crate::sig::{SchemeId, SigningDomain};
pub use crate::signing::{
    AnySecretKey, ChainIdentity, SigningContext, SigningMessage, SigningScope, SigningTag,
    ceremony_id, sign, verify,
};
