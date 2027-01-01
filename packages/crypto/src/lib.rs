//! `heartwood-crypto`: the byte-exact layer of Heartwood Core.
//!
//! This crate holds everything whose bytes or verdicts must be exact: hashes, keys and
//! signatures, the transaction and block codecs, the milestone rules, the arithmetic that blocks
//! carry and the fee floor. The hashes, keys and signatures are `heartwood-primitives`'s and are
//! not re-exported here.
//!
//! - [`assets`]: the asset layer's field rules, native AssetID and bodies, not yet operations.
//! - [`crypto`]: slot arithmetic.
//! - [`transactions`] and [`blocks`]: the codecs; placeholders until the formats are written.
//! - [`managers`]: the network description and the milestones, merged and checked at load.
//! - [`validation`]: the static rules of names and operations; a placeholder.
//! - [`utils`]: the fee floor, byte cursors and JSON number helpers.
//!
//! Rules for the whole crate:
//!
//! - No I/O, no clock and no global state. Every rule takes the parameters of its height
//!   explicitly: [`managers::Milestones::at`] gives the [`managers::Params`] in force at a height.
//! - Untrusted bytes never cause a panic. Decoders read through [`utils::bytes::Reader`] and return
//!   typed errors from [`errors`].
//! - No type of a signature library appears in the public API.
//!
//! Features, all test seams that a release build never has: `difftest` and `mldsa-deterministic`
//! turn on the feature of the same name of `heartwood-primitives`; `migration-drill` and
//! `list-override` are crate-local test seams.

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

pub mod assets;
pub mod blocks;
pub mod crypto;
pub mod errors;
pub mod genesis;
pub mod managers;
pub mod transactions;
pub mod utils;
pub mod validation;

pub use crate::managers::{Checkpoint, Hrp, Milestones, Network, Params};
