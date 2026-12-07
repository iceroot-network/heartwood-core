//! `heartwood-txgen`: the transactions of the IceRoot operations, generated for a devnet.
//!
//! A devnet's accounts are derived from its seed fixture, so a generator can act as every one of
//! them: it builds the transactions of every operation with the builders of `heartwood-crypto`,
//! at the fee floor, signs them with ML-DSA-65 keys as a wallet does, and posts them to a node.
//! The negative set is the transactions the rules refuse that are well formed and signed by
//! their own keys (a nonce out of order, a fee below the floor, an amount above the balance, a name
//! that is taken, a burn below the minimum); it holds no altered signature, proof or byte.
//!
//! - [`devnet`]: the chain the generator acts on, read from a devnet's `genesis/` directory.
//! - [`keys`]: the wallets the generator derives from its seed.
//! - [`make`]: building, pricing and signing one transaction, deterministically.
//! - [`plan`]: the stages of `fund`, `traffic` and the negative set.
//! - [`edge`]: the edge stages of the live runs (`burn-edge`, `names-edge`, `registration-edge`,
//!   `votes-edge`): confirmed phases and phases whose refusals are read from the node.
//! - [`stages`]: the last three stages of the live runs (`wide`, `weight`, `offline-vote`).
//! - [`seatless`]: the seatless validators of the finality drills (`seatless-keys`,
//!   `seatless-register`, `seatless-vote`).
//! - [`pause`]: the stages that post the kinds of the pause list (`pause-prepare`,
//!   `pause-validator-update`, `-register`, `-resign`, `-revoke`).
//! - [`assets`]: the stages of the asset release's first milestone (`asset-setup` to `asset-exit`,
//!   `asset-cancel`, which runs only when named, and `asset-builder-refusals`).
//! - [`locks`] and [`swaps`]: the stages of the time-lock, hash time-lock and swap milestones.
//! - [`ramp`]: the rising load of `ramp` and the reason it stops (the benchmark's ceiling and its figures).
//! - [`rootmix`]: the ROOT-only load of the stage runs (`load-setup` and `ramp --mix root`).
//! - [`api`] and [`run`]: the node's API as the generator uses it, and the runner that posts a
//!   plan and waits for it to be confirmed.
//!
//! Everything the generator chooses is determined by the seed. DEVNET ONLY: every key is derived
//! from a published seed.

pub mod activity;
pub mod api;
pub mod assets;
pub mod devnet;
pub mod edge;
pub mod gen1;
pub mod keys;
pub mod ladder;
pub mod locks;
pub mod make;
pub mod mixcli;
pub mod pause;
pub mod plan;
pub mod pool;
pub mod ramp;
pub mod rng;
pub mod rootmix;
pub mod run;
pub mod sampler;
pub mod seatless;
pub mod soak;
pub mod stages;
pub mod swaps;

use std::fmt::Display;

/// Anything the generator could not do, with what it was doing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Error(pub String);

/// The generator's result type.
pub type Result<T> = std::result::Result<T, Error>;

/// An error constructor: `x.map_err(fail("reading the wallets"))`.
pub fn fail<E: Display>(what: &str) -> impl FnOnce(E) -> Error + '_ {
    move |error| Error(format!("{what}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_error_says_what_was_being_done() {
        let error = fail("reading")("no file");
        assert_eq!(error.to_string(), "reading: no file");
    }
}
