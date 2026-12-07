//! `heartwood-state`: the consensus state of Heartwood Core, without storage.
//!
//! - [`refusal`]: the catalogue of refusals with their stable codes ([`Refusal`]).
//! - [`errors`]: the error types, and [`NotYetBuilt`], what a signature written
//!   ahead of its code returns.
//! - [`accounts`]: [`Account`](accounts::Account) with balances per asset in checked `u128`, the
//!   [`AccountRepository`](accounts::AccountRepository), the vote weights.
//! - [`validators`]: validator records with two keys, a pending consensus key, terms and status.
//! - [`key_index`]: the memberships of every key on record and the uniqueness rule.
//! - [`names`]: the name registry.
//! - [`supply`]: the supply counters and the conservation rule.
//! - [`economics`]: a block's reward split, burned fees and the producer's payout.
//! - [`dpos`], [`round_state`]: the ranking at a round's snapshot, the rounds, the forging order and
//!   the reward of a block.
//! - [`round_keys`]: the key table of a round and the seated rank (shapes of the finality release).
//! - [`slot_rounds`]: rounds counted by slot: the round start of the block that opens a round, the
//!   seated rank and its reward, the slots a round misses, and the key a pending update gives.
//! - [`ledger`]: the records that the rules read and write, every write journaled.
//! - [`undo`], [`journal`]: before-images, and the undo records of the last blocks.
//! - [`handlers`]: [`TransactionHandlers`], the seam through which the rules of
//!   `heartwood-transactions` change the ledger.
//! - [`block_state`]: a block's transactions and its producer's payout.
//! - [`block_witness`]: the block witness against the producer's consensus key.
//! - [`machine`]: [`State`], which applies and reverts whole blocks.
//! - [`genesis`]: the height-1 rules and the state after the genesis block.
//! - [`tally_glue`]: the implied-vote tally of `heartwood-finality` inside the state, from the
//!   lift of a chain whose milestone values set `finality.fieldsFrom`.
//! - [`finality`]: the state of the rules of enforced finality (the gated set change and the stall
//!   rule), on a chain whose first milestone entry sets `finality.rulesFrom`.
//! - [`digest`]: CSD-2, the canonical state digest.
//! - [`persist`]: the records a store keeps of the state.
//! - `drill` (only with the `migration-drill` test feature): the migration drill's one-shot
//!   migration of the name records, with its undo.
//! - [`assets`], [`escrow`], [`migrations`]: the asset release's records, registry, authority
//!   transitions, escrow and one-shot migrations. A state holds them only from the block at which
//!   the feature's switch takes effect; no network turns a switch on while the start refusal stands,
//!   so no state of this release holds them.
//!
//! Rules: no I/O, no clock and no async; the store's records are values, written and read by
//! `heartwood-blockchain`. Amounts are `u128` with checked arithmetic and 256-bit products
//! (`heartwood_primitives::Amount`). Every map whose order can be observed is a `BTreeMap` or
//! `BTreeSet`. The state of block `H` is changed by the rules of the milestone at `H`.
//!
//! Shared state types and signatures; a function
//! whose code is not written returns [`NotYetBuilt`] and the file says which
//! group writes it.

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
#![deny(
    clippy::arithmetic_side_effects,
    clippy::float_arithmetic,
    clippy::cast_possible_truncation
)]

pub mod accounts;
pub mod assets;
pub mod block_state;
pub mod block_witness;
pub mod digest;
pub mod dpos;
#[cfg(feature = "migration-drill")]
pub mod drill;
pub mod economics;
pub mod errors;
pub mod escrow;
pub mod finality;
pub mod genesis;
pub mod handlers;
pub mod journal;
pub mod key_index;
pub mod ledger;
pub mod machine;
pub mod migrations;
pub mod milestone_values;
pub mod names;
pub mod persist;
pub mod refusal;
pub mod round_keys;
pub mod round_state;
pub mod slot_rounds;
pub mod supply;
pub mod tally_glue;
pub mod undo;
pub mod validators;

#[cfg(test)]
mod testkit;

pub use crate::errors::{NotYetBuilt, StateError};
pub use crate::handlers::{ApplyContext, BlockScope, Rejection, TransactionHandlers};
pub use crate::ledger::Ledger;
pub use crate::machine::{OpeningPlans, State};
pub use crate::refusal::Refusal;
