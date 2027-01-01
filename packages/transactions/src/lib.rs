//! `heartwood-transactions`: the transaction rules of Heartwood Core.
//!
//! - [`errors`]: [`TxError`], the typed refusal of a transaction, with the stable code of the
//!   refusal when there is one.
//! - [`handlers`]: the operations, fourteen base ones and thirteen asset ones (group 3).
//!   [`handlers::transaction`] is the staged judgement
//!   (`docs/spec/operations.md`, section 3: decode, witness, operation, base, embedded signatures,
//!   then the effects of section 4); one module per operation holds that operation's rule
//!   ([`handlers::OperationRule`]); [`handlers::registry`] sends a decoded operation to its rule.
//! - [`pool_query`]: the pool-entry checks, used by the transaction pool crate.
//!
//! The rules read and write the ledger of `heartwood-state` and never anything else: no I/O, no
//! clock, no async. Amounts are `u128` with checked arithmetic. A transaction is judged in the
//! stages of the specification and the first failing check names the refusal.
//!
//! Every rule of the twenty-seven operations is built; none returns the state crate's typed
//! `NotYetBuilt` error.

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

pub mod errors;
pub mod handlers;
pub mod pool_query;

pub use crate::errors::TxError;
pub use crate::handlers::Handlers;
