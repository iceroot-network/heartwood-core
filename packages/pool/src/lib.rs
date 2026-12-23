//! `heartwood-pool`: the transaction pool of Heartwood Core.
//!
//! The pool admits the transactions of the IceRoot operations against the rules of the next block
//! (the tip plus one) and the confirmed state: static checks, the fee floor in `u128` with the
//! witness allowance before any signature is verified, per-sender nonce order, and the claim rule
//! of `operations.md` (a claim is admitted against the holder's confirmed state only).
//!
//! - [`options`]: [`Options`], the pool's settings (the per-request count of 40 among them).
//! - [`storage`]: `pool.sqlite`, the admitted transactions, and the clear marker.
//! - [`pool`]: [`Pool`], with its context, batch result and collation.
//! - [`validator_versions`]: [`ValidatorVersions`], the node-local record that feeds the offline
//!   rule.
//! - [`nonce_reservation`], [`revalidate`]: the asset release's nonce reservation and the readers
//!   of [`Changes::dropped`](crate::Changes) that name the transactions each rule evicted.
//! - [`errors`]: the error types, [`Refusal`] with its [`PoolCode`], [`AddError`] and
//!   [`StorageError`].
//!
//! The pool is synchronous and reads no clock: a transaction is judged by the height, the milestone
//! and the state it is given.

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

mod admission;
mod check_budgets;
pub mod errors;
mod evidence_checks;
mod index;
pub mod nonce_reservation;
pub mod options;
pub mod pool;
pub mod revalidate;
mod rows;
pub mod storage;
pub mod validator_versions;
mod view;

pub use crate::check_budgets::{
    EVIDENCE_CHECK_BUDGET, OFF_NONCE_CHECK_BUDGET, OFF_NONCE_CHECK_BUDGET_PER_PEER, Source,
    UNCHECKED_VIEW_BUDGET_PER_PEER,
};
pub use crate::errors::{AddError, PoolCode, Refusal, StorageError};
pub use crate::options::Options;
pub use crate::pool::{
    BatchResult, Changes, Collated, Entry, Pool, PoolContext, PoolFinality, REFUSAL_BUDGET,
    Refused, UNCONFIRMED_REPLY_MAX,
};
pub use crate::storage::{Storage, StoredTransaction};
pub use crate::validator_versions::{ValidatorVersions, VersionEntry};
