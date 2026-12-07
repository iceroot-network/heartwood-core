//! The bounded explorer of the state rules (`docs/heartwood/ID-PLAN.md`, section 6.4, decision D23).
//!
//! It drives the real `heartwood-transactions` handlers over the real `heartwood-state` state machine,
//! not a model of them, through a universe small enough to exhaust: four accounts (the last poor
//! and never used), two names, up to two validators beside the genesis validators, a test milestone (rounds of 4 blocks, or of one block:
//! see [`universe::Profile`]) and vote keys that allow one or two entries. The steps are blocks of one or two transactions and an
//! off-chain authorization (a signature by a name holder, kept beside the ledger); every applied
//! block is also reverted with its undo log and compared with the records before it. States are deduplicated, and after every step the
//! invariants I1 to I9 are checked (see [`invariants`]). Every signature in the search is made by the right key; nothing
//! here writes a wrong signature or proof.
//!
//! - [`universe`]: keys, accounts, the test milestone, the genesis ledger.
//! - [`action`]: the actions and their enumeration.
//! - [`build`]: the signed transaction of an action, against the ledger it is applied to.
//! - [`world`]: a node of the search and the block step.
//! - [`invariants`]: I1 to I9 and the state's own checks.
//! - [`search`]: the layered search and its report.
//!
//! The blocks are applied by `State::apply_block` (header, producer, reward, economics hash,
//! payout, round start with the ranking and the seating), every applied block is reverted by
//! `State::revert_last_block` and compared, and the key that deduplicates states is the CSD-2
//! digest. The network of a pass starts with as many genesis validators as it has seats; they
//! never act. Known limit: the search is bounded (see [`Config`]) and a pass that is cut by its
//! time limit says so.

pub mod action;
pub mod build;
pub mod invariants;
pub mod search;
pub mod universe;
pub mod world;

pub use action::ActionSet;
pub use invariants::Violation;
pub use search::{Config, Report, run};
