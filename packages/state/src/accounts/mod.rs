//! Accounts: the record of an address, the repository that holds them, and the vote weights.
//!
//! - [`account`] (group ID2-A): [`Account`], its authentication record and its vote entries.
//! - [`account_repository`] (ID2-A): [`AccountRepository`], the accounts by address with indexes by
//!   name and by validator flag.
//! - [`vote_weights`] (ID2-C): the vote split, the supply threshold, the incremental weights and
//!   the weights at a round's snapshot.

pub mod account;
pub mod account_repository;
pub mod vote_weights;

pub use self::account::{Account, AuthRecord, VoteEntry};
pub use self::account_repository::AccountRepository;
pub use self::vote_weights::{VoteWeightRules, VoteWeights, split_shares, supply_threshold};
