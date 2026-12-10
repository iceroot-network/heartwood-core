//! The kernel's utilities.
//!
//! Three are consensus rules: [`round_calculator`], [`calculate_forging_info`] and
//! [`is_block_chained`]. [`stringify`](mod@stringify) writes the bytes a relay signs for its
//! status. [`pluralise`](mod@pluralise) writes the counts of the pool's and the handlers'
//! messages. [`release`](mod@release) reads the release a peer's software version names, for
//! ordering versions. They hold no I/O and no clock, and their arithmetic is checked.
//!
//! The consensus rules read the round length (`activeValidators`) and the block time from the
//! first milestone entry (`Milestones::seats`), so there is a single span of rounds and slots; the
//! loader accepts a later entry that sets `activeValidators` again, and no round rule reads it.

#![deny(
    clippy::arithmetic_side_effects,
    clippy::float_arithmetic,
    clippy::cast_possible_truncation
)]

pub mod calculate_forging_info;
pub mod is_block_chained;
pub mod pluralise;
pub mod release;
pub mod round_calculator;
pub mod stringify;
