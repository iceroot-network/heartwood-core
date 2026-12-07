//! The election of the seated validators (`docs/spec/votes.md`, section 4; `blocks.md`, Round
//! start). Group ID2-K owns every file in this directory.
//!
//! - [`snapshot`]: the weights at a round's snapshot, the 5 % rule included.
//! - [`ranking`]: the ranking at a round's snapshot and the seats.
//! - [`shuffle`]: the forging order of a round.
//! - [`table`]: the ranking table of a round, the node API's derived read.

pub mod ranking;
pub mod shuffle;
pub mod snapshot;
pub mod table;

pub use self::ranking::{
    RankedValidator, rank_all_by_weight, rank_all_validators, rank_by_weight, rank_validators, seat,
};
pub use self::shuffle::{Shuffle, forging_order, shuffle_indices};
pub use self::snapshot::{Snapshot, take_snapshot, threshold_of};
pub use self::table::{RankRow, RankTable, rank_table};
