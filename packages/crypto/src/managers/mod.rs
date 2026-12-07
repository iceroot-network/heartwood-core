//! The network description and the milestones.
//!
//! [`Network`] is `network.json`. [`Milestones`] is `milestones.json`, checked once at load;
//! [`Milestones::at`] gives the [`Params`] in force at a height, and [`Recovery`] is the recovery
//! record a later entry may carry. [`Checkpoint`] is the optional `checkpoint.json`, the release
//! checkpoint. There is no global height: every rule takes its height's parameters explicitly.
//! Both files are read strictly (`docs/spec/config.md`).

mod address_text;
pub mod checkpoint;
pub mod config;
pub mod hints;
pub mod network;
pub mod recovery;
pub mod seedbed;

pub use self::checkpoint::{CHECKPOINT_FILE, Checkpoint};
pub use self::config::{
    Donation, Entry, FinalityParameters, Milestones, Params, Values, VoteLimits,
};
pub use self::network::{Hrp, Network, Ports, epoch_seconds};
pub use self::recovery::Recovery;
pub use self::seedbed::{HtlcParams, SeedbedFeatures, TimeLockParams};

#[cfg(test)]
mod finality_tests;
#[cfg(test)]
mod recovery_tests;
#[cfg(test)]
mod tests;
