//! `heartwood-kernel`: the slim kernel of Heartwood Core.
//!
//! What the other crates share, without a service container or runtime plugins:
//!
//! - [`utils`]: the consensus utilities: the round of a height, the forger index of a slot, block
//!   chaining, and the status canonical JSON that relays sign.
//! - [`timestamp`]: epoch timestamps as the API and log lines show them.
//! - [`ip`]: IP addresses, and the address lists of the API, peers and remote access.
//! - [`clock`]: the time seam, [`Clock`], with [`SystemClock`] for nodes and `ManualClock` for
//!   tests.
//! - [`events`]: the event names, [`Event`].
//! - [`lifecycle`]: the component lifecycle, [`lifecycle::Component`].
//! - [`log`]: the eight log levels of the reference and their macros over `tracing`.
//! - [`paths`]: the config, data, cache, log and temp directories of a node.
//! - [`config`]: the `.env` parser and the node's environment, the option merge, `app.json` and
//!   the components' options, `peers.json`, the crypto files and the version floor.
//! - `bus` (feature `bus`): the event bus, which the node's processes use.
//! - [`errors`]: the crate's error types.
//!
//! Rules: the consensus utilities read the round length and the block time from the milestone at
//! height 1, because neither may change after it; they take every input explicitly and read no
//! clock. Nothing in this crate holds global mutable state; the system clock's monotonic reading
//! keeps one anchor, set at its first reading and never changed.
//!
//! Features: `difftest` adds `ManualClock`, a test seam that only test code enables; a release
//! build never has it. `bus` adds the event bus on tokio's broadcast channel; only the node's
//! runtime crates enable it, so the consensus crates stay free of tokio.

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

#[cfg(feature = "bus")]
pub mod bus;
pub mod clock;
pub mod config;
pub mod errors;
pub mod events;
pub mod ip;
mod js_object;
pub mod lifecycle;
pub mod line_limit;
pub mod log;
pub mod network;
pub mod paths;
pub mod timestamp;
pub mod utils;

#[cfg(feature = "difftest")]
pub use crate::clock::ManualClock;
pub use crate::clock::{Clock, SystemClock};
pub use crate::events::Event;
pub use crate::network::is_devnet_network;
pub use crate::utils::calculate_forging_info::{
    ForgingInfo, calculate_forging_info, calculate_forging_info_in,
};
pub use crate::utils::is_block_chained::{ChainLink, is_block_chained};
pub use crate::utils::round_calculator::{
    RoundError, RoundInfo, RoundScheme, RoundShape, SlotOrigin, calculate_round, is_new_round,
    scheduled_index,
};
