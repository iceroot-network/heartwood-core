//! The composition roots of the roles: [`relay`] (the relay's components, its peer-to-peer
//! server and its graceful shutdown), [`forger`] (the forger's) and [`mod@core`] (both in one
//! process), and the version floor they check. The parts they are made of: [`transport`] (the wire,
//! the dial and the connector, composed over one key and one hello), [`chain`] (the published
//! snapshot and the store, as the client reads them), [`services`] (what the server reads of the
//! node and the peer side), [`rounds`] (the roster and the round the forger reads), [`network`]
//! (the rules and the pinned genesis block of the network's files), [`follow`] (the follower's
//! seams over the network monitor and the node thread), [`faults`] (who is held to a block the
//! node refused, and when), [`posted_codes`] (which refusals of a posted block need no local
//! state), [`seed_start`] (the seed list's fetch, once, in the background),
//! [`hardening`] (what a process that holds a seed does first) and [`open_files`] (the limit of
//! open files a role raises at its start).

pub mod activation_file;
pub mod announce;
pub mod api_views;
pub mod chain;
pub mod confirm_record;
pub mod core;
pub mod faults;
pub mod follow;
pub mod forger;
pub(crate) mod generation;
pub mod hardening;
mod history_peer;
mod identifying;
pub(crate) mod import;
pub mod indexer;
#[cfg(test)]
mod loopback;
pub mod network;
pub mod open_files;
pub mod own_latest;
pub mod posted_codes;
pub mod publish;
pub mod relay;
pub mod rounds;
pub mod seed_start;
pub mod services;
pub mod store_upgrade;
#[cfg(test)]
pub(crate) mod testing;
pub mod transport;

use heartwood_crypto::{Milestones, Params};
use heartwood_kernel::config::floor::{self, FloorError};
use heartwood_p2p::utils::is_valid_version::is_valid_version;
use heartwood_state::milestone_values::opened_by_slot;
use heartwood_state::round_state::RoundState;

pub use self::relay::{RelayError, run_relay, start, version_floor};
use crate::VERSION;

/// The version floor of `milestones` on the network named `network` at the tip `height` of a chain
/// in `round`, as [`check_floor`] with the height that opened the round of the tip on a chain by
/// slot, which an entry's effective block is measured from.
pub fn check_floor_at_tip(
    milestones: &Milestones,
    network: &str,
    round: &RoundState,
    height: u32,
    configured: &[String],
) -> Result<(), FloorError> {
    let opened = opened_by_slot(milestones, round, height);
    check_floor(milestones, network, height, opened, configured)
}

/// The version floor of `milestones` on the network named `network` at `height`, with the peers'
/// version gate and the minimum versions `configured`: refused when the floor in force refuses
/// this node's version; each later floor that refuses it is logged. `opened` is, on a chain by
/// slot, the height that opened the round of the tip ([`floor::check`]).
pub fn check_floor(
    milestones: &Milestones,
    network: &str,
    height: u32,
    opened: Option<u32>,
    configured: &[String],
) -> Result<(), FloorError> {
    let gate = |version: &str, params: &Params, network: &str| {
        is_valid_version(Some(version), params, configured, network)
    };
    for floor in floor::check(milestones, VERSION, network, height, opened, &gate)? {
        let (height, ranges) = (floor.height, floor.ranges.join(", "));
        heartwood_kernel::warning!(
            "Upgrade before height {height}. This node runs {VERSION} and the network will require {ranges}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use heartwood_primitives::Hrp;

    use super::*;
    use crate::app::testing::address;

    /// A chain by slot with four seats whose entry at height 9 raises the floor above any version
    /// this node can have. The entry takes effect at the first block at or after height 9 that
    /// opens a round.
    fn raised_at_9() -> Milestones {
        let text = serde_json::json!({"milestones": [
            {"height": 1, "activeValidators": 4, "blockTime": 8, "finality.roundsBySlot": true,
             "p2p.minimumVersions": [">=0.0.1"]},
            {"height": 9, "p2p.minimumVersions": [">=99.0.0"]},
        ]});
        Milestones::load(&text.to_string(), Hrp::Tice).expect("the milestones")
    }

    /// The round `number` holding `blocks` blocks.
    fn round(number: u32, blocks: u8) -> RoundState {
        let produced = (0..blocks).map(|n| (address(n), 1)).collect();
        RoundState::from_parts(number, Vec::new(), Vec::new(), produced)
    }

    #[test]
    fn a_stored_tip_is_checked_against_the_floor_in_force_from_the_round_that_opened_it() {
        let milestones = raised_at_9();
        // The tip at height 10 is in round 3, opened at height 8: the entry at height 9 has not
        // taken effect (it does at height 12), though by height it is in force from height 9.
        assert!(check_floor_at_tip(&milestones, "devnet", &round(3, 3), 10, &[]).is_ok());
        let by_height = check_floor(&milestones, "devnet", 10, None, &[]);
        assert!(
            by_height.is_err(),
            "by height the entry at 9 is in force at 10"
        );
        // The tip at height 12 is in round 4, opened at height 11: the entry is in force.
        let error = check_floor_at_tip(&milestones, "devnet", &round(4, 2), 12, &[])
            .expect_err("the floor in force refuses this node");
        assert_eq!(error.height, 12);
    }
}
