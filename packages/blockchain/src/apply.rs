//! Applying a block to the state, and the rule that stops the node.
//!
//! After each block, for every asset, the units held equal the units issued, less the burned and
//! the migrated out (`state.md`, Supply counters and conservation). A violation stops the node: it
//! names the asset and the height in one log line, ends the process with [`ConservationStop::EXIT_CODE`],
//! and commits nothing. The state's own row 10 runs inside [`heartwood_state::State::apply_block`]
//! and puts a refused block back; this module is the node's own check after the block was applied,
//! so that a defect in either leaves the process stopped and the store untouched.

use heartwood_crypto::blocks::BlockId;
use heartwood_state::State;
use heartwood_state::StateError;
use heartwood_state::machine::Applied;
use heartwood_state::supply::{SupplyLedger, check_conservation as check_counters};
use thiserror::Error;

/// The supply counters do not balance after a block: the node stops.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("conservation violated at height {height}: {detail}")]
pub struct ConservationStop {
    /// The height of the block after which the counters did not balance.
    pub height: u32,
    /// The asset and the figures, as a log line carries them.
    pub detail: String,
}

impl ConservationStop {
    /// The exit status of a node that stopped on a violation (`EX_SOFTWARE` of `sysexits.h`): it
    /// is not 1, which every ordinary failure of a command uses, so that a supervisor and the
    /// drill can tell this stop from any other.
    pub const EXIT_CODE: u8 = 70;

    /// The line the node logs, at the error level, before it exits.
    pub fn log_line(&self) -> String {
        format!(
            "conservation_violation at height {}: {}; stopping the node, nothing is committed",
            self.height, self.detail
        )
    }
}

/// The result of applying one block to the node's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedBlock {
    /// The block's id.
    pub id: BlockId,
    /// What the state found and changed.
    pub applied: Applied,
}

/// Why the node cannot go on after a block.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ApplyStop {
    /// The counters do not balance.
    #[error(transparent)]
    Conservation(#[from] ConservationStop),
    /// The state broke an invariant the check reads: a defect, not a block.
    #[error("state invariant broken after the block at height {height}: {detail}")]
    Invariant {
        /// The height of the block.
        height: u32,
        /// What broke.
        detail: String,
    },
}

/// Check the conservation rule on the counters `supply` after the block at `height`: for every
/// asset, `hosted = issued − burned − migrated_out`.
pub fn check_supply(supply: &SupplyLedger, height: u32) -> Result<(), ApplyStop> {
    check_counters(supply, height).map_err(|error| stop_of(error, height))
}

/// Check the conservation rule on `state` after the block at `height`, and answer the stop that
/// ends the node when it does not hold.
pub fn check_conservation(state: &State, height: u32) -> Result<(), ApplyStop> {
    check_supply(state.ledger().supply(), height)
}

/// The stop a state error stands for.
pub(crate) fn stop_of(error: StateError, height: u32) -> ApplyStop {
    match error {
        StateError::Conservation(violation) => ApplyStop::Conservation(ConservationStop {
            height: violation.height,
            detail: format!(
                "asset {} holds {} but issued less burned less migrated out is {}",
                violation.asset.to_hex(),
                violation.hosted.units(),
                violation.expected.map_or_else(
                    || "negative".to_owned(),
                    |expected| expected.units().to_string()
                ),
            ),
        }),
        other => ApplyStop::Invariant {
            height,
            detail: other.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use heartwood_primitives::{Amount, AssetId};

    use super::*;

    #[test]
    fn counters_that_balance_pass_and_one_unit_too_many_stops_the_node() {
        let mut supply = SupplyLedger::new();
        supply
            .record_issued(AssetId::ROOT, Amount::new(1_000))
            .expect("issued");
        supply
            .record_credit(AssetId::ROOT, Amount::new(1_000))
            .expect("credited");
        assert_eq!(check_supply(&supply, 7), Ok(()));

        // One base unit credited that was never issued.
        supply
            .record_credit(AssetId::ROOT, Amount::new(1))
            .expect("credited");
        let stop = check_supply(&supply, 8).unwrap_err();
        let ApplyStop::Conservation(stop) = stop else {
            panic!("expected a conservation stop, got {stop:?}");
        };
        assert_eq!(stop.height, 8);
        assert!(stop.detail.contains(&AssetId::ROOT.to_hex()));
        assert!(stop.detail.contains("1001"));
        assert!(stop.detail.contains("1000"));
        let line = stop.log_line();
        assert!(line.starts_with("conservation_violation at height 8"));
        assert!(line.contains("stopping the node"));
        assert_eq!(ConservationStop::EXIT_CODE, 70);
    }

    #[test]
    fn burning_more_than_was_issued_is_a_stop_not_a_wrap() {
        let mut supply = SupplyLedger::new();
        supply
            .record_issued(AssetId::ROOT, Amount::new(5))
            .expect("issued");
        supply
            .record_burned(AssetId::ROOT, Amount::new(9))
            .expect("burned");
        let ApplyStop::Conservation(stop) = check_supply(&supply, 3).unwrap_err() else {
            panic!("expected a conservation stop");
        };
        assert!(stop.detail.contains("negative"));
    }

    #[test]
    fn a_state_with_no_blocks_balances() {
        let state = State::new();
        assert_eq!(check_conservation(&state, 1), Ok(()));
    }
}
