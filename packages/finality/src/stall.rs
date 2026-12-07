//! The stall rule (docs/finality.md section 13): the rounds since the last advance of the finalized
//! height, the level they reach, the record of the last advance and the pause filter.
//!
//! `stall_rounds` is the round of a block minus the round of the last block whose application
//! advanced the finalized height, read from the state after the block's parent. From the alert
//! threshold the level is [`Level::Stalled`] (reported, never a refusal); from the pause threshold it
//! is [`Level::Paused`], and a block is valid only if every transaction in it is of a kind on the
//! pause list ([`PauseKind`]). The thresholds are [`Params::stall_alert_rounds`] and
//! [`Params::stall_pause_rounds`]; they never change on a chain.
//!
//! Everything here is a function of plain values: the node keeps the record ([`LastAdvance`]) after
//! every block and asks these functions for the verdict.

use crate::Params;

/// The level of a chain at a round (the names of the test material and of the node's reports).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Fewer rounds than the alert threshold since the last advance.
    Ok,
    /// At or above the alert threshold and below the pause threshold: the node logs an alert and
    /// reports it; production and transactions go on.
    Stalled,
    /// At or above the pause threshold: only the kinds of the pause list are valid.
    Paused,
}

impl Level {
    /// The level's name: `ok`, `stalled` or `paused`.
    pub const fn name(self) -> &'static str {
        match self {
            Level::Ok => "ok",
            Level::Stalled => "stalled",
            Level::Paused => "paused",
        }
    }
}

/// The rounds from the round of the last advance to `block_round`, 0 when the round of the last
/// advance is the later one.
pub const fn stall_rounds(block_round: u32, last_advance_round: u32) -> u32 {
    block_round.saturating_sub(last_advance_round)
}

/// The level of `rounds` rounds since the last advance: the pause threshold is judged first, then
/// the alert threshold.
pub const fn level(rounds: u32, params: &Params) -> Level {
    if rounds >= params.stall_pause_rounds {
        Level::Paused
    } else if rounds >= params.stall_alert_rounds {
        Level::Stalled
    } else {
        Level::Ok
    }
}

/// A kind of transaction that a paused block may carry (finality.md section 13). Later features
/// add a kind only by their own explicit decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PauseKind {
    /// Evidence of a contradiction (0 / 1).
    Evidence,
    /// A validator registration (1 / 2).
    ValidatorRegistration,
    /// A temporary or permanent validator resignation (1 / 7).
    ValidatorResignation,
    /// The revoke of a temporary resignation (1 / 7).
    ValidatorResignationRevoke,
    /// A validator key update, `VALIDATOR_UPDATE` (2 / 4).
    ValidatorUpdate,
    /// The claim of a hash time-locked transfer (the asset release's, once active).
    HtlcClaim,
    /// The refund of a hash time-locked transfer (the asset release's, once active).
    HtlcRefund,
}

impl PauseKind {
    /// Every kind of the list, in the order of the specification.
    pub const ALL: [PauseKind; 7] = [
        PauseKind::Evidence,
        PauseKind::ValidatorRegistration,
        PauseKind::ValidatorResignation,
        PauseKind::ValidatorResignationRevoke,
        PauseKind::ValidatorUpdate,
        PauseKind::HtlcClaim,
        PauseKind::HtlcRefund,
    ];

    /// The kind's name in the test material.
    pub const fn name(self) -> &'static str {
        match self {
            PauseKind::Evidence => "evidence",
            PauseKind::ValidatorRegistration => "validator_registration",
            PauseKind::ValidatorResignation => "validator_resignation",
            PauseKind::ValidatorResignationRevoke => "validator_resignation_revoke",
            PauseKind::ValidatorUpdate => "validator_update",
            PauseKind::HtlcClaim => "htlc_claim",
            PauseKind::HtlcRefund => "htlc_refund",
        }
    }

    /// The kind with this name, `None` for a name that is not on the list.
    pub fn from_name(name: &str) -> Option<PauseKind> {
        PauseKind::ALL.into_iter().find(|kind| kind.name() == name)
    }
}

/// Whether a block whose transactions are of `kinds` is valid at `rounds` rounds since the last
/// advance: always below the pause threshold; from it only when every kind is on the list (`None`
/// stands for a kind that is not).
pub fn block_allowed(
    kinds: impl IntoIterator<Item = Option<PauseKind>>,
    rounds: u32,
    params: &Params,
) -> bool {
    level(rounds, params) != Level::Paused || kinds.into_iter().all(|kind| kind.is_some())
}

/// The record of the last advance of the finalized height: the round and the height of the last
/// block whose application advanced it, or of the block that applies the anchor before the first
/// advance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LastAdvance {
    /// The round of that block.
    pub round: u32,
    /// The height of that block.
    pub height: u32,
}

impl LastAdvance {
    /// The record at an anchor: the round and the height of the block that applies it.
    pub const fn at_anchor(round: u32, height: u32) -> LastAdvance {
        LastAdvance { round, height }
    }

    /// The record after the block at `height` in `round`: that block when its application
    /// `advanced` the finalized height, else the record as it was.
    pub const fn after_block(self, round: u32, height: u32, advanced: bool) -> LastAdvance {
        if advanced {
            LastAdvance { round, height }
        } else {
            self
        }
    }

    /// The rounds from this record to a block of `block_round`.
    pub const fn rounds_to(self, block_round: u32) -> u32 {
        stall_rounds(block_round, self.round)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(alert: u32, pause: u32) -> Params {
        Params {
            stall_alert_rounds: alert,
            stall_pause_rounds: pause,
            ..Params::iceroot()
        }
    }

    #[test]
    fn the_level_turns_at_each_threshold() {
        let p = params(4, 24);
        let at = |rounds| level(rounds, &p);
        assert_eq!(
            [at(0), at(3), at(4), at(23), at(24), at(u32::MAX)],
            [
                Level::Ok,
                Level::Ok,
                Level::Stalled,
                Level::Stalled,
                Level::Paused,
                Level::Paused
            ]
        );
        // The gate devnet's values: the alert at 1 round, the pause at 2.
        let g = params(1, 2);
        assert_eq!(
            [level(0, &g), level(1, &g), level(2, &g)],
            [Level::Ok, Level::Stalled, Level::Paused]
        );
        assert_eq!(
            [
                Level::Ok.name(),
                Level::Stalled.name(),
                Level::Paused.name()
            ],
            ["ok", "stalled", "paused"]
        );
    }

    #[test]
    fn the_rounds_saturate_at_zero() {
        assert_eq!(stall_rounds(10, 7), 3);
        assert_eq!(stall_rounds(7, 7), 0);
        assert_eq!(stall_rounds(3, 7), 0);
        assert_eq!(stall_rounds(u32::MAX, 0), u32::MAX);
    }

    #[test]
    fn the_names_of_the_list_read_both_ways() {
        for kind in PauseKind::ALL {
            assert_eq!(PauseKind::from_name(kind.name()), Some(kind));
        }
        for other in [
            "transfer",
            "vote",
            "name_claim",
            "asset_create",
            "",
            "Evidence",
        ] {
            assert_eq!(PauseKind::from_name(other), None, "{other}");
        }
    }

    #[test]
    fn a_paused_block_takes_only_the_kinds_of_the_list() {
        let p = params(4, 24);
        let listed = [Some(PauseKind::Evidence), Some(PauseKind::ValidatorUpdate)];
        let mixed = [Some(PauseKind::Evidence), None];
        assert!(block_allowed(mixed, 23, &p));
        assert!(!block_allowed(mixed, 24, &p));
        assert!(block_allowed(listed, 24, &p));
        assert!(block_allowed([], 1_000, &p));
    }

    #[test]
    fn the_record_moves_only_on_an_advance() {
        let anchor = LastAdvance::at_anchor(1, 1);
        assert_eq!(anchor.after_block(2, 5, false), anchor);
        let moved = anchor.after_block(3, 9, true);
        assert_eq!(
            moved,
            LastAdvance {
                round: 3,
                height: 9
            }
        );
        assert_eq!(moved.rounds_to(5), 2);
        assert_eq!(moved.rounds_to(2), 0);
    }
}
