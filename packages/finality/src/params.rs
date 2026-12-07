//! The parameters of the finality rules (docs/finality.md section 2) and the threshold function.
//!
//! Every value the specification calls provisional is a field, so a different answer changes the
//! value and not the code. The node reads them from the network's consensus configuration (the
//! `finality.*` keys); this crate only takes them as values.

use crate::TallyError;

/// The number of distinct validators a height needs, as prevotes and as precommits:
/// `floor(2 * seats / 3) + 1`, 36 for 53 seats.
#[allow(clippy::cast_possible_truncation)] // at most 2 * 255 / 3 + 1 = 171
pub const fn threshold(seats: u8) -> u8 {
    let doubled = (seats as u16).saturating_mul(2);
    match doubled.checked_div(3) {
        Some(third) => third.saturating_add(1) as u8,
        None => 1,
    }
}

/// The parameters of finality on one network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    /// `N`: the validators seated at any time (53 on the public networks).
    pub seats: u8,
    /// `T`: [`threshold`] of `seats` (36 at 53). A tally refuses parameters where it is not.
    pub threshold: u8,
    /// `W`: a header at height `h` implies no vote below `h - W` (saturating at 0); 158.
    pub reach: u32,
    /// The slots of a round, `N`.
    pub round_slots: u32,
    /// The election check runs every this many rounds (24; 1 on a gate network).
    pub election_check_rounds: u32,
    /// Seats one gated change replaces (1).
    pub seats_per_change: u8,
    /// Rounds without new finality before the stall alert (4).
    pub stall_alert_rounds: u32,
    /// Rounds without new finality before the pause (24).
    pub stall_pause_rounds: u32,
    /// `J`: the jail, in election checks (8).
    pub jail_election_checks: u32,
    /// `R`: the withheld period, in rounds (128).
    pub withheld_rounds: u32,
}

impl Params {
    /// The values of docs/finality.md section 2 for the public networks: 53 seats, `T = 36`,
    /// `W = 158`, election checks every 24 rounds, one seat per change, the stall at 4 and 24
    /// rounds, `J = 8` and `R = 128`.
    pub const fn iceroot() -> Params {
        Params {
            seats: 53,
            threshold: threshold(53),
            reach: 158,
            round_slots: 53,
            election_check_rounds: 24,
            seats_per_change: 1,
            stall_alert_rounds: 4,
            stall_pause_rounds: 24,
            jail_election_checks: 8,
            withheld_rounds: 128,
        }
    }

    /// A small instance of `seats` validators as the models and the reference's scaled vectors
    /// use it: `T = threshold(seats)`, `W = 3 * seats - 1` (three rounds of `seats` slots) and a
    /// round of `seats` slots; the other values as [`Params::iceroot`].
    pub const fn scaled(seats: u8) -> Params {
        let n = seats as u32;
        Params {
            seats,
            threshold: threshold(seats),
            reach: n.saturating_mul(3).saturating_sub(1),
            round_slots: n,
            ..Params::iceroot()
        }
    }

    /// `Ok` when the threshold is the one of the seats.
    pub fn check(&self) -> Result<(), TallyError> {
        (self.threshold == threshold(self.seats))
            .then_some(())
            .ok_or(TallyError::Params)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_threshold_is_two_thirds_rounded_down_plus_one() {
        assert_eq!(threshold(53), 36);
        assert_eq!(threshold(101), 68);
        assert_eq!(threshold(4), 3);
        assert_eq!(threshold(7), 5);
        assert_eq!(threshold(10), 7);
        assert_eq!(threshold(1), 1);
        assert_eq!(threshold(0), 1);
        assert_eq!(threshold(255), 171);
        for n in 0..=255u8 {
            assert_eq!(u32::from(threshold(n)), 2 * u32::from(n) / 3 + 1);
        }
    }

    #[test]
    fn the_public_values_and_the_scaled_instances() {
        let p = Params::iceroot();
        assert_eq!(
            (p.seats, p.threshold, p.reach, p.round_slots),
            (53, 36, 158, 53)
        );
        assert!(p.check().is_ok());
        assert_eq!(
            (
                p.election_check_rounds,
                p.seats_per_change,
                p.jail_election_checks,
                p.withheld_rounds
            ),
            (24, 1, 8, 128)
        );
        let s = Params::scaled(4);
        assert_eq!(
            (s.seats, s.threshold, s.reach, s.round_slots),
            (4, 3, 11, 4)
        );
        assert_eq!(Params::scaled(101).reach, 302);
        let bad = Params {
            threshold: 35,
            ..Params::iceroot()
        };
        assert_eq!(bad.check(), Err(TallyError::Params));
    }
}
