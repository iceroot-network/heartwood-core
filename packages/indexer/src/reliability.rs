//! The reliability figure (`indexer.md` section 8): the blocks a validator forged against the
//! slots it was assigned, over a window of 30, 90 or 365 days ending at the as-of block, with at
//! least 7 days of seated history. The indexer, the reference, the validators portal and the vote
//! library pass the same vectors (class I19, operation `reliability`).

use heartwood_primitives::Amount;

use crate::terms::DAY;

/// The windows the routes answer, in days.
pub const WINDOWS: [u32; 3] = [30, 90, 365];

/// The seated history the figure needs, in seconds.
pub const MIN_SEATED_SECONDS: i64 = 7 * DAY;

/// Why a figure does not exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Less than 7 days of seated history in the window.
    InsufficientHistory,
    /// Enough history and no slot assigned.
    NoSlots,
}

impl Reason {
    /// The reason as the routes and the vectors write it.
    pub const fn code(self) -> &'static str {
        match self {
            Reason::InsufficientHistory => "insufficient_history",
            Reason::NoSlots => "no_slots",
        }
    }
}

/// The reliability of a validator in one window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Figure {
    /// The window in days.
    pub days: u32,
    /// Blocks produced in the window.
    pub produced: u64,
    /// Slots missed in the window.
    pub missed: u64,
    /// Seconds the validator held a seat inside the window.
    pub seated_seconds: u64,
    /// `⌊ 10^6 × produced / (produced + missed) ⌋`, or why there is none.
    pub ppm: Result<u64, Reason>,
}

/// The closed range `[B, T]` of a window of `days` ending at `as_of`.
pub fn bounds(as_of: i64, days: u32) -> (i64, i64) {
    let back = i64::from(days).saturating_mul(DAY);
    (as_of.saturating_sub(back).max(0), as_of)
}

/// The length of the overlap of the half-open seat periods with the window, in seconds.
pub fn seated_seconds(as_of: i64, days: u32, periods: &[(i64, i64)]) -> u64 {
    let (low, high) = bounds(as_of, days);
    let total = periods.iter().fold(0_i64, |total, &(from, to)| {
        let start = from.max(low);
        let end = to.min(high);
        total.saturating_add(end.saturating_sub(start).max(0))
    });
    u64::try_from(total).unwrap_or(0)
}

/// The figure from its parts.
pub fn figure(days: u32, seated_seconds: u64, produced: u64, missed: u64) -> Figure {
    let slots = produced.saturating_add(missed);
    let ppm = if i64::try_from(seated_seconds).unwrap_or(i64::MAX) < MIN_SEATED_SECONDS {
        Err(Reason::InsufficientHistory)
    } else if slots == 0 {
        Err(Reason::NoSlots)
    } else {
        Amount::new(u128::from(produced))
            .mul_div(1_000_000, u128::from(slots))
            .ok()
            .and_then(|value| u64::try_from(value.units()).ok())
            .ok_or(Reason::NoSlots)
    };
    Figure {
        days,
        produced,
        missed,
        seated_seconds,
        ppm,
    }
}

/// How many of the `count` times `start`, `start + step`, ... lie in `[low, high]`; a run with a
/// negative step has none.
pub fn count_run(start: i64, step: i64, count: u64, low: i64, high: i64) -> u64 {
    if count == 0 || step < 0 || high < low {
        return 0;
    }
    if step == 0 {
        return if (low..=high).contains(&start) {
            count
        } else {
            0
        };
    }
    if high < start {
        return 0;
    }
    // the first index with start + i × step ≥ low, and the last with start + i × step ≤ high
    let first = if low <= start {
        0
    } else {
        low.saturating_sub(start)
            .saturating_add(step.saturating_sub(1))
            .checked_div(step)
            .unwrap_or(0)
    };
    let last = high.saturating_sub(start).checked_div(step).unwrap_or(0);
    let (first, last) = (
        u64::try_from(first).unwrap_or(u64::MAX),
        u64::try_from(last)
            .unwrap_or(0)
            .min(count.saturating_sub(1)),
    );
    if first > last {
        0
    } else {
        last.saturating_sub(first).saturating_add(1)
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    #[test]
    fn the_worked_example_of_the_specification() {
        let periods = [(0, 1_905_000)];
        let seated = seated_seconds(1_905_000, 30, &periods);
        assert_eq!(seated, 1_905_000);
        let produced = count_run(8, 296, 6_000, 0, 1_905_000);
        let missed = count_run(420_000, 4_240, 3, 0, 1_905_000);
        assert_eq!((produced, missed), (6_000, 3));
        let figure = figure(30, seated, produced, missed);
        assert_eq!(figure.ppm, Ok(999_500));
        let short = seated_seconds(1_905_000, 30, &[(1_500_000, 1_905_000)]);
        assert_eq!(short, 405_000);
        assert_eq!(
            super::figure(30, short, produced, missed).ppm,
            Err(Reason::InsufficientHistory)
        );
    }

    #[test]
    fn seven_days_to_the_second_is_enough_and_no_slots_is_its_own_reason() {
        assert_eq!(
            figure(30, 604_799, 5, 0).ppm,
            Err(Reason::InsufficientHistory)
        );
        assert_eq!(figure(30, 604_800, 5, 0).ppm, Ok(1_000_000));
        assert_eq!(figure(30, 604_800, 0, 0).ppm, Err(Reason::NoSlots));
        assert_eq!(figure(30, 604_800, 0, 4).ppm, Ok(0));
    }

    #[test]
    fn a_run_is_counted_inside_a_closed_range() {
        assert_eq!(count_run(10, 10, 5, 10, 50), 5);
        assert_eq!(count_run(10, 10, 5, 11, 49), 3);
        assert_eq!(count_run(10, 10, 5, 0, 9), 0);
        assert_eq!(count_run(10, 10, 5, 51, 100), 0);
        assert_eq!(count_run(10, 10, 5, 50, 50), 1);
        assert_eq!(count_run(10, 10, 5, 30, 30), 1);
        assert_eq!(count_run(10, 10, 5, 31, 39), 0);
        assert_eq!(count_run(7, 0, 4, 7, 7), 4);
        assert_eq!(count_run(7, 0, 4, 8, 9), 0);
        assert_eq!(count_run(7, 3, 0, 0, 100), 0);
        for start in 0..12_i64 {
            for step in 1..6_i64 {
                for low in 0..20_i64 {
                    for high in low..24 {
                        let by_hand = (0..7_i64)
                            .filter(|i| (low..=high).contains(&(start + step * i)))
                            .count() as u64;
                        assert_eq!(count_run(start, step, 7, low, high), by_hand);
                    }
                }
            }
        }
    }

    #[test]
    fn the_window_starts_at_the_epoch_when_it_would_start_before_it() {
        assert_eq!(bounds(1_905_000, 30), (0, 1_905_000));
        assert_eq!(bounds(5_000_000, 30), (2_408_000, 5_000_000));
    }

    #[test]
    fn seat_periods_are_cut_at_both_ends_of_the_window() {
        let periods = [(0, 100), (200, 300), (1_000_000, 1_100_000)];
        assert_eq!(seated_seconds(1_100_000, 30, &periods), 100 + 100 + 100_000);
        // a window of 30 days ending at 3,000,000 starts at 408,000
        assert_eq!(seated_seconds(3_000_000, 30, &[(0, 500_000)]), 92_000);
    }
}
