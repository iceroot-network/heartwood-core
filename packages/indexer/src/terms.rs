//! The terms timeline and the payout intervals (`indexer.md` sections 6.1 and 6.2): when a
//! `SHARE_DECLARE` takes effect, which terms are in force at a time, and the intervals a validator's
//! terms make up to an as-of time. All times are chain time in seconds since the network epoch.

/// Seconds in a day.
pub const DAY: i64 = 86_400;

/// One declaration of a validator: the terms and the block it was made in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Declaration {
    /// The block's height.
    pub height: u32,
    /// The transaction's position in the block.
    pub position: u32,
    /// The block's time.
    pub time: i64,
    /// The share in basis points.
    pub share_basis_points: u16,
    /// Days per interval: 1 or 7.
    pub interval_days: u8,
    /// The account the shares are paid from.
    pub payout: [u8; 32],
}

impl Declaration {
    /// The length of an interval of these terms, in seconds.
    pub fn length(&self) -> i64 {
        i64::from(self.interval_days).saturating_mul(DAY)
    }

    /// The time the declaration takes effect: the first multiple of its length that is at least 24
    /// hours after its block.
    pub fn effective_from(&self) -> i64 {
        effective_from(self.time, self.interval_days)
    }
}

/// `⌈ (time + 86,400) / D ⌉ × D` with `D = days × 86,400`.
pub fn effective_from(time: i64, days: u8) -> i64 {
    let length = i64::from(days).saturating_mul(DAY).max(1);
    let after = time.saturating_add(DAY);
    // ceiling division of a time that is not negative
    let steps = after
        .saturating_add(length.saturating_sub(1))
        .checked_div(length)
        .unwrap_or(0);
    steps.saturating_mul(length)
}

/// The terms in force at `at`: the latest declaration in block order whose effective time is not
/// after `at`. `declarations` are in block order.
pub fn in_force(declarations: &[Declaration], at: i64) -> Option<&Declaration> {
    declarations
        .iter()
        .rev()
        .find(|declaration| declaration.effective_from() <= at)
}

/// One payout interval `[start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interval {
    /// The first second.
    pub start: i64,
    /// The first second after it.
    pub end: i64,
    /// The terms in force at its start.
    pub terms: Declaration,
}

impl Interval {
    /// The length of the interval.
    pub fn length(&self) -> i64 {
        self.end.saturating_sub(self.start)
    }

    /// The end of the receipt window: one more interval of grace.
    pub fn window_end(&self) -> i64 {
        self.end.saturating_add(self.length())
    }

    /// Whether the receipt window is over at `as_of`.
    pub fn closed(&self, as_of: i64) -> bool {
        as_of >= self.window_end()
    }
}

/// The intervals produced for the as-of time `as_of`, oldest first.
pub fn intervals(declarations: &[Declaration], as_of: i64) -> Vec<Interval> {
    intervals_from(declarations, 0, as_of)
}

/// The intervals produced for the as-of time `as_of` from `cursor` on, the end of an interval
/// produced for an earlier as-of time (0 for all of them). A declaration of a later block takes
/// effect a day after it at the earliest, so the intervals of an earlier time stay the first ones.
pub fn intervals_from(declarations: &[Declaration], cursor: i64, as_of: i64) -> Vec<Interval> {
    let mut out = Vec::new();
    let mut cursor = cursor;
    loop {
        let Some(terms) = in_force(declarations, cursor) else {
            // no terms yet: jump to the next effective time, if there is one
            let next = declarations
                .iter()
                .map(Declaration::effective_from)
                .filter(|effective| *effective > cursor)
                .min();
            match next {
                Some(next) => {
                    cursor = next;
                    continue;
                }
                None => return out,
            }
        };
        let length = terms.length();
        if length <= 0 {
            // terms the rules never accept; stopping keeps a damaged file from looping
            return out;
        }
        let end = cursor.saturating_add(length);
        if end > as_of {
            return out;
        }
        out.push(Interval {
            start: cursor,
            end,
            terms: *terms,
        });
        cursor = end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn declare(position: u32, time: i64, bp: u16, days: u8) -> Declaration {
        Declaration {
            height: position.saturating_add(1),
            position: 0,
            time,
            share_basis_points: bp,
            interval_days: days,
            payout: [7; 32],
        }
    }

    #[test]
    fn a_change_counts_24_hours_after_its_block_or_from_the_next_start() {
        // the worked example: daily at second 100,000, weekly at 3 x 86,400 + 5,000
        assert_eq!(effective_from(100_000, 1), 259_200);
        assert_eq!(effective_from(264_200, 7), 604_800);
        // on a grid point exactly 24 hours later
        assert_eq!(effective_from(0, 1), 86_400);
        assert_eq!(effective_from(86_400, 1), 172_800);
        assert_eq!(effective_from(1, 1), 172_800);
        assert_eq!(effective_from(0, 7), 604_800);
    }

    #[test]
    fn the_worked_timeline_makes_four_daily_intervals_and_then_weeks() {
        let list = [declare(1, 100_000, 2000, 1), declare(2, 264_200, 500, 7)];
        let made = intervals(&list, 1_209_600);
        let spans: Vec<(i64, i64)> = made.iter().map(|i| (i.start, i.end)).collect();
        assert_eq!(
            spans,
            vec![
                (259_200, 345_600),
                (345_600, 432_000),
                (432_000, 518_400),
                (518_400, 604_800),
                (604_800, 1_209_600),
            ]
        );
        assert_eq!(made[0].terms.interval_days, 1);
        assert_eq!(made[4].terms.interval_days, 7);
        // before the end of the weekly interval it is not produced
        assert_eq!(intervals(&list, 1_209_599).len(), 4);
        assert!(intervals(&list, 259_199).is_empty());
        assert!(intervals(&[], 10_000_000).is_empty());
    }

    #[test]
    fn a_declaration_that_never_comes_into_force_is_skipped() {
        // the weekly one is effective at 604,800; the daily one made later but effective earlier
        // (172,800 x 2 = 259,200) comes after it in block order, so it is the one in force at 259,200
        // while the weekly one is not yet effective; at 604,800 the weekly one is the later in block
        // order only if it was declared later
        let weekly_first = [declare(1, 1_000, 100, 7), declare(2, 90_000, 200, 1)];
        // daily effective at 259,200 (the first multiple of 86,400 at or after 176,400)
        assert_eq!(weekly_first[1].effective_from(), 259_200);
        assert_eq!(weekly_first[0].effective_from(), 604_800);
        // at 259,200 the daily terms are in force; at 604,800 the latest in block order that is
        // effective is the daily one again (it is later in block order)
        let at = in_force(&weekly_first, 604_800).map(|d| d.interval_days);
        assert_eq!(at, Some(1));
        let alone = [declare(1, 1_000, 100, 7)];
        assert_eq!(in_force(&alone, 604_799), None);
        assert_eq!(in_force(&alone, 604_800).map(|d| d.interval_days), Some(7));
    }

    #[test]
    fn the_receipt_window_closes_one_interval_after_the_end() {
        let list = [declare(1, 0, 100, 1)];
        let made = intervals(&list, 400_000);
        assert_eq!(made[0].window_end(), 259_200);
        assert!(!made[0].closed(259_199));
        assert!(made[0].closed(259_200));
    }
}
