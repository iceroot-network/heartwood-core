//! The reward-sharing measurement (`indexer.md` sections 6.3 to 6.7), as a function of plain
//! facts: the validator's blocks, the round snapshots with what each voter gave the validator at
//! each, the payments the payout address made, and the intervals the terms make up
//! ([`crate::terms`]).
//!
//! For each interval: the pool (the validator's forger payouts in it), what is owed (the declared
//! share of the pool), each voter's expected share (its time-weighted share of the validator's
//! vote weight, sampled at every round snapshot in the interval), each voter's credit (payments
//! from the payout address inside the receipt window, each payment credited once, to the oldest
//! interval of that address whose window holds it, up to the voter's expected share), and the
//! total the payout address paid. All amounts are base units; every division is exact until its
//! stated floor ([`crate::ratio`]).

use std::collections::{BTreeMap, BTreeSet};

use crate::ratio::{Overflow, Share, exact_floor, mul_div_rem};
use crate::terms::Interval;

/// One round snapshot: the snapshot block and its time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotAt {
    /// The snapshot block's height.
    pub height: u32,
    /// Its time.
    pub time: i64,
}

/// A payment: a ROOT output of a transfer from a payout address to another account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Payment {
    /// The block's time.
    pub time: i64,
    /// The recipient.
    pub to: [u8; 32],
    /// The amount.
    pub amount: u128,
}

/// What the voters of one validator gave it, as changes by snapshot block (`snapshot_voters`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WeightLog {
    rows: Vec<(u32, [u8; 32], u128)>,
}

impl WeightLog {
    /// A log from rows of (snapshot height, voter, weight); a weight of 0 ends the voter's.
    pub fn new(mut rows: Vec<(u32, [u8; 32], u128)>) -> WeightLog {
        rows.sort_by_key(|row| row.0);
        WeightLog { rows }
    }

    fn replay(&self) -> Replay<'_> {
        Replay {
            log: self,
            next: 0,
            current: BTreeMap::new(),
            total: 0,
        }
    }
}

/// The weights at a snapshot, reached by walking the log forward.
struct Replay<'a> {
    log: &'a WeightLog,
    next: usize,
    current: BTreeMap<[u8; 32], u128>,
    total: u128,
}

impl Replay<'_> {
    /// Apply every change at or below `height`; heights must not decrease between calls.
    fn advance_to(&mut self, height: u32) -> Result<(), Overflow> {
        while let Some(&(at, voter, weight)) = self.log.rows.get(self.next) {
            if at > height {
                break;
            }
            self.next = self.next.saturating_add(1);
            let before = if weight == 0 {
                self.current.remove(&voter)
            } else {
                self.current.insert(voter, weight)
            };
            self.total = self
                .total
                .checked_sub(before.unwrap_or(0))
                .and_then(|total| total.checked_add(weight))
                .ok_or(Overflow)?;
        }
        Ok(())
    }
}

/// Everything the measurement reads.
pub struct Facts<'a> {
    /// The as-of time `T`.
    pub as_of: i64,
    /// The validator's blocks as (time, forger payout), oldest first.
    pub blocks: &'a [(i64, u128)],
    /// The round snapshots up to the as-of block, oldest first (a round without a block of its
    /// own repeats its block).
    pub snapshots: &'a [SnapshotAt],
    /// What the voters gave the validator.
    pub weights: &'a WeightLog,
    /// The payments each payout address made up to the as-of block, in order.
    pub payments: &'a BTreeMap<[u8; 32], Vec<Payment>>,
}

/// An interval with its figures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Measured {
    /// The interval and its terms.
    pub interval: Interval,
    /// Whether its receipt window is over at the as-of time.
    pub closed: bool,
    /// `pool`: the validator's forger payouts in the interval.
    pub pool: u128,
    /// `owed`: `⌊ pool × share / 10,000 ⌋`.
    pub owed: u128,
    /// The number of round snapshots in the interval.
    pub snapshots: u64,
    /// The sum of the validator's weight over those snapshots.
    pub weight_sum: u128,
    /// Each voter's expected share (above zero).
    pub expected: BTreeMap<[u8; 32], u128>,
    /// Each voter's credit (above zero).
    pub credited: BTreeMap<[u8; 32], u128>,
    /// Every ROOT output the payout address sent to another account in the receipt window.
    pub paid_total: u128,
}

impl Measured {
    /// The sum of the voters' expected shares.
    pub fn expected_total(&self) -> u128 {
        self.expected
            .values()
            .fold(0_u128, |a, b| a.saturating_add(*b))
    }

    /// The sum of the voters' credits.
    pub fn credited_total(&self) -> u128 {
        self.credited
            .values()
            .fold(0_u128, |a, b| a.saturating_add(*b))
    }

    /// `expected − credited`.
    pub fn shortfall(&self) -> u128 {
        self.expected_total().saturating_sub(self.credited_total())
    }

    /// A voter's (expected, credited, shortfall).
    pub fn line(&self, voter: &[u8; 32]) -> (u128, u128, u128) {
        let expected = self.expected.get(voter).copied().unwrap_or(0);
        let credited = self.credited.get(voter).copied().unwrap_or(0);
        (expected, credited, expected.saturating_sub(credited))
    }
}

/// The longest receipt window, in seconds: twice the longest interval of 7 days.
const MAX_WINDOW: i64 = 14 * crate::terms::DAY;

/// The largest whole number a JSON reader keeps exactly.
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// `⌊ 10^6 × credited / expected ⌋`, 10^6 when `expected` is 0. Credit never passes the expected
/// share, so the quotient is at most 10^6; a figure that does not fit is an error, never a
/// different number.
pub fn ratio_ppm(credited: u128, expected: u128) -> Result<u64, Overflow> {
    if expected == 0 {
        return Ok(1_000_000);
    }
    let (quotient, _) = mul_div_rem(credited, 1_000_000, expected)?;
    u64::try_from(quotient).map_err(|_| Overflow)
}

fn snapshots_in(snapshots: &[SnapshotAt], start: i64, end: i64) -> &[SnapshotAt] {
    let first = snapshots.partition_point(|snapshot| snapshot.time < start);
    let last = snapshots.partition_point(|snapshot| snapshot.time < end);
    snapshots.get(first..last).unwrap_or(&[])
}

fn pool_in(blocks: &[(i64, u128)], start: i64, end: i64) -> Result<u128, Overflow> {
    let first = blocks.partition_point(|block| block.0 < start);
    let last = blocks.partition_point(|block| block.0 < end);
    blocks
        .get(first..last)
        .unwrap_or(&[])
        .iter()
        .try_fold(0_u128, |sum, block| {
            sum.checked_add(block.1).ok_or(Overflow)
        })
}

/// The expected shares of one interval, voter by voter.
fn expected_shares(
    facts: &Facts<'_>,
    replay: &mut Replay<'_>,
    snapshots: &[SnapshotAt],
    owed: u128,
) -> Result<(BTreeMap<[u8; 32], u128>, u128), Overflow> {
    let rounds = u128::try_from(snapshots.len()).map_err(|_| Overflow)?;
    let mut weight_sum: u128 = 0;
    let mut shares: BTreeMap<[u8; 32], Share> = BTreeMap::new();
    for snapshot in snapshots {
        replay.advance_to(snapshot.height)?;
        weight_sum = weight_sum.checked_add(replay.total).ok_or(Overflow)?;
        if replay.total == 0 || owed == 0 {
            continue;
        }
        for (voter, weight) in &replay.current {
            shares
                .entry(*voter)
                .or_default()
                .add(owed, *weight, replay.total)?;
        }
    }
    let mut expected = BTreeMap::new();
    let mut undecided: BTreeSet<[u8; 32]> = BTreeSet::new();
    for (voter, share) in &shares {
        match share.floor() {
            Some(whole) => {
                let value = whole.checked_div(rounds).unwrap_or(0);
                if value > 0 {
                    expected.insert(*voter, value);
                }
            }
            None => {
                undecided.insert(*voter);
            }
        }
    }
    if !undecided.is_empty() {
        // The sums that sit within 2^-100 of a whole number are decided with exact integers.
        let mut again = facts.weights.replay();
        let mut whole: BTreeMap<[u8; 32], u128> = BTreeMap::new();
        let mut rests: BTreeMap<[u8; 32], Vec<(u128, u128)>> = BTreeMap::new();
        for snapshot in snapshots {
            again.advance_to(snapshot.height)?;
            if again.total == 0 {
                continue;
            }
            for voter in &undecided {
                let weight = again.current.get(voter).copied().unwrap_or(0);
                if weight == 0 {
                    continue;
                }
                let (quotient, rest) = mul_div_rem(owed, weight, again.total)?;
                let held = whole.entry(*voter).or_default();
                *held = held.checked_add(quotient).ok_or(Overflow)?;
                rests.entry(*voter).or_default().push((rest, again.total));
            }
        }
        for voter in &undecided {
            let base = whole.get(voter).copied().unwrap_or(0);
            let pairs = rests.get(voter).map_or(&[][..], Vec::as_slice);
            let total = base.checked_add(exact_floor(pairs)?).ok_or(Overflow)?;
            let value = total.checked_div(rounds).unwrap_or(0);
            if value > 0 {
                expected.insert(*voter, value);
            }
        }
    }
    Ok((expected, weight_sum))
}

/// The figures of the `intervals`, oldest first. Every interval is measured, whatever the window a
/// reader wants: a payment is credited to the oldest interval of its payout address whose window
/// holds it, so the credit of an interval depends on every older interval of that address.
pub fn measure(facts: &Facts<'_>, intervals: &[Interval]) -> Result<Vec<Measured>, Overflow> {
    let mut out: Vec<Measured> = Vec::new();
    // the intervals and their snapshots only go forward, so one walk through the log serves all
    let mut replay = facts.weights.replay();
    for interval in intervals {
        let pool = pool_in(facts.blocks, interval.start, interval.end)?;
        let (owed, _) = mul_div_rem(pool, u128::from(interval.terms.share_basis_points), 10_000)?;
        let inside = snapshots_in(facts.snapshots, interval.start, interval.end);
        let (expected, weight_sum) = if inside.is_empty() {
            (BTreeMap::new(), 0)
        } else {
            expected_shares(facts, &mut replay, inside, owed)?
        };
        out.push(Measured {
            interval: *interval,
            closed: interval.closed(facts.as_of),
            pool,
            owed,
            snapshots: u64::try_from(inside.len()).map_err(|_| Overflow)?,
            weight_sum,
            expected,
            credited: BTreeMap::new(),
            paid_total: 0,
        });
    }
    // A payment is credited once: to the oldest interval of its payout address whose window holds
    // its time, up to the voter's expected share there, and what is left to the next.
    let payers: BTreeSet<[u8; 32]> = out
        .iter()
        .map(|measured| measured.interval.terms.payout)
        .collect();
    for payer in payers {
        let Some(payments) = facts.payments.get(&payer) else {
            continue;
        };
        let mine: Vec<usize> = out
            .iter()
            .enumerate()
            .filter(|(_, measured)| measured.interval.terms.payout == payer)
            .map(|(at, _)| at)
            .collect();
        for payment in payments {
            let mut left = payment.amount;
            // the intervals that can hold the payment start in the 14 days before it (a window is
            // at most twice 7 days) and not after it
            let first = mine.partition_point(|&at| {
                out.get(at).is_some_and(|measured| {
                    measured.interval.start.saturating_add(MAX_WINDOW) <= payment.time
                })
            });
            for &at in mine.get(first..).unwrap_or(&[]) {
                let Some(measured) = out.get_mut(at) else {
                    continue;
                };
                let interval = measured.interval;
                if payment.time < interval.start {
                    break;
                }
                if payment.time >= interval.window_end() {
                    continue;
                }
                measured.paid_total = measured
                    .paid_total
                    .checked_add(payment.amount)
                    .ok_or(Overflow)?;
                if left == 0 {
                    continue;
                }
                let wanted = measured.expected.get(&payment.to).copied().unwrap_or(0);
                let held = measured.credited.get(&payment.to).copied().unwrap_or(0);
                let got = left.min(wanted.saturating_sub(held));
                if got > 0 {
                    measured
                        .credited
                        .insert(payment.to, held.checked_add(got).ok_or(Overflow)?);
                    left = left.saturating_sub(got);
                }
            }
        }
    }
    Ok(out)
}

/// The intervals that ended at or after `as_of − days × 86,400` (all of them without a window).
pub fn in_window(measured: &[Measured], as_of: i64, days: Option<u32>) -> Vec<&Measured> {
    let from =
        days.map(|days| as_of.saturating_sub(i64::from(days).saturating_mul(crate::terms::DAY)));
    (measured.iter())
        .filter(|item| from.is_none_or(|from| item.interval.end >= from))
        .collect()
}

/// The closed intervals among `selected`.
pub fn closed_of<'a>(selected: &[&'a Measured]) -> Vec<&'a Measured> {
    (selected.iter())
        .copied()
        .filter(|item| item.closed)
        .collect()
}

/// The closed intervals that ended at or after `as_of − days × 86,400` (section 6.7).
pub fn closed_in_window(measured: &[Measured], as_of: i64, days: u32) -> Vec<&Measured> {
    closed_of(&in_window(measured, as_of, Some(days)))
}

/// The sums over a set of closed intervals (the `summary` of `/validator/sharing`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Summary {
    /// How many closed intervals.
    pub closed_intervals: u64,
    /// How many of them show a shortfall.
    pub intervals_with_shortfall: u64,
    /// The sum of `expected`.
    pub expected: u128,
    /// The sum of `credited`.
    pub credited: u128,
}

impl Summary {
    /// The sums over `closed` (the caller passes closed intervals only).
    pub fn of(closed: &[&Measured], voter: Option<&[u8; 32]>) -> Summary {
        let mut summary = Summary::default();
        for item in closed {
            summary.closed_intervals = summary.closed_intervals.saturating_add(1);
            let (expected, credited) = match voter {
                Some(voter) => {
                    let line = item.line(voter);
                    (line.0, line.1)
                }
                None => (item.expected_total(), item.credited_total()),
            };
            if item.shortfall() > 0 {
                summary.intervals_with_shortfall =
                    summary.intervals_with_shortfall.saturating_add(1);
            }
            summary.expected = summary.expected.saturating_add(expected);
            summary.credited = summary.credited.saturating_add(credited);
        }
        summary
    }

    /// `expected − credited`.
    pub fn shortfall(&self) -> u128 {
        self.expected.saturating_sub(self.credited)
    }

    /// The measured payout ratio, in parts per million.
    pub fn ratio_ppm(&self) -> Result<u64, Overflow> {
        ratio_ppm(self.credited, self.expected)
    }
}

/// The `payouts` record of `/validator/snapshot` (section 6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Payouts {
    /// The number of closed intervals in the window.
    pub intervals: u64,
    /// The sum of `expected`.
    pub expected: u128,
    /// The sum of `credited`.
    pub credited: u128,
    /// `⌊ Σ W̄_k × d_k ⌋`.
    pub weight_days: u128,
    /// `⌊ 10^9 × credited / weight_days ⌋`, none when `weight_days` is 0 or the rate does not fit
    /// a whole number of 2^53 − 1 or less.
    pub per_weight_ppb: Option<u64>,
}

/// The payouts record over the closed intervals of the window, none when there are none.
pub fn payouts(closed: &[&Measured]) -> Result<Option<Payouts>, Overflow> {
    if closed.is_empty() {
        return Ok(None);
    }
    let summary = Summary::of(closed, None);
    let mut terms: Vec<(u128, u128)> = Vec::new();
    for item in closed {
        if item.snapshots > 0 {
            let days = u128::from(item.interval.terms.interval_days);
            terms.push((
                item.weight_sum.checked_mul(days).ok_or(Overflow)?,
                u128::from(item.snapshots),
            ));
        }
    }
    let weight_days = exact_floor(&terms)?;
    let per_weight_ppb = if weight_days == 0 {
        None
    } else {
        // A rate above the largest integer a JSON reader keeps whole (2^53 − 1) is left out:
        // it comes from a validator whose weight is a few base units.
        let (quotient, _) =
            mul_div_rem(summary.credited, 1_000_000_000, weight_days).unwrap_or((u128::MAX, 0));
        u64::try_from(quotient)
            .ok()
            .filter(|rate| *rate <= MAX_SAFE_INTEGER)
    };
    Ok(Some(Payouts {
        intervals: summary.closed_intervals,
        expected: summary.expected,
        credited: summary.credited,
        weight_days,
        per_weight_ppb,
    }))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::terms::Declaration;

    fn who(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn terms(payout: u8, bp: u16, days: u8) -> Declaration {
        Declaration {
            height: 2,
            position: 0,
            time: 0,
            share_basis_points: bp,
            interval_days: days,
            payout: who(payout),
        }
    }

    const ROOT: u128 = 1_000_000_000_000_000_000;

    /// The worked example of section 6.6: one interval of 2,000 basis points.
    #[test]
    fn the_worked_example_of_one_interval() {
        let interval = Interval {
            start: 1_728_000,
            end: 1_814_400,
            terms: terms(9, 2000, 1),
        };
        let blocks = [
            (1_750_000, 1_710_000_000_000_000_000),
            (1_770_000, 1_900_000_000_000_000_000),
            (1_790_000, 1_710_000_000_000_000_000),
        ];
        let (x, y, z) = (who(1), who(2), who(3));
        let weight = |x_w: u128, y_w: u128, z_w: u128| vec![(x, x_w), (y, y_w), (z, z_w)];
        let mut rows = Vec::new();
        let steps = [
            weight(600, 400, 1000),
            weight(600, 200, 1200),
            weight(300, 200, 1500),
            weight(300, 100, 1600),
        ];
        let snapshots: Vec<SnapshotAt> = (0..4)
            .map(|at| SnapshotAt {
                height: 10 + at,
                time: 1_730_000 + 20_000 * i64::from(at),
            })
            .collect();
        for (at, step) in steps.iter().enumerate() {
            for (voter, w) in step {
                rows.push((10 + u32::try_from(at).unwrap(), *voter, w * ROOT));
            }
        }
        let log = WeightLog::new(rows);
        let mut payments = BTreeMap::new();
        payments.insert(
            who(9),
            vec![
                Payment {
                    time: 1_817_400,
                    to: x,
                    amount: 119_700_000_000_000_000,
                },
                Payment {
                    time: 1_823_400,
                    to: y,
                    amount: 100_000_000_000_000_000,
                },
                Payment {
                    time: 1_854_400,
                    to: x,
                    amount: 119_700_000_000_000_000,
                },
                Payment {
                    time: 1_904_400,
                    to: y,
                    amount: 19_700_000_000_000_000,
                },
            ],
        );
        let facts = Facts {
            as_of: 1_900_800,
            blocks: &blocks,
            snapshots: &snapshots,
            weights: &log,
            payments: &payments,
        };
        let made = measure(&facts, &[interval]).unwrap();
        let only = &made[0];
        assert_eq!(only.pool, 5_320_000_000_000_000_000);
        assert_eq!(only.owed, 1_064_000_000_000_000_000);
        assert_eq!(only.snapshots, 4);
        assert_eq!(only.expected.get(&x), Some(&239_400_000_000_000_000));
        assert_eq!(only.expected.get(&y), Some(&119_700_000_000_000_000));
        assert_eq!(only.expected.get(&z), Some(&704_900_000_000_000_000));
        assert_eq!(only.expected_total(), 1_064_000_000_000_000_000);
        assert_eq!(only.credited.get(&x), Some(&239_400_000_000_000_000));
        assert_eq!(only.credited.get(&y), Some(&100_000_000_000_000_000));
        assert_eq!(only.credited.get(&z), None);
        assert_eq!(only.credited_total(), 339_400_000_000_000_000);
        assert_eq!(only.shortfall(), 724_600_000_000_000_000);
        assert_eq!(
            ratio_ppm(only.credited_total(), only.expected_total()),
            Ok(318_984)
        );
        assert!(only.closed);
        // the payment after the window is still counted in nothing
        assert_eq!(only.paid_total, 339_400_000_000_000_000);
    }

    #[test]
    fn overlapping_windows_credit_a_payment_once() {
        let p = who(9);
        let x = who(1);
        let i19 = Interval {
            start: 1_641_600,
            end: 1_728_000,
            terms: terms(9, 2000, 1),
        };
        let i20 = Interval {
            start: 1_728_000,
            end: 1_814_400,
            terms: terms(9, 2000, 1),
        };
        // X's expected shares are 0.2 and 0.2394 ROOT: one snapshot each, a weight of 100 percent
        let snapshots = [
            SnapshotAt {
                height: 5,
                time: 1_650_000,
            },
            SnapshotAt {
                height: 6,
                time: 1_730_000,
            },
        ];
        let log = WeightLog::new(vec![(5, x, 7), (6, x, 7)]);
        let blocks = [
            (1_660_000, 1_000_000_000_000_000_000),
            (1_740_000, 1_197_000_000_000_000_000),
        ];
        let mut payments = BTreeMap::new();
        payments.insert(
            p,
            vec![
                Payment {
                    time: 1_718_000,
                    to: x,
                    amount: 50_000_000_000_000_000,
                },
                Payment {
                    time: 1_738_000,
                    to: x,
                    amount: 250_000_000_000_000_000,
                },
                Payment {
                    time: 1_820_000,
                    to: x,
                    amount: 100_000_000_000_000_000,
                },
            ],
        );
        let facts = Facts {
            as_of: 2_000_000,
            blocks: &blocks,
            snapshots: &snapshots,
            weights: &log,
            payments: &payments,
        };
        let made = measure(&facts, &[i19, i20]).unwrap();
        assert_eq!(made[0].expected.get(&x), Some(&200_000_000_000_000_000));
        assert_eq!(made[1].expected.get(&x), Some(&239_400_000_000_000_000));
        assert_eq!(made[0].credited.get(&x), Some(&200_000_000_000_000_000));
        assert_eq!(made[1].credited.get(&x), Some(&200_000_000_000_000_000));
        assert_eq!(made[1].shortfall(), 39_400_000_000_000_000);
    }

    #[test]
    fn a_payment_goes_to_the_oldest_interval_that_can_take_it_down_a_chain_of_windows() {
        // three daily intervals J, I and W of one payout address, a voter expected 100 in each;
        // a payment of 100 at 1.5 days is in the windows of J and I and goes to J, a payment of 100
        // at 2.5 days is in those of I and W and goes to I: W, the newest, is left with nothing
        let day = 86_400_i64;
        let x = who(1);
        let intervals: Vec<Interval> = (0..3)
            .map(|at| Interval {
                start: at * day,
                end: (at + 1) * day,
                terms: terms(9, 10_000, 1),
            })
            .collect();
        let snapshots: Vec<SnapshotAt> = (0..3)
            .map(|at| SnapshotAt {
                height: 1 + u32::try_from(at).unwrap(),
                time: at * day + 10,
            })
            .collect();
        let log = WeightLog::new(vec![(1, x, 7)]);
        let blocks = [
            (day / 2, 100),
            (day + day / 2, 100),
            (2 * day + day / 2, 100),
        ];
        let mut payments = BTreeMap::new();
        payments.insert(
            who(9),
            vec![
                Payment {
                    time: day + day / 2,
                    to: x,
                    amount: 100,
                },
                Payment {
                    time: 2 * day + day / 2,
                    to: x,
                    amount: 100,
                },
            ],
        );
        let facts = Facts {
            as_of: 10 * day,
            blocks: &blocks,
            snapshots: &snapshots,
            weights: &log,
            payments: &payments,
        };
        let made = measure(&facts, &intervals).unwrap();
        let credits: Vec<u128> = made.iter().map(Measured::credited_total).collect();
        assert_eq!(credits, vec![100, 100, 0]);
        assert_eq!(made[2].shortfall(), 100);
    }

    #[test]
    fn a_sum_that_is_exactly_whole_is_not_lost_to_rounding() {
        // two snapshots of weight 3 where the voters hold 1 and 2: 1/3 + 2/3 for the same voter
        let v = who(1);
        let log = WeightLog::new(vec![(1, v, 1), (2, v, 2), (1, who(2), 2), (2, who(2), 1)]);
        let snapshots = [
            SnapshotAt {
                height: 1,
                time: 10,
            },
            SnapshotAt {
                height: 2,
                time: 20,
            },
        ];
        let interval = Interval {
            start: 0,
            end: 86_400,
            terms: terms(9, 10_000, 1),
        };
        let blocks = [(30, 12)];
        let payments = BTreeMap::new();
        let facts = Facts {
            as_of: 1_000_000,
            blocks: &blocks,
            snapshots: &snapshots,
            weights: &log,
            payments: &payments,
        };
        let made = measure(&facts, &[interval]).unwrap();
        // each voter: 12 × (1/3 + 2/3) / 2 = 6
        assert_eq!(made[0].expected.get(&v), Some(&6));
        assert_eq!(made[0].expected.get(&who(2)), Some(&6));
    }

    #[test]
    fn a_sum_that_is_whole_only_in_exact_arithmetic_is_decided_exactly() {
        // pool 2 at 100 percent over two snapshots of weight 3: a voter holding 1 then 2 has
        // 2/3 + 4/3 = 2 exactly, so (2 / 2) = 1; the rounded fractions alone would give 0
        let v = who(1);
        let log = WeightLog::new(vec![(1, v, 1), (2, v, 2), (1, who(2), 2), (2, who(2), 1)]);
        let snapshots = [
            SnapshotAt {
                height: 1,
                time: 10,
            },
            SnapshotAt {
                height: 2,
                time: 20,
            },
        ];
        let interval = Interval {
            start: 0,
            end: 86_400,
            terms: terms(9, 10_000, 1),
        };
        let blocks = [(30, 2)];
        let payments = BTreeMap::new();
        let facts = Facts {
            as_of: 1_000_000,
            blocks: &blocks,
            snapshots: &snapshots,
            weights: &log,
            payments: &payments,
        };
        let made = measure(&facts, &[interval]).unwrap();
        assert_eq!(made[0].expected.get(&v), Some(&1));
        assert_eq!(made[0].expected.get(&who(2)), Some(&1));
    }

    #[test]
    fn a_snapshot_with_no_weight_counts_in_the_snapshots_and_gives_nothing() {
        let v = who(1);
        let log = WeightLog::new(vec![(1, v, 5), (2, v, 0)]);
        let snapshots = [
            SnapshotAt {
                height: 1,
                time: 10,
            },
            SnapshotAt {
                height: 2,
                time: 20,
            },
        ];
        let interval = Interval {
            start: 0,
            end: 86_400,
            terms: terms(9, 10_000, 1),
        };
        let blocks = [(30, 100)];
        let payments = BTreeMap::new();
        let facts = Facts {
            as_of: 1_000_000,
            blocks: &blocks,
            snapshots: &snapshots,
            weights: &log,
            payments: &payments,
        };
        let made = measure(&facts, &[interval]).unwrap();
        assert_eq!(made[0].snapshots, 2);
        assert_eq!(made[0].expected.get(&v), Some(&50));
    }

    #[test]
    fn a_rate_that_does_not_fit_a_json_integer_is_left_out_and_nothing_fails() {
        // one base unit of weight that is paid a whole ROOT: 10^9 × 10^18 per unit and day
        let v = who(1);
        let log = WeightLog::new(vec![(1, v, 1)]);
        let snapshots = [SnapshotAt {
            height: 1,
            time: 10,
        }];
        let interval = Interval {
            start: 0,
            end: 86_400,
            terms: terms(9, 10_000, 1),
        };
        let blocks = [(30, ROOT)];
        let mut payments = BTreeMap::new();
        payments.insert(
            who(9),
            vec![Payment {
                time: 100,
                to: v,
                amount: ROOT,
            }],
        );
        let facts = Facts {
            as_of: 300_000,
            blocks: &blocks,
            snapshots: &snapshots,
            weights: &log,
            payments: &payments,
        };
        let made = measure(&facts, &[interval]).unwrap();
        let closed = closed_in_window(&made, 300_000, 30);
        let record = payouts(&closed).unwrap().unwrap();
        assert_eq!((record.expected, record.credited), (ROOT, ROOT));
        assert_eq!(record.weight_days, 1);
        assert_eq!(record.per_weight_ppb, None);
    }

    #[test]
    fn a_ratio_that_does_not_fit_is_an_error_and_never_another_number() {
        assert_eq!(ratio_ppm(0, 0), Ok(1_000_000));
        assert_eq!(ratio_ppm(5, 10), Ok(500_000));
        assert_eq!(ratio_ppm(10, 10), Ok(1_000_000));
        // credit above the expected share cannot happen; if it did, the figure would not be hidden
        assert_eq!(ratio_ppm(u128::MAX, 1), Err(Overflow));
    }

    #[test]
    fn the_payouts_record_and_the_window() {
        let v = who(1);
        let log = WeightLog::new(vec![(1, v, 40)]);
        let snapshots = [SnapshotAt {
            height: 1,
            time: 10,
        }];
        let interval = Interval {
            start: 0,
            end: 86_400,
            terms: terms(9, 10_000, 1),
        };
        let blocks = [(30, 1_000)];
        let mut payments = BTreeMap::new();
        payments.insert(
            who(9),
            vec![Payment {
                time: 100,
                to: v,
                amount: 250,
            }],
        );
        let facts = Facts {
            as_of: 300_000,
            blocks: &blocks,
            snapshots: &snapshots,
            weights: &log,
            payments: &payments,
        };
        let made = measure(&facts, &[interval]).unwrap();
        let closed = closed_in_window(&made, 300_000, 30);
        assert_eq!(closed.len(), 1);
        let record = payouts(&closed).unwrap().unwrap();
        assert_eq!(record.intervals, 1);
        assert_eq!((record.expected, record.credited), (1_000, 250));
        assert_eq!(record.weight_days, 40);
        assert_eq!(record.per_weight_ppb, Some(6_250_000_000));
        assert!(closed_in_window(&made, 300_000 + 31 * 86_400, 30).is_empty());
        assert_eq!(payouts(&[]).unwrap(), None);
    }
}
