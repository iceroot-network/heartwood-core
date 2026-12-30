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

use std::borrow::Borrow;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::ratio::{Fixed, Overflow, exact_floor, mul_div_rem};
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
}

/// The weights after every change of the log at or below `applied`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Weights {
    current: BTreeMap<[u8; 32], u128>,
    total: u128,
    applied: u32,
}

/// The weights at a snapshot, reached by walking a log of the changes above `state.applied`
/// forward.
struct Replay<'a> {
    rows: &'a [(u32, [u8; 32], u128)],
    next: usize,
    state: Weights,
}

impl Replay<'_> {
    /// Whether [`Replay::advance_to`] `height` would change no weight.
    fn still_at(&self, height: u32) -> bool {
        self.rows.get(self.next).is_none_or(|row| row.0 > height)
    }

    /// Apply every change at or below `height`, naming each voter it changes in `changed`; heights
    /// must not decrease between calls.
    fn advance_to(
        &mut self,
        height: u32,
        changed: &mut BTreeSet<[u8; 32]>,
    ) -> Result<(), Overflow> {
        while let Some(&(at, voter, weight)) = self.rows.get(self.next) {
            if at > height {
                break;
            }
            self.next = self.next.saturating_add(1);
            count(1);
            let state = &mut self.state;
            let before = if weight == 0 {
                state.current.remove(&voter)
            } else {
                state.current.insert(voter, weight)
            };
            state.total = (state.total.checked_sub(before.unwrap_or(0)))
                .and_then(|total| total.checked_add(weight))
                .ok_or(Overflow)?;
            changed.insert(voter);
        }
        self.state.applied = self.state.applied.max(height);
        Ok(())
    }
}

thread_local! {
    static WORK: Cell<u64> = const { Cell::new(0) };
}

/// Count `units` of measurement work on this thread.
pub(crate) fn count(units: usize) {
    let units = u64::try_from(units).unwrap_or(u64::MAX);
    WORK.with(|work| work.set(work.get().saturating_add(units)));
}

/// The units of work the measurements did on this thread so far: the rows they read from the
/// index and the runs of snapshots, the stretches of a voter's weight and the payments they went
/// through. A test holds the cost of an answer with it to what is new since the one before.
pub fn work() -> u64 {
    WORK.with(Cell::get)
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

/// The longest interval, in seconds: 7 days.
const MAX_LENGTH: i64 = 7 * crate::terms::DAY;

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
    let inside = blocks.get(first..last).unwrap_or(&[]);
    count(inside.len());
    inside.iter().try_fold(0_u128, |sum, block| {
        sum.checked_add(block.1).ok_or(Overflow)
    })
}

/// A voter's sum `Σ owed × w / W` in fixed point, and the bound of its rounding in units of
/// `2^-256`.
type Sum = (Fixed, u128);

/// Add a stretch of `weight` over the runs `from..to` to the voter's sum.
fn stretch(
    sums: &mut BTreeMap<[u8; 32], Sum>,
    voter: [u8; 32],
    (weight, from): (u128, usize),
    prefix: &[Fixed],
    to: usize,
) -> Result<(), Overflow> {
    let (Some(low), Some(high)) = (prefix.get(from), prefix.get(to)) else {
        return Err(Overflow);
    };
    count(1);
    let part = high.sub(low)?.mul(weight)?;
    let runs = u128::try_from(to.saturating_sub(from)).map_err(|_| Overflow)?;
    let held = sums.entry(voter).or_default();
    held.0 = held.0.add(&part)?;
    held.1 = held.1.saturating_add(weight.saturating_mul(runs));
    Ok(())
}

/// The expected shares of one interval, voter by voter, and the sum of the weight over its
/// snapshots.
///
/// Between two changes of the log every snapshot has the same weights, so the snapshots go by in
/// runs, and a voter's sum `Σ owed × w / W` is, for each stretch of the runs over which it held
/// one weight, that weight times the sum of `owed × count / W` over those runs: one prefix sum over
/// the runs, one product per stretch. Each term of the prefix sum is rounded down by less than
/// `2^-256`, so the true sum is below the computed one plus the voter's weight times its runs in
/// those units; a floor that this bound does not decide is decided with exact integers.
fn expected_shares(
    replay: &mut Replay<'_>,
    snapshots: &[SnapshotAt],
    owed: u128,
) -> Result<(BTreeMap<[u8; 32], u128>, u128), Overflow> {
    let rounds = u128::try_from(snapshots.len()).map_err(|_| Overflow)?;
    let (start_next, start_state) = (replay.next, replay.state.clone());
    let mut prefix: Vec<Fixed> = vec![Fixed::default()];
    let mut held: BTreeMap<[u8; 32], (u128, usize)> = BTreeMap::new();
    let mut sums: BTreeMap<[u8; 32], Sum> = BTreeMap::new();
    let mut weight_sum: u128 = 0;
    let mut changed = BTreeSet::new();
    let mut at = 0_usize;
    while let Some(first) = snapshots.get(at) {
        changed.clear();
        replay.advance_to(first.height, &mut changed)?;
        let run = prefix.len().saturating_sub(1);
        if at == 0 {
            changed.extend(replay.state.current.keys().copied());
        }
        for voter in &changed {
            if let Some(stretched) = held.remove(voter) {
                stretch(&mut sums, *voter, stretched, &prefix, run)?;
            }
            if let Some(weight) = replay.state.current.get(voter) {
                held.insert(*voter, (*weight, run));
            }
        }
        let mut length = 1_usize;
        while let Some(next) = snapshots.get(at.saturating_add(length)) {
            if !replay.still_at(next.height) {
                break;
            }
            replay.state.applied = replay.state.applied.max(next.height);
            length = length.saturating_add(1);
        }
        count(1);
        let times = u128::try_from(length).map_err(|_| Overflow)?;
        let total = replay.state.total;
        let added = total.checked_mul(times).ok_or(Overflow)?;
        weight_sum = weight_sum.checked_add(added).ok_or(Overflow)?;
        let last = prefix.last().copied().unwrap_or_default();
        prefix.push(if total == 0 || owed == 0 {
            last
        } else {
            last.add(&Fixed::quotient(owed, times, total)?)?
        });
        at = at.saturating_add(length);
    }
    let runs = prefix.len().saturating_sub(1);
    for (voter, stretched) in held {
        stretch(&mut sums, voter, stretched, &prefix, runs)?;
    }
    let mut expected = BTreeMap::new();
    let mut undecided: BTreeSet<[u8; 32]> = BTreeSet::new();
    for (voter, (sum, bound)) in &sums {
        match sum.floor_within(*bound)? {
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
        // The sums the bound leaves open are decided with exact integers, snapshot by snapshot.
        let mut again = Replay {
            rows: replay.rows,
            next: start_next,
            state: start_state,
        };
        let mut whole: BTreeMap<[u8; 32], u128> = BTreeMap::new();
        let mut rests: BTreeMap<[u8; 32], Vec<(u128, u128)>> = BTreeMap::new();
        for snapshot in snapshots {
            again.advance_to(snapshot.height, &mut changed)?;
            count(1);
            let total = again.state.total;
            if total == 0 {
                continue;
            }
            for voter in &undecided {
                let weight = again.state.current.get(voter).copied().unwrap_or(0);
                if weight == 0 {
                    continue;
                }
                let (quotient, rest) = mul_div_rem(owed, weight, total)?;
                let held = whole.entry(*voter).or_default();
                *held = held.checked_add(quotient).ok_or(Overflow)?;
                rests.entry(*voter).or_default().push((rest, total));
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

/// A payment and what was left of it after the intervals that could take it took their part.
type Left = (Payment, u128);

/// The measurement of one validator at an as-of time, kept so that a later block measures only
/// what is new: the intervals with their figures, the weights after the last snapshot measured,
/// and for each payout address its payments since the end of the last interval with what was left
/// of each. What is over never changes: an interval appears only once it has ended, its expected
/// shares depend only on its blocks, rounds and weights, and a payment is offered to the intervals
/// oldest first, so a newer interval takes only what the older ones left.
#[derive(Debug, Clone, Default)]
pub struct Settled {
    as_of: i64,
    measured: Vec<Arc<Measured>>,
    weights: Arc<Weights>,
    tails: Arc<BTreeMap<[u8; 32], Vec<Left>>>,
}

impl Settled {
    /// The intervals, oldest first.
    pub fn measured(&self) -> &[Arc<Measured>] {
        &self.measured
    }

    /// Where the next interval may start: the end of the last one, 0 when there is none.
    pub fn cursor(&self) -> i64 {
        self.measured.last().map_or(0, |item| item.interval.end)
    }

    /// The height up to which the changes of the weights are in.
    pub fn weights_applied(&self) -> u32 {
        self.weights.applied
    }

    /// The payout addresses of the intervals.
    pub fn payers(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.tails.keys().copied()
    }

    /// Whether `payer` is the payout address of one of the intervals.
    pub fn pays_from(&self, payer: &[u8; 32]) -> bool {
        self.tails.contains_key(payer)
    }

    /// The voter lines held, for the bound of a memory of measurements.
    pub fn lines(&self) -> usize {
        let lines = self.measured.iter().map(|item| {
            let held = item.expected.len().saturating_add(item.credited.len());
            held.saturating_add(1)
        });
        let weights = self.weights.current.len();
        let tails = self.tails.values().map(Vec::len);
        lines.chain(tails).fold(weights, usize::saturating_add)
    }
}

/// What a step of a measurement reads, all of it after the earlier measurement.
pub struct Step<'a> {
    /// The as-of time.
    pub as_of: i64,
    /// The intervals from the earlier measurement's cursor on, oldest first.
    pub intervals: &'a [Interval],
    /// The validator's blocks as (time, forger payout), oldest first: those in `intervals` at
    /// least.
    pub blocks: &'a [(i64, u128)],
    /// The round snapshots, oldest first: those in `intervals` at least.
    pub snapshots: &'a [SnapshotAt],
    /// The changes of the weights above the earlier measurement's [`Settled::weights_applied`].
    pub weights: &'a WeightLog,
    /// The payments in the blocks after the earlier measurement's, in order, for each payout
    /// address of an interval.
    pub fresh: &'a BTreeMap<[u8; 32], Vec<Payment>>,
    /// For a payout address the earlier measurement does not pay from: its payments up to the
    /// earlier measurement's block, in order, from the start of its first interval.
    pub earlier: &'a BTreeMap<[u8; 32], Vec<Payment>>,
}

/// Offer a payment to the intervals `targets` (oldest first): each one whose window holds it
/// counts it in its paid total and takes up to the voter's expected share; what is left goes on.
fn offer(
    measured: &mut [Arc<Measured>],
    targets: &[usize],
    payment: &Payment,
    mut left: u128,
) -> Result<u128, Overflow> {
    count(1);
    for &at in targets {
        let Some(item) = measured.get_mut(at) else {
            continue;
        };
        let interval = item.interval;
        if payment.time < interval.start {
            break;
        }
        if payment.time >= interval.window_end() {
            continue;
        }
        let item = Arc::make_mut(item);
        item.paid_total = item
            .paid_total
            .checked_add(payment.amount)
            .ok_or(Overflow)?;
        if left == 0 {
            continue;
        }
        let wanted = item.expected.get(&payment.to).copied().unwrap_or(0);
        let held = item.credited.get(&payment.to).copied().unwrap_or(0);
        let got = left.min(wanted.saturating_sub(held));
        if got > 0 {
            let credit = held.checked_add(got).ok_or(Overflow)?;
            item.credited.insert(payment.to, credit);
            left = left.saturating_sub(got);
        }
    }
    Ok(left)
}

/// The measurement at `step.as_of`, from the one `before` it (the default one for the first) and
/// what came after it. A payment is credited once: to the oldest interval of its payout address
/// whose window holds its time, up to the voter's expected share there, and what is left to the
/// next.
pub fn advance(before: &Settled, step: &Step<'_>) -> Result<Settled, Overflow> {
    let mut measured = before.measured.clone();
    let first_new = measured.len();
    // the earlier intervals whose window was not over: an interval is at most 7 days long
    let mut open: Vec<usize> = (0..first_new)
        .rev()
        .take_while(|&at| {
            measured
                .get(at)
                .is_some_and(|item| item.interval.end.saturating_add(MAX_LENGTH) > before.as_of)
        })
        .filter(|&at| {
            measured
                .get(at)
                .is_some_and(|item| !item.interval.closed(before.as_of))
        })
        .collect();
    open.reverse();
    let mut weights = Arc::clone(&before.weights);
    if !step.intervals.is_empty() {
        let mut replay = Replay {
            rows: &step.weights.rows,
            next: 0,
            state: (*before.weights).clone(),
        };
        for interval in step.intervals {
            let pool = pool_in(step.blocks, interval.start, interval.end)?;
            let share = u128::from(interval.terms.share_basis_points);
            let (owed, _) = mul_div_rem(pool, share, 10_000)?;
            let inside = snapshots_in(step.snapshots, interval.start, interval.end);
            let (expected, weight_sum) = if inside.is_empty() {
                (BTreeMap::new(), 0)
            } else {
                expected_shares(&mut replay, inside, owed)?
            };
            open.push(measured.len());
            measured.push(Arc::new(Measured {
                interval: *interval,
                closed: interval.closed(step.as_of),
                pool,
                owed,
                snapshots: u64::try_from(inside.len()).map_err(|_| Overflow)?,
                weight_sum,
                expected,
                credited: BTreeMap::new(),
                paid_total: 0,
            }));
        }
        weights = Arc::new(replay.state);
    }
    let cursor = measured.last().map_or(0, |item| item.interval.end);
    let payers: BTreeSet<[u8; 32]> = (before.tails.keys().copied())
        .chain(step.intervals.iter().map(|interval| interval.terms.payout))
        .collect();
    let mut tails = BTreeMap::new();
    for payer in payers {
        let of_payer = |list: &[usize]| -> Vec<usize> {
            (list.iter().copied())
                .filter(|&at| {
                    (measured.get(at)).is_some_and(|item| item.interval.terms.payout == payer)
                })
                .collect()
        };
        let new: Vec<usize> = of_payer(&open)
            .into_iter()
            .filter(|&at| at >= first_new)
            .collect();
        let targets = of_payer(&open);
        let earlier: Vec<Left> = match before.tails.get(&payer) {
            Some(list) => list.clone(),
            None => (step.earlier.get(&payer).into_iter().flatten())
                .map(|payment| (*payment, payment.amount))
                .collect(),
        };
        let mut kept = Vec::new();
        // the payments up to the earlier block: the earlier intervals took their part then
        for (payment, left) in earlier {
            let left = if new.is_empty() {
                left
            } else {
                offer(&mut measured, &new, &payment, left)?
            };
            if payment.time >= cursor {
                kept.push((payment, left));
            }
        }
        for payment in step.fresh.get(&payer).into_iter().flatten() {
            let left = offer(&mut measured, &targets, payment, payment.amount)?;
            if payment.time >= cursor {
                kept.push((*payment, left));
            }
        }
        tails.insert(payer, kept);
    }
    for at in open {
        if let Some(item) = measured.get_mut(at) {
            let closed = item.interval.closed(step.as_of);
            if item.closed != closed {
                Arc::make_mut(item).closed = closed;
            }
        }
    }
    Ok(Settled {
        as_of: step.as_of,
        measured,
        weights,
        tails: Arc::new(tails),
    })
}

/// The figures of the `intervals`, oldest first, measured at once. Every interval is measured,
/// whatever the window a reader wants: a payment is credited to the oldest interval of its payout
/// address whose window holds it, so the credit of an interval depends on every older interval of
/// that address.
pub fn measure(facts: &Facts<'_>, intervals: &[Interval]) -> Result<Vec<Measured>, Overflow> {
    let step = Step {
        as_of: facts.as_of,
        intervals,
        blocks: facts.blocks,
        snapshots: facts.snapshots,
        weights: facts.weights,
        fresh: facts.payments,
        earlier: &BTreeMap::new(),
    };
    let settled = advance(&Settled::default(), &step)?;
    Ok(settled
        .measured
        .into_iter()
        .map(Arc::unwrap_or_clone)
        .collect())
}

/// The intervals that ended at or after `as_of − days × 86,400` (all of them without a window).
pub fn in_window<M: Borrow<Measured>>(
    measured: &[M],
    as_of: i64,
    days: Option<u32>,
) -> Vec<&Measured> {
    let from =
        days.map(|days| as_of.saturating_sub(i64::from(days).saturating_mul(crate::terms::DAY)));
    // the intervals are in the order of their ends
    let first = from.map_or(0, |from| {
        measured.partition_point(|item| item.borrow().interval.end < from)
    });
    (measured.get(first..).unwrap_or(&[]).iter())
        .map(Borrow::borrow)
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
pub fn closed_in_window<M: Borrow<Measured>>(
    measured: &[M],
    as_of: i64,
    days: u32,
) -> Vec<&Measured> {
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

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    const HOUR: i64 = 3_600;

    /// A made-up history: a block an hour (height `h` at `h` hours), a snapshot every third
    /// block, voters whose weights change now and then, terms that change, and payments.
    struct History {
        declarations: Vec<Declaration>,
        blocks: Vec<(i64, u128)>,
        snapshots: Vec<SnapshotAt>,
        rows: Vec<(u32, [u8; 32], u128)>,
        payments: Vec<(u32, [u8; 32], Payment)>,
    }

    fn history(seed: u64, hours: u32) -> History {
        let mut rng = Rng(seed);
        let mut declarations = Vec::new();
        let mut rows = Vec::new();
        let mut payments = Vec::new();
        let mut blocks = Vec::new();
        let mut snapshots = Vec::new();
        for height in 1..=hours {
            let time = i64::from(height) * HOUR;
            if height == 2 || rng.below(400) == 0 {
                let days = if rng.below(3) == 0 { 7 } else { 1 };
                declarations.push(Declaration {
                    height,
                    position: 0,
                    time,
                    share_basis_points: u16::try_from(1 + rng.below(10_000)).unwrap(),
                    interval_days: days,
                    payout: who(200 + u8::try_from(rng.below(2)).unwrap()),
                });
            }
            if rng.below(4) != 0 {
                blocks.push((time, u128::from(rng.below(1 << 40)) * 1_000_003));
            }
            if height % 3 == 0 {
                snapshots.push(SnapshotAt { height, time });
                if height < 6 || rng.below(4) == 0 {
                    for voter in 1..=6_u8 {
                        if rng.below(3) == 0 {
                            let weight = match rng.below(5) {
                                0 => 0,
                                1 => 7,
                                _ => u128::from(rng.next()) * u128::from(rng.below(1 << 20)),
                            };
                            rows.push((height, who(voter), weight));
                        }
                    }
                }
            }
            if rng.below(6) == 0 {
                let payer = who(200 + u8::try_from(rng.below(2)).unwrap());
                let to = who(1 + u8::try_from(rng.below(6)).unwrap());
                let amount = u128::from(rng.below(1 << 50)) * 10_007;
                payments.push((height, payer, Payment { time, to, amount }));
            }
        }
        History {
            declarations,
            blocks,
            snapshots,
            rows,
            payments,
        }
    }

    impl History {
        fn payments_in(
            &self,
            above: u32,
            to: u32,
            from: impl Fn(&[u8; 32]) -> Option<i64>,
        ) -> BTreeMap<[u8; 32], Vec<Payment>> {
            let mut out: BTreeMap<[u8; 32], Vec<Payment>> = BTreeMap::new();
            for (height, payer, payment) in &self.payments {
                let after = from(payer).is_some_and(|from| payment.time >= from);
                if *height > above && *height <= to && after {
                    out.entry(*payer).or_default().push(*payment);
                }
            }
            out
        }

        /// The measurement at the block `height` from nothing.
        fn at_once(&self, height: u32) -> Vec<Measured> {
            let as_of = i64::from(height) * HOUR;
            let declared: Vec<Declaration> = (self.declarations.iter())
                .filter(|item| item.height <= height)
                .copied()
                .collect();
            let intervals = crate::terms::intervals(&declared, as_of);
            let rows = self.rows.iter().filter(|row| row.0 <= height).copied();
            let log = WeightLog::new(rows.collect());
            let snapshots: Vec<SnapshotAt> = (self.snapshots.iter())
                .filter(|item| item.height <= height)
                .copied()
                .collect();
            let payments = self.payments_in(0, height, |_| Some(0));
            let facts = Facts {
                as_of,
                blocks: &self.blocks,
                snapshots: &snapshots,
                weights: &log,
                payments: &payments,
            };
            measure(&facts, &intervals).unwrap()
        }

        /// The measurement at `height` from the one at `after`, as the routes take it.
        fn step(&self, before: &Settled, after: u32, height: u32) -> Settled {
            let as_of = i64::from(height) * HOUR;
            let declared: Vec<Declaration> = (self.declarations.iter())
                .filter(|item| item.height <= height)
                .copied()
                .collect();
            let intervals = crate::terms::intervals_from(&declared, before.cursor(), as_of);
            let applied = before.weights_applied();
            let rows = (self.rows.iter()).filter(|row| row.0 > applied && row.0 <= height);
            let log = WeightLog::new(rows.copied().collect());
            let fresh = self.payments_in(after, height, |_| Some(0));
            let first_new = |payer: &[u8; 32]| {
                (intervals.iter())
                    .find(|item| item.terms.payout == *payer && !before.pays_from(payer))
                    .map(|item| item.start)
            };
            let earlier = self.payments_in(0, after, first_new);
            let step = Step {
                as_of,
                intervals: &intervals,
                blocks: &self.blocks,
                snapshots: &self.snapshots,
                weights: &log,
                fresh: &fresh,
                earlier: &earlier,
            };
            advance(before, &step).unwrap()
        }
    }

    /// `⌊ ⌊ Σ_s owed × w / W ⌋ / R ⌋` of each voter, snapshot by snapshot with exact integers.
    fn by_definition(
        rows: &[(u32, [u8; 32], u128)],
        inside: &[SnapshotAt],
        owed: u128,
    ) -> BTreeMap<[u8; 32], u128> {
        let log = WeightLog::new(rows.to_vec());
        let mut current: BTreeMap<[u8; 32], u128> = BTreeMap::new();
        let mut next = 0;
        let mut whole: BTreeMap<[u8; 32], u128> = BTreeMap::new();
        let mut rests: BTreeMap<[u8; 32], Vec<(u128, u128)>> = BTreeMap::new();
        for snapshot in inside {
            while let Some(&(at, voter, weight)) = log.rows.get(next) {
                if at > snapshot.height {
                    break;
                }
                next += 1;
                if weight == 0 {
                    current.remove(&voter);
                } else {
                    current.insert(voter, weight);
                }
            }
            let total: u128 = current.values().sum();
            for (voter, weight) in &current {
                let (quotient, rest) = mul_div_rem(owed, *weight, total).unwrap();
                *whole.entry(*voter).or_default() += quotient;
                rests.entry(*voter).or_default().push((rest, total));
            }
        }
        let rounds = inside.len() as u128;
        (whole.into_iter())
            .map(|(voter, sum)| (voter, (sum + exact_floor(&rests[&voter]).unwrap()) / rounds))
            .filter(|(_, value)| *value > 0)
            .collect()
    }

    #[test]
    fn the_expected_shares_by_runs_are_those_of_every_snapshot_one_by_one() {
        for seed in 1..40 {
            let made = history(seed, 24 * 30);
            for item in made.at_once(24 * 30) {
                let inside = snapshots_in(&made.snapshots, item.interval.start, item.interval.end);
                let want = by_definition(&made.rows, inside, item.owed);
                assert_eq!(
                    item.expected, want,
                    "seed {seed}, interval {:?}",
                    item.interval
                );
            }
        }
    }

    #[test]
    fn a_measurement_carried_from_block_to_block_is_the_one_made_at_once() {
        for seed in 1..12 {
            let made = history(seed, 24 * 40);
            let mut before = Settled::default();
            let mut after = 0;
            let mut height = 1;
            while height <= 24 * 40 {
                let settled = made.step(&before, after, height);
                let carried: Vec<Measured> = (settled.measured().iter())
                    .map(|item| Measured::clone(item))
                    .collect();
                assert_eq!(
                    carried,
                    made.at_once(height),
                    "seed {seed}, height {height}"
                );
                (before, after) = (settled, height);
                height += 1 + u32::try_from(Rng(seed ^ u64::from(height)).below(30)).unwrap();
            }
        }
    }

    #[test]
    fn a_whole_share_is_decided_with_exact_integers() {
        // one voter holds all the weight: Σ owed × w / W is owed × R exactly, and the fixed-point
        // sum of the rounded terms lies just below it
        let v = who(1);
        let rows = vec![(1, v, 3), (2, v, 7), (3, v, 11)];
        let snapshots: Vec<SnapshotAt> = (1..=3)
            .map(|h| SnapshotAt {
                height: h,
                time: i64::from(h) * 10,
            })
            .collect();
        let log = WeightLog::new(rows);
        let mut replay = Replay {
            rows: &log.rows,
            next: 0,
            state: Weights::default(),
        };
        let (expected, weight_sum) = expected_shares(&mut replay, &snapshots, 1_000).unwrap();
        assert_eq!(expected.get(&v), Some(&1_000));
        assert_eq!(weight_sum, 21);
    }
}
