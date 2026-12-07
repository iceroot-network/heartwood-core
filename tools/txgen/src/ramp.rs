//! The ramp (`txgen ramp`): valid, signed transactions offered at a rate that rises by steps until
//! something stops it, and the one reason it stopped.
//!
//! A step offers a fixed number of transactions a block for a fixed number of blocks. After every
//! step the ramp has printed the figures that decide a benchmark claim: what it offered, what the
//! node admitted, what the chain included, the pool, the refusals by code, the answers that said 429,
//! the latency of a submission and the drift of the block times. The ramp stops for exactly one of the
//! reasons of [`StopReason`] (the plan's list, section 3.5, plus [`StopReason::StepsDone`] for a ramp
//! that finished every step it was asked for); the reason is always printed on a line of its own,
//! `ramp-stop`. Then the load is off, and for up to `recover_blocks` blocks the ramp checks that every
//! process is alive, that the nodes agree, that the pool drains and that the heights advance
//! (`ramp-recovery`).
//!
//! The ramp reads the node through the API only (`/network/status`, `/network/configuration`,
//! `/block`, `/mempool`, `/transaction/submit`; no new field, no route of its own) and reads the
//! machine through [`Env`]: the processes the run recorded (a file of `name<TAB>pid[<TAB>store]`, as
//! the memory sampler reads), their resident memory, the store's bytes, the free disk and a stop file.
//! It kills nothing. The transactions come from a [`Source`], so that the logic is tested against a
//! node and a source that are made here.
//!
//! What it counts as the ceiling is the chain's own limit read from `/network/configuration`
//! (`block.maxTransactions`, `block.maxPayload`): the blocks are full while the pool grows. On a stock
//! devnet that is 150 transactions every 8 s, 18.75 a second, long before any process fails; a devnet
//! whose entry settings raise the limits (devnet only) is how the node's own failure is found.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use heartwood_primitives::hex;
use serde_json::{Value, json};

use crate::api::{Api, Http, Reply, SUBMIT_LIMIT, network_identifier, number, read_submitted};
use crate::sampler::{dir_bytes, read_targets, tree_rss};
use crate::{Error, Result};

/// A step whose admitted share of what was offered is at least this many percent counts as sustained.
pub const SUSTAINED_PERCENT: f64 = 95.0;

/// The plan's list of the reasons a ramp stops (section 3.5), in the order the checks are made.
pub const PLAN_REASONS: [&str; 11] = [
    "manual",
    "wall-cap",
    "node-exited",
    "rss-cap",
    "disk-cap",
    "diverged",
    "chain-stalled",
    "submit-error",
    "rate-limited",
    "pool-full",
    "chain-ceiling",
];

/// Why a ramp stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// The stop file appeared.
    Manual,
    /// The wall-clock cap ran out.
    WallCap,
    /// A recorded process is not running (or no process answers and the API is gone).
    NodeExited,
    /// A recorded process holds more resident memory than the cap.
    RssCap,
    /// The stores hold more than the cap, or the disk is under its floor.
    DiskCap,
    /// Two nodes show different blocks at the same height.
    Diverged,
    /// No new block in the slots the ramp waits.
    ChainStalled,
    /// Submissions fail, or the node refuses valid transactions above the share allowed.
    SubmitError,
    /// The edge answered 429 more often than allowed in a step.
    RateLimited,
    /// The pool does not admit valid transactions (`pool_full`, `sender_pool_limit`).
    PoolFull,
    /// The blocks are full while the pool grows: the chain's own limit.
    ChainCeiling,
    /// Not a failure: every step asked for was offered and nothing stopped the ramp. This is the one
    /// reason that is not on the plan's list.
    StepsDone,
}

impl StopReason {
    /// The name the ramp prints.
    pub fn name(self) -> &'static str {
        match self {
            StopReason::Manual => "manual",
            StopReason::WallCap => "wall-cap",
            StopReason::NodeExited => "node-exited",
            StopReason::RssCap => "rss-cap",
            StopReason::DiskCap => "disk-cap",
            StopReason::Diverged => "diverged",
            StopReason::ChainStalled => "chain-stalled",
            StopReason::SubmitError => "submit-error",
            StopReason::RateLimited => "rate-limited",
            StopReason::PoolFull => "pool-full",
            StopReason::ChainCeiling => "chain-ceiling",
            StopReason::StepsDone => "steps-done",
        }
    }
}

/// How the rate rises from one step to the next.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Growth {
    /// By this many transactions a second.
    Add(f64),
    /// By this factor.
    Mul(f64),
}

/// What the ramp is asked to do.
#[derive(Debug, Clone)]
pub struct Config {
    /// The rate of the first step, transactions a second.
    pub start_rate: f64,
    /// How the rate rises.
    pub growth: Growth,
    /// The blocks a step lasts.
    pub step_blocks: u32,
    /// The most steps.
    pub steps: u32,
    /// The highest rate offered; a step above it is not made.
    pub max_rate: f64,
    /// The seconds a slot lasts.
    pub block_time: u64,
    /// The slots without a new block after which the chain counts as stalled.
    pub stall_slots: u32,
    /// The blocks in a row that are full, with the pool growing, that make the ceiling.
    pub pinned_blocks: usize,
    /// The 429 answers a step may have.
    pub max_limited_per_step: u32,
    /// The percentage of a step's offer the node may refuse with a code (valid traffic is not refused).
    pub max_refused_percent: f64,
    /// The consecutive failed calls after which the node counts as gone or failing.
    pub max_failed_calls: u32,
    /// The wall-clock cap.
    pub wall_cap: Duration,
    /// The resident memory of one process above which the ramp stops.
    pub rss_cap: Option<u64>,
    /// The bytes of every store together above which the ramp stops.
    pub disk_cap: Option<u64>,
    /// The free bytes of the disk below which the ramp stops.
    pub disk_floor: Option<u64>,
    /// The blocks the recovery check waits.
    pub recover_blocks: u32,
    /// The wait between two reads of the tip.
    pub poll: Duration,
    /// When the ceiling rule fires, print `ramp-ceiling` once and keep posting through the remaining
    /// steps; `pool_full` and `sender_pool_limit` refusals are then counted, not a stop, and not part
    /// of the refused percent.
    pub hold_at_ceiling: bool,
}

/// What the ramp does when the ceiling rule fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeilingAction {
    /// Stop with `chain-ceiling` (the ramp's own rule, without `--hold-at-ceiling`).
    Stop,
    /// Print the `ramp-ceiling` line, the first time, and keep posting.
    Log,
    /// The line was printed: keep posting.
    Continue,
}

/// The decision when the ceiling rule has fired: `hold` is `--hold-at-ceiling`, `logged` whether the
/// `ramp-ceiling` line was printed already.
pub fn ceiling_action(hold: bool, logged: bool) -> CeilingAction {
    match (hold, logged) {
        (false, _) => CeilingAction::Stop,
        (true, false) => CeilingAction::Log,
        (true, true) => CeilingAction::Continue,
    }
}

/// The refusal kinds a pool at its bound answers with: the expected clean refusal of an overload.
pub const CLEAN_REFUSALS: [&str; 2] = ["pool_full", "sender_pool_limit"];

/// The refusals of a step that count toward `--max-refused-percent`: all of them, or, when holding at
/// the ceiling, all but the clean ones.
pub fn counted_refusals(refused: &BTreeMap<String, u64>, hold: bool) -> u64 {
    refused
        .iter()
        .filter(|(kind, _)| !(hold && CLEAN_REFUSALS.contains(&kind.as_str())))
        .map(|(_, n)| *n)
        .sum()
}

/// Whether a step's counted refusals are above `max_percent` of what it offered.
pub fn over_refused(
    refused: &BTreeMap<String, u64>,
    offered: u64,
    max_percent: f64,
    hold: bool,
) -> bool {
    offered > 0 && counted_refusals(refused, hold) as f64 * 100.0 / offered as f64 > max_percent
}

impl Config {
    /// The rate of every step, in order: the plan of the ramp.
    pub fn schedule(&self) -> Vec<f64> {
        let mut out = Vec::new();
        let mut rate = self.start_rate;
        while out.len() < self.steps as usize && rate <= self.max_rate + 1e-9 && rate > 0.0 {
            out.push(rate);
            rate = match self.growth {
                Growth::Add(by) => rate + by,
                Growth::Mul(by) => rate * by,
            };
            if out.last().is_some_and(|last| rate <= *last) {
                break;
            }
        }
        out
    }

    /// The most transactions the ramp can offer: the whole schedule, step after step, and no more
    /// than the schedule's highest rate over the wall cap (a step length that no run reaches, as
    /// the stage's load sets so its stop file ends it, is not an offer the run can make).
    pub fn offered_total(&self) -> u64 {
        let schedule = self.schedule();
        let whole: f64 = schedule
            .iter()
            .map(|rate| rate * self.block_time as f64 * f64::from(self.step_blocks))
            .sum();
        let top = schedule.iter().copied().fold(0.0_f64, f64::max);
        let in_the_cap = top * self.wall_cap.as_secs_f64();
        whole.min(in_the_cap).ceil() as u64
    }

    /// The transactions a step offers a block, as a figure that may have a fraction (carried).
    pub fn per_block(&self, rate: f64) -> f64 {
        rate * self.block_time as f64
    }
}

/// What the ramp asks of the machine and the clock.
pub trait Env {
    /// The time since the ramp started.
    fn elapsed(&self) -> Duration;
    /// The wall clock, seconds since 1970 (to join the figures with a sampler's file).
    fn unix(&self) -> u64;
    /// Wait.
    fn sleep(&self, time: Duration);
    /// Whether the stop file is there.
    fn stop_requested(&self) -> bool;
    /// The names of the recorded processes that are not running.
    fn dead(&self) -> Vec<String>;
    /// The resident memory of each recorded process that is running.
    fn rss(&self) -> Vec<(String, u64)>;
    /// The bytes the recorded stores hold.
    fn store_bytes(&self) -> u64;
    /// The free bytes of the disk the stores are on, if it can be read.
    fn disk_free(&self) -> Option<u64>;
}

/// A signed transaction and the stable number of the account that sends it.
#[derive(Debug, Clone)]
pub struct Made {
    /// The sending account's number: the same account always has the same number, in every batch
    /// of the ramp. With several relays the number decides the relay (modulo the relay count).
    pub sender: usize,
    /// The signed transaction.
    pub bytes: Vec<u8>,
}

/// The relay a sender's transactions go to, of `relays` relays (the first node is relay 0, the others
/// follow in the order of the spread list): the sender's number modulo the relay count. The ramp posts
/// by it and the sources read a sender's account by it, so that the nonce a transaction takes is
/// the pool count of the relay that transaction goes to.
pub fn relay_of(sender: usize, relays: usize) -> usize {
    sender % relays.max(1)
}

/// Where the transactions come from.
pub trait Source {
    /// `count` signed transactions for the block after `tip`. An error that comes from a 429
    /// answer reads "answered 429".
    fn batch(&mut self, tip: u32, count: usize) -> Result<Vec<Made>>;
}

/// What the ramp measured in one step.
#[derive(Debug, Clone, Default)]
pub struct Step {
    /// The step's number, from 1.
    pub index: u32,
    /// The rate asked for, transactions a second.
    pub rate: f64,
    /// The blocks offered to.
    pub blocks: u32,
    /// The transactions built and offered.
    pub offered: u64,
    /// The transactions the node admitted to the pool.
    pub accepted: u64,
    /// The bytes of the transactions offered.
    pub offered_bytes: u64,
    /// The bytes of the transactions admitted.
    pub accepted_bytes: u64,
    /// The answers that were 429 (a submission or a read).
    pub limited: u64,
    /// The transactions that were not admitted because of a 429 (answered with one, or not sent after it); they count as offered.
    pub unsent: u64,
    /// Valid transactions not admitted: `pool_full`.
    pub pool_full: u64,
    /// Valid transactions not admitted: `sender_pool_limit`.
    pub sender_limit: u64,
    /// The refusals by code.
    pub refused: BTreeMap<String, u64>,
    /// The milliseconds each submission took.
    pub submit_ms: Vec<u64>,
    /// The transactions each block of the step included.
    pub included: Vec<u64>,
    /// The payload bytes each block of the step included.
    pub included_bytes: Vec<u64>,
    /// The drift of each block time from the slot, in milliseconds.
    pub drift_ms: Vec<i64>,
    /// The pool's depth when the step ended.
    pub pool_end: u64,
    /// The largest depth the pool had in the step.
    pub pool_max: u64,
    /// The wall clock at the step's start and end.
    pub start_unix: u64,
    /// See `start_unix`.
    pub end_unix: u64,
    /// The seconds the step took.
    pub seconds: f64,
    /// Whether the step ran its blocks to the end.
    pub complete: bool,
}

fn percentile(values: &[u64], p: f64) -> u64 {
    if values.is_empty() {
        return 0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted
        .get(rank.saturating_sub(1).min(sorted.len() - 1))
        .copied()
        .unwrap_or(0)
}

impl Step {
    /// The share of the offer the node admitted, in percent (100 for a step that offered nothing).
    pub fn accepted_percent(&self) -> f64 {
        if self.offered == 0 {
            100.0
        } else {
            self.accepted as f64 * 100.0 / self.offered as f64
        }
    }

    /// Whether the step is one the node sustained: it ran to the end and admitted enough of the offer.
    pub fn sustained(&self) -> bool {
        self.complete && self.accepted_percent() >= SUSTAINED_PERCENT
    }

    fn per_second(&self, count: u64) -> f64 {
        if self.seconds <= 0.0 {
            0.0
        } else {
            count as f64 / self.seconds
        }
    }

    fn mean(values: &[u64]) -> f64 {
        if values.is_empty() {
            0.0
        } else {
            values.iter().sum::<u64>() as f64 / values.len() as f64
        }
    }

    fn json(&self) -> Value {
        json!({
            "step": self.index, "rate_tps": self.rate, "blocks": self.blocks, "complete": self.complete,
            "offered": self.offered, "accepted": self.accepted, "accepted_percent": self.accepted_percent(),
            "offered_tps": self.per_second(self.offered), "accepted_tps": self.per_second(self.accepted),
            "included_tps": self.per_second(self.included.iter().sum()),
            "included_per_block": Step::mean(&self.included),
            "offered_bytes_per_s": self.per_second(self.offered_bytes),
            "accepted_bytes_per_s": self.per_second(self.accepted_bytes),
            "included_bytes_per_s": self.per_second(self.included_bytes.iter().sum()),
            "limited": self.limited, "unsent": self.unsent, "pool_full": self.pool_full,
            "sender_pool_limit": self.sender_limit, "refused": self.refused,
            "submit_ms_p50": percentile(&self.submit_ms, 50.0), "submit_ms_p99": percentile(&self.submit_ms, 99.0),
            "pool_end": self.pool_end, "pool_max": self.pool_max,
            "drift_ms_max": self.drift_ms.iter().map(|d| d.abs()).max().unwrap_or(0),
            "start_unix": self.start_unix, "end_unix": self.end_unix, "seconds": self.seconds,
        })
    }

    fn line(&self) -> String {
        let refused: Vec<String> = self
            .refused
            .iter()
            .map(|(c, n)| format!("{c} {n}"))
            .collect();
        format!(
            "ramp-step\tstep {}\trate {:.2} tx/s\toffered {:.2} tx/s\taccepted {:.2} tx/s ({:.1}%)\tincluded {:.2} tx/s ({:.1} a block)\tpool-end {}\tpool-max {}\tlimited {}\trefused {}\texcess pool_full {} sender_pool_limit {}\tsubmit-ms p50 {} p99 {}\toffered {:.0} B/s\tincluded {:.0} B/s\tdrift-ms-max {}\t{}",
            self.index,
            self.rate,
            self.per_second(self.offered),
            self.per_second(self.accepted),
            self.accepted_percent(),
            self.per_second(self.included.iter().sum()),
            Step::mean(&self.included),
            self.pool_end,
            self.pool_max,
            self.limited,
            if refused.is_empty() {
                "none".to_owned()
            } else {
                refused.join(", ")
            },
            self.pool_full,
            self.sender_limit,
            percentile(&self.submit_ms, 50.0),
            percentile(&self.submit_ms, 99.0),
            self.per_second(self.offered_bytes),
            self.per_second(self.included_bytes.iter().sum()),
            self.drift_ms.iter().map(|d| d.abs()).max().unwrap_or(0),
            if self.complete { "complete" } else { "partial" },
        )
    }
}

/// What the recovery check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    /// Every recorded process runs and every node answers.
    pub alive: bool,
    /// The nodes agree on the block at a common height; `None` when only one node was given.
    pub consistent: Option<bool>,
    /// The pool is empty.
    pub pool_drained: bool,
    /// The tip rose by at least [`ADVANCE_BLOCKS`] since the load went off.
    pub heights_advance: bool,
    /// The blocks waited.
    pub waited: u32,
    /// The pool's depth at the end.
    pub pool: u64,
}

/// The seconds between two reads of the stores and the free disk.
const DISK_EVERY: Duration = Duration::from_secs(4);

/// Whether an error is the node's answer to a connection that nothing listens on.
fn is_refused(text: &str) -> bool {
    text.to_ascii_lowercase().contains("connection refused")
}

/// The blocks the tip must rise by after the load is off for the heights to count as advancing.
pub const ADVANCE_BLOCKS: u32 = 3;

impl Recovery {
    /// All four hold (the consistency counts as held when it was not checked).
    pub fn recovered(&self) -> bool {
        self.alive && self.consistent.unwrap_or(true) && self.pool_drained && self.heights_advance
    }

    fn yes(flag: bool) -> &'static str {
        if flag { "yes" } else { "NO" }
    }

    fn line(&self) -> String {
        let consistent = match self.consistent {
            Some(flag) => Recovery::yes(flag),
            None => "not checked (one node)",
        };
        format!(
            "ramp-recovery\talive {}\tconsistent {consistent}\tpool-drained {}\theights-advance {}\trecovered {}\tblocks-waited {}\tpool-end {}",
            Recovery::yes(self.alive),
            Recovery::yes(self.pool_drained),
            Recovery::yes(self.heights_advance),
            Recovery::yes(self.recovered()),
            self.waited,
            self.pool
        )
    }
}

/// What one relay of a spread ramp was asked for and answered.
#[derive(Debug, Clone, Default)]
pub struct RelayStat {
    /// The relay's name.
    pub name: String,
    /// The submissions sent to it.
    pub submissions: u64,
    /// The transactions of the senders assigned to it, sent or not.
    pub offered: u64,
    /// The transactions it admitted.
    pub accepted: u64,
    /// The transactions it refused with a code.
    pub refused: u64,
    /// The valid transactions it did not admit (the pool was full).
    pub not_admitted: u64,
    /// The submissions it answered with 429.
    pub limited: u64,
    /// The submissions that got no answer, or an answer other than the ones the ramp reads.
    pub errors: u64,
    /// The last of those errors.
    pub last_error: Option<String>,
    /// The failed submissions in a row.
    streak: u32,
}

impl RelayStat {
    fn line(&self) -> String {
        let mut line = format!(
            "ramp-relay\t{}\tsubmissions {}\toffered {}\taccepted {}\trefused {}\tnot-admitted {}\tlimited {}\terrors {}",
            self.name,
            self.submissions,
            self.offered,
            self.accepted,
            self.refused,
            self.not_admitted,
            self.limited,
            self.errors
        );
        if let Some(error) = &self.last_error {
            line.push_str("\tlast-error ");
            line.push_str(error);
        }
        line
    }

    fn json(&self) -> Value {
        json!({
            "relay": self.name, "submissions": self.submissions, "offered": self.offered,
            "accepted": self.accepted, "refused": self.refused, "not_admitted": self.not_admitted,
            "limited": self.limited, "errors": self.errors, "last_error": self.last_error,
        })
    }
}

/// What a ramp did.
#[derive(Debug, Clone)]
pub struct Outcome {
    /// The reason it stopped.
    pub reason: StopReason,
    /// What the reason rests on.
    pub detail: String,
    /// Every step, the last one possibly partial.
    pub steps: Vec<Step>,
    /// The recovery check.
    pub recovery: Recovery,
    /// The chain's limit on transactions a block, when the node gave it.
    pub ceiling_per_block: Option<u64>,
    /// The chain's limit on the payload of a block, when the node gave it.
    pub max_payload: Option<u64>,
    /// The chain's limit on the size of one transaction, when the node gave it.
    pub max_transaction_bytes: Option<u64>,
    /// For a ceiling: whether the blocks were held at the chain's own limit (`Some(false)`: below it,
    /// the node's own ceiling; `None`: the limit was not readable or the stop was not a ceiling).
    pub ceiling_at_limit: Option<bool>,
    /// The block time in seconds.
    pub block_time: u64,
    /// What each relay was asked for and answered; empty when the load went to one node.
    pub relays: Vec<RelayStat>,
    /// With `--hold-at-ceiling`: the step in which the ceiling rule fired.
    pub ceiling_step: Option<u32>,
    /// Whether the ramp was asked to hold at the ceiling.
    pub hold_at_ceiling: bool,
}

impl Outcome {
    /// The step the node sustained last: the last of the steps, counted from the first, that all ran
    /// to the end with the offer admitted. (A step that was not sustained ends the run of them.)
    pub fn sustained(&self) -> Option<&Step> {
        let mut last = None;
        for step in &self.steps {
            if step.sustained() {
                last = Some(step);
            } else {
                break;
            }
        }
        last
    }

    /// The step in which the ramp stopped.
    pub fn failure_step(&self) -> Option<u32> {
        self.steps.last().map(|s| s.index)
    }

    /// The summary line.
    pub fn summary_line(&self) -> String {
        let sustained = self.sustained();
        let tps = sustained.map_or(0.0, |s| s.per_second(s.accepted));
        let bps = sustained.map_or(0.0, |s| s.per_second(s.accepted_bytes));
        let ceiling = match self.ceiling_per_block {
            Some(n) => format!(
                "{n} a block, {:.2} tx/s",
                n as f64 / self.block_time.max(1) as f64
            ),
            None => "unknown".to_owned(),
        };
        let at_limit = match (self.reason, self.ceiling_at_limit) {
            (StopReason::ChainCeiling, Some(true)) => "\tat-protocol-limit yes",
            (StopReason::ChainCeiling, Some(false)) => "\tat-protocol-limit NO (below the limit)",
            (StopReason::ChainCeiling, None) => "\tat-protocol-limit unknown",
            _ => "",
        };
        let held = self
            .ceiling_step
            .map_or(String::new(), |n| format!("\tceiling-step {n}"));
        format!(
            "ramp-summary\tstop {}\tsustained {tps:.2} tx/s, {bps:.0} B/s (step {})\tfailure-step {}\tchain-ceiling {ceiling}{at_limit}{held}\trecovers {}\tnote: lower bound on shared host, not a dedicated host",
            self.reason.name(),
            sustained.map_or("none".to_owned(), |s| s.index.to_string()),
            self.failure_step()
                .map_or("none".to_owned(), |n| n.to_string()),
            Recovery::yes(self.recovery.recovered()),
        )
    }

    /// The outcome as JSON, for the file the driver reads.
    pub fn json(&self) -> Value {
        let sustained = self.sustained();
        let mut out = json!({
            "stop_reason": self.reason.name(), "detail": self.detail,
            "steps": self.steps.iter().map(Step::json).collect::<Vec<_>>(),
            "sustained_step": sustained.map(|s| s.index),
            "sustained_tps": sustained.map(|s| s.per_second(s.accepted)),
            "sustained_bytes_per_s": sustained.map(|s| s.per_second(s.accepted_bytes)),
            "failure_step": self.failure_step(),
            "ceiling_per_block": self.ceiling_per_block,
            "max_payload": self.max_payload,
            "max_transaction_bytes": self.max_transaction_bytes,
            "ceiling_at_protocol_limit": self.ceiling_at_limit,
            "ceiling_tps": self.ceiling_per_block.map(|n| n as f64 / self.block_time.max(1) as f64),
            "block_time_s": self.block_time,
            "recovery": {
                "alive": self.recovery.alive, "consistent": self.recovery.consistent,
                "pool_drained": self.recovery.pool_drained, "heights_advance": self.recovery.heights_advance,
                "recovered": self.recovery.recovered(), "blocks_waited": self.recovery.waited,
                "pool": self.recovery.pool,
            },
            "note": "lower bound on shared host, not a dedicated host",
        });
        if self.hold_at_ceiling {
            // Only with --hold-at-ceiling: the keys the driver reads for the other ramps stay as they were.
            out["hold_at_ceiling"] = json!(true);
            out["ceiling_step"] = json!(self.ceiling_step);
        }
        if !self.relays.is_empty() {
            out["relays"] = Value::Array(self.relays.iter().map(RelayStat::json).collect());
        }
        out
    }
}

/// The reason of a stop and what it rests on.
type Stop = (StopReason, String);

/// A call that did not give an answer.
enum Fault {
    /// The edge answered 429.
    Limited,
    /// Anything else.
    Down(String),
}

/// What `/block` says of one block.
#[derive(Debug, Clone)]
struct BlockRead {
    hash: String,
    timestamp_ms: u64,
    included: u64,
    payload: u64,
}

/// What the chain's limits are.
#[derive(Debug, Clone, Copy, Default)]
struct Limits {
    max_transactions: Option<u64>,
    max_payload: Option<u64>,
    max_transaction_bytes: Option<u64>,
}

/// The relays a spread ramp posts to, besides `Ramp::api`.
pub struct Spread<'a> {
    /// The names of all the relays, `Ramp::api` first, then `others` in order.
    pub names: Vec<String>,
    /// The other relays.
    pub others: Vec<&'a dyn Api>,
}

/// The ramp.
pub struct Ramp<'a> {
    /// The node whose API takes the load.
    pub api: &'a dyn Api,
    /// The other nodes' APIs, read for the nodes' agreement.
    pub peers: Vec<&'a dyn Api>,
    /// More relays to post to; each sender is assigned one relay for the whole ramp (its number
    /// modulo the relay count, `api` being relay 0); none posts to `api` alone.
    pub spread: Option<Spread<'a>>,
    /// The network's name.
    pub network: &'a str,
    /// The machine and the clock.
    pub env: &'a dyn Env,
    /// The transactions.
    pub source: &'a mut dyn Source,
    /// What to do.
    pub cfg: Config,
    /// Where the lines go.
    pub out: &'a mut dyn FnMut(&str),
}

/// What the loop keeps between two blocks.
struct Run {
    steps: Vec<Step>,
    current: Step,
    in_step_blocks: u32,
    owed: f64,
    step_started: Duration,
    recent: VecDeque<(u64, u64, u64)>,
    last_block: Option<BlockRead>,
    next_height: u32,
    last_new_tip: Duration,
    failed_calls: u32,
    failed_submits: u32,
    diverged: u32,
    limits: Limits,
    schedule: Vec<f64>,
    ceiling_at_limit: Option<bool>,
    disk_checked: Option<Duration>,
    /// Per relay, when the load is spread; empty for one node.
    relays: Vec<RelayStat>,
    /// The step in which the held ceiling was printed.
    ceiling_logged: Option<u32>,
}

impl Ramp<'_> {
    fn emit(&mut self, line: &str) {
        (self.out)(line);
    }

    fn call(
        &self,
        api: &dyn Api,
        route: &str,
        request: &Value,
    ) -> std::result::Result<Value, Fault> {
        let reply = api
            .post(route, &request.to_string())
            .map_err(|e| Fault::Down(e.0))?;
        match reply.status {
            429 => Err(Fault::Limited),
            200 => serde_json::from_str(&reply.body)
                .map_err(|e| Fault::Down(format!("{route}: the answer is not JSON: {e}"))),
            status => Err(Fault::Down(format!(
                "{route} answered {status}: {}",
                reply.body
            ))),
        }
    }

    fn tip_of(&self, api: &dyn Api) -> std::result::Result<(u32, String), Fault> {
        let request = json!({ "network_identifier": network_identifier(self.network) });
        let answer = self.call(api, "/network/status", &request)?;
        let index = number(answer.pointer("/current_block_identifier/index"), "the tip")
            .map_err(|e| Fault::Down(e.0))?;
        let hash = answer
            .pointer("/current_block_identifier/hash")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        Ok((
            u32::try_from(index).map_err(|e| Fault::Down(e.to_string()))?,
            hash,
        ))
    }

    fn block_at(&self, api: &dyn Api, height: u32) -> std::result::Result<BlockRead, Fault> {
        let request = json!({ "network_identifier": network_identifier(self.network),
                              "block_identifier": { "index": height } });
        let answer = self.call(api, "/block", &request)?;
        let down = |e: Error| Fault::Down(e.0);
        let block = answer
            .get("block")
            .ok_or_else(|| Fault::Down("/block's answer has no block".to_owned()))?;
        let meta = block.get("metadata");
        Ok(BlockRead {
            hash: block
                .pointer("/block_identifier/hash")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            timestamp_ms: number(block.get("timestamp"), "the block time").map_err(down)?,
            included: number(
                meta.and_then(|m| m.get("number_of_transactions")),
                "the transaction count",
            )
            .map_err(down)?,
            payload: number(
                meta.and_then(|m| m.get("payload_length")),
                "the payload length",
            )
            .unwrap_or(0),
        })
    }

    fn pool_depth(&self, api: &dyn Api) -> std::result::Result<u64, Fault> {
        let request = json!({ "network_identifier": network_identifier(self.network),
                              "offset": 0, "limit": 1 });
        let answer = self.call(api, "/mempool", &request)?;
        number(answer.get("total_count"), "the pool's count").map_err(|e| Fault::Down(e.0))
    }

    fn read_limits(&self) -> Limits {
        let request = json!({ "network_identifier": network_identifier(self.network) });
        let Ok(answer) = self.call(self.api, "/network/configuration", &request) else {
            return Limits::default();
        };
        let key = |name: &str| {
            answer
                .pointer("/milestone")
                .and_then(|m| m.get(name))
                .and_then(|v| number(Some(v), name).ok())
        };
        Limits {
            max_transactions: key("block.maxTransactions"),
            max_payload: key("block.maxPayload"),
            max_transaction_bytes: key("block.maxTransactionBytes"),
        }
    }

    /// Run the ramp to its stop and through the recovery check.
    pub fn run(&mut self) -> Result<Outcome> {
        let schedule = self.cfg.schedule();
        if schedule.is_empty() {
            return Err(Error(
                "the ramp has no step: check the start rate, the step and the maximum".to_owned(),
            ));
        }
        for (at, rate) in schedule.iter().enumerate() {
            let line = format!(
                "ramp-plan\tstep {}\trate {rate:.2} tx/s\tper-block {:.1}\tblocks {}",
                at + 1,
                self.cfg.per_block(*rate),
                self.cfg.step_blocks
            );
            self.emit(&line);
        }
        let limits = self.read_limits();
        let first = match self.tip_of(self.api) {
            Ok(tip) => tip,
            Err(Fault::Limited) => {
                return Err(Error("the node answered 429 to the first read".to_owned()));
            }
            Err(Fault::Down(why)) => return Err(Error(format!("the node does not answer: {why}"))),
        };
        let line = format!(
            "ramp-config\ttip {}\tblock-time {} s\tceiling {} a block\tmax-payload {}\tmax-transaction-bytes {}\tstep-blocks {}\tpeers {}",
            first.0,
            self.cfg.block_time,
            limits
                .max_transactions
                .map_or("unknown".to_owned(), |n| n.to_string()),
            limits
                .max_payload
                .map_or("unknown".to_owned(), |n| n.to_string()),
            limits
                .max_transaction_bytes
                .map_or("unknown".to_owned(), |n| n.to_string()),
            self.cfg.step_blocks,
            self.peers.len()
        );
        self.emit(&line);
        let now = self.env.elapsed();
        let mut run = Run {
            steps: Vec::new(),
            current: self.new_step(1, schedule[0]),
            in_step_blocks: 0,
            owed: 0.0,
            step_started: now,
            recent: VecDeque::new(),
            last_block: self.block_at(self.api, first.0).ok(),
            next_height: first.0.saturating_add(1),
            last_new_tip: now,
            failed_calls: 0,
            failed_submits: 0,
            diverged: 0,
            limits,
            schedule,
            ceiling_at_limit: None,
            disk_checked: None,
            ceiling_logged: None,
            relays: self.spread.as_ref().map_or_else(Vec::new, |spread| {
                spread
                    .names
                    .iter()
                    .map(|name| RelayStat {
                        name: name.clone(),
                        ..RelayStat::default()
                    })
                    .collect()
            }),
        };
        let stop = loop {
            if let Some(stop) = self.guards(&mut run) {
                break stop;
            }
            match self.tip_of(self.api) {
                Err(fault) => {
                    if let Some(stop) = self.read_failed(&mut run, fault) {
                        break stop;
                    }
                    self.env.sleep(self.cfg.poll);
                }
                Ok((tip, _)) if tip >= run.next_height => {
                    run.failed_calls = 0;
                    run.last_new_tip = self.env.elapsed();
                    // Every block since the last one read is read, so that no block goes uncounted.
                    let from = run.next_height.max(tip.saturating_sub(199));
                    if let Some(stop) = self.on_blocks(&mut run, from, tip) {
                        break stop;
                    }
                }
                Ok(_) => {
                    run.failed_calls = 0;
                    let stalled_for = self.env.elapsed().saturating_sub(run.last_new_tip);
                    let allowed =
                        Duration::from_secs(self.cfg.block_time * u64::from(self.cfg.stall_slots));
                    if stalled_for >= allowed {
                        break (
                            StopReason::ChainStalled,
                            format!(
                                "no new block for {} s (the limit is {} slots of {} s) after block {tip_seen}",
                                stalled_for.as_secs(),
                                self.cfg.stall_slots,
                                self.cfg.block_time,
                                tip_seen = run.next_height.saturating_sub(1)
                            ),
                        );
                    }
                    self.env.sleep(self.cfg.poll);
                }
            }
        };
        self.finish(run, stop)
    }

    fn new_step(&self, index: u32, rate: f64) -> Step {
        Step {
            index,
            rate,
            start_unix: self.env.unix(),
            ..Step::default()
        }
    }

    /// The checks that need no read of the chain: the stop file, the wall clock, the processes, the
    /// memory and the disk.
    fn guards(&self, run: &mut Run) -> Option<Stop> {
        if self.env.stop_requested() {
            return Some((StopReason::Manual, "the stop file is there".to_owned()));
        }
        if self.env.elapsed() >= self.cfg.wall_cap {
            return Some((
                StopReason::WallCap,
                format!("{} s of wall time are used", self.cfg.wall_cap.as_secs()),
            ));
        }
        let dead = self.env.dead();
        if !dead.is_empty() {
            return Some((
                StopReason::NodeExited,
                format!("not running: {}", dead.join(", ")),
            ));
        }
        if let Some(cap) = self.cfg.rss_cap
            && let Some((name, bytes)) = self.env.rss().into_iter().find(|(_, bytes)| *bytes > cap)
        {
            return Some((
                StopReason::RssCap,
                format!("{name} holds {bytes} bytes of memory, over the cap of {cap}"),
            ));
        }
        // The disk is read every few seconds, not at every poll: a walk of the stores and a call of `df`.
        let now = self.env.elapsed();
        if run
            .disk_checked
            .is_some_and(|at| now.saturating_sub(at) < DISK_EVERY)
        {
            return None;
        }
        run.disk_checked = Some(now);
        if let Some(cap) = self.cfg.disk_cap {
            let held = self.env.store_bytes();
            if held > cap {
                return Some((
                    StopReason::DiskCap,
                    format!("the stores hold {held} bytes, over the cap of {cap}"),
                ));
            }
        }
        if let Some(floor) = self.cfg.disk_floor
            && let Some(free) = self.env.disk_free()
            && free < floor
        {
            return Some((
                StopReason::DiskCap,
                format!("{free} bytes of disk are free, under the floor of {floor}"),
            ));
        }
        None
    }

    /// A read of the node failed. A 429 is counted in the step; other failures, `max_failed_calls` in
    /// a row, end the ramp: as the node's exit when a recorded process is gone, else as a stall.
    fn read_failed(&self, run: &mut Run, fault: Fault) -> Option<Stop> {
        match fault {
            Fault::Limited => {
                run.current.limited += 1;
                self.limited_stop(run)
            }
            Fault::Down(why) => {
                run.failed_calls += 1;
                if run.failed_calls < self.cfg.max_failed_calls {
                    return None;
                }
                let dead = self.env.dead();
                if dead.is_empty() && is_refused(&why) {
                    Some((
                        StopReason::NodeExited,
                        format!(
                            "the API refuses connections ({} reads in a row): {why}",
                            run.failed_calls
                        ),
                    ))
                } else if dead.is_empty() {
                    // Failed reads alone are not a stall: blocks may still come. It is one when no
                    // new block was seen for the stall limit, as the plan says.
                    let stalled_for = self.env.elapsed().saturating_sub(run.last_new_tip);
                    let allowed =
                        Duration::from_secs(self.cfg.block_time * u64::from(self.cfg.stall_slots));
                    if stalled_for < allowed {
                        return None;
                    }
                    Some((
                        StopReason::ChainStalled,
                        format!(
                            "the node did not answer {} reads in a row and no new block was seen for {} s: {why}",
                            run.failed_calls,
                            stalled_for.as_secs()
                        ),
                    ))
                } else {
                    Some((
                        StopReason::NodeExited,
                        format!(
                            "not running: {}; the API answers nothing: {why}",
                            dead.join(", ")
                        ),
                    ))
                }
            }
        }
    }

    fn limited_stop(&self, run: &Run) -> Option<Stop> {
        if run.current.limited > u64::from(self.cfg.max_limited_per_step) {
            Some((
                StopReason::RateLimited,
                format!(
                    "{} answers of 429 in step {}, more than {}",
                    run.current.limited, run.current.index, self.cfg.max_limited_per_step
                ),
            ))
        } else {
            None
        }
    }

    /// New blocks `from..=tip`: count what they included, then offer this block's batch.
    fn on_blocks(&mut self, run: &mut Run, from: u32, tip: u32) -> Option<Stop> {
        for height in from..=tip {
            let block = match self.block_at(self.api, height) {
                Ok(block) => block,
                Err(fault) => return self.read_failed(run, fault),
            };
            let pool = match self.pool_depth(self.api) {
                Ok(pool) => pool,
                Err(fault) => return self.read_failed(run, fault),
            };
            // Counted only now: a block whose pool read failed is read again at the next poll and
            // must not be counted twice.
            if let Some(last) = &run.last_block {
                let delta = i64::try_from(block.timestamp_ms.saturating_sub(last.timestamp_ms))
                    .unwrap_or(i64::MAX);
                let wanted = i64::try_from(self.cfg.block_time * 1000).unwrap_or(0);
                run.current.drift_ms.push(delta - wanted);
            }
            run.current.included.push(block.included);
            run.current.included_bytes.push(block.payload);
            run.current.pool_end = pool;
            run.current.pool_max = run.current.pool_max.max(pool);
            let line = format!(
                "ramp-block\tstep {}\ttip {height}\tincluded {}\tpayload {}\tpool {pool}",
                run.current.index, block.included, block.payload
            );
            self.emit(&line);
            run.recent.push_back((block.included, block.payload, pool));
            while run.recent.len() > self.cfg.pinned_blocks.max(1) {
                run.recent.pop_front();
            }
            run.last_block = Some(block);
            run.next_height = height.saturating_add(1);
        }
        if let Some(stop) = self.diverged(run, tip) {
            return Some(stop);
        }
        if let Some(stop) = self.ceiling(run) {
            return Some(stop);
        }
        self.offer(run, tip)
    }

    /// Whether the blocks are held at a ceiling: the last `pinned_blocks` all took as much as they
    /// can (the chain's own limit on transactions or on payload, or one and the same count) while the
    /// pool grew over them. Whether that count is the chain's limit is said in the detail and kept in
    /// `ceiling_at_limit`: a count below the limit is the node's own ceiling, not the protocol's.
    fn ceiling(&mut self, run: &mut Run) -> Option<Stop> {
        let need = self.cfg.pinned_blocks.max(1);
        if run.recent.len() < need {
            return None;
        }
        let growing = run.recent.back()?.2 > run.recent.front()?.2;
        if !growing {
            return None;
        }
        let limits = run.limits;
        let by_count = |included: u64| limits.max_transactions.is_some_and(|max| included >= max);
        let by_payload = |payload: u64| {
            limits
                .max_payload
                .zip(limits.max_transaction_bytes)
                .is_some_and(|(room, biggest)| payload.saturating_add(biggest) > room)
        };
        let at_limit = run
            .recent
            .iter()
            .all(|(n, bytes, _)| by_count(*n) || by_payload(*bytes));
        let first = run.recent.front()?.0;
        let same = first > 0 && run.recent.iter().all(|(n, _, _)| *n == first);
        if !at_limit && !same {
            return None;
        }
        let held: Vec<String> = run
            .recent
            .iter()
            .map(|(n, _, p)| format!("{n}/pool {p}"))
            .collect();
        let known = limits.max_transactions.is_some() || limits.max_payload.is_some();
        run.ceiling_at_limit = if at_limit {
            Some(true)
        } else if known {
            Some(false)
        } else {
            None
        };
        let limit = format!(
            "{} transactions or {} payload bytes a block",
            limits
                .max_transactions
                .map_or("an unknown number of".to_owned(), |n| n.to_string()),
            limits
                .max_payload
                .map_or("an unknown number of".to_owned(), |n| n.to_string())
        );
        let what = match run.ceiling_at_limit {
            Some(true) => format!("the chain's own limit: {limit}"),
            Some(false) => format!(
                "BELOW the chain's limit ({limit}): the node holds the blocks at {first} transactions, its own ceiling, not the protocol's"
            ),
            None => format!(
                "the chain's limit could not be read ({limit}); the blocks hold {first} each"
            ),
        };
        let detail = format!(
            "the last {need} blocks took all they take ({}) while the pool grows; {what}",
            held.join(", ")
        );
        match ceiling_action(self.cfg.hold_at_ceiling, run.ceiling_logged.is_some()) {
            CeilingAction::Stop => Some((StopReason::ChainCeiling, detail)),
            CeilingAction::Continue => None,
            CeilingAction::Log => {
                run.ceiling_logged = Some(run.current.index);
                let line = format!(
                    "ramp-ceiling\tstep {}\tblocks {}\tpool {}\tholding: {what}",
                    run.current.index,
                    held.join(", "),
                    run.recent.back().map_or(0, |r| r.2)
                );
                self.emit(&line);
                None
            }
        }
    }

    /// Whether the nodes show different blocks at a height they all have.
    fn diverged(&self, run: &mut Run, tip: u32) -> Option<Stop> {
        if self.peers.is_empty() {
            return None;
        }
        let mut common = tip;
        let mut tips = Vec::new();
        for peer in &self.peers {
            if let Ok((height, _)) = self.tip_of(*peer) {
                common = common.min(height);
                tips.push(*peer);
            }
        }
        // A fork at the tip is ordinary; two blocks below it the nodes hold the same chain.
        let at = common.saturating_sub(2);
        if at == 0 {
            return None;
        }
        let mine = self.block_at(self.api, at).ok()?;
        let differs = tips
            .iter()
            .filter_map(|peer| self.block_at(*peer, at).ok())
            .find(|theirs| theirs.hash != mine.hash);
        match differs {
            Some(theirs) => {
                run.diverged += 1;
                if run.diverged >= 3 {
                    Some((
                        StopReason::Diverged,
                        format!(
                            "block {at} is {} here and {} on another node, in {} checks in a row",
                            mine.hash, theirs.hash, run.diverged
                        ),
                    ))
                } else {
                    None
                }
            }
            None => {
                run.diverged = 0;
                None
            }
        }
    }

    /// Offer the block's batch, close the step when its blocks are done.
    fn offer(&mut self, run: &mut Run, tip: u32) -> Option<Stop> {
        let rate = run.current.rate;
        run.owed += self.cfg.per_block(rate);
        // A sum of fractions of a block is a little under its whole in floating point.
        let whole = (run.owed + 1e-9).floor();
        run.owed -= whole;
        let count = whole as usize;
        if count > 0 {
            let batch = match self.source.batch(tip, count) {
                Ok(batch) => batch,
                Err(error) if error.0.contains("answered 429") => {
                    run.current.limited += 1;
                    run.current.offered += count as u64;
                    run.current.unsent += count as u64;
                    run.in_step_blocks += 1;
                    run.current.blocks += 1;
                    return self.limited_stop(run).or_else(|| self.close_if_done(run));
                }
                Err(error) => {
                    run.failed_submits += 1;
                    if run.failed_submits >= self.cfg.max_failed_calls {
                        return Some((
                            StopReason::SubmitError,
                            format!(
                                "the transactions could not be made or their accounts read: {}",
                                error.0
                            ),
                        ));
                    }
                    return None;
                }
            };
            if let Some(stop) = self.post(run, &batch) {
                return Some(stop);
            }
        }
        run.in_step_blocks += 1;
        run.current.blocks += 1;
        self.close_if_done(run)
    }

    /// The submissions of one block's batch, each at most [`SUBMIT_LIMIT`] transactions. With one
    /// node they are the batch's chunks; with several relays each sender has one relay for the whole
    /// ramp ([`relay_of`]), so that a sender's nonces always reach the
    /// same relay in order and no pool sees a later nonce before the earlier one; a chunk is cut into
    /// one submission per relay, the transactions in the order they were made.
    fn pieces(run: &mut Run, batch: &[Made]) -> Vec<(usize, Vec<Vec<u8>>)> {
        let relays = run.relays.len().max(1);
        let mut pieces = Vec::new();
        for chunk in batch.chunks(SUBMIT_LIMIT) {
            let mut by_relay: Vec<Vec<Vec<u8>>> = vec![Vec::new(); relays];
            for made in chunk {
                by_relay[relay_of(made.sender, relays)].push(made.bytes.clone());
            }
            for (relay, piece) in by_relay.into_iter().enumerate() {
                if !piece.is_empty() {
                    if let Some(stat) = run.relays.get_mut(relay) {
                        stat.offered += piece.len() as u64;
                    }
                    pieces.push((relay, piece));
                }
            }
        }
        pieces
    }

    fn post(&mut self, run: &mut Run, batch: &[Made]) -> Option<Stop> {
        let pieces = Ramp::pieces(run, batch);
        let others: Vec<&dyn Api> = self
            .spread
            .as_ref()
            .map_or_else(Vec::new, |spread| spread.others.clone());
        let primary = self.api;
        let mut rest_n: usize = pieces.iter().map(|(_, piece)| piece.len()).sum();
        let mut rest_bytes: u64 = pieces
            .iter()
            .flat_map(|(_, piece)| piece.iter().map(|b| b.len() as u64))
            .sum();
        for (relay, chunk) in &pieces {
            let (relay, chunk) = (*relay, chunk.as_slice());
            let api: &dyn Api = if relay == 0 {
                primary
            } else {
                others[relay - 1]
            };
            // What a failure of this submission is called: with several relays, by the relay.
            let label = run.relays.get(relay).map(|stat| stat.name.clone());
            let named = |text: String| -> String {
                match &label {
                    Some(name) => format!("{name}: {text}"),
                    None => text,
                }
            };
            let entries: Vec<Value> = chunk
                .iter()
                .map(|bytes| json!({ "signed_transaction": hex::encode(bytes) }))
                .collect();
            let request = json!({ "network_identifier": network_identifier(self.network),
                                  "transactions": entries });
            let started = Instant::now();
            let reply = api.post("/transaction/submit", &request.to_string());
            let took = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let offered_bytes: u64 = chunk.iter().map(|b| b.len() as u64).sum();
            run.current.offered += chunk.len() as u64;
            run.current.offered_bytes += offered_bytes;
            rest_n -= chunk.len();
            rest_bytes -= offered_bytes;
            if let Some(stat) = run.relays.get_mut(relay) {
                stat.submissions += 1;
            }
            match reply {
                Err(error) => {
                    let streak = Ramp::failed(run, relay, &error.0);
                    Ramp::not_sent(run, chunk.len(), rest_n, rest_bytes);
                    if streak >= self.cfg.max_failed_calls {
                        let dead = self.env.dead();
                        return Some(if dead.is_empty() && is_refused(&error.0) {
                            (
                                StopReason::NodeExited,
                                named(format!("the API refuses connections: {}", error.0)),
                            )
                        } else if dead.is_empty() {
                            (
                                StopReason::SubmitError,
                                named(format!("{streak} submissions in a row failed: {}", error.0)),
                            )
                        } else {
                            (
                                StopReason::NodeExited,
                                named(format!("not running: {}; {}", dead.join(", "), error.0)),
                            )
                        });
                    }
                    // The rest of this block's batch is not sent to a node that does not answer.
                    return None;
                }
                Ok(Reply { status: 429, .. }) => {
                    run.current.limited += 1;
                    if let Some(stat) = run.relays.get_mut(relay) {
                        stat.limited += 1;
                    }
                    Ramp::not_sent(run, chunk.len(), rest_n, rest_bytes);
                    // The rest of this block's batch is not sent: the edge asked the client to wait.
                    return self.limited_stop(run);
                }
                Ok(reply) if reply.status == 200 || reply.status == 422 => {
                    run.failed_submits = 0;
                    if let Some(stat) = run.relays.get_mut(relay) {
                        stat.streak = 0;
                    }
                    run.current.submit_ms.push(took);
                    if let Some(stop) = self.account(run, relay, chunk, &reply) {
                        return Some(stop);
                    }
                }
                Ok(reply) => {
                    let text = format!("answered {} {}", reply.status, reply.body);
                    let streak = Ramp::failed(run, relay, &text);
                    Ramp::not_sent(run, chunk.len(), rest_n, rest_bytes);
                    if streak >= self.cfg.max_failed_calls {
                        return Some((
                            StopReason::SubmitError,
                            named(format!(
                                "/transaction/submit answered {} {streak} times in a row: {}",
                                reply.status, reply.body
                            )),
                        ));
                    }
                    return None;
                }
            }
        }
        None
    }

    /// A submission that failed: counted for the run (one node) or for the relay (several, so that a
    /// relay that is down is not forgiven by the others' answers); returns the failures in a row.
    fn failed(run: &mut Run, relay: usize, text: &str) -> u32 {
        match run.relays.get_mut(relay) {
            Some(stat) => {
                stat.errors += 1;
                stat.last_error = Some(text.to_owned());
                stat.streak += 1;
                stat.streak
            }
            None => {
                run.failed_submits += 1;
                run.failed_submits
            }
        }
    }

    /// The transactions of a submission that was not admitted for want of an answer (a 429, an error)
    /// and those of the block's batch after it, which are not sent: offered, not admitted.
    fn not_sent(run: &mut Run, chunk_n: usize, rest_n: usize, rest_bytes: u64) {
        run.current.offered += rest_n as u64;
        run.current.offered_bytes += rest_bytes;
        run.current.unsent += (chunk_n + rest_n) as u64;
    }

    /// Count what a submission's answer says.
    fn account(
        &mut self,
        run: &mut Run,
        relay: usize,
        chunk: &[Vec<u8>],
        reply: &Reply,
    ) -> Option<Stop> {
        let answer: Value = match serde_json::from_str(&reply.body) {
            Ok(answer) => answer,
            Err(error) => {
                return Some((
                    StopReason::SubmitError,
                    format!("the submission's answer is not JSON: {error}"),
                ));
            }
        };
        let read = read_submitted(&answer);
        let sizes: Vec<u64> = chunk.iter().map(|b| b.len() as u64).collect();
        let refused_at: Vec<usize> = read.invalid.iter().map(|(position, _)| *position).collect();
        let excess_n = read.excess.len();
        run.current.accepted += read.accepted.len() as u64;
        if let Some(stat) = run.relays.get_mut(relay) {
            stat.accepted += read.accepted.len() as u64;
            stat.refused += read.invalid.len() as u64;
            stat.not_admitted += excess_n as u64;
        }
        // The bytes admitted: the chunk's bytes less those of the refused and the not admitted (the
        // sizes are near equal within a kind, so the mean stands for the rest).
        let total: u64 = sizes.iter().sum();
        let mean = total / (sizes.len().max(1) as u64);
        let refused_bytes: u64 = refused_at.iter().filter_map(|p| sizes.get(*p)).sum();
        run.current.accepted_bytes += total
            .saturating_sub(refused_bytes)
            .saturating_sub(mean * excess_n as u64);
        for (_, code) in &read.invalid {
            *run.current.refused.entry(code.clone()).or_default() += 1;
        }
        let reasons = answer
            .get("excess")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|item| item.get("reason").and_then(Value::as_str));
        let (mut pool_full, mut sender) = (0_u64, 0_u64);
        for reason in reasons {
            if reason == "sender_pool_limit" {
                sender += 1;
            } else {
                pool_full += 1;
            }
        }
        run.current.pool_full += pool_full;
        run.current.sender_limit += sender;
        if pool_full + sender > 0 && !self.cfg.hold_at_ceiling {
            let which = if pool_full > 0 {
                "pool_full"
            } else {
                "sender_pool_limit"
            };
            return Some((
                StopReason::PoolFull,
                format!(
                    "{which}: {} valid transactions were not admitted in step {} (the pool holds {})",
                    pool_full + sender,
                    run.current.index,
                    run.current.pool_end
                ),
            ));
        }
        None
    }

    /// End the step when its blocks are done; start the next, or stop when there is none.
    fn close_if_done(&mut self, run: &mut Run) -> Option<Stop> {
        if run.in_step_blocks < self.cfg.step_blocks {
            return None;
        }
        self.end_step(run, true);
        let empty = BTreeMap::new();
        let last_refused = run.steps.last().map_or(&empty, |s| &s.refused);
        let hold = self.cfg.hold_at_ceiling;
        let refused = counted_refusals(last_refused, hold);
        let offered = run.steps.last().map_or(0, |s| s.offered);
        if over_refused(last_refused, offered, self.cfg.max_refused_percent, hold) {
            let step = run.steps.last().map_or(0, |s| s.index);
            return Some((
                StopReason::SubmitError,
                format!(
                    "step {step}: the node refused {refused} of {offered} valid transactions, more than {:.1} %",
                    self.cfg.max_refused_percent
                ),
            ));
        }
        let next = run.steps.len();
        match run.schedule.get(next) {
            Some(rate) => {
                run.current = self.new_step(u32::try_from(next + 1).unwrap_or(u32::MAX), *rate);
                run.in_step_blocks = 0;
                run.owed = 0.0;
                run.step_started = self.env.elapsed();
                None
            }
            None => Some((
                StopReason::StepsDone,
                format!("all {} steps were offered", run.steps.len()),
            )),
        }
    }

    fn end_step(&mut self, run: &mut Run, complete: bool) {
        let mut step = std::mem::take(&mut run.current);
        step.complete = complete;
        step.end_unix = self.env.unix();
        step.seconds = self
            .env
            .elapsed()
            .saturating_sub(run.step_started)
            .as_secs_f64();
        let line = step.line();
        self.emit(&line);
        run.steps.push(step);
    }

    /// The stop: close the step that was running, print the reason, take the load off and check.
    fn finish(&mut self, mut run: Run, stop: Stop) -> Result<Outcome> {
        let (reason, detail) = stop;
        let last_seen = run.next_height.saturating_sub(1);
        if run.current.index > 0 && run.steps.last().map(|s| s.index) != Some(run.current.index) {
            self.end_step(&mut run, false);
        }
        let line = format!(
            "ramp-stop\treason {}\tdetail {detail}\tstep {}\ttip {last_seen}\telapsed {} s",
            reason.name(),
            run.steps.last().map_or(0, |s| s.index),
            self.env.elapsed().as_secs()
        );
        self.emit(&line);
        let recovery = self.recover(last_seen);
        let line = recovery.line();
        self.emit(&line);
        for stat in &run.relays {
            self.emit(&stat.line());
        }
        let outcome = Outcome {
            reason,
            detail,
            steps: run.steps,
            recovery,
            ceiling_per_block: run.limits.max_transactions,
            max_payload: run.limits.max_payload,
            max_transaction_bytes: run.limits.max_transaction_bytes,
            ceiling_at_limit: run.ceiling_at_limit,
            block_time: self.cfg.block_time,
            relays: run.relays,
            ceiling_step: run.ceiling_logged,
            hold_at_ceiling: self.cfg.hold_at_ceiling,
        };
        let line = outcome.summary_line();
        self.emit(&line);
        Ok(outcome)
    }

    /// The load is off. Wait up to `recover_blocks` blocks for the pool to drain and the heights to
    /// advance, and check that everything is alive and the nodes agree.
    fn recover(&mut self, stop_tip: u32) -> Recovery {
        let deadline = self.env.elapsed()
            + Duration::from_secs(self.cfg.block_time * u64::from(self.cfg.recover_blocks));
        let started = self.env.elapsed();
        let mut tip = stop_tip;
        let mut pool = u64::MAX;
        loop {
            if let Ok((height, _)) = self.tip_of(self.api) {
                tip = tip.max(height);
            }
            if let Ok(depth) = self.pool_depth(self.api) {
                pool = depth;
            }
            let done = self.recovery_now(stop_tip, tip, pool, started);
            // A process that is gone does not come back within the window.
            if done.recovered() || self.env.elapsed() >= deadline || !self.env.dead().is_empty() {
                return done;
            }
            self.env.sleep(self.cfg.poll);
        }
    }

    fn recovery_now(&self, stop_tip: u32, tip: u32, pool: u64, started: Duration) -> Recovery {
        let nodes_answer = std::iter::once(self.api)
            .chain(self.peers.iter().copied())
            .all(|api| self.tip_of(api).is_ok());
        let alive = self.env.dead().is_empty() && nodes_answer;
        let consistent = if self.peers.is_empty() {
            None
        } else {
            Some(self.agree())
        };
        let waited =
            self.env.elapsed().saturating_sub(started).as_secs() / self.cfg.block_time.max(1);
        Recovery {
            alive,
            consistent,
            pool_drained: pool == 0,
            heights_advance: tip >= stop_tip.saturating_add(ADVANCE_BLOCKS),
            waited: u32::try_from(waited).unwrap_or(u32::MAX),
            pool: if pool == u64::MAX { 0 } else { pool },
        }
    }

    /// Whether every node shows the same block at the height two below the lowest tip.
    fn agree(&self) -> bool {
        let mut heights = Vec::new();
        for api in std::iter::once(self.api).chain(self.peers.iter().copied()) {
            match self.tip_of(api) {
                Ok((height, _)) => heights.push(height),
                Err(_) => return false,
            }
        }
        let at = heights.iter().copied().min().unwrap_or(0).saturating_sub(2);
        if at == 0 {
            return false;
        }
        let mut hashes = std::iter::once(self.api)
            .chain(self.peers.iter().copied())
            .map(|api| self.block_at(api, at).map(|b| b.hash));
        match hashes.next() {
            Some(Ok(first)) => hashes.all(|h| h.is_ok_and(|h| h == first)),
            _ => false,
        }
    }
}

/// The transport of a ramp: one call, no waiting out a 429 (the ramp counts it).
#[derive(Debug, Clone)]
pub struct Direct(pub Http);

impl Api for Direct {
    fn post(&self, route: &str, body: &str) -> Result<Reply> {
        self.0.post_once(route, body)
    }
}

/// The machine of a real run: `/proc`, the files the run recorded, the disk.
pub struct ProcEnv {
    start: Instant,
    watch: Option<PathBuf>,
    stop_file: Option<PathBuf>,
    disk_path: Option<PathBuf>,
}

impl ProcEnv {
    /// An environment that reads the recorded processes from `watch` (see the memory sampler), stops
    /// when `stop_file` exists and reads the free space of the disk `disk_path` is on.
    pub fn new(
        watch: Option<PathBuf>,
        stop_file: Option<PathBuf>,
        disk_path: Option<PathBuf>,
    ) -> ProcEnv {
        ProcEnv {
            start: Instant::now(),
            watch,
            stop_file,
            disk_path,
        }
    }

    fn targets(&self) -> Vec<crate::sampler::Target> {
        self.watch
            .as_deref()
            .and_then(|path| fs::read_to_string(path).ok())
            .and_then(|text| read_targets(&text).ok())
            .unwrap_or_default()
    }
}

/// Whether process `pid` of the `/proc` tree at `proc` is running (a zombie is not).
pub fn running(proc: &Path, pid: u32) -> bool {
    let Ok(text) = fs::read_to_string(proc.join(pid.to_string()).join("stat")) else {
        return false;
    };
    text.rfind(") ")
        .and_then(|at| text.get(at + 2..))
        .and_then(|rest| rest.split_whitespace().next())
        .is_some_and(|state| state != "Z" && state != "X")
}

impl Env for ProcEnv {
    fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }

    fn unix(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    fn sleep(&self, time: Duration) {
        std::thread::sleep(time);
    }

    fn stop_requested(&self) -> bool {
        self.stop_file.as_deref().is_some_and(Path::exists)
    }

    fn dead(&self) -> Vec<String> {
        self.targets()
            .into_iter()
            .filter(|t| !running(Path::new("/proc"), t.pid))
            .map(|t| t.name)
            .collect()
    }

    fn rss(&self) -> Vec<(String, u64)> {
        self.targets()
            .into_iter()
            .filter_map(|t| tree_rss(Path::new("/proc"), t.pid).map(|bytes| (t.name, bytes)))
            .collect()
    }

    fn store_bytes(&self) -> u64 {
        self.targets()
            .iter()
            .filter_map(|t| t.store.as_deref())
            .map(dir_bytes)
            .sum()
    }

    fn disk_free(&self) -> Option<u64> {
        let path = self.disk_path.as_deref()?;
        let out = Command::new("df")
            .args(["-B1", "--output=avail"])
            .arg(path)
            .output()
            .ok()?;
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .nth(1)?
            .trim()
            .parse()
            .ok()
    }
}
