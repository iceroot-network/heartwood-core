//! `ac-l2h-900`: the hash time-locked class at the public networks' bound of 900 blocks.
//!
//! Two parts, as the decision on the 900-block path rules (every chain within five rounds, the
//! refund after finality shown on abstract chains):
//!
//! * the chains: [`run_bound900`](crate::ac_trace_plan::run_bound900) builds `--chains`
//!   headless chains of five rounds (each with another number of forgers stopped at the start, so
//!   that the finality lag differs) and applies the plan's locks, claims and refunds under their
//!   contexts with `htlc.minLockBlocks` = 900: a lock at exactly 900 blocks is accepted, one at 899
//!   refused, claims inside the window are applied, no refund is applied (no 900-block expiry
//!   becomes final within five rounds) and the claims early enough for their block to be final
//!   are final at the end of the chain;
//! * the abstract chains: `--cases` synthetic histories of one lock each, whose heights and
//!   finalized heights are values that span the 900-block window (a lock made at 899, at 900 and at
//!   other distances, a context from the block after the lock to 2,000 blocks later, a finalized
//!   height anywhere below it and often within three of the expiry). The production rules judge
//!   the lock and the action, and each verdict must be the specification's, refunds included, with
//!   the refusal code of the specification and, after a lock is closed, `escrow_entry_not_found`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use crate::ac_trace_plan::{Plan, TwinReport, plan_dir, run_bound900};
use crate::subjects::escrow_trace::{
    Act, Ctx, LockSpec, ONE_ROOT, Rig, secret_of, spec_code, wrong_secret_of,
};

/// The lock's distance the public networks hold.
pub const BOUND: u32 = 900;

/// A small generator: SplitMix64, so that a run is a function of its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }
}

/// What the abstract chains found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AbstractReport {
    /// Cases run.
    pub cases: u64,
    /// Locks made at exactly 900 blocks and accepted.
    pub locks_at_900: u64,
    /// Locks made at 899 blocks and refused.
    pub locks_at_899: u64,
    /// Locks made at another distance, accepted or refused as the specification says.
    pub locks_other: u64,
    /// Claims applied.
    pub claims_applied: u64,
    /// Refunds applied.
    pub refunds_applied: u64,
    /// Actions refused, by code.
    pub refused: BTreeMap<String, u64>,
    /// The differences found.
    pub differences: Vec<String>,
    /// How many differences there were.
    pub difference_count: u64,
}

impl AbstractReport {
    fn note(&mut self, line: String) {
        self.difference_count += 1;
        if self.differences.len() < 40 {
            self.differences.push(line);
        }
    }

    fn absorb(&mut self, other: AbstractReport) {
        self.cases += other.cases;
        self.locks_at_900 += other.locks_at_900;
        self.locks_at_899 += other.locks_at_899;
        self.locks_other += other.locks_other;
        self.claims_applied += other.claims_applied;
        self.refunds_applied += other.refunds_applied;
        for (code, n) in other.refused {
            *self.refused.entry(code).or_default() += n;
        }
        self.difference_count += other.difference_count;
        for line in other.differences {
            if self.differences.len() < 40 {
                self.differences.push(line);
            }
        }
    }

    /// The line of the report.
    pub fn render(&self) -> String {
        let refused: Vec<String> = self
            .refused
            .iter()
            .map(|(c, n)| format!("{c} {n}"))
            .collect();
        format!(
            "ac-l2h-900: {} abstract cases: {} locks at 900 accepted, {} at 899 refused, {} at other distances, \
             {} claims and {} refunds applied, refused [{}], {} differences\n",
            self.cases,
            self.locks_at_900,
            self.locks_at_899,
            self.locks_other,
            self.claims_applied,
            self.refunds_applied,
            refused.join(", "),
            self.difference_count
        )
    }
}

/// One thread's share of the abstract cases.
fn share(first: u64, cases: u64, seed: u64, step: u64) -> Result<AbstractReport, String> {
    let names: Vec<String> = ["A", "B", "C"].iter().map(|s| (*s).to_owned()).collect();
    let mut rig = Rig::new(&names, BOUND).map_err(|e| format!("{e:?}"))?;
    for name in &names {
        rig.fund(name, 1_000_000 * ONE_ROOT)
            .map_err(|e| format!("{e:?}"))?;
    }
    let mut report = AbstractReport::default();
    let mut case = first;
    while case < cases {
        let mut rng = Rng(seed ^ case.wrapping_mul(0xd1b5_4a32_d192_ed03));
        abstract_case(&mut rig, &mut rng, case, &mut report)?;
        case += step;
    }
    Ok(report)
}

fn abstract_case(
    rig: &mut Rig,
    rng: &mut Rng,
    case: u64,
    report: &mut AbstractReport,
) -> Result<(), String> {
    report.cases += 1;
    let height = u32::try_from(10 + rng.below(5_000)).map_err(|_| "a height")?;
    let distance = match rng.below(6) {
        0 | 5 => BOUND - 1,
        1 | 4 => BOUND,
        2 => BOUND + u32::try_from(rng.below(1_100)).map_err(|_| "a distance")?,
        _ => u32::try_from(rng.below(u64::from(BOUND - 1))).map_err(|_| "a distance")?,
    };
    let expiry = height + distance;
    let lock_ctx = Ctx {
        height,
        slot: height,
        finalized: height - 1,
        paused: false,
    };
    let secret = secret_of(usize::try_from(case % 1_000).unwrap_or(0));
    let (sent, id) = rig
        .lock("A", "B", ONE_ROOT, &secret, expiry, &lock_ctx)
        .map_err(|e| format!("{e:?}"))?;
    let want_lock = if distance >= BOUND {
        None
    } else {
        Some("htlc_expiry_too_soon")
    };
    if sent.code() != want_lock {
        report.note(format!(
            "case {case}: a lock at {distance} blocks (height {height}) answers {:?}, the bound says {want_lock:?}",
            sent.code()
        ));
    }
    match (distance, sent.code()) {
        (BOUND, None) => report.locks_at_900 += 1,
        (d, Some(_)) if d == BOUND - 1 => report.locks_at_899 += 1,
        _ => report.locks_other += 1,
    }
    if sent.code().is_some() {
        return Ok(());
    }
    let lock = LockSpec {
        sender: "A".to_owned(),
        recipient: "B".to_owned(),
        expiry,
    };
    // The block's context: from the block after the lock to 2,000 blocks on; the finalized height
    // is below it, and often within three blocks of the expiry.
    let at = height + 1 + u32::try_from(rng.below(2_000)).map_err(|_| "a height")?;
    let finalized = if rng.chance(3, 10) {
        let near = i64::from(expiry) + i64::try_from(rng.below(7)).unwrap_or(0) - 3;
        u32::try_from(near.clamp(0, i64::from(at - 1))).unwrap_or(0)
    } else {
        u32::try_from(rng.below(u64::from(at))).unwrap_or(0)
    };
    let ctx = Ctx {
        height: at,
        slot: at,
        finalized,
        paused: rng.chance(1, 4),
    };
    let act = match rng.below(4) {
        0 => Act::Claim {
            lock: 0,
            submitter: "C".to_owned(),
            secret_ok: true,
        },
        1 => Act::Claim {
            lock: 0,
            submitter: "B".to_owned(),
            secret_ok: false,
        },
        2 => Act::Refund {
            lock: 0,
            submitter: "A".to_owned(),
        },
        _ => Act::Refund {
            lock: 0,
            submitter: "B".to_owned(),
        },
    };
    let sent = match &act {
        Act::Claim {
            submitter,
            secret_ok,
            ..
        } => {
            let secret = if *secret_ok {
                secret
            } else {
                wrong_secret_of(usize::try_from(case % 1_000).unwrap_or(0))
            };
            rig.claim(submitter, id, secret, &ctx)
        }
        Act::Refund { submitter, .. } => rig.refund(submitter, id, &ctx),
    }
    .map_err(|e| format!("{e:?}"))?;
    let want = spec_code(&lock, true, &act, finalized);
    if sent.code() != want {
        report.note(format!(
            "case {case}: {act:?} at height {at}, finalized {finalized}, expiry {expiry}: the specification says {want:?}, the handlers {:?}",
            sent.code()
        ));
    }
    match sent.code() {
        None => match act {
            Act::Claim { .. } => report.claims_applied += 1,
            Act::Refund { .. } => report.refunds_applied += 1,
        },
        Some(code) => *report.refused.entry(code.to_owned()).or_default() += 1,
    }
    if sent.code().is_none() {
        // The lock is closed: any second action finds no entry.
        let again = rig
            .claim("C", id, secret, &ctx)
            .map_err(|e| format!("{e:?}"))?;
        if again.code() != Some("escrow_entry_not_found") {
            report.note(format!(
                "case {case}: a claim of a closed lock answers {:?}",
                again.code()
            ));
        }
    }
    Ok(())
}

/// The abstract chains: `cases` cases from `seed`, by `jobs` threads.
pub fn abstract_chains(cases: u64, seed: u64, jobs: u64) -> Result<AbstractReport, String> {
    let jobs = jobs.clamp(1, cases.max(1));
    let results: Vec<Result<AbstractReport, String>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..jobs)
            .map(|job| scope.spawn(move || share(job, cases, seed, jobs)))
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("a thread panicked".to_owned()))
            })
            .collect()
    });
    let mut total = AbstractReport::default();
    for result in results {
        total.absorb(result?);
    }
    Ok(total)
}

const USAGE: &str =
    "usage: difftest ac-l2h-900 [--plan FILE] [--chains N] [--cases N] [--seed S] [--jobs N]";

/// `difftest ac-l2h-900`: the chains of the plan `htlc-900.json` and the abstract chains. The
/// exit status is 0 when every verdict is the plan's and the specification's, 1 otherwise, 2 for a
/// wrong command line.
pub fn main(args: Vec<String>) -> ExitCode {
    let (mut plan, mut chains, mut cases, mut seed, mut jobs) = (
        plan_dir().join("htlc-900.json"),
        20_usize,
        10_000_u64,
        1_u64,
        4_u64,
    );
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let value = args.next();
        let parsed = match (arg.as_str(), value) {
            ("--plan", Some(v)) => {
                plan = PathBuf::from(v);
                true
            }
            ("--chains", Some(v)) => v.parse().map(|n| chains = n).is_ok(),
            ("--cases", Some(v)) => v.parse().map(|n| cases = n).is_ok(),
            ("--seed", Some(v)) => v.parse().map(|n| seed = n).is_ok(),
            ("--jobs", Some(v)) => v.parse().map(|n| jobs = n).is_ok(),
            _ => false,
        };
        if !parsed {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    }
    let mut ok = true;
    let plan = match Plan::load(&plan) {
        Ok(plan) if plan.kind == "bound900" => plan,
        Ok(plan) => {
            eprintln!("ac-l2h-900: {} is a plan of kind {:?}", plan.id, plan.kind);
            return ExitCode::FAILURE;
        }
        Err(message) => {
            eprintln!("ac-l2h-900: {message}");
            return ExitCode::FAILURE;
        }
    };
    match run_bound900(&plan, chains, seed) {
        Ok(reports) => {
            let mut total = TwinReport::default();
            for report in &reports {
                print!("{}", report.render_for("ac-l2h-900"));
                for failure in &report.failures {
                    println!("ac-l2h-900 {}: {failure}", report.id);
                }
                ok &= report.passed();
                total.steps += report.steps;
                total.accepted += report.accepted;
            }
            println!(
                "ac-l2h-900: {} chains of five rounds, {} steps, {} accepted, {} chains with a failure",
                reports.len(),
                total.steps,
                total.accepted,
                reports.iter().filter(|r| !r.passed()).count()
            );
        }
        Err(message) => {
            println!("ac-l2h-900: the chains: {message}");
            ok = false;
        }
    }
    match abstract_chains(cases, seed, jobs) {
        Ok(report) => {
            print!("{}", report.render());
            for line in &report.differences {
                println!("ac-l2h-900: difference: {line}");
            }
            if report.difference_count > 0 {
                ok = false;
            }
            if cases >= 1_000
                && (report.locks_at_900 == 0
                    || report.locks_at_899 == 0
                    || report.refunds_applied == 0)
            {
                println!(
                    "ac-l2h-900: the abstract cases did not reach both sides of the bound and a refund"
                );
                ok = false;
            }
        }
        Err(message) => {
            println!("ac-l2h-900: the abstract chains: {message}");
            ok = false;
        }
    }
    if ok {
        println!("ac-l2h-900: every verdict is the plan's and the specification's");
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
