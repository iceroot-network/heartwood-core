//! P-F4, honest non-contradiction (FIN plan section 6.3, level L1): forgers that keep the signing
//! record rule (the record is written and synced before the block leaves), the live previous
//! forged height, the retained bounds and the check before signing never sign two headers that
//! contradict, across crashes and restarts at every point, reorganisations, relays at different
//! tips that a forger fails over between, and relay answers that are false in any plain way
//! (a prevoted height below the recorded one, at or above the height, none at all; a latest block
//! hidden or invented). Every decision goes through the forger crate's own record store and rule
//! functions, in the order of the slot loop's signing step (`tests/support/pf4_model.rs`).
//!
//! The non-vacuity half takes the rules out one at a time (and the rules that would catch the
//! same fault after it) and plays the same runs: the contradictions then exist, and the predicate
//! of `heartwood-finality` finds every one the independent statement of section 8 finds, and every
//! double forge at one height. Plain values only: no signature, key or header byte is made or
//! changed. The generator also loses record files: the operator gives the first-start flag only to
//! a validator that never signed, so a validator whose record is lost is stopped by the restart
//! rule, and the same runs with that rule out make contradictions.
//!
//! Cases: `PF4_CASES`, else `PROPTEST_CASES` (default 1,000; the plan's count is 10^5 cumulative over the stage, as for
//! P-F1 and P-F2), from case number `PF4_FROM` (default 0), base seed `PF4_SEED`, worker threads
//! `PF4_THREADS` (default 1) and `PF4_RECORD`, a file that each run appends one line to, so that
//! runs over other ranges of case numbers add up.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "support/pf4_model.rs"]
mod pf4_model;

use std::io::Write;
use tokio::time::Instant;

use pf4_model::{Outcome, Rules, case_seed, contradicting_pairs, generate, play, scratch_base};

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

const BASE_SEED: u64 = 0x0F4F_4E55_2026_1111;

/// What a set of runs did, added up.
#[derive(Debug, Default, Clone)]
struct Totals {
    cases: u64,
    signed: u64,
    forged: u64,
    resent: u64,
    skipped_prev: u64,
    skipped_view: u64,
    refused_view_height: u64,
    no_view: u64,
    refused_restart: u64,
    refused_slot: u64,
    crashes: u64,
    restarts: u64,
    confirms: u64,
    reorgs: u64,
    failovers: u64,
    lost_posts: u64,
    lost_records: u64,
    refused_missing: u64,
    contradiction_refused: u64,
    /// Pairs of one validator's headers that contradict.
    contradicting: u64,
    /// Pairs at one height with other block ids.
    doubles: u64,
}

impl Totals {
    fn add(&mut self, out: &Outcome, pairs: u64, doubles: u64) {
        self.cases += 1;
        self.signed += out.signed.len() as u64;
        self.forged += u64::from(out.forged);
        self.resent += u64::from(out.resent);
        self.skipped_prev += u64::from(out.skipped_prev);
        self.skipped_view += u64::from(out.skipped_view);
        self.refused_view_height += u64::from(out.refused_view_height);
        self.no_view += u64::from(out.no_view);
        self.refused_restart += u64::from(out.refused_restart);
        self.refused_slot += u64::from(out.refused_slot);
        self.crashes += u64::from(out.crashes);
        self.restarts += u64::from(out.restarts);
        self.confirms += u64::from(out.confirms);
        self.reorgs += u64::from(out.reorgs);
        self.failovers += u64::from(out.failovers);
        self.lost_posts += u64::from(out.lost_posts);
        self.lost_records += u64::from(out.lost_records);
        self.refused_missing += u64::from(out.refused_missing);
        self.contradiction_refused += u64::from(out.contradiction_refused);
        self.contradicting += pairs;
        self.doubles += doubles;
    }

    fn merge(&mut self, other: &Totals) {
        self.cases += other.cases;
        self.signed += other.signed;
        self.forged += other.forged;
        self.resent += other.resent;
        self.skipped_prev += other.skipped_prev;
        self.skipped_view += other.skipped_view;
        self.refused_view_height += other.refused_view_height;
        self.no_view += other.no_view;
        self.refused_restart += other.refused_restart;
        self.refused_slot += other.refused_slot;
        self.crashes += other.crashes;
        self.restarts += other.restarts;
        self.confirms += other.confirms;
        self.reorgs += other.reorgs;
        self.failovers += other.failovers;
        self.lost_posts += other.lost_posts;
        self.lost_records += other.lost_records;
        self.refused_missing += other.refused_missing;
        self.contradiction_refused += other.contradiction_refused;
        self.contradicting += other.contradicting;
        self.doubles += other.doubles;
    }
}

/// The pairs of the run's headers that contradict, and how many of them are at one height with
/// other ids; every pair at one height with other ids must be among them.
fn judge(out: &Outcome) -> (u64, u64) {
    let found = contradicting_pairs(&out.signed);
    let mut doubles = 0u64;
    for (i, a) in out.signed.iter().enumerate() {
        for (j, b) in out.signed.iter().enumerate().skip(i + 1) {
            let same = a.validator == b.validator
                && a.votes.height == b.votes.height
                && a.votes.block_id != b.votes.block_id;
            if same {
                doubles += 1;
                assert!(
                    found.iter().any(|(x, y, _)| (*x, *y) == (i, j)),
                    "a double forge at height {} is not a contradiction",
                    a.votes.height
                );
            }
        }
    }
    (found.len() as u64, doubles)
}

/// The invariants of an honest forger's headers, per validator, in the order signed: heights
/// rise, the previous forged height is at least the previous block's height and below the
/// block's, and the prevoted height never falls and is below the block's height.
fn check_honest_headers(out: &Outcome, case: u64) {
    let mut last: std::collections::BTreeMap<usize, (u32, u32)> = std::collections::BTreeMap::new();
    for header in &out.signed {
        let v = &header.votes;
        assert!(
            v.max_height_previously_forged < v.height && v.max_height_prevoted < v.height,
            "case {case}: {v:?}"
        );
        if let Some((height, prevoted)) =
            last.insert(header.validator, (v.height, v.max_height_prevoted))
        {
            assert!(
                v.height > height,
                "case {case}: a height did not rise: {v:?}"
            );
            assert!(
                v.max_height_previously_forged >= height,
                "case {case}: MHPF below the previous height: {v:?}"
            );
            assert!(
                v.max_height_prevoted >= prevoted,
                "case {case}: MHP fell: {v:?}"
            );
        }
    }
}

fn run_range(
    base: u64,
    from: u64,
    to: u64,
    step: u64,
    tag: &str,
    rules: Rules,
    honest: bool,
) -> Totals {
    let scratch = scratch_base();
    let mut totals = Totals::default();
    let mut case = from;
    while case < to {
        let seed = case_seed(base, case);
        let run = generate(seed);
        let out = play(&run, rules, seed, &scratch, tag);
        if honest {
            check_honest_headers(&out, case);
        }
        let (pairs, doubles) = judge(&out);
        if honest {
            assert_eq!(
                pairs, 0,
                "case {case} (seed {seed:#x}): honest forgers contradict"
            );
        }
        totals.add(&out, pairs, doubles);
        case += step;
    }
    totals
}

fn run_threads(base: u64, from: u64, to: u64, rules: Rules, honest: bool, tag: &str) -> Totals {
    let threads = env_u64("PF4_THREADS", 1).max(1);
    let mut totals = Totals::default();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let tag = format!("{tag}{t}");
                scope.spawn(move || run_range(base, from + t, to, threads, &tag, rules, honest))
            })
            .collect();
        for handle in handles {
            totals.merge(&handle.join().expect("a worker of the property"));
        }
    });
    totals
}

#[test]
fn p_f4_honest_forgers_never_sign_a_contradicting_pair() {
    // The gate's `PROPTEST_CASES` is read when `PF4_CASES` is not set.
    let cases = env_u64("PF4_CASES", env_u64("PROPTEST_CASES", 1_000));
    let from = env_u64("PF4_FROM", 0);
    let base = env_u64("PF4_SEED", BASE_SEED);
    let started = Instant::now();
    let t = run_threads(base, from, from + cases, Rules::HONEST, true, "h");
    assert_eq!(t.cases, cases);
    assert_eq!(t.contradicting, 0);
    // The generator reaches what the property is about: signatures that happen, resends, skips of
    // both kinds, views refused for their height, refusals of the restart rule with the
    // operator's confirmation after them, crashes, reorganisations, failovers, lost posts.
    if cases >= 500 {
        assert!(t.forged > 0 && t.resent > 0, "{t:?}");
        assert!(t.skipped_prev > 0 && t.skipped_view > 0, "{t:?}");
        assert!(
            t.refused_view_height > 0 && t.no_view > 0 && t.refused_restart > 0,
            "{t:?}"
        );
        assert!(
            t.confirms > 0 && t.crashes > 0 && t.restarts > t.crashes,
            "{t:?}"
        );
        assert!(t.reorgs > 0 && t.failovers > 0 && t.lost_posts > 0, "{t:?}");
        // Record files are lost, and the restart rule is what stops those validators.
        assert!(t.lost_records > 0 && t.refused_missing > 0, "{t:?}");
    }
    // The check before signing never has anything left to refuse once the earlier steps passed.
    assert_eq!(t.contradiction_refused, 0, "{t:?}");
    let line = format!(
        "P-F4 honest: cases {from}..{} seed {base:#x} headers {} signed {} resent {} skipped(prev {}, view {}) \
         refused(view-height {}, no-view {}, restart {}, slot {}) crashes {} restarts {} confirms {} reorgs {} failovers {} \
         lost-posts {} lost-records {} refused(missing-record {}) contradicting-pairs {} seconds {}",
        from + cases,
        t.signed,
        t.forged,
        t.resent,
        t.skipped_prev,
        t.skipped_view,
        t.refused_view_height,
        t.no_view,
        t.refused_restart,
        t.refused_slot,
        t.crashes,
        t.restarts,
        t.confirms,
        t.reorgs,
        t.failovers,
        t.lost_posts,
        t.lost_records,
        t.refused_missing,
        t.contradicting,
        started.elapsed().as_secs()
    );
    eprintln!("{line}");
    if let Some(path) = std::env::var_os("PF4_RECORD") {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .expect("the record file");
        writeln!(file, "{line}").expect("the record line");
    }
}

/// The same runs with the rules out: the contradictions exist, the predicate finds every pair the
/// text of section 8 finds (checked inside `contradicting_pairs`), and every double forge at one
/// height is one of them.
#[test]
fn p_f4_every_double_forge_made_by_taking_a_rule_out_is_a_contradiction() {
    let cases = env_u64("PF4_NV_CASES", 3_000);
    let base = env_u64("PF4_SEED", BASE_SEED);
    let h = Rules::HONEST;
    // (name, rules, whether the property needs contradictions from it)
    let mutants = [
        // the record is written after the block leaves: a crash between loses it
        (
            "record-after-send",
            Rules {
                record_before_send: false,
                ..h
            },
            true,
        ),
        // the view below the recorded prevoted height is signed on: both the skip and the check out
        (
            "no-view-guard-no-check",
            Rules {
                view_guard: false,
                final_check: false,
                ..h
            },
            true,
        ),
        // the previous forged height is the relay's word alone: the check out too
        (
            "prev-from-relay-no-check",
            Rules {
                live_prev: false,
                final_check: false,
                ..h
            },
            true,
        ),
        // the previous forged height out with the check on: the check reads the newest record
        // only, so a block signed below it (a relay on a shorter branch) contradicts an older
        // header and the check does not stop it: the live previous forged height is its own rule
        (
            "prev-from-relay",
            Rules {
                live_prev: false,
                ..h
            },
            true,
        ),
        // one layer out with the other on: the next one catches the fault, nothing contradicts
        (
            "no-view-guard",
            Rules {
                view_guard: false,
                ..h
            },
            false,
        ),
        (
            "no-check",
            Rules {
                final_check: false,
                ..h
            },
            false,
        ),
        // the restart rule out: a validator whose record is lost forges again from what the relay
        // says, and signs at a height it already signed at
        (
            "no-restart-rule",
            Rules {
                restart_rule: false,
                ..h
            },
            true,
        ),
    ];
    for (name, rules, needs) in mutants {
        let t = run_threads(base, 0, cases, rules, false, name);
        eprintln!(
            "P-F4 non-vacuity {name}: cases {cases} headers {} contradicting-pairs {} double-forges-at-one-height {}",
            t.signed, t.contradicting, t.doubles
        );
        if needs {
            assert!(t.contradicting > 0, "{name}: no contradiction was made");
            if name != "no-view-guard-no-check" {
                assert!(
                    t.doubles > 0,
                    "{name}: no double forge at one height was made"
                );
            }
        } else {
            assert_eq!(t.contradicting, 0, "{name}: the next rule did not catch it");
        }
    }
}

/// A run is a function of its seed: the same seed gives the same signed blocks.
#[test]
fn p_f4_a_run_is_reproduced_by_its_seed() {
    let scratch = scratch_base();
    for case in 0..50 {
        let seed = case_seed(BASE_SEED, case);
        let run = generate(seed);
        let a = play(&run, Rules::HONEST, seed, &scratch, "r1");
        let b = play(&run, Rules::HONEST, seed, &scratch, "r2");
        let ids = |o: &Outcome| {
            o.signed
                .iter()
                .map(|h| (h.validator, h.votes.height, *h.votes.block_id.as_bytes()))
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(&a), ids(&b));
    }
}
