//! The timeline of a live run and the loop that fires it.
//!
//! The scenarios of a run share one chain. Their steps are merged into one timeline: a step of a
//! file is ready when the step before it in its file has fired and the tip has reached its
//! trigger, and the ready steps fire in order of trigger height, then scenario, then position.
//! One step fires at a time (the generator posts from the first genesis account, whose nonce must
//! not be used by two calls at once). The loop talks to the run through [`Driver`], so the real
//! one starts processes and the tests put a stand-in behind it.

use std::collections::BTreeMap;

use super::flood::FloodEntry;
use super::rules;
use super::run::{Res, RunSpec, ScenarioId};
use crate::scenario_id::format::{Action, CheckSpec, ScenarioFile, StepSpec, Trigger};

/// What the generator's steps found, and what the records hold: what the checks read.
#[derive(Debug, Default, Clone)]
pub struct Facts {
    /// The result of each generator step, by scenario and step name.
    pub txgen: BTreeMap<(ScenarioId, String), TxgenResult>,
    /// The transactions the generator posted, as `(scenario, operation, sender)`, in order.
    pub posted: Vec<(ScenarioId, String, String)>,
    /// The same transactions with the step that posted them, as
    /// `(scenario, step, operation, sender)`, in order (see [`Facts::note_posted`]).
    pub posted_by_step: Vec<(ScenarioId, String, String, String)>,
    /// What generator steps that vote waited for before they posted, as `(scenario, step, text)`
    /// in the order they fired: the validators the node showed no attestation for and how long
    /// the step waited for them (see `parse_waited` of the driver).
    pub waits: Vec<(ScenarioId, String, String)>,
    /// The rows recorded by `record` steps, by label.
    pub records: BTreeMap<String, Record>,
    /// What each flood did, in the order the floods ended.
    pub floods: Vec<FloodEntry>,
}

impl Facts {
    /// Note a transaction that `step` of `scenario` posted: in the run's list and in the list that
    /// keeps the step.
    pub fn note_posted(&mut self, scenario: ScenarioId, step: &str, op: String, sender: String) {
        self.posted_by_step
            .push((scenario, step.to_owned(), op.clone(), sender.clone()));
        self.posted.push((scenario, op, sender));
    }
}

/// What a generator call did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxgenResult {
    /// Whether it exited 0 (for the negative sets: every refusal as expected).
    pub ok: bool,
    /// Its output lines.
    pub lines: Vec<String>,
}

/// A validator's ranking row at a height.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The height of the node's tip when it was recorded.
    pub height: u32,
    /// Its status.
    pub status: String,
    /// Its vote weight at the latest snapshot.
    pub weight: Option<u128>,
    /// The voters that carried weight.
    pub voters: Option<u128>,
}

/// What a check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// Whether it passed.
    pub ok: bool,
    /// What it found, in one line.
    pub detail: String,
}

impl Verdict {
    /// A pass.
    pub fn pass(detail: impl Into<String>) -> Verdict {
        Verdict {
            ok: true,
            detail: detail.into(),
        }
    }

    /// A failure.
    pub fn fail(detail: impl Into<String>) -> Verdict {
        Verdict {
            ok: false,
            detail: detail.into(),
        }
    }
}

/// A span of wall-clock time in which a scheduled fault may cost the chain a slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    /// What the fault is (`kill`, `stop`, `restart`, `partition`).
    pub kind: String,
    /// The nodes it touches.
    pub nodes: Vec<u32>,
    /// The start, in unix milliseconds.
    pub from_ms: i64,
    /// The end, in unix milliseconds, with the grace that follows a fault.
    pub to_ms: i64,
}

/// How many tries in a row to read the tip before the run is given up: a minute.
pub const TIP_RETRIES: u32 = 30;

/// The time after a fault ends in which its node may still miss a slot: three slots.
pub const GRACE_MS: i64 = 3 * rules::BLOCK_TIME as i64 * 1_000;

/// What a run does for the loop.
pub trait Driver {
    /// The wall clock, in unix milliseconds.
    fn now_ms(&self) -> i64;
    /// The height the run reads (the highest tip of the running nodes).
    fn tip(&mut self) -> Res<u32>;
    /// Wait.
    fn pause(&mut self, ms: u64);
    /// Do `action` of `scenario`'s step `step`, filling `facts`.
    fn act(
        &mut self,
        scenario: ScenarioId,
        step: &str,
        action: &Action,
        facts: &mut Facts,
    ) -> Res<()>;
    /// Evaluate `check`.
    fn check(&mut self, scenario: ScenarioId, check: &CheckSpec, facts: &Facts) -> Verdict;
}

/// What one step did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepReport {
    /// The scenario.
    pub scenario: ScenarioId,
    /// The step.
    pub step: String,
    /// The height of the tip when it fired, or `None` when it never did.
    pub fired_at: Option<u32>,
    /// The error of its action, if any.
    pub error: Option<String>,
    /// Each check's verdict, by kind.
    pub checks: Vec<(String, Verdict)>,
}

impl StepReport {
    /// Whether the step fired, its action worked and its checks passed.
    pub fn ok(&self) -> bool {
        self.fired_at.is_some() && self.error.is_none() && self.checks.iter().all(|(_, v)| v.ok)
    }
}

/// What a run's loop produced.
#[derive(Debug, Clone, Default)]
pub struct Outcome {
    /// Every step, in the order they fired (the ones that never fired last).
    pub steps: Vec<StepReport>,
    /// The fault windows.
    pub windows: Vec<Window>,
    /// What the steps found.
    pub facts: Facts,
    /// Why the loop ended before every step fired, if it did.
    pub aborted: Option<String>,
}

impl Outcome {
    /// `scenario <id>: pass|fail` for every scenario of the run, in order.
    pub fn verdict_lines(&self, ids: &[ScenarioId]) -> Vec<String> {
        ids.iter()
            .map(|id| {
                let mine: Vec<&StepReport> =
                    self.steps.iter().filter(|s| s.scenario == *id).collect();
                let pass = !mine.is_empty() && mine.iter().all(|s| s.ok());
                format!(
                    "scenario {}: {}",
                    id.label(),
                    if pass { "pass" } else { "fail" }
                )
            })
            .collect()
    }
}

/// The windows still open, by node and kind: the start and the nodes they touch.
type Open = BTreeMap<(u32, String), (i64, Vec<u32>)>;

struct Pending<'a> {
    scenario: ScenarioId,
    position: usize,
    spec: &'a StepSpec,
}

fn trigger_height(trigger: Trigger, previous: Option<u32>, seats: u32) -> Option<u32> {
    match trigger {
        Trigger::Height(h) => Some(h),
        Trigger::Round { round, end } => Some(if end {
            rules::last_height(round, seats)
        } else {
            rules::first_height(round, seats)
        }),
        Trigger::After(n) => previous.map(|p| p.saturating_add(n)),
    }
}

/// The height each step of `file` fires at when every step fires on its trigger height: a step
/// `afterBlocks` is counted from the step before it in the file. A file's first step is never
/// relative, so a step has no height here only for a file the format refuses. The loop counts
/// from the tip it saw when the step fired, which is later when the driver sees a block late;
/// these are the heights the plan shows.
pub fn nominal_heights(file: &ScenarioFile, seats: u32) -> Vec<(String, Option<u32>)> {
    let mut previous: Option<u32> = None;
    file.steps
        .iter()
        .map(|step| {
            let height = trigger_height(step.at, previous, seats);
            previous = height;
            (step.name.clone(), height)
        })
        .collect()
}

/// Fire the steps of `files` in `driver` until each has fired and the tip has reached `spec`'s
/// last height, or the run ends at that height with steps still waiting (they are reported as
/// never fired). `deadline_ms` is the wall-clock limit of the loop: a chain that has not reached
/// the last height by then ends the run aborted.
pub fn run<D: Driver>(
    driver: &mut D,
    spec: &RunSpec,
    files: &[ScenarioFile],
    deadline_ms: i64,
) -> Outcome {
    let seats = spec.seats();
    let end = spec.end_height();
    let mut out = Outcome::default();
    // The next unfired position and the height of the previous fire, per file.
    let mut cursor: Vec<(usize, Option<u32>)> = vec![(0, None); files.len()];
    let mut open: Open = BTreeMap::new();
    let mut failures = 0u32;
    loop {
        let tip = match driver.tip() {
            Ok(tip) => {
                failures = 0;
                tip
            }
            Err(error) => {
                failures += 1;
                if failures >= TIP_RETRIES {
                    out.aborted = Some(format!("no tip after {failures} tries: {error}"));
                    break;
                }
                driver.pause(2_000);
                continue;
            }
        };
        // The ready steps, by trigger height, scenario and position.
        let mut ready: Vec<(u32, Pending)> = Vec::new();
        for (file, (next, previous)) in files.iter().zip(&cursor) {
            if let Some(step) = file.steps.get(*next)
                && let Some(height) = trigger_height(step.at, *previous, seats)
                && height <= tip
            {
                ready.push((
                    height,
                    Pending {
                        scenario: file.id,
                        position: *next,
                        spec: step,
                    },
                ));
            }
        }
        ready.sort_by_key(|(h, p)| (*h, p.scenario, p.position));
        if let Some((_, pending)) = ready.into_iter().next() {
            let report = fire(driver, &pending, tip, &mut out, &mut open);
            let at = files.iter().position(|f| f.id == pending.scenario);
            if let Some(i) = at {
                cursor[i] = (pending.position + 1, Some(tip));
            }
            out.steps.push(report);
            continue;
        }
        let done = files
            .iter()
            .zip(&cursor)
            .all(|(f, (next, _))| *next >= f.steps.len());
        if done {
            // The steps are over, the run is not: it ends at the last height of its rounds, so
            // the chain goes on (the forgers keep forging) until the tip is there.
            if tip >= end {
                break;
            }
        } else if tip >= end && ready_never(files, &cursor, seats, end) {
            out.aborted = Some(format!(
                "the run reached height {end} with steps still waiting"
            ));
            break;
        }
        if driver.now_ms() > deadline_ms {
            out.aborted = Some("the run's time ran out".to_owned());
            break;
        }
        driver.pause(2_000);
    }
    // Close the windows still open (a fault never undone), and report what never fired.
    let now = driver.now_ms();
    for ((_, kind), (from, nodes)) in open {
        out.windows.push(Window {
            kind,
            nodes,
            from_ms: from,
            to_ms: now + GRACE_MS,
        });
    }
    for (file, (next, _)) in files.iter().zip(&cursor) {
        for step in file.steps.iter().skip(*next) {
            out.steps.push(StepReport {
                scenario: file.id,
                step: step.name.clone(),
                fired_at: None,
                error: Some("never fired".to_owned()),
                checks: Vec::new(),
            });
        }
    }
    out
}

/// Whether no waiting step can still fire at or below `end` (every waiting trigger is above it,
/// or relative to a step that can no longer fire in time).
fn ready_never(
    files: &[ScenarioFile],
    cursor: &[(usize, Option<u32>)],
    seats: u32,
    end: u32,
) -> bool {
    files
        .iter()
        .zip(cursor)
        .all(|(file, (next, previous))| match file.steps.get(*next) {
            None => true,
            Some(step) => trigger_height(step.at, *previous, seats).is_none_or(|h| h > end),
        })
}

fn fire<D: Driver>(
    driver: &mut D,
    pending: &Pending<'_>,
    tip: u32,
    out: &mut Outcome,
    open: &mut Open,
) -> StepReport {
    let mut report = StepReport {
        scenario: pending.scenario,
        step: pending.spec.name.clone(),
        fired_at: Some(tip),
        error: None,
        checks: Vec::new(),
    };
    if let Some(action) = &pending.spec.action {
        let before = driver.now_ms();
        let floods_before = out.facts.floods.len();
        let result = driver.act(pending.scenario, &pending.spec.name, action, &mut out.facts);
        let after = driver.now_ms();
        if let Err(error) = result {
            report.error = Some(error);
        }
        windows(action, (before, after), floods_before, out, open);
    }
    for check in &pending.spec.checks {
        let verdict = driver.check(pending.scenario, check, &out.facts);
        report.checks.push((check.kind.clone(), verdict));
    }
    report
}

/// Open and close the fault windows an action implies.
fn windows(
    action: &Action,
    (before, after): (i64, i64),
    floods_before: usize,
    out: &mut Outcome,
    open: &mut Open,
) {
    match action {
        Action::Stop { node, kill, .. } => {
            let kind = if *kill { "kill" } else { "stop" };
            open.insert((*node, kind.to_owned()), (before, vec![*node]));
        }
        Action::Start { node, .. } => close(*node, after, out, open),
        Action::Restart { node, .. } => {
            out.windows.push(Window {
                kind: "restart".to_owned(),
                nodes: vec![*node],
                from_ms: before,
                to_ms: after + GRACE_MS,
            });
        }
        Action::Partition { groups } => {
            // The side that is not the largest is the one that loses its slots.
            let mut sides = groups.clone();
            sides.sort_by_key(Vec::len);
            let nodes: Vec<u32> = sides.iter().rev().skip(1).flatten().copied().collect();
            restarts(before, after, out);
            open.insert((0, "partition".to_owned()), (before, nodes));
        }
        Action::Heal => {
            restarts(before, after, out);
            close(0, after, out, open);
        }
        Action::FloodStop => {
            // Only the report this action added: one that failed to end a flood adds none.
            let ended: Vec<FloodEntry> = out.facts.floods[floods_before..].to_vec();
            for entry in &ended {
                flood_windows(entry, out);
            }
        }
        _ => {}
    }
}

/// The windows of a flood: one for each wave, over the nodes that host the forgers the wave aimed
/// at (not the sentries it loaded), with the grace that follows a fault. A slot missed inside one is
/// the measurement of the flood and is counted in the record; a slot missed anywhere else still
/// fails the run.
pub fn flood_windows(entry: &FloodEntry, out: &mut Outcome) {
    // A wave with no host would read as a window over every node, and a wave in which no request
    // was answered flooded nobody: neither excuses a missed slot.
    for wave in entry
        .report
        .waves
        .iter()
        .filter(|w| !w.hosts.is_empty() && w.answered > 0)
    {
        out.windows.push(Window {
            kind: "flood".to_owned(),
            nodes: wave.hosts.clone(),
            from_ms: wave.from_ms,
            to_ms: wave.to_ms + GRACE_MS,
        });
    }
}

/// A cut or a heal restarts every relay one after another: a forger whose relay is down cannot
/// publish, so the slots of every node may be lost while it lasts.
fn restarts(before: i64, after: i64, out: &mut Outcome) {
    out.windows.push(Window {
        kind: "restart-all".to_owned(),
        nodes: Vec::new(),
        from_ms: before,
        to_ms: after + GRACE_MS,
    });
}

fn close(node: u32, after: i64, out: &mut Outcome, open: &mut Open) {
    let keys: Vec<(u32, String)> = open.keys().filter(|(n, _)| *n == node).cloned().collect();
    for key in keys {
        if let Some((from, nodes)) = open.remove(&key) {
            out.windows.push(Window {
                kind: key.1,
                nodes,
                from_ms: from,
                to_ms: after + GRACE_MS,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_id::run::{RunId, RunSpec};

    /// A run that advances one block per poll and records what it was asked.
    struct Fake {
        tip: u32,
        now: i64,
        acted: Vec<String>,
        fail_checks: bool,
        tip_errors: u32,
    }

    impl Driver for Fake {
        fn now_ms(&self) -> i64 {
            self.now
        }
        fn tip(&mut self) -> Res<u32> {
            if self.tip_errors > 0 {
                self.tip_errors -= 1;
                return Err("no node answered".into());
            }
            Ok(self.tip)
        }
        fn pause(&mut self, ms: u64) {
            self.tip += 2;
            self.now += i64::try_from(ms).unwrap_or(0);
        }
        fn act(
            &mut self,
            scenario: ScenarioId,
            step: &str,
            action: &Action,
            _: &mut Facts,
        ) -> Res<()> {
            self.acted.push(
                format!("{}:{step}@{}:{action:?}", scenario.label(), self.tip)
                    .chars()
                    .take(60)
                    .collect(),
            );
            Ok(())
        }
        fn check(&mut self, _: ScenarioId, _: &CheckSpec, _: &Facts) -> Verdict {
            if self.fail_checks {
                Verdict::fail("no")
            } else {
                Verdict::pass("yes")
            }
        }
    }

    fn file(id: &str, steps: &str) -> ScenarioFile {
        ScenarioFile::parse(&format!(
            "{{\"id\":\"{id}\",\"title\":\"t\",\"run\":\"id-a\",\"steps\":[{steps}]}}"
        ))
        .unwrap()
    }

    const KILL: &str = r#"{"name":"kill","at":{"height":10},"do":{"action":"stop","node":2,"role":"forger","kill":true}},
        {"name":"back","at":{"afterBlocks":5},"do":{"action":"start","node":2,"role":"forger"}},
        {"name":"agree","at":{"afterBlocks":3},"check":[{"kind":"nodes-agree","within":1}]}"#;

    fn spec() -> RunSpec {
        RunSpec::standard(RunId::IdA)
    }

    #[test]
    fn the_nominal_heights_count_each_relative_step_from_the_step_before_it() {
        let f = file(
            "S-ID-L01",
            r#"{"name":"kill","at":{"height":10},"check":[{"kind":"nodes-agree","within":1}]},
            {"name":"back","at":{"afterBlocks":5},"check":[{"kind":"nodes-agree","within":1}]},
            {"name":"round-end","at":{"round":2,"position":"end"},"check":[{"kind":"nodes-agree","within":1}]},
            {"name":"after","at":{"afterBlocks":3},"check":[{"kind":"nodes-agree","within":1}]}"#,
        );
        let got = nominal_heights(&f, 53);
        let names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["kill", "back", "round-end", "after"]);
        let heights: Vec<Option<u32>> = got.iter().map(|(_, h)| *h).collect();
        assert_eq!(heights, [Some(10), Some(15), Some(106), Some(109)]);
    }

    /// A driver whose flood steps keep a report in the facts, as the real one does.
    struct Flooding(Fake);

    impl Driver for Flooding {
        fn now_ms(&self) -> i64 {
            self.0.now_ms()
        }
        fn tip(&mut self) -> Res<u32> {
            self.0.tip()
        }
        fn pause(&mut self, ms: u64) {
            self.0.pause(ms);
        }
        fn act(
            &mut self,
            scenario: ScenarioId,
            step: &str,
            action: &Action,
            facts: &mut Facts,
        ) -> Res<()> {
            use crate::live_id::flood::{FloodPlan, FloodReport, Wave};
            if matches!(action, Action::FloodStop) {
                let wave = |slot: u64, hosts: Vec<u32>| Wave {
                    slot,
                    from_ms: 1_000_000 + slot as i64 * 8_000,
                    to_ms: 1_000_000 + (slot as i64 + 1) * 8_000,
                    answered: if slot == 2 { 0 } else { 10 },
                    hosts,
                    loaded: vec![9],
                };
                facts.floods.push(FloodEntry {
                    scenario,
                    step: step.to_owned(),
                    report: FloodReport {
                        plan: FloodPlan::new(2, 2, 2, 5).unwrap(),
                        sentries: true,
                        // The second wave aimed at no host, the third was never answered: neither
                        // may become a window.
                        waves: vec![wave(0, vec![2, 5]), wave(1, Vec::new()), wave(2, vec![3])],
                        stats: BTreeMap::new(),
                        started_ms: 1_000_000,
                        ended_ms: 1_016_000,
                        stopped_early: false,
                        panicked: 0,
                    },
                });
            }
            Ok(())
        }
        fn check(&mut self, s: ScenarioId, c: &CheckSpec, f: &Facts) -> Verdict {
            self.0.check(s, c, f)
        }
    }

    #[test]
    fn a_flood_stop_makes_a_window_for_each_wave_over_the_hosts_the_wave_aimed_at() {
        let files = vec![file(
            "S-ID-L01",
            r#"{"name":"off","at":{"height":4},"do":{"action":"floodStop"}}"#,
        )];
        let mut d = Flooding(Fake {
            tip: 2,
            now: 1_000_000,
            acted: Vec::new(),
            fail_checks: false,
            tip_errors: 0,
        });
        let out = run(&mut d, &spec(), &files, i64::MAX);
        assert!(out.steps.iter().all(StepReport::ok));
        assert_eq!(out.facts.floods.len(), 1);
        assert_eq!(
            out.windows.len(),
            1,
            "a wave with no host and a wave nobody answered make none"
        );
        let w = &out.windows[0];
        assert_eq!((w.kind.as_str(), w.nodes.clone()), ("flood", vec![2, 5]));
        assert_eq!((w.from_ms, w.to_ms), (1_000_000, 1_008_000 + GRACE_MS));
    }

    #[test]
    fn steps_fire_in_order_with_relative_triggers_and_a_window_is_made_from_a_kill() {
        let files = vec![file("S-ID-L01", KILL)];
        let mut d = Fake {
            tip: 2,
            now: 1_000_000,
            acted: Vec::new(),
            fail_checks: false,
            tip_errors: 0,
        };
        let out = run(&mut d, &spec(), &files, i64::MAX);
        assert_eq!(out.aborted, None);
        let fired: Vec<(String, Option<u32>)> = out
            .steps
            .iter()
            .map(|s| (s.step.clone(), s.fired_at))
            .collect();
        assert_eq!(fired.len(), 3);
        assert!(fired[0].1.unwrap() >= 10, "{fired:?}");
        assert!(fired[1].1.unwrap() >= fired[0].1.unwrap() + 5);
        assert!(fired[2].1.unwrap() >= fired[1].1.unwrap() + 3);
        assert_eq!(out.windows.len(), 1);
        assert_eq!(
            (out.windows[0].kind.as_str(), out.windows[0].nodes.clone()),
            ("kill", vec![2])
        );
        assert!(out.windows[0].to_ms - out.windows[0].from_ms >= GRACE_MS);
        assert!(out.steps.iter().all(StepReport::ok));
        assert_eq!(
            out.verdict_lines(&[ScenarioId(1)]),
            vec!["scenario S-ID-L01: pass".to_owned()]
        );
    }

    #[test]
    fn a_tip_that_cannot_be_read_for_a_while_is_waited_for_and_one_that_never_can_ends_the_run() {
        let files = vec![file("S-ID-L01", KILL)];
        let mut d = Fake {
            tip: 2,
            now: 0,
            acted: Vec::new(),
            fail_checks: false,
            tip_errors: TIP_RETRIES - 1,
        };
        let out = run(&mut d, &spec(), &files, i64::MAX);
        assert_eq!(out.aborted, None);
        assert!(out.steps.iter().all(StepReport::ok));
        let mut d = Fake {
            tip: 2,
            now: 0,
            acted: Vec::new(),
            fail_checks: false,
            tip_errors: u32::MAX,
        };
        let out = run(&mut d, &spec(), &files, i64::MAX);
        assert!(
            out.aborted
                .as_deref()
                .unwrap()
                .starts_with("no tip after 30 tries")
        );
        assert!(out.steps.iter().all(|s| s.fired_at.is_none()));
    }

    #[test]
    fn a_failed_check_fails_its_scenario_only() {
        let files = vec![
            file("S-ID-L01", KILL),
            file(
                "S-ID-L02",
                r#"{"name":"a","at":{"height":4},"check":[{"kind":"x"}]}"#,
            ),
        ];
        let mut d = Fake {
            tip: 2,
            now: 0,
            acted: Vec::new(),
            fail_checks: true,
            tip_errors: 0,
        };
        let out = run(&mut d, &spec(), &files, i64::MAX);
        let lines = out.verdict_lines(&[ScenarioId(1), ScenarioId(2)]);
        assert_eq!(
            lines,
            vec![
                "scenario S-ID-L01: fail".to_owned(),
                "scenario S-ID-L02: fail".to_owned()
            ]
        );
    }

    #[test]
    fn steps_at_the_same_height_fire_by_scenario_and_one_at_a_time() {
        let files = vec![
            file(
                "S-ID-L03",
                r#"{"name":"b","at":{"height":6},"do":{"action":"heal"}}"#,
            ),
            file(
                "S-ID-L02",
                r#"{"name":"a","at":{"height":6},"do":{"action":"heal"}}"#,
            ),
        ];
        let mut d = Fake {
            tip: 2,
            now: 0,
            acted: Vec::new(),
            fail_checks: false,
            tip_errors: 0,
        };
        let out = run(&mut d, &spec(), &files, i64::MAX);
        assert_eq!(out.steps[0].scenario, ScenarioId(2));
        assert_eq!(out.steps[1].scenario, ScenarioId(3));
    }

    #[test]
    fn a_run_whose_steps_have_all_fired_goes_on_until_the_tip_reaches_the_end() {
        let files = vec![file(
            "S-ID-L01",
            r#"{"name":"early","at":{"height":6},"check":[{"kind":"x"}]}"#,
        )];
        let mut d = Fake {
            tip: 2,
            now: 0,
            acted: Vec::new(),
            fail_checks: false,
            tip_errors: 0,
        };
        let out = run(&mut d, &spec(), &files, i64::MAX);
        assert_eq!(out.aborted, None);
        assert_eq!(out.steps[0].fired_at, Some(6));
        assert!(
            d.tip >= spec().end_height(),
            "the run ended at {} with the end at {}",
            d.tip,
            spec().end_height()
        );
    }

    #[test]
    fn a_chain_that_does_not_reach_the_end_in_time_ends_the_run_aborted() {
        let files = vec![file(
            "S-ID-L01",
            r#"{"name":"early","at":{"height":6},"check":[{"kind":"x"}]}"#,
        )];
        let mut d = Fake {
            tip: 2,
            now: 0,
            acted: Vec::new(),
            fail_checks: false,
            tip_errors: 0,
        };
        let out = run(&mut d, &spec(), &files, 20_000);
        assert_eq!(out.aborted.as_deref(), Some("the run's time ran out"));
        assert!(d.tip < spec().end_height());
    }

    #[test]
    fn a_step_past_the_end_of_the_run_never_fires() {
        let files = vec![file(
            "S-ID-L01",
            r#"{"name":"late","at":{"height":900},"check":[{"kind":"x"}]}"#,
        )];
        let mut d = Fake {
            tip: 2,
            now: 0,
            acted: Vec::new(),
            fail_checks: false,
            tip_errors: 0,
        };
        let out = run(&mut d, &spec(), &files, i64::MAX);
        assert!(out.aborted.as_deref().unwrap().contains("still waiting"));
        assert_eq!(out.steps[0].fired_at, None);
        assert_eq!(
            out.verdict_lines(&[ScenarioId(1)]),
            vec!["scenario S-ID-L01: fail".to_owned()]
        );
    }

    #[test]
    fn a_partition_loses_the_slots_of_the_smaller_side_and_closes_at_the_heal() {
        let files = vec![file(
            "S-ID-L12",
            r#"{"name":"cut","at":{"height":8},"do":{"action":"partition","groups":[[1,2,3],[4,5]]}},
               {"name":"heal","at":{"afterBlocks":20},"do":{"action":"heal"}}"#,
        )];
        let mut d = Fake {
            tip: 2,
            now: 0,
            acted: Vec::new(),
            fail_checks: false,
            tip_errors: 0,
        };
        let out = run(&mut d, &spec(), &files, i64::MAX);
        let part = out.windows.iter().find(|w| w.kind == "partition").unwrap();
        assert!(part.to_ms > part.from_ms);
        assert_eq!(part.nodes, vec![4, 5]);
        let all: Vec<&Window> = out
            .windows
            .iter()
            .filter(|w| w.kind == "restart-all")
            .collect();
        assert_eq!(
            all.len(),
            2,
            "the cut and the heal each restart every relay"
        );
        assert!(all.iter().all(|w| w.nodes.is_empty()));
    }
}
