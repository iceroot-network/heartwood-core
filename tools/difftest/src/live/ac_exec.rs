//! The timeline of a live run of the asset release and the loop that fires it.
//!
//! The scenario files of a run share one chain. A step of a file is ready when the step before it
//! in its file has fired and the tip has reached its trigger; the ready steps fire in order of
//! trigger height, then file, then position, one at a time (the generator posts from accounts
//! whose nonces must not be used by two calls at once). The recipe's driver steps that are not
//! the generator's or the scenarios' (the fork drill's claim) are timed the same way.
//!
//! A trigger is a lower bound: a step fires when the observed tip first reaches it. The block at
//! which the release takes effect is read from the chain by the driver ([`Moment::effective`]);
//! until the chain shows it the driver gives the nominal first block of the activation round.
//!
//! The loop talks to the run through [`AcDriver`], so the real one ([`super::ac_run`]) starts
//! processes and the tests put a stand-in behind it.

use std::collections::{BTreeMap, BTreeSet};

use super::ac_checks::{self, Facts, Moment};
use super::ac_plan::DriverStep;
use super::exec::Verdict;
use super::rules;
use super::run::Res;
use crate::scenario_id::ac_format::{AcScenario, AcStep, AcTrigger};
use crate::scenario_id::format::{Action, CheckSpec};

/// How many tries in a row to read the moment before the run is given up: a minute.
pub const TIP_RETRIES: u32 = 30;

/// What a run does for the loop.
pub trait AcDriver {
    /// The wall clock, in unix milliseconds.
    fn now_ms(&self) -> i64;
    /// Wait.
    fn pause(&mut self, ms: u64);
    /// The tip, the block at which the release takes effect and the slot of the next block.
    fn moment(&mut self) -> Res<Moment>;
    /// Do `action` (its placeholders filled in) of `step` of `scenario`, filling `facts`.
    fn act(
        &mut self,
        scenario: &AcScenario,
        step: &AcStep,
        action: &Action,
        moment: &Moment,
        facts: &mut Facts,
    ) -> Res<()>;
    /// Evaluate `check` (its placeholders filled in).
    fn check(&mut self, scenario: &AcScenario, check: &CheckSpec, facts: &Facts) -> Verdict;
    /// Do the recipe's driver step `step`.
    fn driver_step(&mut self, step: &DriverStep, moment: &Moment, facts: &mut Facts) -> Res<()>;
}

/// What one step did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepReport {
    /// The scenario's label, or `driver` for a driver step of the recipe.
    pub scenario: String,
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
    /// What the generator printed.
    pub facts: Facts,
    /// Why the loop ended before every step fired, if it did.
    pub aborted: Option<String>,
}

impl Outcome {
    /// The report lines of the run: `PASS: <scenario>: N steps` or `FAILED: <scenario>: <first
    /// failure>` for every scenario in `labels`, in order, and a `FAILED:` line when the loop was
    /// aborted. A scenario with no step that fired is a failure, never a pass.
    pub fn lines(&self, labels: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        for label in labels {
            let mine: Vec<&StepReport> =
                self.steps.iter().filter(|s| &s.scenario == label).collect();
            match mine.iter().find(|s| !s.ok()) {
                _ if mine.is_empty() => out.push(format!("FAILED: {label}: no step fired")),
                Some(bad) => out.push(format!("FAILED: {label}: {}", describe(bad))),
                None => out.push(format!("PASS: {label}: {} steps", mine.len())),
            }
        }
        let driver: Vec<&StepReport> = self
            .steps
            .iter()
            .filter(|s| s.scenario == "driver")
            .collect();
        if let Some(bad) = driver.iter().find(|s| !s.ok()) {
            out.push(format!("FAILED: driver: {}", describe(bad)));
        } else if !driver.is_empty() {
            out.push(format!("PASS: driver: {} steps", driver.len()));
        }
        if let Some(why) = &self.aborted {
            out.push(format!("FAILED: the run was aborted: {why}"));
        }
        out
    }
}

fn describe(step: &StepReport) -> String {
    if step.fired_at.is_none() {
        return format!("step {:?} never fired", step.step);
    }
    if let Some(error) = &step.error {
        return format!("step {:?}: {error}", step.step);
    }
    match step.checks.iter().find(|(_, v)| !v.ok) {
        Some((kind, verdict)) => format!("step {:?}: check {kind}: {}", step.step, verdict.detail),
        None => format!("step {:?}", step.step),
    }
}

/// The height a trigger fires at: `previous` is the tip when the step before it in its file fired,
/// `effective` the block at which the release takes effect. `None` when the trigger is relative to
/// something that has not happened.
pub fn trigger_height(
    at: AcTrigger,
    previous: Option<u32>,
    effective: Option<u32>,
    seats: u32,
) -> Option<u32> {
    match at {
        AcTrigger::Height(h) => Some(h),
        AcTrigger::Round { round, end } => Some(if end {
            rules::last_height(round, seats)
        } else {
            rules::first_height(round, seats)
        }),
        AcTrigger::After(n) => previous.map(|p| p.saturating_add(n)),
        AcTrigger::Activation(n) => {
            let base = i64::from(effective?);
            u32::try_from((base + i64::from(n)).max(1)).ok()
        }
    }
}

/// When a recipe's driver step runs, as `(round, blocks after the round's first block)`; `None`
/// for a step that runs before the forgers start (the driver does those at bring-up).
pub fn parse_when(when: &str) -> Res<Option<(u32, u32)>> {
    if when == "before-forgers" {
        return Ok(None);
    }
    // `round R start + K block` (the plural `blocks` too).
    let words: Vec<&str> = when.split_whitespace().collect();
    let bad = || {
        format!(
            "the driver step's time {when:?} is not `before-forgers` or `round R start + K block`"
        )
    };
    match words.as_slice() {
        ["round", round, "start", "+", blocks, unit] if unit.starts_with("block") => Ok(Some((
            round.parse().map_err(|_| bad())?,
            blocks.parse().map_err(|_| bad())?,
        ))),
        _ => Err(bad()),
    }
}

struct Ready<'a> {
    height: u32,
    file: usize,
    position: usize,
    what: What<'a>,
}

enum What<'a> {
    Step(&'a AcStep),
    Driver(usize),
}

/// Fire the steps of `files` and the driver steps of the recipe in `driver` until each has fired
/// and the tip has reached `end`, or the run ends at `end` with steps still waiting (they are
/// reported as never fired). `deadline_ms` is the wall-clock limit of the loop: a chain that has
/// not reached `end` by then ends the run aborted.
pub fn run<D: AcDriver>(
    driver: &mut D,
    files: &[AcScenario],
    driver_steps: &[DriverStep],
    end: u32,
    seats: u32,
    deadline_ms: i64,
) -> Outcome {
    let mut out = Outcome::default();
    // Driver steps that run after the forgers start, with the height they fire at.
    let mut later: Vec<(usize, u32, bool)> = Vec::new();
    for (i, step) in driver_steps.iter().enumerate() {
        match parse_when(&step.when) {
            Ok(Some((round, plus))) => {
                later.push((
                    i,
                    rules::first_height(round, seats).saturating_add(plus),
                    false,
                ));
            }
            Ok(None) => {}
            Err(error) => {
                out.aborted = Some(error);
                return out;
            }
        }
    }
    let mut cursor: Vec<(usize, Option<u32>)> = vec![(0, None); files.len()];
    // The steps that have fired, as `label/step`: what a step's `after` waits for.
    let mut fired: BTreeSet<String> = BTreeSet::new();
    // The steps of the files this run carries: an `after` naming a step of a file the run does
    // not carry (a scenario of another milestone) waits for nothing.
    let known: BTreeSet<String> = files
        .iter()
        .flat_map(|f| {
            f.steps
                .iter()
                .map(move |s| format!("{}/{}", f.id.label(), s.name))
        })
        .collect();
    let mut failures = 0u32;
    loop {
        let moment = match driver.moment() {
            Ok(m) => {
                failures = 0;
                m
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
        let tip = moment.tip;
        let mut ready: Vec<Ready> = Vec::new();
        for (index, (file, (next, previous))) in files.iter().zip(&cursor).enumerate() {
            if let Some(step) = file.steps.get(*next)
                && let Some(height) = trigger_height(step.at, *previous, moment.effective, seats)
                && height <= tip
                && after_met(step, &fired, &known)
            {
                ready.push(Ready {
                    height,
                    file: index,
                    position: *next,
                    what: What::Step(step),
                });
            }
        }
        for (i, height, fired) in &later {
            if !fired && *height <= tip {
                ready.push(Ready {
                    height: *height,
                    file: files.len(),
                    position: *i,
                    what: What::Driver(*i),
                });
            }
        }
        ready.sort_by_key(|r| (r.height, r.file, r.position));
        if let Some(pick) = ready.into_iter().next() {
            match pick.what {
                What::Step(step) => {
                    let file = &files[pick.file];
                    let report = fire_step(driver, file, step, &moment, &mut out.facts);
                    cursor[pick.file] = (pick.position + 1, Some(tip));
                    fired.insert(format!("{}/{}", file.id.label(), step.name));
                    out.steps.push(report);
                }
                What::Driver(i) => {
                    let step = &driver_steps[i];
                    let error = driver
                        .driver_step(step, &moment, &mut out.facts)
                        .err()
                        .map(|e| e.to_string());
                    if let Some(entry) = later.iter_mut().find(|(n, _, _)| *n == i) {
                        entry.2 = true;
                    }
                    out.steps.push(StepReport {
                        scenario: "driver".to_owned(),
                        step: step.name.clone(),
                        fired_at: Some(tip),
                        error,
                        checks: Vec::new(),
                    });
                }
            }
            continue;
        }
        let done = files
            .iter()
            .zip(&cursor)
            .all(|(f, (next, _))| *next >= f.steps.len())
            && later.iter().all(|(_, _, fired)| *fired);
        if done {
            if tip >= end {
                break;
            }
        } else if tip >= end
            && nothing_can_fire(files, &cursor, &fired, &known, seats, moment.effective, end)
        {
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
    for (file, (next, _)) in files.iter().zip(&cursor) {
        for step in file.steps.iter().skip(*next) {
            out.steps.push(StepReport {
                scenario: file.id.label(),
                step: step.name.clone(),
                fired_at: None,
                error: Some("never fired".to_owned()),
                checks: Vec::new(),
            });
        }
    }
    for (i, _, fired) in &later {
        if !fired {
            out.steps.push(StepReport {
                scenario: "driver".to_owned(),
                step: driver_steps[*i].name.clone(),
                fired_at: None,
                error: Some("never fired".to_owned()),
                checks: Vec::new(),
            });
        }
    }
    out
}

/// Whether no waiting step can fire at a tip that has reached `end`: a step is waiting for a
/// trigger above `end`, or for a relative trigger whose base has not fired.
/// Whether every step `step` names in its `after` has fired (a step the run does not carry is not waited for).
fn after_met(step: &AcStep, fired: &BTreeSet<String>, known: &BTreeSet<String>) -> bool {
    step.after
        .iter()
        .all(|r| !known.contains(r) || fired.contains(r))
}

fn nothing_can_fire(
    files: &[AcScenario],
    cursor: &[(usize, Option<u32>)],
    fired: &BTreeSet<String>,
    known: &BTreeSet<String>,
    seats: u32,
    effective: Option<u32>,
    end: u32,
) -> bool {
    files.iter().zip(cursor).all(|(file, (next, previous))| {
        file.steps.get(*next).is_none_or(|step| {
            !after_met(step, fired, known)
                || trigger_height(step.at, *previous, effective, seats).is_none_or(|h| h > end)
        })
    })
}

fn fire_step<D: AcDriver>(
    driver: &mut D,
    file: &AcScenario,
    step: &AcStep,
    moment: &Moment,
    facts: &mut Facts,
) -> StepReport {
    let mut report = StepReport {
        scenario: file.id.label(),
        step: step.name.clone(),
        fired_at: Some(moment.tip),
        error: None,
        checks: Vec::new(),
    };
    if let Some(action) = &step.action {
        let filled = match fill(action, moment, facts) {
            Ok(a) => driver.act(file, step, &a, moment, facts),
            Err(error) => Err(error),
        };
        if let Err(error) = filled {
            report.error = Some(error);
        }
    }
    // The checks read the chain after the action: the moment is read again.
    let after = driver.moment().unwrap_or(*moment);
    for check in &step.checks {
        let verdict = match ac_checks::resolve_check(check, &after, facts) {
            Ok(resolved) => driver.check(file, &resolved, facts),
            Err(error) => Verdict::fail(error),
        };
        report.checks.push((check.kind.clone(), verdict));
    }
    report
}

/// `action` with the placeholders of a generator step's arguments filled in.
fn fill(action: &Action, moment: &Moment, facts: &Facts) -> Res<Action> {
    match action {
        Action::Txgen {
            stage,
            args,
            node,
            part,
        } => Ok(Action::Txgen {
            stage: stage.clone(),
            args: ac_checks::resolve(args, moment, facts)?,
            node: *node,
            part: part.clone(),
        }),
        other => Ok(other.clone()),
    }
}

/// The refusal codes a generator step's output shows, from the lines that agreed: a line of the
/// negative set, `<n> TAB <operation> TAB expected Some("code") TAB got Some("code") TAB ok`, and a
/// line of `asset-builder-refusals`, `asset-builder-refusals TAB <case> TAB expected "code" TAB got
/// "code" TAB ok` (a case the builder accepts, `accepted`, shows no refusal).
pub fn refusal_codes(output: &str) -> Vec<String> {
    let mut codes = Vec::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        let code = match fields.as_slice() {
            ["asset-builder-refusals", _, _, got, "ok"] => got
                .strip_prefix("got \"")
                .and_then(|rest| rest.strip_suffix('"'))
                .filter(|code| *code != "accepted"),
            [_, _, _, got, "ok"] => got
                .strip_prefix("got Some(\"")
                .and_then(|rest| rest.strip_suffix("\")")),
            _ => None,
        };
        if let Some(code) = code {
            codes.push(code.to_owned());
        }
    }
    codes
}

/// How many lines of a negative set the node admitted where a refusal was expected (`<n> TAB
/// <operation> TAB expected .. TAB got Some("accepted") TAB MISMATCH`).
pub fn admitted_in_refused_set(output: &str) -> u64 {
    let n = output
        .lines()
        .filter(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            matches!(fields.as_slice(), [_, _, expected, got, _]
                if *got == "got Some(\"accepted\")" && expected.starts_with("expected Some("))
        })
        .count();
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The blocks an awaited phase of a generator step took, as the step printed them (`fact TAB measured
/// TAB <phase> TAB <blocks>`); the largest such figure of `phase`, so a bound is judged against the
/// worst measure a step printed and not the first.
pub fn printed_measure(output: &str, phase: &str) -> Option<u64> {
    output
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                ["fact", "measured", name, value] if *name == phase => value.parse().ok(),
                _ => None,
            }
        })
        .max()
}

/// The codes each generator step showed, by `(scenario, step)`.
pub type Codes = BTreeMap<(String, String), Vec<String>>;

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;
    use crate::scenario_id::ac_format::AcScenario;

    /// A chain that grows one block each time the loop pauses, and records what fired.
    struct Stand {
        tip: u32,
        effective: Option<u32>,
        now: i64,
        log: Vec<String>,
        fail_step: Option<String>,
        verdicts: VecDeque<bool>,
        /// The blocks a stage takes to confirm (the single-step loop is held for them).
        lags: BTreeMap<String, u32>,
    }

    impl Stand {
        fn new() -> Stand {
            Stand {
                tip: 1,
                effective: Some(54),
                now: 0,
                log: Vec::new(),
                fail_step: None,
                verdicts: VecDeque::new(),
                lags: BTreeMap::new(),
            }
        }
    }

    impl AcDriver for Stand {
        fn now_ms(&self) -> i64 {
            self.now
        }
        fn pause(&mut self, _ms: u64) {
            self.tip += 1;
            self.now += 8_000;
        }
        fn moment(&mut self) -> Res<Moment> {
            Ok(Moment {
                effective: self.effective,
                tip: self.tip,
                slot: Some(self.tip),
            })
        }
        fn act(
            &mut self,
            _scenario: &AcScenario,
            step: &AcStep,
            action: &Action,
            _moment: &Moment,
            facts: &mut Facts,
        ) -> Res<()> {
            if let Action::Txgen { stage, args, .. } = action {
                self.log.push(format!(
                    "{}@{} {stage} {}",
                    step.name,
                    self.tip,
                    args.join(" ")
                ));
                facts.note_output(&format!("fact\tasset\tmain\t{}", "ab".repeat(32)));
                if let Some(lag) = self.lags.get(stage) {
                    self.tip += lag;
                    self.now += i64::from(*lag) * 8_000;
                }
            }
            if self.fail_step.as_deref() == Some(step.name.as_str()) {
                return Err("the stage failed".to_owned());
            }
            Ok(())
        }
        fn check(&mut self, _s: &AcScenario, check: &CheckSpec, _f: &Facts) -> Verdict {
            match self.verdicts.pop_front() {
                Some(false) => Verdict::fail(format!("{} failed", check.kind)),
                _ => Verdict::pass("ok"),
            }
        }
        fn driver_step(&mut self, step: &DriverStep, moment: &Moment, _f: &mut Facts) -> Res<()> {
            self.log
                .push(format!("driver {}@{}", step.name, moment.tip));
            Ok(())
        }
    }

    fn file(text: &str) -> AcScenario {
        AcScenario::parse(text).unwrap()
    }

    const ONE: &str = r#"{
      "id": "S-AC1-01", "title": "t", "run": "ac-1",
      "steps": [
        {"name": "early", "at": {"activation": -2},
         "do": {"action": "txgen", "stage": "asset-early", "node": 1, "part": "early",
                "args": ["--activation", "@activation", "--tip", "@tip+3"]}},
        {"name": "created", "at": {"afterBlocks": 6},
         "do": {"action": "txgen", "stage": "asset-create", "node": 1, "part": "early",
                "args": ["--asset", "@fact:asset:main"]},
         "check": [{"kind": "nodes-agree", "within": 1}]},
        {"name": "late", "at": {"round": 2, "position": "end"}, "check": [{"kind": "nodes-agree", "within": 1}]}
      ]
    }"#;

    fn step(name: &str, when: &str) -> DriverStep {
        DriverStep {
            when: when.to_owned(),
            name: name.to_owned(),
            does: "x".to_owned(),
            needs: None,
        }
    }

    #[test]
    fn the_triggers_are_heights_rounds_blocks_after_and_blocks_from_the_activation() {
        let t = |at, prev, eff| trigger_height(at, prev, eff, 53);
        assert_eq!(t(AcTrigger::Height(7), None, None), Some(7));
        assert_eq!(
            t(
                AcTrigger::Round {
                    round: 2,
                    end: false
                },
                None,
                None
            ),
            Some(54)
        );
        assert_eq!(
            t(
                AcTrigger::Round {
                    round: 2,
                    end: true
                },
                None,
                None
            ),
            Some(106)
        );
        assert_eq!(t(AcTrigger::After(6), Some(52), None), Some(58));
        assert_eq!(t(AcTrigger::After(6), None, None), None);
        assert_eq!(t(AcTrigger::Activation(-2), None, Some(54)), Some(52));
        assert_eq!(t(AcTrigger::Activation(3), None, Some(54)), Some(57));
        assert_eq!(t(AcTrigger::Activation(-2), None, None), None);
        assert_eq!(t(AcTrigger::Activation(-100), None, Some(54)), Some(1));
    }

    #[test]
    fn the_time_of_a_driver_step_is_read_or_refused() {
        assert_eq!(parse_when("before-forgers").unwrap(), None);
        assert_eq!(parse_when("round 3 start + 1 block").unwrap(), Some((3, 1)));
        assert_eq!(
            parse_when("round 4 start + 12 blocks").unwrap(),
            Some((4, 12))
        );
        assert!(parse_when("round 3 end").is_err());
        assert!(parse_when("later").is_err());
    }

    #[test]
    fn the_steps_fire_on_their_triggers_with_the_placeholders_filled_and_the_run_ends_at_its_last_height()
     {
        let files = vec![file(ONE)];
        let mut stand = Stand::new();
        let out = run(&mut stand, &files, &[], 106, 53, 10_000_000);
        assert!(out.aborted.is_none(), "{:?}", out.aborted);
        assert_eq!(
            stand.log,
            vec![
                "early@52 asset-early --activation 54 --tip 55".to_owned(),
                format!("created@58 asset-create --asset {}", "ab".repeat(32)),
            ]
        );
        assert!(out.steps.iter().all(StepReport::ok), "{:?}", out.steps);
        assert_eq!(
            out.steps
                .iter()
                .map(|s| s.step.as_str())
                .collect::<Vec<_>>(),
            ["early", "created", "late"]
        );
        assert!(stand.tip >= 106);
        assert_eq!(
            out.lines(&["S-AC1-01".to_owned()]),
            ["PASS: S-AC1-01: 3 steps"]
        );
    }

    #[test]
    fn a_failed_action_or_check_is_the_scenarios_failure_and_the_later_steps_still_fire() {
        let files = vec![file(ONE)];
        let mut stand = Stand::new();
        stand.fail_step = Some("early".to_owned());
        stand.verdicts = VecDeque::from([false]);
        let out = run(&mut stand, &files, &[], 106, 53, 10_000_000);
        let lines = out.lines(&["S-AC1-01".to_owned()]);
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].starts_with("FAILED: S-AC1-01: step \"early\": the stage failed"),
            "{lines:?}"
        );
        assert_eq!(out.steps.len(), 3, "the other steps fired");
        assert!(!out.steps[1].ok());
    }

    #[test]
    fn a_placeholder_that_names_nothing_fails_its_step_and_does_not_start_the_stage() {
        let text = ONE.replace("@fact:asset:main", "@fact:asset:nowhere");
        let files = vec![file(&text)];
        let mut stand = Stand::new();
        let out = run(&mut stand, &files, &[], 106, 53, 10_000_000);
        assert_eq!(stand.log.len(), 1, "{:?}", stand.log);
        let bad = out.steps.iter().find(|s| s.step == "created").unwrap();
        assert!(
            bad.error
                .as_deref()
                .unwrap()
                .contains("no generator step printed it")
        );
    }

    #[test]
    fn a_driver_step_fires_at_its_round_and_one_that_waits_for_the_forgers_is_the_bring_ups() {
        let files = vec![file(ONE)];
        let steps = vec![
            step("fork-claim", "round 3 start + 1 block"),
            step("plan", "before-forgers"),
        ];
        let mut stand = Stand::new();
        let out = run(&mut stand, &files, &steps, 159, 53, 10_000_000);
        assert!(
            stand.log.contains(&"driver fork-claim@108".to_owned()),
            "{:?}",
            stand.log
        );
        assert!(!stand.log.iter().any(|l| l.contains("plan")));
        assert!(
            out.lines(&["S-AC1-01".to_owned()])
                .contains(&"PASS: driver: 1 steps".to_owned())
        );
    }

    #[test]
    fn a_run_whose_time_runs_out_or_whose_chain_never_shows_the_activation_is_aborted_not_passed() {
        let files = vec![file(ONE)];
        let mut stand = Stand::new();
        stand.effective = None;
        let out = run(&mut stand, &files, &[], 106, 53, 5_000_000);
        // The round-2 step needs no activation and fires; the activation steps never do.
        assert!(out.aborted.is_some(), "{:?}", out.steps);
        let lines = out.lines(&["S-AC1-01".to_owned()]);
        assert!(
            lines.iter().any(|l| l.starts_with("FAILED: S-AC1-01")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("FAILED: the run was aborted")),
            "{lines:?}"
        );
        assert!(out.steps.iter().any(|s| s.fired_at.is_none()));
    }

    #[test]
    fn the_codes_a_negative_set_showed_are_read_from_the_lines_that_agreed() {
        let output = "0\tSWAP\texpected Some(\"offer_nonce_mismatch\")\tgot Some(\"offer_nonce_mismatch\")\tok\n\
                      1\tSWAP\texpected Some(\"offer_expired\")\tgot Some(\"accepted\")\tMISMATCH\n\
                      posted\tswap\tnonce 3\tsender\tid\t100 bytes\n";
        assert_eq!(refusal_codes(output), ["offer_nonce_mismatch"]);
        assert_eq!(admitted_in_refused_set(output), 1);
        // The builder's own lines: a refusal counts, an accepted case and a disagreement do not.
        let builder = "asset-builder-refusals\tmemo-of-256-bytes\texpected \"memo_too_long\"\tgot \"memo_too_long\"\tok\n\
                       asset-builder-refusals\tmemo-of-255-bytes\texpected \"accepted\"\tgot \"accepted\"\tok\n\
                       asset-builder-refusals\tzero-amount\texpected \"invalid_distribution\"\tgot \"accepted\"\tMISMATCH\n";
        assert_eq!(refusal_codes(builder), ["memo_too_long"]);
        // Both forms in one output.
        let both = format!("{output}{builder}");
        assert_eq!(
            refusal_codes(&both),
            ["offer_nonce_mismatch", "memo_too_long"]
        );
        let admitted = "0\tSWAP\texpected Some(\"nonce_reserved\")\tgot Some(\"accepted\")\tMISMATCH\n\
                        1\tSWAP\texpected Some(\"nonce_reserved\")\tgot Some(\"nonce_reserved\")\tok\n";
        assert_eq!(admitted_in_refused_set(admitted), 1);
        let printed =
            "fact\tmeasured\tswap-pool-griefing-second\t2\nfact\ttx\tpool-grief-second\tab\n";
        assert_eq!(
            printed_measure(printed, "swap-pool-griefing-second"),
            Some(2)
        );
        assert_eq!(printed_measure(printed, "swap-pool-flood-first"), None);
        let twice = "fact\tmeasured\tswap-pool-griefing-second\t2\nfact\tmeasured\tswap-pool-griefing-second\t5\nfact\tmeasured\tswap-pool-griefing-second\t3\n";
        assert_eq!(printed_measure(twice, "swap-pool-griefing-second"), Some(5));
    }

    /// The stages a log of `Stand` shows firing, in order.
    fn fired_stages(log: &[String]) -> Vec<String> {
        log.iter()
            .filter_map(|l| l.split_whitespace().nth(1))
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn the_swap_stages_fire_after_the_spends_they_assume_whatever_each_step_costs_in_blocks() {
        use crate::scenario_id::ac_catalog::{default_dir, load_run};
        use crate::scenario_id::ac_format::AcRun;
        let files = load_run(&default_dir(), AcRun::Ac4).expect("the ac-4 files");
        // A stage assumes the nonces every stage before it in the generator's sequence has spent,
        // so each must be posted after the one before it: the sequence's order is the firing order.
        let sequences: [&[&str]; 2] = [
            &heartwood_txgen::swaps::STAGES,
            &heartwood_txgen::pool::STAGES,
        ];
        // The lag of the trace (the setup holds the loop for five blocks, the pool setup and the
        // evict case for six and five), a loop that takes nothing, and 60 profiles in which each
        // stage takes between 0 and 8 blocks.
        let mut profiles: Vec<BTreeMap<String, u32>> = vec![
            BTreeMap::new(),
            [
                ("swap-setup", 5),
                ("swap-pool-setup", 6),
                ("swap-pool-evict", 5),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
        ];
        let stages: Vec<&str> = sequences.iter().flat_map(|s| s.iter().copied()).collect();
        for seed in 0..60u32 {
            profiles.push(
                stages
                    .iter()
                    .enumerate()
                    .map(|(i, s)| {
                        let h = (seed.wrapping_mul(2_654_435_761))
                            .wrapping_add(u32::try_from(i).unwrap().wrapping_mul(40_503));
                        ((*s).to_owned(), (h >> 7) % 9)
                    })
                    .collect(),
            );
        }
        // The same files without their `after`, to show the test would catch the fault.
        let mut bare = files.clone();
        for step in bare.iter_mut().flat_map(|f| f.steps.iter_mut()) {
            step.after.clear();
        }
        let swap_order = |log: &[String]| -> Vec<String> {
            let mut seen: Vec<String> = fired_stages(log)
                .into_iter()
                .filter(|f| heartwood_txgen::swaps::STAGES.contains(&f.as_str()))
                .collect();
            seen.dedup();
            seen
        };
        let mut bare_inverted = Vec::new();
        let profile_count = profiles.len();
        for (n, lags) in profiles.into_iter().enumerate() {
            let mut stand = Stand::new();
            stand.lags = lags.clone();
            let out = run(&mut stand, &files, &[], 600, 53, i64::MAX);
            assert_eq!(out.aborted, None, "profile {n}: {lags:?}");
            let fired = fired_stages(&stand.log);
            for sequence in sequences {
                // The replace case is run twice, posted and then waited for (`--post-only`,
                // `--wait-only`): it is one place in the order.
                let mut seen: Vec<&str> = fired
                    .iter()
                    .map(String::as_str)
                    .filter(|f| sequence.contains(f))
                    .collect();
                seen.dedup();
                assert_eq!(seen, sequence, "profile {n}: {lags:?}");
            }
            // Without the waits the swap stages go out of their order in some profiles: the
            // fault of the trace, which the waits remove in every profile above.
            let mut bare_stand = Stand::new();
            bare_stand.lags = lags.clone();
            run(&mut bare_stand, &bare, &[], 600, 53, i64::MAX);
            let order = swap_order(&bare_stand.log);
            if order != heartwood_txgen::swaps::STAGES {
                bare_inverted.push(n);
            }
            if n == 1 {
                // The lag of the trace (setup 5 blocks, pool setup 6, evict 5): carried-key
                // (absolute trigger) fires before cancelled (counted from the delayed repeat).
                let at = |stage: &str| order.iter().position(|f| f == stage).unwrap();
                assert!(at("swap-carried-key") < at("swap-cancelled"), "{order:?}");
            }
        }
        assert!(
            bare_inverted.contains(&1) && !bare_inverted.is_empty(),
            "without the waits the trace's profile goes out of order ({} of {profile_count} profiles did)",
            bare_inverted.len()
        );
    }

    #[test]
    fn in_the_ladder_the_pool_cases_wait_for_the_missed_slots_case_and_the_lock_cases_keep_their_order()
     {
        use crate::live_id::ac_ladder::{StageRecipe, StageRun, default_dir};
        use crate::live_id::ac_stage_exec::ladder_files;
        use crate::scenario_id::ac_catalog;

        let recipe = StageRecipe::load(&default_dir(), StageRun::Ladder).unwrap();
        let files = ladder_files(recipe.mix(&ac_catalog::default_dir()).unwrap());
        // Every wait names a step of the mix.
        let known: BTreeSet<String> = files
            .iter()
            .flat_map(|f| {
                f.steps
                    .iter()
                    .map(move |s| format!("{}/{}", f.id.label(), s.name))
            })
            .collect();
        for step in files.iter().flat_map(|f| f.steps.iter()) {
            for r in &step.after {
                assert!(
                    known.contains(r),
                    "{} waits for {r}, which the mix lacks",
                    step.name
                );
            }
        }
        for seed in 0..20u32 {
            let mut stand = Stand::new();
            let stages = [
                "swap-setup",
                "swap-pool-setup",
                "swap-pool-evict",
                "lock-create",
                "lock-near",
            ];
            stand.lags = stages
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    (
                        (*s).to_owned(),
                        (seed.wrapping_mul(7) + u32::try_from(i).unwrap() * 3) % 7,
                    )
                })
                .collect();
            let out = run(&mut stand, &files, &[], 700, 53, i64::MAX);
            assert_eq!(out.aborted, None, "seed {seed}");
            let at = |scenario: &str, step: &str| {
                out.steps
                    .iter()
                    .position(|s| s.scenario == scenario && s.step == step)
                    .unwrap_or_else(|| panic!("{scenario}/{step} never fired"))
            };
            // The pool cases act while the forgers of the missed-slots case are back.
            assert!(
                at("S-AC2-05", "back-5") < at("S-AC4-05", "setup"),
                "seed {seed}"
            );
            // The lock stages follow their sequence: create, then the refusals, then the weight lock.
            assert!(
                at("S-AC2-02", "create") < at("S-AC2-03", "refusals"),
                "seed {seed}"
            );
            assert!(
                at("S-AC2-03", "refusals") < at("S-AC2-04", "lock"),
                "seed {seed}"
            );
            // The weight is read in round 2 before round 3 begins, and again in round 3.
            let fired =
                |scenario: &str, step: &str| out.steps[at(scenario, step)].fired_at.unwrap();
            assert!(fired("S-AC2-04", "still-r2") < 105, "seed {seed}");
            assert!(fired("S-AC2-04", "after") >= 107, "seed {seed}");
        }
    }

    #[test]
    fn the_ladder_refund_and_claims_finish_before_the_long_pool_stages() {
        use crate::live_id::ac_ladder::{StageRecipe, StageRun, default_dir};
        use crate::live_id::ac_stage_exec::{end_height, ladder_files};
        use crate::scenario_id::ac_catalog;

        let recipe = StageRecipe::load(&default_dir(), StageRun::Ladder).unwrap();
        let mut files = ladder_files(recipe.mix(&ac_catalog::default_dir()).unwrap());
        files.retain(|file| matches!(file.id.label().as_str(), "S-AC3-03" | "S-AC4-05"));
        // Start just before the tail, using the observed replacement check at tip 163.
        for file in &mut files {
            let first = if file.id.group == "3" {
                "refund"
            } else {
                "replace-after"
            };
            let start = file
                .steps
                .iter()
                .position(|step| step.name == first)
                .unwrap();
            file.steps.drain(..start);
            // The test drives scheduling only, so the earlier transaction facts are not needed.
            for step in &mut file.steps {
                if let Some(Action::Txgen { args, .. }) = &mut step.action {
                    args.clear();
                }
                step.checks.clear();
            }
        }

        let end = end_height(recipe.run);
        let deadline = i64::try_from(recipe.hard_stop_seconds()).unwrap() * 1000;
        let pool = files.iter().position(|file| file.id.group == "4").unwrap();
        // Also let the replacement check finish early, so the flood's trigger alone is too soon.
        for replace_after in [163, 160] {
            files[pool].steps[0].at = AcTrigger::Height(replace_after);
            let mut stand = Stand::new();
            stand.tip = 160;
            // The epoch delay and ten missed slots before the tail.
            stand.now = (120 + (i64::from(stand.tip) - 1 + 10) * 8) * 1000;
            stand.lags = [
                ("htlc-refund", 1),
                ("swap-pool-flood", 47),
                ("swap-pool-griefing", 31),
            ]
            .into_iter()
            .map(|(stage, blocks)| (stage.to_owned(), blocks))
            .collect();
            let out = run(&mut stand, &files, &[], end, ac_catalog::SEATS, deadline);
            assert_eq!(out.aborted, None);
            let index = |step: &str| {
                out.steps
                    .iter()
                    .position(|report| report.step == step && report.fired_at.is_some())
                    .unwrap_or_else(|| panic!("{step} never fired"))
            };
            let claim = index("claim-d-final");
            let flood = index("flood");
            assert!(
                claim < flood,
                "final claim fired at {:?}, flood at {:?}",
                out.steps[claim].fired_at,
                out.steps[flood].fired_at
            );
            let griefing = out.steps[index("griefing")].fired_at.unwrap();
            assert!(
                griefing + ac_catalog::SEATS <= end,
                "one round after the last stage starts"
            );
            assert_eq!(stand.tip, end, "the pool tail fits before the end");
            assert!(stand.now < deadline, "the run fits before the hard stop");
        }
    }

    #[test]
    fn the_token_and_the_lock_cases_of_the_time_lock_run_fire_in_order_around_the_missed_slots_case()
     {
        use crate::scenario_id::ac_catalog::{default_dir, load_run};
        use crate::scenario_id::ac_format::AcRun;
        let files = load_run(&default_dir(), AcRun::Ac2).expect("the ac-2 files");
        let stages = [
            "asset-setup",
            "asset-create",
            "ladder-give",
            "ladder-timelock",
            "ladder-revoke",
            "ladder-claimed-exit",
            "lock-create",
            "lock-equal",
            "lock-fee",
            "lock-spam",
            "lock-near",
            "lock-claim",
        ];
        for seed in 0..20u32 {
            let mut stand = Stand::new();
            stand.lags = stages
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    (
                        (*s).to_owned(),
                        (seed.wrapping_mul(5) + u32::try_from(i).unwrap() * 2) % 5,
                    )
                })
                .collect();
            let out = run(&mut stand, &files, &[], 159, 53, i64::MAX);
            assert_eq!(out.aborted, None, "seed {seed}");
            let at = |scenario: &str, step: &str| {
                out.steps
                    .iter()
                    .position(|s| s.scenario == scenario && s.step == step)
                    .unwrap_or_else(|| panic!("{scenario}/{step} never fired, seed {seed}"))
            };
            // The sender's transactions come after the sequence's last stage (the weight lock), whose
            // replay counts the cast's nonces, and before the near transfer, which stays pending in
            // the pool and would hold back every later nonce of the sender.
            for (scenario, step) in [
                ("S-AC2-06", "lock"),
                ("S-AC2-06", "revoke"),
                ("S-AC2-07", "equal"),
                ("S-AC2-07", "fee"),
                ("S-AC2-07", "spam"),
            ] {
                assert!(
                    at("S-AC2-04", "lock") < at(scenario, step),
                    "{scenario}/{step} is before the weight lock, seed {seed}"
                );
                assert!(
                    at(scenario, step) < at("S-AC2-05", "near"),
                    "{scenario}/{step}, seed {seed}"
                );
            }
            // The token's entry is claimed after its unlock slot (the last slot of round 2 is 106 and
            // the entry unlocks six slots later) and its units are exited inside the run.
            let claim = out.steps[at("S-AC2-06", "claim")].fired_at.unwrap();
            assert!(claim >= 113, "the claim fires at {claim}, seed {seed}");
            assert!(
                at("S-AC2-06", "claim") < at("S-AC2-06", "exit"),
                "seed {seed}"
            );
            let exit = out.steps[at("S-AC2-06", "exit")].fired_at.unwrap();
            assert!(
                exit + 8 <= 159,
                "the token's exit fires at {exit}, seed {seed}"
            );
        }
    }

    #[test]
    fn a_step_waits_for_the_steps_it_names_even_when_its_trigger_has_come() {
        let text = |after: &str| {
            format!(
                r#"{{
          "id": "S-AC1-01", "title": "t", "run": "ac-1",
          "steps": [
            {{"name": "late", "at": {{"height": 3}}, {after}
             "do": {{"action": "txgen", "stage": "asset-create", "node": 1, "part": "early"}}}},
            {{"name": "slow", "at": {{"height": 6}},
             "do": {{"action": "txgen", "stage": "asset-early", "node": 1, "part": "early"}}}}
          ]
        }}"#
            )
        };
        // The scenario's own order puts `late` first; the second file's step is named by `after`.
        let first = file(&text(""));
        let mut other = file(&text("").replace("S-AC1-01", "S-AC1-02"));
        other.steps.swap(0, 1);
        other.steps.truncate(1);
        other.steps[0].name = "waits".to_owned();
        other.steps[0].at = AcTrigger::Height(3);
        other.steps[0].after = vec!["S-AC1-01/slow".to_owned()];
        let mut stand = Stand::new();
        let out = run(&mut stand, &[first, other], &[], 12, 53, i64::MAX);
        assert_eq!(out.aborted, None);
        // `waits` was ready at tip 3 and fired only after `slow` (trigger 6) had.
        assert_eq!(
            stand
                .log
                .iter()
                .map(|l| l.split('@').next().unwrap())
                .collect::<Vec<_>>(),
            ["late", "slow", "waits"]
        );
    }
}
