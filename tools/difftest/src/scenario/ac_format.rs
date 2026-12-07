//! The scenario files of the asset release's live runs: one JSON file per scenario in
//! `tools/difftest/scenarios/ac1` to `ac4`. The steps, the actions and the checks are those of the
//! identity release's files ([`super::format`]); what differs is the name of the scenario and of
//! the run, and one more form of trigger, the block relative to the one at which the release takes
//! effect, which a run reads from the chain (never from a height: an entry's height is not the
//! block it takes effect at).
//!
//! ```json
//! {
//!   "id": "S-AC1-01", "title": "The refusals one block before the release", "run": "ac-1",
//!   "steps": [
//!     {"name": "early", "at": {"activation": -2},
//!      "do": {"action": "txgen", "stage": "asset-early", "node": 1, "part": "early",
//!             "args": ["--activation", "@activation"]}},
//!     {"name": "in-force", "at": {"activation": 1}, "check": [{"kind": "nodes-agree", "within": 1}]}
//!   ]
//! }
//! ```
//!
//! A step fires when the observed tip first reaches its trigger: a height, the start or end of a
//! round, a number of blocks after the step before it fired, or `activation`, a number of blocks
//! from the effective block (negative before it). In a live run a trigger is a lower bound.
//!
//! The arguments of a generator step may hold placeholders that the run fills in just before the
//! step fires ((`live::ac_checks::resolve`)): `@activation` (the effective block),
//! `@slot` (the slot of the block after the tip), `@round-end` (the last slot of the round that
//! slot lies in), `@tip+N` (the tip's height plus N) and
//! `@fact:KIND:LABEL` (a fact an earlier generator step printed).

use serde_json::Value;

use super::format::{Action, CheckSpec, number, object, parse_action, parse_check, text};
use crate::live_id::run::Res;

/// A live run of the asset release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AcRun {
    /// `ac-1`: the assets, 2 rounds.
    Ac1,
    /// `ac-2`: the time-locked transfers, 3 rounds.
    Ac2,
    /// `ac-3`: the hash time-locked transfers with the live fork drill, 4 rounds.
    Ac3,
    /// `ac-3-pause`: the pause drill, 3 rounds.
    Ac3Pause,
    /// `ac-4`: the swaps, 2 rounds.
    Ac4,
}

impl AcRun {
    /// Every run, in order.
    pub const ALL: [AcRun; 5] = [
        AcRun::Ac1,
        AcRun::Ac2,
        AcRun::Ac3,
        AcRun::Ac3Pause,
        AcRun::Ac4,
    ];

    /// The run's name as a recipe and a scenario file spell it.
    pub fn name(self) -> &'static str {
        match self {
            AcRun::Ac1 => "ac-1",
            AcRun::Ac2 => "ac-2",
            AcRun::Ac3 => "ac-3",
            AcRun::Ac3Pause => "ac-3-pause",
            AcRun::Ac4 => "ac-4",
        }
    }

    /// The run named `text`.
    pub fn parse(text: &str) -> Res<AcRun> {
        AcRun::ALL
            .iter()
            .find(|run| run.name() == text)
            .copied()
            .ok_or_else(|| format!("unknown run {text:?}: ac-1, ac-2, ac-3, ac-3-pause or ac-4"))
    }

    /// The rounds the run lasts (the table of the plan's section on run lengths: 2 by default,
    /// 3 for the time locks and the pause, 4 for the hash locks and the fork).
    pub fn rounds(self) -> u32 {
        match self {
            AcRun::Ac1 | AcRun::Ac4 => 2,
            AcRun::Ac2 | AcRun::Ac3Pause => 3,
            AcRun::Ac3 => 4,
        }
    }

    /// Why the run is longer than 2 rounds, `None` for a run of 2.
    pub fn exception(self) -> Option<&'static str> {
        match self {
            AcRun::Ac1 | AcRun::Ac4 => None,
            AcRun::Ac2 => Some(
                "a ROOT lock made in round 2 lowers its sender's vote weight only at the ranking snapshot taken at round 3's start; the claims at unlock slots in rounds 2 and 3 and the missed-slot case ride along",
            ),
            AcRun::Ac3 => Some(
                "a lock made just after the activation expires 10 blocks later at the earliest and its expiry becomes final 71 to 108 blocks after that, in round 3 or 4; the refund, the claim above the expiry while it is not final, and the finality of the equivocated slot's resubmitted claim need that span",
            ),
            AcRun::Ac3Pause => Some(
                "the pause begins two rounds after the last finality advance (finality.stallPauseRounds 2): with two nodes' forgers stopped from the run's first block no height above the anchor becomes final, and round 3 is the first paused round",
            ),
        }
    }

    /// The round whose first block the release takes effect at, `None` for a chain that has the
    /// release from height 1.
    pub fn activation_round(self) -> Option<u32> {
        match self {
            AcRun::Ac3Pause => None,
            AcRun::Ac1 | AcRun::Ac2 | AcRun::Ac3 | AcRun::Ac4 => Some(2),
        }
    }

    /// The milestone the run belongs to, 1 to 4.
    pub fn milestone(self) -> u8 {
        match self {
            AcRun::Ac1 => 1,
            AcRun::Ac2 => 2,
            AcRun::Ac3 | AcRun::Ac3Pause => 3,
            AcRun::Ac4 => 4,
        }
    }

    /// The directory of the milestone's scenario files, under `tools/difftest/scenarios`.
    pub fn directory(self) -> String {
        format!("ac{}", self.milestone())
    }
}

/// A live scenario of the asset release: `S-AC1-03`, `S-AC3P-01` (the pause drill), `S-AC3F-01`
/// (the fork drill).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcScenarioId {
    /// The group: `1`, `2`, `3`, `3P`, `3F` or `4`.
    pub group: String,
    /// The number in the group, from 1.
    pub number: u8,
}

impl AcScenarioId {
    /// The scenario named `S-AC1-03`.
    pub fn parse(text: &str) -> Res<AcScenarioId> {
        let bad = || format!("{text:?} is not a scenario of the asset release such as S-AC1-03");
        let rest = text.strip_prefix("S-AC").ok_or_else(bad)?;
        let (group, number) = rest.split_once('-').ok_or_else(bad)?;
        if !["1", "2", "3", "3P", "3F", "4"].contains(&group) {
            return Err(bad());
        }
        let number: u8 = number.parse().map_err(|_| bad())?;
        if number == 0 || number.to_string().len() > 2 || number > 40 {
            return Err(bad());
        }
        Ok(AcScenarioId {
            group: group.to_owned(),
            number,
        })
    }

    /// The label, `S-AC1-03`.
    pub fn label(&self) -> String {
        format!("S-AC{}-{:02}", self.group, self.number)
    }

    /// The runs that may carry the scenario: the group says.
    pub fn runs(&self) -> &'static [AcRun] {
        match self.group.as_str() {
            "1" => &[AcRun::Ac1],
            "2" => &[AcRun::Ac2],
            "3" | "3F" => &[AcRun::Ac3],
            "3P" => &[AcRun::Ac3Pause],
            _ => &[AcRun::Ac4],
        }
    }
}

/// When a step fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcTrigger {
    /// At the first tip at or above this height.
    Height(u32),
    /// At the first or the last block of a round.
    Round {
        /// The round.
        round: u32,
        /// `true` for the last block.
        end: bool,
    },
    /// This many blocks after the previous step of the file fired.
    After(u32),
    /// This many blocks from the block at which the release takes effect (negative: before it).
    Activation(i32),
}

/// One step.
#[derive(Debug, Clone, PartialEq)]
pub struct AcStep {
    /// A name for the reports, unique within the file.
    pub name: String,
    /// When it fires.
    pub at: AcTrigger,
    /// The action, if any.
    pub action: Option<Action>,
    /// The checks, evaluated after the action.
    pub checks: Vec<CheckSpec>,
    /// The items of the adversarial campaign's table (`ATT-01`) this step is the live part of: the
    /// run records whether the step held and the refusal codes it showed under each.
    pub att: Vec<String>,
    /// The steps, as `S-AC4-02/expired` (the scenario's label and the step's name), that must have
    /// fired before this one may: the spends of another file whose nonces this step's stage
    /// assumes. Besides its trigger, never instead of it.
    pub after: Vec<String>,
}

/// One scenario.
#[derive(Debug, Clone, PartialEq)]
pub struct AcScenario {
    /// The scenario.
    pub id: AcScenarioId,
    /// What it shows, in one line.
    pub title: String,
    /// The run that carries it.
    pub run: AcRun,
    /// The steps, in order.
    pub steps: Vec<AcStep>,
}

impl AcScenario {
    /// The scenario in `text_of_file`.
    pub fn parse(text_of_file: &str) -> Res<AcScenario> {
        let value: Value = serde_json::from_str(text_of_file).map_err(|e| e.to_string())?;
        let map = object(&value, "the scenario", &["id", "title", "run", "steps"])?;
        let id = AcScenarioId::parse(text(map, "id", "the scenario")?)?;
        let title = text(map, "title", "the scenario")?.to_owned();
        let run = AcRun::parse(text(map, "run", "the scenario")?)?;
        let list = map
            .get("steps")
            .and_then(Value::as_array)
            .ok_or("the scenario needs a list \"steps\"")?;
        let steps = list.iter().map(parse_step).collect::<Res<Vec<_>>>()?;
        let file = AcScenario {
            id,
            title,
            run,
            steps,
        };
        file.validate()?;
        Ok(file)
    }

    fn validate(&self) -> Res<()> {
        let label = self.id.label();
        if !self.id.runs().contains(&self.run) {
            return Err(format!(
                "{label} belongs to {:?}, not to {}",
                self.id.runs().iter().map(|r| r.name()).collect::<Vec<_>>(),
                self.run.name()
            ));
        }
        if self.steps.is_empty() {
            return Err(format!("{label} has no step"));
        }
        let mut names = std::collections::BTreeSet::new();
        for (i, step) in self.steps.iter().enumerate() {
            if !names.insert(step.name.as_str()) {
                return Err(format!("{label}: the step name {:?} repeats", step.name));
            }
            if i == 0 && matches!(step.at, AcTrigger::After(_)) {
                return Err(format!("{label}: the first step cannot be relative"));
            }
            if step.action.is_none() && step.checks.is_empty() {
                return Err(format!("{label}: step {:?} does nothing", step.name));
            }
        }
        Ok(())
    }
}

fn parse_step(value: &Value) -> Res<AcStep> {
    let map = object(
        value,
        "a step",
        &["name", "at", "do", "check", "att", "after"],
    )?;
    let name = text(map, "name", "a step")?.to_owned();
    let what = format!("step {name:?}");
    let at = parse_trigger(
        map.get("at")
            .ok_or_else(|| format!("{what} needs \"at\""))?,
        &what,
    )?;
    let action = map.get("do").map(|v| parse_action(v, &what)).transpose()?;
    let checks = match map.get("check") {
        None => Vec::new(),
        Some(Value::Array(list)) => list
            .iter()
            .map(|c| parse_check(c, &what))
            .collect::<Res<_>>()?,
        Some(_) => return Err(format!("{what}: \"check\" is not a list")),
    };
    let att = match map.get("att") {
        None => Vec::new(),
        Some(Value::Array(list)) => list
            .iter()
            .map(|v| match v.as_str() {
                Some(id)
                    if id.len() == 6
                        && id.starts_with("ATT-")
                        && id[4..].bytes().all(|b| b.is_ascii_digit()) =>
                {
                    Ok(id.to_owned())
                }
                _ => Err(format!("{what}: {v} is not an item such as ATT-01")),
            })
            .collect::<Res<Vec<_>>>()?,
        Some(_) => return Err(format!("{what}: \"att\" is not a list")),
    };
    let after = match map.get("after") {
        None => Vec::new(),
        Some(Value::Array(list)) => list
            .iter()
            .map(|v| match v.as_str() {
                Some(r)
                    if r.split_once('/')
                        .is_some_and(|(l, n)| !l.is_empty() && !n.is_empty()) =>
                {
                    Ok(r.to_owned())
                }
                _ => Err(format!(
                    "{what}: {v} is not a step such as S-AC4-02/expired (label, slash, name)"
                )),
            })
            .collect::<Res<Vec<_>>>()?,
        Some(_) => return Err(format!("{what}: \"after\" is not a list")),
    };
    Ok(AcStep {
        name,
        at,
        action,
        checks,
        att,
        after,
    })
}

fn parse_trigger(value: &Value, what: &str) -> Res<AcTrigger> {
    let map = object(
        value,
        &format!("{what}'s \"at\""),
        &["height", "round", "position", "afterBlocks", "activation"],
    )?;
    let given = ["height", "round", "afterBlocks", "activation"]
        .iter()
        .filter(|k| map.contains_key(**k))
        .count();
    if given != 1 {
        return Err(format!(
            "{what}: \"at\" is exactly one of height, round with position, afterBlocks, activation"
        ));
    }
    if map.contains_key("height") {
        return Ok(AcTrigger::Height(number(map, "height", what)?));
    }
    if map.contains_key("round") {
        let end = match text(map, "position", what)? {
            "start" => false,
            "end" => true,
            other => return Err(format!("{what}: position {other:?} is start or end")),
        };
        return Ok(AcTrigger::Round {
            round: number(map, "round", what)?,
            end,
        });
    }
    if map.contains_key("afterBlocks") {
        return Ok(AcTrigger::After(number(map, "afterBlocks", what)?));
    }
    let blocks = map
        .get("activation")
        .and_then(Value::as_i64)
        .and_then(|n| i32::try_from(n).ok())
        .ok_or_else(|| format!("{what}: \"activation\" is a number of blocks"))?;
    Ok(AcTrigger::Activation(blocks))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"{
      "id": "S-AC1-01", "title": "The refusals before the release", "run": "ac-1",
      "steps": [
        {"name": "early", "at": {"activation": -2},
         "do": {"action": "txgen", "stage": "asset-early", "node": 1, "part": "early",
                "args": ["--activation", "@activation"]}},
        {"name": "created", "at": {"afterBlocks": 6}, "check": [{"kind": "nodes-agree", "within": 1}]},
        {"name": "late", "at": {"round": 2, "position": "end"}, "check": [{"kind": "nodes-agree", "within": 1}]}
      ]
    }"#;

    #[test]
    fn a_scenario_file_is_read_with_its_triggers() {
        let file = AcScenario::parse(FILE).unwrap();
        assert_eq!(file.id.label(), "S-AC1-01");
        assert_eq!(file.run, AcRun::Ac1);
        assert_eq!(file.steps[0].at, AcTrigger::Activation(-2));
        assert_eq!(file.steps[1].at, AcTrigger::After(6));
        assert_eq!(
            file.steps[2].at,
            AcTrigger::Round {
                round: 2,
                end: true
            }
        );
        assert!(matches!(
            &file.steps[0].action,
            Some(Action::Txgen { stage, args, .. })
                if stage == "asset-early" && args == &["--activation", "@activation"]
        ));
    }

    #[test]
    fn a_misspelt_key_a_repeated_name_a_double_trigger_and_an_idle_step_are_refused() {
        for (bad, why) in [
            (FILE.replace("\"title\"", "\"titel\""), "unknown key"),
            (
                FILE.replace("\"name\": \"created\"", "\"name\": \"early\""),
                "repeats",
            ),
            (
                FILE.replace(
                    "{\"activation\": -2}",
                    "{\"activation\": -2, \"height\": 4}",
                ),
                "exactly one",
            ),
            (
                FILE.replace("{\"activation\": -2}", "{\"afterBlocks\": 2}"),
                "relative",
            ),
            (
                FILE.replace("{\"activation\": -2}", "{\"activation\": \"x\"}"),
                "number of blocks",
            ),
            (FILE.replace("\"ac-1\"", "\"ac-2\""), "belongs to"),
            (FILE.replace("S-AC1-01", "S-AC9-01"), "not a scenario"),
            (FILE.replace("S-AC1-01", "S-AC1-00"), "not a scenario"),
            (
                FILE.replace("\"position\": \"end\"", "\"position\": \"middle\""),
                "start or end",
            ),
        ] {
            let error = AcScenario::parse(&bad).unwrap_err();
            assert!(error.contains(why), "{why}: {error}");
        }
    }

    #[test]
    fn the_runs_have_the_lengths_the_plan_gives_them_and_a_reason_when_over_two() {
        let rounds: Vec<(&str, u32, bool)> = AcRun::ALL
            .iter()
            .map(|r| (r.name(), r.rounds(), r.exception().is_some()))
            .collect();
        assert_eq!(
            rounds,
            [
                ("ac-1", 2, false),
                ("ac-2", 3, true),
                ("ac-3", 4, true),
                ("ac-3-pause", 3, true),
                ("ac-4", 2, false)
            ]
        );
        for run in AcRun::ALL {
            assert_eq!(AcRun::parse(run.name()), Ok(run));
            assert_eq!(run.rounds() > 2, run.exception().is_some());
        }
    }

    #[test]
    fn the_groups_of_the_scenarios_name_their_runs() {
        let runs = |text: &str| AcScenarioId::parse(text).unwrap().runs().to_vec();
        assert_eq!(runs("S-AC3-02"), [AcRun::Ac3]);
        assert_eq!(runs("S-AC3F-01"), [AcRun::Ac3]);
        assert_eq!(runs("S-AC3P-01"), [AcRun::Ac3Pause]);
        assert_eq!(runs("S-AC4-03"), [AcRun::Ac4]);
        assert!(AcScenarioId::parse("S-AC3X-01").is_err());
        assert!(AcScenarioId::parse("S-ID-L01").is_err());
    }
}
