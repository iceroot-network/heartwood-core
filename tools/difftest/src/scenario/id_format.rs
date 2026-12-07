//! The scenario files of the ID live runs: one JSON file per scenario in
//! `tools/difftest/scenarios/live-id`. Every object refuses a key it does not know, so a misspelt
//! key fails the file instead of being ignored.
//!
//! ```json
//! {
//!   "id": "S-ID-L12", "title": "A partition of 2 nodes for 20 blocks and its heal", "run": "id-b",
//!   "steps": [
//!     {"name": "cut", "at": {"round": 2, "position": "start"},
//!      "do": {"action": "partition", "groups": [[1, 2, 3], [4, 5]]}},
//!     {"name": "heal", "at": {"afterBlocks": 20}, "do": {"action": "heal"}},
//!     {"name": "converged", "at": {"afterBlocks": 6}, "check": [{"kind": "nodes-agree", "within": 1}]}
//!   ]
//! }
//! ```
//!
//! A step fires when the observed tip first reaches its trigger (`at`: a height, the start or end
//! of a round, or a number of blocks after the step before it fired); in a live run a trigger is a
//! lower bound. A step does an action (`do`), checks (`check`), or both. The checks are evaluated
//! after the action; `live::id_scenarios` lists the kinds.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::live_id::flood::FloodPlan;
use crate::live_id::run::{Res, RunId, ScenarioId};

/// The part of a node an action acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The relay.
    Relay,
    /// The forger.
    Forger,
    /// Both.
    Node,
}

impl Part {
    fn parse(text: &str) -> Res<Part> {
        match text {
            "relay" => Ok(Part::Relay),
            "forger" => Ok(Part::Forger),
            "node" => Ok(Part::Node),
            other => Err(format!("unknown part {other:?}: relay, forger or node")),
        }
    }
}

/// When a step fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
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
}

/// What a validator reference names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatorRef {
    /// A validator by name.
    Name(String),
    /// The `index`-th validator (from 0) that node `node` hosts.
    Hosted {
        /// The node.
        node: u32,
        /// The position among its validators.
        index: u32,
    },
    /// The sender of the `index`-th transaction of operation `op` that a generator step posted:
    /// of every step of the run, or, when `step` is named, of that step of the scenario that holds
    /// the reference.
    Posted {
        /// The operation's name.
        op: String,
        /// The position among that operation's senders.
        index: u32,
        /// The step whose posts alone are counted; none counts every step of the run.
        step: Option<String>,
    },
}

/// An action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Run the transaction generator's `stage` on node `node`'s API.
    Txgen {
        /// The generator's command.
        stage: String,
        /// The arguments after the command, in order.
        args: Vec<String>,
        /// The node whose API the generator posts to.
        node: u32,
        /// The part of the seed (the run and the scenario name the rest).
        part: String,
    },
    /// Stop (or SIGKILL) a part of a node.
    Stop {
        /// The node.
        node: u32,
        /// The part.
        part: Part,
        /// SIGKILL instead of a graceful stop.
        kill: bool,
    },
    /// Start a part of a node.
    Start {
        /// The node.
        node: u32,
        /// The part.
        part: Part,
    },
    /// Stop and start a part of a node.
    Restart {
        /// The node.
        node: u32,
        /// The part.
        part: Part,
    },
    /// Split the nodes: a node reaches the nodes of its own group only.
    Partition {
        /// The groups of nodes.
        groups: Vec<Vec<u32>>,
    },
    /// Join the groups again.
    Heal,
    /// Open a connection to node `node`'s relay from this host and hold it, silent, for
    /// `seconds`.
    LocalConnect {
        /// The node.
        node: u32,
        /// How long the connection is held.
        seconds: u32,
    },
    /// Start the flood of the next forgers' nodes with well-formed requests from ordinary clients
    /// (`live::flood`); it runs on its own for its `blocks` and the steps go on.
    Flood {
        /// The clients, their rate, how far ahead the forgers are chosen and how long.
        plan: FloodPlan,
    },
    /// End the flood and collect what it sent.
    FloodStop,
    /// Record a validator's ranking row under `label`, for a later comparison.
    Record {
        /// The label.
        label: String,
        /// The validator.
        validator: ValidatorRef,
    },
}

/// A check: its kind and its parameters, which the kind's evaluator reads.
#[derive(Debug, Clone, PartialEq)]
pub struct CheckSpec {
    /// The kind.
    pub kind: String,
    /// Its parameters.
    pub params: BTreeMap<String, Value>,
}

/// One step.
#[derive(Debug, Clone, PartialEq)]
pub struct StepSpec {
    /// A name for the reports, unique within the file.
    pub name: String,
    /// When it fires.
    pub at: Trigger,
    /// The action, if any.
    pub action: Option<Action>,
    /// The checks, evaluated after the action.
    pub checks: Vec<CheckSpec>,
}

/// One scenario.
#[derive(Debug, Clone, PartialEq)]
pub struct ScenarioFile {
    /// The scenario.
    pub id: ScenarioId,
    /// What it shows, in one line.
    pub title: String,
    /// The run that carries it.
    pub run: RunId,
    /// The steps, in order.
    pub steps: Vec<StepSpec>,
}

pub(crate) fn object<'a>(
    value: &'a Value,
    what: &str,
    known: &[&str],
) -> Res<&'a serde_json::Map<String, Value>> {
    let map = value
        .as_object()
        .ok_or_else(|| format!("{what} is not an object"))?;
    if let Some(key) = map.keys().find(|k| !known.contains(&k.as_str())) {
        return Err(format!("{what} has an unknown key {key:?}"));
    }
    Ok(map)
}

pub(crate) fn text<'a>(
    map: &'a serde_json::Map<String, Value>,
    key: &str,
    what: &str,
) -> Res<&'a str> {
    map.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{what} needs a text {key:?}"))
}

pub(crate) fn number(map: &serde_json::Map<String, Value>, key: &str, what: &str) -> Res<u32> {
    map.get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("{what} needs a number {key:?}"))
}

impl ScenarioFile {
    /// The scenario in `text`.
    pub fn parse(text_of_file: &str) -> Res<ScenarioFile> {
        let value: Value = serde_json::from_str(text_of_file).map_err(|e| e.to_string())?;
        let map = object(&value, "the scenario", &["id", "title", "run", "steps"])?;
        let id = ScenarioId::parse(text(map, "id", "the scenario")?)?;
        let title = text(map, "title", "the scenario")?.to_owned();
        let run = RunId::parse(text(map, "run", "the scenario")?)?;
        let list = map
            .get("steps")
            .and_then(Value::as_array)
            .ok_or("the scenario needs a list \"steps\"")?;
        let steps = list.iter().map(parse_step).collect::<Res<Vec<_>>>()?;
        let file = ScenarioFile {
            id,
            title,
            run,
            steps,
        };
        file.validate()?;
        Ok(file)
    }

    fn validate(&self) -> Res<()> {
        if self.steps.is_empty() {
            return Err(format!("{} has no step", self.id.label()));
        }
        let mut names = std::collections::BTreeSet::new();
        for (i, step) in self.steps.iter().enumerate() {
            if !names.insert(step.name.as_str()) {
                return Err(format!(
                    "{}: the step name {:?} repeats",
                    self.id.label(),
                    step.name
                ));
            }
            if i == 0 && matches!(step.at, Trigger::After(_)) {
                return Err(format!(
                    "{}: the first step cannot be relative",
                    self.id.label()
                ));
            }
            if step.action.is_none() && step.checks.is_empty() {
                return Err(format!(
                    "{}: step {:?} does nothing",
                    self.id.label(),
                    step.name
                ));
            }
        }
        Ok(())
    }
}

fn parse_step(value: &Value) -> Res<StepSpec> {
    let map = object(value, "a step", &["name", "at", "do", "check"])?;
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
    Ok(StepSpec {
        name,
        at,
        action,
        checks,
    })
}

fn parse_trigger(value: &Value, what: &str) -> Res<Trigger> {
    let map = object(
        value,
        &format!("{what}'s \"at\""),
        &["height", "round", "position", "afterBlocks"],
    )?;
    match (map.get("height"), map.get("round"), map.get("afterBlocks")) {
        (Some(_), None, None) => Ok(Trigger::Height(number(map, "height", what)?)),
        (None, Some(_), None) => {
            let end = match text(map, "position", what)? {
                "start" => false,
                "end" => true,
                other => return Err(format!("{what}: position {other:?} is start or end")),
            };
            Ok(Trigger::Round {
                round: number(map, "round", what)?,
                end,
            })
        }
        (None, None, Some(_)) => Ok(Trigger::After(number(map, "afterBlocks", what)?)),
        _ => Err(format!(
            "{what}: \"at\" is exactly one of height, round with position, afterBlocks"
        )),
    }
}

fn parse_validator(value: &Value, what: &str) -> Res<ValidatorRef> {
    let map = object(
        value,
        &format!("{what}'s validator"),
        &["name", "node", "index", "posted", "step"],
    )?;
    if let Some(name) = map.get("name").and_then(Value::as_str) {
        return Ok(ValidatorRef::Name(name.to_owned()));
    }
    if let Some(op) = map.get("posted").and_then(Value::as_str) {
        let index = map
            .get("index")
            .map_or(Ok(0), |_| number(map, "index", what))?;
        return Ok(ValidatorRef::Posted {
            op: op.to_owned(),
            index,
            step: map.get("step").and_then(Value::as_str).map(str::to_owned),
        });
    }
    Ok(ValidatorRef::Hosted {
        node: number(map, "node", what)?,
        index: number(map, "index", what)?,
    })
}

pub(crate) fn parse_action(value: &Value, what: &str) -> Res<Action> {
    let known = [
        "action",
        "stage",
        "args",
        "node",
        "part",
        "role",
        "kill",
        "groups",
        "seconds",
        "label",
        "validator",
        "clients",
        "rate",
        "ahead",
        "blocks",
    ];
    let map = object(value, &format!("{what}'s \"do\""), &known)?;
    let role = |map: &serde_json::Map<String, Value>| {
        map.get("role")
            .and_then(Value::as_str)
            .map_or(Ok(Part::Node), Part::parse)
    };
    Ok(match text(map, "action", what)? {
        "txgen" => Action::Txgen {
            stage: text(map, "stage", what)?.to_owned(),
            args: match map.get("args") {
                None => Vec::new(),
                Some(Value::Array(a)) => a
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::to_owned)
                            .ok_or_else(|| format!("{what}: an argument is not text"))
                    })
                    .collect::<Res<_>>()?,
                Some(_) => return Err(format!("{what}: \"args\" is not a list")),
            },
            node: number(map, "node", what)?,
            part: text(map, "part", what)?.to_owned(),
        },
        "stop" => Action::Stop {
            node: number(map, "node", what)?,
            part: role(map)?,
            kill: map.get("kill").and_then(Value::as_bool).unwrap_or(false),
        },
        "start" => Action::Start {
            node: number(map, "node", what)?,
            part: role(map)?,
        },
        "restart" => Action::Restart {
            node: number(map, "node", what)?,
            part: role(map)?,
        },
        "partition" => {
            let groups = map
                .get("groups")
                .and_then(Value::as_array)
                .ok_or_else(|| format!("{what}: a partition needs \"groups\""))?;
            let groups = groups
                .iter()
                .map(|g| {
                    g.as_array()
                        .ok_or_else(|| format!("{what}: a group is not a list"))?
                        .iter()
                        .map(|n| {
                            n.as_u64()
                                .and_then(|n| u32::try_from(n).ok())
                                .ok_or_else(|| format!("{what}: a node is not a number"))
                        })
                        .collect::<Res<Vec<u32>>>()
                })
                .collect::<Res<Vec<_>>>()?;
            Action::Partition { groups }
        }
        "heal" => Action::Heal,
        "flood" => Action::Flood {
            plan: FloodPlan::new(
                number(map, "clients", what)?,
                number(map, "rate", what)?,
                number(map, "ahead", what)?,
                number(map, "blocks", what)?,
            )
            .map_err(|e| format!("{what}: {e}"))?,
        },
        "floodStop" => Action::FloodStop,
        "localConnect" => Action::LocalConnect {
            node: number(map, "node", what)?,
            seconds: number(map, "seconds", what)?,
        },
        "record" => Action::Record {
            label: text(map, "label", what)?.to_owned(),
            validator: parse_validator(
                map.get("validator")
                    .ok_or_else(|| format!("{what}: record needs \"validator\""))?,
                what,
            )?,
        },
        other => return Err(format!("{what}: unknown action {other:?}")),
    })
}

pub(crate) fn parse_check(value: &Value, what: &str) -> Res<CheckSpec> {
    let map = value
        .as_object()
        .ok_or_else(|| format!("{what}: a check is not an object"))?;
    let kind = text(map, "kind", what)?.to_owned();
    let params = map
        .iter()
        .filter(|(k, _)| k.as_str() != "kind")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    Ok(CheckSpec { kind, params })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CUT: &str = r#"{
      "id": "S-ID-L12", "title": "A partition", "run": "id-b",
      "steps": [
        {"name": "cut", "at": {"round": 2, "position": "start"},
         "do": {"action": "partition", "groups": [[1, 2, 3], [4, 5]]}},
        {"name": "heal", "at": {"afterBlocks": 20}, "do": {"action": "heal"}},
        {"name": "agree", "at": {"afterBlocks": 6}, "check": [{"kind": "nodes-agree", "within": 1}]}
      ]
    }"#;

    #[test]
    fn a_scenario_file_is_read_with_its_steps() {
        let file = ScenarioFile::parse(CUT).unwrap();
        assert_eq!(
            (file.id, file.run, file.steps.len()),
            (ScenarioId(12), RunId::IdB, 3)
        );
        assert_eq!(
            file.steps[0].at,
            Trigger::Round {
                round: 2,
                end: false
            }
        );
        assert_eq!(file.steps[1].at, Trigger::After(20));
        assert_eq!(file.steps[2].checks[0].kind, "nodes-agree");
        assert!(
            matches!(&file.steps[0].action, Some(Action::Partition { groups }) if groups.len() == 2)
        );
    }

    #[test]
    fn a_misspelt_key_a_repeated_name_and_an_idle_step_are_refused() {
        for (bad, why) in [
            (CUT.replace("\"title\"", "\"titel\""), "unknown key"),
            (
                CUT.replace("\"name\": \"heal\"", "\"name\": \"cut\""),
                "repeats",
            ),
            (
                CUT.replace(
                    "{\"round\": 2, \"position\": \"start\"}",
                    "{\"afterBlocks\": 2}",
                ),
                "relative",
            ),
            (
                CUT.replace("\"do\": {\"action\": \"heal\"}", "\"x\": 1"),
                "unknown key",
            ),
            (
                CUT.replace("\"action\": \"heal\"", "\"action\": \"explode\""),
                "unknown action",
            ),
            (
                CUT.replace("\"position\": \"start\"", "\"position\": \"middle\""),
                "start or end",
            ),
        ] {
            let error = ScenarioFile::parse(&bad).unwrap_err();
            assert!(error.contains(why), "{why}: {error}");
        }
    }

    #[test]
    fn a_scenario_of_another_stage_is_refused() {
        let other = CUT.replace("S-ID-L12", "S-ID-L08");
        assert!(ScenarioFile::parse(&other).unwrap_err().contains("ID-5"));
    }
}
