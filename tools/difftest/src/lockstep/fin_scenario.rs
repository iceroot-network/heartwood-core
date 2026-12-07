//! The scenario files of the finality release's lockstep runs (`tools/difftest/scenarios/fin/`), the
//! judgement of a chain by slot against the finality reference, and the revert and replay check.
//!
//! ```text
//! { "format": "heartwood-fin-scenario/1", "id": "S-FIN-01", "title": "...", "gate": "A1",
//!   "seed": "fin01", "rounds": 5, "accounts": ["a1"],
//!   "funding": { "a1": "100000000000" },
//!   "down": [ { "validator": "v7", "from": 1, "to": 60 } ],
//!   "silent": [ [20, 24] ],
//!   "milestone": [ "1:finality.fieldsFrom=true", "1:finality.rulesFrom=true",
//!                  "1:finality.stallAlertRounds=1", "1:finality.stallPauseRounds=2" ],
//!   "intents": [ { "at": 3, "kind": "transfer", "sender": "a1", "to": [["a2", "100"]] } ],
//!   "expect": { "blocks": { "min": 200, "max": 260 }, "missedSlots": { "min": 50, "max": 400 },
//!               "emptyRounds": [3], "seatedTop": [ { "round": 2, "positions": [1, 2, 3] } ],
//!               "keyEffective": [ { "validator": 8, "round": 3 } ],
//!               "pausedBlocks": { "min": 20, "max": 60 },
//!               "advancedUnderPause": { "min": 1, "max": 1 } } }
//! ```
//!
//! `milestone` (optional) is the finality keys of the first entry in the form of the devnet's
//! `--milestone-entry 1:KEY=VALUE` ([`super::entry_keys`]); without it the chain is the one of the
//! rounds-by-slot scenarios, with the finality fields zero. With `finality.fieldsFrom` the headers
//! carry the honest finality fields from the lift; with `finality.rulesFrom` the stall rule applies,
//! and an intent's expected verdict at a paused height is `refused:paused` for a kind that is not on
//! the pause list.
//!
//! Format `heartwood-fin-scenario/2` is format 1 with these members more (a format-1 file reads as it
//! did, and a format-1 file that names one of them is refused):
//!
//! ```text
//! { "format": "heartwood-fin-scenario/2", ..., "leader": "idref",
//!   "expect": { ..., "firstFinalized": { "min": 60, "max": 121 },
//!               "levels": { "ok": {...}, "stalled": {...}, "paused": {...} },
//!               "verdicts": { "refused": {...}, "counted": {...}, "floorInReach": {...} },
//!               "stickyBlocks": { "min": 1, "max": 200 } } }
//! ```
//!
//! `leader` names the engine that forges and applies the chain: `idref`, the rules model (the default),
//! or `rust`, the state machine of this release ([`super::rust_led`]), which a chain that moves its seated
//! set on a network that enforces finality needs: the rules model keeps the genesis set there. A Rust-led
//! chain is followed by a second state machine that is restarted by a replay from the genesis block at
//! every round start, and judged by the reference alone. The new expectations read the reference's counts:
//! `firstFinalized` the height of the first block after which the finalized height is above the anchor,
//! `levels` the blocks at each level of the stall rule (a chain that enforces finality), `verdicts` the
//! headers the reference refuses, those with a rule counted only, and those whose producer's latest
//! block lay within the reach (rule 3 in play), and `stickyBlocks` the blocks after which the sticky
//! rule held the expected prevoted height. Every range is `min..=max`.
//!
//! Two more expectations judge the gated set change of a Rust-led chain (`docs/finality.md` section 11):
//!
//! ```text
//!   "seatChanges": [ { "electionRound": 2, "effectRound": 4, "leaving": "v12", "entering": "c1" } ],
//!   "setSequence": { "min": 1, "max": 1 }
//! ```
//!
//! `seatChanges` is the list, exactly, of the changes the reference recorded at the election checks it
//! made over the node's ranking, each with the round of its election block, the round whose start applied
//! it (`null` when the chain ended first) and the two validators by role; `setSequence` the reference's set
//! sequence after the last block.
//!
//! Every chain is judged against `finality_ref.rounds` and the text of the specification by
//! `ref_check.py` (see there for the list), whatever the file expects; `expect` pins what the
//! scenario is meant to show, so that a change of a rule that moves the outcome fails the run. The
//! file holds plain values: no signature, key, frame or altered byte.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Map, Value, json};

use super::entry_keys::EntryKeys;
use super::id::{Engine, StateEngine};
use super::rust_led::RustLeader;
use super::slots::{Down, RecoveryPlan, Restart, SlotPlan, SlotRun};
use crate::n1::Res;
use crate::n1::bridge::Bridge;
use crate::n1::scenario::{Verdict, parse_intent, validator_position};

/// The format string of a scenario file of format 1.
pub const FORMAT: &str = "heartwood-fin-scenario/1";

/// The format string of a scenario file of format 2 (format 1 with a leader and the expectations of
/// the enforced chains).
pub const FORMAT_2: &str = "heartwood-fin-scenario/2";

/// The members of a scenario of format 1.
const MEMBERS_1: [&str; 14] = [
    "format",
    "id",
    "title",
    "gate",
    "seed",
    "rounds",
    "accounts",
    "funding",
    "down",
    "silent",
    "intents",
    "milestone",
    "expect",
    "note",
];

/// The members of `expect` that format 2 adds.
const EXPECT_2: [&str; 10] = [
    "firstFinalized",
    "levels",
    "verdicts",
    "stickyBlocks",
    "seatChanges",
    "setSequence",
    "jailed",
    "evidence",
    "withheldBlocks",
    "recoveries",
];

/// The members of `expect` in format 1.
const EXPECT_1: [&str; 7] = [
    "blocks",
    "missedSlots",
    "emptyRounds",
    "seatedTop",
    "keyEffective",
    "pausedBlocks",
    "advancedUnderPause",
];

/// The engine that forges and applies a scenario's chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Leader {
    /// The rules model of `tools/idref` leads and the state machine follows.
    #[default]
    Idref,
    /// The state machine leads ([`super::rust_led::RustLeader`]) and a second one follows, restarted
    /// by a replay from the genesis block at every round start.
    Rust,
}

/// A change of the seated set as a scenario names it and the reference reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatChange {
    /// The round whose first block recorded the change.
    pub election_round: u32,
    /// The round whose start applied it; `None` when no round start applied it before the chain ended.
    pub effect_round: Option<u32>,
    /// The validator that leaves, by role.
    pub leaving: String,
    /// The validator that enters, by role.
    pub entering: String,
}

/// The reference checker.
pub fn checker() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lockstep/ref_check.py")
}

/// The judge of enforced chains with set changes (`gate_check.py`).
pub fn gate_checker() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lockstep/gate_check.py")
}

/// Run a checker script on `request` (JSON text on its stdin) and read its answer.
pub fn run_checker(script: &Path, request: &str) -> Res<Value> {
    let python = std::env::var("N1_PYTHON")
        .ok()
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "python3".to_owned());
    let mut child = Command::new(&python)
        .args(["-I", "-B"])
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("cannot start {python}: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("the checker has no stdin")?
        .write_all(request.as_bytes())
        .map_err(|e| format!("cannot write to the checker: {e}"))?;
    let output = child
        .wait_with_output()
        .map_err(|e| format!("the checker did not finish: {e}"))?;
    serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("the checker's answer is not JSON: {e}"))
}

/// The directory of the scenario files.
pub fn scenario_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/fin")
}

/// A range `min..=max` of a count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    /// At least.
    pub min: u64,
    /// At most.
    pub max: u64,
}

/// What a scenario is meant to show.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Expect {
    /// The blocks after the genesis block.
    pub blocks: Option<Range>,
    /// The slots in which nobody forged.
    pub missed_slots: Option<Range>,
    /// The rounds that no block opened, exactly.
    pub empty_rounds: Option<Vec<u32>>,
    /// The validators that hold the first seats of a round, as a set (round, genesis positions).
    pub seated_top: Vec<(u32, Vec<u32>)>,
    /// The round in which a validator's new consensus key first signs (position, round).
    pub key_effective: Vec<(u32, u32)>,
    /// The blocks the leader judged paused.
    pub paused_blocks: Option<Range>,
    /// The blocks judged paused whose application advanced the finalized height.
    pub advanced_under_pause: Option<Range>,
    /// The height of the first block after which the finalized height is above the anchor (format 2).
    pub first_finalized: Option<Range>,
    /// The blocks at the levels `ok`, `stalled` and `paused` of the stall rule (format 2).
    pub levels: [Option<Range>; 3],
    /// The headers the reference refuses, those with a rule counted only, and those whose producer's
    /// latest block lay within the reach (format 2).
    pub verdicts: [Option<Range>; 3],
    /// The blocks after which the sticky rule held the expected prevoted height (format 2).
    pub sticky_blocks: Option<Range>,
    /// The changes of the seated set the reference records, exactly (format 2).
    pub seat_changes: Option<Vec<SeatChange>>,
    /// The reference's set sequence after the last block (format 2).
    pub set_sequence: Option<Range>,
    /// The penalties the reference's book records, exactly, in the order recorded (format 2).
    pub jailed: Option<Vec<Penalty>>,
    /// The `EVIDENCE` the chain carries and the evidence the state refused (format 2).
    pub evidence: [Option<Range>; 2],
    /// The blocks whose producer's rewards are withheld (format 2).
    pub withheld_blocks: Option<Range>,
    /// The recovery records the reference decided: applied and void (format 2).
    pub recoveries: [Option<Range>; 2],
}

/// A penalty as a scenario names it and the reference records it (`docs/finality.md` section 9.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Penalty {
    /// The accused, by role.
    pub validator: String,
    /// The slot of the pair.
    pub slot: u32,
    /// The round of the block that recorded it.
    pub round: u32,
    /// The height of that block.
    pub height: u32,
    /// The first round in which the accused is eligible again.
    pub jail_end: u32,
    /// The first round whose blocks are no longer withheld.
    pub withheld_until: u32,
}

/// The names of the members of `expect.recoveries`, and the reference's count of each.
pub const RECOVERIES: [(&str, &str); 2] = [
    ("applied", "recoveries_applied"),
    ("void", "recoveries_void"),
];

/// The names of the members of `expect.evidence`, and the reference's count of each.
pub const EVIDENCE: [(&str, &str); 2] = [
    ("carried", "evidence_applied"),
    ("refused", "evidence_refused"),
];

/// The names of the levels of `expect.levels`, and the reference's count of each.
pub const LEVELS: [(&str, &str); 3] = [
    ("ok", "level_ok"),
    ("stalled", "level_stalled"),
    ("paused", "level_paused"),
];

/// The names of the members of `expect.verdicts`, and the reference's count of each.
pub const VERDICTS: [(&str, &str); 3] = [
    ("refused", "headers_refused"),
    ("counted", "rules_counted"),
    ("floorInReach", "floor_in_reach"),
];

/// A scenario read from its file.
#[derive(Debug, Clone)]
pub struct FinScenario {
    /// The format: 1 or 2.
    pub format: u8,
    /// The id, `S-FIN-nn`.
    pub id: String,
    /// The title.
    pub title: String,
    /// The gate the scenario belongs to.
    pub gate: String,
    /// What to build.
    pub plan: SlotPlan,
    /// The finality keys of the first milestone entry.
    pub milestone: EntryKeys,
    /// What it should show.
    pub expect: Expect,
    /// The engine that leads.
    pub leader: Leader,
}

/// The engines of a chain whose first entry sets `keys`: the rules model leads, the state machine
/// follows.
pub fn engines_for(keys: &EntryKeys) -> Res<Vec<Box<dyn Engine>>> {
    Ok(vec![
        Box::new(Bridge::start_by_slot_with(keys)?),
        Box::new(StateEngine::by_slot_with(keys)),
    ])
}

/// The engines of a chain whose first entry sets `keys`, led by the state machine: a second state machine
/// follows and is restarted by a replay from the genesis block at every round start.
pub fn rust_led_engines(keys: &EntryKeys) -> Vec<Box<dyn Engine>> {
    vec![
        Box::new(RustLeader::new(keys)),
        Box::new(StateEngine::replaying(keys)),
    ]
}

/// The engines of a scenario, by its leader.
pub fn engines_of(s: &FinScenario) -> Res<Vec<Box<dyn Engine>>> {
    match s.leader {
        Leader::Idref => engines_for(&s.milestone),
        Leader::Rust => Ok(rust_led_engines(&s.milestone)),
    }
}

/// The role of a position of a scenario's chain: `v1` to `v53`, then the plan's accounts.
pub fn role_of_position(plan: &SlotPlan, position: u32) -> String {
    if position <= crate::n1::mapping::SEATS {
        return format!("v{position}");
    }
    usize::try_from(position - crate::n1::mapping::SEATS - 1)
        .ok()
        .and_then(|index| plan.accounts.get(index))
        .cloned()
        .unwrap_or_else(|| format!("position {position}"))
}

fn only_keys(object: &Map<String, Value>, allowed: &[&str], what: &str) -> Res<()> {
    match object.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(key) => Err(format!("{what}: {key:?} is not a field of the format")),
        None => Ok(()),
    }
}

fn text<'a>(object: &'a Map<String, Value>, key: &str) -> Res<&'a str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{key} is text"))
}

fn number(object: &Map<String, Value>, key: &str) -> Res<u64> {
    object
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{key} is a whole number"))
}

fn range(value: &Value, what: &str) -> Res<Range> {
    let object = value
        .as_object()
        .ok_or_else(|| format!("{what} is an object"))?;
    only_keys(object, &["min", "max"], what)?;
    let (min, max) = (number(object, "min")?, number(object, "max")?);
    if min > max {
        return Err(format!("{what}: min is above max"));
    }
    Ok(Range { min, max })
}

fn numbers(value: &Value, what: &str) -> Res<Vec<u32>> {
    value
        .as_array()
        .ok_or_else(|| format!("{what} is a list"))?
        .iter()
        .map(|v| {
            v.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| format!("{what} holds whole numbers"))
        })
        .collect()
}

impl FinScenario {
    /// Read a scenario from its JSON text.
    pub fn parse(source: &str) -> Res<FinScenario> {
        let value: Value = serde_json::from_str(source).map_err(|e| format!("not JSON: {e}"))?;
        let object = value.as_object().ok_or("a scenario is an object")?;
        let format: u8 = match text(object, "format")? {
            FORMAT => 1,
            FORMAT_2 => 2,
            _ => return Err(format!("format is not {FORMAT} or {FORMAT_2}")),
        };
        let mut members = MEMBERS_1.to_vec();
        if format == 2 {
            members.extend(["leader", "twotips", "recovery"]);
        }
        only_keys(object, &members, "scenario")?;
        let id = text(object, "id")?.to_owned();
        let scenario_id = id.len() == 8
            && id.starts_with("S-FIN-")
            && id[6..].bytes().all(|b| b.is_ascii_digit());
        let chain_id = id.strip_prefix("chain-").is_some_and(|name| {
            !name.is_empty()
                && name.len() <= 30
                && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
        });
        if !scenario_id && !chain_id {
            return Err(format!("id {id:?} is not S-FIN-nn or chain-name"));
        }
        let rounds = u32::try_from(number(object, "rounds")?).map_err(|_| "rounds is too large")?;
        let accounts: Vec<String> = object
            .get("accounts")
            .and_then(Value::as_array)
            .ok_or("accounts is a list")?
            .iter()
            .map(|v| v.as_str().map(str::to_owned).ok_or("an account is text"))
            .collect::<Result<_, _>>()?;
        let mut funding = BTreeMap::new();
        for (role, amount) in object
            .get("funding")
            .and_then(Value::as_object)
            .ok_or("funding is an object")?
        {
            let amount = amount
                .as_str()
                .and_then(|t| t.parse::<u128>().ok())
                .ok_or_else(|| format!("funding of {role} is a decimal string"))?;
            funding.insert(role.clone(), amount);
        }
        let mut down = Vec::new();
        for entry in object
            .get("down")
            .and_then(Value::as_array)
            .ok_or("down is a list")?
        {
            let o = entry.as_object().ok_or("a down entry is an object")?;
            only_keys(o, &["validator", "from", "to"], "down")?;
            down.push(Down {
                validator: text(o, "validator")?.to_owned(),
                from: u32::try_from(number(o, "from")?).map_err(|_| "from")?,
                to: u32::try_from(number(o, "to")?).map_err(|_| "to")?,
            });
        }
        let mut silent = Vec::new();
        for entry in object
            .get("silent")
            .and_then(Value::as_array)
            .ok_or("silent is a list")?
        {
            let pair = numbers(entry, "a silent stretch")?;
            let [from, to] = pair[..] else {
                return Err("a silent stretch is [first slot, last slot]".into());
            };
            silent.push((from, to));
        }
        let mut intents = Vec::new();
        for (index, raw) in object
            .get("intents")
            .and_then(Value::as_array)
            .ok_or("intents is a list")?
            .iter()
            .enumerate()
        {
            intents.push(parse_intent(index, raw).map_err(|e| format!("intent {index}: {e}"))?);
        }
        let plan = SlotPlan {
            name: id
                .strip_prefix("chain-")
                .map_or_else(|| id.to_lowercase(), str::to_owned),
            seed: text(object, "seed")?.to_owned(),
            rounds,
            accounts,
            intents,
            funding,
            down,
            silent,
            twotips: match object.get("twotips") {
                None => Vec::new(),
                Some(v) => super::tree::twotips_of(v)?,
            },
            recoveries: match object.get("recovery") {
                None => Vec::new(),
                Some(v) => recoveries_of(v)?,
            },
        };
        plan.check()?;
        let milestone = match object.get("milestone") {
            None => EntryKeys::default(),
            Some(v) => EntryKeys::parse(
                &v.as_array()
                    .ok_or("milestone is a list")?
                    .iter()
                    .map(|t| {
                        t.as_str()
                            .map(str::to_owned)
                            .ok_or("a milestone key is text")
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            )?,
        };
        let expect = Expect::parse(object.get("expect").ok_or("expect is required")?, format)?;
        let leader = match object
            .get("leader")
            .map(|v| v.as_str().ok_or("leader is text"))
        {
            None | Some(Ok("idref")) => Leader::Idref,
            Some(Ok("rust")) => Leader::Rust,
            Some(Ok(other)) => return Err(format!("leader {other:?} is not idref or rust")),
            Some(Err(e)) => return Err(e.into()),
        };
        if !plan.recoveries.is_empty() && leader != Leader::Rust {
            return Err("a scenario with a recovery record is led by rust".into());
        }
        if !plan.twotips.is_empty() && leader != Leader::Rust {
            return Err(
                "a scenario with two-tips is led by rust (the rules model carries no evidence)"
                    .into(),
            );
        }
        Ok(FinScenario {
            format,
            leader,
            id,
            title: text(object, "title")?.to_owned(),
            gate: text(object, "gate")?.to_owned(),
            plan,
            milestone,
            expect,
        })
    }

    /// Read the scenario file at `path`.
    pub fn load(path: &Path) -> Res<FinScenario> {
        let source =
            std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        FinScenario::parse(&source).map_err(|e| format!("{}: {e}", path.display()))
    }
}

impl Expect {
    fn parse(value: &Value, format: u8) -> Res<Expect> {
        let object = value.as_object().ok_or("expect is an object")?;
        let mut members = EXPECT_1.to_vec();
        if format == 2 {
            members.extend(EXPECT_2);
        }
        only_keys(object, &members, "expect")?;
        let mut expect = Expect::default();
        if let Some(v) = object.get("blocks") {
            expect.blocks = Some(range(v, "blocks")?);
        }
        if let Some(v) = object.get("missedSlots") {
            expect.missed_slots = Some(range(v, "missedSlots")?);
        }
        if let Some(v) = object.get("emptyRounds") {
            expect.empty_rounds = Some(numbers(v, "emptyRounds")?);
        }
        if let Some(v) = object.get("pausedBlocks") {
            expect.paused_blocks = Some(range(v, "pausedBlocks")?);
        }
        if let Some(v) = object.get("advancedUnderPause") {
            expect.advanced_under_pause = Some(range(v, "advancedUnderPause")?);
        }
        if let Some(v) = object.get("firstFinalized") {
            expect.first_finalized = Some(range(v, "firstFinalized")?);
        }
        if let Some(v) = object.get("stickyBlocks") {
            expect.sticky_blocks = Some(range(v, "stickyBlocks")?);
        }
        if let Some(v) = object.get("setSequence") {
            expect.set_sequence = Some(range(v, "setSequence")?);
        }
        if let Some(v) = object.get("withheldBlocks") {
            expect.withheld_blocks = Some(range(v, "withheldBlocks")?);
        }
        if let Some(v) = object.get("jailed") {
            expect.jailed = Some(
                v.as_array()
                    .ok_or("jailed is a list")?
                    .iter()
                    .map(penalty)
                    .collect::<Res<_>>()?,
            );
        }
        if let Some(v) = object.get("evidence") {
            expect.evidence = named_ranges(Some(v), &EVIDENCE, "evidence")?;
        }
        if let Some(v) = object.get("recoveries") {
            expect.recoveries = named_ranges(Some(v), &RECOVERIES, "recoveries")?;
        }
        if let Some(v) = object.get("seatChanges") {
            expect.seat_changes = Some(
                v.as_array()
                    .ok_or("seatChanges is a list")?
                    .iter()
                    .map(seat_change)
                    .collect::<Res<_>>()?,
            );
        }
        expect.levels = named_ranges(object.get("levels"), &LEVELS, "levels")?;
        expect.verdicts = named_ranges(object.get("verdicts"), &VERDICTS, "verdicts")?;
        for entry in object
            .get("seatedTop")
            .map(|v| v.as_array().ok_or("seatedTop is a list"))
            .transpose()?
            .into_iter()
            .flatten()
        {
            let o = entry.as_object().ok_or("a seatedTop entry is an object")?;
            only_keys(o, &["round", "positions"], "seatedTop")?;
            let round = u32::try_from(number(o, "round")?).map_err(|_| "round")?;
            let positions = numbers(o.get("positions").ok_or("positions")?, "positions")?;
            expect.seated_top.push((round, positions));
        }
        for entry in object
            .get("keyEffective")
            .map(|v| v.as_array().ok_or("keyEffective is a list"))
            .transpose()?
            .into_iter()
            .flatten()
        {
            let o = entry
                .as_object()
                .ok_or("a keyEffective entry is an object")?;
            only_keys(o, &["validator", "round"], "keyEffective")?;
            expect.key_effective.push((
                u32::try_from(number(o, "validator")?).map_err(|_| "validator")?,
                u32::try_from(number(o, "round")?).map_err(|_| "round")?,
            ));
        }
        Ok(expect)
    }
}

/// The roles a `validators` item of a recovery names: `v7`, a plan account such as `c1`, or a stretch of
/// genesis validators `v1-v35`.
fn roles_of(item: &str) -> Res<Vec<String>> {
    let Some((first, last)) = item.split_once('-') else {
        return Ok(vec![item.to_owned()]);
    };
    let position = |role: &str| -> Res<u32> {
        role.strip_prefix('v')
            .and_then(|n| n.parse::<u32>().ok())
            .ok_or_else(|| format!("{item:?}: a stretch is vN-vM"))
    };
    let (from, to) = (position(first)?, position(last)?);
    if from > to {
        return Err(format!("{item:?}: the stretch runs backwards"));
    }
    Ok((from..=to).map(|p| format!("v{p}")).collect())
}

/// The `recovery` member of a scenario: the releases of the chain.
///
/// ```text
/// "recovery": [ { "afterHeight": 80, "round": 3, "setId": 2, "anchorHeight": 60,
///                 "validators": ["v1-v35", "c1", "v36-v52"] } ]
/// ```
///
/// After the block at `afterHeight` the milestone file gains a later entry with the record (`docs/finality.md`
/// section 14.2); the anchor is the chain's block at `anchorHeight`; the record lists the accounts by role.
fn recoveries_of(value: &Value) -> Res<Vec<RecoveryPlan>> {
    let mut out = Vec::new();
    for entry in value.as_array().ok_or("recovery is a list")? {
        let o = entry.as_object().ok_or("a recovery entry is an object")?;
        only_keys(
            o,
            &[
                "afterHeight",
                "round",
                "setId",
                "anchorHeight",
                "validators",
            ],
            "recovery",
        )?;
        let n = |key: &str| -> Res<u32> {
            u32::try_from(number(o, key)?).map_err(|_| format!("{key} is too large"))
        };
        let mut validators = Vec::new();
        for item in o
            .get("validators")
            .and_then(Value::as_array)
            .ok_or("validators is a list")?
        {
            validators.extend(roles_of(item.as_str().ok_or("a validator is text")?)?);
        }
        out.push(RecoveryPlan {
            after_height: n("afterHeight")?,
            round: n("round")?,
            set_id: n("setId")?,
            anchor_height: n("anchorHeight")?,
            validators,
        });
    }
    Ok(out)
}

/// One entry of `seatChanges`.
fn seat_change(value: &Value) -> Res<SeatChange> {
    let o = value
        .as_object()
        .ok_or("a seatChanges entry is an object")?;
    only_keys(
        o,
        &["electionRound", "effectRound", "leaving", "entering"],
        "seatChanges",
    )?;
    let round = |key: &str| -> Res<u32> {
        u32::try_from(number(o, key)?).map_err(|_| format!("{key} is too large"))
    };
    let effect_round = match o.get("effectRound") {
        Some(Value::Null) => None,
        Some(_) => Some(round("effectRound")?),
        None => return Err("a seatChanges entry names its effectRound (null when none)".into()),
    };
    Ok(SeatChange {
        election_round: round("electionRound")?,
        effect_round,
        leaving: text(o, "leaving")?.to_owned(),
        entering: text(o, "entering")?.to_owned(),
    })
}

/// One entry of `jailed`.
fn penalty(value: &Value) -> Res<Penalty> {
    let o = value.as_object().ok_or("a jailed entry is an object")?;
    only_keys(
        o,
        &[
            "validator",
            "slot",
            "round",
            "height",
            "jailEnd",
            "withheldUntil",
        ],
        "jailed",
    )?;
    let n = |key: &str| -> Res<u32> {
        u32::try_from(number(o, key)?).map_err(|_| format!("{key} is too large"))
    };
    Ok(Penalty {
        validator: text(o, "validator")?.to_owned(),
        slot: n("slot")?,
        round: n("round")?,
        height: n("height")?,
        jail_end: n("jailEnd")?,
        withheld_until: n("withheldUntil")?,
    })
}

/// The ranges of an object whose members are the names of `names` (each optional).
fn named_ranges<const N: usize>(
    value: Option<&Value>,
    names: &[(&str, &str); N],
    what: &str,
) -> Res<[Option<Range>; N]> {
    let mut out = [None; N];
    let Some(value) = value else {
        return Ok(out);
    };
    let object = value
        .as_object()
        .ok_or_else(|| format!("{what} is an object"))?;
    let allowed: Vec<&str> = names.iter().map(|(name, _)| *name).collect();
    only_keys(object, &allowed, what)?;
    if object.is_empty() {
        return Err(format!("{what} names nothing"));
    }
    for (slot, (name, _)) in out.iter_mut().zip(names) {
        if let Some(v) = object.get(*name) {
            *slot = Some(range(v, &format!("{what}.{name}"))?);
        }
    }
    Ok(out)
}

/// Every scenario file of a directory, in file-name order.
pub fn load_dir(dir: &Path) -> Res<Vec<FinScenario>> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort();
    paths.iter().map(|p| FinScenario::load(p)).collect()
}

/// The facts of a run in the form `ref_check.py` reads.
pub fn reference_request(run: &SlotRun) -> Value {
    let hex = |bytes: &[u8]| heartwood_primitives::hex::encode(bytes);
    let blocks: Vec<Value> = run
        .blocks
        .iter()
        .map(|b| {
            json!({
                "mhpf": b.fields.mhpf, "mhp": b.fields.mhp, "set_hash": hex(&b.fields.set_hash),
                "height": b.height, "slot": b.slot, "round": b.round, "opens": b.opens,
                "producer": b.producer, "index": b.index, "rank": b.rank,
                "reward": b.reward.to_string(),
                "missed": b.missed.iter().map(|(s, p)| json!([s, p])).collect::<Vec<_>>(),
                "key": heartwood_primitives::hex::encode(&b.key_id),
                "id": hex(&b.block_id),
                "finality": b.finality.map(|f| json!({
                    "paused": f.paused, "finalized": f.finalized, "expected": f.expected,
                    "last_advance": f.last_advance.map(|(round, height)| json!([round, height])),
                })),
                "money": b.money.as_ref().map(|m| json!({
                    "donations": m.donations.iter().map(|(a, x)| json!([hex(a), x.to_string()])).collect::<Vec<_>>(),
                    "total_fee": m.total_fee.to_string(), "burned_fees": m.burned_fees.to_string(),
                    "forger_payout": m.forger_payout.to_string(), "withheld": m.withheld.to_string(),
                    "burns": m.burns.to_string(),
                    "issued": m.issued.to_string(), "burned": m.burned.to_string(),
                    "economics_hash": hex(&m.economics_hash),
                })),
            })
        })
        .collect();
    // The judge's parameters come from the keys the scenario named for the first entry (`SlotRun::milestone`),
    // never from the milestone values the leader reports: a key the scenario leaves out is the reference's
    // default (`finality_ref.params`, a null here). The leader's values are compared with the keys apart
    // (`leader_parameter_differences`).
    let keys = &run.milestone;
    let rules = keys.switch_is_on("finality.rulesFrom");
    let fields = keys.switch_is_on("finality.fieldsFrom");
    // the phase of the header rules (`finality_ref.validity`): enforced with `finality.rulesFrom`, shadow with
    // `finality.fieldsFrom` alone, before the lift without either
    let phase = if rules {
        "enforced"
    } else if fields {
        "shadow"
    } else {
        "pre_lift"
    };
    let rounds = |key: &str| keys.rounds(key).map_or(Value::Null, Value::from);
    let stall = if rules {
        json!({
            "alert": rounds("finality.stallAlertRounds"),
            "pause": rounds("finality.stallPauseRounds"),
        })
    } else {
        Value::Null
    };
    let outcomes: Vec<Value> = run
        .outcomes
        .iter()
        .map(|o| {
            json!({
                "intent": o.intent, "height": o.height,
                "pause_kind": run.pause_kinds.get(o.intent).copied().flatten(),
                "verdict": o.verdict.text(),
            })
        })
        .collect();
    let seating: Map<String, Value> = run
        .seating
        .iter()
        .map(|(round, seats)| {
            (
                round.to_string(),
                json!({ "seated": seats.seated, "order": seats.order }),
            )
        })
        .collect();
    // what the election check of each round start read and left, when the leader told it: the gated set
    // change is then judged by the reference (`judge_round_start` of ref_check.py)
    let gate: Map<String, Value> = run
        .seating
        .iter()
        .filter_map(|(round, seats)| {
            seats.gate.as_ref().map(|g| {
                (
                    round.to_string(),
                    json!({
                        "ranking": g.ranking, "jailed": g.jailed, "resigned": g.resigned,
                        "sequence": g.sequence,
                        "recorded": g.recorded.map(|(leaving, entering, height)| json!({
                            "leaving": leaving, "entering": entering, "election_height": height,
                        })),
                    }),
                )
            })
        })
        .collect();
    let mut set_accounts: Map<String, Value> = (1..=crate::n1::mapping::SEATS)
        .map(|p| {
            (
                p.to_string(),
                run.stored
                    .accounts
                    .get(&format!("v{p}"))
                    .cloned()
                    .map_or(Value::Null, Value::from),
            )
        })
        .collect();
    let mut set_keys: Map<String, Value> = run
        .genesis_keys
        .iter()
        .map(|(p, id)| (p.to_string(), Value::from(hex(id))))
        .collect();
    for (position, (role, key)) in &run.account_keys {
        set_accounts.insert(
            position.to_string(),
            run.stored
                .accounts
                .get(role)
                .cloned()
                .map_or(Value::Null, Value::from),
        );
        set_keys.insert(position.to_string(), Value::from(hex(key)));
    }
    let keys: Map<String, Value> = run
        .keys
        .iter()
        .map(|(position, ids)| {
            (
                position.to_string(),
                Value::from(
                    ids.iter()
                        .map(|id| heartwood_primitives::hex::encode(id))
                        .collect::<Vec<_>>(),
                ),
            )
        })
        .collect();
    // the state-level two-tips: the pairs with their evidence objects, the verdicts on the evidence and every block
    // a producer signed (the judge reads the previous signed height and the book of penalties from them); a pair
    // across slots is marked `cross`, and a block signed by one of the two forgers of a validator names it (both
    // only where they occur, so a chain without a second forger is asked as before)
    let twotip = run.twotip.as_ref().map(|t| {
        json!({
            "pairs": t.pairs.iter().map(|p| {
                let mut pair = json!({
                    "slot": p.slot, "producer": p.producer, "sibling": p.sibling,
                    "first": [p.first.0, hex(&p.first.1)], "second": [p.second.0, hex(&p.second.1)],
                    "object": hex(&p.object),
                });
                if p.cross && let Some(o) = pair.as_object_mut() {
                    o.insert("cross".into(), json!(true));
                }
                pair
            }).collect::<Vec<_>>(),
            "evidence": t.evidence.iter().map(|e| json!({
                "pair": e.pair, "height": e.height, "verdict": e.verdict,
            })).collect::<Vec<_>>(),
            "signed": t.signed.iter().map(|s| match s.forger.name() {
                Some(forger) => json!([s.producer, s.height, s.slot, hex(&s.id), forger]),
                None => json!([s.producer, s.height, s.slot, hex(&s.id)]),
            }).collect::<Vec<_>>(),
        })
    });
    let recovery: Vec<Value> = run
        .recoveries
        .iter()
        .map(|r| {
            json!({
                "after_height": r.after_height, "round": r.round, "set_id": r.set_id,
                "anchor_height": r.anchor_height, "anchor_id": hex(&r.anchor_id),
                "validators": r.validators,
            })
        })
        .collect();
    json!({
        "seats": crate::n1::mapping::SEATS,
        "slot_seconds": super::slots::SLOT_SECONDS,
        "recovery": recovery,
        "twotip": twotip,
        "penalties": {
            "jail_checks": rounds("finality.jailElectionChecks"),
            "withheld_rounds": rounds("finality.withheldRounds"),
        },
        "blocks": blocks,
        "seating": seating,
        "keys": keys,
        "updates": run.updates.iter().map(|(v, h)| json!({"validator": v, "height": h})).collect::<Vec<_>>(),
        "stall": stall,
        "outcomes": outcomes,
        "fields_lifted": fields,
        "phase": phase,
        "gate": if gate.is_empty() { Value::Null } else { Value::Object(gate) },
        "cadence": rounds("finality.electionCheckRounds"),
        // what the validator-set hash of a header is made of: the chain, the genesis block, and the account and
        // first consensus key of each genesis validator and each account of the plan (`keys` holds the later keys
        // of those that updated)
        "set": {
            "chain_id": crate::n1::ids::CHAIN_ID,
            "genesis": hex(&run.genesis_id),
            "accounts": set_accounts,
            "keys": set_keys,
        },
    })
}

/// The milestone values the leader reports for the chain (`InitAnswer::config`, from its milestone loader)
/// against the keys the scenario named for the first entry: a switch the scenario sets or leaves off, and a
/// number of rounds it sets, that the leader reports otherwise is a difference. A number of rounds the scenario
/// leaves out is not compared here: the judge takes the reference's default for it, so a leader whose default
/// differs parts from the judge on the chain itself.
pub fn leader_parameter_differences(run: &SlotRun) -> Vec<String> {
    leader_config_differences(&run.milestone, &run.stored.config)
}

/// [`leader_parameter_differences`] for the keys `keys` and the leader's configuration text `config`.
pub fn leader_config_differences(keys: &EntryKeys, config: &str) -> Vec<String> {
    let Ok(config) = serde_json::from_str::<Value>(config) else {
        return vec!["the leader's milestone values are not JSON".to_owned()];
    };
    let mut out = Vec::new();
    for (key, name) in [
        ("finality.fieldsFrom", "fields_from"),
        ("finality.rulesFrom", "rules_from"),
    ] {
        let named = keys.switch_is_on(key);
        let reported = config[name] == json!(true);
        if named != reported {
            out.push(format!(
                "the leader reports {name} {}, the scenario's {key} is {named}",
                config[name]
            ));
        }
    }
    for (key, name) in [
        ("finality.electionCheckRounds", "election_check_rounds"),
        ("finality.stallAlertRounds", "stall_alert_rounds"),
        ("finality.stallPauseRounds", "stall_pause_rounds"),
        ("finality.jailElectionChecks", "jail_election_checks"),
        ("finality.withheldRounds", "withheld_rounds"),
    ] {
        if let Some(n) = keys.rounds(key)
            && config[name] != json!(n)
        {
            out.push(format!(
                "the leader reports {name} {}, the scenario sets {key} to {n}",
                config[name]
            ));
        }
    }
    out
}

/// What the reference said of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceReport {
    /// The rounds that no block opened.
    pub empty_rounds: Vec<u32>,
    /// The counts the checker made.
    pub counts: BTreeMap<String, u64>,
    /// The changes of the seated set the reference recorded on a chain whose round starts it judged
    /// (positions; [`role_of_position`] names them), in the order recorded.
    pub seat_changes: Vec<SeatChangeSeen>,
    /// The penalties the reference's book recorded on a chain with two-tips: the accused's position and
    /// the record (its `validator` left empty), in the order recorded.
    pub penalties: Vec<(u32, Penalty)>,
}

/// A change of the seated set as the reference recorded it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeatChangeSeen {
    /// The round of the election block.
    pub election_round: u32,
    /// The election block's height.
    pub election_height: u32,
    /// The round whose start applied it, if one did.
    pub effect_round: Option<u32>,
    /// The position that leaves.
    pub leaving: u32,
    /// The position that enters.
    pub entering: u32,
}

/// Judge a run against the finality reference. An error carries what the reference found wrong.
pub fn judge_against_reference(run: &SlotRun) -> Res<ReferenceReport> {
    judge_request(&reference_request(run))
}

/// [`judge_against_reference`] for a request already made (the tests judge facts of their own).
pub fn judge_request(request: &Value) -> Res<ReferenceReport> {
    let answer = run_checker(&checker(), &request.to_string())?;
    let penalties = answer["penalties"]
        .as_array()
        .map(|list| list.iter().map(penalty_seen).collect::<Res<Vec<_>>>())
        .transpose()?
        .unwrap_or_default();
    if answer["ok"] != json!(true) {
        let errors: Vec<String> = answer["errors"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|e| e.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        return Err(format!("the reference disagrees: {}", errors.join("; ")));
    }
    Ok(ReferenceReport {
        empty_rounds: answer["empty_rounds"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok()))
                    .collect()
            })
            .unwrap_or_default(),
        counts: answer["counts"]
            .as_object()
            .map(|o| {
                o.iter()
                    .filter_map(|(k, v)| v.as_u64().map(|n| (k.clone(), n)))
                    .collect()
            })
            .unwrap_or_default(),
        seat_changes: answer["seat_changes"]
            .as_array()
            .map(|list| list.iter().map(seat_change_seen).collect::<Res<_>>())
            .transpose()?
            .unwrap_or_default(),
        penalties,
    })
}

/// A penalty the reference's book recorded: the accused by position.
fn penalty_seen(value: &Value) -> Res<(u32, Penalty)> {
    let n = |key: &str| -> Res<u32> {
        value[key]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| format!("the reference's penalty has no {key}"))
    };
    Ok((
        n("accused")?,
        Penalty {
            validator: String::new(),
            slot: n("slot")?,
            round: n("last_round")?,
            height: n("evidence_height")?,
            jail_end: n("jail_end")?,
            withheld_until: n("withheld_until")?,
        },
    ))
}

fn seat_change_seen(value: &Value) -> Res<SeatChangeSeen> {
    let n = |key: &str| -> Res<u32> {
        value[key]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| format!("the reference's seat change has no {key}"))
    };
    Ok(SeatChangeSeen {
        election_round: n("election_round")?,
        election_height: n("election_height")?,
        effect_round: match &value["effect_round"] {
            Value::Null => None,
            _ => Some(n("effect_round")?),
        },
        leaving: n("leaving")?,
        entering: n("entering")?,
    })
}

/// Check what the scenario expects of a run; every difference is a line.
pub fn check_expectations(
    s: &FinScenario,
    run: &SlotRun,
    reference: &ReferenceReport,
) -> Vec<String> {
    let mut out = Vec::new();
    let e = &s.expect;
    let blocks = run.blocks.len() as u64;
    if let Some(r) = e.blocks
        && !(r.min..=r.max).contains(&blocks)
    {
        out.push(format!("{} blocks, expected {}..={}", blocks, r.min, r.max));
    }
    let missed: u64 = run.blocks.iter().map(|b| b.missed.len() as u64).sum();
    if let Some(r) = e.missed_slots
        && !(r.min..=r.max).contains(&missed)
    {
        out.push(format!(
            "{} missed slots, expected {}..={}",
            missed, r.min, r.max
        ));
    }
    if let Some(rounds) = &e.empty_rounds
        && *rounds != reference.empty_rounds
    {
        out.push(format!(
            "empty rounds {:?}, expected {:?}",
            reference.empty_rounds, rounds
        ));
    }
    for (round, positions) in &e.seated_top {
        let Some(seats) = run.seating.get(round) else {
            out.push(format!("round {round} has no seating"));
            continue;
        };
        let mut top: Vec<u32> = seats.seated.iter().take(positions.len()).copied().collect();
        top.sort_unstable();
        let mut want = positions.clone();
        want.sort_unstable();
        if top != want {
            out.push(format!(
                "round {round}: the first {} seats are {:?}, expected {:?}",
                positions.len(),
                top,
                want
            ));
        }
    }
    for (validator, round) in &e.key_effective {
        let Some(ids) = run.keys.get(validator) else {
            out.push(format!("v{validator} updated no key"));
            continue;
        };
        let first = run
            .blocks
            .iter()
            .filter(|b| b.producer == *validator && ids.len() > 1 && b.key_id == ids[1])
            .map(|b| b.round)
            .min();
        if first != Some(*round) {
            out.push(format!(
                "the new key of v{validator} first signs in round {first:?}, expected {round}"
            ));
        }
    }
    let paused = run
        .blocks
        .iter()
        .filter(|b| b.finality.is_some_and(|f| f.paused))
        .count() as u64;
    if let Some(r) = e.paused_blocks
        && !(r.min..=r.max).contains(&paused)
    {
        out.push(format!(
            "{paused} blocks judged paused, expected {}..={}",
            r.min, r.max
        ));
    }
    let mut before = 1;
    let mut advanced_under_pause = 0u64;
    for b in &run.blocks {
        if let Some(f) = b.finality {
            advanced_under_pause += u64::from(f.paused && f.finalized > before);
            before = f.finalized;
        }
    }
    if let Some(r) = e.advanced_under_pause
        && !(r.min..=r.max).contains(&advanced_under_pause)
    {
        out.push(format!(
            "{advanced_under_pause} blocks advanced the finalized height under the pause, expected {}..={}",
            r.min, r.max
        ));
    }
    out.extend(check_counts(e, reference));
    if let Some(want) = &e.jailed {
        let got: Vec<Penalty> = reference
            .penalties
            .iter()
            .map(|(accused, p)| Penalty {
                validator: role_of_position(&s.plan, *accused),
                ..p.clone()
            })
            .collect();
        if &got != want {
            out.push(format!("penalties {got:?}, expected {want:?}"));
        }
    }
    if let Some(want) = &e.seat_changes {
        let got: Vec<SeatChange> = reference
            .seat_changes
            .iter()
            .map(|c| SeatChange {
                election_round: c.election_round,
                effect_round: c.effect_round,
                leaving: role_of_position(&s.plan, c.leaving),
                entering: role_of_position(&s.plan, c.entering),
            })
            .collect();
        if &got != want {
            out.push(format!(
                "seat changes {}, expected {}",
                seat_changes_text(&got),
                seat_changes_text(want)
            ));
        }
    }
    for down in &s.plan.down {
        let position = validator_position(&down.validator).unwrap_or(0);
        if let Some(b) = run
            .blocks
            .iter()
            .find(|b| b.producer == position && (down.from..=down.to).contains(&b.slot))
        {
            out.push(format!(
                "{} was down in slots {}..={} and forged in slot {}",
                down.validator, down.from, down.to, b.slot
            ));
        }
    }
    for outcome in &run.outcomes {
        let want = &s.plan.intents[outcome.intent].id;
        if &outcome.verdict != want {
            out.push(format!(
                "intent {} (height {}): {:?}, expected {:?}",
                outcome.intent, outcome.height, outcome.verdict, want
            ));
        }
    }
    let carried: usize = run.outcomes.len();
    let wanted = s
        .plan
        .intents
        .iter()
        .filter(|i| i.is_transaction() && i.id != Verdict::Absent)
        .count();
    if carried != wanted {
        out.push(format!(
            "{carried} intents have an outcome, {wanted} were due"
        ));
    }
    out
}

/// A list of seat changes as one line.
fn seat_changes_text(changes: &[SeatChange]) -> String {
    let items: Vec<String> = changes
        .iter()
        .map(|c| {
            format!(
                "{} for {} elected in round {}, in effect from {}",
                c.entering,
                c.leaving,
                c.election_round,
                c.effect_round
                    .map_or_else(|| "no round".to_owned(), |r| format!("round {r}"))
            )
        })
        .collect();
    format!("[{}]", items.join("; "))
}

/// One expectation of format 2 against the reference's count `count`; a line when it differs.
fn count_within(
    reference: &ReferenceReport,
    what: &str,
    count: &str,
    want: Range,
) -> Option<String> {
    match reference.counts.get(count) {
        Some(n) if (want.min..=want.max).contains(n) => None,
        Some(n) => Some(format!("{what} {n}, expected {}..={}", want.min, want.max)),
        None => Some(format!(
            "{what}: the reference counts none on this chain (expected {}..={})",
            want.min, want.max
        )),
    }
}

/// The expectations of format 2 against the reference's counts; every difference is a line.
fn check_counts(e: &Expect, reference: &ReferenceReport) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(r) = e.first_finalized {
        out.extend(match reference.counts.get("first_finalized") {
            Some(0) | None => Some(format!(
                "nothing finalized above the anchor, expected a first finalization at {}..={}",
                r.min, r.max
            )),
            Some(_) => count_within(
                reference,
                "first finalization at height",
                "first_finalized",
                r,
            ),
        });
    }
    for ((name, count), want) in LEVELS.iter().zip(e.levels) {
        out.extend(
            want.and_then(|r| {
                count_within(reference, &format!("blocks at level {name}:"), count, r)
            }),
        );
    }
    for ((name, count), want) in VERDICTS.iter().zip(e.verdicts) {
        out.extend(
            want.and_then(|r| count_within(reference, &format!("headers {name}:"), count, r)),
        );
    }
    out.extend(
        e.set_sequence
            .and_then(|r| count_within(reference, "set sequence", "set_sequence", r)),
    );
    for ((name, count), want) in EVIDENCE.iter().zip(e.evidence) {
        out.extend(
            want.and_then(|r| count_within(reference, &format!("evidence {name}:"), count, r)),
        );
    }
    out.extend(
        e.withheld_blocks
            .and_then(|r| count_within(reference, "withheld blocks", "withheld_blocks", r)),
    );
    for ((name, count), want) in RECOVERIES.iter().zip(e.recoveries) {
        out.extend(
            want.and_then(|r| {
                count_within(reference, &format!("recovery records {name}:"), count, r)
            }),
        );
    }
    out.extend(e.sticky_blocks.and_then(|r| {
        count_within(
            reference,
            "blocks held by the sticky rule:",
            "sticky_held",
            r,
        )
    }));
    out
}

/// Take back the last `blocks` blocks of every engine, check the digests against the run's, then
/// hand the following engines the same blocks again and check that they reach the same digests.
pub fn revert_and_replay(engines: &mut [Box<dyn Engine>], run: &SlotRun, blocks: usize) -> Res<()> {
    let tip = run.digests.len() - 1;
    if blocks == 0 {
        return Ok(()); // the newest block is the first after a restart: nothing the journal can take back
    }
    if blocks > tip {
        return Err(format!("cannot take back {blocks} of {tip} blocks"));
    }
    for engine in engines.iter_mut() {
        let digest = engine
            .revert(u32::try_from(blocks).map_err(|_| "blocks")?)
            .map_err(|e| format!("{} reverting: {e}", engine.name()))?;
        let want = &run.digests[tip - blocks];
        if &digest != want {
            return Err(format!(
                "{} after taking back {blocks} blocks: digest {digest}, the run had {want}",
                engine.name()
            ));
        }
    }
    for engine in engines.iter_mut().filter(|e| e.follows()) {
        for (offset, block) in run.followed[run.followed.len() - blocks..]
            .iter()
            .enumerate()
        {
            let digest = engine
                .follow(block)
                .map_err(|e| format!("{} replaying: {e}", engine.name()))?;
            let want = &run.digests[tip - blocks + 1 + offset];
            if &digest != want {
                return Err(format!(
                    "{} replaying block {}: digest {digest}, the run had {want}",
                    engine.name(),
                    tip - blocks + 2 + offset
                ));
            }
        }
    }
    Ok(())
}

/// What the run's own follower shows of its restarts. The follower of a Rust-led chain that enforces finality
/// ([`StateEngine::replaying`]) is restarted at every round start after the first by a replay of every block it
/// followed from the genesis block; a round start without such a restart, or a restart that replays fewer or
/// more blocks than the follower had followed, is a difference. Other chains are not asked for it.
pub fn restart_differences(s: &FinScenario, run: &SlotRun) -> Vec<String> {
    if s.leader != Leader::Rust || !s.milestone.switch_is_on("finality.rulesFrom") {
        return Vec::new();
    }
    let openers: Vec<u32> = run
        .blocks
        .iter()
        .filter(|b| b.opens)
        .map(|b| b.height)
        .collect();
    replay_restart_differences(&openers, &run.restarts)
}

/// [`restart_differences`] over the heights of the round-opening blocks after the genesis round and the
/// restarts a run recorded.
pub fn replay_restart_differences(openers: &[u32], restarts: &[Restart]) -> Vec<String> {
    let mut out = Vec::new();
    for height in openers {
        let here: Vec<&Restart> = restarts.iter().filter(|r| r.height == *height).collect();
        if here.is_empty() {
            out.push(format!(
                "height {height}: the follower was not restarted at the round start"
            ));
        }
        for r in here {
            if r.replayed != u64::from(r.followed) {
                out.push(format!(
                    "height {height}: the restart of {} replayed {} blocks from the genesis block, it had followed {}",
                    r.engine, r.replayed, r.followed
                ));
            }
        }
    }
    for r in restarts.iter().filter(|r| !openers.contains(&r.height)) {
        out.push(format!(
            "height {}: {} was restarted away from a round start",
            r.height, r.engine
        ));
    }
    out
}

/// The outcome of one scenario's run.
#[derive(Debug, Clone)]
pub struct Verdicts {
    /// The scenario's id.
    pub id: String,
    /// The blocks built.
    pub blocks: usize,
    /// The difference lines (empty on a pass).
    pub differences: Vec<String>,
}

/// The differences of a scenario's chain `run`: the chain judged against the reference and the scenario's
/// expectations, the leader's parameters, the follower's restarts, and, on a chain with two-tips, the
/// records of the node's view of the held tree against the reference's views (`twotip_compare.py`:
/// each pair, contradiction, fork verdict, demotion and re-selection, the tip and the floor).
pub fn scenario_differences(s: &FinScenario, run: &SlotRun) -> Vec<String> {
    let mut differences = Vec::new();
    match judge_against_reference(run) {
        Ok(reference) => differences.extend(check_expectations(s, run, &reference)),
        Err(message) => differences.push(message),
    }
    differences.extend(leader_parameter_differences(run));
    differences.extend(restart_differences(s, run));
    if let Some(twotip) = run.twotip.as_ref()
        && let Err(message) = super::tree::compare_run(&twotip.tree)
    {
        differences.push(format!("the view: {message}"));
    }
    differences
}

/// Build a scenario's chain with its engines (the leader first), judge it ([`scenario_differences`]),
/// then revert and replay the last blocks.
pub fn run_scenario(s: &FinScenario, engines: &mut [Box<dyn Engine>]) -> Res<(SlotRun, Verdicts)> {
    let run = super::slots::run_slots(engines, &s.plan)?;
    let mut differences = scenario_differences(s, &run);
    let since_restart = run
        .blocks
        .iter()
        .filter(|b| b.height > run.restarted_at)
        .count();
    if let Err(message) = revert_and_replay(engines, &run, since_restart.min(7)) {
        differences.push(message);
    }
    let verdicts = Verdicts {
        id: s.id.clone(),
        blocks: run.blocks.len(),
        differences,
    };
    Ok((run, verdicts))
}
