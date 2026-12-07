//! `ac-trace`: the traces of the escrow model replayed through the production handlers.
//!
//! The model of `tools/models/escrow` simulates random histories of a hash-locked escrow with
//! finality and forks and exports each as a trace in the JSON trace format of Quint (ITF). A trace
//! is a list of states; between two states either a block is added to the tree of blocks (with at
//! most one claim or refund, the finalized height of its parent and a pause flag) or the finalized
//! path grows. This level reads every trace from a file or a directory and, for every block of
//! it, asks the production rules what the model asked of the abstraction:
//!
//! * the block's own action, made as a transaction of the production builders, signed normally,
//!   decoded from its stored bytes and judged by the staged production judgement under the block's
//!   context (height, the parent's finalized height, the pause), on the state the block's chain
//!   leads to, must be accepted, as the model accepted it;
//! * every other action the model has (a refund and a claim with the right and with a wrong secret,
//!   by every account, on every lock) is tried in the same context on the same state, and the
//!   verdict must be the one the specification gives (`spec_code`, the model's predicates
//!   restated), with the specification's refusal code, and nothing changes on a refusal;
//! * the block's action is also tried with the pause flag turned over: a claim or a refund is
//!   admitted in a paused block as in a free one;
//! * after every accepted transaction the credited account and the fee payer have exactly the
//!   changes of balance the lock states (a claim credits the lock's recipient whoever submits it, a
//!   refund its sender), and the open entries of the ledger are the locks the chain has not ended.
//!
//! The counterexample of the unauthorized refund is replayed at the end as a negative case: the
//! refund by an account that is not the lock's sender, after the expiry is final, answers
//! `not_lock_sender` and leaves the state unchanged.
//!
//! Two forms of trace are read. A trace of Quint's simulator has the variant of an action in the
//! block's field `act` (`{"tag": "Claim", "value": {...}}`); the traces of the Python exporter
//! (`export.py`) have a list in `action`. Both come with the states of the model; the lists of
//! handler calls the exporter adds are not read: the calls are derived from the states, so that
//! the replay is the same for both.
//!
//! No input is crafted: every transaction is the production builders' own, signed with the key of
//! its sender.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::Value;

use crate::subjects::assets_apply::Judged;
use crate::subjects::escrow_trace::{
    Act, Ctx, Fixture, Model, Rig, balance_changes, expected_changes, spec_code,
};

/// The fewest traces a gate run replays (the plan's 1,000).
pub const MIN_TRACES: usize = 1_000;

/// The most differences a report keeps.
const KEPT: usize = 40;

/// A block of a trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// The model's id of the block (from 1).
    pub id: i64,
    /// The parent's id, 0 for the genesis.
    pub parent: i64,
    /// The block's height.
    pub height: u32,
    /// The action it carries, if any.
    pub act: Option<Act>,
    /// The finalized height as of its parent.
    pub fin: u32,
    /// The pause flag of its round.
    pub paused: bool,
}

/// A trace: the blocks of the model's tree in the order they were added.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    /// Where it came from.
    pub name: String,
    /// The blocks, the parent of each before it.
    pub blocks: Vec<Block>,
}

/// The integer of an ITF value: a JSON number or `{"#bigint": "n"}`.
fn int(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.get("#bigint")?.as_str()?.parse().ok())
}

/// The members of an ITF map (`{"#map": [[k, v], ...]}`) or of a plain object keyed by number.
fn map_of(value: &Value) -> Result<Vec<(i64, &Value)>, String> {
    if let Some(pairs) = value.get("#map").and_then(Value::as_array) {
        return pairs
            .iter()
            .map(|pair| {
                let pair = pair.as_array().filter(|p| p.len() == 2);
                let key = pair.and_then(|p| int(&p[0]));
                match (pair, key) {
                    (Some(p), Some(key)) => Ok((key, &p[1])),
                    _ => Err("an entry of a map is [key, value] with a number key".to_owned()),
                }
            })
            .collect();
    }
    match value.as_object() {
        Some(object) => object
            .iter()
            .map(|(key, v)| {
                key.parse()
                    .map(|key| (key, v))
                    .map_err(|_| format!("the key {key:?} of the blocks is no number"))
            })
            .collect(),
        None => Err("the blocks are no map".to_owned()),
    }
}

/// The action of a block record.
fn act_of(record: &Value) -> Result<Option<Act>, String> {
    if let Some(variant) = record.get("act") {
        // `{"tag": "Claim", "value": {...}}`, or the older `{"Claim": {...}}`, or a bare name.
        let (tag, body) = match variant {
            Value::String(name) => (Some(name.as_str()), None),
            Value::Object(object) if object.contains_key("tag") => {
                (object["tag"].as_str(), object.get("value"))
            }
            Value::Object(object) if object.len() == 1 => object
                .iter()
                .next()
                .map_or((None, None), |(k, v)| (Some(k.as_str()), Some(v))),
            _ => (None, None),
        };
        let field = |key: &str| body.and_then(|b| b.get(key));
        let lock = || {
            field("lock")
                .and_then(int)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or("an action has no lock")
        };
        let submitter = || {
            field("submitter")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or("an action has no submitter")
        };
        return match tag {
            Some("NoAction") => Ok(None),
            Some("Claim") => Ok(Some(Act::Claim {
                lock: lock()?,
                submitter: submitter()?,
                secret_ok: field("secretOk")
                    .and_then(Value::as_bool)
                    .ok_or("a claim has no secretOk")?,
            })),
            Some("Refund") => Ok(Some(Act::Refund {
                lock: lock()?,
                submitter: submitter()?,
            })),
            other => Err(format!(
                "an action of the kind {other:?} is not the model's"
            )),
        };
    }
    match record.get("action") {
        None | Some(Value::Null) => Ok(None),
        Some(list) => {
            let list = list.as_array().ok_or("the action is no list")?;
            let lock = list
                .get(1)
                .and_then(int)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or("an action has no lock")?;
            let submitter = list
                .get(2)
                .and_then(Value::as_str)
                .ok_or("an action has no submitter")?
                .to_owned();
            match list.first().and_then(Value::as_str) {
                Some("claim") => Ok(Some(Act::Claim {
                    lock,
                    submitter,
                    secret_ok: list
                        .get(3)
                        .and_then(Value::as_bool)
                        .ok_or("a claim has no secret flag")?,
                })),
                Some("refund") => Ok(Some(Act::Refund { lock, submitter })),
                other => Err(format!(
                    "an action of the kind {other:?} is not the model's"
                )),
            }
        }
    }
}

/// The value of the state variable `name`: its own key, or the key of an instance of the module
/// that holds it (`module::name`, as Quint writes the variables of a module it instantiates).
fn variable<'a>(state: &'a Value, name: &str) -> Option<&'a Value> {
    let object = state.as_object()?;
    object.get(name).or_else(|| {
        object
            .iter()
            .find(|(key, _)| key.rsplit("::").next() == Some(name))
            .map(|(_, value)| value)
    })
}

/// The trace an ITF document holds: the blocks of its states, each when it first appears.
pub fn parse_trace(name: &str, document: &Value) -> Result<Trace, String> {
    let states = document
        .get("states")
        .and_then(Value::as_array)
        .ok_or("a trace has no states")?;
    let mut seen: BTreeSet<i64> = BTreeSet::new();
    let mut blocks = Vec::new();
    for state in states {
        let Some(map) = variable(state, "blocks") else {
            continue;
        };
        let mut fresh: Vec<Block> = Vec::new();
        for (id, record) in map_of(map)? {
            if !seen.insert(id) {
                continue;
            }
            let chain: Vec<i64> = record
                .get("chain")
                .and_then(Value::as_array)
                .ok_or("a block has no chain")?
                .iter()
                .filter_map(int)
                .collect();
            let parent = chain
                .len()
                .checked_sub(2)
                .and_then(|at| chain.get(at))
                .copied()
                .unwrap_or(0);
            let small = |key: &str| {
                record
                    .get(key)
                    .and_then(int)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| format!("block {id} has no {key}"))
            };
            fresh.push(Block {
                id,
                parent,
                height: small("height")?,
                act: act_of(record)?,
                fin: small("fin")?,
                paused: record
                    .get("paused")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| format!("block {id} has no pause flag"))?,
            });
        }
        fresh.sort_by_key(|block| block.id);
        blocks.extend(fresh);
    }
    Ok(Trace {
        name: name.to_owned(),
        blocks,
    })
}

/// Every trace of `path`: one file (a document, or lines of documents) or the files of a
/// directory whose names end in `.json` or `.jsonl`, in the order of their names.
pub fn load(path: &Path) -> Result<Vec<Trace>, String> {
    let mut files: Vec<PathBuf> = if path.is_dir() {
        let entries = std::fs::read_dir(path).map_err(|e| format!("{}: {e}", path.display()))?;
        entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|p| p.extension().is_some_and(|x| x == "json" || x == "jsonl"))
            .collect()
    } else {
        vec![path.to_path_buf()]
    };
    files.sort();
    let mut traces = Vec::new();
    for file in files {
        let text =
            std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        let name = file
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        // A document, or a line of documents.
        match serde_json::from_str::<Value>(&text) {
            Ok(document) if document.get("states").is_some() => {
                traces.push(parse_trace(&name, &document).map_err(|e| format!("{name}: {e}"))?);
            }
            _ => {
                for (index, line) in text
                    .lines()
                    .enumerate()
                    .filter(|(_, l)| !l.trim().is_empty())
                {
                    let document: Value = serde_json::from_str(line)
                        .map_err(|e| format!("{name} line {}: {e}", index + 1))?;
                    traces.push(
                        parse_trace(&format!("{name}:{}", index + 1), &document)
                            .map_err(|e| format!("{name} line {}: {e}", index + 1))?,
                    );
                }
            }
        }
    }
    Ok(traces)
}

/// What the replay of one or many traces found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Traces replayed.
    pub traces: u64,
    /// Blocks of the traces.
    pub blocks: u64,
    /// Calls judged by the production rules.
    pub calls: u64,
    /// Calls the production rules accepted.
    pub accepted: u64,
    /// Calls the production rules refused, by code.
    pub refused: BTreeMap<String, u64>,
    /// Calls made with the pause flag turned over.
    pub flipped: u64,
    /// The differences found (the first of them), as lines.
    pub differences: Vec<String>,
    /// How many differences there were.
    pub difference_count: u64,
}

impl Report {
    fn note(&mut self, line: String) {
        self.difference_count += 1;
        if self.differences.len() < KEPT {
            self.differences.push(line);
        }
    }

    /// Add the counts of `other`.
    pub fn absorb(&mut self, other: Report) {
        self.traces += other.traces;
        self.blocks += other.blocks;
        self.calls += other.calls;
        self.accepted += other.accepted;
        for (code, n) in other.refused {
            *self.refused.entry(code).or_default() += n;
        }
        self.flipped += other.flipped;
        self.difference_count += other.difference_count;
        for line in other.differences {
            if self.differences.len() < KEPT {
                self.differences.push(line);
            }
        }
    }

    /// The lines of the report.
    pub fn render(&self) -> String {
        let refused: Vec<String> = self
            .refused
            .iter()
            .map(|(code, n)| format!("{code} {n}"))
            .collect();
        format!(
            "ac-trace: {} traces, {} blocks, {} calls judged by the production rules: {} accepted, \
             refused [{}], {} with the pause turned over, {} verdict differences\n",
            self.traces,
            self.blocks,
            self.calls,
            self.accepted,
            refused.join(", "),
            self.flipped,
            self.difference_count
        )
    }
}

/// One call: the action under the context on a copy of `base`, judged against the specification.
/// Returns the state after it when it was accepted.
#[allow(clippy::too_many_arguments)]
fn call(
    fixture: &Fixture,
    model: &Model,
    base: &Rig,
    act: &Act,
    open: bool,
    fin: u32,
    ctx: &Ctx,
    what: &str,
    report: &mut Report,
) -> Result<Option<Rig>, String> {
    let mut rig = base.clone();
    let sent = fixture
        .send_act(&mut rig, act, ctx)
        .map_err(|e| format!("{what}: {e:?}"))?;
    let lock = model
        .locks
        .get(act.lock())
        .ok_or("a lock the model has not")?;
    let expected = spec_code(lock, open, act, fin);
    let got = sent.code();
    report.calls += 1;
    if expected != got {
        report.note(format!(
            "{what}: {act:?} at fin {fin} (open {open}): the specification says {expected:?}, \
             the handlers say {got:?}"
        ));
    }
    match &sent.judged {
        Judged::Accepted { .. } => {
            report.accepted += 1;
            let seen = balance_changes(base, &rig, &model.accounts)
                .map_err(|e| format!("{what}: {e:?}"))?;
            let owed = expected_changes(model, act, sent.fee())?;
            let owed: BTreeMap<String, i128> = owed
                .into_iter()
                .filter(|(_, change)| *change != 0)
                .collect();
            // A lock's amount moves from the escrow to the credited account, the fee leaves the
            // payer: a claim by its own recipient shows both on one account.
            if seen != owed {
                report.note(format!(
                    "{what}: {act:?}: the balances changed by {seen:?}, the lock's rule owes {owed:?}"
                ));
            }
            let id = fixture
                .ids
                .get(act.lock())
                .ok_or("a lock the model has not")?;
            if rig.is_open(id) {
                report.note(format!(
                    "{what}: {act:?} was accepted and the entry is still open"
                ));
            }
            Ok(Some(rig))
        }
        Judged::Refused { code, .. } => {
            *report.refused.entry(code.clone()).or_default() += 1;
            if rig.ledger != base.ledger {
                report.note(format!(
                    "{what}: {act:?} was refused ({code}) and changed the state"
                ));
            }
            Ok(None)
        }
    }
}

/// Replay one trace.
pub fn replay(model: &Model, trace: &Trace, fixture: &Fixture) -> Result<Report, String> {
    let mut report = Report {
        traces: 1,
        blocks: u64::try_from(trace.blocks.len()).unwrap_or(u64::MAX),
        ..Report::default()
    };
    let mut worlds: BTreeMap<i64, Rig> = BTreeMap::new();
    worlds.insert(0, fixture.rig.clone());
    let mut ended: BTreeMap<i64, BTreeSet<usize>> = BTreeMap::new();
    ended.insert(0, BTreeSet::new());
    let alternatives = model.alternatives();
    for block in &trace.blocks {
        let name = format!("{} block {}", trace.name, block.id);
        let base = worlds
            .get(&block.parent)
            .ok_or_else(|| format!("{name}: its parent {} is not in the trace", block.parent))?
            .clone();
        let done = ended.get(&block.parent).cloned().unwrap_or_default();
        let ctx = Ctx::of_model(block.height, block.fin, block.paused);
        let flipped = Ctx {
            paused: !block.paused,
            ..ctx
        };
        let mut after = base.clone();
        let mut done_after = done.clone();
        if let Some(act) = &block.act {
            let open = !done.contains(&act.lock());
            let lock = model
                .locks
                .get(act.lock())
                .ok_or("a lock the model has not")?;
            if spec_code(lock, open, act, block.fin).is_some() {
                report.note(format!(
                    "{name}: the trace carries {act:?}, which the specification refuses"
                ));
            }
            match call(
                fixture,
                model,
                &base,
                act,
                open,
                block.fin,
                &ctx,
                &name,
                &mut report,
            )? {
                Some(rig) => after = rig,
                None => report.note(format!(
                    "{name}: the handlers refuse {act:?} the model took"
                )),
            }
            report.flipped += 1;
            call(
                fixture,
                model,
                &base,
                act,
                open,
                block.fin,
                &flipped,
                &name,
                &mut report,
            )?;
            done_after.insert(act.lock());
        }
        for alt in &alternatives {
            if Some(alt) == block.act.as_ref() {
                continue;
            }
            let open = !done.contains(&alt.lock());
            call(
                fixture,
                model,
                &base,
                alt,
                open,
                block.fin,
                &ctx,
                &name,
                &mut report,
            )?;
        }
        // The state after the block: its open entries are the locks the chain has not ended.
        for (index, id) in fixture.ids.iter().enumerate() {
            if after.is_open(id) == done_after.contains(&index) {
                report.note(format!(
                    "{name}: lock {index} is {} in the ledger and {} on the chain",
                    if after.is_open(id) { "open" } else { "closed" },
                    if done_after.contains(&index) {
                        "ended"
                    } else {
                        "open"
                    },
                ));
            }
        }
        if after.open_entries() != model.locks.len() - done_after.len() {
            report.note(format!(
                "{name}: the ledger's open entries are not the chain's open locks"
            ));
        }
        worlds.insert(block.id, after);
        ended.insert(block.id, done_after);
    }
    Ok(report)
}

/// The negative case of the unauthorized refund: the first lock's refund by an account that is not
/// its sender, after its expiry is final, is refused with `not_lock_sender` and the state is
/// unchanged. The answer is the line to print, or the fault.
pub fn negative_case(model: &Model, fixture: &Fixture) -> Result<String, String> {
    let lock = model.locks.first().ok_or("the model has no lock")?;
    let stranger = model
        .accounts
        .iter()
        .find(|name| **name != lock.sender)
        .ok_or("the model has no other account")?
        .clone();
    let act = Act::Refund {
        lock: 0,
        submitter: stranger,
    };
    let ctx = Ctx::of_model(lock.expiry + 1, lock.expiry, false);
    let mut rig = fixture.rig.clone();
    let sent = fixture
        .send_act(&mut rig, &act, &ctx)
        .map_err(|e| format!("the negative case: {e:?}"))?;
    if sent.code() != Some("not_lock_sender") {
        return Err(format!(
            "the unauthorized refund answers {:?}, not not_lock_sender",
            sent.code()
        ));
    }
    if rig.ledger != fixture.rig.ledger {
        return Err("the unauthorized refund changed the state".to_owned());
    }
    Ok("ac-trace: the unauthorized refund answers not_lock_sender and leaves the state unchanged\n"
        .to_owned())
}

/// The replay of `traces` by `jobs` threads, each with a fixture of its own.
pub fn run(model: &Model, traces: &[Trace], jobs: usize) -> Result<Report, String> {
    let jobs = jobs.clamp(1, traces.len().max(1));
    let results: Vec<Result<Report, String>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..jobs)
            .map(|job| {
                scope.spawn(move || {
                    let fixture = Fixture::new(model).map_err(|e| format!("the locks: {e:?}"))?;
                    let mut report = Report::default();
                    for trace in traces.iter().skip(job).step_by(jobs) {
                        report.absorb(replay(model, trace, &fixture)?);
                    }
                    Ok(report)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("a replay thread panicked".to_owned()))
            })
            .collect()
    });
    let mut report = Report::default();
    for result in results {
        report.absorb(result?);
    }
    Ok(report)
}

const USAGE: &str = "usage: difftest ac-trace --traces FILE|DIR [--model escrow.qnt | --locks SENDER:RECIPIENT:EXPIRY,...] \
[--min N] [--jobs N]";

/// `difftest ac-trace`: the exit status is 0 when every verdict agrees and at least `--min`
/// traces (1,000 by default) were replayed, 1 otherwise, 2 for a wrong command line.
pub fn main(args: Vec<String>) -> ExitCode {
    let (mut traces, mut model_file, mut locks) = (None, None, None);
    let (mut min, mut jobs) = (MIN_TRACES, 4_usize);
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let value = args.next();
        match (arg.as_str(), value) {
            ("--traces", Some(v)) => traces = Some(PathBuf::from(v)),
            ("--model", Some(v)) => model_file = Some(PathBuf::from(v)),
            ("--locks", Some(v)) => locks = Some(v),
            ("--min", Some(v)) => match v.parse() {
                Ok(n) => min = n,
                Err(_) => {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                }
            },
            ("--jobs", Some(v)) => match v.parse() {
                Ok(n) if n > 0 => jobs = n,
                _ => {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                }
            },
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let Some(traces) = traces else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let model = match (locks, model_file) {
        (Some(spec), _) => Model::from_text(&spec),
        (None, file) => {
            let file = file.unwrap_or_else(default_model);
            std::fs::read_to_string(&file)
                .map_err(|e| format!("{}: {e}", file.display()))
                .and_then(|text| Model::parse(&text))
        }
    };
    let model = match model {
        Ok(model) => model,
        Err(message) => {
            eprintln!("ac-trace: {message}");
            return ExitCode::FAILURE;
        }
    };
    let loaded = match load(&traces) {
        Ok(loaded) => loaded,
        Err(message) => {
            eprintln!("ac-trace: {message}");
            return ExitCode::FAILURE;
        }
    };
    if loaded.len() < min {
        println!(
            "NOT RUNNABLE ac-trace: {} traces under {}, at least {min} wanted",
            loaded.len(),
            traces.display()
        );
        return ExitCode::FAILURE;
    }
    let fixture = match Fixture::new(&model) {
        Ok(fixture) => fixture,
        Err(e) => {
            eprintln!("ac-trace: the locks: {e:?}");
            return ExitCode::FAILURE;
        }
    };
    let negative = match negative_case(&model, &fixture) {
        Ok(line) => line,
        Err(message) => {
            println!("ac-trace: negative case: {message}");
            return ExitCode::FAILURE;
        }
    };
    let report = match run(&model, &loaded, jobs) {
        Ok(report) => report,
        Err(message) => {
            eprintln!("ac-trace: {message}");
            return ExitCode::FAILURE;
        }
    };
    print!("{}{negative}", report.render());
    for line in &report.differences {
        println!("ac-trace: difference: {line}");
    }
    if report.difference_count == 0 {
        println!(
            "ac-trace: {} traces replayed, 0 verdict differences",
            report.traces
        );
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The model's text in the tree of the checkout.
fn default_model() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../models/escrow/escrow.qnt")
}
