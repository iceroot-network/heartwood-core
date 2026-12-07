//! The specification vectors of the IceRoot formats (`vectors/id`, format `heartwood-vectors/2`):
//! the files, the manifest, the partition of the operations by gate and the runner.
//!
//! A file `I<nn>.jsonl` holds a meta line and then records `{class, op, input, output, note}`.
//! `manifest.json` carries the SHA-256 of every file and the table that maps each `(class, op)` to
//! its production subject, delivery milestone and gate. The runner answers each record of the
//! selected rows with [`crate::subjects`] and compares the answer with the record's output.
//!
//! A record ends in one of six ways: it passes; it passes only in part (the answer leaves out a
//! field of the output that Heartwood cannot yet render, and says which); it fails; Heartwood has
//! no code for the operation yet; the record needs bytes cut, appended or patched on purpose and
//! is held back instead of being run; or it is judged in a named test (see [`judged`]). Only the
//! first is a pass. A judged-in record is counted apart from the passes and counts toward a complete
//! run only when its test ran and passed in the same invocation. If that test ran and failed, or
//! was killed at its time limit, the records are failing records (the run exits 1 even without
//! `--strict`); if it did not run at all, they are not implemented. A run is complete only when the
//! failing, partial, not implemented and held-back records are zero.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::subjects::{self, Case, SubjectError, Verdict};

pub mod judged;
use judged::{JudgedRun, TestCommand, Unfit};

/// The format string every meta line carries.
pub const FORMAT: &str = "heartwood-vectors/2";

/// The directory of the stored vectors, from the crate's own place in the tree.
pub fn default_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/id")
}

/// One row of the manifest's table of operations.
#[derive(Debug, Clone)]
pub struct Row {
    /// The vector class, `I01` to `I20`.
    pub class: String,
    /// The operation.
    pub op: String,
    /// The gate that owns the row (`G-VEC`, `G-RULES`, ...).
    pub gate: String,
    /// The milestone that delivers the code.
    pub milestone: String,
    /// The number of records the manifest counts for the row.
    pub records: usize,
    /// The test file that judges the row's records, when the subject table does not.
    pub judged_in: Option<String>,
}

/// A vector directory: its manifest rows and the records of every class.
#[derive(Debug)]
pub struct Vectors {
    /// The rows of the manifest, in its order.
    pub rows: Vec<Row>,
    /// The records of each class, in file order (the meta line left out).
    pub classes: BTreeMap<String, Vec<Value>>,
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("no text field {key}"))
}

impl Vectors {
    /// Read `dir`. The files must be those the manifest names, with the SHA-256 it records, and
    /// each row's record count must match the file.
    pub fn load(dir: &Path) -> Result<Vectors, String> {
        let read = |path: &Path| fs::read(path).map_err(|e| format!("{}: {e}", path.display()));
        let manifest_path = dir.join("manifest.json");
        let manifest: Value = serde_json::from_slice(&read(&manifest_path)?)
            .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
        if manifest["format"] != FORMAT {
            return Err(format!("{}: the format is not {FORMAT}", dir.display()));
        }
        let files = manifest["files"]
            .as_object()
            .ok_or("the manifest lists no files")?;
        let mut classes = BTreeMap::new();
        for (name, entry) in files {
            // A name stays inside the directory: relative, no `..`.
            if !Path::new(name)
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
            {
                return Err(format!("{name}: a file name outside the vector directory"));
            }
            let bytes = read(&dir.join(name))?;
            let digest: String = Sha256::digest(&bytes)
                .iter()
                .fold(String::new(), |mut out, b| {
                    let _ = write!(out, "{b:02x}");
                    out
                });
            if entry["sha256"].as_str() != Some(&digest) {
                return Err(format!("{name}: the SHA-256 differs from the manifest's"));
            }
            // Only the class files are records; the others (the chains, the genesis blocks, the
            // README) are checked against the manifest and read by the operations that name them.
            let Some(class) = name.strip_suffix(".jsonl").filter(|c| !c.contains('/')) else {
                continue;
            };
            let class = class.to_owned();
            let text = String::from_utf8(bytes).map_err(|_| format!("{name}: not UTF-8"))?;
            let mut records = Vec::new();
            let mut meta = None;
            for (n, line) in text.lines().enumerate() {
                let record: Value =
                    serde_json::from_str(line).map_err(|e| format!("{name}:{}: {e}", n + 1))?;
                if n == 0 {
                    meta = Some(
                        record
                            .get("meta")
                            .cloned()
                            .ok_or_else(|| format!("{name}: no meta line first"))?,
                    );
                    continue;
                }
                if record.get("meta").is_some() {
                    return Err(format!("{name}:{}: a meta line after the first", n + 1));
                }
                if record["class"] != class.as_str() {
                    return Err(format!(
                        "{name}:{}: the record's class is not {class}",
                        n + 1
                    ));
                }
                records.push(record);
            }
            let meta = meta.ok_or_else(|| format!("{name}: empty"))?;
            if meta["class"] != class.as_str()
                || meta["records"].as_u64() != Some(records.len() as u64)
            {
                return Err(format!("{name}: the meta line disagrees with the file"));
            }
            classes.insert(class, records);
        }
        // A class file the manifest does not list is a file nobody checked.
        let listing = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in listing.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".jsonl") && !files.contains_key(&name) {
                return Err(format!("{name}: a vector file the manifest does not list"));
            }
        }
        let mut rows = Vec::new();
        for entry in manifest["operations"]
            .as_array()
            .ok_or("the manifest lists no operations")?
        {
            let row = Row {
                class: text(entry, "class")?.to_owned(),
                op: text(entry, "op")?.to_owned(),
                gate: text(entry, "gate")?.to_owned(),
                milestone: text(entry, "milestone")?.to_owned(),
                records: entry["records"]
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or("a row has no record count")?,
                judged_in: match entry.get("judged_in") {
                    None => None,
                    Some(path) => Some(
                        path.as_str()
                            .ok_or("a judged_in path is not text")?
                            .to_owned(),
                    ),
                },
            };
            if let Some(path) = &row.judged_in
                && !judged::allowed(&row.class, &row.op, path)
            {
                return Err(format!(
                    "{} {}: the operation may not carry judged_in {path}",
                    row.class, row.op
                ));
            }
            if rows
                .iter()
                .any(|r: &Row| r.class == row.class && r.op == row.op)
            {
                return Err(format!(
                    "{} {}: two rows in the manifest",
                    row.class, row.op
                ));
            }
            let found = classes.get(&row.class).map_or(0, |records| {
                records
                    .iter()
                    .filter(|r| r["op"] == row.op.as_str())
                    .count()
            });
            if found != row.records {
                return Err(format!(
                    "{} {}: the file holds {found} records, the manifest {}",
                    row.class, row.op, row.records
                ));
            }
            rows.push(row);
        }
        // Every record of a class file belongs to a row, so none is left out of the count.
        for (class, records) in &classes {
            let listed: usize = rows
                .iter()
                .filter(|row| &row.class == class)
                .map(|row| row.records)
                .sum();
            if listed != records.len() {
                return Err(format!(
                    "{class}: the file holds {} records, the manifest's rows {listed}",
                    records.len()
                ));
            }
        }
        Ok(Vectors { rows, classes })
    }
}

/// Which rows of the manifest a run takes.
#[derive(Debug, Clone, Default)]
pub struct Selection {
    /// Only the rows of this gate (`G-VEC`); `None` or `all` takes every row.
    pub gate: Option<String>,
    /// Only the rows of these classes; empty takes every class.
    pub classes: Vec<String>,
}

impl Selection {
    fn takes(&self, row: &Row) -> bool {
        let gate = self
            .gate
            .as_deref()
            .is_none_or(|g| g == "all" || g == row.gate);
        gate && (self.classes.is_empty() || self.classes.contains(&row.class))
    }
}

/// How one record ended.
#[derive(Debug, Clone, PartialEq)]
pub enum Ended {
    /// Heartwood's answer equals the record's output.
    Pass,
    /// Equal except for the parts of the output the answer leaves out (`reason` says why).
    Partial(&'static str),
    /// Heartwood's answer differs; the text shows both.
    Fail(String),
    /// Heartwood has no code for the operation yet.
    NotImplemented,
    /// The record needs cut, appended or patched bytes; it is held back for a separate security run.
    HeldBack(&'static str),
    /// The record is judged in the named test file, which ran and passed in this run.
    JudgedIn(String),
    /// The record is judged in a named test file that ran and failed, or timed out, in this run.
    /// It counts as failing; the text of the failure is one line per operation, not per record.
    TestFailed,
}

/// The counts of one class.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counts {
    /// Records that pass.
    pub pass: usize,
    /// Records that pass in part.
    pub partial: usize,
    /// Records that fail (a record whose named test failed or timed out is one of them).
    pub fail: usize,
    /// Records without Heartwood code.
    pub not_implemented: usize,
    /// Records held back.
    pub held_back: usize,
    /// Records judged in a named test that ran and passed in this run (not passes).
    pub judged_in: usize,
}

impl Counts {
    /// The records the run took.
    pub fn total(&self) -> usize {
        self.pass
            + self.partial
            + self.fail
            + self.not_implemented
            + self.held_back
            + self.judged_in
    }
}

/// The result of a run.
#[derive(Debug, Default)]
pub struct Report {
    /// The counts per class.
    pub classes: BTreeMap<String, Counts>,
    /// The counts per `(class, op)`.
    pub ops: BTreeMap<(String, String), Counts>,
    /// Why each partial pass is partial, by `(class, op)`.
    pub partial_reasons: BTreeMap<(String, String), BTreeSet<&'static str>>,
    /// Why records are held back, by `(class, op)`.
    pub held_reasons: BTreeMap<(String, String), BTreeSet<&'static str>>,
    /// One text per failing record, and one per operation whose named test failed or timed out.
    pub failures: Vec<String>,
    /// The run of each test file that judges operations, by path.
    pub judged: BTreeMap<String, JudgedRun>,
}

impl Report {
    /// The counts of every class together.
    pub fn totals(&self) -> Counts {
        self.classes.values().fold(Counts::default(), |mut all, c| {
            all.pass += c.pass;
            all.partial += c.partial;
            all.fail += c.fail;
            all.not_implemented += c.not_implemented;
            all.held_back += c.held_back;
            all.judged_in += c.judged_in;
            all
        })
    }

    /// Whether no record failed. This includes the records of a named test that ran and failed or
    /// timed out; it is the condition of exit status 0 without `--strict`.
    pub fn is_clean(&self) -> bool {
        self.totals().fail == 0
    }

    /// Whether the command exits 1: a record failed (also a record of a named test that failed or
    /// timed out), or `strict` is set and the selection is not complete.
    pub fn fails(&self, strict: bool) -> bool {
        !self.is_clean() || (strict && !self.is_complete())
    }

    /// Whether every record took part and passed in full: the condition of a gate.
    pub fn is_complete(&self) -> bool {
        let t = self.totals();
        t.fail + t.partial + t.not_implemented + t.held_back == 0
            && t.pass + t.judged_in > 0
            && self.judged.values().all(JudgedRun::all_covered)
    }

    /// The report as text: a line per class, the totals, and the reasons.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{:<6}{:>8}{:>9}{:>7}{:>17}{:>13}{:>11}{:>8}",
            "class",
            "pass",
            "partial",
            "fail",
            "not implemented",
            "held back",
            "judged in",
            "total"
        );
        let line = |out: &mut String, name: &str, c: &Counts| {
            let _ = writeln!(
                out,
                "{name:<6}{:>8}{:>9}{:>7}{:>17}{:>13}{:>11}{:>8}",
                c.pass,
                c.partial,
                c.fail,
                c.not_implemented,
                c.held_back,
                c.judged_in,
                c.total()
            );
        };
        for (class, counts) in &self.classes {
            line(&mut out, class, counts);
        }
        line(&mut out, "all", &self.totals());
        for ((class, op), reasons) in &self.partial_reasons {
            for reason in reasons {
                let _ = writeln!(out, "partial {class} {op}: {reason}");
            }
        }
        for ((class, op), reasons) in &self.held_reasons {
            for reason in reasons {
                let _ = writeln!(out, "held back {class} {op}: {reason}");
            }
        }
        for ((class, op), counts) in &self.ops {
            if counts.not_implemented > 0 {
                let _ = writeln!(
                    out,
                    "not implemented {class} {op}: {} records",
                    counts.not_implemented
                );
            }
        }
        for run in self.judged.values() {
            let _ = writeln!(out, "{}", run.line());
        }
        for failure in &self.failures {
            let _ = writeln!(out, "FAIL {failure}");
        }
        let t = self.totals();
        let _ = writeln!(
            out,
            "{} of {} records pass in full; {} of the {} are judged in a named test that passed in this run (counted apart from the passes); {}",
            t.pass,
            t.total(),
            t.judged_in,
            t.total(),
            if self.is_complete() {
                "the selection is complete"
            } else {
                "the selection is NOT complete (partial, failing, unimplemented or held-back records remain)"
            }
        );
        out
    }
}

fn without(mut value: Value, pointers: &[&str]) -> Value {
    for pointer in pointers {
        if let Some((parent, key)) = pointer.rsplit_once('/')
            && let Some(Value::Object(map)) = value.pointer_mut(parent)
        {
            map.remove(key);
        }
    }
    value
}

/// How a record ended, from Heartwood's verdict and the record.
fn judge(verdict: Result<Verdict, SubjectError>, expected: &Value) -> Ended {
    match verdict {
        Ok(Verdict::Output(actual)) => compare(&actual, expected, &[], None),
        Ok(Verdict::Refused(code)) => {
            compare(&serde_json::json!({ "refusal": code }), expected, &[], None)
        }
        Ok(Verdict::Partial {
            value,
            left_out,
            reason,
        }) => compare(&value, expected, left_out, Some(reason)),
        Err(SubjectError::NotImplemented) => Ended::NotImplemented,
        Err(SubjectError::HeldBack(reason)) => Ended::HeldBack(reason),
        Err(SubjectError::Failed(message)) => Ended::Fail(message),
    }
}

fn compare(
    actual: &Value,
    expected: &Value,
    left_out: &[&str],
    reason: Option<&'static str>,
) -> Ended {
    if let Some(missing) = left_out
        .iter()
        .find(|pointer| expected.pointer(pointer).is_none())
    {
        return Ended::Fail(format!(
            "the left-out field {missing} is not in the record's output"
        ));
    }
    let wanted = without(expected.clone(), left_out);
    if *actual != wanted {
        let (a, w) = (actual.to_string(), wanted.to_string());
        let cut = |s: &str| s.chars().take(300).collect::<String>();
        return Ended::Fail(format!("expected {}, got {}", cut(&w), cut(&a)));
    }
    match reason {
        Some(reason) => Ended::Partial(reason),
        None => Ended::Pass,
    }
}

impl Vectors {
    /// The classes of `selection` that no manifest row names, so that a misspelt class stops the
    /// run instead of narrowing it to nothing.
    pub fn unknown_classes(&self, selection: &Selection) -> Vec<String> {
        selection
            .classes
            .iter()
            .filter(|class| !self.rows.iter().any(|row| &row.class == *class))
            .cloned()
            .collect()
    }
}

/// Run the selected rows of `vectors` against Heartwood's code. The test files that judge some of
/// the rows are run here, in this invocation, by `cargo test`.
pub fn run(vectors: &Vectors, selection: &Selection) -> Report {
    run_with(vectors, selection, &judged::CargoTest)
}

/// The test files of the selected rows that have records in `vectors`, with their operations.
type JudgedFiles = BTreeMap<String, Vec<(String, String, usize)>>;

fn judged_files(vectors: &Vectors, selection: &Selection) -> JudgedFiles {
    let mut files = JudgedFiles::new();
    for row in vectors.rows.iter().filter(|row| selection.takes(row)) {
        let Some(path) = &row.judged_in else {
            continue;
        };
        let stored = vectors.classes.get(&row.class).map_or(0, |records| {
            records
                .iter()
                .filter(|r| r["op"] == row.op.as_str())
                .count()
        });
        // A vector set without the records of the row has nothing to judge.
        if stored > 0 {
            files.entry(path.clone()).or_default().push((
                row.class.clone(),
                row.op.clone(),
                row.records,
            ));
        }
    }
    files
}

/// [`run`] with the command that runs the judging tests. The command line cannot reach another
/// command; the tests of this module give a fake one.
fn run_with(vectors: &Vectors, selection: &Selection, command: &dyn TestCommand) -> Report {
    let mut report = Report::default();
    let mut covered: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut broken: BTreeSet<(String, String)> = BTreeSet::new();
    for (path, ops) in judged_files(vectors, selection) {
        let run = judged::judge_file(&path, &ops, command);
        for op in run.ops.iter().filter(|o| o.covered.is_ok()) {
            covered.insert((op.class.clone(), op.op.clone()), path.clone());
        }
        if run.is_failure() {
            for op in &run.ops {
                broken.insert((op.class.clone(), op.op.clone()));
                report.failures.push(format!(
                    "{} {} ({} records) judged in {path}: {}",
                    op.class,
                    op.op,
                    op.records,
                    run.ran
                        .as_ref()
                        .err()
                        .map_or_else(String::new, Unfit::reason)
                ));
            }
        }
        report.judged.insert(path, run);
    }
    for row in vectors.rows.iter().filter(|row| selection.takes(row)) {
        let subject = if row.judged_in.is_some() {
            None
        } else {
            subjects::find(&row.op)
        };
        let records = vectors
            .classes
            .get(&row.class)
            .map_or(&[][..], Vec::as_slice);
        for record in records.iter().filter(|r| r["op"] == row.op.as_str()) {
            let note = record["note"].as_str().unwrap_or_default();
            let case = Case {
                class: &row.class,
                op: &row.op,
                input: &record["input"],
                expected: &record["output"],
                note,
            };
            let key = (row.class.clone(), row.op.clone());
            let outcome = if let Some(path) = covered.get(&key) {
                Ended::JudgedIn(path.clone())
            } else if broken.contains(&key) {
                Ended::TestFailed
            } else {
                let verdict = match subject {
                    Some(run) => run(&case),
                    None => Err(SubjectError::NotImplemented),
                };
                judge(verdict, &record["output"])
            };
            let (by_class, by_op) = (
                report.classes.entry(row.class.clone()).or_default(),
                report.ops.entry(key.clone()).or_default(),
            );
            for counts in [by_class, by_op] {
                match &outcome {
                    Ended::Pass => counts.pass += 1,
                    Ended::Partial(_) => counts.partial += 1,
                    Ended::Fail(_) => counts.fail += 1,
                    Ended::NotImplemented => counts.not_implemented += 1,
                    Ended::HeldBack(_) => counts.held_back += 1,
                    Ended::JudgedIn(_) => counts.judged_in += 1,
                    Ended::TestFailed => counts.fail += 1,
                }
            }
            match outcome {
                Ended::Partial(reason) => {
                    report
                        .partial_reasons
                        .entry(key)
                        .or_default()
                        .insert(reason);
                }
                Ended::HeldBack(reason) => {
                    report.held_reasons.entry(key).or_default().insert(reason);
                }
                Ended::Fail(message) => report
                    .failures
                    .push(format!("{} {} ({note}): {message}", row.class, row.op)),
                Ended::Pass | Ended::NotImplemented | Ended::JudgedIn(_) | Ended::TestFailed => {}
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stored_vectors_load_and_match_their_manifest() {
        let vectors = Vectors::load(&default_dir()).expect("the vectors load");
        assert_eq!(vectors.classes.len(), 20);
        assert!(vectors.rows.len() >= 50);
    }

    #[test]
    fn a_selection_by_gate_takes_only_that_gate() {
        let row = |gate: &str| Row {
            class: "I01".into(),
            op: "x".into(),
            gate: gate.into(),
            milestone: "ID-1".into(),
            records: 0,
            judged_in: None,
        };
        let by_gate = Selection {
            gate: Some("G-VEC".into()),
            classes: vec![],
        };
        assert!(by_gate.takes(&row("G-VEC")));
        assert!(!by_gate.takes(&row("G-RULES")));
        let all = Selection {
            gate: Some("all".into()),
            classes: vec![],
        };
        assert!(all.takes(&row("G-RULES")));
    }

    #[test]
    fn a_wrong_expected_output_fails_and_a_right_one_passes() {
        // Two records of an operation whose answer is known: the address text of 32 zero bytes.
        let record = |output: Value| {
            serde_json::json!({
                "class": "I01", "op": "address_text_encode", "note": "test",
                "input": {"address": "00".repeat(32), "prefix": "tice"},
                "output": output,
            })
        };
        let right = {
            let case = Case {
                class: "I01",
                op: "address_text_encode",
                input: &record(Value::Null)["input"],
                expected: &Value::Null,
                note: "",
            };
            subjects::find("address_text_encode").expect("listed")(&case)
        };
        let Ok(Verdict::Output(answer)) = right else {
            panic!("an output");
        };
        let vectors = |output: Value| Vectors {
            rows: vec![Row {
                class: "I01".into(),
                op: "address_text_encode".into(),
                gate: "G-VEC".into(),
                milestone: "ID-1".into(),
                records: 1,
                judged_in: None,
            }],
            classes: BTreeMap::from([("I01".to_owned(), vec![record(output)])]),
        };
        let all = Selection::default();
        assert!(run(&vectors(answer.clone()), &all).is_complete());
        let report = run(&vectors(serde_json::json!({"text": "tice1wrong"})), &all);
        assert_eq!(report.totals().fail, 1);
        assert!(!report.is_clean());
    }

    /// A fake command for the judging tests: it answers with `output` and counts its calls.
    struct Fake {
        output: Result<judged::TestOutput, String>,
        calls: std::cell::Cell<usize>,
    }

    impl TestCommand for Fake {
        fn run(&self, _: &str, _: &str) -> Result<judged::TestOutput, String> {
            self.calls.set(self.calls.get() + 1);
            self.output.clone()
        }
    }

    fn fake(output: Result<judged::TestOutput, String>) -> Fake {
        Fake {
            output,
            calls: std::cell::Cell::new(0),
        }
    }

    const JUDGED_PATH: &str = "packages/indexer/tests/measure_vectors.rs";

    fn printed(ops: &[(&str, usize)], result: &str) -> judged::TestOutput {
        let mut stdout = String::new();
        for (op, n) in ops {
            stdout.push_str(&format!("{}{op} {n}\n", judged::MARKER));
        }
        stdout.push_str(result);
        judged::TestOutput {
            success: true,
            timed_out_after: None,
            stdout,
            stderr_tail: String::new(),
        }
    }

    const PASSED: &str =
        "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n";

    /// One passing record of `address_text_encode` and two records of `declaration_memo`, which the
    /// manifest says are judged in a test file.
    fn mixed() -> Vectors {
        let known = |class: &str, op: &str, output: Value| {
            serde_json::json!({
                "class": class, "op": op, "note": "test", "output": output,
                "input": {"address": "00".repeat(32), "prefix": "tice", "memo": "m"},
            })
        };
        let case = Case {
            class: "I01",
            op: "address_text_encode",
            input: &known("I01", "x", Value::Null)["input"],
            expected: &Value::Null,
            note: "",
        };
        let Ok(Verdict::Output(answer)) =
            subjects::find("address_text_encode").expect("listed")(&case)
        else {
            panic!("an output");
        };
        let row = |class: &str, op: &str, records, judged_in: Option<&str>| Row {
            class: class.into(),
            op: op.into(),
            gate: "G-MEASURE".into(),
            milestone: "ID-6".into(),
            records,
            judged_in: judged_in.map(str::to_owned),
        };
        Vectors {
            rows: vec![
                row("I01", "address_text_encode", 1, None),
                row("I19", "declaration_memo", 2, Some(JUDGED_PATH)),
            ],
            classes: BTreeMap::from([
                (
                    "I01".to_owned(),
                    vec![known("I01", "address_text_encode", answer)],
                ),
                (
                    "I19".to_owned(),
                    vec![
                        known("I19", "declaration_memo", Value::Null),
                        known("I19", "declaration_memo", Value::Null),
                    ],
                ),
            ]),
        }
    }

    #[test]
    fn records_judged_in_a_test_that_passed_in_this_run_are_counted_apart_from_the_passes() {
        let command = fake(Ok(printed(&[("declaration_memo", 2)], PASSED)));
        let report = run_with(&mixed(), &Selection::default(), &command);
        assert_eq!(command.calls.get(), 1);
        let t = report.totals();
        assert_eq!((t.pass, t.judged_in, t.total()), (1, 2, 3));
        assert_eq!(report.classes["I01"].pass, 1);
        assert_eq!(
            (report.classes["I19"].pass, report.classes["I19"].judged_in),
            (0, 2)
        );
        assert!(report.is_complete());
        let text = report.render();
        assert!(
            text.contains("1 of 3 records pass in full; 2 of the 3 are judged in a named test"),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "judged in {JUDGED_PATH}: 1 operation, 2 records, test passed in this run"
            )),
            "{text}"
        );
    }

    #[test]
    fn records_whose_test_did_not_pass_in_this_run_stay_not_implemented_and_the_run_is_open() {
        let unfit = [
            Err("cargo could not be started".to_owned()),
            Ok(judged::TestOutput {
                success: false,
                timed_out_after: None,
                stdout: printed(&[("declaration_memo", 2)], PASSED).stdout,
                stderr_tail: "error: could not compile".into(),
            }),
            Ok(printed(
                &[("declaration_memo", 2)],
                "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out\n",
            )),
            Ok(printed(&[], PASSED)),
            Ok(printed(&[("declaration_memo", 3)], PASSED)),
            Ok(printed(&[("reliability", 2)], PASSED)),
        ];
        for output in unfit {
            let report = run_with(&mixed(), &Selection::default(), &fake(output));
            let t = report.totals();
            assert_eq!((t.pass, t.judged_in, t.not_implemented), (1, 0, 2));
            assert!(!report.is_complete());
            // A test that did not run is no failure: the run exits 0 unless it is strict.
            assert!(report.is_clean() && !report.fails(false) && report.fails(true));
            let text = report.render();
            assert!(text.contains("NOT complete"), "{text}");
            assert!(
                text.contains(&format!("judged in {JUDGED_PATH}"))
                    && (text.contains("NOT RUN") || text.contains("NOT COVERED"))
                    && !text.contains("FAILED")
                    && !text.contains("TIMED OUT"),
                "{text}"
            );
        }
    }

    /// The test ran and failed (also when the command reports a bad exit status), or was killed at
    /// its limit.
    fn ran_and_failed() -> Vec<(judged::TestOutput, &'static str)> {
        let failed =
            "test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\n";
        let mut bad_exit = printed(&[("declaration_memo", 2)], failed);
        bad_exit.success = false;
        bad_exit.stderr_tail = "error: test failed, to rerun pass `--test x`".into();
        let timed_out = judged::TestOutput {
            success: false,
            timed_out_after: Some(judged::LIMIT),
            stdout: String::new(),
            stderr_tail: String::new(),
        };
        vec![
            (printed(&[("declaration_memo", 2)], failed), "FAILED ("),
            (bad_exit, "FAILED ("),
            (timed_out, "TIMED OUT after 2400 s"),
        ]
    }

    #[test]
    fn records_whose_test_ran_and_failed_or_timed_out_count_as_failing_without_strict() {
        for (output, word) in ran_and_failed() {
            let report = run_with(&mixed(), &Selection::default(), &fake(Ok(output)));
            let t = report.totals();
            // The passing record of another operation is untouched; the two of the judged
            // operation are failures, never passes and never judged in.
            assert_eq!(
                (t.pass, t.judged_in, t.fail, t.not_implemented, t.total()),
                (1, 0, 2, 0, 3)
            );
            assert_eq!(report.classes["I19"].fail, 2);
            assert!(!report.is_clean() && !report.is_complete());
            assert!(report.fails(false) && report.fails(true));
            let text = report.render();
            assert!(text.contains(word), "{text}");
            assert!(!text.contains("NOT RUN"), "{text}");
            assert!(
                text.contains("1 of 3 records pass in full; 0 of the 3 are judged in a named test"),
                "{text}"
            );
            assert_eq!(report.failures.len(), 1, "one line per operation: {text}");
            assert!(report.failures[0].starts_with("I19 declaration_memo (2 records)"));
        }
    }

    #[test]
    fn a_passing_run_exits_zero_without_strict_and_with_it() {
        let command = fake(Ok(printed(&[("declaration_memo", 2)], PASSED)));
        let report = run_with(&mixed(), &Selection::default(), &command);
        assert!(report.is_complete() && !report.fails(false) && !report.fails(true));
    }

    #[test]
    fn a_selection_that_takes_no_judged_row_runs_no_command() {
        let command = fake(Err("must not run".to_owned()));
        let by_class = Selection {
            gate: None,
            classes: vec!["I01".into()],
        };
        let report = run_with(&mixed(), &by_class, &command);
        assert_eq!(command.calls.get(), 0);
        assert!(report.judged.is_empty());
        assert!(report.is_complete());
    }

    #[test]
    fn a_vector_set_without_the_records_of_a_judged_row_runs_no_command() {
        let mut vectors = mixed();
        vectors.classes.remove("I19");
        let command = fake(Err("must not run".to_owned()));
        let report = run_with(&vectors, &Selection::default(), &command);
        assert_eq!(command.calls.get(), 0);
        assert_eq!(report.totals().total(), 1);
    }

    #[test]
    fn the_stored_manifest_judges_exactly_four_operations_and_their_tests_print_the_count() {
        let vectors = Vectors::load(&default_dir()).expect("the vectors load");
        // The length of the list is part of the rule: another operation comes to the chief of staff.
        assert_eq!(judged::OPERATIONS.len(), 4);
        let judged_rows: Vec<(&str, &str, &str)> = vectors
            .rows
            .iter()
            .filter_map(|row| {
                row.judged_in
                    .as_deref()
                    .map(|path| (row.class.as_str(), row.op.as_str(), path))
            })
            .collect();
        assert_eq!(judged_rows, judged::OPERATIONS);
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for row in vectors.rows.iter().filter(|row| row.judged_in.is_some()) {
            let path = row.judged_in.as_deref().expect("a path");
            let text = fs::read_to_string(root.join(path)).expect("the judging test file");
            assert!(text.contains(judged::MARKER), "{path} prints no count line");
            assert!(
                judged::target(path).is_some(),
                "{path} is not a package test"
            );
        }
    }

    #[test]
    fn partial_and_unimplemented_records_are_not_passes() {
        let expected = serde_json::json!({"a": 1, "b": 2});
        let partial = judge(
            Ok(Verdict::Partial {
                value: serde_json::json!({"a": 1}),
                left_out: &["/b"],
                reason: "b is not rendered",
            }),
            &expected,
        );
        assert_eq!(partial, Ended::Partial("b is not rendered"));
        assert_eq!(
            judge(Err(SubjectError::NotImplemented), &expected),
            Ended::NotImplemented
        );
        assert!(matches!(
            judge(Ok(Verdict::Output(serde_json::json!({"a": 1}))), &expected),
            Ended::Fail(_)
        ));
    }
}
