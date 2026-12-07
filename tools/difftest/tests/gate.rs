//! `gate record` against real git trees, and the recorder script `tools/gate-record.sh` around it:
//! a record's tested paths, result and stamp, the recorder's lookup of the harness binary, its
//! signals and its preflight. Every test builds its own tree and records in a scratch directory
//! and runs the `difftest` binary. The tests of the commands that read records back (the ledger,
//! the stage table, the coverage rows and the register) are in `gate_later.rs`, which is not built
//! until those commands return.

use std::path::{Path, PathBuf};
use std::process::Command;

use heartwood_difftest::scratch::ScratchDir;
use serde_json::{Value, json};

/// A scratch directory holding a git tree (`tree`), records and a criteria file.
struct Rig {
    dir: ScratchDir,
}

/// What a command printed and whether it succeeded.
struct Ran {
    ok: bool,
    text: String,
}

impl Rig {
    fn new() -> Rig {
        let rig = Rig {
            dir: ScratchDir::new("gate").expect("scratch"),
        };
        std::fs::create_dir_all(rig.tree()).expect("tree");
        rig.git(&["init", "-q", "-b", "main"]);
        rig.write("src/a.rs", "fn a() {}\n");
        rig.write("src/p1.rs", "fn p1() {}\n");
        rig.write("docs/notes.md", "notes\n");
        rig.commit("first");
        rig
    }

    fn tree(&self) -> PathBuf {
        self.dir.path().join("tree")
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn arg(&self, name: &str) -> String {
        self.path(name).to_string_lossy().into_owned()
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(self.tree())
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(args)
            .env("TZ", "UTC")
            .output()
            .expect("git runs");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn write(&self, file: &str, text: &str) {
        let path = self.tree().join(file);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        std::fs::write(path, text).expect("write");
    }

    fn commit(&self, message: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", message]);
        self.git(&["rev-parse", "HEAD"])
    }

    /// `difftest gate ARGS...` in the tree.
    fn gate(&self, args: &[&str]) -> Ran {
        let out = Command::new(env!("CARGO_BIN_EXE_difftest"))
            .arg("gate")
            .args(args)
            .args(if args.starts_with(&["ledger", "merge"]) {
                Vec::new()
            } else {
                vec![
                    "--repo".to_owned(),
                    self.tree().to_string_lossy().into_owned(),
                ]
            })
            .output()
            .expect("difftest runs");
        Ran {
            ok: out.status.success(),
            text: format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        }
    }

    /// A gate record of `target`, made by `gate record` after a command that printed `printed`.
    fn record(&self, target: &str, command: &str, exit: i32, printed: &str, started: &str) -> Ran {
        let output = self.arg("printed.txt");
        std::fs::write(&output, printed).expect("printed");
        self.gate(&[
            "record",
            "--target",
            target,
            "--command",
            command,
            "--exit",
            &exit.to_string(),
            "--started",
            started,
            "--finished",
            started,
            "--out",
            &self.arg("records"),
            "--criteria",
            &self.arg("criteria.json"),
            "--tested",
            "src",
            "--output",
            &output,
            "--machine",
            "box-1",
        ])
    }

    fn criteria(&self, value: &Value) {
        std::fs::write(self.path("criteria.json"), value.to_string()).expect("criteria");
    }

    fn records(&self) -> Vec<Value> {
        let mut out = Vec::new();
        let Ok(dir) = std::fs::read_dir(self.path("records")) else {
            return out;
        };
        let mut files: Vec<PathBuf> = dir.map(|e| e.expect("entry").path()).collect();
        files.sort();
        for file in files {
            out.push(read(&file));
        }
        out
    }
}

fn read(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("read")).expect("json")
}

/// A small criteria file: one property, one target, two make targets and a register.
fn base_criteria() -> Value {
    json!({
        "format": "heartwood-baseline-criteria/1",
        "totals": {"propertyCases": 1000, "propertyRuns": 2, "targetCpuHours": 1.0},
        "properties": {"P1": {"name": "fee-floor", "paths": ["src/p1.rs"]}},
        "targets": {"parse": {"paths": ["src/a.rs"]}},
        "narrowing": {"l0": ["src/a.rs"], "docs-free": ["src"]},
        "evidence": {},
        "rows": [
            {"id": "R1", "criterion": "vectors", "requires": "the vectors pass", "shownBy": "l0",
             "needs": [{"kind": "record", "target": "l0"}]},
            {"id": "R2", "criterion": "totals", "requires": "the totals are met", "shownBy": "ledger",
             "needs": [{"kind": "properties"}, {"kind": "fuzz"}]},
            {"id": "R3", "criterion": "later", "requires": "a live run", "shownBy": "live",
             "waits": "a live run that has not happened",
             "needs": [{"kind": "record", "target": "live"}]}
        ],
        "coverage": [
            {"row": 1, "item": "the first item",
             "levels": {"L0": [{"kind": "record", "target": "l0"}],
                        "L1": [{"kind": "properties", "ids": ["P1"], "cases": 500, "runs": 1}]}}
        ],
        "scenarios": [],
        "register": {"entries": [], "records": []}
    })
}

const T1: &str = "2026-10-01T10:00:00Z";

// ----- gate record

// ----- gate record

#[test]
fn a_record_keeps_the_narrow_paths_of_its_command_and_the_counts_and_hits_of_its_output() {
    let rig = Rig::new();
    rig.criteria(&base_criteria());
    // As a comparison prints it: no difference of the IceRoot formats has a code name, so each
    // reason is counted under its text.
    let printed = "  300 compared: 300 passed, 0 failed\n  \
                   10 documented differences (Heartwood differs on purpose):\n\
                   \x20       7  a reason a report printed\n\
                   \x20       3  another reason\n";
    let ran = rig.record(
        "l1",
        "target/debug/difftest run l1 --property P1 --cases 300",
        0,
        printed,
        T1,
    );
    assert!(ran.ok, "{}", ran.text);
    let records = rig.records();
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record["format"], "heartwood-gate-record/1");
    assert_eq!(
        record["testedPaths"],
        json!(["src/p1.rs", "tools/gate-record.sh"]),
        "the property's paths and the recorder, not --tested"
    );
    assert_eq!(record["result"], "pass");
    assert_eq!(record["dirty"], false);
    assert_eq!(record["machine"], "box-1");
    assert_eq!(record["counts"]["compared"], 300);
    assert_eq!(record["counts"]["documented"], 10);
    assert_eq!(record["hits"]["unnamed: a reason a report printed"], 7);
    assert_eq!(record["hits"]["unnamed: another reason"], 3);
    assert_eq!(record["head"], rig.git(&["rev-parse", "HEAD"]));
    let name = rig
        .path("records")
        .join(format!("{T1}-l1.json").replace(':', "-"));
    assert!(
        name.exists(),
        "the record is named by its start and target: {name:?}"
    );
}

#[test]
fn a_recorded_fuzz_run_is_judged_by_its_status_line_and_tests_the_script_that_judges_it() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fuzz-run.sh");
    let rig = Rig::new();
    let log = rig.arg("fuzz.log");
    let line = "#9: cov: 12 ft: 30 corp: 4 exec/s: 100 oom/timeout/crash: 0/0/0 time: 60s job: 3";
    let run = |printed: &str, exit: i32| -> (Option<i32>, String) {
        let body = format!("printf '%s\\n' '{printed}'; exit {exit}");
        let out = Command::new(&script)
            .args([log.as_str(), "sh", "-c", &body])
            .output()
            .expect("fuzz-run.sh runs");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    };
    let (status, said) = run(line, 0);
    assert_eq!(status, Some(0), "{said}");
    assert!(said.contains("fuzz-run: #9: cov: 12"), "{said}");
    // No status line, a status line that counts a stop, and a failed fuzzer each fail.
    assert_eq!(run("INFO: done", 0).0, Some(1));
    let crashed = line.replace("0/0/0", "0/0/1");
    assert_eq!(run(&crashed, 0).0, Some(1));
    assert_eq!(run(line, 77).0, Some(77));
    // The record of such a run tests its target's paths, the recorder and the script.
    rig.criteria(&base_criteria());
    let command =
        "tools/fuzz-run.sh target/fuzz-long/parse.log cargo +nightly fuzz run parse -- -fork=2";
    assert!(rig.record("fuzz-long", command, 0, line, T1).ok);
    assert_eq!(
        rig.records()[0]["testedPaths"],
        json!(["src/a.rs", "tools/fuzz-run.sh", "tools/gate-record.sh"])
    );
}

/// tools/gate-record.sh run on `command` with a stand-in harness that keeps the arguments it was
/// given; the child, and the file the stand-in writes them to.
fn recorder(rig: &Rig, command: &[&str]) -> (std::process::Child, PathBuf) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../gate-record.sh");
    let given = rig.path("given.txt");
    let stand_in = rig.path("stand-in.sh");
    std::fs::write(
        &stand_in,
        format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n", given.display()),
    )
    .expect("stand-in");
    let chmod = Command::new("chmod")
        .args(["+x", &stand_in.to_string_lossy()])
        .status()
        .expect("chmod");
    assert!(chmod.success());
    let child = Command::new(script)
        .args(command)
        .current_dir(rig.tree())
        .env("GATE_RECORDS", rig.arg("records"))
        .env("GATE_TARGET", "t")
        .env("GATE_DIFFTEST", &stand_in)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("gate-record.sh runs");
    (child, given)
}

#[test]
fn the_recorder_keeps_the_command_s_signals_and_marks_a_run_it_was_asked_to_stop() {
    let rig = Rig::new();
    // The command handles an interrupt and a quit as it would have alone.
    let (child, given) = recorder(&rig, &["sh", "-c", "grep SigIgn /proc/self/status"]);
    let out = child.wait_with_output().expect("wait");
    assert!(out.status.success());
    let printed = String::from_utf8_lossy(&out.stdout).into_owned();
    let mask = printed
        .split_whitespace()
        .nth(1)
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .expect("a SigIgn mask");
    assert_eq!(mask & 0b110, 0, "SIGINT or SIGQUIT ignored: {printed}");
    let args = std::fs::read_to_string(&given).expect("given");
    assert!(!args.contains("--interrupted"), "{args}");
    // A terminate sent to the recorder reaches the command, and the record says so.
    let (mut child, given) = recorder(&rig, &["sleep", "30"]);
    std::thread::sleep(std::time::Duration::from_millis(500));
    let term = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("kill");
    assert!(term.success());
    let status = child.wait().expect("wait");
    assert_eq!(status.code(), Some(143));
    let args = std::fs::read_to_string(&given).expect("given");
    assert!(
        args.contains("--interrupted") && args.contains("143"),
        "{args}"
    );
}

/// tools/gate-record.sh with the harness left to its own lookup: `GATE_DIFFTEST` is the value given
/// (None: not set) and `CARGO_TARGET_DIR` the directory given (None: not set); what it printed
/// to its standard error, and whether it succeeded.
fn lookup(
    rig: &Rig,
    harness: Option<&str>,
    target_dir: Option<&Path>,
    args: &[&str],
) -> (bool, String) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../gate-record.sh");
    let mut command = Command::new(script);
    command
        .args(args)
        .current_dir(rig.tree())
        .env("GATE_RECORDS", rig.arg("records"))
        .env("GATE_TARGET", "t")
        .env_remove("GATE_DIFFTEST")
        .env_remove("CARGO_TARGET_DIR");
    if let Some(harness) = harness {
        command.env("GATE_DIFFTEST", harness);
    }
    if let Some(dir) = target_dir {
        command.env("CARGO_TARGET_DIR", dir);
    }
    let out = command.output().expect("gate-record.sh runs");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A harness at `dir`/debug/difftest: a link to the real binary under test.
fn real_harness_in(dir: &Path) {
    let debug = dir.join("debug");
    std::fs::create_dir_all(&debug).expect("debug dir");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_difftest"), debug.join("difftest"))
        .expect("link");
}

#[test]
fn the_recorder_finds_the_harness_under_the_target_directory_and_writes_the_record() {
    // The Makefile passes its default, target/debug/difftest, and a build made with
    // CARGO_TARGET_DIR set has put the harness elsewhere: the record is written with it.
    for harness in [None, Some("target/debug/difftest")] {
        let rig = Rig::new();
        let dir = rig.path("built");
        real_harness_in(&dir);
        let (ok, err) = lookup(&rig, harness, Some(&dir), &["true"]);
        assert!(ok, "{harness:?}: {err}");
        let records = rig.records();
        assert_eq!(records.len(), 1, "{harness:?}: {err}");
        assert_eq!(records[0]["target"], "t");
        assert_eq!(records[0]["command"], "true");
        assert_eq!(records[0]["result"], "pass");
    }
}

#[test]
fn the_recorder_uses_the_harness_it_is_told_to_whatever_the_target_directory() {
    let rig = Rig::new();
    let named = rig.path("named");
    real_harness_in(&named);
    // The target directory holds no harness; the one named in GATE_DIFFTEST is used.
    let (ok, err) = lookup(
        &rig,
        Some(&named.join("debug/difftest").to_string_lossy()),
        Some(&rig.path("empty")),
        &["true"],
    );
    assert!(ok, "{err}");
    assert_eq!(rig.records().len(), 1, "{err}");
}

#[test]
fn the_recorder_without_a_harness_runs_nothing_and_says_so_before_the_command_starts() {
    for harness in [None, Some("target/debug/difftest")] {
        let rig = Rig::new();
        let dir = rig.path("empty");
        std::fs::create_dir_all(&dir).expect("dir");
        let marker = rig.path("ran.txt");
        let touch = format!("touch '{}'", marker.display());
        let (ok, err) = lookup(&rig, harness, Some(&dir), &["sh", "-c", &touch]);
        assert!(!ok, "{harness:?}");
        assert!(
            err.contains("harness binary") && err.contains("debug/difftest"),
            "{harness:?}: {err}"
        );
        assert!(err.contains("nothing was run"), "{err}");
        assert!(!marker.exists(), "the command ran: {err}");
        assert!(rig.records().is_empty());
        // The preflight alone says the same.
        let (ok, err) = lookup(&rig, harness, Some(&dir), &["--preflight"]);
        assert!(!ok && err.contains("harness binary"), "{err}");
    }
}

#[test]
fn the_recorder_s_preflight_passes_with_a_harness_and_when_nothing_is_recorded() {
    let rig = Rig::new();
    let dir = rig.path("built");
    real_harness_in(&dir);
    let (ok, err) = lookup(&rig, None, Some(&dir), &["--preflight"]);
    assert!(ok, "{err}");
    assert!(rig.records().is_empty(), "a preflight writes no record");
    // With GATE_RECORDS empty nothing is written, so no harness is needed.
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../gate-record.sh");
    let status = Command::new(script)
        .arg("--preflight")
        .current_dir(rig.tree())
        .env_remove("GATE_RECORDS")
        .env_remove("GATE_DIFFTEST")
        .env("CARGO_TARGET_DIR", rig.path("empty"))
        .status()
        .expect("gate-record.sh runs");
    assert!(status.success());
}

#[test]
fn a_record_of_a_command_without_narrowing_keeps_the_paths_it_was_given() {
    let rig = Rig::new();
    rig.criteria(&base_criteria());
    let ran = rig.record("l2", "difftest run l2 corpus", 0, "", T1);
    assert!(ran.ok, "{}", ran.text);
    assert_eq!(rig.records()[0]["testedPaths"], json!(["src"]));
    assert!(rig.records()[0]["counts"].is_null());
}

#[test]
fn a_failed_command_makes_a_failed_record_and_a_bad_stamp_is_refused() {
    let rig = Rig::new();
    rig.criteria(&base_criteria());
    let ran = rig.record("l0", "difftest run l0", 1, "", T1);
    assert!(ran.ok, "the record is written: {}", ran.text);
    assert_eq!(rig.records()[0]["result"], "fail");
    assert_eq!(rig.records()[0]["exitStatus"], 1);
    let bad = rig.record("l0", "difftest run l0", 0, "", "yesterday");
    assert!(!bad.ok);
    assert!(bad.text.contains("time stamp"), "{}", bad.text);
}
#[test]
fn a_command_that_is_not_a_gate_verb_is_a_usage_error() {
    let out = Command::new(env!("CARGO_BIN_EXE_difftest"))
        .args(["gate", "nothing"])
        .output()
        .expect("runs");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn two_records_of_one_target_started_in_one_second_are_both_kept() {
    let rig = Rig::new();
    rig.criteria(&base_criteria());
    assert!(rig.record("l0", "difftest run l0", 0, "", T1).ok);
    assert!(rig.record("l0", "difftest run l0", 1, "", T1).ok);
    let records = rig.records();
    assert_eq!(records.len(), 2, "{records:?}");
    let results: Vec<&Value> = records.iter().map(|r| &r["result"]).collect();
    assert!(results.contains(&&json!("pass")) && results.contains(&&json!("fail")));
}
