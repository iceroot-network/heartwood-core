//! The operations whose records are judged by a named test instead of the subject table.
//!
//! A manifest row may carry `judged_in`, the path of an integration test of a workspace package.
//! The runner counts the records of such a row as judged in that test only when the test runs and
//! passes in the same invocation as the runner: it starts `cargo test` for the file, reads the
//! exit status, the test totals and the number of records each operation printed, and compares that
//! number with the manifest's.
//!
//! There are four ways a file can end besides passing. A test that did not run (cargo could not be
//! started or built it, the file is missing, no test ran, one was filtered out or ignored, the totals
//! are missing) leaves the records not implemented, and the report says NOT RUN. A test that ran and
//! failed (a `test result:` line with a failed count above 0) is a FAILURE of the records it judges:
//! the report says FAILED, the records count as failing and the run exits 1 without `--strict`. A
//! test that did not finish within [`LIMIT`] is killed and is also a failure, under the words
//! TIMED OUT. A test that passed but judged another number of records than the manifest counts is
//! NOT COVERED and leaves those records not implemented. Only the four operations of [`OPERATIONS`]
//! may carry the field.

use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// How long the named test may run, build included, before the runner kills it. The limit is a
/// constant of the runner: nothing on the command line or in the environment changes it.
pub const LIMIT: Duration = Duration::from_secs(2400);

/// How often the runner looks whether the test command has finished.
const POLL: Duration = Duration::from_millis(100);

/// The text a judging test prints before `<operation> <records>` once it has judged every record
/// of the operation; the runner reads the count from that line.
pub const MARKER: &str = "vector records judged: ";

/// The operations that may carry `judged_in`, as (class, operation, test file). Another operation,
/// or one of these with another file, does not get the outcome without a decision; the manifest
/// writer and the loader both refuse it. Adding an entry changes the length asserted by the tests,
/// and a change of this list is decided by the chief of staff.
pub const OPERATIONS: [(&str, &str, &str); 4] = [
    (
        "I19",
        "declaration_memo",
        "packages/indexer/tests/measure_vectors.rs",
    ),
    (
        "I19",
        "reliability",
        "packages/indexer/tests/measure_vectors.rs",
    ),
    (
        "I19",
        "terms_effective",
        "packages/indexer/tests/measure_vectors.rs",
    ),
    (
        "I20",
        "received_rows",
        "packages/indexer/tests/received_vectors.rs",
    ),
];

/// Whether `(class, op)` may carry `judged_in` with the file `path`.
pub fn allowed(class: &str, op: &str, path: &str) -> bool {
    OPERATIONS.contains(&(class, op, path))
}

/// What a finished test command left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestOutput {
    /// Whether the exit status was 0.
    pub success: bool,
    /// The limit the command ran into and was killed for, or `None` when it finished by itself.
    pub timed_out_after: Option<Duration>,
    /// The standard output of the test binary.
    pub stdout: String,
    /// The last lines of the standard error of the command (for the report when it failed).
    pub stderr_tail: String,
}

/// The command that runs the test of a package. The runner uses [`CargoTest`]; the tests of this
/// module use a fake. Nothing on the command line selects another command.
pub trait TestCommand {
    /// Run the integration test `test` of `package` and return what it printed.
    fn run(&self, package: &str, test: &str) -> Result<TestOutput, String>;
}

/// `cargo test --locked --offline -p <package> --test <test> -- --nocapture`, from the root of the
/// repository, with the environment of the runner (the target directory is inherited). The program
/// is `cargo` through `PATH`; no variable names another. The command gets [`LIMIT`].
pub struct CargoTest;

impl TestCommand for CargoTest {
    fn run(&self, package: &str, test: &str) -> Result<TestOutput, String> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut command = Command::new("cargo");
        command
            .current_dir(root)
            .args([
                "test",
                "--locked",
                "--offline",
                "-p",
                package,
                "--test",
                test,
            ])
            .args(["--", "--nocapture"]);
        run_limited(command, LIMIT)
    }
}

/// Kill the process `child` started and every process of its group (it leads its own group, see
/// [`run_limited`]), by the child's own pid and nothing else.
fn kill_group(child: &mut Child) {
    let pid = child.id();
    // `kill -KILL -- -<pid>` signals the group whose id is the pid of the group leader, which the
    // child is. The group is only ever the one this module started.
    let _ = Command::new("kill")
        .args(["-KILL", "--", &format!("-{pid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
}

/// Read a pipe to its end on a thread, so that a command that writes more than the pipe holds is
/// not stopped while the runner waits for its status.
fn drain(pipe: Option<impl Read + Send + 'static>) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut bytes);
        }
        bytes
    })
}

/// Start `command` in a group of its own and wait for it at most `limit`. Past the limit the
/// command and its group are killed and the output says so; a command that finishes in time
/// returns what it printed. The child runs in its own group so that the whole tree (cargo, the
/// compiler, the test binary) can be killed by the one pid the runner holds; a Ctrl-C at the
/// terminal therefore does not reach it, but the limit still ends it.
fn run_limited(mut command: Command, limit: Duration) -> Result<TestOutput, String> {
    let mut child = command
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("the test command could not be started: {e}"))?;
    let (out, err) = (drain(child.stdout.take()), drain(child.stderr.take()));
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() >= limit => break None,
            Ok(None) => thread::sleep(POLL.min(limit.saturating_sub(started.elapsed()))),
            Err(e) => {
                kill_group(&mut child);
                let _ = child.wait();
                return Err(format!("the test command could not be waited for: {e}"));
            }
        }
    };
    let Some(status) = status else {
        kill_group(&mut child);
        let _ = child.wait();
        // The pipes may still be held by a process that left the group; their threads are not
        // joined, so a straggler cannot hold the runner.
        return Ok(TestOutput {
            success: false,
            timed_out_after: Some(limit),
            stdout: String::new(),
            stderr_tail: String::new(),
        });
    };
    let stdout = out.join().unwrap_or_default();
    let stderr = err.join().unwrap_or_default();
    let stderr = String::from_utf8_lossy(&stderr);
    let lines: Vec<&str> = stderr.lines().filter(|l| !l.trim().is_empty()).collect();
    Ok(TestOutput {
        success: status.success(),
        timed_out_after: None,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr_tail: lines[lines.len().saturating_sub(3)..].join(" | "),
    })
}

/// The package and the test target of a path `packages/<dir>/tests/<name>.rs`.
pub fn target(path: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = path.split('/').collect();
    let [packages, dir, tests, file] = parts.as_slice() else {
        return None;
    };
    let name = file.strip_suffix(".rs")?;
    let plain = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    };
    (*packages == "packages" && *tests == "tests" && plain(dir) && plain(name))
        .then(|| (format!("heartwood-{dir}"), name.to_owned()))
}

/// What the output of a passing run shows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Facts {
    /// The tests that passed.
    pub tests_passed: usize,
    /// The record counts printed per operation, in the order printed.
    pub judged: BTreeMap<String, Vec<usize>>,
}

/// The number before `word` in a part of a `test result:` line such as ` 3 passed`.
fn count_of(part: &str, word: &str) -> Option<usize> {
    part.trim().strip_suffix(word)?.trim().parse().ok()
}

/// Why a run does not count as a pass of the named test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unfit {
    /// The test did not run: nothing is known about the records, which stay not implemented. This
    /// includes a test that could not be built: a compile error is a build that failed, not a run
    /// of the test that failed, and the text carries the tail of the standard error.
    NotRun(String),
    /// The test ran and at least one test of it failed: the records it judges are failing.
    Failed(String),
    /// The test did not finish within the limit and was killed: the records are failing.
    TimedOut(Duration),
}

impl Unfit {
    /// Whether the records count as failing (and the run exits 1 without `--strict`).
    pub fn is_failure(&self) -> bool {
        !matches!(self, Unfit::NotRun(_))
    }

    /// The reason as one line of text.
    pub fn reason(&self) -> String {
        match self {
            Unfit::NotRun(why) | Unfit::Failed(why) => why.clone(),
            Unfit::TimedOut(limit) => format!("timed out after {} s", limit.as_secs()),
        }
    }
}

/// Read the output of a test run. A run passes only when the exit status is 0, at least one test
/// passed, none failed, none was ignored and none was filtered out. A run whose `test result:`
/// lines show a failed count above 0 is a failure whatever the exit status says; a run killed at
/// the limit is a timeout; every other run that does not pass did not run.
pub fn read_output(out: &TestOutput) -> Result<Facts, Unfit> {
    if let Some(limit) = out.timed_out_after {
        return Err(Unfit::TimedOut(limit));
    }
    let mut facts = Facts::default();
    let (mut failed, mut ignored, mut filtered, mut results) = (0, 0, 0, 0);
    for line in out.stdout.lines() {
        if let Some(rest) = line.trim().strip_prefix("test result: ") {
            results += 1;
            for part in rest.split(['.', ';']).map(str::trim) {
                if let Some(n) = count_of(part, "passed") {
                    facts.tests_passed += n;
                } else if let Some(n) = count_of(part, "failed") {
                    failed += n;
                } else if let Some(n) = count_of(part, "ignored") {
                    ignored += n;
                } else if let Some(n) = count_of(part, "filtered out") {
                    filtered += n;
                }
            }
        }
        if let Some(at) = line.find(MARKER) {
            let mut words = line[at + MARKER.len()..].split_whitespace();
            if let (Some(op), Some(n), None) = (words.next(), words.next(), words.next())
                && let Ok(n) = n.parse()
            {
                facts.judged.entry(op.to_owned()).or_default().push(n);
            }
        }
    }
    // The test binary ran and reported a failed test: the line is the proof that it ran.
    if failed > 0 {
        return Err(Unfit::Failed(format!(
            "the test ran: {} passed, {failed} failed",
            facts.tests_passed
        )));
    }
    if !out.success {
        return Err(Unfit::NotRun(format!(
            "the test command did not exit with status 0{}",
            if out.stderr_tail.is_empty() {
                String::new()
            } else {
                format!(": {}", out.stderr_tail)
            }
        )));
    }
    if results == 0 {
        return Err(Unfit::NotRun("the output holds no test result".into()));
    }
    if ignored + filtered > 0 {
        return Err(Unfit::NotRun(format!(
            "{ignored} ignored, {filtered} filtered out"
        )));
    }
    if facts.tests_passed == 0 {
        return Err(Unfit::NotRun("no test ran".into()));
    }
    Ok(facts)
}

/// One operation of a judged file.
#[derive(Debug, Clone)]
pub struct JudgedOp {
    /// The vector class.
    pub class: String,
    /// The operation.
    pub op: String,
    /// The records the manifest counts for it.
    pub records: usize,
    /// `Ok` when the test passed in this run and judged exactly that many records.
    pub covered: Result<(), String>,
}

/// The run of one judged file.
#[derive(Debug, Clone)]
pub struct JudgedRun {
    /// The path of the test file, as the manifest gives it.
    pub path: String,
    /// The operations the manifest assigns to it and the selection took.
    pub ops: Vec<JudgedOp>,
    /// The number of tests that passed, or why the run does not count.
    pub ran: Result<usize, Unfit>,
}

impl JudgedRun {
    /// Whether the test passed in this run and covered every operation of the file.
    pub fn all_covered(&self) -> bool {
        self.ran.is_ok() && self.ops.iter().all(|o| o.covered.is_ok())
    }

    /// Whether the test ran and failed, or timed out: its records count as failing.
    pub fn is_failure(&self) -> bool {
        matches!(&self.ran, Err(unfit) if unfit.is_failure())
    }

    /// The report line of the file.
    pub fn line(&self) -> String {
        fn count(n: usize, one: &str, many: &str) -> String {
            format!("{n} {}", if n == 1 { one } else { many })
        }
        let path = &self.path;
        let (all_ops, all_records) = (
            self.ops.len(),
            self.ops.iter().map(|o| o.records).sum::<usize>(),
        );
        let covered: Vec<&JudgedOp> = self.ops.iter().filter(|o| o.covered.is_ok()).collect();
        let records = covered.iter().map(|o| o.records).sum::<usize>();
        let operations = count(all_ops, "operation", "operations");
        match &self.ran {
            Err(Unfit::NotRun(why)) => format!(
                "judged in {path}: {operations}, {}, NOT RUN ({why})",
                count(all_records, "record", "records")
            ),
            Err(Unfit::Failed(why)) => format!(
                "judged in {path}: {operations}, {}, FAILED ({why}); the records count as failing",
                count(all_records, "record", "records")
            ),
            Err(Unfit::TimedOut(limit)) => {
                format!("judged in {path}: TIMED OUT after {} s", limit.as_secs())
            }
            Ok(tests) if covered.len() == all_ops => format!(
                "judged in {path}: {operations}, {}, test passed in this run ({} passed)",
                count(all_records, "record", "records"),
                count(*tests, "test", "tests")
            ),
            Ok(tests) => {
                let gaps: Vec<String> = self
                    .ops
                    .iter()
                    .filter_map(|o| {
                        o.covered
                            .as_ref()
                            .err()
                            .map(|why| format!("{} {} ({why})", o.class, o.op))
                    })
                    .collect();
                format!(
                    "judged in {path}: {} of {operations}, {records} of {}, test passed in this run ({} passed); NOT COVERED: {}",
                    covered.len(),
                    count(all_records, "record", "records"),
                    count(*tests, "test", "tests"),
                    gaps.join(", ")
                )
            }
        }
    }
}

/// Run the test file `path` once and decide, for each of `ops` (class, operation, records), whether
/// the test passed in this run and judged exactly the records the manifest counts.
pub fn judge_file(
    path: &str,
    ops: &[(String, String, usize)],
    command: &dyn TestCommand,
) -> JudgedRun {
    let facts = target(path)
        .ok_or_else(|| "not a test file of a package under packages/*/tests".to_owned())
        .map_err(Unfit::NotRun)
        .and_then(|(package, test)| command.run(&package, &test).map_err(Unfit::NotRun))
        .and_then(|out| read_output(&out));
    let ops = ops
        .iter()
        .map(|(class, op, records)| {
            let covered = match &facts {
                Err(unfit) => Err(unfit.reason()),
                Ok(f) => match f.judged.get(op).map(Vec::as_slice) {
                    Some([n]) if n == records => Ok(()),
                    Some(printed) => Err(format!(
                        "the test judged {printed:?} records, the manifest counts {records}"
                    )),
                    None => Err("the test printed no count for it".into()),
                },
            };
            JudgedOp {
                class: class.clone(),
                op: op.clone(),
                records: *records,
                covered,
            }
        })
        .collect();
    JudgedRun {
        path: path.to_owned(),
        ops,
        ran: facts.map(|f| f.tests_passed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATH: &str = "packages/indexer/tests/measure_vectors.rs";

    /// A fake command: the output it returns, and the targets it was asked for.
    struct Fake(Result<TestOutput, String>);

    impl TestCommand for Fake {
        fn run(&self, package: &str, test: &str) -> Result<TestOutput, String> {
            assert_eq!((package, test), ("heartwood-indexer", "measure_vectors"));
            self.0.clone()
        }
    }

    fn ops() -> Vec<(String, String, usize)> {
        [
            ("declaration_memo", 52),
            ("reliability", 28),
            ("terms_effective", 12),
        ]
        .map(|(op, n)| ("I19".to_owned(), op.to_owned(), n))
        .to_vec()
    }

    fn output(counts: &[(&str, usize)], result: &str) -> TestOutput {
        let mut stdout = String::from("running 3 tests\n");
        for (op, n) in counts {
            stdout.push_str(&format!("test x ... {MARKER}{op} {n}\nok\n"));
        }
        stdout.push_str(result);
        TestOutput {
            success: true,
            timed_out_after: None,
            stdout,
            stderr_tail: String::new(),
        }
    }

    const OK: &str = "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n";
    const ALL: [(&str, usize); 3] = [
        ("declaration_memo", 52),
        ("reliability", 28),
        ("terms_effective", 12),
    ];

    fn judge(out: Result<TestOutput, String>) -> JudgedRun {
        judge_file(PATH, &ops(), &Fake(out))
    }

    #[test]
    fn a_passing_test_that_judged_every_count_covers_the_file() {
        let run = judge(Ok(output(&ALL, OK)));
        assert!(run.all_covered());
        assert_eq!(
            run.line(),
            "judged in packages/indexer/tests/measure_vectors.rs: 3 operations, 92 records, test passed in this run (3 tests passed)"
        );
    }

    const FAILED: &str =
        "test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\n";

    #[test]
    fn a_test_that_did_not_run_covers_nothing_and_is_not_a_failure() {
        for out in [
            Err("cargo could not be started".to_owned()),
            // A build that failed: the test never ran, so it is not a failure of the test.
            Ok(TestOutput {
                success: false,
                timed_out_after: None,
                stdout: String::new(),
                stderr_tail: "error: could not compile `x` | error: aborting".into(),
            }),
            Ok(TestOutput {
                success: false,
                timed_out_after: None,
                stdout: output(&ALL, OK).stdout,
                stderr_tail: "error: could not compile".into(),
            }),
            Ok(output(
                &ALL,
                "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out\n",
            )),
            Ok(output(
                &ALL,
                "test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n",
            )),
            Ok(output(
                &ALL,
                "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
            )),
            Ok(output(&ALL, "")),
        ] {
            let run = judge(out);
            assert!(!run.all_covered());
            assert!(!run.is_failure());
            assert!(run.ops.iter().all(|o| o.covered.is_err()));
            let line = run.line();
            assert!(line.contains("NOT RUN ("), "{line}");
            assert!(
                !line.contains("FAILED") && !line.contains("TIMED OUT"),
                "{line}"
            );
        }
        let run = judge(Ok(TestOutput {
            success: false,
            timed_out_after: None,
            stdout: String::new(),
            stderr_tail: "error: could not compile".into(),
        }));
        assert!(run.line().ends_with(
            "NOT RUN (the test command did not exit with status 0: error: could not compile)"
        ));
    }

    #[test]
    fn a_test_that_ran_and_failed_is_a_failure_under_its_own_word() {
        let mut bad_exit = output(&ALL, FAILED);
        bad_exit.success = false;
        bad_exit.stderr_tail = "error: test failed, to rerun pass".into();
        for out in [output(&ALL, FAILED), bad_exit] {
            let run = judge(Ok(out));
            assert!(!run.all_covered());
            assert!(run.is_failure());
            assert!(run.ops.iter().all(|o| o.covered.is_err()));
            assert_eq!(
                run.line(),
                "judged in packages/indexer/tests/measure_vectors.rs: 3 operations, 92 records, FAILED (the test ran: 2 passed, 1 failed); the records count as failing"
            );
        }
    }

    #[test]
    fn a_test_that_timed_out_is_a_failure_with_the_word() {
        let run = judge(Ok(TestOutput {
            success: false,
            timed_out_after: Some(LIMIT),
            stdout: String::new(),
            stderr_tail: String::new(),
        }));
        assert!(run.is_failure() && !run.all_covered());
        assert_eq!(
            run.line(),
            "judged in packages/indexer/tests/measure_vectors.rs: TIMED OUT after 2400 s"
        );
        assert!(
            run.ops
                .iter()
                .all(|o| o.covered == Err("timed out after 2400 s".to_owned()))
        );
        assert_eq!(LIMIT, Duration::from_secs(2400));
    }

    /// A real command with a small limit, for the deadline logic: `sh -c <script>`, a plain value.
    struct Shell {
        script: &'static str,
        limit: Duration,
    }

    impl TestCommand for Shell {
        fn run(&self, _: &str, _: &str) -> Result<TestOutput, String> {
            let mut command = Command::new("sh");
            command.args(["-c", self.script]);
            run_limited(command, self.limit)
        }
    }

    fn shell(script: &'static str, limit: Duration) -> Result<TestOutput, String> {
        Shell { script, limit }.run("p", "t")
    }

    /// Whether the process `pid` is gone (absent, or a zombie waiting to be collected).
    fn gone(pid: u32) -> bool {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            Ok(stat) => stat
                .rsplit_once(')')
                .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
        }
    }

    #[test]
    fn a_command_that_finishes_in_time_returns_what_it_printed() {
        let out = shell("echo out; echo err >&2", Duration::from_secs(60)).expect("runs");
        assert_eq!(
            out,
            TestOutput {
                success: true,
                timed_out_after: None,
                stdout: "out\n".into(),
                stderr_tail: "err".into(),
            }
        );
        let out = shell("exit 3", Duration::from_secs(60)).expect("runs");
        assert!(!out.success && out.timed_out_after.is_none());
        // More output than a pipe holds does not stop the command while the runner waits.
        let big = shell("i=0; while [ $i -lt 20000 ]; do echo 0123456789012345678901234567890123456789 >&2; i=$((i+1)); done", Duration::from_secs(60)).expect("runs");
        assert!(big.success && big.stderr_tail.ends_with("0123456789"));
    }

    #[test]
    fn a_command_past_its_limit_is_killed_with_its_group_and_reported_as_timed_out() {
        let marker =
            std::env::temp_dir().join(format!("heartwood-judged-limit-{}", std::process::id()));
        let script: &'static str =
            Box::leak(format!("sleep 600 & echo $! > {}; wait", marker.display()).into_boxed_str());
        let started = Instant::now();
        let out = shell(script, Duration::from_secs(1)).expect("the command starts");
        assert!(started.elapsed() < Duration::from_secs(30));
        assert!(!out.success);
        assert_eq!(out.timed_out_after, Some(Duration::from_secs(1)));
        // The sleeper in the group of the shell is gone too.
        let pid: u32 = std::fs::read_to_string(&marker)
            .expect("pid")
            .trim()
            .parse()
            .expect("number");
        let _ = std::fs::remove_file(&marker);
        for _ in 0..50 {
            if gone(pid) {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        assert!(gone(pid), "process {pid} outlived the limit");
        // Through the judge: the report says its own word.
        let run = judge_file(
            PATH,
            &ops(),
            &Shell {
                script: "sleep 600",
                limit: Duration::from_secs(1),
            },
        );
        assert!(run.is_failure());
        assert_eq!(run.line(), format!("judged in {PATH}: TIMED OUT after 1 s"));
    }

    #[test]
    fn a_count_that_differs_from_the_manifest_or_is_missing_is_not_covered() {
        let run = judge(Ok(output(
            &[("declaration_memo", 52), ("reliability", 27)],
            OK,
        )));
        assert!(!run.all_covered());
        let covered: Vec<bool> = run.ops.iter().map(|o| o.covered.is_ok()).collect();
        assert_eq!(covered, [true, false, false]);
        assert!(run.line().contains("NOT COVERED"), "{}", run.line());
        // The same operation printed twice is not one count.
        let twice = [("declaration_memo", 52), ("declaration_memo", 52)];
        let run = judge(Ok(output(&twice, OK)));
        assert!(run.ops[0].covered.is_err());
    }

    #[test]
    fn the_target_of_a_path_is_a_package_test_or_nothing() {
        assert_eq!(
            target(PATH),
            Some(("heartwood-indexer".to_owned(), "measure_vectors".to_owned()))
        );
        for bad in [
            "packages/indexer/src/lib.rs",
            "packages/indexer/tests/common/mod.rs",
            "tools/difftest/tests/id_vectors.rs",
            "packages/indexer/tests/a b.rs",
            "packages/indexer/tests/measure_vectors.txt",
        ] {
            assert_eq!(target(bad), None, "{bad}");
        }
        let run = judge_file("tools/x.rs", &ops(), &Fake(Err("never asked".into())));
        assert!(!run.all_covered());
    }

    #[test]
    fn only_the_four_operations_may_be_judged_elsewhere_in_their_own_files() {
        // A change of this list comes to the chief of staff: the length is part of the rule.
        assert_eq!(OPERATIONS.len(), 4);
        let measure = "packages/indexer/tests/measure_vectors.rs";
        let received = "packages/indexer/tests/received_vectors.rs";
        assert!(allowed("I20", "received_rows", received));
        assert!(allowed("I19", "reliability", measure));
        assert!(!allowed("I19", "reliability", received));
        assert!(!allowed("I20", "received_rows", measure));
        assert!(!allowed("I01", "address_text_encode", measure));
        assert!(!allowed("I20", "reliability", measure));
    }

    #[test]
    fn the_report_lines_read_in_the_singular_and_say_what_failed() {
        let one = vec![("I20".to_owned(), "received_rows".to_owned(), 45)];
        let path = "packages/indexer/tests/received_vectors.rs";
        let counted = TestOutput {
            success: true,
            timed_out_after: None,
            stdout: format!(
                "{MARKER}received_rows 45\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
            ),
            stderr_tail: String::new(),
        };
        struct One(TestOutput);
        impl TestCommand for One {
            fn run(&self, _: &str, _: &str) -> Result<TestOutput, String> {
                Ok(self.0.clone())
            }
        }
        let run = judge_file(path, &one, &One(counted));
        assert_eq!(
            run.line(),
            "judged in packages/indexer/tests/received_vectors.rs: 1 operation, 45 records, test passed in this run (1 test passed)"
        );
        let failed = TestOutput {
            success: false,
            timed_out_after: None,
            stdout: String::new(),
            stderr_tail: String::new(),
        };
        let run = judge_file(path, &one, &One(failed));
        assert!(
            run.line()
                .ends_with("NOT RUN (the test command did not exit with status 0)"),
            "{}",
            run.line()
        );
    }
}
