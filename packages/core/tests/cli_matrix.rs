//! The role commands as an operator types them, through the `heartwood` binary (feature
//! `test-program`): every spelling of `start`, `stop`, `restart`, `status` and `log`, the `all`
//! group and its forger rule, under the real supervisor, with the binary's stub node standing in
//! for a relay, a forger or a core (`HEARTWOOD_TEST_STUB_NODE`). Each case checks the exit code, the
//! line printed and the state the run directory is left in. No network is used; a relay's sync is
//! never reached (the stub serves no API), which is what the sync-timeout cases need.

use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_heartwood");

/// A validator address of the development network.
const ADDRESS: &str = "tice1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sfws6vj";

/// A scratch home with its XDG directories, and the token the test's roles run under.
struct Home {
    dir: PathBuf,
    token: &'static str,
    children: Vec<Child>,
}

impl Home {
    fn new(test: &str, token: &'static str) -> Home {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("core-cli-matrix")
            .join(test);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let home = Home {
            dir,
            token,
            children: Vec::new(),
        };
        let made = home.run(&["config", "node-key"]);
        assert!(made.status.success(), "{}", text(&made.stderr));
        home
    }

    /// `heartwood args --token <token> --network devnet`, in this home.
    fn command(&self, args: &[&str]) -> Command {
        let mut command = self.base();
        command
            .args(args)
            .args(["--token", self.token, "--network", "devnet"]);
        command
    }

    /// `heartwood` in this home, with no arguments yet.
    fn base(&self) -> Command {
        let mut command = Command::new(BIN);
        command
            .current_dir(&self.dir)
            .env("HOME", &self.dir)
            .env("HEARTWOOD_TEST_STUB_NODE", "1")
            .stdin(Stdio::null());
        for (name, dir) in [
            ("XDG_DATA_HOME", "data"),
            ("XDG_CONFIG_HOME", "config"),
            ("XDG_CACHE_HOME", "cache"),
            ("XDG_STATE_HOME", "state"),
        ] {
            command.env(name, self.dir.join(dir));
        }
        for kind in ["CONFIG", "DATA", "CACHE", "LOG", "TEMP"] {
            command.env_remove(format!("HEARTWOOD_PATH_{kind}"));
        }
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// The run directory of the instance.
    fn run_dir(&self) -> PathBuf {
        self.dir
            .join("data")
            .join(self.token)
            .join("devnet")
            .join("run")
    }

    /// The state file of `role`, read as JSON; `None` when there is none.
    fn state(&self, role: &str) -> Option<serde_json::Value> {
        let path = self.run_dir().join(format!("{role}.state.json"));
        let text = fs::read_to_string(path).ok()?;
        Some(serde_json::from_str(&text).unwrap())
    }

    /// The status of `role` as `status --json` gives it.
    fn status(&self, role: &str) -> String {
        let out = self.run(&[role, "status", "--json"]);
        assert!(out.status.success(), "{}", text(&out.stderr));
        let rows: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        rows[0]["status"].as_str().unwrap().to_owned()
    }

    fn pid(&self, role: &str) -> u64 {
        let out = self.run(&[role, "status", "--json"]);
        let rows: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        rows[0]["pid"].as_u64().unwrap()
    }

    /// Wait until `role` is online with a pid.
    fn online(&self, role: &str) {
        for _ in 0..200 {
            if self.status(role) == "online" {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("{role} did not come online");
    }

    /// A supervisor in the foreground over the stub node of `role`, started as `start` writes
    /// it, but without `start`'s key checks: how a forger or a core runs here.
    fn supervise(&mut self, role: &str) {
        let node = [
            BIN,
            role,
            "run",
            "--token",
            self.token,
            "--network",
            "devnet",
        ];
        let flags = ["supervise", "--role", role, "--token", self.token];
        let mut command = self.base();
        command
            .args(flags)
            .args(["--network", "devnet", "--"])
            .args(node);
        command.stdout(Stdio::null()).stderr(Stdio::null());
        self.children.push(command.spawn().unwrap());
        self.online(role);
    }

    /// Write a state file for `role` as a supervisor leaves it after a stop: what a validator
    /// moved to another machine leaves behind.
    fn leftover(&self, role: &str, started_at: i64) {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(self.run_dir())
            .unwrap();
        let argv = [
            BIN,
            role,
            "run",
            "--token",
            self.token,
            "--network",
            "devnet",
        ];
        let state = serde_json::json!({
            "name": format!("{}-devnet-{role}", self.token),
            "status": "stopped",
            "supervisorPid": 1,
            "pid": null,
            "argv": argv,
            "startedAt": started_at,
            "restarts": 0,
            "unstable": 0,
            "lastExit": "exit status: 0",
            "version": "0.1.0",
        });
        let path = self.run_dir().join(format!("{role}.state.json"));
        fs::write(path, state.to_string()).unwrap();
    }

    /// `heartwood <role> run` without a supervisor, as an operator runs it in a terminal.
    fn run_unsupervised(&mut self, role: &str) {
        let mut command = self.command(&[role, "run"]);
        command.stdout(Stdio::null()).stderr(Stdio::null());
        self.children.push(command.spawn().unwrap());
        for _ in 0..200 {
            if self.status(role) == "online (unsupervised)" {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("{role} did not come online without a supervisor");
    }

    /// `config forger` with a plain development key file, so that a forger's or a core's start
    /// checks pass.
    fn forger_keys(&self) {
        let keys = self.run(&["config", "forger", "--address", ADDRESS]);
        assert!(keys.status.success(), "{}", text(&keys.stderr));
    }

    fn name(&self, role: &str) -> String {
        format!("{}-devnet-{role}", self.token)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = self.run(&["stop", "all"]);
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// `out` succeeded and printed `line` (one of its lines).
fn said(out: &Output, line: &str) {
    let stdout = text(&out.stdout);
    assert!(
        out.status.success() && stdout.lines().any(|l| l == line),
        "wanted {line:?}; exit {:?}\nstdout: {stdout}\nstderr: {}",
        out.status.code(),
        text(&out.stderr)
    );
}

/// `out` exited with `code` and its error holds `part`.
fn refused(out: &Output, code: i32, part: &str) {
    let stderr = text(&out.stderr);
    assert!(
        out.status.code() == Some(code) && stderr.contains(part),
        "wanted exit {code} and {part:?}; exit {:?}\nstdout: {}\nstderr: {stderr}",
        out.status.code(),
        text(&out.stdout)
    );
}

#[test]
fn one_relay_through_every_spelling_of_its_commands() {
    let home = Home::new("relay", "m1");
    let name = home.name("relay");
    // Started verb first: the line names it, its supervisor and its node's pid.
    let started = home.run(&["start", "relay"]);
    let stdout = text(&started.stdout);
    assert!(
        started.status.success() && stdout.starts_with(&format!("started {name} (")),
        "{stdout}{}",
        text(&started.stderr)
    );
    assert!(stdout.trim_end().ends_with(", supervisor)"), "{stdout}");
    home.online("relay");
    assert_eq!(home.state("relay").unwrap()["status"], "online");
    // Every spelling of status is the same command.
    for line in [
        &["status", "relay"][..],
        &["relay", "status"],
        &["relay:status"],
    ] {
        let out = home.run(line);
        let table = text(&out.stdout);
        assert!(out.status.success() && table.contains(&name) && table.contains("online"));
    }
    // A second start is refused: a node never runs twice.
    refused(&home.run(&["relay", "start"]), 1, "already running");
    // Restart keeps the daemon and gives a new node.
    let before = home.pid("relay");
    let out = home.run(&["restart", "relay"]);
    assert!(
        text(&out.stdout).starts_with(&format!("restarted {name}")),
        "{out:?}"
    );
    home.online("relay");
    assert_ne!(home.pid("relay"), before);
    // The log: the capture without following; the node's own file is said to be missing.
    let out = home.run(&["logs", "relay", "--no-follow", "--lines", "3"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stdout).starts_with(&format!("Tailing last 3 lines for [{name}]")));
    refused(
        &home.run(&["relay", "log", "--node", "--no-follow"]),
        1,
        "has no log at",
    );
    // Stop, then stop again: the second is no error.
    said(&home.run(&["stop", "relay"]), &format!("stopped {name}"));
    assert_eq!(home.state("relay").unwrap()["status"], "stopped");
    said(
        &home.run(&["relay:stop"]),
        &format!("already stopped: {name}"),
    );
    let quiet = home.run(&["relay", "stop", "--quiet"]);
    assert!(quiet.status.success() && quiet.stdout.is_empty());
    // A restart of a stopped role says to start it.
    refused(
        &home.run(&["restart", "relay"]),
        1,
        "not running: use start",
    );
}

#[test]
fn no_daemon_keeps_the_supervisor_in_the_foreground_and_is_refused_where_it_means_nothing() {
    let home = Home::new("no-daemon", "m2");
    let mut foreground = home.command(&["relay", "start", "--no-daemon"]);
    let mut child = foreground.stdout(Stdio::null()).spawn().unwrap();
    home.online("relay");
    said(
        &home.run(&["relay", "stop"]),
        &format!("stopped {}", home.name("relay")),
    );
    assert!(child.wait().unwrap().success());
    for verb in ["restart", "status"] {
        let out = home.run(&["relay", verb, "--no-daemon"]);
        refused(&out, 2, "unexpected argument '--no-daemon'");
    }
}

#[test]
fn a_supervisor_in_the_foreground_is_never_restarted_into_the_restart_command() {
    let home = Home::new("foreground-restart", "m8");
    let mut foreground = home.command(&["relay", "start", "--no-daemon"]);
    let mut child = foreground.stdout(Stdio::null()).spawn().unwrap();
    home.online("relay");
    let pid = home.pid("relay");
    // `restart relay` and `restart all` refuse it alike, before anything is stopped.
    for line in [
        &["restart", "relay"][..],
        &["relay:restart"],
        &["restart", "all"],
    ] {
        refused(&home.run(line), 1, "runs in the foreground");
        assert_eq!(home.pid("relay"), pid, "{line:?}");
    }
    refused(
        &home.run(&["restart", "all"]),
        1,
        "nothing was stopped or started",
    );
    said(
        &home.run(&["stop", "relay"]),
        &format!("stopped {}", home.name("relay")),
    );
    assert!(child.wait().unwrap().success());
}

#[test]
fn restart_all_refuses_a_node_run_without_a_supervisor_as_restart_does() {
    let mut home = Home::new("unsupervised", "m9");
    // An earlier supervised run leaves its state file and command line.
    assert!(home.run(&["start", "relay", "-q"]).status.success());
    home.online("relay");
    assert!(home.run(&["stop", "relay", "-q"]).status.success());
    home.run_unsupervised("relay");
    let pid = home.pid("relay");
    for line in [&["restart", "relay"][..], &["restart", "all"]] {
        refused(&home.run(line), 1, "runs without a supervisor");
    }
    refused(
        &home.run(&["restart", "all"]),
        1,
        "nothing was stopped or started",
    );
    assert_eq!(home.pid("relay"), pid);
    assert_eq!(home.status("relay"), "online (unsupervised)");
    // Stopping it is allowed, as `stop relay` allows it.
    said(
        &home.run(&["stop", "all"]),
        &format!("stopped {}", home.name("relay")),
    );
}

#[test]
fn a_verb_without_a_role_and_a_log_of_all_are_usage_errors() {
    let home = Home::new("usage", "m3");
    for verb in ["start", "stop", "restart", "run", "log"] {
        refused(
            &home.run(&[verb]),
            2,
            "name a role (relay, forger, core, indexer) or all",
        );
    }
    refused(&home.run(&["log", "all"]), 2, "log takes one role");
    refused(
        &home.run(&["start", "all", "--forger", "--no-wait"]),
        2,
        "--no-wait",
    );
    refused(&home.run(&["start", "rely"]), 2, "`rely` is not a role");
    refused(&home.run(&["status", "foo"]), 2, "`foo` is not a role");
    // Help is help, with or without a role.
    for line in [
        &["start", "--help"][..],
        &["start", "-h"],
        &["stop", "--help"],
    ] {
        let out = home.base().args(line).output().unwrap();
        let verb = line[0];
        let usage = format!("Usage: heartwood {verb} <relay|forger|core|indexer|all> [OPTIONS]");
        assert!(
            out.status.success() && text(&out.stdout).contains(&usage),
            "{line:?}: {}{}",
            text(&out.stdout),
            text(&out.stderr)
        );
    }
    let out = home.base().args(["logs", "--help"]).output().unwrap();
    let usage = "Usage: heartwood logs <relay|forger|core|indexer> [OPTIONS]";
    assert!(out.status.success() && text(&out.stdout).contains(usage));
}

#[test]
fn a_bare_status_shows_a_stopped_relay_when_nothing_is_known_and_every_known_role_after() {
    let mut home = Home::new("status", "m4");
    let out = home.run(&["status", "--json"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let rows: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["name"], home.name("relay"));
    assert_eq!(rows[0]["status"], "stopped");
    assert!(home.run(&["start", "relay", "--quiet"]).status.success());
    home.supervise("forger");
    let out = home.run(&["status"]);
    let table = text(&out.stdout);
    assert!(out.status.success());
    assert_eq!(table.lines().count(), 3, "{table}");
    assert!(table.contains(&home.name("relay")) && table.contains(&home.name("forger")));
    // `top` with its filters and JSON.
    let out = home.run(&["top", "--role", "forger", "--json"]);
    let rows: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["name"], home.name("forger"));
    let out = home.run(&["top", "--role", "indexer", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(text(&out.stdout), "[]\n");
}

#[test]
fn start_all_never_starts_a_leftover_forger_and_restart_all_never_starts_a_stopped_one() {
    let home = Home::new("forger-rule", "m5");
    // A plain development key file, so the forger's start checks pass and only the rule holds it.
    let keys = home.run(&["config", "forger", "--address", ADDRESS]);
    assert!(keys.status.success(), "{}", text(&keys.stderr));
    home.leftover("forger", 2);
    home.leftover("relay", 1);
    // The relay starts from its recorded command line; the forger is named and left alone.
    let out = home.run(&["start", "all", "--no-wait"]);
    said(
        &out,
        &format!(
            "forger not started: {}: pass --forger to start it",
            home.name("forger")
        ),
    );
    assert!(text(&out.stdout).contains(&format!("started {} (", home.name("relay"))));
    home.online("relay");
    assert_eq!(home.status("forger"), "stopped");
    // Restart: only what runs.
    let before = home.pid("relay");
    let out = home.run(&["restart", "all"]);
    said(
        &out,
        &format!("not running, left stopped: {}", home.name("forger")),
    );
    said(&out, &format!("stopped {}", home.name("relay")));
    home.online("relay");
    assert_ne!(home.pid("relay"), before);
    assert_eq!(home.status("forger"), "stopped");
    // With --forger the forger waits for a synced relay; this one never syncs.
    let out = home.run(&["start", "all", "--forger", "--sync-timeout", "2s"]);
    refused(&out, 1, "not synced after 2s");
    refused(&out, 1, &format!("left stopped: {}", home.name("forger")));
    assert_eq!(home.status("forger"), "stopped");
    // Stop all: the relay, and the forger said to be stopped already.
    let out = home.run(&["stop", "all"]);
    said(&out, &format!("already stopped: {}", home.name("forger")));
    said(&out, &format!("stopped {}", home.name("relay")));
}

#[test]
fn stop_all_stops_the_forger_first_and_restart_all_refuses_before_any_change() {
    let mut home = Home::new("order", "m6");
    assert!(home.run(&["relay", "start", "-q"]).status.success());
    home.supervise("forger");
    let relay = home.pid("relay");
    // The forger's supervisor runs in the foreground of another process (and it has no validator
    // keys): a restart is refused before anything is stopped.
    let out = home.run(&["restart", "all"]);
    refused(&out, 1, "nothing was stopped or started");
    assert_eq!(home.pid("relay"), relay);
    assert_eq!(home.status("forger"), "online");
    let out = home.run(&["stop", "all"]);
    let lines: Vec<String> = text(&out.stdout).lines().map(str::to_owned).collect();
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(
        lines,
        [
            format!("stopped {}", home.name("forger")),
            format!("stopped {}", home.name("relay")),
        ]
    );
    assert_eq!(home.status("relay"), "stopped");
    assert_eq!(home.status("forger"), "stopped");
}

#[test]
fn a_running_core_answers_for_the_relay_and_the_forger_but_not_for_an_indexer() {
    let mut home = Home::new("core", "m7");
    home.supervise("core");
    for role in ["relay", "forger"] {
        for verb in ["status", "stop", "restart", "log"] {
            let out = home.run(&[role, verb, "--no-follow"][..if verb == "log" { 3 } else { 2 }]);
            refused(
                &out,
                1,
                &format!("{} runs inside {}", home.name(role), home.name("core")),
            );
        }
    }
    // An indexer never runs inside a core: its own status, stopped.
    assert_eq!(home.status("indexer"), "stopped");
    said(
        &home.run(&["stop", "indexer"]),
        &format!("already stopped: {}", home.name("indexer")),
    );
    said(
        &home.run(&["core", "stop"]),
        &format!("stopped {}", home.name("core")),
    );
}

#[test]
fn a_running_core_hides_the_leftover_relay_and_forger_from_the_all_group() {
    let home = Home::new("core-leftovers", "m10");
    home.forger_keys();
    // A relay and a forger ran here, then the core: their state and pid files stay behind.
    for role in ["relay", "forger"] {
        assert!(home.run(&["start", role, "-q"]).status.success());
        home.online(role);
    }
    for role in ["forger", "relay"] {
        assert!(home.run(&["stop", role, "-q"]).status.success());
    }
    assert!(home.run(&["start", "core", "-q"]).status.success());
    home.online("core");
    // One row, the core's: the split roles are inside it.
    let out = home.run(&["status", "--json"]);
    let rows: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let names: Vec<&str> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, [home.name("core")], "{rows}");
    // `start all --forger` has nothing to start and waits for nothing.
    let out = home.run(&["start", "all", "--forger", "--sync-timeout", "30s"]);
    let lines: Vec<String> = text(&out.stdout).lines().map(str::to_owned).collect();
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(lines, [format!("already running: {}", home.name("core"))]);
    // `restart all` restarts the core alone, at once.
    let before = home.pid("core");
    let out = home.run(&["restart", "all"]);
    said(&out, &format!("stopped {}", home.name("core")));
    assert!(text(&out.stdout).contains(&format!("started {} (", home.name("core"))));
    home.online("core");
    assert_ne!(home.pid("core"), before);
    // `stop all` stops the core alone and leaves it stopped, with nothing signalled for the
    // split roles' old pids.
    let started = std::time::Instant::now();
    let out = home.run(&["stop", "all"]);
    let lines: Vec<String> = text(&out.stdout).lines().map(str::to_owned).collect();
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(lines, [format!("stopped {}", home.name("core"))]);
    assert!(started.elapsed() < Duration::from_secs(20));
    assert_eq!(home.status("core"), "stopped");
}

#[test]
fn start_all_with_everything_running_has_nothing_to_do_and_waits_for_no_sync() {
    let home = Home::new("nothing-to-start", "m11");
    home.forger_keys();
    for role in ["relay", "forger"] {
        assert!(home.run(&["start", role, "-q"]).status.success());
        home.online(role);
    }
    // The stub relay never syncs: a wait would fail after the timeout.
    let out = home.run(&["start", "all", "--forger", "--sync-timeout", "2s"]);
    let lines: Vec<String> = text(&out.stdout).lines().map(str::to_owned).collect();
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(
        lines,
        [
            format!("already running: {}", home.name("relay")),
            format!("already running: {}", home.name("forger")),
        ]
    );
}

#[test]
fn a_core_started_last_is_named_by_start_all_and_never_started_beside_a_split_forger() {
    let home = Home::new("core-last", "m12");
    home.forger_keys();
    home.leftover("relay", 1);
    home.leftover("forger", 2);
    home.leftover("core", 3);
    let (relay, forger, core) = (home.name("relay"), home.name("forger"), home.name("core"));
    // Without --forger nothing starts, and the lines say why and how the relay starts.
    let out = home.run(&["start", "all", "--no-wait"]);
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        stdout.contains(&format!(
            "not started: {core}: a core forges; pass --forger to start it"
        )) && stdout.contains(&format!("it ran after {relay}: `heartwood start relay`")),
        "{stdout}"
    );
    said(
        &out,
        &format!("not started: {forger}: it cannot run beside {core}"),
    );
    for role in ["relay", "forger", "core"] {
        assert_eq!(home.status(role), "stopped", "{role}");
    }
    // With --forger the core starts, the split forger is left, and the stub core never syncs.
    let out = home.run(&["start", "all", "--forger", "--sync-timeout", "2s"]);
    refused(&out, 1, &format!("{core} not synced after 2s"));
    let stdout = text(&out.stdout);
    assert!(stdout.contains(&format!("started {core} (")), "{stdout}");
    assert!(stdout.contains(&format!(
        "not started: {forger}: it cannot run beside {core}"
    )));
    assert!(!text(&out.stderr).contains("already running"));
    home.online("core");
    said(&home.run(&["stop", "all"]), &format!("stopped {core}"));
}
