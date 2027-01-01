//! The role commands as an operator types them, through the `heartwood` binary (feature
//! `test-program`): every spelling of `start`, `stop`, `restart`, `status` and `log`, the `all`
//! group and its forger rule, under the real supervisor, with the binary's stub node standing in
//! for a relay, a forger or a core (`HEARTWOOD_TEST_STUB_NODE`). Each case checks the exit code, the
//! line printed and the state the run directory is left in. No network is used; a relay's sync is
//! never reached (the stub serves no API), which is what the sync-timeout cases need.
//!
//! The systemd column puts a fake `systemctl` and `journalctl` on `PATH` that log their arguments
//! (and, for a stop, end the stub node the test names), with a unit installed in the scratch
//! home's `XDG_CONFIG_HOME` or a service manager's record beside the node's lock.

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

use heartwood_kernel::Clock;

mod hidepid_support;

const BIN: &str = env!("CARGO_BIN_EXE_heartwood");

/// The fake `systemctl` and `journalctl`: each call is logged; `show` gives the main pid 4242, a
/// `stop` ends the process named in `stop.pid` or in `<unit>.pid` (the stub node the test runs as
/// the unit's), the journal is one line, a unit is `inactive` until it is started (or restarted)
/// and again once it is stopped, and a started unit is `active` unless an `inactive` file says it is `activating` (a node that died at its
/// start, which the manager starts again) or a `<unit>.failed` file says it is `failed` (the
/// manager gave up on it), and a `fail` file makes every call fail. The unit's state, count of
/// restarts and result (`show --property=ActiveState,NRestarts,Result`) are `active`, 0 and
/// `success`, but with a `<unit>.restarts` file, whose count each look raises by one (a node that
/// ends after its first second and that the manager starts again and again), or a `<unit>.gave-up`
/// file (`failed`, `start-limit-hit`). How the service a command runs in ends (`show
/// --property=KillMode,...`) is the text of `caller.show`, `MainPID=self` naming the command that
/// asks.
const FAKE_SYSTEMD: &str = r#"#!/bin/sh
dir="$FAKE_SYSTEMD"
echo "${0##*/} $*" >> "$dir/calls.log"
[ -f "$dir/fail" ] && exit 1
for unit; do :; done
case "${0##*/} $*" in
  journalctl*) echo "a line of the journal" ;;
  *" show --property=ActiveState,NRestarts,Result "*)
    if [ -f "$dir/$unit.restarts" ]; then
      n=$(($(cat "$dir/$unit.restarts") + 1))
      echo "$n" > "$dir/$unit.restarts"
      printf 'ActiveState=activating\nNRestarts=%s\nResult=exit-code\n' "$n"
    elif [ -f "$dir/$unit.gave-up" ]; then
      printf 'ActiveState=failed\nNRestarts=4\nResult=start-limit-hit\n'
    else
      printf 'ActiveState=active\nNRestarts=0\nResult=success\n'
    fi ;;
  *" show --property=KillMode,"*) sed "s/^MainPID=self$/MainPID=$PPID/" "$dir/caller.show" ;;
  *" show "*) echo 4242 ;;
  *" is-active "*)
    if [ -f "$dir/$unit.failed" ]; then echo failed; exit 3; fi
    if [ ! -f "$dir/$unit.started" ]; then echo inactive; exit 3; fi
    if [ -f "$dir/inactive" ]; then echo activating; exit 3; fi
    echo active ;;
  *" stop "*)
    for file in "$dir/stop.pid" "$dir/$unit.pid"; do
      if [ -f "$file" ]; then kill "$(cat "$file")"; rm -f "$file"; fi
    done
    rm -f "$dir/$unit.started" ;;
  *" start "*|*" restart "*) touch "$dir/$unit.started" ;;
esac
exit 0
"#;

/// A validator address of the development network.
const ADDRESS: &str = "tice1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sfws6vj";

/// A scratch home with its XDG directories, and the token the test's roles run under.
struct Home {
    dir: PathBuf,
    token: &'static str,
    children: Vec<Child>,
    /// Variables every command of this home gets (the fake systemd's).
    env: Vec<(&'static str, OsString)>,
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
            env: Vec::new(),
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
        command.envs(self.env.iter().map(|(k, v)| (k, v)));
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
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(self.run_dir())
            .unwrap();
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

    /// A fake `systemctl` and `journalctl` first on `PATH` and a login session's variables for
    /// every command of this home; the fake's directory.
    fn fake_systemd(&mut self) -> PathBuf {
        let fake = self.dir.join("fake-systemd");
        let bin = fake.join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(fake.join("runtime")).unwrap();
        for tool in ["systemctl", "journalctl"] {
            let path = bin.join(tool);
            fs::write(&path, FAKE_SYSTEMD).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut on_path = bin.into_os_string();
        on_path.push(":");
        on_path.push(path);
        // In a login session, also when the tests themselves run in a service (a build server's).
        let session = fake.join("session.cgroup");
        fs::write(&session, "0::/user.slice/user-1000.slice/session-1.scope\n").unwrap();
        self.env = vec![
            ("PATH", on_path),
            ("FAKE_SYSTEMD", fake.clone().into()),
            ("XDG_RUNTIME_DIR", fake.join("runtime").into()),
            (
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/nonexistent/bus".into(),
            ),
            ("HEARTWOOD_TEST_CGROUP", session.into()),
        ];
        fake
    }

    /// The calls the fake systemd tools logged, one line each.
    fn calls(&self) -> Vec<String> {
        let log = self.dir.join("fake-systemd/calls.log");
        let text = fs::read_to_string(log).unwrap_or_default();
        // The looks at a started unit's state are not calls the tests are about.
        let lines = text.lines().filter(|line| !line.contains(" is-active "));
        lines.map(str::to_owned).collect()
    }

    /// `service install --role <role>`: a user unit in this home's `XDG_CONFIG_HOME`.
    fn install_unit(&self, role: &str) {
        let out = self.run(&["service", "install", "--role", role]);
        assert!(out.status.success(), "{}", text(&out.stderr));
    }

    /// The unit's name of `role`.
    fn unit(&self, role: &str) -> String {
        format!("{}.service", self.name(role))
    }

    /// A service manager's record of `role` naming `unit` and `scope`, as a node under a unit
    /// writes it.
    fn record(&self, role: &str, unit: &str, scope: Option<&str>) {
        let mut record = serde_json::json!({ "manager": "systemd", "unit": unit });
        if let Some(scope) = scope {
            record["scope"] = scope.into();
        }
        let path = self.run_dir().join(format!("{role}.manager.json"));
        fs::write(path, record.to_string()).unwrap();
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
            if matches!(verb, "run" | "log") {
                "name a role (relay, forger, core, indexer), as in"
            } else {
                "name a role (relay, forger, core, indexer) or all"
            },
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
    // The error shows the verb's usage, not the tree's.
    refused(
        &home.run(&["start", "rely"]),
        2,
        "Usage: heartwood start <relay|forger|core|indexer|all> [OPTIONS]",
    );
    // A role after a flag is not the role the verb needs, and the error says so.
    let flag_first = home
        .base()
        .args(["start", "--token", "t1", "relay"])
        .output();
    refused(&flag_first.unwrap(), 2, "put the role right after it");
    // `help <verb>` is `<verb> --help`, with or without a role.
    let out = home.base().args(["help", "start"]).output().unwrap();
    let usage = "Usage: heartwood start <relay|forger|core|indexer|all> [OPTIONS]";
    assert!(out.status.success() && text(&out.stdout).contains(usage));
    let out = home
        .base()
        .args(["help", "start", "relay"])
        .output()
        .unwrap();
    assert!(out.status.success() && text(&out.stdout).contains("Usage: heartwood relay start"));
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
fn a_running_indexer_answers_for_the_relay_whose_lock_it_holds() {
    let mut home = Home::new("indexer-holds", "m13");
    home.supervise("indexer");
    let (relay, indexer) = (home.name("relay"), home.name("indexer"));
    for verb in ["status", "stop", "restart", "log"] {
        let out = home.run(&["relay", verb, "--no-follow"][..if verb == "log" { 3 } else { 2 }]);
        refused(
            &out,
            1,
            &format!("{relay} runs inside {indexer}: use indexer {verb}"),
        );
    }
    for role in ["relay", "core"] {
        let out = home.run(&[role, "start"]);
        refused(&out, 1, &format!("{indexer} is already running"));
    }
    home.online("indexer");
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
    let out = home.run(&["stop", "all"]);
    let lines: Vec<String> = text(&out.stdout).lines().map(str::to_owned).collect();
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(lines, [format!("stopped {}", home.name("core"))]);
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

#[test]
fn a_user_unit_is_started_stopped_restarted_and_logged_through_systemctl_and_journalctl() {
    let mut home = Home::new("systemd-user", "u1");
    home.fake_systemd();
    home.install_unit("relay");
    let (name, unit) = (home.name("relay"), home.unit("relay"));
    // Start: the unit, never the supervisor.
    let out = home.run(&["start", "relay"]);
    said(&out, &format!("ran: systemctl --user start {unit}"));
    said(&out, &format!("started {name} (pid 4242, systemd)"));
    assert!(home.state("relay").is_none(), "the supervisor started it");
    let show = format!("systemctl --user show --property=MainPID --value {unit}");
    // Before the start, the read of the unit's drop-ins (for its `Wants=`).
    let drop_ins = format!("systemctl --user show --property=DropInPaths --value {unit}");
    assert_eq!(
        home.calls(),
        [
            drop_ins,
            format!("systemctl --user start {unit}"),
            show.clone()
        ]
    );
    // Node flags, and a start in the foreground, are the unit's own command line's.
    for flags in [&["--no-daemon"][..], &["--network-start"]] {
        let line = [&["relay", "start"][..], flags].concat();
        refused(&home.run(&line), 1, "start it without node flags");
    }
    // A stop runs systemctl for a stopped node too, which stays stopped.
    let out = home.run(&["stop", "relay"]);
    said(&out, &format!("ran: systemctl --user stop {unit}"));
    said(&out, &format!("already stopped: {name}"));
    assert!(home.state("relay").is_none());
    // A restart of a node that does not run is refused before systemctl.
    let before = home.calls().len();
    refused(
        &home.run(&["restart", "relay"]),
        1,
        "not running: use start",
    );
    assert_eq!(home.calls().len(), before);
    // The log is the unit's journal: the last lines, followed unless --no-follow.
    let out = home.run(&["log", "relay", "--no-follow", "--lines", "5"]);
    said(
        &out,
        &format!("ran: journalctl --user -u {unit} -n 5 --no-pager"),
    );
    said(&out, "a line of the journal");
    let out = home.run(&["logs", "relay"]);
    said(
        &out,
        &format!("ran: journalctl --user -u {unit} -n 15 --no-pager -f"),
    );
    refused(
        &home.run(&["relay", "log", "--error"]),
        1,
        "leave out --error",
    );
    // --quiet leaves out the lines, not the call.
    let quiet = home.run(&["relay", "stop", "--quiet"]);
    assert!(
        quiet.status.success() && quiet.stdout.is_empty(),
        "{quiet:?}"
    );
    assert_eq!(
        home.calls().last().unwrap(),
        &format!("systemctl --user stop {unit}")
    );
    // A failed systemctl is a failure of the command.
    fs::write(home.dir.join("fake-systemd/fail"), "").unwrap();
    refused(&home.run(&["start", "relay"]), 1, "failed");
    assert_eq!(home.status("relay"), "stopped");
    fs::remove_file(home.dir.join("fake-systemd/fail")).unwrap();
}

#[test]
fn a_node_its_unit_runs_is_stopped_and_restarted_only_through_systemctl() {
    let mut home = Home::new("systemd-running", "u2");
    let fake = home.fake_systemd();
    let (name, unit) = (home.name("relay"), home.unit("relay"));
    // The node runs as the unit's: its lock held, its start's record naming the unit.
    home.run_unsupervised("relay");
    home.record("relay", &unit, Some("user"));
    assert_eq!(home.status("relay"), "online (systemd)");
    let pid = home.pid("relay");
    let out = home.run(&["restart", "relay"]);
    said(&out, &format!("ran: systemctl --user restart {unit}"));
    said(&out, &format!("restarted {name} (pid 4242)"));
    assert_eq!(home.pid("relay"), pid, "the supervisor touched the node");
    refused(&home.run(&["relay", "start"]), 1, "already running");
    // The stop is the manager's (the fake ends the node as systemd would), never a signal of
    // the supervisor's stop.
    fs::write(fake.join("stop.pid"), pid.to_string()).unwrap();
    let out = home.run(&["stop", "relay"]);
    said(&out, &format!("ran: systemctl --user stop {unit}"));
    said(&out, &format!("stopped {name}"));
    assert_eq!(home.status("relay"), "stopped");
    assert!(home.state("relay").is_none());
    assert_eq!(
        home.calls(),
        [
            format!("systemctl --user restart {unit}"),
            format!("systemctl --user show --property=MainPID --value {unit}"),
            format!("systemctl --user stop {unit}"),
        ]
    );
}

#[test]
fn a_service_forger_refuses_both_manual_start_paths() {
    let mut home = Home::new("service-forger-conflict", "guard");
    home.run_unsupervised("forger");
    let unit = home.unit("forger");
    home.record("forger", &unit, Some("user"));
    assert_eq!(home.status("forger"), "online (systemd)");
    let pid = home.pid("forger");

    let supervised = home
        .base()
        .args([
            "supervise",
            "--role",
            "forger",
            "--token",
            "guard",
            "--network",
            "devnet",
            "--daemon",
            "--",
            BIN,
            "forger",
            "run",
        ])
        .output()
        .unwrap();
    for out in [home.run(&["forger", "start", "--supervisor"]), supervised] {
        refused(
            &out,
            1,
            &format!("run by the service {unit} is already running"),
        );
        refused(
            &out,
            1,
            "heartwood forger stop --network devnet --token guard",
        );
    }
    assert_eq!(home.pid("forger"), pid);
    assert!(home.state("forger").is_none());
}

#[test]
fn a_relay_restart_and_stop_report_that_a_hand_started_forger_stays_running() {
    let mut home = Home::new("relay-forger-note", "manual");
    let fake = home.fake_systemd();
    home.run_unsupervised("relay");
    home.record("relay", &home.unit("relay"), Some("user"));
    home.supervise("forger");
    let forger = home.pid("forger");
    let installed = home.run(&["service", "install", "--role", "forger"]);
    let warning = self::text(&installed.stderr);
    assert!(installed.status.success(), "{warning}");
    assert!(
        warning.contains("manual-devnet-forger was started by hand")
            && warning.contains("heartwood forger stop --network devnet --token manual"),
        "{warning}"
    );
    let note = "Note: manual-devnet-forger was started by hand and was not restarted by this relay command. Stop it with `heartwood forger stop --network devnet --token manual` to reload its keys.";

    said(&home.run(&["relay", "restart"]), note);
    assert_eq!(home.pid("forger"), forger);
    fs::write(fake.join("stop.pid"), home.pid("relay").to_string()).unwrap();
    said(&home.run(&["relay", "stop"]), note);
    assert_eq!(home.pid("forger"), forger);
}

#[test]
fn a_stopped_unit_node_with_a_stale_record_is_found_from_its_unit_file() {
    let mut home = Home::new("systemd-stale", "u3");
    home.fake_systemd();
    home.install_unit("relay");
    let unit = home.unit("relay");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(home.run_dir())
        .unwrap();
    home.record("relay", "another.service", Some("system"));
    let out = home.run(&["stop", "relay"]);
    said(&out, &format!("ran: systemctl --user stop {unit}"));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("ignoring the stale record"), "{stderr}");
    assert!(stderr.contains("another.service"), "{stderr}");
}

#[test]
fn without_a_login_session_a_user_unit_is_refused_and_never_started_by_the_supervisor() {
    let mut home = Home::new("systemd-session", "u4");
    let fake = home.fake_systemd();
    home.install_unit("relay");
    let unit = home.unit("relay");
    let session = "systemctl --user needs a login session: set XDG_RUNTIME_DIR=/run/user/$(id -u); for start at boot run loginctl enable-linger $USER";
    // A runtime directory that does not exist is no session, though the bus address is set.
    let gone = fake.join("no-such-runtime");
    let mut command = home.command(&["stop", "relay"]);
    let out = command.env("XDG_RUNTIME_DIR", gone).output().unwrap();
    refused(&out, 1, session);
    for missing in ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"] {
        for line in [&["start", "relay"][..], &["stop", "relay"]] {
            let out = home.command(line).env_remove(missing).output().unwrap();
            refused(&out, 1, session);
        }
    }
    assert!(home.calls().is_empty(), "{:?}", home.calls());
    assert!(home.state("relay").is_none(), "the supervisor started it");
    // The bus in the runtime directory is where systemctl finds it without the address.
    fs::write(fake.join("runtime/bus"), "").unwrap();
    let mut command = home.command(&["start", "relay"]);
    let out = command
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .unwrap();
    said(&out, &format!("ran: systemctl --user start {unit}"));
}

#[test]
fn the_supervisor_flag_starts_a_disabled_unit_node_under_the_supervisor_and_is_refused_while_enabled()
 {
    let mut home = Home::new("systemd-supervisor", "u5");
    home.fake_systemd();
    home.install_unit("relay");
    let (name, unit) = (home.name("relay"), home.unit("relay"));
    let out = home.run(&["relay", "start", "--supervisor"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).trim_end().ends_with(", supervisor)"),
        "{out:?}"
    );
    home.online("relay");
    // The supervisor that runs it stops it, whatever unit is installed.
    said(&home.run(&["stop", "relay"]), &format!("stopped {name}"));
    assert!(home.calls().is_empty(), "{:?}", home.calls());
    // An enabled unit would start a second node at the next boot.
    let wants = home.dir.join("config/systemd/user/default.target.wants");
    fs::create_dir_all(&wants).unwrap();
    let target = home.dir.join("config/systemd/user").join(&unit);
    std::os::unix::fs::symlink(target, wants.join(&unit)).unwrap();
    refused(
        &home.run(&["relay", "start", "--supervisor"]),
        1,
        "is enabled",
    );
    assert_eq!(home.status("relay"), "stopped");
}

#[test]
fn a_system_unit_is_never_called_without_root_and_its_command_is_named() {
    if nix_root() {
        eprintln!("run as root: the refusal of a system unit is not reached");
        return;
    }
    let mut home = Home::new("systemd-system", "u6");
    home.fake_systemd();
    let unit = home.unit("relay");
    home.run_unsupervised("relay");
    home.record("relay", &unit, Some("system"));
    for verb in ["stop", "restart"] {
        let out = home.run(&[verb, "relay"]);
        refused(&out, 1, &format!("run `sudo systemctl {verb} {unit}`"));
        refused(&out, 1, "heartwood never calls sudo");
    }
    assert!(home.calls().is_empty(), "{:?}", home.calls());
    assert_eq!(home.status("relay"), "online (systemd)");
    // The system journal is read when this account may read it, else its command is named.
    let out = home.run(&["log", "relay", "--no-follow"]);
    if out.status.success() {
        said(&out, &format!("ran: journalctl -u {unit} -n 15 --no-pager"));
    } else {
        refused(&out, 1, &format!("sudo journalctl -u {unit}"));
    }
}

/// Whether the tests run as root.
fn nix_root() -> bool {
    let out = Command::new("id").arg("-u").output().unwrap();
    text(&out.stdout).trim() == "0"
}

#[test]
fn the_all_group_goes_through_the_units_and_never_starts_a_forger_unit_unasked() {
    let mut home = Home::new("systemd-all", "u7");
    home.fake_systemd();
    home.install_unit("relay");
    home.install_unit("forger");
    let (relay, forger) = (home.unit("relay"), home.unit("forger"));
    let out = home.run(&["start", "all", "--no-wait"]);
    said(&out, &format!("ran: systemctl --user start {relay}"));
    said(
        &out,
        &format!("started {} (pid 4242, systemd)", home.name("relay")),
    );
    let starts = |home: &Home, unit: &str| {
        let call = format!("systemctl --user start {unit}");
        home.calls().iter().filter(|c| **c == call).count()
    };
    assert_eq!(starts(&home, &forger), 0, "{:?}", home.calls());
    // With --forger, the forger waits for its relay's sync, which the fake never gives.
    let out = home.run(&["start", "all", "--forger", "--sync-timeout", "1s"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        text(&out.stderr).contains("no forger was started"),
        "{out:?}"
    );
    assert_eq!(starts(&home, &forger), 0, "{:?}", home.calls());
    // Stop all stops the forger's unit first, then the relay's.
    let out = home.run(&["stop", "all"]);
    let stdout = text(&out.stdout);
    let at = |line: &str| {
        stdout
            .find(line)
            .unwrap_or_else(|| panic!("{line}: {stdout}"))
    };
    assert!(
        at(&format!("ran: systemctl --user stop {forger}"))
            < at(&format!("ran: systemctl --user stop {relay}"))
    );
    // Nothing runs, so restart all has nothing to do and calls nothing.
    let before = home.calls().len();
    said(
        &home.run(&["restart", "all"]),
        "nothing to restart: no known role runs",
    );
    assert_eq!(home.calls().len(), before);
}

#[test]
fn a_unit_that_is_not_active_after_its_start_is_not_a_started_node() {
    let mut home = Home::new("systemd-settle", "u8");
    let fake = home.fake_systemd();
    home.install_unit("relay");
    let unit = home.unit("relay");
    // The unit dies at once and the manager is restarting it: `systemctl start` itself succeeded.
    fs::write(fake.join("inactive"), "").unwrap();
    let out = home.run(&["start", "relay"]);
    refused(&out, 1, "is activating after the start, not active");
    refused(&out, 1, &format!("journalctl --user -u {unit} -n 50"));
    assert!(!text(&out.stdout).contains("started"), "{out:?}");
    // The same through `start all`, which counts nothing as started.
    let out = home.run(&["start", "all", "--no-wait"]);
    refused(&out, 1, "not active");
    assert!(!text(&out.stdout).contains("started"), "{out:?}");
    fs::remove_file(fake.join("inactive")).unwrap();
    said(
        &home.run(&["start", "relay"]),
        &format!("started {} (pid 4242, systemd)", home.name("relay")),
    );
}

#[test]
fn a_unit_that_dies_on_restart_is_not_reported_as_restarted() {
    let mut home = Home::new("systemd-restart-settle", "u12");
    let fake = home.fake_systemd();
    let (name, unit) = (home.name("relay"), home.unit("relay"));
    home.run_unsupervised("relay");
    home.record("relay", &unit, Some("user"));
    fs::write(fake.join("stop.pid"), home.pid("relay").to_string()).unwrap();

    fs::write(fake.join("inactive"), "").unwrap();
    let out = home.run(&["restart", "relay"]);
    refused(&out, 1, "is activating after the start, not active");
    refused(&out, 1, &format!("journalctl --user -u {unit} -n 50"));
    assert!(!text(&out.stdout).contains("restarted"), "{out:?}");
    assert_eq!(home.calls(), [format!("systemctl --user restart {unit}")]);

    fs::remove_file(fake.join("inactive")).unwrap();
    said(
        &home.run(&["restart", "relay"]),
        &format!("restarted {name} (pid 4242)"),
    );
}

#[test]
fn a_forger_unit_says_that_it_starts_the_relay_unit_too() {
    let mut home = Home::new("systemd-wants", "u9");
    home.fake_systemd();
    home.install_unit("relay");
    home.install_unit("forger");
    let (relay, forger) = (home.unit("relay"), home.unit("forger"));
    let out = home.run(&["start", "forger"]);
    let wants = format!("{forger} wants {relay}: systemd starts that unit too, if it does not run");
    said(&out, &wants);
    // The relay's own unit wants no service.
    let out = home.run(&["start", "relay"]);
    assert!(!text(&out.stdout).contains("wants"), "{out:?}");
}

#[test]
fn start_all_with_no_known_role_says_so_and_a_running_forger_is_refused_before_its_keys() {
    let mut home = Home::new("start-nothing", "u10");
    let out = home.run(&["start", "all"]);
    let none = "nothing to start: no role is known here; start it the first time with `heartwood relay start`";
    said(&out, none);
    let out = home.run(&["start", "all", "--forger"]);
    said(&out, none);
    // A forger that runs is `already running`, not a complaint about its missing key file.
    home.supervise("forger");
    let out = home.run(&["forger", "start", "--supervisor"]);
    refused(&out, 1, "already running");
    let out = home.run(&["start", "forger"]);
    refused(&out, 1, "already running");
}

#[test]
fn the_same_token_given_twice_is_one_token() {
    let home = Home::new("same-token", "m20");
    ok(&home.run(&["relay", "start", "-q"]));
    home.online("relay");
    // `run` adds `--token m20` itself: this is the token twice.
    let out = home.run(&["status", "all", "--json", "--token", "m20"]);
    let rows: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 1, "{rows}");
    let out = home.run(&["restart", "all", "--token", "m20"]);
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{stdout}{}", text(&out.stderr));
    assert_eq!(stdout.matches("stopped ").count(), 1, "{stdout}");
    assert_eq!(stdout.matches("started ").count(), 1, "{stdout}");
    assert!(!stdout.contains("not started"), "{stdout}");
    home.online("relay");
    let out = home.run(&["stop", "all", "--token", "m20"]);
    assert_eq!(text(&out.stdout).matches("stopped ").count(), 1, "{out:?}");
}

/// `out` succeeded.
fn ok(out: &Output) {
    assert!(
        out.status.success(),
        "{}{}",
        text(&out.stdout),
        text(&out.stderr)
    );
}

#[test]
fn a_forger_known_only_by_an_old_record_is_started_by_start_all_with_the_plain_command() {
    let home = Home::new("old-record", "m21");
    home.forger_keys();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(home.run_dir())
        .unwrap();
    // What a switch from a unit to the supervisor leaves: a record, no state, no unit file.
    home.record("forger", "gone.service", Some("user"));
    let forger = home.name("forger");
    let out = home.run(&["start", "all", "--forger", "--sync-timeout", "2s"]);
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{stdout}{}", text(&out.stderr));
    assert!(stdout.contains(&format!("started {forger} (")), "{stdout}");
    home.online("forger");
    let argv = home.state("forger").unwrap()["argv"].to_string();
    assert!(
        argv.contains("\"forger\",\"run\",\"--token\",\"m21\",\"--network\",\"devnet\""),
        "{argv}"
    );
}

#[test]
fn a_node_that_dies_at_its_start_is_not_a_started_node_and_the_error_log_says_why() {
    let mut home = Home::new("dies", "m22");
    home.env = vec![("HEARTWOOD_TEST_STUB_NODE", "die".into())];
    let out = home.run(&["relay", "start"]);
    refused(&out, 1, "it exited at its start");
    refused(&out, 1, "the stub node has no profile to run");
    refused(&out, 1, "heartwood relay log --error");
    assert!(!text(&out.stdout).contains("started"), "{out:?}");
    assert_eq!(home.status("relay"), "errored");
    // A restart of a node that dies at its start says the same.
    home.env = vec![];
    ok(&home.run(&["relay", "start", "-q"]));
    home.online("relay");
}

/// The supervisor holds each exit of the dying node 1.2 s (`HEARTWOOD_TEST_EXIT_HOLD_MS`), so its
/// fifth quick exit falls after its first five seconds and it never gives up within the wait of
/// `start`, however fast the machine: a start that watched a fixed time called the node started.
/// The supervisor keeps restarting it, and that is a failed start too, for `start` and `restart`.
#[test]
fn a_node_that_keeps_restarting_at_its_start_is_not_a_started_node() {
    let mut home = Home::new("keeps-restarting", "m25");
    let dying = |home: &mut Home| {
        home.env = vec![
            ("HEARTWOOD_TEST_STUB_NODE", "die".into()),
            ("HEARTWOOD_TEST_EXIT_HOLD_MS", "1200".into()),
        ];
    };
    dying(&mut home);
    let out = home.run(&["relay", "start"]);
    refused(
        &out,
        1,
        "it exited at its start (exit status: 1; it keeps restarting)",
    );
    refused(&out, 1, "the stub node has no profile to run");
    assert!(!text(&out.stdout).contains("started"), "{out:?}");
    ok(&home.run(&["relay", "stop", "-q"]));
    home.env = vec![];
    ok(&home.run(&["relay", "start", "-q"]));
    dying(&mut home);
    let out = home.run(&["relay", "restart"]);
    refused(&out, 1, "it keeps restarting");
    assert!(!text(&out.stdout).contains("restarted"), "{out:?}");
}

/// A node that exits at once while its supervisor holds that exit for a minute: the supervisor's
/// record still names it, but it is not up, and nothing is given up within the wait of `start`.
/// The start is not confirmed: exit status 3, neither started nor failed.
#[test]
fn a_start_the_supervisor_does_not_confirm_in_time_is_not_confirmed_yet() {
    let mut home = Home::new("unconfirmed", "m26");
    home.env = vec![
        ("HEARTWOOD_TEST_STUB_NODE", "die".into()),
        ("HEARTWOOD_TEST_EXIT_HOLD_MS", "60000".into()),
    ];
    let out = home.run(&["relay", "start"]);
    refused(&out, 3, "not confirmed yet");
    refused(&out, 3, "heartwood relay status");
    assert!(!text(&out.stdout).contains("started"), "{out:?}");
    ok(&home.run(&["relay", "stop", "-q"]));
}

#[test]
fn a_forger_unit_that_would_start_a_stopped_relay_is_refused_by_restart_all_before_any_change() {
    let mut home = Home::new("systemd-wants-stopped", "u11");
    home.fake_systemd();
    home.install_unit("relay");
    home.install_unit("forger");
    let forger = home.unit("forger");
    // The forger runs as its unit's; the relay is stopped.
    home.run_unsupervised("forger");
    home.record("forger", &forger, Some("user"));
    let out = home.run(&["restart", "all"]);
    refused(&out, 1, &format!("its unit wants {}", home.name("relay")));
    refused(&out, 1, "nothing was stopped or started");
    // The one call is the read of the forger unit's drop-ins (for its `Wants=`): nothing changed.
    let drop_ins = format!("systemctl --user show --property=DropInPaths --value {forger}");
    assert_eq!(home.calls(), [drop_ins]);
}

impl Home {
    /// The test network's crypto files as this home's development network's, its genesis block
    /// and exceptions stand-ins, so that a forger's signing record has a chain to be read on.
    fn crypto(&self) {
        let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("../kernel/networks/testnet");
        let crypto = self
            .dir
            .join("config")
            .join(self.token)
            .join("devnet/crypto");
        fs::create_dir_all(&crypto).unwrap();
        let network = fs::read_to_string(shipped.join("network.json")).unwrap();
        let network = network.replace("\"testnet\"", "\"devnet\"");
        fs::write(crypto.join("network.json"), network).unwrap();
        fs::copy(
            shipped.join("milestones.json"),
            crypto.join("milestones.json"),
        )
        .unwrap();
        for file in ["genesisBlock.json", "exceptions.json"] {
            fs::write(crypto.join(file), "{}").unwrap();
        }
    }

    /// Give the forger's signing record a file that any user may read, in the directory of each
    /// layout, so that a forger refuses to open it; with `wide` false the files go and the empty
    /// directories stay: a record a forger opens.
    fn wide_record(&self, wide: bool) {
        let forger = self.dir.join("data").join(self.token).join("devnet/forger");
        for layout in ["signing-record-by-validator", "signing-record-by-key"] {
            let dir = forger.join(layout);
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)
                .unwrap();
            let file = dir.join(format!("{}.json", "00".repeat(32)));
            let _ = fs::remove_file(&file);
            if wide {
                fs::write(&file, "{}").unwrap();
                fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
            }
        }
    }

    /// This home's `app.json`, as `config publish` writes it, with the forger in the core
    /// profile when `forger`.
    fn profile(&self, forger: bool) {
        let template = Path::new(env!("CARGO_MANIFEST_DIR")).join("../cli/src/templates/app.json");
        let mut app: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(template).unwrap()).unwrap();
        let plugins = app["core"]["plugins"].as_array_mut().unwrap();
        plugins.retain(|plugin| forger || plugin["package"] != "heartwood-forger");
        let config = self.dir.join("config").join(self.token).join("devnet");
        fs::write(config.join("app.json"), app.to_string()).unwrap();
    }

    /// The calls of the fake systemd that change a unit: all but the reads of its properties.
    fn changes(&self) -> Vec<String> {
        let calls = self.calls().into_iter();
        calls.filter(|call| !call.contains(" show ")).collect()
    }
}

#[test]
fn a_unit_forger_or_core_whose_signing_record_does_not_read_is_refused_before_systemctl_acts() {
    let mut home = Home::new("systemd-record", "u13");
    let fake = home.fake_systemd();
    home.crypto();
    for role in ["relay", "forger", "core"] {
        home.install_unit(role);
    }
    let (relay, forger) = (home.unit("relay"), home.unit("forger"));
    // A relay and a forger run as their units'.
    home.run_unsupervised("relay");
    home.record("relay", &relay, Some("user"));
    home.run_unsupervised("forger");
    home.record("forger", &forger, Some("user"));
    home.wide_record(true);
    let wide = "its mode is 644";
    refused(&home.run(&["forger", "restart"]), 1, wide);
    let all = home.run(&["restart", "all"]);
    refused(&all, 1, wide);
    refused(&all, 1, "nothing was stopped or started");
    assert_eq!(home.changes(), Vec::<String>::new());
    // A record that reads restarts as before.
    home.wide_record(false);
    let out = home.run(&["forger", "restart"]);
    said(&out, &format!("ran: systemctl --user restart {forger}"));
    // A stopped forger unit is not started by `start all --forger`.
    fs::write(fake.join("stop.pid"), home.pid("forger").to_string()).unwrap();
    ok(&home.run(&["forger", "stop", "-q"]));
    home.wide_record(true);
    let start = home.run(&["start", "all", "--forger", "--sync-timeout", "1s"]);
    refused(&start, 1, wide);
    refused(&start, 1, "nothing was stopped or started");
    let changed = [
        format!("systemctl --user restart {forger}"),
        format!("systemctl --user stop {forger}"),
    ];
    assert_eq!(home.changes(), changed);
    // Nor by `forger start`, which goes through its unit: the record is read before systemctl acts.
    let start = home.run(&["forger", "start"]);
    refused(&start, 1, wide);
    assert!(
        !text(&start.stdout).contains("started"),
        "{}",
        text(&start.stdout)
    );
    assert_eq!(home.changes(), changed);
    // The core role's forger reads the same record.
    fs::write(fake.join("stop.pid"), home.pid("relay").to_string()).unwrap();
    ok(&home.run(&["relay", "stop", "-q"]));
    home.run_unsupervised("core");
    home.record("core", &home.unit("core"), Some("user"));
    let before = home.changes();
    refused(&home.run(&["core", "restart"]), 1, wide);
    refused(&home.run(&["restart", "all"]), 1, wide);
    assert_eq!(home.changes(), before);
    home.wide_record(false);
    let out = home.run(&["core", "restart"]);
    said(
        &out,
        &format!("ran: systemctl --user restart {}", home.unit("core")),
    );
    // A stopped core unit is not started by `core start` either; with a record that reads, it is.
    fs::write(fake.join("stop.pid"), home.pid("core").to_string()).unwrap();
    ok(&home.run(&["core", "stop", "-q"]));
    home.wide_record(true);
    let before = home.changes();
    refused(&home.run(&["core", "start"]), 1, wide);
    assert_eq!(home.changes(), before);
    home.wide_record(false);
    let out = home.run(&["core", "start"]);
    said(
        &out,
        &format!("ran: systemctl --user start {}", home.unit("core")),
    );
}

/// A core whose profile of `app.json` lists no forger runs none (`core run` reads none of its
/// files): its start and its restart ask neither for the forger's key file nor for its signing
/// record. With the forger listed, they are asked for again.
#[test]
fn a_core_whose_profile_lists_no_forger_starts_without_the_forgers_files() {
    let home = Home::new("core-without-forger", "m23");
    home.crypto();
    home.wide_record(true);
    home.profile(false);
    let out = home.run(&["core", "start", "-q"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    home.online("core");
    let before = home.pid("core");
    let out = home.run(&["core", "restart"]);
    let restarted = format!("restarted {} (pid ", home.name("core"));
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).starts_with(&restarted),
        "{}",
        text(&out.stdout)
    );
    home.online("core");
    assert_ne!(home.pid("core"), before, "the core was started again");
    home.profile(true);
    refused(&home.run(&["core", "restart"]), 1, "validators.json");
    home.online("core");
    home.forger_keys();
    refused(&home.run(&["core", "restart"]), 1, "its mode is 644");
}

/// With `/proc` mounted `hidepid=2` a node that holds keys (the stub node) is hidden from its own
/// user ([`hidepid_support`]): a start, a restart and `restart all` are confirmed there as on any
/// other host, from the node's supervisor and the process itself, not from its `/proc` files. A
/// host that allows no such mount without root says that it skipped the run, and why.
#[test]
fn a_start_is_confirmed_where_proc_is_mounted_hidepid() {
    let home = Home::new("hidepid", "m27");
    let relay = home.name("relay");
    let commands = [
        home.command(&["relay", "start"]),
        hidepid_support::hidden(&home.run_dir().join("relay.pid")),
        home.command(&["relay", "restart"]),
        home.command(&["restart", "all"]),
        home.command(&["relay", "status", "--json"]),
        home.command(&["stop", "all"]),
    ];
    let steps = match hidepid_support::run(&home.dir, &commands) {
        Ok(steps) => steps,
        Err(why) => {
            eprintln!("skipped, /proc mounted hidepid=2: {why}");
            return;
        }
    };
    let said = |n: usize, part: &str| {
        let step = &steps[n];
        assert!(
            step.code == Some(0) && step.stdout.contains(part),
            "step {n}: wanted exit 0 and {part:?}; exit {:?}\nstdout: {}\nstderr: {}",
            step.code,
            step.stdout,
            step.stderr
        );
    };
    said(0, &format!("started {relay} (pid "));
    assert_eq!(steps[1].code, Some(0), "the stub node is not hidden");
    said(2, &format!("restarted {relay} (pid "));
    said(3, &format!("started {relay} (pid "));
    let rows: serde_json::Value = serde_json::from_str(&steps[4].stdout).unwrap();
    assert_eq!(rows[0]["status"], "online", "{}", steps[4].stderr);
    said(5, &format!("stopped {relay}"));
}

/// A supervisor's record whose start lies in the future, as after the clock was set back within
/// the node's first second (a time service soon after a boot): the start is confirmed all the
/// same, counted on the command's own monotonic clock from the moment it first saw the node.
#[test]
fn a_start_is_confirmed_when_the_supervisors_record_starts_in_the_future() {
    let home = Home::new("future-start", "m28");
    let mut start = home.command(&["relay", "start"]);
    start.stdout(Stdio::piped()).stderr(Stdio::piped());
    let child = start.spawn().unwrap();
    // As soon as the supervisor records its node online, that start is moved a minute ahead.
    let path = home.run_dir().join("relay.state.json");
    let mut moved = false;
    for _ in 0..2000 {
        let read = fs::read_to_string(&path).ok();
        let state = read.and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok());
        if let Some(mut state) = state
            && state["status"] == "online"
        {
            let at = state["startedAt"].as_i64().unwrap();
            state["startedAt"] = (at + 60_000).into();
            let temp = home.run_dir().join("relay.state.json.moved");
            fs::write(&temp, state.to_string()).unwrap();
            fs::rename(&temp, &path).unwrap();
            moved = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(moved, "the supervisor never recorded its node online");
    let out = child.wait_with_output().unwrap();
    said(
        &out,
        &format!(
            "started {} (pid {}, supervisor)",
            home.name("relay"),
            home.pid("relay")
        ),
    );
}

/// A relay whose start `restart all` gives up on while its supervisor still starts it again and
/// again is not stopped: it is named as still being started by its supervisor, with the command
/// that ends it, and only the forger after it is named as left stopped.
#[test]
fn restart_all_names_a_relay_its_supervisor_still_starts_apart_from_the_roles_left_stopped() {
    let mut home = Home::new("still-starting", "m29");
    home.forger_keys();
    ok(&home.run(&["relay", "start", "-q"]));
    ok(&home.run(&["forger", "start", "-q"]));
    let (relay, forger) = (home.name("relay"), home.name("forger"));
    home.env = vec![
        ("HEARTWOOD_TEST_STUB_NODE", "die".into()),
        ("HEARTWOOD_TEST_EXIT_HOLD_MS", "1200".into()),
    ];
    let out = home.run(&["restart", "all"]);
    refused(&out, 1, "it keeps restarting");
    refused(
        &out,
        1,
        &format!(
            "still being started by its supervisor: {relay} (`heartwood relay stop --token m29 --network devnet` ends it)"
        ),
    );
    let stderr = text(&out.stderr);
    let left = stderr
        .lines()
        .find(|line| line.starts_with("left stopped:"));
    assert_eq!(left, Some(&*format!("left stopped: {forger}")), "{stderr}");
    assert_eq!(home.status("forger"), "stopped");
    home.env = vec![];
    ok(&home.run(&["relay", "stop", "-q"]));
}

/// A relay under its unit whose start `restart all` gives up on while the manager starts it again
/// (the unit is `activating`) is not stopped: it is named as still being started by systemd, with
/// the command that ends it, and only the forger after it is named as left stopped. A relay whose
/// unit the manager has given up on (`failed`) is left stopped, and named so.
#[test]
fn restart_all_names_a_relay_its_unit_still_starts_apart_from_the_roles_left_stopped() {
    let mut home = Home::new("unit-still-starting", "u14");
    let fake = home.fake_systemd();
    home.crypto();
    home.wide_record(false);
    let (relay, forger) = (home.name("relay"), home.name("forger"));
    let run_as_units = |home: &mut Home| {
        for role in ["relay", "forger"] {
            home.install_unit(role);
            // The record an earlier run left would name the node a unit's before it runs.
            let _ = fs::remove_file(home.run_dir().join(format!("{role}.manager.json")));
            home.run_unsupervised(role);
            home.record(role, &home.unit(role), Some("user"));
            let pid = home.pid(role).to_string();
            fs::write(fake.join(format!("{}.pid", home.unit(role))), pid).unwrap();
        }
    };
    run_as_units(&mut home);
    fs::write(fake.join("inactive"), "").unwrap();
    let out = home.run(&["restart", "all"]);
    refused(&out, 1, "is activating after the start, not active");
    let stop = "`heartwood relay stop --token u14 --network devnet` ends it";
    refused(
        &out,
        1,
        &format!("\nstill being started by systemd: {relay} ({stop})"),
    );
    let stderr = text(&out.stderr);
    let left = stderr
        .lines()
        .find(|line| line.starts_with("left stopped:"));
    assert_eq!(left, Some(&*format!("left stopped: {forger}")), "{stderr}");
    // The manager has given up on the relay's unit: it is left stopped with its forger.
    fs::remove_file(fake.join("inactive")).unwrap();
    run_as_units(&mut home);
    fs::write(fake.join(format!("{}.failed", home.unit("relay"))), "").unwrap();
    let out = home.run(&["restart", "all"]);
    refused(&out, 1, "is failed after the start, not active");
    let stderr = text(&out.stderr);
    assert!(!stderr.contains("still being started"), "{stderr}");
    let left = stderr
        .lines()
        .find(|line| line.starts_with("left stopped:"));
    let both = [
        format!("left stopped: {forger}, {relay}"),
        format!("left stopped: {relay}, {forger}"),
    ];
    assert!(
        left.is_some_and(|left| both.iter().any(|b| b == left)),
        "{stderr}"
    );
}

/// A relay under its unit whose node ends after its first second, which the manager starts again
/// and again (as when another program holds its P2P port): the wait for its sync ends once the
/// manager has started it again three times since this command started it, not at
/// `--sync-timeout`, and names the unit and its journal; a unit the manager has given up on
/// (`failed`) ends it at the first look. A unit that stays up is waited for until `--sync-timeout`.
#[test]
fn the_sync_wait_ends_for_a_relay_its_unit_keeps_starting_again_but_not_for_one_that_stays_up() {
    let mut home = Home::new("unit-keeps-failing", "u15");
    let fake = home.fake_systemd();
    home.crypto();
    home.wide_record(false);
    home.install_unit("relay");
    home.install_unit("forger");
    let relay = home.unit("relay");
    let journal = format!("journalctl --user -u {relay} -n 50");
    let start = ["start", "all", "--forger", "--sync-timeout", "60s"];
    fs::write(fake.join(format!("{relay}.restarts")), "0").unwrap();
    let began = heartwood_kernel::SystemClock.now_ms();
    let out = home.run(&start);
    refused(
        &out,
        1,
        &format!(
            "its unit {relay} has started its node again 3 times since this command started it"
        ),
    );
    refused(&out, 1, &journal);
    refused(&out, 1, "no forger was started");
    let took = heartwood_kernel::SystemClock.now_ms() - began;
    assert!(took < 30_000, "{took} ms");
    fs::remove_file(fake.join(format!("{relay}.restarts"))).unwrap();
    fs::write(fake.join(format!("{relay}.gave-up")), "").unwrap();
    let began = heartwood_kernel::SystemClock.now_ms();
    let out = home.run(&start);
    refused(
        &out,
        1,
        &format!("its unit {relay} is failed (start-limit-hit): see `{journal}`"),
    );
    let took = heartwood_kernel::SystemClock.now_ms() - began;
    assert!(took < 30_000, "{took} ms");
    fs::remove_file(fake.join(format!("{relay}.gave-up"))).unwrap();
    let out = home.run(&["start", "all", "--forger", "--sync-timeout", "2s"]);
    refused(
        &out,
        1,
        &format!("{} not synced after 2s", home.name("relay")),
    );
}

/// `command` run through a Perl program that first sets SIGCHLD to be ignored, as a job runner
/// that never waits for its children does (an ignored signal stays ignored across `exec`); `None`
/// where there is no Perl.
fn ignoring_sigchld(command: &Command) -> Option<Command> {
    let perl = Command::new("perl").args(["-e", "1"]).output();
    if !perl.is_ok_and(|out| out.status.success()) {
        return None;
    }
    let mut ignoring = Command::new("perl");
    ignoring
        .args([
            "-e",
            "$SIG{CHLD} = 'IGNORE'; exec { $ARGV[0] } @ARGV or die $!",
        ])
        .arg(command.get_program())
        .args(command.get_args())
        .stdin(Stdio::null());
    if let Some(dir) = command.get_current_dir() {
        ignoring.current_dir(dir);
    }
    for (name, value) in command.get_envs() {
        match value {
            Some(value) => ignoring.env(name, value),
            None => ignoring.env_remove(name),
        };
    }
    Some(ignoring)
}

/// A role started by a program that ignores SIGCHLD: its supervisor and its node start with the
/// signal at its default all the same, so a node killed as a crash kills it is started again.
/// Before, the supervisor inherited the ignored signal, the kernel removed the ended node by
/// itself, and the supervisor gave up with ECHILD.
#[test]
fn a_role_started_by_a_program_that_ignores_sigchld_is_started_again_after_a_crash() {
    let home = Home::new("sigchld", "m30");
    let Some(mut start) = ignoring_sigchld(&home.command(&["relay", "start", "-q"])) else {
        eprintln!("skipped, SIGCHLD ignored by the caller: perl is not installed");
        return;
    };
    ok(&start.output().unwrap());
    home.online("relay");
    let pid = home.pid("relay");
    let killed = Command::new("kill").args(["-9", &pid.to_string()]).status();
    assert!(killed.unwrap().success());
    let mut again = None;
    for _ in 0..200 {
        let state = home.state("relay").unwrap();
        if state["status"] == "errored" {
            panic!("the supervisor gave up: {state}");
        }
        if state["status"] == "online" && state["pid"].as_u64().is_some_and(|p| p != pid) {
            again = Some(state);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let again = again.expect("the node was not started again");
    assert_eq!(again["restarts"], 1, "{again}");
}

/// `start --no-daemon` from a program that ignores SIGCHLD (a job runner that keeps the role in the
/// foreground): the supervisor starts with the signal at its default, so a node killed as a crash
/// kills it is started again, and a clean `stop` ends the command with exit status 0 and leaves the
/// role `stopped`. The command, which inherits the ignored signal, cannot learn its supervisor's end
/// from the kernel (ECHILD); the supervisor's record says how it ended. A role whose supervisor
/// gives up on it ends the command with exit status 1, the role `errored`.
#[test]
fn start_no_daemon_from_a_program_that_ignores_sigchld_restarts_after_a_crash_and_ends_well() {
    let home = Home::new("no-daemon-sigchld", "m32");
    let foreground = home.command(&["relay", "start", "--no-daemon"]);
    let Some(mut start) = ignoring_sigchld(&foreground) else {
        eprintln!("skipped, SIGCHLD ignored by the caller: perl is not installed");
        return;
    };
    let mut child = start
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    home.online("relay");
    let pid = home.pid("relay");
    let killed = Command::new("kill").args(["-9", &pid.to_string()]).status();
    assert!(killed.unwrap().success());
    let mut again = None;
    for _ in 0..200 {
        let state = home.state("relay").unwrap();
        assert_ne!(
            state["status"], "errored",
            "the supervisor gave up: {state}"
        );
        if state["status"] == "online" && state["pid"].as_u64().is_some_and(|p| p != pid) {
            again = Some(state);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let again = again.expect("the node was not started again");
    assert_eq!(again["restarts"], 1, "{again}");
    ok(&home.run(&["relay", "stop", "-q"]));
    let mut exit = None;
    for _ in 0..800 {
        exit = child.try_wait().unwrap();
        if exit.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let exit = exit.expect("the command did not end after the stop");
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr).unwrap();
    assert!(exit.success(), "{exit}: {stderr}");
    assert_eq!(home.status("relay"), "stopped");
    // A node that ends at every start: the supervisor gives up, and the command fails.
    let mut dies = home.command(&["relay", "start", "--no-daemon"]);
    dies.env("HEARTWOOD_TEST_STUB_NODE", "die");
    let out = ignoring_sigchld(&dies).unwrap().output().unwrap();
    refused(&out, 1, "errored");
    assert_eq!(home.status("relay"), "errored");
}

/// `start --no-daemon` under another manager (supervisord, runit, a script, a container): a
/// SIGTERM or SIGINT sent to the command alone is passed on to its supervisor, which stops the
/// node, and the command returns, with exit status 0, only once both have ended. Before, the
/// signal ended the command at once and the role ran on without it, and the next start was
/// refused as already running.
#[test]
fn start_no_daemon_passes_a_signal_on_to_its_supervisor_and_waits_for_it() {
    let home = Home::new("no-daemon-signals", "m31");
    for signal in ["TERM", "INT"] {
        let mut foreground = home.command(&["relay", "start", "--no-daemon"]);
        let mut child = foreground.stdout(Stdio::null()).spawn().unwrap();
        home.online("relay");
        let pid = child.id().to_string();
        let sent = Command::new("kill")
            .args([&format!("-{signal}"), &pid])
            .status();
        assert!(sent.unwrap().success());
        let mut exit = None;
        for _ in 0..800 {
            exit = child.try_wait().unwrap();
            if exit.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let exit = exit.unwrap_or_else(|| panic!("SIG{signal}: the command did not end"));
        assert!(exit.success(), "SIG{signal}: {exit}");
        assert_eq!(home.status("relay"), "stopped", "SIG{signal}");
    }
}

impl Home {
    /// The commands of this home run in the systemd service `unit` of the user manager (their
    /// control group, `HEARTWOOD_TEST_CGROUP`), which the fake systemd says ends as `show` says.
    fn in_service(&mut self, unit: &str, show: &str) {
        let fake = self.dir.join("fake-systemd");
        let cgroup = self.dir.join("cgroup");
        let path = format!("/user.slice/user-1000.slice/user@1000.service/app.slice/{unit}");
        fs::write(&cgroup, format!("0::{path}\n")).unwrap();
        fs::write(fake.join("caller.show"), show).unwrap();
        self.env
            .retain(|(name, _)| *name != "HEARTWOOD_TEST_CGROUP");
        self.env.push(("HEARTWOOD_TEST_CGROUP", cgroup.into()));
    }
}

/// How a service that ends with the command it runs says so: `Type=oneshot` (`KillMode=mixed`
/// too), the command as its main process, or a timer that starts it.
const ENDS_WITH_THE_COMMAND: [&str; 3] = [
    "KillMode=mixed\nType=oneshot\nRemainAfterExit=no\nMainPID=0\nTriggeredBy=\n",
    "KillMode=control-group\nType=exec\nRemainAfterExit=no\nMainPID=self\nTriggeredBy=\n",
    "KillMode=control-group\nType=simple\nRemainAfterExit=no\nMainPID=1\nTriggeredBy=hw.timer\n",
];

/// A role started under the built-in supervisor from a systemd service that ends with the command
/// (a timer's oneshot service, or the command as the service's main process) would be stopped by
/// systemd a moment after the command said it started, with every process left in the service:
/// `restart all`, `start all`, `restart` and `start` are refused before anything is stopped, and
/// the refusal names the cure.
#[test]
fn a_supervisor_start_from_a_service_that_ends_with_the_command_is_refused_before_any_change() {
    let mut home = Home::new("timer-service", "m33");
    home.fake_systemd();
    ok(&home.run(&["relay", "start", "-q"]));
    let relay = home.pid("relay");
    let cure = "set KillMode=process in hw.service, or run the roles under units of their own";
    for show in ENDS_WITH_THE_COMMAND {
        home.in_service("hw.service", show);
        for verb in [&["restart", "all"][..], &["relay", "restart"]] {
            let out = home.run(verb);
            refused(&out, 1, cure);
            refused(&out, 1, "systemd service hw.service");
            assert_eq!(
                (home.status("relay"), home.pid("relay")),
                ("online".into(), relay)
            );
        }
    }
    home.env
        .retain(|(name, _)| *name != "HEARTWOOD_TEST_CGROUP");
    ok(&home.run(&["relay", "stop", "-q"]));
    for show in ENDS_WITH_THE_COMMAND {
        home.in_service("hw.service", show);
        for verb in [&["start", "all"][..], &["relay", "start"]] {
            refused(&home.run(verb), 1, cure);
            assert_eq!(home.status("relay"), "stopped");
        }
    }
}

/// The other side: a service that leaves its processes when it stops (`KillMode=process`) is let
/// through without a word; any other service (a web terminal's, or one that stays active after its
/// command, `RemainAfterExit=yes`), and one whose manager does not answer, is let through with one
/// warning that names the cure; a command outside any service (in a scope) asks nothing.
#[test]
fn a_supervisor_start_from_another_service_warns_once_and_one_that_keeps_its_processes_says_nothing()
 {
    let mut home = Home::new("other-service", "m34");
    let fake = home.fake_systemd();
    let kept =
        "KillMode=process\nType=oneshot\nRemainAfterExit=no\nMainPID=self\nTriggeredBy=hw.timer\n";
    home.in_service("hw.service", kept);
    for verb in [&["relay", "start"][..], &["restart", "all"]] {
        let out = home.run(verb);
        ok(&out);
        assert!(
            !text(&out.stderr).contains("warning"),
            "{}",
            text(&out.stderr)
        );
        home.online("relay");
    }
    let warning = "warning: this command runs in the systemd service hw.service";
    let shows = [
        "KillMode=control-group\nType=simple\nRemainAfterExit=no\nMainPID=1\nTriggeredBy=\n",
        "KillMode=control-group\nType=oneshot\nRemainAfterExit=yes\nMainPID=0\nTriggeredBy=hw.timer\n",
        "",
    ];
    for show in shows {
        home.in_service("hw.service", show);
        let before = home.pid("relay");
        let out = home.run(&["restart", "all"]);
        ok(&out);
        let stderr = text(&out.stderr);
        assert_eq!(stderr.matches(warning).count(), 1, "{show:?}: {stderr}");
        assert!(
            stderr.contains("set KillMode=process in hw.service"),
            "{stderr}"
        );
        home.online("relay");
        assert_ne!(home.pid("relay"), before);
    }
    let cgroup = home.dir.join("cgroup");
    let scope = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/tmux-spawn-1.scope\n";
    fs::write(&cgroup, scope).unwrap();
    let _ = fs::remove_file(fake.join("calls.log"));
    let out = home.run(&["restart", "all"]);
    ok(&out);
    assert!(
        !text(&out.stderr).contains("warning"),
        "{}",
        text(&out.stderr)
    );
    assert!(
        home.calls().iter().all(|c| !c.contains("KillMode")),
        "{:?}",
        home.calls()
    );
}
