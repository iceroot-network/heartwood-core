//! The role commands of a node a systemd unit runs: `start`, `stop`, `restart` and `log` call
//! `systemctl` and `journalctl` (found on `PATH`) for the unit, and print each command they run
//! (`ran: systemctl --user stop <unit>`) before its result. The built-in supervisor never starts,
//! stops or signals such a node.
//!
//! - **Which unit.** A node runs under its unit when its lock is held without a supervisor and its
//!   start recorded the unit ([`crate::supervisor::manager`]); a node that does not run is a unit's
//!   when the unit file `<token>-<network>-<role>.service` (or the one its last record names) is
//!   in the user manager's unit directory or the system's. The unit file is the source of truth:
//!   a record left by an earlier start that names another unit or scope is ignored, with a warning.
//!   A node that a unit written by hand runs, or one started with `systemctl` (no record, as the
//!   unit does not name its manager), is found by its process: its control group names a service
//!   unit, and that unit's main process, as `systemctl show` reports it, is the node's pid
//!   ([`detect_unit`]). A node that is only a child of a service's main process (a terminal's, or a
//!   shell script's) is not under that unit.
//! - **Scope.** A user unit is called with `systemctl --user`, which needs the login session's
//!   runtime directory and bus ([`session`]); without them the command is refused and never falls
//!   back to the supervisor. A system unit is called only by root: anyone else gets the command to
//!   run, as Heartwood never calls sudo. A system unit's journal is read when this account may read
//!   it (root, or a member of `systemd-journal`, `adm` or `wheel`).
//! - **Start.** `start` goes through the unit unless `--supervisor` is given, which is refused
//!   while the unit is enabled, so that one node never runs twice. Node flags on a `start` through
//!   a unit are refused: the unit's own command line runs.
//! - **Stop and restart.** `stop` runs `systemctl stop` (a stopped node too, so that the manager
//!   does not start it again) and sees the node's lock released; `restart` of a node that does not
//!   run is refused, as without a unit.

use std::ffi::OsString;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::errors::ProcessError;
use crate::process::{Stopped, read_pid};
use crate::seams::Instance;
use crate::service::{Manager, enabled_link, unit_file};
use crate::supervisor::manager::{ManagerRecord, Scope, ServiceManager, unit_name};
use crate::supervisor::signals::is_locked;

/// What a user unit's commands say when the login session's variables are missing.
pub const NO_SESSION: &str = "systemctl --user needs a login session: set XDG_RUNTIME_DIR=/run/user/$(id -u); for start at boot run loginctl enable-linger $USER";

/// How long a stop waits, after `systemctl stop` has returned, for the node's lock to be released.
const RELEASE_WAIT: Duration = Duration::from_secs(5);

/// How long a started unit is watched, in [`SETTLE_CHECKS`] looks, before it is called started.
const SETTLE: Duration = Duration::from_millis(1000);

/// The looks at the unit's state during [`SETTLE`].
const SETTLE_CHECKS: u32 = 4;

/// The groups whose members read the system journal.
const JOURNAL_GROUPS: [&str; 3] = ["systemd-journal", "adm", "wheel"];

/// The unit that runs, or would run, a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitNode {
    /// The unit's name.
    pub unit: String,
    /// Its scope.
    pub scope: Scope,
    /// Its file, when one was found.
    pub file: Option<PathBuf>,
    /// Its enable link, when it is enabled.
    pub enabled: Option<PathBuf>,
}

/// The manager whose unit directory a unit of `scope` is in.
fn manager(scope: Scope) -> Manager {
    match scope {
        Scope::User => Manager::SystemdUser,
        Scope::System => Manager::SystemdSystem,
    }
}

/// The unit of `instance`, when a unit runs it or would ([`UnitNode`]); `None` for a node under
/// the supervisor, one run in a terminal and one with no unit. A stale record is said through
/// `warn`.
pub fn unit_node(
    instance: &Instance,
    warn: &mut dyn FnMut(String),
) -> Result<Option<UnitNode>, ProcessError> {
    if is_locked(&instance.supervisor_lock_path())? {
        return Ok(None);
    }
    let record = ManagerRecord::read(&instance.manager_path()).unwrap_or(None);
    let running = is_locked(&instance.lock_path())?;
    let own = unit_name(instance);
    let found = |unit: &str| {
        let (file, manager) = unit_file(unit)?;
        let scope = match manager {
            Manager::SystemdUser => Scope::User,
            Manager::SystemdSystem => Scope::System,
        };
        Some((unit.to_owned(), scope, file))
    };
    let node = |unit: String, scope: Scope, file: Option<PathBuf>| {
        let enabled = enabled_link(manager(scope), &unit, None);
        UnitNode {
            unit,
            scope,
            file,
            enabled,
        }
    };
    if running {
        // The running node's own record names the unit that runs it; without one it runs in a
        // terminal.
        // A node whose start recorded nothing runs in a terminal, or under a unit written by
        // hand: the unit that holds it as its main process is its unit ([`detect_unit`]).
        let Some(record) = record.or_else(|| detect_unit(instance)) else {
            return Ok(None);
        };
        let file = found(&record.unit);
        // A unit written before its scope was recorded is a user unit only when its file is in
        // the user manager's directory.
        let scope = record
            .scope
            .or(file.as_ref().map(|(_, scope, _)| *scope))
            .unwrap_or(Scope::System);
        return Ok(Some(node(record.unit, scope, file.map(|(_, _, f)| f))));
    }
    let names = std::iter::once(own).chain(record.as_ref().map(|r| r.unit.clone()));
    let file = names.into_iter().find_map(|unit| found(&unit));
    if let Some(record) = &record {
        let agrees = file.as_ref().is_some_and(|(unit, scope, _)| {
            *unit == record.unit && record.scope.is_none_or(|s| s == *scope)
        });
        if !agrees {
            let path = instance.manager_path();
            let scope = record.scope.map_or("no scope", Scope::name);
            warn(format!(
                "{}: ignoring the stale record {} ({}, {scope}): it does not match the installed unit files",
                instance.name(),
                path.display(),
                record.unit
            ));
        }
    }
    Ok(file.map(|(unit, scope, file)| node(unit, scope, Some(file))))
}

/// The service unit and scope a control group file (`/proc/<pid>/cgroup`) names: the innermost
/// `.service` directory of the process's path, outside the user manager's own `user@<uid>.service`,
/// which makes the scope a user one. Both the unified (`0::<path>`) and the `name=systemd` lines are read.
pub fn cgroup_unit(text: &str) -> Option<(String, Scope)> {
    let path = text.lines().find_map(|line| {
        let mut fields = line.splitn(3, ':');
        let (id, controllers, path) = (fields.next()?, fields.next()?, fields.next()?);
        (id == "0" || controllers == "name=systemd").then_some(path)
    })?;
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let manager = |part: &&str| part.starts_with("user@") && part.ends_with(".service");
    let unit = parts
        .iter()
        .rev()
        .find(|part| part.ends_with(".service") && !manager(part))?;
    let scope = match parts.iter().any(manager) {
        true => Scope::User,
        false => Scope::System,
    };
    Some(((*unit).to_owned(), scope))
}

/// The record of the systemd unit that runs the node of `instance`, which its start recorded
/// none of: the unit its process's control group names, when that unit's main process is the node
/// ([`UnitNode::main_pid`]); `None` for a node in a terminal, in a service of another purpose, or
/// when the manager cannot be asked (a user unit needs the login session).
pub fn detect_unit(instance: &Instance) -> Option<ManagerRecord> {
    let pid = read_pid(&instance.pid_path())?;
    detect_unit_of(pid, Path::new("/proc"), &UnitNode::main_pid)
}

/// [`detect_unit`] for the node `pid`, whose control group is read below `proc`, and whose unit's
/// main process `main_pid` gives.
fn detect_unit_of(
    pid: u32,
    proc: &Path,
    main_pid: &dyn Fn(&UnitNode) -> Option<u32>,
) -> Option<ManagerRecord> {
    let text = std::fs::read_to_string(proc.join(pid.to_string()).join("cgroup")).ok()?;
    let (unit, scope) = cgroup_unit(&text)?;
    let node = UnitNode {
        unit,
        scope,
        file: None,
        enabled: None,
    };
    (main_pid(&node) == Some(pid)).then_some(ManagerRecord {
        manager: ServiceManager::Systemd,
        unit: node.unit,
        scope: Some(scope),
    })
}

/// Whether the login session's variables `systemctl --user` needs are there: the runtime
/// directory (which must exist), and the session bus (its address, or the bus socket in the runtime directory, where
/// systemctl looks when the address is not set).
pub fn session(env: &dyn Fn(&str) -> Option<OsString>) -> Result<(), String> {
    let runtime = env("XDG_RUNTIME_DIR").filter(|dir| !dir.is_empty());
    let Some(runtime) = runtime.map(PathBuf::from).filter(|dir| dir.is_dir()) else {
        return Err(NO_SESSION.to_owned());
    };
    let bus = env("DBUS_SESSION_BUS_ADDRESS").is_some_and(|a| !a.is_empty());
    match bus || runtime.join("bus").exists() {
        true => Ok(()),
        false => Err(NO_SESSION.to_owned()),
    }
}

/// Whether this account may read the system journal: root, or a member of one of
/// [`JOURNAL_GROUPS`].
fn reads_system_journal() -> bool {
    if nix::unistd::geteuid().is_root() {
        return true;
    }
    let groups = nix::unistd::getgroups().unwrap_or_default();
    JOURNAL_GROUPS.iter().any(|name| {
        let group = nix::unistd::Group::from_name(name).ok().flatten();
        group.is_some_and(|g| groups.contains(&g.gid) || nix::unistd::getegid() == g.gid)
    })
}

impl UnitNode {
    /// The words of a `systemctl` call of `verb` on this unit.
    fn systemctl_words(&self, verb: &str) -> Vec<String> {
        let mut words = vec!["systemctl".to_owned()];
        if self.scope == Scope::User {
            words.push("--user".into());
        }
        words.extend([verb.to_owned(), self.unit.clone()]);
        words
    }

    /// Whether `verb` can be run on this unit here: a user unit needs the login session, and a
    /// system unit root; refused with the command to run otherwise.
    pub fn check(&self, instance: &Instance, verb: &str) -> Result<(), ProcessError> {
        let refused = |reason: String| ProcessError::Refused {
            name: instance.name(),
            reason,
        };
        match self.scope {
            Scope::User => session(&|name| std::env::var_os(name)).map_err(refused),
            Scope::System if nix::unistd::geteuid().is_root() => Ok(()),
            Scope::System => Err(refused(format!(
                "it runs under the system unit {}: run `sudo {}` (heartwood never calls sudo)",
                self.unit,
                self.systemctl_words(verb).join(" ")
            ))),
        }
    }

    /// Run `systemctl <verb>` on this unit, said through `say` first; refused as [`Self::check`].
    fn systemctl(
        &self,
        instance: &Instance,
        verb: &str,
        say: &mut dyn FnMut(String),
    ) -> Result<(), ProcessError> {
        self.check(instance, verb)?;
        let words = self.systemctl_words(verb);
        say(format!("ran: {}", words.join(" ")));
        let failed = |message: String| ProcessError::Refused {
            name: instance.name(),
            reason: format!("`{}` failed: {message}", words.join(" ")),
        };
        let mut command = Command::new("systemctl");
        command.args(words.iter().skip(1));
        let status = command.status().map_err(|e| failed(e.to_string()))?;
        match status.success() {
            true => Ok(()),
            false => Err(failed(status.to_string())),
        }
    }

    /// The unit's main process, as the manager reports it; `None` when it names none.
    pub fn main_pid(&self) -> Option<u32> {
        let mut words = self.systemctl_words("show");
        let unit = words.pop().unwrap_or_default();
        words.extend(["--property=MainPID".into(), "--value".into(), unit]);
        let out = Command::new("systemctl")
            .args(words.iter().skip(1))
            .output()
            .ok()?;
        let pid = String::from_utf8_lossy(&out.stdout).trim().parse().ok();
        pid.filter(|pid| out.status.success() && *pid != 0)
    }

    /// Start `instance` through this unit; refused for a node that runs.
    pub fn start(
        &self,
        instance: &Instance,
        say: &mut dyn FnMut(String),
    ) -> Result<Option<u32>, ProcessError> {
        if is_locked(&instance.lock_path())? {
            let name = instance.name();
            return Err(ProcessError::AlreadyRunning { name });
        }
        for wanted in self.wants() {
            say(format!(
                "{} wants {wanted}: systemd starts that unit too, if it does not run",
                self.unit
            ));
        }
        self.systemctl(instance, "start", say)?;
        self.settled(instance)?;
        Ok(self.main_pid())
    }

    /// The relay of `instance` (a forger) that this unit wants and that does not run: the manager
    /// starts it with the forger, which does not wait for its sync.
    pub fn wants_stopped_relay(&self, instance: &Instance) -> Option<Instance> {
        let relay = Instance {
            role: crate::seams::Role::Relay,
            ..instance.clone()
        };
        let wanted = self.wants().contains(&unit_name(&relay));
        let running = is_locked(&relay.lock_path()).unwrap_or(true);
        (wanted && !running).then_some(relay)
    }

    /// The service units this unit's file says it `Wants=` (a forger's relay).
    fn wants(&self) -> Vec<String> {
        let text = self
            .file
            .as_ref()
            .and_then(|f| std::fs::read_to_string(f).ok());
        let lines = text.as_deref().unwrap_or_default().lines();
        let wants = lines.filter_map(|line| line.strip_prefix("Wants="));
        let units = wants.flat_map(str::split_whitespace);
        units
            .filter(|unit| unit.ends_with(".service"))
            .map(str::to_owned)
            .collect()
    }

    /// The unit's state, as `systemctl is-active` says it.
    fn state(&self) -> String {
        let words = self.systemctl_words("is-active");
        let out = Command::new("systemctl")
            .args(words.iter().skip(1))
            .output();
        let out = out.map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned());
        out.ok()
            .filter(|state| !state.is_empty())
            .unwrap_or_else(|| "unknown".to_owned())
    }

    /// See the unit still active after [`SETTLE`] (a node that dies at once, which the manager
    /// then restarts, is not a started node), or refuse with the command that shows why.
    fn settled(&self, instance: &Instance) -> Result<(), ProcessError> {
        for _ in 0..SETTLE_CHECKS {
            std::thread::sleep(SETTLE / SETTLE_CHECKS);
            let state = self.state();
            if state != "active" {
                let user = if self.scope == Scope::User {
                    " --user"
                } else {
                    ""
                };
                let reason = format!(
                    "its unit {} is {state} after the start, not active: see `journalctl{user} -u {} -n 50`",
                    self.unit, self.unit
                );
                return Err(ProcessError::Refused {
                    name: instance.name(),
                    reason,
                });
            }
        }
        Ok(())
    }

    /// Keep the record of this unit beside the lock of the node it runs, when its start left none
    /// (a unit written by hand, found by [`detect_unit`]): the stop that follows leaves nothing
    /// running to find it by, and the start that follows must still go through the unit, whatever
    /// its name. A node that its unit starts again takes the record away, as for any unit that
    /// names no manager. An unwritable run directory leaves things as they were.
    fn remember(&self, instance: &Instance) {
        let path = instance.manager_path();
        if matches!(ManagerRecord::read(&path), Ok(None)) {
            let record = ManagerRecord {
                manager: ServiceManager::Systemd,
                unit: self.unit.clone(),
                scope: Some(self.scope),
            };
            let _ = record.write(&path);
        }
    }

    /// Stop `instance` through this unit, a stopped node too (the manager may be about to start it
    /// again), and see its lock released.
    pub fn stop(
        &self,
        instance: &Instance,
        say: &mut dyn FnMut(String),
    ) -> Result<Stopped, ProcessError> {
        let lock = instance.lock_path();
        let was = is_locked(&lock)?;
        if was {
            self.remember(instance);
        }
        self.systemctl(instance, "stop", say)?;
        // systemctl returns once the unit's processes have exited; the lock is given a moment.
        let deadline = Instant::now() + RELEASE_WAIT;
        while is_locked(&lock)? && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        if is_locked(&lock)? {
            let reason = format!("still holds its lock after `systemctl stop {}`", self.unit);
            let name = instance.name();
            return Err(ProcessError::Refused { name, reason });
        }
        Ok(if was { Stopped::Now } else { Stopped::Already })
    }

    /// Restart `instance` through this unit; refused for a node that does not run, which `start`
    /// starts.
    pub fn restart(
        &self,
        instance: &Instance,
        say: &mut dyn FnMut(String),
    ) -> Result<Option<u32>, ProcessError> {
        if !is_locked(&instance.lock_path())? {
            let reason = "not running: use start".to_owned();
            let name = instance.name();
            return Err(ProcessError::Refused { name, reason });
        }
        self.systemctl(instance, "restart", say)?;
        Ok(self.main_pid())
    }

    /// Show the last `lines` lines of the unit's journal, and follow it when asked: `journalctl`
    /// replaces this process. A system unit's journal that this account may not read is refused,
    /// with the command to run.
    pub fn journal(
        &self,
        instance: &Instance,
        lines: usize,
        follow: bool,
        say: &mut dyn FnMut(String),
    ) -> ProcessError {
        let mut words = vec!["journalctl".to_owned()];
        if self.scope == Scope::User {
            words.push("--user".into());
        }
        words.extend(["-u".into(), self.unit.clone()]);
        let refused = |reason: String| ProcessError::Refused {
            name: instance.name(),
            reason,
        };
        if self.scope == Scope::System && !reads_system_journal() {
            return refused(format!(
                "this account cannot read the system journal: run `sudo {}`",
                words.join(" ")
            ));
        }
        words.extend(["-n".into(), lines.to_string(), "--no-pager".into()]);
        if follow {
            words.push("-f".into());
        }
        say(format!("ran: {}", words.join(" ")));
        let _ = std::io::stdout().flush();
        let error = Command::new("journalctl").args(words.iter().skip(1)).exec();
        refused(format!("`{}` failed: {error}", words.join(" ")))
    }
}

/// Start `instance` through its unit, when it has one and `supervisor` is not asked, the
/// `started` line said through `say`: `true` when it did. `node_flags` (flags for the node beyond
/// its instance) are refused there, as the unit's own command line runs; `--supervisor` is refused
/// while the unit is enabled.
pub fn start_through_unit(
    instance: &Instance,
    supervisor: bool,
    node_flags: bool,
    say: &mut dyn FnMut(String),
) -> Result<bool, ProcessError> {
    let Some(unit) = unit_node(instance, &mut warn_once)? else {
        return Ok(false);
    };
    let refused = |reason: String| ProcessError::Refused {
        name: instance.name(),
        reason,
    };
    if supervisor {
        return match &unit.enabled {
            Some(link) => Err(refused(format!(
                "its unit {} is enabled ({}): disable it before starting it under the supervisor, \
                 or start it without --supervisor",
                unit.unit,
                link.display()
            ))),
            None => Ok(false),
        };
    }
    if node_flags {
        return Err(refused(format!(
            "it starts through its unit {}, whose command line runs: start it without node flags, \
             or with --supervisor",
            unit.unit
        )));
    }
    let pid = unit.start(instance, say)?;
    say(crate::lifecycle::started(&instance.name(), pid, "systemd"));
    Ok(true)
}

/// Say a warning on standard error, once: a command that asks for the unit of a role at each of its
/// steps (`start all` checks, starts and waits) would say the same stale record at every one.
fn warn_once(warning: String) {
    static SAID: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let mut said = SAID
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !said.contains(&warning) {
        eprintln!("warning: {warning}");
        said.push(warning);
    }
}

/// The unit of `instance` for `stop`, `restart` and `log`, a stale record warned about on
/// standard error.
pub fn unit_of(instance: &Instance) -> Result<Option<UnitNode>, ProcessError> {
    unit_node(instance, &mut warn_once)
}

/// `log` of `instance` through its unit's journal, when it has a unit: `Ok` when it has none;
/// otherwise `journalctl` replaces this process, and what returns is its failure. The journal
/// holds the node's output and errors together, so `error` is refused there.
pub fn log_through_unit(
    instance: &Instance,
    lines: usize,
    error: bool,
    follow: bool,
    say: &mut dyn FnMut(String),
) -> Result<(), ProcessError> {
    let Some(unit) = unit_of(instance)? else {
        return Ok(());
    };
    if error {
        let reason = format!(
            "the journal of its unit {} holds its output and its errors together: leave out --error",
            unit.unit
        );
        let name = instance.name();
        return Err(ProcessError::Refused { name, reason });
    }
    Err(unit.journal(instance, lines, follow, say))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> + use<> {
        let pairs: Vec<(String, OsString)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).into()))
            .collect();
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        }
    }

    #[test]
    fn a_control_group_names_the_service_and_its_scope() {
        let user = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/node1-testnet-relay.service\n";
        assert_eq!(
            cgroup_unit(user),
            Some(("node1-testnet-relay.service".to_owned(), Scope::User))
        );
        let system = "0::/system.slice/heartwood-relay.service\n";
        assert_eq!(
            cgroup_unit(system),
            Some(("heartwood-relay.service".to_owned(), Scope::System))
        );
        // A process in a sub-group of its unit (a delegated one), and a unit with an instance name.
        let nested = "0::/system.slice/heartwood@node1.service/payload\n";
        assert_eq!(
            cgroup_unit(nested),
            Some(("heartwood@node1.service".to_owned(), Scope::System))
        );
        // The version 1 layout, with the unified line empty.
        let v1 = "12:cpu:/\n1:name=systemd:/system.slice/x.service\n0::/\n";
        assert_eq!(
            cgroup_unit(v1),
            Some(("x.service".to_owned(), Scope::System))
        );
        // A terminal's scope, a session, the user manager itself and nothing at all name no unit.
        for none in [
            "0::/user.slice/user-1000.slice/session-3.scope\n",
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-foot-1.scope\n",
            "0::/user.slice/user-1000.slice/user@1000.service/init.scope\n",
            "0::/\n",
            "",
        ] {
            assert_eq!(cgroup_unit(none), None, "{none}");
        }
    }

    #[test]
    fn a_unit_runs_the_node_only_when_its_main_process_is_the_node() {
        let dir = std::env::temp_dir().join(format!("hw-cli-detect-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("42")).unwrap();
        std::fs::write(
            dir.join("42/cgroup"),
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/n.service\n",
        )
        .unwrap();
        let detect = |main: Option<u32>| detect_unit_of(42, &dir, &|_| main);
        let found = detect(Some(42)).unwrap();
        assert_eq!(found.unit, "n.service");
        assert_eq!(found.scope, Some(Scope::User));
        assert_eq!(found.manager, ServiceManager::Systemd);
        // Another main process (the node is a child of a wrapper), none, or a manager that cannot
        // be asked: not the unit's node.
        assert_eq!(detect(Some(7)), None);
        assert_eq!(detect(None), None);
        // A process with no control group file.
        assert_eq!(detect_unit_of(43, &dir, &|_| Some(43)), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_user_unit_needs_the_runtime_directory_and_the_session_bus() {
        let dir = std::env::temp_dir().join(format!("hw-cli-session-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let runtime = dir.to_str().unwrap();
        let bus = "unix:path=/run/user/1/bus";
        assert_eq!(session(&env(&[])), Err(NO_SESSION.to_owned()));
        let no_runtime = env(&[("DBUS_SESSION_BUS_ADDRESS", bus)]);
        assert_eq!(session(&no_runtime), Err(NO_SESSION.to_owned()));
        let empty = env(&[("XDG_RUNTIME_DIR", ""), ("DBUS_SESSION_BUS_ADDRESS", bus)]);
        assert!(session(&empty).is_err());
        assert!(session(&env(&[("XDG_RUNTIME_DIR", runtime)])).is_err());
        let both = env(&[
            ("XDG_RUNTIME_DIR", runtime),
            ("DBUS_SESSION_BUS_ADDRESS", bus),
        ]);
        assert_eq!(session(&both), Ok(()));
        // Without the address, systemctl finds the bus in the runtime directory.
        std::fs::write(dir.join("bus"), "").unwrap();
        assert_eq!(session(&env(&[("XDG_RUNTIME_DIR", runtime)])), Ok(()));
        // A runtime directory that does not exist is no session, with or without the address.
        let gone = dir.join("gone");
        let gone = gone.to_str().unwrap();
        assert!(
            session(&env(&[
                ("XDG_RUNTIME_DIR", gone),
                ("DBUS_SESSION_BUS_ADDRESS", bus)
            ]))
            .is_err()
        );
        assert!(NO_SESSION.contains("loginctl enable-linger"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
