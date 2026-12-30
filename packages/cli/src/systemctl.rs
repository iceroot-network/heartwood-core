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
use std::fs;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::PoisonError;
use std::time::Duration;

use crate::errors::ProcessError;
use crate::process::Stopped;
use crate::seams::Instance;
use crate::service::{Manager, enabled_link, unit_file};
use crate::supervisor::manager::{ManagerRecord, Scope, unit_name};
use crate::supervisor::signals::is_locked;

/// What a user unit's commands say when the login session's variables are missing.
pub const NO_SESSION: &str = "systemctl --user needs a login session: set XDG_RUNTIME_DIR=/run/user/$(id -u); for start at boot run loginctl enable-linger $USER";

/// How long a stop waits, after `systemctl stop` has returned, for the node's lock to be released.
const RELEASE_WAIT: Duration = Duration::from_secs(5);

/// How long a started unit is watched, in [`SETTLE_CHECKS`] looks, before it is called started.
const SETTLE: Duration = Duration::from_millis(1000);

/// The looks at the unit's state during [`SETTLE`].
const SETTLE_CHECKS: u32 = 4;

/// How many times the manager may start a unit's node again, after this command started it (or
/// first looked at it), before a wait for that node gives up ([`UnitNode::failing`]).
const RESTARTS_GIVEN_UP: u32 = 3;

/// The count of restarts (`NRestarts`) each unit had when this command started it or first looked
/// at it since ([`UnitNode::failing`]), by the unit's name.
static RESTARTS_SEEN: std::sync::Mutex<std::collections::BTreeMap<String, u32>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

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

/// The values of the `<key>=` lines systemd reads for the unit whose file is `file`, each with its
/// file, in order: the file, then its drop-ins (`drop_ins`). As systemd reads them, space around
/// the key and the value is dropped and folded lines are joined (`joined_lines`). An empty value
/// is kept, for the caller to read as systemd does for that key.
pub fn unit_lines(
    file: &Path,
    listed: &[PathBuf],
    key: &str,
) -> Result<Vec<(PathBuf, String)>, String> {
    let mut lines = Vec::new();
    for path in std::iter::once(file.to_path_buf()).chain(drop_ins(file, listed)) {
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let values = joined_lines(&text).into_iter().filter_map(|line| {
            let (name, value) = line.split_once('=')?;
            (name.trim() == key).then(|| (path.clone(), value.trim().to_owned()))
        });
        lines.extend(values);
    }
    Ok(lines)
}

/// The lines of a unit file as systemd reads them: a comment line (`#` or `;` first) is skipped,
/// inside a folded line too, and its own last `\` folds nothing; a line that ends in a `\` that
/// is not escaped is joined to the next, the `\` read as a space.
fn joined_lines(text: &str) -> Vec<String> {
    let (mut lines, mut folded) = (Vec::new(), None::<String>);
    for line in text.lines() {
        if line.trim_start().starts_with(['#', ';']) {
            continue;
        }
        let mut line = folded.take().unwrap_or_default() + line;
        if (line.len() - line.trim_end_matches('\\').len()) % 2 == 1 {
            line.pop();
            folded = Some(line + " ");
            continue;
        }
        lines.push(line);
    }
    lines.extend(folded);
    lines
}

/// The service units the unit whose file is `file` says it `Wants=`, its drop-ins (`listed` and
/// those beside the file) included; an empty `Wants=` clears nothing, as systemd keeps a dependency.
/// A file that cannot be read gives none.
pub fn unit_wants(file: &Path, listed: &[PathBuf]) -> Vec<String> {
    let lines = unit_lines(file, listed, "Wants").unwrap_or_default();
    let units = lines.iter().flat_map(|(_, value)| value.split_whitespace());
    units
        .filter(|unit| unit.ends_with(".service"))
        .map(str::to_owned)
        .collect()
}

/// The drop-ins of the unit whose file is `file`: `listed` and the `*.conf` files of `<file>.d`,
/// each once, in the order of their names (as systemd reads them).
fn drop_ins(file: &Path, listed: &[PathBuf]) -> Vec<PathBuf> {
    let mut name = file.as_os_str().to_owned();
    name.push(".d");
    let beside = fs::read_dir(PathBuf::from(name)).into_iter().flatten();
    let beside = beside.filter_map(|entry| entry.ok().map(|e| e.path()));
    let mut all: Vec<PathBuf> = listed.iter().cloned().chain(beside).collect();
    all.retain(|path| path.extension().is_some_and(|e| e == "conf") && path.is_file());
    let mut seen = std::collections::BTreeSet::new();
    all.retain(|path| seen.insert(path.clone()));
    all.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    all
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
        let Some(record) = record else {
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
    pub(crate) fn systemctl_words(&self, verb: &str) -> Vec<String> {
        let mut words = vec!["systemctl".to_owned()];
        if self.scope == Scope::User {
            words.push("--user".into());
        }
        words.extend([verb.to_owned(), self.unit.clone()]);
        words
    }

    /// The drop-in files systemd lists for this unit (`systemctl show --property=DropInPaths`);
    /// none when it cannot be asked (no login session for a user unit, no `systemctl`).
    pub fn drop_in_paths(&self) -> Vec<PathBuf> {
        if self.scope == Scope::User && session(&|name| std::env::var_os(name)).is_err() {
            return Vec::new();
        }
        let mut words = self.systemctl_words("show");
        let unit = words.pop().unwrap_or_default();
        words.extend(["--property=DropInPaths".into(), "--value".into(), unit]);
        let out = Command::new("systemctl")
            .args(words.iter().skip(1))
            .output();
        let Some(out) = out.ok().filter(|out| out.status.success()) else {
            return Vec::new();
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let paths = text.split_whitespace().map(PathBuf::from);
        paths.filter(|path| path.is_absolute()).collect()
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

    /// The properties `names` of this unit, as `systemctl show --property=<names>` gives them (one
    /// `name=value` line each); `None` when the manager cannot be asked or does not answer.
    fn show(&self, names: &[&str]) -> Option<std::collections::BTreeMap<String, String>> {
        let mut words = self.systemctl_words("show");
        let unit = words.pop()?;
        words.extend([format!("--property={}", names.join(",")), unit]);
        let out = Command::new("systemctl")
            .args(words.iter().skip(1))
            .output();
        let out = out.ok().filter(|out| out.status.success())?;
        let text = String::from_utf8_lossy(&out.stdout);
        let pairs = text.lines().filter_map(|line| line.split_once('='));
        Some(
            pairs
                .map(|(k, v)| (k.to_owned(), v.trim().to_owned()))
                .collect(),
        )
    }

    /// Whether the manager says this unit's files changed since it read them
    /// (`NeedDaemonReload=yes`): it then runs what they no longer say. `false` when it does not
    /// answer.
    pub fn needs_reload(&self) -> bool {
        let values = self.show(&["NeedDaemonReload"]).unwrap_or_default();
        values.get("NeedDaemonReload").is_some_and(|v| v == "yes")
    }

    /// The unit's main process and when it started, in microseconds on the monotonic clock
    /// (`MainPID`, `ExecMainStartTimestampMonotonic`), as the manager reports them; `None` when it
    /// names no main process or no start.
    pub fn main_start(&self) -> Option<(u32, u64)> {
        let values = self.show(&["MainPID", "ExecMainStartTimestampMonotonic"])?;
        let read = |name: &str| values.get(name)?.parse::<u64>().ok().filter(|v| *v != 0);
        let pid = u32::try_from(read("MainPID")?).ok()?;
        Some((pid, read("ExecMainStartTimestampMonotonic")?))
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
        self.started_now();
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

    /// The service units this unit says it `Wants=` (a forger's relay), its drop-ins included.
    fn wants(&self) -> Vec<String> {
        let file = self.file.as_ref();
        file.map_or_else(Vec::new, |file| unit_wants(file, &self.drop_in_paths()))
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

    /// The command that shows the last lines of this unit's journal.
    fn journal_command(&self) -> String {
        let user = if self.scope == Scope::User {
            " --user"
        } else {
            ""
        };
        format!("journalctl{user} -u {} -n 50", self.unit)
    }

    /// Forget the count of restarts seen for this unit: it is started now.
    fn started_now(&self) {
        let mut seen = RESTARTS_SEEN.lock().unwrap_or_else(PoisonError::into_inner);
        seen.remove(&self.unit);
    }

    /// Why a wait for this unit's node (its sync) should give up, as the manager tells it
    /// (`ActiveState`, `NRestarts`, `Result`): the unit is `failed` or `inactive`, or the manager
    /// has started its node again three times since this command started the unit or first
    /// looked at it (a node that ends after its first second, which the check just after
    /// the start does not see). `None` while it does not, and when the manager does not answer.
    pub fn failing(&self) -> Option<String> {
        let values = self.show(&["ActiveState", "NRestarts", "Result"])?;
        let (state, journal) = (values.get("ActiveState")?, self.journal_command());
        if matches!(state.as_str(), "failed" | "inactive") {
            let result = values
                .get("Result")
                .filter(|r| !r.is_empty() && *r != "success");
            let result = result.map_or_else(String::new, |result| format!(" ({result})"));
            return Some(format!(
                "its unit {} is {state}{result}: see `{journal}`",
                self.unit
            ));
        }
        let restarts: u32 = values.get("NRestarts")?.parse().ok()?;
        let mut seen = RESTARTS_SEEN.lock().unwrap_or_else(PoisonError::into_inner);
        let again = restarts.saturating_sub(*seen.entry(self.unit.clone()).or_insert(restarts));
        (again >= RESTARTS_GIVEN_UP).then(|| {
            format!(
                "its unit {} has started its node again {again} times since this command started it: see `{journal}`",
                self.unit
            )
        })
    }

    /// Whether the manager runs this unit's node or is starting it (again): the unit is `active`,
    /// `activating` (also between the restarts of a node that ends at its start) or `reloading`.
    pub fn starting(&self) -> bool {
        matches!(self.state().as_str(), "active" | "activating" | "reloading")
    }

    /// See the unit still active after [`SETTLE`] (a node that dies at once, which the manager
    /// then restarts, is not a started node), or refuse with the command that shows why.
    fn settled(&self, instance: &Instance) -> Result<(), ProcessError> {
        for _ in 0..SETTLE_CHECKS {
            std::thread::sleep(SETTLE / SETTLE_CHECKS);
            let state = self.state();
            if state != "active" {
                let reason = format!(
                    "its unit {} is {state} after the start, not active: see `{}`",
                    self.unit,
                    self.journal_command()
                );
                return Err(ProcessError::Refused {
                    name: instance.name(),
                    reason,
                });
            }
        }
        Ok(())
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
        self.systemctl(instance, "stop", say)?;
        // systemctl returns once the unit's processes have exited; the lock is given a moment.
        if !crate::process::wait_unlocked(&lock, RELEASE_WAIT)? {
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
        self.started_now();
        self.settled(instance)?;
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
    let Some(unit) = unit_node(instance, &mut warn)? else {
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

/// The systemd service this command runs in, read from its control group (`cgroup`, the text of
/// `/proc/self/cgroup`): the first unit of the path below its slices (and below a user manager's
/// own `user@<uid>.service`, whose units are the user manager's), when that unit is a service.
/// `None` in a scope (a login session, a terminal multiplexer), outside systemd, and for a text
/// that does not read.
pub fn caller_service(cgroup: &str) -> Option<UnitNode> {
    let path = cgroup.lines().find_map(|line| {
        let (_, rest) = line.split_once(':')?;
        let (controllers, path) = rest.split_once(':')?;
        matches!(controllers, "" | "name=systemd").then_some(path)
    })?;
    let mut scope = Scope::System;
    let mut parts = path
        .split('/')
        .filter(|p| !p.is_empty() && !p.ends_with(".slice"));
    let mut unit = parts.next()?;
    if unit.starts_with("user@") && unit.ends_with(".service") {
        (scope, unit) = (Scope::User, parts.next()?);
    }
    let unit = unit.to_owned();
    unit.ends_with(".service").then_some(UnitNode {
        unit,
        scope,
        file: None,
        enabled: None,
    })
}

impl UnitNode {
    /// What becomes of a supervisor this command (`pid`) starts inside this service, the service
    /// it runs in ([`caller_service`]): systemd stops every process left in a service when the
    /// service stops, unless its `KillMode` is `process` (or `none`), which says nothing (`Ok(None)`).
    /// A service that ends with this command is refused (`Err`): `Type=oneshot`, this command its
    /// main process, or a timer that starts it, without `RemainAfterExit=yes`. Any other service,
    /// and one whose manager does not answer, is a warning (`Ok(Some)`). Each names the cure.
    pub fn stops_supervisor(&self, pid: u32) -> Result<Option<String>, String> {
        let names = [
            "KillMode",
            "Type",
            "RemainAfterExit",
            "MainPID",
            "TriggeredBy",
        ];
        let unit = &self.unit;
        let cure = format!(
            "set KillMode=process in {unit}, or run the roles under units of their own (`heartwood service install`)"
        );
        let said = format!("this command runs in the systemd service {unit}");
        let Some(values) = self.show(&names).filter(|v| v.contains_key("KillMode")) else {
            let why = "its manager does not say how it ends, and systemd stops every process left in a service when it stops";
            return Ok(Some(format!("{said}: {why}: {cure}")));
        };
        let value = |name: &str| values.get(name).map_or("", String::as_str);
        let mode = value("KillMode");
        if matches!(mode, "process" | "none") {
            return Ok(None);
        }
        let timer = value("TriggeredBy")
            .split_whitespace()
            .any(|u| u.ends_with(".timer"));
        let main = value("MainPID") == pid.to_string();
        let ends =
            (value("Type") == "oneshot" || main || timer) && value("RemainAfterExit") != "yes";
        let said = format!(
            "{said} (KillMode={mode}): systemd stops every process left in it when it stops, the supervisor of each role started here too"
        );
        match ends {
            true => Err(format!("{said}, and it stops as this command ends: {cure}")),
            false => Ok(Some(format!("{said}: {cure}"))),
        }
    }
}

/// Refuse a role this command starts under the built-in supervisor from a service that would stop
/// it ([`UnitNode::stops_supervisor`] of the service named by `cgroup`, the text of
/// `/proc/self/cgroup`); its warning is said once a command, on standard error.
pub fn check_caller(cgroup: &str) -> Result<(), String> {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let Some(unit) = caller_service(cgroup) else {
        return Ok(());
    };
    if let Some(line) = unit.stops_supervisor(std::process::id())?
        && !WARNED.swap(true, std::sync::atomic::Ordering::SeqCst)
    {
        warn(line);
    }
    Ok(())
}

/// `warning: <line>` on standard error; a terminal that closed is no error.
fn warn(line: String) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "warning: {line}");
}

/// The unit of `instance` for `stop`, `restart` and `log`, a stale record warned about on
/// standard error.
pub fn unit_of(instance: &Instance) -> Result<Option<UnitNode>, ProcessError> {
    unit_node(instance, &mut warn)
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

    #[test]
    fn the_service_a_command_runs_in_is_the_first_unit_below_the_slices_and_the_user_manager() {
        let unit = |text: &str| caller_service(text).map(|u| (u.unit, u.scope));
        let user = "/user.slice/user-1000.slice/user@1000.service";
        let timer = format!("0::{user}/app.slice/hw.service\n");
        assert_eq!(unit(&timer), Some(("hw.service".into(), Scope::User)));
        let system = "12:pids:/system.slice/x.service\n0::/system.slice/hw.service/payload\n";
        assert_eq!(unit(system), Some(("hw.service".into(), Scope::System)));
        let hybrid = "1:name=systemd:/system.slice/hw.service\n";
        assert_eq!(unit(hybrid), Some(("hw.service".into(), Scope::System)));
        for outside in [
            format!("0::{user}/app.slice/tmux-spawn-1.scope\n"),
            format!("0::{user}/init.scope\n"),
            format!("0::{user}\n"),
            "0::/user.slice/user-1000.slice/session-3.scope\n".into(),
            "0::/\n".into(),
            "12:pids:/system.slice/hw.service\n".into(),
            String::new(),
        ] {
            assert_eq!(unit(&outside), None, "{outside:?}");
        }
    }
}
