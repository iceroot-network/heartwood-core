//! The restart side of `heartwood update`: which running roles it restarts, the checks it makes
//! before anything is stopped, the order, and the rollback.
//!
//! - **Which roles.** `--restart` includes compatible stopped roles, as in `start all --forger`,
//!   and the notes of that plan say each stopped role it leaves so ([`chosen_noted`]).
//!   Role flags and interactive choices apply to running roles only; on the release already
//!   installed, a role flag only to one that runs an earlier build, a named relay or core
//!   covering its forger too, and each stopped role it covers is named ([`chosen_older`]).
//!   A chosen relay or core takes with it the running forger of its node (its token on its
//!   network), which stops before it and starts after its sync; a forger chosen without its relay or
//!   core starts again only once that running relay or core is synced ([`plan`]).
//! - **Before anything stops.** Each chosen role's restart must run the file being replaced: the
//!   program its supervisor recorded, or its unit's `ExecStart` program as systemd runs it, its
//!   drop-ins included ([`check_program`], [`unit_exec_start`]).
//!   Otherwise the restart would start the old file, and the update is refused. So is a unit whose
//!   files changed since systemd read them (`NeedDaemonReload=yes`, [`restart_argv`]).
//! - **Order** ([`execute`]): stop the forgers, the indexers, then the relays and cores, each
//!   confirmed by its locks; replace the binary; start the relays and cores, each checked to run the
//!   new file ([`runs_new_file`], which never reads a node's `/proc/<pid>/exe`); wait for their sync when a forger follows; start the indexers and the
//!   forgers, each checked the same way. A stop that fails ends the run before the binary is
//!   replaced; a sync that does not come leaves the forgers stopped.
//! - **Read again at the stop.** The plan is made from the running state read before the lock, the
//!   download and the question; each stop reads it again. A role its stop finds already stopped
//!   (stopped by another hand since, such as a forger moved to another machine) is not started by
//!   the run, and no forger starts after a relay or core left so.
//! - **Rollback.** A failed start undoes the replacement when safe and restores only the roles
//!   this run stopped. A forger starts only once its relay is
//!   synced again. A rollback (`update --rollback`) keeps the binary it replaces, so that this
//!   undoing puts it back, and the roles that ran before run again on it.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::errors::ProcessError;
use crate::lifecycle::{self, Known, Lifecycle, RunError, Step, serves_chain};
use crate::process::{self, Stopped};
use crate::process_table;
use crate::seams::{Instance, Role, StatusRow};

/// Which roles `update` restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Restart {
    /// `--restart`: all compatible known roles.
    pub all: bool,
    /// `--restart-<role>` selects these roles across tokens.
    pub roles: Vec<Role>,
}

/// Whether `a` and `b` are roles of one node: the same token on the same network.
fn same_node(a: &Instance, b: &Instance) -> bool {
    a.token == b.token && a.network == b.network
}

/// Include stopped roles only on an explicit `--restart`. Reuse the start planner's
/// tie-break of a relay, core and indexer and its exclusions (a running indexer holds the relay lock).
pub fn chosen(known: &[Known], restart: &Restart) -> Result<Vec<Known>, lifecycle::PlanError> {
    Ok(chosen_noted(known, restart)?.0)
}

/// [`chosen`], and the notes of the start plan of `--restart`: each stopped role it leaves so, and
/// why, for `update` to print.
pub fn chosen_noted(
    known: &[Known],
    restart: &Restart,
) -> Result<(Vec<Known>, Vec<String>), lifecycle::PlanError> {
    if !restart.all {
        let chosen = chosen_by(known, |i| restart.roles.contains(&i.role));
        return Ok((chosen, Vec::new()));
    }
    let mut eligible = lifecycle::without_held(known);
    eligible.retain(|k| {
        k.instance.role != Role::Core
            || !known.iter().any(|other| {
                other.running
                    && same_node(&k.instance, &other.instance)
                    && matches!(other.instance.role, Role::Forger | Role::Indexer)
            })
    });
    let starts = lifecycle::plan_start(&eligible, true, true)?;
    eligible.retain(|k| k.running || starts.contains(&Step::Start(k.instance.clone())));
    // A running role is restarted: its "already running" note says nothing here.
    let notes = starts.into_iter().filter_map(|step| match step {
        Step::Note(line) if !line.starts_with("already running: ") => Some(line),
        _ => None,
    });
    Ok((eligible, notes.collect()))
}

/// Whether the running `instance` runs an earlier build than this one, by the test of the doctor's
/// `version.installed`: the version its process table row shows ([`process::status`]: the one its
/// supervisor recorded, or `older` for a node started before its file was replaced) against this
/// build's. `None` when the row shows no version.
pub fn runs_older(instance: &Instance) -> Option<bool> {
    let row = process::status(instance).ok()?;
    match row.version.as_str() {
        crate::seams::OLDER => Some(true),
        "unknown" | "" => None,
        version => Some(version != crate::supervisor::VERSION),
    }
}

/// On the release already installed, what the role flags `roles` restart: [`chosen_by`] of the
/// running roles they name, and the forgers of the relays and cores they name, that run an earlier
/// build (`older`, [`runs_older`]); a line for each of these roles left running so, and for each
/// of them that is stopped. A role that runs the installed release is never stopped.
pub fn chosen_older(
    known: &[Known],
    roles: &[Role],
    older: impl Fn(&Instance) -> Option<bool>,
) -> (Vec<Known>, Vec<String>) {
    // A named relay or core covers the forger of its node.
    let chain = |k: &&Known| serves_chain(k.instance.role) && roles.contains(&k.instance.role);
    let covers = |i: &Instance| {
        roles.contains(&i.role)
            || (i.role == Role::Forger
                && known
                    .iter()
                    .filter(chain)
                    .any(|k| same_node(&k.instance, i)))
    };
    let mut read = Vec::new();
    let chosen = chosen_by(known, |i| {
        let runs_older = covers(i).then(|| older(i));
        read.push((i.name(), runs_older));
        runs_older == Some(Some(true))
    });
    let left = known
        .iter()
        .filter(|k| covers(&k.instance) && !chosen.contains(k));
    let notes = left.filter_map(|k| {
        let name = k.instance.name();
        let runs_older = read.iter().find(|(n, _)| *n == name).and_then(|(_, o)| *o);
        match (k.running, runs_older) {
            (false, _) => Some(format!("{name} is not running: update leaves it stopped")),
            (true, Some(Some(false))) => Some(format!(
                "not restarted: {name}: it already runs the installed release"
            )),
            (true, Some(None)) => Some(format!(
                "not restarted: {name}: which release it runs cannot be read; restart it if it runs an earlier one"
            )),
            _ => None,
        }
    });
    let notes = notes.collect();
    (chosen, notes)
}

/// Ask about each running instance separately. The same forger dependency applies as for
/// [`chosen`], but agreeing to one instance never selects a different node.
pub fn chosen_by(known: &[Known], mut select: impl FnMut(&Instance) -> bool) -> Vec<Known> {
    let picked = |k: &&Known| k.running && select(&k.instance);
    let picked: Vec<Known> = known.iter().filter(picked).cloned().collect();
    let chains = picked.iter().filter(|p| serves_chain(p.instance.role));
    let pulled = known.iter().filter(|k| {
        k.running
            && k.instance.role == Role::Forger
            && !picked.contains(k)
            && chains.clone().any(|p| same_node(&p.instance, &k.instance))
    });
    let pulled: Vec<Known> = pulled.cloned().collect();
    picked.into_iter().chain(pulled).collect()
}

/// The steps of the restart of `chosen` among `known`: [`lifecycle::plan_restart`],
/// whose stops come first and whose starts follow, a forger last and after its relay's sync. A
/// forger restarted without its relay or core waits for that one's sync too, when it runs.
pub fn plan(known: &[Known], chosen: &[Known]) -> Vec<Step> {
    let mut steps = lifecycle::relaunch(chosen.iter().collect());
    let forgers = chosen.iter().filter(|f| f.instance.role == Role::Forger);
    let needs_sync = |k: &&Known| {
        k.running
            && serves_chain(k.instance.role)
            && !chosen.contains(k)
            && forgers.clone().any(|f| same_node(&f.instance, &k.instance))
    };
    let waits = known
        .iter()
        .filter(needs_sync)
        .map(|k| Step::WaitSynced(k.instance.clone()));
    let first_forger = |s: &Step| matches!(s, Step::Start(i) if i.role == Role::Forger);
    let at = steps.iter().position(first_forger).unwrap_or(steps.len());
    steps.splice(at..at, waits);
    steps
}

/// The processes of the role `instance` that run: its node's, and its supervisor's.
pub fn pids(instance: &Instance) -> Vec<u32> {
    let node = process::status(instance).ok().and_then(|row| row.pid);
    let supervisor = process::supervisor_pid(instance).ok().flatten();
    node.into_iter().chain(supervisor).collect()
}

/// The operations a restart around the replacement runs on: the role operations of
/// [`Lifecycle`], the replacement and its undoing, and the check of a started process's file.
pub trait UpdateOps {
    /// Process operations for the selected roles.
    fn roles(&self) -> &dyn Lifecycle;

    /// Whether a failed replacement or start can safely reuse the previous binary.
    fn binary_rollback_safe(&self) -> bool {
        true
    }

    /// Replace the binary with the new release.
    fn swap(&self) -> Result<(), String>;

    /// Put the previous binary back.
    fn swap_back(&self) -> Result<(), String>;

    /// Whether the started `instance` (its process `pid`, when known) runs the file now at the
    /// replaced path.
    fn runs_target(&self, instance: &Instance, pid: Option<u32>) -> Result<(), String>;

    /// The command the operator can use to start a forger left stopped.
    fn forger_start_command(&self, instance: &Instance) -> String;
}

/// Start the stopped forger through its unit or the supervisor, with any explicit passphrase file.
pub fn forger_start_command(
    instance: &Instance,
    unit: Option<&crate::systemctl::UnitNode>,
    passphrase_file: Option<&Path>,
) -> String {
    use crate::service::shell_word;
    if let Some(unit) = unit {
        return unit
            .systemctl_words("start")
            .iter()
            .map(|word| shell_word(Path::new(word)))
            .collect::<Vec<_>>()
            .join(" ");
    }
    let mut command = format!(
        "heartwood forger start --token {} --network {}",
        instance.token, instance.network,
    );
    if let Some(file) = passphrase_file {
        command.push_str(&format!(" --passphrase-file {}", shell_word(file)));
    }
    command
}

/// Run the chosen roles around the swap. Restore the original running set on failure,
/// even if a start returned an error after creating a supervisor or a restarting unit.
pub fn execute(
    steps: &[Step],
    ops: &dyn UpdateOps,
    sync_timeout: Duration,
    say: &mut dyn FnMut(String),
) -> Result<(), RunError> {
    let roles = ops.roles();
    let fail = |reason: String, left: &[String]| {
        let mut error = RunError::new(reason, left, steps, roles);
        let left = &error.left_stopped;
        let recovery = steps.iter().filter_map(|step| match step {
            Step::Start(i) if i.role == Role::Forger && left.contains(&i.name()) => {
                Some(ops.forger_start_command(i))
            }
            _ => None,
        });
        error.forger_recovery = recovery.collect();
        error
    };
    for step in steps {
        if let Step::Start(i) = step {
            roles
                .check_start(i)
                .map_err(|e| fail(format!("{e}: nothing was stopped or replaced"), &[]))?;
        }
        if let Step::WaitSynced(i) = step
            && let Some(why) = roles.sync_unreadable(i)
        {
            let name = i.name();
            let why = format!(
                "{name}: {why}. Nothing was stopped or replaced. Use `heartwood update --no-restart` and restart the roles manually."
            );
            return Err(fail(why, &[]));
        }
    }
    lifecycle::check_wants(steps, roles)
        .map_err(|e| fail(format!("{e}: nothing was stopped or replaced"), &[]))?;
    // Held from the first stop to the last start (and through an undo).
    let _held = crate::supervisor::signals::Held::new();
    let (head, tail) = steps.split_at(steps.partition_point(|s| matches!(s, Step::Stop(_))));
    let mut stopped = Vec::new();
    let mut skipped = Vec::new();
    let mut started = Vec::new();
    let mut swapped = false;
    let reversible = ops.binary_rollback_safe();
    let verify = |i: &Instance, row: StatusRow, say: &mut dyn FnMut(String)| {
        say(lifecycle::started(&row.name, row.pid, roles.how(i)));
        ops.runs_target(i, row.pid)
            .map_err(|why| format!("{}: {why}", i.name()))
    };
    let run = (|| -> Result<Option<String>, String> {
        for step in head {
            let Step::Stop(i) = step else { continue };
            match roles.stop(i).map_err(|e| e.to_string())? {
                Stopped::Now => {
                    say(lifecycle::stopped(&i.name()));
                    stopped.push(i);
                }
                Stopped::Already => {
                    say(lifecycle::already_stopped(&i.name()));
                    say(lifecycle::stopped_by_another(&i.name()));
                    skipped.push(i);
                }
            }
        }
        ops.swap()?;
        swapped = true;
        for step in tail {
            match step {
                Step::Start(i) if !skipped.contains(&i) => {
                    let row = roles.start(i);
                    if reversible && !matches!(row, Err(ProcessError::AlreadyRunning { .. })) {
                        started.push(i);
                    }
                    verify(i, row.map_err(|e| e.to_string())?, say)?;
                    if !reversible {
                        started.push(i);
                    }
                }
                Step::WaitSynced(i) => {
                    let forger = tail.iter().any(|s| match s {
                        Step::Start(f) => f.role == Role::Forger && !skipped.contains(&f),
                        _ => false,
                    });
                    let waited = if skipped.contains(&i) {
                        Err(lifecycle::not_started_no_forger(&i.name(), forger))
                    } else {
                        lifecycle::wait_synced(i, roles, sync_timeout, forger)
                    };
                    match waited {
                        Ok(waited) => say(waited.line(&i.name())),
                        // A relay this update started whose supervisor gave up on it during the
                        // wait is a failed start: the update is undone.
                        Err(reason) if started.contains(&i) && roles.given_up(i).is_some() => {
                            return Err(reason);
                        }
                        Err(reason) => return Ok(Some(reason)),
                    }
                }
                Step::Note(line) => say(line.clone()),
                Step::Stop(_) | Step::Start(_) => {}
            }
        }
        Ok(None)
    })();
    let left = |running: &[&Instance]| {
        let missing = stopped.iter().filter(|i| !running.contains(i));
        missing.map(|i| i.name()).collect::<Vec<_>>()
    };
    let mut reason = match run {
        Ok(None) => return Ok(()),
        Ok(Some(why)) => {
            let missing = tail.iter().filter_map(|s| match s {
                Step::Start(i) if !started.contains(&i) && !skipped.contains(&i) => Some(i.name()),
                _ => None,
            });
            return Err(fail(why, &missing.collect::<Vec<_>>()));
        }
        Err(why) if !swapped => format!("the binary was not replaced: {why}"),
        Err(why) => why,
    };
    if !reversible {
        return Err(fail(reason, &left(&started)));
    }
    if swapped {
        say(format!("{reason}: rolling back to the previous binary"));
        while let Some(i) = started.pop() {
            roles
                .stop(i)
                .map_err(|e| fail(format!("{reason}; then {e}"), &left(&started)))?;
        }
        if let Err(why) = ops.swap_back() {
            return Err(fail(
                format!("{reason}; the previous binary could not be put back: {why}"),
                &left(&[]),
            ));
        }
        say("put the previous binary back".to_owned());
        reason.push_str(": rolled back to the previous binary");
    }
    // A stopped service requested only for the new release must stay down. Continue
    // restoring other profiles even when one relay cannot come up or sync.
    for step in tail {
        let Step::Start(i) = step else { continue };
        if !stopped.contains(&i) {
            continue;
        }
        let restore = (|| {
            if i.role == Role::Forger {
                for step in tail {
                    if let Step::WaitSynced(relay) = step
                        && same_node(i, relay)
                        && (head.contains(&Step::Stop(relay.clone()))
                            || !tail.contains(&Step::Start(relay.clone())))
                    {
                        if skipped.contains(&relay)
                            || (stopped.contains(&relay) && !started.contains(&relay))
                        {
                            return Err(format!("{} did not restart", relay.name()));
                        }
                        let waited = lifecycle::wait_synced(relay, roles, sync_timeout, true)?;
                        if waited != lifecycle::Waited::Synced {
                            say(waited.line(&relay.name()));
                        }
                    }
                }
            }
            let row = roles.start(i).map_err(|e| e.to_string())?;
            verify(i, row, say)
        })();
        match restore {
            Ok(()) => started.push(i),
            Err(why) => reason.push_str(&format!("; after the rollback: {why}")),
        }
    }
    Err(fail(reason, &left(&started)))
}

/// The actual command of a unit, or the supervisor command with the requested passphrase file.
/// Refused for a unit whose files changed since its manager read them
/// ([`crate::systemctl::UnitNode::needs_reload`]): they do not say what it runs.
pub fn restart_argv(
    instance: &Instance,
    file: Option<&Path>,
) -> Result<Vec<OsString>, ProcessError> {
    let refused = |reason: String| ProcessError::Refused {
        name: instance.name(),
        reason,
    };
    if let Some(unit) = crate::systemctl::unit_of(instance)? {
        let file = unit
            .file
            .as_ref()
            .ok_or_else(|| refused(format!("the file of its unit {} is not found", unit.unit)))?;
        if unit.needs_reload() {
            let reload = match unit.scope {
                crate::supervisor::manager::Scope::User => "systemctl --user daemon-reload",
                crate::supervisor::manager::Scope::System => "sudo systemctl daemon-reload",
            };
            return Err(refused(format!(
                "the files of its unit {} changed since systemd read them (NeedDaemonReload=yes): run `{reload}` and try again",
                unit.unit
            )));
        }
        let argv = unit_exec_start(file, &unit.drop_in_paths()).map_err(refused)?;
        return Ok(argv.into_iter().map(Into::into).collect());
    }
    lifecycle::start_argv(instance, file)
}

/// Refuse `instance` unless the program its restart runs is the file at `target`.
pub fn check_program(instance: &Instance, target: &Path) -> Result<(), ProcessError> {
    let argv = restart_argv(instance, None)?;
    let program = argv
        .first()
        .map(Path::new)
        .ok_or_else(|| ProcessError::Refused {
            name: instance.name(),
            reason: "empty command line".into(),
        })?;
    if fs::canonicalize(program).is_ok_and(|path| path == target) {
        return Ok(());
    }
    Err(ProcessError::Refused {
        name: instance.name(),
        reason: format!(
            "runs {}, not {}: restart would start the old file",
            program.display(),
            target.display()
        ),
    })
}

/// The words of the `ExecStart=` line systemd runs for the unit whose file is `file`: the file,
/// then its drop-ins (those systemd lists, `listed`, and the `<file>.d/*.conf` beside the file, in
/// the order of their names), each `ExecStart=` line in turn, an empty one clearing the lines
/// before it. Refused when no line is left, or more than one (not one command).
pub fn unit_exec_start(file: &Path, listed: &[PathBuf]) -> Result<Vec<String>, String> {
    let mut lines: Vec<(PathBuf, String)> = Vec::new();
    for (path, value) in crate::systemctl::unit_lines(file, listed, "ExecStart")? {
        match value.trim().is_empty() {
            true => lines.clear(),
            false => lines.push((path, value)),
        }
    }
    match lines.as_slice() {
        [] => Err(format!(
            "{} has no ExecStart line, its drop-ins included",
            file.display()
        )),
        [(_, line)] => Ok(words(line)),
        _ => {
            let files = lines.iter().map(|(path, _)| path.display().to_string());
            let files: Vec<_> = files.collect();
            Err(format!(
                "{} has more than one ExecStart line, its drop-ins included ({}): add an empty `ExecStart=` before the one to run",
                file.display(),
                files.join(", ")
            ))
        }
    }
}

/// The words of the `ExecStart=` line of the unit text `unit`, unquoted as `service install` quotes
/// them (`"…"` with `\\` and `\"`, and `%%` and `$$` for `%` and `$`).
pub fn exec_start(unit: &str) -> Option<Vec<String>> {
    unit.lines()
        .find_map(|l| l.strip_prefix("ExecStart="))
        .map(words)
}

/// The words of an `ExecStart=` value, unquoted as [`exec_start`] says, a space or a tab between
/// two words, as systemd splits them.
fn words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut chars = line.trim().chars().peekable();
    while chars.peek().is_some() {
        let mut word = String::new();
        let quoted = chars.peek() == Some(&'"');
        if quoted {
            chars.next();
        }
        while let Some(c) = chars.next() {
            match c {
                '"' if quoted => break,
                ' ' | '\t' if !quoted => break,
                '\\' if quoted => word.extend(chars.next()),
                '%' | '$' if chars.peek() == Some(&c) => {
                    chars.next();
                    word.push(c);
                }
                c => word.push(c),
            }
        }
        if quoted || !word.is_empty() {
            words.push(word);
        }
        while chars.next_if(|c| matches!(c, ' ' | '\t')).is_some() {}
    }
    words
}

/// The processes of this user whose program is the file at `target` (each process's
/// `/proc/<pid>/exe`; another user's cannot be read, nor can a node's that holds keys and is not
/// dumpable, and neither is listed: the roles of a token not restarted are named apart).
pub fn users_of(target: &Path) -> Vec<u32> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut pids: Vec<u32> = entries
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .filter(|pid| fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|exe| exe == target))
        .collect();
    pids.sort_unstable();
    pids
}

/// An instant, taken when the binary is replaced.
#[derive(Debug, Clone, Copy)]
pub struct Mark(Instant);

impl Mark {
    /// Now.
    pub fn now() -> Mark {
        Mark(Instant::now())
    }

    /// The mark on the monotonic clock, in microseconds (the clock `Instant` reads, and systemd's
    /// `…TimestampMonotonic` too).
    fn monotonic_micros(self) -> Option<u64> {
        let now = Duration::from(nix::time::ClockId::CLOCK_MONOTONIC.now().ok()?);
        let at = now.checked_sub(self.0.elapsed())?;
        u64::try_from(at.as_micros()).ok()
    }
}

/// Whether the node `pid` that the unit `unit` runs started after `mark`, judged by the manager's
/// `answer` ([`crate::systemctl::UnitNode::main_start`]): the unit's main process is `pid`, and it
/// started after `mark`. Without an answer the check fails.
pub fn unit_started_after(
    answer: Option<(u32, u64)>,
    unit: &str,
    pid: u32,
    mark: Mark,
) -> Result<(), String> {
    let none = || {
        format!(
            "its process {pid} cannot be read, and its unit {unit} does not say when its main process started"
        )
    };
    let (main, started) = answer.ok_or_else(none)?;
    if main != pid {
        return Err(format!(
            "its process {pid} cannot be read, and its unit {unit} names another main process ({main})"
        ));
    }
    match mark.monotonic_micros() {
        Some(at) if started > at => Ok(()),
        Some(_) => Err(format!(
            "its process {pid} started before the binary was replaced, as its unit {unit} says"
        )),
        None => Err(none()),
    }
}

/// Whether the process `pid` started after `mark`, from its start time in `/proc/<pid>/stat`,
/// which its own user may read, but for a process that is not dumpable where `/proc` is mounted
/// with `hidepid` ([`runs_new_file`]).
pub fn started_after(pid: u32, mark: Mark) -> Result<(), String> {
    let age = process_table::from_proc(pid).map(|sample| sample.age);
    let age = age.map_err(|e| format!("its process {pid}: {e}"))?;
    let age = age.ok_or_else(|| format!("its process {pid}: its start time cannot be read"))?;
    // Allow for field 22 rounding down to a clock tick and the time between the two reads.
    match age <= mark.0.elapsed() + Duration::from_millis(50) {
        true => Ok(()),
        false => Err(format!(
            "its process {pid} started before the binary was replaced"
        )),
    }
}

/// Whether the started `instance`, whose node is the process `pid`, runs the file now at `target`,
/// decided without the node's own `/proc/<pid>/exe`, which a node that holds keys does not let its
/// user read: the node (and its supervisor, when it has one) started after `mark` (the
/// replacement), from the program its restart runs ([`check_program`]: its unit's `ExecStart` or the
/// command line its supervisor recorded), which is the file at `target`. Where `/proc` is mounted
/// with `hidepid`, such a node shows none of its `/proc` files to its user: a node that exists but
/// cannot be read is judged by its supervisor, its parent, which holds no keys and so is not
/// hidden: a supervisor that started after `mark` started its node after it too. A hidden node that
/// its unit runs, without a supervisor, is judged by the unit's manager ([`unit_started_after`]).
pub fn runs_new_file(
    instance: &Instance,
    pid: u32,
    target: &Path,
    mark: Mark,
) -> Result<(), String> {
    check_program(instance, target).map_err(|e| e.to_string())?;
    let supervisor = process::supervisor_pid(instance).ok().flatten();
    let hidden = process_table::from_proc(pid).is_err() && process::exists(pid);
    if hidden
        && supervisor.is_none()
        && let Ok(Some(unit)) = crate::systemctl::unit_of(instance)
    {
        return unit_started_after(unit.main_start(), &unit.unit, pid, mark);
    }
    let hidden = hidden && supervisor.is_some();
    let node = (!hidden).then_some(pid);
    for pid in node.into_iter().chain(supervisor) {
        started_after(pid, mark)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A unit's main process that started after the mark is the started node; one that started
    /// before it, another main process and no answer are each refused.
    #[test]
    fn a_hidden_node_under_its_unit_is_judged_by_its_managers_answer() {
        let mark = Mark::now();
        let at = mark.monotonic_micros().unwrap();
        let unit = "heartwood-testnet-relay.service";
        assert_eq!(
            unit_started_after(Some((53, at + 1_000)), unit, 53, mark),
            Ok(())
        );
        let early = unit_started_after(Some((53, at - 1_000)), unit, 53, mark).unwrap_err();
        assert!(
            early.contains("started before the binary was replaced"),
            "{early}"
        );
        let other = unit_started_after(Some((54, at + 1_000)), unit, 53, mark).unwrap_err();
        assert!(other.contains("names another main process (54)"), "{other}");
        let none = unit_started_after(None, unit, 53, mark).unwrap_err();
        assert!(
            none.contains("does not say when its main process started"),
            "{none}"
        );
    }
}
