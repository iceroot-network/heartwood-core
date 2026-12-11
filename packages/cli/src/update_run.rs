//! The restart side of `heartwood update`: which running roles it restarts, the checks it makes
//! before anything is stopped, the order, and the rollback.
//!
//! - **Which roles.** Only roles that run now, and only those the operator chose (`--restart`, a
//!   `--restart-<role>`, or a yes to each question): a forger that does not run is never started,
//!   unless an update that was meant to run it left it stopped (below).
//!   A chosen relay or core takes with it the running forger of its node (its token on its
//!   network), which stops before it and starts after its sync; a forger chosen without its relay or
//!   core starts again only once that running relay or core is synced ([`plan`]).
//! - **Before anything stops.** Each chosen role's restart must run the file being replaced: the
//!   program its supervisor recorded, or its unit's `ExecStart` program ([`check_program`]).
//!   Otherwise the restart would start the old file, and the update is refused.
//! - **Order** ([`execute`]): stop the forgers, the indexers, then the relays and cores, each
//!   confirmed by its locks; replace the binary; start the relays and cores, each checked to run the
//!   new file ([`runs_new_file`], which never reads a node's `/proc/<pid>/exe`); wait for their sync when a forger follows; start the indexers and the
//!   forgers, each checked the same way. A stop that fails ends the run before the binary is
//!   replaced; a sync that does not come leaves the forgers stopped.
//! - **Read again at the stop.** The plan is made from the running state read before the lock, the
//!   download and the question; each stop reads it again. A role its stop finds already stopped
//!   (stopped by another hand since, such as a forger moved to another machine) is not started by
//!   the run, and no forger starts after a relay or core left so: only a role this run stopped
//!   starts again.
//! - **Roles that ran before.** The names of the roles an update meant to run on the new binary
//!   are kept in `<update dir>/running-before` ([`record`], [`recorded`]) from before its first
//!   stop, and only those still stopped after the run stay in it. A later run (`update --rollback
//!   --restart`, after a failed update left the forger stopped) takes the recorded roles that do
//!   not run among the roles it restarts ([`revive`]): they are started, not stopped first
//!   ([`plan_reviving`]).
//! - **Rollback.** A relay or core that does not start on the new file is stopped again, the
//!   previous binary is put back, and the same starts run on it; its forger starts only once it is
//!   synced again. A forger or an indexer that does not start on the new file, or a sync that does
//!   not come, leaves the new binary installed: the error says to run `update --rollback --restart`. A rollback (`update --rollback`) keeps the binary it replaces, so that this
//!   undoing puts it back, and the roles that ran before run again on it.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::errors::ProcessError;
use crate::lifecycle::{self, Known, Lifecycle, RunError, Step};
use crate::process::{self, Stopped};
use crate::process_table;
use crate::seams::{Instance, Role};

/// Which running roles `update` restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Restart {
    /// `--restart`: every running role.
    pub all: bool,
    /// `--restart-<role>` (or a yes to the question for it): these roles.
    pub roles: Vec<Role>,
}

impl Restart {
    /// Whether `role` is chosen.
    pub fn takes(&self, role: Role) -> bool {
        self.all || self.roles.contains(&role)
    }
}

/// Whether `a` and `b` are roles of one node: the same token on the same network.
fn same_node(a: &Instance, b: &Instance) -> bool {
    a.token == b.token && a.network == b.network
}

fn serves_chain(role: Role) -> bool {
    matches!(role, Role::Relay | Role::Core)
}

/// The running roles among `known` that `restart` chooses, and the running forger of each chosen
/// relay or core: a relay never stops under its running forger.
pub fn chosen(known: &[Known], restart: &Restart) -> Vec<Known> {
    let picked = |k: &&Known| k.running && restart.takes(k.instance.role);
    let picked: Vec<Known> = known.iter().filter(picked).cloned().collect();
    let chain_of = |k: &Known| {
        let chain =
            |p: &Known| serves_chain(p.instance.role) && same_node(&p.instance, &k.instance);
        picked.iter().any(chain)
    };
    let pulled = known.iter().filter(|k| {
        k.running && k.instance.role == Role::Forger && !picked.contains(k) && chain_of(k)
    });
    let pulled: Vec<Known> = pulled.cloned().collect();
    picked.into_iter().chain(pulled).collect()
}

/// The steps of the restart of `chosen` (roles that run) among `known`: [`lifecycle::plan_restart`],
/// whose stops come first and whose starts follow, a forger last and after its relay's sync. A
/// forger restarted without its relay or core waits for that one's sync too, when it runs.
pub fn plan(known: &[Known], chosen: &[Known]) -> Vec<Step> {
    let running: Vec<Known> = chosen.iter().filter(|k| k.running).cloned().collect();
    let mut steps = lifecycle::plan_restart(&running);
    let forgers: Vec<&Known> = (running.iter())
        .filter(|k| k.instance.role == Role::Forger)
        .collect();
    let waits = known.iter().filter(|k| {
        let of_forger = forgers.iter().any(|f| same_node(&f.instance, &k.instance));
        k.running && serves_chain(k.instance.role) && !running.contains(k) && of_forger
    });
    let waits: Vec<Step> = waits
        .map(|k| Step::WaitSynced(k.instance.clone()))
        .collect();
    let first_forger = |s: &Step| matches!(s, Step::Start(i) if i.role == Role::Forger);
    let at = steps.iter().position(first_forger).unwrap_or(steps.len());
    steps.splice(at..at, waits);
    steps
}

/// The file in the update directory that names the roles an update meant to run.
const RUNNING_BEFORE: &str = "running-before";

/// The names of the roles an earlier update meant to run and left stopped (none when the file is
/// missing or unreadable).
pub fn recorded(update_dir: &Path) -> Vec<String> {
    let text = fs::read_to_string(update_dir.join(RUNNING_BEFORE)).unwrap_or_default();
    let names = text.lines().map(str::trim).filter(|line| !line.is_empty());
    names.map(str::to_owned).collect()
}

/// Keep `names` as the roles that [`recorded`] gives, replacing the file as a whole (no file for
/// no names).
pub fn record(update_dir: &Path, names: &[String]) -> std::io::Result<()> {
    let path = update_dir.join(RUNNING_BEFORE);
    if names.is_empty() {
        return match fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    let temp = update_dir.join(format!(".{RUNNING_BEFORE}.{}", std::process::id()));
    fs::write(&temp, format!("{}\n", names.join("\n")))?;
    fs::rename(&temp, &path)
}

/// `known` with the roles that `recorded` names and that do not run marked as running, and the
/// names of those roles: planned as running, they are chosen and started again like the rest.
pub fn revive(known: &[Known], recorded: &[String]) -> (Vec<Known>, Vec<String>) {
    let back = |k: &Known| !k.running && recorded.contains(&k.instance.name());
    let names = known.iter().filter(|k| back(k));
    let names = names.map(|k| k.instance.name()).collect();
    let known = known.iter().map(|k| Known {
        running: k.running || back(k),
        ..k.clone()
    });
    (known.collect(), names)
}

/// [`plan`], without the stop of each role in `revived` (the names [`revive`] gives): it does not
/// run, and a stop that found it stopped would leave it stopped as another hand's.
pub fn plan_reviving(known: &[Known], chosen: &[Known], revived: &[String]) -> Vec<Step> {
    let mut steps = plan(known, chosen);
    steps.retain(|s| !matches!(s, Step::Stop(i) if revived.contains(&i.name())));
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
pub trait UpdateOps: Lifecycle {
    /// Replace the binary with the new release.
    fn swap(&self) -> Result<(), String>;

    /// Put the previous binary back.
    fn swap_back(&self) -> Result<(), String>;

    /// Whether the started `instance` (its process `pid`, when known) runs the file now at the
    /// replaced path.
    fn runs_target(&self, instance: &Instance, pid: Option<u32>) -> Result<(), String>;
}

/// A failed start phase.
struct Failure {
    reason: String,
    /// A relay or core failed: the new binary does not run.
    chain: bool,
}

/// Run `steps` ([`plan`]) around the replacement of the binary, each line said through `say`.
/// Every start is checked first; a failed stop ends the run before the replacement; a relay or core
/// that does not start on the new file is rolled back.
pub fn execute(
    steps: &[Step],
    ops: &dyn UpdateOps,
    sync_timeout: Duration,
    say: &mut dyn FnMut(String),
) -> Result<(), RunError> {
    let fail = |reason: String, left: &[String]| RunError {
        reason,
        left_stopped: left.to_vec(),
    };
    for step in steps {
        if let Step::Start(instance) = step {
            ops.check_start(instance)
                .map_err(|e| fail(format!("{e}: nothing was stopped or replaced"), &[]))?;
        }
    }
    lifecycle::check_wants(steps, ops)
        .map_err(|e| fail(format!("{e}: nothing was stopped or replaced"), &[]))?;
    let split = steps
        .iter()
        .position(|s| matches!(s, Step::Start(_) | Step::WaitSynced(_)))
        .unwrap_or(steps.len());
    let (head, tail) = steps.split_at(split);
    let mut left: Vec<String> = Vec::new();
    let mut not_ours: Vec<String> = Vec::new();
    for step in head {
        match step {
            Step::Note(line) => say(line.clone()),
            Step::Stop(instance) => match ops.stop(instance) {
                Ok(Stopped::Now) => {
                    say(lifecycle::stopped(&instance.name()));
                    left.push(instance.name());
                }
                Ok(Stopped::Already) => {
                    say(lifecycle::already_stopped(&instance.name()));
                    not_ours.push(instance.name());
                }
                Err(e) => {
                    let reason = format!("{e}: the binary was not replaced");
                    return Err(fail(reason, &left));
                }
            },
            Step::Start(_) | Step::WaitSynced(_) => {}
        }
    }
    if let Err(why) = ops.swap() {
        let reason = format!("the binary was not replaced: {why}");
        say(format!("{reason}; starting the stopped roles again on it"));
        let again = start_phase(tail, &not_ours, ops, sync_timeout, say, &mut left);
        let reason = match again {
            Ok(()) => reason,
            Err(failure) => format!("{reason}; then {}", failure.reason),
        };
        return Err(fail(reason, &left));
    }
    let failure = match start_phase(tail, &not_ours, ops, sync_timeout, say, &mut left) {
        Ok(()) => return Ok(()),
        Err(failure) if !failure.chain => {
            // The new binary is installed and a role (a forger, an indexer, or a sync that did not
            // come) is left stopped: say how to go back, as the relay's rollback does by itself.
            let reason = format!(
                "{}; the new binary is installed: `heartwood update --rollback --restart` puts the previous one back",
                failure.reason
            );
            return Err(fail(reason, &left));
        }
        Err(failure) => failure.reason,
    };
    // A relay or core did not come up on the new file: stop what this run started, put the
    // previous binary back and start the same roles on it.
    say(format!("{failure}: rolling back to the previous binary"));
    let mut started: Vec<&Instance> = tail
        .iter()
        .filter_map(|s| match s {
            Step::Start(i) if !left.contains(&i.name()) && !not_ours.contains(&i.name()) => Some(i),
            _ => None,
        })
        .collect();
    started.reverse();
    for instance in started {
        match ops.stop(instance) {
            Ok(_) => left.push(instance.name()),
            Err(e) => return Err(fail(format!("{failure}; then {e}"), &left)),
        }
    }
    if let Err(why) = ops.swap_back() {
        let reason = format!("{failure}; the previous binary could not be put back: {why}");
        return Err(fail(reason, &left));
    }
    say("put the previous binary back".to_owned());
    let reason = match start_phase(tail, &not_ours, ops, sync_timeout, say, &mut left) {
        Ok(()) => format!("{failure}: rolled back to the previous binary"),
        Err(again) => format!("{failure}; after the rollback: {}", again.reason),
    };
    Err(fail(reason, &left))
}

/// Run the starts and sync waits of `tail`, each started process checked to run the file at the
/// replaced path; `left` loses each role started and gains the roles a failure leaves stopped. A
/// role in `not_ours` (found already stopped at its stop) is not started, and a sync wait for one
/// fails at once.
fn start_phase(
    tail: &[Step],
    not_ours: &[String],
    ops: &dyn UpdateOps,
    sync_timeout: Duration,
    say: &mut dyn FnMut(String),
    left: &mut Vec<String>,
) -> Result<(), Failure> {
    for (at, step) in tail.iter().enumerate() {
        match step {
            Step::Note(line) => say(line.clone()),
            Step::Stop(_) => {}
            Step::Start(instance) if not_ours.contains(&instance.name()) => {
                say(lifecycle::stopped_by_another(&instance.name()));
            }
            Step::Start(instance) => {
                let chain = matches!(instance.role, Role::Relay | Role::Core);
                let name = instance.name();
                let row = ops.start(instance).map_err(|e| Failure {
                    reason: e.to_string(),
                    chain,
                })?;
                left.retain(|n| *n != name);
                say(lifecycle::started(&row.name, row.pid, ops.how(instance)));
                if let Err(why) = ops.runs_target(instance, row.pid) {
                    let reason = format!("{name}: {why}");
                    return Err(Failure { reason, chain });
                }
            }
            Step::WaitSynced(instance) => {
                let forger = tail.iter().skip(at + 1).any(|s| match s {
                    Step::Start(i) => i.role == Role::Forger && !not_ours.contains(&i.name()),
                    _ => false,
                });
                let waited = match not_ours.contains(&instance.name()) {
                    true => Err(lifecycle::not_started_no_forger(&instance.name(), forger)),
                    false => lifecycle::wait_synced(instance, ops, sync_timeout, forger),
                };
                if let Err(reason) = waited {
                    let rest = tail.iter().skip(at + 1).filter_map(|s| match s {
                        Step::Start(i) if !not_ours.contains(&i.name()) => Some(i.name()),
                        _ => None,
                    });
                    let rest: Vec<String> = rest.filter(|n| !left.contains(n)).collect();
                    left.extend(rest);
                    let chain = false;
                    return Err(Failure { reason, chain });
                }
                say(format!("synced: {}", instance.name()));
            }
        }
    }
    Ok(())
}

/// The program a restart of `instance` runs: its unit's `ExecStart` program, or the program of the
/// command line its supervisor recorded (refused as its own `restart` refuses it).
pub fn restart_program(instance: &Instance) -> Result<PathBuf, ProcessError> {
    let refused = |reason: String| ProcessError::Refused {
        name: instance.name(),
        reason,
    };
    if let Some(unit) = crate::systemctl::unit_of(instance)? {
        let file = unit
            .file
            .ok_or_else(|| refused(format!("the file of its unit {} is not found", unit.unit)))?;
        let text =
            fs::read_to_string(&file).map_err(|e| refused(format!("{}: {e}", file.display())))?;
        let argv = exec_start(&text)
            .ok_or_else(|| refused(format!("{} has no ExecStart line", file.display())))?;
        return argv
            .into_iter()
            .next()
            .map(PathBuf::from)
            .ok_or_else(|| refused(format!("the ExecStart line of {} is empty", file.display())));
    }
    let argv = process::recorded_start(instance)?;
    argv.into_iter()
        .next()
        .map(PathBuf::from)
        .ok_or_else(|| refused("no command line was recorded".to_owned()))
}

/// Refuse `instance` unless the program its restart runs is the file at `target`.
pub fn check_program(instance: &Instance, target: &Path) -> Result<(), ProcessError> {
    let program = restart_program(instance)?;
    if fs::canonicalize(&program).is_ok_and(|path| path == target) {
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

/// The words of the `ExecStart=` line of the unit text `unit`, unquoted as `service install` quotes
/// them (`"…"` with `\\` and `\"`, and `%%` and `$$` for `%` and `$`).
pub fn exec_start(unit: &str) -> Option<Vec<String>> {
    let line = unit.lines().find_map(|l| l.strip_prefix("ExecStart="))?;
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
                ' ' if !quoted => break,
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
        while chars.peek() == Some(&' ') {
            chars.next();
        }
    }
    Some(words)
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
}

/// Whether the process `pid` started after `mark`, from its start time in `/proc/<pid>/stat`,
/// which its own user may always read.
pub fn started_after(pid: u32, mark: Mark) -> Result<(), String> {
    let age = process_table::from_proc(pid).map(|sample| sample.age);
    let age = age.map_err(|e| format!("its process {pid}: {e}"))?;
    let age = age.ok_or_else(|| format!("its process {pid}: its start time cannot be read"))?;
    // /proc counts in hundredths of a second, twice (the process's start, the uptime).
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
/// command line its supervisor recorded), which is the file at `target`.
pub fn runs_new_file(
    instance: &Instance,
    pid: u32,
    target: &Path,
    mark: Mark,
) -> Result<(), String> {
    check_program(instance, target).map_err(|e| e.to_string())?;
    let supervisor = process::supervisor_pid(instance).ok().flatten();
    for pid in std::iter::once(pid).chain(supervisor) {
        started_after(pid, mark)?;
    }
    Ok(())
}
