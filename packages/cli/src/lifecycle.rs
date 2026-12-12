//! Several roles at once: the plan and the order of the `all` group (`start all`, `stop all`,
//! `restart all`) and of the restart that `update` makes, and the lines they print.
//!
//! - A role is **known** for one token and network when it has a supervisor's state file, a
//!   service manager's record or an installed unit, or runs ([`known`]). A role whose locks a
//!   running core or indexer of its token holds (a core holds its relay's and its forger's, an
//!   indexer its relay's) is part of that process and no role of its own ([`without_held`]).
//! - **Stop order**: forgers, then indexers, then relays and cores. **Start order**: relays and
//!   cores, then the wait for their sync, then indexers, then forgers.
//! - **The forger rule.** A leftover state file is enough to make a forger known, and the usual
//!   leftover is a validator moved to another machine: `start all` starts no forger, and no core
//!   (which forges), unless asked ([`plan_start`] with `forger`). `restart all` starts again only
//!   the roles it stopped itself, and a forger only after its relays are synced
//!   ([`plan_restart`]). The running state the plan was made from is read again by each stop: a
//!   role found already stopped there (stopped by another hand since, such as a forger moved to
//!   another machine) is not started, and no forger starts after a relay or core left so.
//! - **Relay or core.** They never run together. When both have state and neither runs,
//!   `start all` takes the one that stands (it has a unit, or its last run did not end `errored`)
//!   when only one does, else the one started last; with no start time for either it refuses. A role that
//!   cannot run beside the one taken (or the one running) is said and left: a split forger beside a
//!   core, an indexer beside a relay or a core.
//! - Every start is checked before any role is stopped or started ([`Lifecycle::check_start`]):
//!   a role that runs starts again only as its own `restart` would start it ([`start_argv`]), and a
//!   failed step ends the run, naming the roles it left stopped.

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::errors::{InstanceError, ProcessError};
use crate::instance::InstanceFlags;
use crate::process::{self, Stopped};
use crate::seams::{Instance, Role, StatusRow};
use crate::supervisor::signals::is_locked;
use crate::supervisor::state::SupervisorState;

/// How long `start all` and `restart all` wait for a relay's sync by default.
pub const SYNC_TIMEOUT: Duration = Duration::from_secs(600);

/// The longest `--sync-timeout`: a week.
pub const MAX_SYNC_TIMEOUT: Duration = Duration::from_secs(7 * 24 * 3600);

/// How often a sync wait reads the relay.
pub const SYNC_POLL: Duration = Duration::from_secs(2);

/// One known role: its instance, whether it runs, and when its supervisor last started it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    /// The instance.
    pub instance: Instance,
    /// Whether a node of it runs.
    pub running: bool,
    /// When its node last started, in Unix milliseconds, as its state file says.
    pub started_at_ms: Option<i64>,
    /// Whether it is a role that stands: it runs, has a unit, or its supervisor's last run did not
    /// end `errored`. The relay or core tie-break prefers one that stands.
    pub standing: bool,
}

/// One step of a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Stop the role and see both of its locks released; a role that is not running is left so.
    Stop(Instance),
    /// Start the role with the command line it last ran.
    Start(Instance),
    /// Wait until the relay or core is synced.
    WaitSynced(Instance),
    /// A line for the operator: a role left alone, and why.
    Note(String),
}

/// A plan that cannot be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    /// A relay and a core of one token both have state, neither runs, and neither has a start
    /// time.
    #[error("both {relay} and {core} have state and neither has a start time: name one")]
    RelayAndCore {
        /// The relay's name.
        relay: String,
        /// The core's name.
        core: String,
    },
    /// `--forger` without the sync wait.
    #[error("--no-wait cannot go with --forger: a forger starts only after its relay is synced")]
    ForgerWithoutWait,
    /// `log all`.
    #[error("log takes one role: name it, as in `heartwood log relay`")]
    OneRoleOnly,
}

/// A run of a plan that stopped at a failed step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunError {
    /// What failed.
    pub reason: String,
    /// The roles this run stopped and did not start again.
    pub left_stopped: Vec<String>,
    /// Commands to recover forgers left stopped after their relays are synced.
    pub forger_recovery: Vec<String>,
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)?;
        if !self.left_stopped.is_empty() {
            write!(f, "\nleft stopped: {}", self.left_stopped.join(", "))?;
        }
        for command in &self.forger_recovery {
            write!(
                f,
                "\nOnce its relay is synced, start the forger with `{command}`."
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for RunError {}

/// The process operations a plan runs on, implemented by the binary (a recording fake in tests).
pub trait Lifecycle {
    /// The checks a start of `instance` makes (its keys, its passphrase file, its recorded command
    /// line), made before any role is stopped or started; `Err` refuses the whole run.
    fn check_start(&self, instance: &Instance) -> Result<(), ProcessError>;

    /// Stop `instance` and see both of its locks released.
    fn stop(&self, instance: &Instance) -> Result<Stopped, ProcessError>;

    /// Start `instance` as a daemon with the command line it last ran; its row once started.
    fn start(&self, instance: &Instance) -> Result<StatusRow, ProcessError>;

    /// Whether the relay or core `instance` is synced; `Err` when it cannot be read (yet).
    fn synced(&self, instance: &Instance) -> Result<bool, String>;

    /// Why the sync of `instance` can never be read (it serves no API), when that is so: a wait
    /// for it then fails at once instead of at its timeout.
    fn sync_unreadable(&self, _instance: &Instance) -> Option<String> {
        None
    }

    /// How `instance` is started: `supervisor`, or `systemd` for a node its unit runs.
    fn how(&self, _instance: &Instance) -> &'static str {
        "supervisor"
    }

    /// The relay that the unit of the forger `instance` wants and that does not run, when that is
    /// so: the manager starts it with the forger, which then does not wait for its sync.
    fn wants_stopped(&self, _instance: &Instance) -> Option<Instance> {
        None
    }

    /// Wait `pause` (a fake does not).
    fn pause(&self, pause: Duration) {
        std::thread::sleep(pause);
    }
}

/// The stop rank of `role`: forgers first, relays and cores last.
fn stop_rank(role: Role) -> u8 {
    match role {
        Role::Forger => 0,
        Role::Indexer => 1,
        Role::Relay | Role::Core => 2,
    }
}

/// Whether `role` serves a chain that a forger needs synced.
fn serves_chain(role: Role) -> bool {
    matches!(role, Role::Relay | Role::Core)
}

/// The four role instances of each of `tokens` (the default token, or config.json's, when none is
/// given) on `network`, resolved with the process's environment, home and working directory.
pub fn instances(tokens: &[String], network: Option<&str>) -> Result<Vec<Instance>, InstanceError> {
    let env = |name: &str| std::env::var(name).ok();
    let (home, cwd) = (std::env::home_dir(), std::env::current_dir());
    let (home, cwd) = (home.unwrap_or_default(), cwd.unwrap_or_default());
    // A token given twice (from the configuration and the command line) is one token.
    let mut once: Vec<&String> = Vec::new();
    for token in tokens {
        if !once.contains(&token) {
            once.push(token);
        }
    }
    let tokens: Vec<Option<String>> = match once.is_empty() {
        true => vec![None],
        false => once.into_iter().cloned().map(Some).collect(),
    };
    let mut found = Vec::new();
    for token in tokens {
        let network = network.map(str::to_owned);
        let flags = InstanceFlags { token, network };
        for role in Role::ALL {
            found.push(crate::instance::resolve(role, &flags, &env, &home, &cwd)?);
        }
    }
    Ok(found)
}

/// The status rows of the known roles among `instances`; the first relay's (stopped) row when
/// none is known, so a bare `status` always shows a row.
pub fn status_rows(instances: &[Instance]) -> Result<Vec<StatusRow>, ProcessError> {
    let mut rows = Vec::new();
    for k in known_of(instances)? {
        rows.push(process::status(&k.instance)?);
    }
    if let (true, Some(relay)) = (
        rows.is_empty(),
        instances.iter().find(|i| i.role == Role::Relay),
    ) {
        rows.push(process::status(relay)?);
    }
    Ok(rows)
}

/// The node command line that starts `instance` again: the one it last ran, with
/// `passphrase_file` as its `--passphrase-file` when given. A role that runs gets the refusals of
/// its own `restart` ([`process::recorded_start`]: no supervisor, a service manager, a supervisor in
/// the foreground); a stopped one gets the command line it last ran, or, when none was recorded (one
/// never started by the supervisor here), the plain `<this program> <role> run --token T --network N`
/// of `heartwood <role> start`; it is refused when a unit is installed for it, or its recorded
/// program is no longer on disk.
pub fn start_argv(
    instance: &Instance,
    passphrase_file: Option<&Path>,
) -> Result<Vec<OsString>, ProcessError> {
    let argv = match process::status(instance)?.status.is_running() {
        true => process::recorded_start(instance)?,
        false => stopped_argv(instance)?,
    };
    Ok(match passphrase_file {
        Some(file) => with_passphrase_file(&argv, file),
        None => argv,
    })
}

/// The command line the stopped `instance` last ran, as [`start_argv`] refuses it.
fn stopped_argv(instance: &Instance) -> Result<Vec<OsString>, ProcessError> {
    let refused = |reason: String| ProcessError::Refused {
        name: instance.name(),
        reason,
    };
    let role = instance.role;
    let Some(argv) = process::recorded_argv(instance)? else {
        if let Some(unit) = crate::service::installed_unit(instance) {
            let unit = unit.display();
            return Err(refused(format!(
                "it has a systemd unit ({unit}): use systemctl"
            )));
        }
        // Never started by the supervisor (a role moved from a unit, or known by an old record):
        // the command `heartwood <role> start` runs with no flags, here this program.
        let program = std::env::current_exe().map_err(|e| refused(format!("this program: {e}")))?;
        let (token, network) = (&instance.token, &instance.network);
        let run = [
            role.name(),
            "run",
            "--token",
            token.as_str(),
            "--network",
            network.as_str(),
        ];
        return Ok(std::iter::once(program.into_os_string())
            .chain(run.map(OsString::from))
            .collect());
    };
    if let Some(program) = argv.first().map(Path::new)
        && !program.is_file()
    {
        let program = program.display();
        return Err(refused(format!(
            "its recorded program {program} is no longer there: start it with `heartwood {role} start`"
        )));
    }
    Ok(argv)
}

/// The value of `flag` in `argv`, as `--flag value` or `--flag=value`.
pub fn flag_value(argv: &[OsString], flag: &str) -> Option<PathBuf> {
    let joined = format!("{flag}=");
    let mut words = argv.iter();
    while let Some(word) = words.next() {
        let text = word.to_str();
        if text == Some(flag) {
            return words.next().map(PathBuf::from);
        }
        if let Some(value) = text.and_then(|t| t.strip_prefix(&joined)) {
            return Some(PathBuf::from(value));
        }
    }
    None
}

/// `argv` with its `--passphrase-file` set to `file` (made absolute), any it had replaced.
pub fn with_passphrase_file(argv: &[OsString], file: &Path) -> Vec<OsString> {
    let flag = "--passphrase-file";
    let mut out = Vec::new();
    let mut words = argv.iter();
    while let Some(word) = words.next() {
        match word.to_str() {
            Some(text) if text == flag => {
                words.next();
            }
            Some(text) if text.starts_with("--passphrase-file=") => {}
            _ => out.push(word.clone()),
        }
    }
    let file = std::path::absolute(file).unwrap_or_else(|_| file.to_path_buf());
    out.extend([flag.into(), file.into_os_string()]);
    out
}

/// Stop `instance` ([`process::stop_if_running`]) and confirm that neither its node's lock nor
/// its supervisor's is held any more.
pub fn stop_confirmed(instance: &Instance) -> Result<Stopped, ProcessError> {
    let stopped = process::stop_if_running(instance)?;
    if is_locked(&instance.lock_path())? || is_locked(&instance.supervisor_lock_path())? {
        let reason = "still holds its lock after the stop".to_owned();
        let name = instance.name();
        return Err(ProcessError::Refused { name, reason });
    }
    Ok(stopped)
}

/// The known roles of `token` and `network` among `instances` (the four roles of one instance),
/// read from their run directories: [`known`] of each, [`without_held`].
pub fn known_of(instances: &[Instance]) -> Result<Vec<Known>, ProcessError> {
    let mut found = Vec::new();
    for instance in instances {
        found.extend(known(instance)?);
    }
    Ok(without_held(&found))
}

/// `known` without the roles whose locks a running core or indexer of their token and network
/// holds ([`Role::also_locks`]): such a role reads as running, but its process is the core or the
/// indexer, and its own state file, if any, is an earlier run's, whose pid is not to be signalled.
pub fn without_held(known: &[Known]) -> Vec<Known> {
    let held = |k: &Known| {
        known.iter().any(|holder| {
            let i = &holder.instance;
            holder.running
                && (&i.token, &i.network) == (&k.instance.token, &k.instance.network)
                && i.role.also_locks().contains(&k.instance.role)
        })
    };
    known.iter().filter(|k| !held(k)).cloned().collect()
}

/// `instance` as a known role, when it has a state file, a service manager's record or an
/// installed unit, or runs.
pub fn known(instance: &Instance) -> Result<Option<Known>, ProcessError> {
    let state = SupervisorState::read(&instance.state_path())?;
    let unit = crate::service::installed_unit(instance).is_some();
    let running = crate::process::status(instance)?.status.is_running();
    if state.is_none() && !instance.manager_path().exists() && !unit && !running {
        return Ok(None);
    }
    let errored = |s: &SupervisorState| s.status == crate::seams::SupervisedStatus::Errored;
    let standing = running || unit || state.as_ref().is_some_and(|s| !errored(s));
    let started_at_ms = state.and_then(|state| state.started_at_ms);
    let instance = instance.clone();
    Ok(Some(Known {
        instance,
        running,
        started_at_ms,
        standing,
    }))
}

/// `stop all`: every known role, in stop order (stable within a rank).
pub fn plan_stop(known: &[Known]) -> Vec<Step> {
    let mut roles: Vec<&Known> = known.iter().collect();
    roles.sort_by_key(|k| stop_rank(k.instance.role));
    roles
        .into_iter()
        .map(|k| Step::Stop(k.instance.clone()))
        .collect()
}

/// `start all`: the stopped relay or core of each token, the wait for its sync when `wait`, then
/// the stopped indexers, then, only when `forger` is given, the stopped forgers (a core, which
/// forges, also only with `forger`). A role that runs is said to first, and so is one left stopped,
/// after the relay or core starts and before the wait for its sync: a forger without `forger`, and
/// a role that cannot run beside its token's relay or core (a split forger beside a core, an
/// indexer beside either). A running relay or core is waited for only when a forger of its token
/// starts after it.
pub fn plan_start(known: &[Known], forger: bool, wait: bool) -> Result<Vec<Step>, PlanError> {
    if forger && !wait {
        return Err(PlanError::ForgerWithoutWait);
    }
    let (mut notes, mut chains, mut waits) = (vec![], vec![], vec![]);
    // What is left stopped is said after the relay or core starts, before its sync is waited for.
    let mut left = vec![];
    let (mut indexers, mut forgers) = (vec![], vec![]);
    for k in known.iter().filter(|k| k.running) {
        notes.push(Step::Note(format!(
            "already running: {}",
            k.instance.name()
        )));
    }
    for token in tokens(known) {
        let token = token.as_str();
        let of = |role: Role| {
            known
                .iter()
                .find(|k| k.instance.token == token && k.instance.role == role)
        };
        let (relay, core) = (of(Role::Relay), of(Role::Core));
        let running = [relay, core].into_iter().flatten().find(|k| k.running);
        let picked = match (relay, core) {
            _ if running.is_some() => None,
            (Some(relay), Some(core)) => Some(last_started(relay, core)?),
            (relay, core) => relay.or(core),
        };
        let mut started = None;
        match picked {
            Some(core) if core.instance.role == Role::Core && !forger => {
                let name = core.instance.name();
                let relay = relay.map_or_else(String::new, |relay| {
                    let relay = relay.instance.name();
                    format!(" (it ran after {relay}: `heartwood start relay` starts the relay)")
                });
                let why = "a core forges; pass --forger to start it";
                left.push(Step::Note(format!("not started: {name}: {why}{relay}")));
            }
            Some(chain) => {
                chains.push(Step::Start(chain.instance.clone()));
                started = Some(chain);
            }
            None => {}
        }
        // The role that holds this token's chain, running or picked: what a split forger and an
        // indexer must not run beside.
        let chain = running.or(picked);
        let mut forger_starts = false;
        let stopped = |role: Role| {
            let of = move |k: &&Known| k.instance.token == token && k.instance.role == role;
            known.iter().filter(of).filter(|k| !k.running)
        };
        for k in stopped(Role::Indexer).chain(stopped(Role::Forger)) {
            let (name, role) = (k.instance.name(), k.instance.role);
            let beside = chain.filter(|c| role == Role::Indexer || c.instance.role == Role::Core);
            match beside {
                Some(c) => {
                    let c = c.instance.name();
                    left.push(Step::Note(format!(
                        "not started: {name}: it cannot run beside {c}"
                    )));
                }
                None if role == Role::Forger && !forger => {
                    let why = "pass --forger to start it";
                    left.push(Step::Note(format!("forger not started: {name}: {why}")));
                }
                None if role == Role::Forger => {
                    forgers.push(Step::Start(k.instance.clone()));
                    forger_starts = true;
                }
                None => indexers.push(Step::Start(k.instance.clone())),
            }
        }
        let synced = started.or(running.filter(|_| forger_starts));
        if let Some(chain) = synced.filter(|_| wait) {
            waits.push(Step::WaitSynced(chain.instance.clone()));
        }
    }
    Ok([notes, chains, left, waits, indexers, forgers].concat())
}

/// `restart all`: the roles that run now, stopped in stop order, then started again in start
/// order, a forger only after the relays and cores it was stopped with are synced. A known role
/// that does not run is left stopped.
pub fn plan_restart(known: &[Known]) -> Vec<Step> {
    let running: Vec<&Known> = known.iter().filter(|k| k.running).collect();
    let mut steps: Vec<Step> = known
        .iter()
        .filter(|k| !k.running)
        .map(|k| Step::Note(format!("not running, left stopped: {}", k.instance.name())))
        .collect();
    let mut stops: Vec<&Known> = running.clone();
    stops.sort_by_key(|k| stop_rank(k.instance.role));
    steps.extend(stops.iter().map(|k| Step::Stop(k.instance.clone())));
    let chains = running.iter().filter(|k| serves_chain(k.instance.role));
    steps.extend(chains.clone().map(|k| Step::Start(k.instance.clone())));
    let forgers = running.iter().filter(|k| k.instance.role == Role::Forger);
    if forgers.clone().next().is_some() {
        steps.extend(chains.map(|k| Step::WaitSynced(k.instance.clone())));
    }
    let indexers = running.iter().filter(|k| k.instance.role == Role::Indexer);
    steps.extend(indexers.map(|k| Step::Start(k.instance.clone())));
    steps.extend(forgers.map(|k| Step::Start(k.instance.clone())));
    steps
}

/// The tokens of `known`, in the order they first appear.
fn tokens(known: &[Known]) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    for k in known {
        if !tokens.contains(&k.instance.token) {
            tokens.push(k.instance.token.clone());
        }
    }
    tokens
}

/// The one of `relay` and `core` that stands, when only one does (a record whose node never came up
/// loses to a role with a unit); else the one started last; refused when neither has a start time.
fn last_started<'a>(relay: &'a Known, core: &'a Known) -> Result<&'a Known, PlanError> {
    match (relay.standing, core.standing) {
        (true, false) => return Ok(relay),
        (false, true) => return Ok(core),
        _ => {}
    }
    match (relay.started_at_ms, core.started_at_ms) {
        (None, None) => Err(PlanError::RelayAndCore {
            relay: relay.instance.name(),
            core: core.instance.name(),
        }),
        (Some(r), Some(c)) if c > r => Ok(core),
        (None, Some(_)) => Ok(core),
        _ => Ok(relay),
    }
}

/// Refuse, before anything is stopped or started, a forger start whose unit wants a relay that does
/// not run and that no earlier step of `steps` starts: the manager would start that relay with the
/// forger, with no wait for its sync.
pub fn check_wants(steps: &[Step], ops: &dyn Lifecycle) -> Result<(), ProcessError> {
    for (at, step) in steps.iter().enumerate() {
        let Step::Start(forger) = step else { continue };
        let Some(relay) = ops.wants_stopped(forger) else {
            continue;
        };
        let starts = |s: &Step| matches!(s, Step::Start(i) if i.name() == relay.name());
        if !steps.iter().take(at).any(starts) {
            let (name, relay) = (forger.name(), relay.name());
            let reason = format!(
                "its unit wants {relay}, which does not run: systemd would start it with the forger, with no wait for its sync. Start the relay first (`heartwood start relay`), wait until it is synced, then run this again"
            );
            return Err(ProcessError::Refused { name, reason });
        }
    }
    Ok(())
}

/// Run `steps` on `ops`, each line said through `say`, a sync wait taking at most `sync_timeout`.
/// Every start is checked first ([`Lifecycle::check_start`]); a failed check or step ends the run.
pub fn execute(
    steps: &[Step],
    ops: &dyn Lifecycle,
    sync_timeout: Duration,
    say: &mut dyn FnMut(String),
) -> Result<(), RunError> {
    let fail = |reason: String, left: &[String]| RunError {
        reason,
        left_stopped: left.to_vec(),
        forger_recovery: Vec::new(),
    };
    for step in steps {
        if let Step::Start(instance) = step {
            ops.check_start(instance)
                .map_err(|e| fail(format!("{e}: nothing was stopped or started"), &[]))?;
        }
    }
    check_wants(steps, ops)
        .map_err(|e| fail(format!("{e}: nothing was stopped or started"), &[]))?;
    let mut left: Vec<String> = Vec::new();
    let mut not_ours: Vec<String> = Vec::new();
    for step in steps {
        match step {
            Step::Note(line) => say(line.clone()),
            Step::Stop(instance) => match ops.stop(instance) {
                Ok(Stopped::Now) => {
                    say(stopped(&instance.name()));
                    left.push(instance.name());
                }
                Ok(Stopped::Already) => {
                    say(already_stopped(&instance.name()));
                    not_ours.push(instance.name());
                }
                Err(e) => return Err(fail(e.to_string(), &left)),
            },
            Step::Start(instance) if not_ours.contains(&instance.name()) => {
                say(stopped_by_another(&instance.name()));
            }
            Step::Start(instance) => {
                let row = ops
                    .start(instance)
                    .map_err(|e| fail(e.to_string(), &left))?;
                left.retain(|name| *name != instance.name());
                say(started(&row.name, row.pid, ops.how(instance)));
            }
            Step::WaitSynced(instance) => {
                let forger = steps_after(steps, step)
                    .iter()
                    .any(|name| !not_ours.contains(name));
                let waited = match not_ours.contains(&instance.name()) {
                    true => Err(not_started_no_forger(&instance.name(), forger)),
                    false => wait_synced(instance, ops, sync_timeout, forger),
                };
                waited.map_err(|why| {
                    let rest = steps_after(steps, step);
                    let mut left = left.clone();
                    left.extend(
                        rest.into_iter()
                            .filter(|name| !left.contains(name) && !not_ours.contains(name))
                            .collect::<Vec<_>>(),
                    );
                    fail(why, &left)
                })?;
                say(format!("synced: {}", instance.name()));
            }
        }
    }
    Ok(())
}

/// The names of the roles `steps` starts after `step`: what a failed wait leaves stopped.
fn steps_after(steps: &[Step], step: &Step) -> Vec<String> {
    let at = steps
        .iter()
        .position(|s| std::ptr::eq(s, step))
        .unwrap_or(steps.len());
    let rest = steps.iter().skip(at + 1);
    let starts = rest.filter_map(|s| match s {
        Step::Start(instance) if instance.role == Role::Forger => Some(instance.name()),
        _ => None,
    });
    starts.collect()
}

/// Wait until `instance` is synced, at most `timeout`; `forger` says that a forger starts after
/// the wait, which a failed wait then reports as not started. A relay that serves no API fails the
/// wait at once.
pub fn wait_synced(
    instance: &Instance,
    ops: &dyn Lifecycle,
    timeout: Duration,
    forger: bool,
) -> Result<(), String> {
    let name = instance.name();
    let after = match forger {
        true => ": no forger was started",
        false => "",
    };
    if let Some(why) = ops.sync_unreadable(instance) {
        let skip = match forger {
            true => "",
            false => ": pass --no-wait to start without waiting for it",
        };
        return Err(format!("{name} cannot be waited for ({why}){after}{skip}"));
    }
    // A timeout too long to add to the clock is waited for as long as the clock can count.
    let deadline = Instant::now().checked_add(timeout);
    loop {
        let last = match ops.synced(instance) {
            Ok(true) => return Ok(()),
            Ok(false) => "behind its peers".to_owned(),
            Err(why) => why,
        };
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            let waited = pretty_duration(timeout);
            return Err(format!("{name} not synced after {waited} ({last}){after}"));
        }
        ops.pause(SYNC_POLL.min(timeout));
    }
}

/// `started <name> (pid N, <how>)`; the pid is left out while it is not known.
pub fn started(name: &str, pid: Option<u32>, how: &str) -> String {
    match pid {
        Some(pid) => format!("started {name} (pid {pid}, {how})"),
        None => format!("started {name} ({how})"),
    }
}

/// `stopped <name>`.
pub fn stopped(name: &str) -> String {
    format!("stopped {name}")
}

/// `already stopped: <name>`.
pub fn already_stopped(name: &str) -> String {
    format!("already stopped: {name}")
}

/// What a run that found `name` already stopped at its stop says instead of starting it: a role
/// stopped by another hand since the run read it (a forger moved to another machine) is never
/// started by the run.
pub fn stopped_by_another(name: &str) -> String {
    format!("not started: {name} was stopped before this run stopped it")
}

/// The failed sync wait of the relay or core `name` that a run found already stopped; `forger`
/// when a forger starts after it.
pub fn not_started_no_forger(name: &str, forger: bool) -> String {
    let after = if forger {
        ": no forger was started"
    } else {
        ""
    };
    format!("{name} was stopped before this run stopped it and is not started{after}")
}

/// `restarted <name> (pid N)`; the pid is left out while it is not known.
pub fn restarted(name: &str, pid: Option<u32>) -> String {
    match pid {
        Some(pid) => format!("restarted {name} (pid {pid})"),
        None => format!("restarted {name}"),
    }
}

/// A duration as `90s`, `10m` or `2h` (`--sync-timeout`): a number with `s`, `m` or `h`, or
/// seconds when no unit is given; zero is refused.
pub fn parse_duration(text: &str) -> Result<Duration, String> {
    let (number, unit) = match text.char_indices().last() {
        Some((at, c)) if c.is_ascii_alphabetic() => (text.get(..at).unwrap_or(""), c),
        _ => (text, 's'),
    };
    let seconds = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        _ => return Err(format!("{text:?}: a number with s, m or h, as 10m")),
    };
    let number: u64 = number
        .parse()
        .map_err(|_| format!("{text:?}: a number with s, m or h, as 10m"))?;
    match number.checked_mul(seconds) {
        Some(0) | None => Err(format!("{text:?}: more than 0, as 10m")),
        Some(total) if total > MAX_SYNC_TIMEOUT.as_secs() => Err(format!("{text:?}: at most 168h")),
        Some(total) => Ok(Duration::from_secs(total)),
    }
}

/// A duration as [`parse_duration`] reads it, in its largest whole unit.
pub fn pretty_duration(duration: Duration) -> String {
    match duration.as_secs() {
        s if s >= 3600 && s % 3600 == 0 => format!("{}h", s / 3600),
        s if s >= 60 && s % 60 == 0 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}
