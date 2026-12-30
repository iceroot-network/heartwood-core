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
//!   ([`plan_restart`]). `update --restart` is the exception: it also starts the compatible stopped
//!   roles, forgers included, as `start all --forger` does (`update_run::chosen`). The running state the plan was made from is read again by each stop: a
//!   role found already stopped there (stopped by another hand since, such as a forger moved to
//!   another machine) is not started, and no forger starts after a relay or core left so.
//! - **Relay, core or indexer.** The relay and the roles that hold its lock ([`Role::held_by`]) never
//!   run together. When more than one has state and none runs, `start all` takes the one that stands
//!   (it has a unit, or its last run did not end `errored`) when only one does, else the one started
//!   last; with no start time for any it refuses. A role that cannot run beside the one taken (or
//!   the one running) is said and left: a split forger beside a core, the others of the three, and
//!   a forger whose relay stays stopped beside an indexer. No plan waits for an indexer's sync.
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
use crate::supervisor::signals::{Held, is_locked};
use crate::supervisor::state::SupervisorState;

/// How long `start all` and `restart all` wait for a relay's sync by default.
pub const SYNC_TIMEOUT: Duration = Duration::from_secs(600);

/// The longest `--sync-timeout`: a week.
pub const MAX_SYNC_TIMEOUT: Duration = Duration::from_secs(7 * 24 * 3600);

/// How often a sync wait reads the relay.
pub const SYNC_POLL: Duration = Duration::from_secs(2);

/// How many reads in a row, [`SYNC_POLL`] apart (a minute), a sync wait must find the relay level
/// with its peers at one height on a tip too old to be synced before it takes the network as
/// halted ([`Waited::Halted`]). A live network moves the relay's height or its peers' within it.
pub const HALT_POLLS: u32 = 30;

/// How a sync wait ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waited {
    /// The relay or core reports that it is synced.
    Synced,
    /// The network has halted: for [`HALT_POLLS`] reads the relay or core stood at `height`, its
    /// tip too old to be synced, no peer above it and no activation held. Only the forgers can
    /// move such a chain on, so the wait ends as a sync would; the relay's status stays unsynced.
    Halted {
        /// The height the relay stood at.
        height: u32,
    },
}

impl Waited {
    /// The line a run says when the wait for `name` ends so.
    pub fn line(self, name: &str) -> String {
        match self {
            Waited::Synced => format!("synced: {name}"),
            Waited::Halted { height } => format!(
                "halted network: {name} has stood level with its peers at height {height} for a minute, its tip too old to be synced; taken as caught up, so that its forgers can move the chain on"
            ),
        }
    }
}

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
    /// For a running core or indexer: the roles of its token whose locks it holds and that have a
    /// record of their own (a state file, a service manager's record or a unit; not the lock,
    /// which it holds too). [`without_held`] takes them out; this keeps that the token has them.
    pub holds: Vec<Role>,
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
    /// Two or more of a token's relay, core and indexer have state, none runs, and none has a
    /// start time.
    #[error("both {relay} and {core} have state and neither has a start time: name one")]
    RelayAndCore {
        /// The first one's name (the relay's, when it is one of them).
        relay: String,
        /// The second one's name.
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
    /// The roles whose start failed while their supervisor (or their unit's manager) still starts
    /// them again, each with the command that ends it, after how it is started
    /// ([`Lifecycle::still_starting`], [`Lifecycle::how`]): not stopped, so not left stopped.
    pub still_starting: Vec<(&'static str, String)>,
    /// Commands to recover forgers left stopped after their relays are synced.
    pub forger_recovery: Vec<String>,
}

impl RunError {
    /// The run that stopped for `reason`, having left the roles named `left` stopped, but for
    /// those of `steps` whose supervisor or unit still starts them ([`Lifecycle::still_starting`]).
    pub fn new(reason: String, left: &[String], steps: &[Step], ops: &dyn Lifecycle) -> RunError {
        let of = |name: &String| {
            steps.iter().find_map(|step| match step {
                Step::Start(i) | Step::Stop(i) if i.name() == *name => Some(i),
                _ => None,
            })
        };
        // Each role is asked once, so that it is named in one of the two lists only.
        let (mut still_starting, mut left_stopped) = (Vec::new(), Vec::new());
        for name in left {
            match of(name).filter(|i| ops.still_starting(i)) {
                Some(i) => {
                    let (role, token, network) = (i.role, &i.token, &i.network);
                    let stop = format!("heartwood {role} stop --token {token} --network {network}");
                    still_starting.push((ops.how(i), format!("{name} (`{stop}` ends it)")));
                }
                None => left_stopped.push(name.clone()),
            }
        }
        RunError {
            reason,
            still_starting,
            left_stopped,
            forger_recovery: Vec::new(),
        }
    }
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)?;
        for (how, by) in [("supervisor", "its supervisor"), ("systemd", "systemd")] {
            let starting = self.still_starting.iter().filter(|(h, _)| *h == how);
            let starting: Vec<&str> = starting.map(|(_, line)| line.as_str()).collect();
            if !starting.is_empty() {
                write!(f, "\nstill being started by {by}: {}", starting.join(", "))?;
            }
        }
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

    /// The height of the relay or core `instance` while it reports that it is not synced only
    /// because its own tip is old: it is still catching up (stage `syncing`, no activation held)
    /// and no target above its height (none of its peers' median, or no peer reports a height).
    /// `None` otherwise, when it cannot be read, and by default.
    fn level_on_old_tip(&self, _instance: &Instance) -> Option<u32> {
        None
    }

    /// Why the sync of `instance` can never be read (it serves no API, or serves it on an address
    /// that is not loopback), when that is so: a wait for it then fails at once instead of at its
    /// timeout.
    fn sync_unreadable(&self, _instance: &Instance) -> Option<String> {
        None
    }

    /// The failed start of the relay or core `instance` when its supervisor has given up on it
    /// (the role is `errored`), as [`crate::process::given_up`] says it, or, for a node its unit
    /// runs, when the unit has failed or keeps starting its node again
    /// ([`crate::systemctl::UnitNode::failing`]): a wait for its sync then ends at once, with that
    /// reason, and an update is undone. `None` otherwise and by default.
    fn given_up(&self, _instance: &Instance) -> Option<String> {
        None
    }

    /// Whether the supervisor of `instance` still runs, starting its node again and again, after a
    /// start that was not confirmed (for a node its unit runs: whether the manager runs it or is
    /// starting it again): such a role is not stopped, and a failed run does not name it as left
    /// stopped ([`RunError::new`]). `false` by default.
    fn still_starting(&self, _instance: &Instance) -> bool {
        false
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

    /// The signal that ends a sync wait, when one came since the last look: a Ctrl-C (SIGINT) or a
    /// SIGTERM while a restart holds them ([`crate::supervisor::signals::interrupted`]). `None` by
    /// default.
    fn interrupted(&self) -> Option<&'static str> {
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
pub(crate) fn serves_chain(role: Role) -> bool {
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
/// read from their run directories: [`known`] of each, [`without_held`], each running core or indexer
/// with the roles it holds that have a record of their own ([`Known::holds`]).
pub fn known_of(instances: &[Instance]) -> Result<Vec<Known>, ProcessError> {
    let mut found = Vec::new();
    for instance in instances {
        found.extend(known(instance)?);
    }
    for holder in found.iter_mut().filter(|k| k.running) {
        let i = &holder.instance;
        let held = |h: &&Instance| (&h.token, &h.network) == (&i.token, &i.network);
        let held = instances.iter().filter(held);
        let held = held.filter(|h| i.role.also_locks().contains(&h.role));
        let mut holds = Vec::new();
        for h in held {
            if recorded(h)? {
                holds.push(h.role);
            }
        }
        holder.holds = holds;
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

/// Whether `instance` has a state file, a service manager's record or an installed unit.
fn recorded(instance: &Instance) -> Result<bool, ProcessError> {
    let state = SupervisorState::read(&instance.state_path())?.is_some();
    let unit = || crate::service::installed_unit(instance).is_some();
    Ok(state || instance.manager_path().exists() || unit())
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
        holds: Vec::new(),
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
/// the stopped indexers (one taken in place of its token's relay or core when it ran last), then,
/// only when `forger` is given, the stopped forgers (a core, which forges, also only with
/// `forger`). A role that runs is said to first, and so is one left stopped,
/// after the relay or core starts and before the wait for its sync: a forger without `forger`, and
/// a role that cannot run beside its token's relay or core (a split forger beside a core, an
/// indexer beside either), and a forger whose token's relay stays stopped beside an indexer (a
/// token with no relay keeps its forger). A running relay or core is waited for only when a forger
/// of its token starts after it; an indexer, which serves no sync, never.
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
        let relay = of(Role::Relay);
        // The relay and the roles that hold its lock (a core, an indexer): one runs at a time.
        let lock = std::iter::once(Role::Relay).chain(Role::Relay.held_by());
        let holders: Vec<&Known> = lock.filter_map(of).collect();
        let running = holders.iter().copied().find(|k| k.running);
        let picked = match running {
            Some(_) => None,
            None => last_started(&holders)?,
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
            Some(ix) if ix.instance.role == Role::Indexer => {
                for other in holders.iter().filter(|k| k.instance != ix.instance) {
                    let (name, ix) = (other.instance.name(), ix.instance.name());
                    let why = format!("it cannot run beside {ix}, started in its place");
                    left.push(Step::Note(format!("not started: {name}: {why}")));
                }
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
        // A relay that neither runs nor starts here (an indexer or a core holds its place): this
        // token's forger would have nothing to link to on this host, so it is left. A token with no
        // relay keeps its forger, which drives a relay elsewhere. A relay whose lock a running
        // indexer holds is not in `known`: the indexer says that its token has one ([`Known::holds`]).
        let idle_relay = relay.filter(|r| !r.running && started != Some(*r));
        let idle_relay = idle_relay.map(|r| r.instance.clone()).or_else(|| {
            let holds = running.filter(|k| k.holds.contains(&Role::Relay));
            holds.map(|k| Instance {
                role: Role::Relay,
                ..k.instance.clone()
            })
        });
        let mut forger_starts = false;
        let stopped = |role: Role| {
            let of = move |k: &&Known| k.instance.token == token && k.instance.role == role;
            known.iter().filter(of).filter(|k| !k.running)
        };
        for k in stopped(Role::Indexer).chain(stopped(Role::Forger)) {
            let (name, role) = (k.instance.name(), k.instance.role);
            let other = |c: &&Known| c.instance != k.instance;
            let beside = chain
                .filter(other)
                .filter(|c| role == Role::Indexer || c.instance.role == Role::Core);
            let idle = idle_relay
                .as_ref()
                .zip(chain)
                .filter(|_| role == Role::Forger);
            match (beside, idle) {
                (Some(c), _) => {
                    let c = c.instance.name();
                    left.push(Step::Note(format!(
                        "not started: {name}: it cannot run beside {c}"
                    )));
                }
                (None, Some((r, c))) => {
                    let (r, c) = (r.name(), c.instance.name());
                    let why = format!("its relay {r} stays stopped beside {c}");
                    left.push(Step::Note(format!("not started: {name}: {why}")));
                }
                (None, None) if role == Role::Forger && !forger => {
                    let why = "pass --forger to start it";
                    left.push(Step::Note(format!("forger not started: {name}: {why}")));
                }
                (None, None) if role == Role::Forger => {
                    forgers.push(Step::Start(k.instance.clone()));
                    forger_starts = true;
                }
                (None, None) => indexers.push(Step::Start(k.instance.clone())),
            }
        }
        // Only a relay or a core serves the sync a forger waits for; never an indexer.
        let synced = started.or(running.filter(|k| forger_starts && serves_chain(k.instance.role)));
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
    steps.extend(relaunch(running));
    steps
}

/// An update may also request starts for stopped roles. Only stop those that ran.
pub(crate) fn relaunch(roles: Vec<&Known>) -> Vec<Step> {
    let mut stops: Vec<_> = roles.iter().filter(|k| k.running).collect();
    stops.sort_by_key(|k| stop_rank(k.instance.role));
    let mut steps: Vec<_> = stops
        .into_iter()
        .map(|k| Step::Stop(k.instance.clone()))
        .collect();
    let chains = roles.iter().filter(|k| serves_chain(k.instance.role));
    steps.extend(chains.clone().map(|k| Step::Start(k.instance.clone())));
    let forgers = roles.iter().filter(|k| k.instance.role == Role::Forger);
    if forgers.clone().next().is_some() {
        steps.extend(chains.map(|k| Step::WaitSynced(k.instance.clone())));
    }
    let indexers = roles.iter().filter(|k| k.instance.role == Role::Indexer);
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

/// The one of `roles` (a relay and the roles that hold its lock, none running) that stands, when
/// only one does (a record whose node never came up loses to a role with a unit); else the one
/// started last, the first of a tie; refused when none of them has a start time.
fn last_started<'a>(roles: &[&'a Known]) -> Result<Option<&'a Known>, PlanError> {
    let standing: Vec<&Known> = roles.iter().copied().filter(|k| k.standing).collect();
    let pool = if standing.is_empty() {
        roles
    } else {
        &standing
    };
    let last = pool.iter().rev().max_by_key(|k| k.started_at_ms).copied();
    match pool {
        [a, b, ..] if last.is_some_and(|k| k.started_at_ms.is_none()) => {
            let (relay, core) = (a.instance.name(), b.instance.name());
            Err(PlanError::RelayAndCore { relay, core })
        }
        _ => Ok(last),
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

/// Refuse, before anything is stopped or started, a plan whose sync wait can never be read (the
/// relay serves no API, or serves it on an address that is not loopback) when running it would leave a role behind: a plan that stops a role, or one
/// that starts a forger after the wait. A plain `start all` is let through: the relay starts and
/// the wait then fails at once, naming `--no-wait`.
pub fn check_sync_readable(steps: &[Step], ops: &dyn Lifecycle) -> Result<(), String> {
    let stops = steps.iter().any(|s| matches!(s, Step::Stop(_)));
    for step in steps {
        let Step::WaitSynced(instance) = step else {
            continue;
        };
        let Some(why) = ops.sync_unreadable(instance) else {
            continue;
        };
        let forger_follows = !steps_after(steps, step).is_empty();
        if !stops && !forger_follows {
            continue;
        }
        let name = instance.name();
        let by_hand = match stops {
            true => {
                "To restart by hand, stop the forger, restart the relay, wait until it is synced, then start the forger."
            }
            false => "Start the relay by hand, wait until it is synced, then start the forger.",
        };
        return Err(format!(
            "{name} cannot be waited for ({why}): nothing was stopped or started. {by_hand}"
        ));
    }
    Ok(())
}

/// The checks of `steps` made before any role is stopped, started or waited for: every start
/// ([`Lifecycle::check_start`]), [`check_wants`] and [`check_sync_readable`].
pub fn check_plan(steps: &[Step], ops: &dyn Lifecycle) -> Result<(), RunError> {
    let fail = |reason: String| RunError::new(reason, &[], steps, ops);
    for step in steps {
        if let Step::Start(instance) = step {
            ops.check_start(instance)
                .map_err(|e| fail(format!("{e}: nothing was stopped or started")))?;
        }
    }
    check_wants(steps, ops).map_err(|e| fail(format!("{e}: nothing was stopped or started")))?;
    check_sync_readable(steps, ops).map_err(fail)
}

/// Run `steps` on `ops`, each line said through `say`, a sync wait taking at most `sync_timeout`.
/// The plan is checked first ([`check_plan`]); a failed check or step ends the run.
pub fn execute(
    steps: &[Step],
    ops: &dyn Lifecycle,
    sync_timeout: Duration,
    say: &mut dyn FnMut(String),
) -> Result<(), RunError> {
    check_plan(steps, ops)?;
    execute_checked(steps, ops, sync_timeout, say)
}

/// [`execute`] of `steps` that [`check_plan`] has already passed (as part of a larger plan).
pub fn execute_checked(
    steps: &[Step],
    ops: &dyn Lifecycle,
    sync_timeout: Duration,
    say: &mut dyn FnMut(String),
) -> Result<(), RunError> {
    let fail = |reason: String, left: &[String]| RunError::new(reason, left, steps, ops);
    // Held from the first stop to the last start; a plan that stops nothing holds nothing.
    let _held = (steps.iter().any(|s| matches!(s, Step::Stop(_)))).then(Held::new);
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
                let waited = waited.map_err(|why| {
                    let rest = steps_after(steps, step);
                    let mut left = left.clone();
                    left.extend(
                        rest.into_iter()
                            .filter(|name| !left.contains(name) && !not_ours.contains(name))
                            .collect::<Vec<_>>(),
                    );
                    fail(why, &left)
                })?;
                say(waited.line(&instance.name()));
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
/// wait at once, and one whose supervisor (or unit) has given up on it ([`Lifecycle::given_up`]) at
/// the next look, with the reason of a failed start.
///
/// A network that has halted leaves every relay with a tip too old to be synced, and no relay
/// becomes synced until a forger moves the chain on. The wait therefore also ends when the relay
/// stands level with its peers at one height for [`HALT_POLLS`] reads in a row
/// ([`Lifecycle::level_on_old_tip`]): a peer with blocks above it would have moved its height in
/// that minute, and a live network would have moved its peers'.
pub fn wait_synced(
    instance: &Instance,
    ops: &dyn Lifecycle,
    timeout: Duration,
    forger: bool,
) -> Result<Waited, String> {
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
    // A Ctrl-C or SIGTERM that came before the wait was meant for no wait: it is dropped.
    let _ = ops.interrupted();
    // A timeout too long to add to the clock is waited for as long as the clock can count.
    let deadline = Instant::now().checked_add(timeout);
    // The height the relay last stood level at on an old tip, and the reads in a row it did.
    let mut level: Option<(u32, u32)> = None;
    loop {
        let last = match ops.synced(instance) {
            Ok(true) => return Ok(Waited::Synced),
            Ok(false) => "behind its peers".to_owned(),
            Err(why) => why,
        };
        if let Some(why) = ops.given_up(instance) {
            return Err(format!("{why}{after}"));
        }
        level = match (ops.level_on_old_tip(instance), level) {
            (Some(height), Some((at, reads))) if height == at => {
                Some((at, reads.saturating_add(1)))
            }
            (Some(height), _) => Some((height, 1)),
            (None, _) => None,
        };
        if let Some((height, reads)) = level
            && reads >= HALT_POLLS
        {
            return Ok(Waited::Halted { height });
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            let waited = pretty_duration(timeout);
            return Err(format!("{name} not synced after {waited} ({last}){after}"));
        }
        if let Some(signal) = ops.interrupted() {
            return Err(format!(
                "{name} not synced: the wait was ended by {signal} ({last}){after}"
            ));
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
