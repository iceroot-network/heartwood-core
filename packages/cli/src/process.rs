//! The role commands: `start`, `stop`, `restart`, `status` and `log` of one instance.
//!
//! - `start` refuses a running role; it spawns `<program> supervise` (the node's own program)
//!   with an explicit argv, the caller's environment plus `env` and the instance's five
//!   `HEARTWOOD_PATH_*`, and `/dev/null` as its input. As a daemon the supervisor leaves the caller's
//!   session and `start` returns once it holds its lock and has written its state file (a
//!   supervisor that cannot write it gives a timeout after 10 s); otherwise `start` waits for it.
//!   A daemon supervisor starts with SIGHUP, SIGINT and SIGTERM blocked (`spawn_daemon`); a
//!   supervisor in the foreground gets each of them that `start` gets (`foreground`).
//! - `stop` refuses a role that does not run ([`stop_if_running`] says so instead); it sends
//!   SIGTERM to the supervisor and returns when the supervisor, and so the node, has exited. A node
//!   without a supervisor gets SIGINT, then SIGKILL after 30 s.
//! - `restart` refuses a role that does not run, a node that runs without a supervisor (no
//!   supervisor recorded its command line: `stop` it and `start` the command line meant), a
//!   supervisor in the foreground of another terminal (`start --no-daemon`: started again here it
//!   would hold the terminal of `restart`, and as a daemon it would leave the one it was meant
//!   for), and a recorded program that is no longer on disk, all before anything is stopped
//!   ([`recorded_start`]); it stops the node, then starts the command line its supervisor recorded
//!   with the caller's environment, as pm2's `--update-env` does, as a daemon.
//! - `status` gives the process table row: ID, Name, Version, Status, Uptime, Restarts, CPU, RAM.
//!   The version and restarts come from the supervisor's state while it holds its lock, or from an `errored`
//!   record when no node has taken over. A node running independently (`online (unsupervised)`
//!   or `online (systemd)`) reports the installed binary's version when its launch path and the file
//!   it has open, or else the time of its pid file, identify that binary, `older` when they show an
//!   earlier one, and `unknown` otherwise. `stop`, `restart` and `kill` refuse a
//!   service-managed node and name the manager's command.
//! - `log` prints the last lines of the output capture (15 by default), of the error capture or
//!   of the node's own log file, and follows it when asked; a file that does not exist is said to
//!   be missing, never "not running"; for a node a service manager runs, whose output is in the
//!   manager's journal, it names the journal's command instead.
//!
//! Every pid is signalled only while its lock is held, but for one process group: `kill` ends the
//! group of the node that a supervisor in the foreground, killed a moment before, named last,
//! which may not hold its lock yet ([`kill`]). `kill` refuses a node a service manager runs, as
//! `stop` does: the manager would start it again.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use heartwood_kernel::{Clock, SystemClock};
use nix::sys::signal::Signal;

use crate::errors::ProcessError;
use crate::instance::{flag_option, flag_words, instance_options, path_vars, token_option};
use crate::output::written;
use crate::process_table;
use crate::seams::{Env, Instance, ProcessOps, Role, StatusRow, SupervisedStatus};
use crate::supervisor::manager::ManagerRecord;
use crate::supervisor::restart::MIN_UPTIME;
use crate::supervisor::signals::{
    KILL_AFTER, held_pid, is_locked, leads_group, leads_session, send, send_group, signal_if_locked,
};
use crate::supervisor::state::SupervisorState;
use crate::supervisor::{RunDir, SuperviseArgs, VERSION, at, run_dir, write_json};
use crate::systemctl::RESTARTS_GIVEN_UP;

/// The lines `log` prints by default.
pub const LOG_LINES: usize = 15;

/// How long `start` waits for a daemon supervisor to take its lock.
const START_WAIT: Duration = Duration::from_secs(10);
/// How long `stop` and `kill` wait, beyond the 30 s of a graceful stop, for an exit.
const EXIT_WAIT: Duration = Duration::from_secs(5);
/// How often the commands look at a lock, a process or a file.
const POLL: Duration = Duration::from_millis(50);
/// The count of restarts in the record of each supervisor, by its pid, when this command first
/// looked at it ([`given_up`]).
static RESTARTS_SEEN: Mutex<BTreeMap<u32, u32>> = Mutex::new(BTreeMap::new());
/// How often `log` looks for new lines when following.
const FOLLOW: Duration = Duration::from_millis(250);

/// How the forger holding a node or supervisor lock was started.
#[derive(Debug, PartialEq, Eq)]
pub enum RunningForger {
    /// A foreground forger or one under the built-in supervisor.
    Manual,
    /// A combined core holds the forger lock as part of its own process.
    Core,
    /// A service-managed forger, with the unit that started it.
    Service(ManagerRecord),
}

impl RunningForger {
    /// Find the forger for these paths, including its supervisor between child runs.
    pub fn find(instance: &Instance) -> Result<Option<Self>, ProcessError> {
        let forger = Instance {
            role: Role::Forger,
            ..instance.clone()
        };
        if is_locked(&forger.supervisor_lock_path())? {
            return Ok(Some(Self::Manual));
        }
        if !is_locked(&forger.lock_path())? {
            return Ok(None);
        }
        let core = Instance {
            role: Role::Core,
            ..instance.clone()
        };
        if is_locked(&core.lock_path())? {
            return Ok(Some(Self::Core));
        }
        let record = ManagerRecord::read(&forger.manager_path()).ok().flatten();
        Ok(Some(record.map_or(Self::Manual, Self::Service)))
    }

    /// The scoped command to stop this instance's forger.
    pub fn stop_command(instance: &Instance) -> String {
        format!(
            "heartwood forger stop {}{}",
            flag_option("--network", &instance.network),
            token_option(&instance.token),
        )
    }

    /// A start refusal naming the forger and how to stop it.
    pub fn refusal(&self, instance: &Instance) -> ProcessError {
        if *self == Self::Core {
            let core = Instance {
                role: Role::Core,
                ..instance.clone()
            };
            return ProcessError::AlreadyRunning { name: core.name() };
        }
        let how = match self {
            Self::Manual => "started by hand".to_owned(),
            Self::Core => unreachable!("core refusal returned above"),
            Self::Service(record) => format!("run by the service {}", record.unit),
        };
        let stop = Self::stop_command(instance);
        ProcessError::Refused {
            name: instance.name(),
            reason: format!(
                "a forger {how} is already running. Stop it with `{stop}` before starting another"
            ),
        }
    }

    /// Refuse to start another forger when one already runs.
    pub fn refuse_start(instance: &Instance) -> Result<(), ProcessError> {
        match Self::find(instance)? {
            Some(running) => Err(running.refusal(instance)),
            None => Ok(()),
        }
    }
}

/// The roles of `instance` started by hand (in the foreground or under the built-in supervisor)
/// that hold a lock a node of its role needs: the role itself, those it also locks
/// ([`Role::also_locks`]) and those that hold one of these ([`Role::held_by`]). A role whose lock such
/// a holder has does not run itself, and one its own service manager runs is left out.
pub fn started_by_hand(instance: &Instance) -> Result<Vec<Instance>, ProcessError> {
    let of = |role: Role| Instance {
        role,
        ..instance.clone()
    };
    let needed = |role: Role| instance.role == role || instance.role.also_locks().contains(&role);
    let mut found = Vec::new();
    for role in Role::ALL {
        let holders = role.held_by();
        if !needed(role) && !role.also_locks().iter().any(|held| needed(*held)) {
            continue;
        }
        let node = of(role);
        let inside = |holder: &Role| is_locked(&of(*holder).lock_path()).unwrap_or(false);
        let runs = is_locked(&node.lock_path())? && !holders.iter().any(inside);
        let managed = || ManagerRecord::read(&node.manager_path()).ok().flatten();
        if is_locked(&node.supervisor_lock_path())? || runs && managed().is_none() {
            found.push(node);
        }
    }
    Ok(found)
}

/// Start `instance` under a supervisor, running `argv` (the node's command line, the program
/// first) with `env`; as a daemon, or in the foreground until it stops.
pub fn start(
    instance: &Instance,
    argv: &[OsString],
    env: &Env,
    daemon: bool,
) -> Result<(), ProcessError> {
    let name = instance.name();
    run_dir(instance)?;
    if instance.role == Role::Forger {
        RunningForger::refuse_start(instance)?;
    } else if is_locked(&instance.supervisor_lock_path())? || is_locked(&instance.lock_path())? {
        return Err(ProcessError::AlreadyRunning { name });
    }
    let program = argv
        .first()
        .map_or_else(|| name.clone(), |p| p.to_string_lossy().into());
    let failed = |message: String| ProcessError::Spawn {
        program: program.clone(),
        message,
    };
    let program = argv.first().ok_or_else(|| failed("no argv".into()))?;
    let args = SuperviseArgs::command_line(instance, argv, daemon);
    let env: Env = env.iter().cloned().chain(path_env(instance)).collect();
    // A state file left by an earlier supervisor may name a pid the system has since reused.
    let earlier = SupervisorState::read(&instance.state_path()).ok().flatten();
    if !daemon {
        let exit = foreground(program, &args, &env).map_err(|e| failed(e.to_string()))?;
        return match exit {
            Some(exit) if exit.success() => Ok(()),
            Some(exit) => Err(failed(format!("the supervisor exited: {exit}"))),
            // This command ignores SIGCHLD, so its supervisor's end cannot be asked for: the
            // supervisor's record says whether it stopped or gave up. One it has not written since
            // the start is an earlier supervisor's.
            None => match SupervisorState::read(&instance.state_path())
                .ok()
                .flatten()
                .filter(|state| Some(state) != earlier.as_ref())
            {
                Some(state) if state.status == SupervisedStatus::Stopped => Ok(()),
                state => {
                    let status = state.map_or("nothing", |s| s.status.name());
                    Err(failed(format!(
                        "the supervisor ended; its record says {status}"
                    )))
                }
            },
        };
    }
    let (pid, mut pipe) = spawn_daemon(program, &args, &env).map_err(|e| failed(e.to_string()))?;
    let id = pid.as_raw().unsigned_abs();
    let lock = instance.supervisor_lock_path();
    // The lock is this start's once a state file written since the spawn names its supervisor: a
    // start beside this one may have taken it first.
    let ours = || -> Result<bool, ProcessError> {
        let state = SupervisorState::read(&instance.state_path()).ok().flatten();
        let fresh = state.filter(|state| Some(state) != earlier.as_ref());
        Ok(is_locked(&lock)? && fresh.is_some_and(|state| state.supervisor_pid == id))
    };
    let deadline = Instant::now() + START_WAIT;
    loop {
        use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
        let exit = match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(_, code)) => Some(format!("exit status: {code}")),
            Ok(WaitStatus::Signaled(_, signal, _)) => {
                Some(format!("signal: {} ({signal})", signal as i32))
            }
            Ok(_) => None,
            Err(e) => return Err(failed(e.to_string())),
        };
        match exit {
            Some(_) if is_locked(&lock)? => return Err(ProcessError::AlreadyRunning { name }),
            Some(exit) => {
                let mut reason = String::new();
                let _ = (&mut pipe).take(4096).read_to_string(&mut reason);
                let reason = reason.trim();
                let sep = if reason.is_empty() { "" } else { ": " };
                return Err(failed(format!(
                    "the supervisor exited: {exit}{sep}{reason}"
                )));
            }
            None if ours()? => return Ok(()),
            None if Instant::now() >= deadline => {
                let seconds = START_WAIT.as_secs();
                return Err(ProcessError::Timeout { name, seconds });
            }
            None => thread::sleep(POLL),
        }
    }
}

/// Run the supervisor `program args` in the foreground with the caller's environment and `env`, its
/// input `/dev/null`, and wait for it to end, passing on to it each SIGHUP, SIGINT and SIGTERM this
/// command gets: they are blocked here before it starts (it starts with none blocked) and taken by
/// a thread, so that a stop sent to this command alone by the manager that runs it in the
/// foreground (also as process 1 of a container, which drops a signal it has no handler for) ends
/// the role, and the command returns only once its supervisor, and so the node, has ended. A
/// Ctrl-C reaches both at once; the supervisor takes the first stop and no more. The supervisor is
/// waited for without being reaped first, so that its pid is never another process's while the
/// thread may signal it. SIGCHLD and SIGPIPE start at their defaults in the supervisor, whatever
/// this command had, as for a daemon ([`spawn_daemon`]): a supervisor that inherits an ignored
/// SIGCHLD cannot wait for its node. Its exit status, or `None` when this command ignores SIGCHLD
/// itself, as the kernel then removes the ended supervisor and its end cannot be asked for (ECHILD).
fn foreground(
    program: &OsString,
    args: &[OsString],
    env: &Env,
) -> Result<Option<std::process::ExitStatus>, Box<dyn std::error::Error>> {
    use nix::errno::Errno;
    use nix::spawn::{PosixSpawnAttr, PosixSpawnFileActions, PosixSpawnFlags};
    use nix::sys::signal::Signal::{SIGCHLD, SIGHUP, SIGINT, SIGPIPE, SIGTERM};
    use nix::sys::wait::{Id, WaitPidFlag, WaitStatus, waitid, waitpid};
    use std::os::fd::AsRawFd;
    use std::os::unix::process::ExitStatusExt;
    use std::sync::{Arc, Mutex, PoisonError};
    let held: nix::sys::signal::SigSet = [SIGHUP, SIGINT, SIGTERM].into_iter().collect();
    held.thread_block()?;
    let null = File::open("/dev/null")?;
    let mut actions = PosixSpawnFileActions::init()?;
    actions.add_dup2(null.as_raw_fd(), 0)?;
    let mut attributes = PosixSpawnAttr::init()?;
    attributes.set_sigmask(&nix::sys::signal::SigSet::empty())?;
    attributes.set_sigdefault(&[SIGCHLD, SIGPIPE].into_iter().collect())?;
    let flags = PosixSpawnFlags::POSIX_SPAWN_SETSIGMASK | PosixSpawnFlags::POSIX_SPAWN_SETSIGDEF;
    attributes.set_flags(flags)?;
    let pid = spawn(program, args, env, &actions, &attributes)?;
    let reaped = Arc::new(Mutex::new(false));
    let passed = Arc::clone(&reaped);
    thread::spawn(move || {
        while let Ok(signal) = held.wait() {
            let reaped = passed.lock().unwrap_or_else(PoisonError::into_inner);
            if !*reaped {
                let _ = nix::sys::signal::kill(pid, signal);
            }
        }
    });
    let flags = WaitPidFlag::WEXITED | WaitPidFlag::WNOWAIT;
    let ended = loop {
        match waitid(Id::Pid(pid), flags) {
            Err(Errno::EINTR) => continue,
            ended => break ended,
        }
    };
    *reaped.lock().unwrap_or_else(PoisonError::into_inner) = true;
    match ended {
        Err(Errno::ECHILD) => return Ok(None),
        ended => ended?,
    };
    Ok(match waitpid(pid, None)? {
        WaitStatus::Exited(_, code) => Some(std::process::ExitStatus::from_raw(code << 8)),
        WaitStatus::Signaled(_, signal, _) => {
            Some(std::process::ExitStatus::from_raw(signal as i32))
        }
        _ => None,
    })
}

/// Spawn the daemon supervisor `program args` with the caller's environment and `env`, its input
/// and output `/dev/null` and its standard error a pipe (so that `start` can say why one that fails
/// to start did; it then points it at `/dev/null`), with SIGHUP, SIGINT and SIGTERM blocked from
/// its first instruction (std's spawn would leave it the mask of its caller, which blocks them only
/// while a restart holds them): a Ctrl-C sent to the caller's process
/// group before the supervisor leaves it then waits, and the supervisor drops it
/// ([`SuperviseArgs::run`]). SIGCHLD, SIGHUP, SIGINT, SIGPIPE and SIGTERM start at their defaults,
/// whatever its caller had: a supervisor that inherits an ignored SIGCHLD (from a job runner that
/// never waits for its children) cannot wait for its node, which the kernel then removes by itself.
fn spawn_daemon(
    program: &OsString,
    args: &[OsString],
    env: &Env,
) -> Result<(nix::unistd::Pid, std::io::PipeReader), Box<dyn std::error::Error>> {
    use nix::spawn::{PosixSpawnAttr, PosixSpawnFileActions, PosixSpawnFlags};
    use nix::sys::signal::Signal::{SIGCHLD, SIGHUP, SIGINT, SIGPIPE, SIGTERM};
    use std::os::fd::AsRawFd;
    let (pipe, writer) = std::io::pipe()?;
    let null = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    let mut actions = PosixSpawnFileActions::init()?;
    for (fd, target) in [(&null, 0), (&null, 1)] {
        actions.add_dup2(fd.as_raw_fd(), target)?;
    }
    actions.add_dup2(writer.as_raw_fd(), 2)?;
    let mut attributes = PosixSpawnAttr::init()?;
    attributes.set_sigmask(&[SIGHUP, SIGINT, SIGTERM].into_iter().collect())?;
    let defaults = [SIGCHLD, SIGHUP, SIGINT, SIGPIPE, SIGTERM];
    attributes.set_sigdefault(&defaults.into_iter().collect())?;
    let flags = PosixSpawnFlags::POSIX_SPAWN_SETSIGMASK | PosixSpawnFlags::POSIX_SPAWN_SETSIGDEF;
    attributes.set_flags(flags)?;
    let pid = spawn(program, args, env, &actions, &attributes)?;
    // Only the supervisor holds the writing end, so that the pipe ends when it closes it.
    drop(writer);
    Ok((pid, pipe))
}

/// Spawn `program args` with the caller's environment and `env`, its files and signals as
/// `actions` and `attributes` set them.
fn spawn(
    program: &OsString,
    args: &[OsString],
    env: &Env,
    actions: &nix::spawn::PosixSpawnFileActions,
    attributes: &nix::spawn::PosixSpawnAttr,
) -> Result<nix::unistd::Pid, Box<dyn std::error::Error>> {
    use std::os::unix::ffi::OsStrExt;
    let c = |word: &OsString| std::ffi::CString::new(word.as_bytes());
    let argv = std::iter::once(program).chain(args).map(c);
    let argv = argv.collect::<Result<Vec<_>, _>>()?;
    let mut vars: std::collections::BTreeMap<OsString, OsString> = std::env::vars_os().collect();
    vars.extend(env.iter().cloned());
    let pair = |(key, value): (&OsString, &OsString)| {
        std::ffi::CString::new([key.as_bytes(), b"=", value.as_bytes()].concat())
    };
    let envp = vars.iter().map(pair).collect::<Result<Vec<_>, _>>()?;
    let first = argv.first().ok_or("no command line")?;
    Ok(nix::spawn::posix_spawnp(
        first, actions, attributes, &argv, &envp,
    )?)
}

/// Stop `instance` and wait until its node has exited.
pub fn stop(instance: &Instance) -> Result<(), ProcessError> {
    let name = instance.name();
    refuse_managed(instance, "stop")?;
    let row = status(instance)?;
    let (lock, pid, signal) = match row.status {
        SupervisedStatus::OnlineUnsupervised => (instance.lock_path(), row.pid, Signal::SIGINT),
        status if status.is_running() => {
            let pid = supervisor_pid(instance)?;
            let pid = pid.ok_or_else(|| ProcessError::NotRunning { name: name.clone() })?;
            (instance.supervisor_lock_path(), Some(pid), Signal::SIGTERM)
        }
        _ => return Err(ProcessError::NotRunning { name }),
    };
    let reason = "no pid file".into();
    let pid = pid.ok_or_else(|| ProcessError::State {
        path: instance.pid_path(),
        reason,
    })?;
    signal_if_locked(pid, signal, &lock)?;
    if !wait_unlocked(&lock, KILL_AFTER)? {
        // A supervisor kills its node itself; a node without one is killed here.
        if signal == Signal::SIGINT {
            signal_if_locked(pid, Signal::SIGKILL, &lock)?;
        }
        if !wait_unlocked(&lock, EXIT_WAIT)? {
            let seconds = (KILL_AFTER + EXIT_WAIT).as_secs();
            return Err(ProcessError::Timeout { name, seconds });
        }
    }
    Ok(())
}

/// What [`stop_if_running`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// The role ran and has stopped.
    Now,
    /// The role was not running: nothing was done.
    Already,
}

/// Stop `instance` as [`stop`] does; a role that is not running is no error, as nothing is left
/// to do.
pub fn stop_if_running(instance: &Instance) -> Result<Stopped, ProcessError> {
    match stop(instance) {
        Err(ProcessError::NotRunning { .. }) => Ok(Stopped::Already),
        done => done.map(|()| Stopped::Now),
    }
}

/// Mark, beside the locks of `instance` (`<role>.stop.json`), that a person asks for its stop
/// (`<role> stop`, `stop all`): a run that has begun (`restart all`, `start all`, `update`) then
/// leaves the role stopped ([`StopMarks`]). The mark is made before the stop looks whether the role
/// runs: a run that starts the role beside it finds the mark, or the stop finds the role running.
/// The stops a run makes itself, those of an undone update included, make none. With no run
/// directory nothing of the instance ever ran, and nothing is made.
pub fn mark_stop(instance: &Instance) -> Result<(), ProcessError> {
    let path = stop_mark_path(instance);
    let Some(dir) = RunDir::beside_if_there(&path)? else {
        return Ok(());
    };
    // Told from any other mark by the process that makes it and the time.
    let mark = serde_json::json!({ "pid": std::process::id(), "at": SystemClock.now_ms() });
    write_json(&dir, &path, &mark, 0o666)
}

fn stop_mark_path(instance: &Instance) -> PathBuf {
    let run = instance.run_dir();
    run.join(format!("{}.stop.json", instance.role))
}

/// The text of the stop mark of `instance`; `None` when there is none. One that cannot be read
/// gives its error, which is no mark read before.
fn stop_mark(instance: &Instance) -> Option<String> {
    let path = stop_mark_path(instance);
    match RunDir::beside_if_there(&path) {
        Ok(dir) => match dir?.read(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            read => Some(read.unwrap_or_else(|e| e.to_string())),
        },
        Err(e) => Some(e.to_string()),
    }
}

/// The stop marks ([`mark_stop`]) of a run's roles as the run found them when it began. A mark
/// only counts when it is another one than then, so one left by an earlier stop holds back no
/// later run; the start of one role reads none.
#[derive(Debug, Clone, Default)]
pub struct StopMarks(BTreeMap<String, Option<String>>);

impl StopMarks {
    /// The marks of `instances` now.
    pub fn read(instances: &[Instance]) -> StopMarks {
        let marks = instances.iter().map(|i| (i.name(), stop_mark(i)));
        StopMarks(marks.collect())
    }

    /// Whether a person has asked for the stop of `instance` since these marks were read.
    pub fn asked_since(&self, instance: &Instance) -> bool {
        let then = self.0.get(&instance.name());
        then.is_some_and(|then| *then != stop_mark(instance))
    }
}

/// Kill `instance`'s supervisor and node with SIGKILL, as a crash does, wait until they have
/// exited, and record the stop in the state file. The supervisor is killed first, so the node is
/// never restarted. A daemon supervisor leads its session, whose process group holds its node, so
/// the group is killed: that ends a node the supervisor has just started again and that has not
/// taken its lock yet. Any other supervisor is killed alone, then the process group of the node
/// it named last, as it starts each node in a group of its own. Last, the node is killed through
/// its own lock.
pub fn kill(instance: &Instance) -> Result<(), ProcessError> {
    refuse_managed(instance, "stop")?;
    let name = instance.name();
    let (supervisor_lock, node_lock) = (instance.supervisor_lock_path(), instance.lock_path());
    let seconds = EXIT_WAIT.as_secs();
    let timeout = || ProcessError::Timeout {
        name: name.clone(),
        seconds,
    };
    let mut killed = false;
    // The pid of a supervisor in the foreground, killed alone.
    let mut foreground = None;
    // The supervisor this call has just ended: the only writer whose state file names a node pid
    // that is trusted without the node's own pid file.
    let mut ended = None;
    if let Some(pid) = supervisor_pid(instance)? {
        let daemon = leads_session(pid);
        let sent = if daemon {
            send_group(pid, Signal::SIGKILL)?
        } else {
            send(pid, Signal::SIGKILL)?
        };
        if sent && !wait_unlocked(&supervisor_lock, EXIT_WAIT)? {
            return Err(timeout());
        }
        killed = sent;
        ended = sent.then_some(pid);
        foreground = (sent && !daemon).then_some(pid);
    }
    // Read once the supervisor has exited, so that it names the last node the supervisor started.
    let state = SupervisorState::read(&instance.state_path())?;
    if let Some(pid) = foreground {
        kill_node_group(state.as_ref(), pid)?;
    }
    // A state file left by a supervisor that died unseen may name a pid the system has since
    // reused: it is trusted only when it is the file of the supervisor just killed.
    let recorded = state.as_ref().filter(|s| Some(s.supervisor_pid) == ended);
    let node = read_pid(&instance.pid_path()).or(recorded.and_then(|s| s.pid));
    if let Some(pid) = node
        && signal_if_locked(pid, Signal::SIGKILL, &node_lock)?
    {
        if !wait_unlocked(&node_lock, EXIT_WAIT)? {
            return Err(timeout());
        }
        killed = true;
    }
    if !killed {
        return Err(ProcessError::NotRunning { name });
    }
    let Some(mut state) = state else {
        return Ok(());
    };
    state.status = SupervisedStatus::Stopped;
    state.pid = None;
    state.last_exit = Some("signal: 9 (SIGKILL)".into());
    state.write(&instance.state_path())
}

/// SIGKILL the process group of the node that `state` names, when `supervisor`, a supervisor in
/// the foreground killed a moment ago, wrote it: such a supervisor starts each node in a group of
/// its own, and the last one may not hold its lock yet. The group is signalled only while the
/// node's pid still leads one.
fn kill_node_group(state: Option<&SupervisorState>, supervisor: u32) -> Result<(), ProcessError> {
    let named =
        state.filter(|state| state.supervisor_pid == supervisor && state.status.is_running());
    let node = named.and_then(|state| state.pid);
    if let Some(pid) = node.filter(|&pid| pid != supervisor && leads_group(pid)) {
        send_group(pid, Signal::SIGKILL)?;
    }
    Ok(())
}

/// The command line a restart of the running `instance` starts again, the program first, as its
/// supervisor recorded it; refused, before anything is stopped, for a role that does not run, one
/// a service manager or no supervisor runs, one whose supervisor runs in the foreground (it leads
/// no session of its own), and a recorded program that is no longer on disk.
pub fn recorded_start(instance: &Instance) -> Result<Vec<OsString>, ProcessError> {
    refuse_managed(instance, "restart")?;
    let status = status(instance)?.status;
    let name = instance.name();
    if !status.is_running() {
        return Err(ProcessError::NotRunning { name });
    }
    // The state file is the supervisor's, trusted while its lock is held: a node that runs
    // without one has no command line recorded, and an old state file's is not the node's.
    if status == SupervisedStatus::OnlineUnsupervised {
        return Err(ProcessError::Unsupervised { name });
    }
    if !supervisor_pid(instance)?.is_none_or(leads_session) {
        let reason = "its supervisor runs in the foreground (`start --no-daemon`): stop it, then start it again where it should run".to_owned();
        return Err(ProcessError::Refused { name, reason });
    }
    let argv = recorded_argv(instance)?.ok_or_else(|| ProcessError::State {
        path: instance.state_path(),
        reason: "no state file".into(),
    })?;
    if let Some(program) = argv.first().map(Path::new).filter(|p| !p.is_file()) {
        let reason = format!(
            "its recorded program {} is no longer there: stop it, then start it with the program you mean",
            program.display()
        );
        return Err(ProcessError::Refused { name, reason });
    }
    Ok(argv)
}

/// The command line the supervisor of `instance` last recorded, the program first, whether the
/// role runs or not; `None` when it has no state file.
pub fn recorded_argv(instance: &Instance) -> Result<Option<Vec<OsString>>, ProcessError> {
    let state = SupervisorState::read(&instance.state_path())?;
    Ok(state.map(|state| state.argv.into_iter().map(Into::into).collect()))
}

/// Stop `instance`, then start it again as a daemon with the argv its supervisor ran and `env`
/// ([`recorded_start`]).
pub fn restart(instance: &Instance, env: &Env) -> Result<(), ProcessError> {
    let argv = recorded_start(instance)?;
    stop(instance)?;
    start(instance, &argv, env, true)
}

/// How long `start` waits for the supervisor to confirm a start, a loaded machine included; then
/// the start is not confirmed yet ([`ProcessError::Unconfirmed`]).
pub const CONFIRM_WAIT: Duration = Duration::from_secs(10);

/// The exit status of a role's `start` or `restart` that its supervisor did not confirm within
/// [`CONFIRM_WAIT`]: neither 0 (started) nor 1 (failed).
pub const UNCONFIRMED: u8 = 3;

/// Wait until the supervisor of `instance`, just started as a daemon, confirms the start in its own
/// record (its state file), and give the role's row. The start is confirmed once the node the
/// record names has stayed up for [`MIN_UPTIME`], the supervisor's own measure of a run that is not
/// a quick exit, counted on this command's own monotonic clock from the moment it first saw that
/// node online, never from the start time in the record: the wall clock may be set back or forward
/// meanwhile (a time service soon after a boot). It failed when the supervisor has given up (or
/// exited), or when after [`CONFIRM_WAIT`] it keeps restarting its node (it has restarted it, and
/// no node stayed up that long); the error says why from the node's last words in its error
/// capture. A first node that is not confirmed after [`CONFIRM_WAIT`] is not confirmed yet.
pub fn confirm_start(instance: &Instance) -> Result<StatusRow, ProcessError> {
    let deadline = Instant::now() + CONFIRM_WAIT;
    // The node seen online (its pid and the supervisor's count of restarts) and when it was first.
    let mut seen: Option<((u32, u32), Instant)> = None;
    loop {
        let state = SupervisorState::read(&instance.state_path()).ok().flatten();
        let gone = !is_locked(&instance.supervisor_lock_path())?;
        let given_up = gone || state.as_ref().is_some_and(|s| !s.status.is_running());
        let node = state.as_ref().and_then(online_node);
        seen = match (node, seen) {
            (Some(node), Some((was, at))) if node == was => Some((node, at)),
            (Some(node), _) => Some((node, Instant::now())),
            (None, _) => None,
        };
        if !given_up && seen.is_some_and(|(_, at)| at.elapsed() >= MIN_UPTIME) {
            return status(instance);
        }
        let late = Instant::now() >= deadline;
        if given_up || (late && state.as_ref().is_some_and(|s| s.restarts > 0)) {
            return Err(exited_at_start(instance, state, given_up));
        }
        if late {
            let (name, seconds) = (instance.name(), CONFIRM_WAIT.as_secs());
            let role = instance.role.name();
            return Err(ProcessError::Unconfirmed {
                name,
                seconds,
                role,
            });
        }
        thread::sleep(POLL);
    }
}

/// The failed start of `instance` when its supervisor has given up on it since: the supervisor has
/// ended (its lock is free), its record says `errored`, and no node holds the role's lock. The
/// error is the one [`confirm_start`] gives for a supervisor that gave up at the start. Also when
/// its supervisor runs and has started its node again three times, as for a
/// unit, since this command first looked at it: a node that ends after its first second, on which
/// a supervisor never gives up. `None` otherwise, also for a role that a service manager or a hand
/// runs, or that was stopped.
pub fn given_up(instance: &Instance) -> Option<ProcessError> {
    let state = SupervisorState::read(&instance.state_path())
        .ok()
        .flatten()?;
    if is_locked(&instance.supervisor_lock_path()).is_ok_and(|held| held) {
        let (supervisor, restarts) = (state.supervisor_pid, state.restarts);
        let mut seen = RESTARTS_SEEN.lock().unwrap_or_else(PoisonError::into_inner);
        let again = restarts.saturating_sub(*seen.entry(supervisor).or_insert(restarts));
        let failing = again >= RESTARTS_GIVEN_UP;
        return failing.then(|| exited_at_start(instance, Some(state), false));
    }
    let free = |lock: &Path| is_locked(lock).is_ok_and(|held| !held);
    let gone = free(&instance.supervisor_lock_path()) && free(&instance.lock_path());
    (gone && state.status == SupervisedStatus::Errored)
        .then(|| exited_at_start(instance, Some(state), true))
}

/// The node that `state` names, as its pid and the supervisor's count of restarts, while it is
/// `online` and runs as its supervisor's child.
fn online_node(state: &SupervisorState) -> Option<(u32, u32)> {
    let pid = state
        .pid
        .filter(|_| state.status == SupervisedStatus::Online)?;
    child_runs(pid, state.supervisor_pid).then_some((pid, state.restarts))
}

/// Whether `pid` runs, not a zombie, as a child of `parent`; where its `/proc` files cannot be
/// read, whether it exists at all (`kill(pid, 0)`, which a process that has exited answers with
/// ESRCH). Those files are missing where `/proc` is, and hidden where `/proc` is mounted with
/// `hidepid`: there a node that holds keys, and so is not dumpable, is shown to root only. The
/// supervisor's record names a node that has exited until it records the exit.
fn child_runs(pid: u32, parent: u32) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        // After the command name, in parentheses: the process's state, then its parent's pid.
        Ok(stat) => stat.rsplit_once(") ").is_some_and(|(_, rest)| {
            let mut fields = rest.split(' ');
            !matches!(fields.next(), Some("Z" | "X")) && fields.next() == Some(&parent.to_string())
        }),
        Err(_) => exists(pid),
    }
}

/// Whether the process `pid` exists, as `kill(pid, 0)` says without sending a signal.
pub(crate) fn exists(pid: u32) -> bool {
    i32::try_from(pid)
        .is_ok_and(|pid| nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None).is_ok())
}

/// Whether the process `pid` has ended: `kill(pid, 0)` answers ESRCH. A process of another user
/// (EPERM) exists.
fn ended(pid: u32) -> bool {
    let pid = i32::try_from(pid).map(nix::unistd::Pid::from_raw);
    pid.is_ok_and(|pid| nix::sys::signal::kill(pid, None) == Err(nix::errno::Errno::ESRCH))
}

/// The error of a start whose node exited at its start, as the supervisor's last `state` tells
/// it: it gave up (`given_up`), or it keeps restarting the node.
fn exited_at_start(
    instance: &Instance,
    state: Option<SupervisorState>,
    given_up: bool,
) -> ProcessError {
    let exit = state.and_then(|s| s.last_exit);
    let again = if given_up {
        ""
    } else {
        "; it keeps restarting"
    };
    let exit = exit.map_or_else(String::new, |exit| format!(" ({exit}{again})"));
    let last = tail(&instance.error_log_path(), 3);
    let last = last.map(|(text, _)| String::from_utf8_lossy(&text).into_owned());
    let last = last.unwrap_or_default();
    let why = last.lines().map(str::trim).rfind(|line| !line.is_empty());
    let why = why.map_or_else(String::new, |line| format!("{line}: "));
    let role = instance.role;
    let options = instance_options(&instance.token, &instance.network);
    let reason =
        format!("it exited at its start{exit}: {why}see `heartwood {role} log --error{options}`");
    ProcessError::Refused {
        name: instance.name(),
        reason,
    }
}

/// The process table row of `instance`.
pub fn status(instance: &Instance) -> Result<StatusRow, ProcessError> {
    let lock = instance.supervisor_lock_path();
    let owner = held_pid(&lock)?;
    let supervised = owner.is_some() || is_locked(&lock)?;
    let state = SupervisorState::read(&instance.state_path())?;
    let (status, pid, recorded) = match &state {
        _ if !supervised && is_locked(&instance.lock_path())? => {
            let status = match ManagerRecord::read(&instance.manager_path())? {
                Some(_) => SupervisedStatus::OnlineSystemd,
                None => SupervisedStatus::OnlineUnsupervised,
            };
            (status, read_pid(&instance.pid_path()), None)
        }
        // A node the record names that has ended (a record that could not be written since, on a
        // full disk) is not running: launching, as its supervisor starts it again.
        Some(s) if supervised && owner.is_none_or(|pid| pid == s.supervisor_pid) => match s.pid {
            Some(pid) if s.status.is_running() && ended(pid) => {
                (SupervisedStatus::Launching, None, Some(s))
            }
            _ => (s.status, s.pid, Some(s)),
        },
        _ if supervised => (SupervisedStatus::Launching, None, None),
        Some(s) if s.status == SupervisedStatus::Errored => (s.status, None, Some(s)),
        _ => (SupervisedStatus::Stopped, None, None),
    };
    let running = pid.filter(|_| status.is_running());
    let now = SystemClock.now_ms();
    let sample = running.and_then(|pid| process_table::sample(pid).ok());
    let age = sample.and_then(|s| s.age);
    // A start time in the future, or one too far in the past to subtract, gives no uptime. A node
    // with no supervisor (under a service manager, or run by hand) has no start record: its
    // uptime is its process's age.
    let uptime = recorded
        .and_then(|s| s.started_at_ms)
        .filter(|_| supervised && running.is_some())
        .and_then(|at| u64::try_from(now.checked_sub(at)?).ok())
        .map(Duration::from_millis)
        .or_else(|| age.filter(|_| !supervised));
    let version = recorded
        .map(|s| s.version.as_str())
        .or_else(|| process_table::running_version(running?, &instance.pid_path(), age?, now))
        .or_else(|| (status == SupervisedStatus::Stopped && state.is_none()).then_some(VERSION))
        .unwrap_or("unknown");
    Ok(StatusRow {
        pid,
        name: instance.name(),
        version: version.to_owned(),
        status,
        uptime,
        restarts: recorded.map_or(0, |s| s.restarts),
        cpu_percent: sample.map(|s| s.cpu_percent),
        rss_bytes: sample.map(|s| s.rss_bytes),
    })
}

/// The record of the service manager that runs `instance`: only while its node holds its lock
/// without a supervisor, the record being the node's own ([`ManagerRecord`]), and a stale one
/// naming nothing.
pub(crate) fn managed_by(instance: &Instance) -> Result<Option<ManagerRecord>, ProcessError> {
    let node = !is_locked(&instance.supervisor_lock_path())? && is_locked(&instance.lock_path())?;
    match node {
        true => ManagerRecord::read(&instance.manager_path()),
        false => Ok(None),
    }
}

/// Refuse the command of a node that a service manager runs, naming the manager's `verb`
/// (`stop` or `restart`): the manager would start a stopped node again.
fn refuse_managed(instance: &Instance, verb: &str) -> Result<(), ProcessError> {
    refuse_managed_with(instance, |unit| {
        let unit = crate::service::unit_words(unit).join(" ");
        format!("`systemctl --user {verb} {unit}` (`systemctl {verb} {unit}` for a system unit)")
    })
}

/// Refuse the command of a node that a service manager runs, naming the command `command` gives
/// for its unit.
fn refuse_managed_with(
    instance: &Instance,
    command: impl FnOnce(&str) -> String,
) -> Result<(), ProcessError> {
    let Some(record) = managed_by(instance)? else {
        return Ok(());
    };
    let command = command(&record.unit);
    let (name, manager) = (instance.name(), record.manager.name());
    Err(ProcessError::Managed {
        name,
        manager,
        command,
    })
}

/// Print the last `lines` lines of `instance`'s log, or of its error capture, and follow it.
pub fn log(
    instance: &Instance,
    lines: usize,
    error: bool,
    follow: bool,
) -> Result<(), ProcessError> {
    // A node a service manager runs prints to the manager's journal: a capture there is an
    // earlier start's.
    refuse_managed_with(instance, |unit| {
        format!("`journalctl --user -u {unit}` (`journalctl -u {unit}` for a system unit)")
    })?;
    let path = match error {
        true => instance.error_log_path(),
        false => instance.out_log_path(),
    };
    log_file(instance, &path, lines, follow)
}

/// Print the last `lines` lines of the file at `path`, a log of `instance`, and follow it when
/// asked; a missing file is [`ProcessError::NoLog`].
pub fn log_file(
    instance: &Instance,
    path: &Path,
    lines: usize,
    follow: bool,
) -> Result<(), ProcessError> {
    if !path.exists() {
        let (name, path) = (instance.name(), path.to_path_buf());
        return Err(ProcessError::NoLog { name, path });
    }
    let mut file = at(path, File::open(path))?;
    let (text, mut offset) = tail_file(&mut file, path, lines)?;
    let mut out = std::io::stdout().lock();
    let header = format!(
        "Tailing last {lines} lines for [{}] process (change the value with --lines option)",
        instance.name()
    );
    let text = String::from_utf8_lossy(&text);
    let mut shown = written(writeln!(out, "{header}\n{}", text.trim()));
    while follow && shown.is_ok() {
        thread::sleep(FOLLOW);
        shown = follow_once(&mut file, path, &mut offset, &mut out);
    }
    match shown {
        // The reader is gone (`| head`): a quiet end, as `tail`'s.
        Err(ProcessError::Output(error)) if error.closed => Ok(()),
        shown => shown,
    }
}

/// One look at the followed log at `path`, read up to `offset` through `file`: what was written
/// since goes to `out`. After a rotation the rest of the old file comes first, then the new one
/// from its start; a file cut short is read again from its start.
pub fn follow_once(
    file: &mut File,
    path: &Path,
    offset: &mut u64,
    out: &mut dyn Write,
) -> Result<(), ProcessError> {
    let mut next = match File::open(path) {
        // Rotation can leave a gap between removing the old name and creating the new one.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        result => at(path, result)?,
    };
    let before = at(path, file.metadata())?;
    let after = at(path, next.metadata())?;
    // Keep the old file open until the comparison, so its inode cannot be reused.
    if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
        at(path, file.seek(SeekFrom::Start(*offset)))?;
        copy(file, path, out)?;
        *offset = 0;
    } else if after.len() < *offset {
        *offset = 0;
    }
    at(path, next.seek(SeekFrom::Start(*offset)))?;
    let rest = after.len().saturating_sub(*offset);
    copy(&mut (&mut next).take(rest), path, out)?;
    *offset = at(path, next.stream_position())?;
    *file = next;
    Ok(())
}

/// Copy what is left of `from`, the log at `path`, to `out`: an error of the log names its file, one
/// of the output the output.
fn copy(from: &mut impl Read, path: &Path, out: &mut dyn Write) -> Result<(), ProcessError> {
    loop {
        let mut part = Vec::new();
        at(path, from.by_ref().take(64 * 1024).read_to_end(&mut part))?;
        if part.is_empty() {
            return Ok(());
        }
        written(out.write_all(&part))?;
    }
}

/// The last `lines` lines of the file at `path` (found in its last `64 KiB × (lines + 1)`), and
/// the file's length.
pub fn tail(path: &Path, lines: usize) -> Result<(Vec<u8>, u64), ProcessError> {
    tail_file(&mut at(path, File::open(path))?, path, lines)
}

fn tail_file(file: &mut File, path: &Path, lines: usize) -> Result<(Vec<u8>, u64), ProcessError> {
    let len = at(path, file.metadata())?.len();
    let window = u64::try_from(lines).unwrap_or(u64::MAX).saturating_add(1);
    let window = window.saturating_mul(64 * 1024).min(len);
    let text = read_range(file, path, len - window, window)?;
    let body = text.strip_suffix(b"\n").unwrap_or(&text);
    let newlines = body.iter().enumerate().rev().filter(|(_, b)| **b == b'\n');
    let from = match lines.checked_sub(1) {
        None => text.len(),
        Some(n) => newlines.map(|(i, _)| i + 1).nth(n).unwrap_or(0),
    };
    Ok((text.get(from..).unwrap_or_default().to_vec(), len))
}

/// The words that run `instance`'s node, after the program: `<role> run --token <token> --network
/// <network>`, each name as [`flag_words`] gives it.
pub fn run_words(instance: &Instance) -> impl Iterator<Item = String> {
    [instance.role.name(), "run"]
        .map(str::to_owned)
        .into_iter()
        .chain(flag_words("--token", &instance.token))
        .chain(flag_words("--network", &instance.network))
}

/// The process operations over the role commands, running `binary` as the supervisor and the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Supervisors {
    /// The `heartwood` binary.
    pub binary: PathBuf,
}

impl Supervisors {
    /// The node's command line: `<binary> <role> run --token <token> --network <network>`, then
    /// the `extra` arguments.
    pub fn node_argv_with(&self, instance: &Instance, extra: &[OsString]) -> Vec<OsString> {
        let mut argv = vec![self.binary.clone().into_os_string()];
        argv.extend(run_words(instance).map(OsString::from));
        argv.extend(extra.iter().cloned());
        argv
    }
}

impl ProcessOps for Supervisors {
    fn start(&self, instance: &Instance, env: &Env, args: &[OsString]) -> Result<(), ProcessError> {
        start(instance, &self.node_argv_with(instance, args), env, true)
    }

    fn stop(&self, instance: &Instance) -> Result<(), ProcessError> {
        stop(instance)
    }

    fn kill(&self, instance: &Instance) -> Result<(), ProcessError> {
        kill(instance)
    }

    fn status(&self, instance: &Instance) -> Result<StatusRow, ProcessError> {
        status(instance)
    }
}

/// The five `HEARTWOOD_PATH_*` variables of `instance`'s directories.
pub fn path_env(instance: &Instance) -> Env {
    path_vars(&instance.paths)
        .map(|(name, dir)| (name.into(), dir.into()))
        .collect()
}

/// `len` bytes of `file` (at `path`) from `start`.
fn read_range(file: &mut File, path: &Path, start: u64, len: u64) -> Result<Vec<u8>, ProcessError> {
    let mut bytes = Vec::new();
    at(path, file.seek(SeekFrom::Start(start)))?;
    at(path, file.take(len).read_to_end(&mut bytes))?;
    Ok(bytes)
}

/// The pid of the supervisor that holds `instance`'s supervisor lock, as the lock file records
/// it; the state file's, for a supervisor that recorded none (one started by an earlier build).
pub fn supervisor_pid(instance: &Instance) -> Result<Option<u32>, ProcessError> {
    let lock = instance.supervisor_lock_path();
    if let Some(pid) = held_pid(&lock)? {
        return Ok(Some(pid));
    }
    let state = SupervisorState::read(&instance.state_path())?;
    Ok(state
        .filter(|_| is_locked(&lock).unwrap_or(false))
        .map(|s| s.supervisor_pid))
}

/// The pid in the pid file at `path`, if it holds one.
fn read_pid(path: &Path) -> Option<u32> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Wait until the lock at `path` is released, for at most `timeout`; gives whether it was.
pub(crate) fn wait_unlocked(path: &Path, timeout: Duration) -> Result<bool, ProcessError> {
    let deadline = Instant::now() + timeout;
    while is_locked(path)? {
        if Instant::now() >= deadline {
            return Ok(false);
        }
        thread::sleep(POLL);
    }
    Ok(true)
}
