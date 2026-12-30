//! `heartwood supervise`: the built-in supervisor of one role of one instance, with pm2's
//! semantics.
//!
//! - It holds its lock (`<role>.supervisor.lock`) while it runs and writes its state file
//!   ([`state`]) at every change: `launching` before each start of the node, `online` once it
//!   runs, `stopping`, then `stopped`, or `errored`.
//! - It runs the node with an explicit argv and its own environment (the caller's, with the
//!   instance's five `HEARTWOOD_PATH_*`, from which it also takes the instance's directories), its
//!   output captured to the `-out.log` and `-error.log` files ([`logs`]); its own lines go to
//!   `-out.log` with the prefix `supervisor:`.
//! - A node that exits without a stop request is restarted at once. A run under 1 s is unstable
//!   while the supervisor is under 5 s old, and at the 5th unstable run the status is `errored`
//!   and the supervisor exits; later short runs are restarted for good, as pm2 does ([`restart`]).
//! - SIGTERM or SIGINT asks it to stop: it sends SIGINT to the node, SIGKILL after 30 s, and exits
//!   when the node has ([`signals`]). SIGHUP is ignored. With `--daemon` it first leaves the
//!   caller's session, so that a closing terminal never reaches it, and leads a session of its
//!   own, whose one process group holds its node: `kill` ends both at once. In the foreground the
//!   node leads a process group of its own instead, so that a terminal's SIGINT or hang-up never
//!   reaches it except through the supervisor. A daemon also closes every descriptor above the
//!   standard streams that its caller left open ([`descriptors`]), so that it never holds a lock
//!   of the caller's.

pub mod descriptors;
pub mod logs;
pub mod manager;
pub mod restart;
pub mod signals;
pub mod state;

use std::error::Error;
use std::ffi::{CString, OsString};
use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{BufRead, BufReader, ErrorKind, PipeReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use heartwood_kernel::paths::resolve_paths;
use heartwood_kernel::{Clock, SystemClock};
use nix::fcntl::{OFlag, openat, renameat};
use nix::spawn::{PosixSpawnAttr, PosixSpawnFileActions, PosixSpawnFlags, posix_spawnp};
use nix::sys::signal::SigSet;
use nix::sys::signal::Signal::{self, SIGCHLD, SIGHUP, SIGINT, SIGKILL, SIGPIPE, SIGQUIT, SIGTERM};
use nix::sys::stat::Mode;
use nix::sys::wait::{Id, WaitPidFlag, WaitStatus, waitid, waitpid};
use nix::unistd::{Pid, UnlinkatFlags, unlinkat};

use self::logs::{Capture, ROTATE_AT};
use self::restart::{AfterExit, Restarts};
use self::signals::KILL_AFTER;
use self::state::SupervisorState;
use crate::errors::ProcessError;
use crate::instance_index;
use crate::seams::{Instance, Role, SupervisedStatus};

/// The version a Heartwood node reports, as the state file and `status` show it: the plain crate
/// version. The nodes of `v0.1.0-testnet.1` reported `4.3.1-heartwood.<crate version>`
/// ([`heartwood_kernel::utils::release`]); the node's own `VERSION` is this one.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// How often the supervisor looks at its node and its signals.
const POLL: Duration = Duration::from_millis(50);
/// How long the supervisor waits for the last output of a node that exited.
const DRAIN: Duration = Duration::from_secs(1);
/// The longest piece of a line copied at once from the node's output.
const CHUNK: u64 = 64 * 1024;
/// How often a state that could not be written (a full disk) is tried again while the node runs.
const STATE_AGAIN: Duration = Duration::from_secs(1);

/// The arguments of the hidden `heartwood supervise` command, which `start` writes.
#[derive(Debug, Clone, PartialEq, Eq, clap::Args)]
pub struct SuperviseArgs {
    /// The role.
    #[arg(long)]
    pub role: Role,
    /// The instance's token.
    #[arg(long)]
    pub token: String,
    /// The instance's network.
    #[arg(long)]
    pub network: String,
    /// Leave the caller's session first.
    #[arg(long)]
    pub daemon: bool,
    /// The node's command line, the program first.
    #[arg(last = true, required = true)]
    pub argv: Vec<OsString>,
}

impl SuperviseArgs {
    /// The command line after the program that supervises `instance`'s node, run with `argv`:
    /// `supervise --role <role> --token <token> --network <network> [--daemon] -- <argv>`.
    pub fn command_line(instance: &Instance, argv: &[OsString], daemon: bool) -> Vec<OsString> {
        let role = instance.role.name();
        let flags = ["--role", role, "--token", &instance.token];
        let mut args: Vec<OsString> = ["supervise"].iter().chain(&flags).map(Into::into).collect();
        args.extend(["--network".into(), instance.network.clone().into()]);
        args.extend(daemon.then(|| "--daemon".into()));
        args.push("--".into());
        args.extend(argv.iter().cloned());
        args
    }

    /// Leave the caller's session when a daemon, then supervise the instance, its directories
    /// taken from the environment; never returns.
    pub fn run(self) -> ! {
        // Held from here on, as [`Supervisor::start`] holds them for good.
        let _ = [SIGTERM, SIGINT, SIGHUP]
            .into_iter()
            .collect::<SigSet>()
            .thread_block();
        if self.daemon {
            // Fails only for a process group leader, which `start` never spawns.
            let _ = nix::unistd::setsid();
            // A Ctrl-C or hang-up sent to the caller's process group while this was still in it
            // was meant for the caller (a restart, which holds them itself), not for the node.
            signals::drop_pending(&[SIGINT, SIGHUP]);
            // Nothing of the caller's stays open in a process that outlives it, nor in its node.
            descriptors::close_inherited();
        }
        let env = |name: &str| std::env::var(name).ok();
        let home = std::env::home_dir().unwrap_or_default();
        let cwd = std::env::current_dir().unwrap_or_default();
        let paths = resolve_paths(&self.token, &self.network, &env, &home, &cwd);
        let (token, network, role) = (self.token, self.network, self.role);
        let instance = Instance {
            token,
            network,
            role,
            paths,
        };
        serve(instance, self.argv, self.daemon)
    }
}

/// Supervise `instance`'s node, run with `argv` (the program first), until a stop; never returns.
/// The exit status is 0 after a stop and 1 when the supervisor gave up or could not start.
pub fn supervise(instance: Instance, argv: Vec<OsString>) -> ! {
    serve(instance, argv, false)
}

/// [`supervise`]; a `daemon` points its stderr at `/dev/null` once it has started, as the pipe
/// that carried its start error to `start` is closed then.
fn serve(instance: Instance, argv: Vec<OsString>, daemon: bool) -> ! {
    let code = match Supervisor::start(instance, argv) {
        Ok(mut supervisor) => {
            if daemon && let Ok(null) = File::options().write(true).open("/dev/null") {
                let _ = nix::unistd::dup2_stderr(&null);
            }
            supervisor.run()
        }
        Err(e) => {
            eprintln!("supervisor: {e}");
            1
        }
    };
    std::process::exit(code)
}

/// Create `instance`'s run directory and its missing parents with mode 0700, or
/// narrow an existing one to 0700; refused when another user owns it. The directory is checked
/// and dropped: what makes files in it should hold it ([`RunDir::open`]).
pub fn run_dir(instance: &Instance) -> Result<PathBuf, ProcessError> {
    RunDir::open(instance).map(|dir| dir.path)
}

/// A run directory held open. The files of a lock, a pid and a state are opened, made, renamed and
/// removed relative to its descriptor, so a directory swapped for a link, or for another user's,
/// after its checks is never where they land. Each method takes a file's path, as [`Instance`]
/// names it, and uses its last component within the directory held.
#[derive(Debug)]
pub struct RunDir {
    dir: File,
    path: PathBuf,
    euid: u32,
}

impl RunDir {
    /// Make `instance`'s run directory as [`run_dir`] does and hold it: opened without following
    /// a link, and narrowed to 0700 through the descriptor, which succeeds only for the user the
    /// directory belongs to.
    pub fn open(instance: &Instance) -> Result<RunDir, ProcessError> {
        let path = instance.run_dir();
        if let Some(parent) = path.parent() {
            at(parent, private_parent(parent))?;
        }
        // Made private as it is made, so it is never there with a wider mode.
        match DirBuilder::new().mode(0o700).create(&path) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            made => at(&path, made)?,
        }
        let held = at(&path, RunDir::hold(&path))?;
        at(
            &path,
            held.dir.set_permissions(Permissions::from_mode(0o700)),
        )?;
        Ok(held)
    }

    /// The directory of the file at `path`, held without following a link.
    pub fn beside(path: &Path) -> Result<RunDir, ProcessError> {
        let dir = directory_of(path);
        at(dir, RunDir::hold(dir))
    }

    /// [`RunDir::beside`]; `None` when the directory is not there.
    pub(crate) fn beside_if_there(path: &Path) -> Result<Option<RunDir>, ProcessError> {
        let dir = directory_of(path);
        match RunDir::hold(dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            held => at(dir, held).map(Some),
        }
    }

    /// Hold the directory at `path` for the user `euid`: refused unless that user, or root, owns it
    /// (the descriptor's owner, not whether a chmod succeeds, which it does for root).
    fn hold_as(path: &Path, euid: u32) -> std::io::Result<RunDir> {
        let flags = (OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW).bits();
        let dir = File::options().read(true).custom_flags(flags).open(path)?;
        refuse_other_owner(&dir.metadata()?, euid)?;
        Ok(RunDir {
            dir,
            path: path.to_path_buf(),
            euid,
        })
    }

    fn hold(path: &Path) -> std::io::Result<RunDir> {
        RunDir::hold_as(path, nix::unistd::geteuid().as_raw())
    }

    /// The file `path` names, opened in the directory, never through a link, and refused unless it
    /// is a regular file. The open does not wait: a FIFO in its place would block it until its
    /// other end opened.
    pub(crate) fn file(&self, path: &Path, flags: OFlag, mode: u32) -> std::io::Result<File> {
        let flags = flags | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK;
        let name = path.file_name().unwrap_or_default();
        let mode = Mode::from_bits_truncate(mode);
        let file = File::from(openat(&self.dir, name, flags, mode)?);
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(std::io::Error::other("not a regular file"));
        }
        refuse_other_owner(&meta, self.euid)?;
        Ok(file)
    }

    /// A new file with `mode`, for writing; refused when there is one.
    pub fn create(&self, path: &Path, mode: u32) -> std::io::Result<File> {
        self.file(path, OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL, mode)
    }

    /// Remove the file.
    pub fn remove(&self, path: &Path) -> std::io::Result<()> {
        let name = path.file_name().unwrap_or_default();
        Ok(unlinkat(&self.dir, name, UnlinkatFlags::NoRemoveDir)?)
    }

    pub(crate) fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        let names = (from.file_name(), to.file_name());
        let (from, to) = (names.0.unwrap_or_default(), names.1.unwrap_or_default());
        Ok(renameat(&self.dir, from, &self.dir, to)?)
    }

    pub(crate) fn read(&self, path: &Path) -> std::io::Result<String> {
        let mut text = String::new();
        (self.file(path, OFlag::O_RDONLY, 0)?).read_to_string(&mut text)?;
        Ok(text)
    }
}

/// Refuse what `meta` describes unless the user `euid` or root owns it: a lock, a state file or a
/// directory of another user names a pid to signal and a command line to run that this user did
/// not write, and root must not act on them.
fn refuse_other_owner(meta: &fs::Metadata, euid: u32) -> std::io::Result<()> {
    let owner = meta.uid();
    if owner == euid || owner == 0 {
        return Ok(());
    }
    let message = format!("it belongs to user {owner}, not to user {euid} (or root)");
    Err(std::io::Error::new(ErrorKind::PermissionDenied, message))
}

/// The directory `path` is in: `.` for a name alone.
fn directory_of(path: &Path) -> &Path {
    let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    parent.unwrap_or(Path::new("."))
}

/// Create missing directories privately and narrow a directory belonging to this account.
/// A pre-existing path managed by another account remains usable, including for a root start.
fn private_parent(dir: &Path) -> std::io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let flags = (OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW).bits();
    if let Ok(file) = File::options().read(true).custom_flags(flags).open(dir) {
        set_private_mode(&file, 0o700)?;
    }
    Ok(())
}

fn set_private_mode(file: &File, mode: u32) -> std::io::Result<()> {
    let meta = file.metadata()?;
    if meta.uid() == nix::unistd::geteuid().as_raw() && meta.mode() & 0o777 != mode {
        file.set_permissions(Permissions::from_mode(mode))?;
    }
    Ok(())
}

/// `result`, its error said to be about `path`.
pub(crate) fn at<T>(path: &Path, result: std::io::Result<T>) -> Result<T, ProcessError> {
    result.map_err(|e| ProcessError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })
}

/// The JSON value of the file at `path`, read in the run directory held without following a link;
/// `None` when there is no such file.
pub(crate) fn read_json(path: &Path) -> Result<Option<serde_json::Value>, ProcessError> {
    let Some(dir) = RunDir::beside_if_there(path)? else {
        return Ok(None);
    };
    let text = match dir.read(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        read => at(path, read)?,
    };
    // A file renamed in place before its data reached the disk is empty after a power cut: none.
    if text.trim().is_empty() {
        return Ok(None);
    }
    let invalid = |e: serde_json::Error| invalid_state(path, e.to_string());
    serde_json::from_str(&text).map(Some).map_err(invalid)
}

/// The error for a state or record file at `path` that does not hold what it should.
pub(crate) fn invalid_state(path: &Path, reason: String) -> ProcessError {
    ProcessError::State {
        path: path.to_path_buf(),
        reason,
    }
}

/// Write `value` to `path` with `mode`, atomically (a temporary file and a rename), in the run
/// directory `dir`, which was checked.
pub(crate) fn write_json(
    dir: &RunDir,
    path: &Path,
    value: &serde_json::Value,
    mode: u32,
) -> Result<(), ProcessError> {
    let temp = path.with_extension("json.tmp");
    let flags = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_TRUNC;
    let file = at(&temp, dir.file(&temp, flags, mode))?;
    at(&temp, (&file).write_all(format!("{value:#}\n").as_bytes()))?;
    at(&temp, file.sync_data())?;
    at(path, dir.rename(&temp, path))
}

/// A running supervisor.
struct Supervisor {
    instance: Instance,
    state: SupervisorState,
    out: Arc<Mutex<Capture>>,
    err: Arc<Mutex<Capture>>,
    signals: Receiver<Signal>,
    restarts: Restarts,
    /// When the supervisor started: the restart rule's window runs from it.
    created: Instant,
    /// Whether the node leads a process group of its own: always, unless the supervisor leads its
    /// session (a daemon).
    own_group: bool,
    dir: RunDir,
    /// The token's data root, where the instance index is ([`instance_index`]).
    index: PathBuf,
    /// When the state file last could not be written; `None` while it is up to date.
    unwritten: Option<Instant>,
    _lock: File,
}

impl Supervisor {
    fn start(instance: Instance, argv: Vec<OsString>) -> Result<Supervisor, ProcessError> {
        // Blocked before any thread starts, so every thread inherits the mask and only the
        // signal thread takes them; the node starts with none blocked ([`spawn`]).
        let mask: SigSet = [SIGTERM, SIGINT, SIGHUP].into_iter().collect();
        let pid = std::process::id();
        let blocked = mask.thread_block();
        blocked.map_err(|e| ProcessError::Signal {
            pid,
            message: e.to_string(),
        })?;
        let name = instance.name();
        let dir = RunDir::open(&instance)?;
        if instance.role == Role::Forger {
            crate::process::RunningForger::refuse_start(&instance)?;
        }
        let lock = signals::take_lock_in(&dir, &instance.supervisor_lock_path())?;
        let lock = lock.ok_or_else(|| ProcessError::AlreadyRunning { name: name.clone() })?;
        signals::record_pid(&lock, &instance.supervisor_lock_path())?;
        let argv: Option<Vec<String>> = argv.into_iter().map(|a| a.into_string().ok()).collect();
        let argv = argv.ok_or_else(|| ProcessError::Spawn {
            program: name.clone(),
            message: "the command line is not UTF-8".into(),
        })?;
        let out = Capture::open(&instance.out_log_path(), ROTATE_AT)?;
        let err = Capture::open(&instance.error_log_path(), ROTATE_AT)?;
        let (sender, signals) = mpsc::channel();
        thread::spawn(move || {
            while let Ok(signal) = mask.wait() {
                if sender.send(signal).is_err() {
                    break;
                }
            }
        });
        let state = SupervisorState {
            name,
            status: SupervisedStatus::Launching,
            supervisor_pid: pid,
            pid: None,
            argv,
            started_at_ms: None,
            restarts: 0,
            unstable: 0,
            last_exit: None,
            version: VERSION.to_owned(),
        };
        let index = instance_index::process_data_root(&instance.token);
        let supervisor = Supervisor {
            instance,
            state,
            out: Arc::new(Mutex::new(out)),
            err: Arc::new(Mutex::new(err)),
            signals,
            restarts: Restarts::default(),
            created: Instant::now(),
            own_group: !signals::leads_session(pid),
            dir,
            index,
            unwritten: None,
            _lock: lock,
        };
        // The first state is written here: a start whose state cannot be written (a full disk)
        // fails with the reason, which reaches `start` through the supervisor's standard error.
        let state_path = supervisor.instance.state_path();
        supervisor.state.write_in(&supervisor.dir, &state_path)?;
        // A node that cannot be listed by `top` still runs: the failure is said in the capture.
        if let Err(e) = instance_index::write(&supervisor.index, &supervisor.instance) {
            supervisor.line(&e.to_string());
        }
        Ok(supervisor)
    }

    /// Run and restart the node until a stop or the restart rule's end; gives the exit status.
    fn run(&mut self) -> i32 {
        loop {
            let (status, code) = match self.run_once() {
                Ok(AfterExit::Restart) => {
                    self.line("restarting the node");
                    continue;
                }
                Ok(AfterExit::RestartAfter(pause)) => {
                    self.line(&format!(
                        "the node exited within 1 s again: restarting it in {} s",
                        pause.as_secs()
                    ));
                    if self.wait_or_stop(pause) {
                        (SupervisedStatus::Stopped, 0)
                    } else {
                        continue;
                    }
                }
                Ok(AfterExit::Stop) => (SupervisedStatus::Stopped, 0),
                Ok(AfterExit::GiveUp) => {
                    self.line("the node exited within 1 s five times in its first 5 s");
                    (SupervisedStatus::Errored, 1)
                }
                Ok(AfterExit::GiveUpRapid) => {
                    let line = format!(
                        "the node exited within 1 s {} times in a row: not restarted",
                        restart::MAX_RAPID_EXITS
                    );
                    self.line(&line);
                    (SupervisedStatus::Errored, 1)
                }
                Err(e) => {
                    self.line(&e.to_string());
                    (SupervisedStatus::Errored, 1)
                }
            };
            self.set(status, None);
            if let Err(e) = instance_index::remove(&self.index, &self.instance) {
                self.line(&e.to_string());
            }
            return code;
        }
    }

    /// Wait `pause` before the next start, the node not running; true when a stop was asked for
    /// meanwhile (SIGHUP is ignored, as while the node runs).
    fn wait_or_stop(&mut self, pause: Duration) -> bool {
        self.set(SupervisedStatus::Launching, None);
        let end = Instant::now() + pause;
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            if let Ok(signal) = self.signals.recv_timeout(left)
                && signal != SIGHUP
            {
                self.line(&format!(
                    "{signal}: stopped while waiting to restart the node"
                ));
                return true;
            }
        }
        false
    }

    /// Run the node once, handling stop requests, and decide what follows its exit.
    fn run_once(&mut self) -> Result<AfterExit, ProcessError> {
        self.set(SupervisedStatus::Launching, None);
        let program = self.state.argv.first().cloned().unwrap_or_default();
        // The program may have been replaced since the last start (an update without a restart).
        if let Some(version) = version_of(&program) {
            self.state.version = version;
        }
        let failed = move |message: String| ProcessError::Spawn {
            program: program.clone(),
            message,
        };
        self.line(&format!("starting {}", self.state.argv.join(" ")));
        let (node, out, err) = match spawn(&self.state.argv, self.own_group) {
            Ok(spawned) => spawned,
            // The first start's failure is told to its caller; a later one is tried again.
            Err(e) if self.state.started_at_ms.is_some() => return Ok(self.failed_start(&e)),
            Err(e) => return Err(failed(e.to_string())),
        };
        let started = Instant::now();
        // The moment the node exits, taken by a thread that waits for it without reaping it, so
        // that the run's uptime does not include the poll below.
        let (exits, exited) = mpsc::channel();
        thread::spawn(move || {
            let flags = WaitPidFlag::WEXITED | WaitPidFlag::WNOWAIT;
            let _ = waitid(Id::Pid(node), flags);
            let _ = exits.send(Instant::now());
        });
        let pumps = [pump(out, &self.out), pump(err, &self.err)];
        self.state.started_at_ms = Some(SystemClock.now_ms());
        let pid = node.as_raw().unsigned_abs();
        self.set(SupervisedStatus::Online, Some(pid));
        let (mut interrupted, mut killed) = (None::<Instant>, false);
        let exit = loop {
            if let Ok(signal) = self.signals.recv_timeout(POLL)
                && signal != SIGHUP
                && interrupted.is_none()
            {
                self.set(SupervisedStatus::Stopping, Some(pid));
                self.line(&format!("{signal}: SIGINT to the node {pid}"));
                // The child is not reaped yet, so its pid names no other process.
                signals::send(pid, SIGINT)?;
                interrupted = Some(Instant::now());
            }
            let status = waitpid(node, Some(WaitPidFlag::WNOHANG));
            let status = status.map_err(|e| failed(e.to_string()))?;
            match status {
                WaitStatus::Exited(_, code) => break format!("exit status: {code}"),
                WaitStatus::Signaled(_, signal, _) => {
                    break format!("signal: {} ({signal})", signal as i32);
                }
                _ => {}
            }
            self.state_again();
            if !killed && interrupted.is_some_and(|at| at.elapsed() >= KILL_AFTER) {
                self.line(&format!("the node {pid} did not stop within 30 s: SIGKILL"));
                signals::send(pid, SIGKILL)?;
                killed = true;
            }
        };
        #[cfg(feature = "test-exit-hold")]
        if let Some(hold) = exit_hold()
            && matches!(self.signals.recv_timeout(hold), Ok(signal) if signal != SIGHUP)
        {
            interrupted = interrupted.or(Some(Instant::now()));
        }
        let deadline = Instant::now() + DRAIN;
        while pumps.iter().any(|p| !p.is_finished()) && Instant::now() < deadline {
            thread::sleep(POLL);
        }
        let ended = exited
            .recv_timeout(DRAIN)
            .unwrap_or_else(|_| Instant::now());
        let uptime = ended.saturating_duration_since(started);
        self.line(&format!(
            "the node exited ({exit}) after {} ms",
            uptime.as_millis()
        ));
        self.state.last_exit = Some(exit.to_string());
        let age = self.created.elapsed();
        Ok(self.restarts.after_exit(uptime, age, interrupted.is_some()))
    }

    /// After a start of the node that failed (`why`), its program gone or not runnable for a
    /// moment: counted as a rapid exit, and tried again after a pause.
    fn failed_start(&mut self, why: &dyn std::fmt::Display) -> AfterExit {
        self.line(&format!("the node did not start: {why}"));
        match self.restarts.after_failed_start(self.created.elapsed()) {
            AfterExit::RestartAfter(pause) => {
                self.line(&format!("trying again in {} s", pause.as_secs()));
                match self.wait_or_stop(pause) {
                    true => AfterExit::Stop,
                    false => AfterExit::Restart,
                }
            }
            other => other,
        }
    }

    /// Record `status` and the node's `pid` in the state file, and say so in the capture.
    fn set(&mut self, status: SupervisedStatus, pid: Option<u32>) {
        self.state.status = status;
        self.state.pid = pid;
        self.state.restarts = self.restarts.total;
        self.state.unstable = self.restarts.unstable;
        let written = self.state.write_in(&self.dir, &self.instance.state_path());
        if let Err(e) = &written {
            self.line(&e.to_string());
        }
        self.unwritten = written.is_err().then(Instant::now);
        self.line(&format!("status {}", status.name()));
    }

    /// Write the state again when it could not be written ([`Supervisor::set`]) a while ago: until
    /// it is, the file names what was before, perhaps a node that has ended.
    fn state_again(&mut self) {
        if self.unwritten.is_some_and(|at| at.elapsed() >= STATE_AGAIN) {
            let written = self.state.write_in(&self.dir, &self.instance.state_path());
            self.unwritten = written.is_err().then(Instant::now);
        }
    }

    /// A line of the supervisor's own in the output capture.
    fn line(&self, text: &str) {
        let mut out = self.out.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = out.write(format!("supervisor: {text}\n").as_bytes());
    }
}

/// Test seam (feature `test-exit-hold`): with `HEARTWOOD_TEST_EXIT_HOLD_MS` set, the supervisor
/// holds each exit of its node that many milliseconds before it records the exit and decides what
/// follows (a stop ends the hold), its state file still naming the node that exited: its restarts
/// and its give-up come that much later, as on a loaded machine. A release build has no such seam.
#[cfg(feature = "test-exit-hold")]
fn exit_hold() -> Option<Duration> {
    let ms = std::env::var("HEARTWOOD_TEST_EXIT_HOLD_MS").ok()?;
    ms.parse().ok().map(Duration::from_millis)
}

/// The version of `program`, about to be started as the node: this build's while it is the file
/// this supervisor runs, else (an update replaced it) the first line of its own `version`
/// answer, given within 5 s, or `unknown`; `None` when the file cannot be looked at.
fn version_of(program: &str) -> Option<String> {
    let (file, own) = (
        fs::metadata(program).ok()?,
        fs::metadata("/proc/self/exe").ok()?,
    );
    if (file.dev(), file.ino()) == (own.dev(), own.ino()) {
        return Some(VERSION.to_owned());
    }
    let mut asked = std::process::Command::new(program);
    asked.arg("version").stdin(std::process::Stdio::null());
    let asked = asked
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let Ok(mut child) = asked.spawn() else {
        return Some("unknown".to_owned());
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    while matches!(child.try_wait(), Ok(None)) && Instant::now() < deadline {
        thread::sleep(POLL);
    }
    let _ = child.kill();
    let _ = child.wait();
    let mut text = String::new();
    let _ = child.stdout.take()?.take(256).read_to_string(&mut text);
    let line = text.lines().next().unwrap_or_default().trim();
    let fits = |c: char| c.is_ascii_alphanumeric() || ".-+".contains(c);
    let fits = !line.is_empty() && line.chars().all(fits);
    Some(if fits { line } else { "unknown" }.to_owned())
}

/// Start the node with `argv`: in a process group of its own when `own_group`, its input
/// `/dev/null`, its output and errors into the pipes returned, no signal blocked, and SIGCHLD,
/// SIGHUP, SIGINT, SIGQUIT, SIGPIPE and SIGTERM at their defaults, whatever the supervisor (which
/// blocks some of them) and its caller (a shell may ignore SIGINT, a job runner SIGCHLD) had: a
/// process that inherits an ignored SIGCHLD cannot wait for its children, as the kernel removes
/// them by itself.
fn spawn(
    argv: &[String],
    own_group: bool,
) -> Result<(Pid, PipeReader, PipeReader), Box<dyn Error>> {
    let (out, out_writer) = std::io::pipe()?;
    let (err, err_writer) = std::io::pipe()?;
    let null = File::open("/dev/null")?;
    let mut actions = PosixSpawnFileActions::init()?;
    let fds = [
        null.as_raw_fd(),
        out_writer.as_raw_fd(),
        err_writer.as_raw_fd(),
    ];
    for (target, fd) in (0..).zip(fds) {
        actions.add_dup2(fd, target)?;
    }
    let mut attributes = PosixSpawnAttr::init()?;
    attributes.set_sigmask(&SigSet::empty())?;
    let defaults = [SIGCHLD, SIGHUP, SIGINT, SIGQUIT, SIGPIPE, SIGTERM];
    attributes.set_sigdefault(&defaults.into_iter().collect())?;
    let mut flags =
        PosixSpawnFlags::POSIX_SPAWN_SETSIGMASK | PosixSpawnFlags::POSIX_SPAWN_SETSIGDEF;
    if own_group {
        // In the foreground the node leads a process group of its own, as pm2's detached children
        // do, so that a terminal's SIGINT (the caller's foreground group) reaches the supervisor
        // alone, which passes it on once. A daemon has left the terminal's session, and keeps the
        // node in its own group, so that `kill` ends both at once, even a node just started again
        // that has not taken its lock yet.
        attributes.set_pgroup(Pid::from_raw(0))?;
        flags |= PosixSpawnFlags::POSIX_SPAWN_SETPGROUP;
    }
    attributes.set_flags(flags)?;
    let args: Vec<CString> = argv
        .iter()
        .map(|a| CString::new(a.as_str()))
        .collect::<Result<_, _>>()?;
    let pair = |(key, value): (OsString, OsString)| {
        CString::new([key.as_bytes(), b"=", value.as_bytes()].concat())
    };
    let env: Vec<CString> = std::env::vars_os().map(pair).collect::<Result<_, _>>()?;
    let program = args.first().ok_or("no command line")?;
    let node = posix_spawnp(program, &actions, &attributes, &args, &env)?;
    Ok((node, out, err))
}

/// Copy `from`, a stream of the node, into `into`, a line (or 64 KiB) at a time.
fn pump(from: PipeReader, into: &Arc<Mutex<Capture>>) -> JoinHandle<()> {
    let into = Arc::clone(into);
    thread::spawn(move || {
        let (mut reader, mut line) = (BufReader::new(from), Vec::new());
        while let Ok(1..) = (&mut reader).take(CHUNK).read_until(b'\n', &mut line) {
            let mut capture = into.lock().unwrap_or_else(PoisonError::into_inner);
            if let Err(error) = capture.write(&line) {
                // The daemon's own stderr is closed: the capture's failure is told in the capture.
                let _ = capture.write(format!("supervisor: {error}\n").as_bytes());
            }
            line.clear();
        }
    })
}

#[cfg(test)]
mod owner_tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hw-owner-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_directory_of_another_user_is_refused_before_anything_is_read() {
        let dir = scratch("dir");
        let own = fs::metadata(&dir).unwrap().uid();
        assert!(RunDir::hold_as(&dir, own).is_ok());
        let err = RunDir::hold_as(&dir, own + 1).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert!(err.to_string().contains(&own.to_string()), "{err}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_of_another_user_is_refused() {
        let dir = scratch("file");
        let own = fs::metadata(&dir).unwrap().uid();
        let file = dir.join("x.lock");
        fs::write(&file, "1\n").unwrap();
        let mut held = RunDir::hold_as(&dir, own).unwrap();
        assert!(held.read(&file).is_ok());
        held.euid = own + 1;
        let err = held.read(&file).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        fs::remove_dir_all(&dir).unwrap();
    }
}
