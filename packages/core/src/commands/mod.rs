//! The command tree of the `heartwood` binary, one module per family: the roles [`relay`],
//! [`forger`], [`mod@core`] (a relay and its forger in one process) and [`indexer`] (`run`,
//! `start`, `stop`, `restart`, `status`, `log`), the hidden [`all`] group of several roles at once
//! (`start all`, `stop all`, `restart all`, a bare `status`), [`top`] (the token's running
//! instances), [`config`] (`publish`, `forger`), [`mod@env`] (`get`, `list`, `set`, `paths`),
//! [`key`] (`new`, `encrypt`, `change-passphrase`, `inspect`), [`service`] (`install`,
//! `uninstall`), the recovery commands [`clear`] (`pool clear`, `state clear`), [`snapshot`]
//! (`rollback`) and [`checkpoint`] (`show`, `verify`), [`doctor`] (read-only diagnostics,
//! `checks`, `explain`, `mcp`), [`network`] (`generate`), [`genesis`], `devnet` (feature
//! `devnet`), `version` (`--verbose`) and [`supervise`] (the hidden supervisor).
//!
//! The line is rewritten first ([`heartwood_cli::argv::rewrite`]): the verb-first spellings
//! (`start relay`, `stop all`), the colon spellings (`relay:start`) and `-V` become the canonical
//! commands, so every spelling runs one implementation. Flags are kebab-case; the earlier
//! camelCase spellings stay as hidden aliases.

pub mod all;
pub mod checkpoint;
pub mod clear;
pub mod config;
pub mod core;
#[cfg(feature = "devnet")]
pub mod devnet;
pub mod doctor;
pub mod env;
pub mod forger;
pub mod genesis;
pub mod indexer;
pub mod key;
pub mod network;
pub mod relay;
pub(crate) mod sealing;
pub use sealing::history_upgrade;
pub mod service;
pub mod snapshot;
pub mod supervise;
pub mod top;
pub mod update;

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::{ArgAction, Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use heartwood_cli::instance::InstanceFlags;
use heartwood_cli::lifecycle::{already_stopped, restarted, started, stopped};
use heartwood_cli::process::{RunningForger, Stopped};
use heartwood_cli::seams::StatusRow;
use heartwood_cli::{Instance, ProcessError, Role, process, process_table, systemctl};
use heartwood_cli::{doneln, errln, out, outln};

/// What `heartwood --help` says after the command list.
const AFTER_HELP: &str = "\
For run, start, stop, restart, status and log, use either word order or a colon, such as \
`heartwood start relay`, `heartwood relay start` or `heartwood relay:start`. \
`logs relay` also means `relay log`. Use `forger confirm-record` or `forger:confirm-record` \
with the role first.

Several roles at once: `heartwood start all`, `stop all`, `restart all` and `status` \
(or `status all`) act on the known roles of one token (repeat --token for more). They stop \
forgers first and start them last, after their relay is synced. `start all` never starts a \
forger, or a core (which forges), unless --forger is given; `restart all` starts again only \
what was running. A bare `start`, `stop` or `restart` is refused: name a role or all.

A role with a systemd user unit (`service install`) is started, stopped, restarted and logged \
through `systemctl --user` and `journalctl --user`, each command printed as `ran: ...`; a system \
unit is called only by root, and anyone else is given its command. `start --supervisor` uses the built-in supervisor \
instead, refused while the unit is enabled.

Exit codes: 0 done, or nothing to do; 1 refused or failed (any step of `all`, a sync timeout \
included); 2 usage error. `doctor` exits 0 to 3, `checkpoint verify` 2 when it cannot check, and \
a node 70 on a conservation violation.";

/// The parsed command line.
#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(
    name = "heartwood",
    version = crate::VERSION,
    about = "Heartwood Core: the IceRoot node and its commands",
    after_help = AFTER_HELP
)]
pub struct Cli {
    /// The command.
    #[command(subcommand)]
    pub command: Command,
}

/// A command, in the order `heartwood --help` lists them: the roles, several roles at once, the
/// update, configuration, services, recovery, diagnostics, networks, the version.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum Command {
    /// Run, start, stop, restart, show or tail a relay.
    #[command(subcommand)]
    Relay(relay::RelayCommand),
    /// Run, start, stop, restart, show or tail a forger; confirm a signing record.
    #[command(subcommand)]
    Forger(forger::ForgerCommand),
    /// Run, start, stop, restart, show or tail the core role (a relay and its forger in one process).
    #[command(subcommand)]
    Core(core::CoreCommand),
    /// Run, start, stop, restart, show or tail an indexer.
    #[command(subcommand)]
    Indexer(indexer::IndexerCommand),
    /// Several roles at once (`start all`, `stop all`, `restart all`, `status`).
    #[command(subcommand, hide = true)]
    All(all::AllCommand),
    /// The token's running instances across its networks (exit 1 when none runs).
    Top(top::Top),
    /// Replace this binary with a signed release, and restart the roles that run it.
    Update(Box<update::Update>),
    /// An instance's configuration files, node key and forger keys.
    #[command(subcommand)]
    Config(config::ConfigCommand),
    /// An instance's environment file and directories.
    #[command(subcommand)]
    Env(env::EnvCommand),
    /// The encrypted key file: `key new|encrypt|change-passphrase|inspect`.
    #[command(subcommand)]
    Key(key::KeyCommand),
    /// A systemd unit for one role of an instance.
    #[command(subcommand)]
    Service(service::ServiceCommand),
    /// Recovery: clear the relay's pool at its next start.
    #[command(subcommand)]
    Pool(clear::PoolCommand),
    /// Recovery: clear the relay's state at its next start.
    #[command(subcommand)]
    State(clear::StateCommand),
    /// Recovery: roll the relay's stored chain back.
    #[command(subcommand)]
    Snapshot(snapshot::SnapshotCommand),
    /// Recovery: show or verify the release checkpoint.
    #[command(subcommand)]
    Checkpoint(checkpoint::CheckpointCommand),
    /// Read-only diagnostics of this host's node.
    Doctor(doctor::DoctorLine),
    /// A network's files.
    #[command(subcommand)]
    Network(network::NetworkCommand),
    /// The commands of a distribution genesis ceremony (DRAFT profile).
    #[command(subcommand)]
    Genesis(genesis::GenesisCommand),
    /// A local devnet on this host.
    #[cfg(feature = "devnet")]
    Devnet(devnet::Devnet),
    /// Print the version.
    Version {
        /// Also the target and the enabled features.
        #[arg(long)]
        verbose: bool,
    },
    /// Supervise a started role (written by `start`).
    #[command(hide = true)]
    Supervise(supervise::Supervise),
    /// Commands for `update` of an earlier binary (`internal parse-argv`).
    #[command(subcommand, hide = true)]
    Internal(update::Internal),
}

/// A role command was refused before its process operation.
#[derive(Debug, thiserror::Error)]
pub(crate) enum RoleError {
    /// A process operation failed.
    #[error(transparent)]
    Process(#[from] ProcessError),
    /// The forger could not be checked or started.
    #[error(transparent)]
    Forger(#[from] crate::app::forger::ForgerError),
    /// The relay's node key could not be read or opened.
    #[error(transparent)]
    Relay(#[from] crate::app::RelayError),
    /// A role whose lock a running core or indexer of its instance holds ([`Role::held_by`]).
    #[error("{name} runs inside {holder}: use {role} {verb}")]
    Inside {
        /// The held role's process name.
        name: String,
        /// The holding process name.
        holder: String,
        /// The holding role.
        role: Role,
        /// The requested operation.
        verb: &'static str,
    },
}

/// The flags of `stop`: the instance, `--quiet`, and an accepted compatibility flag.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct StopFlags {
    /// The instance.
    #[command(flatten)]
    pub process: ProcessFlags,
    /// Accepted for compatibility; stopping always ends the supervisor.
    #[arg(
        long, default_value_t = false, action = ArgAction::Set,
        num_args = 0..=1, default_missing_value = "true", hide = true
    )]
    pub daemon: bool,
}

/// The flags of `restart` (and `stop`): the instance and `--quiet`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct ProcessFlags {
    /// The instance.
    #[command(flatten)]
    pub instance: InstanceFlags,
    /// Print nothing when it is done.
    #[arg(long, short)]
    pub quiet: bool,
}

/// The flags of `status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct StatusFlags {
    /// The instance.
    #[command(flatten)]
    pub instance: InstanceFlags,
    /// The row as JSON.
    #[arg(long)]
    pub json: bool,
}

/// The flags of `log`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct LogFlags {
    /// The instance.
    #[command(flatten)]
    pub instance: InstanceFlags,
    /// The lines printed before following.
    #[arg(long, default_value_t = heartwood_cli::process::LOG_LINES)]
    pub lines: usize,
    /// The supervisor's capture of the node's standard error instead of its standard output.
    #[arg(long, conflicts_with = "node")]
    pub error: bool,
    /// The node's own log file (`<name>-current.log`) instead of the supervisor's capture.
    #[arg(long)]
    pub node: bool,
    /// Print the last lines and stop, without following.
    #[arg(long)]
    pub no_follow: bool,
}

/// The command tree as it is parsed and its help printed: the derived tree with the per-role
/// texts of the shared verbs, and the forger's run-only flags hidden on its `start`.
pub fn command() -> clap::Command {
    let mut cli = Cli::command();
    for role in Role::ALL {
        cli = cli.mut_subcommand(role.name(), |group| role_texts(group, role));
    }
    // The `all` group is typed verb first: its usage lines say so.
    cli = cli.mut_subcommand("all", |all| {
        let all = all.override_usage("heartwood <start|stop|restart|status> all [OPTIONS]");
        ["start", "stop", "restart", "status"]
            .into_iter()
            .fold(all, |all, verb| {
                all.mut_subcommand(verb, |sub| {
                    sub.override_usage(format!("heartwood {verb} all [OPTIONS]"))
                })
            })
    });
    let hide_record_flags = |start: clap::Command| {
        start
            .mut_arg("first_start_without_record", |arg| arg.hide(true))
            .mut_arg("never_signed", |arg| arg.hide(true))
    };
    ["forger", "core"].into_iter().fold(cli, |cli, role| {
        cli.mut_subcommand(role, |group| {
            group.mut_subcommand("start", hide_record_flags)
        })
    })
}

/// The help texts of `role`'s verbs, each naming the role.
fn role_texts(group: clap::Command, role: Role) -> clap::Command {
    let the = match role {
        Role::Core => "the core role".to_owned(),
        role => format!("the {role}"),
    };
    let texts = [
        ("run", format!("Run {the} in the foreground")),
        (
            "start",
            format!(
                "Start {the}: through its systemd unit when one is installed, else under the supervisor, as a daemon by default"
            ),
        ),
        (
            "stop",
            format!("Stop {the}; one that is not running is left as it is"),
        ),
        (
            "restart",
            format!("Restart {the} with the command line it was started with"),
        ),
        ("status", format!("Show {the}'s process status")),
        (
            "log",
            format!("Show {the}'s log and follow it (its unit's journal under systemd)"),
        ),
    ];
    texts.into_iter().fold(group, |group, (verb, text)| {
        group.mut_subcommand(verb, |sub| sub.about(text))
    })
}

/// Parse `args` (the program first), the aliases rewritten; a verb that names no role is a usage
/// error.
pub fn parse(args: Vec<OsString>) -> Result<Command, clap::Error> {
    let args = heartwood_cli::argv::rewrite(args);
    let mut cli = command();
    if let Some(verb) = heartwood_cli::argv::missing_role(&args) {
        if heartwood_cli::argv::asks_help(&args) {
            return Err(verb_help(verb));
        }
        let word = |at: usize| args.get(at).and_then(|w| w.to_str());
        let named = word(2).filter(|w| !w.starts_with('-'));
        let later = args.iter().skip(2).filter_map(|w| w.to_str());
        let later = later
            .into_iter()
            .find(|w| *w == "all" || Role::ALL.iter().any(|r| r.name() == *w));
        let choices = if takes_all(verb) {
            "name a role (relay, forger, core, indexer) or all"
        } else {
            "name a role (relay, forger, core, indexer)"
        };
        let what = match (named, later) {
            (Some(word), _) => format!("`{word}` is not a role: {choices}"),
            (None, Some(_)) => "put the role right after it, before the flags".to_owned(),
            (None, None) => choices.to_owned(),
        };
        let example = later
            .filter(|r| *r != "all" || takes_all(verb))
            .unwrap_or("relay");
        let message = format!("`{verb}` needs a role: {what}, as in `heartwood {verb} {example}`");
        return Err(verb_command(verb).error(ErrorKind::MissingSubcommand, message));
    }
    let matches = cli.try_get_matches_from_mut(args)?;
    Cli::from_arg_matches(&matches).map(|cli| cli.command)
}

fn takes_all(verb: &str) -> bool {
    matches!(verb, "start" | "stop" | "restart" | "status")
}

/// The command a verb typed without a role stands for: the words it takes and where each one's
/// help is.
fn verb_command(verb: &str) -> clap::Command {
    let all = takes_all(verb);
    let (what, more) = match all {
        true => (
            "<relay|forger|core|indexer|all>",
            format!(", and `heartwood {verb} all --help` for several roles at once"),
        ),
        false => ("<relay|forger|core|indexer>", String::new()),
    };
    clap::Command::new("heartwood")
        .bin_name(format!("heartwood {verb}"))
        .about(format!(
            "`heartwood {verb} <role>` is `heartwood <role> {verb}`"
        ))
        .override_usage(format!("heartwood {verb} {what} [OPTIONS]"))
        .after_help(format!(
            "See `heartwood <role> {verb} --help` for a role's options{more}."
        ))
}

/// The help of a verb typed without a role (`heartwood start --help`).
fn verb_help(verb: &str) -> clap::Error {
    let mut help = verb_command(verb);
    let shown = help.try_get_matches_from_mut(["heartwood", "--help"]).err();
    shown.unwrap_or_else(|| help.error(ErrorKind::DisplayHelp, verb))
}

/// Say `line` on standard output unless `quiet`.
pub(crate) fn say(quiet: bool, line: String) {
    if !quiet {
        doneln!("{line}");
    }
}

/// `line` on standard error. As in [`say`], a terminal that closed (a lost connection) or a reader
/// that ended is no error: a run that has stopped a role goes on to start it again.
pub(crate) fn tell(line: String) {
    errln!("{line}");
}

/// This program, which a supervisor runs as the node.
pub(crate) fn program() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|error| format!("the program's path: {error}"))
}

/// Run `act` on the instance of `role` that `flags` name, resolved with the process's
/// environment, home directory and working directory.
///
/// A start its supervisor did not confirm in time exits with [`process::UNCONFIRMED`].
pub(crate) fn on_instance<E: std::fmt::Display + 'static>(
    role: Role,
    flags: &InstanceFlags,
    act: impl FnOnce(&Instance) -> Result<(), E>,
) -> ExitCode {
    let env = |name: &str| std::env::var(name).ok();
    let (home, cwd) = (std::env::home_dir(), std::env::current_dir());
    let (home, cwd) = (home.unwrap_or_default(), cwd.unwrap_or_default());
    let instance = heartwood_cli::instance::resolve(role, flags, &env, &home, &cwd);
    let done = instance
        .map_err(|e| e.to_string())
        .map(|instance| act(&instance));
    match done {
        Ok(Err(e)) if unconfirmed(&e) => {
            tell(e.to_string());
            ExitCode::from(process::UNCONFIRMED)
        }
        done => crate::exit(done.and_then(|done| done.map_err(|e| e.to_string()))),
    }
}

/// Whether `error` is a start its supervisor did not confirm in time.
fn unconfirmed(error: &dyn std::any::Any) -> bool {
    let process = |e: Option<&ProcessError>| matches!(e, Some(ProcessError::Unconfirmed { .. }));
    let role = match error.downcast_ref::<RoleError>() {
        Some(RoleError::Process(e)) => Some(e),
        _ => None,
    };
    process(error.downcast_ref()) || process(role)
}

/// Refuse the start of `instance` under the built-in supervisor from a systemd service that stops
/// it ([`systemctl::check_caller`]), before anything is stopped. Test seam (feature
/// `test-program`): `HEARTWOOD_TEST_CGROUP` names the file read for `/proc/self/cgroup`.
pub(crate) fn check_caller(instance: &Instance) -> Result<(), ProcessError> {
    let file = PathBuf::from("/proc/self/cgroup");
    #[cfg(feature = "test-program")]
    let file = std::env::var_os("HEARTWOOD_TEST_CGROUP").map_or(file, PathBuf::from);
    let cgroup = std::fs::read_to_string(file).unwrap_or_default();
    systemctl::check_caller(&cgroup).map_err(|reason| ProcessError::Refused {
        name: instance.name(),
        reason,
    })
}

/// Start `instance` under its supervisor, the node run as `<program> <role> run --token <token>
/// --network <network>` and `args`, as a daemon or not; a daemon's start is said unless `quiet`.
pub(crate) fn start(
    instance: &Instance,
    args: Vec<OsString>,
    daemon: bool,
    quiet: bool,
) -> Result<(), ProcessError> {
    let spawn = |message| ProcessError::Spawn {
        program: "heartwood".into(),
        message,
    };
    let mut argv = vec![program().map_err(spawn)?.into()];
    argv.extend(process::run_words(instance).map(OsString::from));
    argv.extend(args);
    if daemon {
        check_caller(instance)?;
    }
    process::start(instance, &argv, &Vec::new(), daemon)?;
    if daemon {
        let row = process::confirm_start(instance)?;
        say(quiet, started(&row.name, row.pid, "supervisor"));
    }
    Ok(())
}

/// Start `instance` through its systemd unit, when it has one and `supervisor` is not asked
/// ([`heartwood_cli::systemctl::start_through_unit`]): `true` when it did. The node flags `args`,
/// and a start in the foreground, are refused there: the unit's own command line runs.
pub(crate) fn unit_start(
    instance: &Instance,
    supervisor: bool,
    args: &[OsString],
    daemon: bool,
    quiet: bool,
) -> Result<bool, ProcessError> {
    let node_flags = !args.is_empty() || !daemon;
    let mut out = |line| say(quiet, line);
    heartwood_cli::systemctl::start_through_unit(instance, supervisor, node_flags, &mut out)
}

/// Mark that the person who typed this command asks for the stop of `instance`
/// ([`process::mark_stop`]). A mark that cannot be made (a full disk) keeps no role from stopping:
/// it is said, with what may follow.
pub(crate) fn mark_stop(instance: &Instance) {
    if let Err(e) = process::mark_stop(instance) {
        let name = instance.name();
        tell(format!(
            "warning: {e}: a `restart all`, `start all` or `update` that runs now may start {name} again"
        ));
    }
}

/// Before a start through the unit of the forger or core `instance` (one is installed and
/// `supervisor` is not asked): the unit is checked, then the forger's signing record is read, as
/// `start all` reads it, since the unit's own command line runs and its node would refuse it.
pub(crate) fn unit_record(instance: &Instance, supervisor: bool) -> Result<(), RoleError> {
    match systemctl::unit_of(instance)? {
        Some(unit) if !supervisor => {
            unit.check(instance, "start")?;
            check_record(instance)
        }
        _ => Ok(()),
    }
}

/// The checks the start of `instance` with the node command line `argv` makes, as its own `start`
/// makes them: the forger's key file and its signing record (only read), the relay's node key, all
/// three for the core role, each key opened with the passphrase file the command line names.
/// `flag` is the option of the command that gives that file for this role, for the refusal's
/// advice (`None`: the command takes none).
pub(crate) fn start_checks(
    instance: &Instance,
    argv: &[OsString],
    flag: Option<&str>,
) -> Result<(), RoleError> {
    let file = heartwood_cli::lifecycle::flag_value(argv, "--passphrase-file");
    let file = file.as_deref();
    use crate::app::{forger::check_keys, relay::check_started_node_key as node_key};
    match instance.role {
        Role::Forger => {
            check_keys(instance, file, flag)?;
            check_record(instance)?;
        }
        Role::Relay | Role::Indexer => node_key(instance, file, flag)?,
        Role::Core => {
            if core_forges(instance) {
                check_keys(instance, file, flag)?;
            }
            check_record(instance)?;
            node_key(instance, file, flag)?;
        }
    }
    Ok(())
}

/// The signing record of the forger of `instance`, a forger or a core role whose profile lists
/// the forger, only read as [`start_checks`] reads it; also before a unit's restart, whose own
/// command line runs.
pub(crate) fn check_record(i: &Instance) -> Result<(), RoleError> {
    let forges = match i.role {
        Role::Forger => true,
        Role::Core => core_forges(i),
        Role::Relay | Role::Indexer => false,
    };
    if forges {
        crate::app::forger::check_record(&i.paths.config, &i.paths.data, &i.network)?;
    }
    Ok(())
}

/// Whether the core profile of `app.json` of `i` lists the forger: a core without one runs no
/// forger, and `core run` reads none of its files. A profile that does not read counts as one
/// that lists it (the core's own start names what is wrong with it).
pub(crate) fn core_forges(i: &Instance) -> bool {
    use heartwood_kernel::config::{Role as Profile, app};
    let forger = |entry: &app::PluginEntry| entry.package == crate::config::FORGER_PACKAGE;
    app::load(&i.paths.config, Profile::Core).map_or(true, |app| app.plugins.iter().any(forger))
}

/// Print the process table's row of `instance`, as JSON when asked.
pub(crate) fn status(instance: &Instance, json: bool) -> Result<(), ProcessError> {
    let rows = [process::status(instance)?];
    print_rows(&rows, std::slice::from_ref(instance), json);
    Ok(())
}

/// Print `rows`, then a line for each of `instances` the service manager has given up on
/// ([`systemctl::given_up`]); with `json` those lines go to standard error.
pub(crate) fn print_rows(rows: &[StatusRow], instances: &[Instance], json: bool) {
    let given_up = instances.iter().filter_map(systemctl::given_up);
    match json {
        true => {
            out!("{}", process_table::render_json(rows));
            given_up.for_each(tell);
        }
        false => {
            out!("{}", process_table::render(rows));
            given_up.for_each(|line| outln!("{line}"));
        }
    }
}

/// The commands of a started role, as every role shares them. Their help texts are the role's
/// own ([`command`]).
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum Manage {
    /// Stop the role.
    Stop(StopFlags),
    /// Restart the role.
    Restart(ProcessFlags),
    /// The role's process status.
    Status(StatusFlags),
    /// The role's log.
    #[command(alias = "logs")]
    Log(LogFlags),
}

/// Refuse `verb` on a role whose lock a running role of its instance holds ([`Role::held_by`]):
/// the relay inside a core or an indexer, the forger inside a core.
fn refuse_held(role: Role, i: &Instance, verb: &'static str) -> Result<(), RoleError> {
    for role in role.held_by() {
        if let Err(ProcessError::AlreadyRunning { name: holder }) = core::refuse_running(i, &[role])
        {
            let name = i.name();
            return Err(RoleError::Inside {
                name,
                holder,
                role,
                verb,
            });
        }
    }
    Ok(())
}

fn note_manual_forger(instance: &Instance, quiet: bool) {
    if instance.role == Role::Relay
        && let Ok(Some(RunningForger::Manual)) = RunningForger::find(instance)
    {
        let forger = Instance {
            role: Role::Forger,
            ..instance.clone()
        };
        let stop = RunningForger::stop_command(&forger);
        say(
            quiet,
            format!(
                "Note: {} was started by hand and was not restarted by this relay command. Stop it with `{stop}` to reload its keys.",
                forger.name(),
            ),
        );
    }
}

/// Stop, restart, show or tail `role`'s instance as `command` asks.
pub(crate) fn manage(role: Role, command: Manage) -> ExitCode {
    match command {
        Manage::Stop(flags) => {
            let quiet = flags.process.quiet;
            on_instance(
                role,
                &flags.process.instance,
                |i| -> Result<(), RoleError> {
                    refuse_held(role, i, "stop")?;
                    mark_stop(i);
                    let stopped_how = match systemctl::unit_of(i)? {
                        Some(unit) => unit.stop(i, &mut |line| say(quiet, line))?,
                        None => process::stop_if_running(i)?,
                    };
                    let line = match stopped_how {
                        Stopped::Now => stopped(&i.name()),
                        Stopped::Already => already_stopped(&i.name()),
                    };
                    say(quiet, line);
                    note_manual_forger(i, quiet);
                    Ok(())
                },
            )
        }
        Manage::Restart(flags) => {
            on_instance(role, &flags.instance, |i| -> Result<(), RoleError> {
                refuse_held(role, i, "restart")?;
                if role == Role::Indexer {
                    update::refuse_unread_index(i, None, "restarted")?;
                }
                if let Some(unit) = systemctl::unit_of(i)? {
                    check_record(i)?;
                    let pid = unit.restart(i, &mut |line| say(flags.quiet, line))?;
                    say(flags.quiet, restarted(&i.name(), pid));
                    note_manual_forger(i, flags.quiet);
                    return Ok(());
                }
                let argv = process::recorded_start(i).map_err(|e| match e {
                    ProcessError::NotRunning { name } => {
                        let reason = "not running: use start".to_owned();
                        ProcessError::Refused { name, reason }
                    }
                    e => e,
                })?;
                // Checked before anything is stopped, as the role's own start checks.
                check_caller(i)?;
                start_checks(i, &argv, None)?;
                let _held = heartwood_cli::supervisor::signals::Held::new();
                process::stop(i)?;
                process::start(i, &argv, &Vec::new(), true)?;
                let row = process::confirm_start(i)?;
                say(flags.quiet, restarted(&row.name, row.pid));
                note_manual_forger(i, flags.quiet);
                Ok(())
            })
        }
        Manage::Status(flags) => on_instance(role, &flags.instance, |i| -> Result<(), RoleError> {
            refuse_held(role, i, "status")?;
            Ok(status(i, flags.json)?)
        }),
        Manage::Log(log) => on_instance(role, &log.instance, |i| -> Result<(), RoleError> {
            refuse_held(role, i, "log")?;
            let follow = !log.no_follow;
            if !log.node {
                let mut out = |line| outln!("{line}");
                systemctl::log_through_unit(i, log.lines, log.error, follow, &mut out)?;
            }
            Ok(match log.node {
                true => process::log_file(i, &i.log_path(), log.lines, follow),
                false => process::log(i, log.lines, log.error, follow),
            }?)
        }),
    }
}

/// Test seam (feature `test-program`): with `HEARTWOOD_TEST_STUB_NODE` set, `<role> run` is a stub
/// node that takes the role's locks (and those a node of the role also holds), writes its pid file
/// and waits for a signal, so the binary's tests drive the real supervisor and commands without a
/// chain; with the value `die` it exits at once, as a node does that cannot start. Like a node that holds keys it turns off core files and attaches first
/// ([`heartwood_cli::key::harden_process`]), so its `/proc/<pid>/exe` cannot be read by its own
/// user. A release build has no such seam.
#[cfg(feature = "test-program")]
pub(crate) fn stub_node(role: Role, flags: &InstanceFlags) -> Option<ExitCode> {
    let stub = std::env::var_os("HEARTWOOD_TEST_STUB_NODE")?;
    if stub == "die" {
        errln!("error: the stub node has no profile to run");
        return Some(ExitCode::FAILURE);
    }
    heartwood_cli::key::harden_process();
    Some(on_instance(role, flags, |i| -> Result<(), ProcessError> {
        let mut held = Vec::new();
        for role in std::iter::once(role).chain(role.also_locks().iter().copied()) {
            let other = Instance { role, ..i.clone() };
            let lock = heartwood_cli::supervisor::signals::take_lock(&other.lock_path())?;
            let name = other.name();
            held.push(lock.ok_or(ProcessError::AlreadyRunning { name })?);
        }
        let pid = std::process::id().to_string();
        let written = std::fs::write(i.pid_path(), pid);
        written.map_err(|e| ProcessError::Io {
            path: i.pid_path(),
            message: e.to_string(),
        })?;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }))
}

/// The version, with the release stamp, the platform this build runs on, the features it was built
/// with (a test seam is named only in a build that has it), the store schema it expects and the
/// index schema its indexer reads and writes: the facts `update` asks a staged binary for.
pub(crate) fn verbose_version() -> String {
    let features = [
        ("devnet", cfg!(feature = "devnet")),
        ("difftest", cfg!(feature = "difftest")),
        ("malicious", cfg!(feature = "malicious")),
        ("test-program", cfg!(feature = "test-program")),
    ];
    let mut on = features.iter().filter(|(_, on)| *on).map(|(name, _)| *name);
    let listed = on.next().map_or_else(
        || "none".to_owned(),
        |first| on.fold(first.to_owned(), |all, name| format!("{all}, {name}")),
    );
    let (arch, os) = (std::env::consts::ARCH, std::env::consts::OS);
    let release = crate::RELEASE.unwrap_or("none (built without a release stamp)");
    let sealing = heartwood_crypto::managers::config::SEALING_HEIGHT;
    let schema = heartwood_database::sealing::version(sealing);
    let index = match sealing {
        Some(_) => heartwood_database::sealing::SEALED_INDEX_VERSION,
        None => heartwood_database::sealing::INDEX_VERSION,
    };
    format!(
        "{}\nrelease: {release}\ntarget: {arch}-{os}\nfeatures: {listed}\nstore_schema: {schema}\nindex_schema: {index}",
        crate::VERSION
    )
}

/// Run `command`; the process's exit status.
pub fn run(command: Command) -> ExitCode {
    // The status that says of these two that they gave no verdict.
    let unwritten = match &command {
        Command::Doctor(_) => doctor::CANNOT_RUN,
        Command::Checkpoint(checkpoint::CheckpointCommand::Verify(_)) => 2,
        _ => 1,
    };
    heartwood_cli::output::ended(run_command(command), unwritten)
}

fn run_command(command: Command) -> ExitCode {
    if let Err(error) = sealing::check(&command) {
        return crate::exit(Err(error));
    }
    match command {
        Command::Relay(command) => relay::run(command),
        Command::All(command) => all::run(command),
        Command::Forger(command) => forger::run(command),
        Command::Indexer(command) => indexer::run(command),
        Command::Network(command) => network::run(command),
        Command::Genesis(command) => genesis::run(command),
        #[cfg(feature = "devnet")]
        Command::Devnet(command) => devnet::run(command),
        Command::Snapshot(command) => snapshot::run(command),
        Command::Checkpoint(command) => checkpoint::run(command),
        Command::Pool(command) => clear::run_pool(command),
        Command::State(command) => clear::run_state(command),
        Command::Doctor(line) => doctor::run(line),
        Command::Top(top) => top::run(top),
        Command::Env(command) => env::run(command),
        Command::Config(command) => config::run(command),
        Command::Key(command) => key::run(command),
        Command::Service(command) => service::run(command),
        Command::Core(command) => core::run(command),
        Command::Supervise(command) => supervise::run(command),
        Command::Update(command) => update::run(*command),
        Command::Internal(command) => update::run_internal(command),
        Command::Version { verbose } => {
            let details = verbose.then(verbose_version);
            let version = details.as_deref().unwrap_or(crate::VERSION);
            outln!("{version}");
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(text: &str) -> Result<Command, clap::Error> {
        parse(text.split_whitespace().map(OsString::from).collect())
    }

    /// Whether `relay start` and `forger start` with `flags` run as a daemon.
    fn daemon(role: &str, flags: &str) -> bool {
        let text = format!("heartwood {role} start --network devnet {flags}");
        match line(&text).unwrap() {
            Command::Relay(relay::RelayCommand::Start(start)) => start.daemon,
            Command::Forger(forger::ForgerCommand::Start(start)) => start.daemon,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_verbose_version_has_the_version_the_target_and_the_features_of_this_build() {
        let lines: Vec<String> = verbose_version().lines().map(str::to_owned).collect();
        assert_eq!(lines[0], crate::VERSION);
        let release = lines[1].strip_prefix("release: ").unwrap();
        assert_eq!(
            release,
            crate::RELEASE.unwrap_or("none (built without a release stamp)"),
            "{lines:?}"
        );
        assert!(lines[2].starts_with("target: "), "{lines:?}");
        let features = lines[3].strip_prefix("features: ").unwrap();
        assert_eq!(features.contains("devnet"), cfg!(feature = "devnet"));
        assert_eq!(features.contains("difftest"), cfg!(feature = "difftest"));
        let schema = heartwood_database::sealing::version(
            heartwood_crypto::managers::config::SEALING_HEIGHT,
        );
        assert_eq!(lines[4], format!("store_schema: {schema}"));
        let index = match heartwood_crypto::managers::config::SEALING_HEIGHT {
            Some(_) => heartwood_database::sealing::SEALED_INDEX_VERSION,
            None => heartwood_database::sealing::INDEX_VERSION,
        };
        assert_eq!(lines[5], format!("index_schema: {index}"));
        assert_eq!(lines.len(), 6);
    }

    #[test]
    fn start_is_a_daemon_unless_the_reference_spellings_of_the_flag_say_otherwise() {
        for role in ["relay", "forger"] {
            let on = ["", "--daemon", "--daemon=true", "--daemon true"];
            for flags in on.into_iter().chain(["--daemon --token solar"]) {
                assert!(daemon(role, flags), "{role} {flags}");
            }
            let off = ["--daemon=false", "--no-daemon", "--daemon false"];
            for flags in off.into_iter().chain(["--daemon false --token solar"]) {
                assert!(!daemon(role, flags), "{role} {flags}");
            }
        }
    }

    #[test]
    fn compatibility_boolean_flags_accept_all_value_forms_only_on_their_commands() {
        for role in ["core", "forger"] {
            for verb in ["run", "start"] {
                for flag in ["--skipPrompts", "--skip-prompts"] {
                    for value in ["", "=true", "=false", " true", " false"] {
                        let command = format!("heartwood {role}:{verb} {flag}{value}");
                        assert!(line(&command).is_ok(), "{command}");
                    }
                }
            }
        }
        for role in ["relay", "forger", "core"] {
            for flag in [
                "--daemon",
                "--daemon=true",
                "--daemon=false",
                "--daemon true",
                "--daemon false",
                "--no-daemon",
            ] {
                let command = format!("heartwood {role}:stop {flag}");
                assert!(line(&command).is_ok(), "{command}");
                for verb in ["restart", "status"] {
                    assert!(line(&format!("heartwood {role} {verb} {flag}")).is_err());
                }
            }
        }
    }

    #[test]
    fn every_family_parses_and_the_colon_spellings_are_the_same_commands() {
        let run = line("heartwood relay run --token solar --network devnet --networkStart");
        let alias = line("heartwood relay:run --token solar --network devnet --network-start");
        assert_eq!(run.unwrap(), alias.unwrap());
        let start = line("heartwood relay start --network devnet --daemon").unwrap();
        assert_eq!(
            line("heartwood relay:start --network devnet --daemon").unwrap(),
            start
        );
        for text in [
            "heartwood forger run --token node1 --network devnet",
            "heartwood forger:stop --network devnet",
            "heartwood relay log --network devnet --lines 5 --error",
            "heartwood network generate --network devnet --seed s --out o --chainOnly",
            "heartwood supervise --role relay --token t --network n -- heartwood relay run",
            "heartwood version",
            "heartwood version --verbose",
            "heartwood top --token node1",
            "heartwood env get --network devnet --key HEARTWOOD_DB_HOST",
            "heartwood env set --network devnet --key HEARTWOOD_LOG_LEVEL --value debug",
            "heartwood env list --network devnet",
            "heartwood env paths --token node1 --network devnet",
            "heartwood config publish --network devnet --force",
            "heartwood config forger --network devnet --address a --consensus-seed s",
            "heartwood service install --network devnet --role core --system --out o",
            "heartwood service uninstall --network devnet --role relay",
            "heartwood core run --token node1 --network devnet --networkStart",
            "heartwood indexer run --token node1 --network devnet",
            "heartwood indexer start --network devnet --daemon=false",
            "heartwood indexer:stop --network devnet",
            "heartwood indexer log --network devnet --lines 5",
            "heartwood supervise --role indexer --token t --network n -- heartwood indexer run",
            "heartwood core start --network devnet --daemon=false",
            "heartwood core stop --network devnet",
            "heartwood core log --network devnet --lines 5",
            "heartwood supervise --role core --token t --network n -- heartwood core run",
        ] {
            assert!(line(text).is_ok(), "{text}");
        }
        #[cfg(feature = "devnet")]
        for text in [
            "heartwood devnet init --validators 1 --failover 1:1,6,7",
            "heartwood devnet stop-node 3 --role relay --kill",
            "heartwood devnet wait --height 20",
            "heartwood devnet init --validators 3 --core",
            "heartwood devnet start --keep-epoch --no-wait",
            "heartwood devnet status --json",
            "heartwood devnet status --resources",
            "heartwood devnet logs --follow --node 2",
            "heartwood devnet run s.json -- --seed 1",
        ] {
            assert!(line(text).is_ok(), "{text}");
        }
        assert!(line("heartwood relay run --colour red").is_err());
    }
}
