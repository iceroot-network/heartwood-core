//! The hidden `all` group that the verb-first spellings are rewritten into: `start all`,
//! `stop all`, `restart all`, `status all` and a bare `status`. The plan, the order and the forger
//! rule are [`heartwood_cli::lifecycle`]'s; this module holds the flags and the process
//! operations of this binary (each start checked as the role's own start checks it).

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Subcommand};
use heartwood_cli::errors::ProcessError;
use heartwood_cli::instance::NETWORK_HELP;
use heartwood_cli::lifecycle::{
    self, Known, Lifecycle, PlanError, SYNC_TIMEOUT, Step, parse_duration,
};
use heartwood_cli::process::{self, Stopped};
use heartwood_cli::seams::{NodeApi, StatusRow};
use heartwood_cli::{Instance, Role, process_table, systemctl};

use super::say;

/// The help of `--token` on the `all` group.
const TOKENS_HELP: &str =
    "The token (repeat it for several; `heartwood`, or config.json's, when none is given)";

/// A command on several roles at once.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum AllCommand {
    /// Start the known stopped relay or core of each token, wait for its sync, then its
    /// indexers; a forger (or a core, which forges) only with --forger.
    Start(AllStart),
    /// Stop every known role: forgers first, then indexers, then relays and cores.
    Stop(AllFlags),
    /// Restart the roles that run now, forgers last and only after their relays are synced.
    Restart(AllRestart),
    /// One status row per known role.
    Status(AllStatus),
    /// Refused: a log is one role's.
    #[command(hide = true)]
    Log(AllFlags),
}

/// The flags every `all` command takes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct AllFlags {
    /// The tokens.
    #[arg(long = "token", value_name = "TOKEN", help = TOKENS_HELP)]
    pub tokens: Vec<String>,
    /// The network.
    #[arg(long, help = NETWORK_HELP)]
    pub network: Option<String>,
    /// Print nothing but errors.
    #[arg(long, short)]
    pub quiet: bool,
}

/// The passphrase files a start may need, which go to the started processes as their own
/// `--passphrase-file` (never into a state file of this command's).
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct PassphraseFlags {
    /// The passphrase file of a forger's (or a core's) encrypted key files.
    #[arg(long = "passphrase-file", value_name = "PATH")]
    pub passphrase_file: Option<PathBuf>,
    /// The passphrase file of a relay's (or an indexer's) encrypted node key.
    #[arg(long = "relay-passphrase-file", value_name = "PATH")]
    pub relay_passphrase_file: Option<PathBuf>,
}

/// The flags of `start all`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct AllStart {
    /// The tokens, the network and `--quiet`.
    #[command(flatten)]
    pub flags: AllFlags,
    /// Also start the known stopped forgers (and a core), after the relays are synced.
    #[arg(long)]
    pub forger: bool,
    /// Do not wait for the relays' sync (refused with --forger).
    #[arg(long, conflicts_with = "forger")]
    pub no_wait: bool,
    /// How long to wait for a relay's sync: a number with s, m or h.
    #[arg(long, value_name = "DURATION", default_value = "10m", value_parser = parse_duration)]
    pub sync_timeout: Duration,
    /// The passphrase files.
    #[command(flatten)]
    pub passphrases: PassphraseFlags,
}

/// The flags of `restart all`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct AllRestart {
    /// The tokens, the network and `--quiet`.
    #[command(flatten)]
    pub flags: AllFlags,
    /// How long to wait for a relay's sync before its forger starts again: a number with s, m or
    /// h.
    #[arg(long, value_name = "DURATION", default_value = "10m", value_parser = parse_duration)]
    pub sync_timeout: Duration,
    /// The passphrase files.
    #[command(flatten)]
    pub passphrases: PassphraseFlags,
}

/// The flags of `status all` (and of a bare `status`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct AllStatus {
    /// The tokens.
    #[arg(long = "token", value_name = "TOKEN", help = TOKENS_HELP)]
    pub tokens: Vec<String>,
    /// The network.
    #[arg(long, help = NETWORK_HELP)]
    pub network: Option<String>,
    /// The rows as JSON.
    #[arg(long)]
    pub json: bool,
}

/// The process operations of this binary: through a role's systemd unit when one runs it or is
/// installed for it ([`heartwood_cli::systemctl`]), else through the supervisor.
pub(crate) struct Ops {
    pub(crate) passphrases: PassphraseFlags,
    pub(crate) quiet: bool,
}

impl Ops {
    /// The command line that starts `instance` again, with the passphrase file given for its role.
    pub(crate) fn argv(&self, instance: &Instance) -> Result<Vec<OsString>, ProcessError> {
        lifecycle::start_argv(instance, self.file(instance))
    }

    pub(crate) fn file(&self, instance: &Instance) -> Option<&std::path::Path> {
        match instance.role {
            Role::Forger | Role::Core => self.passphrases.passphrase_file.as_deref(),
            Role::Relay | Role::Indexer => self.passphrases.relay_passphrase_file.as_deref(),
        }
    }
}

impl Lifecycle for Ops {
    fn check_start(&self, instance: &Instance) -> Result<(), ProcessError> {
        let refused = |e: super::RoleError| ProcessError::Refused {
            name: instance.name(),
            reason: e.to_string(),
        };
        // The unit's own command line runs, with the passphrase file it names; the forger's
        // signing record is read all the same.
        if let Some(unit) = systemctl::unit_of(instance)? {
            unit.check(instance, "start")?;
            return super::check_record(instance).map_err(refused);
        }
        super::check_caller(instance)?;
        let argv = self.argv(instance)?;
        let flag = match instance.role {
            Role::Forger | Role::Core => "--passphrase-file",
            Role::Relay | Role::Indexer => "--relay-passphrase-file",
        };
        super::start_checks(instance, &argv, Some(flag)).map_err(refused)
    }

    fn stop(&self, instance: &Instance) -> Result<Stopped, ProcessError> {
        match systemctl::unit_of(instance)? {
            Some(unit) => unit.stop(instance, &mut |line| say(self.quiet, line)),
            None => lifecycle::stop_confirmed(instance),
        }
    }

    fn how(&self, instance: &Instance) -> &'static str {
        match systemctl::unit_of(instance) {
            Ok(Some(_)) => "systemd",
            _ => "supervisor",
        }
    }

    fn start(&self, instance: &Instance) -> Result<StatusRow, ProcessError> {
        let others: &[Role] = match instance.role {
            Role::Relay | Role::Forger => &[Role::Core],
            Role::Core => &[Role::Core, Role::Forger, Role::Relay],
            Role::Indexer => &[Role::Core, Role::Relay],
        };
        super::core::refuse_running(instance, others)?;
        if let Some(unit) = systemctl::unit_of(instance)? {
            let pid = unit.start(instance, &mut |line| say(self.quiet, line))?;
            let mut row = process::status(instance)?;
            row.pid = pid.or(row.pid);
            return Ok(row);
        }
        process::start(instance, &self.argv(instance)?, &Vec::new(), true)?;
        process::confirm_start(instance)
    }

    fn synced(&self, instance: &Instance) -> Result<bool, String> {
        let status = loopback().node_status(api_address(instance)?);
        Ok(status.map_err(|e| e.to_string())?.synced)
    }

    fn level_on_old_tip(&self, instance: &Instance) -> Option<u32> {
        let api = api_address(instance).ok()?;
        loopback().level_on_old_tip(api).ok()?
    }

    fn sync_unreadable(&self, instance: &Instance) -> Option<String> {
        match api_address(instance) {
            Err(why) => Some(why).filter(|why| why == NO_API),
            // The client reads a loopback address only, so a wait on any other never ends.
            Ok(api) if !api.ip().is_loopback() => Some(format!(
                "its API is on {}, not on a loopback address, so its sync cannot be read from here",
                api.ip()
            )),
            Ok(_) => None,
        }
    }

    fn given_up(&self, instance: &Instance) -> Option<String> {
        match systemctl::unit_of(instance) {
            Ok(Some(unit)) => unit
                .failing()
                .map(|why| format!("{}: {why}", instance.name())),
            Ok(None) => process::given_up(instance).map(|e| e.to_string()),
            Err(_) => None,
        }
    }

    fn still_starting(&self, instance: &Instance) -> bool {
        match systemctl::unit_of(instance) {
            Ok(Some(unit)) => unit.starting(),
            Ok(None) => matches!(process::supervisor_pid(instance), Ok(Some(_))),
            Err(_) => false,
        }
    }

    fn interrupted(&self) -> Option<&'static str> {
        heartwood_cli::supervisor::signals::interrupted().map(|signal| signal.as_str())
    }

    fn wants_stopped(&self, instance: &Instance) -> Option<Instance> {
        let unit = systemctl::unit_of(instance).ok()??;
        unit.wants_stopped_relay(instance)
            .filter(|_| instance.role == Role::Forger)
    }
}

/// Why a relay's sync cannot be read when it serves no API.
const NO_API: &str = "it serves no API to read its sync from";

/// The address of the API the relay or core `instance` serves, as this host reaches it.
pub(crate) fn api_address(instance: &Instance) -> Result<std::net::SocketAddr, String> {
    use heartwood_cli::doctor::seams::NodeView;
    let view = crate::doctor_view::CoreNodeView::from_process();
    let facts = view.relay(instance).map_err(|e| e.to_string())?;
    let bound = facts.api.ok_or(NO_API)?;
    Ok(match bound.ip() {
        ip if ip.is_unspecified() && ip.is_ipv4() => {
            (std::net::Ipv4Addr::LOCALHOST, bound.port()).into()
        }
        ip if ip.is_unspecified() => (std::net::Ipv6Addr::LOCALHOST, bound.port()).into(),
        _ => bound,
    })
}

/// The client of a relay's API on this host.
pub(crate) fn loopback() -> heartwood_cli::http::LoopbackApi {
    heartwood_cli::http::LoopbackApi {
        timeout: Duration::from_secs(5),
    }
}

/// The known roles of `tokens` on `network`.
pub(crate) fn known(tokens: &[String], network: &Option<String>) -> Result<Vec<Known>, String> {
    let instances = lifecycle::instances(tokens, network.as_deref()).map_err(|e| e.to_string())?;
    lifecycle::known_of(&instances).map_err(|e| e.to_string())
}

/// Run `steps` with `passphrases`, printing unless `quiet`.
fn execute(
    steps: Result<Vec<Step>, String>,
    passphrases: PassphraseFlags,
    timeout: Duration,
    quiet: bool,
) -> ExitCode {
    let ops = Ops { passphrases, quiet };
    let done = steps.and_then(|steps| {
        let mut out = |line: String| say(quiet, line);
        lifecycle::execute(&steps, &ops, timeout, &mut out).map_err(|e| e.to_string())
    });
    crate::exit(done)
}

/// Run `command`.
pub fn run(command: AllCommand) -> ExitCode {
    match command {
        AllCommand::Log(_) => {
            eprintln!("error: {}", PlanError::OneRoleOnly);
            ExitCode::from(2)
        }
        AllCommand::Status(status) => crate::exit(print_status(&status)),
        AllCommand::Stop(flags) => {
            let steps = known(&flags.tokens, &flags.network).map(|k| lifecycle::plan_stop(&k));
            let none = "nothing to stop: no role is known here".to_owned();
            let steps = steps.map(|s| {
                if s.is_empty() {
                    vec![Step::Note(none)]
                } else {
                    s
                }
            });
            execute(steps, PassphraseFlags::default(), SYNC_TIMEOUT, flags.quiet)
        }
        AllCommand::Start(start) => {
            let flags = &start.flags;
            let steps = known(&flags.tokens, &flags.network).and_then(|known| {
                if known.is_empty() {
                    let first = "start it the first time with `heartwood relay start`";
                    let none = format!("nothing to start: no role is known here; {first}");
                    return Ok(vec![Step::Note(none)]);
                }
                let plan = lifecycle::plan_start(&known, start.forger, !start.no_wait);
                plan.map(|p| leave_unread_indexers(p, "started"))
                    .map_err(|e| e.to_string())
            });
            let quiet = flags.quiet;
            execute(steps, start.passphrases, start.sync_timeout, quiet)
        }
        AllCommand::Restart(restart) => {
            let flags = &restart.flags;
            let steps = known(&flags.tokens, &flags.network).map(|known| {
                match known.iter().any(|k| k.running) {
                    true => leave_unread_indexers(lifecycle::plan_restart(&known), "restarted"),
                    false => vec![Step::Note("nothing to restart: no known role runs".into())],
                }
            });
            let timeout = restart.sync_timeout;
            execute(steps, restart.passphrases, timeout, flags.quiet)
        }
    }
}

/// `steps` without the indexers whose index the binary their start runs does not read, or whose
/// index cannot be read ([`super::update::unread_index_of`]): each is left as it is, running or
/// stopped, and named in place of its start (`verb`: `started` or `restarted`), and the other roles
/// go on. A role that `start all` leaves stopped because the indexer starts in its place stays so.
fn leave_unread_indexers(steps: Vec<Step>, verb: &str) -> Vec<Step> {
    let unread: Vec<(Instance, String)> = (steps.iter())
        .filter_map(|step| match step {
            Step::Start(i) if i.role == Role::Indexer => {
                Some((i.clone(), super::update::unread_index_of(i, None)?))
            }
            _ => None,
        })
        .collect();
    let line = |i: &Instance| unread.iter().find(|(u, _)| u == i).map(|(_, line)| line);
    let in_place = |note: &str| {
        let place =
            |(i, _): &(Instance, String)| format!("beside {}, started in its place", i.name());
        let found = unread.iter().map(place).find(|place| note.ends_with(place));
        found.map(|_| note.replace(", started in its place", ", which ran last in its place"))
    };
    let leave = |step: Step| match &step {
        Step::Stop(i) if line(i).is_some() => None,
        Step::Start(i) => {
            Some(line(i).map_or(step.clone(), |l| Step::Note(format!("not {verb}: {l}"))))
        }
        Step::Note(note) => Some(in_place(note).map_or(step.clone(), Step::Note)),
        _ => Some(step),
    };
    steps.into_iter().filter_map(leave).collect()
}

/// Print one row per known role of `status`'s tokens, or the relay's stopped row when none is
/// known.
fn print_status(status: &AllStatus) -> Result<(), String> {
    let network = status.network.as_deref();
    let instances = lifecycle::instances(&status.tokens, network).map_err(|e| e.to_string())?;
    let rows = lifecycle::status_rows(&instances).map_err(|e| e.to_string())?;
    match status.json {
        true => print!("{}", process_table::render_json(&rows)),
        false => print!("{}", process_table::render(&rows)),
    }
    Ok(())
}
