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
use heartwood_cli::instance::{InstanceFlags, NETWORK_HELP};
use heartwood_cli::lifecycle::{
    self, Known, Lifecycle, PlanError, SYNC_TIMEOUT, Step, parse_duration,
};
use heartwood_cli::process::{self, Stopped};
use heartwood_cli::seams::{NodeApi, StatusRow};
use heartwood_cli::supervisor::signals::is_locked;
use heartwood_cli::{Instance, Role, process_table};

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

/// The process operations of this binary.
struct Ops {
    passphrases: PassphraseFlags,
}

impl Ops {
    /// The node command line that starts `instance` again: the one it last ran, with the
    /// passphrase file given for its role.
    fn argv(&self, instance: &Instance) -> Result<Vec<OsString>, ProcessError> {
        let refused = |reason: String| ProcessError::Refused {
            name: instance.name(),
            reason,
        };
        let Some(argv) = process::recorded_argv(instance)? else {
            let reason = match heartwood_cli::service::installed_unit(instance) {
                Some(unit) => format!("it has a systemd unit ({}): use systemctl", unit.display()),
                None => format!(
                    "no command line was recorded: start it with `heartwood {} start`",
                    instance.role
                ),
            };
            return Err(refused(reason));
        };
        if let Some(program) = argv.first().map(std::path::Path::new)
            && !program.is_file()
        {
            let program = program.display();
            return Err(refused(format!(
                "its recorded program {program} is no longer there: start it with `heartwood {} start`",
                instance.role
            )));
        }
        let file = match instance.role {
            Role::Forger | Role::Core => self.passphrases.passphrase_file.as_deref(),
            Role::Relay | Role::Indexer => self.passphrases.relay_passphrase_file.as_deref(),
        };
        Ok(match file {
            Some(file) => super::with_passphrase_file(&argv, file),
            None => argv,
        })
    }
}

impl Lifecycle for Ops {
    fn check_start(&self, instance: &Instance) -> Result<(), ProcessError> {
        let argv = self.argv(instance)?;
        super::start_checks(instance, &argv).map_err(|e| ProcessError::Refused {
            name: instance.name(),
            reason: e.to_string(),
        })
    }

    fn stop(&self, instance: &Instance) -> Result<Stopped, ProcessError> {
        let stopped = process::stop_if_running(instance)?;
        // Confirmed: neither the node's lock nor its supervisor's is held any more.
        if is_locked(&instance.lock_path())? || is_locked(&instance.supervisor_lock_path())? {
            let reason = "still holds its lock after the stop".to_owned();
            let name = instance.name();
            return Err(ProcessError::Refused { name, reason });
        }
        Ok(stopped)
    }

    fn start(&self, instance: &Instance) -> Result<StatusRow, ProcessError> {
        let others: &[Role] = match instance.role {
            Role::Relay | Role::Forger => &[Role::Core],
            Role::Core => &[Role::Core, Role::Forger, Role::Relay],
            Role::Indexer => &[Role::Core, Role::Relay],
        };
        super::core::refuse_running(instance, others)?;
        let argv = self.argv(instance)?;
        process::start(instance, &argv, &Vec::new(), true)?;
        super::started_row(instance)
    }

    fn synced(&self, instance: &Instance) -> Result<bool, String> {
        use heartwood_cli::doctor::seams::NodeView;
        let view = crate::doctor_view::CoreNodeView::from_process();
        let facts = view.relay(instance).map_err(|e| e.to_string())?;
        let bound = facts.api.ok_or("it serves no API to read its sync from")?;
        let address = match bound.ip() {
            ip if ip.is_unspecified() && ip.is_ipv4() => {
                (std::net::Ipv4Addr::LOCALHOST, bound.port()).into()
            }
            ip if ip.is_unspecified() => (std::net::Ipv6Addr::LOCALHOST, bound.port()).into(),
            _ => bound,
        };
        let api = heartwood_cli::http::LoopbackApi {
            timeout: Duration::from_secs(5),
        };
        let status = api.node_status(address).map_err(|e| e.to_string())?;
        Ok(status.synced)
    }
}

/// The four role instances of each token `tokens` names (the default token when none), on
/// `network`.
fn instances(tokens: &[String], network: &Option<String>) -> Result<Vec<Instance>, String> {
    let env = |name: &str| std::env::var(name).ok();
    let (home, cwd) = (std::env::home_dir(), std::env::current_dir());
    let (home, cwd) = (home.unwrap_or_default(), cwd.unwrap_or_default());
    let tokens: Vec<Option<String>> = match tokens.is_empty() {
        true => vec![None],
        false => tokens.iter().cloned().map(Some).collect(),
    };
    let mut found = Vec::new();
    for token in tokens {
        let flags = InstanceFlags {
            token,
            network: network.clone(),
        };
        for role in Role::ALL {
            let instance = heartwood_cli::instance::resolve(role, &flags, &env, &home, &cwd);
            found.push(instance.map_err(|e| e.to_string())?);
        }
    }
    Ok(found)
}

/// The known roles of `flags`' tokens.
fn known(tokens: &[String], network: &Option<String>) -> Result<Vec<Known>, String> {
    let instances = instances(tokens, network)?;
    lifecycle::known_of(&instances).map_err(|e| e.to_string())
}

/// Run `steps` with `passphrases`, printing unless `quiet`.
fn execute(
    steps: Result<Vec<Step>, String>,
    passphrases: PassphraseFlags,
    timeout: Duration,
    quiet: bool,
) -> ExitCode {
    let ops = Ops { passphrases };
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
                let plan = lifecycle::plan_start(&known, start.forger, !start.no_wait);
                plan.map_err(|e| e.to_string())
            });
            let quiet = flags.quiet;
            execute(steps, start.passphrases, start.sync_timeout, quiet)
        }
        AllCommand::Restart(restart) => {
            let flags = &restart.flags;
            let steps = known(&flags.tokens, &flags.network).map(|known| {
                match known.iter().any(|k| k.running) {
                    true => lifecycle::plan_restart(&known),
                    false => vec![Step::Note("nothing to restart: no known role runs".into())],
                }
            });
            let timeout = restart.sync_timeout;
            execute(steps, restart.passphrases, timeout, flags.quiet)
        }
    }
}

/// Print one row per known role of `status`'s tokens, or the relay's stopped row when none is
/// known.
fn print_status(status: &AllStatus) -> Result<(), String> {
    let instances = instances(&status.tokens, &status.network)?;
    let known = lifecycle::known_of(&instances).map_err(|e| e.to_string())?;
    let mut rows = Vec::new();
    for k in &known {
        rows.push(process::status(&k.instance).map_err(|e| e.to_string())?);
    }
    if rows.is_empty() {
        let relay = instances.iter().find(|i| i.role == Role::Relay);
        if let Some(relay) = relay {
            rows.push(process::status(relay).map_err(|e| e.to_string())?);
        }
    }
    match status.json {
        true => print!("{}", process_table::render_json(&rows)),
        false => print!("{}", process_table::render(&rows)),
    }
    Ok(())
}
