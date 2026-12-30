//! `heartwood indexer run|start|stop|restart|status|log`: the indexer role, a validating,
//! non-forging follower of one relay with a history database of its own.

use std::process::ExitCode;

use clap::{ArgAction, Args, Subcommand};
use heartwood_cli::Role;
use heartwood_cli::instance::InstanceFlags;

use super::relay::RelayRun;
use super::{Manage, on_instance};

/// An indexer's command.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum IndexerCommand {
    /// Run an indexer in the foreground.
    Run(IndexerRun),
    /// Start an indexer under its supervisor.
    Start(IndexerStart),
    /// Stop, restart, show or tail a started indexer.
    #[command(flatten)]
    Manage(Manage),
}

/// The flags of `indexer run`: the instance, the environment and the file that holds the
/// passphrase of the node key the indexer dials its relay with.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct IndexerRun {
    /// The token.
    #[arg(long, help = heartwood_cli::instance::TOKEN_HELP)]
    pub token: Option<String>,
    /// The network.
    #[arg(long, help = heartwood_cli::instance::RUN_NETWORK_HELP)]
    pub network: Option<String>,
    /// The environment's name.
    #[arg(long)]
    pub env: Option<String>,
    /// A file that holds the passphrase of the node's encrypted key file. A started indexer has no
    /// terminal, so `start` needs this file for a sealed key; `run` without it asks for the
    /// passphrase at the terminal.
    #[arg(long = "passphrase-file")]
    pub passphrase_file: Option<std::path::PathBuf>,
}

impl IndexerRun {
    /// The flags as the relay's loader reads them: the indexer takes no other of the relay's.
    pub fn relay(&self) -> RelayRun {
        RelayRun {
            token: self.token.clone(),
            network: self.network.clone(),
            env: self.env.clone(),
            passphrase_file: self.passphrase_file.clone(),
            ..RelayRun::default()
        }
    }

    /// The instance these flags name.
    pub fn instance(&self) -> InstanceFlags {
        InstanceFlags {
            token: self.token.clone(),
            network: self.network.clone(),
        }
    }
}

/// The flags of `indexer start`: those of `indexer run`, and whether to leave the terminal.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct IndexerStart {
    /// The indexer's flags.
    #[command(flatten)]
    pub run: IndexerRun,
    /// Run the supervisor as a daemon (the default); `--daemon false`, `--daemon=false` or
    /// `--no-daemon` keeps it in the foreground until the node stops.
    #[arg(
        long,
        default_value_t = true,
        action = ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    pub daemon: bool,
    /// Print nothing when it is done.
    #[arg(long, short)]
    pub quiet: bool,
    /// Start it under the built-in supervisor even though a systemd unit is installed for it
    /// (refused while that unit is enabled).
    #[arg(long)]
    pub supervisor: bool,
}

/// Run `command`.
pub fn run(command: IndexerCommand) -> ExitCode {
    match command {
        #[cfg(feature = "test-program")]
        IndexerCommand::Run(run)
            if let Some(stub) = super::stub_node(Role::Indexer, &run.instance()) =>
        {
            stub
        }
        IndexerCommand::Run(run) => crate::exit_with_status(crate::app::indexer::run_indexer(&run)),
        IndexerCommand::Start(start) => on_instance(
            Role::Indexer,
            &start.run.instance(),
            |i| -> Result<(), super::RoleError> {
                super::core::refuse_running(i, &[Role::Core, Role::Relay])?;
                let args = start.run.relay().args();
                // The index is looked at as `indexer restart` looks at it, before anything starts:
                // the binary started is this one, or the unit's.
                let unit = heartwood_cli::systemctl::unit_of(i)?.filter(|_| !start.supervisor);
                let program = unit
                    .is_none()
                    .then(std::env::current_exe)
                    .and_then(Result::ok);
                super::update::refuse_unread_index(i, program, "started")?;
                if super::unit_start(i, start.supervisor, &args, start.daemon, start.quiet)? {
                    return Ok(());
                }
                // A started indexer has no terminal: a sealed node key is opened here, where the
                // operator is, by the rules of the relay's own start.
                let file = start.run.passphrase_file.as_deref();
                crate::app::relay::check_started_node_key(i, file, Some("--passphrase-file"))?;
                Ok(super::start(i, args, start.daemon, start.quiet)?)
            },
        ),
        IndexerCommand::Manage(command) => super::manage(Role::Indexer, command),
    }
}
