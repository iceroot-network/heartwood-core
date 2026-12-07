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
    /// The token of the node's directories (`heartwood` by default).
    #[arg(long)]
    pub token: Option<String>,
    /// The network's name.
    #[arg(long)]
    pub network: Option<String>,
    /// The environment's name.
    #[arg(long)]
    pub env: Option<String>,
    /// A file that holds the passphrase of the node's encrypted key file, for a node that has no
    /// terminal. Otherwise the passphrase is typed at the terminal.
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
    /// Run the supervisor as a daemon, as the relay's command does by default;
    /// `--daemon false`, `--daemon=false` or `--no-daemon` keeps it in the foreground until the
    /// node stops.
    #[arg(
        long,
        default_value_t = true,
        action = ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    pub daemon: bool,
}

/// Run `command`.
pub fn run(command: IndexerCommand) -> ExitCode {
    match command {
        IndexerCommand::Run(run) => crate::exit_with_status(crate::app::indexer::run_indexer(&run)),
        IndexerCommand::Start(start) => on_instance(
            Role::Indexer,
            &start.run.instance(),
            |i| -> Result<(), super::RoleError> {
                super::core::refuse_running(i, &[Role::Core, Role::Relay])?;
                // A started indexer has no terminal: a sealed node key is opened here, where the
                // operator is, by the rules of the relay's own start.
                crate::app::relay::check_started_node_key(i, start.run.passphrase_file.as_deref())?;
                Ok(super::start(i, start.run.relay().args(), start.daemon)?)
            },
        ),
        IndexerCommand::Manage(command) => super::manage(Role::Indexer, command),
    }
}
