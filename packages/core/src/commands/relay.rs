//! `heartwood relay run|start|stop|restart|status|log`.

use std::ffi::OsString;
#[cfg(feature = "difftest")]
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{ArgAction, Args, Subcommand};
use heartwood_cli::Role;
use heartwood_cli::instance::InstanceFlags;

use super::{Manage, on_instance};

/// A relay's command.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum RelayCommand {
    /// Run a relay in the foreground.
    Run(RelayRun),
    /// Start a relay under its supervisor.
    Start(RelayStart),
    /// Stop, restart, show or tail a started relay.
    #[command(flatten)]
    Manage(Manage),
}

/// The flags of `relay run`, the reference's in camelCase with kebab-case aliases.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct RelayRun {
    /// The token of the node's directories (`heartwood` by default).
    #[arg(long)]
    pub token: Option<String>,
    /// The network's name.
    #[arg(long)]
    pub network: Option<String>,
    /// The environment's name.
    #[arg(long)]
    pub env: Option<String>,
    /// Start a new network.
    #[arg(long = "networkStart", alias = "network-start")]
    pub network_start: bool,
    /// Accept no peer.
    #[arg(long = "disableDiscovery", alias = "disable-discovery")]
    pub disable_discovery: bool,
    /// Skip the discovery at boot.
    #[arg(long = "skipDiscovery", alias = "skip-discovery")]
    pub skip_discovery: bool,
    /// Ignore the minimum network reach.
    #[arg(
        long = "ignoreMinimumNetworkReach",
        alias = "ignore-minimum-network-reach"
    )]
    pub ignore_minimum_network_reach: bool,
    /// The launch mode (`seed`).
    #[arg(long = "launchMode", alias = "launch-mode")]
    pub launch_mode: Option<String>,
    /// A file that holds the passphrase of the node's encrypted key files (a sealed node key), for
    /// a node that has no terminal. Otherwise the passphrase is typed at the terminal. There is no
    /// flag or variable that carries the passphrase itself.
    #[arg(long = "passphrase-file")]
    pub passphrase_file: Option<std::path::PathBuf>,
    /// Write one state digest line per applied, reverted and restarted state to this file.
    #[cfg(feature = "difftest")]
    #[arg(long = "difftest-digest")]
    pub difftest_digest: Option<PathBuf>,
    /// Write the bytes of every applied block to this file.
    #[cfg(feature = "difftest")]
    #[arg(long = "difftest-blocks")]
    pub difftest_blocks: Option<PathBuf>,
    /// One seed, as `ip:port`, that skips the address rules (loopback and the host's own addresses
    /// allowed), for a mock peer on the same host.
    #[cfg(feature = "difftest")]
    #[arg(long = "difftest-seed")]
    pub difftest_seed: Option<String>,
}

impl RelayRun {
    /// The instance these flags name.
    pub fn instance(&self) -> InstanceFlags {
        InstanceFlags {
            token: self.token.clone(),
            network: self.network.clone(),
        }
    }

    /// The flags besides the instance's, as `relay run` takes them: what a supervisor passes on.
    pub fn args(&self) -> Vec<OsString> {
        let mut args: Vec<OsString> = Vec::new();
        let mut value = |flag: &str, value: &Option<String>| {
            if let Some(value) = value {
                args.extend([flag.into(), value.into()]);
            }
        };
        value("--env", &self.env);
        value("--launchMode", &self.launch_mode);
        #[cfg(feature = "difftest")]
        {
            let path = |path: &Option<PathBuf>| path.as_ref().map(|p| p.display().to_string());
            value("--difftest-digest", &path(&self.difftest_digest));
            value("--difftest-blocks", &path(&self.difftest_blocks));
            value("--difftest-seed", &self.difftest_seed);
        }
        let switches = [
            ("--networkStart", self.network_start),
            ("--disableDiscovery", self.disable_discovery),
            ("--skipDiscovery", self.skip_discovery),
            (
                "--ignoreMinimumNetworkReach",
                self.ignore_minimum_network_reach,
            ),
        ];
        let on = switches.into_iter().filter(|(_, on)| *on);
        args.extend(on.map(|(flag, _)| flag.into()));
        // The file is named by its absolute path (a started node runs in another directory), as
        // the OS spells it.
        if let Some(file) = &self.passphrase_file {
            let file = std::path::absolute(file).unwrap_or_else(|_| file.clone());
            args.extend(["--passphrase-file".into(), file.into_os_string()]);
        }
        args
    }
}

/// The flags of `relay start`: those of `relay run`, and whether to leave the terminal.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct RelayStart {
    /// The relay's flags.
    #[command(flatten)]
    pub run: RelayRun,
    /// Run the supervisor as a daemon, as the reference's command does by default;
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
pub fn run(command: RelayCommand) -> ExitCode {
    match command {
        RelayCommand::Run(run) => crate::exit_with_status(crate::app::run_relay(&run)),
        RelayCommand::Start(start) => on_instance(
            Role::Relay,
            &start.run.instance(),
            |i| -> Result<(), super::RoleError> {
                super::core::refuse_running(i, &[Role::Core])?;
                // A started relay has no terminal: a sealed node key is opened here, where the
                // operator is, by the rules of the relay's own start.
                crate::app::relay::check_started_node_key(i, start.run.passphrase_file.as_deref())?;
                Ok(super::start(i, start.run.args(), start.daemon)?)
            },
        ),
        RelayCommand::Manage(command) => super::manage(Role::Relay, command),
    }
}
