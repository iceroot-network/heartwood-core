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
    /// Run the relay in the foreground.
    Run(RelayRun),
    /// Start the relay under its supervisor.
    Start(RelayStart),
    /// Stop, restart, show or tail the started relay.
    #[command(flatten)]
    Manage(Manage),
}

/// The flags of `relay run`: kebab-case, with the earlier camelCase spellings as hidden aliases.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct RelayRun {
    /// The token.
    #[arg(long, help = heartwood_cli::instance::TOKEN_HELP)]
    pub token: Option<String>,
    /// The network.
    #[arg(long, help = heartwood_cli::instance::RUN_NETWORK_HELP)]
    pub network: Option<String>,
    /// The environment's name.
    #[arg(long)]
    pub env: Option<String>,
    /// Start a new network.
    #[arg(long = "network-start", alias = "networkStart")]
    pub network_start: bool,
    /// Accept no peer.
    #[arg(long = "disable-discovery", alias = "disableDiscovery")]
    pub disable_discovery: bool,
    /// Skip the discovery at boot.
    #[arg(long = "skip-discovery", alias = "skipDiscovery")]
    pub skip_discovery: bool,
    /// Ignore the minimum network reach.
    #[arg(
        long = "ignore-minimum-network-reach",
        alias = "ignoreMinimumNetworkReach"
    )]
    pub ignore_minimum_network_reach: bool,
    /// The launch mode (`seed`).
    #[arg(long = "launch-mode", alias = "launchMode")]
    pub launch_mode: Option<String>,
    /// A file that holds the passphrase of the node's encrypted key files (a sealed node key). A
    /// started node has no terminal, so `start` needs this file for a sealed key; `run` without it
    /// asks for the passphrase at the terminal. There is no flag or variable that carries the
    /// passphrase itself.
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
        value("--launch-mode", &self.launch_mode);
        #[cfg(feature = "difftest")]
        {
            let path = |path: &Option<PathBuf>| path.as_ref().map(|p| p.display().to_string());
            value("--difftest-digest", &path(&self.difftest_digest));
            value("--difftest-blocks", &path(&self.difftest_blocks));
            value("--difftest-seed", &self.difftest_seed);
        }
        let switches = [
            ("--network-start", self.network_start),
            ("--disable-discovery", self.disable_discovery),
            ("--skip-discovery", self.skip_discovery),
            (
                "--ignore-minimum-network-reach",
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
pub fn run(command: RelayCommand) -> ExitCode {
    match command {
        #[cfg(feature = "test-program")]
        RelayCommand::Run(run)
            if let Some(stub) = super::stub_node(Role::Relay, &run.instance()) =>
        {
            stub
        }
        RelayCommand::Run(run) => crate::exit_with_status(crate::app::run_relay(&run)),
        RelayCommand::Start(start) => on_instance(
            Role::Relay,
            &start.run.instance(),
            |i| -> Result<(), super::RoleError> {
                super::core::refuse_running(i, &Role::Relay.held_by())?;
                let args = start.run.args();
                if super::unit_start(i, start.supervisor, &args, start.daemon, start.quiet)? {
                    return Ok(());
                }
                // A started relay has no terminal: a sealed node key is opened here, where the
                // operator is, by the rules of the relay's own start.
                let file = start.run.passphrase_file.as_deref();
                crate::app::relay::check_started_node_key(i, file, Some("--passphrase-file"))?;
                Ok(super::start(i, args, start.daemon, start.quiet)?)
            },
        ),
        RelayCommand::Manage(command) => super::manage(Role::Relay, command),
    }
}
