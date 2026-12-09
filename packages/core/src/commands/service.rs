//! `heartwood service install|uninstall`: a systemd unit for one role of an instance, written
//! only.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Subcommand};
use heartwood_cli::Role;
use heartwood_cli::instance::InstanceFlags;

/// A `service` command.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum ServiceCommand {
    /// Write the unit of a role.
    Install(ServiceInstall),
    /// Remove the unit of a role.
    Uninstall(ServiceFlags),
}

/// The flags of `service install` and `uninstall`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct ServiceFlags {
    /// The instance.
    #[command(flatten)]
    pub instance: InstanceFlags,
    /// The role the unit runs: relay, forger, core or indexer.
    #[arg(long)]
    pub role: Role,
    /// A system unit instead of a user unit.
    #[arg(long)]
    pub system: bool,
    /// The directory the unit is written to or removed from, instead of the manager's own.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

/// The flags of `service install`: those of `uninstall`, and the passphrase file the unit's command
/// names.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct ServiceInstall {
    /// The unit's role, instance and directory.
    #[command(flatten)]
    pub service: ServiceFlags,
    /// An absolute path to the file that holds the passphrase of the role's encrypted key files:
    /// the unit's command carries `--passphrase-file <path>`, as `<role> run` takes it. The file
    /// is not read here.
    #[arg(long = "passphrase-file")]
    pub passphrase_file: Option<PathBuf>,
}

/// Run `command`.
pub fn run(command: ServiceCommand) -> ExitCode {
    use heartwood_cli::service::{Manager::*, install_text, uninstall_text};
    let (install, f, passphrase_file) = match command {
        ServiceCommand::Install(f) => (true, f.service, f.passphrase_file),
        ServiceCommand::Uninstall(f) => (false, f, None),
    };
    let manager = if f.system { SystemdSystem } else { SystemdUser };
    super::on_instance(f.role, &f.instance, |i| {
        let text = match install {
            true => install_text(
                i,
                f.role,
                manager,
                &super::program()?,
                passphrase_file.as_deref(),
                f.out.as_deref(),
            ),
            false => uninstall_text(i, f.role, manager, f.out.as_deref()),
        };
        text.map(|text| print!("{text}")).map_err(|e| e.to_string())
    })
}
