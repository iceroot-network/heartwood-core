//! `heartwood service install|uninstall`: a systemd unit for one role of an instance, written
//! only.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Subcommand};
use heartwood_cli::Role;
use heartwood_cli::config::ConfigError;
use heartwood_cli::config_forger;
use heartwood_cli::instance::{Instance, InstanceFlags};
use heartwood_cli::process::RunningForger;
use heartwood_cli::service::{Manager, RunOptions, install_text_with, shell_word, uninstall_text};
use heartwood_forger::first_start::NEVER_SIGNED_RISK;
use heartwood_forger::forger_service::uses_records_by_validator;
use heartwood_forger::signing_record_by_validator::record_path;
use heartwood_primitives::Address;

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
    /// For a forger unit, assert that the named validators have never signed on this chain.
    /// With no addresses, this covers every validator the forger holds.
    #[arg(long, value_name = "ADDRESS", num_args = 0.., value_delimiter = ',')]
    pub never_signed: Option<Vec<String>>,
    /// Print the unit without writing it.
    #[arg(long)]
    pub dry_run: bool,
}

/// Run `command`.
pub fn run(command: ServiceCommand) -> ExitCode {
    match command {
        ServiceCommand::Install(install) => {
            let f = &install.service;
            super::on_instance(f.role, &f.instance, |instance| {
                if f.role == Role::Forger {
                    if let Ok(Some(RunningForger::Manual)) = RunningForger::find(instance) {
                        let stop = RunningForger::stop_command(instance);
                        eprintln!(
                            "{} was started by hand. Run `{stop}` before enabling or starting the service.",
                            instance.name()
                        );
                    }
                    if let Some(named) = &install.never_signed {
                        if let Some(warning) = check_never_signed(instance, named)? {
                            eprintln!(
                                "Warning: could not check the --never-signed addresses: {warning}"
                            );
                        }
                        eprintln!("Warning: {NEVER_SIGNED_RISK}");
                    } else {
                        match first_start_warning(instance, &install) {
                            Ok(Some(warning)) => eprintln!("{warning}"),
                            Ok(None) => {}
                            Err(error) => eprintln!(
                                "Warning: could not check for missing signing records: {error}"
                            ),
                        }
                    }
                }
                let text = install_text_with(
                    instance,
                    f.role,
                    manager(f),
                    &super::program()?,
                    RunOptions {
                        passphrase_file: install.passphrase_file.as_deref(),
                        never_signed: install.never_signed.as_deref(),
                    },
                    f.out.as_deref(),
                    install.dry_run,
                )
                .map_err(|error| error.to_string())?;
                print!("{text}");
                Ok::<(), String>(())
            })
        }
        ServiceCommand::Uninstall(f) => super::on_instance(f.role, &f.instance, |instance| {
            uninstall_text(instance, f.role, manager(&f), f.out.as_deref())
                .map(|text| print!("{text}"))
        }),
    }
}

fn manager(flags: &ServiceFlags) -> Manager {
    if flags.system {
        Manager::SystemdSystem
    } else {
        Manager::SystemdUser
    }
}

/// Refuse a `--never-signed` address that is not one of the forger's validators on its network,
/// as the forger's start refuses it, so that no unit is written that fails at every start. The
/// answer is a reason the addresses could not be checked, or nothing when they were.
fn check_never_signed(instance: &Instance, named: &[String]) -> Result<Option<String>, String> {
    let config = &instance.paths.config;
    if named.is_empty() || !config_forger::path(config).exists() {
        return Ok((!named.is_empty()).then(|| "the forger has no validators.json yet".into()));
    }
    let read = || {
        let files = crate::config::load_crypto(&instance.network, &config.join("crypto"))?;
        crate::app::hardening::harden_process_for(&instance.network)?;
        let shown = config_forger::describe(config).map_err(|error| error.to_string())?;
        Ok::<_, String>((files.network.hrp, shown))
    };
    let (hrp, shown) = match read() {
        Ok(read) => read,
        Err(error) => return Ok(Some(error)),
    };
    let held: Vec<Address> = (shown.iter())
        .filter_map(|validator| Address::parse(&validator.address, hrp).ok())
        .collect();
    for text in named {
        let why = match Address::parse(text, hrp) {
            Err(_) => format!(
                "which is not an address of the network {}",
                instance.network
            ),
            Ok(address) if !held.contains(&address) => "which this forger does not hold".into(),
            Ok(_) => continue,
        };
        let list: Vec<String> = held.iter().map(|address| address.to_text(hrp)).collect();
        return Err(format!(
            "--never-signed names {text}, {why}; it holds {}",
            list.join(", ")
        ));
    }
    Ok(None)
}

fn first_start_warning(
    instance: &Instance,
    install: &ServiceInstall,
) -> Result<Option<String>, String> {
    use std::io::ErrorKind::NotFound;

    // A unit can be written before its forger is configured. Reading the configured validators
    // only inspects their metadata and never opens a keystore or passphrase file.
    let config = &instance.paths.config;
    match std::fs::symlink_metadata(config_forger::path(config)) {
        Ok(_) => {}
        Err(error) if error.kind() == NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    }
    let files = crate::config::load_crypto(&instance.network, &config.join("crypto"))?;
    if !uses_records_by_validator(&files.milestones) {
        return Ok(None);
    }
    crate::app::hardening::harden_process_for(&instance.network)?;
    let validators = match config_forger::describe(config) {
        Ok(validators) => validators,
        Err(ConfigError::Absent(_)) => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    let mut missing = Vec::new();
    for validator in validators
        .into_iter()
        .filter(|entry| entry.enacted.is_some())
    {
        let address = Address::parse(&validator.address, files.network.hrp)
            .map_err(|error| error.to_string())?;
        let record = record_path(&instance.paths.data, &address);
        match std::fs::symlink_metadata(&record) {
            Ok(_) => {}
            Err(error) if error.kind() == NotFound => {
                missing.push(address.to_text(files.network.hrp))
            }
            Err(error) => return Err(format!("{}: {error}", record.display())),
        }
    }
    if missing.is_empty() {
        return Ok(None);
    }
    let addresses = missing.join(",");
    let mut command = format!(
        "heartwood service install --role forger --token {} --network {}",
        instance.token, instance.network,
    );
    if install.service.system {
        command.push_str(" --system");
    }
    for (flag, path) in [
        ("--out", install.service.out.as_deref()),
        ("--passphrase-file", install.passphrase_file.as_deref()),
    ] {
        if let Some(path) = path {
            command.push_str(&format!(" {flag} {}", shell_word(path)));
        }
    }
    command.push_str(&format!(" --never-signed {addresses}"));
    Ok(Some(format!(
        "Warning: missing signing records for {addresses}. If these validators have never signed on this chain, reinstall with:\n{command}"
    )))
}
