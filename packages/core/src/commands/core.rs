//! `heartwood core run|start|stop|restart|status|log`: the combined role, a relay and its forger in
//! one process.

use std::process::ExitCode;

use clap::{ArgAction, Args, Subcommand};
use heartwood_cli::supervisor::signals::is_locked;
use heartwood_cli::{Instance, ProcessError, Role};

use super::relay::RelayRun;
use super::{Manage, on_instance};

/// A `core` command.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum CoreCommand {
    /// Run the core role in the foreground.
    Run(CoreRun),
    /// Start the core role under its supervisor.
    Start(CoreStart),
    /// Stop, restart, show or tail a started core role.
    #[command(flatten)]
    Manage(Manage),
}

/// The flags of `core run`: the relay's, which the core role takes whole, and its forger's
/// one-time record statements, as `forger run` takes them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct CoreRun {
    /// The relay's flags.
    #[command(flatten)]
    pub relay: RelayRun,
    /// Rebuild the signing record of a validator that has none from its latest block on the
    /// chain, as `forger run --first-start-without-record` does. Only for `core run`.
    #[arg(long = "first-start-without-record", default_value_t = false)]
    pub first_start_without_record: bool,
    /// Say that validators have never signed on this chain, as `forger run --never-signed` says
    /// it: those named, or every validator the forger holds when no address is given. Only for
    /// `core run`, on a chain by slot.
    #[arg(long = "never-signed", value_name = "ADDRESS", num_args = 0.., value_delimiter = ',')]
    pub never_signed: Option<Vec<String>>,
    /// Accepted for compatibility with the removed prompt.
    #[arg(
        long = "skip-prompts", alias = "skipPrompts", default_value_t = false,
        action = ArgAction::Set, num_args = 0..=1, default_missing_value = "true", hide = true
    )]
    pub skip_prompts: bool,
}

/// The flags of `core start`: those of `core run`, and whether to leave the terminal.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct CoreStart {
    /// The flags of `core run`.
    #[command(flatten)]
    pub run: CoreRun,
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

/// Refuse a start while a process of `roles` of the instance runs, under its supervisor or not,
/// naming the first that does, as the earlier node's starts aborted on a running role: a relay's
/// or a forger's start on the roles that hold its lock, the core role's on itself, its forger, an
/// indexer and its relay (a running core holds the relay's and the forger's locks, an indexer the
/// relay's, so they come before the relay).
pub(crate) fn refuse_running(instance: &Instance, roles: &[Role]) -> Result<(), ProcessError> {
    for &role in roles {
        let other = Instance {
            role,
            ..instance.clone()
        };
        if is_locked(&other.supervisor_lock_path())? || is_locked(&other.lock_path())? {
            return Err(ProcessError::AlreadyRunning { name: other.name() });
        }
    }
    Ok(())
}

/// Run `command`.
pub fn run(command: CoreCommand) -> ExitCode {
    match command {
        #[cfg(feature = "test-program")]
        CoreCommand::Run(run)
            if let Some(stub) = super::stub_node(Role::Core, &run.relay.instance()) =>
        {
            stub
        }
        CoreCommand::Run(run) => crate::exit_with_status(crate::app::core::run_core(&run)),
        CoreCommand::Start(start)
            if start.run.first_start_without_record || start.run.never_signed.is_some() =>
        {
            let why = "--first-start-without-record and --never-signed are for one foreground `core run`: the record it writes makes the flag unnecessary at the next start";
            crate::exit_with_status(Err::<(), _>(crate::app::core::CoreError::Config(
                why.into(),
            )))
        }
        CoreCommand::Start(start) => on_instance(
            Role::Core,
            &start.run.relay.instance(),
            |i| -> Result<(), super::RoleError> {
                refuse_running(i, &[Role::Core, Role::Forger, Role::Indexer, Role::Relay])?;
                let args = start.run.relay.args();
                super::unit_record(i, start.supervisor)?;
                if super::unit_start(i, start.supervisor, &args, start.daemon, start.quiet)? {
                    return Ok(());
                }
                // The started core role has no terminal: its forger's key file is checked here,
                // by the rules of the forger's own start, and the file is named by its path.
                // The relay's node key is checked by the relay's rules, one passphrase for both.
                let file = (start.run.relay.passphrase_file.as_deref())
                    .map(|file| std::path::absolute(file).unwrap_or_else(|_| file.to_path_buf()));
                let flag = Some("--passphrase-file");
                if super::core_forges(i) {
                    crate::app::forger::check_keys(i, file.as_deref(), flag)?;
                }
                super::check_record(i)?;
                crate::app::relay::check_started_node_key(i, file.as_deref(), flag)?;
                Ok(super::start(i, args, start.daemon, start.quiet)?)
            },
        ),
        CoreCommand::Manage(command) => super::manage(Role::Core, command),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct Whole {
        #[command(subcommand)]
        command: super::CoreCommand,
    }

    #[test]
    fn the_record_statements_are_flags_of_core_run_and_off_unless_given() {
        let run = |words: &[&str]| match Whole::try_parse_from(words).unwrap().command {
            super::CoreCommand::Run(run) => run,
            _ => panic!("not a run"),
        };
        let plain = run(&["core", "run"]);
        assert!(!plain.first_start_without_record && plain.never_signed.is_none());
        let named = run(&["core", "run", "--never-signed", "tice1a,tice1b"]);
        assert_eq!(
            named.never_signed,
            Some(vec!["tice1a".into(), "tice1b".into()])
        );
        let every = run(&[
            "core",
            "run",
            "--never-signed",
            "--first-start-without-record",
        ]);
        assert!(every.first_start_without_record && every.never_signed == Some(vec![]));
    }
}
