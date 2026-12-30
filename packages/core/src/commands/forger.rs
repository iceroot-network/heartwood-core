//! `heartwood forger run|start|stop|restart|status|log`.

use std::ffi::OsString;
use std::process::ExitCode;

use clap::{ArgAction, Args, Subcommand};
use heartwood_cli::Role;
use heartwood_cli::instance::InstanceFlags;

use super::{Manage, on_instance};

/// A forger's command.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum ForgerCommand {
    /// Run the forger in the foreground.
    Run(ForgerRun),
    /// Start the forger under its supervisor.
    Start(ForgerStart),
    /// Raise the bounds of an existing validator signing record.
    ConfirmRecord(ForgerConfirmRecord),
    /// Stop, restart, show or tail a started forger.
    #[command(flatten)]
    Manage(Manage),
}

/// The flags of `forger run`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct ForgerRun {
    /// The token.
    #[arg(long, help = heartwood_cli::instance::TOKEN_HELP)]
    pub token: Option<String>,
    /// The network.
    #[arg(long, help = heartwood_cli::instance::RUN_NETWORK_HELP)]
    pub network: Option<String>,
    /// The environment's name.
    #[arg(long)]
    pub env: Option<String>,
    /// Accepted for compatibility with the removed prompt.
    #[arg(
        long = "skip-prompts", alias = "skipPrompts", default_value_t = false,
        action = ArgAction::Set, num_args = 0..=1, default_missing_value = "true", hide = true
    )]
    pub skip_prompts: bool,
    /// A file that holds the passphrase of the forger's encrypted key files: a service manager's
    /// credential (systemd puts one at `$CREDENTIALS_DIRECTORY/<name>`). The file must be private
    /// to its user. A started forger has no terminal, so `start` needs this file for sealed keys;
    /// `run` without it asks for the passphrase at the terminal. There is no flag or variable that
    /// carries the passphrase itself.
    #[arg(long = "passphrase-file")]
    pub passphrase_file: Option<std::path::PathBuf>,
    /// Let a validator that has blocks on the chain and has lost its signing record forge: the
    /// record is rebuilt from the validator's latest block on the relay's chain and written before
    /// the first signature. The risk is that a block the validator signed and the chain never
    /// received is not in the rebuilt record, and a later header can contradict it. A validator
    /// the relay shows no block for is refused, whatever the relay says: a validator that has
    /// never signed starts with `--never-signed`. Only for `forger run`, on a chain by slot. It
    /// does nothing for a validator that has a record.
    #[arg(long = "first-start-without-record", default_value_t = false)]
    pub first_start_without_record: bool,
    /// Say that validators have never signed on this chain: those named, or every validator this
    /// forger holds when no address is given. One of them with no signing record and no block on
    /// the relay's chain starts without a record, and its first signature writes one. One the
    /// relay shows a block for is refused: the statement is contradicted. Only for `forger run`,
    /// on a chain by slot, for a start at genesis or for a validator that has just been seated.
    #[arg(long = "never-signed", value_name = "ADDRESS", num_args = 0.., value_delimiter = ',')]
    pub never_signed: Option<Vec<String>>,
}

/// The flags of `forger start`: those of `forger run`, and whether to leave the terminal.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct ForgerStart {
    /// The forger's flags.
    #[command(flatten)]
    pub run: ForgerRun,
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

/// The arguments of `heartwood forger confirm-record` (`FIN-PLAN` section 3.9 and 5.8, "Restart"):
/// the command that raises the bounds of an existing validator signing record.
///
/// It writes `maxHeightPreviouslyForged` as the higher of the validator's latest block and the tip,
/// and `maxHeightPrevoted` as the current expected value, or the operator's higher values, and
/// prints the values and the risk. The flags are the other forger commands' instance flags, the
/// validator, the two values the operator may raise, and `--yes`, without which the command only
/// prints. It has no `Default`: the validator is a required argument.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct ForgerConfirmRecord {
    /// The token.
    #[arg(long, help = heartwood_cli::instance::TOKEN_HELP)]
    pub token: Option<String>,
    /// The network.
    #[arg(
        long,
        help = "The network, such as testnet (from config.json when not given)"
    )]
    pub network: Option<String>,
    /// The environment's name.
    #[arg(long)]
    pub env: Option<String>,
    /// A file that holds the passphrase of the forger's encrypted key files (see `forger run`).
    #[arg(long = "passphrase-file")]
    pub passphrase_file: Option<std::path::PathBuf>,
    /// The validator whose record is rewritten, as the address text of the network.
    #[arg(long)]
    pub validator: String,
    /// A previous forged height higher than the chain shows, when the operator knows of a signed
    /// block above it.
    #[arg(long)]
    pub height: Option<u32>,
    /// A previously prevoted height higher than the chain shows.
    #[arg(long)]
    pub prevoted: Option<u32>,
    /// Write the record. Without it the command prints the values it would write and the risk of
    /// writing them, and stops.
    #[arg(long, default_value_t = false)]
    pub yes: bool,
}

/// What `confirm-record` tells the operator before it writes: the chain's facts, the record as it
/// is, the values that would be written and the risk of writing them.
pub fn confirmation_text(
    validator: &str,
    current: Option<&heartwood_forger::signing_record_by_validator::SigningRecordByValidator>,
    facts: heartwood_forger::restart::ChainFacts,
    confirmed: &heartwood_forger::signing_record_by_validator::SigningRecordByValidator,
) -> String {
    let now = match current {
        Some(record) => format!(
            "height {}, previous forged height bound {}, previously prevoted {}",
            record.last.height,
            record.height_bound(),
            record.max_height_prevoted
        ),
        None => "none".to_owned(),
    };
    format!(
        "Confirming the signing record of validator {validator}.\n\
         The relay's chain: the validator's latest block {}, the tip {}, the expected previously prevoted height {}.\n\
         The record now: {now}.\n\
         To be written: maxHeightPreviouslyForged {}, maxHeightPrevoted {}, confirmedAt {}.\n\
         \n{}",
        facts.own_latest,
        facts.tip,
        facts.expected_mhp,
        confirmed.max_height_previously_forged,
        confirmed.max_height_prevoted,
        confirmed.confirmed_at.unwrap_or(facts.tip),
        heartwood_forger::restart::RISK
    )
}

/// The instance `run` names.
pub(crate) fn run_instance(run: &ForgerRun) -> InstanceFlags {
    let (token, network) = (run.token.clone(), run.network.clone());
    InstanceFlags { token, network }
}

/// Run `command`.
pub fn run(command: ForgerCommand) -> ExitCode {
    match command {
        #[cfg(feature = "test-program")]
        ForgerCommand::Run(run)
            if let Some(stub) = super::stub_node(Role::Forger, &run_instance(&run)) =>
        {
            stub
        }
        ForgerCommand::Run(run) => crate::exit_with_status(crate::app::forger::run_forger(&run)),
        ForgerCommand::ConfirmRecord(confirm) => {
            crate::exit_with_status(crate::app::confirm_record::run(&confirm))
        }
        ForgerCommand::Start(start)
            if start.run.first_start_without_record || start.run.never_signed.is_some() =>
        {
            let why = "--first-start-without-record and --never-signed are for one foreground `forger run`: the record it writes makes the flag unnecessary at the next start";
            crate::exit_with_status(Err::<(), _>(crate::app::forger::ForgerError::Config(
                why.into(),
            )))
        }
        ForgerCommand::Start(start) => {
            let (token, network) = (start.run.token, start.run.network);
            let passphrase_file = start.run.passphrase_file;
            let args = (start.run.env.into_iter()).flat_map(|env| ["--env".into(), env.into()]);
            let mut args: Vec<OsString> = args.collect();
            // The started forger runs where the supervisor puts it, in another working directory
            // and without a terminal: the file is named by its absolute path.
            let passphrase_file =
                passphrase_file.map(|file| std::path::absolute(&file).unwrap_or(file));
            if let Some(file) = &passphrase_file {
                args.extend(["--passphrase-file".into(), file.clone().into()]);
            }
            let flags = InstanceFlags { token, network };
            on_instance(Role::Forger, &flags, |i| -> Result<(), super::RoleError> {
                super::core::refuse_running(i, &Role::Forger.held_by())?;
                heartwood_cli::process::RunningForger::refuse_start(i)?;
                super::unit_record(i, start.supervisor)?;
                if super::unit_start(i, start.supervisor, &args, start.daemon, start.quiet)? {
                    return Ok(());
                }
                let flag = Some("--passphrase-file");
                crate::app::forger::check_keys(i, passphrase_file.as_deref(), flag)?;
                crate::app::forger::check_record(&i.paths.config, &i.paths.data, &i.network)?;
                Ok(super::start(i, args, start.daemon, start.quiet)?)
            })
        }
        ForgerCommand::Manage(command) => super::manage(Role::Forger, command),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use heartwood_forger::restart::{self, ChainFacts};
    use heartwood_forger::signing_record_by_validator::SigningRecordByValidator;

    use super::{ForgerConfirmRecord, confirmation_text};

    #[derive(Debug, Parser)]
    struct Line {
        #[command(flatten)]
        args: ForgerConfirmRecord,
    }

    fn parse(words: &[&str]) -> Result<ForgerConfirmRecord, clap::Error> {
        Line::try_parse_from(std::iter::once("confirm-record").chain(words.iter().copied()))
            .map(|line| line.args)
    }

    #[test]
    fn the_validator_alone_parses_without_yes() {
        let args = parse(&["--validator", "tice1example"]).expect("parses");
        assert_eq!(args.validator, "tice1example");
        assert!(!args.yes);
        assert_eq!((args.height, args.prevoted), (None, None));
    }

    #[test]
    fn the_operator_may_raise_both_values_and_confirm() {
        let args = parse(&[
            "--validator",
            "tice1example",
            "--height",
            "120",
            "--prevoted",
            "98",
            "--yes",
            "--network",
            "devnet",
        ])
        .expect("parses");
        assert_eq!((args.height, args.prevoted), (Some(120), Some(98)));
        assert!(args.yes);
        assert_eq!(args.network.as_deref(), Some("devnet"));
    }

    #[test]
    fn a_command_without_a_validator_is_not_a_command() {
        assert!(parse(&["--yes"]).is_err());
    }

    #[derive(Debug, Parser)]
    struct Whole {
        #[command(subcommand)]
        command: super::ForgerCommand,
    }

    #[test]
    fn confirm_record_is_a_subcommand_of_forger() {
        let line = [
            "forger",
            "confirm-record",
            "--validator",
            "tice1example",
            "--yes",
        ];
        let whole = Whole::try_parse_from(line).expect("a command");
        let super::ForgerCommand::ConfirmRecord(args) = whole.command else {
            panic!("not the confirmation");
        };
        assert_eq!(args.validator, "tice1example");
        assert!(args.yes);
        // The other forger commands are still commands.
        assert!(Whole::try_parse_from(["forger", "run"]).is_ok());
        assert!(Whole::try_parse_from(["forger", "confirm-record"]).is_err());
    }

    #[test]
    fn the_first_start_flag_is_a_flag_of_forger_run_and_is_off_unless_given() {
        for (words, on) in [
            (&["forger", "run"][..], false),
            (&["forger", "run", "--first-start-without-record"][..], true),
        ] {
            let super::ForgerCommand::Run(run) = Whole::try_parse_from(words).unwrap().command
            else {
                panic!("not a run");
            };
            assert_eq!(run.first_start_without_record, on);
            assert_eq!(run.never_signed, None);
        }
    }

    #[test]
    fn the_never_signed_statement_names_validators_or_none_and_is_off_unless_given() {
        for (words, named) in [
            (&["forger", "run"][..], None),
            (&["forger", "run", "--never-signed"][..], Some(vec![])),
            (
                &["forger", "run", "--never-signed", "tice1a,tice1b"][..],
                Some(vec!["tice1a".to_owned(), "tice1b".to_owned()]),
            ),
            (
                &[
                    "forger",
                    "run",
                    "--never-signed",
                    "tice1a",
                    "--never-signed",
                    "tice1b",
                ][..],
                Some(vec!["tice1a".to_owned(), "tice1b".to_owned()]),
            ),
        ] {
            let super::ForgerCommand::Run(run) = Whole::try_parse_from(words).unwrap().command
            else {
                panic!("not a run");
            };
            assert_eq!(run.never_signed, named, "{words:?}");
            assert!(!run.first_start_without_record);
        }
        // The two statements are separate flags, and either goes with the other.
        let both = [
            "forger",
            "run",
            "--first-start-without-record",
            "--never-signed",
        ];
        let super::ForgerCommand::Run(run) = Whole::try_parse_from(both).unwrap().command else {
            panic!("not a run");
        };
        assert!(run.first_start_without_record && run.never_signed == Some(vec![]));
    }

    fn record(height: u32, forged: u32, prevoted: u32) -> SigningRecordByValidator {
        SigningRecordByValidator {
            chain_id: 7,
            genesis_hash: [1; 32],
            validator: heartwood_primitives::Address::from_bytes([2; 32]),
            key_id: heartwood_primitives::KeyId([3; 32]),
            last: heartwood_forger::seams::Signed {
                height,
                slot: 50,
                id: heartwood_crypto::blocks::BlockId::from_bytes([4; 32]),
                bytes: vec![5],
            },
            max_height_previously_forged: forged,
            max_height_prevoted: prevoted,
            confirmed_at: None,
        }
    }

    #[test]
    fn the_confirmation_prints_the_chain_the_record_the_values_and_the_risk() {
        let current = record(10, 9, 2);
        let facts = ChainFacts {
            own_latest: 12,
            tip: 20,
            expected_mhp: 15,
        };
        let confirmed = restart::confirm_record(Some(&current), facts, Some(25), None).unwrap();
        let text = confirmation_text("tice1example", Some(&current), facts, &confirmed);
        let (head, risk) = text.split_once("\n\n").expect("the risk follows");
        assert_eq!(
            head,
            "Confirming the signing record of validator tice1example.\n\
             The relay's chain: the validator's latest block 12, the tip 20, the expected previously prevoted height 15.\n\
             The record now: height 10, previous forged height bound 10, previously prevoted 2.\n\
             To be written: maxHeightPreviouslyForged 25, maxHeightPrevoted 15, confirmedAt 20."
        );
        assert_eq!(risk, restart::RISK);
        for phrase in ["bounds, not heights of blocks", "supply higher values"] {
            assert!(text.contains(phrase), "{phrase}");
        }
    }

    #[test]
    fn a_confirmation_never_lowers_a_bound_on_file() {
        let mut current = record(10, 60, 50);
        current.confirmed_at = Some(1);
        let facts = ChainFacts {
            own_latest: 12,
            tip: 20,
            expected_mhp: 15,
        };
        let confirmed = restart::confirm_record(Some(&current), facts, None, None).unwrap();
        assert_eq!(confirmed.max_height_previously_forged, 60);
        assert_eq!(confirmed.max_height_prevoted, 50);
        let text = confirmation_text("tice1example", Some(&current), facts, &confirmed);
        assert!(
            text.contains(
                "To be written: maxHeightPreviouslyForged 60, maxHeightPrevoted 50, confirmedAt 20."
            ),
            "{text}"
        );
    }
}
