//! `heartwood genesis ceremony|request|attach|assemble|verify|team-lock`: the commands of a
//! distribution genesis ceremony and the schedule of the team's lock. DRAFT profile: not approved
//! for a public network.
//!
//! The work is `heartwood_cli::genesis`; this module is the command line over it. No command
//! prints a seed or a key, and none reads a phrase.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Subcommand, ValueEnum};
use heartwood_cli::genesis::request::{self, AccountSource, RequestOptions};
use heartwood_cli::genesis::team_lock::{self, TeamLockCommand};
use heartwood_cli::genesis::{GenesisCliError, RequestKind, assemble, verify};

/// A `genesis` command.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum GenesisCommand {
    /// Write `ceremony.json` for a network, with a fresh nonce.
    Ceremony(Ceremony),
    /// Make a signed request for the ceremony: a validator, a conversion or a name.
    Request(Request),
    /// Add a wallet's account signature to an unsigned validator registration.
    Attach(Attach),
    /// Judge the inputs and build the genesis block and its manifest.
    Assemble(Assemble),
    /// Rebuild the genesis from the published inputs and compare it with the published files.
    Verify(Verify),
    /// Build or verify the team lock schedule and draft an unsigned transfer.
    TeamLock {
        /// Which team-lock command.
        #[command(subcommand)]
        command: TeamLockCommand,
    },
}

/// The kind of request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Kind {
    /// A validator registration.
    Validator,
    /// The conversion of a pool or donation account to a multisig account.
    Conversion,
    /// A name.
    Name,
}

impl From<Kind> for RequestKind {
    fn from(kind: Kind) -> RequestKind {
        match kind {
            Kind::Validator => RequestKind::Validator,
            Kind::Conversion => RequestKind::Conversion,
            Kind::Name => RequestKind::Name,
        }
    }
}

/// The flags of `genesis ceremony`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct Ceremony {
    /// The network's `network.json`.
    #[arg(long)]
    pub network: PathBuf,
    /// The new `ceremony.json`.
    #[arg(long)]
    pub out: PathBuf,
    /// The nonce, 64 hexadecimal digits; drawn from the system when not given. For a rehearsal that
    /// must repeat: a nonce used for one ceremony must never be used for another of the same chain,
    /// network name and epoch, so the flag is hidden and the command says that it was supplied.
    #[arg(long = "ceremony-nonce", hide = true)]
    pub ceremony_nonce: Option<String>,
}

/// The ceremony files every signing command reads.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct CeremonyFiles {
    /// The network's `network.json`.
    #[arg(long)]
    pub network: PathBuf,
    /// The network's `milestones.json`.
    #[arg(long)]
    pub milestones: PathBuf,
    /// The published `ceremony.json`.
    #[arg(long)]
    pub ceremony: PathBuf,
}

/// The flags of `genesis request`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct Request {
    /// The ceremony.
    #[command(flatten)]
    pub files: CeremonyFiles,
    /// The kind of request.
    #[arg(long, value_enum)]
    pub kind: Kind,
    /// The account's seed file on this machine: 64 hexadecimal digits, mode 0600.
    #[arg(long = "account-seed", conflicts_with = "account_public_key")]
    pub account_seed: Option<PathBuf>,
    /// The account's public key (hexadecimal) when the wallet signs the registration.
    #[arg(long = "account-public-key")]
    pub account_public_key: Option<PathBuf>,
    /// The transaction's nonce: 1, or 2 for a validator whose account registered a name first.
    #[arg(long = "tx-nonce", default_value_t = 1)]
    pub tx_nonce: u64,
    /// The validator's new name, or the name to register.
    #[arg(long)]
    pub name: Option<String>,
    /// A member's public key file of a conversion (repeat for each member).
    #[arg(long = "member")]
    pub members: Vec<PathBuf>,
    /// The conversion's threshold.
    #[arg(long, default_value_t = 2)]
    pub threshold: u8,
    /// The directory the validator's two seed files are written to.
    #[arg(long = "seeds-dir")]
    pub seeds_dir: Option<PathBuf>,
    /// The new request file (the unsigned file when the wallet signs).
    #[arg(long)]
    pub out: PathBuf,
}

/// The flags of `genesis attach`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct Attach {
    /// The ceremony.
    #[command(flatten)]
    pub files: CeremonyFiles,
    /// The unsigned registration `genesis request` wrote.
    #[arg(long)]
    pub unsigned: PathBuf,
    /// The wallet's signature over its message, as hexadecimal digits.
    #[arg(long)]
    pub signature: PathBuf,
    /// The new request file.
    #[arg(long)]
    pub out: PathBuf,
}

/// The flags of `genesis assemble`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct Assemble {
    /// The inputs directory.
    #[arg(long)]
    pub inputs: PathBuf,
    /// The new directory the genesis files are written to.
    #[arg(long)]
    pub out: PathBuf,
}

/// The flags of `genesis verify`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct Verify {
    /// The published inputs directory.
    #[arg(long)]
    pub inputs: PathBuf,
    /// The directory of the published genesis files.
    #[arg(long)]
    pub genesis: PathBuf,
}

impl Request {
    /// The options of `genesis request` these flags give.
    fn options(self) -> Result<RequestOptions, GenesisCliError> {
        let account = match (self.account_seed, self.account_public_key) {
            (Some(path), None) => AccountSource::SeedFile(path),
            (None, Some(path)) => AccountSource::PublicKeyFile(path),
            _ => {
                return Err(GenesisCliError::Input {
                    file: "account".to_owned(),
                    reason: "give --account-seed or --account-public-key".to_owned(),
                });
            }
        };
        Ok(RequestOptions {
            network: self.files.network,
            milestones: self.files.milestones,
            ceremony: self.files.ceremony,
            kind: self.kind.into(),
            account,
            nonce: self.tx_nonce,
            name: self.name,
            members: self.members,
            threshold: self.threshold,
            seeds_dir: self.seeds_dir,
            out: self.out,
        })
    }
}

fn report(requested: &request::Requested) {
    println!(
        "Wrote {}: sender {}",
        requested.out.display(),
        requested.sender
    );
    for seed in &requested.seeds {
        println!(
            "Wrote {} (mode 0600): move it to the host that holds the key",
            seed.display()
        );
    }
    if requested.unsigned {
        println!("The registration waits for the wallet's account signature: genesis attach");
    }
}

/// Run `command`.
pub fn run(command: GenesisCommand) -> ExitCode {
    crate::exit(act(command))
}

fn act(command: GenesisCommand) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        GenesisCommand::Ceremony(flags) => {
            let nonce = flags
                .ceremony_nonce
                .as_deref()
                .map(request::parse_nonce)
                .transpose()?;
            let supplied = nonce.is_some();
            let made = request::ceremony(&flags.network, &flags.out, nonce)?;
            if supplied {
                println!("Nonce supplied, not drawn from the system.");
            }
            println!(
                "Wrote {}: ceremony id {}",
                flags.out.display(),
                request::ceremony_id_text(&made)
            );
        }
        GenesisCommand::Request(flags) => report(&request::request(&flags.options()?)?),
        GenesisCommand::Attach(flags) => {
            let files = flags.files;
            report(&request::attach(
                &files.network,
                &files.milestones,
                &files.ceremony,
                &flags.unsigned,
                &flags.signature,
                &flags.out,
            )?);
        }
        GenesisCommand::Assemble(flags) => {
            let commit = option_env!("HEARTWOOD_GIT_COMMIT").unwrap_or("unknown");
            let made = assemble::assemble(&flags.inputs, &flags.out, commit)?;
            println!(
                "{}\nWrote {}: genesis hash {}, ceremony id {}, {} transactions",
                made.status,
                made.out.display(),
                made.genesis_hash,
                made.ceremony_id,
                made.transactions
            );
        }
        GenesisCommand::Verify(flags) => {
            let found = verify::verify(&flags.inputs, &flags.genesis)?;
            println!(
                "Verified: genesis hash {}, ceremony id {}, {} transactions",
                found.genesis_hash, found.ceremony_id, found.transactions
            );
        }
        GenesisCommand::TeamLock { command } => println!("{}", team_lock::run(&command)?),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::super::{Command, parse};
    use super::*;

    fn line(text: &str) -> Result<Command, clap::Error> {
        parse(text.split_whitespace().map(OsString::from).collect())
    }

    const FILES: &str = "--network n.json --milestones m.json --ceremony c.json";

    #[test]
    fn the_six_commands_parse() {
        let ceremony = line("heartwood genesis ceremony --network n.json --out c.json").unwrap();
        assert!(matches!(
            ceremony,
            Command::Genesis(GenesisCommand::Ceremony(_))
        ));
        let request = format!(
            "heartwood genesis request {FILES} --kind validator --account-seed a.seed \
             --name validatoraa --seeds-dir seeds --out r.json"
        );
        match line(&request).unwrap() {
            Command::Genesis(GenesisCommand::Request(flags)) => {
                assert_eq!(flags.tx_nonce, 1);
                assert_eq!(flags.threshold, 2);
                assert!(flags.members.is_empty());
            }
            other => panic!("{other:?}"),
        }
        let attach = format!(
            "heartwood genesis attach {FILES} --unsigned u.json --signature s.hex --out r.json"
        );
        assert!(matches!(
            line(&attach).unwrap(),
            Command::Genesis(GenesisCommand::Attach(_))
        ));
        let assemble = "heartwood genesis assemble --inputs in --out out";
        assert!(matches!(
            line(assemble).unwrap(),
            Command::Genesis(GenesisCommand::Assemble(_))
        ));
        let verify = "heartwood genesis verify --inputs in --genesis out";
        assert!(matches!(
            line(verify).unwrap(),
            Command::Genesis(GenesisCommand::Verify(_))
        ));
        let build = "heartwood genesis team-lock build --epoch 2026-12-01T00:00:00Z --out s.json";
        assert!(matches!(
            line(build).unwrap(),
            Command::Genesis(GenesisCommand::TeamLock {
                command: TeamLockCommand::Build(_)
            })
        ));
        let check = "heartwood genesis team-lock verify s.json --epoch 2026-12-01T00:00:00Z";
        assert!(matches!(
            line(check).unwrap(),
            Command::Genesis(GenesisCommand::TeamLock {
                command: TeamLockCommand::Verify(_)
            })
        ));
        let colon = "heartwood genesis:team-lock:build --epoch 2026-12-01T00:00:00Z --out s.json";
        assert!(matches!(
            line(colon).unwrap(),
            Command::Genesis(GenesisCommand::TeamLock {
                command: TeamLockCommand::Build(_)
            })
        ));
    }

    #[test]
    fn the_ceremony_nonce_flag_still_parses_but_is_hidden() {
        let text = format!(
            "heartwood genesis ceremony --network n.json --out c.json --ceremony-nonce {}",
            "ab".repeat(32)
        );
        match line(&text).unwrap() {
            Command::Genesis(GenesisCommand::Ceremony(flags)) => {
                assert_eq!(
                    flags.ceremony_nonce.as_deref(),
                    Some("ab".repeat(32).as_str())
                );
            }
            other => panic!("{other:?}"),
        }
        let command = <Ceremony as clap::Args>::augment_args(clap::Command::new("ceremony"));
        let flag = command
            .get_arguments()
            .find(|arg| arg.get_id() == "ceremony_nonce")
            .expect("the flag");
        assert!(
            flag.is_hide_set(),
            "the nonce flag is not shown in the help"
        );
    }

    #[test]
    fn a_request_names_one_account_and_a_known_kind() {
        let both = format!(
            "heartwood genesis request {FILES} --kind name --account-seed a --account-public-key b --out r"
        );
        assert!(
            line(&both).is_err(),
            "a seed file and a public key are two sources"
        );
        let kind =
            format!("heartwood genesis request {FILES} --kind transfer --account-seed a --out r");
        assert!(line(&kind).is_err());
        let none = format!("heartwood genesis request {FILES} --kind name --out r");
        match line(&none).unwrap() {
            Command::Genesis(GenesisCommand::Request(flags)) => {
                assert!(flags.options().is_err(), "no account source is given");
            }
            other => panic!("{other:?}"),
        }
    }
}
