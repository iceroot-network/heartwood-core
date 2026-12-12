//! `heartwood network generate`: the development chain definition and public fixture keys.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Subcommand};
use heartwood_cli::{GenerateOptions, Profile};
use heartwood_kernel::SystemClock;

/// A network command.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum NetworkCommand {
    /// Generate a practice chain (requires a devnet build and --chain-only).
    Generate(Generate),
}

/// The flags of `network generate`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct Generate {
    /// A development network name, such as devnet or devnet-guide.
    #[arg(long)]
    pub network: String,
    /// Required for compatibility and ignored. Keys come from the public devnet fixture.
    #[arg(long)]
    pub seed: String,
    /// The epoch, such as `2026-01-01T00:00:00.000Z`; the current second when absent.
    #[arg(long)]
    pub epoch: Option<String>,
    /// A profile file instead of the devnet profile.
    #[arg(long, hide = true)]
    pub profile: Option<PathBuf>,
    /// The address prefix (tice only).
    #[arg(long)]
    pub hrp: Option<String>,
    /// The ceremony nonce, 64 hexadecimal digits; drawn from the system when not given.
    #[arg(long = "ceremony-nonce")]
    pub ceremony_nonce: Option<String>,
    /// The token's name.
    #[arg(long, hide = true)]
    pub token: Option<String>,
    /// The token's symbol.
    #[arg(long, hide = true)]
    pub symbol: Option<String>,
    /// The explorer's URL.
    #[arg(long, hide = true)]
    pub explorer: Option<String>,
    /// The output directory.
    #[arg(long)]
    pub out: PathBuf,
    /// Required. Use `config publish` separately to write the instance files.
    #[arg(long = "chain-only", alias = "chainOnly")]
    pub chain_only: bool,
    /// Overwrite a directory that is not empty.
    #[arg(long)]
    pub force: bool,
}

impl Generate {
    /// The options of `network generate` these flags give.
    pub fn options(self) -> GenerateOptions {
        GenerateOptions {
            network: self.network,
            seed: self.seed,
            epoch: self.epoch,
            profile: self.profile.map_or(Profile::Devnet, Profile::File),
            hrp: self.hrp,
            ceremony_nonce: self.ceremony_nonce,
            token: self.token,
            symbol: self.symbol,
            explorer: self.explorer,
            out: self.out,
            chain_only: self.chain_only,
            force: self.force,
            donation_validators: None,
            rounds_by_slot: false,
            fields_from: false,
            milestone_entries: Vec::new(),
        }
    }
}

/// Run `command`.
pub fn run(command: NetworkCommand) -> ExitCode {
    let NetworkCommand::Generate(generate) = command;
    let generated = heartwood_cli::network::generate(&generate.options(), &SystemClock);
    crate::exit(generated.map(|generated| {
        let (out, files) = (generated.out.display(), generated.files.len());
        let genesis = &generated.genesis_id;
        println!("Wrote {files} files to {out}: genesis block {genesis}");
    }))
}
