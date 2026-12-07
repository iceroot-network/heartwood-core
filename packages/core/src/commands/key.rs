//! `heartwood key new|encrypt|change-passphrase|inspect`: the encrypted key file.
//!
//! A key file holds one seed under a passphrase (Argon2id and XChaCha20-Poly1305; the format is in
//! `docs/keystore-format.md`). The passphrase is typed at the terminal, or read with
//! `--passphrase-file` from a file only its owner can reach (a service manager's credential, for
//! one). No flag and no environment variable takes the passphrase itself.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Subcommand, ValueEnum};
use heartwood_cli::key::{self, Cost, KeyError, KeyKind, PassphraseFrom};

/// A `key` command.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum KeyCommand {
    /// Make a new key and write it to a new key file.
    New(New),
    /// Seal a plain seed file into a new key file.
    Encrypt(Encrypt),
    /// Seal a key file's seed under a new passphrase.
    ChangePassphrase(ChangePassphrase),
    /// Show what a key file says about itself, never its seed.
    Inspect(Inspect),
}

/// The kind of key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum Kind {
    /// An ML-DSA-65 seed: a consensus key or a node key.
    #[default]
    #[value(name = "ml-dsa-65")]
    MlDsa65,
}

impl From<Kind> for KeyKind {
    fn from(kind: Kind) -> KeyKind {
        match kind {
            Kind::MlDsa65 => KeyKind::MlDsa65,
        }
    }
}

/// The flags of the key derivation's cost, shared by the commands that seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Args)]
pub struct CostFlags {
    /// Argon2id memory in MiB (at least 19).
    #[arg(long = "memory-mib", default_value_t = key::DEFAULT_MEMORY_MIB)]
    pub memory_mib: u32,
    /// Argon2id passes (at least 2).
    #[arg(long, default_value_t = key::DEFAULT_ITERATIONS)]
    pub iterations: u32,
}

impl From<CostFlags> for Cost {
    fn from(flags: CostFlags) -> Cost {
        Cost {
            memory_mib: flags.memory_mib,
            iterations: flags.iterations,
        }
    }
}

/// The flags of `key new`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct New {
    /// The new key file; an existing file is never replaced.
    pub file: PathBuf,
    /// The kind of key.
    #[arg(long, value_enum, default_value_t)]
    pub kind: Kind,
    /// Read the new passphrase from this private file instead of asking for it.
    #[arg(long = "passphrase-file")]
    pub passphrase_file: Option<PathBuf>,
    /// The key derivation's cost.
    #[command(flatten)]
    pub cost: CostFlags,
}

/// The flags of `key encrypt`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct Encrypt {
    /// The plain seed file: 64 hexadecimal digits, or a JSON object with a `seed` member (the
    /// relay's node-key.json is one). It is left where it is.
    pub seed_file: PathBuf,
    /// The new key file; an existing file is never replaced.
    #[arg(long)]
    pub out: PathBuf,
    /// The kind of key the seed is.
    #[arg(long, value_enum, default_value_t)]
    pub kind: Kind,
    /// Read the new passphrase from this private file instead of asking for it.
    #[arg(long = "passphrase-file")]
    pub passphrase_file: Option<PathBuf>,
    /// The key derivation's cost.
    #[command(flatten)]
    pub cost: CostFlags,
}

/// The flags of `key change-passphrase`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct ChangePassphrase {
    /// The key file.
    pub file: PathBuf,
    /// Read the current passphrase from this private file instead of asking for it.
    #[arg(long = "passphrase-file")]
    pub passphrase_file: Option<PathBuf>,
    /// Read the new passphrase from this private file instead of asking for it.
    #[arg(long = "new-passphrase-file")]
    pub new_passphrase_file: Option<PathBuf>,
    /// The key derivation's cost for the new seal.
    #[command(flatten)]
    pub cost: CostFlags,
}

/// The flags of `key inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct Inspect {
    /// The key file.
    pub file: PathBuf,
    /// Open the file too: proves the passphrase and the file, and shows the public key.
    #[arg(long)]
    pub unlock: bool,
    /// Read the passphrase from this private file instead of asking for it (with `--unlock`).
    #[arg(long = "passphrase-file", requires = "unlock")]
    pub passphrase_file: Option<PathBuf>,
}

/// Where a passphrase comes from: `file`, or the terminal.
fn from(file: Option<PathBuf>) -> PassphraseFrom {
    file.map_or(PassphraseFrom::Terminal, PassphraseFrom::File)
}

/// Run `command`.
pub fn run(command: KeyCommand) -> ExitCode {
    // Before any passphrase or seed is read: no core dump, no read of the process's memory by
    // another process of the same user. Best effort.
    key::harden_process();
    let outcome = act(command).map(|report| println!("{report}"));
    // Said once, after the work and whatever its result: the command went on with the secret in
    // unlocked memory, overwritten when dropped.
    if let Some(note) = key::secret_memory_note() {
        eprintln!(
            "warning: a passphrase or key was held in memory with less protection than asked for ({note})"
        );
    }
    crate::exit(outcome)
}

/// Run `command`; what it reports.
fn act(command: KeyCommand) -> Result<key::Report, KeyError> {
    match command {
        KeyCommand::New(n) => {
            let secret = key::passphrase(&from(n.passphrase_file), "New passphrase", true)?;
            key::new(&n.file, n.kind.into(), n.cost.into(), &secret)
        }
        KeyCommand::Encrypt(e) => {
            let secret = key::passphrase(&from(e.passphrase_file), "New passphrase", true)?;
            key::encrypt(&e.seed_file, &e.out, e.kind.into(), e.cost.into(), &secret)
        }
        KeyCommand::ChangePassphrase(c) => {
            let old = key::passphrase(&from(c.passphrase_file), "Current passphrase", false)?;
            let new = key::passphrase(&from(c.new_passphrase_file), "New passphrase", true)?;
            key::change_passphrase(&c.file, &old, &new, c.cost.into())
        }
        KeyCommand::Inspect(i) => {
            let secret = match i.unlock {
                true => Some(key::passphrase(
                    &from(i.passphrase_file),
                    "Passphrase",
                    false,
                )?),
                false => None,
            };
            key::inspect(&i.file, secret.as_ref())
        }
    }
}
