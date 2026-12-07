//! The ceremony commands of a distribution genesis: `genesis ceremony`, `genesis request`,
//! `genesis attach`, `genesis assemble` and `genesis verify`.
//!
//! DRAFT: not approved for a public network. The distribution profile these commands apply is the
//! one of `heartwood_crypto::genesis::distribution`, whose pool figures are a draft; every file
//! the commands read is an input, and nothing here names a real address, key or name.
//!
//! The flow, for the ceremony id published with the call for requests:
//!
//! 1. [`request::ceremony`] writes `ceremony.json`: the chain, the network name, the epoch and a
//!    fresh nonce, with the ceremony id they make.
//! 2. Each operator runs [`request::request`] on an offline machine: for a validator it draws a
//!    fresh consensus seed and a fresh node seed, writes each to its own private file in a
//!    directory the caller names (mode 0600, never replaced), signs the registration and its two
//!    proofs under the ceremony id and writes a request file. The account signature comes from a
//!    32-byte seed file on that machine, or from the operator's wallet: [`request::request`] then
//!    writes the unsigned registration and [`request::attach`] adds the wallet's signature. The
//!    request file carries the signed transaction and nothing secret; nothing here reads a phrase.
//!    The same command signs the conversion of a pool or donation account to 2-of-3 and a name.
//! 3. [`assemble::assemble`] judges every input (the ceremony id of every signature, the types, the
//!    keys against one another and against the exclusion list and the public development seed
//!    fixture, the eight conversions, the validator count), builds the block, and writes
//!    `genesisBlock.json`, `genesis-manifest.json` and `network.json` with the genesis hash pinned.
//! 4. [`verify::verify`] rebuilds the block from the published inputs and compares it, byte for
//!    byte and hash for hash, and judges the same policy again.
//!
//! The inputs directory holds `network.json`, `milestones.json`, `ceremony.json`,
//! `distribution.json`, optionally `exclusion.json`, and the request files under `requests/`.

pub mod assemble;
mod files;
pub mod request;
pub mod team_lock;
pub mod verify;

use std::path::PathBuf;

use heartwood_crypto::genesis::GenesisError;
use thiserror::Error;

pub use self::files::{Ceremony, RequestFile, RequestKind};

/// A ceremony command failed. No variant carries a seed or a key.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GenesisCliError {
    /// A file could not be read or written.
    #[error("{path}: {message}")]
    Io {
        /// The file.
        path: PathBuf,
        /// What the system said.
        message: String,
    },
    /// An input is not what the command reads.
    #[error("{file}: {reason}")]
    Input {
        /// The file or the flag.
        file: String,
        /// What is wrong with it.
        reason: String,
    },
    /// A file that must be private can be reached by others, or a directory is not safe to write
    /// seeds into.
    #[error("{0} can be reached by others")]
    Unsafe(PathBuf),
    /// A seed or a result file already exists and is never replaced.
    #[error("{0} exists and is not replaced")]
    Exists(PathBuf),
    /// The genesis builder or its policy refused.
    #[error("{0}")]
    Genesis(#[from] GenesisError),
    /// The rebuild differs from the published genesis.
    #[error("{what} differs from the rebuild")]
    Differs {
        /// What differs.
        what: String,
    },
}

impl GenesisCliError {
    /// A stable word for the failure: the builder's code for a refusal.
    pub fn code(&self) -> &str {
        match self {
            GenesisCliError::Io { .. } => "io",
            GenesisCliError::Input { .. } => "bad_input",
            GenesisCliError::Unsafe(_) => "unsafe_file",
            GenesisCliError::Exists(_) => "exists",
            GenesisCliError::Genesis(error) => error.code(),
            GenesisCliError::Differs { .. } => "genesis_mismatch",
        }
    }

    pub(crate) fn input(file: impl Into<String>, reason: impl Into<String>) -> GenesisCliError {
        GenesisCliError::Input {
            file: file.into(),
            reason: reason.into(),
        }
    }

    pub(crate) fn io(path: &std::path::Path, error: &std::io::Error) -> GenesisCliError {
        GenesisCliError::Io {
            path: path.to_path_buf(),
            message: error.to_string(),
        }
    }
}
