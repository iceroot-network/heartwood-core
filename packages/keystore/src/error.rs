//! The errors of the key file. No variant carries a passphrase, a seed or any byte derived from
//! one: the texts name files, lengths and the kind of failure only.

use std::path::PathBuf;

use thiserror::Error;

/// Why a key file could not be made, read or opened.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KeystoreError {
    /// There is no such file.
    #[error("The key file {} does not exist", .0.display())]
    Missing(PathBuf),
    /// The path is a link, the file is not a regular file, it changed while it was opened, or its
    /// group or others have a permission over it.
    #[error(
        "The key file {} is a link, is not a regular file, or can be read or written by others: make it private (mode 0600)",
        .0.display()
    )]
    Unsafe(PathBuf),
    /// Another command holds the key file's lock.
    #[error("Another command is changing the key file {}: try again when it has ended", .0.display())]
    Busy(PathBuf),
    /// A file already exists where a new one was to be written.
    #[error("The key file {} exists already", .0.display())]
    Exists(PathBuf),
    /// A file operation failed.
    #[error("The key file {} cannot be read or written: {message}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// Why.
        message: String,
    },
    /// The bytes are not a key file of a version this build reads.
    #[error("The file is not a key file: {0}")]
    Format(&'static str),
    /// The file is of a version this build does not read.
    #[error("The key file's version {0} is not supported")]
    Version(u16),
    /// The key-derivation parameters are outside what a key file may name.
    #[error("The key-derivation parameters are not allowed: {0}")]
    Kdf(&'static str),
    /// The seed did not decrypt: the passphrase is wrong, or a byte of the file has changed. The
    /// two cannot be told apart, by design.
    #[error("The passphrase is wrong, or the key file has been changed")]
    Decrypt,
    /// The seed decrypted but does not make the key id the file names.
    #[error("The key file's seed does not make the key it names")]
    KeyMismatch,
    /// The seed is not a key of the kind the file names.
    #[error("The seed is not a valid key of its kind")]
    Seed,
    /// A passphrase is shorter or longer than a key file takes.
    #[error("A passphrase must be {min} to {max} bytes long")]
    PassphraseLength {
        /// The shortest.
        min: usize,
        /// The longest.
        max: usize,
    },
    /// The operating system gave no random bytes.
    #[error("No random bytes are available")]
    Randomness,
}
