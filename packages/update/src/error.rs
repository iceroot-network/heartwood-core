//! The one error type of the crate. Every message is written for the operator who ran the command.

use std::path::Path;

/// Why an update step refused or failed. Nothing is changed on disk by a step that returns one,
/// unless its documentation says what was cleaned up.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpdateError {
    /// A file could not be read or written.
    #[error("{path}: {message}")]
    Io {
        /// The file or directory.
        path: String,
        /// What the system said.
        message: String,
    },
    /// The signature is not one of a pinned release key over the exact bytes.
    #[error("{0} is not signed by a Heartwood release key")]
    BadSignature(String),
    /// The verifier could not judge (its self-test failed, or it failed inside).
    #[error("the signature verifier is not available: {0}")]
    VerifierUnavailable(String),
    /// A release key could not be read.
    #[error("release key {0}: not an ML-DSA-65 public key")]
    BadKey(String),
    /// The channel file is malformed, or names another network.
    #[error("channel file: {0}")]
    Channel(String),
    /// The channel file's validity has ended.
    #[error("channel file is stale (issued {issued}): the release list may be withheld")]
    ChannelStale {
        /// When the file was issued, as written in it.
        issued: String,
    },
    /// The channel file was issued before one already accepted here.
    #[error(
        "channel file was issued {issued}, before the channel file already accepted here (issued {seen}): an older file may hide newer releases"
    )]
    ChannelOlder {
        /// When the file was issued, as written in it.
        issued: String,
        /// When the newest file accepted here was issued.
        seen: String,
    },
    /// The text is not a release tag.
    #[error("{0:?} is not a release tag (vX.Y.Z or vX.Y.Z-testnet.N)")]
    Tag(String),
    /// The tag does not belong to this network's releases.
    #[error("{tag} is not a release for the {network} network")]
    WrongTrack {
        /// The tag.
        tag: String,
        /// The network.
        network: String,
    },
    /// `SHA256SUMS` is malformed or does not list the archive.
    #[error("SHA256SUMS: {0}")]
    Sums(String),
    /// A file's SHA-256 is not the signed one.
    #[error("{0}: SHA-256 does not match the signed SHA256SUMS")]
    HashMismatch(String),
    /// A file is larger than its cap, or than it said it was.
    #[error("{name}: larger than {limit} bytes")]
    TooLarge {
        /// The file.
        name: String,
        /// The cap.
        limit: u64,
    },
    /// A body ended before the length it announced (a download cut short).
    #[error("{name}: cut short ({got} of {expected} bytes arrived)")]
    Truncated {
        /// The file.
        name: String,
        /// The announced length.
        expected: u64,
        /// The bytes that arrived.
        got: u64,
    },
    /// The release archive holds something it must not, or lacks the binary.
    #[error("release archive: {0}")]
    Archive(String),
    /// The tag is below the lowest tag the channel file supports.
    #[error("{tag} is below the lowest supported release {floor}")]
    BelowFloor {
        /// The tag asked for.
        tag: String,
        /// The lowest supported tag.
        floor: String,
    },
    /// The tag is older than the installed one, and the downgrade was not asked for.
    #[error("{tag} is older than the installed {installed}: pass --to {tag} --yes to downgrade")]
    Downgrade {
        /// The installed tag.
        installed: String,
        /// The tag asked for.
        tag: String,
    },
    /// The installed binary carries no release stamp, so its age cannot be told.
    #[error("installed binary has no release stamp: cannot tell if {0} is older (pass --yes)")]
    Unstamped(String),
    /// The staged binary does not say what the release says it is.
    #[error("staged binary: {0}")]
    Staged(String),
    /// Another update holds the lock.
    #[error("another update is running{}", .0.map(|pid| format!(" (pid {pid})")).unwrap_or_default())]
    Busy(Option<u32>),
    /// The binary's path cannot be replaced safely.
    #[error("{path}: {reason}")]
    Unsafe {
        /// The path.
        path: String,
        /// Why not.
        reason: String,
    },
    /// No rollback is possible.
    #[error("cannot roll back: {0}")]
    Rollback(String),
    /// A record of the update directory (`installed.json`, `channel-seen.json`) is malformed; the
    /// text begins with the file's name.
    #[error("{0}")]
    Record(String),
}

impl UpdateError {
    /// An I/O error on `path`.
    pub fn io(path: &Path, error: &std::io::Error) -> UpdateError {
        UpdateError::Io {
            path: path.display().to_string(),
            message: error.to_string(),
        }
    }

    /// A refusal to replace `path`.
    pub fn unsafe_path(path: &Path, reason: impl Into<String>) -> UpdateError {
        UpdateError::Unsafe {
            path: path.display().to_string(),
            reason: reason.into(),
        }
    }
}

/// `.at(path)`: an I/O result's error as [`UpdateError::Io`] on `path`.
pub(crate) trait At<T> {
    fn at(self, path: &Path) -> Result<T, UpdateError>;
}

impl<T> At<T> for std::io::Result<T> {
    fn at(self, path: &Path) -> Result<T, UpdateError> {
        self.map_err(|error| UpdateError::io(path, &error))
    }
}
