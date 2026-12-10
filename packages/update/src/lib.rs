//! `heartwood-update`: the offline half of `heartwood update`.
//!
//! Nothing here touches the network or a running node. The command (heartwood-core and
//! heartwood-cli) downloads the files of a release, or reads them from `--release-dir`, and calls
//! this crate to decide whether they may be installed and to install them:
//!
//! - [`keys`]: the two pinned ML-DSA-65 node release keys (the current one and a standby one for
//!   rotation) and the check of a detached signature over a file's exact bytes, pure ML-DSA-65 with
//!   the empty context, as `openssl pkeyutl -sign -rawin` makes it.
//! - [`tag`]: release tags (`v0.1.0-testnet.3`, `v0.1.0`) and their order, by network track.
//! - [`channel`]: the signed channel file of a network: the newest tag, the lowest supported tag,
//!   when it was issued and when it expires. An expired file is an error, never "up to date".
//! - [`sums`]: the signed `SHA256SUMS` and the archive it names for a tag.
//! - [`decide`]: which tag to install from the installed one, and the refusals (a tag below the
//!   floor, a downgrade without `--to` and `--yes`, an unstamped install without `--yes`).
//! - [`archive`]: a small ustar reader over gzip that accepts exactly the four files of a release,
//!   with size caps.
//! - [`staging`]: the download directory `<data-root>/update/<tag>/`, files written as `.part` and
//!   renamed only once their size and hash are checked.
//! - [`swap`]: the atomic replacement of the binary, `heartwood.prev`, and the rollback.
//! - [`record`]: `installed.json`, and [`lock`]: the lock that lets one update run at a time.
//! - [`facts`]: the `key: value` lines of `version --verbose` and `BUILD-INFO.txt`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod archive;
pub mod channel;
pub mod decide;
mod error;
pub mod facts;
pub mod keys;
pub mod lock;
pub mod record;
pub mod staging;
pub mod sums;
pub mod swap;
pub mod tag;

pub use crate::error::UpdateError;
pub use crate::keys::TrustedKeys;
pub use crate::tag::{ReleaseTag, Track};

use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

/// The target triple of the one release archive there is.
pub const TARGET: &str = "x86_64-unknown-linux-gnu";

/// The SHA-256 of everything `reader` yields.
pub fn sha256_reader(mut reader: impl Read) -> std::io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        let Some(chunk) = buffer.get(..read).filter(|chunk| !chunk.is_empty()) else {
            break;
        };
        hasher.update(chunk);
    }
    Ok(hasher.finalize().into())
}

/// The SHA-256 of the file at `path`.
pub fn sha256_file(path: &Path) -> Result<[u8; 32], UpdateError> {
    let file = std::fs::File::open(path).map_err(|error| UpdateError::io(path, &error))?;
    sha256_reader(file).map_err(|error| UpdateError::io(path, &error))
}

/// `bytes` as lowercase hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    heartwood_primitives::hex::encode(bytes)
}
