//! `<data-root>/update/installed.json`: what update installed last, and the binary it kept.
//!
//! The record holds the installed tag, the SHA-256 of the installed binary, the tag before it, the
//! SHA-256 of `heartwood.prev` (the binary a rollback brings back) and the time of the change. It
//! is written to a temporary file, synced and renamed, so a reader sees the old record or the new
//! one, never half of either.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::UpdateError;

/// The file name of the record.
pub const RECORD_NAME: &str = "installed.json";

/// The largest record read.
const RECORD_MAX: u64 = 16 * 1024;

/// What update installed last.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledRecord {
    /// The installed release (`None` when the binary carries no stamp).
    pub tag: Option<String>,
    /// The SHA-256 of the installed binary, in hexadecimal.
    pub sha256: String,
    /// The release that was installed before it, if known.
    pub previous_tag: Option<String>,
    /// The SHA-256 of `heartwood.prev`, in hexadecimal; `None` when there is nothing to roll back to.
    pub prev_sha256: Option<String>,
    /// When the record was written, in seconds since 1970.
    pub time: u64,
}

/// The record's path under the update directory `update_dir`.
pub fn record_path(update_dir: &Path) -> PathBuf {
    update_dir.join(RECORD_NAME)
}

impl InstalledRecord {
    /// The record in `update_dir`, or `None` when there is none.
    pub fn read(update_dir: &Path) -> Result<Option<InstalledRecord>, UpdateError> {
        let path = record_path(update_dir);
        let file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(UpdateError::io(&path, &error)),
        };
        let mut bytes = Vec::new();
        file.take(RECORD_MAX + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| UpdateError::io(&path, &error))?;
        if bytes.len() as u64 > RECORD_MAX {
            return Err(UpdateError::Record("too large".to_owned()));
        }
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|error| UpdateError::Record(error.to_string()))
    }

    /// Write the record into `update_dir` (mode 0600), replacing the old one atomically.
    pub fn write(&self, update_dir: &Path) -> Result<(), UpdateError> {
        let path = record_path(update_dir);
        let temp = update_dir.join(format!(".{RECORD_NAME}.{}", std::process::id()));
        let text = serde_json::to_string_pretty(self)
            .map_err(|error| UpdateError::Record(error.to_string()))?;
        let written = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temp)
            .and_then(|mut file| {
                file.write_all(text.as_bytes())?;
                file.write_all(b"\n")?;
                file.sync_all()
            })
            .and_then(|()| fs::rename(&temp, &path))
            .and_then(|()| sync_dir(update_dir));
        if let Err(error) = written {
            let _ = fs::remove_file(&temp);
            return Err(UpdateError::io(&path, &error));
        }
        Ok(())
    }
}

/// Sync the directory `dir`, so that a rename in it survives a crash.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    fs::File::open(dir)?.sync_all()
}
