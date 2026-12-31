//! `<binary>.d/update/installed.json`: what update installed last, and the binary it kept; and
//! `channel-seen.json`: when the newest channel file accepted here was issued.
//!
//! The record holds the installed tag, the SHA-256 of the installed binary, the tag before it, the
//! SHA-256 of `heartwood.prev` (the binary a rollback brings back) and the time of the change. Both
//! files are written to a temporary file, synced and renamed, so a reader sees the old file or the
//! new one, never half of either.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::UpdateError;
use crate::channel::{Channel, parse_utc};
use crate::error::At;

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
        read_json(update_dir, RECORD_NAME)
    }

    /// Write the record into `update_dir` (mode 0600), replacing the old one atomically.
    pub fn write(&self, update_dir: &Path) -> Result<(), UpdateError> {
        write_json(update_dir, RECORD_NAME, self)
    }
}

/// The file name of [`SeenChannels`].
pub const SEEN_NAME: &str = "channel-seen.json";

/// When the newest channel file accepted here was issued, per network. A channel file issued
/// before it is refused ([`SeenChannels::admit`]), so an older file that is still valid cannot
/// hide the releases a newer one named.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeenChannels {
    /// The `issued` of the newest channel file accepted, as written in it, by network.
    pub issued: BTreeMap<String, String>,
}

impl SeenChannels {
    /// The file in `update_dir`; empty when there is none. A file that is not JSON of this form, or
    /// that holds a time that is not `YYYY-MM-DDTHH:MM:SSZ`, is [`UpdateError::Record`].
    pub fn read(update_dir: &Path) -> Result<SeenChannels, UpdateError> {
        let seen: SeenChannels = read_json(update_dir, SEEN_NAME)?.unwrap_or_default();
        match seen
            .issued
            .iter()
            .find(|(_, time)| parse_utc(time).is_none())
        {
            Some((network, time)) => Err(UpdateError::Record(format!(
                "{SEEN_NAME}: {network}: {time:?} is not YYYY-MM-DDTHH:MM:SSZ"
            ))),
            None => Ok(seen),
        }
    }

    /// Write the file into `update_dir` (mode 0600), replacing the old one atomically.
    pub fn write(&self, update_dir: &Path) -> Result<(), UpdateError> {
        write_json(update_dir, SEEN_NAME, self)
    }

    /// Refuse `channel` with [`UpdateError::ChannelOlder`] when it was issued before the newest
    /// file seen for its network; otherwise note it. Gives whether anything changed.
    pub fn admit(&mut self, channel: &Channel) -> Result<bool, UpdateError> {
        let issued = parse_utc(&channel.issued)
            .ok_or_else(|| UpdateError::Channel("issued is not YYYY-MM-DDTHH:MM:SSZ".to_owned()))?;
        // A time that is none (only a record not read by `read`) is replaced.
        let seen = self.issued.get(&channel.network);
        if let Some((seen, seen_at)) = seen.and_then(|text| Some((text, parse_utc(text)?))) {
            if issued < seen_at {
                return Err(UpdateError::ChannelOlder {
                    issued: channel.issued.clone(),
                    seen: seen.clone(),
                });
            }
            if issued == seen_at {
                return Ok(false);
            }
        }
        let network = channel.network.clone();
        self.issued.insert(network, channel.issued.clone());
        Ok(true)
    }
}

/// The JSON file `name` of `update_dir`, or `None` when there is none.
fn read_json<T: DeserializeOwned>(update_dir: &Path, name: &str) -> Result<Option<T>, UpdateError> {
    let path = &update_dir.join(name);
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(UpdateError::io(path, &error)),
    };
    let mut bytes = Vec::new();
    file.take(RECORD_MAX + 1).read_to_end(&mut bytes).at(path)?;
    if bytes.len() as u64 > RECORD_MAX {
        return Err(UpdateError::Record(format!("{name}: too large")));
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|error| UpdateError::Record(format!("{name}: {error}")))
}

/// Write `value` as the file `name` of `update_dir` (mode 0600), replacing the old one atomically.
fn write_json(update_dir: &Path, name: &str, value: &impl Serialize) -> Result<(), UpdateError> {
    let path = update_dir.join(name);
    let temp = update_dir.join(format!(".{name}.{}", std::process::id()));
    let text = serde_json::to_string_pretty(value)
        .map_err(|error| UpdateError::Record(format!("{name}: {error}")))?;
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

/// Sync the directory `dir`, so that a rename in it survives a crash.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    fs::File::open(dir)?.sync_all()
}
