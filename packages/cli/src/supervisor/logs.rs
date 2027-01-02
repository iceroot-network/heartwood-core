//! The capture of a node's standard output and error into `<name>-out.log` and
//! `<name>-error.log`, each rotated when it reaches 500 MB, keeping 7 rotated files: the
//! pm2-logrotate settings the reference's installer set. A rotated file is renamed `<file>.1`, and
//! the older ones move up to `<file>.7`; the oldest beyond that is dropped.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use nix::fcntl::OFlag;

use super::{at, private_parent, set_private_mode};
use crate::errors::ProcessError;

/// The size at which a capture file is rotated.
pub const ROTATE_AT: u64 = 500 * 1000 * 1000;
/// How many rotated files are kept.
pub const KEEP: usize = 7;

/// A capture file that rotates itself.
#[derive(Debug)]
pub struct Capture {
    path: PathBuf,
    limit: u64,
    file: File,
    size: u64,
}

impl Capture {
    /// A capture into `path`, rotated at `limit` bytes ([`ROTATE_AT`] in production).
    pub fn open(path: &Path, limit: u64) -> Result<Capture, ProcessError> {
        if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            at(dir, private_parent(dir))?;
        }
        let file = append(path)?;
        let size = at(path, file.metadata())?.len();
        let path = path.to_path_buf();
        Ok(Capture {
            path,
            limit,
            file,
            size,
        })
    }

    /// Append `bytes`, rotating first when they would pass the limit. A rotation that fails is
    /// told once: the bytes go on into the file the capture has open, and the next rotation is
    /// tried after another `limit` bytes, so that the rotated files are not shifted away line by
    /// line.
    pub fn write(&mut self, bytes: &[u8]) -> Result<(), ProcessError> {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let mut rotated = Ok(());
        if self.size > 0 && self.size.saturating_add(len) > self.limit {
            self.size = 0;
            rotated = self.rotate();
        }
        at(&self.path, self.file.write_all(bytes))?;
        self.size = self.size.saturating_add(len);
        rotated
    }

    /// Move the rotated files up a name and the capture to `.1`, and open a new file.
    fn rotate(&mut self) -> Result<(), ProcessError> {
        for k in (1..=KEEP).rev() {
            let from = match k {
                1 => self.path.clone(),
                _ => Capture::rotated(&self.path, k - 1),
            };
            match fs::rename(&from, Capture::rotated(&self.path, k)) {
                Err(e) if e.kind() != ErrorKind::NotFound => return at(&from, Err(e)),
                _ => {}
            }
        }
        self.file = append(&self.path)?;
        Ok(())
    }

    /// The name of the `k`-th rotated file of the capture at `path`: `<path>.<k>`.
    pub fn rotated(path: &Path, k: usize) -> PathBuf {
        let mut name = path.as_os_str().to_owned();
        name.push(format!(".{k}"));
        PathBuf::from(name)
    }
}

fn append(path: &Path) -> Result<File, ProcessError> {
    let file = at(
        path,
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits())
            .open(path),
    )?;
    if !at(path, file.metadata())?.is_file() {
        return at(path, Err(std::io::Error::other("not a regular file")));
    }
    at(path, set_private_mode(&file, 0o600))?;
    Ok(file)
}
