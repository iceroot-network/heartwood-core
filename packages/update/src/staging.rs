//! The download directory of a release and the checked staging of its files.
//!
//! Files of a release go to `<data-root>/update/<tag>/`, a directory only this user can enter, never
//! to `/tmp`. Each file is written as `<name>.part` and renamed to `<name>` only once its size and,
//! where one is known, its SHA-256 are checked. Nothing found in the directory is ever trusted: it
//! is emptied when staging starts. Any failure removes the whole `<tag>` directory, before anything
//! has been stopped.
//!
//! Where the files come from is a [`Source`]: a local directory ([`DirSource`], `--release-dir`, and
//! the tests), or the download of the command.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::archive::{self, ARCHIVE_MAX, Unpacked};
use crate::sums::{self, SUMS_MAX, SUMS_NAME, SUMS_SIGNATURE_NAME};
use crate::{ReleaseTag, TrustedKeys, UpdateError, sha256_reader};

/// The largest signature file read: an ML-DSA-65 signature is 3,309 bytes.
pub const SIGNATURE_MAX: u64 = heartwood_primitives::mldsa::SIGNATURE_LEN as u64;

/// The directory of update's own files under a data root: `<data-root>/update`.
pub fn update_dir(data_root: &Path) -> PathBuf {
    data_root.join("update")
}

/// Where the files of a release are read from.
pub trait Source {
    /// The file `name`, with its length when the source knows it (a download's `Content-Length`).
    fn open(&mut self, name: &str) -> Result<(Box<dyn Read>, Option<u64>), UpdateError>;
}

/// The files of a release in a local directory.
#[derive(Debug, Clone)]
pub struct DirSource(pub PathBuf);

impl Source for DirSource {
    fn open(&mut self, name: &str) -> Result<(Box<dyn Read>, Option<u64>), UpdateError> {
        let path = self.0.join(name);
        let file = fs::File::open(&path).map_err(|error| UpdateError::io(&path, &error))?;
        let length = file
            .metadata()
            .map_err(|error| UpdateError::io(&path, &error))?
            .len();
        Ok((Box::new(file), Some(length)))
    }
}

/// Read the whole of `name` from `source`, refusing more than `limit` bytes.
pub fn read_small(source: &mut dyn Source, name: &str, limit: u64) -> Result<Vec<u8>, UpdateError> {
    let (reader, length) = source.open(name)?;
    let too_large = || UpdateError::TooLarge {
        name: name.to_owned(),
        limit,
    };
    if length.is_some_and(|length| length > limit) {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    reader
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| UpdateError::Io {
            path: name.to_owned(),
            message: error.to_string(),
        })?;
    if bytes.len() as u64 > limit || length.is_some_and(|length| length != bytes.len() as u64) {
        return Err(too_large());
    }
    Ok(bytes)
}

/// The staging directory of one release.
#[derive(Debug)]
pub struct Staging {
    dir: PathBuf,
}

impl Staging {
    /// Create `<data-root>/update/<tag>/` empty: whatever was there is removed first.
    pub fn create(data_root: &Path, tag: &ReleaseTag) -> Result<Staging, UpdateError> {
        let parent = update_dir(data_root);
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&parent)
            .map_err(|error| UpdateError::io(&parent, &error))?;
        let dir = parent.join(tag.as_str());
        let staging = Staging { dir };
        staging.remove()?;
        DirBuilder::new()
            .mode(0o700)
            .create(&staging.dir)
            .map_err(|error| UpdateError::io(&staging.dir, &error))?;
        Ok(staging)
    }

    /// The directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Write `name` from `reader` as `<name>.part`, check it, and rename it to `<name>`: at most
    /// `limit` bytes, exactly `length` if given, and the SHA-256 `hash` if given. A failed check
    /// removes the `.part` file.
    pub fn write_checked(
        &self,
        name: &str,
        reader: impl Read,
        limit: u64,
        length: Option<u64>,
        hash: Option<&[u8; 32]>,
    ) -> Result<PathBuf, UpdateError> {
        let part = self.dir.join(format!("{name}.part"));
        let outcome = self.write_part(&part, name, reader, limit, length, hash);
        if outcome.is_err() {
            let _ = fs::remove_file(&part);
        }
        outcome
    }

    fn write_part(
        &self,
        part: &Path,
        name: &str,
        reader: impl Read,
        limit: u64,
        length: Option<u64>,
        hash: Option<&[u8; 32]>,
    ) -> Result<PathBuf, UpdateError> {
        let too_large = || UpdateError::TooLarge {
            name: name.to_owned(),
            limit: length.unwrap_or(limit).min(limit),
        };
        if length.is_some_and(|length| length > limit) {
            return Err(too_large());
        }
        let _ = fs::remove_file(part);
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(part)
            .map_err(|error| UpdateError::io(part, &error))?;
        let copied = io::copy(&mut reader.take(limit + 1), &mut out)
            .map_err(|error| UpdateError::io(part, &error))?;
        if copied > limit || length.is_some_and(|length| copied != length) {
            return Err(too_large());
        }
        out.flush()
            .and_then(|()| out.sync_all())
            .map_err(|error| UpdateError::io(part, &error))?;
        drop(out);
        if let Some(hash) = hash {
            let file = fs::File::open(part).map_err(|error| UpdateError::io(part, &error))?;
            if sha256_reader(file).map_err(|error| UpdateError::io(part, &error))? != *hash {
                return Err(UpdateError::HashMismatch(name.to_owned()));
            }
        }
        let path = self.dir.join(name);
        fs::rename(part, &path).map_err(|error| UpdateError::io(&path, &error))?;
        Ok(path)
    }

    /// Remove the directory and everything in it (it is made writable first).
    pub fn remove(&self) -> Result<(), UpdateError> {
        match fs::symlink_metadata(&self.dir) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(UpdateError::io(&self.dir, &error)),
            Ok(meta) if meta.is_dir() => {
                let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700));
                fs::remove_dir_all(&self.dir)
            }
            Ok(_) => fs::remove_file(&self.dir),
        }
        .map_err(|error| UpdateError::io(&self.dir, &error))
    }
}

/// A release whose signature, checksum and archive were checked and whose files are unpacked.
#[derive(Debug)]
pub struct StagedRelease {
    /// The release.
    pub tag: ReleaseTag,
    /// The unpacked files.
    pub files: Unpacked,
    /// The SHA-256 of the archive.
    pub archive_sha256: [u8; 32],
    /// The key slot that signed `SHA256SUMS`.
    pub signed_by: String,
    /// The staging directory, removed by [`Staging::remove`] when the update is done with it.
    pub staging: Staging,
}

/// Stage the release `tag` from `source` under `data_root`: `SHA256SUMS` and its signature, the
/// signature checked against `keys`, then the archive checked against the signed hash, then its
/// files unpacked into `<tag>/release/`. Any failure removes the `<tag>` directory.
pub fn stage_release(
    data_root: &Path,
    tag: &ReleaseTag,
    source: &mut dyn Source,
    keys: &TrustedKeys,
) -> Result<StagedRelease, UpdateError> {
    let staging = Staging::create(data_root, tag)?;
    match stage_into(&staging, tag, source, keys) {
        Ok((files, archive_sha256, signed_by)) => Ok(StagedRelease {
            tag: tag.clone(),
            files,
            archive_sha256,
            signed_by,
            staging,
        }),
        Err(error) => {
            let _ = staging.remove();
            Err(error)
        }
    }
}

fn stage_into(
    staging: &Staging,
    tag: &ReleaseTag,
    source: &mut dyn Source,
    keys: &TrustedKeys,
) -> Result<(Unpacked, [u8; 32], String), UpdateError> {
    let sums = read_small(source, SUMS_NAME, SUMS_MAX)?;
    let signature = read_small(source, SUMS_SIGNATURE_NAME, SIGNATURE_MAX)?;
    let (hash, signed_by) = sums::signed_archive_hash(&sums, &signature, keys, tag)?;
    staging.write_checked(SUMS_NAME, sums.as_slice(), SUMS_MAX, None, None)?;
    staging.write_checked(
        SUMS_SIGNATURE_NAME,
        signature.as_slice(),
        SIGNATURE_MAX,
        None,
        None,
    )?;
    let name = sums::archive_name(tag);
    let (reader, length) = source.open(&name)?;
    let archive = staging.write_checked(&name, reader, ARCHIVE_MAX, length, Some(&hash))?;
    let release = staging.dir().join("release");
    DirBuilder::new()
        .mode(0o700)
        .create(&release)
        .map_err(|error| UpdateError::io(&release, &error))?;
    let files = archive::unpack(&archive, &release)?;
    Ok((files, hash, signed_by))
}
