//! The atomic replacement of the node binary, and the rollback.
//!
//! The path replaced is the running binary's own (`current_exe()`), resolved through any link, so a
//! link is never replaced by a file. Install:
//!
//! 1. write `<dir>/.<name>.new.<pid>` with `O_EXCL`, mode 0755, and sync it;
//! 2. keep the old binary as `<dir>/<name>.prev`: a hard link to the old file (its inode, so a
//!    process running from it is untouched), or a copy where a link cannot be made;
//! 3. record the SHA-256 of both in `installed.json`;
//! 4. rename the new file over the path and sync the directory.
//!
//! A process running from the old file keeps running: its inode lives on as `.prev`. A rollback
//! renames `.prev` back over the path, after checking its SHA-256 against the record.

use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::error::At;
use crate::record::{InstalledRecord, sync_dir};
use crate::{ReleaseTag, UpdateError, hex, sha256_file};

/// The directories of the system's package manager: a binary there is updated by it.
const SYSTEM_DIRS: [&str; 6] = [
    "/usr/bin",
    "/usr/sbin",
    "/bin",
    "/sbin",
    "/usr/lib",
    "/usr/libexec",
];

/// How the old binary is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepOld {
    /// A hard link, or a copy when the link fails (another file system, a refused link).
    LinkOrCopy,
    /// Always a copy.
    Copy,
}

/// The file to replace for the running binary at `exe`, resolved through links. Refused: a binary
/// that was deleted or replaced since it started (` (deleted)`), a path that is not a regular file,
/// and a binary in a directory of the system's package manager.
pub fn resolve_target(exe: &Path) -> Result<PathBuf, UpdateError> {
    if exe.to_string_lossy().ends_with(" (deleted)") {
        return Err(UpdateError::unsafe_path(
            exe,
            "the running binary was deleted or replaced since it started; run the installed one",
        ));
    }
    let path = fs::canonicalize(exe).at(exe)?;
    if !fs::metadata(&path).at(&path)?.is_file() {
        return Err(UpdateError::unsafe_path(&path, "not a regular file"));
    }
    let dir = parent(&path)?;
    if SYSTEM_DIRS.iter().any(|name| dir == Path::new(name)) {
        return Err(UpdateError::unsafe_path(
            &path,
            "installed by the system's package manager: update it with that, not heartwood update",
        ));
    }
    Ok(path)
}

/// Where the old binary of `target` is kept: `<name>.prev` beside it.
pub fn prev_path(target: &Path) -> PathBuf {
    target.with_added_extension("prev")
}

/// A sibling of `target` named `.<name>.<what>.<pid>`.
fn sibling(target: &Path, what: &str) -> PathBuf {
    let name = target.file_name().unwrap_or_default().to_string_lossy();
    target.with_file_name(format!(".{name}.{what}.{}", std::process::id()))
}

fn parent(target: &Path) -> Result<&Path, UpdateError> {
    target
        .parent()
        .ok_or_else(|| UpdateError::unsafe_path(target, "has no directory"))
}

/// The refusal of a binary whose directory this user cannot write in, given the error of a write
/// at `path` there.
fn unwritable(dir: &Path, path: &Path, error: &io::Error) -> UpdateError {
    match error.kind() {
        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem => UpdateError::unsafe_path(
            dir,
            "this user cannot write in the binary's directory; update it the way it was installed",
        ),
        _ => UpdateError::io(path, error),
    }
}

/// Refuse, before anything is stopped, a `target` that [`install`] or [`rollback`] could not
/// replace: a directory this user cannot write in (a file is made there and removed), or a file
/// another user owns.
pub fn check_writable(target: &Path) -> Result<(), UpdateError> {
    let dir = parent(target)?;
    let probe = sibling(target, "probe");
    let _ = fs::remove_file(&probe);
    let mut made = OpenOptions::new();
    let file = (made.write(true).create_new(true).mode(0o600).open(&probe))
        .map_err(|e| unwritable(dir, &probe, &e))?;
    let mine = file.metadata().map(|meta| meta.uid()).at(&probe);
    drop(file);
    let _ = fs::remove_file(&probe);
    if mine? != fs::metadata(target).at(target)?.uid() {
        return Err(UpdateError::unsafe_path(target, "owned by another user"));
    }
    // The final rename must be followed by a directory sync. Check access before stopping roles.
    sync_dir(dir).at(dir)
}

/// Write the staged binary to the temporary file `temp` (`O_EXCL`, mode 0755) and sync it. An
/// error names the staged file when that is what could not be read, the temporary file otherwise.
fn write_new(staged: &Path, temp: &Path, dir: &Path) -> Result<(), UpdateError> {
    let mut source = fs::File::open(staged).at(staged)?;
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(temp)
        .map_err(|error| unwritable(dir, temp, &error))?;
    io::copy(&mut source, &mut out)
        .and_then(|_| out.set_permissions(fs::Permissions::from_mode(0o755)))
        .and_then(|()| out.sync_all())
        .map_err(|error| {
            let _ = fs::remove_file(temp);
            unwritable(dir, temp, &error)
        })
}

/// Keep `target` as `prev`: a hard link where `keep` allows and it works, else a copy; then
/// renamed into place, so an old `.prev` is replaced whole.
fn keep_old(target: &Path, prev: &Path, keep: KeepOld) -> io::Result<()> {
    let temp = sibling(target, "prev");
    let _ = fs::remove_file(&temp);
    let prepare = || {
        if keep == KeepOld::Copy || fs::hard_link(target, &temp).is_err() {
            fs::copy(target, &temp)?;
            fs::File::open(&temp)?.sync_all()?;
        }
        fs::rename(&temp, prev)
    };
    prepare().inspect_err(|_| {
        let _ = fs::remove_file(&temp);
    })
}

/// What is to be recorded about an install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallRequest<'a> {
    /// The binary to replace (from [`resolve_target`]).
    pub target: &'a Path,
    /// The checked, unpacked new binary.
    pub staged: &'a Path,
    /// The update directory that holds `installed.json`.
    pub update_dir: &'a Path,
    /// The release being installed.
    pub tag: &'a ReleaseTag,
    /// The release installed now, if the binary says.
    pub previous_tag: Option<&'a ReleaseTag>,
    /// The time to record, in seconds since 1970.
    pub now: u64,
}

/// Install the staged binary over the target, keeping the old one as `.prev`, and return the new
/// record. On a failure before the rename, the target is unchanged and the record is the old one.
pub fn install(
    request: &InstallRequest<'_>,
    keep: KeepOld,
) -> Result<InstalledRecord, UpdateError> {
    let target = request.target;
    let temp = sibling(target, "new");
    write_new(request.staged, &temp, parent(target)?)?;
    swap(request, keep, &temp).inspect_err(|_| {
        let _ = fs::remove_file(&temp);
    })
}

fn swap(
    request: &InstallRequest<'_>,
    keep: KeepOld,
    temp: &Path,
) -> Result<InstalledRecord, UpdateError> {
    let target = request.target;
    let owner = |path: &Path| fs::metadata(path).map(|meta| meta.uid()).at(path);
    if owner(temp)? != owner(target)? {
        return Err(UpdateError::unsafe_path(target, "owned by another user"));
    }
    let old_sha = sha256_file(target)?;
    let record = InstalledRecord {
        tag: Some(request.tag.to_string()),
        sha256: hex(&sha256_file(temp)?),
        previous_tag: request.previous_tag.map(ToString::to_string),
        prev_sha256: Some(hex(&old_sha)),
        time: request.now,
    };
    let prev = prev_path(target);
    let saved = sibling(target, "saved");
    let had_prev = prev.is_file();
    if had_prev {
        keep_old(&prev, &saved, KeepOld::LinkOrCopy).at(&saved)?;
    }
    let result = (|| {
        keep_old(target, &prev, keep).at(&prev)?;
        if sha256_file(&prev)? != old_sha {
            return Err(UpdateError::unsafe_path(
                &prev,
                "the kept copy differs from the binary",
            ));
        }
        replace_with_record(request.update_dir, &record, temp, target)
    })();
    if had_prev {
        if result.is_err() {
            fs::rename(&saved, &prev).at(&prev)?;
        }
        let _ = fs::remove_file(saved);
    }
    // A failed sync after a successful rename must not rewind the backup.
    sync_parent(target)?;
    result.map(|()| record)
}

fn sync_parent(target: &Path) -> Result<(), UpdateError> {
    let dir = parent(target)?;
    sync_dir(dir).at(dir)
}

/// Write `record`, then rename `from` over `target`. On failure put the old record back.
/// The caller syncs the directory after handling the backup.
fn replace_with_record(
    update_dir: &Path,
    record: &InstalledRecord,
    from: &Path,
    target: &Path,
) -> Result<(), UpdateError> {
    let old = InstalledRecord::read(update_dir)?;
    let replacement = record
        .write(update_dir)
        .and_then(|()| fs::rename(from, target).at(target));
    if replacement.is_err() {
        if let Some(old) = old {
            old.write(update_dir)?;
        } else {
            let _ = fs::remove_file(crate::record::record_path(update_dir));
        }
    }
    replacement
}

/// The binary a [`rollback_keeping`] replaced, kept beside the target (a hard link, or a copy) so
/// that [`Kept::put_back`] can undo the rollback; the file is removed when this is dropped.
#[derive(Debug)]
pub struct Kept {
    target: PathBuf,
    file: PathBuf,
    sha256: String,
    before: InstalledRecord,
    /// The record the rollback wrote.
    pub after: InstalledRecord,
}

impl Kept {
    /// Undo the rollback: the rolled-back binary is `.prev` again, the binary the rollback replaced
    /// is at the target again and `installed.json` is what it was.
    pub fn put_back(&self, update_dir: &Path) -> Result<(), UpdateError> {
        let refuse = |why: &str| UpdateError::Rollback(why.to_owned());
        if hex(&sha256_file(&self.file)?) != self.sha256 {
            return Err(refuse("the binary the rollback replaced was changed since"));
        }
        let prev = prev_path(&self.target);
        keep_old(&self.target, &prev, KeepOld::LinkOrCopy).at(&prev)?;
        if hex(&sha256_file(&prev)?) != self.after.sha256 {
            return Err(refuse(
                "the binary now in place is not the one rolled back to",
            ));
        }
        replace_with_record(update_dir, &self.before, &self.file, &self.target)?;
        sync_parent(&self.target)
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.file);
    }
}

/// Put `.prev` back over `target`, if it is the binary `installed.json` recorded, and return the
/// new record (no `.prev` is left, so a second rollback is refused).
pub fn rollback(
    target: &Path,
    update_dir: &Path,
    now: u64,
) -> Result<InstalledRecord, UpdateError> {
    rollback_keeping(target, update_dir, now).map(|kept| kept.after.clone())
}

/// [`rollback`], keeping the binary it replaces ([`Kept`]).
pub fn rollback_keeping(target: &Path, update_dir: &Path, now: u64) -> Result<Kept, UpdateError> {
    let refuse = |why: &str| UpdateError::Rollback(why.to_owned());
    let record = InstalledRecord::read(update_dir)?
        .ok_or_else(|| refuse("there is no installed.json: update has installed nothing here"))?;
    let prev = prev_path(target);
    if !prev.is_file() {
        return Err(refuse("heartwood.prev is missing"));
    }
    let wanted = record
        .prev_sha256
        .clone()
        .ok_or_else(|| refuse("installed.json names no previous binary"))?;
    if hex(&sha256_file(&prev)?) != wanted {
        return Err(refuse(
            "heartwood.prev does not match the SHA-256 in installed.json",
        ));
    }
    let back = InstalledRecord {
        tag: record.previous_tag.clone(),
        sha256: wanted,
        previous_tag: None,
        prev_sha256: None,
        time: now,
    };
    let file = sibling(target, "undo");
    let _ = fs::remove_file(&file);
    keep_old(target, &file, KeepOld::LinkOrCopy).at(&file)?;
    let kept = Kept {
        target: target.to_path_buf(),
        sha256: hex(&sha256_file(&file)?),
        file,
        before: record,
        after: back,
    };
    replace_with_record(update_dir, &kept.after, &prev, target)?;
    sync_parent(target)?;
    Ok(kept)
}
