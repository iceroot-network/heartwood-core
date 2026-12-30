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
//! renames `.prev` back over the path, after checking its SHA-256 against the record. An install
//! keeps the `.prev` it replaces and the earlier record until its run ends ([`install_keeping`]),
//! so that undoing it after a failed restart leaves the earlier rollback in place. An install of
//! the binary already in place (`--reinstall`) leaves `.prev` and the record's way back as they are.
//!
//! The copy of step 1 can be made before the roles stop ([`write_beside`], then
//! [`install_written`]), so that a disk without room for it refuses the update with nothing
//! stopped. The earlier record is kept under a second name until the run ends and put back by a
//! rename, so that the undo needs no room on the disk.
//!
//! The temporary files are named after the process. An install or rollback, which runs under the
//! update lock, first removes those that an earlier update stopped before its end left behind
//! ([`sweep`]).

use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::error::At;
use crate::record::{InstalledRecord, sync_dir};
use crate::{ReleaseTag, UpdateError, hex, sha256_file};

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
    let dirs = [
        "/usr/bin",
        "/usr/sbin",
        "/bin",
        "/sbin",
        "/usr/lib",
        "/usr/libexec",
    ];
    resolve_in(exe, &dirs.map(Path::new))
}

fn resolve_in(exe: &Path, system_dirs: &[&Path]) -> Result<PathBuf, UpdateError> {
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
    if system_dirs.contains(&parent(&path)?) {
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
    let missing = || UpdateError::unsafe_path(target, "has no directory");
    target.parent().ok_or_else(missing)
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
/// renamed into place, so an old `.prev` is replaced whole. The temporary name is removed in every
/// case: a rename between two links of one file changes nothing and leaves it.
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
    let kept = prepare();
    let _ = fs::remove_file(&temp);
    kept
}

/// The temporary files beside `target` (`.<name>.<what>.<pid>`, [`sibling`]), and those of `.prev`.
const TEMPORARY: [&str; 6] = ["new", "prev", "saved", "undo", "probe", "prev.prev"];

/// The second name of the earlier record in the update directory, kept by an install for its undo.
fn saved_record(update_dir: &Path) -> PathBuf {
    let name = crate::record::RECORD_NAME;
    update_dir.join(format!(".{name}.saved.{}", std::process::id()))
}

/// Whether `pid`, the end of a temporary file's name, is another process's.
fn stale(pid: &str) -> bool {
    let own = std::process::id().to_string();
    pid != own && !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit())
}

/// Remove the temporary files beside `target` that another process left: an update stopped before
/// its end (a kill, a power loss). The caller holds the update lock, so no other update is using
/// them. A `.saved` file is the `.prev` an install had set aside: when `.prev` is not the binary
/// `installed.json` names as the previous one and the saved file is, it is put back as `.prev`; a
/// saved file that cannot be judged is left. A second name of the record that another process kept
/// in `update_dir` (`.installed.json.saved.<pid>`) is removed.
pub fn sweep(target: &Path, update_dir: &Path) {
    let prefix = format!(".{}.saved.", crate::record::RECORD_NAME);
    for entry in fs::read_dir(update_dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let pid = name.to_str().and_then(|name| name.strip_prefix(&prefix));
        if pid.is_some_and(stale) && entry.file_type().is_ok_and(|kind| kind.is_file()) {
            let _ = fs::remove_file(entry.path());
        }
    }
    let (Ok(dir), Some(name)) = (parent(target), target.file_name()) else {
        return;
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let prefix = format!(".{}.", name.to_string_lossy());
    let wanted = InstalledRecord::read(update_dir).ok().flatten();
    let wanted = wanted.and_then(|record| record.prev_sha256);
    let matches = |path: &Path| {
        let digest = sha256_file(path).ok().map(|digest| hex(&digest));
        wanted.is_some() && digest == wanted
    };
    let prev = prev_path(target);
    let mut saved = Vec::new();
    for entry in entries.flatten() {
        let file = entry.file_name();
        let Some(rest) = file.to_str().and_then(|file| file.strip_prefix(&prefix)) else {
            continue;
        };
        let Some((what, pid)) = rest.rsplit_once('.') else {
            continue;
        };
        let regular = entry.file_type().is_ok_and(|kind| kind.is_file());
        if !stale(pid) || !regular || !TEMPORARY.contains(&what) {
            continue;
        }
        if what == "saved" {
            saved.push(entry.path());
        } else {
            let _ = fs::remove_file(entry.path());
        }
    }
    for file in saved {
        if prev.is_file() && matches(&prev) {
            let _ = fs::remove_file(&file);
        } else if matches(&file) {
            let _ = fs::rename(&file, &prev);
        }
    }
    let _ = sync_dir(dir);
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
    install_keeping(request, keep).map(|installed| installed.after.clone())
}

/// [`install`], keeping the earlier `.prev` and record until the run ends ([`Installed`]).
pub fn install_keeping(
    request: &InstallRequest<'_>,
    keep: KeepOld,
) -> Result<Installed, UpdateError> {
    let new = write_beside(request)?;
    install_written(request, keep, &new)
}

/// The staged binary written beside the target ([`write_beside`]); the file is removed when this
/// is dropped, unless [`install_written`] put it in place.
#[derive(Debug)]
pub struct NewFile {
    path: PathBuf,
    sha256: [u8; 32],
}

impl Drop for NewFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Step 1 of an install, made before anything stops: the files an earlier update left are removed
/// ([`sweep`]), then the staged binary is written beside the target and synced.
pub fn write_beside(request: &InstallRequest<'_>) -> Result<NewFile, UpdateError> {
    let target = request.target;
    sweep(target, request.update_dir);
    let path = sibling(target, "new");
    write_new(request.staged, &path, parent(target)?)?;
    let sha256 = sha256_file(&path).inspect_err(|_| {
        let _ = fs::remove_file(&path);
    })?;
    Ok(NewFile { path, sha256 })
}

/// The rest of [`install_keeping`], with the binary `new` written beside the target: refused when
/// that file changed since it was written.
pub fn install_written(
    request: &InstallRequest<'_>,
    keep: KeepOld,
    new: &NewFile,
) -> Result<Installed, UpdateError> {
    if sha256_file(&new.path)? != new.sha256 {
        let why = "changed since it was written";
        return Err(UpdateError::unsafe_path(&new.path, why));
    }
    swap(request, keep, &new.path)
}

/// An install whose undo keeps what came before it: the `.prev` it replaced, set aside as
/// `.saved`, and the record it replaced, under a second name where a link can be made (both
/// removed when this is dropped).
#[derive(Debug)]
pub struct Installed {
    target: PathBuf,
    saved: Option<PathBuf>,
    before: Option<InstalledRecord>,
    /// The second name of the record `before` ([`saved_record`]).
    record: Option<PathBuf>,
    /// The record the install wrote.
    pub after: InstalledRecord,
    /// The binary installed is the one that was in place: there is nothing to rename back.
    again: bool,
}

impl Installed {
    /// Undo the install: the binary it replaced is at the target again, the earlier `.prev` is
    /// `.prev` again and `installed.json` is what it was.
    pub fn put_back(&self, update_dir: &Path) -> Result<(), UpdateError> {
        let refuse = |why: &str| UpdateError::Rollback(why.to_owned());
        let (target, prev) = (&self.target, prev_path(&self.target));
        if hex(&sha256_file(target)?) != self.after.sha256 {
            return Err(refuse("the binary in place is not the one installed"));
        }
        if self.again {
            return self.put_back_record(update_dir);
        }
        if Some(hex(&sha256_file(&prev)?)) != self.after.prev_sha256 {
            return Err(refuse(
                "heartwood.prev is not the binary the install replaced",
            ));
        }
        if self.before.is_some() {
            self.put_back_record(update_dir)?;
            if let Err(error) = fs::rename(&prev, target).at(target) {
                let _ = self.after.write(update_dir);
                return Err(error);
            }
        } else {
            fs::rename(&prev, target).at(target)?;
            let _ = fs::remove_file(crate::record::record_path(update_dir));
        }
        if let Some(saved) = &self.saved {
            fs::rename(saved, &prev).at(&prev)?;
        }
        sync_parent(target)
    }
}

impl Installed {
    /// The record as it was before the install: its second name renamed back, which needs no room
    /// on the disk, or written where no second name could be made; none removed.
    fn put_back_record(&self, update_dir: &Path) -> Result<(), UpdateError> {
        let path = crate::record::record_path(update_dir);
        match (&self.before, &self.record) {
            (Some(_), Some(saved)) => (fs::rename(saved, &path))
                .and_then(|()| sync_dir(update_dir))
                .at(&path),
            (Some(before), None) => before.write(update_dir),
            (None, _) => fs::remove_file(&path).at(&path),
        }
    }
}

impl Drop for Installed {
    fn drop(&mut self) {
        for file in [&self.saved, &self.record].into_iter().flatten() {
            let _ = fs::remove_file(file);
        }
    }
}

/// A second name of the record in `update_dir`, if there is one and a link can be made.
fn keep_record(update_dir: &Path) -> Option<PathBuf> {
    let saved = saved_record(update_dir);
    let _ = fs::remove_file(&saved);
    let record = crate::record::record_path(update_dir);
    fs::hard_link(record, &saved).ok().map(|()| saved)
}

fn swap(
    request: &InstallRequest<'_>,
    keep: KeepOld,
    temp: &Path,
) -> Result<Installed, UpdateError> {
    let target = request.target;
    let owner = |path: &Path| fs::metadata(path).map(|meta| meta.uid()).at(path);
    if owner(temp)? != owner(target)? {
        return Err(UpdateError::unsafe_path(target, "owned by another user"));
    }
    let old_sha = sha256_file(target)?;
    let sha256 = hex(&sha256_file(temp)?);
    let before = InstalledRecord::read(request.update_dir)?;
    let link_record = || {
        before
            .as_ref()
            .and_then(|_| keep_record(request.update_dir))
    };
    if sha256 == hex(&old_sha) {
        let record = link_record();
        return again(request, temp, before, sha256, record);
    }
    let record = InstalledRecord {
        tag: Some(request.tag.to_string()),
        sha256,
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
    let record_kept = link_record();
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
    if had_prev && result.is_err() {
        let back = fs::rename(&saved, &prev).at(&prev);
        if back.is_err() {
            record_kept
                .iter()
                .for_each(|file| drop(fs::remove_file(file)));
        }
        back?;
    }
    let installed = Installed {
        target: target.to_path_buf(),
        saved: had_prev.then_some(saved),
        before,
        record: record_kept,
        after: record,
        again: false,
    };
    // A failed sync after a successful rename must not rewind the backup.
    sync_parent(target)?;
    result.map(|()| installed)
}

/// The install of the binary that is in place already (`--reinstall`): `.prev` is left as it is,
/// and the record keeps its way back when it is about this binary. One about another file (put in
/// place by hand), or none, has no way back to keep, and none is recorded.
fn again(
    request: &InstallRequest<'_>,
    temp: &Path,
    before: Option<InstalledRecord>,
    sha256: String,
    record: Option<PathBuf>,
) -> Result<Installed, UpdateError> {
    let kept = before.as_ref().filter(|before| before.sha256 == sha256);
    let after = InstalledRecord {
        tag: Some(request.tag.to_string()),
        previous_tag: kept.and_then(|before| before.previous_tag.clone()),
        prev_sha256: kept.and_then(|before| before.prev_sha256.clone()),
        sha256,
        time: request.now,
    };
    let installed = Installed {
        target: request.target.to_path_buf(),
        saved: None,
        before,
        record,
        after,
        again: true,
    };
    replace_with_record(request.update_dir, &installed.after, temp, request.target)?;
    sync_parent(request.target)?;
    Ok(installed)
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

/// Put `.prev` back over `target`, if it is the binary `installed.json` recorded and `target` is
/// the binary it records as installed, and return the new record (no `.prev` is left, so a second rollback is refused).
pub fn rollback(
    target: &Path,
    update_dir: &Path,
    now: u64,
) -> Result<InstalledRecord, UpdateError> {
    rollback_keeping(target, update_dir, now).map(|kept| kept.after.clone())
}

/// Whether `record` and the files beside `target` are what a rollback broken off between its record
/// and its rename leaves (a power cut, a kill): the record names no previous binary, the binary in
/// place is not the one it names as installed, and `heartwood.prev` is exactly that one.
pub fn rollback_unfinished(target: &Path, record: &InstalledRecord) -> bool {
    let digest = |path: &Path| sha256_file(path).ok().map(|digest| hex(&digest));
    let prev = prev_path(target);
    record.prev_sha256.is_none()
        && prev.is_file()
        && digest(&prev).as_ref() == Some(&record.sha256)
        && digest(target).as_ref() != Some(&record.sha256)
}

/// [`rollback`], keeping the binary it replaces ([`Kept`]). A rollback that was broken off between
/// its record and its rename ([`rollback_unfinished`]) is finished: `heartwood.prev` is put in place
/// and the record is kept; its undo puts back the binary it replaced, with a record that names
/// both (the replaced binary's release is not known any more).
pub fn rollback_keeping(target: &Path, update_dir: &Path, now: u64) -> Result<Kept, UpdateError> {
    let refuse = |why: &str| UpdateError::Rollback(why.to_owned());
    sweep(target, update_dir);
    let record = InstalledRecord::read(update_dir)?
        .ok_or_else(|| refuse("there is no installed.json: update has installed nothing here"))?;
    let prev = prev_path(target);
    if rollback_unfinished(target, &record) {
        let before = InstalledRecord {
            tag: None,
            sha256: hex(&sha256_file(target)?),
            previous_tag: record.tag.clone(),
            prev_sha256: Some(record.sha256.clone()),
            time: record.time,
        };
        let kept = keep_replaced(target, before, record)?;
        fs::rename(&prev, target).at(target)?;
        sync_parent(target)?;
        return Ok(kept);
    }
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
    // The binary in place must be the one the record names, or the rollback would replace (and
    // then delete) a binary that update never installed.
    if hex(&sha256_file(target)?) != record.sha256 {
        return Err(refuse("the binary in place is not the one recorded"));
    }
    let kept = keep_replaced(target, record, back)?;
    replace_with_record(update_dir, &kept.after, &prev, target)?;
    sync_parent(target)?;
    Ok(kept)
}

/// Keep the binary at `target` beside it for the undo of a rollback from the record `before` to
/// the record `after`.
fn keep_replaced(
    target: &Path,
    before: InstalledRecord,
    after: InstalledRecord,
) -> Result<Kept, UpdateError> {
    let file = sibling(target, "undo");
    let _ = fs::remove_file(&file);
    keep_old(target, &file, KeepOld::LinkOrCopy).at(&file)?;
    Ok(Kept {
        target: target.to_path_buf(),
        sha256: hex(&sha256_file(&file)?),
        file,
        before,
        after,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_binary_in_a_package_directory_is_refused_after_resolving_links() {
        let root = std::env::temp_dir().join(format!("managed-bin-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let bin = root.join("bin");
        fs::create_dir(&bin).unwrap();
        let target = bin.join("heartwood");
        fs::write(&target, b"fixture").unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(
            resolve_target(&link).unwrap(),
            target.canonicalize().unwrap()
        );
        let managed = bin.canonicalize().unwrap();
        for file in [&target, &link] {
            assert!(
                matches!(resolve_in(file, &[&managed]), Err(UpdateError::Unsafe { reason, .. }) if reason.contains("package manager"))
            );
        }
        fs::remove_dir_all(root).unwrap();
    }
}
