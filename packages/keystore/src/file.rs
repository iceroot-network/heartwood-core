//! Reading and writing key files, and the other private files a key command reads (a passphrase
//! file, a plain seed file).
//!
//! A private file is read through the descriptor that was checked: the path's own metadata (a link
//! is not followed), the descriptor's after the open and the path's again must name the same
//! regular file owned by the user the command runs as (or by root), and neither group nor others
//! may have any permission over it (mode `0600`, or stricter). A file replaced between the checks fails them. A pipe put in a file's place is not
//! waited on. A passphrase file may also be a systemd credential of a system unit
//! ([`read_passphrase_file`]); a key file never.
//!
//! A key file is written beside its target and renamed over it (or hard-linked into place, which
//! fails when the target exists), after the data and the directory have been synced: the target
//! is the old file or the new one, never a part of either.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use heartwood_primitives::keyid::KeyId;
use zeroize::Zeroizing;

use crate::error::KeystoreError;
use crate::format::{FILE_LEN, KeyKind};
use crate::keystore::{Keystore, Unlocked};
use crate::passphrase::Passphrase;

/// `O_NONBLOCK` as the platform spells it, so that opening a pipe put in a key file's place after
/// the path's check returns at once and the descriptor's own check refuses it, where a plain open
/// would wait for a writer for good. The standard library has no name for it and the crates may
/// not depend on `libc`; Heartwood runs on Linux only.
const NONBLOCK: i32 = if cfg!(any(target_arch = "mips", target_arch = "mips64")) {
    0x0080
} else if cfg!(any(target_arch = "sparc", target_arch = "sparc64")) {
    0x4000
} else {
    // x86, arm, powerpc, riscv, s390x, loongarch: the architectures Heartwood is built for.
    0o4000
};

/// `O_NOFOLLOW` as the platform spells it (see [`NONBLOCK`]): an open of a link fails.
const NOFOLLOW: i32 = if cfg!(any(
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "powerpc",
    target_arch = "powerpc64"
)) {
    0o100000
} else if cfg!(any(
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "sparc",
    target_arch = "sparc64"
)) {
    0x20000
} else {
    // x86, riscv, s390x, loongarch.
    0o400000
};

const PRIVATE_READ_FLAGS: i32 = NONBLOCK | NOFOLLOW;

/// The error reported by Linux when an open with `O_NOFOLLOW` encounters a link.
const ELOOP: i32 = if cfg!(any(target_arch = "mips", target_arch = "mips64")) {
    90
} else if cfg!(any(target_arch = "sparc", target_arch = "sparc64")) {
    62
} else {
    40
};

/// The effective user id of this process: the `Uid:` line of `/proc/self/status` (the standard
/// library has no call for it and the crates may not depend on `libc`; Heartwood runs on Linux
/// only).
fn effective_uid() -> std::io::Result<u32> {
    let status = fs::read_to_string("/proc/self/status")?;
    let uid = status.lines().find_map(|line| line.strip_prefix("Uid:"));
    let uid = uid.and_then(|ids| ids.split_whitespace().nth(1));
    uid.and_then(|id| id.parse().ok())
        .ok_or_else(|| std::io::Error::other("no user id in /proc/self/status"))
}

/// Whether `meta` is of a file this user (`trusted`) or root put there: the bytes of a private
/// file are trusted only if somebody who could write them as the operator wrote them.
fn owned_by(meta: &fs::Metadata, trusted: u32) -> bool {
    meta.uid() == trusted || meta.uid() == 0
}

/// A name for a failed operation on `path`.
fn io(path: &Path) -> impl Fn(std::io::Error) -> KeystoreError + '_ {
    |error| KeystoreError::Io {
        path: path.to_path_buf(),
        message: error.to_string(),
    }
}

/// The bytes of the private regular file at `path` (at most `max`), read through the checked
/// descriptor. The bytes are overwritten when the buffer is dropped, as a passphrase file's and a
/// seed file's must be.
pub fn read_private(path: &Path, max: u64) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    let trusted = effective_uid().map_err(io(path))?;
    read_private_with(path, max, trusted, None, &mut || {}, &mut || {})
}

/// A passphrase file, read as [`read_private`] reads a private file, or a credential systemd hands
/// the service of a system unit with `User=`: root's (uid 0, gid 0), mode 0400 with an access
/// control list entry for the service's user, which shows as group read. Such a file is accepted
/// only in the directory `$CREDENTIALS_DIRECTORY` names (an absolute path; the two compared after
/// both are canonicalised), with no group write or execute bit and no bit for others. A key file
/// is never read this way.
pub fn read_passphrase_file(path: &Path, max: u64) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    let trusted = effective_uid().map_err(io(path))?;
    let dir = std::env::var_os("CREDENTIALS_DIRECTORY");
    let credential = in_credentials(path, dir.as_deref().map(Path::new)).then_some((0, 0));
    read_private_with(path, max, trusted, credential, &mut || {}, &mut || {})
}

/// Whether the directory of `path` is `dir`, an absolute path, both canonicalised.
pub(crate) fn in_credentials(path: &Path, dir: Option<&Path>) -> bool {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let canonical = |path: &Path| fs::canonicalize(path).ok();
    let dir = dir.filter(|dir| dir.is_absolute()).and_then(canonical);
    dir.is_some() && dir == canonical(parent.unwrap_or(Path::new(".")))
}

/// [`read_private`] for files that `trusted` (a user id) or root owns, or, with `credential`, a
/// credential held by the user and group ids of `credential` ([`read_passphrase_file`]); calling
/// `after_stat` once the path has been checked and before it is opened, and `after_open` once it
/// is open: the tests replace the file there.
pub(crate) fn read_private_with(
    path: &Path,
    max: u64,
    trusted: u32,
    credential: Option<(u32, u32)>,
    after_stat: &mut dyn FnMut(),
    after_open: &mut dyn FnMut(),
) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    let private = |meta: &fs::Metadata| {
        (meta.mode() & 0o077 == 0 && owned_by(meta, trusted))
            || (credential.is_some_and(|ids| (meta.uid(), meta.gid()) == ids)
                && meta.mode() & 0o037 == 0)
    };
    let unsafe_file = || KeystoreError::Unsafe(path.to_path_buf());
    let before = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(KeystoreError::Missing(path.to_path_buf()));
        }
        found => found.map_err(io(path))?,
    };
    // A file others can reach is refused before it is opened, whoever may open it.
    if !before.file_type().is_file() || !private(&before) {
        return Err(unsafe_file());
    }
    after_stat();
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(PRIVATE_READ_FLAGS)
        .open(path)
    {
        Err(error) if error.raw_os_error() == Some(ELOOP) => return Err(unsafe_file()),
        result => result.map_err(io(path))?,
    };
    after_open();
    let opened = file.metadata().map_err(io(path))?;
    let after = fs::symlink_metadata(path).map_err(io(path))?;
    let same = |a: &fs::Metadata, b: &fs::Metadata| a.dev() == b.dev() && a.ino() == b.ino();
    if !opened.file_type().is_file() || !same(&before, &opened) || !same(&after, &opened) {
        return Err(unsafe_file());
    }
    if !private(&opened) {
        return Err(unsafe_file());
    }
    let bytes = read_wiped(file, opened.len(), max).map_err(io(path))?;
    match u64::try_from(bytes.len()) {
        Ok(length) if length <= max => Ok(bytes),
        _ => Err(KeystoreError::Format("it is longer than the command reads")),
    }
}

/// Everything `file` holds up to `max` and one byte more, in a buffer that is overwritten when it
/// is dropped. The buffer is made as large as the file is said to be (`size`, one byte more to see
/// its end) and is never grown by moving it: a vector that grows leaves its earlier, smaller
/// copies in freed memory, with a passphrase or a seed in them. If the file turns out larger than
/// said, the contents go to a larger buffer and the smaller one is wiped.
fn read_wiped(mut file: File, size: u64, max: u64) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let limit = usize::try_from(max).unwrap_or(usize::MAX).saturating_add(1);
    let mut room = usize::try_from(size)
        .unwrap_or(limit)
        .saturating_add(1)
        .min(limit);
    let mut bytes = Zeroizing::new(vec![0u8; room]);
    let mut filled = 0usize;
    loop {
        if filled == room {
            if room >= limit {
                break;
            }
            room = room.saturating_mul(2).min(limit);
            let mut larger = Zeroizing::new(vec![0u8; room]);
            if let (Some(to), Some(from)) = (larger.get_mut(..filled), bytes.get(..filled)) {
                to.copy_from_slice(from);
            }
            bytes = larger;
        }
        let Some(slot) = bytes.get_mut(filled..) else {
            break;
        };
        match file.read(slot) {
            Ok(0) => break,
            Ok(read) => filled = filled.saturating_add(read),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    bytes.truncate(filled);
    Ok(bytes)
}

/// Whether `name` is a plain file name for a key file named from a configuration file: letters,
/// digits, `.`, `_` and `-`, at most 128 bytes, not beginning with a dot (so neither `..` nor a
/// hidden file, and never a separator). One rule for the commands that write such a name and the
/// forger that reads it.
pub fn plain_name(name: &str) -> bool {
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || b"._-".contains(&byte);
    !name.is_empty() && name.len() <= 128 && !name.starts_with('.') && name.bytes().all(allowed)
}

/// Read the key file at `path` through the checked descriptor and decode it. A file that is not
/// exactly one key file (a truncated file, one with bytes after it) is refused; nothing is
/// decrypted.
pub fn read(path: &Path) -> Result<Keystore, KeystoreError> {
    // One byte more than a key file, so that a longer file is seen to be longer.
    let limit = u64::try_from(FILE_LEN)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let bytes = read_private(path, limit).map_err(|error| match error {
        KeystoreError::Format(_) => KeystoreError::Format("it is longer than a key file"),
        other => other,
    })?;
    Keystore::decode(&bytes)
}

/// Open the private ML-DSA-65 key file at `path`, after checking that its header names `named`.
/// The caller supplies the path selected by its node-key configuration.
pub fn open_named(path: &Path, named: KeyId, passphrase: &Passphrase) -> Result<Unlocked, String> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let store = read(path).map_err(|why| why.to_string())?;
    let info = store.info();
    if info.kind != KeyKind::MlDsa65 || info.key_id != named {
        return Err(format!(
            "the key file {name} holds another key than the node key file names"
        ));
    }
    store
        .open(passphrase)
        .map_err(|why| format!("the key file {name}: {why}"))
}

/// Write `keystore` to the new file `path`, mode `0600`: refused with [`KeystoreError::Exists`]
/// when anything is there (the synced temporary file is hard-linked to `path`, which fails when it
/// exists, so two commands cannot both succeed and the second destroy the first's key), and with
/// [`KeystoreError::Unsafe`] when a link is there.
pub fn write_new(path: &Path, keystore: &Keystore) -> Result<(), KeystoreError> {
    install(path, &keystore.encode(), false, &mut |_| Ok(()))
}

/// Replace the key file at `path` with `keystore`: written beside it, synced and renamed over it.
/// A failure at any step leaves the file as it was and removes the temporary one.
pub fn replace(path: &Path, keystore: &Keystore) -> Result<(), KeystoreError> {
    replace_with(path, keystore, &mut |_| Ok(()))
}

/// [`replace`], calling `step` after each stage of the write (`created`, `written`, `synced`,
/// `installed`); an error from `step` stops the write there. The tests stop the write at each
/// stage and check the target.
pub(crate) fn replace_with(
    path: &Path,
    keystore: &Keystore,
    step: &mut dyn FnMut(&'static str) -> std::io::Result<()>,
) -> Result<(), KeystoreError> {
    install(path, &keystore.encode(), true, step)
}

/// The exclusive lock on a key file's name, held until it is dropped: a sibling file
/// `.<name>.lock` (mode 0600, left in place) carries an advisory lock, so that two commands that
/// read a key file and write it back cannot run at once and the second overwrite the first.
#[derive(Debug)]
pub struct Lock(#[allow(dead_code)] File);

/// Take the lock of the key file at `path`, or refuse with [`KeystoreError::Busy`] when another
/// command holds it. The lock file is opened as a key file is read: a link or a file others can
/// reach in its place is refused, and nothing is written through a link (the file is made with
/// `O_EXCL`, which a link at the name defeats, and an existing one is opened without following a
/// link).
pub fn lock(path: &Path) -> Result<Lock, KeystoreError> {
    let trusted = effective_uid().map_err(io(path))?;
    lock_with(path, trusted, &mut || {})
}

/// [`lock`] for a lock file that `trusted` (a user id) or root owns, calling `after_stat` once the lock file's path has been checked and before it is
/// opened: the tests replace the file there.
pub(crate) fn lock_with(
    path: &Path,
    trusted: u32,
    after_stat: &mut dyn FnMut(),
) -> Result<Lock, KeystoreError> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let lock_path = path.with_file_name(format!(".{name}.lock"));
    let unsafe_file = || KeystoreError::Unsafe(lock_path.clone());
    let before = fs::symlink_metadata(&lock_path);
    if before.as_ref().is_ok_and(|meta| {
        !meta.file_type().is_file() || meta.mode() & 0o077 != 0 || !owned_by(meta, trusted)
    }) {
        return Err(unsafe_file());
    }
    after_stat();
    let open = |make: bool| {
        let mut options = OpenOptions::new();
        options
            .write(true)
            .mode(0o600)
            .custom_flags(NONBLOCK | NOFOLLOW);
        options.create_new(make).open(&lock_path)
    };
    let mut result = open(true);
    for _ in 0..2 {
        // Made by another command first, or removed again by one: the other way round.
        result = match result.as_ref().err().map(std::io::Error::kind) {
            Some(std::io::ErrorKind::AlreadyExists) => open(false),
            Some(std::io::ErrorKind::NotFound) => open(true),
            _ => break,
        };
    }
    let held = match result {
        Ok(file) => file,
        Err(_) if fs::symlink_metadata(&lock_path).is_ok_and(|meta| meta.is_symlink()) => {
            return Err(unsafe_file());
        }
        Err(error) => return Err(io(&lock_path)(error)),
    };
    let opened = held.metadata().map_err(io(&lock_path))?;
    let after = fs::symlink_metadata(&lock_path).map_err(io(&lock_path))?;
    let same = |a: &fs::Metadata, b: &fs::Metadata| a.dev() == b.dev() && a.ino() == b.ino();
    let moved = before.as_ref().is_ok_and(|before| !same(before, &opened));
    if !opened.file_type().is_file()
        || moved
        || !same(&after, &opened)
        || opened.mode() & 0o077 != 0
        || !owned_by(&opened, trusted)
    {
        return Err(unsafe_file());
    }
    match held.try_lock() {
        Ok(()) => Ok(Lock(held)),
        Err(std::fs::TryLockError::WouldBlock) => Err(KeystoreError::Busy(path.to_path_buf())),
        Err(std::fs::TryLockError::Error(error)) => Err(io(&lock_path)(error)),
    }
}

/// A name for a temporary file beside `path`, of its own in each process and each call.
fn temporary(path: &Path) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let count = NEXT.fetch_add(1, Ordering::Relaxed);
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    path.with_file_name(format!(".{name}.{}.{count}.tmp", std::process::id()))
}

/// Write `bytes` beside `path` and put them in place: over the target with `replace`, otherwise
/// by a hard link that fails when the target exists. The directory is synced and a failure to do
/// so is reported, so a success means the file lasts.
fn install(
    path: &Path,
    bytes: &[u8],
    replace: bool,
    step: &mut dyn FnMut(&'static str) -> std::io::Result<()>,
) -> Result<(), KeystoreError> {
    install_named(path, bytes, replace, step, &mut || temporary(path))
}

/// How many taken temporary names are passed over before the write gives up.
const NAME_TRIES: usize = 16;

/// [`install`] with the temporary names taken from `names`. A name that is taken is somebody
/// else's file: it is neither removed nor reported as the key file, and the next name is tried.
fn install_named(
    path: &Path,
    bytes: &[u8],
    replace: bool,
    step: &mut dyn FnMut(&'static str) -> std::io::Result<()>,
    names: &mut dyn FnMut() -> PathBuf,
) -> Result<(), KeystoreError> {
    if fs::symlink_metadata(path).is_ok_and(|meta| meta.is_symlink()) {
        return Err(KeystoreError::Unsafe(path.to_path_buf()));
    }
    let create = |temp: &Path| {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(temp)
    };
    let mut created = None;
    for _ in 0..NAME_TRIES {
        let temp = names();
        match create(&temp) {
            Ok(file) => {
                created = Some((temp, file));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(io(path)(error)),
        }
    }
    let Some((temp, mut file)) = created else {
        return Err(KeystoreError::Io {
            path: path.to_path_buf(),
            message: "no unused temporary file name beside it".to_string(),
        });
    };
    let mut write = || -> std::io::Result<()> {
        step("created")?;
        file.set_permissions(Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        step("written")?;
        file.sync_all()?;
        step("synced")?;
        match replace {
            true => fs::rename(&temp, path),
            // The link is the install: once it is made the key file is in place, and failing to
            // remove the temporary name must not report the write as failed.
            false => fs::hard_link(&temp, path).map(|()| {
                let _ = fs::remove_file(&temp);
            }),
        }?;
        step("installed")
    };
    write().map_err(|error| {
        // The temporary file is this call's own: it was created above.
        let _ = fs::remove_file(&temp);
        match error.kind() {
            std::io::ErrorKind::AlreadyExists if !replace => {
                KeystoreError::Exists(path.to_path_buf())
            }
            _ => io(path)(error),
        }
    })?;
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    let synced = File::open(dir.unwrap_or(Path::new("."))).and_then(|dir| dir.sync_all());
    synced.map_err(|error| KeystoreError::Io {
        path: path.to_path_buf(),
        message: format!("was written but could not be made durable: {error}"),
    })
}

#[cfg(test)]
mod tests;
