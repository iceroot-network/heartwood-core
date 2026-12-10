//! One update at a time: an exclusive advisory lock on `<data-root>/update/lock`, held for the whole
//! run. The holder writes its process id into the file, so that a second update can name it.

use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use crate::UpdateError;

/// The held lock; it is released when dropped (or when the process ends).
#[derive(Debug)]
pub struct UpdateLock {
    _file: File,
}

/// Take the update lock in `update_dir` (created with mode 0700 if missing), or refuse with
/// [`UpdateError::Busy`] and the holder's process id when another update holds it.
pub fn acquire(update_dir: &Path) -> Result<UpdateLock, UpdateError> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(update_dir)
        .map_err(|error| UpdateError::io(update_dir, &error))?;
    let path = update_dir.join("lock");
    let io = |error: std::io::Error| UpdateError::io(&path, &error);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .map_err(io)?;
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            let mut text = String::new();
            let _ = fs::File::open(&path).and_then(|held| held.take(32).read_to_string(&mut text));
            return Err(UpdateError::Busy(text.trim().parse().ok()));
        }
        Err(TryLockError::Error(error)) => return Err(io(error)),
    }
    file.set_len(0)
        .and_then(|()| file.seek(SeekFrom::Start(0)))
        .and_then(|_| writeln!(file, "{}", std::process::id()))
        .and_then(|()| file.sync_all())
        .map_err(io)?;
    Ok(UpdateLock { _file: file })
}
