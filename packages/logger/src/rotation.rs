//! The log files and their rotation.
//!
//! The log directory is created with mode 0700 and the files with mode 0600, and none is opened
//! through a symbolic link (a link at a name is refused, not followed).
//!
//! As the reference's rotating file stream is configured: the live file is `<stem>-current.log`,
//! opened for appending. At each midnight after the file was opened (UTC here; the reference uses
//! the machine's time zone, UTC on a server), the next write first rotates it: the file is
//! compressed with gzip into `<stem>-<YYYY-MM-DD>.log.gz`, named after the date of the rotation,
//! or `<stem>-<YYYY-MM-DD>.<n>.log.gz` with the first free `n` from 2, and a new live file is
//! started. A start never rotates.
//!
//! The live file is also bounded by size: when it reaches `max_live_bytes` (default
//! [`DEFAULT_MAX_LIVE_BYTES`], 25 MiB; 0 is no limit) the next write rotates it the same way. A
//! rotation that fails (no space for the gzip, no free name) is retried at the next write after
//! [`RETRY_MS`] of the clock, at most [`MAX_RETRIES`] times, each failure written to the live file
//! as a warning line; then the logger waits for the next midnight. While rotation keeps failing,
//! a live file that has grown to twice the limit is emptied (the oldest lines are discarded, with a
//! line saying so) rather than kept growing, so the node's logs stay under
//! `max_bytes + 2 * max_live_bytes` even on a full disk.
//!
//! The rotated files are listed, one path per line, in the history file
//! `<stem>-current.log.txt`. After each rotation, the listed files and any unlisted archives of this stem are
//! ordered by their status change time, and the oldest are removed until at most `max_files`
//! remain and they take at most `max_bytes` together (a limit of 0 is no limit).

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::Compression;
use flate2::write::GzEncoder;
use heartwood_kernel::clock::Clock;
use heartwood_kernel::log::Level;
use heartwood_kernel::timestamp::UtcDateTime;

use crate::errors::LoggerError;
use crate::format;

/// The default size at which the live file is rotated: 25 MiB.
pub const DEFAULT_MAX_LIVE_BYTES: u64 = 25 * 1024 * 1024;
/// How long a failed rotation waits before the next write tries it again, in clock milliseconds.
pub const RETRY_MS: i64 = 30_000;
/// How many times a failed rotation is retried before it waits for the next midnight.
pub const MAX_RETRIES: u32 = 5;
/// The most rotated files of one date.
const MAX_INDEX: u32 = 999;
const DAY_MS: i64 = 86_400_000;

/// The name of the live file.
pub fn current_name(stem: &str) -> String {
    format!("{stem}-current.log")
}

/// The name of the history file, which lists the rotated files.
pub fn history_name(stem: &str) -> String {
    format!("{}.txt", current_name(stem))
}

/// The name of the `index`-th rotated file of `date` (`YYYY-MM-DD`); the first has no index.
pub fn rotated_name(stem: &str, date: &str, index: u32) -> String {
    if index > 1 {
        format!("{stem}-{date}.{index}.log.gz")
    } else {
        format!("{stem}-{date}.log.gz")
    }
}

/// Whether `name` is a rotated file of `stem`: `<stem>-<date>.log.gz` or
/// `<stem>-<date>.<n>.log.gz`, the date made of digits and dashes.
fn is_rotated_name(stem: &str, name: &str) -> bool {
    let Some(middle) = name
        .strip_prefix(stem)
        .and_then(|rest| rest.strip_prefix('-'))
        .and_then(|rest| rest.strip_suffix(".log.gz"))
    else {
        return false;
    };
    let (date, index) = middle.split_once('.').unwrap_or((middle, ""));
    date.chars().all(|c| c.is_ascii_digit() || c == '-')
        && index.chars().all(|c| c.is_ascii_digit())
}

/// Add `rotated` and any other archives of `stem` in `dir`, then remove the oldest files until at
/// most `max_files` remain and they take at most `max_bytes` together. Returns the removed files.
/// See [`prune_noting`].
pub fn prune(
    dir: &Path,
    stem: &str,
    rotated: &Path,
    max_files: usize,
    max_bytes: u64,
) -> Result<Vec<PathBuf>, LoggerError> {
    prune_noting(dir, stem, rotated, max_files, max_bytes).map(|(removed, _)| removed)
}

/// [`prune`], with the warnings it raised. Only plain files (not links) in `dir` with the name
/// of a rotated file of `stem` are candidates, including files missing from the history. An entry
/// that cannot be examined is skipped and one that cannot be removed stays listed. Both raise a
/// warning while pruning continues. An unreadable history is treated as empty and replaced atomically.
pub fn prune_noting(
    dir: &Path,
    stem: &str,
    rotated: &Path,
    max_files: usize,
    max_bytes: u64,
) -> Result<(Vec<PathBuf>, Vec<String>), LoggerError> {
    let history = dir.join(history_name(stem));
    let mut listed = String::new();
    let read = open_existing(&history, OpenOptions::new().read(true))
        .and_then(|mut file| file.read_to_string(&mut listed));
    let listed = if read.is_ok() { listed.as_str() } else { "" };
    let mut discovered: Vec<_> = fs::read_dir(dir)
        .map_err(|source| io_error(dir, source))?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.file_name() != rotated.file_name())
        .collect();
    discovered.sort_unstable();
    let mut warnings = Vec::new();
    let mut files: Vec<(i64, u64, PathBuf)> = Vec::new();
    for line in listed
        .split('\n')
        .map(PathBuf::from)
        .chain(discovered)
        .chain([rotated.to_path_buf()])
    {
        let Some(file_name) = line
            .file_name()
            .filter(|name| name.to_str().is_some_and(|n| is_rotated_name(stem, n)))
        else {
            continue;
        };
        let name = dir.join(file_name);
        // A path listed twice is one file: removing it twice would fail.
        match fs::symlink_metadata(&name) {
            Ok(_) if files.iter().any(|(_, _, seen)| *seen == name) => {}
            Ok(meta) if meta.is_file() => files.push((changed_ms(&meta), meta.len(), name)),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(source) => warnings.push(format!(
                "log history entry skipped: {}",
                io_error(&name, source)
            )),
        }
    }
    // A stable sort, so files changed in the same millisecond keep their history order.
    files.sort_by_key(|(changed, _, _)| *changed);
    let mut removed = Vec::new();
    let mut stuck: Vec<(i64, u64, PathBuf)> = Vec::new();
    let mut total: u64 = files.iter().map(|(_, size, _)| *size).sum();
    while !files.is_empty() {
        let count = files.len() + stuck.len();
        if !((max_files > 0 && count > max_files) || (max_bytes > 0 && total > max_bytes)) {
            break;
        }
        let entry = files.remove(0);
        match fs::remove_file(&entry.2) {
            Ok(()) => {
                total = total.saturating_sub(entry.1);
                removed.push(entry.2);
            }
            Err(source) => {
                warnings.push(format!(
                    "log file kept, it could not be removed: {}",
                    io_error(&entry.2, source)
                ));
                stuck.push(entry);
            }
        }
    }
    stuck.extend(files);
    stuck.sort_by_key(|(changed, _, _)| *changed);
    let mut text: String = stuck
        .iter()
        .map(|(_, _, name)| name.to_string_lossy())
        .collect::<Vec<_>>()
        .join("\n");
    text.push('\n');
    write_private(&history, text.as_bytes()).map_err(|source| io_error(&history, source))?;
    Ok((removed, warnings))
}

/// The live log file, rotated daily.
pub struct RotatingFile {
    dir: PathBuf,
    stem: String,
    max_files: usize,
    max_bytes: u64,
    clock: Arc<dyn Clock>,
    file: File,
    next_rotation_ms: i64,
    max_live_bytes: u64,
    live_len: u64,
    failures: u32,
    retry_at_ms: i64,
}

impl RotatingFile {
    /// Open (or create) the live file of `stem` in `dir`, creating `dir` if needed.
    pub fn open(
        dir: &Path,
        stem: &str,
        max_files: usize,
        max_bytes: u64,
        clock: Arc<dyn Clock>,
    ) -> Result<RotatingFile, LoggerError> {
        create_private_dir(dir).map_err(|source| io_error(dir, source))?;
        let file = append(&dir.join(current_name(stem)))?;
        let next_rotation_ms = next_midnight(clock.now_ms());
        let live_len = file.metadata().map_or(0, |meta| meta.len());
        Ok(RotatingFile {
            dir: dir.to_path_buf(),
            stem: stem.to_owned(),
            max_files,
            max_bytes,
            clock,
            file,
            next_rotation_ms,
            max_live_bytes: DEFAULT_MAX_LIVE_BYTES,
            live_len,
            failures: 0,
            retry_at_ms: 0,
        })
    }

    /// The size at which the live file is rotated (0 is no limit); the default is
    /// [`DEFAULT_MAX_LIVE_BYTES`].
    #[must_use]
    pub fn max_live_bytes(mut self, bytes: u64) -> RotatingFile {
        self.max_live_bytes = bytes;
        self
    }

    /// The path of the live file.
    pub fn path(&self) -> PathBuf {
        self.dir.join(current_name(&self.stem))
    }

    /// Rotate now: compress the live file into the next rotated name of today's date, start a new
    /// live file and prune the history. Returns the rotated file. A failure of the pruning, after
    /// the new live file is started, is returned as an error too.
    pub fn rotate(&mut self) -> Result<PathBuf, LoggerError> {
        let (rotated, pruned) = self.rotate_now()?;
        pruned.map(|_| rotated)
    }

    /// The rotation proper, and the result of the pruning that follows it.
    fn rotate_now(&mut self) -> Result<(PathBuf, Result<Vec<String>, LoggerError>), LoggerError> {
        let now = self.clock.now_ms();
        let current = self.path();
        self.file
            .flush()
            .map_err(|source| io_error(&current, source))?;
        let date = UtcDateTime::from_unix_ms(now)
            .map(|time| format!("{:04}-{:02}-{:02}", time.year, time.month, time.day))
            .unwrap_or_default();
        let rotated = (1..=MAX_INDEX)
            .map(|index| self.dir.join(rotated_name(&self.stem, &date, index)))
            .find(|path| is_free(path))
            .ok_or_else(|| {
                io_error(
                    &self.dir,
                    io::Error::other("no free name for a rotated file"),
                )
            })?;
        gzip(&current, &rotated)?;
        // A live file that cannot be removed would be archived again: drop this archive.
        fs::remove_file(&current)
            .map_err(|source| io_error(&current, source))
            .inspect_err(|_| drop(fs::remove_file(&rotated)))?;
        self.file = append(&current)?;
        self.live_len = 0;
        self.next_rotation_ms = next_midnight(now);
        let pruned = prune_noting(
            &self.dir,
            &self.stem,
            &rotated,
            self.max_files,
            self.max_bytes,
        )
        .map(|(_, warnings)| warnings);
        Ok((rotated, pruned))
    }

    /// Write a line of the logger's own to the live file, if it can.
    fn note(&mut self, now: i64, text: &str) {
        if let Some(line) = format::line(Level::Warning, now, text, false)
            && self.file.write_all(line.as_bytes()).is_ok()
        {
            self.live_len = self.live_len.saturating_add(line.len() as u64);
        }
    }

    /// One attempt to rotate, after midnight or at the size limit: a failure is noted in the live
    /// file and retried after `RETRY_MS`, at most `MAX_RETRIES` times, then at the next midnight.
    fn attempt(&mut self, now: i64) {
        match self.rotate_now() {
            Ok((_, pruned)) => {
                self.failures = 0;
                self.retry_at_ms = 0;
                match pruned {
                    Ok(warnings) => warnings.iter().for_each(|text| self.note(now, text)),
                    Err(error) => self.note(now, &format!("Log pruning failed: {error}")),
                }
            }
            Err(error) => {
                self.failures += 1;
                let wait = if self.failures > MAX_RETRIES {
                    self.failures = 0;
                    self.next_rotation_ms = next_midnight(now);
                    self.retry_at_ms = self.next_rotation_ms;
                    "giving up until midnight".to_owned()
                } else {
                    self.retry_at_ms = now.saturating_add(RETRY_MS);
                    format!("trying again in {} s", RETRY_MS / 1_000)
                };
                self.note(now, &format!("Log rotation failed: {error}; {wait}"));
            }
        }
    }

    /// Empty a live file that has outgrown twice its limit while rotation keeps failing.
    fn discard(&mut self, now: i64) {
        let dropped = self.live_len;
        if self.file.set_len(0).is_ok() {
            self.live_len = 0;
            self.note(
                now,
                &format!(
                    "The log file passed its size limit and could not be rotated: its oldest {dropped} bytes were discarded"
                ),
            );
        }
    }
}

impl fmt::Debug for RotatingFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotatingFile")
            .field("path", &self.path())
            .field("next_rotation_ms", &self.next_rotation_ms)
            .finish_non_exhaustive()
    }
}

impl Write for RotatingFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let now = self.clock.now_ms();
        if is_free(&self.path()) {
            // The live file was removed under us: start it again, as the reference does.
            self.file = append(&self.path()).map_err(io::Error::other)?;
            self.live_len = 0;
        }
        let full = self.max_live_bytes > 0 && self.live_len >= self.max_live_bytes;
        if (now >= self.next_rotation_ms || full) && now >= self.retry_at_ms {
            self.attempt(now);
        }
        if self.max_live_bytes > 0 && self.live_len >= self.max_live_bytes.saturating_mul(2) {
            self.discard(now);
        }
        let written = self.file.write(buf)?;
        self.live_len = self.live_len.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// The first UTC midnight after `now_ms`.
fn next_midnight(now_ms: i64) -> i64 {
    now_ms
        .div_euclid(DAY_MS)
        .saturating_add(1)
        .saturating_mul(DAY_MS)
}

/// Create `dir` and its missing parents readable by this account alone.
fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder.recursive(true).create(dir)
}

/// Create the file at `path`, which must not exist (not even as a link), with mode 0600.
fn new_private(path: &Path, append: bool) -> io::Result<File> {
    let mut create = OpenOptions::new();
    create.write(true).append(append).create_new(true);
    #[cfg(unix)]
    create.mode(0o600);
    create.open(path)
}

/// Open the regular file at `path` with `options`; a link, or a path that was swapped for another
/// file while it was opened, is an error.
fn open_existing(path: &Path, options: &mut OpenOptions) -> io::Result<File> {
    let before = fs::symlink_metadata(path)?;
    if before.file_type().is_symlink() {
        return Err(io::Error::other("a symbolic link"));
    }
    if !before.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let file = options.open(path)?;
    if same_file(&before, &file.metadata()?) {
        Ok(file)
    } else {
        Err(io::Error::other("the file changed while it was opened"))
    }
}

fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        true
    }
}

/// Whether nothing, not even a link, is at `path`; a path that cannot be examined is not free.
fn is_free(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound)
}

fn append(path: &Path) -> Result<File, LoggerError> {
    let file = match new_private(path, true) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            open_existing(path, OpenOptions::new().append(true))
        }
        other => other,
    };
    file.map_err(|source| io_error(path, source))
}

/// Replace the file at `path` with `bytes`, as a private file that is not reached through a link.
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let (temp, mut file) = loop {
        let count = NEXT.fetch_add(1, Ordering::Relaxed);
        let temp = path.with_extension(format!("txt.{pid}.{count}.tmp"));
        match new_private(&temp, false) {
            Ok(file) => break (temp, file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    };
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&temp, path))
        .inspect_err(|_| drop(fs::remove_file(temp)))
}

fn gzip(from: &Path, to: &Path) -> Result<(), LoggerError> {
    let mut input = open_existing(from, OpenOptions::new().read(true))
        .map_err(|source| io_error(from, source))?;
    // A new file: a link at `to` is an error, not a way to write elsewhere.
    let output = new_private(to, false).map_err(|source| io_error(to, source))?;
    let mut encoder = GzEncoder::new(output, Compression::default());
    io::copy(&mut input, &mut encoder)
        .and_then(|_| encoder.finish())
        .and_then(|mut file| file.flush())
        // No partial `.log.gz` is left behind to be taken for a rotated file.
        .inspect_err(|_| drop(fs::remove_file(to)))
        .map_err(|source| io_error(to, source))
}

/// The status change time of a file in milliseconds, as the reference orders rotated files.
fn changed_ms(meta: &fs::Metadata) -> i64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.ctime()
            .saturating_mul(1_000)
            .saturating_add(meta.ctime_nsec().div_euclid(1_000_000))
    }
    #[cfg(not(unix))]
    {
        // No status change time: every file ties, and the history order decides.
        let _ = meta;
        0
    }
}

fn io_error(path: &Path, source: io::Error) -> LoggerError {
    LoggerError::Io {
        path: path.to_path_buf(),
        source,
    }
}
