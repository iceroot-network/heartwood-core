//! The descriptors a daemon supervisor inherits.
//!
//! A daemon supervisor outlives the command that started it, so it must hold nothing of its
//! caller's but the standard streams. A descriptor above them that the caller left open (a lock
//! that a job runner holds on descriptor 9, say) would otherwise stay open in the supervisor and
//! in the node it starts for as long as they run, and the lock would not be released when the job
//! ends. The supervisor closes them all before it starts anything.

use std::fs;
use std::os::fd::RawFd;

use nix::unistd::close;

/// The first descriptor a daemon closes: the standard streams stay (the supervisor's stderr is the
/// pipe that carries its start error to `start`).
const FIRST: RawFd = 3;
/// Where the search for open descriptors ends when the process has no `/proc`.
const FALLBACK_END: RawFd = 4096;

/// The open descriptors of this process from [`FIRST`] up, in order.
fn open() -> Vec<RawFd> {
    let listed = fs::read_dir("/proc/self/fd").map(|dir| {
        let names = dir.flatten().map(|entry| entry.file_name());
        let fds = names.filter_map(|name| name.to_str()?.parse::<RawFd>().ok());
        fds.filter(|fd| *fd >= FIRST).collect::<Vec<_>>()
    });
    let mut fds = listed.unwrap_or_else(|_| (FIRST..FALLBACK_END).collect());
    fds.sort_unstable();
    fds
}

/// Close every descriptor of this process above the standard streams. It is for a process that
/// has just started and holds no descriptor of its own yet; the one it opens to list them is
/// closed again by the time they are closed.
pub fn close_inherited() {
    for fd in open() {
        // A descriptor that is not open (the listing's own) answers EBADF: nothing to close.
        let _ = close(fd);
    }
}
