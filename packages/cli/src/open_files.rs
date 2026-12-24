//! The open files of a long-running role: its soft limit is raised to the hard limit at its start,
//! before it opens a store or a socket, and the files its connection limits need are counted, so
//! that the start and the doctor can say when the limit is below them.
//!
//! Each connection a server holds is one open file, and the stores, the logs and the outbound peer
//! links take more. A role that runs out of files cannot open the temporary file SQLite needs while
//! a block is applied, and stops; the usual soft limit of 1,024 is below a relay's own connection
//! limits, while the hard limit is usually far higher.

use nix::sys::resource::{Resource, getrlimit, setrlimit};

/// The files a node holds besides its servers' connections: its stores and their temporary files,
/// its logs and its outbound peer links.
pub const AT_REST: u64 = 256;

/// The limit of open files that the unit of `heartwood service install` sets (`LimitNOFILE=`).
pub const UNIT_LIMIT: u64 = 65_536;

/// This process's limit of open files after [`raise`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenFiles {
    /// The soft limit the process started with.
    pub was: u64,
    /// The soft limit now: the hard limit, unless the system refused it.
    pub soft: u64,
    /// The hard limit.
    pub hard: u64,
}

/// Raise this process's soft limit of open files to its hard limit (no privilege is needed), and
/// say what the limit is afterwards; `None` when the limit cannot be read.
pub fn raise() -> Option<OpenFiles> {
    let (was, hard) = getrlimit(Resource::RLIMIT_NOFILE).ok()?;
    if was < hard {
        // A system that refuses the hard limit (one above its own ceiling) keeps the soft limit,
        // and the reading below says so.
        let _ = setrlimit(Resource::RLIMIT_NOFILE, hard, hard);
    }
    let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE).ok()?;
    Some(OpenFiles { was, soft, hard })
}

/// The open files a role needs whose servers hold at most `connections` connections at once.
pub fn needed(connections: u64) -> u64 {
    connections.saturating_add(AT_REST)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_soft_limit_is_the_hard_limit_afterwards() {
        let files = raise().unwrap();
        assert!(files.was <= files.soft);
        assert_eq!(files.soft, files.hard);
        assert_eq!(
            getrlimit(Resource::RLIMIT_NOFILE),
            Ok((files.hard, files.hard))
        );
    }

    #[test]
    fn a_role_needs_its_connections_and_the_files_at_rest() {
        assert_eq!(needed(1_024 + 512), 1_792);
        assert_eq!(needed(u64::MAX), u64::MAX);
    }
}
