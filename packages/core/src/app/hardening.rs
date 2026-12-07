//! What a process that holds a seed does before it reads one: no core file and no attach, and
//! private directories for what it writes.
//!
//! The relay holds its node key from this release, the forger its consensus keys, and the core
//! role both, so each of them calls [`seed_holder`] at its start, before a key file or a
//! passphrase is read. The limit on core files is set to zero and the process is made not
//! dumpable ([`heartwood_cli::key::harden_process`]); the data, log and cache directories are made
//! with mode 0700, and an existing one is narrowed to it, so that the umask of whoever started the
//! process no longer decides who can read the store, the logs or the signing record.

use std::path::Path;

use heartwood_cli::config::make_private_dir;
use heartwood_cli::config_forger::plaintext_allowed;
use heartwood_cli::key::harden_process;
use heartwood_kernel::paths::Paths;

/// What [`seed_holder`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Precautions {
    /// Whether the process took both settings: no core file and not dumpable.
    pub process: bool,
}

/// Make `dirs` private to the process's user: created with mode 0700, an existing one narrowed to
/// it, a link or a file in its place refused. The first one that cannot be made is the error,
/// with its path.
pub fn private_dirs(dirs: &[&Path]) -> Result<(), String> {
    for dir in dirs {
        make_private_dir(dir).map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// Turn off core files and attaches for this process, before it reads a key file or a passphrase.
/// On a development network (where the seeds are public) a process that could not be hardened
/// carries on and says so in the log; on any other network it is an error, because a dump of the
/// process would hold sealed keys' passphrase and seed.
pub fn harden_process_for(network: &str) -> Result<bool, String> {
    let process = harden_process();
    if !process {
        if !plaintext_allowed(network) {
            return Err(
                "could not turn off core files and attaches for this process (RLIMIT_CORE and PR_SET_DUMPABLE): a process that holds keys will not run without it outside a development network"
                    .to_owned(),
            );
        }
        heartwood_kernel::warning!(
            "Could not turn off core files and attaches for this process (RLIMIT_CORE and PR_SET_DUMPABLE): the keys are read anyway"
        );
    }
    Ok(process)
}

/// The precautions of a process that holds a seed on `network`: harden the process
/// ([`harden_process_for`]), then make the node's data, log and cache directories private. A
/// directory that cannot be made private stops the start. The configuration and temp directories
/// are the operator's: they are created by the caller and left as they are.
pub fn seed_holder(paths: &Paths, network: &str) -> Result<Precautions, String> {
    let process = harden_process_for(network)?;
    private_dirs(&[&paths.data, &paths.log, &paths.cache])?;
    Ok(Precautions { process })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// A scratch directory of the test's own, removed when it is dropped.
    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new(name: &str) -> Scratch {
            let dir = std::env::temp_dir()
                .join(format!("heartwood-hardening-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Scratch(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn paths_in(root: &Path) -> Paths {
        let at = |name: &str| root.join(name);
        Paths {
            config: at("config"),
            data: at("data"),
            cache: at("cache"),
            log: at("log"),
            temp: at("temp"),
        }
    }

    #[test]
    fn data_log_and_cache_are_made_private_and_an_existing_one_is_narrowed() {
        let root = Scratch::new("1");
        let paths = paths_in(root.path());
        fs::create_dir(&paths.log).unwrap();
        fs::set_permissions(&paths.log, fs::Permissions::from_mode(0o755)).unwrap();
        let done = seed_holder(&paths, "devnet").unwrap();
        assert!(done.process);
        for dir in [&paths.data, &paths.log, &paths.cache] {
            assert_eq!(mode(dir), 0o700, "{}", dir.display());
        }
        // The operator's directories are not made here.
        assert!(!paths.config.exists() && !paths.temp.exists());
    }

    #[test]
    fn the_parents_of_a_new_directory_are_made_too() {
        let root = Scratch::new("2");
        let nested = root.path().join("a/b/c");
        private_dirs(&[&nested]).unwrap();
        assert_eq!(mode(&nested), 0o700);
    }

    #[test]
    fn a_file_or_a_link_in_place_of_a_directory_is_refused_with_its_path() {
        let root = Scratch::new("3");
        let file = root.path().join("data");
        fs::write(&file, b"x").unwrap();
        let error = private_dirs(&[&file]).unwrap_err();
        assert!(error.contains("data"), "{error}");
        let target = root.path().join("real");
        fs::create_dir(&target).unwrap();
        let link = root.path().join("log");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(private_dirs(&[&link]).is_err());
    }

    #[test]
    fn the_process_has_no_core_file_limit_and_is_not_dumpable_afterwards() {
        let root = Scratch::new("4");
        assert!(
            seed_holder(&paths_in(root.path()), "devnet")
                .unwrap()
                .process
        );
        let limits = fs::read_to_string("/proc/self/limits").unwrap();
        let core = limits.lines().find(|l| l.starts_with("Max core file size"));
        let fields: Vec<&str> = core.unwrap().split_whitespace().collect();
        // "Max core file size  <soft> <hard> bytes"
        assert_eq!(&fields[4..6], ["0", "0"], "{core:?}");
        // A process that is not dumpable owns its /proc files as root, whoever runs it. The check
        // cannot tell a root process from a dumpable one, so it is made for any other user.
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let uids = status.lines().find_map(|l| l.strip_prefix("Uid:")).unwrap();
        let effective: u32 = uids.split_whitespace().nth(1).unwrap().parse().unwrap();
        if effective != 0 {
            assert_eq!(
                fs::metadata("/proc/self/status").unwrap().uid(),
                0,
                "still dumpable"
            );
        }
    }
}
