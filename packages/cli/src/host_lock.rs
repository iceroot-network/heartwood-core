//! The host-wide lock of a validator's forger: `<lock-root>/forger-host-locks/<chain id>-<genesis
//! hash hex>-<validator hex>.lock`, where `<lock-root>` is the token's data base directory with
//! neither `HEARTWOOD_PATH_DATA` nor `XDG_DATA_HOME` applied (`~/.local/share/<token>` on Linux),
//! the parent of every network's data directory.
//!
//! The process lock of a role and the signing record both hold per data directory, so a second
//! forger started with the same key file and another data directory would run beside the first,
//! and two headers for one slot are evidence against the validator. A forger takes this lock for
//! each validator it holds and keeps it for its life, so on one host and one user a validator's
//! key cannot be forging from two data directories, however the second is given (a data path, an
//! XDG data directory, another network name for the same chain). The lock is a lock on a file in a
//! directory made private to the user and held without following a link, taken as the process
//! locks are ([`take_lock_in`]); it goes with the process.
//!
//! It is a safeguard on one host, not a guarantee: another host, another user, another home
//! directory (the lock root is derived from it) or another token is not seen, and the operator's
//! rule stays "never one key on two forgers". The caller names a validator by the hex of its
//! account, so that every spelling of the address is one lock.

use std::fs::{DirBuilder, File};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use crate::errors::ProcessError;
use crate::supervisor::RunDir;
use crate::supervisor::signals::take_lock_in;

/// The directory of the locks under the token's data root.
pub const LOCK_DIR: &str = "forger-host-locks";

/// The name of a chain in a lock file: its identifier and its genesis hash in hex, so that one
/// chain under two network names is one lock.
pub fn chain_name(chain_id: u64, genesis_hash: &[u8; 32]) -> String {
    format!(
        "{chain_id}-{}",
        heartwood_primitives::hex::encode(genesis_hash)
    )
}

/// The directory the locks live under for `token`: the data base directory with neither
/// `HEARTWOOD_PATH_DATA` nor `XDG_DATA_HOME` applied, so no variable that gives one forger its own
/// data directory moves it. `env` gives the environment and `home` the home directory.
pub fn lock_root(token: &str, env: &dyn Fn(&str) -> Option<String>, home: &Path) -> PathBuf {
    let env = |name: &str| env(name).filter(|_| name != "XDG_DATA_HOME");
    crate::instance_index::data_root(token, &env, home)
}

/// The lock file of the validator `validator_hex` on the chain `chain` ([`chain_name`]), under
/// `root`.
pub fn lock_path(root: &Path, chain: &str, validator_hex: &str) -> PathBuf {
    root.join(LOCK_DIR)
        .join(format!("{chain}-{validator_hex}.lock"))
}

/// Take the lock of `validator_hex` on `chain` under `root`: `Ok(Some(file))` when this process
/// now holds it (keep the file open for as long as the validator forges), `Ok(None)` when another
/// process holds it.
pub fn take(root: &Path, chain: &str, validator_hex: &str) -> Result<Option<File>, ProcessError> {
    let path = lock_path(root, chain, validator_hex);
    let io = |error: std::io::Error, path: &Path| ProcessError::Io {
        path: path.to_path_buf(),
        message: error.to_string(),
    };
    let named = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if !named(chain) || !named(validator_hex) {
        let error = std::io::Error::other("the chain or validator is not a plain name");
        return Err(io(error, &path));
    }
    let directory = root.join(LOCK_DIR);
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&directory)
        .map_err(|error| io(error, &directory))?;
    let held = RunDir::beside(&path)?;
    take_lock_in(&held, &path)
}

/// A validator's host-wide lock could not be taken.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HostLockError {
    /// Another forger of this host holds the validator's lock.
    #[error(
        "validator {validator} is already held by a forger of this host that uses another data directory ({}): one key must not forge from two forgers",
        path.display()
    )]
    Held {
        /// The validator, as the caller named it.
        validator: String,
        /// The lock file.
        path: PathBuf,
    },
    /// The lock could not be made or taken.
    #[error("{0}")]
    Process(#[from] ProcessError),
}

/// Take the locks of the validators `validators` (hex names) of the chain `chain_id` with genesis
/// `genesis_hash` for `token`, under [`lock_root`] of this process's environment and home
/// directory, all or none: the files stay open for as long as the forger runs.
pub fn take_all(
    token: &str,
    chain_id: u64,
    genesis_hash: &[u8; 32],
    validators: &[String],
) -> Result<Vec<File>, HostLockError> {
    let home = std::env::home_dir().unwrap_or_default();
    let root = lock_root(token, &|name| std::env::var(name).ok(), &home);
    take_all_in(&root, &chain_name(chain_id, genesis_hash), validators)
}

/// [`take_all`] under the lock root `root`, for the chain named `chain`.
pub fn take_all_in(
    root: &Path,
    chain: &str,
    validators: &[String],
) -> Result<Vec<File>, HostLockError> {
    let mut held = Vec::new();
    for validator in validators {
        match take(root, chain, validator)? {
            Some(file) => held.push(file),
            None => {
                return Err(HostLockError::Held {
                    validator: validator.clone(),
                    path: lock_path(root, chain, validator),
                });
            }
        }
    }
    Ok(held)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: &str = "7-0101010101010101010101010101010101010101010101010101010101010101";
    const OTHER_CHAIN: &str = "8-0202020202020202020202020202020202020202020202020202020202020202";
    const VALIDATOR: &str = "0101010101010101010101010101010101010101010101010101010101010101";

    fn root(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("heartwood-hostlock-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    #[test]
    fn a_second_taker_of_the_same_validator_is_refused_until_the_first_lets_go() {
        let root = root("same");
        let first = take(&root, CHAIN, VALIDATOR).unwrap();
        assert!(first.is_some());
        // The same key from another data directory: the data root is the token's, not the data
        // directory's, so this is the same lock.
        assert!(take(&root, CHAIN, VALIDATOR).unwrap().is_none());
        drop(first);
        assert!(take(&root, CHAIN, VALIDATOR).unwrap().is_some());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn another_validator_or_another_chain_is_another_lock() {
        let root = root("other");
        let a = take(&root, CHAIN, VALIDATOR).unwrap();
        let other = "0202020202020202020202020202020202020202020202020202020202020202";
        let b = take(&root, CHAIN, other).unwrap();
        let c = take(&root, OTHER_CHAIN, VALIDATOR).unwrap();
        assert!([a, b, c].iter().all(Option::is_some));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_directory_is_private_to_the_user() {
        use std::os::unix::fs::PermissionsExt;
        let root = root("mode");
        let held = take(&root, CHAIN, VALIDATOR).unwrap();
        assert!(held.is_some());
        let mode = std::fs::metadata(root.join(LOCK_DIR))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_forger_that_holds_a_validator_another_forger_holds_takes_none_of_its_locks() {
        let root = root("all");
        let other = "0202020202020202020202020202020202020202020202020202020202020202".to_owned();
        let first = take_all_in(&root, CHAIN, &[VALIDATOR.to_owned()]).unwrap();
        assert_eq!(first.len(), 1);
        // The second forger holds both validators: the first is held, so it takes neither.
        let second = take_all_in(&root, CHAIN, &[other.clone(), VALIDATOR.to_owned()]);
        let Err(HostLockError::Held { validator, .. }) = second else {
            panic!("the lock is held");
        };
        assert_eq!(validator, VALIDATOR);
        drop(first);
        // The lock of the other validator went with the failed attempt: both can be taken now.
        let both = take_all_in(&root, CHAIN, &[other, VALIDATOR.to_owned()]).unwrap();
        assert_eq!(both.len(), 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_name_that_is_not_plain_is_refused() {
        let root = root("name");
        assert!(take(&root, "../chain", VALIDATOR).is_err());
        assert!(take(&root, CHAIN, "").is_err());
        assert!(!root.exists(), "nothing is made for a refused name");
    }

    fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    #[test]
    fn no_variable_that_gives_a_forger_its_own_data_directory_moves_the_lock_root() {
        let home = Path::new("/srv/operator");
        let plain = lock_root("heartwood", &env_of(&[]), home);
        assert_eq!(plain, Path::new("/srv/operator/.local/share/heartwood"));
        // Two forgers of one host, one key, each with a data directory of its own by an XDG
        // variable or a data path: one lock root, so one lock file for the validator.
        let a = lock_root("heartwood", &env_of(&[("XDG_DATA_HOME", "/a")]), home);
        let b = lock_root("heartwood", &env_of(&[("XDG_DATA_HOME", "/b")]), home);
        let c = lock_root("heartwood", &env_of(&[("HEARTWOOD_PATH_DATA", "/c")]), home);
        assert_eq!([&a, &b, &c], [&plain, &plain, &plain]);
        assert_eq!(
            lock_path(&a, CHAIN, VALIDATOR),
            lock_path(&b, CHAIN, VALIDATOR)
        );
    }

    #[test]
    fn two_takers_with_different_xdg_data_directories_exclude_each_other() {
        let home = root("xdg-home");
        let first_root = lock_root("heartwood", &env_of(&[("XDG_DATA_HOME", "/a")]), &home);
        let second_root = lock_root("heartwood", &env_of(&[("XDG_DATA_HOME", "/b")]), &home);
        let first = take_all_in(&first_root, CHAIN, &[VALIDATOR.to_owned()]).unwrap();
        assert_eq!(first.len(), 1);
        let second = take_all_in(&second_root, CHAIN, &[VALIDATOR.to_owned()]);
        assert!(matches!(second, Err(HostLockError::Held { .. })));
        drop(first);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn one_chain_is_one_lock_whatever_the_network_is_called() {
        let genesis = [1u8; 32];
        let name = chain_name(7, &genesis);
        assert_eq!(name, CHAIN);
        assert_ne!(name, chain_name(7, &[2u8; 32]));
        assert_ne!(name, chain_name(8, &genesis));
    }
}
