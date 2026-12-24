//! `config publish`: an instance's configuration files from the built-in template (for any network
//! name; an existing directory refused without `--force`), and the writer of the key files that
//! the other configuration commands share (0600, four-space indentation and a final newline,
//! through a synced temporary file and a rename).
//!
//! The template holds no crypto files: on a devnet they come from `network generate --chainOnly`
//! or a copy, on the public test network from the release's join bundle; and no key file: the
//! validators' key file is `config forger`'s and the relay's node key is `config node-key`'s.
//! `--force` writes the template's files over the directory's and leaves every other file. The
//! `.env` the template writes carries the network's default ports ([`default_ports`]).

use std::fmt;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use heartwood_crypto::utils::js;
use nix::fcntl::OFlag;
use serde_json::json;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::seams::Instance;

/// The template's files and their modes. The `.env` and `app.json` are the template with their
/// ports filled in.
const TEMPLATE: [(&str, &str, u32); 3] = [
    (".env", include_str!("templates/env"), 0o644),
    ("app.json", include_str!("templates/app.json"), 0o644),
    ("peers.json", include_str!("templates/peers.json"), 0o644),
];

/// The most a key file may hold: the file is read whole.
const KEY_FILE_LIMIT: u64 = 1 << 20;

/// What `config publish` wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// The configuration directory.
    pub dir: PathBuf,
    /// The files written, in the order written.
    pub files: Vec<PathBuf>,
    /// The network's name, which decides where its crypto files come from.
    pub network: String,
}

/// Where the public test network's join bundle is described.
const JOIN_BUNDLE_DOCS: &str = "https://docs.iceroot.com/network/run-a-testnet-node/#4-join-bundle-genesis-and-network-identity";

impl fmt::Display for Published {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let dir = self.dir.display();
        writeln!(f, "Published the configuration to {dir}")?;
        if heartwood_kernel::network::is_devnet_network(&self.network) {
            writeln!(
                f,
                "Its crypto files are not part of the template: write them with"
            )?;
            writeln!(
                f,
                "`network generate --chainOnly`, or copy them, into {dir}/crypto"
            )
        } else if self.network == "testnet" {
            writeln!(
                f,
                "Its crypto files are not part of the template: for this network they are in the"
            )?;
            writeln!(
                f,
                "release's join bundle. Extract join-bundle.tar.gz into {dir}/crypto ({JOIN_BUNDLE_DOCS})"
            )
        } else {
            writeln!(
                f,
                "Its crypto files are not part of the template: copy this network's crypto files"
            )?;
            writeln!(f, "into {dir}/crypto")
        }
    }
}

/// A configuration command failed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfigError {
    /// The configuration directory holds files and `--force` was not given.
    #[error("Please use the --force flag if you wish to overwrite the existing configuration")]
    Exists {
        /// The directory.
        dir: PathBuf,
    },
    /// A file could not be read or written, or a link is in its place.
    #[error("{} cannot be read or written: {message}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// Why.
        message: String,
    },
    /// A key file of the validator milestone, or a flag for one, was refused.
    #[error("{0}")]
    Keys(String),
    /// The key file a command changes is not there.
    #[error("{} does not exist: write it with `config forger` first", .0.display())]
    Absent(PathBuf),
    /// The code for this command is written by a later group of the milestone.
    #[error("not yet built: {0}")]
    NotYetBuilt(&'static str),
}

/// `error` as a failure of the file at `path`.
pub(crate) fn io(path: &Path, error: impl fmt::Display) -> ConfigError {
    let (path, message) = (path.to_path_buf(), error.to_string());
    ConfigError::Io { path, message }
}

/// The default peer-to-peer and API ports of the network called `network`: 7668 and 7669 on
/// mainnet, 17668 and 17669 on the public test network (`testnet`), 27668 and 27669 on a
/// development network (`devnet`, `devnet-<name>`); the indexer's port is the next one.
pub fn default_ports(network: &str) -> (u16, u16) {
    let base = match network {
        _ if heartwood_kernel::network::is_devnet_network(network) => 27_668,
        "testnet" => 17_668,
        _ => 7_668,
    };
    (base, base + 1)
}

/// The text of the template's `.env` for `network`.
fn env_text(network: &str) -> String {
    let (p2p, _) = default_ports(network);
    include_str!("templates/env").replace("{p2p_port}", &p2p.to_string())
}

/// The text of the template's `app.json` for `network`. The indexer is an instance of its own,
/// whose `.env` names the network's P2P port as the relay's does; its profile gives its P2P
/// listener the number after the indexer's port (7671, 17671, 27671), which wins over the
/// `.env`, so that an indexer beside its relay does not take the relay's port.
fn app_text(network: &str) -> String {
    let (p2p, _) = default_ports(network);
    let indexer_p2p = p2p.saturating_add(3).to_string();
    include_str!("templates/app.json").replace("\"{indexer_p2p_port}\"", &indexer_p2p)
}

/// Make the directory `dir` (and its parents) private to its user: created with mode 0700 and, if
/// it exists, set to 0700; a link or a file in its place, or a directory of another user, is
/// refused. The data, log and cache
/// directories of a process that holds a seed are made so at its start.
pub fn make_private_dir(dir: &Path) -> Result<(), ConfigError> {
    match fs::symlink_metadata(dir) {
        Ok(facts) if !facts.is_dir() => return Err(io(dir, "is not a directory")),
        // A directory of another user is not narrowed: it is not this process's to change.
        Ok(facts) if facts.uid() != nix::unistd::geteuid().as_raw() => {
            return Err(io(dir, "belongs to another user and is left as it is"));
        }
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir).map_err(|error| io(dir, error))?;
        }
        Err(error) => return Err(io(dir, error)),
    }
    fs::set_permissions(dir, Permissions::from_mode(0o700)).map_err(|error| io(dir, error))
}

/// Whether this process may make and remove entries in the directory `dir`, asked without making
/// anything (`access(2)` with write and search).
pub fn can_write_in(dir: &Path) -> bool {
    use nix::unistd::{AccessFlags, access};
    access(dir, AccessFlags::W_OK | AccessFlags::X_OK).is_ok()
}

/// Write `instance`'s configuration files from the template; with `force`, over an existing
/// directory's.
pub fn publish(instance: &Instance, force: bool) -> Result<Published, ConfigError> {
    let dir = &instance.paths.config;
    if !force && fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_some()) {
        return Err(ConfigError::Exists { dir: dir.clone() });
    }
    fs::create_dir_all(dir).map_err(|e| io(dir, e))?;
    let config = json!({ "token": instance.token, "network": instance.network });
    let config = format!("{}\n", js::stringify(&config, 4));
    let (env, app) = (env_text(&instance.network), app_text(&instance.network));
    let files = TEMPLATE
        .into_iter()
        .map(|(name, text, mode)| match name {
            ".env" => (name, env.as_str(), mode),
            "app.json" => (name, app.as_str(), mode),
            _ => (name, text, mode),
        })
        .chain([("config.json", config.as_str(), 0o644)]);
    let mut written = Vec::new();
    for (name, text, mode) in files {
        write_atomic(&dir.join(name), text.as_bytes(), mode)?;
        written.push(dir.join(name));
    }
    Ok(Published {
        dir: dir.clone(),
        files: written,
        network: instance.network.clone(),
    })
}

/// The text of the file at `path`, opened without following a link.
#[allow(dead_code)]
pub(crate) fn read_file(path: &Path) -> std::io::Result<Zeroizing<String>> {
    read_text(open_file(path)?)
}

/// [`read_file`] for a key file that must be private: the opened descriptor must be a regular
/// file that its group and others cannot reach, so that no replacement between a check of the
/// path and the open is read as the file that was checked.
pub(crate) fn read_private_file(path: &Path) -> std::io::Result<Zeroizing<String>> {
    let file = open_file(path)?;
    let facts = file.metadata()?;
    if !facts.is_file() {
        return Err(std::io::Error::other("is not a regular file"));
    }
    if facts.mode() & 0o077 != 0 {
        return Err(std::io::Error::new(
            ErrorKind::PermissionDenied,
            "can be read or written by others: make it private (mode 0600) and treat its secrets as exposed",
        ));
    }
    read_text(file)
}

/// `path` opened for reading: a link in the file's place fails the open (ELOOP), and a pipe opens
/// at once and is not waited on.
fn open_file(path: &Path) -> std::io::Result<File> {
    let flags = (OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits();
    OpenOptions::new().read(true).custom_flags(flags).open(path)
}

/// The text of `file`, at most [`KEY_FILE_LIMIT`] bytes.
fn read_text(file: File) -> std::io::Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    file.take(KEY_FILE_LIMIT + 1).read_to_string(&mut text)?;
    match u64::try_from(text.len()) {
        Ok(len) if len <= KEY_FILE_LIMIT => Ok(text),
        _ => Err(std::io::Error::other("too large")),
    }
}

/// Write the key file `bytes` to `path` (mode 0600) as [`write_atomic`] does, with two differences
/// that a key file needs: with `replace` false an existing file is never replaced, whatever else
/// runs at the same moment (the synced temporary file is hard-linked to `path`, which fails when
/// `path` exists, where a check and a rename would let two commands both succeed and the second
/// destroy the first's keys), and the directory is synced and a failure to do so is reported, so a
/// success means the file lasts.
pub(crate) fn write_key_file(path: &Path, bytes: &[u8], replace: bool) -> Result<(), ConfigError> {
    if fs::symlink_metadata(path).is_ok_and(|meta| meta.is_symlink()) {
        return Err(io(path, "is a symbolic link"));
    }
    write_temporary(path, 0o600, |temp, mut file| {
        step("created")?;
        file.set_permissions(Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        step("written")?;
        file.sync_all()?;
        step("synced")?;
        match replace {
            true => fs::rename(temp, path),
            false => fs::hard_link(temp, path).and_then(|()| fs::remove_file(temp)),
        }
    })
    .and_then(|()| step("installed"))
    .map_err(|error| match error.kind() {
        ErrorKind::AlreadyExists if !replace => ConfigError::Exists {
            dir: path.to_path_buf(),
        },
        _ => io(path, error),
    })?;
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    let dir = dir.unwrap_or(Path::new("."));
    let synced = File::open(dir).and_then(|dir| dir.sync_all());
    synced.map_err(|error| {
        let message = format!("was written but could not be made durable: {error}");
        io(path, message)
    })
}

/// A step of a key file's write: the crash tests stop the write at each one.
#[cfg(not(test))]
fn step(_: &'static str) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
use tests::step;

/// Write `bytes` to `path` with `mode`, never wider, through a new file beside it that is synced
/// and renamed into place; a link at `path` is refused.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), ConfigError> {
    if fs::symlink_metadata(path).is_ok_and(|meta| meta.is_symlink()) {
        return Err(io(path, "is a symbolic link"));
    }
    write_temporary(path, mode, |temp, mut file| {
        file.set_permissions(Permissions::from_mode(mode))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(temp, path)
    })
    .map_err(|error| io(path, error))?;
    // The rename is done; making it durable is best effort.
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    let _ = File::open(dir.unwrap_or(Path::new("."))).and_then(|dir| dir.sync_all());
    Ok(())
}

/// Reserve a temporary name exclusively before the writer may use or clean it up.
fn write_temporary(
    path: &Path,
    mode: u32,
    install: impl FnOnce(&Path, File) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let pid = std::process::id();
    let random = getrandom::u64().map_err(std::io::Error::other)?;
    #[cfg(test)]
    let random = tests::TEMP_SEED.take().unwrap_or(random);
    let mut create = OpenOptions::new();
    create.write(true).create_new(true).mode(mode);
    for count in 0..16 {
        let temp = path.with_file_name(format!(".{pid}.{random:016x}.{count}.tmp"));
        match create.open(&temp) {
            Ok(file) => return install(&temp, file).inspect_err(|_| drop(fs::remove_file(&temp))),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::other(
        "no unused temporary file name beside it",
    ))
}

#[cfg(test)]
mod tests;
