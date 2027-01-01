//! Instance resolution: which token, network and role a command is about, and its directories.
//!
//! - `--token` and `--network` name the instance; a missing one is filled from `config.json`,
//!   which never overrides a flag that was given. The token is `heartwood` when neither names it; the
//!   network, when neither names it, is the one directory under `<token>`'s config directory
//!   that holds a complete chain definition (its four `crypto/*.json` files; for a network built
//!   into the release, whose `network.json` and `milestones.json` the release carries, its
//!   `genesisBlock.json` and `exceptions.json`).
//! - `config.json` is read, as the reference reads it, from `HEARTWOOD_PATH_CONFIG` when that variable
//!   is set, else from the config directory of `<token>` and the `--network` given (the
//!   directory itself when none is given). When only `--network` is given and that file names no
//!   token, the token is the one of the file read without the flag, the user's own in
//!   `heartwood/config.json`. A file that exists but is not a JSON object with text
//!   values is refused, where the reference would ignore it. With both flags given it is not read:
//!   a broken one is not in the way of the stop of a running node.
//! - The five directories come from the kernel's `paths` for `<token>/<network>`, each
//!   replaced by its `HEARTWOOD_PATH_DATA`, `HEARTWOOD_PATH_CONFIG`, `HEARTWOOD_PATH_CACHE`, `HEARTWOOD_PATH_LOG` or
//!   `HEARTWOOD_PATH_TEMP` variable when set.
//! - The instance's name is `<token>-<network>-<role>`.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use heartwood_kernel::paths::{Paths, resolve_paths};

use crate::errors::InstanceError;
pub use crate::seams::{Instance, Role};

/// Directory assignments shared by supervisor, devnet and systemd launches.
pub(crate) fn path_vars(paths: &Paths) -> impl Iterator<Item = (&'static str, &Path)> {
    [
        ("HEARTWOOD_PATH_CONFIG", paths.config.as_path()),
        ("HEARTWOOD_PATH_DATA", &paths.data),
        ("HEARTWOOD_PATH_CACHE", &paths.cache),
        ("HEARTWOOD_PATH_LOG", &paths.log),
        ("HEARTWOOD_PATH_TEMP", &paths.temp),
    ]
    .into_iter()
}

/// The variables a library of the node reads for itself, which the supervisor and a unit set beside
/// the directories: each with its value and the names that keep the supervisor from setting it when
/// one of them is there, empty or not, as the operator's own word.
///
/// SQLite puts its temporary files (up to about 170 MB for the largest block) into the first folder
/// it can write of `SQLITE_TMPDIR`, `TMPDIR`, `/var/tmp`, `/usr/tmp` and `/tmp`. A system's folder
/// may be small or full, and the block is then not stored: the data directory is the node's own,
/// private, and there before a store is opened.
pub(crate) fn start_vars(
    paths: &Paths,
) -> impl Iterator<Item = (&'static str, &Path, &'static [&'static str])> {
    let unless: &[&str] = &["SQLITE_TMPDIR", "TMPDIR"];
    [("SQLITE_TMPDIR", paths.data.as_path(), unless)].into_iter()
}

/// The token when neither `--token` nor `config.json` names one.
pub const DEFAULT_TOKEN: &str = "heartwood";

/// The four files of a complete chain definition, under `crypto/`.
pub const CRYPTO_FILES: [&str; 4] = [
    "network.json",
    "milestones.json",
    "genesisBlock.json",
    "exceptions.json",
];

/// The value of the key `$key` of the JSON value `$value`, read as the type the context asks
/// for (a missing key reads as `null`); the error text names the key.
macro_rules! pick {
    ($value:expr, $key:expr) => {
        serde_json::from_value($value.get($key).cloned().unwrap_or_default())
            .map_err(|e| format!("{}: {e}", $key))
    };
}
pub(crate) use pick;

/// The help text of `--token`, the same on every command.
pub const TOKEN_HELP: &str = "The token: the first part of the node's directories and of its process names (`heartwood` when neither this flag nor config.json names one)";

/// The help text of `--network`, the same on every command.
pub const NETWORK_HELP: &str = "The network, such as testnet (from config.json, or the one network this token has a complete chain definition for, when not given)";

/// The help text of `--network` on the flags of `run`, which `start` shares: `run` takes the network
/// from the flag or `config.json` only.
pub const RUN_NETWORK_HELP: &str = "The network, such as testnet (from config.json when not given; `start`, not `run`, also finds the one network this token has a complete chain definition for)";

/// The flags that name an instance, which every role command takes.
#[derive(Debug, Clone, Default, PartialEq, Eq, clap::Args)]
pub struct InstanceFlags {
    /// The token.
    #[arg(long, help = TOKEN_HELP)]
    pub token: Option<String>,
    /// The network.
    #[arg(long, help = NETWORK_HELP)]
    pub network: Option<String>,
}

/// The words that give `flag` the value `name` on a command line: two, or `--flag=name` in one for
/// a name that begins with a dash, which as a word of its own would be read as another flag. Every
/// command line that is run or printed is made with it, and both spellings are read.
pub fn flag_words(flag: &str, name: &str) -> Vec<String> {
    match name.starts_with('-') {
        true => vec![format!("{flag}={name}")],
        false => vec![flag.to_owned(), name.to_owned()],
    }
}

/// [`flag_words`] as the text of a printed command.
pub fn flag_option(flag: &str, name: &str) -> String {
    flag_words(flag, name).join(" ")
}

/// The suffix of a printed command that selects `token`. The default token is named too:
/// `config.json` may name another one for the command without it.
pub fn token_option(token: &str) -> String {
    format!(" {}", flag_option("--token", token))
}

/// The suffix of a printed command that selects an instance by its `token` and `network`.
pub fn instance_options(token: &str, network: &str) -> String {
    format!(
        "{} {}",
        token_option(token),
        flag_option("--network", network)
    )
}

/// The token and the network that a `config.json` names, each when it does.
pub type Named = (Option<String>, Option<String>);

/// The places `config.json` is read from, in order, for `token` and `network` as the flags give
/// them, with `env` giving the environment, `home` the home directory and `cwd` the working one.
pub fn config_paths(
    token: &str,
    network: Option<&str>,
    env: &dyn Fn(&str) -> Option<String>,
    home: &Path,
    cwd: &Path,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if env("HEARTWOOD_PATH_CONFIG").is_some_and(|value| !value.is_empty()) {
        dirs.push(resolve_paths(token, "", env, home, cwd).config);
    }
    let own = resolve_paths(
        token,
        network.unwrap_or(""),
        &without_config(env),
        home,
        cwd,
    );
    dirs.push(own.config);
    dirs.into_iter()
        .map(|dir| dir.join("config.json"))
        .collect()
}

/// The instance of `role` that `flags` name, with `env` giving the environment, `home` the
/// user's home directory and `cwd` the working directory.
pub fn resolve(
    role: Role,
    flags: &InstanceFlags,
    env: &dyn Fn(&str) -> Option<String>,
    home: &Path,
    cwd: &Path,
) -> Result<Instance, InstanceError> {
    refuse_old_path_variables(env)?;
    let given = (flags.token.as_deref(), flags.network.as_deref());
    check_flags(given)?;
    let ((token, network), config) = config_names(given, env, home, cwd)?;
    let token = flags.token.clone().or(token);
    let token = token.unwrap_or_else(|| DEFAULT_TOKEN.to_owned());
    let network = flags.network.clone().or(network);
    let network = network
        .or_else(|| discover_network(&token, env, home, cwd))
        .ok_or(InstanceError::MissingNetwork { config })?;
    check_name("token", &token)?;
    check_name("network", &network)?;
    let paths = resolve_paths(&token, &network, env, home, cwd);
    Ok(Instance {
        token,
        network,
        role,
        paths,
    })
}

/// Refuse a directory variable under the earlier node's name, naming the one to use.
fn refuse_old_path_variables(env: &dyn Fn(&str) -> Option<String>) -> Result<(), InstanceError> {
    let old = ["DATA", "CONFIG", "CACHE", "LOG", "TEMP"].map(|kind| format!("CORE_PATH_{kind}"));
    let set = old.iter().filter(|name| env(name).is_some());
    heartwood_kernel::config::check_names(set.map(String::as_str)).map_err(InstanceError::OldName)
}

/// [`check_name`] on the `token` and the `network` that flags give, before any path is made of them.
pub fn check_flags((token, network): (Option<&str>, Option<&str>)) -> Result<(), InstanceError> {
    let given = [("token", token), ("network", network)];
    let mut given = given
        .into_iter()
        .filter_map(|(what, name)| Some((what, name?)));
    given.try_for_each(|(what, name)| check_name(what, name))
}

/// Refuse a token or network name (`what`) that is empty or holds anything but letters, digits,
/// `-` and `_`: a name becomes part of the instance's directories and file names. `relay run` and
/// `forger run` check theirs with it too.
pub fn check_name(what: &'static str, value: &str) -> Result<(), InstanceError> {
    let valid = (value.bytes()).all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if value.is_empty() || !valid {
        let value = value.to_owned();
        return Err(InstanceError::InvalidName { what, value });
    }
    Ok(())
}

/// The token and the network that `config.json` names where the flags `(token, network)` leave one
/// out, and the file read ([`config_read`]). With the network alone given, a file that names no
/// token leaves it to the one read without that flag.
pub fn config_names(
    (token, network): (Option<&str>, Option<&str>),
    env: &dyn Fn(&str) -> Option<String>,
    home: &Path,
    cwd: &Path,
) -> Result<(Named, PathBuf), InstanceError> {
    let first = token.unwrap_or(DEFAULT_TOKEN);
    let candidates = config_paths(first, network, env, home, cwd);
    if token.is_some() && network.is_some() {
        return Ok(((None, None), config_read(&candidates)));
    }
    let (mut named, named_network) = read_config(&candidates)?;
    if token.is_none() && network.is_some() && named.is_none() {
        named = read_config(&config_paths(first, None, env, home, cwd))?.0;
    }
    Ok(((named, named_network), config_read(&candidates)))
}

/// The `config.json` of `candidates` that [`read_config`] reads: the first that exists, else the
/// last place looked at.
pub fn config_read(candidates: &[PathBuf]) -> PathBuf {
    let found = candidates.iter().find(|path| path.exists());
    found.or(candidates.last()).cloned().unwrap_or_default()
}

/// The token and network of the first `config.json` of `candidates` that exists; a file that is
/// there and cannot be read, is not JSON or names them other than as text is refused with its path.
pub fn read_config(
    candidates: &[PathBuf],
) -> Result<(Option<String>, Option<String>), InstanceError> {
    for path in candidates {
        let invalid = |reason: String| InstanceError::Config {
            path: path.clone(),
            reason,
        };
        let text = match fs::read_to_string(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            read => read.map_err(|e| invalid(e.to_string()))?,
        };
        let value = heartwood_crypto::utils::json::parse(&text).map_err(invalid)?;
        heartwood_kernel::config::refuse_sealing_height(&value).map_err(invalid)?;
        if !value.is_object() {
            return Err(invalid("not a JSON object".into()));
        }
        return Ok((
            pick!(value, "token").map_err(invalid)?,
            pick!(value, "network").map_err(invalid)?,
        ));
    }
    Ok((None, None))
}

/// The one network under `<token>`'s config directory with a complete chain definition: the four
/// `crypto` files, or for a network built into the release (whose `network.json` and
/// `milestones.json` the release carries, and the updater moves aside) the other two.
pub fn discover_network(
    token: &str,
    env: &dyn Fn(&str) -> Option<String>,
    home: &Path,
    cwd: &Path,
) -> Option<String> {
    let root = resolve_paths(token, "", &without_config(env), home, cwd).config;
    let mut found = fs::read_dir(root).ok()?.filter_map(|entry| {
        let entry = entry.ok()?;
        let name = entry.file_name().into_string().ok()?;
        let crypto = entry.path().join("crypto");
        let files = match heartwood_kernel::config::embedded::embedded(&name) {
            Some(_) => &CRYPTO_FILES[2..],
            None => &CRYPTO_FILES[..],
        };
        let complete = files.iter().all(|file| crypto.join(file).is_file());
        complete.then_some(name)
    });
    let network = found.next()?;
    found.next().is_none().then_some(network)
}

/// `env` without `HEARTWOOD_PATH_CONFIG`, for the directories of `<token>` itself.
fn without_config(env: &dyn Fn(&str) -> Option<String>) -> impl Fn(&str) -> Option<String> + '_ {
    move |name: &str| env(name).filter(|_| name != "HEARTWOOD_PATH_CONFIG")
}
