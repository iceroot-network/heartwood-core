//! The node's environment: the process's own variables, then the keys of `<config>/.env` that the
//! process does not have. There is no home-directory file (`~/.<token>/.env` of the earlier node):
//! the node reads the one `.env` of its configuration directory.
//!
//! A variable under a name of the earlier node (`CORE_P2P_PORT`) refuses the load and names the
//! new one ([`crate::config::names`]), whether it comes from the process or from the file.
//!
//! A switch (`CORE_API_DISABLED`, `CORE_API_RATE_LIMIT_DISABLED`, ...) is on when its variable is
//! set to any non-empty value ([`Env::is_set`]), as the reference's `!!process.env.X` reads it.
//!
//! A file's values become text as the reference's process environment stores them: a number as
//! JavaScript prints it (`0042` is `42`), `true` and `false` as themselves. A key whose dotted
//! parts name `__proto__`, `prototype` or `constructor` is skipped, and any other key with a dot
//! refuses the file, as the reference's nested assignment into the environment fails on it.

use std::path::{Path, PathBuf};

use heartwood_crypto::utils::js;
use indexmap::IndexMap;
use thiserror::Error;

use crate::config::dot_env::{self, EnvValue};
use crate::config::names;

/// The key parts that the reference's nested assignment skips.
const PROTOTYPE: [&str; 3] = ["__proto__", "prototype", "constructor"];

/// The node's environment: every variable, after the `.env` files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Env {
    vars: IndexMap<String, String>,
}

/// The environment was refused: an `.env` file could not be read, or a variable has the name of
/// the earlier node.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{}: {detail}", path.display())]
pub struct EnvError {
    /// The file, or `(environment)` for the process's own variables.
    pub path: PathBuf,
    /// Why.
    pub detail: String,
}

impl Env {
    /// An environment of exactly `vars`, for tests and for a node without `.env` files.
    pub fn from_vars(vars: impl IntoIterator<Item = (String, String)>) -> Env {
        Env {
            vars: vars.into_iter().collect(),
        }
    }

    /// The value of `name`, if it is set.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.vars.get(name).map(String::as_str)
    }

    /// Whether `name` is set to a non-empty value.
    pub fn is_set(&self, name: &str) -> bool {
        self.get(name).is_some_and(|value| !value.is_empty())
    }

    /// The environment as a lookup function, as the components' defaults read it.
    pub fn lookup(&self) -> impl Fn(&str) -> Option<String> + '_ {
        move |name| self.get(name).map(str::to_owned)
    }
}

/// The environment of a node whose configuration directory is `config_dir`, over the process's
/// variables `process` (see the module documentation for the precedence).
///
/// `home` and `token` are not read: the earlier node's home-directory file is gone. They stay in
/// the signature so that the callers keep their shape.
pub fn load(
    config_dir: &Path,
    _home: &Path,
    _token: &str,
    process: impl IntoIterator<Item = (String, String)>,
) -> Result<Env, EnvError> {
    // An earlier key file in the directory is refused with the name of its replacement, before the
    // start goes on to report the new file missing.
    names::check_config_dir(config_dir).map_err(|old| EnvError {
        path: config_dir.to_path_buf(),
        detail: old.to_string(),
    })?;
    let mut vars: IndexMap<String, String> = process.into_iter().collect();
    let refused = |path: &Path, keys: &mut dyn Iterator<Item = &str>, file: bool| {
        let checked = if file {
            names::check_file_names(keys)
        } else {
            names::check_names(keys)
        };
        checked.map_err(|old| EnvError {
            path: path.to_path_buf(),
            detail: old.to_string(),
        })
    };
    refused(
        Path::new("(environment)"),
        &mut vars.keys().map(String::as_str),
        false,
    )?;
    let path = config_dir.join(".env");
    let fail = |detail: String| EnvError {
        path: path.clone(),
        detail,
    };
    let text = std::fs::read(&path).map_err(|error| fail(format!("cannot be read: {error}")))?;
    let pairs = dot_env::parse(&String::from_utf8_lossy(&text));
    refused(&path, &mut pairs.iter().map(|(key, _)| key.as_str()), true)?;
    for (key, value) in pairs {
        let parts: Vec<&str> = key.split('.').collect();
        if parts.iter().any(|part| PROTOTYPE.contains(part)) || vars.contains_key(&key) {
            continue;
        } else if parts.len() > 1 {
            return Err(fail(format!("{key} cannot be set as a variable")));
        }
        let text = match value {
            EnvValue::Number(number) => js::number_to_string(number),
            EnvValue::Bool(flag) => flag.to_string(),
            EnvValue::Text(text) => text,
        };
        vars.insert(key, text);
    }
    Ok(Env { vars })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    /// A fresh directory for one test.
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("heartwood-env-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn vars(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn the_process_wins_over_the_config_file() {
        let dir = scratch("precedence");
        let (config, home) = (dir.join("config"), dir.join("home"));
        fs::create_dir_all(home.join(".heartwood")).unwrap();
        fs::create_dir_all(&config).unwrap();
        fs::write(
            config.join(".env"),
            "HEARTWOOD_P2P_PORT=0042\nHEARTWOOD_API_PORT=4003\nHEARTWOOD_LOG_LEVEL=debug\nFLAG=true\nA=x\n",
        )
        .unwrap();
        // The earlier node's home-directory file is not read.
        fs::write(
            home.join(".heartwood/.env"),
            "HEARTWOOD_LOG_LEVEL=info\nHEARTWOOD_API_PORT=5003\n",
        )
        .unwrap();
        let process = vars(&[
            ("HEARTWOOD_API_PORT", "7003"),
            ("HEARTWOOD_P2P_PORT", "9"),
            ("A", ""),
        ]);
        let env = load(&config, &home, "heartwood", process).unwrap();
        // The process keeps its own, even an empty one; the file fills what the process lacks,
        // with a number as JavaScript prints it.
        assert_eq!(env.get("HEARTWOOD_P2P_PORT"), Some("9"));
        assert_eq!(env.get("A"), Some(""));
        assert!(!env.is_set("A"));
        assert_eq!(env.get("HEARTWOOD_API_PORT"), Some("7003"));
        assert_eq!(env.get("HEARTWOOD_LOG_LEVEL"), Some("debug"));
        assert_eq!(env.get("FLAG"), Some("true"));
        assert!(env.is_set("FLAG"));
        let env = load(&config, &home, "other", vars(&[])).unwrap();
        assert_eq!(env.get("HEARTWOOD_P2P_PORT"), Some("42"));
        assert_eq!(env.get("HEARTWOOD_LOG_LEVEL"), Some("debug"));
        assert_eq!(env.lookup()("HEARTWOOD_API_PORT"), Some("4003".to_owned()));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_name_of_the_earlier_node_refuses_the_load_and_names_the_new_one() {
        let dir = scratch("old-names");
        fs::write(dir.join(".env"), "OK=1\n").unwrap();
        // From the process.
        let error = load(&dir, &dir, "heartwood", vars(&[("CORE_P2P_PORT", "4002")])).unwrap_err();
        assert_eq!(error.path, PathBuf::from("(environment)"));
        assert_eq!(
            error.to_string(),
            "(environment): CORE_P2P_PORT is an old name: use HEARTWOOD_P2P_PORT"
        );
        // From the file, with the file named.
        fs::write(dir.join(".env"), "OK=1\nCORE_API_SSL=true\n").unwrap();
        let error = load(&dir, &dir, "heartwood", vars(&[])).unwrap_err();
        assert_eq!(error.path, dir.join(".env"));
        assert!(
            error.detail.contains("CORE_API_SSL is no longer read"),
            "{error}"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_config_file_is_required() {
        let dir = scratch("required");
        let error = load(&dir, &dir, "heartwood", vars(&[])).unwrap_err();
        assert_eq!(error.path, dir.join(".env"));
        fs::write(dir.join(".env"), "").unwrap();
        assert_eq!(load(&dir, &dir, "heartwood", vars(&[])), Ok(Env::default()));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dotted_keys_are_skipped_or_refused_as_the_reference_assigns_them() {
        let dir = scratch("dotted");
        fs::write(dir.join(".env"), "a.constructor=1\nprototype.b=2\nOK=1\n").unwrap();
        let env = load(&dir, &dir, "heartwood", vars(&[])).unwrap();
        assert_eq!(env, Env::from_vars(vars(&[("OK", "1")])));
        // A dotted key the process already has is never assigned, so it is no error.
        fs::write(dir.join(".env"), "a.b=1\n").unwrap();
        assert!(load(&dir, &dir, "heartwood", vars(&[("a.b", "x")])).is_ok());
        let error = load(&dir, &dir, "heartwood", vars(&[])).unwrap_err();
        assert!(error.to_string().contains("a.b"), "{error}");
        fs::remove_dir_all(&dir).unwrap();
    }
}
