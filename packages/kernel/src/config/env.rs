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
//!
//! A key the node sets itself before it reads the file (`HEARTWOOD_PATH_*`, `HEARTWOOD_TOKEN`, ...:
//! [`names::not_read_from_file`]) is not read from it, whatever the process holds; the load names
//! each such line in [`Env::unread`], for the start's warnings, and each line under a name with the
//! node's prefix that is no variable of its own ([`names::unread_in_file`]), a mistyped one say.

use std::path::{Path, PathBuf};

use heartwood_crypto::utils::js;
use indexmap::IndexMap;
use thiserror::Error;

use crate::config::dot_env::{self, EnvValue};
use crate::config::names;

/// The key parts that the reference's nested assignment skips.
const PROTOTYPE: [&str; 3] = ["__proto__", "prototype", "constructor"];

/// The files `config publish` writes into a configuration directory.
pub const PUBLISHED: [&str; 4] = [".env", "app.json", "peers.json", "config.json"];

/// The node's environment: every variable, after the `.env` files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Env {
    vars: IndexMap<String, String>,
    unread: Vec<String>,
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
            unread: Vec::new(),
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

    /// The lines of the `.env` file under a name the node sets itself before it reads the file
    /// ([`names::not_read_from_file`]), each saying where to set it instead, and those under a name
    /// it does not know ([`names::unread_in_file`]): for the start's warnings.
    pub fn unread(&self) -> &[String] {
        &self.unread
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
    let refused = |path: &Path, old: names::OldName| EnvError {
        path: path.to_path_buf(),
        detail: old.to_string(),
    };
    names::check_config_dir(config_dir).map_err(|old| refused(config_dir, old))?;
    let mut vars: IndexMap<String, String> = process.into_iter().collect();
    names::check_names(vars.keys().map(String::as_str))
        .map_err(|old| refused(Path::new("(environment)"), old))?;
    let path = config_dir.join(".env");
    let fail = |detail: String| EnvError {
        path: path.clone(),
        detail,
    };
    let text = std::fs::read(&path).map_err(|error| {
        if error.kind() != std::io::ErrorKind::NotFound {
            return fail(format!("cannot be read: {error}"));
        }
        let hint = if !published(config_dir) {
            "Run heartwood config publish --network <network> to create the configuration."
        } else {
            "Check the selected network and restore .env from backup. Publishing with --force also replaces peers.json, app.json and config.json."
        };
        fail(format!("cannot be read: {error}. {hint}"))
    })?;
    let text = String::from_utf8_lossy(&text);
    let malformed = dot_env::malformed_lines(&text);
    let pairs = dot_env::parse(&text);
    names::check_file_names(pairs.iter().map(|(key, _)| key.as_str()))
        .map_err(|old| refused(&path, old))?;
    let mut unread: Vec<String> = malformed
        .into_iter()
        .map(|line| {
            format!(
                "line {line} in {} is not read: malformed .env entry",
                path.display()
            )
        })
        .collect();
    for (key, value) in pairs {
        if let Some((name, how)) = names::unread_in_file(&key) {
            unread.push(format!("{name} in {} is not read{how}", path.display()));
        }
        if names::not_read_from_file(&key).is_some() || skipped(&key) || vars.contains_key(&key) {
            continue;
        }
        check_file_key(&key).map_err(fail)?;
        let text = match value {
            EnvValue::Number(number) => js::number_to_string(number),
            EnvValue::Bool(flag) => flag.to_string(),
            EnvValue::Text(text) => text,
        };
        vars.insert(key, text);
    }
    Ok(Env { vars, unread })
}

/// Whether `config_dir` holds one of the files of `config publish` ([`PUBLISHED`]), whatever else is in
/// it. A link in the place of one, and an entry that cannot be looked at, count as one.
pub fn published(config_dir: &Path) -> bool {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    PUBLISHED.iter().any(
        |name| match std::fs::symlink_metadata(config_dir.join(name)) {
            Ok(_) => true,
            Err(error) => !matches!(error.kind(), NotFound | NotADirectory),
        },
    )
}

/// Whether the node's load skips `key`, a key of its `.env` file: a dotted part of it names
/// `__proto__`, `prototype` or `constructor`.
pub fn skipped(key: &str) -> bool {
    key.split('.').any(|part| PROTOTYPE.contains(&part))
}

/// The start's refusal of `key`, a key of its `.env` file that it does not skip ([`skipped`]):
/// any key with a dot refuses the file. `env set` applies it to every key of the file it writes.
pub fn check_file_key(key: &str) -> Result<(), String> {
    match key.contains('.') && !skipped(key) {
        true => Err(format!("{key} cannot be set as a variable")),
        false => Ok(()),
    }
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
    fn a_missing_env_distinguishes_a_new_configuration_from_a_partial_one() {
        let root = scratch("missing");
        let dir = root.join("config");
        let error = || load(&dir, &root, "heartwood", []).unwrap_err();
        for exists in [false, true] {
            if exists {
                fs::create_dir(&dir).unwrap();
            }
            let missing = error();
            assert_eq!(missing.path, dir.join(".env"));
            assert!(
                missing
                    .detail
                    .contains("heartwood config publish --network")
            );
            assert!(!missing.detail.contains("--force"));
        }
        fs::write(dir.join("peers.json"), "custom").unwrap();
        let partial = error().detail;
        for word in [
            "network",
            "restore .env from backup",
            "--force",
            "peers.json",
            "app.json",
            "config.json",
        ] {
            assert!(partial.contains(word), "{partial}");
        }
        assert_eq!(
            fs::read_to_string(dir.join("peers.json")).unwrap(),
            "custom"
        );
        fs::create_dir(dir.join(".env")).unwrap();
        let unreadable = error().detail;
        assert!(unreadable.starts_with("cannot be read"));
        assert!(!unreadable.contains("backup"));
        fs::remove_dir_all(root).unwrap();
    }

    /// Keys and the chain's files alone are a configuration that was never published: there is no
    /// `.env` to restore and nothing of `config publish` to write over. Any of its four files, a
    /// link in the place of one included, is one that was.
    #[test]
    fn a_missing_env_beside_keys_alone_asks_for_the_first_publish() {
        let dir = scratch("keys-alone");
        fs::create_dir(dir.join("crypto")).unwrap();
        fs::write(dir.join("node-key.json"), "{}").unwrap();
        fs::write(dir.join("validators.json"), "{}").unwrap();
        let detail = || load(&dir, &dir, "heartwood", []).unwrap_err().detail;
        let first = detail();
        assert!(
            first.contains("heartwood config publish --network"),
            "{first}"
        );
        assert!(
            !first.contains("backup") && !first.contains("--force"),
            "{first}"
        );
        for name in ["app.json", "peers.json", "config.json"] {
            fs::write(dir.join(name), "").unwrap();
            let partial = detail();
            assert!(
                partial.contains("restore .env from backup"),
                "{name}: {partial}"
            );
            fs::remove_file(dir.join(name)).unwrap();
        }
        for name in [".env", "app.json", "peers.json", "config.json"] {
            std::os::unix::fs::symlink(dir.join("nowhere"), dir.join(name)).unwrap();
            let linked = detail();
            assert!(
                linked.contains("restore .env from backup"),
                "{name}: {linked}"
            );
            fs::remove_file(dir.join(name)).unwrap();
        }
        fs::remove_dir_all(&dir).unwrap();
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

    /// A line under a mistyped name of a setting, or under one of the earlier node's that has no
    /// counterpart, is named with its file and stops nothing; a name that is known, or that has
    /// not the node's prefix, is not.
    #[test]
    fn a_name_the_node_does_not_know_is_named_as_not_read() {
        let dir = scratch("unknown-name");
        let path = dir.join(".env");
        fs::write(
            &path,
            "HEARTWOOD_P2P_HOTS=127.0.0.1\nHEARTWOOD_DB_HOST=db\nHEARTWOOD_P2P_PORT=9\nMY_OWN=1\n",
        )
        .unwrap();
        let env = load(&dir, &dir, "heartwood", vars(&[])).unwrap();
        let at = path.display();
        assert_eq!(
            env.unread(),
            [
                format!(
                    "HEARTWOOD_P2P_HOTS in {at} is not read: no setting of the node has this name"
                ),
                format!(
                    "HEARTWOOD_DB_HOST in {at} is not read: the database is a local SQLite file, not a server"
                ),
            ]
        );
        assert_eq!(env.get("HEARTWOOD_P2P_PORT"), Some("9"));
        assert_eq!(env.get("MY_OWN"), Some("1"));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A line under a name of the API's settings says where in `app.json` the setting is, or, where
    /// the API has none, only that it is not read; the value is in none of the texts.
    #[test]
    fn a_name_of_the_apis_settings_is_named_with_its_place_in_app_json() {
        let dir = scratch("api-names");
        let path = dir.join(".env");
        let at = path.display();
        let entry = "heartwood-api entry";
        let lines = [
            (
                "HOST",
                format!(": set server.http.host of the {entry} in app.json"),
            ),
            (
                "PORT",
                format!(": set server.http.port of the {entry} in app.json"),
            ),
            (
                "DISABLED",
                format!(": set server.http.enabled to false in the {entry} of app.json"),
            ),
            (
                "TRUST_PROXY",
                format!(": list the proxies in plugins.trustedProxies of the {entry} in app.json"),
            ),
            (
                "RATE_LIMIT_DISABLED",
                format!(": set plugins.rateLimit.enabled to false in the {entry} of app.json"),
            ),
            ("RATE_LIMIT_WHITELIST", String::new()),
            ("RATE_LIMIT_BLACKLIST", String::new()),
            (
                "RATE_LIMIT_USER_LIMIT",
                format!(": set plugins.rateLimit.requests of the {entry} in app.json"),
            ),
            (
                "RATE_LIMIT_USER_EXPIRES",
                format!(": set plugins.rateLimit.windowSeconds of the {entry} in app.json"),
            ),
        ];
        let text = lines
            .iter()
            .map(|(name, _)| format!("HEARTWOOD_API_{name}=zq7391\n"));
        fs::write(&path, text.collect::<String>()).unwrap();
        let env = load(&dir, &dir, "heartwood", vars(&[])).unwrap();
        let wanted =
            lines.map(|(name, how)| format!("HEARTWOOD_API_{name} in {at} is not read{how}"));
        assert_eq!(env.unread(), wanted);
        assert!(!env.unread().concat().contains("zq7391"));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A line whose sign comes late has a part of its value in its key: the text holds the name at
    /// its beginning only, whether that name is known or not.
    #[test]
    fn the_text_about_a_line_that_is_not_read_holds_no_part_of_its_value() {
        let dir = scratch("late-sign");
        let path = dir.join(".env");
        fs::write(
            &path,
            "HEARTWOOD_API_HOST zq7391:4003\nHEARTWOOD_P2P_PORT zq7391=1\n\
             HEARTWOOD_P2P_HOTS\tzq7391:1\nHEARTWOOD_PATH_DATA-zq7391=1\n",
        )
        .unwrap();
        let env = load(&dir, &dir, "heartwood", vars(&[])).unwrap();
        let how = "more than a name stands before its `=` or `:`";
        let wanted = ["API_HOST", "P2P_PORT", "P2P_HOTS", "PATH_DATA"]
            .map(|name| format!("HEARTWOOD_{name} in {} is not read: {how}", path.display()));
        assert_eq!(env.unread(), wanted);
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
