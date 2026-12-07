//! The operator-facing names of the earlier node and the names that replace them: an environment
//! variable, a component package, a key file. A start that meets an old name refuses and says the
//! new one (or, when the setting has no counterpart, why it is gone); nothing answers to an old
//! name as an alias.
//!
//! - **Variables** begin with `HEARTWOOD_`. A variable of the earlier node that still has a use
//!   keeps its name after the prefix (`CORE_P2P_PORT` is `HEARTWOOD_P2P_PORT`); one whose feature
//!   is gone says so.
//! - **Components** in `app.json` are `heartwood-<crate>`; a package under the earlier scope
//!   (`@solar-network/<crate>`) is refused with the new name.
//! - **Files**: the validators' key file is `validators.json` ([`VALIDATORS_FILE`]); the earlier
//!   names are refused when they are found in the configuration directory.
//! - **Command-line options** of the earlier node are refused with the option that replaces them
//!   ([`replacement_for_flag`]); the command parsers call it before they read the line.
//! - **Package options** of the earlier node are refused with the option that replaces them
//!   ([`replacement_for_option`]); the relay's configuration and the peer-to-peer options call it.
//! - **Signing record keys** of the earlier layout are refused with the key that replaces them
//!   ([`replacement_for_record_key`]); the forger's record calls it.
//! - **Milestone and network keys** are refused by the strict schema of the crypto files
//!   ([`crate::config::schema_id`]), with the hints of the crypto crate.
//!
//! The directories are `heartwood/<network>` ([`crate::paths`]); the earlier layout is not read.

use std::fmt;
use std::path::Path;

use thiserror::Error;

/// The validators' key file, in the configuration directory.
pub const VALIDATORS_FILE: &str = "validators.json";

/// The prefix of the node's variables.
pub const VARIABLE_PREFIX: &str = "HEARTWOOD_";

/// The prefix of the earlier node's variables.
const OLD_VARIABLE_PREFIX: &str = "CORE_";

/// The scope of the earlier node's component packages.
const OLD_SCOPE: &str = "@solar-network/";

/// The components of a profile of `app.json`, as `(crate, component name)`.
pub const COMPONENTS: [(&str, &str); 10] = [
    ("logger", "heartwood-logger"),
    ("state", "heartwood-state"),
    ("database", "heartwood-database"),
    ("transactions", "heartwood-transactions"),
    ("pool", "heartwood-pool"),
    ("p2p", "heartwood-p2p"),
    ("blockchain", "heartwood-blockchain"),
    ("api", "heartwood-api"),
    ("forger", "heartwood-forger"),
    ("indexer", "heartwood-indexer"),
];

/// An old name, and what to use instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Renamed {
    /// What the operator wrote.
    pub old: String,
    /// The name to write instead, when there is one.
    pub replacement: Option<String>,
    /// Why the setting is gone, when there is no replacement.
    pub reason: Option<&'static str>,
}

impl fmt::Display for Renamed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.replacement, self.reason) {
            (Some(new), _) => write!(f, "{} is an old name: use {new}", self.old),
            (None, Some(reason)) => write!(f, "{} is no longer read: {reason}", self.old),
            (None, None) => write!(f, "{} is no longer read", self.old),
        }
    }
}

/// The start was refused because of a name of the earlier node.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct OldName(pub Renamed);

/// The variables of the earlier node that Heartwood still reads, under the prefix `HEARTWOOD_`.
#[rustfmt::skip]
const KEPT_VARIABLES: &[&str] = &[
    "PATH_DATA", "PATH_CONFIG", "PATH_CACHE", "PATH_LOG", "PATH_TEMP", "TOKEN", "NETWORK_NAME", "ENV",
    "LOG_LEVEL", "LOG_LEVEL_FILE",
    "P2P_HOST", "P2P_PORT", "P2P_BAN_SECONDS", "P2P_MIN_NETWORK_REACH", "P2P_MAX_PEERS_SAME_SUBNET",
    "P2P_MAX_PEER_SEQUENTIAL_ERRORS", "P2P_RATE_LIMIT", "P2P_RATE_LIMIT_POST_TRANSACTIONS",
    "P2P_ALLOW_PRIVATE_IP_RANGES",
    "MAX_TRANSACTIONS_IN_POOL", "TRANSACTION_POOL_MAX_PER_SENDER", "TRANSACTION_POOL_MAX_PER_REQUEST",
    "API_HOST", "API_PORT", "API_DISABLED", "API_TRUST_PROXY", "API_RATE_LIMIT_DISABLED",
    "API_RATE_LIMIT_WHITELIST", "API_RATE_LIMIT_BLACKLIST", "API_RATE_LIMIT_USER_LIMIT",
    "API_RATE_LIMIT_USER_EXPIRES",
    "SERVICE_MANAGER", "SERVICE_UNIT",
];

/// The variables of the earlier node that have no counterpart, with the reason.
#[rustfmt::skip]
const REMOVED_VARIABLES: &[(&str, &str)] = &[
    ("P2P_PEER_VERIFIER_DEBUG_EXTRA", "the earlier peer verifier's debugging switch is gone"),
    ("RESET_DATABASE", "run `heartwood state clear` to clear the chain state"),
    ("RESET_POOL", "run `heartwood pool clear` to clear the pool"),
    ("NPM_REGISTRY", "there is no plugin manager"),
    ("VERSION", "the node knows its own version"),
    ("TRANSACTION_POOL_DISABLED", "the pool is always on"),
    ("SKIP_PEER_STATE_VERIFICATION", "a test switch of the earlier node, not honoured"),
    ("SKIP_BLOCKCHAIN_STARTED_CHECK", "a test switch of the earlier node, not honoured"),
    ("WALLET_SYNC_ENABLED", "the state keeps no wallet table to switch"),
    ("WEBHOOKS_ENABLED", "there are no webhooks: the indexer's event stream replaces them"),
    ("WEBHOOKS_HOST", "there are no webhooks: the indexer's event stream replaces them"),
    ("WEBHOOKS_PORT", "there are no webhooks: the indexer's event stream replaces them"),
    ("WEBHOOKS_TIMEOUT", "there are no webhooks: the indexer's event stream replaces them"),
    ("API_WS_DISABLED", "the API has no WebSocket dialect"),
    ("API_WS_GET_DISABLED", "the API has no WebSocket dialect"),
    ("API_WS_POST_DISABLED", "the API has no WebSocket dialect"),
    ("API_SSL", "the API serves plain HTTP: put it behind a reverse proxy that terminates TLS"),
    ("API_SSL_HOST", "the API serves plain HTTP: put it behind a reverse proxy that terminates TLS"),
    ("API_SSL_PORT", "the API serves plain HTTP: put it behind a reverse proxy that terminates TLS"),
    ("API_SSL_KEY", "the API serves plain HTTP: put it behind a reverse proxy that terminates TLS"),
    ("API_SSL_CERT", "the API serves plain HTTP: put it behind a reverse proxy that terminates TLS"),
    ("API_CACHE", "the API keeps no response cache"),
    ("API_LOG", "the API keeps no request log of its own"),
    ("API_SEMAPHORE_DISABLED", "the API has no request semaphore to switch"),
    ("API_ESTIMATED_TOTAL_COUNT", "the API counts from its own database"),
    ("DB_HOST", "the database is a local SQLite file, not a server"),
];

/// The package components of the earlier scope that have no counterpart, with the reason.
const REMOVED_PACKAGES: &[(&str, &str)] = &[
    (
        "webhooks",
        "there are no webhooks: the indexer's event stream replaces them",
    ),
    ("snapshots", "use `heartwood snapshot rollback`"),
];

/// The key files of the earlier node and the file that replaces each.
const OLD_FILES: &[&str] = &["delegates.json", "delegates-v2.json"];

/// The command-line options of the earlier node and the option that replaces each.
pub const OLD_FLAGS: &[(&str, &str)] = &[("--delegate", "--validator")];

/// The options of the package configuration of the earlier node and the option that replaces each.
pub const OLD_OPTIONS: &[(&str, &str)] = &[("minimumDelegateReach", "minimumValidatorReach")];

/// The keys of the signing record's files in the earlier layout and the key that replaces each.
/// A record file that carries one is refused, never read as the new key.
pub const OLD_RECORD_KEYS: &[(&str, &str)] = &[
    ("delegate", "validator"),
    ("nethash", "chainId and genesisHash"),
];

/// What to do about `key`, an option of a package in `app.json`, if it is an option of the earlier
/// node: the option to write instead. Nothing answers to the old option as an alias.
pub fn replacement_for_option(key: &str) -> Option<Renamed> {
    let (old, new) = OLD_OPTIONS.iter().find(|(old, _)| *old == key)?;
    Some(Renamed {
        old: (*old).to_owned(),
        replacement: Some((*new).to_owned()),
        reason: None,
    })
}

/// What to do about `key`, a key of a signing record file, if it is a key of the earlier layout:
/// the key to write instead.
pub fn replacement_for_record_key(key: &str) -> Option<Renamed> {
    let (old, new) = OLD_RECORD_KEYS.iter().find(|(old, _)| *old == key)?;
    Some(Renamed {
        old: (*old).to_owned(),
        replacement: Some((*new).to_owned()),
        reason: None,
    })
}

/// What to do about `arg`, one word of a command line, if it is an option of the earlier node
/// (`--delegate` or `--delegate=NAME`): the option to write instead. Nothing answers to the old
/// option as an alias.
pub fn replacement_for_flag(arg: &str) -> Option<Renamed> {
    let flag = arg.split_once('=').map_or(arg, |(flag, _)| flag);
    let (old, new) = OLD_FLAGS.iter().find(|(old, _)| *old == flag)?;
    Some(Renamed {
        old: (*old).to_owned(),
        replacement: Some((*new).to_owned()),
        reason: None,
    })
}

/// What to do about `name`, if it is a name of the earlier node: a variable of the table, a
/// package of the earlier scope, or an earlier key file.
pub fn replacement_for(name: &str) -> Option<Renamed> {
    if let Some(suffix) = name.strip_prefix(OLD_VARIABLE_PREFIX) {
        return variable(name, suffix);
    }
    if let Some(krate) = name.strip_prefix(OLD_SCOPE) {
        return Some(package(name, krate));
    }
    OLD_FILES.contains(&name).then(|| Renamed {
        old: name.to_owned(),
        replacement: Some(VALIDATORS_FILE.to_owned()),
        reason: None,
    })
}

fn variable(name: &str, suffix: &str) -> Option<Renamed> {
    let old = name.to_owned();
    if KEPT_VARIABLES.contains(&suffix) {
        let replacement = Some(format!("{VARIABLE_PREFIX}{suffix}"));
        return Some(Renamed {
            old,
            replacement,
            reason: None,
        });
    }
    let (_, reason) = REMOVED_VARIABLES.iter().find(|(key, _)| *key == suffix)?;
    Some(Renamed {
        old,
        replacement: None,
        reason: Some(reason),
    })
}

fn package(name: &str, krate: &str) -> Renamed {
    let old = name.to_owned();
    if let Some((_, reason)) = REMOVED_PACKAGES.iter().find(|(key, _)| *key == krate) {
        return Renamed {
            old,
            replacement: None,
            reason: Some(reason),
        };
    }
    Renamed {
        old,
        replacement: Some(format!("heartwood-{krate}")),
        reason: None,
    }
}

/// Refuse the first of `names` that is a name of the earlier node.
pub fn check_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<(), OldName> {
    match names.into_iter().find_map(replacement_for) {
        Some(renamed) => Err(OldName(renamed)),
        None => Ok(()),
    }
}

/// Refuse the first of `names`, the keys of the node's own environment file, that is a name of the
/// earlier node, or that has its prefix at all: nothing but the earlier node reads such a key, so
/// a key that is in neither table is a setting that would be silently dropped. (The process
/// environment is checked with [`check_names`]: other software may own `CORE_` variables there.)
pub fn check_file_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<(), OldName> {
    for name in names {
        if let Some(renamed) = replacement_for(name) {
            return Err(OldName(renamed));
        }
        if name.starts_with(OLD_VARIABLE_PREFIX) {
            return Err(OldName(Renamed {
                old: name.to_owned(),
                replacement: None,
                reason: Some(
                    "no setting of that name is read; the settings of this node are named HEARTWOOD_ followed by the rest of the name",
                ),
            }));
        }
    }
    Ok(())
}

/// Refuse a configuration directory that holds a key file of the earlier node.
pub fn check_config_dir(dir: &Path) -> Result<(), OldName> {
    let found = OLD_FILES
        .iter()
        .find(|name| std::fs::symlink_metadata(dir.join(name)).is_ok());
    match found.and_then(|name| replacement_for(name)) {
        Some(renamed) => Err(OldName(renamed)),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_environment_file_refuses_every_key_of_the_earlier_prefix_and_the_process_only_the_listed()
     {
        assert!(check_file_names(["CORE_NOT_A_SETTING"]).is_err());
        assert!(check_file_names(["CORE_P2P_PORT"]).is_err());
        assert!(check_file_names(["HEARTWOOD_P2P_PORT", "OTHER"]).is_ok());
        assert!(check_names(["CORE_COUNT"]).is_ok());
        let text = check_file_names(["CORE_COUNT"]).unwrap_err().to_string();
        assert!(text.starts_with("CORE_COUNT is no longer read: "), "{text}");
    }

    #[test]
    fn an_old_option_of_the_command_line_names_its_replacement() {
        for arg in ["--delegate", "--delegate=alice"] {
            let renamed = replacement_for_flag(arg).expect("an old option");
            assert_eq!(renamed.replacement.as_deref(), Some("--validator"));
            assert_eq!(
                renamed.to_string(),
                "--delegate is an old name: use --validator"
            );
        }
        assert_eq!(replacement_for_flag("--validator"), None);
        assert_eq!(replacement_for_flag("--validator=alice"), None);
        assert_eq!(replacement_for_flag("alice"), None);
    }

    #[test]
    fn an_old_option_of_a_package_names_its_replacement() {
        for (old, new) in OLD_OPTIONS {
            let renamed = replacement_for_option(old).expect("an old option");
            assert_eq!(renamed.replacement.as_deref(), Some(*new));
            assert_eq!(
                renamed.to_string(),
                format!("{old} is an old name: use {new}")
            );
            assert_eq!(replacement_for_option(new), None);
        }
        assert_eq!(replacement_for_option("minimumNetworkReach"), None);
    }

    #[test]
    fn an_old_key_of_a_signing_record_names_its_replacement() {
        for (old, new) in OLD_RECORD_KEYS {
            let renamed = replacement_for_record_key(old).expect("an old key");
            assert_eq!(
                renamed.to_string(),
                format!("{old} is an old name: use {new}")
            );
        }
        assert_eq!(replacement_for_record_key("validator"), None);
        assert_eq!(replacement_for_record_key("chainId"), None);
    }

    #[test]
    fn a_configuration_directory_with_an_old_key_file_is_refused_with_the_new_name() {
        let dir = std::env::temp_dir().join(format!("heartwood-oldfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(check_config_dir(&dir).is_ok());
        std::fs::write(dir.join("delegates.json"), b"x").unwrap();
        let text = check_config_dir(&dir).unwrap_err().to_string();
        assert!(text.contains("validators.json"), "{text}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// One test per old name: the name is refused, with the text that names its replacement or
    /// its reason, and the new name is not an old one.
    macro_rules! old_variables {
        ($($test:ident: $old:literal => use $new:literal;)*) => {$(
            #[test]
            fn $test() {
                let renamed = replacement_for($old).expect("an old name");
                assert_eq!(renamed.replacement.as_deref(), Some($new));
                assert_eq!(renamed.to_string(), format!("{} is an old name: use {}", $old, $new));
                assert_eq!(replacement_for($new), None);
                assert!(check_names([$old]).is_err());
            }
        )*};
        ($($test:ident: $old:literal => gone;)*) => {$(
            #[test]
            fn $test() {
                let renamed = replacement_for($old).expect("an old name");
                assert_eq!(renamed.replacement, None);
                let text = renamed.to_string();
                assert!(text.starts_with(concat!($old, " is no longer read: ")), "{text}");
                assert!(check_names([$old]).is_err());
            }
        )*};
    }

    mod kept {
        use super::*;

        old_variables! {
            path_data: "CORE_PATH_DATA" => use "HEARTWOOD_PATH_DATA";
            path_config: "CORE_PATH_CONFIG" => use "HEARTWOOD_PATH_CONFIG";
            path_cache: "CORE_PATH_CACHE" => use "HEARTWOOD_PATH_CACHE";
            path_log: "CORE_PATH_LOG" => use "HEARTWOOD_PATH_LOG";
            path_temp: "CORE_PATH_TEMP" => use "HEARTWOOD_PATH_TEMP";
            token: "CORE_TOKEN" => use "HEARTWOOD_TOKEN";
            network_name: "CORE_NETWORK_NAME" => use "HEARTWOOD_NETWORK_NAME";
            env: "CORE_ENV" => use "HEARTWOOD_ENV";
            log_level: "CORE_LOG_LEVEL" => use "HEARTWOOD_LOG_LEVEL";
            log_level_file: "CORE_LOG_LEVEL_FILE" => use "HEARTWOOD_LOG_LEVEL_FILE";
            p2p_host: "CORE_P2P_HOST" => use "HEARTWOOD_P2P_HOST";
            p2p_port: "CORE_P2P_PORT" => use "HEARTWOOD_P2P_PORT";
            p2p_ban_seconds: "CORE_P2P_BAN_SECONDS" => use "HEARTWOOD_P2P_BAN_SECONDS";
            p2p_min_network_reach: "CORE_P2P_MIN_NETWORK_REACH" => use "HEARTWOOD_P2P_MIN_NETWORK_REACH";
            p2p_max_peers_same_subnet: "CORE_P2P_MAX_PEERS_SAME_SUBNET" => use "HEARTWOOD_P2P_MAX_PEERS_SAME_SUBNET";
            p2p_max_peer_sequential_errors: "CORE_P2P_MAX_PEER_SEQUENTIAL_ERRORS" => use "HEARTWOOD_P2P_MAX_PEER_SEQUENTIAL_ERRORS";
            p2p_rate_limit: "CORE_P2P_RATE_LIMIT" => use "HEARTWOOD_P2P_RATE_LIMIT";
            p2p_rate_limit_post_transactions: "CORE_P2P_RATE_LIMIT_POST_TRANSACTIONS" => use "HEARTWOOD_P2P_RATE_LIMIT_POST_TRANSACTIONS";
            p2p_allow_private_ip_ranges: "CORE_P2P_ALLOW_PRIVATE_IP_RANGES" => use "HEARTWOOD_P2P_ALLOW_PRIVATE_IP_RANGES";
            max_transactions_in_pool: "CORE_MAX_TRANSACTIONS_IN_POOL" => use "HEARTWOOD_MAX_TRANSACTIONS_IN_POOL";
            pool_max_per_sender: "CORE_TRANSACTION_POOL_MAX_PER_SENDER" => use "HEARTWOOD_TRANSACTION_POOL_MAX_PER_SENDER";
            pool_max_per_request: "CORE_TRANSACTION_POOL_MAX_PER_REQUEST" => use "HEARTWOOD_TRANSACTION_POOL_MAX_PER_REQUEST";
            api_host: "CORE_API_HOST" => use "HEARTWOOD_API_HOST";
            api_port: "CORE_API_PORT" => use "HEARTWOOD_API_PORT";
            api_disabled: "CORE_API_DISABLED" => use "HEARTWOOD_API_DISABLED";
            api_trust_proxy: "CORE_API_TRUST_PROXY" => use "HEARTWOOD_API_TRUST_PROXY";
            api_rate_limit_disabled: "CORE_API_RATE_LIMIT_DISABLED" => use "HEARTWOOD_API_RATE_LIMIT_DISABLED";
            api_rate_limit_whitelist: "CORE_API_RATE_LIMIT_WHITELIST" => use "HEARTWOOD_API_RATE_LIMIT_WHITELIST";
            api_rate_limit_blacklist: "CORE_API_RATE_LIMIT_BLACKLIST" => use "HEARTWOOD_API_RATE_LIMIT_BLACKLIST";
            api_rate_limit_user_limit: "CORE_API_RATE_LIMIT_USER_LIMIT" => use "HEARTWOOD_API_RATE_LIMIT_USER_LIMIT";
            api_rate_limit_user_expires: "CORE_API_RATE_LIMIT_USER_EXPIRES" => use "HEARTWOOD_API_RATE_LIMIT_USER_EXPIRES";
            service_manager: "CORE_SERVICE_MANAGER" => use "HEARTWOOD_SERVICE_MANAGER";
            service_unit: "CORE_SERVICE_UNIT" => use "HEARTWOOD_SERVICE_UNIT";
        }
    }

    mod gone {
        use super::*;

        old_variables! {
            peer_verifier_debug: "CORE_P2P_PEER_VERIFIER_DEBUG_EXTRA" => gone;
            reset_database: "CORE_RESET_DATABASE" => gone;
            reset_pool: "CORE_RESET_POOL" => gone;
            npm_registry: "CORE_NPM_REGISTRY" => gone;
            version: "CORE_VERSION" => gone;
            pool_disabled: "CORE_TRANSACTION_POOL_DISABLED" => gone;
            skip_peer_state_verification: "CORE_SKIP_PEER_STATE_VERIFICATION" => gone;
            skip_blockchain_started_check: "CORE_SKIP_BLOCKCHAIN_STARTED_CHECK" => gone;
            wallet_sync_enabled: "CORE_WALLET_SYNC_ENABLED" => gone;
            webhooks_enabled: "CORE_WEBHOOKS_ENABLED" => gone;
            webhooks_host: "CORE_WEBHOOKS_HOST" => gone;
            webhooks_port: "CORE_WEBHOOKS_PORT" => gone;
            webhooks_timeout: "CORE_WEBHOOKS_TIMEOUT" => gone;
            api_ws_disabled: "CORE_API_WS_DISABLED" => gone;
            api_ws_get_disabled: "CORE_API_WS_GET_DISABLED" => gone;
            api_ws_post_disabled: "CORE_API_WS_POST_DISABLED" => gone;
            api_ssl: "CORE_API_SSL" => gone;
            api_ssl_host: "CORE_API_SSL_HOST" => gone;
            api_ssl_port: "CORE_API_SSL_PORT" => gone;
            api_ssl_key: "CORE_API_SSL_KEY" => gone;
            api_ssl_cert: "CORE_API_SSL_CERT" => gone;
            api_cache: "CORE_API_CACHE" => gone;
            api_log: "CORE_API_LOG" => gone;
            api_semaphore_disabled: "CORE_API_SEMAPHORE_DISABLED" => gone;
            api_estimated_total_count: "CORE_API_ESTIMATED_TOTAL_COUNT" => gone;
            db_host: "CORE_DB_HOST" => gone;
        }
    }

    /// One test per component package of the earlier scope.
    macro_rules! old_packages {
        ($($test:ident: $krate:literal => $new:literal;)*) => {$(
            #[test]
            fn $test() {
                let old = concat!("@solar-network/", $krate);
                let renamed = replacement_for(old).expect("an old name");
                assert_eq!(renamed.replacement.as_deref(), Some($new));
                assert_eq!(renamed.to_string(), format!("{old} is an old name: use {}", $new));
                assert_eq!(replacement_for($new), None);
            }
        )*};
    }

    mod packages {
        use super::*;

        old_packages! {
            logger: "logger" => "heartwood-logger";
            state: "state" => "heartwood-state";
            database: "database" => "heartwood-database";
            transactions: "transactions" => "heartwood-transactions";
            pool: "pool" => "heartwood-pool";
            p2p: "p2p" => "heartwood-p2p";
            blockchain: "blockchain" => "heartwood-blockchain";
            api: "api" => "heartwood-api";
            forger: "forger" => "heartwood-forger";
        }

        #[test]
        fn the_removed_components_say_why() {
            for krate in ["webhooks", "snapshots"] {
                let renamed = replacement_for(&format!("@solar-network/{krate}")).unwrap();
                assert_eq!(renamed.replacement, None);
                assert!(renamed.reason.is_some(), "{krate}");
            }
        }

        #[test]
        fn a_crate_the_table_does_not_list_still_gets_its_new_name() {
            let renamed = replacement_for("@solar-network/anything").unwrap();
            assert_eq!(renamed.replacement.as_deref(), Some("heartwood-anything"));
        }

        #[test]
        fn the_component_table_is_the_new_names() {
            for (krate, name) in COMPONENTS {
                assert_eq!(name, format!("heartwood-{krate}"));
                assert_eq!(replacement_for(name), None);
            }
        }
    }

    #[test]
    fn the_earlier_key_files_name_validators_json() {
        for old in OLD_FILES {
            let renamed = replacement_for(old).unwrap();
            assert_eq!(renamed.replacement.as_deref(), Some(VALIDATORS_FILE));
            assert_eq!(
                renamed.to_string(),
                format!("{old} is an old name: use validators.json")
            );
        }
        assert_eq!(replacement_for(VALIDATORS_FILE), None);
    }

    #[test]
    fn a_configuration_directory_with_an_earlier_key_file_is_refused() {
        let dir = std::env::temp_dir().join(format!("heartwood-names-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(check_config_dir(&dir), Ok(()));
        std::fs::write(dir.join(VALIDATORS_FILE), "").unwrap();
        assert_eq!(check_config_dir(&dir), Ok(()));
        for old in OLD_FILES {
            std::fs::write(dir.join(old), "").unwrap();
            let error = check_config_dir(&dir).unwrap_err();
            assert!(error.to_string().contains(old), "{error}");
            assert!(error.to_string().contains("validators.json"), "{error}");
            std::fs::remove_file(dir.join(old)).unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn names_of_the_new_node_and_unrelated_names_pass() {
        assert_eq!(
            check_names([
                "PATH",
                "HEARTWOOD_P2P_PORT",
                "CORES",
                "COREDUMP",
                "CORE_UNKNOWN"
            ]),
            Ok(())
        );
        assert_eq!(replacement_for("HEARTWOOD_P2P_PORT"), None);
        // A variable with the old prefix that the earlier node never read is not claimed.
        assert_eq!(replacement_for("CORE_UNKNOWN"), None);
    }
}
