//! The configuration of both roles, read before anything starts: the token and the network (the
//! flags, else `config.json`, which never overrides a flag), the directories (`HEARTWOOD_PATH_*`), the
//! environment (`.env` files), the role's profile of `app.json` as compiled-in components, the
//! components' options and the crypto files; a relay also reads `peers.json`, which a forger
//! needs no more than it needs a store ([`RelayConfig`], [`ForgerConfig`]). A forger's profile may
//! hold only the logger, the transactions and the forger, and must hold the forger.
//!
//! What the relay does not honour, it names in [`RelayConfig::warnings`]: the reference's test
//! and skip variables, the API's cache and request log and the state's wallet table
//! (`HEARTWOOD_API_CACHE`, `HEARTWOOD_API_LOG`, `HEARTWOOD_WALLET_SYNC_ENABLED`), a profile's `flags` and an
//! `app.js`, the forger and snapshot components in a relay's profile, enabled webhooks, the
//! state's options (its saved states, caches and wallet table), and option keys that no component
//! knows.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use heartwood_kernel::config::crypto::{self, CryptoFiles};
use heartwood_kernel::config::embedded;
use heartwood_kernel::config::merge::deep_merge;
use heartwood_kernel::config::names;
use heartwood_kernel::config::{Env, PeersFile, Role, app, env, peers};
use heartwood_kernel::paths::{Paths, resolve_paths};
use serde_json::{Map, Value, json};

use heartwood_cli::instance::check_name;
use heartwood_crypto::transactions::registry::SeedbedFeature;
use heartwood_p2p::P2pOptions;

use crate::app::RelayError;
use crate::commands::forger::ForgerRun;
use crate::commands::relay::RelayRun;
use crate::unlock::Unlocker;

/// The feature switches of the asset release whose rules this build does not apply in full: a node
/// does not start on milestones that turn one on. The group that builds the last rule of a feature
/// removes its switch from this list, once every rule of the feature is built and tested, and with
/// the last one the refusal goes.
/// Out of the list: `seedbed.assets`, `seedbed.timeLocks`, `seedbed.htlc`, `seedbed.swaps`.
/// The list stays, empty, so that a switch added to the release later has its place.
pub const UNBUILT_SEEDBED_FEATURES: [SeedbedFeature; 0] = [];

/// Refuse the start of a node whose `milestones` turn on a feature switch of the asset release
/// that this build does not apply ([`UNBUILT_SEEDBED_FEATURES`]), naming the switch and the height
/// of the entry that turns it on. The loader, the configuration checks and the vectors read the
/// switches as before; only the start of the relay, the core role, the indexer and the forger is
/// refused, and a file that turns none of them on starts as before. It is a refusal of the start,
/// not a rule of the loader or of the chain.
pub fn refuse_unbuilt_seedbed_at_start(
    milestones: &heartwood_crypto::Milestones,
) -> Result<(), String> {
    refuse_seedbed_features(milestones, &UNBUILT_SEEDBED_FEATURES)
}

/// [`refuse_unbuilt_seedbed_at_start`] for the switches `unbuilt`: the first entry, in height
/// order, that turns one of them on, and the first of them it turns on in the order of `unbuilt`.
/// The message is one literal, so that the doctor's drift test finds its template in it.
pub fn refuse_seedbed_features(
    milestones: &heartwood_crypto::Milestones,
    unbuilt: &[SeedbedFeature],
) -> Result<(), String> {
    for entry in milestones.entries() {
        let turned_on = entry.values.seedbed_features();
        if let Some(feature) = (unbuilt.iter()).find(|feature| feature.is_on(&turned_on)) {
            return Err(format!(
                "milestones.json sets {} to true at height {}: not supported by this build",
                feature.key(),
                entry.height
            ));
        }
    }
    Ok(())
}

/// The crypto files of the network `network` that the directory `dir` holds: a development
/// network reads its four files from the directory; the public test network and mainnet are
/// embedded in a release, which carries no genesis for them until they start (the start is refused,
/// naming the network), and a file of the directory that is not the release's is refused; any other
/// name is no network a node starts on. The kernel's `embedded-test` profile stands in
/// for an embedded network in the tests.
pub fn load_crypto(network: &str, dir: &Path) -> Result<CryptoFiles, String> {
    let read = |file: &'static str| match std::fs::read_to_string(dir.join(file)) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("cannot read {file}: {error}")),
    };
    let [network_file, milestones_file, genesis_file, exceptions_file] = crypto::FILES;
    let held = crypto::CryptoTexts {
        network: read(network_file)?,
        milestones: read(milestones_file)?,
        genesis: read(genesis_file)?,
        exceptions: read(exceptions_file)?,
    };
    let texts = embedded::resolve(network, &held).map_err(|error| error.to_string())?;
    crypto::parse(&texts).map_err(|error| error.to_string())
}

/// The release checkpoint of the network `network` (`checkpoint.json`, optional; `None` without
/// one): a development network reads it from the crypto directory `dir`; an embedded network
/// carries it in the release, and a copy in `dir` must hold the same bytes (a copy beside an
/// embedded network that carries none is refused).
pub fn load_checkpoint(
    network: &str,
    dir: &Path,
) -> Result<Option<heartwood_crypto::Checkpoint>, String> {
    let held = crypto::read_checkpoint(dir).map_err(|error| error.to_string())?;
    let text = embedded::resolve_checkpoint(network, held.as_deref())
        .map_err(|error| error.to_string())?;
    crypto::parse_checkpoint(text.as_deref()).map_err(|error| error.to_string())
}

/// [`load_crypto`] over the configuration directory `config`, and the check of the genesis
/// manifest beside its `crypto` directory when one is there (`crypto::check_manifest`): every role
/// that loads `milestones.json` refuses a manifest that records other milestones.
pub fn load_node_crypto(network: &str, config: &Path) -> Result<CryptoFiles, String> {
    let files = load_crypto(network, &config.join("crypto"))?;
    crypto::check_manifest(config, &files).map_err(|error| error.to_string())?;
    Ok(files)
}

/// A component the relay knows by its package name, in the rank order the relay starts them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Package {
    /// `heartwood-database`.
    Database,
    /// `heartwood-state`.
    State,
    /// `heartwood-transactions`.
    Transactions,
    /// `heartwood-pool`.
    Pool,
    /// `heartwood-p2p`.
    P2p,
    /// `heartwood-blockchain`.
    Blockchain,
    /// `heartwood-api`, which a relay may leave out.
    Api,
    /// `heartwood-logger`: the relay always logs, with these options when listed.
    Logger,
    /// `heartwood-forger`: never started by a relay (a warning).
    Forger,
    /// `heartwood-indexer`: started by the indexer role only.
    Indexer,
}

impl Package {
    /// Every package, in rank order.
    pub const ALL: [Package; 10] = [
        Package::Database,
        Package::State,
        Package::Transactions,
        Package::Pool,
        Package::P2p,
        Package::Blockchain,
        Package::Api,
        Package::Logger,
        Package::Forger,
        Package::Indexer,
    ];

    /// Whether a relay cannot run without the component: the database, the state, the
    /// transactions, the pool, the peer-to-peer network and the blockchain.
    pub fn required(self) -> bool {
        self <= Package::Blockchain
    }

    /// The package's name and the option keys its defaults and schema know.
    #[rustfmt::skip]
    fn describe(self) -> (&'static str, &'static [&'static str]) {
        match self {
            Package::Database => ("database", &["apiConnectionTimeout", "connection"]),
            Package::State => ("state", &["maxSavedStates", "maxSavedStateAge", "savedStatesPath", "storage", "walletSync"]),
            Package::Transactions => ("transactions", &[]),
            Package::Pool => ("pool", &["enabled", "storage", "maxTransactionsInPool", "maxTransactionsPerSender", "allowedSenders", "maxTransactionsPerRequest", "maxTransactionAge", "workerPool"]),
            Package::P2p => ("p2p", &["server", "minimumVersions", "minimumNetworkReach", "verifyTimeout", "getBlocksTimeout", "maxSameSubnetPeers", "maxPeersPerSubnet", "maxSubnetConnections", "maxSubnetHandshakes", "maxAddressConnections", "maxInboundConnections", "reservedInboundConnections", "pinnedPeers", "hiddenPeers", "maxPeerSequentialErrors", "whitelist", "blacklist", "remoteAccess", "dns", "ntp", "rateLimit", "rateLimitPostTransactions", "networkStart", "disableDiscovery", "skipDiscovery", "ignoreMinimumNetworkReach", "minimumValidatorReach", "finalityConflictDisconnectSeconds", "relayRole", "sentries", "idleAfterHelloSeconds"]),
            Package::Blockchain => ("blockchain", &["databaseRollback", "missedBlocksLookback", "networkStart"]),
            Package::Api => ("api", &["server", "plugins", "options"]),
            Package::Logger => ("logger", &["emojify", "levels", "fileRotator"]),
            Package::Forger => ("forger", &["relays", "delay", "localAddress"]),
            Package::Indexer => ("indexer", &["server", "options"]),
        }
    }

    /// The package's name, such as `heartwood-api`.
    pub fn name(self) -> String {
        format!("heartwood-{}", self.describe().0)
    }

    /// The package named `name`, if the relay knows it.
    pub fn named(name: &str) -> Option<Package> {
        Package::ALL
            .into_iter()
            .find(|package| package.name() == name)
    }
}

/// The relay's configuration.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// The token of the node's directories.
    pub token: String,
    /// The network's name.
    pub network: String,
    /// The node's directories.
    pub paths: Paths,
    /// The node's environment.
    pub env: Env,
    /// The listed components the relay starts (the logger aside), in rank order.
    pub components: Vec<Package>,
    /// Each listed component's options: the entry's options over the command line's.
    pub entries: BTreeMap<Package, Value>,
    /// `peers.json`.
    pub peers: PeersFile,
    /// The crypto files.
    pub crypto: CryptoFiles,
    /// The release checkpoint of the network, when it has one.
    pub checkpoint: Option<heartwood_crypto::Checkpoint>,
    /// What the relay does not honour, for the start's warnings.
    pub warnings: Vec<String>,
    /// The core role's statements for its forger's first start (`core run`): as
    /// [`ForgerConfig::first_start_without_record`]; false for every other role.
    pub first_start_without_record: bool,
    /// As [`ForgerConfig::never_signed`]; none for every other role.
    pub never_signed: Option<Vec<String>>,
}

/// The variables of the earlier node's test paths that the start still reads and does not
/// honour: an environment named `test`. (The other variables of the earlier node are refused by
/// the loader with the new name or the reason they are gone.)
const UNHONOURED: [&str; 2] = ["HEARTWOOD_ENV", "NODE_ENV"];

/// The forger's component name in `app.json`.
pub const FORGER_PACKAGE: &str = "heartwood-forger";

impl RelayConfig {
    /// The configuration of a relay run with the flags `run`, over the process's variables
    /// `process`, for the user whose home directory is `home`, in the working directory `cwd`.
    pub fn load(
        run: &RelayRun,
        process: &[(String, String)],
        home: &Path,
        cwd: &Path,
    ) -> Result<RelayConfig, RelayError> {
        RelayConfig::load_as(Role::Relay, run, process, home, cwd)
    }

    /// The configuration of the relay side of `role` (the relay, or the core role, whose profile
    /// also lists the forger), run with the flags `run`.
    pub fn load_as(
        role: Role,
        run: &RelayRun,
        process: &[(String, String)],
        home: &Path,
        cwd: &Path,
    ) -> Result<RelayConfig, RelayError> {
        let config = |error: String| RelayError::Config(error);
        let flags = (run.token.as_deref(), run.network.as_deref());
        let base = Base::load(role, flags, run.env.as_deref(), (process, home, cwd));
        let Base {
            token,
            network,
            paths,
            env,
            app,
            mut warnings,
        } = base.map_err(config)?;
        let (mut components, mut entries) = (Vec::new(), BTreeMap::new());
        for plugin in &app.plugins {
            let package = Package::named(&plugin.package);
            let package = package.ok_or_else(|| {
                config(format!(
                    "unknown package {:?} in the {} profile of app.json",
                    plugin.package,
                    role.profile()
                ))
            })?;
            check_keys(package, &plugin.options, &mut warnings).map_err(config)?;
            // Options the p2p package refuses are refused later, where they are read.
            let p2p = (package == Package::P2p).then(|| P2pOptions::from_json(&plugin.options));
            if let Some(Ok(p2p)) = p2p {
                warnings.extend(p2p.warnings);
            }
            // The core role's forger links to the core's own relay on loopback.
            let linked =
                (role == Role::Core && package == Package::Forger).then_some(&plugin.options);
            for key in ["relays", "localAddress"] {
                if linked.and_then(|options| options.get(key)).is_some() {
                    warnings.push(format!("the {} option {key} is not read by the core role: its forger links to the core's own relay", package.name()));
                }
            }
            entries.insert(
                package,
                deep_merge(&cli_options(run, package), &plugin.options),
            );
            if package <= Package::Api && !components.contains(&package) {
                components.push(package);
            }
        }
        components.sort();
        // The indexer keeps no pool: its node thread has none and it takes no transaction.
        let needed = |p: &Package| p.required() && !(role == Role::Indexer && *p == Package::Pool);
        let mut missing = Package::ALL.into_iter().filter(needed);
        if let Some(missing) = missing.find(|package| !components.contains(package)) {
            return Err(config(format!(
                "the {} profile of app.json has no {}",
                role.profile(),
                missing.name()
            )));
        }
        let forger_aside = entries.contains_key(&Package::Forger) && role != Role::Core;
        if forger_aside {
            warnings.push(format!(
                "{} is not started by a relay",
                Package::Forger.name()
            ));
        }
        if entries.contains_key(&Package::Indexer) && role != Role::Indexer {
            warnings.push(format!(
                "{} is not started by a relay",
                Package::Indexer.name()
            ));
        }
        // The indexer follows the one relay its operator lists, so it reads the directory's
        // `peers.json` only: the release's seeds are for the roles that join the network at large.
        let peers = match role {
            Role::Indexer => peers::load(&paths.config),
            _ => peers::load_for(&network, &paths.config),
        }
        .map_err(|error| config(error.to_string()))?;
        heartwood_p2p::seeds::check_sources(&peers.sources)
            .map_err(|error| config(error.to_string()))?;
        let crypto = load_node_crypto(&network, &paths.config).map_err(config)?;
        let checkpoint = load_checkpoint(&network, &paths.config.join("crypto")).map_err(config)?;
        Ok(RelayConfig {
            token,
            network,
            paths,
            env,
            components,
            entries,
            peers,
            crypto,
            checkpoint,
            warnings,
            first_start_without_record: false,
            never_signed: None,
        })
    }

    /// The forger side of a core role's configuration: its profile's forger entry (none when the
    /// profile lists no forger), the logger's options and the same directories, environment and
    /// crypto files.
    pub fn forger(&self) -> Option<ForgerConfig> {
        let forger = self.entries.get(&Package::Forger)?.clone();
        let app = app::AppConfig {
            plugins: Vec::new(),
            ignored: Vec::new(),
        };
        Some(ForgerConfig {
            base: Base {
                token: self.token.clone(),
                network: self.network.clone(),
                paths: self.paths.clone(),
                env: self.env.clone(),
                app,
                warnings: Vec::new(),
            },
            logger: self.entry(Package::Logger),
            forger,
            crypto: self.crypto.clone(),
            passphrase_file: None,
            unlock: None,
            first_start_without_record: self.first_start_without_record,
            never_signed: self.never_signed.clone(),
        })
    }

    /// The options of `package` as the node gives them to the component: `{}` when unlisted.
    pub fn entry(&self, package: Package) -> Value {
        self.entries
            .get(&package)
            .cloned()
            .unwrap_or_else(|| json!({}))
    }

    /// Whether the state is to be replayed from the genesis block (the reference's
    /// `clear-saved-states.lock` in the temp directory, which a start then removes).
    pub fn replay_marker(&self) -> PathBuf {
        self.paths.temp.join("clear-saved-states.lock")
    }

    /// The marker that clears the pool's storage when the pool opens.
    pub fn pool_marker(&self) -> PathBuf {
        self.paths.temp.join("clear-pool.lock")
    }
}

/// What both roles read first: the token and the network (the flags, each missing one from
/// `config.json` in `HEARTWOOD_PATH_CONFIG`, else in the network's configuration directory; the token
/// `heartwood` by default), the directories, the environment, the role's profile of `app.json`, the
/// warnings of what neither role reads or honours.
#[derive(Debug, Clone)]
pub struct Base {
    /// The token of the node's directories.
    pub token: String,
    /// The network's name.
    pub network: String,
    /// The node's directories.
    pub paths: Paths,
    /// The node's environment.
    pub env: Env,
    /// The role's profile of `app.json`.
    pub app: app::AppConfig,
    /// What the process does not read or honour, for the start's warnings.
    pub warnings: Vec<String>,
}

impl Base {
    /// The base of `role` with the flags `(token, network)` and `env_name`, over the process's
    /// variables, home directory and working directory.
    pub fn load(
        role: Role,
        (token, network): (Option<&str>, Option<&str>),
        env_name: Option<&str>,
        (process, home, cwd): (&[(String, String)], &Path, &Path),
    ) -> Result<Base, String> {
        let lookup = |name: &str| process.iter().find(|(key, _)| key == name).map(|(_, v)| v);
        let (mut token, mut network) = (token.map(str::to_owned), network.map(str::to_owned));
        if token.is_none() || network.is_none() {
            let candidates = heartwood_cli::instance::config_paths(
                token
                    .as_deref()
                    .unwrap_or(heartwood_cli::instance::DEFAULT_TOKEN),
                network.as_deref(),
                &|name| lookup(name).cloned(),
                home,
                cwd,
            );
            // A broken file is refused with its path and reason, as the command line refuses it.
            let read = heartwood_cli::instance::read_config(&candidates);
            let (named_token, named_network) = read.map_err(|error| error.to_string())?;
            token = token.or(named_token);
            let config = heartwood_cli::instance::config_read(&candidates);
            let missing = heartwood_cli::errors::InstanceError::MissingNetwork { config };
            network = Some(network.or(named_network).ok_or(missing.to_string())?);
        }
        let token = token.unwrap_or_else(|| "heartwood".into());
        // Given by its flag, or found above.
        let network = network.unwrap_or_default();
        let named = check_name("token", &token).and_then(|()| check_name("network", &network));
        named.map_err(|error| error.to_string())?;
        let paths = resolve_paths(&token, &network, &|name| lookup(name).cloned(), home, cwd);
        // The reference's process has these set when its `.env` files and its components'
        // defaults are read.
        let dirs = [
            ("CONFIG", &paths.config),
            ("DATA", &paths.data),
            ("CACHE", &paths.cache),
        ];
        let dirs = dirs
            .into_iter()
            .chain([("LOG", &paths.log), ("TEMP", &paths.temp)]);
        let mut vars: Vec<(String, String)> = process.to_vec();
        vars.extend(
            dirs.map(|(kind, dir)| (format!("HEARTWOOD_PATH_{kind}"), dir.display().to_string())),
        );
        let env_name = env_name.unwrap_or("production").to_owned();
        vars.extend([
            ("HEARTWOOD_TOKEN".into(), token.clone()),
            ("HEARTWOOD_NETWORK_NAME".into(), network.clone()),
        ]);
        vars.push(("HEARTWOOD_ENV".into(), env_name));
        let text = |error: &dyn std::fmt::Display| error.to_string();
        let env = env::load(&paths.config, home, &token, vars).map_err(|e| text(&e))?;
        let app = app::load(&paths.config, role).map_err(|e| text(&e))?;
        let ignored = app.ignored.iter().map(|what| format!("{what} is not read"));
        let mut warnings: Vec<String> = ignored.collect();
        warnings.extend(env.unread().iter().cloned());
        // A variable is set as the reference reads it; an environment's name only when `test`.
        let asked = |name: &&str| {
            env.is_set(name) && (!name.ends_with("_ENV") || env.get(name) == Some("test"))
        };
        let unhonoured = UNHONOURED.iter().filter(|name| asked(name));
        warnings.extend(unhonoured.map(|name| format!("{name} is not honoured")));
        Ok(Base {
            token,
            network,
            paths,
            env,
            app,
            warnings,
        })
    }
}

/// The forger's configuration.
#[derive(Debug, Clone)]
pub struct ForgerConfig {
    /// What every role reads.
    pub base: Base,
    /// The logger's options (`{}` when unlisted).
    pub logger: Value,
    /// The forger's options.
    pub forger: Value,
    /// The crypto files.
    pub crypto: CryptoFiles,
    /// The file that holds the passphrase of the forger's encrypted key files (`--passphrase-file`);
    /// none: the passphrase is typed at the terminal.
    pub passphrase_file: Option<PathBuf>,
    /// The passphrase shared with the rest of the process, when the process holds more than the
    /// forger (the core role); none: the forger gets its own from `passphrase_file` or the terminal.
    pub unlock: Option<Arc<Unlocker>>,
    /// Whether a validator with no signing record is rebuilt from the chain
    /// (`--first-start-without-record`).
    pub first_start_without_record: bool,
    /// The validators said never to have signed (`--never-signed`): none given, the addresses
    /// named, or every held validator when the flag has no address.
    pub never_signed: Option<Vec<String>>,
}

impl ForgerConfig {
    /// The configuration of a forger run with the flags `run`, over the process's variables
    /// `process`, for the user whose home directory is `home`, in the working directory `cwd`.
    pub fn load(
        run: &ForgerRun,
        process: &[(String, String)],
        home: &Path,
        cwd: &Path,
    ) -> Result<ForgerConfig, String> {
        let flags = (run.token.as_deref(), run.network.as_deref());
        let mut base = Base::load(
            Role::Forger,
            flags,
            run.env.as_deref(),
            (process, home, cwd),
        )?;
        let entry = |name: &str| {
            let mut plugins = base.app.plugins.iter();
            plugins
                .find(|plugin| plugin.package == name)
                .map(|plugin| plugin.options.clone())
        };
        let known = ["heartwood-logger", "heartwood-transactions", FORGER_PACKAGE];
        if let Some(other) = (base.app.plugins.iter()).find(|p| !known.contains(&&*p.package)) {
            let other = &other.package;
            return Err(format!(
                "the forger profile of app.json lists {other:?}: a forger runs only the logger, the transactions and the forger"
            ));
        }
        let forger = entry(FORGER_PACKAGE);
        let forger = forger.ok_or(format!(
            "the forger profile of app.json has no {FORGER_PACKAGE}"
        ))?;
        let logger = entry("heartwood-logger").unwrap_or_else(|| json!({}));
        check_keys(Package::Logger, &logger, &mut base.warnings)?;
        check_keys(Package::Forger, &forger, &mut base.warnings)?;
        let crypto = load_node_crypto(&base.network, &base.paths.config)?;
        Ok(ForgerConfig {
            base,
            logger,
            forger,
            crypto,
            passphrase_file: run.passphrase_file.clone(),
            unlock: None,
            first_start_without_record: run.first_start_without_record,
            never_signed: run.never_signed.clone(),
        })
    }
}

/// Check the keys of `options`, the entry of `package`: a key under its earlier name stops the
/// start with the name to use; one the package does not know is a warning.
fn check_keys(package: Package, options: &Value, warnings: &mut Vec<String>) -> Result<(), String> {
    let (name, known) = (package.name(), package.describe().1);
    // A devnet node's addressing is a p2p option of the devnet commands' own.
    let devnet = |key: &str| cfg!(feature = "devnet") && package == Package::P2p && key == "devnet";
    for key in options.as_object().into_iter().flat_map(Map::keys) {
        if let Some(renamed) = names::replacement_for_option(key) {
            return Err(format!("the {name} option {renamed}"));
        }
        // The state's options are the reference's saved states, caches and wallet table.
        let what = match known.contains(&key.as_str()) || devnet(key) {
            false => "is not known and is not read",
            true if package == Package::State => "is not read by this relay",
            true => continue,
        };
        warnings.push(format!("the {name} option {key} {what}"));
    }
    Ok(())
}

/// The options the command line gives `package`, as the reference's `relay:run` gives them:
/// `networkStart` to the blockchain, and the discovery flags (`--launchMode seed` skips the
/// discovery and the minimum reach) to the peer-to-peer network.
fn cli_options(run: &RelayRun, package: Package) -> Value {
    let seed = run.launch_mode.as_deref() == Some("seed");
    let flags: &[(&str, bool)] = match package {
        Package::Blockchain => &[("networkStart", run.network_start)],
        Package::P2p => &[
            ("networkStart", run.network_start),
            ("disableDiscovery", run.disable_discovery),
            ("skipDiscovery", run.skip_discovery || seed),
            (
                "ignoreMinimumNetworkReach",
                run.ignore_minimum_network_reach || seed,
            ),
        ],
        _ => &[],
    };
    let set = flags
        .iter()
        .filter(|(_, on)| *on)
        .map(|(key, _)| ((*key).to_owned(), Value::Bool(true)));
    Value::Object(set.collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::testing::Scratch;
    use std::fs;

    fn write(dir: &Path, file: &str, text: &str) {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join(file), text).unwrap();
    }

    #[test]
    fn the_public_networks_do_not_start_until_a_release_carries_their_genesis() {
        let dir = Scratch::new("embedded-public");
        let refused = load_crypto("mainnet", dir.path()).unwrap_err();
        assert!(
            refused.contains("mainnet") && refused.contains("has not started"),
            "{refused}"
        );
    }

    #[test]
    fn the_embedded_testnet_loads_with_pinned_genesis_and_delayed_rewards() {
        let dir = Scratch::new("embedded-testnet");
        write(dir.path(), "genesisBlock.json", "{}");
        write(dir.path(), "exceptions.json", "{}");
        let files = load_crypto("testnet", dir.path()).expect("testnet loads from embedded config");
        assert_eq!(files.network.name, "testnet");
        assert_eq!(files.network.chain_id, 17668);
        assert_eq!(
            files.network.genesis_hash.map(hex::encode),
            Some("355df584875be7a1f2d5c581afc3e6cb161e70fc9ea114922336139c16a9f454".to_owned())
        );
        assert_eq!(files.milestones.at(1).active_validators, Some(53));
        assert_eq!(files.milestones.at(1).reward_secondary, Some(0));
        assert_eq!(
            files.milestones.at(32437).reward_secondary,
            Some(1_800_000_000_000_000_000)
        );
    }

    #[test]
    fn a_name_that_is_neither_a_development_network_nor_an_embedded_one_is_refused() {
        let dir = Scratch::new("embedded-unknown");
        for network in ["main", "devnetx", "mainnet-2"] {
            let refused = load_crypto(network, dir.path()).unwrap_err();
            assert!(
                refused.contains("not a network this release starts on"),
                "{refused}"
            );
        }
    }

    #[test]
    fn a_development_network_reads_its_four_files_from_the_directory() {
        let genesis = crate::app::testing::genesis(5);
        let dir = Scratch::new("embedded-devnet");
        let tree = dir.path().join("crypto");
        write(
            &tree,
            "network.json",
            &genesis.network.to_json().to_string(),
        );
        write(&tree, "milestones.json", &genesis.milestones_text);
        write(&tree, "genesisBlock.json", "{}");
        write(&tree, "exceptions.json", "{}");
        let files = load_crypto("devnet", &tree).unwrap();
        assert_eq!(files.network.name, "devnet");
        // A file missing is named.
        fs::remove_file(tree.join("milestones.json")).unwrap();
        let refused = load_crypto("devnet", &tree).unwrap_err();
        assert!(refused.contains("milestones.json"), "{refused}");
    }

    #[test]
    fn the_embedded_test_profile_loads_with_the_directorys_genesis_and_exceptions_only() {
        let dir = Scratch::new("embedded-profile");
        write(dir.path(), "genesisBlock.json", "{}");
        write(dir.path(), "exceptions.json", "{}");
        let files = load_crypto("embedded-test", dir.path()).expect("the profile loads");
        assert_eq!(files.network.name, "embedded-test");
        assert_eq!(files.milestones.at(1).active_validators, Some(1));
    }

    /// The configuration of a relay of `network` over the tree `tree`.
    fn relay_of(
        tree: &crate::app::testing::Tree,
        network: &str,
    ) -> Result<RelayConfig, crate::app::RelayError> {
        role_of(tree, network, Role::Relay)
    }

    /// The configuration of the process of `role` on `network` over the tree `tree`.
    fn role_of(
        tree: &crate::app::testing::Tree,
        network: &str,
        role: Role,
    ) -> Result<RelayConfig, crate::app::RelayError> {
        let vars: Vec<(String, String)> = ["CONFIG", "DATA", "CACHE", "LOG", "TEMP"]
            .iter()
            .map(|kind| {
                let dir = tree.config().parent().unwrap().join(kind.to_lowercase());
                (format!("HEARTWOOD_PATH_{kind}"), dir.display().to_string())
            })
            .collect();
        let run = crate::commands::relay::RelayRun {
            token: Some("t".into()),
            network: Some(network.into()),
            ..crate::commands::relay::RelayRun::default()
        };
        let root = tree.config().parent().unwrap().to_path_buf();
        RelayConfig::load_as(role, &run, &vars, &root.join("home"), &root)
    }

    #[test]
    fn an_embedded_network_starts_on_its_built_in_seeds_without_a_peers_file() {
        let tree = crate::app::testing::Tree::new("embedded-seeds");
        let crypto = tree.config().join("crypto");
        fs::remove_file(crypto.join("network.json")).unwrap();
        fs::remove_file(crypto.join("milestones.json")).unwrap();
        fs::remove_file(tree.config().join("peers.json")).unwrap();
        let config = relay_of(&tree, "embedded-test").expect("the profile starts");
        assert_eq!(config.crypto.network.name, "embedded-test");
        let ips: Vec<_> = config.peers.list.iter().map(|p| p.ip.as_str()).collect();
        assert_eq!(ips, ["203.0.113.20"]);
        // The operator's own peers follow the release's.
        tree.peers(&[serde_json::json!({"ip": "203.0.113.77", "port": 27668})]);
        let config = relay_of(&tree, "embedded-test").unwrap();
        let ips: Vec<_> = config.peers.list.iter().map(|p| p.ip.as_str()).collect();
        assert_eq!(ips, ["203.0.113.20", "203.0.113.77"]);
    }

    /// An embedded tree with the release's seeds and no network files of its own.
    fn embedded_tree(name: &str) -> crate::app::testing::Tree {
        let tree = crate::app::testing::Tree::new(name);
        let crypto = tree.config().join("crypto");
        fs::remove_file(crypto.join("network.json")).unwrap();
        fs::remove_file(crypto.join("milestones.json")).unwrap();
        // The same components under the core's, the relay's and the indexer's profiles.
        let package = |name: &str| json!({"package": format!("heartwood-{name}")});
        let plugins = json!([
            package("logger"),
            package("state"),
            package("database"),
            package("transactions"),
            package("pool"),
            package("p2p"),
            package("blockchain"),
        ]);
        let app = json!({
            "core": {"plugins": plugins}, "relay": {"plugins": plugins},
            "forger": {"plugins": []}, "indexer": {"plugins": plugins},
        });
        write(&tree.config(), "app.json", &app.to_string());
        tree
    }

    /// The relay and the indexer of one host from the published template: the indexer is an
    /// instance of its own (another token), its `.env` is the template's, with the network's P2P
    /// port, and its P2P listener must not take the relay's port.
    #[test]
    fn the_templates_indexer_listens_for_peers_on_another_port_than_its_relay() {
        for (network, relay_port, indexer_port) in
            [("devnet", 27_668, 27_671), ("testnet", 17_668, 17_671)]
        {
            let tree = crate::app::testing::Tree::new(&format!("template-ports-{network}"));
            let at = tree.config().parent().unwrap().join("published");
            let instance = heartwood_cli::seams::Instance {
                token: "t".into(),
                network: network.into(),
                role: heartwood_cli::seams::Role::Indexer,
                paths: Paths {
                    config: at.join("config"),
                    data: at.join("data"),
                    cache: at.join("cache"),
                    log: at.join("log"),
                    temp: at.join("temp"),
                },
            };
            heartwood_cli::config::publish(&instance, false).unwrap();
            for name in ["app.json", ".env"] {
                fs::copy(at.join("config").join(name), tree.config().join(name)).unwrap();
            }
            let listener = |role| {
                let config = tree.load_as(role);
                let p2p = crate::options::p2p(&config.entry(Package::P2p), &config.env).unwrap();
                std::net::SocketAddr::new(p2p.host, p2p.port)
            };
            let relay = listener(Role::Relay);
            let indexer = listener(Role::Indexer);
            assert_eq!(relay, ([0, 0, 0, 0], relay_port).into(), "{network}");
            assert_eq!(indexer, ([127, 0, 0, 1], indexer_port).into(), "{network}");
        }
    }

    #[test]
    fn the_indexer_follows_its_directorys_one_relay_and_not_the_releases_seeds() {
        let tree = embedded_tree("embedded-indexer-seeds");
        let node_id = "ab".repeat(32);
        tree.peers(&[serde_json::json!(
            {"ip": "203.0.113.77", "port": 27668, "nodeId": node_id}
        )]);
        let config = role_of(&tree, "embedded-test", Role::Indexer).expect("the indexer starts");
        let ips: Vec<_> = config.peers.list.iter().map(|p| p.ip.as_str()).collect();
        assert_eq!(ips, ["203.0.113.77"]);
        crate::app::indexer::check_one_relay(&config).expect("one relay with its node id");
        assert_eq!(
            crate::app::indexer::relay_ip(&config),
            Some("203.0.113.77".parse().unwrap())
        );
        // With no relay listed, the release's seed is no stand-in: the start is refused.
        tree.peers(&[]);
        let none = role_of(&tree, "embedded-test", Role::Indexer).unwrap();
        assert!(crate::app::indexer::check_one_relay(&none).is_err());
    }

    #[test]
    fn a_relay_and_a_core_still_take_the_releases_seeds_first() {
        let tree = embedded_tree("embedded-relay-seeds");
        tree.peers(&[serde_json::json!({"ip": "203.0.113.77", "port": 27668})]);
        for role in [Role::Relay, Role::Core] {
            let config = role_of(&tree, "embedded-test", role).expect("the role starts");
            let ips: Vec<_> = config.peers.list.iter().map(|p| p.ip.as_str()).collect();
            assert_eq!(ips, ["203.0.113.20", "203.0.113.77"], "{role:?}");
        }
    }

    #[test]
    fn a_development_network_still_needs_its_own_peers_file() {
        let tree = crate::app::testing::Tree::new("devnet-needs-peers");
        fs::remove_file(tree.config().join("peers.json")).unwrap();
        let refused = relay_of(&tree, "devnet").unwrap_err().to_string();
        assert!(refused.contains("peers.json"), "{refused}");
    }

    #[test]
    fn the_release_checkpoint_is_optional_read_from_the_directory_and_given_to_the_relay() {
        let tree = crate::app::testing::Tree::new("checkpoint-config");
        assert_eq!(tree.load().checkpoint, None);
        let id = "ab".repeat(32);
        let text = format!(r#"{{"height": 5, "blockId": "{id}", "finalizedHeight": 9}}"#);
        write(&tree.config().join("crypto"), "checkpoint.json", &text);
        let checkpoint = tree.load().checkpoint.expect("a checkpoint");
        assert_eq!(
            (checkpoint.height, checkpoint.finalized_height),
            (5, 9),
            "{checkpoint:?}"
        );
        assert_eq!(checkpoint.block_id.as_bytes(), &[0xab; 32]);
        // A file the strict reader refuses stops the configuration, naming the file.
        write(&tree.config().join("crypto"), "checkpoint.json", "{}");
        let refused = tree.try_load_as(Role::Relay).unwrap_err().to_string();
        assert!(refused.contains("checkpoint.json"), "{refused}");
        // The embedded test profile carries its own.
        let dir = Scratch::new("checkpoint-embedded");
        let embedded = load_checkpoint("embedded-test", dir.path()).expect("the profile's");
        assert_eq!(embedded.map(|c| c.height), Some(2));
    }

    #[test]
    fn a_directory_file_that_is_not_the_embedded_one_is_refused_and_named() {
        let dir = Scratch::new("embedded-differs");
        write(dir.path(), "genesisBlock.json", "{}");
        write(dir.path(), "exceptions.json", "{}");
        write(dir.path(), "network.json", r#"{"name":"embedded-test"}"#);
        let refused = load_crypto("embedded-test", dir.path()).unwrap_err();
        assert!(
            refused.contains("network.json") && refused.contains("differs"),
            "{refused}"
        );
    }

    #[test]
    fn an_api_entry_that_holds_the_ws_key_gets_the_unknown_key_warning() {
        let tree = crate::app::testing::Tree::new("api-ws-key");
        let app = |options: serde_json::Value| {
            let package = |name: &str| serde_json::json!({"package": format!("heartwood-{name}")});
            let api = serde_json::json!({"package": "heartwood-api", "options": options});
            let plugins: Vec<_> = [
                "logger",
                "state",
                "database",
                "transactions",
                "pool",
                "p2p",
                "blockchain",
            ]
            .into_iter()
            .map(package)
            .chain([api])
            .collect();
            let profile = serde_json::json!({"plugins": []});
            let relay = serde_json::json!({"plugins": plugins});
            let app = serde_json::json!({"core": profile, "relay": relay, "forger": profile});
            fs::write(tree.config().join("app.json"), app.to_string()).unwrap();
        };
        let warned = |config: &RelayConfig| {
            let named = |text: &&String| text.contains("heartwood-api");
            config
                .warnings
                .iter()
                .filter(named)
                .cloned()
                .collect::<Vec<_>>()
        };
        app(serde_json::json!({"ws": {}}));
        assert_eq!(
            warned(&tree.load()),
            ["the heartwood-api option ws is not known and is not read"]
        );
        app(serde_json::json!({"server": {}}));
        assert!(warned(&tree.load()).is_empty());
    }

    #[test]
    fn the_inbound_limits_of_the_peer_to_peer_package_are_known_options() {
        let tree = crate::app::testing::Tree::new("p2p-inbound-limits");
        let package = |name: &str| serde_json::json!({"package": format!("heartwood-{name}")});
        let limits = serde_json::json!({
            "maxPeersPerSubnet": 16, "maxInboundConnections": 512,
            "reservedInboundConnections": 128, "maxAddressConnections": 8,
            "relayRole": "public", "idleAfterHelloSeconds": 30,
        });
        let p2p = serde_json::json!({"package": "heartwood-p2p", "options": limits});
        let plugins: Vec<_> = ["logger", "state", "database", "transactions", "pool"]
            .into_iter()
            .map(package)
            .chain([p2p, package("blockchain"), package("api")])
            .collect();
        let profile = serde_json::json!({"plugins": []});
        let relay = serde_json::json!({"plugins": plugins});
        let app = serde_json::json!({"core": profile, "relay": relay, "forger": profile});
        fs::write(tree.config().join("app.json"), app.to_string()).unwrap();
        let warnings = tree.load().warnings;
        assert!(
            warnings.iter().all(|text| !text.contains("heartwood-p2p")),
            "{warnings:?}"
        );
    }

    /// A relay whose lists hold an IPv6 glob that matches no peer starts, as it did before 0.2.3,
    /// and its start and the doctor's `config.load` (which read these warnings) name the entry.
    #[test]
    fn a_list_entry_that_matches_no_peer_is_a_warning_of_the_configuration() {
        let tree = crate::app::testing::Tree::new("p2p-list-warnings");
        let package = |name: &str| serde_json::json!({"package": format!("heartwood-{name}")});
        let write = |lists: serde_json::Value| {
            let p2p = serde_json::json!({"package": "heartwood-p2p", "options": lists});
            let plugins: Vec<_> = ["logger", "state", "database", "transactions", "pool"]
                .into_iter()
                .map(package)
                .chain([p2p, package("blockchain"), package("api")])
                .collect();
            let profile = serde_json::json!({"plugins": []});
            let relay = serde_json::json!({"plugins": plugins});
            let app = serde_json::json!({"core": profile, "relay": relay, "forger": profile});
            fs::write(tree.config().join("app.json"), app.to_string()).unwrap();
        };
        let warned = |config: &RelayConfig| -> Vec<String> {
            let named = |text: &&String| text.contains("heartwood-p2p");
            config.warnings.iter().filter(named).cloned().collect()
        };
        write(serde_json::json!({"whitelist": ["2001:db8:0:0:*"], "blacklist": ["2001:0db8:*"]}));
        let config = tree.load();
        let warnings = warned(&config);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings[0].contains("whitelist: entry \"2001:db8:0:0:*\""),
            "{warnings:?}"
        );
        assert!(
            warnings[1].contains("blacklist: entry \"2001:0db8:*\""),
            "{warnings:?}"
        );
        let p2p = crate::options::p2p(&config.entry(Package::P2p), &config.env).unwrap();
        assert_eq!(p2p.whitelist, ["2001:db8:0:0:*"]);
        assert_eq!(p2p.blacklist, ["2001:0db8:*"]);
        write(serde_json::json!({"whitelist": ["2001:db8::*"], "blacklist": ["203.0.113.*"]}));
        assert!(warned(&tree.load()).is_empty());
    }

    /// The known keys are the keys the readers read: the peer-to-peer reader's relay role,
    /// sentries and idle time, and no pool key that the pool's reader drops.
    #[test]
    fn the_known_options_are_the_options_the_readers_read() {
        let (_, p2p) = Package::P2p.describe();
        for key in ["relayRole", "sentries", "idleAfterHelloSeconds"] {
            assert!(p2p.contains(&key), "{key}");
        }
        let (_, pool) = Package::Pool.describe();
        for key in ["maxTransactionBytes", "dynamicFees"] {
            assert!(!pool.contains(&key), "{key}");
        }
        let tree = crate::app::testing::Tree::new("pool-unread-options");
        let package = |name: &str| serde_json::json!({"package": format!("heartwood-{name}")});
        let unread = serde_json::json!({"maxTransactionBytes": 1, "maxTransactionsInPool": 10});
        let pool = serde_json::json!({"package": "heartwood-pool", "options": unread});
        let plugins: Vec<_> = ["logger", "state", "database", "transactions"]
            .into_iter()
            .map(package)
            .chain([pool, package("p2p"), package("blockchain"), package("api")])
            .collect();
        let profile = serde_json::json!({"plugins": []});
        let relay = serde_json::json!({"plugins": plugins});
        let app = serde_json::json!({"core": profile, "relay": relay, "forger": profile});
        fs::write(tree.config().join("app.json"), app.to_string()).unwrap();
        let warnings: Vec<_> = tree
            .load()
            .warnings
            .into_iter()
            .filter(|text| text.contains("heartwood-pool"))
            .collect();
        assert_eq!(
            warnings,
            ["the heartwood-pool option maxTransactionBytes is not known and is not read"]
        );
    }

    /// Without `--network`, a broken `config.json` is refused with its path and reason, and a
    /// missing network names the file that was read, as the command line says both.
    #[test]
    fn a_broken_config_file_or_a_missing_network_names_the_file() {
        let tree = crate::app::testing::Tree::new("config-json-broken");
        let vars = vec![(
            "HEARTWOOD_PATH_CONFIG".to_owned(),
            tree.config().display().to_string(),
        )];
        let (home, cwd) = (
            tree.root.path().join("home"),
            tree.root.path().to_path_buf(),
        );
        let load = || Base::load(Role::Relay, (None, None), None, (&vars, &home, &cwd));
        let file = tree.config().join("config.json");
        let missing = load().unwrap_err();
        let named = missing.strip_prefix("no network: pass --network or set it in ");
        assert!(
            named.is_some_and(|path| path.ends_with("config.json")),
            "{missing}"
        );
        for text in ["{\n", r#"{"network": 27668}"#] {
            fs::write(&file, text).unwrap();
            let refused = load().unwrap_err();
            let wanted = format!("{} is not valid: ", file.display());
            assert!(refused.starts_with(&wanted), "{refused}");
        }
        fs::write(&file, r#"{"network": "devnet"}"#).unwrap();
        assert_eq!(load().unwrap().network, "devnet");
    }

    /// A directory's variable in `.env` is read nowhere: the start says so and where to set it.
    #[test]
    fn a_directory_variable_in_the_env_file_is_named_in_a_warning_and_moves_nothing() {
        let tree = crate::app::testing::Tree::new("env-path-unread");
        let elsewhere = tree.root.path().join("bigdisk");
        let line = format!(
            "HEARTWOOD_PATH_DATA={}\nHEARTWOOD_TOKEN=x\n",
            elsewhere.display()
        );
        fs::write(tree.config().join(".env"), line).unwrap();
        let config = tree.load();
        assert_eq!(config.paths.data, tree.root.path().join("data"));
        let unread: Vec<_> = config
            .warnings
            .iter()
            .filter(|w| w.contains(".env"))
            .collect();
        assert_eq!(unread.len(), 2, "{:?}", config.warnings);
        assert!(
            unread[0].starts_with("HEARTWOOD_PATH_DATA in "),
            "{}",
            unread[0]
        );
        assert!(unread[0].contains("process's environment"), "{}", unread[0]);
        assert!(unread[1].contains("--token"), "{}", unread[1]);
    }

    #[test]
    fn an_option_under_its_earlier_name_stops_the_start_with_the_name_to_use() {
        let tree = crate::app::testing::Tree::new("p2p-old-option");
        let (old, new) = names::OLD_OPTIONS[0];
        let package = |name: &str| serde_json::json!({"package": format!("heartwood-{name}")});
        let p2p = serde_json::json!({"package": "heartwood-p2p", "options": {old: 3}});
        let plugins: Vec<_> = ["logger", "state", "database", "transactions", "pool"]
            .into_iter()
            .map(package)
            .chain([p2p, package("blockchain"), package("api")])
            .collect();
        let profile = serde_json::json!({"plugins": []});
        let relay = serde_json::json!({"plugins": plugins});
        let app = serde_json::json!({"core": profile, "relay": relay, "forger": profile});
        fs::write(tree.config().join("app.json"), app.to_string()).unwrap();
        let refused = tree.try_load_as(Role::Relay).unwrap_err().to_string();
        assert!(refused.contains(old) && refused.contains(new), "{refused}");
    }

    /// The milestones of the development genesis of five seats on a chain that enforces finality
    /// from its first entry, with the asset release's surcharges in the first entry (the release's
    /// values, converted by the production converter) and, when `switches`, four later entries
    /// that turn the asset release's switches on with their keys (assets at 300, time locks at
    /// 400, hash locks at 500, swaps at 600): a file the release's loader accepts, written as an
    /// operator writes it.
    fn seedbed_milestones(switches: bool) -> String {
        use heartwood_crypto::assets::AssetFeeKey;
        use heartwood_crypto::assets::fees::{addon_bytes_for, root_to_base_units};
        let own = crate::app::testing::genesis(5);
        let mut doc: serde_json::Value = serde_json::from_str(&own.milestones_text).unwrap();
        let entries = doc["milestones"].as_array_mut().unwrap();
        for key in [
            "finality.roundsBySlot",
            "finality.fieldsFrom",
            "finality.rulesFrom",
        ] {
            entries[0][key] = serde_json::json!(true);
        }
        let min_fee: u128 = entries[0]["dynamicFees.minFee"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let addon = entries[0]["dynamicFees.addonBytes"]
            .as_object_mut()
            .unwrap();
        for key in AssetFeeKey::ALL {
            let surcharge = root_to_base_units(key.release_surcharge_root()).unwrap();
            let bytes = addon_bytes_for(surcharge, min_fee).unwrap();
            addon.insert(key.name().to_owned(), serde_json::json!(bytes));
        }
        if switches {
            entries.extend([
                serde_json::json!({"height": 300, "seedbed.assets": true}),
                serde_json::json!({"height": 400, "seedbed.timeLocks": true,
                    "timeLocks.maxEntries": 256, "timeLocks.minEntryWholeUnits": 1}),
                serde_json::json!({"height": 500, "seedbed.htlc": true, "htlc.minLockBlocks": 10}),
                serde_json::json!({"height": 600, "seedbed.swaps": true}),
            ]);
        }
        doc.to_string()
    }

    /// A tree that runs every role over the development genesis of five seats, with `milestones`
    /// as its `milestones.json` and no genesis manifest.
    fn seedbed_tree(name: &str, milestones: &str) -> crate::app::testing::Tree {
        let own = crate::app::testing::genesis(5);
        let tree = sealed_tree(name, &own.manifest_text, Some(milestones));
        fs::remove_file(tree.config().join(MANIFEST)).unwrap();
        tree
    }

    /// A forger's configuration over `tree`, as `forger run` loads it.
    fn seedbed_forger(tree: &crate::app::testing::Tree) -> ForgerConfig {
        let vars: Vec<(String, String)> = ["CONFIG", "DATA", "CACHE", "LOG", "TEMP"]
            .iter()
            .map(|kind| {
                let dir = tree.root.path().join(kind.to_lowercase());
                (format!("HEARTWOOD_PATH_{kind}"), dir.display().to_string())
            })
            .collect();
        let run = ForgerRun {
            token: Some("t".into()),
            network: Some("devnet".into()),
            ..ForgerRun::default()
        };
        let home = tree.root.path().join("home");
        ForgerConfig::load(&run, &vars, &home, tree.root.path()).unwrap()
    }

    #[test]
    fn a_milestones_file_that_turns_on_a_switch_still_listed_stops_every_node_start_but_loads() {
        use crate::app::relay::prepare;
        use heartwood_crypto::transactions::registry::SeedbedFeature as F;
        let tree = seedbed_tree("seedbed-start", &seedbed_milestones(true));
        // The first entry, in height order, that turns on a switch the list still holds: the file
        // turns them on at 300, 400, 500 and 600. With every switch out of the list the start
        // goes on to its next check.
        let first = [
            (F::Assets, "seedbed.assets", 300),
            (F::TimeLocks, "seedbed.timeLocks", 400),
            (F::Htlc, "seedbed.htlc", 500),
            (F::Swaps, "seedbed.swaps", 600),
        ]
        .into_iter()
        .find(|(feature, _, _)| UNBUILT_SEEDBED_FEATURES.contains(feature));
        let said = |refused: &str, next_check: &str| match first {
            Some((_, key, height)) => assert_eq!(
                refused,
                format!(
                    "milestones.json sets {key} to true at height {height}: not supported by \
                     this build"
                )
            ),
            None => {
                assert!(refused.contains(next_check), "{refused}");
                assert!(!refused.contains("not supported"), "{refused}");
            }
        };
        for role in ROLES {
            // The loader takes the file: the configuration loads, as the headless tools read it.
            let config = tree
                .try_load_as(role)
                .unwrap_or_else(|error| panic!("{role:?}: {error}"));
            let switches = config.crypto.milestones.at(601).seedbed_features();
            assert!(switches.assets && switches.time_locks && switches.htlc && switches.swaps);
            let refused = prepare(&config, &RelayRun::default()).err();
            said(
                &refused.expect("the start is refused").to_string(),
                "node-key",
            );
        }
        let refused = crate::app::forger::start(seedbed_forger(&tree)).unwrap_err();
        assert!(
            matches!(refused, crate::app::forger::ForgerError::Config(_)),
            "{refused}"
        );
        said(&refused.to_string(), "validators.json");
    }

    #[test]
    fn the_same_file_without_the_switches_goes_on_to_the_next_check_of_the_start() {
        use crate::app::relay::prepare;
        let tree = seedbed_tree("seedbed-none", &seedbed_milestones(false));
        for role in ROLES {
            let config = tree.try_load_as(role).unwrap();
            assert!(!config.crypto.milestones.at(601).seedbed_features().any());
            // The next refusal of the start: the node has no node key in this tree.
            let refused = prepare(&config, &RelayRun::default()).err();
            let refused = refused.expect("no node key").to_string();
            assert!(refused.contains("node-key"), "{role:?}: {refused}");
            assert!(!refused.contains("not supported"), "{role:?}: {refused}");
        }
        let refused = crate::app::forger::start(seedbed_forger(&tree))
            .unwrap_err()
            .to_string();
        assert!(refused.contains("validators.json"), "{refused}");
        assert!(!refused.contains("not supported"), "{refused}");
    }

    #[test]
    fn the_refusal_names_the_first_entry_that_turns_on_a_switch_still_listed() {
        use heartwood_crypto::transactions::registry::SeedbedFeature as F;
        let tree = seedbed_tree("seedbed-list", &seedbed_milestones(true));
        let milestones = tree.try_load_as(Role::Relay).unwrap().crypto.milestones;
        let refused = |unbuilt: &[F]| refuse_seedbed_features(&milestones, unbuilt);
        let at = |key: &str, height: u32| {
            Err(format!(
                "milestones.json sets {key} to true at height {height}: not supported by this \
                 build"
            ))
        };
        // A switch is listed while its rules are not all built: the list holds some of the four
        // and no other.
        assert!(UNBUILT_SEEDBED_FEATURES.iter().all(|f| F::ALL.contains(f)));
        assert_eq!(refused(&F::ALL), at("seedbed.assets", 300));
        // A group that builds a feature's rules removes its switch; the others still refuse.
        assert_eq!(
            refused(&[F::TimeLocks, F::Swaps]),
            at("seedbed.timeLocks", 400)
        );
        assert_eq!(refused(&[F::Htlc]), at("seedbed.htlc", 500));
        assert_eq!(refused(&[F::Swaps]), at("seedbed.swaps", 600));
        assert_eq!(refused(&[]), Ok(()));
        let none = seedbed_tree("seedbed-list-none", &seedbed_milestones(false));
        let milestones = none.try_load_as(Role::Relay).unwrap().crypto.milestones;
        assert_eq!(refuse_unbuilt_seedbed_at_start(&milestones), Ok(()));
    }

    #[test]
    fn the_embedded_testnet_turns_on_the_four_built_features_and_a_node_starts_on_them() {
        use heartwood_crypto::transactions::registry::SeedbedFeature as F;
        let dir = Scratch::new("embedded-testnet-seedbed");
        write(dir.path(), "genesisBlock.json", "{}");
        write(dir.path(), "exceptions.json", "{}");
        let milestones = load_crypto("testnet", dir.path()).unwrap().milestones;
        let on = |feature: F| {
            let mut entries = milestones.entries().iter();
            entries.any(|entry| feature.is_on(&entry.values.seedbed_features()))
        };
        assert!(F::ALL.into_iter().all(on));
        assert_eq!(refuse_unbuilt_seedbed_at_start(&milestones), Ok(()));
    }

    const MANIFEST: &str = "genesis-manifest.json";

    /// A tree that runs every role's profile, over the genesis `own`, whose manifest sits beside
    /// `crypto/` as `network generate --chainOnly` writes it; `milestones` replaces the text of
    /// its `milestones.json` when given.
    fn sealed_tree(
        name: &str,
        manifest: &str,
        milestones: Option<&str>,
    ) -> crate::app::testing::Tree {
        let tree = crate::app::testing::Tree::of(name, crate::app::testing::genesis(5));
        let package = |name: &str| serde_json::json!({"package": format!("heartwood-{name}")});
        let relay: Vec<_> = [
            "logger",
            "state",
            "database",
            "transactions",
            "pool",
            "p2p",
            "blockchain",
        ]
        .into_iter()
        .map(package)
        .collect();
        let forger = serde_json::json!({"plugins": [
            package("logger"),
            package("transactions"),
            {"package": FORGER_PACKAGE, "options": {}},
        ]});
        let profile = serde_json::json!({"plugins": relay});
        let indexer = serde_json::json!({"plugins": [
            package("logger"),
            package("state"),
            package("database"),
            package("transactions"),
            package("p2p"),
            package("blockchain"),
            package("indexer"),
        ]});
        let app = serde_json::json!({
            "core": profile, "relay": profile, "forger": forger, "indexer": indexer,
        });
        fs::write(tree.config().join("app.json"), app.to_string()).unwrap();
        fs::write(tree.config().join(MANIFEST), manifest).unwrap();
        if let Some(text) = milestones {
            fs::write(tree.config().join("crypto").join("milestones.json"), text).unwrap();
        }
        tree
    }

    /// The refusal of a forger's configuration over `tree`, or `None` when it loads.
    fn forger_refusal(tree: &crate::app::testing::Tree) -> Option<String> {
        forger_config(tree).err()
    }

    /// A forger's configuration over `tree`, as `forger run` loads it.
    fn forger_config(tree: &crate::app::testing::Tree) -> Result<ForgerConfig, String> {
        let vars: Vec<(String, String)> = ["CONFIG", "DATA", "CACHE", "LOG", "TEMP"]
            .iter()
            .map(|kind| {
                let dir = tree.root.path().join(kind.to_lowercase());
                (format!("HEARTWOOD_PATH_{kind}"), dir.display().to_string())
            })
            .collect();
        let run = ForgerRun {
            token: Some("t".into()),
            network: Some("devnet".into()),
            ..ForgerRun::default()
        };
        let home = tree.root.path().join("home");
        ForgerConfig::load(&run, &vars, &home, tree.root.path())
    }

    const ROLES: [Role; 3] = [Role::Relay, Role::Core, Role::Indexer];

    #[test]
    fn a_forger_and_the_core_roles_forger_warn_of_the_options_they_do_not_read() {
        let tree = crate::app::testing::Tree::new("forger-warnings");
        let package = |name: &str, options: Value| json!({"package": format!("heartwood-{name}"), "options": options});
        let logger = package("logger", json!({"fileRotater": {}}));
        let forger = package("forger", json!({"localAdress": "127.0.0.1", "delay": 0}));
        let relay: Vec<Value> = [
            "state",
            "database",
            "transactions",
            "pool",
            "p2p",
            "blockchain",
        ]
        .into_iter()
        .map(|name| package(name, json!({})))
        .collect();
        let core: Vec<Value> = relay.iter().chain([&logger, &forger]).cloned().collect();
        let own = [logger, package("transactions", json!({})), forger];
        let app = json!({
            "relay": {"plugins": relay},
            "core": {"plugins": core},
            "forger": {"flags": ["x"], "plugins": own},
        });
        fs::write(tree.config().join("app.json"), app.to_string()).unwrap();
        let typo = "the heartwood-forger option localAdress is not known and is not read";
        let rotater = "the heartwood-logger option fileRotater is not known and is not read";
        let warned = forger_config(&tree).unwrap().base.warnings;
        for line in ["forger.flags is not read", rotater, typo] {
            assert!(warned.iter().any(|w| w == line), "{line}: {warned:?}");
        }
        assert!(!warned.iter().any(|w| w.contains("delay")), "{warned:?}");
        let core = tree.load_as(Role::Core).warnings;
        assert!(core.iter().any(|w| w == typo), "{core:?}");
        assert!(!core.iter().any(|w| w.contains("delay")), "{core:?}");
    }

    /// A package listed twice in a profile of `app.json` stops every role's start with its name:
    /// the relay would read the last entry and the forger the first.
    #[test]
    fn a_package_listed_twice_in_a_profile_stops_the_start_of_every_role_with_its_name() {
        let tree = crate::app::testing::Tree::new("package-twice");
        let path = tree.config().join("app.json");
        let mut app: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let forger = |options: Value| json!({"package": "heartwood-forger", "options": options});
        let plugins = app["forger"]["plugins"]
            .as_array_mut()
            .expect("the forger's plugins");
        plugins.push(forger(json!({})));
        plugins.push(forger(json!({"delay": 0})));
        fs::write(&path, app.to_string()).unwrap();
        let line = "app.json lists heartwood-forger twice in its forger profile: keep one of the two entries";
        let refused = forger_refusal(&tree).expect("refused");
        assert!(refused.contains(line), "{refused}");
        // The relay and the core do not run that profile, and are stopped all the same.
        for role in [Role::Relay, Role::Core] {
            let Err(error) = role_of(&tree, "devnet", role) else {
                panic!("{role:?} was not refused");
            };
            assert!(error.to_string().contains(line), "{role:?}: {error}");
        }
    }

    /// The core role's forger links to the core's own relay, so the forger options that name
    /// other relays are not read there, and that is said; a forger of its own reads them.
    #[test]
    fn the_core_role_warns_of_the_forger_options_that_name_relays() {
        let tree = crate::app::testing::Tree::new("core-forger-relays");
        let package = |name: &str, options: Value| json!({"package": format!("heartwood-{name}"), "options": options});
        let options =
            json!({"relays": ["127.0.0.1:4000"], "localAddress": "127.0.0.1", "delay": 0});
        let relay: Vec<Value> = [
            "logger",
            "state",
            "database",
            "transactions",
            "pool",
            "p2p",
            "blockchain",
        ]
        .into_iter()
        .map(|name| package(name, json!({})))
        .collect();
        let core: Vec<Value> = relay
            .iter()
            .cloned()
            .chain([package("forger", options.clone())])
            .collect();
        let own = [package("logger", json!({})), package("forger", options)];
        let app = json!({
            "relay": {"plugins": relay},
            "core": {"plugins": core},
            "forger": {"plugins": own},
        });
        fs::write(tree.config().join("app.json"), app.to_string()).unwrap();
        let core = tree.load_as(Role::Core).warnings;
        for key in ["relays", "localAddress"] {
            let line = format!(
                "the heartwood-forger option {key} is not read by the core role: its forger links to the core's own relay"
            );
            assert!(core.contains(&line), "{line}: {core:?}");
        }
        assert!(!core.iter().any(|w| w.contains("delay")), "{core:?}");
        let own = forger_config(&tree).unwrap().base.warnings;
        assert!(!own.iter().any(|w| w.contains("core role")), "{own:?}");
    }

    #[test]
    fn milestones_that_the_genesis_manifest_does_not_record_stop_every_role() {
        let other = crate::app::testing::genesis_shaped(
            5,
            "2026-01-01T00:00:00Z",
            &crate::app::testing::Shape {
                block_time: Some(9),
                ..Default::default()
            },
        );
        let own = crate::app::testing::genesis(5);
        let tree = sealed_tree(
            "seal-differs",
            &own.manifest_text,
            Some(&other.milestones_text),
        );
        for role in ROLES {
            let refused = tree.try_load_as(role).unwrap_err().to_string();
            assert!(
                refused.contains("milestones.json") && refused.contains(MANIFEST),
                "{role:?}: {refused}"
            );
        }
        let refused = forger_refusal(&tree).expect("the forger is refused too");
        assert!(
            refused.contains("milestones.json") && refused.contains(MANIFEST),
            "{refused}"
        );
    }

    #[test]
    fn milestones_that_the_genesis_manifest_records_start_every_role() {
        let own = crate::app::testing::genesis(5);
        let tree = sealed_tree("seal-agrees", &own.manifest_text, None);
        for role in ROLES {
            tree.try_load_as(role)
                .unwrap_or_else(|error| panic!("{role:?}: {error}"));
        }
        assert_eq!(forger_refusal(&tree), None);
    }

    #[test]
    fn a_node_with_no_genesis_manifest_starts_as_before() {
        let own = crate::app::testing::genesis(5);
        let tree = sealed_tree("seal-absent", &own.manifest_text, None);
        fs::remove_file(tree.config().join(MANIFEST)).unwrap();
        for role in ROLES {
            tree.try_load_as(role)
                .unwrap_or_else(|error| panic!("{role:?}: {error}"));
        }
        assert_eq!(forger_refusal(&tree), None);
    }

    #[test]
    fn the_same_milestones_written_differently_start_every_role() {
        let own = crate::app::testing::genesis(5);
        let doc: serde_json::Value = serde_json::from_str(&own.milestones_text).unwrap();
        let mut out = String::from("{\n  \"milestones\" :  [\n");
        for (index, entry) in doc["milestones"].as_array().unwrap().iter().enumerate() {
            if index > 0 {
                out.push_str(",\n");
            }
            let pairs: Vec<String> = (entry.as_object().unwrap().iter().rev())
                .map(|(key, value)| {
                    format!(
                        "\n\t\t{} :   {}",
                        serde_json::to_string(key).unwrap(),
                        serde_json::to_string_pretty(value).unwrap()
                    )
                })
                .collect();
            out.push_str(&format!("    {{{}\n    }}", pairs.join(" ,")));
        }
        out.push_str("\n  ]\n}\n\n");
        assert_ne!(out, own.milestones_text);
        let tree = sealed_tree("seal-reformatted", &own.manifest_text, Some(&out));
        for role in ROLES {
            tree.try_load_as(role)
                .unwrap_or_else(|error| panic!("{role:?}: {error}"));
        }
        assert_eq!(forger_refusal(&tree), None);
    }

    /// The development milestones of `own` on a chain that enforces finality from its first
    /// entry, with a later entry at height 300 that carries `record` when one is given (a
    /// configuration file the operator writes, the record's value from the production encoder).
    fn enforcing_milestones(
        own: &crate::app::testing::Genesis,
        record: Option<&heartwood_crypto::managers::Recovery>,
    ) -> String {
        let mut doc: serde_json::Value = serde_json::from_str(&own.milestones_text).unwrap();
        let entries = doc["milestones"].as_array_mut().unwrap();
        for key in [
            "finality.roundsBySlot",
            "finality.fieldsFrom",
            "finality.rulesFrom",
        ] {
            entries[0][key] = serde_json::json!(true);
        }
        if let Some(record) = record {
            entries
                .push(serde_json::json!({"height": 300, "finality.recovery": record.to_value()}));
        }
        doc.to_string()
    }

    /// A record of the five seats of [`crate::app::testing::genesis`]`(5)`, made by the production
    /// constructor.
    fn record_of_five() -> heartwood_crypto::managers::Recovery {
        let validators = (1..=5u8)
            .map(|byte| heartwood_primitives::Address::from_bytes([byte; 32]))
            .collect();
        let anchor = heartwood_crypto::blocks::BlockId::from_bytes([0x11; 32]);
        heartwood_crypto::managers::Recovery::new(9, 2, 40, anchor, validators, 5).unwrap()
    }

    /// A tree that runs every role over the development genesis of five seats, with `milestones`
    /// as its `milestones.json` and no genesis manifest.
    fn recovery_tree(name: &str, milestones: &str) -> crate::app::testing::Tree {
        let own = crate::app::testing::genesis(5);
        let tree = sealed_tree(name, &own.manifest_text, Some(milestones));
        fs::remove_file(tree.config().join(MANIFEST)).unwrap();
        tree
    }

    /// A milestones file that names a recovery record is a start like any other: every role loads
    /// it and its start goes on to the same next check as the start over the same milestones
    /// without the record (the node key, or the forger's `validators.json`, which this tree lacks).
    #[test]
    fn a_milestones_file_that_names_a_recovery_record_starts_every_role_as_one_without_it() {
        use crate::app::relay::prepare;
        use crate::commands::relay::RelayRun;
        let own = crate::app::testing::genesis(5);
        let with = enforcing_milestones(&own, Some(&record_of_five()));
        let trees = [
            (recovery_tree("record-start", &with), 1),
            (
                recovery_tree("record-start-none", &enforcing_milestones(&own, None)),
                0,
            ),
        ];
        for (tree, records) in &trees {
            for role in ROLES {
                let config = tree
                    .try_load_as(role)
                    .unwrap_or_else(|error| panic!("{role:?}: {error}"));
                assert_eq!(config.crypto.milestones.recoveries().count(), *records);
                let refused = prepare(&config, &RelayRun::default()).err();
                let refused = refused.expect("no node key").to_string();
                assert!(refused.contains("node-key"), "{role:?}: {refused}");
                assert!(
                    !refused.contains("finality.recovery"),
                    "{role:?}: {refused}"
                );
            }
            let forger = forger_config(tree).expect("the forger's configuration loads");
            let refused = crate::app::forger::start(forger).unwrap_err().to_string();
            assert!(refused.contains("validators.json"), "{refused}");
            assert!(!refused.contains("finality.recovery"), "{refused}");
        }
    }

    #[test]
    fn the_same_milestones_without_a_recovery_record_go_on_to_the_next_check_of_the_start() {
        use crate::app::relay::prepare;
        use crate::commands::relay::RelayRun;
        let own = crate::app::testing::genesis(5);
        let tree = recovery_tree("record-none", &enforcing_milestones(&own, None));
        for role in ROLES {
            let config = tree.try_load_as(role).unwrap();
            assert_eq!(config.crypto.milestones.recoveries().count(), 0);
            // The next refusal of the start: the node has no node key in this tree.
            let refused = prepare(&config, &RelayRun::default()).err();
            let refused = refused.expect("no node key").to_string();
            assert!(refused.contains("node-key"), "{role:?}: {refused}");
            assert!(!refused.contains("not supported"), "{role:?}: {refused}");
        }
        let forger = forger_config(&tree).unwrap();
        let refused = crate::app::forger::start(forger).unwrap_err().to_string();
        assert!(refused.contains("validators.json"), "{refused}");
        assert!(!refused.contains("not supported"), "{refused}");
    }
}
