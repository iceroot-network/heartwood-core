//! [`CoreNodeView`]: the doctor's view of the node through the node's own code: the relay's and
//! the forger's configuration as their loaders compute it, the version floor with the P2P crate's
//! version gate, and the relay's store read through a read-only connection while the relay runs.
//! Only typed facts and variable names cross the seam, never a `.env` value, and nothing here
//! reads the key file.
//!
//! The loaders read the instance the doctor examines: the process's variables are given the
//! instance's five directories. The API's host is resolved only when it is an address: a host name
//! would need a name lookup, which the doctor never makes, so the API then counts as not served.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use heartwood_cli::Instance;
use heartwood_cli::doctor::seams::{
    AccessEntry, BuildFacts, ChainFacts, FloorFacts, ForgerFacts, LoadRefusal, NodeView,
    NodeViewError, RelayFacts, StoreWindow, WindowStart,
};
use heartwood_cli::doctor::sources::fs::{SignedEntry, SigningRecordFacts};
use heartwood_cli::supervisor::signals::is_locked;
use heartwood_crypto::Params;
use heartwood_database::Settings;
use heartwood_kernel::config::{self, CryptoFiles, dot_env, floor};
use heartwood_logger::Level;
use heartwood_p2p::P2pOptions;
use heartwood_p2p::utils::is_valid_version::is_valid_version;

use crate::commands::{forger::ForgerRun, relay::RelayRun};
use crate::config::{ForgerConfig, Package, RelayConfig};
use crate::options;

/// The node's view for the doctor, with the environment, home directory and working directory the
/// node's loaders read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoreNodeView {
    /// The process's variables, as a role's start reads them.
    pub process: Vec<(String, String)>,
    /// The home directory.
    pub home: PathBuf,
    /// The working directory.
    pub cwd: PathBuf,
}

impl CoreNodeView {
    /// The view with this process's variables, home and working directory, as a role's start
    /// reads them.
    pub fn from_process() -> CoreNodeView {
        let (process, home, cwd) = crate::app::relay::process_context().unwrap_or_default();
        CoreNodeView { process, home, cwd }
    }

    /// The home directory; a start without one is refused, as the roles' starts refuse it.
    fn home(&self) -> Result<&Path, NodeViewError> {
        let (kind, file) = (LoadRefusal::Other, None);
        let home = Some(self.home.as_path()).filter(|home| !home.as_os_str().is_empty());
        home.ok_or(NodeViewError::Refused { kind, file })
    }

    /// The process's variables with `instance`'s five directories as its `HEARTWOOD_PATH_*`.
    fn vars(&self, instance: &Instance) -> Vec<(String, String)> {
        let p = &instance.paths;
        let dirs = [("CONFIG", &p.config), ("DATA", &p.data)].into_iter();
        let dirs = dirs.chain([("CACHE", &p.cache), ("LOG", &p.log), ("TEMP", &p.temp)]);
        let dirs =
            dirs.map(|(kind, dir)| (format!("HEARTWOOD_PATH_{kind}"), dir.display().to_string()));
        let own = self.process.iter();
        let own = own.filter(|(k, _)| !k.starts_with("HEARTWOOD_PATH_"));
        own.cloned().chain(dirs).collect()
    }

    /// Why `instance`'s loader refused: the first of the steps it takes, in its order, that fails.
    fn refusal(&self, instance: &Instance, role: config::Role) -> NodeViewError {
        let dir = &instance.paths.config;
        let env = config::env::load(dir, &self.home, &instance.token, self.vars(instance));
        let peers = || {
            let peers = match role {
                config::Role::Indexer => config::peers::load(dir),
                _ => config::peers::load_for(&instance.network, dir),
            }
            .map_err(drop)?;
            heartwood_p2p::seeds::check_sources(&peers.sources).map_err(drop)
        };
        let (relay, app) = (
            role != config::Role::Forger,
            config::app::load(dir, role).is_err(),
        );
        let crypto = crate::config::load_node_crypto(&instance.network, dir).is_err();
        let steps = [
            (LoadRefusal::EnvFile, ".env", env.is_err()),
            (LoadRefusal::AppProfile, "app.json", app),
            (LoadRefusal::Peers, "peers.json", relay && peers().is_err()),
            (LoadRefusal::Crypto, "crypto", crypto),
        ];
        let failed = steps.into_iter().find(|(_, _, failed)| *failed);
        let (kind, file, _) = failed.unwrap_or((LoadRefusal::AppProfile, "app.json", true));
        let file = Some(env.err().map_or_else(|| dir.join(file), |error| error.path));
        NodeViewError::Refused { kind, file }
    }

    /// The relay's configuration and its peer-to-peer options, as its start reads them.
    fn load_relay(
        &self,
        relay: &Instance,
        role: config::Role,
    ) -> Result<(RelayConfig, P2pOptions), NodeViewError> {
        let mut run = RelayRun::default();
        (run.token, run.network) = (Some(relay.token.clone()), Some(relay.network.clone()));
        let loaded = RelayConfig::load_as(role, &run, &self.vars(relay), self.home()?, &self.cwd);
        let config = loaded.map_err(|_| self.refusal(relay, role))?;
        let p2p = options::p2p(&config.entry(Package::P2p), &config.env);
        let p2p = p2p.map_err(|_| options_refused(&config.paths.config))?;
        Ok((config, p2p))
    }
}

/// A refusal of a component's options, which live in `app.json`.
fn options_refused(config: &Path) -> NodeViewError {
    let (kind, file) = (LoadRefusal::Options, Some(config.join("app.json")));
    NodeViewError::Refused { kind, file }
}

/// The chain's facts: the epoch, and the latest milestone's block time and active validators.
fn chain(crypto: &CryptoFiles) -> ChainFacts {
    let milestones = &crypto.milestones;
    let latest = milestones.all().last().unwrap_or(milestones.at(1));
    ChainFacts {
        genesis_hash: crypto
            .network
            .genesis_hash
            .map_or_else(String::new, |hash| heartwood_primitives::hex::encode(&hash)),
        chain_id: crypto.network.chain_id,
        epoch_ms: i64::from(crypto.network.epoch_seconds).saturating_mul(1000),
        block_time_s: latest.block_time.map_or(0, u32::from),
        active_validators: latest.active_validators.map_or(0, u32::from),
        election_upgrade: ChainFacts::election_upgrade(milestones),
    }
}

/// A `remoteAccess` entry as the relay matches it.
fn access(entry: &str) -> AccessEntry {
    let prefix = |(address, bits): (&str, &str)| {
        let (address, bits) = (address.parse().ok()?, bits.parse().ok()?);
        Some(AccessEntry::Prefix { address, bits })
    };
    let other = || entry.split_once('/').and_then(prefix);
    let parsed = entry.parse().map(AccessEntry::Address).ok();
    parsed.or_else(other).unwrap_or(AccessEntry::Other)
}

/// The names the `.env` files of `config` and the home directory set, `[A-Z0-9_]` only: their
/// values are parsed by the node's own parser and dropped.
fn env_names(config: &Path, home: &Path, token: &str) -> Vec<String> {
    let files = [config.join(".env"), home.join(format!(".{token}/.env"))];
    let texts = files.iter().filter_map(|file| std::fs::read(file).ok());
    let keys = texts.flat_map(|text| dot_env::parse(&String::from_utf8_lossy(&text)).into_keys());
    let plain = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_';
    let named = |name: &String| !name.is_empty() && name.bytes().all(plain);
    let names: std::collections::BTreeSet<String> = keys.filter(named).collect();
    names.into_iter().collect()
}

impl NodeView for CoreNodeView {
    fn build(&self) -> BuildFacts {
        let on = [cfg!(feature = "devnet"), cfg!(feature = "difftest")];
        let names = ["devnet", "difftest"].into_iter().zip(on);
        let features = names.filter_map(|(name, on)| on.then_some(name)).collect();
        let version = crate::VERSION;
        BuildFacts { version, features }
    }

    fn relay(&self, relay: &Instance) -> Result<RelayFacts, NodeViewError> {
        let (config, p2p) = self.load_relay(relay, config::Role::Relay)?;
        let refused = || options_refused(&config.paths.config);
        let logger = options::logger(&config.entry(Package::Logger), &config.env);
        let logger = logger.map_err(|_| refused())?;
        // The API's address, as the relay's start reads it: none when the relay serves no API.
        let api = match config.components.contains(&Package::Api) {
            true => {
                let port = config.crypto.network.ports.as_ref().map(|ports| ports.api);
                options::api(&config.entry(Package::Api), port).map_err(|_| refused())?
            }
            false => None,
        };
        Ok(RelayFacts {
            p2p: SocketAddr::new(p2p.host, p2p.port),
            api: api.filter(|api| api.enabled).map(|api| api.address),
            remote_access: p2p.remote_access.iter().map(|e| access(e)).collect(),
            minimum_network_reach: u32::try_from(p2p.minimum_network_reach).unwrap_or(u32::MAX),
            file_log_level: logger.file.unwrap_or(Level::Emergency),
            warnings: config.warnings.clone(),
            env_names: env_names(&config.paths.config, &self.home, &config.token),
            chain: chain(&config.crypto),
            store_file: Settings::in_data_dir(&config.paths.data).path,
        })
    }

    fn indexer(&self, instance: &Instance) -> Result<Vec<String>, NodeViewError> {
        let (config, _) = self.load_relay(instance, config::Role::Indexer)?;
        crate::app::indexer::check_one_relay(&config).map_err(|_| NodeViewError::Refused {
            kind: LoadRefusal::Peers,
            file: Some(instance.paths.config.join("peers.json")),
        })?;
        let refused = |_| options_refused(&instance.paths.config);
        options::logger(&config.entry(Package::Logger), &config.env).map_err(refused)?;
        let port = config
            .crypto
            .network
            .ports
            .as_ref()
            .map(|ports| ports.indexer);
        options::indexer(&config.entry(Package::Indexer), port).map_err(refused)?;
        Ok(config.warnings)
    }

    fn open_files_needed(&self, instance: &Instance) -> Result<u64, NodeViewError> {
        let role = match instance.role {
            heartwood_cli::Role::Indexer => config::Role::Indexer,
            _ => config::Role::Relay,
        };
        let (loaded, _) = self.load_relay(instance, role)?;
        let need = crate::app::open_files::needed(&loaded, instance.role);
        need.ok_or_else(|| options_refused(&loaded.paths.config))
    }

    fn forger(&self, forger: &Instance) -> Result<ForgerFacts, NodeViewError> {
        let mut run = ForgerRun::default();
        (run.token, run.network) = (Some(forger.token.clone()), Some(forger.network.clone()));
        let loaded = ForgerConfig::load(&run, &self.vars(forger), self.home()?, &self.cwd);
        let config = loaded.map_err(|_| self.refusal(forger, config::Role::Forger))?;
        let paths = &config.base.paths;
        let options = heartwood_forger::Options::from_json(&config.forger);
        let options = options.map_err(|_| options_refused(&paths.config))?;
        let logger = options::logger(&config.logger, &config.base.env);
        let logger = logger.map_err(|_| options_refused(&paths.config))?;
        let hosts = options.relays.iter();
        let signing_record = if heartwood_forger::forger_service::uses_records_by_validator(
            &config.crypto.milestones,
        ) {
            paths
                .data
                .join(heartwood_forger::signing_record::DIRECTORY)
                .join(heartwood_forger::signing_record_by_validator::RECORD_DIRECTORY)
        } else {
            heartwood_forger::signing_record_by_key::path(&paths.data)
        };
        Ok(ForgerFacts {
            hosts: hosts.map(|h| SocketAddr::new(h.address, h.port)).collect(),
            local_address: options.local_address,
            aux_set: false,
            file_log_level: logger.file.unwrap_or(Level::Emergency),
            key_file: paths.config.join(heartwood_cli::config_forger::FILE_NAME),
            signing_record,
            chain: chain(&config.crypto),
            warnings: config.base.warnings.clone(),
        })
    }

    fn parse_validator_record(&self, name: &str, bytes: &[u8]) -> Option<SigningRecordFacts> {
        use heartwood_forger::signing_record_by_validator::{
            SigningRecordByValidator, record_path,
        };
        use heartwood_primitives::hex::encode;

        let record = SigningRecordByValidator::from_text(bytes).ok()?;
        let expected = record_path(Path::new(""), &record.validator);
        if expected.file_name()? != name {
            return None;
        }
        Some(SigningRecordFacts {
            known_format: true,
            genesis_hash: encode(&record.genesis_hash),
            chain_id: Some(record.chain_id),
            entries: vec![SignedEntry {
                key_id: encode(&record.key_id.0),
                height: record.last.height,
                slot: record.last.slot,
                block_id: encode(record.last.id.as_bytes()),
            }],
            key_mode: 0,
        })
    }

    fn floor(
        &self,
        relay: &Instance,
        version: &str,
        height: u32,
    ) -> Result<FloorFacts, NodeViewError> {
        let (config, p2p) = self.load_relay(relay, config::Role::Relay)?;
        let (milestones, network) = (&config.crypto.milestones, &config.crypto.network.name);
        let gate = |version: &str, params: &Params, network: &str| {
            is_valid_version(Some(version), params, &p2p.minimum_versions, network)
        };
        // The later milestones that refuse the version, as the floor's own warnings list them.
        let later = |params: &&Params| params.height() > height && !gate(version, params, network);
        let refused_now = floor::check(milestones, version, network, height, None, &gate).is_err();
        let refused_from = milestones.all().iter().filter(later).map(Params::height);
        let refused_from = refused_from.collect();
        Ok(FloorFacts {
            refused_now,
            refused_from,
        })
    }

    fn store_window(
        &self,
        relay: &Instance,
        _names: &[String],
        _start: WindowStart,
    ) -> Result<StoreWindow, NodeViewError> {
        // The lock's momentary shared probe, as `status` takes it: no writer, no read.
        if !is_locked(&relay.lock_path()).unwrap_or(false) {
            return Err(NodeViewError::RelayNotRunning);
        }
        // The node's read-only readers of the history belong to the indexer: the node's own
        // store has none, so the doctor has no window to read until that group decides what it
        // reads.
        Err(NodeViewError::NotBuilt)
    }
}
