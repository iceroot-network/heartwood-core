//! The relay's composition root: its configuration, its node key, its transport and its
//! peer-to-peer server and client, and its start-up checks.
//!
//! The relay is built on wire v2 only. Its transport is made by [`super::transport::compose`]
//! from the constructors that take the hello (`Wire::wss`, `NodeWire::with_pins`,
//! `Connector::over` on `dialer_hellos`), so the node cannot run without one; the plaintext modes
//! of the earlier composition are not carried over, and a node without a node key does not start.
//! A relay holds a node key, so it sets `RLIMIT_CORE` 0 and `PR_SET_DUMPABLE` 0 at its start and
//! makes its data, log and cache directories 0700 ([`super::hardening::seed_holder`]).
//!
//! [`assemble`] makes the peer-to-peer parts over what the node publishes (the snapshot and the
//! store, [`super::chain`]) and what it is asked for ([`super::services::NodeCalls`]): the client
//! (the communicator, the peer acceptance and the network monitor, downloading by
//! `DownloadPolicy::NODE`), the services and the peer side of the server, the forger's attestation
//! session admitting the links of the validators the relay hosts (`Admission::hosting`), and the
//! bound listener. [`start`] checks everything that does not need the node thread (the files,
//! the options, the node key, the stored chain, the version floor and the registration of the
//! node key) and then serves ([`Serving`]): the node thread, the published snapshot, the parts above, until a
//! signal or a fatal error of the node, and the stop in order.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZero;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heartwood_blockchain::follower::{Follower, FollowerError, FollowerOptions, FollowerParts};
use heartwood_blockchain::{
    BlockProcessor, ChainStore, Node, NodeConfig, NodeFatal, NodeHandle, NodeParts, QueueLimits,
    Restored, restore,
};
use heartwood_cli::Role;
use heartwood_cli::config_forger::{plaintext_allowed, plaintext_refusal};
use heartwood_database::ReaderPool;
use heartwood_database::Settings;
use heartwood_forger::node_seed::LockedSeed;
use heartwood_kernel::Clock;
use heartwood_kernel::bus::EventBus;
use heartwood_p2p::activation_record::ActivationRecord;
use heartwood_p2p::attestation_links::AttestationLinks;
use heartwood_p2p::conflict::ConflictSanctions;
use heartwood_p2p::diversity::Sampler;
use heartwood_p2p::hidden::HiddenPeers;
use heartwood_p2p::identity::{self as node_key, NodeKey, NodeKeyError, Stored};
use heartwood_p2p::monitor::DownloadPolicy;
use heartwood_p2p::node_services::QueueState;
use heartwood_p2p::processor::ProcessorParts;
use heartwood_p2p::scoring::Scoring;
use heartwood_p2p::seams::VerifiedKeys;
use heartwood_p2p::server::controllers::{ControllerParts, Controllers};
use heartwood_p2p::status_server::StatusServer;
use heartwood_p2p::tls::{NodeIdentity, refuse_key_log};
use heartwood_p2p::utils::rules::Rules;
use heartwood_p2p::{
    Communicator, CommunicatorParts, Connector, MonitorParts, NetworkMonitor, NodeServices,
    P2pOptions, P2pServer, PeerProcessor, PeerRepository, PeerVerifier, ServerOptions, ServerParts,
};
use heartwood_p2p_wire::replies::PeerAddress;
use heartwood_pool::Pool;
use heartwood_pool::ValidatorVersions;
use heartwood_primitives::Address;
use heartwood_primitives::keyid::KeyId;
use heartwood_state::journal::JOURNAL_BYTES;
use thiserror::Error;
use tokio::runtime::{Builder, Handle};
use tokio::sync::watch;

use super::announce::{self, Announcements};
use super::chain::NodeView;
use super::faults::{BlockFaults, LateSink};
use super::follow::{MonitorNetwork, NodeHandoff};
use super::hardening::seed_holder;
use super::identifying::IdentifyingAcceptor;
use super::network::{NetworkRules, hosted_validators, pinned_genesis};
use super::publish::{self, BusListener, PublishParts};
use super::seed_start::{self, SeedRefresh};
use super::services::{BlockSources, Links, MonitorSide, NodeCalls, RelayServices};
use super::transport::{KnownIds, NodeTransport, TransportParts, compose, operator_pins};
use crate::commands::relay::RelayRun;
use crate::config::{Package, RelayConfig, seed_ip};
use crate::lock::{self, ProcessLock};
use crate::signals::Signals;
use crate::signals::StopFlag;
use crate::unlock::Unlocker;
use crate::{VERSION, options};

/// The relay could not start, or stopped on a fatal error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RelayError {
    /// The configuration was refused.
    #[error("{0}")]
    Config(String),
    /// Another relay of the instance holds the process lock.
    #[error("{0}")]
    Locked(String),
    /// A component failed.
    #[error("{0}")]
    Component(String),
    /// The start-up self-test refused the start.
    #[error("{0}")]
    SelfTest(String),
    /// The node stopped on a fatal error.
    #[error("{0}")]
    Fatal(String),
    /// A stop was requested (SIGINT or SIGTERM) while the start was still checking: nothing served
    /// yet, and the process ends as a graceful stop does.
    #[error("a stop was requested before the relay served")]
    Stopped,
    /// The supply counters did not balance after a block: nothing was committed, and the process
    /// exits with a status of its own ([`heartwood_blockchain::ConservationStop::EXIT_CODE`]).
    #[error("{0}")]
    Conservation(String),
}

impl RelayError {
    /// The exit status of a process that stops on this error.
    pub fn status(&self) -> u8 {
        match self {
            RelayError::Conservation(_) => heartwood_blockchain::ConservationStop::EXIT_CODE,
            _ => 1,
        }
    }
}

impl crate::Exit for RelayError {
    fn status(&self) -> u8 {
        RelayError::status(self)
    }
}

fn config(error: impl std::fmt::Display) -> RelayError {
    RelayError::Config(error.to_string())
}

fn component(error: impl std::fmt::Display) -> RelayError {
    RelayError::Component(error.to_string())
}

/// A process's variables (those with text names and values), its home directory and its working
/// directory.
pub type ProcessContext = (Vec<(String, String)>, PathBuf, PathBuf);

/// This process's variables, home directory and working directory.
pub fn process_context() -> Result<ProcessContext, String> {
    let vars = std::env::vars_os()
        .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)));
    let process: Vec<(String, String)> = vars.collect();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let home = home.ok_or("HOME is not set")?;
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    Ok((process, home, cwd))
}

/// Run a relay with the flags `run` until a signal or a fatal error, with the process's
/// environment, home directory and working directory.
pub fn run_relay(run: &RelayRun) -> Result<(), RelayError> {
    let (process, home, cwd) = process_context().map_err(RelayError::Config)?;
    start(RelayConfig::load(run, &process, &home, &cwd)?, run)
}

/// Run the relay of `relay`, whose flags are `run`.
pub fn start(relay: RelayConfig, run: &RelayRun) -> Result<(), RelayError> {
    launch(Role::Relay, relay, run)
}

/// Run the relay of `relay` as the process of `role` (the relay, or the core role, which also
/// holds the locks of the roles it contains).
pub(crate) fn launch(role: Role, relay: RelayConfig, run: &RelayRun) -> Result<(), RelayError> {
    let paths = &relay.paths;
    // The configuration directory is the operator's; the data, log and cache directories are
    // private (a relay holds a seed). The temp directory is not made: the relay only reads its
    // markers there.
    fs::create_dir_all(&paths.config)
        .map_err(|error| config(format!("{}: {error}", paths.config.display())))?;
    // Before a store or a socket is opened.
    let files = heartwood_cli::open_files::raise();
    let precautions = seed_holder(paths, &relay.network).map_err(config)?;
    let runtime = Builder::new_multi_thread().enable_all().build();
    let runtime = runtime.map_err(component)?;
    let signals = Signals::listen_in(&runtime, role.name());
    let instance = lock::instance(role, &relay.token, &relay.network, paths);
    let locked = ProcessLock::acquire(&instance);
    let _lock = locked.map_err(|error| RelayError::Locked(error.to_string()))?;
    let _also =
        lock::hold_also(&instance).map_err(|error| RelayError::Locked(error.to_string()))?;
    // A core forges: its validators' host-wide locks, as a forger's own start takes them.
    let _host_locks = match (role, relay.forger()) {
        (Role::Core, Some(forger)) => super::forger::take_host_locks(&forger),
        _ => Ok(Vec::new()),
    };
    let _host_locks = _host_locks.map_err(|error| RelayError::Locked(error.to_string()))?;
    let logger = options::logger(&relay.entry(Package::Logger), &relay.env).map_err(config)?;
    let stem = format!("{}-{}-{}", relay.token, relay.network, role.name());
    let _logs = heartwood_logger::init(&logger, &paths.log, &stem).map_err(component)?;
    let (token, network) = (&relay.token, &relay.network);
    // One literal for each role: the doctor reads this line by its text.
    match role {
        Role::Core => {
            heartwood_kernel::info!("Heartwood Core {VERSION}: a core of {token} on {network}")
        }
        _ => heartwood_kernel::info!("Heartwood Core {VERSION}: a relay of {token} on {network}"),
    }
    log_warnings(&relay.warnings);
    super::open_files::warn_if_short(files, super::open_files::needed(&relay, role));
    if !precautions.process {
        // Said again here: the line of the precautions came before the logger.
        heartwood_kernel::warning!(
            "Could not turn off core files and attaches for this process (RLIMIT_CORE and PR_SET_DUMPABLE)"
        );
    }
    // The last step before the components start.
    crate::selftest::at_start(role.name()).map_err(|e| RelayError::SelfTest(e.to_string()))?;
    // The one passphrase of the process: the node key's opening and the forger's keys share it, and
    // the copy of it that is kept is overwritten when the last holder lets go.
    let unlock = Unlocker::new(run.passphrase_file.clone());
    let stop = signals.stop_flag();
    let result = prepare_with(&relay, &unlock, &stop).and_then(|mut prepared| {
        heartwood_kernel::info!(
            "The relay's files, options, node key (node id {}) and stored chain (height {}) are in order",
            prepared.identity.node_id(),
            prepared.restored.state.height()
        );
        let forger = super::forger::plan_with(role, &relay, &unlock);
        if let Some(plan) = &forger {
            plan.prepare_relay(&mut prepared.p2p);
        }
        // After the core role's forger has had its address allowed: only a relay that nobody can
        // reach by its internal routes says so.
        if prepared.p2p.remote_access.is_empty() {
            heartwood_kernel::warning!(
                "remoteAccess is empty: no forger can reach this relay's internal routes"
            );
        }
        let seed_options = prepared.p2p.clone();
        check_stop(&stop)?;
        runtime.block_on(async {
            let mut started = start_serving(&relay, prepared).await?;
            started.refresh_seeds_of(&relay.crypto.network.name, &seed_options);
            let attached = match forger {
                Some(plan) => match super::forger::attach(plan, &started).await {
                    Ok(attached) => Some(attached),
                    Err(error) => {
                        let failed = RelayError::Component(error.to_string());
                        return started.stop(Err(failed)).await;
                    }
                },
                None => None,
            };
            // The keys are open (the forger has none, or has opened them): the kept copy of the
            // passphrase is overwritten now, not when the process ends.
            unlock.release();
            let ended = started.wait(signals.requested()).await;
            if let Some(attached) = attached {
                attached.stop().await;
            }
            started.stop(ended).await
        })
    });
    // A stop during the start is a graceful stop: nothing served, nothing to flush.
    let result = match result {
        Err(RelayError::Stopped) => {
            heartwood_kernel::info!("Stopped before serving, as asked");
            Ok(())
        }
        other => other,
    };
    if let Err(error) = &result {
        log_error(error);
    }
    runtime.shutdown_timeout(Duration::from_secs(5));
    result
}

/// Start the relay `relay run` serves, with what a harness build adds (`harness_extras`); the
/// tests of the harness files start it through this function, as `launch` does.
pub(crate) async fn start_serving(
    relay: &RelayConfig,
    prepared: Prepared,
) -> Result<Serving, RelayError> {
    let extras = harness_extras(relay)?;
    Serving::start_with(relay, prepared, 0, extras).await
}

/// What a harness build (feature `difftest`) starts with besides a release build's parts.
fn harness_extras(relay: &RelayConfig) -> Result<Extras, RelayError> {
    #[cfg(feature = "difftest")]
    {
        crate::harness::extras(&relay.env).map_err(config)
    }
    #[cfg(not(feature = "difftest"))]
    {
        let _ = relay;
        Ok(Extras::default())
    }
}

/// Log what the configuration does not honour, one line each.
pub(crate) fn log_warnings(warnings: &[String]) {
    for warning in warnings {
        heartwood_kernel::warning!("{warning}");
    }
}

/// Log the error a role ended on.
pub(crate) fn log_error(error: &dyn std::fmt::Display) {
    heartwood_kernel::error!("{error}");
}

/// The read-only connections the peer-to-peer server reads the store on.
const PEER_READERS: usize = 4;

/// How long a relay's stop waits for the follower to end before it is ended.
const FOLLOWER_STOP_WITHIN: Duration = Duration::from_secs(10);

/// What a start has read and checked before the node thread would be started.
pub struct Prepared {
    /// The peer-to-peer options, with the node's version, seeds, sources and the pool's post limit.
    pub p2p: P2pOptions,
    /// The node key as the TLS identity.
    pub identity: NodeIdentity,
    /// The store.
    pub store: ChainStore,
    /// Primary and derived database root resolved under the profile lock.
    pub(crate) stores: PathBuf,
    /// The state at the store's tip and how it was obtained.
    pub restored: Restored,
    /// The validators the relay hosts, when `validators.json` lists them.
    pub hosted: Option<Vec<Address>>,
    /// The ids the node's own lists give for addresses.
    pub known: Arc<KnownIds>,
    /// The rules blocks are judged by.
    pub rules: NetworkRules,
    /// The pool's options.
    pub pool: heartwood_pool::Options,
    /// The genesis block the network pins, and its bytes.
    pub genesis: (heartwood_blockchain::PinnedGenesis, Vec<u8>),
    /// The node API's options; none when the profile leaves the API out or turns it off.
    pub api: Option<heartwood_api::ApiConfig>,
}

/// Read and check what a start needs before the node thread: milestones that turn on no feature of
/// the asset release this build does not apply ([`crate::config::refuse_unbuilt_seedbed_at_start`]),
/// every option, the node key (opened once, so that a wrong passphrase is found now), the stored
/// chain restored against the pinned genesis block, the version floor at the stored tip, and the
/// registration of the node key by a validator the relay hosts. A refusal stops the start before
/// anything runs.
pub fn prepare(relay: &RelayConfig, run: &RelayRun) -> Result<Prepared, RelayError> {
    let unlock = Unlocker::new(run.passphrase_file.clone());
    prepare_with(relay, &unlock, &StopFlag::never())
}

/// Stop the start between its steps when a stop was requested ([`RelayError::Stopped`]).
pub(super) fn check_stop(stop: &StopFlag) -> Result<(), RelayError> {
    match stop.requested() {
        true => Err(RelayError::Stopped),
        false => Ok(()),
    }
}

/// [`prepare`] with the process's one `unlock`: the passphrase it asks for is the one the core
/// role's forger opens its keys with, so that a person types it once. A stop requested while it
/// runs ends it between two steps with [`RelayError::Stopped`].
pub fn prepare_with(
    relay: &RelayConfig,
    unlock: &Unlocker,
    stop: &StopFlag,
) -> Result<Prepared, RelayError> {
    // A feature switch of the asset release whose rules are skeletons stops the start; the group
    // that builds a feature's rules removes its switch from the list this reads.
    crate::config::refuse_unbuilt_seedbed_at_start(&relay.crypto.milestones).map_err(config)?;
    // Every option first.
    let cpus = std::thread::available_parallelism().map_or(1, NonZero::get);
    let hrp = relay.crypto.network.hrp;
    let pool_options = options::pool(
        &relay.entry(Package::Pool),
        &relay.env,
        &relay.paths.data,
        cpus,
        hrp,
    )
    .map_err(config)?;
    options::database(&relay.entry(Package::Database)).map_err(config)?;
    let mut p2p = options::p2p(&relay.entry(Package::P2p), &relay.env).map_err(config)?;
    p2p.version = VERSION.to_owned();
    p2p.seeds = (relay.peers.list.iter())
        .map(|peer| PeerAddress {
            ip: seed_ip(peer).map_or_else(|| peer.ip.clone(), |ip| ip.to_string()),
            port: peer.port,
        })
        .collect();
    p2p.sources.clone_from(&relay.peers.sources);
    // The pool's post limit is what the server takes from a peer when it is above the batch of
    // 40 that every relay posts in (`heartwood_p2p::options::POST_BATCH`).
    p2p.max_transactions_per_request = pool_options.max_transactions_per_request;
    options::blockchain(&relay.entry(Package::Blockchain)).map_err(config)?;
    let api = match relay.components.contains(&Package::Api) {
        true => {
            let port = relay.crypto.network.ports.as_ref().map(|ports| ports.api);
            options::api(&relay.entry(Package::Api), port).map_err(config)?
        }
        false => None,
    };
    heartwood_p2p::devnet::guard(&p2p, &relay.crypto.network.name).map_err(config)?;
    // No key log, as the profile requires of every start.
    refuse_key_log().map_err(config)?;
    check_stop(stop)?;
    let stores = super::generation::configured(&relay.paths.data).map_err(component)?;
    if let Some(height) = heartwood_crypto::managers::config::SEALING_HEIGHT {
        heartwood_database::sealing::require_ready(&stores, height).map_err(component)?;
    }
    // The node key, opened once.
    let key = open_node_key(&relay.paths.config, &relay.network, &relay.token, unlock)?;
    check_stop(stop)?;
    let identity = NodeIdentity::new(Arc::clone(&key) as Arc<dyn heartwood_p2p::tls::SeedSource>);
    // The pinned genesis block and the stored chain.
    let (pinned, genesis_bytes) = pinned_genesis(&relay.crypto).map_err(config)?;
    let rules = NetworkRules::for_profile(&relay.crypto, &pinned, &relay.token).map_err(config)?;
    let genesis = (pinned.clone(), genesis_bytes.clone());
    let mut store = heartwood_blockchain::restore::open_for_restore(
        &Settings::in_data_dir(&stores),
        &rules,
        &pinned,
        &genesis_bytes,
    )
    .map_err(component)?;
    check_stop(stop)?;
    if stores != relay.paths.data {
        let db = store.database();
        super::generation::check_anchor(
            &relay.paths.data,
            relay.crypto.network.chain_id,
            &pinned.genesis_hash,
            db,
            db.history_floor().map_err(component)?,
        )
        .map_err(component)?;
    }
    if store.database().activation().is_some()
        && crate::markers::honoured(&relay.replay_marker(), &relay.paths.data)
    {
        heartwood_blockchain::restore::check_before_clear(
            store.database(),
            &rules,
            &pinned,
            &genesis_bytes,
        )
        .map_err(component)?;
    }
    clear_saved_states(relay, &mut store)?;
    check_stop(stop)?;
    let restored = restore(&mut store, &rules, &pinned, &genesis_bytes).map_err(component)?;
    check_stop(stop)?;
    version_floor(relay, &restored.state, &p2p.minimum_versions)?;
    let hosted = hosted_validators(&relay.paths.config, hrp).map_err(config)?;
    // A relay that hosts validators presents a node key one of them registered; a relay that hosts
    // none (a public node, a sentry, a seed) presents any node key it likes.
    if hosted.is_some() {
        let registered = hosted_node_keys(&restored.state, hosted.as_deref());
        check_node_key(&key, &registered)?;
    }
    // The pins and the lists give ids; a pin that names a node twice is refused.
    operator_pins(&p2p.pinned_peers).map_err(config)?;
    let known = Arc::new(KnownIds::new());
    for peer in &relay.peers.list {
        if let (Some(ip), Some(id)) = (seed_ip(peer), peer.node_id) {
            known.list(ip, heartwood_p2p::node_id::NodeId(id));
        }
    }
    Ok(Prepared {
        p2p,
        identity,
        store,
        stores,
        restored,
        hosted,
        known,
        rules,
        pool: pool_options,
        genesis,
        api,
    })
}

/// `heartwood state clear`'s marker, `clear-saved-states.lock` in the temp directory
/// (docs/operating.md section 19): when the marker is honoured ([`crate::markers::honoured`]), the
/// saved states are cleared by the command's store step
/// ([`heartwood_blockchain::rollback::clear_state`]: the blocks, the applied milestone entries and
/// the decided recovery records stay) and then the marker is removed, before the stored chain is restored, which then replays
/// from the genesis block. Whether the marker was honoured. A failure between the two steps stops
/// the start and leaves the marker, so that the next start clears again: a clear of a cleared
/// store changes nothing.
pub fn clear_saved_states(relay: &RelayConfig, store: &mut ChainStore) -> Result<bool, RelayError> {
    let marker = relay.replay_marker();
    if !crate::markers::honoured(&marker, &relay.paths.data) {
        return Ok(false);
    }
    heartwood_blockchain::rollback::clear_state(store.database_mut()).map_err(component)?;
    fs::remove_file(&marker).map_err(|source| {
        component(format!(
            "The saved states were cleared, but {} could not be removed ({source}): remove it, then start again",
            marker.display()
        ))
    })?;
    heartwood_kernel::info!(
        "Cleared the saved states as {} asked: the state is replayed from the stored blocks",
        marker.display()
    );
    Ok(true)
}

/// Open the pool's storage, cleared first when its marker (`clear-pool.lock` in the temp
/// directory) is honoured.
fn open_pool(
    options: heartwood_pool::Options,
    marker: &Path,
    data: &Path,
) -> Result<Pool, RelayError> {
    clear_pool(&options.storage, marker, data)?;
    Pool::open(options, None).map_err(component)
}

/// `heartwood pool clear`'s marker, `clear-pool.lock` in the temp directory: when the marker is
/// honoured by the rule of the state marker ([`crate::markers::honoured`]: a regular file nobody
/// else linked or may write, in a directory of the relay's user; a link is never followed), the
/// pool's file and its `-shm` and `-wal` files are removed, then the marker. A file that cannot be
/// removed for another reason than that it is not there stops the start and leaves the marker, so
/// that the next start clears again; so does a marker that cannot be removed after the files are
/// gone (a clear of a cleared pool changes nothing). Whether the marker was honoured.
fn clear_pool(storage: &Path, marker: &Path, data: &Path) -> Result<bool, RelayError> {
    if !crate::markers::honoured(marker, data) {
        return Ok(false);
    }
    let suffixed = |suffix: &str| {
        let mut name = storage.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    };
    for file in [storage.to_path_buf(), suffixed("-shm"), suffixed("-wal")] {
        match fs::remove_file(&file) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(component(format!(
                    "{} could not be removed ({error}), so the pool was not cleared as {} asked: remove it, then start again",
                    file.display(),
                    marker.display()
                )));
            }
        }
    }
    fs::remove_file(marker).map_err(|source| {
        component(format!(
            "The pool was cleared, but {} could not be removed ({source}): remove it, then start again",
            marker.display()
        ))
    })?;
    heartwood_kernel::info!(
        "Cleared the pool as {} asked: it starts empty",
        marker.display()
    );
    Ok(true)
}

/// The version floor of `relay`'s milestones at the tip of the stored `state`, with the peers'
/// version gate and the p2p option's minimum versions `configured`
/// ([`super::check_floor_at_tip`]).
pub fn version_floor(
    relay: &RelayConfig,
    state: &heartwood_state::State,
    configured: &[String],
) -> Result<(), RelayError> {
    let files = &relay.crypto;
    super::check_floor_at_tip(
        &files.milestones,
        &files.network.name,
        state.round(),
        state.height(),
        configured,
    )
    .map_err(|error| RelayError::Config(error.to_string()))
}

/// The ids of the node keys the validators in `hosted` registered, from `state`; every validator's
/// when `hosted` is `None`. A key registered only by a validator this relay does not host is not
/// one of them.
pub fn hosted_node_keys(state: &heartwood_state::State, hosted: Option<&[Address]>) -> Vec<KeyId> {
    let records = state.ledger().validators().iter();
    (records.filter(|record| hosted.is_none_or(|list| list.contains(&record.account))))
        .map(|record| record.keys.node.key_id())
        .collect()
}

/// Check the relay's node key against `registered`, the node keys of the validators the relay
/// hosts ([`hosted_node_keys`]). No registered node key at all (a chain none of whose hosted
/// validators exists yet) checks nothing and says so.
pub fn check_node_key(key: &NodeKey, registered: &[KeyId]) -> Result<(), RelayError> {
    if registered.is_empty() {
        heartwood_kernel::warning!(
            "No validator this relay hosts has registered a node key: the node key of this relay is not checked"
        );
        return Ok(());
    }
    node_key::check_registered(key, registered).map_err(config)
}

/// The relay's node key, opened once for the whole start. The file is read as
/// `heartwood_p2p::identity::load_stored` reads it: a file that holds the seed is refused on a
/// network that does not allow plaintext secrets (before the seed is decoded); a file that names
/// an encrypted key file has that key file opened with the passphrase `unlock` gives, asked for at
/// the terminal or read from the passphrase file, the process made undumpable first. A relay
/// without the file does not start: every connection of the wire is authenticated by the node
/// key.
pub(crate) fn open_node_key(
    config_dir: &Path,
    network: &str,
    token: &str,
    unlock: &Unlocker,
) -> Result<Arc<NodeKey>, RelayError> {
    let refused_on = (!plaintext_allowed(network)).then_some(network);
    match node_key::load_stored(config_dir, refused_on) {
        Err(NodeKeyError::Missing(path)) => {
            let make = match refused_on {
                Some(network) => sealed_node_key_steps(config_dir, network, token),
                None => "make one with `heartwood config node-key`".to_owned(),
            };
            Err(config(format!(
                "{} is missing: the relay's wire is authenticated by its node key; {make}",
                path.display()
            )))
        }
        Err(error) => Err(config(error)),
        Ok(Stored::Plain(key)) => {
            if refused_on.is_some() {
                return Err(config(plaintext_refusal(network)));
            }
            Ok(Arc::new(key))
        }
        Ok(Stored::Sealed(sealed)) => {
            let file = node_key::path(config_dir);
            // Before the passphrase is read or the seed opened: no core file, no attach.
            super::hardening::harden_process_for(network).map_err(config)?;
            let store = heartwood_cli::node_key::read_sealed(
                config_dir,
                &sealed.keystore,
                &sealed.key_id,
                network,
                token,
            )
            .map_err(config)?;
            let passphrase = unlock.passphrase().map_err(|why| {
                config(format!(
                    "the node key file {} names an encrypted key file: {why}",
                    file.display()
                ))
            })?;
            let opened = store
                .open(&passphrase)
                .map_err(|error| config(format!("the key file {}: {error}", sealed.keystore)))?;
            let seed = LockedSeed::from_unlocked(&opened).map_err(config)?;
            let key = NodeKey::from_keeper(Box::new(seed), sealed.key_id, &file).map_err(config)?;
            warn_weak_key(
                &config_dir.join(sealed.keystore),
                opened.info().below_new_file_cost,
            );
            if let Some(note) = heartwood_cli::key::secret_memory_note() {
                heartwood_kernel::warning!("{note}");
            }
            Ok(Arc::new(key))
        }
    }
}

/// The steps that make the node key of `config_dir` on `network`, where a node key must be
/// sealed: an encrypted key file, named in `node-key.json`.
pub(crate) fn sealed_node_key_steps(config_dir: &Path, network: &str, token: &str) -> String {
    let token = heartwood_cli::instance::token_option(token);
    let option = heartwood_cli::instance::flag_option("--network", network);
    format!(
        "on {network} the node key is sealed: make an encrypted key file in {dir} (`heartwood key new {dir}/node.key`, or `heartwood key encrypt` for an existing seed) and name it with `heartwood config node-key {option} --keystore node.key{token}`",
        dir = config_dir.display()
    )
}

pub(super) fn warn_weak_key(path: &Path, weak: bool) {
    if weak {
        heartwood_kernel::warning!(
            "{path:?}: low Argon2id cost. Run `heartwood key change-passphrase`"
        );
    }
}

/// A started relay's node key as its own start would read it, checked before the relay is started
/// under a supervisor: a plaintext node key on a network that refuses it, and a sealed one that
/// the started relay could not open (it has no terminal, so it needs `passphrase_file`), are
/// refused here, where the operator is. With the file the key is opened once, so that a wrong
/// passphrase is found now and not in the background.
pub(crate) fn check_started_node_key(
    instance: &heartwood_cli::instance::Instance,
    passphrase_file: Option<&Path>,
    flag: Option<&str>,
) -> Result<(), RelayError> {
    // Before the key file or the passphrase is read.
    super::hardening::harden_process_for(&instance.network).map_err(config)?;
    let dir = &instance.paths.config;
    if passphrase_file.is_none()
        && let Ok(Stored::Sealed(sealed)) = node_key::load_stored(dir, None)
    {
        heartwood_cli::node_key::read_sealed(
            dir,
            &sealed.keystore,
            &sealed.key_id,
            &instance.network,
            &instance.token,
        )
        .map_err(config)?;
        return Err(config(format!(
            "{} names an encrypted key file, and {}",
            node_key::path(dir).display(),
            no_terminal(instance.role, flag)
        )));
    }
    let unlock = Unlocker::new(passphrase_file.map(Path::to_path_buf));
    let first = publish_first(instance, &node_key::path(dir));
    open_node_key(dir, &instance.network, &instance.token, &unlock)
        .map(|_| ())
        .map_err(|error| config(format!("{first}{error}")))
}

/// What the start of `instance` says before the refusal over `key`, a key file of its role that is
/// not there, while `config publish` has written nothing yet: that this comes first. Empty else.
pub(super) fn publish_first(instance: &heartwood_cli::instance::Instance, key: &Path) -> String {
    let dir = &instance.paths.config;
    let missing = |e: std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    if !fs::symlink_metadata(key).is_err_and(missing)
        || heartwood_kernel::config::env::published(dir)
    {
        return String::new();
    }
    format!(
        "{} holds no configuration yet: run `heartwood config publish {}{}` first; after that, ",
        dir.display(),
        heartwood_cli::instance::flag_option("--network", &instance.network),
        heartwood_cli::instance::token_option(&instance.token)
    )
}

/// Why a started `role` cannot open a sealed key, and what to do: give `flag`, the option of the
/// command that starts it (`None`: the command takes none, so start the role again with one), or
/// run the role in the foreground.
pub(crate) fn no_terminal(role: Role, flag: Option<&str>) -> String {
    let name = role.name();
    let give = match flag {
        Some(flag) => format!("give {flag}"),
        None => format!("stop it and start it with `{name} start --passphrase-file PATH`"),
    };
    format!(
        "a started {name} has no terminal to ask for its passphrase: {give} (a service manager's credential), or run the {name} in the foreground with `{name} run`"
    )
}

/// The addresses the host itself has, which are never peers: Linux's local IPv4 routes and its
/// IPv6 interface addresses (none elsewhere).
pub fn interfaces() -> Vec<IpAddr> {
    let read = |path: &str| fs::read_to_string(path).unwrap_or_default();
    let (mut addresses, mut last) = (Vec::new(), None);
    for line in read("/proc/net/fib_trie").lines() {
        let line = line.trim().trim_start_matches(['|', '+', '-', ' ']);
        match line.parse::<Ipv4Addr>() {
            Ok(address) => last = Some(address),
            Err(_) if line.contains("/32 host LOCAL") => addresses.extend(last.map(IpAddr::V4)),
            Err(_) => {}
        }
    }
    let hex = |line: &str| u128::from_str_radix(line.split_whitespace().next()?, 16).ok();
    addresses.extend(
        read("/proc/net/if_inet6")
            .lines()
            .filter_map(hex)
            .map(|bits| IpAddr::V6(Ipv6Addr::from(bits))),
    );
    addresses.sort();
    addresses.dedup();
    addresses
}

type Client = Communicator<Connector, PeerVerifier, Rules>;
type Acceptor = IdentifyingAcceptor<PeerProcessor<Client, Rules>>;
/// The network monitor of the relay.
pub type Monitor = NetworkMonitor<Client, Acceptor, Rules>;

/// What [`assemble`] makes the relay's parts from.
pub struct AssembleParts {
    /// The peer-to-peer options.
    pub options: Arc<P2pOptions>,
    /// The node key as the TLS identity.
    pub identity: NodeIdentity,
    /// The node as the client reads it.
    pub view: Arc<NodeView>,
    /// The node thread.
    pub node: Arc<dyn NodeCalls>,
    /// The boot, the first sync, the wake-up and the block ping.
    pub links: Arc<Links>,
    /// The machine's `newBlock` state and the queue's running state.
    pub queue: watch::Receiver<QueueState>,
    /// The record of online validators the pool reads for `ERR_OFFLINE`.
    pub online: Arc<Mutex<ValidatorVersions>>,
    /// The validators the relay hosts; none when it does not know.
    pub hosted: Option<Vec<Address>>,
    /// The ids the node's lists give for addresses.
    pub known: Arc<KnownIds>,
    /// The node's event bus.
    pub bus: EventBus,
    /// The wall clock.
    pub clock: Arc<dyn Clock>,
    /// The node API's port; 0 offers none.
    pub api_port: u16,
    /// The record of announced activations the node reads its hold from; `None` makes one that
    /// counts and never holds.
    pub activations: Option<Arc<ActivationRecord>>,
}

/// The relay's peer-to-peer parts, bound and serving.
pub struct Relay {
    /// The listener.
    pub server: Arc<P2pServer>,
    /// The network monitor: discovery, cleansing, downloads and broadcasts.
    pub monitor: Arc<Monitor>,
    /// The live peer status, including the time of each successful ping.
    pub(super) repository: Arc<PeerRepository>,
    /// The ids the node's lists give for addresses, which a fetched seed list adds to.
    pub known: Arc<KnownIds>,
    /// The forger's attestation links.
    pub attestation: Arc<AttestationLinks>,
    /// The services the server reads.
    pub services: Arc<RelayServices>,
    /// The peers the relay never names, as the server and the API's peer list read them.
    pub hidden: Arc<HiddenPeers>,
    /// The wire's parts that outlive the listener: the connector, the keys and the pins.
    pub transport: TransportView,
    /// The activations seated validators announce that this node does not know, from the
    /// peers' hellos.
    pub activations: Arc<ActivationRecord>,
    shutdown: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

/// The parts of the transport the rest of the node reads once the listener has taken the wire.
pub struct TransportView {
    /// The verified keys of the connections.
    pub keys: Arc<heartwood_p2p::tls::PeerKeys>,
    /// The node's own id.
    pub node_id: heartwood_p2p::tls::NodeId,
}

impl Relay {
    /// The first step of the graceful shutdown: close the forger's sessions, then stop accepting
    /// and close every socket, and wait for the server's tasks.
    pub async fn stop(self) {
        self.server.close_forger_sessions();
        let _ = self.shutdown.send(true);
        for task in self.tasks {
            let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        }
    }
}

/// Make the relay's peer-to-peer parts over `parts` and bind the listener; a listener that cannot
/// bind is the error, as the reference ends its application when its server cannot start.
pub async fn assemble(parts: AssembleParts) -> Result<Relay, RelayError> {
    let AssembleParts {
        options,
        identity,
        view,
        node,
        links,
        queue,
        online,
        hosted,
        known,
        bus,
        clock,
        api_port,
        activations,
    } = parts;
    let known_ids = Arc::clone(&known);
    let activations = activations.unwrap_or_else(|| Arc::new(ActivationRecord::new()));
    let hello = heartwood_p2p::handshake::HelloIdentity {
        node_id: identity.node_id(),
        validator: None,
        p2p_port: options.port,
        api_port,
        indexer_port: 0,
        version: options.version.clone(),
        activations: Some(Arc::clone(&activations)),
    };
    let chain: Arc<dyn heartwood_p2p::ChainView> = view.clone();
    let NodeTransport {
        wire,
        connector,
        keys,
        node_id,
        ..
    } = compose(TransportParts {
        identity,
        hello,
        chain: Arc::clone(&chain),
        pins: operator_pins(&options.pinned_peers).map_err(config)?,
        known: Arc::clone(&known),
        local: options.addressing.bind_address(),
    })
    .map_err(component)?;

    // The client.
    let rules = Arc::new(Rules::from_options(&options));
    let repository = Arc::new(PeerRepository::new());
    let events: Arc<dyn heartwood_p2p::PeerEvents> =
        Arc::new(super::services::BusEvents(bus.clone()));
    let runtime = Handle::current();
    // The store a status reply is served from rotates its choice by the node's own id and by a
    // secret drawn here from the system's randomness, once.
    let attestations =
        heartwood_p2p::attestation::AttestationStore::random_keyed(node_id.0).map_err(component)?;
    // One sanction of finality conflicts, read by the client and the server alike.
    let conflicts =
        ConflictSanctions::new(options.finality_conflict_disconnect, Arc::clone(&clock));
    let conflicts = Arc::new(conflicts.with_keys(Arc::clone(&keys) as Arc<dyn VerifiedKeys>));
    let verifier = PeerVerifier::new(Arc::clone(&chain), view.clone(), Arc::clone(&clock));
    let client = Communicator::new(CommunicatorParts {
        transport: Arc::new(connector),
        verifier: Arc::new(verifier.with_conflicts(Arc::clone(&conflicts))),
        rules: Arc::clone(&rules),
        repository: Arc::clone(&repository),
        chain: Arc::clone(&chain),
        online: announcing(&online, &activations, &chain),
        attestations: attestations.clone(),
        events: Arc::clone(&events),
        options: Arc::clone(&options),
        clock: Arc::clone(&clock),
        runtime: runtime.clone(),
    });
    let client = Arc::new(client.map_err(component)?);
    let acceptor = PeerProcessor::new(ProcessorParts {
        client: Arc::clone(&client),
        rules: Arc::clone(&rules),
        repository: Arc::clone(&repository),
        events: Arc::clone(&events),
        options: Arc::clone(&options),
        interfaces: interfaces(),
        clock: Arc::clone(&clock),
    })
    .with_discovery_ids(known);
    // One node id is one peer: each acceptance binds the id the address's handshake proved.
    let acceptor = Arc::new(
        IdentifyingAcceptor::new(
            Arc::new(acceptor.with_conflicts(Arc::clone(&conflicts))),
            Arc::clone(&repository),
            Arc::clone(&keys) as Arc<dyn VerifiedKeys>,
        )
        .with_own_id(node_id),
    );

    // The services and the forger's attestation links.
    let services = Arc::new(RelayServices {
        node,
        view: Arc::clone(&view),
        links,
        sources: Arc::new(BlockSources::default()),
        queue,
        bus,
        clock: Arc::clone(&clock),
        announce: Arc::new(Announcements::new(
            Arc::clone(&clock),
            heartwood_p2p::options::POST_BATCH,
        )),
        activations: Arc::clone(&activations),
    });
    let as_node: Arc<dyn NodeServices> = services.clone();
    // The attestations the forger's links post feed the same online record as the peers' do,
    // which the pool reads for `ERR_OFFLINE`: a validator whose forger is on this node counts
    // online here as it does on the other nodes.
    let mut session = AttestationLinks::new(Arc::clone(&as_node), Arc::clone(&clock))
        .with_store(attestations)
        .with_online(announcing(&online, &activations, &chain));
    if let Some(hosted) = hosted {
        session = session.hosting(hosted);
    }
    let attestation = Arc::new(session);

    // The monitor, downloading by the node's policy, with the keys the wire verified.
    let sampler = Sampler::from_os().map_err(component)?;
    let monitor = NetworkMonitor::new(MonitorParts {
        client,
        acceptor: Arc::clone(&acceptor),
        rules,
        repository: Arc::clone(&repository),
        chain: Arc::clone(&chain),
        events,
        options: Arc::clone(&options),
        clock: Arc::clone(&clock),
        sampler,
        runtime: runtime.clone(),
    })
    .with_download_policy(DownloadPolicy::NODE)
    .with_verified_keys(Arc::clone(&keys) as Arc<dyn VerifiedKeys>)
    .with_conflicts(Arc::clone(&conflicts));
    let monitor = Arc::new(monitor);

    // The server: the peer side over the monitor, the controllers, the listener.
    let side: Arc<dyn heartwood_p2p::PeerSide> = Arc::new(MonitorSide {
        monitor: Arc::clone(&monitor),
        repository: Arc::clone(&repository),
        acceptor,
        keys: Arc::clone(&keys) as Arc<dyn VerifiedKeys>,
        clock: Arc::clone(&clock),
        runtime,
    });
    let hidden = HiddenPeers::new(options.hidden_peers.iter().cloned())
        .with_keys(Arc::clone(&keys) as Arc<dyn VerifiedKeys>);
    let hidden = Arc::new(hidden);
    let status = StatusServer::new(
        Arc::clone(&as_node),
        Arc::clone(&attestation),
        Arc::clone(&clock),
    );
    let status = Arc::new(status.with_peers(Arc::clone(&side)));
    let scoring = Arc::new(Scoring::default());
    let handlers = Controllers::new(ControllerParts {
        node: Arc::clone(&as_node),
        peers: Arc::clone(&side),
        attestation: Arc::clone(&attestation),
        status: Arc::clone(&status),
        clock,
        options: Arc::clone(&options),
        scoring: Arc::clone(&scoring),
        hidden: Arc::clone(&hidden),
    });
    let handlers = Arc::new(handlers.with_conflicts(Arc::clone(&conflicts)));
    let server = P2pServer::bind_wire(
        ServerParts {
            options: ServerOptions::from_p2p(&options),
            node: as_node,
            peers: side,
            handlers,
            events: attestation.clone(),
            scoring,
        },
        wire,
    )
    .await
    .map_err(component)?;
    server.use_conflicts(conflicts);
    let (server, (shutdown, signal)) = (Arc::new(server), watch::channel(false));
    let serving = (Arc::clone(&server), signal.clone());
    let announcing = (
        Arc::clone(&monitor),
        Arc::clone(&services.announce),
        Arc::clone(&services.view),
        signal.clone(),
    );
    let assessing = (Arc::clone(&activations), Arc::clone(&chain), signal.clone());
    let tasks = vec![
        tokio::spawn(assess(assessing.0, assessing.1, assessing.2)),
        tokio::spawn(async move { serving.0.serve(serving.1).await }),
        tokio::spawn(async move { status.run(signal).await }),
        tokio::spawn(announce::run(
            announcing.0,
            announcing.1,
            announcing.2,
            announcing.3,
            announce::ANNOUNCE_TICK,
        )),
    ];
    Ok(Relay {
        server,
        monitor,
        repository,
        known: known_ids,
        attestation,
        services,
        hidden,
        transport: TransportView { keys, node_id },
        activations,
        shutdown,
        tasks,
    })
}

/// How often the hold for an announced activation is judged again besides each hello: the seats
/// and the tip move with the chain.
const ASSESS_TICK: Duration = Duration::from_secs(2);

/// Judge the hold for an announced activation every [`ASSESS_TICK`] until `stop`.
async fn assess(
    record: Arc<ActivationRecord>,
    chain: Arc<dyn heartwood_p2p::ChainView>,
    mut stop: watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(ASSESS_TICK);
    loop {
        tokio::select! {
            _ = tick.tick() => {
                record.assess(chain.as_ref());
            }
            _ = stop.changed() => return,
        }
    }
}

/// The online record the attestations feed, which also tells `activations` what each seated
/// validator's own attestation announces.
fn announcing(
    online: &Arc<Mutex<ValidatorVersions>>,
    activations: &Arc<ActivationRecord>,
    chain: &Arc<dyn heartwood_p2p::ChainView>,
) -> Arc<dyn heartwood_p2p::OnlineSink> {
    Arc::new(heartwood_p2p::activation_record::AnnouncingOnline {
        online: Arc::new(super::chain::OnlineRecord(Arc::clone(online))),
        record: Arc::clone(activations),
        chain: Arc::clone(chain),
        activation_of: heartwood_pool::validator_versions::activation_of,
    })
}

/// What the node reads of the relay's record of announced activations: the hold.
struct RecordHold(Arc<ActivationRecord>);

impl heartwood_blockchain::ActivationHold for RecordHold {
    fn hold_height(&self) -> Option<u32> {
        self.0.hold_height()
    }

    fn holds_after(&self, tip: u32) -> bool {
        self.0.holds_after(tip)
    }
}

/// The relay's record of announced activations: it holds at the finality supermajority of the
/// seats, and keeps its statements in the data directory `data` across restarts, read back here.
fn activation_record(data: &std::path::Path, chain_id: u64, genesis: [u8; 32]) -> ActivationRecord {
    let path = super::activation_file::path_in(data);
    let restored = super::activation_file::read(&path, chain_id, &genesis);
    let keeper: heartwood_p2p::activation_record::Keeper = Box::new(move |kept| {
        super::activation_file::write(&path, chain_id, &genesis, kept);
    });
    let record = ActivationRecord::holding(heartwood_blockchain::activation_quorum).kept(keeper);
    record.restore(restored);
    record
}

/// A relay that is serving: the node thread, the snapshot made of what it publishes, and the
/// peer-to-peer parts over them.
pub struct Serving {
    /// The peer-to-peer parts.
    pub relay: Relay,
    /// The node thread.
    pub handle: NodeHandle,
    /// The node as the client and the server read it.
    pub view: Arc<NodeView>,
    /// The node's event bus.
    pub bus: EventBus,
    /// The record of online validators the attestations feed and the pool reads.
    pub online: Arc<Mutex<ValidatorVersions>>,
    /// The follower: what it publishes, a nudge, and its stop.
    pub follower: heartwood_blockchain::follower::FollowerHandle,
    /// The policy that holds peers to the blocks the node refused.
    pub faults: Arc<BlockFaults>,
    /// The node API's server, when it is served.
    api: Option<heartwood_api::ServerHandle>,
    node: Node,
    fatal: watch::Receiver<Option<NodeFatal>>,
    stop_publisher: watch::Sender<bool>,
    publisher: tokio::task::JoinHandle<()>,
    following: tokio::task::JoinHandle<()>,
    followed: watch::Receiver<Option<Result<(), FollowerError>>>,
    seeds: Option<SeedRefresh>,
}

/// The relay's error for a fatal error of the node thread.
fn fatal_of(fatal: NodeFatal) -> RelayError {
    match fatal {
        NodeFatal::Conservation(stop) => {
            let line = stop.log_line();
            heartwood_kernel::error!("{line}");
            RelayError::Conservation(line)
        }
        other => {
            heartwood_kernel::error!("The node stops: {other}");
            RelayError::Fatal(other.to_string())
        }
    }
}

/// What the indexer role changes in a start of the relay's parts: its node thread keeps no pool,
/// its observer hears every applied and removed block, and its sink hears the refusals before the
/// relay's policy does.
#[derive(Default)]
pub struct Extras {
    /// Whether the node thread runs without a pool.
    pub no_pool: bool,
    /// Who sees every state change on the node thread.
    pub observer: Option<Box<dyn heartwood_blockchain::CommitObserver>>,
    /// Wraps the relay's sink of refused blocks in another that passes the refusals on.
    pub wrap_sink: Option<WrapSink>,
    /// How often the follower asks the peers for their unconfirmed transactions, when it is not
    /// the default (a test that watches the announcements apart from the poll).
    pub tx_poll: Option<Duration>,
    /// Whether the node reads and writes no finality anchor file (the indexer's node: only the
    /// relay keeps one).
    pub no_anchor: bool,
}

impl Extras {
    /// The indexer's: its node thread keeps no pool and no finality anchor file.
    pub fn indexer() -> Extras {
        Extras {
            no_pool: true,
            no_anchor: true,
            ..Extras::default()
        }
    }

    /// The finality anchor file the node thread keeps in the data directory `data`: the relay's
    /// node keeps one, the indexer's none.
    fn anchor_path(&self, data: &Path) -> Option<PathBuf> {
        (!self.no_anchor).then(|| heartwood_blockchain::finality_anchor::path_in(data))
    }
}

/// Makes a sink of refused blocks over the relay's own.
pub type WrapSink = Box<
    dyn FnOnce(Arc<dyn heartwood_blockchain::BlockSink>) -> Arc<dyn heartwood_blockchain::BlockSink>
        + Send,
>;

impl Serving {
    /// Start the node thread over the store of `prepared` and the relay's parts over what it
    /// publishes. The checks of [`prepare`] opened the store and restored the chain to see them
    /// through; they are closed here and the node thread opens the store again.
    pub async fn start(
        config: &RelayConfig,
        prepared: Prepared,
        api_port: u16,
    ) -> Result<Serving, RelayError> {
        Serving::start_with(config, prepared, api_port, Extras::default()).await
    }

    /// [`Serving::start`] with what the indexer role changes (`extras`).
    pub async fn start_with(
        config: &RelayConfig,
        prepared: Prepared,
        api_port: u16,
        extras: Extras,
    ) -> Result<Serving, RelayError> {
        let Prepared {
            p2p,
            identity,
            store,
            stores,
            restored,
            hosted,
            known,
            rules,
            pool,
            genesis: (pinned, genesis_bytes),
            api,
        } = prepared;
        // The hello announces the API's port when the API is served.
        let api_port = api.as_ref().map_or(api_port, |api| api.address.port());
        let max_per_request = p2p.max_transactions_per_request;
        // The store and the state `prepare` opened were checked; the node thread restores them
        // again from the same files (the checks are the same, the cost is one more read).
        drop((store, restored));
        // A relay may start with no seed to meet only where a chain begins: a development network,
        // or a node told to start a new network. Anywhere else an empty list is a mistake.
        let may_start_alone = heartwood_p2p::devnet::is_devnet_network(&config.crypto.network.name)
            || p2p.network_start;
        let settings = Settings::in_data_dir(&stores);
        let milestones = Arc::new(config.crypto.milestones.clone());
        let network = Arc::new(config.crypto.network.clone());
        let clock: Arc<dyn Clock> = Arc::new(heartwood_kernel::SystemClock);
        let bus = EventBus::new();
        let online = Arc::new(Mutex::new(ValidatorVersions::new()));
        let late = Arc::new(LateSink::default());
        let mut parts = NodeParts::new(Arc::clone(&clock));
        parts.anchor_path = extras.anchor_path(&config.paths.data);
        parts.checkpoint = config.checkpoint;
        let genesis_hash = pinned.genesis_hash;
        let activations = Arc::new(activation_record(
            &config.paths.data,
            network.chain_id,
            genesis_hash,
        ));
        parts.activations = Some(Arc::new(RecordHold(Arc::clone(&activations))));
        if !extras.no_pool {
            let pool = open_pool(pool, &config.pool_marker(), &config.paths.data)?;
            parts.pool = Some(Box::new(pool));
        }
        if let Some(observer) = extras.observer {
            parts.observer = observer;
        }
        parts.listener = Arc::new(BusListener(bus.clone()));
        parts.sink = match extras.wrap_sink {
            Some(wrap) => wrap(late.clone()),
            None => late.clone(),
        };
        parts.online = Arc::clone(&online);
        // One value for the node and the follower: both judge the same bound on how far ahead of
        // the clock a held block's slot may start.
        let limits = QueueLimits::default();
        let node_config = NodeConfig {
            rules,
            pinned,
            genesis_bytes,
            settings: settings.clone(),
            epoch_seconds: i64::from(network.epoch_seconds),
            limits,
            journal_budget: JOURNAL_BYTES,
        };
        let node = Node::spawn(node_config, parts, BlockProcessor).map_err(component)?;
        let handle = node.handle();
        let fatal = node.fatal();

        let links = Arc::new(Links::default());
        let published = PublishParts {
            node: handle.clone(),
            links: Arc::clone(&links),
            milestones: Arc::clone(&milestones),
            network: Arc::clone(&network),
            clock: Arc::clone(&clock),
        };
        let started = async {
            let (snapshot_tx, snapshots) = publish::start(&published).map_err(component)?;
            // The node thread owns the one writer; the serving side reads on read-only
            // connections. The peer-to-peer server and the API have readers of their own, so a
            // heavy API read (a walk over the accounts) cannot keep the blocks from a peer.
            let peer_readers = ReaderPool::open(&settings, PEER_READERS).map_err(component)?;
            let readers = Arc::new(
                ReaderPool::open(&settings, super::api_views::READERS).map_err(component)?,
            );
            let view = Arc::new(NodeView {
                snapshots,
                milestones: Arc::clone(&milestones),
                network: Arc::clone(&network),
                store: Arc::new(peer_readers),
                node: Some(handle.clone()),
            });
            // The statements read back make the hold before any peer is met: the node applies
            // nothing above it after a restart of the same software either.
            activations.assess(view.as_ref());
            let (queue_tx, queue) = watch::channel(QueueState::default());
            let (stop_publisher, stop_signal) = watch::channel(false);
            let relay = assemble(AssembleParts {
                options: Arc::new(p2p),
                identity,
                view: Arc::clone(&view),
                node: Arc::new(handle.clone()),
                links: Arc::clone(&links),
                queue,
                online: Arc::clone(&online),
                hosted,
                known,
                bus: bus.clone(),
                clock: Arc::clone(&clock),
                api_port,
                activations: Some(Arc::clone(&activations)),
            })
            .await?;
            let publisher = tokio::spawn(publish::run(
                published,
                snapshot_tx,
                queue_tx,
                stop_signal,
                Arc::clone(&relay.monitor),
            ));
            // The API reads the node through the committed view, the readers and the node
            // thread; it starts once the peer-to-peer parts exist and stops first.
            let served = match api {
                None => None,
                Some(config) => {
                    let peers = Arc::new(super::api_views::LatePeers::default());
                    peers.set(Arc::new(super::api_views::RelayPeers {
                        monitor: Arc::clone(&relay.monitor),
                        view: Arc::clone(&view),
                        hidden: Arc::clone(&relay.hidden),
                        activations: Arc::clone(&relay.activations),
                    }));
                    let context = super::api_views::context_of(super::api_views::ApiStart {
                        config,
                        views: super::api_views::ViewParts {
                            committed: handle.subscribe(),
                            node: handle.clone(),
                            readers: Arc::clone(&readers),
                            online: Arc::clone(&online),
                            max_per_request,
                            peers,
                            announce: Arc::clone(&relay.services.announce),
                        },
                        network: Arc::clone(&network),
                        milestones: Arc::clone(&milestones),
                        clock: Arc::clone(&clock),
                        software_version: VERSION.to_owned(),
                        release: crate::announcement().1,
                    });
                    let address = context.config.address;
                    if !address.ip().is_loopback() {
                        heartwood_kernel::warning!(
                            "The Public API (HTTP) Server is bound to {address}, which is not a loopback address: it is open to the network"
                        );
                    }
                    match heartwood_api::server::start(context, &Handle::current()) {
                        Ok(server) => {
                            heartwood_kernel::info!(
                                "Public API (HTTP) Server started at http://{}",
                                server.local_addr()
                            );
                            Some(server)
                        }
                        Err(error) => {
                            heartwood_kernel::error!(
                                "Failed to start Public API (HTTP) Server at {address}!"
                            );
                            relay.stop().await;
                            let _ = stop_publisher.send(true);
                            let _ = publisher.await;
                            return Err(component(error));
                        }
                    }
                }
            };
            Ok((relay, view, stop_publisher, publisher, served))
        };
        let (relay, view, stop_publisher, publisher, api) = match started.await {
            Ok(parts) => parts,
            Err(error) => {
                handle.stop();
                let _ = tokio::task::spawn_blocking(move || node.join()).await;
                return Err(error);
            }
        };
        let faults = Arc::new(
            BlockFaults::new(
                Arc::clone(&relay.services.sources),
                relay.monitor.clone(),
                Arc::new(handle.clone()),
                Arc::clone(&clock),
            )
            .with_links(Arc::clone(&links))
            .with_posted(relay.server.clone()),
        );
        late.set(Arc::clone(&faults));
        // The follower boots the network side, downloads, hands the node its blocks and keeps it
        // at the tip; the server answers from its boot on.
        let mut options = FollowerOptions::new(
            &config.crypto.milestones,
            i64::from(config.crypto.network.epoch_seconds),
            limits,
        );
        options.tx_batch = max_per_request;
        if let Some(every) = extras.tx_poll {
            options.timing.tx_poll = every;
        }
        let (follower, follower_handle) = Follower::new(FollowerParts {
            network: MonitorNetwork {
                monitor: Arc::clone(&relay.monitor),
                may_start_alone,
            },
            handoff: NodeHandoff {
                node: handle.clone(),
                sources: Arc::clone(&relay.services.sources),
                links: Arc::clone(&links),
            },
            node: handle.clone(),
            clock: Arc::clone(&clock),
            options,
        });
        let _ = links.follower.set(follower_handle.subscribe());
        faults.on_refetch(Arc::new(follower_handle.clone()));
        let (ended, followed) = watch::channel(None);
        let following = tokio::spawn(async move {
            let result = follower.run().await;
            ended.send_replace(Some(result));
        });
        heartwood_kernel::info!(
            "The relay is serving at {} (node id {})",
            relay.server.local_addr(),
            relay.transport.node_id
        );
        Ok(Serving {
            relay,
            handle,
            view,
            bus,
            online,
            follower: follower_handle,
            faults,
            api,
            node,
            fatal,
            stop_publisher,
            publisher,
            following,
            followed,
            seeds: None,
        })
    }

    /// Start the fetch of the seed list in the background, once, where the network wants one (a
    /// development network and a node without discovery fetch nothing). The relay never waits
    /// for it, and it changes no seed the relay has.
    pub fn refresh_seeds_of(&mut self, network: &str, options: &P2pOptions) {
        if self.seeds.is_none() {
            self.seeds = seed_start::begin(
                network,
                options,
                Arc::clone(&self.relay.monitor),
                Arc::clone(&self.relay.known),
            );
        }
    }

    /// Start the fetch of the seed list at `url` over `connect`, once, in the background.
    pub fn refresh_seeds(&mut self, connect: crate::seed_refresh::Connect, url: &str) {
        if self.seeds.is_none() {
            self.seeds = Some(SeedRefresh::start(
                Arc::clone(&self.relay.monitor),
                Arc::clone(&self.relay.known),
                connect,
                url.to_owned(),
            ));
        }
    }

    /// The fetch of the seed list, when one was started.
    pub fn seed_refresh(&self) -> Option<&SeedRefresh> {
        self.seeds.as_ref()
    }

    /// The address the relay listens at.
    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.relay.server.local_addr()
    }

    /// The address the node API listens at, when it is served.
    pub fn api_addr(&self) -> Option<std::net::SocketAddr> {
        self.api
            .as_ref()
            .map(heartwood_api::ServerHandle::local_addr)
    }

    /// Wait until `shutdown` is ready or the node thread ends on a fatal error, which is the
    /// error.
    pub async fn wait(
        &self,
        shutdown: impl std::future::Future<Output = ()>,
    ) -> Result<(), RelayError> {
        let mut fatal = self.fatal.clone();
        let mut followed = self.followed.clone();
        tokio::select! {
            () = shutdown => {
                heartwood_kernel::info!("Shutdown requested: stopping");
                Ok(())
            }
            ended = fatal.wait_for(Option::is_some) => {
                let ended = ended.ok().and_then(|ended| ended.clone());
                Err(ended.map_or_else(
                    || RelayError::Fatal("the node thread ended".to_owned()),
                    fatal_of,
                ))
            }
            // A halted indexer deliberately stops only its follower. A successful stop
            // leaves the status API serving until shutdown. A lost task is still fatal.
            Err(error) = async {
                followed.wait_for(Option::is_some).await.ok()
                    .and_then(|ended| ended.clone()).unwrap_or(Err(FollowerError::NodeStopped))
            } => {
                Err(match error {
                    FollowerError::NodeStopped => RelayError::Fatal("the node thread ended".to_owned()),
                    error => {
                        heartwood_kernel::error!("The node stops: {error}");
                        RelayError::Fatal(error.to_string())
                    }
                })
            }
        }
    }

    /// Stop in order: the forger's sessions and the listener, the snapshot's task, then the node
    /// thread after the job it runs. `ended` is how the wait ended; the first error is returned.
    pub async fn stop(self, ended: Result<(), RelayError>) -> Result<(), RelayError> {
        let Serving {
            relay,
            handle,
            node,
            stop_publisher,
            publisher,
            follower,
            mut following,
            seeds,
            api,
            ..
        } = self;
        // The API first: no request starts while the rest goes down, and the ones in flight end.
        if let Some(api) = api {
            api.stop().await;
            heartwood_kernel::info!("Public API (HTTP) Server stopped");
        }
        // The fetch of the seed list and the follower first: they dial through the relay's parts.
        if let Some(seeds) = seeds {
            seeds.stop().await;
        }
        follower.stop();
        // A boot that waits on an unreachable seed does not see the stop until it ends.
        if tokio::time::timeout(FOLLOWER_STOP_WITHIN, &mut following)
            .await
            .is_err()
        {
            following.abort();
            let _ = following.await;
        }
        relay.stop().await;
        let _ = stop_publisher.send(true);
        let _ = publisher.await;
        handle.stop();
        let joined = tokio::task::spawn_blocking(move || node.join()).await;
        ended?;
        match joined {
            Ok(Ok(())) => Ok(()),
            Ok(Err(fatal)) => Err(fatal_of(fatal)),
            Err(error) => Err(RelayError::Fatal(error.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::testing::{FakeCalls, Tree, node};
    use heartwood_p2p::handshake::HelloIdentity;
    use heartwood_p2p::tls::PeerPins;
    use heartwood_p2p_wire::RouteId;
    use heartwood_p2p_wire::requests::{ClientRequest, Headers};
    use heartwood_primitives::mldsa::MlDsaSeed;
    use std::sync::atomic::Ordering;
    use zeroize::Zeroizing;

    /// The refusal of a sealed key names the option of the command that started the role and the
    /// role's own foreground command.
    #[test]
    fn a_sealed_key_refusal_names_the_commands_own_option_and_the_roles_run() {
        let indexer = no_terminal(Role::Indexer, Some("--relay-passphrase-file"));
        assert!(
            indexer.contains("give --relay-passphrase-file"),
            "{indexer}"
        );
        assert!(indexer.contains("a started indexer"), "{indexer}");
        assert!(indexer.contains("`indexer run`"), "{indexer}");
        let restarted = no_terminal(Role::Relay, None);
        assert!(
            restarted.contains("`relay start --passphrase-file PATH`"),
            "{restarted}"
        );
        assert!(!restarted.contains("give --"), "{restarted}");
        let core = no_terminal(Role::Core, Some("--passphrase-file"));
        assert!(core.contains("`core run`"), "{core}");
    }

    mod curve;

    /// A scratch root with `data/run`, `temp` (mode 755) and the pool's file in `data/pool`.
    fn pool_scratch(name: &str) -> (PathBuf, PathBuf, heartwood_pool::Options) {
        use std::os::unix::fs::PermissionsExt;
        let root = crate::app::testing::scratch_base().join(format!(
            "heartwood-pool-marker-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("data/run")).unwrap();
        fs::create_dir_all(root.join("temp")).unwrap();
        fs::set_permissions(root.join("temp"), fs::Permissions::from_mode(0o755)).unwrap();
        let options = heartwood_pool::Options::defaults(&root.join("data"), 1);
        drop(Pool::open(options.clone(), None).unwrap());
        assert!(options.storage.exists());
        (
            root.clone(),
            root.join("temp").join("clear-pool.lock"),
            options,
        )
    }

    #[test]
    fn the_pool_marker_is_honoured_only_by_the_marker_trust_rule() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (root, marker, options) = pool_scratch("trust");
        let data = root.join("data");
        // A second name for the pool's file: the pool's file is the same one while this link
        // and the path share an inode, and a cleared pool is a new file at the path.
        let keep = root.join("keep");
        let kept = |options: &heartwood_pool::Options| {
            fs::metadata(&options.storage).map(|meta| meta.ino()).ok()
                == fs::metadata(&keep).map(|meta| meta.ino()).ok()
        };
        fs::hard_link(&options.storage, &keep).unwrap();
        // A marker in a directory that every user may write is ignored: it stays, and the pool's
        // file is not replaced.
        fs::set_permissions(root.join("temp"), fs::Permissions::from_mode(0o777)).unwrap();
        fs::write(&marker, "").unwrap();
        drop(open_pool(options.clone(), &marker, &data).unwrap());
        assert!(marker.exists(), "an untrusted marker is left alone");
        assert!(
            kept(&options),
            "an untrusted marker does not clear the pool"
        );
        // A link in the marker's place is ignored, and the file it names is not removed.
        fs::set_permissions(root.join("temp"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_file(&marker).unwrap();
        let named = root.join("named");
        fs::write(&named, "x").unwrap();
        std::os::unix::fs::symlink(&named, &marker).unwrap();
        drop(open_pool(options.clone(), &marker, &data).unwrap());
        assert!(
            fs::symlink_metadata(&marker).is_ok(),
            "the link is left alone"
        );
        assert!(kept(&options), "a link does not clear the pool");
        // A trusted marker clears the pool and is removed.
        fs::remove_file(&marker).unwrap();
        fs::write(&marker, "").unwrap();
        drop(open_pool(options.clone(), &marker, &data).unwrap());
        assert!(!marker.exists(), "the marker is removed");
        assert!(!kept(&options), "a trusted marker clears the pool");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_pool_file_that_cannot_be_removed_stops_the_start_and_keeps_the_marker() {
        let (root, marker, options) = pool_scratch("removal");
        let data = root.join("data");
        // The pool's file is a directory with something in it: its removal fails.
        fs::remove_file(&options.storage).unwrap();
        fs::create_dir(&options.storage).unwrap();
        fs::write(options.storage.join("inside"), "").unwrap();
        fs::write(&marker, "").unwrap();
        let refused = open_pool(options, &marker, &data);
        assert!(refused.is_err(), "the failed removal is an error");
        assert!(
            marker.exists(),
            "the marker stays, so that the next start clears again"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    fn identity(byte: u8) -> NodeIdentity {
        heartwood_primitives::mldsa::selftest::run().unwrap();
        NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([byte; 32]))))
    }

    /// A relay of the development genesis on loopback, booted, and its address.
    async fn serving(
        name: &str,
        key: u8,
    ) -> (Relay, std::net::SocketAddr, crate::app::testing::Node) {
        let node = node(name);
        let options = P2pOptions {
            host: "127.0.0.1".parse().unwrap(),
            port: 0,
            version: VERSION.to_owned(),
            minimum_versions: vec![">=0.1.0".to_owned()],
            // Not the forger's address: a peer on loopback is an ordinary peer here.
            remote_access: vec!["203.0.113.250".to_owned()],
            ..P2pOptions::default()
        };
        let (_sender, queue) = watch::channel(QueueState::default());
        let relay = assemble(AssembleParts {
            options: Arc::new(options),
            identity: identity(key),
            view: Arc::clone(&node.view),
            node: Arc::new(FakeCalls::default()),
            links: Arc::default(),
            queue,
            online: Arc::default(),
            hosted: None,
            known: Arc::new(KnownIds::new()),
            bus: EventBus::new(),
            clock: Arc::new(heartwood_kernel::SystemClock),
            api_port: 0,
            activations: None,
        })
        .await
        .unwrap();
        relay.services.links.booted.store(true, Ordering::Release);
        let address = relay.server.local_addr();
        (relay, address, node)
    }

    fn status_request() -> Vec<u8> {
        let headers = Headers::new(VERSION, 4002).unwrap();
        ClientRequest::GetStatus.encode(&headers)
    }

    /// The transport of a second node of the same chain, which dials the first with `known`.
    fn client(node: &crate::app::testing::Node, key: u8, known: Arc<KnownIds>) -> NodeTransport {
        client_over(node.view.clone(), key, known)
    }

    /// [`client`] over `view`, which may be that of another chain.
    fn client_over(view: Arc<NodeView>, key: u8, known: Arc<KnownIds>) -> NodeTransport {
        let identity = identity(key);
        compose(TransportParts {
            hello: HelloIdentity::new(identity.node_id(), 0, VERSION),
            identity,
            chain: view,
            pins: PeerPins::default(),
            known,
            local: None,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn two_nodes_of_one_chain_talk_over_wss_with_their_hellos_and_the_servers_services() {
        let (relay, address, _server_node) = serving("relay-a", 1).await;
        let other = node("relay-b");
        let known = Arc::new(KnownIds::new());
        known.list(address.ip(), identity(1).node_id());
        let transport = client(&other, 2, known);
        let reply = transport
            .connector
            .emit(
                address,
                RouteId::GetStatus,
                status_request(),
                Duration::from_secs(10),
                20 << 20,
            )
            .await
            .expect("the status of a booted relay");
        assert!(!reply.is_empty());
        // The dial verified the key it reached, and the hello was judged against it.
        assert_eq!(
            transport.keys.dialed(address.ip()),
            Some(identity(1).node_id())
        );
        relay.stop().await;
    }

    #[tokio::test]
    async fn a_node_of_another_chain_is_refused_and_the_monitor_lists_the_code_of_its_address() {
        let (relay, address, _server_node) = serving("relay-chain", 1).await;
        let other = node("relay-chain-b");
        // The same node, configured for another chain id.
        let mut network = (*other.view.network).clone();
        network.chain_id += 1;
        let view = Arc::new(NodeView {
            snapshots: other.view.snapshots.clone(),
            milestones: Arc::clone(&other.view.milestones),
            network: Arc::new(network),
            store: Arc::clone(&other.view.store),
            node: None,
        });
        let known = Arc::new(KnownIds::new());
        known.list(address.ip(), identity(1).node_id());
        let transport = client_over(view, 2, known);
        let reply = transport
            .connector
            .emit(
                address,
                RouteId::GetStatus,
                status_request(),
                Duration::from_secs(10),
                20 << 20,
            )
            .await;
        assert!(reply.is_err(), "{reply:?}");
        // The relay's own peer side noted the code of its refusal on the address.
        let refused = relay.monitor.refused_hellos();
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert_eq!(
            (refused[0].0, refused[0].1.code),
            (address.ip(), "chain_id_mismatch")
        );
        relay.stop().await;
    }

    #[tokio::test]
    async fn a_dial_pinned_to_another_id_than_the_relays_reaches_no_route() {
        let (relay, address, _server_node) = serving("relay-pin", 1).await;
        let other = node("relay-pin-b");
        let known = Arc::new(KnownIds::new());
        known.list(address.ip(), identity(9).node_id());
        let transport = client(&other, 2, known);
        let reply = transport
            .connector
            .emit(
                address,
                RouteId::GetStatus,
                status_request(),
                Duration::from_secs(10),
                20 << 20,
            )
            .await;
        assert!(reply.is_err(), "{reply:?}");
        assert_eq!(transport.keys.dialed(address.ip()), None);
        relay.stop().await;
    }

    #[test]
    fn a_conservation_stop_of_the_node_thread_is_the_error_a_process_exits_with_70_on() {
        use crate::Exit;
        let stop = heartwood_blockchain::ConservationStop {
            height: 9,
            detail: "ROOT: 5 held, 4 issued".to_owned(),
        };
        let error = fatal_of(NodeFatal::Conservation(stop));
        assert!(
            matches!(&error, RelayError::Conservation(line) if line.starts_with("conservation_violation at height 9")),
            "{error}"
        );
        assert_eq!(error.status(), 70);
        // The core role and every other failure keep their statuses.
        assert_eq!(crate::app::core::CoreError::from(error).status(), 70);
        assert_eq!(fatal_of(NodeFatal::Internal("x".into())).status(), 1);
        assert_eq!(RelayError::Config("x".into()).status(), 1);
        assert_eq!(crate::app::core::CoreError::Config("x".into()).status(), 1);
    }

    #[test]
    fn a_finalized_height_recorded_nowhere_is_the_error_a_process_exits_with_1_on() {
        let unrecorded = heartwood_blockchain::finality_anchor::Unrecorded {
            height: 9,
            path: "/data/finality-anchor.json".into(),
            reason: "no space".to_owned(),
            markers: vec!["/data/finality-anchor.owed (no space)".to_owned()],
        };
        let error = fatal_of(NodeFatal::AnchorUnrecorded(unrecorded));
        assert!(
            matches!(&error, RelayError::Fatal(text) if text.starts_with("the finalized height 9 is recorded nowhere")),
            "{error}"
        );
        assert_eq!(error.status(), 1);
    }

    #[test]
    fn only_the_relays_node_keeps_the_finality_anchor_file() {
        let data = Path::new("/var/lib/relay");
        let file = heartwood_blockchain::finality_anchor::path_in(data);
        assert_eq!(Extras::default().anchor_path(data), Some(file));
        let indexer = Extras::indexer();
        assert_eq!(indexer.anchor_path(data), None);
        assert!(indexer.no_pool && indexer.observer.is_none() && indexer.wrap_sink.is_none());
    }

    #[test]
    fn a_relay_with_a_node_key_and_the_pinned_genesis_is_prepared_and_a_first_start_restores_it() {
        let tree = Tree::new("prepare");
        heartwood_cli::node_key::generate(&tree.config(), false).unwrap();
        let listed = identity(5).node_id();
        tree.peers(&[
            serde_json::json!({"ip": "203.0.113.9", "port": 27668, "nodeId": listed.to_hex()}),
        ]);
        let relay = tree.load();
        let prepared = prepare(&relay, &RelayRun::default()).expect("a relay in order");
        assert_eq!(prepared.restored.state.height(), 1);
        assert_eq!(
            prepared.restored.path,
            heartwood_blockchain::RestorePath::FirstStart
        );
        assert_eq!(prepared.restored.state, *tree.genesis.state);
        assert!(prepared.hosted.is_none());
        // The node's own list gives the id of its seed, which the dial pins to.
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(
            prepared.known.get(ip),
            Some((listed, crate::app::transport::Source::Listed))
        );
        // One number is the pool's post limit and the broadcast batch; the version floor is the
        // node's own.
        assert_eq!(prepared.p2p.max_transactions_per_request, 40);
        let own: Vec<String> = crate::options::own_version_floor(VERSION)
            .into_iter()
            .collect();
        assert_eq!(prepared.p2p.minimum_versions, own);
        assert_eq!(prepared.p2p.seeds.len(), 1);
        // The second start reads the state back from the store.
        drop(prepared);
        let again = prepare(&relay, &RelayRun::default()).unwrap();
        assert_eq!(
            again.restored.path,
            heartwood_blockchain::RestorePath::FromRecords
        );
        assert_eq!(again.restored.state, *tree.genesis.state);
    }

    /// Every way to write the address of a seed that the dial takes gives one seed and keeps its
    /// node id; an entry that is no single address keeps the start going, named in one warning.
    #[test]
    fn a_seed_is_pinned_and_listed_by_the_address_the_dial_reads_however_it_is_written() {
        let tree = Tree::new("prepare-spellings");
        heartwood_cli::node_key::generate(&tree.config(), false).unwrap();
        let listed = identity(5).node_id();
        let prepared_with = |ip: &str| {
            tree.peers(&[serde_json::json!({"ip": ip, "port": 27668, "nodeId": listed.to_hex()})]);
            let relay = tree.load();
            let prepared = prepare(&relay, &RelayRun::default()).expect("a relay in order");
            let named = (relay.warnings.iter()).filter(|w| w.contains(&format!("{ip:?}")));
            let [seed] = prepared.p2p.seeds.as_slice() else {
                panic!("{ip}: {:?}", prepared.p2p.seeds);
            };
            let known = prepared.known.get("203.0.113.5".parse().unwrap());
            (known, seed.ip.clone(), named.count())
        };
        let pinned = Some((listed, crate::app::transport::Source::Listed));
        let mut wrong = Vec::new();
        for ip in [
            "203.0.113.5",
            "203.0.113.005",
            "203.000.113.5",
            "::ffff:203.0.113.5",
            "::203.0.113.5",
            "::FFFF:cb00:7105",
        ] {
            let found = prepared_with(ip);
            if found != (pinned, "203.0.113.5".to_owned(), 0) {
                wrong.push((ip, found));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        for ip in ["203.0.113.5/32", "203.0.113.09"] {
            assert_eq!(prepared_with(ip), (None, ip.to_owned(), 1), "{ip}");
        }
    }

    /// The relay's instance of `relay`, as `heartwood state clear` resolves it, with its run
    /// directory made as the process lock makes it: the marker must belong to its user.
    fn instance_of(relay: &RelayConfig) -> heartwood_cli::seams::Instance {
        let instance = heartwood_cli::seams::Instance {
            token: relay.token.clone(),
            network: relay.network.clone(),
            role: heartwood_cli::Role::Relay,
            paths: relay.paths.clone(),
        };
        heartwood_cli::supervisor::run_dir(&instance).unwrap();
        instance
    }

    /// `heartwood state clear`'s marker, written by the command's own step: the next start clears
    /// the saved states, removes the marker and replays; the start after it reads the records back.
    #[test]
    fn the_marker_of_state_clear_is_honoured_once_by_the_next_start() {
        use heartwood_blockchain::{ReplayReason, RestorePath};
        use heartwood_cli::recovery::{Marker, request};
        let tree = Tree::new("state-clear-marker");
        heartwood_cli::node_key::generate(&tree.config(), false).unwrap();
        let relay = tree.load();
        drop(prepare(&relay, &RelayRun::default()).expect("a first start"));
        let instance = instance_of(&relay);
        let marker = request(
            &instance,
            Marker::ClearSavedStates,
            true,
            &mut std::io::stdin(),
        )
        .unwrap();
        assert_eq!(marker, relay.replay_marker());
        let prepared = prepare(&relay, &RelayRun::default()).expect("the start");
        assert_eq!(prepared.restored.path, RestorePath::Replayed);
        assert_eq!(prepared.restored.reason, Some(ReplayReason::NoState));
        assert_eq!(prepared.restored.state, *tree.genesis.state);
        assert!(!marker.exists(), "the marker is removed");
        drop(prepared);
        let again = prepare(&relay, &RelayRun::default()).expect("the start after");
        assert_eq!(again.restored.path, RestorePath::FromRecords);
        assert_eq!(again.restored.state, *tree.genesis.state);
    }

    /// The two ways a start can stop around the marker: before the clear (here, on a node key
    /// others can read), the marker and the saved states stay; after the clear and before the
    /// marker is removed (here, a temp directory the relay may not write), the marker stays with the
    /// states cleared. Each next start clears (again), removes the marker and replays.
    #[test]
    fn a_start_that_stops_around_the_marker_leaves_it_for_the_next_start() {
        use heartwood_blockchain::RestorePath;
        use heartwood_cli::recovery::{Marker, request};
        use std::os::unix::fs::PermissionsExt;
        let tree = Tree::new("state-clear-marker-stops");
        heartwood_cli::node_key::generate(&tree.config(), false).unwrap();
        let relay = tree.load();
        drop(prepare(&relay, &RelayRun::default()).expect("a first start"));
        let instance = instance_of(&relay);
        let marker = request(
            &instance,
            Marker::ClearSavedStates,
            true,
            &mut std::io::stdin(),
        )
        .unwrap();
        let saved = || {
            use heartwood_database::ChainRead;
            let settings = Settings::in_data_dir(&relay.paths.data);
            let database = heartwood_database::Database::open(&settings).unwrap();
            !database.state_records().unwrap().chain.is_empty()
        };
        // Stopped before the clear.
        let key = tree.config().join("node-key.json");
        let private = fs::metadata(&key).unwrap().permissions();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(prepare(&relay, &RelayRun::default()).is_err());
        assert!(marker.exists() && saved());
        fs::set_permissions(&key, private).unwrap();
        // Stopped after the clear: the marker cannot be removed.
        let temp = &relay.paths.temp;
        fs::set_permissions(temp, fs::Permissions::from_mode(0o500)).unwrap();
        let error = prepare(&relay, &RelayRun::default())
            .err()
            .expect("stopped");
        fs::set_permissions(temp, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            error.to_string().contains("could not be removed"),
            "{error}"
        );
        assert!(marker.exists() && !saved());
        // The next start clears the cleared store again, removes the marker and replays.
        let prepared = prepare(&relay, &RelayRun::default()).expect("the start");
        assert_eq!(prepared.restored.path, RestorePath::Replayed);
        assert_eq!(prepared.restored.state, *tree.genesis.state);
        assert!(!marker.exists());
    }

    /// A marker that fails the trust rule (here a file every user may write) is ignored by the
    /// start: nothing is cleared, the marker stays and the state is read from the records. Once
    /// the file's mode is the command's again, the next start honours it.
    #[test]
    fn a_marker_others_may_write_is_ignored_by_the_start() {
        use heartwood_blockchain::RestorePath;
        use heartwood_cli::recovery::{Marker, request};
        use std::os::unix::fs::PermissionsExt;
        let tree = Tree::new("state-clear-marker-untrusted");
        heartwood_cli::node_key::generate(&tree.config(), false).unwrap();
        let relay = tree.load();
        drop(prepare(&relay, &RelayRun::default()).expect("a first start"));
        let instance = instance_of(&relay);
        let marker = request(
            &instance,
            Marker::ClearSavedStates,
            true,
            &mut std::io::stdin(),
        )
        .unwrap();
        let saved = || {
            use heartwood_database::ChainRead;
            let settings = Settings::in_data_dir(&relay.paths.data);
            let database = heartwood_database::Database::open(&settings).unwrap();
            !database.state_records().unwrap().chain.is_empty()
        };
        let written = fs::metadata(&marker).unwrap().permissions();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o666)).unwrap();
        let prepared = prepare(&relay, &RelayRun::default()).expect("the start");
        assert_eq!(prepared.restored.path, RestorePath::FromRecords);
        drop(prepared);
        assert!(marker.exists() && saved());
        fs::set_permissions(&marker, written).unwrap();
        let prepared = prepare(&relay, &RelayRun::default()).expect("the start after");
        assert_eq!(prepared.restored.path, RestorePath::Replayed);
        assert!(!marker.exists());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_snapshot_task_ends_when_the_node_thread_does() {
        let tree = Tree::new("snapshot-ends");
        heartwood_cli::node_key::generate(&tree.config(), false).unwrap();
        let relay = tree.load();
        let mut prepared = prepare(&relay, &RelayRun::default()).expect("a relay in order");
        prepared.p2p.host = "127.0.0.1".parse().unwrap();
        prepared.p2p.port = 0;
        let serving = Serving::start(&relay, prepared, 0).await.expect("a relay");
        assert!(!serving.publisher.is_finished());
        // The node thread stops: the task that publishes its output has nothing left to publish
        // and ends by itself, without being told to.
        serving.handle.stop();
        let limit = tokio::time::Instant::now() + Duration::from_secs(20);
        while !serving.publisher.is_finished() {
            assert!(
                tokio::time::Instant::now() < limit,
                "the snapshot task did not end"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // The relay stops cleanly after it.
        serving.stop(Ok(())).await.expect("a clean stop");
    }

    /// A relay whose `.env` has a line under each name of the API's settings starts, warned of all
    /// nine, and serves the API where `app.json` says and not where a line does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_relay_starts_with_the_names_of_the_apis_settings_in_its_env_file() {
        let tree = Tree::new("env-api-starts");
        heartwood_cli::node_key::generate(&tree.config(), false).unwrap();
        fs::write(
            tree.config().join(".env"),
            super::super::testing::api_lines("1"),
        )
        .unwrap();
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let path = tree.config().join("app.json");
        let mut app: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let api = serde_json::json!({"package": "heartwood-api", "options": {"server": {"http": {"port": port}}}});
        app["relay"]["plugins"].as_array_mut().unwrap().push(api);
        fs::write(&path, app.to_string()).unwrap();
        let relay = tree.load();
        let warned = relay
            .warnings
            .iter()
            .filter(|w| w.contains(".env is not read"));
        assert_eq!(warned.count(), 9, "{:?}", relay.warnings);
        let mut prepared = prepare(&relay, &RelayRun::default()).expect("a relay in order");
        prepared.p2p.host = "127.0.0.1".parse().unwrap();
        prepared.p2p.port = 0;
        let serving = Serving::start(&relay, prepared, 0).await.expect("a relay");
        let open = tokio::net::TcpStream::connect(("127.0.0.1", port)).await;
        assert!(open.is_ok(), "{open:?}");
        serving.stop(Ok(())).await.expect("a clean stop");
    }

    /// The release checkpoint of the configuration reaches the running relay's node thread: a
    /// plain `checkpoint.json` beside the network files, above the stored tip.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_running_relays_node_holds_the_configured_release_checkpoint() {
        let tree = Tree::new("wiring-checkpoint");
        heartwood_cli::node_key::generate(&tree.config(), false).unwrap();
        let id = "ab".repeat(32);
        let text = format!(r#"{{"height": 5, "blockId": "{id}", "finalizedHeight": 9}}"#);
        std::fs::write(tree.config().join("crypto").join("checkpoint.json"), text).unwrap();
        let relay = tree.load();
        let configured = relay.checkpoint.expect("a checkpoint");
        let mut prepared = prepare(&relay, &RelayRun::default()).expect("a relay in order");
        prepared.p2p.host = "127.0.0.1".parse().unwrap();
        prepared.p2p.port = 0;
        let serving = Serving::start(&relay, prepared, 0).await.expect("a relay");
        assert_eq!(serving.handle.checkpoint(), Some(configured));
        serving.stop(Ok(())).await.expect("a clean stop");
    }

    /// The wiring of the running relay: the policy that holds the node's refusals against peers
    /// reaches the relay's own server, so that a posted block the node refuses as invalid gives
    /// its sender the offence of a body the route refuses. The refusals are plain values; the
    /// block is the genesis block's own bytes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_running_relay_gives_the_sender_of_a_posted_block_it_refused_the_offence() {
        use heartwood_blockchain::{IncomingBlock, Refused, Verdict};
        use heartwood_p2p::chain::ChainBlock;
        use heartwood_p2p::server::controllers::VALIDATION_FAILED;
        use heartwood_p2p::server::seams::SessionId;

        let tree = Tree::new("wiring-offence");
        heartwood_cli::node_key::generate(&tree.config(), false).unwrap();
        let relay = tree.load();
        let mut prepared = prepare(&relay, &RelayRun::default()).expect("a relay in order");
        prepared.p2p.host = "127.0.0.1".parse().unwrap();
        prepared.p2p.port = 0;
        let serving = Serving::start(&relay, prepared, 0).await.expect("a relay");
        let bytes = tree.genesis.block.bytes.clone();
        let id = *ChainBlock::decode(&bytes).unwrap().id.as_bytes();
        let sender: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        let server = &serving.relay.server;
        let incoming = IncomingBlock {
            bytes: bytes.clone(),
        };
        let refuse_with = |code| {
            serving.faults.refused(&Refused {
                block: &incoming,
                from_forger: false,
                verdict: Verdict::InvalidBlock,
                code: Some(code),
            });
        };
        let refuse = || refuse_with("trailing_bytes");
        let copy = crate::app::services::copy_of(&bytes);
        let sources = &serving.relay.services.sources;
        // Blocks the follower downloaded and the node refused: scored as before, never the
        // offence, so the address is never banned for them.
        for _ in 0..12 {
            sources.note(id, copy, sender);
            refuse();
        }
        assert_eq!(server.ban_reason(sender), None);
        // Blocks the sender posted that the node refused for its own view (a producer its
        // schedule does not name): never the offence, however many.
        let node_id = Some([7; 32]);
        for _ in 0..12 {
            sources.note_posted(id, copy, sender, node_id, SessionId(1));
            refuse_with("wrong_producer");
        }
        assert_eq!(server.ban_reason(sender), None);
        assert_eq!(server.node_ban_reason([7; 32]), None);
        // Blocks the sender posted: each refusal is the offence once, and the line is reached
        // within a few of them (the clock is the system's, so a score decays a little between
        // them): the address and the node id are banned with the reason of the 400.
        let mut refusals = 0;
        while server.ban_reason(sender).is_none() {
            refusals += 1;
            assert!(
                refusals <= 12,
                "the sender of posted blocks was never banned"
            );
            sources.note_posted(id, copy, sender, node_id, SessionId(1));
            refuse();
        }
        assert!(refusals > 1, "the first offence is not the ban");
        assert_eq!(
            server.ban_reason(sender).as_deref(),
            Some(VALIDATION_FAILED)
        );
        assert_eq!(
            server.node_ban_reason([7; 32]).as_deref(),
            Some(VALIDATION_FAILED)
        );
        serving.stop(Ok(())).await.expect("a clean stop");
    }

    #[test]
    fn a_relay_without_a_node_key_does_not_start_and_is_told_how_to_make_one() {
        let tree = Tree::new("no-key");
        let error = prepare(&tree.load(), &RelayRun::default())
            .err()
            .expect("refused");
        assert!(error.to_string().contains("node-key"), "{error}");
        assert!(error.to_string().contains("config node-key"), "{error}");
    }

    #[test]
    fn a_missing_node_key_names_the_sealed_key_steps_where_plaintext_is_refused() {
        let dir =
            std::env::temp_dir().join(format!("heartwood-no-node-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let unlock = Unlocker::new(None);
        for network in ["testnet", "mainnet"] {
            let error = open_node_key(&dir, network, "heartwood", &unlock)
                .expect_err("refused")
                .to_string();
            assert!(error.contains("is missing"), "{error}");
            assert!(error.contains("heartwood key new"), "{error}");
            assert!(
                error.contains(&format!(
                    "heartwood config node-key --network {network} --keystore node.key --token heartwood`"
                )),
                "{error}"
            );
        }
        let error = open_node_key(&dir, "devnet", "t", &unlock)
            .expect_err("refused")
            .to_string();
        assert!(error.contains("`heartwood config node-key`"), "{error}");
        assert!(!error.contains("--keystore"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_node_key_that_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let tree = Tree::new("wide-key");
        heartwood_cli::node_key::generate(&tree.config(), false).unwrap();
        let file = tree.config().join("node-key.json");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(prepare(&tree.load(), &RelayRun::default()).is_err());
    }

    #[test]
    fn the_node_key_must_be_one_a_hosted_validator_registered() {
        let tree = Tree::new("registered");
        let seeds = &tree.genesis.seeds;
        let validator = seeds.validators.first().unwrap();
        let address = heartwood_crypto::genesis::devnet::address_of_seed(&validator.account)
            .to_text(heartwood_primitives::Hrp::Tice);
        let flags = heartwood_cli::config_forger::ValidatorFlags {
            address: Some(address),
            ..Default::default()
        };
        heartwood_cli::config_forger::write(&tree.config(), &[flags], false).unwrap();
        // A key nobody registered: the relay hosts a validator, and refuses it.
        heartwood_cli::node_key::generate(&tree.config(), false).unwrap();
        let refused = prepare(&tree.load(), &RelayRun::default())
            .err()
            .expect("refused");
        assert!(refused.to_string().contains("registered"), "{refused}");
        // The node key the validator registered in the genesis block: accepted, and the relay
        // knows whom it hosts.
        node_key::write_seed(&tree.config(), &validator.node).unwrap_err();
        fs::remove_file(tree.config().join("node-key.json")).unwrap();
        node_key::write_seed(&tree.config(), &validator.node).unwrap();
        let prepared = prepare(&tree.load(), &RelayRun::default()).expect("the registered key");
        assert_eq!(prepared.hosted.as_ref().map(Vec::len), Some(1));
    }
}
