//! The forger's composition root: the checks of its start, the precautions of a process that holds
//! seeds, and the forger service with its relay links.
//!
//! A forger holds consensus seeds, so before a key file is read it sets `RLIMIT_CORE` 0 and
//! `PR_SET_DUMPABLE` 0 and makes its data, log and cache directories 0700
//! ([`super::hardening::seed_holder`]). Its key file is `validators.json` (the validators' consensus
//! keys, no attestation secret); a started forger has no terminal, so a key file that names an
//! encrypted key file needs `--passphrase-file`. [`start`] runs the forger as a process of its own
//! against the relays of its options; [`plan`] and [`attach`] run it inside the core role's
//! process against that process's relay on loopback, the relay's node id pinned.
//!
//! The forger holds one link to a relay for each consensus key, presenting the key as its TLS
//! client key, and one attester for each key answering the relay's attestation requests. The
//! relay names the key in force for a round (`getCurrentRound`), and the service signs a block
//! only when the scheduled validator's key is one it holds; the windows of the keys' schedules
//! are open from round 0 (the loader does not know the round a pending key is enacted at).

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use heartwood_cli::config_forger::{
    self, KeySecret, LoadedKey, plaintext_allowed, plaintext_refusal,
};
use heartwood_cli::process::RunningForger;
use heartwood_cli::supervisor::manager::ManagerRecord;
use heartwood_cli::{Role, host_lock};
use heartwood_crypto::Milestones;
use heartwood_forger::attestation::{Attester, Schedule};
use heartwood_forger::client::{Client, ClientOptions, KeyLink, LinkFacts, LinkKey};
use heartwood_forger::forger_service::{
    FirstStart, ForgeValidator, ForgerParts, ForgerService, NeverSigned, ValidatorKey,
};
use heartwood_forger::key_signer::{KeySigner, KeystoreSigner, LocalSigner};
use heartwood_forger::options::{Options, RelayHost};
use heartwood_forger::seams::{ShutdownSignal, ShutdownTrigger};
use heartwood_kernel::config::crypto::CryptoFiles;
use heartwood_p2p::tls::{NodeIdentity, SeedSource};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, AnySecretKey, ChainIdentity};
use thiserror::Error;
use tokio::runtime::Builder;
use tokio::task::JoinHandle;

use super::relay::Serving;
use crate::commands::forger::ForgerRun;
use crate::commands::relay::RelayRun;
use crate::config::{ForgerConfig, RelayConfig};
use crate::lock::{self, ProcessLock};
use crate::signals::Signals;
use crate::unlock::Unlocker;
use crate::{VERSION, options};

/// How long the forger's tasks have to end after a shutdown is asked for.
const STOP_WITHIN: Duration = Duration::from_secs(30);

/// The forger could not start, or stopped on a fatal error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ForgerError {
    /// The configuration was refused.
    #[error("{0}")]
    Config(String),
    /// Another forger of the instance holds the process lock.
    #[error("{0}")]
    Locked(String),
    /// The forger component failed.
    #[error("{0}")]
    Component(String),
    /// The start-up self-test refused the start.
    #[error("{0}")]
    SelfTest(String),
}

impl crate::Exit for ForgerError {
    fn status(&self) -> u8 {
        1
    }
}

pub(super) fn config(error: impl std::fmt::Display) -> ForgerError {
    ForgerError::Config(error.to_string())
}

pub(super) fn component(error: impl std::fmt::Display) -> ForgerError {
    ForgerError::Component(error.to_string())
}

/// Run a forger with the flags `run` until a signal or a fatal error, with the process's
/// environment, home directory and working directory.
pub fn run_forger(run: &ForgerRun) -> Result<(), ForgerError> {
    let (process, home, cwd) = super::relay::process_context().map_err(ForgerError::Config)?;
    start(ForgerConfig::load(run, &process, &home, &cwd).map_err(config)?)
}

/// Run the forger of `forger` as a process of its own: its relays are those of its options.
pub fn start(forger: ForgerConfig) -> Result<(), ForgerError> {
    // A feature switch of the asset release whose rules are skeletons stops the start; the group
    // that builds a feature's rules removes its switch from the list this reads.
    crate::config::refuse_unbuilt_seedbed_at_start(&forger.crypto.milestones).map_err(config)?;
    let base = &forger.base;
    // Before a key is read: no core file, no attach, private directories; and the limit of open
    // files raised before a socket is opened.
    let _ = heartwood_cli::open_files::raise();
    super::hardening::seed_holder(&base.paths, &base.network).map_err(config)?;
    let instance = lock::instance(Role::Forger, &base.token, &base.network, &base.paths);
    let locked = |error: &dyn std::fmt::Display| ForgerError::Locked(error.to_string());
    if ManagerRecord::from_env(&instance, &|name| std::env::var(name).ok()).is_some() {
        RunningForger::refuse_start(&instance).map_err(|error| locked(&error))?;
    }
    check_keys_in(
        &base.paths.config,
        &base.network,
        &base.token,
        forger.passphrase_file.as_deref(),
        None,
    )?;
    let relays = Options::from_json(&forger.forger).map_err(config)?;
    let runtime = Builder::new_multi_thread().enable_all().build();
    let runtime = runtime.map_err(component)?;
    let signals = Signals::listen_in(&runtime, Role::Forger.name());
    let _lock = ProcessLock::acquire(&instance).map_err(|error| locked(&error))?;
    let logger = options::logger(&forger.logger, &base.env).map_err(config)?;
    let stem = format!("{}-{}-{}", base.token, base.network, Role::Forger.name());
    let _logs = heartwood_logger::init(&logger, &base.paths.log, &stem).map_err(component)?;
    heartwood_kernel::info!(
        "Heartwood Core {VERSION}: a forger of {} on {}",
        base.token,
        base.network
    );
    super::relay::log_warnings(&base.warnings);
    crate::selftest::at_start(Role::Forger.name())
        .map_err(|error| ForgerError::SelfTest(error.to_string()))?;
    super::generation::check_signing(&base.paths.data, &forger.crypto, &base.token)
        .map_err(config)?;
    let _host_locks = take_host_locks(&forger)?;
    let unlock = forger
        .unlock
        .clone()
        .unwrap_or_else(|| Unlocker::new(forger.passphrase_file.clone()));
    let result = runtime.block_on(async {
        let attached = start_alone(&forger, relays, &unlock).await?;
        signals.requested().await;
        heartwood_kernel::info!("Shutdown requested: stopping");
        attached.stop().await;
        Ok(())
    });
    if let Err(error) = &result {
        heartwood_kernel::error!("{error}");
    }
    runtime.shutdown_timeout(Duration::from_secs(5));
    result
}

/// The parts of a forger that runs as a process of its own, started from `forger` over `relays`;
/// nothing asks for the passphrase after its keys are open.
async fn start_alone(
    forger: &ForgerConfig,
    relays: Options,
    unlock: &Unlocker,
) -> Result<Attached, ForgerError> {
    let attached = Attached::start(forger, relays, unlock).await?;
    // The keys are open: the kept copy of a passphrase typed at the terminal is overwritten now,
    // not when the process ends, as the relay's is.
    unlock.release();
    Ok(attached)
}

/// One key, one forger on this host: the host-wide locks of the validators of `forger`'s key
/// file, which hold across data directories. They are kept for as long as the forger runs.
pub(super) fn take_host_locks(forger: &ForgerConfig) -> Result<Vec<std::fs::File>, ForgerError> {
    let (base, hrp) = (&forger.base, forger.crypto.network.hrp);
    let mut names = Vec::new();
    for shown in config_forger::describe(&base.paths.config).map_err(config)? {
        let address = Address::parse(&shown.address, hrp)
            .map_err(|_| config(config_forger::not_an_address(&shown.address)))?;
        names.push(heartwood_primitives::hex::encode(address.as_bytes()));
    }
    let network = &forger.crypto.network;
    let genesis = network
        .genesis_hash
        .ok_or_else(|| config("network.json pins no genesis hash: the network has no genesis"))?;
    host_lock::take_all(&base.token, network.chain_id, &genesis, &names)
        .map_err(|error| ForgerError::Locked(error.to_string()))
}

/// What the core role's forger starts from: the forger's configuration and the passphrase it
/// shares with the relay's side.
pub struct Plan {
    config: ForgerConfig,
    unlock: Arc<Unlocker>,
}

/// The forger of the core role of `relay`, run with the flags `run`: none for a role that is not
/// the core role or a profile that lists no forger.
pub fn plan(role: Role, relay: &RelayConfig, run: &RelayRun) -> Option<Plan> {
    plan_with(role, relay, &Unlocker::new(run.passphrase_file.clone()))
}

/// [`plan`] over the process's one `unlock`, the unlocker the relay's side opened the node key
/// with: the passphrase is asked for once between them.
pub fn plan_with(role: Role, relay: &RelayConfig, unlock: &Arc<Unlocker>) -> Option<Plan> {
    if role != Role::Core {
        return None;
    }
    let config = relay.forger()?;
    Some(Plan {
        config,
        unlock: Arc::clone(unlock),
    })
}

impl Plan {
    /// Whether the forger opens its keys with `unlock` itself, the unlocker the node key was
    /// opened with.
    #[cfg(test)]
    pub(super) fn shares(&self, unlock: &Arc<Unlocker>) -> bool {
        Arc::ptr_eq(&self.unlock, unlock)
    }

    /// Let this forger reach the relay's internal routes: it dials the relay from this host, so
    /// the loopback address is added to `remoteAccess` when the list does not name it. An
    /// operator's own list is kept, with the loopback address added, and that is said. A relay
    /// bound to one specific IPv6 address is dialled from `::1`, which is not added: a list that
    /// lacks it is warned about, because the relay would refuse the forger's internal routes and the
    /// validator would never forge.
    pub fn prepare_relay(&self, p2p: &mut heartwood_p2p::P2pOptions) {
        let loopback = std::net::Ipv4Addr::LOCALHOST.to_string();
        if !p2p.remote_access.contains(&loopback) {
            if !p2p.remote_access.is_empty() {
                heartwood_kernel::info!(
                    "remoteAccess lists {}: {loopback} is added for the forger of this core",
                    p2p.remote_access.join(", ")
                );
            }
            p2p.remote_access.push(loopback);
        }
        if let Some(source) = unlisted_source(p2p.host, &p2p.remote_access) {
            heartwood_kernel::warning!(
                "The forger of this core dials its relay (listening on {}) from {source}, which remoteAccess does not list: the relay would refuse its internal routes and the validator would not forge. Add {source} to remoteAccess",
                p2p.host
            );
        }
    }
}

/// Where the core role's forger dials its relay, which listens on `listening`, and the address its
/// sockets are bound to. A wildcard listener is reached on loopback and a loopback listener where
/// it is. A listener bound to one specific address is reached there, from loopback of its family:
/// a connection from the host to one of its own addresses arrives from that address, which
/// `remoteAccess` does not list, so the relay would take its own forger for a peer.
fn dial_of(listening: std::net::IpAddr) -> (std::net::IpAddr, Option<std::net::IpAddr>) {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let listening = listening.to_canonical();
    if listening.is_unspecified() {
        return (IpAddr::V4(Ipv4Addr::LOCALHOST), None);
    }
    if listening.is_loopback() {
        return (listening, None);
    }
    let loopback = match listening {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    };
    (listening, Some(loopback))
}

/// The address the forger's dial arrives from when its relay listens on `host`: loopback of the
/// family it dials from (any 127.x listener is reached from 127.0.0.1).
fn dial_source(host: std::net::IpAddr) -> std::net::IpAddr {
    use std::net::{IpAddr, Ipv4Addr};
    let (address, bound) = dial_of(host);
    bound.unwrap_or(match address {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(_) => address,
    })
}

/// The address the forger's dial arrives from when its relay listens on `host`, when `remote_access`
/// does not list it: the relay then treats the forger as a peer and refuses its internal routes.
fn unlisted_source(host: std::net::IpAddr, remote_access: &[String]) -> Option<std::net::IpAddr> {
    let source = dial_source(host);
    let listed = remote_access
        .iter()
        .filter_map(|entry| entry.parse::<std::net::IpAddr>().ok())
        .any(|entry| entry.to_canonical() == source);
    (!listed).then_some(source)
}

/// Start the forger of `plan` inside the process of `serving`, linked to its relay on loopback
/// with the relay's node id pinned.
pub async fn attach(plan: Plan, serving: &Serving) -> Result<Attached, ForgerError> {
    let Plan { config, unlock } = plan;
    let node_id = serving.relay.transport.node_id;
    // The relay's own address, where it listens; a wildcard listener is reached on loopback.
    let (address, local_address) = dial_of(serving.local_addr().ip());
    let host = RelayHost::new(&address.to_string(), serving.local_addr().port(), node_id)
        .ok_or_else(|| component("the relay's address is not an address"))?;
    let delay = (config
        .forger
        .get("delay")
        .and_then(serde_json::Value::as_u64))
    .map_or(Duration::ZERO, Duration::from_millis);
    let options = Options {
        relays: vec![host],
        delay,
        local_address,
    };
    let mut attached = Attached::start(&config, options, &unlock).await?;
    serving.handle.set_forger_linked(true);
    attached.node = Some(serving.handle.clone());
    Ok(attached)
}

/// A forger that is running: its service, its attesters and the links they use.
pub struct Attached {
    service: Arc<ForgerService<Client>>,
    client: Arc<Client>,
    trigger: ShutdownTrigger,
    tasks: Vec<JoinHandle<()>>,
    /// The node thread of the process, when the forger is the core role's: it stops prebuilding
    /// when the forger is gone.
    node: Option<heartwood_blockchain::NodeHandle>,
}

impl Attached {
    /// Load the keys of `config`, make the client and the service over `options` and start them.
    pub async fn start(
        config: &ForgerConfig,
        options: Options,
        unlock: &Unlocker,
    ) -> Result<Attached, ForgerError> {
        let built = Components::load(config, options, unlock)?;
        let Components {
            service,
            client,
            attesters,
            trigger,
            signal,
        } = built;
        let service = Arc::new(service);
        let mut tasks = Vec::new();
        for mut attester in attesters {
            tasks.push(tokio::spawn(async move { attester.run().await }));
        }
        service.boot().await;
        let running = Arc::clone(&service);
        tasks.push(tokio::spawn(async move { running.run(signal).await }));
        Ok(Attached {
            service,
            client,
            trigger,
            tasks,
            node: None,
        })
    }

    /// The service.
    pub fn service(&self) -> &Arc<ForgerService<Client>> {
        &self.service
    }

    /// The client the service and the attesters use: its links to the relays.
    pub fn client(&self) -> &Arc<Client> {
        &self.client
    }

    /// Ask the forger's tasks to end, wait for them (an in-flight block finishes), and close the
    /// relay links.
    pub async fn stop(self) {
        self.trigger.trigger();
        if let Some(node) = &self.node {
            node.set_forger_linked(false);
        }
        for task in self.tasks {
            end_task(task, STOP_WITHIN).await;
        }
        self.service.dispose();
    }
}

/// Wait up to `within` for `task` to end; a task that does not is ended, not left running under
/// the disposal that follows. The abort takes effect at the task's next await, so it is waited for
/// too: nothing of the task runs after this returns.
async fn end_task(mut task: JoinHandle<()>, within: Duration) {
    if tokio::time::timeout(within, &mut task).await.is_err() {
        task.abort();
        let _ = task.await;
    }
}

/// The forger's parts, made from its key file.
struct Components {
    service: ForgerService<Client>,
    client: Arc<Client>,
    attesters: Vec<Attester<KeyLink>>,
    trigger: ShutdownTrigger,
    signal: ShutdownSignal,
}

/// One key as the forger holds it.
pub(super) struct HeldKey {
    pub(super) signer: Arc<dyn KeySigner>,
    pub(super) seed: Arc<dyn SeedSource>,
    pub(super) schedule: Arc<Schedule>,
}

/// The key `loaded` names, opened: a seed in the file, or an encrypted key file opened with the
/// passphrase `unlock` gives.
pub(super) fn held(
    config_dir: &Path,
    loaded: &LoadedKey,
    unlock: &Unlocker,
) -> Result<HeldKey, ForgerError> {
    let (signer, seed): (Arc<dyn KeySigner>, Arc<dyn SeedSource>) = match &loaded.secret {
        KeySecret::Seed(bytes) => {
            let seed = MlDsaSeed::from_bytes(bytes.clone());
            let public = seed.public_key();
            let signer = LocalSigner::new(AnySecretKey::MlDsa65(seed), public);
            let tls = MlDsaSeed::from_bytes(bytes.clone());
            (Arc::new(signer), Arc::new(tls))
        }
        KeySecret::Keystore(name) => {
            let passphrase = unlock.passphrase().map_err(|why| {
                config(format!("the key file {name} needs its passphrase: {why}"))
            })?;
            let file = config_dir.join(name);
            let (signer, locked) =
                KeystoreSigner::open_with_seed(&file, &passphrase).map_err(config)?;
            signer.report_memory_lock(&locked, &file);
            super::relay::warn_weak_key(&file, signer.below_new_file_cost());
            (Arc::new(signer), Arc::new(locked))
        }
    };
    if signer.public_key().key_id() != loaded.id {
        return Err(config(
            "a consensus key of validators.json is not the key its entry names",
        ));
    }
    Ok(HeldKey {
        signer,
        seed,
        schedule: Schedule::new(0),
    })
}

/// The milestone entries that set a protocol version, as (height, version) by ascending height:
/// what the forger's hello states at the relay's tip ([`LinkFacts::at`]), as a relay's hello
/// states it of its own.
pub(super) fn activations(milestones: &Milestones) -> Vec<(u32, u16)> {
    (milestones.entries().iter())
        .filter_map(|entry| Some((entry.height, entry.values.protocol_version?)))
        .collect()
}

/// The activation the forger's attestations announce (`docs/spec/wire.md`, "Announced
/// activations"): the highest entry of `activations` above height 1 that raises the protocol
/// version. It stays the same after its height, so a validator that has crossed still names it.
pub(super) fn announced_activation(activations: &[(u32, u16)]) -> Option<(u32, u16)> {
    let mut before = 1;
    let mut announced = None;
    for &(height, version) in activations {
        if height > 1 && version > before {
            announced = Some((height, version));
        }
        before = version;
    }
    announced
}

impl Components {
    fn load(
        config_file: &ForgerConfig,
        options: Options,
        unlock: &Unlocker,
    ) -> Result<Components, ForgerError> {
        let base = &config_file.base;
        let files = &config_file.crypto;
        #[cfg(feature = "malicious")]
        let plan = test_plan(&base.paths.config, &base.network)?;
        let chain = chain_of(files)?;
        let loaded = config_forger::load(&base.paths.config).map_err(config)?;
        super::relay::log_warnings(
            &config_forger::unknown_names(&base.paths.config).map_err(config)?,
        );
        let (mut validators, mut link_keys, mut keys) = (Vec::new(), Vec::new(), Vec::new());
        for validator in &loaded {
            let mut forge_keys = Vec::new();
            let sources = std::iter::once(&validator.enacted).chain(validator.pending.iter());
            for loaded_key in sources {
                let key = held(&base.paths.config, loaded_key, unlock)?;
                link_keys.push(LinkKey {
                    validator: validator.address,
                    identity: NodeIdentity::new(Arc::clone(&key.seed)),
                });
                forge_keys.push(ValidatorKey::new(
                    Arc::clone(&key.signer),
                    Arc::clone(&key.schedule),
                ));
                keys.push((validator.address, key));
            }
            validators.push(ForgeValidator {
                address: validator.address,
                keys: forge_keys,
            });
        }
        // The hello states the facts at height 1 first; the tip is learned from the relay.
        let activations = activations(&files.milestones);
        let announced = announced_activation(&activations);
        let client = Client::new(
            ClientOptions {
                relays: options.relays.clone(),
                local_address: options.local_address,
                version: VERSION.to_owned(),
                facts: LinkFacts::at(&activations, chain, 1),
                activations,
            },
            link_keys,
        )
        .map_err(component)?;
        let client = Arc::new(client);
        let parts = ForgerParts {
            link: Arc::clone(&client),
            chain,
            validators,
            milestones: Arc::new(files.milestones.clone()),
            record: None,
            clock: Arc::new(heartwood_kernel::SystemClock),
            epoch_ms: i64::from(files.network.epoch_seconds).saturating_mul(1000),
            delay: options.delay,
        };
        let held: Vec<Address> = parts.validators.iter().map(|v| v.address).collect();
        let never_signed = never_signed(config_file.never_signed.as_deref(), &held, chain.hrp)?;
        let first_start = FirstStart {
            rebuild: config_file.first_start_without_record,
            never_signed,
        };
        let service =
            ForgerService::open_with(parts, &base.paths.data, first_start).map_err(component)?;
        #[cfg(feature = "malicious")]
        let service = match plan {
            Some(plan) => service.with_plan(plan).map_err(component)?,
            None => service,
        };
        let (trigger, signal) = ShutdownSignal::new();
        let mut attesters = Vec::new();
        // Only the signed attestation carries the release and the activation the milestones
        // schedule. The hello above uses VERSION.
        let (version, _) = crate::signed_version(announced);
        if let Some((height, protocol)) = announced
            && heartwood_pool::validator_versions::activation_of(&version) != announced
        {
            heartwood_kernel::warning!(
                "The attestations do not announce protocol version {protocol} from height {height}: it does not fit beside the software version {VERSION}"
            );
        }
        for (index, (address, key)) in keys.into_iter().enumerate() {
            let link = client
                .key_link(index)
                .ok_or_else(|| component("a consensus key has no relay link"))?;
            let attester = Attester::new(
                link,
                address,
                key.signer,
                chain,
                version.clone(),
                key.schedule,
                signal.clone(),
            );
            attesters.push(attester.map_err(component)?);
        }
        Ok(Components {
            service,
            client,
            attesters,
            trigger,
            signal,
        })
    }
}

/// Test mode (the `malicious` feature, which no release build enables): the misbehaviour plan of
/// the `malicious.json` in `config_dir`; none when the file is absent (the honest forger), an error
/// when it is there on a network that is not a devnet or does not parse.
#[cfg(feature = "malicious")]
fn test_plan(
    config_dir: &Path,
    network: &str,
) -> Result<Option<heartwood_forger::malicious::Plan>, ForgerError> {
    heartwood_forger::malicious::Plan::load(config_dir, network).map_err(config)
}

/// The chain the crypto files `files` pin.
fn chain_of(files: &CryptoFiles) -> Result<ChainIdentity, ForgerError> {
    let genesis_hash = files
        .network
        .genesis_hash
        .ok_or_else(|| config("network.json pins no genesis hash: the network has no genesis"))?;
    Ok(ChainIdentity {
        chain_id: files.network.chain_id,
        genesis_hash,
        hrp: files.network.hrp,
    })
}

/// The validators of `--never-signed` (`named`; none given: every one), each of which must be one
/// of the `held` validators of the forger's key file.
pub(crate) fn never_signed(
    named: Option<&[String]>,
    held: &[Address],
    hrp: heartwood_primitives::Hrp,
) -> Result<NeverSigned, ForgerError> {
    let Some(named) = named else {
        return Ok(NeverSigned::Nobody);
    };
    if named.is_empty() {
        return Ok(NeverSigned::All);
    }
    let mut listed = Vec::new();
    for text in named {
        let address = Address::parse(text, hrp).map_err(|_| {
            config(format!(
                "--never-signed names {text:?}, which is not an address of this network"
            ))
        })?;
        if !held.contains(&address) {
            return Err(config(format!(
                "--never-signed names {text}, which this forger does not hold"
            )));
        }
        listed.push(address);
    }
    Ok(NeverSigned::Only(listed))
}

/// The signing record in `data_dir`, checked as the forger checks it when it opens it once its keys
/// are open (on the chain of the crypto files of `config_dir` for `network`), before a forger or a
/// core is started, or stopped to be started again: a started forger that cannot read it exits
/// after its unlock, which takes longer than the second its supervisor counts as a failed start, and
/// so would be started again without end. The check only reads: the forger may be running, and
/// writing a temporary file of the record. A record not made yet is left for the forger's first
/// start, and crypto files that do not load for the forger to name. A folder of the record that is
/// there (a link too, also one that leads nowhere) must open, and must take what the start makes
/// in it.
pub(crate) fn check_record(
    config_dir: &Path,
    data_dir: &Path,
    network: &str,
) -> Result<(), ForgerError> {
    use heartwood_forger::forger_service::uses_records_by_validator;
    use heartwood_forger::signing_record_by_key::{self, KEYS, KeyIdRecord};
    use heartwood_forger::signing_record_by_validator::{RECORD_DIRECTORY, ValidatorRecords};
    let marker = signing_record_by_key::path(data_dir);
    let folder = marker.parent().unwrap_or(data_dir);
    let gone = |path: &Path| matches!(std::fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    let files = crate::config::load_node_crypto(network, config_dir);
    let (Some(files), false) = (files.ok(), gone(folder)) else {
        return Ok(());
    };
    let Ok(chain) = chain_of(&files) else {
        return Ok(());
    };
    let by_validator = uses_records_by_validator(&files.milestones);
    let shown = folder.display();
    std::fs::read_dir(folder).map_err(|error| {
        config(format!(
            "the signing record's folder {shown} does not open: {error}"
        ))
    })?;
    let made = match by_validator {
        true => vec![folder.join(RECORD_DIRECTORY)],
        false => vec![marker.clone(), folder.join(KEYS)],
    };
    if made.iter().any(|path| gone(path)) && !heartwood_cli::config::can_write_in(folder) {
        return Err(config(format!(
            "the signing record's folder {shown} cannot be written, and the forger's start makes its record there"
        )));
    }
    let checked = match by_validator {
        true => ValidatorRecords::check(data_dir, &chain),
        false => KeyIdRecord::check(&marker, &chain),
    };
    checked.map_err(config)
}

/// Check the validators' key file of `instance` by the rules of the forger's own start, before a
/// daemon is started: a started forger has no terminal, so a key file that names an encrypted key
/// file is refused unless `passphrase_file` is given.
pub(crate) fn check_keys(
    instance: &heartwood_cli::instance::Instance,
    passphrase_file: Option<&Path>,
    flag: Option<&str>,
) -> Result<(), ForgerError> {
    let first = super::relay::publish_first(instance, &config_forger::path(&instance.paths.config));
    check_keys_in(
        &instance.paths.config,
        &instance.network,
        &instance.token,
        passphrase_file,
        Some((instance.role, flag)),
    )
    .map_err(|error| config(format!("{first}{error}")))
}

/// The key file of `config_dir` for a forger of the core role on `network`, checked as a forger's
/// own start checks it (the process may ask for the passphrase at its terminal).
pub(crate) fn check_keys_in_dir(
    config_dir: &Path,
    network: &str,
    token: &str,
    passphrase_file: Option<&Path>,
) -> Result<(), ForgerError> {
    check_keys_in(config_dir, network, token, passphrase_file, None)
}

/// The key file of `config_dir` for a forger on `network`: it must be there and read (its mode, its
/// format, a key held once), list at least one validator, hold a plaintext seed only where the
/// network accepts one, and, when a key is sealed, have a passphrase file to open it with in a
/// process that has no terminal (`started`: the role started without one and the passphrase
/// option of the command that starts it; `None` when this process may ask).
fn check_keys_in(
    config_dir: &Path,
    network: &str,
    token: &str,
    passphrase_file: Option<&Path>,
    started: Option<(Role, Option<&str>)>,
) -> Result<(), ForgerError> {
    // Before the key file or a passphrase is read.
    super::hardening::harden_process_for(network).map_err(config)?;
    let validators =
        config_forger::describe_for_start(config_dir, network, token).map_err(config)?;
    if validators.is_empty() {
        return Err(config(format!(
            "{} lists no validator",
            config_forger::path(config_dir).display()
        )));
    }
    let sealed = |shown: &Option<(heartwood_primitives::keyid::KeyId, String)>| {
        shown
            .as_ref()
            .is_some_and(|(_, text)| text.starts_with("(sealed in "))
    };
    let seeds = |shown: &Option<(heartwood_primitives::keyid::KeyId, String)>| {
        shown.as_ref().is_some_and(|_| !sealed(shown))
    };
    let plaintext = validators
        .iter()
        .any(|v| seeds(&v.enacted) || seeds(&v.pending));
    if plaintext && !plaintext_allowed(network) {
        return Err(config(plaintext_refusal(network)));
    }
    let needs_passphrase = validators
        .iter()
        .any(|v| sealed(&v.enacted) || sealed(&v.pending));
    if let Some((role, flag)) = started.filter(|_| needs_passphrase && passphrase_file.is_none()) {
        return Err(config(format!(
            "{} names an encrypted key file, and {}",
            config_forger::path(config_dir).display(),
            super::relay::no_terminal(role, flag)
        )));
    }
    // A started forger dies after its unlock, which its supervisor counts as a failed start only
    // within a second: each sealed key is opened once here, where the operator is, so that a
    // wrong passphrase is found now, as the relay's start finds it for the node key.
    if let (Some(_), Some(file), true) = (started, passphrase_file, needs_passphrase) {
        let unlock = Unlocker::new(Some(file.to_path_buf()));
        for validator in config_forger::load(config_dir).map_err(config)? {
            for key in std::iter::once(&validator.enacted).chain(validator.pending.iter()) {
                if let KeySecret::Keystore(name) = &key.secret {
                    let passphrase = unlock.passphrase().map_err(config)?;
                    KeystoreSigner::open_with_seed(&config_dir.join(name), &passphrase)
                        .map_err(|why| config(format!("the key file {name}: {why}")))?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::testing::Scratch;
    use heartwood_kernel::log::__private::tracing;
    use std::net::IpAddr;

    /// A started forger has no terminal and is restarted by its supervisor: a wrong passphrase
    /// in its file is found by the command that starts it, which opens each sealed key once.
    #[test]
    fn a_started_forgers_sealed_keys_are_opened_once_with_the_passphrase_file() {
        use heartwood_cli::key::{self, Cost, KeyKind, Passphrase};
        use std::os::unix::fs::PermissionsExt;
        let dir = Scratch::new("forger-started-unlock");
        let config = dir.path().join("config");
        std::fs::create_dir_all(&config).unwrap();
        let cost = Cost {
            memory_mib: 19,
            iterations: 2,
        };
        let pass = Passphrase::from_text("scratch key file");
        key::new(&config.join("c.key"), KeyKind::MlDsa65, cost, &pass).unwrap();
        let flags = config_forger::ValidatorFlags {
            address: Some(Address::from_bytes([1; 32]).to_text(heartwood_primitives::Hrp::Tice)),
            consensus_keystore: Some("c.key".into()),
            ..config_forger::ValidatorFlags::default()
        };
        config_forger::write(&config, &[flags], false).unwrap();
        let file = |name: &str, text: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            path
        };
        let (right, wrong) = (file("right", "scratch key file"), file("wrong", "another"));
        let started = Some((Role::Forger, Some("--passphrase-file")));
        let check = |path: &Path| check_keys_in(&config, "devnet", "t", Some(path), started);
        let refused = check(&wrong).unwrap_err().to_string();
        assert!(refused.contains("c.key"), "{refused}");
        assert!(refused.contains("passphrase is wrong"), "{refused}");
        check(&right).unwrap();
        // A forger in the foreground asks at its own start, as before.
        check_keys_in(&config, "devnet", "t", Some(&wrong), None).unwrap();
    }

    /// A forger of its own asks for the passphrase of its sealed keys at the terminal once; the
    /// copy kept from that question is overwritten once the keys are open, as the relay's is, and
    /// not kept until the process ends.
    #[tokio::test(flavor = "current_thread")]
    async fn a_passphrase_typed_for_a_forger_of_its_own_is_overwritten_once_its_keys_are_open() {
        use heartwood_cli::key::{self, Cost, KeyKind, Passphrase};
        heartwood_primitives::mldsa::selftest::run().unwrap();
        let dir = Scratch::new("forger-alone-release");
        let (milestones, network) = crate::app::testing::devnet();
        let paths = heartwood_kernel::paths::Paths {
            config: dir.path().join("config"),
            data: dir.path().join("data"),
            cache: dir.path().join("cache"),
            log: dir.path().join("log"),
            temp: dir.path().join("temp"),
        };
        std::fs::create_dir_all(&paths.config).unwrap();
        std::fs::create_dir_all(&paths.data).unwrap();
        let cost = Cost {
            memory_mib: 19,
            iterations: 2,
        };
        let pass = Passphrase::from_text("scratch key file");
        key::new(&paths.config.join("c.key"), KeyKind::MlDsa65, cost, &pass).unwrap();
        let flags = ValidatorFlags {
            address: Some(Address::from_bytes([1; 32]).to_text(Hrp::Tice)),
            consensus_keystore: Some("c.key".into()),
            ..ValidatorFlags::default()
        };
        write(&paths.config, &[flags], false).unwrap();
        let forger = ForgerConfig {
            base: crate::config::Base {
                token: "t".into(),
                network: "devnet".into(),
                paths,
                env: heartwood_kernel::config::Env::default(),
                app: heartwood_kernel::config::app::AppConfig {
                    plugins: Vec::new(),
                    ignored: Vec::new(),
                },
                warnings: Vec::new(),
            },
            logger: serde_json::json!({}),
            forger: serde_json::json!({}),
            crypto: heartwood_kernel::config::crypto::CryptoFiles {
                network,
                milestones,
                milestones_text: String::new(),
                genesis: serde_json::Value::Null,
            },
            passphrase_file: None,
            unlock: None,
            first_start_without_record: false,
            never_signed: None,
        };
        // No relay listens there: the forger starts and waits for one.
        let node_id = heartwood_p2p::tls::NodeId::from_hex(&"ab".repeat(32)).unwrap();
        let options = Options {
            relays: vec![RelayHost::new("127.0.0.1", 1, node_id).unwrap()],
            delay: Duration::ZERO,
            local_address: None,
        };
        let unlock = Unlocker::typed("scratch key file");
        let attached = start_alone(&forger, options, &unlock).await.unwrap();
        assert!(
            !unlock.holds(),
            "the typed passphrase is still held after the keys are open"
        );
        attached.stop().await;
    }

    /// A started forger whose signing record does not read exits after its unlock, which outlasts
    /// the second its supervisor counts as a failed start: its start opens the record first and
    /// refuses with the record's error. A record not made yet is left for the forger to make.
    #[test]
    fn a_signing_record_that_does_not_read_refuses_the_start_of_a_forger() {
        use heartwood_forger::forger_service::uses_records_by_validator;
        use heartwood_forger::signing_record_by_key;
        use heartwood_forger::signing_record_by_validator::record_path;
        use std::os::unix::fs::PermissionsExt;
        let tree = crate::app::testing::Tree::new("forger-start-record");
        let data = tree.root.path().join("data");
        check_record(&tree.config(), &data, "devnet").unwrap();
        assert!(
            !data.exists(),
            "nothing is made before the forger's first start"
        );
        let file = match uses_records_by_validator(&tree.genesis.milestones) {
            true => record_path(&data, &Address::from_bytes([1; 32])),
            false => signing_record_by_key::path(&data),
        };
        let dir = file.parent().unwrap();
        std::fs::create_dir_all(dir).unwrap();
        let private = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        for parent in dir.ancestors().take_while(|at| at.starts_with(&data)) {
            private(parent, 0o700);
        }
        std::fs::write(&file, "{").unwrap();
        private(&file, 0o600);
        let refused = check_record(&tree.config(), &data, "devnet").unwrap_err();
        let refused = refused.to_string();
        assert!(refused.contains("signing record"), "{refused}");
        assert!(refused.contains(&file.display().to_string()), "{refused}");
        std::fs::remove_file(&file).unwrap();
        check_record(&tree.config(), &data, "devnet").unwrap();
        // The forger may be running and writing a record: its temporary file is left as it is.
        let writing = dir.join(format!("{}.tmp", file.file_name().unwrap().display()));
        std::fs::write(&writing, "{").unwrap();
        check_record(&tree.config(), &data, "devnet").unwrap();
        assert!(writing.exists(), "the check only reads");
    }

    /// The start opens the signing record's folder, and makes in it what is not there yet, so the
    /// check refuses a folder the start could not use: a link that leads nowhere (a disk that is
    /// not mounted), a folder that cannot be opened, and one that cannot be written when the start
    /// has to make something in it. No folder at all, a full folder that cannot be written and a
    /// link to a folder that is there are no refusal.
    #[test]
    fn a_signing_record_folder_the_start_could_not_use_refuses_the_start_of_a_forger() {
        use heartwood_forger::forger_service::uses_records_by_validator;
        use heartwood_forger::signing_record_by_key::{self, KeyIdRecord};
        use heartwood_forger::signing_record_by_validator::ValidatorRecords;
        use std::os::unix::fs::PermissionsExt;
        let tree = crate::app::testing::Tree::new("forger-start-record-folder");
        let mode = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let data = tree.root.path().join("data");
        let folder = data.join("forger");
        std::fs::create_dir_all(&data).unwrap();
        mode(&data, 0o700);
        let check = || check_record(&tree.config(), &data, "devnet");
        let refused_naming_the_folder = |case: &str| {
            let refused = check().expect_err(case).to_string();
            assert!(
                refused.contains(&folder.display().to_string()),
                "{case}: {refused}"
            );
        };
        // A link that leads nowhere.
        std::os::unix::fs::symlink(tree.root.path().join("not-mounted"), &folder).unwrap();
        refused_naming_the_folder("a link that leads nowhere");
        std::fs::remove_file(&folder).unwrap();
        // This user's modes hold only where the user is not uid 0.
        std::fs::create_dir(&folder).unwrap();
        mode(&folder, 0o500);
        let enforced = std::fs::File::create(folder.join("probe")).is_err();
        if enforced {
            refused_naming_the_folder("an empty folder that cannot be written");
            mode(&folder, 0o300);
            refused_naming_the_folder("a folder that cannot be opened");
        }
        // A full folder that cannot be written: the start makes nothing in it.
        mode(&folder, 0o700);
        let files = crate::config::load_node_crypto("devnet", &tree.config()).unwrap();
        let chain = chain_of(&files).unwrap();
        match uses_records_by_validator(&files.milestones) {
            true => drop(ValidatorRecords::open(&data, &chain).unwrap()),
            false => drop(KeyIdRecord::open(&signing_record_by_key::path(&data), &chain).unwrap()),
        }
        mode(&folder, 0o500);
        check().expect("a full folder that cannot be written");
        mode(&folder, 0o700);
        // A link to a folder that is there.
        let elsewhere = tree.root.path().join("mounted");
        std::fs::rename(&folder, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &folder).unwrap();
        check().expect("a link to a folder that is there");
    }

    #[test]
    fn the_attestations_announce_the_newest_activation_of_the_milestones_and_none_without_one() {
        assert_eq!(announced_activation(&[]), None);
        // The genesis entry sets the first version: no activation.
        assert_eq!(announced_activation(&[(1, 2)]), None);
        assert_eq!(
            announced_activation(&[(1, 2), (36_000, 3)]),
            Some((36_000, 3))
        );
        assert_eq!(
            announced_activation(&[(1, 1), (3, 2), (5, 3), (7, 4)]),
            Some((7, 4))
        );
        // An entry that repeats the version in force raises nothing.
        assert_eq!(
            announced_activation(&[(1, 2), (6, 3), (9, 3)]),
            Some((6, 3))
        );
        assert_eq!(announced_activation(&[(6, 2)]), Some((6, 2)));
        // The same milestones give the same text every round, before and after the height.
        let schedule = [(1, 2), (36_000, 3)];
        let text = crate::signed_version(announced_activation(&schedule)).0;
        assert_eq!(
            text,
            crate::signed_version(announced_activation(&schedule)).0
        );
    }

    #[test]
    fn forger_logs_one_warning_when_the_memory_lock_is_refused() {
        use heartwood_cli::key::{Cost, KeyKind, Passphrase};
        use std::{fs, os::unix::fs::PermissionsExt, process::Command};

        const CHILD: &str = "HEARTWOOD_TEST_FORGER_MEMLOCK_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = Command::new("prlimit")
                .args(["--memlock=0:0", "--"])
                .arg(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    concat!(
                        module_path!(),
                        "::forger_logs_one_warning_when_the_memory_lock_is_refused"
                    )
                    .strip_prefix("heartwood_core::")
                    .unwrap(),
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success(),
                "{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(stdout.contains("1 passed"), "{stdout}");
            return;
        }

        let dir = Scratch::new("forger-memlock");
        let passphrase_file = dir.path().join("passphrase");
        fs::write(&passphrase_file, "a test passphrase for the forger\n").unwrap();
        fs::set_permissions(&passphrase_file, fs::Permissions::from_mode(0o600)).unwrap();
        let unlock = Unlocker::new(Some(passphrase_file));
        let passphrase: Passphrase = unlock.passphrase().unwrap();
        heartwood_cli::key::new(
            &dir.path().join("consensus.key"),
            KeyKind::MlDsa65,
            Cost {
                memory_mib: 19,
                iterations: 2,
            },
            &passphrase,
        )
        .unwrap();
        let flags = ValidatorFlags {
            address: Some(Address::from_bytes([1; 32]).to_text(Hrp::Tice)),
            consensus_keystore: Some("consensus.key".to_owned()),
            ..ValidatorFlags::default()
        };
        write(dir.path(), &[flags], false).unwrap();
        let keys = config_forger::load(dir.path()).unwrap();
        let loaded = &keys[0].enacted;
        let options = heartwood_logger::LoggerOptions {
            console: None,
            ..heartwood_logger::LoggerOptions::default()
        };
        let logs = heartwood_logger::init(&options, dir.path(), "forger").unwrap();
        held(dir.path(), loaded, &unlock).unwrap();
        held(dir.path(), loaded, &unlock).unwrap();
        drop(logs);

        let log = fs::read_to_string(dir.path().join("forger-current.log")).unwrap();
        assert_eq!(log.matches("WARNING: could not lock").count(), 1, "{log}");
        assert_eq!(
            log.matches("was held in unlocked memory").count(),
            2,
            "{log}"
        );
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn the_forger_dials_loopback_for_a_wildcard_and_binds_loopback_for_a_specific_address() {
        let loopback = ip("127.0.0.1");
        // A wildcard listener is reached on loopback, and the source is loopback already.
        assert_eq!(dial_of(ip("0.0.0.0")), (loopback, None));
        assert_eq!(dial_of(ip("::")), (loopback, None));
        // A listener on loopback is dialled where it is, from loopback.
        assert_eq!(dial_of(ip("127.0.0.7")), (ip("127.0.0.7"), None));
        assert_eq!(dial_of(ip("::1")), (ip("::1"), None));
        // A listener bound to one specific address is dialled there, from loopback of its family,
        // so that the relay sees the address it admits (a dial to the host's own address would
        // otherwise arrive from that address).
        assert_eq!(dial_of(ip("192.0.2.7")), (ip("192.0.2.7"), Some(loopback)));
        assert_eq!(
            dial_of(ip("2001:db8::7")),
            (ip("2001:db8::7"), Some(ip("::1")))
        );
        assert_eq!(
            dial_of(ip("::ffff:192.0.2.7")),
            (ip("192.0.2.7"), Some(loopback))
        );
    }

    #[test]
    fn a_specific_ipv6_bind_whose_loopback_source_is_not_allowed_is_found() {
        let list = |entries: &[&str]| entries.iter().map(|e| (*e).to_owned()).collect::<Vec<_>>();
        // IPv4 binds are served by the 127.0.0.1 the core role adds; wildcards by loopback too.
        assert_eq!(
            unlisted_source(ip("192.0.2.7"), &list(&["127.0.0.1"])),
            None
        );
        assert_eq!(unlisted_source(ip("::"), &list(&["127.0.0.1"])), None);
        assert_eq!(
            unlisted_source(ip("127.0.0.7"), &list(&["127.0.0.1"])),
            None
        );
        // An IPv6 bind needs ::1 in the list, however it is spelled.
        let v6 = ip("2001:db8::7");
        assert_eq!(unlisted_source(v6, &list(&["127.0.0.1"])), Some(ip("::1")));
        assert_eq!(unlisted_source(v6, &list(&["127.0.0.1", "::1"])), None);
        assert_eq!(
            unlisted_source(v6, &list(&["127.0.0.1", "0:0:0:0:0:0:0:1"])),
            None
        );
        assert_eq!(
            unlisted_source(ip("::1"), &list(&["127.0.0.1"])),
            Some(ip("::1"))
        );
        assert_eq!(unlisted_source(ip("::1"), &list(&["::1"])), None);
    }

    /// The premise of binding to loopback: a socket bound to 127.0.0.1 that connects to a listener
    /// on the host's own non-loopback address arrives from 127.0.0.1. Skipped on a host with no
    /// such address.
    #[tokio::test]
    async fn a_loopback_bound_dial_to_the_hosts_own_address_arrives_from_loopback() {
        let Ok(probe) = std::net::UdpSocket::bind("0.0.0.0:0") else {
            return;
        };
        if probe.connect("192.0.2.1:9").is_err() {
            return;
        }
        let Ok(own) = probe.local_addr().map(|address| address.ip()) else {
            return;
        };
        if own.is_loopback() || own.is_unspecified() {
            return;
        }
        let listener = tokio::net::TcpListener::bind((own, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (address, local) = dial_of(own);
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket
            .bind((local.expect("a specific address binds loopback"), 0).into())
            .unwrap();
        let (dialled, accepted) =
            tokio::join!(socket.connect((address, port).into()), listener.accept());
        let _stream = dialled.expect("the dial from loopback to the host's own address");
        let (_, from) = accepted.unwrap();
        assert!(from.ip().is_loopback(), "arrived from {from}");
    }

    use crate::config::ForgerConfig;
    use heartwood_cli::config_forger::{ValidatorFlags, write};
    use heartwood_primitives::{Address, Hrp};

    fn keys(dir: &Scratch) {
        let flags = ValidatorFlags {
            address: Some(Address::from_bytes([1; 32]).to_text(Hrp::Tice)),
            ..ValidatorFlags::default()
        };
        write(dir.path(), &[flags], false).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_that_does_not_end_in_time_is_ended_and_waited_for() {
        use std::sync::atomic::{AtomicBool, Ordering};
        /// Sets its flag when the task that owns it is dropped, which is when the task is gone.
        struct Gone(Arc<AtomicBool>);
        impl Drop for Gone {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let gone = Arc::new(AtomicBool::new(false));
        let owned = Gone(Arc::clone(&gone));
        let stuck = tokio::spawn(async move {
            let _held = owned;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        end_task(stuck, Duration::from_secs(30)).await;
        assert!(
            gone.load(Ordering::SeqCst),
            "the task was gone when stop returned"
        );
        // A task that ends by itself is not aborted.
        let done = tokio::spawn(async {});
        end_task(done, Duration::from_secs(30)).await;
    }

    #[test]
    fn a_forger_on_a_development_network_starts_from_a_plaintext_key_file() {
        let dir = Scratch::new("forger-keys");
        keys(&dir);
        assert_eq!(
            check_keys_in(
                dir.path(),
                "devnet",
                "heartwood",
                None,
                Some((Role::Forger, None))
            ),
            Ok(())
        );
        assert_eq!(
            check_keys_in(dir.path(), "devnet-two", "heartwood", None, None),
            Ok(())
        );
    }

    #[test]
    fn a_plaintext_seed_is_refused_where_the_network_is_not_a_development_network() {
        let dir = Scratch::new("forger-plain");
        keys(&dir);
        for network in ["testnet", "mainnet"] {
            let refused = check_keys_in(dir.path(), network, "heartwood", None, None).unwrap_err();
            assert!(refused.to_string().contains(network), "{refused}");
        }
    }

    #[test]
    fn a_forger_without_a_key_file_does_not_start() {
        let dir = Scratch::new("forger-none");
        let refused = check_keys_in(dir.path(), "devnet", "heartwood", None, None).unwrap_err();
        assert!(refused.to_string().contains("validators.json"), "{refused}");
    }

    #[test]
    fn a_forgers_start_makes_its_directories_private_checks_its_keys_and_wants_relays() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Scratch::new("forger-start");
        let (milestones, network) = crate::app::testing::devnet();
        let paths = heartwood_kernel::paths::Paths {
            config: dir.path().join("config"),
            data: dir.path().join("data"),
            cache: dir.path().join("cache"),
            log: dir.path().join("log"),
            temp: dir.path().join("temp"),
        };
        std::fs::create_dir_all(&paths.config).unwrap();
        let flags = ValidatorFlags {
            address: Some(Address::from_bytes([1; 32]).to_text(Hrp::Tice)),
            ..ValidatorFlags::default()
        };
        write(&paths.config, &[flags], false).unwrap();
        let forger = ForgerConfig {
            base: crate::config::Base {
                token: "t".into(),
                network: "devnet".into(),
                paths: paths.clone(),
                env: heartwood_kernel::config::Env::default(),
                app: heartwood_kernel::config::app::AppConfig {
                    plugins: Vec::new(),
                    ignored: Vec::new(),
                },
                warnings: Vec::new(),
            },
            logger: serde_json::json!({}),
            forger: serde_json::json!({}),
            crypto: heartwood_kernel::config::crypto::CryptoFiles {
                network,
                milestones,
                milestones_text: String::new(),
                genesis: serde_json::Value::Null,
            },
            passphrase_file: None,
            unlock: None,
            first_start_without_record: false,
            never_signed: None,
        };
        // No relay is named: the forger does not start, and nobody could reach it.
        let stopped = start(forger).unwrap_err();
        assert!(matches!(stopped, ForgerError::Config(_)), "{stopped}");
        assert!(stopped.to_string().contains("relays"), "{stopped}");
        for private in [&paths.data, &paths.cache, &paths.log] {
            let mode = std::fs::metadata(private).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
    }

    /// The warnings written on this thread while it is the default subscriber.
    #[derive(Clone, Default)]
    struct Warnings(Arc<std::sync::Mutex<Vec<String>>>);

    impl tracing::field::Visit for Warnings {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0.lock().unwrap().push(format!("{value:?}"));
            }
        }
    }

    impl tracing::Subscriber for Warnings {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() <= tracing::Level::WARN
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            event.record(&mut self.clone());
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// The forger of the core role over `tree`, whose `validators.json` holds the validator 1.
    fn over(tree: &crate::app::testing::Tree) -> ForgerConfig {
        let flags = ValidatorFlags {
            address: Some(Address::from_bytes([1; 32]).to_text(Hrp::Tice)),
            ..ValidatorFlags::default()
        };
        write(&tree.config(), &[flags], false).unwrap();
        let mut relay = tree.load();
        let entry = serde_json::json!({});
        (relay.entries).insert(crate::config::Package::Forger, entry);
        relay.forger().unwrap()
    }

    /// The key file of `forger` with the first `from` in its text made `to`.
    fn edit(forger: &ForgerConfig, from: &str, to: &str) {
        let path = config_forger::path(&forger.base.paths.config);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(from), "{from}");
        std::fs::write(&path, text.replacen(from, to, 1)).unwrap();
    }

    /// With several validators in the file, the message has to say which address is meant. The
    /// checks before a start find a text that is no address; the start itself, which knows the
    /// network, also one of another network.
    #[test]
    fn a_wrong_address_of_the_key_file_or_of_never_signed_is_named() {
        let tree = crate::app::testing::Tree::new("forger-wrong-address");
        let forger = over(&tree);
        let dir = &forger.base.paths.config;
        let good = Address::from_bytes([1; 32]).to_text(Hrp::Tice);
        let mistyped = format!("{}{}", &good[..good.len() - 1], "b");
        assert_ne!(good, mistyped);
        let ice = Address::from_bytes([1; 32]).to_text(Hrp::Ice);
        let check = || check_keys_in(dir, "devnet", "t", None, None);
        let mut held = good.clone();
        for (wrong, no_address) in [(&mistyped, true), (&String::new(), true), (&ice, false)] {
            edit(&forger, &format!("{held:?}"), &format!("{wrong:?}"));
            held.clone_from(wrong);
            let said =
                format!("validators.json lists {wrong:?}, which is not an address of this network");
            let refused = take_host_locks(&forger).unwrap_err().to_string();
            assert_eq!(refused, said);
            assert_eq!(
                check().err().map(|e| e.to_string()),
                no_address.then_some(said)
            );
        }
        for wrong in [&mistyped, &ice] {
            let refused =
                never_signed(Some(std::slice::from_ref(wrong)), &[], Hrp::Tice).unwrap_err();
            assert_eq!(
                refused.to_string(),
                format!("--never-signed names {wrong:?}, which is not an address of this network")
            );
        }
    }

    /// A mistyped name stops no forger, but it does not pass in silence: the key it was meant for
    /// is missing when it comes into force.
    #[tokio::test(flavor = "current_thread")]
    async fn a_name_of_the_key_file_that_is_not_known_is_a_warning_and_the_forger_starts() {
        heartwood_primitives::mldsa::selftest::run().unwrap();
        let tree = crate::app::testing::Tree::new("forger-unknown-name");
        let forger = over(&tree);
        std::fs::create_dir_all(&forger.base.paths.data).unwrap();
        let load = || {
            let warnings = Warnings::default();
            let _guard = tracing::subscriber::set_default(warnings.clone());
            let node_id = heartwood_p2p::tls::NodeId::from_hex(&"ab".repeat(32)).unwrap();
            let options = Options {
                relays: vec![RelayHost::new("127.0.0.1", 6002, node_id).unwrap()],
                delay: Duration::ZERO,
                local_address: None,
            };
            let loaded = Components::load(&forger, options, &Unlocker::new(None));
            assert!(loaded.is_ok(), "{:?}", loaded.err().map(|e| e.to_string()));
            let said = std::mem::take(&mut *warnings.0.lock().unwrap());
            Vec::from_iter(said.into_iter().filter(|w| w.contains("validators.json")))
        };
        assert_eq!(load(), [""; 0]);
        edit(
            &forger,
            "\"consensus\"",
            "\"pendingConsensu\": {}, \"consensus\"",
        );
        let address = Address::from_bytes([1; 32]).to_text(Hrp::Tice);
        assert_eq!(
            load(),
            [format!(
                "validators.json: the name \"pendingConsensu\" of the validator \"{address}\" is not known and is not read"
            )]
        );
    }

    /// A legal plan: both rounds, every validator, the second block to the same host.
    #[cfg(feature = "malicious")]
    const PLAN: &str = r#"{"entries":[{"rounds":[1,2],"validators":"all","act":{"doubleSign":{"secondTo":"sameHost"}}}]}"#;

    #[cfg(feature = "malicious")]
    #[test]
    fn a_plan_file_in_the_configuration_directory_is_read_on_a_devnet_and_absent_means_honest() {
        let dir = Scratch::new("forger-plan");
        assert!(matches!(test_plan(dir.path(), "devnet"), Ok(None)));
        std::fs::write(dir.path().join("malicious.json"), PLAN).unwrap();
        let plan = test_plan(dir.path(), "devnet-two")
            .unwrap()
            .expect("a plan");
        assert_eq!(plan.entries.len(), 1);
        assert_eq!(plan.entries[0].rounds, 1..=2);
    }

    #[cfg(feature = "malicious")]
    #[test]
    fn a_plan_file_on_a_network_that_is_not_a_devnet_refuses_the_forger() {
        let dir = Scratch::new("forger-plan-fence");
        std::fs::write(dir.path().join("malicious.json"), PLAN).unwrap();
        for network in ["testnet", "mainnet"] {
            let refused = test_plan(dir.path(), network).unwrap_err();
            assert!(refused.to_string().contains("not a devnet"), "{refused}");
        }
    }

    /// The forger's parts built from a key file and `malicious.json` (the plan), on `network`.
    #[cfg(feature = "malicious")]
    fn parts_on(network: &str, dir: &Scratch, plan_file: bool) -> Result<Components, ForgerError> {
        heartwood_primitives::mldsa::selftest::run().unwrap();
        let (milestones, files) = crate::app::testing::devnet();
        let paths = heartwood_kernel::paths::Paths {
            config: dir.path().join("config"),
            data: dir.path().join("data"),
            cache: dir.path().join("cache"),
            log: dir.path().join("log"),
            temp: dir.path().join("temp"),
        };
        std::fs::create_dir_all(&paths.config).unwrap();
        std::fs::create_dir_all(&paths.data).unwrap();
        let flags = ValidatorFlags {
            address: Some(Address::from_bytes([1; 32]).to_text(Hrp::Tice)),
            ..ValidatorFlags::default()
        };
        write(&paths.config, &[flags], false).unwrap();
        if plan_file {
            std::fs::write(paths.config.join("malicious.json"), PLAN).unwrap();
        }
        let forger = ForgerConfig {
            base: crate::config::Base {
                token: "t".into(),
                network: network.into(),
                paths,
                env: heartwood_kernel::config::Env::default(),
                app: heartwood_kernel::config::app::AppConfig {
                    plugins: Vec::new(),
                    ignored: Vec::new(),
                },
                warnings: Vec::new(),
            },
            logger: serde_json::json!({}),
            forger: serde_json::json!({}),
            crypto: heartwood_kernel::config::crypto::CryptoFiles {
                network: files,
                milestones,
                milestones_text: String::new(),
                genesis: serde_json::Value::Null,
            },
            passphrase_file: None,
            unlock: None,
            first_start_without_record: false,
            never_signed: None,
        };
        let node_id = heartwood_p2p::tls::NodeId::from_hex(&"ab".repeat(32)).unwrap();
        let options = Options {
            relays: vec![RelayHost::new("127.0.0.1", 6002, node_id).unwrap()],
            delay: Duration::ZERO,
            local_address: None,
        };
        Components::load(&forger, options, &Unlocker::new(None))
    }

    #[cfg(feature = "malicious")]
    #[tokio::test(flavor = "current_thread")]
    async fn the_forger_s_parts_take_the_plan_on_a_devnet_and_refuse_it_elsewhere() {
        let loaded = parts_on("devnet", &Scratch::new("forger-plan-load"), true);
        assert!(loaded.is_ok(), "{:?}", loaded.err().map(|e| e.to_string()));
        let refused = parts_on("testnet", &Scratch::new("forger-plan-refused"), true)
            .err()
            .expect("refused");
        assert!(refused.to_string().contains("not a devnet"), "{refused}");
    }

    /// The plan read from `malicious.json` reaches the service the node runs; no file leaves it honest.
    #[cfg(feature = "malicious")]
    #[tokio::test(flavor = "current_thread")]
    async fn the_plan_file_reaches_the_forger_service_and_no_file_leaves_it_honest() {
        let with = parts_on("devnet", &Scratch::new("forger-plan-reach"), true).unwrap();
        assert!(
            with.service.has_plan(),
            "the plan did not reach the service"
        );
        let without = parts_on("devnet", &Scratch::new("forger-plan-none"), false).unwrap();
        assert!(
            !without.service.has_plan(),
            "the service holds a plan with no file"
        );
    }

    /// The fence is checked before the forger opens its store: a refused start writes nothing
    /// into the data directory.
    #[cfg(feature = "malicious")]
    #[tokio::test(flavor = "current_thread")]
    async fn a_refused_plan_leaves_the_data_directory_empty() {
        let dir = Scratch::new("forger-plan-clean");
        let refused = parts_on("testnet", &dir, true).err().expect("refused");
        assert!(refused.to_string().contains("not a devnet"), "{refused}");
        let left = std::fs::read_dir(dir.path().join("data")).unwrap().count();
        assert_eq!(
            left, 0,
            "the refused start left files in the data directory"
        );
    }
}
