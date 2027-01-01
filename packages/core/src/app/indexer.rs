//! The indexer role's composition root: a validating, non-forging peer of one configured relay
//! with a history database of its own (`indexer.md`).
//!
//! The process is the relay's parts without what a relay is for: it runs the node thread, the
//! follower and the wire client of [`super::relay::Serving`] (so it downloads from its relay over
//! wire v2, judges every block with the state rules and keeps its own copy of the chain and state
//! in its data directory), but its node thread keeps no pool and takes no transaction, and it has
//! no API of the relay's and no forger. What it adds is the history: an observer on the node
//! thread saves every applied block, and every removal of blocks, in the index database
//! (`<data>/indexer/index.sqlite`), and a sink stops it following when the state rules refuse a
//! block. The relay is the one entry of `peers.json`, with its node id: the dial is pinned to it.
//!
//! PROVISIONAL (relay-peers): the peer-to-peer parts still accept the peers its relay names (the
//! discovery is skipped at boot by the profile, but a later round of discovery is not turned off,
//! because the peer processor refuses seeds as well when it is). Blocks are judged by the
//! indexer's own state whichever peer served them.
//!
//! The indexer serves its routes and the event stream (`GET /api/events`) on `server.http` of its
//! `heartwood-indexer` entry in `app.json`: by default `127.0.0.1` at the network's indexer port.
//! The server reads the index through read-only connections and stops first, before the node.

use std::fs;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use heartwood_blockchain::{RollbackRefusal, rollback};
use heartwood_cli::Role;
use heartwood_indexer::reader::Reader;
use heartwood_indexer::routes::Context;
use heartwood_indexer::server::ServerHandle;
use heartwood_indexer::{
    ChainPin, FromRelay, Health, IndexError, IndexerObserver, IndexerSink, Ingest, Shared,
};
use heartwood_kernel::Clock;
use heartwood_p2p::PeerRepository;
use heartwood_state::tally_glue::Tally;
use thiserror::Error;
use tokio::runtime::Builder;
use tokio::sync::watch;

use super::hardening::seed_holder;
use super::relay::{
    Extras, RelayError, Serving, check_stop, log_error, log_warnings, prepare_with, process_context,
};
use super::services::copy_of;
use crate::commands::indexer::IndexerRun;
use crate::config::{ONE_ADDRESS, Package, RelayConfig, seed_ip};
use crate::lock::{self, ProcessLock};
use crate::signals::Signals;
use crate::unlock::Unlocker;
use crate::{VERSION, options};

/// The indexer could not start, or stopped on a fatal error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IndexerError {
    /// The configuration was refused.
    #[error("{0}")]
    Config(String),
    /// The relay's parts failed.
    #[error(transparent)]
    Relay(#[from] RelayError),
    /// The index could not be opened or written.
    #[error(transparent)]
    Index(#[from] IndexError),
}

impl crate::Exit for IndexerError {
    fn status(&self) -> u8 {
        match self {
            IndexerError::Relay(error) => error.status(),
            _ => 1,
        }
    }
}

/// The index file of an instance whose data directory is `data`.
pub fn index_path(data: &std::path::Path) -> std::path::PathBuf {
    data.join("indexer").join("index.sqlite")
}

/// The one relay the indexer follows: `peers.json` lists exactly one, with its node id.
pub fn check_one_relay(config: &RelayConfig) -> Result<(), IndexerError> {
    let peers = &config.peers;
    match peers.list.as_slice() {
        [only] if only.node_id.is_some() && peers.sources.is_empty() => match seed_ip(only) {
            Some(_) => Ok(()),
            None => Err(IndexerError::Config(format!(
                "the indexer follows one relay: its entry {:?} in peers.json is no single address: {ONE_ADDRESS}",
                only.ip
            ))),
        },
        [_] => Err(IndexerError::Config(
            "the indexer follows one relay: its entry in peers.json needs its nodeId, and a seed source is not read"
                .to_owned(),
        )),
        list => Err(IndexerError::Config(format!(
            "the indexer follows one relay: peers.json lists {} (give exactly one)",
            list.len()
        ))),
    }
}

/// The address of the one relay the indexer follows.
pub fn relay_ip(config: &RelayConfig) -> Option<std::net::IpAddr> {
    seed_ip(config.peers.list.first()?)
}

/// The chain the index is bound to, from the network's files.
pub fn chain_pin(config: &RelayConfig, genesis: &heartwood_blockchain::PinnedGenesis) -> ChainPin {
    ChainPin {
        chain_id: config.crypto.network.chain_id,
        genesis_hash: genesis.genesis_hash,
        ceremony_id: genesis.ceremony_id,
    }
}

/// Run the indexer role until a signal or a fatal error of the node thread.
pub fn run_indexer(run: &IndexerRun) -> Result<(), IndexerError> {
    let (process, home, cwd) = process_context().map_err(IndexerError::Config)?;
    let config = RelayConfig::load_as(
        heartwood_kernel::config::Role::Indexer,
        &run.relay(),
        &process,
        &home,
        &cwd,
    )?;
    check_one_relay(&config)?;
    launch(config, run)
}

fn launch(config: RelayConfig, run: &IndexerRun) -> Result<(), IndexerError> {
    let role = Role::Indexer;
    let paths = &config.paths;
    let io = |error: std::io::Error, what: &std::path::Path| {
        IndexerError::Config(format!("{}: {error}", what.display()))
    };
    fs::create_dir_all(&paths.config).map_err(|error| io(error, &paths.config))?;
    // Before a store or a socket is opened.
    let files = heartwood_cli::open_files::raise();
    // The indexer holds a node key: it takes the precautions of a seed holder first.
    let precautions = seed_holder(paths, &config.network).map_err(IndexerError::Config)?;
    let runtime = Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| IndexerError::Config(error.to_string()))?;
    let signals = Signals::listen_in(&runtime, role.name());
    let instance = lock::instance(role, &config.token, &config.network, paths);
    let locked =
        |error: lock::LockError| IndexerError::Relay(RelayError::Locked(error.to_string()));
    let _lock = ProcessLock::acquire(&instance).map_err(locked)?;
    // The indexer's node keeps a chain store in the data directory, as a relay's does: a relay of
    // the instance does not start beside it.
    let _also = lock::hold_also(&instance).map_err(locked)?;
    let logger = options::logger(&config.entry(Package::Logger), &config.env)
        .map_err(|error| IndexerError::Config(error.to_string()))?;
    let stem = format!("{}-{}-{}", config.token, config.network, role.name());
    let _logs = heartwood_logger::init(&logger, &paths.log, &stem)
        .map_err(|error| IndexerError::Config(error.to_string()))?;
    let (token, network) = (&config.token, &config.network);
    heartwood_kernel::info!("Heartwood Core {VERSION}: an indexer of {token} on {network}");
    log_warnings(&config.warnings);
    super::open_files::warn_if_short(files, super::open_files::needed(&config, role));
    if !precautions.process {
        heartwood_kernel::warning!(
            "Could not turn off core files and attaches for this process (RLIMIT_CORE and PR_SET_DUMPABLE)"
        );
    }
    crate::selftest::at_start(role.name())
        .map_err(|error| IndexerError::Relay(RelayError::SelfTest(error.to_string())))?;
    let result = (|| {
        let stop = signals.stop_flag();
        check_stop(&stop)?;
        let stores = super::generation::configured(&paths.data).map_err(IndexerError::Config)?;
        heartwood_indexer::reader::check_existing(&index_path(&stores))?;
        let unlock = Unlocker::new(run.passphrase_file.clone());
        let prepared = prepare_with(&config, &unlock, &stop)?;
        unlock.release();
        check_stop(&stop)?;
        heartwood_kernel::info!(
            "The indexer's files, options, node key (node id {}) and stored chain (height {}) are in order",
            prepared.identity.node_id(),
            prepared.restored.state.height()
        );
        runtime.block_on(async {
            let started = Indexing::start(&config, prepared).await?;
            let ended = started.wait(signals.requested()).await;
            started.stop(ended).await.map_err(IndexerError::from)
        })
    })();
    let result = match result {
        Err(IndexerError::Relay(RelayError::Stopped)) => Ok(()),
        other => other,
    };
    if let Err(error) = &result {
        log_error(error);
    }
    runtime.shutdown_timeout(Duration::from_secs(5));
    result
}

/// Take the node's store back to the last block it holds alike with the index, by id, when it holds
/// any after that: the index is behind it, or the two stand on different branches, as a hard end
/// during a switch to another branch leaves them (the index is saved block by block, the store
/// after it at once). The follower then takes the index back to the store, and the relay brings
/// the blocks again. A read that fails is no other block: it ends the start, as does a store that
/// cannot be read or written on the way back.
fn catch_up_store(
    config: &RelayConfig,
    index: &Shared,
    prepared: &mut super::relay::Prepared,
) -> Result<(), IndexerError> {
    use heartwood_database::ChainRead;
    let node = prepared.restored.state.height();
    let index = index
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(tip) = index.tip()? else {
        return Ok(());
    };
    let database = prepared.store.database();
    let common = last_common(
        tip.height,
        node,
        |height| index.id_at(height).map_err(IndexerError::from),
        |height| database.block_id_at(height).map_err(unusable),
    )?;
    drop(index);
    if common >= node {
        return Ok(());
    }
    let milestones = &config.crypto.milestones;
    let request = (Some(i64::from(common)), None);
    let plan = rollback::plan_on(prepared.store.database(), request, node, milestones);
    // The finalized height of the tally at the stored tip: the indexer forges nothing and reads no
    // finality anchor file, so a store taken below it is synced again from its relay.
    let finalized = (milestones.enforces_finality_rules_at(2))
        .then(|| prepared.restored.state.tally().map(Tally::finalized_height))
        .flatten();
    let plain = prepared
        .chain
        .plain_store_mut()
        .ok_or_else(|| unusable("cannot rewind a history primary for index repair"))?;
    match plan.map(|plan| rollback::roll_back(plain, &plan)) {
        Ok(Ok(rolled)) => {
            heartwood_kernel::info!(
                "The index holds {} blocks and the node's store {node}, alike up to block {common}: the store goes back to block {}",
                tip.height,
                rolled.target
            );
            if let Some(finalized) = finalized_above(rolled.target, finalized) {
                heartwood_kernel::warning!(
                    "The store goes back to block {}, below its finalized height {finalized}: the indexer syncs it again from its relay",
                    rolled.target
                );
            }
        }
        Err(RollbackRefusal::Store(error)) | Ok(Err(RollbackRefusal::Store(error))) => {
            return Err(unusable(error));
        }
        _ => heartwood_kernel::warning!(
            "The index holds {} blocks and the node's store {node}, alike up to block {common}, and the store cannot go back to that block",
            tip.height
        ),
    }
    Ok(())
}

/// The error of a start whose node's store could not be read or written.
fn unusable(error: impl std::fmt::Display) -> IndexerError {
    IndexerError::Relay(RelayError::Component(error.to_string()))
}

/// The last height at or below both the index's tip `index_tip` and the store's `node` whose block
/// the index and the store hold alike, by id (`index_id`, `store_id`); 0 when they hold none alike.
/// The error of the first read that fails.
fn last_common<E>(
    index_tip: u32,
    node: u32,
    index_id: impl Fn(u32) -> Result<Option<[u8; 32]>, E>,
    store_id: impl Fn(u32) -> Result<Option<[u8; 32]>, E>,
) -> Result<u32, E> {
    for height in (1..=index_tip.min(node)).rev() {
        if let Some(id) = index_id(height)?
            && store_id(height)? == Some(id)
        {
            return Ok(height);
        }
    }
    Ok(0)
}

/// The finalized height of the store, `finalized`, when a rollback to `target` goes below it.
fn finalized_above(target: u32, finalized: Option<u32>) -> Option<u32> {
    finalized.filter(|&finalized| target < finalized)
}

/// The read-only connections of the indexer's HTTP server (the most its reader opens).
const SERVER_READERS: usize = heartwood_indexer::reader::MAX_CONNECTIONS;

/// How often the indexer notes what it last saw of its relay.
const RELAY_NOTE: Duration = Duration::from_secs(1);

/// A running indexer: the relay's parts with the history on their node thread.
pub struct Indexing {
    /// The relay's parts the indexer is made of.
    pub serving: Serving,
    /// The index.
    pub index: Shared,
    /// Where a stop of the following is heard.
    pub health: Health,
    server: Option<ServerHandle>,
    stop_notes: watch::Sender<bool>,
    notes: tokio::task::JoinHandle<()>,
}

impl Indexing {
    /// Open the index at the instance's data directory, bind it to the chain of `config` and
    /// start the relay's parts with the history on the node thread. `prepared` is what
    /// [`prepare_with`] made; its pool and API are not used.
    pub async fn start(
        config: &RelayConfig,
        mut prepared: super::relay::Prepared,
    ) -> Result<Indexing, IndexerError> {
        prepared.api = None;
        let relay = relay_ip(config);
        prepared.p2p.indexer_relay = relay;
        let ports = config.crypto.network.ports.as_ref();
        let server_config = options::indexer(
            &config.entry(Package::Indexer),
            ports.map(|ports| ports.indexer),
        )
        .map_err(|error| IndexerError::Config(error.to_string()))?;
        let pin = chain_pin(config, &prepared.config.pinned);
        let path = index_path(&prepared.stores);
        let index = heartwood_indexer::follower::open(&path, &pin)?;
        // A start is the operator's retry: a halt of an earlier run is forgotten and found again
        // if the same block comes.
        index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_halt()?;
        // On networks with sealed history, a missing index suffix is replayed below.
        // Keep the previous round-boundary rollback only on other networks.
        let sealed = prepared.store.database().activation().is_some();
        if !sealed {
            catch_up_store(config, &index, &mut prepared)?;
        }
        let health = Health::new();
        let milestones = Arc::new(config.crypto.milestones.clone());
        let for_context = Arc::clone(&milestones);
        let observer = IndexerObserver::new(
            Arc::clone(&index),
            Ingest::new(Arc::clone(&milestones)),
            prepared.config.genesis_bytes.clone(),
            health.clone(),
        );
        if sealed {
            observer.recover_checked(&prepared.chain)?;
        }
        let from_relay: Arc<OnceLock<FromRelay>> = Arc::default();
        let (for_sink, health_for_sink, check) =
            (Arc::clone(&index), health.clone(), Arc::clone(&from_relay));
        let extras = Extras {
            observer: Some(Box::new(observer)),
            wrap_sink: Some(Box::new(move |inner| {
                Arc::new(IndexerSink::new(
                    for_sink,
                    milestones,
                    health_for_sink,
                    inner,
                    check,
                ))
            })),
            ..Extras::indexer()
        };
        let serving = Serving::start_with(config, prepared, 0, extras).await?;
        // A refusal stops the indexer only when the block came from the relay it follows.
        let sources = Arc::clone(&serving.relay.services.sources);
        let served: FromRelay = Arc::new(move |bytes: &[u8]| {
            relay.is_some() && sources.peek_copy(&copy_of(bytes)) == relay
        });
        let _ = from_relay.set(served);
        // The routes and the event stream read the index on connections of their own.
        let server = match server_config {
            None => None,
            Some(settings) => {
                let address = settings.address;
                let started = Reader::open(&path, SERVER_READERS)
                    .map_err(IndexerError::from)
                    .and_then(|reader| {
                        let wake = index
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .subscribe();
                        let context = Arc::new(Context {
                            network: Arc::new(config.crypto.network.clone()),
                            milestones: for_context,
                            software_version: VERSION.to_owned(),
                            release: crate::announcement().1,
                            reader,
                            wake: Some(wake),
                        });
                        heartwood_indexer::server::start(
                            context,
                            settings,
                            &tokio::runtime::Handle::current(),
                        )
                        .map_err(|error| IndexerError::Config(error.to_string()))
                    });
                match started {
                    Ok(server) => {
                        if !address.ip().is_loopback() {
                            heartwood_kernel::warning!(
                                "The indexer's HTTP server is bound to {address}, which is not a loopback address: it is open to the network"
                            );
                        }
                        heartwood_kernel::info!(
                            "The indexer's HTTP server started at http://{}",
                            server.local_addr()
                        );
                        Some(server)
                    }
                    Err(error) => {
                        heartwood_kernel::error!(
                            "Failed to start the indexer's HTTP server at {address}!"
                        );
                        let _ = serving.stop(Ok(())).await;
                        return Err(error);
                    }
                }
            }
        };
        let (stop_notes, stopped) = watch::channel(false);
        let notes = tokio::spawn(note_relay(
            Arc::clone(&index),
            Arc::clone(&serving.relay.repository),
            Arc::clone(&serving.relay.monitor),
            serving.follower.clone(),
            relay,
            stopped,
        ));
        Ok(Indexing {
            serving,
            index,
            health,
            server,
            stop_notes,
            notes,
        })
    }

    /// The address the HTTP server listens on, when it is served.
    pub fn http_addr(&self) -> Option<std::net::SocketAddr> {
        self.server.as_ref().map(ServerHandle::local_addr)
    }

    /// Wait until `shutdown` is ready, the relay's parts end on a fatal error, or the index could
    /// not be read or written for now ([`IndexError::Storage`]): the last two are the error, and the
    /// service manager starts the process again.
    pub async fn wait(
        &self,
        shutdown: impl std::future::Future<Output = ()>,
    ) -> Result<(), RelayError> {
        let mut halted = self.health.subscribe();
        let unstored = async {
            let halted = halted.wait_for(Option::is_some).await;
            if let Some(failure) = halted.ok().and_then(|failure| failure.clone())
                && failure.storage
            {
                return RelayError::Fatal(failure.reason);
            }
            // The indexer stops following and keeps its history: the state is
            // reported, and a signal ends the process.
            self.serving.follower.stop();
            std::future::pending().await
        };
        tokio::select! {
            ended = self.serving.wait(shutdown) => ended,
            error = unstored => Err(error),
        }
    }

    /// Stop in order: the HTTP server, the note of the relay, then the relay's parts. `ended` is
    /// how the wait ended; the first error is returned.
    pub async fn stop(self, ended: Result<(), RelayError>) -> Result<(), RelayError> {
        if let Some(server) = self.server {
            server.stop().await;
        }
        let _ = self.stop_notes.send(true);
        let _ = self.notes.await;
        self.serving.stop(ended).await
    }
}

/// What the indexer reads of its relay at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Heard {
    /// A fresh answer: when it came (a monotonic reading,
    /// [`heartwood_kernel::Clock::monotonic_ms`]) and the height it named.
    Tip(i64, u32),
    /// The relay answered recently with no error since, and that answer waits for its full
    /// verification (the probe [`super::relay::Monitor::recheck_stale_relay`] makes): what was
    /// last noted of the relay stands until the probe ends. The mark lasts at most as long as the
    /// answer is recent, so a probe that never ends cannot keep an old state.
    Probing,
    /// Nothing of the relay: none configured, not a peer, or no recent good answer.
    Lost,
}

/// What `peer` (the configured relay) tells at `now_ms`.
fn heard(peer: &heartwood_p2p::peer::Peer, now_ms: i64) -> Heard {
    match peer.fresh_tip(now_ms) {
        Some((ping, height)) => Heard::Tip(ping, height),
        None if peer.stale
            && peer.sequential_errors == 0
            && peer.state.is_some()
            && peer.recently_pinged(now_ms) =>
        {
            Heard::Probing
        }
        None => Heard::Lost,
    }
}

/// The time of day (Unix ms) of an answer that came at the monotonic reading `ping`, told at the
/// wall time `wall` and the monotonic reading `monotonic`: the wall time less the time since.
fn answered_at(ping: i64, wall: i64, monotonic: i64) -> i64 {
    wall.saturating_sub(monotonic.saturating_sub(ping))
}

/// Note the relay's tip and whether the indexer's node is synced, once a second, while the
/// indexer runs: `/indexer/status` reads it. While the relay's answer is being checked again
/// ([`Heard::Probing`]) the last note stands, so the status does not show the relay as unknown
/// for the length of each probe.
async fn note_relay(
    index: Shared,
    peers: Arc<PeerRepository>,
    monitor: Arc<super::relay::Monitor>,
    follower: heartwood_blockchain::follower::FollowerHandle,
    relay: Option<std::net::IpAddr>,
    mut stopped: watch::Receiver<bool>,
) {
    let mut last = None;
    let mut contact = None;
    loop {
        // Only the configured relay can supply its tip. Other peers' heights are not evidence
        // that this process reached the relay.
        if last.is_some() {
            monitor.recheck_stale_relay().await;
        }
        let clock = heartwood_kernel::SystemClock;
        let (now, wall) = (clock.monotonic_ms(), clock.now_ms());
        let heard = relay
            .and_then(|ip| peers.get(ip))
            .map_or(Heard::Lost, |peer| peer.with(|p| heard(p, now)));
        let seen = match heard {
            Heard::Tip(_, height) => Some((height, follower.status().synced)),
            Heard::Probing => last,
            Heard::Lost => None,
        };
        if let Heard::Tip(ping, height) = heard
            && contact != Some(ping)
        {
            let at = answered_at(ping, wall, now);
            heartwood_kernel::info!("Indexer relay answered at {at} Unix ms, height {height}");
            contact = Some(ping);
        }
        if last != seen {
            let index = index
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let saved = match seen {
                Some((height, synced)) => index.set_relay(height, synced),
                None => index.clear_relay(),
            };
            match saved {
                Ok(()) => last = seen,
                Err(error) => {
                    heartwood_kernel::error!("Cannot update the indexer's relay status: {error}")
                }
            }
        }
        tokio::select! {
            () = tokio::time::sleep(RELAY_NOTE) => {}
            _ = stopped.wait_for(|stop| *stop) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::{
        app::{
            generation::{self, Candidate},
            network::{NetworkRules, pinned_genesis},
            relay::prepare,
            testing::Tree,
        },
        commands::{
            relay::RelayRun,
            sealing::{refresh::integration::signed_into, tests::fixture},
        },
    };
    use heartwood_blockchain::{ChainStore, StartError, restore};
    use heartwood_database::{ChainRead, Settings};
    use heartwood_indexer::{Index, Tip};
    use std::sync::Mutex;

    #[test]
    fn the_relay_noted_stands_while_its_answer_is_checked_again() {
        use heartwood_p2p::peer::Peer;
        let now = 1_000_000_i64;
        let mut peer = Peer::new([127, 0, 0, 9].into(), 1);
        // Never answered: nothing of it.
        assert_eq!(heard(&peer, now), Heard::Lost);
        let header = heartwood_crypto::blocks::BlockHeader {
            version: 1,
            timestamp: 0,
            height: 7,
            previous_block: [0; 32],
            number_of_transactions: 0,
            total_fee: 0,
            reward: 0,
            payload_length: 0,
            payload_root: [0; 32],
            witness_root: [0; 32],
            economics_hash: [0; 32],
            producer: [0; 32],
            max_height_previously_forged: 0,
            max_height_prevoted: 0,
            validator_set_hash: [0; 32],
        };
        let id = heartwood_crypto::blocks::BlockId::from_bytes([7; 32]);
        peer.state = Some(heartwood_p2p::peer::PeerState { header, id });
        peer.last_pinged = Some(now - 1_000);
        peer.stale = false;
        assert_eq!(heard(&peer, now), Heard::Tip(now - 1_000, 7));
        // A fast answer above what was verified: marked for the probe, the note stands.
        peer.stale = true;
        assert_eq!(heard(&peer, now), Heard::Probing);
        // A failed request since: the relay is lost.
        peer.sequential_errors = 1;
        assert_eq!(heard(&peer, now), Heard::Lost);
        // A probe that never ends does not keep the note past the age of a recent answer.
        peer.sequential_errors = 0;
        let late = now - 1_000 + heartwood_p2p::peer::RECENTLY_PINGED_MS;
        assert_eq!(heard(&peer, late), Heard::Lost);
    }

    #[test]
    fn the_answer_is_told_at_the_time_of_day_after_a_step_of_the_wall_clock() {
        // Answered at the monotonic reading 1,000,000, told 500 ms later.
        let (ping, monotonic) = (1_000_000_i64, 1_000_500_i64);
        // The wall clock as it started, stepped an hour forward, and an hour back.
        for step in [0, 3_600_000, -3_600_000] {
            let wall = monotonic + step;
            assert_eq!(
                answered_at(ping, wall, monotonic),
                wall - 500,
                "step {step}"
            );
        }
    }

    #[test]
    fn the_store_goes_back_to_the_last_block_it_holds_alike_with_the_index_by_id() {
        type Id = Option<[u8; 32]>;
        fn common(a: u32, b: u32, index: impl Fn(u32) -> Id, store: impl Fn(u32) -> Id) -> u32 {
            last_common(a, b, |h| Ok::<_, ()>(index(h)), |h| Ok(store(h))).unwrap()
        }
        let block = |branch: u8, height: u32| [branch, height.to_le_bytes()[0], 0, 0].repeat(8);
        let id = |branch: u8, height: u32| <[u8; 32]>::try_from(block(branch, height)).ok();
        // One chain up to 57; from 58 the index holds another branch (to 60) than the store (to 59),
        // as a hard end during a switch to another branch leaves them.
        let index = |h: u32| {
            (h <= 60)
                .then(|| id(if h <= 57 { 1 } else { 2 }, h))
                .flatten()
        };
        let store = |h: u32| {
            (h <= 59)
                .then(|| id(if h <= 57 { 1 } else { 3 }, h))
                .flatten()
        };
        assert_eq!(common(60, 59, index, store), 57);
        // Both at the same height on two branches.
        let index = |h: u32| {
            (h <= 59)
                .then(|| id(if h <= 57 { 1 } else { 2 }, h))
                .flatten()
        };
        assert_eq!(common(59, 59, index, store), 57);
        // The same chain: the lower tip, as before (the index behind, or ahead of, the store).
        let one = |h: u32| (h <= 59).then(|| id(1, h)).flatten();
        let shorter = |h: u32| (h <= 50).then(|| id(1, h)).flatten();
        assert_eq!(common(50, 59, shorter, one), 50);
        assert_eq!(common(59, 50, one, shorter), 50);
        // Nothing alike, not even the first block: 0.
        let other = |h: u32| (h <= 59).then(|| id(4, h)).flatten();
        assert_eq!(common(59, 59, other, one), 0);
    }

    #[test]
    fn a_read_that_fails_is_not_another_block() {
        let id = |_: u32| Ok(Some([1_u8; 32]));
        let failing = |at: u32| {
            move |height: u32| match height == at {
                true => Err("unread"),
                false => Ok(Some([1_u8; 32])),
            }
        };
        assert_eq!(last_common(59, 60, failing(59), id), Err("unread"));
        assert_eq!(last_common(60, 59, id, failing(59)), Err("unread"));
        // Below the last block both hold alike nothing is read.
        assert_eq!(last_common(59, 59, failing(58), failing(57)), Ok(59));
    }

    #[test]
    fn the_catch_up_warns_only_of_a_target_below_the_finalized_height() {
        assert_eq!(finalized_above(11, Some(12)), Some(12));
        assert_eq!(finalized_above(0, Some(1)), Some(1));
        assert_eq!(finalized_above(12, Some(12)), None);
        assert_eq!(finalized_above(13, Some(12)), None);
        // A network that does not enforce finality has no finalized height to go below.
        assert_eq!(finalized_above(11, None), None);
    }
    fn profile(name: &str) -> (Tree, RelayConfig) {
        let tree = Tree::new(name);
        let mut config = tree.load();
        let (chain, _) = fixture(&format!("{name}-chain"));
        config.crypto =
            crate::config::load_node_crypto("devnet", &chain.path().join("node1/config")).unwrap();
        (tree, config)
    }

    fn observer(config: &RelayConfig, index: &Shared, genesis: Vec<u8>) -> IndexerObserver {
        IndexerObserver::new(
            Arc::clone(index),
            Ingest::new(Arc::new(config.crypto.milestones.clone())),
            genesis,
            Health::new(),
        )
    }

    // Start both paths with the same signed chain and an index missing its last 40 blocks.
    fn lagging(config: &RelayConfig, mut store: ChainStore, mut index: Index) -> Tip {
        let (pin, genesis) = pinned_genesis(&config.crypto).unwrap();
        index.pin(&chain_pin(config, &pin)).unwrap();
        let index = Arc::new(Mutex::new(index));
        let mut follower = observer(config, &index, genesis);
        let (_, state, _) = signed_into(&config.crypto, &mut store, 160, &mut follower);
        let mut index = index.lock().unwrap();
        let tip = index.tip().unwrap().unwrap();
        assert_eq!((tip.height, tip.id), (160, *state.tip().id.as_bytes()));
        assert_eq!(index.revert_to(120).unwrap(), 40);
        tip
    }

    #[test]
    fn the_legacy_indexer_only_rolls_back_a_primary_that_passed_the_first_entry_check() {
        let (tree, config) = profile("indexer-fixed");
        heartwood_cli::node_key::generate(&tree.config(), false).unwrap();
        let stores = generation::configured(&config.paths.data).unwrap();
        assert_eq!(stores, config.paths.data);
        let settings = Settings::in_data_dir(&stores);
        let path = index_path(&stores);
        let tip = lagging(
            &config,
            ChainStore::open(&settings).unwrap(),
            Index::open(&path).unwrap(),
        );
        heartwood_indexer::reader::check_existing(&path).unwrap();
        let mut wrong = config.clone();
        wrong.crypto.milestones = tree.genesis.milestones.clone();
        assert_eq!(
            prepare(&wrong, &RelayRun::default()).err(),
            Some(RelayError::Component(
                StartError::Milestones { height: 1 }.to_string()
            ))
        );
        let mut prepared = prepare(&config, &RelayRun::default()).unwrap();
        assert_eq!(prepared.stores, stores);
        assert_eq!(prepared.restored.state.height(), tip.height);
        assert_eq!(*prepared.restored.state.tip().id.as_bytes(), tip.id);
        let pin = chain_pin(&config, &prepared.config.pinned);
        let index = heartwood_indexer::follower::open(&index_path(&prepared.stores), &pin).unwrap();
        let lag = index.lock().unwrap().tip().unwrap().unwrap();
        assert_eq!(lag.height, 120);
        let target = rollback::plan_on(
            prepared.store.database(),
            (Some(i64::from(lag.height)), None),
            tip.height,
            &config.crypto.milestones,
        )
        .unwrap()
        .target;
        assert!(target < lag.height);
        catch_up_store(&config, &index, &mut prepared).unwrap();
        assert_eq!(
            prepared.store.database().tip_height().unwrap(),
            Some(target)
        );
        assert_eq!(index.lock().unwrap().tip().unwrap(), Some(lag));
    }

    #[test]
    fn a_selected_index_replays_the_missing_suffix_without_rewinding_either_primary() {
        let (tree, config) = profile("indexer-selected");
        let data = &config.paths.data;
        let fixed = Settings::in_data_dir(data);
        drop(ChainStore::open(&fixed).unwrap());
        drop(Index::open(&index_path(data)).unwrap());
        let original = || {
            [
                fs::read(&fixed.path).unwrap(),
                fs::read(index_path(data)).unwrap(),
            ]
        };
        let before = original();

        let candidate = Candidate::new(data).unwrap();
        let settings = Settings::in_data_dir(candidate.path());
        let store = ChainStore::open_sealing(&settings, 1).unwrap();
        let index = Index::open_sealing(&index_path(candidate.path()), store.database()).unwrap();
        let tip = lagging(&config, store, index);
        candidate.select().unwrap();
        let stores = generation::selected(data).unwrap();
        assert_ne!(stores, *data);
        let mut store = ChainStore::open_sealing(&Settings::in_data_dir(&stores), 1).unwrap();
        let (pin, genesis) = pinned_genesis(&config.crypto).unwrap();
        let mut wrong = config.crypto.clone();
        wrong.milestones = tree.genesis.milestones.clone();
        let changed = NetworkRules::new(&wrong, &pin);
        assert_eq!(
            restore::restore(&mut store, &changed, &pin, &genesis).unwrap_err(),
            StartError::Milestones { height: 1 }
        );
        let rules = NetworkRules::new(&config.crypto, &pin);
        let restored = restore::restore(&mut store, &rules, &pin, &genesis).unwrap();
        let db = store.database();
        assert!(Index::open_sealing(&index_path(data), db).is_err());
        let index = Index::open_sealing(&index_path(&stores), db).unwrap();
        let index = Arc::new(Mutex::new(index));
        let follower = observer(&config, &index, genesis);
        let lag = index.lock().unwrap().tip().unwrap().unwrap();
        assert_eq!(lag.height, 120);
        // Refuse a stale primary height before discarding or appending any derived rows.
        assert!(follower.recover(db, &rules, &pin, lag.height).is_err());
        assert_eq!(index.lock().unwrap().tip().unwrap(), Some(lag));
        assert_eq!(db.tip_height().unwrap(), Some(tip.height));
        follower
            .recover(db, &rules, &pin, restored.state.height())
            .unwrap();
        assert_eq!(index.lock().unwrap().tip().unwrap(), Some(tip));
        assert_eq!(db.tip_height().unwrap(), Some(tip.height));
        assert_eq!(db.block_id_at(tip.height).unwrap(), Some(tip.id));
        // A matching id cannot authenticate a conflicting receipt. Leave
        // the caught-up index and both primaries as they were.
        let mut conflict = rules.clone();
        let mut point = heartwood_blockchain::sealing::Refresh::at(&restored.state).unwrap();
        point.context[0] ^= 1;
        conflict.refresh.push(point);
        assert!(follower.recover(db, &conflict, &pin, tip.height).is_err());
        assert_eq!(index.lock().unwrap().tip().unwrap(), Some(tip));
        assert_eq!(db.block_id_at(tip.height).unwrap(), Some(tip.id));
        assert_eq!(original(), before);
    }
}
