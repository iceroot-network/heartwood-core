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

use heartwood_blockchain::rollback;
use heartwood_cli::Role;
use heartwood_indexer::reader::Reader;
use heartwood_indexer::routes::Context;
use heartwood_indexer::server::ServerHandle;
use heartwood_indexer::{
    ChainPin, FromRelay, Health, IndexError, IndexerObserver, IndexerSink, Ingest, Shared,
};
use heartwood_state::tally_glue::Tally;
use thiserror::Error;
use tokio::runtime::Builder;
use tokio::sync::watch;

use super::hardening::seed_holder;
use super::relay::{
    Extras, RelayError, Serving, log_error, log_warnings, prepare, process_context,
};
use super::services::copy_of;
use crate::commands::indexer::IndexerRun;
use crate::config::{Package, RelayConfig};
use crate::lock::{self, ProcessLock};
use crate::signals::Signals;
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
        [only] if only.node_id.is_some() && peers.sources.is_empty() => Ok(()),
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
    config.peers.list.first()?.ip.parse().ok()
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
    if !precautions.process {
        heartwood_kernel::warning!(
            "Could not turn off core files and attaches for this process (RLIMIT_CORE and PR_SET_DUMPABLE)"
        );
    }
    crate::selftest::at_start(role.name())
        .map_err(|error| IndexerError::Relay(RelayError::SelfTest(error.to_string())))?;
    let result = (|| {
        let prepared = prepare(&config, &run.relay())?;
        heartwood_kernel::info!(
            "The indexer's files, options, node key (node id {}) and stored chain (height {}) are in order",
            prepared.identity.node_id(),
            prepared.restored.state.height()
        );
        runtime.block_on(async {
            let started = Indexing::start(&config, prepared).await?;
            let mut halted = started.health.subscribe();
            let ended = started
                .serving
                .wait(async {
                    tokio::select! {
                        () = signals.requested() => {}
                        _ = halted.wait_for(Option::is_some) => {
                            // The indexer stops following and keeps its history: the state is
                            // reported, and a signal ends the process.
                            started.serving.follower.stop();
                            std::future::pending::<()>().await;
                        }
                    }
                })
                .await;
            started.stop(ended).await.map_err(IndexerError::from)
        })
    })();
    if let Err(error) = &result {
        log_error(error);
    }
    runtime.shutdown_timeout(Duration::from_secs(5));
    result
}

/// Take the node's store back to the index's tip when the index is behind it.
fn catch_up_store(config: &RelayConfig, index: &Shared, prepared: &mut super::relay::Prepared) {
    let node = prepared.restored.state.height();
    let tip = index
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .tip();
    let Ok(Some(tip)) = tip else { return };
    if tip.height >= node {
        return;
    }
    let milestones = &config.crypto.milestones;
    let request = (Some(i64::from(tip.height)), None);
    let plan = rollback::plan_on(prepared.store.database(), request, node, milestones);
    // The finalized height of the tally at the stored tip: the indexer forges nothing and reads no
    // finality anchor file, so a store taken below it is synced again from its relay.
    let finalized = (milestones.enforces_finality_rules_at(2))
        .then(|| prepared.restored.state.tally().map(Tally::finalized_height))
        .flatten();
    match plan.map(|plan| rollback::roll_back(&mut prepared.store, &plan)) {
        Ok(Ok(rolled)) => {
            heartwood_kernel::info!(
                "The index holds {} blocks and the node's store {node}: the store goes back to block {}",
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
        _ => heartwood_kernel::warning!(
            "The index holds {} blocks and the node's store {node}, and the store cannot go back to the index's tip",
            tip.height
        ),
    }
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
    /// [`prepare`] made; its pool and API are not used.
    pub async fn start(
        config: &RelayConfig,
        mut prepared: super::relay::Prepared,
    ) -> Result<Indexing, IndexerError> {
        prepared.api = None;
        let ports = config.crypto.network.ports.as_ref();
        let server_config = options::indexer(
            &config.entry(Package::Indexer),
            ports.map(|ports| ports.indexer),
        )
        .map_err(|error| IndexerError::Config(error.to_string()))?;
        let pin = chain_pin(config, &prepared.genesis.0);
        let index = heartwood_indexer::follower::open(&index_path(&config.paths.data), &pin)?;
        // A start is the operator's retry: a halt of an earlier run is forgotten and found again
        // if the same block comes.
        index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_halt()?;
        // An index that is behind the node's store (a halt left blocks the index never saved, or
        // the file is an older copy) cannot be filled in from the store: the store goes back to
        // the index's tip, on a round's end as `snapshot rollback` does, and the blocks come again
        // from the relay.
        catch_up_store(config, &index, &mut prepared);
        let health = Health::new();
        let milestones = Arc::new(config.crypto.milestones.clone());
        let for_context = Arc::clone(&milestones);
        let observer = IndexerObserver::new(
            Arc::clone(&index),
            Ingest::new(Arc::clone(&milestones)),
            prepared.genesis.1.clone(),
            health.clone(),
        );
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
        let (sources, relay) = (
            Arc::clone(&serving.relay.services.sources),
            relay_ip(config),
        );
        let served: FromRelay = Arc::new(move |bytes: &[u8]| {
            relay.is_some() && sources.peek_copy(&copy_of(bytes)) == relay
        });
        let _ = from_relay.set(served);
        // The routes and the event stream read the index on connections of their own.
        let server = match server_config {
            None => None,
            Some(settings) => {
                let address = settings.address;
                let started = Reader::open(&index_path(&config.paths.data), SERVER_READERS)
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
            Arc::clone(&serving.relay.monitor),
            serving.follower.clone(),
            relay_ip(config),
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

/// Note the relay's tip and whether the indexer's node is synced, once a second, while the
/// indexer runs: `/indexer/status` reads it.
async fn note_relay(
    index: Shared,
    monitor: Arc<super::relay::Monitor>,
    follower: heartwood_blockchain::follower::FollowerHandle,
    relay: Option<std::net::IpAddr>,
    mut stopped: watch::Receiver<bool>,
) {
    let mut last: Option<(u32, bool)> = None;
    loop {
        // The relay's own tip, as its last status says; the median of all peers only before the
        // relay has been heard.
        let relay_tip = (monitor.peers().into_iter())
            .find(|peer| Some(peer.ip) == relay)
            .and_then(|peer| peer.height);
        let seen = (
            relay_tip.unwrap_or_else(|| monitor.network_height()),
            follower.status().synced,
        );
        if last != Some(seen) && seen.0 > 0 {
            let saved = match index.lock() {
                Ok(index) => index.set_relay(seen.0, seen.1),
                Err(poisoned) => poisoned.into_inner().set_relay(seen.0, seen.1),
            };
            if saved.is_ok() {
                last = Some(seen);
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

    #[test]
    fn the_catch_up_warns_only_of_a_target_below_the_finalized_height() {
        assert_eq!(finalized_above(11, Some(12)), Some(12));
        assert_eq!(finalized_above(0, Some(1)), Some(1));
        assert_eq!(finalized_above(12, Some(12)), None);
        assert_eq!(finalized_above(13, Some(12)), None);
        // A network that does not enforce finality has no finalized height to go below.
        assert_eq!(finalized_above(11, None), None);
    }
}
