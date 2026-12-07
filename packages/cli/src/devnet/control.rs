//! Starting, stopping, restarting and resetting a devnet's nodes, making the chain again with a
//! new epoch, and
//! waiting for a height.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use heartwood_crypto::managers::epoch_seconds;
use heartwood_kernel::Clock;
use heartwood_kernel::config::app::{self, Role as AppRole};
use heartwood_kernel::config::env;
use serde_json::Value;

use crate::devnet::manifest::{crypto_files, hashes, io, remove, write};
use crate::devnet::release::replay;
use crate::devnet::report::node_env;
use crate::devnet::{API_PORT, epoch_after, init, test_bind};
use crate::devnet::{InitOptions, Manifest, ManifestNode, NodeSelection, Result, Tools, chain};
use crate::errors::{DevnetError, HttpError, ProcessError};
use crate::seams::{ProcessOps, Role};

/// The polls of the relays' APIs after they start, one a second: 30 s at most.
const API_POLLS: u64 = 30;
/// The pause between two polls of `wait`.
const WAIT_POLL: Duration = Duration::from_secs(2);
/// A start re-stamps the epoch when it is less than this far away, or past.
const RESTAMP_WITHIN_MS: i64 = 10_000;
/// A relay's chain store, under its data directory: a node that has one may hold blocks.
const STORE: &str = "database/blockchain.db";
/// The forger's signing record directory, under its data directory.
const RECORD_DIR: &str = "forger";
/// The statement that lets a validator with no signing record and no block forge: every validator
/// the forger holds has never signed (`docs/finality.md`, section 12). At the genesis start of a
/// devnet no validator has a block, which `first_start_flag` checks before it is given.
const FIRST_START_FLAG: &str = "--never-signed";
/// The height of the genesis block: a chain at this height holds no block of any validator.
const GENESIS_HEIGHT: u32 = 1;
/// The reads of a relay's status that the first-start decision tries, one a second.
const GENESIS_POLLS: u32 = 10;
/// Roles of nodes to act on, in order.
type Targets = Vec<(u32, Role)>;
/// The roles in the order a start acts on them, and a stop in the other.
const START: [Role; 3] = Role::SUPERVISED;
const STOP: [Role; 3] = [Role::Forger, Role::Core, Role::Relay];

/// Start the selected nodes: the relays (a core node's one process among them), then, once their
/// APIs answer (30 s at most), the forgers. Refused when a named node does not have the selected
/// role, a crypto file differs from the manifest, a node's P2P or API listener would bind outside
/// loopback, a selected role runs, or a relay's address is taken. Before any process starts, the
/// chain is made again with its epoch `epoch_delay` seconds after the clock's time when the epoch
/// is less than 10 s away or past, no process of the devnet runs and no node has a chain store;
/// the epoch is part of the genesis, so the genesis hash changes with it, and every forger's
/// signing record is removed.
pub fn start(root: &Path, selection: &NodeSelection, tools: &Tools<'_>) -> Result<()> {
    start_with(root, selection, &StartOptions::default(), tools)
}

/// The flags of `start` beside the node selection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StartOptions {
    /// Keep the manifest's chain: never make it again with a new epoch (`--keep-epoch`).
    pub keep_epoch: bool,
    /// Return once every process is started, without waiting for the relays' APIs (`--no-wait`).
    pub no_wait: bool,
}

/// [`start`] with `options`: with `keep_epoch` the chain is never made again; with `no_wait` the
/// forgers start as soon as the relays do, not once the relays' APIs answer.
pub fn start_with(
    root: &Path,
    selection: &NodeSelection,
    options: &StartOptions,
    tools: &Tools<'_>,
) -> Result<()> {
    let (root, mut manifest) = open(root)?;
    let (picked, role) = (manifest.select(selection)?, selection.role);
    refuse_missing_role(&manifest, &selection.nodes, role)?;
    preflight(&root, &manifest, &picked, tools)?;
    for (k, role) in targets(&manifest, &picked, role, START)? {
        let instance = manifest.node(k)?.instance(role);
        if tools.ops.status(&instance)?.status.is_running() {
            let name = instance.name();
            return Err(ProcessError::AlreadyRunning { name }.into());
        }
    }
    if !options.keep_epoch && restamp_due(&root, &manifest, tools.ops, tools.clock)? {
        restamp(&root, &mut manifest, tools)?;
    }
    launch(&manifest, &picked, role, !options.no_wait, tools)
}

/// Start node `node` (`start-node`): [`start`] of that node alone.
pub fn start_node(root: &Path, node: u32, role: Option<Role>, tools: &Tools<'_>) -> Result<()> {
    let nodes = vec![node];
    start(root, &NodeSelection { nodes, role }, tools)
}

/// Stop the selected nodes, forgers before relays; with `kill`, by SIGKILL, waiting for the exit,
/// then recording the stop. A role that does not run is skipped; a named node that does not have
/// the selected role is refused. Every targeted role is tried; the first failure is the error.
pub fn stop(root: &Path, selection: &NodeSelection, kill: bool, tools: &Tools<'_>) -> Result<()> {
    let (_, manifest) = open(root)?;
    let picked = manifest.select(selection)?;
    refuse_missing_role(&manifest, &selection.nodes, selection.role)?;
    stop_nodes(&manifest, &picked, selection.role, kill, tools.ops)
}

/// Stop node `node` (`stop-node`): [`stop`] of that node alone.
pub fn stop_node(root: &Path, k: u32, role: Option<Role>, kill: bool, tools: &Tools) -> Result<()> {
    let nodes = vec![k];
    stop(root, &NodeSelection { nodes, role }, kill, tools)
}

/// Restart node `node` gracefully (`restart-node`): the forger stops before the relay, the relay
/// starts before the forger, each with its environment read again. Refused, before anything
/// stops, when the node does not have the selected role, a selected role does not run or
/// [`start`]'s checks fail. The chain never changes.
pub fn restart_node(root: &Path, node: u32, role: Option<Role>, tools: &Tools<'_>) -> Result<()> {
    let (root, manifest) = open(root)?;
    let picked = [manifest.node(node)?.index];
    refuse_missing_role(&manifest, &picked, role)?;
    preflight(&root, &manifest, &picked, tools)?;
    for (k, role) in targets(&manifest, &picked, role, START)? {
        let instance = manifest.node(k)?.instance(role);
        if !tools.ops.status(&instance)?.status.is_running() {
            let name = instance.name();
            return Err(ProcessError::NotRunning { name }.into());
        }
    }
    stop_nodes(&manifest, &picked, role, false, tools.ops)?;
    launch(&manifest, &picked, role, true, tools)
}

/// Stop node `node`, then delete its data, logs, temp and cache. The forger's signing record
/// stays, since the node's chain does not change: only a new chain removes it.
pub fn reset(root: &Path, node: u32, tools: &Tools<'_>) -> Result<()> {
    let (_, manifest) = open(root)?;
    let paths = manifest.node(node)?.paths();
    stop_nodes(&manifest, &[node], None, false, tools.ops)?;
    for dir in [&paths.data, &paths.log, &paths.temp, &paths.cache] {
        // A directory that is a link would have its target emptied: refuse it.
        if fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_symlink()) {
            let message = "is a symbolic link, not a directory";
            return Err(io(dir)(std::io::Error::other(message)));
        }
        let entries = match fs::read_dir(dir) {
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            entries => entries.map_err(io(dir))?,
        };
        for entry in entries {
            let entry = entry.map_err(io(dir))?;
            if dir != &paths.data || entry.file_name() != RECORD_DIR {
                remove(&entry.path())?;
            }
        }
    }
    Ok(())
}

/// `reset --regenerate`: stop every process of the devnet, delete its files and make it again
/// with the layout its manifest records: the same counts, addresses, failover forgers and
/// settings, a new chain with its epoch `epoch_delay` seconds after the clock's time, and, with
/// `seed`, another seed for the ceremony. Every node starts from nothing, so no chain store and
/// no signing record survives.
pub fn regenerate(root: &Path, seed: Option<&str>, tools: &Tools<'_>) -> Result<Manifest> {
    let (root, old) = open(root)?;
    let releases = old.releases.clone();
    let options = InitOptions {
        validators: old.validators,
        relays: old.relays,
        seed: seed.map_or(old.seed, str::to_owned),
        address_prefix: old.address_prefix,
        failover: old.failover,
        epoch_delay: old.epoch_delay,
        min_network_reach: old.min_network_reach,
        log_level: old.log_level,
        force: true,
        core: old.core,
        epoch: None,
        donation_validators: old.donation_validators,
        rounds_by_slot: old.rounds_by_slot,
        fields_from: old.fields_from,
        seat_split: old.seat_split,
        milestone_entries: old.milestone_entries,
        node_options: old.node_options,
    };
    let made = init(&root, &options, tools.generator, tools)?;
    match releases.is_empty() {
        true => Ok(made),
        false => replay(&root, &releases),
    }
}

/// Wait until node `node`'s relay, or with `None` every relay whose API answers (one at least),
/// reports a height of `height` or more, polling every 2 s for at most `timeout`. Gives the
/// lowest height reported.
pub fn wait(
    root: &Path,
    height: u32,
    node: Option<u32>,
    timeout: Duration,
    tools: &Tools,
) -> Result<u32> {
    let (_, manifest) = open(root)?;
    let relays = match node {
        Some(k) => vec![manifest.node(k)?],
        None => manifest.nodes.iter().collect(),
    };
    let polls = timeout.as_secs().div_ceil(WAIT_POLL.as_secs());
    for poll in 0..=polls {
        let answers = relays
            .iter()
            .filter_map(|n| tools.api.node_status(n.api()).ok());
        let low = answers.map(|status| status.now).min();
        if let Some(low) = low.filter(|low| *low >= height) {
            return Ok(low);
        }
        if poll < polls {
            (tools.pause)(WAIT_POLL);
        }
    }
    let (what, seconds) = (format!("height {height}"), timeout.as_secs());
    Err(DevnetError::Timeout { what, seconds })
}

/// The devnet's absolute directory and its manifest.
fn open(root: &Path) -> Result<(PathBuf, Manifest)> {
    let root = std::path::absolute(root).map_err(io(root))?;
    let manifest = Manifest::read(&root)?;
    Ok((root, manifest))
}

/// Refuse a `role` that a node the command names does not have, naming the node's roles. With no
/// node named, a role selects itself on the nodes that have it.
fn refuse_missing_role(m: &Manifest, named: &[u32], role: Option<Role>) -> Result<()> {
    let Some(role) = role else {
        return Ok(());
    };
    for &node in named {
        let roles = m.node(node)?.roles(None);
        if !roles.contains(&role) {
            let names: Vec<&str> = roles.iter().map(|role| role.name()).collect();
            let roles = names.join(" and ");
            return Err(DevnetError::MissingRole { node, role, roles });
        }
    }
    Ok(())
}

/// The roles to act on, role by role in `order`, node by node within a role.
fn targets(m: &Manifest, picked: &[u32], role: Option<Role>, order: [Role; 3]) -> Result<Targets> {
    let mut targets = Vec::new();
    for r in order {
        for k in picked {
            if m.node(*k)?.roles(role).contains(&r) {
                targets.push((*k, r));
            }
        }
    }
    Ok(targets)
}

/// The checks before a start: the chain's and every node's crypto files have the manifest's
/// hashes, and each picked node's P2P and API listeners bind to loopback addresses, where the node
/// would take those from (`app.json`, the environment, `.env` files).
fn preflight(root: &Path, manifest: &Manifest, picked: &[u32], tools: &Tools<'_>) -> Result<()> {
    // A node that had a release runs the milestones file the release made.
    let released = |k: u32| manifest.releases.iter().find(|release| release.node == k);
    let nodes = manifest.nodes.iter().map(|n| {
        let held = (format!("node {}", n.index), n.paths().config);
        (held.0, held.1, released(n.index))
    });
    let chain = [("the chain".to_owned(), root.join("genesis"), None)];
    for (holder, dir, release) in chain.into_iter().chain(nodes) {
        let found = hashes(&crypto_files(&dir.join("crypto"))?);
        let mut wanted = manifest.crypto_hashes.clone();
        for (name, hash) in &mut wanted {
            if let (Some(release), "milestones.json") = (release, name.as_str()) {
                hash.clone_from(&release.milestones);
            }
        }
        let pairs = found.iter().zip(&wanted);
        if let Some(((name, _), _)) = pairs.clone().find(|(a, b)| a != b) {
            let reason = format!("{holder}'s crypto/{name} differs from the manifest's");
            let root = root.to_path_buf();
            return Err(DevnetError::Manifest { root, reason });
        }
    }
    for k in picked {
        let node = manifest.node(*k)?;
        for (source, value) in listener_hosts(node, tools)? {
            let ip = value.parse::<IpAddr>().ok();
            if !ip.is_some_and(|ip| ip.is_loopback()) {
                let text = format!("node {k}'s {source} is {value:?}: not loopback");
                return Err(DevnetError::Guard(text));
            }
        }
    }
    Ok(())
}

/// The hosts a node's listeners would take, each with where it comes from: the P2P server's and
/// the API's, as the relay (a core node's `core` process) reads them. The P2P server's is the
/// `server.hostname` option of its entry in `app.json` when that gives one, else
/// `HEARTWOOD_P2P_HOST`; the environment is the process's and the node's own `.env`, as the node
/// loads it. The API reads no variable: its host is the `server.http.host` option of its entry, or
/// loopback without it. A host that is missing reads as the empty text, which is not loopback.
fn listener_hosts(node: &ManifestNode, tools: &Tools<'_>) -> Result<Vec<(String, String)>> {
    let mut vars: BTreeMap<String, String> = tools.process.iter().cloned().collect();
    for (key, value) in node_env(node)? {
        vars.insert(
            key.to_string_lossy().into_owned(),
            value.to_string_lossy().into_owned(),
        );
    }
    let config = node.paths().config;
    let token = format!("node{}", node.index);
    let env = env::load(&config, Path::new(""), &token, vars);
    let env = env.map_err(|error| DevnetError::Guard(format!("node {}: {error}", node.index)))?;
    let profile = if node.core {
        AppRole::Core
    } else {
        AppRole::Relay
    };
    let app = app::load(&config, profile);
    let app = app.map_err(|error| DevnetError::Guard(format!("node {}: {error}", node.index)))?;
    let option = |package: &str, pointer: &str| {
        let entry = app.plugins.iter().find(|entry| entry.package == package);
        let value = entry.and_then(|entry| entry.options.pointer(pointer));
        value.and_then(Value::as_str).map(str::to_owned)
    };
    let p2p = match option("heartwood-p2p", "/server/hostname") {
        Some(host) => ("app.json server.hostname".to_owned(), host),
        None => (
            "HEARTWOOD_P2P_HOST".to_owned(),
            env.get("HEARTWOOD_P2P_HOST").unwrap_or_default().to_owned(),
        ),
    };
    let api = match option("heartwood-api", "/server/http/host") {
        Some(host) => ("app.json server.http.host".to_owned(), host),
        None => ("the API's default host".to_owned(), "127.0.0.1".to_owned()),
    };
    Ok(vec![p2p, api])
}

/// Start the picked roles: the relays and core processes (their listeners test-bound first),
/// then, once their APIs answer when `wait` is set, the forgers.
fn launch(
    manifest: &Manifest,
    picked: &[u32],
    role: Option<Role>,
    wait: bool,
    tools: &Tools,
) -> Result<()> {
    let all = targets(manifest, picked, role, START)?;
    let nodes = |split: bool| -> Result<Vec<(&ManifestNode, Role)>> {
        let of = all
            .iter()
            .filter(|(_, role)| (*role == Role::Forger) != split);
        of.map(|(k, role)| Ok((manifest.node(*k)?, *role)))
            .collect()
    };
    let relays = nodes(true)?;
    test_bind(relays.iter().flat_map(|(node, _)| [node.p2p(), node.api()]))?;
    for (node, role) in &relays {
        begin(tools, node, *role, false)?;
    }
    // Any answer shows that an API listens, a refusal or an unready node's included.
    let answers = |node: &ManifestNode| match tools.api.node_status(node.api()) {
        Ok(_) => true,
        Err(error) => matches!(error, HttpError::Status { .. } | HttpError::Body { .. }),
    };
    let mut waiting: Vec<&ManifestNode> = relays.iter().map(|(node, _)| *node).collect();
    for poll in 0..=API_POLLS {
        waiting.retain(|node| wait && !answers(node));
        if waiting.is_empty() {
            break;
        }
        if poll == API_POLLS {
            let name = |n: &&ManifestNode| format!("node {}", n.index);
            let names: Vec<String> = waiting.iter().map(name).collect();
            let what = format!("the API of {}", names.join(", "));
            let seconds = API_POLLS;
            return Err(DevnetError::Timeout { what, seconds });
        }
        (tools.pause)(Duration::from_secs(1));
    }
    let forgers = nodes(false)?;
    // Decided once, before the first forger starts: a forger that starts a moment after another
    // must not find the chain moved by the first one's block.
    let fresh = match wait {
        true => fresh_forgers(manifest, forgers.iter().map(|(node, _)| *node), tools),
        false => BTreeSet::new(),
    };
    for (node, role) in forgers {
        begin(tools, node, role, fresh.contains(&node.index))?;
    }
    Ok(())
}

/// Start `role` on `node`, with the node's environment, and with the first-start flag when
/// `first_start` is set.
fn begin(tools: &Tools, node: &ManifestNode, role: Role, first_start: bool) -> Result<()> {
    let flag = [OsString::from(FIRST_START_FLAG)];
    let args: &[OsString] = if first_start { &flag } else { &[] };
    Ok(tools
        .ops
        .start(&node.instance(role), &node_env(node)?, args)?)
}

/// The forgers among `nodes` that start with the first-start flag: those of a development devnet
/// by slot, started as a `forger` (a `core` process has no such flag and is never one of `nodes`), that hold no signing
/// record file of any layout and whose relays all stand at the genesis block. That is a validator
/// that has never signed (`docs/finality.md` section 12: no block on the chain and no record
/// file); the forger itself refuses the flag otherwise. A relay that does not answer counts as
/// not at the genesis block, so a start that does not wait for the relays' APIs passes no flag.
/// The network is the one the forger is started with (`--network`): the flag goes to a node of a
/// development network only.
fn fresh_forgers<'a>(
    manifest: &Manifest,
    nodes: impl Iterator<Item = &'a ManifestNode>,
    tools: &Tools,
) -> BTreeSet<u32> {
    let fresh = |node: &&ManifestNode| {
        let network = node.instance(Role::Forger).network;
        let record = has_record_files(node);
        // The relays are asked last, only when the rest holds.
        first_start_flag(&network, manifest.rounds_by_slot, record, || {
            let hosts = &node.forger_hosts;
            !hosts.is_empty() && hosts.iter().all(|host| at_genesis(host, tools))
        })
    };
    nodes.filter(fresh).map(|node| node.index).collect()
}

/// Whether the relay at `host` stands at the genesis block and is behind nobody. A relay whose API
/// listens but does not give its status yet (it is starting, or the rate limit refused the read)
/// is asked again, a second apart, [`GENESIS_POLLS`] times in all; one that never answers is not
/// at the genesis block, as far as this knows.
fn at_genesis(host: &SocketAddr, tools: &Tools) -> bool {
    let api = SocketAddr::new(host.ip(), API_PORT);
    for poll in 1..=GENESIS_POLLS {
        if let Ok(status) = tools.api.node_status(api) {
            return status.now == GENESIS_HEIGHT && status.blocks_count == 0;
        }
        if poll < GENESIS_POLLS {
            (tools.pause)(Duration::from_secs(1));
        }
    }
    false
}

/// Whether a forger starts with the first-start flag: the network is a development network, the
/// chain counts its rounds by slot (the flag does nothing on a chain by height), the validators
/// hold no record file of any layout, and, last, the chain stands at the genesis block.
fn first_start_flag(
    network: &str,
    by_slot: bool,
    record_files: bool,
    at_genesis: impl FnOnce() -> bool,
) -> bool {
    heartwood_kernel::is_devnet_network(network) && by_slot && !record_files && at_genesis()
}

/// Whether the forger's record directory of `node` holds anything: a record of any layout, or a
/// directory or a file that is none (which a start does not guess about). A directory that cannot
/// be read counts as holding something.
fn has_record_files(node: &ManifestNode) -> bool {
    let dir = node.paths().data.join(RECORD_DIR);
    match fs::read_dir(&dir) {
        Ok(mut entries) => entries.next().is_some(),
        Err(error) => error.kind() != ErrorKind::NotFound,
    }
}

/// Stop the picked roles, forgers first, skipping those that do not run.
pub(crate) fn stop_nodes(
    manifest: &Manifest,
    picked: &[u32],
    role: Option<Role>,
    kill: bool,
    ops: &dyn ProcessOps,
) -> Result<()> {
    let mut first = None;
    for (k, r) in targets(manifest, picked, role, STOP)? {
        let instance = manifest.node(k)?.instance(r);
        let running = ops.status(&instance).map(|row| row.status.is_running());
        let stopped = running.and_then(|running| match (running, kill) {
            (false, _) => Ok(()),
            (true, true) => ops.kill(&instance),
            (true, false) => ops.stop(&instance),
        });
        if let Err(error) = stopped {
            first.get_or_insert(error);
        }
    }
    first.map_or(Ok(()), |error| Err(error.into()))
}

/// Whether a start makes the chain again with a new epoch: the epoch is less than 10 s away or
/// past, no process of the devnet runs, and no node has a chain store (a node that had one may
/// hold blocks above height 1, whose slots a new epoch would move).
fn restamp_due(root: &Path, m: &Manifest, ops: &dyn ProcessOps, clock: &dyn Clock) -> Result<bool> {
    let Some(epoch) = epoch_seconds(&m.epoch) else {
        let (root, reason) = (
            root.to_path_buf(),
            format!("its epoch {:?} is not valid", m.epoch),
        );
        return Err(DevnetError::Manifest { root, reason });
    };
    let epoch_ms = i64::from(epoch).saturating_mul(1_000);
    if epoch_ms.saturating_sub(clock.now_ms()) >= RESTAMP_WITHIN_MS {
        return Ok(false);
    }
    for node in &m.nodes {
        if fs::symlink_metadata(node.paths().data.join(STORE)).is_ok() {
            return Ok(false);
        }
        for role in node.roles(None) {
            if ops.status(&node.instance(role))?.status.is_running() {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Make the chain again with its epoch `epoch_delay` seconds after the clock's time: the
/// generator writes `genesis/` over the old chain (the keys are the fixture's and stay), the new
/// crypto files go to every node, every forger's signing record is removed (it is bound to the
/// old genesis hash), and the manifest records the new epoch, genesis hash and file hashes. A
/// crash in the middle leaves files that differ from the manifest, which `start` refuses.
fn restamp(root: &Path, manifest: &mut Manifest, tools: &Tools<'_>) -> Result<()> {
    let epoch = epoch_after(tools.clock.now_ms(), manifest.epoch_delay)?;
    let genesis = root.join("genesis");
    let seed = manifest.seed.clone();
    let shape = manifest.shape();
    let made = chain::generate(
        &genesis,
        &seed,
        &epoch,
        true,
        shape,
        tools.generator,
        tools.clock,
    )?;
    for node in &manifest.nodes {
        let paths = node.paths();
        for (name, bytes) in &made.files {
            write(&paths.config.join("crypto").join(name), bytes)?;
        }
        write(&paths.config.join(chain::MANIFEST), &made.manifest)?;
        remove(&paths.data.join(RECORD_DIR))?;
    }
    manifest.crypto_hashes = hashes(&crypto_files(&genesis.join("crypto"))?);
    manifest.genesis_hash = made.genesis_hash;
    manifest.epoch = made.epoch;
    manifest.write(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_start_flag_needs_every_condition_and_a_development_network() {
        let flag = |network, by_slot, record, genesis| {
            first_start_flag(network, by_slot, record, || genesis)
        };
        assert!(flag("devnet", true, false, true));
        assert!(flag("devnet-lab", true, false, true));
        for network in [
            "mainnet",
            "testnet",
            "iceroot-mainnet",
            "iceroot-testnet",
            "devnetx",
        ] {
            assert!(!flag(network, true, false, true), "{network}");
        }
        assert!(!flag("devnet", false, false, true));
        assert!(!flag("devnet", true, true, true));
        assert!(!flag("devnet", true, false, false));
    }

    #[test]
    fn the_chain_is_not_asked_when_another_condition_already_fails() {
        let asked = std::cell::Cell::new(false);
        let ask = || {
            asked.set(true);
            true
        };
        assert!(!first_start_flag("mainnet", true, false, ask));
        assert!(!asked.get());
    }
}
