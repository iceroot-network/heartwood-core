//! The local devnet library, mode B: every node of a devnet on one host, each at its own loopback
//! address, as separate relay and forger processes under their supervisors.
//!
//! - **Addresses.** Node k's relay listens at `127.P.(10+k)`, P2P on 27668 and the API on 27669,
//!   where `P` is the address prefix (default `127.0.0`); port 27670 is the indexer's and nothing
//!   listens on it yet. A node's forger connects from the same address, or in a failover layout
//!   ([`Failover`]) from `127.P.(110+k)`, which each relay it may use lists in its `remoteAccess`.
//! - **[`init`]** checks the counts, test-binds every listener, has the chain generated into
//!   `genesis/`, writes each `node<k>/` (token `node<k>`, network `devnet`, its `.env`, `app.json`
//!   with the relay's `remoteAccess` and `devnet` block and the forger's `relays` (address, port
//!   and the node id each relay must prove) and `localAddress`, its share of the chain's
//!   validators split 11/11/11/10/10 over five validators in `validators.json`, `peers.json` of
//!   the other nodes with their node ids, `node-key.json` and the crypto files) and the manifest
//!   `devnet.json` last. Every key comes from the public seed fixture, so the seed names the
//!   ceremony only: the same seed and epoch give the same chain.
//! - **[`start`]** checks the crypto files' hashes and the listeners, rebuilds the chain with a
//!   new epoch when no node has a chain store, nothing of the devnet runs and the epoch is less
//!   than 10 s away or past (the epoch is part of the genesis, so the genesis hash changes with
//!   it), starts every relay, waits for their APIs (30 s at most), then starts the forgers (on a
//!   devnet by slot, they and its core processes with `--never-signed`, see `start`).
//!   **[`stop`]** stops the forgers before the relays; `kill` sends SIGKILL, waits for the exit,
//!   then records the stop.
//! - **[`status`]** reads the supervisors and each relay's node status, last block and peers,
//!   compares the block ids at the lowest common height (`consistent` or `DIVERGED at h`, with the
//!   number of relays compared out of the devnet's), and counts the validators whose forger is
//!   online against the quorum's 27.
//! - **[`reset`]** deletes a node's data, logs, temp and cache (the forger's signing record
//!   stays); **[`regenerate`]** (`reset --regenerate`) replaces the whole devnet with a new chain
//!   of the same layout; **[`wait`]** polls the relays' heights every 2 s; **[`logs`]** merges the
//!   nodes' logs in time order with prefixes; **[`env()`]** gives a node's environment.
//! - **The flags.** [`InitOptions::core`] makes each validator one `core` process (its relay
//!   and forger together, one `core start` under one supervisor) instead of a relay and a forger;
//!   [`start_with`] takes [`StartOptions`] (`--keep-epoch` never rebuilds the chain, `--no-wait`
//!   does not wait for the relays' APIs); [`status_json`] and [`resources`] are `status --json`
//!   and `status --resources`; [`follow`] is `logs --follow`; [`run()`] (`devnet run`) execs the
//!   scenario runner.
//! - **Guards.** A prefix outside 127.0.0.0/8, a listener address another process holds, a
//!   network whose name is not `devnet` (or `devnet-...`) and a node `.env` that binds a
//!   listener to an address that is not loopback are refused.

use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use heartwood_crypto::genesis::devnet::check_donation_validators;
use heartwood_crypto::genesis::devnet::{
    EntrySetting, MAX_FIXTURE_VALIDATORS, NodeOption, check_entry_scope, check_entry_settings,
    check_node_options,
};
use heartwood_kernel::Clock;
use heartwood_kernel::log::Level;
use heartwood_kernel::paths::Paths;
use heartwood_kernel::timestamp::UtcDateTime;

use crate::devnet::chain::{Chain, NodeKey, Shape};
use crate::devnet::files::{Settings, write_node};
use crate::devnet::manifest::{hashes, io};
use crate::devnet::release::replay;
use crate::errors::DevnetError;
use crate::seams::{ApiBlock, ApiNodeStatus, ChainGenerator};
use crate::seams::{Instance, NodeApi, ProcessOps, Role, StatusRow};

mod chain;
mod control;
mod files;
mod manifest;
mod procfs;
mod release;
mod report;
pub mod run;

pub use crate::devnet::control::{
    StartOptions, regenerate, reset, restart_node, start, start_node, start_with, stop, stop_node,
    wait,
};
pub use crate::devnet::procfs::tree_resources;
pub use crate::devnet::release::{check_development, milestone_append};
pub use crate::devnet::report::{
    LogStream, Resources, env, follow, logs, resources, resources_in, status, status_json,
};
pub use crate::devnet::run::run;

type Result<T, E = DevnetError> = std::result::Result<T, E>;

/// Every node's peer-to-peer port.
pub const P2P_PORT: u16 = 27668;
/// Every node's API port.
pub const API_PORT: u16 = 27669;
/// Every node's indexer port, reserved: the indexer role is not built yet, so nothing listens.
pub const INDEXER_PORT: u16 = 27670;
/// The manifest's file name in the devnet's directory.
pub const MANIFEST: &str = "devnet.json";
/// The default address prefix.
pub const DEFAULT_PREFIX: [u8; 3] = [127, 0, 0];
/// The default key-derivation seed, public, so that every machine builds the same chain.
pub const DEFAULT_SEED: &str = "heartwood-devnet";
/// Every devnet node's network name.
pub const NETWORK: &str = "devnet";
/// The quorum a forging devnet needs: at least 27 of the 53 validators.
pub const QUORUM: u32 = 27;
/// The most nodes of one devnet, so that node addresses end at `127.P.110`.
pub const MAX_NODES: u32 = 100;
/// The crypto files of a network, in the `crypto/` directory of the chain and of every node.
pub const CRYPTO_FILES: [&str; 4] = [
    "network.json",
    "milestones.json",
    "genesisBlock.json",
    "exceptions.json",
];
/// Node `k`'s address (1-based): `127.P.(10+k)`.
pub fn node_address(prefix: [u8; 3], k: u32) -> Option<IpAddr> {
    loopback(prefix, k, 10)
}

/// The address of node `k`'s forger in a failover layout: `127.P.(110+k)`.
pub fn forger_address(prefix: [u8; 3], k: u32) -> Option<IpAddr> {
    loopback(prefix, k, 110)
}

fn loopback([a, b, c]: [u8; 3], k: u32, offset: u8) -> Option<IpAddr> {
    let last = u8::try_from(k).ok()?.checked_add(offset)?;
    Some(IpAddr::V4(Ipv4Addr::new(a, b, c, last)))
}

/// What the devnet's commands act through: the process operations, the relays' APIs, the
/// clock, the chain generator (for the commands that make the chain again), and the wait between
/// two polls (`std::thread::sleep` in a command).
#[derive(Clone, Copy)]
pub struct Tools<'a> {
    /// The process operations on one role of one node.
    pub ops: &'a dyn ProcessOps,
    /// The reads of a relay's API.
    pub api: &'a dyn NodeApi,
    /// The time.
    pub clock: &'a dyn Clock,
    /// Waits for the given time.
    pub pause: &'a dyn Fn(Duration),
    /// The generator `start` and `regenerate` make a new chain with.
    pub generator: &'a dyn ChainGenerator,
    /// The process's environment variables, which the nodes inherit.
    pub process: &'a [(String, String)],
}

/// A forger that can fail over: node `node`'s forger uses the relays of the nodes `hosts`, in
/// that order, from its own address `127.P.(110+node)`, which each of those relays admits in its
/// `remoteAccess`. Written `node:host,host,...`, such as `1:1,6,7`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failover {
    /// The validator node whose forger fails over.
    pub node: u32,
    /// The nodes whose relays it uses, in order.
    pub hosts: Vec<u32>,
}

impl FromStr for Failover {
    type Err = String;

    fn from_str(text: &str) -> Result<Failover, String> {
        let invalid = || format!("{text:?} is not a failover such as 1:1,6,7");
        let (node, hosts) = text.split_once(':').ok_or_else(invalid)?;
        let number = |part: &str| part.trim().parse().map_err(|_| invalid());
        let hosts = hosts.split(',').map(number).collect::<Result<_, _>>()?;
        let node = number(node)?;
        Ok(Failover { node, hosts })
    }
}

impl fmt::Display for Failover {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hosts: Vec<String> = self.hosts.iter().map(u32::to_string).collect();
        write!(f, "{}:{}", self.node, hosts.join(","))
    }
}

/// What `init` builds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitOptions {
    /// The nodes with a relay and a forger (1 to 53).
    pub validators: u32,
    /// The nodes with a relay only, after the validators.
    pub relays: u32,
    /// The chain's seed. Every key comes from the public seed fixture, so the seed names the
    /// ceremony only: the same seed and epoch give the same chain.
    pub seed: String,
    /// The first three bytes of every node address, in 127.0.0.0/8.
    pub address_prefix: [u8; 3],
    /// The forgers that fail over to other nodes' relays.
    pub failover: Vec<Failover>,
    /// The seconds from `init` (or from a re-stamping `start`) to the epoch.
    pub epoch_delay: u32,
    /// Every relay's `HEARTWOOD_P2P_MIN_NETWORK_REACH`.
    pub min_network_reach: u32,
    /// Every node's log level, on the console and in its log file.
    pub log_level: String,
    /// Replace a devnet the directory already holds, stopping its processes first.
    pub force: bool,
    /// Run each validator as one `core` process (its relay and forger together) instead of a
    /// relay and a forger.
    pub core: bool,
    /// The chain's epoch, `YYYY-MM-DDTHH:MM:SSZ`, when it is not to be the clock's plus the delay.
    pub epoch: Option<String>,
    /// The fixture validators (two distinct indices, 0 to 52) whose accounts receive the
    /// milestones' donations instead of `genesis-1` and `genesis-2`. The devnet records it, so a
    /// re-stamp or a regeneration makes the same kind of chain.
    pub donation_validators: Option<[u32; 2]>,
    /// Count the chain's rounds by slot from its first block (the milestone entry at height 1
    /// sets `finality.roundsBySlot`). The devnet records it, so a re-stamp or a regeneration
    /// makes the same kind of chain.
    pub rounds_by_slot: bool,
    /// Lift the finality fields from the first block above the genesis block (the milestone entry
    /// at height 1 sets `finality.fieldsFrom`). Needs `rounds_by_slot`. The devnet records it, so
    /// a re-stamp or a regeneration makes the same kind of chain.
    pub fields_from: bool,
    /// How many of the chain's 53 seats each validator node hosts, in node order, such as
    /// `[17, 10, 9, 9, 8]`: one number per validator node, each 1 or more, adding up to 53. The
    /// validators are dealt to the nodes in the genesis block's order, so node 1 hosts the first
    /// 17. `None` deals them evenly (11, 11, 11, 10, 10 over five). The devnet records it, so
    /// `reset --regenerate` makes the same layout; the chain does not depend on it.
    pub seat_split: Option<Vec<u32>>,
    /// Extra milestone settings, `HEIGHT:KEY=VALUE` (a development option, like every option of a
    /// devnet): the chain's `milestones.json` gets them in its existing format. On a chain whose
    /// rounds are counted by height they make entries above height 1; on a chain by slot
    /// (`rounds_by_slot`) they make entries above height 1 as well, and those at height 1 are added to its first entry, and the
    /// milestones loader judges the keys and the values before anything is written. The devnet
    /// records them, so a re-stamp or a regeneration makes the same kind of chain.
    pub milestone_entries: Vec<EntrySetting>,
    /// Options of the nodes' components, `[NODE:]KEY=VALUE` (a development option, like every
    /// option of a devnet): each is written into the node's `app.json`, for every node or for the
    /// node it names. The node's configuration must know the key. The chain does not depend on
    /// them. The devnet records them, so `reset --regenerate` makes the same node files.
    pub node_options: Vec<NodeOption>,
}

impl InitOptions {
    /// What the generator is told beyond the seed and the epoch.
    fn shape(&self) -> Shape {
        Shape {
            donation_validators: self.donation_validators,
            rounds_by_slot: self.rounds_by_slot,
            fields_from: self.fields_from,
            milestone_entries: self.milestone_entries.clone(),
        }
    }
}

impl Default for InitOptions {
    /// Five validators, no relay-only node, the public seed, the prefix `127.0.0`, a 30 s epoch
    /// delay, a network reach of 1 and the `info` level.
    fn default() -> InitOptions {
        InitOptions {
            validators: 5,
            relays: 0,
            seed: DEFAULT_SEED.to_owned(),
            address_prefix: DEFAULT_PREFIX,
            failover: Vec::new(),
            epoch_delay: 30,
            min_network_reach: 1,
            log_level: "info".to_owned(),
            force: false,
            core: false,
            epoch: None,
            donation_validators: None,
            rounds_by_slot: false,
            fields_from: false,
            seat_split: None,
            milestone_entries: Vec::new(),
            node_options: Vec::new(),
        }
    }
}

/// One node of a devnet, as the manifest describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestNode {
    /// The node's number, from 1.
    pub index: u32,
    /// The relay's address.
    pub address: IpAddr,
    /// The forger's source address; `None` for a relay-only node.
    pub forger_address: Option<IpAddr>,
    /// The relays the node's forger uses, in order; for a relay-only node, its own relay, which
    /// its forger profile names although no forger runs.
    pub forger_hosts: Vec<SocketAddr>,
    /// The names of the validators the node's forger holds, in genesis order.
    pub validators: Vec<String>,
    /// The id of the relay's node key, 64 hexadecimal digits: what the node's peers and its
    /// forger pin it to.
    pub node_id: String,
    /// The node's directory, `<root>/node<k>`.
    pub dir: PathBuf,
    /// Whether the node runs as one `core` process, its relay and forger together.
    pub core: bool,
}

impl ManifestNode {
    /// The relay's peer-to-peer address.
    pub fn p2p(&self) -> SocketAddr {
        SocketAddr::new(self.address, P2P_PORT)
    }

    /// The relay's API address.
    pub fn api(&self) -> SocketAddr {
        SocketAddr::new(self.address, API_PORT)
    }

    /// The node's five directories.
    pub fn paths(&self) -> Paths {
        let dir = |name: &str| self.dir.join(name);
        let (config, data, cache, log) = (dir("config"), dir("data"), dir("cache"), dir("log"));
        let temp = dir("temp");
        Paths {
            config,
            data,
            cache,
            log,
            temp,
        }
    }

    /// The instance of `role` on this node: token `node<k>`, network `devnet`.
    pub fn instance(&self, role: Role) -> Instance {
        let (token, network) = (format!("node{}", self.index), NETWORK.to_owned());
        let paths = self.paths();
        Instance {
            token,
            network,
            role,
            paths,
        }
    }

    /// The node's roles, relay first, or only `role` when the node has it: a core node has the
    /// `core` role alone.
    pub fn roles(&self, role: Option<Role>) -> Vec<Role> {
        let has = |r: &Role| match (self.core, r) {
            (true, r) => *r == Role::Core,
            (false, r) => {
                *r == Role::Relay || (*r == Role::Forger && self.forger_address.is_some())
            }
        };
        let wanted = |r: &Role| role.is_none_or(|only| only == *r);
        Role::SUPERVISED
            .into_iter()
            .filter(|r| has(r) && wanted(r))
            .collect()
    }
}

/// The manifest `devnet.json`, written last by `init`: the layout, the chain's identity and the
/// crypto files' hashes. The node addresses follow from the prefix, the counts and the failover
/// layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// The chain's seed.
    pub seed: String,
    /// The address prefix.
    pub address_prefix: [u8; 3],
    /// The nodes with a relay and a forger.
    pub validators: u32,
    /// The nodes with a relay only.
    pub relays: u32,
    /// The forgers that fail over.
    pub failover: Vec<Failover>,
    /// The seconds to the epoch that a re-stamp gives.
    pub epoch_delay: u32,
    /// Whether each validator runs as one `core` process.
    pub core: bool,
    /// Every relay's minimum network reach.
    pub min_network_reach: u32,
    /// Every node's log level.
    pub log_level: String,
    /// The fixture validators whose accounts receive the donations, when not the default.
    pub donation_validators: Option<[u32; 2]>,
    /// Whether the chain counts its rounds by slot from its first block.
    pub rounds_by_slot: bool,
    /// Whether the finality fields are lifted from the first block above the genesis block.
    pub fields_from: bool,
    /// The seats each validator node hosts, when not the even split.
    pub seat_split: Option<Vec<u32>>,
    /// The extra milestone entries the chain was made with, when it has any.
    pub milestone_entries: Vec<EntrySetting>,
    /// The options of the nodes' components the node files were made with, when there are any.
    pub node_options: Vec<NodeOption>,
    /// What `milestone-append` did to each node it reached, when it ran at all.
    pub releases: Vec<Release>,
    /// The chain's genesis hash, 64 hexadecimal digits.
    pub genesis_hash: String,
    /// The chain's epoch, `YYYY-MM-DDTHH:MM:SSZ`.
    pub epoch: String,
    /// The SHA-256 of each crypto file, by file name, in [`CRYPTO_FILES`] order.
    pub crypto_hashes: Vec<(String, String)>,
    /// The nodes, in order.
    pub nodes: Vec<ManifestNode>,
}

/// The releases of one node: the milestone entries `milestone-append` added to its milestones file,
/// as JSON text in the order they were added, and the SHA-256 of the file it runs now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// The node's number.
    pub node: u32,
    /// The entries added.
    pub entries: Vec<String>,
    /// The digest of `crypto/milestones.json`, 64 hexadecimal digits.
    pub milestones: String,
}

impl Manifest {
    /// What the generator is told beyond the seed and the epoch, as `init` recorded it.
    fn shape(&self) -> Shape {
        Shape {
            donation_validators: self.donation_validators,
            rounds_by_slot: self.rounds_by_slot,
            fields_from: self.fields_from,
            milestone_entries: self.milestone_entries.clone(),
        }
    }

    /// Node `k`.
    pub fn node(&self, k: u32) -> Result<&ManifestNode> {
        let mut nodes = self.nodes.iter();
        nodes
            .find(|node| node.index == k)
            .ok_or(DevnetError::NoNode(k))
    }

    /// The numbers of the nodes `selection` names, in order; every node when it names none.
    pub fn select(&self, selection: &NodeSelection) -> Result<Vec<u32>> {
        let mut picked = selection.nodes.clone();
        if picked.is_empty() {
            picked = self.nodes.iter().map(|node| node.index).collect();
        }
        picked.sort_unstable();
        picked.dedup();
        picked.iter().try_for_each(|k| self.node(*k).map(drop))?;
        Ok(picked)
    }
}

/// The nodes and roles a command acts on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeSelection {
    /// The nodes, by number; every node when empty.
    pub nodes: Vec<u32>,
    /// The role; both when `None`.
    pub role: Option<Role>,
}

/// Whether the relays agree on their chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consistency {
    /// Every relay that answered has the same block at this height, the lowest common one.
    Consistent(u32),
    /// The relays' blocks differ at this height, the lowest common one.
    Diverged(u32),
    /// No relay's API answered.
    Unknown,
}

impl fmt::Display for Consistency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Consistency::Consistent(height) => write!(f, "consistent at height {height}"),
            Consistency::Diverged(height) => write!(f, "DIVERGED at {height}"),
            Consistency::Unknown => f.write_str("unknown: no relay answered"),
        }
    }
}

/// A relay's API, as `status` read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayView {
    /// The sync state, from `/network/status`.
    pub status: ApiNodeStatus,
    /// The tip, from `/network/status`.
    pub last_block: ApiBlock,
    /// The number of peers `/network/status` lists; `None` when the relay does not disclose
    /// them, which is its default.
    pub peers: Option<usize>,
}

/// One node in `status`.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeStatus {
    /// The node's number.
    pub node: u32,
    /// The relay's supervised status; for a core node, the core process's.
    pub relay: StatusRow,
    /// The forger's supervised status; `None` for a relay-only node and for a core node.
    pub forger: Option<StatusRow>,
    /// Whether the node runs as one `core` process.
    pub core: bool,
    /// The relay's API, when every read answered.
    pub api: Option<RelayView>,
    /// The node's own address (`ip:port`) when another relay lists its node id.
    pub reported: Option<SocketAddr>,
    /// The validators the node's forger holds.
    pub validators: u32,
}

/// What `status` reports; its text is the chain line.
#[derive(Debug, Clone, PartialEq)]
pub struct DevnetStatus {
    /// Each node.
    pub nodes: Vec<NodeStatus>,
    /// The chain's consistency across the relays that answered.
    pub consistency: Consistency,
    /// How many relays the consistency was compared across: those whose block at the compared
    /// height was read.
    pub compared: u32,
    /// How many relays the devnet has.
    pub relays: u32,
    /// The validators whose forger is online.
    pub online_validators: u32,
}

/// The directory, under the devnet's, that holds the old devnet's files while `init --force`
/// makes the new one.
const ASIDE: &str = ".init-aside";

/// Create the devnet of `options` in `root`: its chain from `generator`, its epoch `epoch_delay`
/// seconds after the clock's time. With `force`, the devnet the directory holds is replaced: its
/// processes stop first, and once the listeners' addresses are found free its files are set
/// aside, under `.init-aside`, while the new devnet is made; they are put back when that fails
/// and removed when it succeeds. A failed `init` leaves no files of the new devnet behind. A
/// directory that holds `.init-aside` (an `init` that did not finish) is refused.
pub fn init(
    root: &Path,
    options: &InitOptions,
    generator: &dyn ChainGenerator,
    tools: &Tools<'_>,
) -> Result<Manifest> {
    init_with(root, options, &[], generator, tools)
}

/// [`init`], with the releases `releases` made again on the new files before the manifest is
/// written once: a release that is refused fails the `init`.
pub(crate) fn init_with(
    root: &Path,
    options: &InitOptions,
    releases: &[Release],
    generator: &dyn ChainGenerator,
    tools: &Tools<'_>,
) -> Result<Manifest> {
    let root = std::path::absolute(root).map_err(io(root))?;
    let aside = root.join(ASIDE);
    if fs::symlink_metadata(&aside).is_ok() {
        let text = format!("{} is left by an init that did not finish", aside.display());
        return Err(guard(format!("{text}: put its files back or remove it")));
    }
    if options.core && !options.failover.is_empty() {
        return Err(guard("a core devnet has no failover forger".to_owned()));
    }
    let [a, b, c] = options.address_prefix;
    if a != 127 {
        return Err(guard(format!("{a}.{b}.{c} is not a loopback prefix")));
    }
    if let Some(pair) = options.donation_validators {
        check_donation_validators(pair, MAX_FIXTURE_VALIDATORS)
            .map_err(|error| guard(error.to_string()))?;
    }
    if let Some(parts) = &options.seat_split {
        check_seat_split(parts, options.validators).map_err(DevnetError::Counts)?;
    }
    if options.fields_from && !options.rounds_by_slot {
        return Err(guard(
            "the finality fields are lifted for a chain by slot only: --fields-from needs --rounds-by-slot"
                .to_owned(),
        ));
    }
    let entries = &options.milestone_entries;
    check_entry_scope(entries, options.rounds_by_slot).map_err(|error| guard(error.to_string()))?;
    check_entry_settings(entries).map_err(|error| guard(error.to_string()))?;
    let total = options.validators.saturating_add(options.relays);
    check_node_options(&options.node_options, total).map_err(|error| guard(error.to_string()))?;
    if Level::from_name(&options.log_level).is_none() {
        return Err(guard(format!("{:?} is not a log level", options.log_level)));
    }
    let (count, relays) = (options.validators, options.relays);
    let prefix = options.address_prefix;
    let mut nodes = plan(
        &root,
        prefix,
        count,
        relays,
        &options.failover,
        options.core,
    )?;
    // The old devnet stops first, so that its listeners are free, and its files go only once the
    // addresses are found free.
    let old = manifest::clear(&root, options.force, tools.ops)?;
    let forger = |n: &ManifestNode| n.forger_address.filter(|a| *a != n.address);
    let spare = |n: &ManifestNode| forger(n).map(|a| SocketAddr::new(a, 0));
    let bind = |n: &ManifestNode| [Some(n.p2p()), Some(n.api()), spare(n)];
    test_bind(nodes.iter().flat_map(bind).flatten())?;
    set_aside(&aside, &old)?;
    let built = build(&root, options, &mut nodes, generator, tools.clock).and_then(|mut made| {
        replay(&mut made, releases)?;
        made.write(&root)?;
        Ok(made)
    });
    if built.is_err() {
        manifest::remove_all(&root);
        put_back(&root, &aside)?;
    }
    manifest::remove(&aside)?;
    built
}

/// Move the entries `old` into the new directory `aside`; one that fails puts the others back.
fn set_aside(aside: &Path, old: &[PathBuf]) -> Result<()> {
    if old.is_empty() {
        return Ok(());
    }
    fs::create_dir(aside).map_err(io(aside))?;
    for path in old {
        let to = aside.join(path.file_name().unwrap_or_default());
        if let Err(error) = fs::rename(path, &to) {
            put_back(aside.parent().unwrap_or(aside), aside)?;
            manifest::remove(aside)?;
            return Err(io(path)(error));
        }
    }
    Ok(())
}

/// Move every entry of `aside`, when it exists, back into `root`.
fn put_back(root: &Path, aside: &Path) -> Result<()> {
    let Ok(entries) = fs::read_dir(aside) else {
        return Ok(());
    };
    for entry in entries {
        let path = entry.map_err(io(aside))?.path();
        let to = root.join(path.file_name().unwrap_or_default());
        fs::rename(&path, &to).map_err(io(&path))?;
    }
    Ok(())
}

/// Generate the chain and write the nodes' files; the caller writes the manifest.
fn build(
    root: &Path,
    options: &InitOptions,
    nodes: &mut [ManifestNode],
    generator: &dyn ChainGenerator,
    clock: &dyn Clock,
) -> Result<Manifest> {
    let epoch = match &options.epoch {
        Some(epoch) => epoch.clone(),
        None => epoch_after(clock.now_ms(), options.epoch_delay)?,
    };
    let genesis = root.join("genesis");
    let chain = chain::generate(
        &genesis,
        &options.seed,
        &epoch,
        false,
        options.shape(),
        generator,
        clock,
    )?;
    let validators = usize::try_from(options.validators).unwrap_or(1).max(1);
    let all = chain.validators.len();
    if validators > all {
        let text = format!("the chain has {all} validators only");
        return Err(DevnetError::Counts(text));
    }
    // The validators in the genesis block's order, split over the nodes that forge.
    let sizes: Vec<usize> = match &options.seat_split {
        Some(parts) => parts
            .iter()
            .map(|n| usize::try_from(*n).unwrap_or(0))
            .collect(),
        None => (0..validators)
            .map(|i| all / validators + usize::from(i < all % validators))
            .collect(),
    };
    if sizes.iter().sum::<usize>() != all {
        let text = format!("the seat split does not add up to the chain's {all} seats");
        return Err(DevnetError::Counts(text));
    }
    let mut rest = 0;
    for (node, size) in nodes.iter_mut().take(validators).zip(sizes) {
        let share = chain.validators.get(rest..rest + size);
        node.validators = share
            .unwrap_or_default()
            .iter()
            .map(|v| v.name.clone())
            .collect();
        rest += size;
    }
    let keys = node_keys(nodes, &chain, &options.seed)?;
    for (node, key) in nodes.iter_mut().zip(&keys) {
        node.node_id.clone_from(&key.node_id);
    }
    let settings = Settings::of(options);
    for (node, key) in nodes.iter().zip(&keys) {
        let hosted = hosted_by(node, &chain);
        write_node(
            node,
            nodes,
            &settings,
            &chain.files,
            &chain.manifest,
            &hosted,
            key,
        )?;
    }
    let manifest = Manifest {
        seed: options.seed.clone(),
        address_prefix: options.address_prefix,
        validators: options.validators,
        relays: options.relays,
        failover: options.failover.clone(),
        epoch_delay: options.epoch_delay,
        core: options.core,
        min_network_reach: options.min_network_reach,
        log_level: options.log_level.clone(),
        donation_validators: options.donation_validators,
        rounds_by_slot: options.rounds_by_slot,
        fields_from: options.fields_from,
        seat_split: options.seat_split.clone(),
        milestone_entries: options.milestone_entries.clone(),
        node_options: options.node_options.clone(),
        releases: Vec::new(),
        genesis_hash: chain.genesis_hash.clone(),
        epoch: chain.epoch.clone(),
        crypto_hashes: hashes(&chain.files),
        nodes: nodes.to_vec(),
    };
    Ok(manifest)
}

/// The validators of `chain` that `node` hosts, in the genesis block's order.
fn hosted_by<'a>(node: &ManifestNode, chain: &'a Chain) -> Vec<&'a chain::ChainValidator> {
    let hosted = |v: &&chain::ChainValidator| node.validators.contains(&v.name);
    chain.validators.iter().filter(hosted).collect()
}

/// Each node's key, in node order: the node seed of the first validator it hosts, or a seed
/// derived from the devnet's seed for a relay that hosts none.
fn node_keys(nodes: &[ManifestNode], chain: &Chain, seed: &str) -> Result<Vec<NodeKey>> {
    let key = |node: &ManifestNode| {
        let Some(validator) = hosted_by(node, chain).first().copied() else {
            return Ok(NodeKey::derived(seed, node.index));
        };
        let key = NodeKey::from_seed(&validator.node_seed).ok_or_else(|| {
            guard(format!(
                "the node seed of {} is not 32 bytes",
                validator.name
            ))
        })?;
        if key.node_id != validator.node_id {
            return Err(guard(format!(
                "the node seed of {} makes the node id {}, not {}",
                validator.name, key.node_id, validator.node_id
            )));
        }
        Ok(key)
    };
    nodes.iter().map(key).collect()
}

/// A seat split is one number per validator node, each from 1 to the 53 seats, adding up to the
/// 53 seats the chain has. `Err` names what is wrong.
pub(crate) fn check_seat_split(parts: &[u32], validators: u32) -> Result<(), String> {
    let seats = u64::from(MAX_FIXTURE_VALIDATORS);
    if u32::try_from(parts.len()).ok() != Some(validators) {
        let (listed, nodes) = (parts.len(), validators);
        return Err(format!(
            "seat split: {listed} numbers for {nodes} validator nodes"
        ));
    }
    if let Some(part) = parts
        .iter()
        .find(|part| !(1..=MAX_FIXTURE_VALIDATORS).contains(part))
    {
        return Err(format!(
            "seat split: {part} is not a number of seats from 1 to {seats}"
        ));
    }
    let sum: u64 = parts.iter().map(|part| u64::from(*part)).sum();
    if sum != seats {
        return Err(format!(
            "seat split: the numbers add up to {sum}, the chain has {seats} seats"
        ));
    }
    Ok(())
}

/// The nodes of a layout, checked: 1 to 53 validators, at most [`MAX_NODES`] nodes, and each
/// failover naming a validator once and nodes of the devnet as its hosts, each once.
fn plan(
    root: &Path,
    prefix: [u8; 3],
    validators: u32,
    relays: u32,
    failover: &[Failover],
    core: bool,
) -> Result<Vec<ManifestNode>> {
    let total = validators.saturating_add(relays);
    if !(1..=53).contains(&validators) || total > MAX_NODES {
        let text = format!("a devnet has 1 to 53 validators, {MAX_NODES} nodes at most");
        return Err(DevnetError::Counts(text));
    }
    let once = |k: &u32, list: &[u32]| list.iter().filter(|x| *x == k).count() == 1;
    let forgers: Vec<u32> = failover.iter().map(|entry| entry.node).collect();
    for entry in failover {
        let host = |h: &u32| (1..=total).contains(h) && once(h, &entry.hosts);
        // A forger names one to three relays.
        let count = (1..=files::MAX_RELAYS).contains(&entry.hosts.len());
        let hosts = count && entry.hosts.iter().all(host);
        let node = (1..=validators).contains(&entry.node) && once(&entry.node, &forgers);
        if !hosts || !node {
            let text = format!("failover {entry}: a validator once, then nodes, each once");
            return Err(DevnetError::Counts(text));
        }
    }
    let at = |k: u32| node_address(prefix, k).ok_or(DevnetError::NoNode(k));
    let node = |k: u32| {
        let layout = failover.iter().find(|entry| entry.node == k);
        let hosts = layout.map_or_else(|| vec![k], |entry| entry.hosts.clone());
        let socket = |h: u32| Ok(SocketAddr::new(at(h)?, P2P_PORT));
        let hosts = hosts.into_iter().map(socket).collect::<Result<_>>()?;
        let forger = match layout {
            Some(_) => forger_address(prefix, k),
            None => Some(at(k)?),
        };
        Ok(ManifestNode {
            index: k,
            address: at(k)?,
            forger_address: forger.filter(|_| k <= validators),
            forger_hosts: hosts,
            validators: Vec::new(),
            node_id: String::new(),
            dir: root.join(format!("node{k}")),
            core: core && k <= validators,
        })
    };
    (1..=total).map(node).collect()
}

/// Bind each of `addresses` and let it go at once; the first that cannot be bound is the error.
fn test_bind(addresses: impl IntoIterator<Item = SocketAddr>) -> Result<()> {
    for address in addresses {
        if let Err(error) = TcpListener::bind(address) {
            let message = error.to_string();
            return Err(DevnetError::Address { address, message });
        }
    }
    Ok(())
}

/// The epoch `delay` seconds after the whole second of `now_ms`, as `network.json` writes it:
/// `YYYY-MM-DDTHH:MM:SSZ`.
fn epoch_after(now_ms: i64, delay: u32) -> Result<String> {
    let seconds = now_ms.div_euclid(1_000).checked_add(i64::from(delay));
    let time = seconds.and_then(|s| UtcDateTime::from_unix_ms(s.checked_mul(1_000)?));
    let text = time.map(|time| time.to_iso_string());
    let epoch = text.and_then(|text| text.get(..19).map(|time| format!("{time}Z")));
    epoch.ok_or_else(|| guard(format!("the time {now_ms} ms gives no epoch")))
}

fn guard(text: String) -> DevnetError {
    DevnetError::Guard(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nodes_and_forgers_have_their_loopback_addresses() {
        let address = |text: &str| Some(text.parse::<IpAddr>().unwrap());
        assert_eq!(node_address(DEFAULT_PREFIX, 1), address("127.0.0.11"));
        assert_eq!(forger_address([127, 2, 0], 1), address("127.2.0.111"));
        assert_eq!(node_address(DEFAULT_PREFIX, 246), None);
    }

    #[test]
    fn a_failover_reads_and_writes_its_text() {
        let failover: Failover = "1:1,6,7".parse().unwrap();
        assert_eq!(
            failover,
            Failover {
                node: 1,
                hosts: vec![1, 6, 7]
            }
        );
        assert_eq!(failover.to_string(), "1:1,6,7");
        assert!("1".parse::<Failover>().is_err());
        assert!("1:a".parse::<Failover>().is_err());
    }

    #[test]
    fn the_epoch_is_a_whole_second_after_the_delay() {
        let epoch = epoch_after(1_767_225_599_900, 30).unwrap();
        assert_eq!(epoch, "2026-01-01T00:00:29Z");
        assert!(heartwood_crypto::managers::epoch_seconds(&epoch).is_some());
    }

    #[test]
    fn the_ports_are_those_of_the_development_networks() {
        let (p2p, api) = crate::config::default_ports(NETWORK);
        assert_eq!((P2P_PORT, API_PORT), (p2p, api));
        assert_eq!((P2P_PORT, API_PORT, INDEXER_PORT), (27_668, 27_669, 27_670));
    }

    #[test]
    fn a_layout_gives_every_node_its_address_and_a_forger_only_to_validators() {
        let root = Path::new("/devnet");
        let nodes = plan(root, DEFAULT_PREFIX, 3, 2, &[], false).unwrap();
        let addresses: Vec<String> = nodes.iter().map(|n| n.address.to_string()).collect();
        assert_eq!(
            addresses,
            [
                "127.0.0.11",
                "127.0.0.12",
                "127.0.0.13",
                "127.0.0.14",
                "127.0.0.15"
            ]
        );
        let forgers: Vec<bool> = nodes.iter().map(|n| n.forger_address.is_some()).collect();
        assert_eq!(forgers, [true, true, true, false, false]);
        assert_eq!(nodes[4].p2p().port(), 27_668);
        assert_eq!(nodes[4].api().port(), 27_669);
        assert_eq!(nodes[4].dir, root.join("node5"));
        // A forger names the relay of its own node unless a failover says otherwise.
        assert_eq!(nodes[1].forger_hosts, [nodes[1].p2p()]);
        assert!(plan(root, DEFAULT_PREFIX, 54, 0, &[], false).is_err());
        // A forger names one to three relays: four is more than its loader takes.
        let four = [Failover {
            node: 1,
            hosts: vec![1, 2, 3, 4],
        }];
        assert!(plan(root, DEFAULT_PREFIX, 3, 2, &four, false).is_err());
        let three = [Failover {
            node: 1,
            hosts: vec![1, 2, 3],
        }];
        assert!(plan(root, DEFAULT_PREFIX, 3, 2, &three, false).is_ok());
    }
}
