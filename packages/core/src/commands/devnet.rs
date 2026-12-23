//! `heartwood devnet ...`: a local devnet on this host, mode B (one loopback address per node),
//! and `devnet run`, a scenario on it through the harness's runner.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Subcommand};
use heartwood_cli::devnet::{self, Failover, InitOptions, LogStream, NodeSelection};
use heartwood_cli::devnet::{StartOptions, Tools};
use heartwood_cli::http::LoopbackApi;
use heartwood_cli::network::NetworkGenerator;
use heartwood_cli::process::Supervisors;
use heartwood_cli::{DevnetError, Role, process_table};
use heartwood_crypto::genesis::devnet::check_donation_validators;
use heartwood_crypto::genesis::devnet::{EntrySetting, MAX_FIXTURE_VALIDATORS, NodeOption};
use heartwood_kernel::SystemClock;

/// `devnet`: the devnet's directory, and a command on it.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct Devnet {
    /// The devnet's directory.
    #[arg(long, global = true, default_value = "devnet")]
    pub dir: PathBuf,
    /// The command.
    #[command(subcommand)]
    pub command: DevnetCommand,
}

/// A devnet command.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum DevnetCommand {
    /// Create a devnet's files.
    Init(Init),
    /// Start the devnet's nodes.
    Start(Start),
    /// Stop the devnet's nodes.
    Stop(Stop),
    /// The devnet's processes, heights and quorum.
    Status(Status),
    /// The nodes' logs, merged.
    Logs(Logs),
    /// Stop one node.
    StopNode(Node),
    /// Start one node.
    StartNode(Node),
    /// Restart one node.
    RestartNode(Node),
    /// Delete one node's chain, logs and caches, or with `--regenerate` make the whole devnet
    /// again with a new chain.
    Reset(Reset),
    /// Wait until the relays reach a height.
    Wait(Wait),
    /// Print one node's environment.
    Env(Node),
    /// Run a scenario on the devnet with the harness's runner.
    Run(Run),
    /// Add one milestone entry, from a file, to the milestones file of the named nodes.
    MilestoneAppend(MilestoneAppend),
}

/// The flags of `milestone-append`: a release writer for a development network. The entry file
/// holds the entry as JSON, its `height` and its settings. The loader judges each new file before
/// anything is written, and a network that is not a development network is refused. It starts
/// and stops nothing.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct MilestoneAppend {
    /// The nodes, by number, such as `1,3,4`.
    #[arg(long, required = true, value_delimiter = ',')]
    pub nodes: Vec<u32>,
    /// The file that holds the entry.
    #[arg(long)]
    pub entry: PathBuf,
}

/// The flags of `init`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct Init {
    /// The nodes with a relay and a forger.
    #[arg(long, default_value_t = 5)]
    pub validators: u32,
    /// The nodes with a relay only.
    #[arg(long, default_value_t = 0)]
    pub relays: u32,
    /// The chain's seed, which names its ceremony (every key comes from the public fixture).
    #[arg(long)]
    pub seed: Option<String>,
    /// The first three bytes of every node address, such as `127.0.0`.
    #[arg(long, value_parser = prefix)]
    pub address_prefix: Option<[u8; 3]>,
    /// A forger that fails over, such as `1:1,6,7`.
    #[arg(long)]
    pub failover: Vec<Failover>,
    /// The seconds to the epoch.
    #[arg(long)]
    pub epoch_delay: Option<u32>,
    /// Every relay's minimum network reach.
    #[arg(long)]
    pub min_network_reach: Option<u32>,
    /// Every node's log level.
    #[arg(long)]
    pub log_level: Option<String>,
    /// Replace an existing devnet.
    #[arg(long)]
    pub force: bool,
    /// Run each validator as one `core` process instead of a relay and a forger.
    #[arg(long)]
    pub core: bool,
    /// Two fixture validators, such as `51,52`, whose accounts receive the milestones' donations
    /// instead of `genesis-1` and `genesis-2`, for a run that funds from `genesis-1` and
    /// `genesis-2`: the manifest and `milestones.json` differ, the genesis hash does not.
    #[arg(long, value_name = "A,B", value_parser = donation_validators)]
    pub donation_validators: Option<[u32; 2]>,
    /// Count the chain's rounds by slot from its first block (the milestone entry at height 1
    /// sets `finality.roundsBySlot`): the manifest and `milestones.json` differ from the default
    /// chain's, the genesis hash does not. A start that re-stamps the chain and `reset
    /// --regenerate` keep the choice.
    #[arg(long)]
    pub rounds_by_slot: bool,
    /// A development option: lift the finality fields from the first block above the genesis block
    /// (the milestone entry at height 1 sets `finality.fieldsFrom`). Needs `--rounds-by-slot`. The
    /// manifest and `milestones.json` differ from the chain by slot's, the genesis hash does not;
    /// a start that re-stamps the chain and `reset --regenerate` keep the choice.
    #[arg(long)]
    pub fields_from: bool,
    /// How many of the chain's 53 seats each validator node hosts, such as `17,10,9,9,8`: one
    /// number per `--validators` node, each 1 or more, adding up to 53. The validators go to the
    /// nodes in the genesis block's order; without it they are dealt evenly (11, 11, 11, 10, 10).
    /// The chain does not depend on it, and `reset --regenerate` keeps the layout.
    #[arg(long, value_name = "A,B,...")]
    pub seat_split: Option<SeatSplit>,
    /// A development option: one more setting in the chain's `milestones.json`, in its existing
    /// format, such as `54:protocolVersion=2` (the entry at height 54 sets `protocolVersion` to
    /// 2). The value is JSON; the milestones loader judges the key and the value, and nothing is
    /// written when it refuses them. It may be given again, settings at one height make one
    /// entry. On a chain by slot (`--rounds-by-slot`) a setting at height 1 is added to the first
    /// entry, such as `1:finality.fieldsFrom=true` (no key the first entry sets already; the
    /// names of `dynamicFees.addonBytes` are added to its table), and a setting above height 1
    /// makes an entry that takes effect at the first round start at or after its height. The
    /// manifest and `milestones.json` differ from the default chain's, the genesis hash does
    /// not; a re-stamp and `reset --regenerate` keep the settings.
    #[arg(long, value_name = "HEIGHT:KEY=VALUE")]
    pub milestone_entry: Vec<EntrySetting>,
    /// A development option: set an option of the nodes' components, such as
    /// `p2p.minimumNetworkReach=3`, for every node, or `2:p2p.minimumNetworkReach=3` for node 2
    /// only. The value is JSON; the key must be one the nodes' configuration knows (a refused key
    /// refuses the command before anything is written), and the node judges the value at its
    /// start; the option wins over `--min-network-reach`. It may be given again for other keys or
    /// other nodes. The manifest records the
    /// options so that `reset --regenerate` makes the same node files; the chain does not depend
    /// on them.
    #[arg(long, value_name = "[NODE:]KEY=VALUE")]
    pub node_option: Vec<NodeOption>,
}

/// The value of `--seat-split`: the numbers of seats per validator node, each from 1 to 53. That
/// they number the validator nodes and add up to 53 is judged by `init`, which knows the nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatSplit(pub Vec<u32>);

impl std::str::FromStr for SeatSplit {
    type Err = String;

    fn from_str(text: &str) -> Result<SeatSplit, String> {
        let invalid = || format!("{text:?} is not numbers of seats such as 17,10,9,9,8");
        let digits = |part: &str| part.chars().all(|c| c.is_ascii_digit());
        let parts: Vec<&str> = text.split(',').map(str::trim).collect();
        if parts.iter().any(|part| part.is_empty() || !digits(part)) {
            return Err(invalid());
        }
        let numbers: Result<Vec<u32>, _> = parts.iter().map(|part| part.parse()).collect();
        let numbers = numbers.map_err(|_| invalid())?;
        let seats = MAX_FIXTURE_VALIDATORS;
        if let Some(bad) = numbers.iter().find(|n| !(1..=seats).contains(*n)) {
            return Err(format!("{bad} is not a number of seats from 1 to {seats}"));
        }
        Ok(SeatSplit(numbers))
    }
}

/// The flags of `start`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct Start {
    /// The nodes.
    #[command(flatten)]
    pub nodes: Nodes,
    /// Keep the manifest's epoch.
    #[arg(long)]
    pub keep_epoch: bool,
    /// Return once the processes are started, without waiting for the relays' APIs.
    #[arg(long)]
    pub no_wait: bool,
}

/// The flags of `status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct Status {
    /// The status as JSON.
    #[arg(long)]
    pub json: bool,
    /// Each process tree's memory, CPU time and written bytes (Linux).
    #[arg(long)]
    pub resources: bool,
}

/// The flags of `run`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct Run {
    /// The scenario file.
    pub file: PathBuf,
    /// The runner's own arguments, after `--`.
    #[arg(last = true)]
    pub args: Vec<OsString>,
}

/// The nodes and the role a command acts on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct Nodes {
    /// The nodes, by number; every node when none.
    #[arg(long)]
    pub node: Vec<u32>,
    /// One role only.
    #[arg(long)]
    pub role: Option<Role>,
}

/// The flags of `stop`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct Stop {
    /// The nodes.
    #[command(flatten)]
    pub nodes: Nodes,
    /// SIGKILL instead of a graceful stop.
    #[arg(long)]
    pub kill: bool,
}

/// The flags of `logs`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct Logs {
    /// The nodes.
    #[command(flatten)]
    pub nodes: Nodes,
    /// The lines of each log.
    #[arg(long, default_value_t = heartwood_cli::process::LOG_LINES)]
    pub lines: usize,
    /// The error captures instead of the logs.
    #[arg(long)]
    pub error: bool,
    /// Follow the logs as they grow.
    #[arg(long)]
    pub follow: bool,
}

/// One node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct Node {
    /// The node, by number.
    pub node: u32,
    /// One role only.
    #[arg(long)]
    pub role: Option<Role>,
    /// SIGKILL instead of a graceful stop.
    #[arg(long)]
    pub kill: bool,
}

/// The flags of `reset`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct Reset {
    /// The node, by number; every node when none.
    pub node: Option<u32>,
    /// Stop the devnet, delete its files and make it again with a new chain of the same layout.
    #[arg(long, conflicts_with = "node")]
    pub regenerate: bool,
    /// The seed of the new chain (with `--regenerate`).
    #[arg(long, requires = "regenerate")]
    pub seed: Option<String>,
    /// Confirm that `--regenerate` deletes the devnet's files.
    #[arg(long, requires = "regenerate")]
    pub yes: bool,
}

/// The flags of `wait`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct Wait {
    /// The height to reach.
    #[arg(long)]
    pub height: u32,
    /// One node only.
    #[arg(long)]
    pub node: Option<u32>,
    /// The longest wait, in seconds.
    #[arg(long, default_value_t = 300)]
    pub timeout: u64,
}

/// How long each step of a read of a relay's API may take.
const API_TIMEOUT: Duration = Duration::from_secs(2);

impl Nodes {
    fn selection(&self) -> NodeSelection {
        let (nodes, role) = (self.node.clone(), self.role);
        NodeSelection { nodes, role }
    }
}

impl Init {
    /// The options of `devnet init` these flags give, over the defaults.
    pub fn options(&self) -> InitOptions {
        let defaults = InitOptions::default();
        InitOptions {
            validators: self.validators,
            relays: self.relays,
            seed: self.seed.clone().unwrap_or(defaults.seed),
            address_prefix: self.address_prefix.unwrap_or(defaults.address_prefix),
            failover: self.failover.clone(),
            epoch_delay: self.epoch_delay.unwrap_or(defaults.epoch_delay),
            min_network_reach: self.min_network_reach.unwrap_or(defaults.min_network_reach),
            log_level: self.log_level.clone().unwrap_or(defaults.log_level),
            force: self.force,
            core: self.core,
            epoch: None,
            donation_validators: self.donation_validators,
            rounds_by_slot: self.rounds_by_slot,
            fields_from: self.fields_from,
            seat_split: self.seat_split.as_ref().map(|split| split.0.clone()),
            milestone_entries: self.milestone_entry.clone(),
            node_options: self.node_option.clone(),
        }
    }
}

/// The address prefix of `text`, three bytes such as `127.0.0`.
fn prefix(text: &str) -> Result<[u8; 3], String> {
    let bytes: Result<Vec<u8>, _> = text.split('.').map(str::parse).collect();
    let prefix = bytes.ok().and_then(|bytes| bytes.try_into().ok());
    prefix.ok_or_else(|| format!("{text:?} is not an address prefix such as 127.0.0"))
}

/// The two fixture validators of `--donation-validators`, such as `51,52`: distinct numbers from
/// 0 to 52.
fn donation_validators(text: &str) -> Result<[u32; 2], String> {
    let invalid = || format!("{text:?} is not two validator numbers such as 51,52");
    let numbers: Result<Vec<u32>, _> = text.split(',').map(|part| part.trim().parse()).collect();
    let pair: [u32; 2] = numbers
        .ok()
        .and_then(|numbers| numbers.try_into().ok())
        .ok_or_else(invalid)?;
    check_donation_validators(pair, MAX_FIXTURE_VALIDATORS).map_err(|error| error.to_string())?;
    Ok(pair)
}

/// `devnet run`: the runner replaces this process; 1 with the error printed when it cannot.
fn run_scenario(dir: &Path, run: &Run) -> Result<ExitCode, DevnetError> {
    match devnet::run(dir, &run.file, &run.args)? {}
}

/// `status --json --resources`' figures: each running process tree by its `node<k>/<role>`
/// name, in bytes and milliseconds (`null` where a figure could not be read).
fn trees_json(dir: &Path, tools: &Tools) -> Result<serde_json::Value, DevnetError> {
    let tree = |used: &devnet::Resources| {
        serde_json::json!({ "rss": used.rss, "pss": used.pss, "cpuMs": used.cpu_ms,
                            "written": used.written })
    };
    let trees = devnet::resources(dir, tools)?.into_iter();
    Ok(trees.map(|(name, used)| (name, tree(&used))).collect())
}

/// `reset`: one node's state, every node's, or with `--regenerate` the whole devnet made again.
fn reset(dir: &Path, reset: &Reset, tools: &Tools) -> Result<(), DevnetError> {
    if reset.regenerate {
        if !reset.yes {
            let text =
                "reset --regenerate deletes the devnet's files and makes a new chain: pass --yes";
            return Err(DevnetError::Guard(text.to_owned()));
        }
        let made = devnet::regenerate(dir, reset.seed.as_deref(), tools)?;
        println!(
            "Made the devnet again in {}, genesis hash {}",
            dir.display(),
            made.genesis_hash
        );
        return Ok(());
    }
    let nodes = match reset.node {
        Some(node) => vec![node],
        None => devnet::Manifest::read(dir)?
            .nodes
            .iter()
            .map(|node| node.index)
            .collect(),
    };
    nodes
        .into_iter()
        .try_for_each(|node| devnet::reset(dir, node, tools))
}

/// Run `command`.
pub fn run(devnet: Devnet) -> ExitCode {
    if let DevnetCommand::Run(run) = &devnet.command {
        return run_scenario(&devnet.dir, run).unwrap_or_else(|error| crate::exit(Err(error)));
    }
    crate::exit(super::program().and_then(|binary| {
        let (ops, api) = (
            Supervisors { binary },
            LoopbackApi {
                timeout: API_TIMEOUT,
            },
        );
        let (clock, pause) = (&SystemClock, &std::thread::sleep);
        let process: Vec<(String, String)> = std::env::vars().collect();
        let tools = Tools {
            ops: &ops,
            api: &api,
            clock,
            pause,
            generator: &NetworkGenerator,
            process: &process,
        };
        devnet_command(&devnet.dir, devnet.command, &tools).map_err(|error| error.to_string())
    }))
}

fn devnet_command(dir: &Path, command: DevnetCommand, tools: &Tools) -> Result<(), DevnetError> {
    match command {
        DevnetCommand::Init(init) => {
            let options = init.options();
            let made = devnet::init(dir, &options, &NetworkGenerator, tools)?;
            let (dir, count) = (dir.display(), made.nodes.len());
            println!(
                "Created a devnet of {count} nodes in {dir}, genesis hash {}",
                made.genesis_hash
            );
        }
        DevnetCommand::Start(s) => {
            let (keep_epoch, no_wait) = (s.keep_epoch, s.no_wait);
            let options = StartOptions {
                keep_epoch,
                no_wait,
            };
            devnet::start_with(dir, &s.nodes.selection(), &options, tools)?;
        }
        DevnetCommand::Stop(s) => {
            devnet::stop(dir, &s.nodes.selection(), s.kill, tools)?;
        }
        DevnetCommand::Status(Status {
            json: true,
            resources,
        }) => {
            let mut status = devnet::status_json(dir, tools)?;
            if let (true, Some(fields)) = (resources, status.as_object_mut()) {
                fields.insert("resources".to_owned(), trees_json(dir, tools)?);
            }
            println!("{status:#}");
        }
        DevnetCommand::Status(Status { resources, .. }) => {
            let status = devnet::status(dir, tools)?;
            let rows =
                (status.nodes.iter()).flat_map(|n| std::iter::once(&n.relay).chain(&n.forger));
            print!(
                "{}",
                process_table::render(&rows.cloned().collect::<Vec<_>>())
            );
            for node in &status.nodes {
                let height = node.api.as_ref().map(|api| api.last_block.height);
                println!("{}", height_line(node.node, height));
            }
            println!("{status}");
            if resources {
                for (name, used) in devnet::resources(dir, tools)? {
                    println!("{name}: {used}");
                }
            }
        }
        DevnetCommand::Logs(l) => {
            let stream = if l.error {
                LogStream::Error
            } else {
                LogStream::File
            };
            let out = &mut std::io::stdout().lock();
            match l.follow {
                true => devnet::follow(dir, &l.nodes.selection(), stream, l.lines, out, &|| false)?,
                false => devnet::logs(dir, &l.nodes.selection(), stream, l.lines, out)?,
            }
        }
        DevnetCommand::StopNode(n) => devnet::stop_node(dir, n.node, n.role, n.kill, tools)?,
        DevnetCommand::StartNode(n) => devnet::start_node(dir, n.node, n.role, tools)?,
        DevnetCommand::RestartNode(n) => devnet::restart_node(dir, n.node, n.role, n.kill, tools)?,
        DevnetCommand::Reset(r) => reset(dir, &r, tools)?,
        DevnetCommand::Wait(w) => {
            let timeout = Duration::from_secs(w.timeout);
            println!(
                "height {}",
                devnet::wait(dir, w.height, w.node, timeout, tools)?
            );
        }
        DevnetCommand::Env(n) => {
            for (name, value) in devnet::env(dir, n.node)? {
                println!("{}={}", name.to_string_lossy(), value.to_string_lossy());
            }
        }
        DevnetCommand::Run(r) => return run_scenario(dir, &r).map(|_| ()),
        DevnetCommand::MilestoneAppend(a) => {
            let reached = devnet::milestone_append(dir, &a.nodes, &a.entry)?;
            println!("Added the entry to the milestones of {reached} nodes");
        }
    }
    Ok(())
}

/// Node `node`'s line in `status`: its relay's height, or `unknown` when its API did not answer.
fn height_line(node: u32, height: Option<u32>) -> String {
    match height {
        Some(height) => format!("node{node}: height {height}"),
        None => format!("node{node}: height unknown"),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct Line {
        #[command(flatten)]
        init: Init,
    }

    fn init(flags: &[&str]) -> Result<InitOptions, clap::Error> {
        let line = Line::try_parse_from(std::iter::once("init").chain(flags.iter().copied()))?;
        Ok(line.init.options())
    }

    #[test]
    fn the_donation_validators_are_none_unless_named() {
        assert_eq!(init(&[]).unwrap().donation_validators, None);
        assert_eq!(
            init(&["--donation-validators", "51,52"])
                .unwrap()
                .donation_validators,
            Some([51, 52])
        );
        assert_eq!(donation_validators(" 3 , 40 "), Ok([3, 40]));
    }

    #[test]
    fn rounds_are_counted_by_height_unless_the_switch_is_given() {
        assert!(!init(&[]).unwrap().rounds_by_slot);
        assert!(init(&["--rounds-by-slot"]).unwrap().rounds_by_slot);
        // The flag takes no value.
        assert!(init(&["--rounds-by-slot", "true"]).is_err());
    }

    #[test]
    fn the_finality_fields_are_not_lifted_unless_the_switch_is_given() {
        assert!(!init(&[]).unwrap().fields_from);
        assert!(!init(&["--rounds-by-slot"]).unwrap().fields_from);
        // The flag alone is parsed; `init` judges that it needs `--rounds-by-slot`.
        assert!(init(&["--fields-from"]).unwrap().fields_from);
        let given = init(&["--rounds-by-slot", "--fields-from"]).unwrap();
        assert!(given.rounds_by_slot && given.fields_from);
        // The flag takes no value.
        assert!(init(&["--fields-from", "true"]).is_err());
    }

    #[test]
    fn the_seats_are_dealt_evenly_unless_a_split_is_given() {
        assert_eq!(init(&[]).unwrap().seat_split, None);
        let split = init(&["--seat-split", "17,10,9,9,8"]).unwrap().seat_split;
        assert_eq!(split, Some(vec![17, 10, 9, 9, 8]));
        assert_eq!("53".parse(), Ok(SeatSplit(vec![53])));
        assert_eq!(" 3 , 50 ".parse(), Ok(SeatSplit(vec![3, 50])));
    }

    #[test]
    fn a_milestone_entry_is_none_unless_named_and_may_be_given_again() {
        assert!(init(&[]).unwrap().milestone_entries.is_empty());
        let one = init(&["--milestone-entry", "54:protocolVersion=2"]).unwrap();
        assert_eq!(one.milestone_entries.len(), 1);
        assert_eq!(one.milestone_entries[0].height, 54);
        assert_eq!(one.milestone_entries[0].key, "protocolVersion");
        let two = init(&[
            "--milestone-entry",
            "54:protocolVersion=2",
            "--milestone-entry",
            "54:blockTime=8",
        ])
        .unwrap();
        assert_eq!(two.milestone_entries.len(), 2);
    }

    #[test]
    fn a_milestone_entry_at_height_1_is_read_and_left_for_init_to_judge() {
        let one = init(&["--milestone-entry", "1:finality.fieldsFrom=true"]).unwrap();
        assert_eq!(one.milestone_entries.len(), 1);
        assert_eq!(one.milestone_entries[0].height, 1);
        assert_eq!(one.milestone_entries[0].key, "finality.fieldsFrom");
        assert!(!one.rounds_by_slot);
    }

    #[test]
    fn a_milestone_entry_that_is_not_height_key_and_value_is_refused() {
        for text in [
            "",
            "54",
            "54:protocolVersion",
            "x:protocolVersion=2",
            "0:protocolVersion=2",
        ] {
            assert!(init(&["--milestone-entry", text]).is_err(), "{text:?}");
        }
    }

    #[test]
    fn a_node_option_is_none_unless_named_and_may_be_given_again_for_every_node_or_one() {
        assert!(init(&[]).unwrap().node_options.is_empty());
        let given = init(&[
            "--node-option",
            "p2p.minimumNetworkReach=3",
            "--node-option",
            "2:p2p.rateLimit=7",
        ])
        .unwrap();
        assert_eq!(given.node_options.len(), 2);
        assert_eq!(given.node_options[0].node, None);
        assert_eq!(given.node_options[1].node, Some(2));
        assert_eq!(given.node_options[1].key, "p2p.rateLimit");
        // The key is judged by `init`, which knows the nodes' options; the shape here.
        assert!(init(&["--node-option", "p2p.noSuchOption=1"]).is_ok());
        for text in [
            "",
            "p2p.rateLimit",
            "x:p2p.rateLimit=7",
            "0:p2p.rateLimit=7",
        ] {
            assert!(init(&["--node-option", text]).is_err(), "{text:?}");
        }
    }

    #[test]
    fn a_seat_split_that_is_not_numbers_of_seats_is_refused() {
        for text in [
            "",
            "5,",
            ",5",
            "1,,2",
            "a",
            "1;2",
            "-1,2",
            "+5",
            "0",
            "54",
            "17,10,9,9,0",
            "1,2,99",
            "4294967296",
        ] {
            assert!(text.parse::<SeatSplit>().is_err(), "{text:?}");
            assert!(init(&["--seat-split", text]).is_err(), "{text:?}");
        }
        let refused = "17,10,54".parse::<SeatSplit>().unwrap_err();
        assert!(refused.contains("54"), "{refused}");
    }

    #[test]
    fn a_pair_that_is_not_two_distinct_fixture_validators_is_refused() {
        for text in [
            "", "5", "1,2,3", "7,7", "0,53", "a,b", "-1,2", "1,,2", "1;2",
        ] {
            assert!(donation_validators(text).is_err(), "{text:?}");
            assert!(init(&["--donation-validators", text]).is_err(), "{text:?}");
        }
        let refused = donation_validators("7,7").unwrap_err();
        assert!(refused.contains("donation validators"), "{refused}");
    }

    #[derive(Debug, Parser)]
    struct Append {
        #[command(flatten)]
        append: MilestoneAppend,
    }

    fn append(flags: &[&str]) -> Result<MilestoneAppend, clap::Error> {
        let line = Append::try_parse_from(std::iter::once("append").chain(flags.iter().copied()))?;
        Ok(line.append)
    }

    #[test]
    fn the_release_writer_takes_the_nodes_and_the_entry_file() {
        let given = append(&["--nodes", "1,3,4", "--entry", "entry.json"]).unwrap();
        assert_eq!(given.nodes, [1, 3, 4]);
        assert_eq!(given.entry, PathBuf::from("entry.json"));
        // Both flags are needed, and a node is a number.
        assert!(append(&["--entry", "entry.json"]).is_err());
        assert!(append(&["--nodes", "1"]).is_err());
        assert!(append(&["--nodes", "a", "--entry", "entry.json"]).is_err());
        assert!(append(&["--nodes", "1,,2", "--entry", "entry.json"]).is_err());
    }

    #[test]
    fn the_status_prints_each_height_as_a_number() {
        assert_eq!(height_line(3, Some(3)), "node3: height 3");
        assert_eq!(height_line(2, None), "node2: height unknown");
    }
}
