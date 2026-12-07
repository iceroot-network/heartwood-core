//! The chains of the N-1 comparison (`difftest ac-n1`): drawn, stored, replayed by the previous
//! release's binary and by this one, and judged by [`crate::ac_nminus1::judge_chains`].
//!
//! - The chains are those of `difftest fin-lockstep batch`: by slot, 53 seats, a drawn plan of down
//!   validators, silent stretches, votes and key updates, made by the rules model with the state
//!   machine following, and no asset operation. They are written to the work directory in the form of the
//!   stored chains (`genesis/<name>.json`, `chains/<name>.json`) and kept: a second run reads them.
//! - The first four fifths of a milestone's chains are plain. The last fifth cross the activation: this
//!   release reads the chain with a second milestone entry that turns on the features of the milestones 1
//!   to n at a height that opens a round or lies inside one, and takes the values in force for each block
//!   from the node's round-aware rules, so the layer is made at the first block that opens a round at or
//!   above the entry. The previous release has no such entry and replays the same blocks plain: below the
//!   effective block the two must agree digest for digest, which is what a node of the previous release
//!   sees on a network that has not yet reached the entry.
//! - The previous release's side is `tools/difftest/overlay/ac_n1_replay.rs`, built in a scratch
//!   checkout of its commit by `tools/difftest/ac-n1-prev.sh`.
//!
//! - Between the entry and the effective block each crossing chain also asks the two releases' pools about one
//!   transaction of every type the entry's switches take (`nminus1_window.rs`): this release's pool through the node's
//!   own admission with the replayed state at each height of that window, the previous release's by its own binary.
//!   The judge holds the two answers equal and a refusal.

#[path = "nminus1_window.rs"]
mod window;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use heartwood_crypto::blocks::decode_block;
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::hex;
use heartwood_primitives::{ChainIdentity, Hrp, SigningContext, SigningScope};
use heartwood_state::machine::BlockInput;
use heartwood_state::milestone_values::round_rules;
use heartwood_transactions::Handlers;
use serde_json::{Map, Value, json};

use crate::ac_nminus1::{
    CHAINS, CROSSING, ChainResult, PoolSample, judge_chains, judge_pool, render_crossings,
};
use crate::activation::{Schedule, effective_block};
use crate::id_model_world::{Chain, milestone_text, tx_rules};
use crate::lockstep::fin_cmd::{drawn_plan, write_stored};
use crate::lockstep::id::{Engine, StateEngine};
use crate::lockstep::slots::run_slots;
use crate::n1::Res;
use crate::n1::bridge::Bridge;

/// What a run was asked.
#[derive(Debug, Clone)]
pub struct Options {
    /// The milestone (1 to 4): its crossing chains turn on the features of the milestones 1 to this.
    pub ac: u8,
    /// How many chains (the gate asks for [`CHAINS`]).
    pub chains: usize,
    /// The seed of the drawn plans.
    pub seed: String,
    /// The rounds of each chain (at most 5).
    pub rounds: u32,
    /// Where the stored chains are kept.
    pub work: PathBuf,
    /// The previous release's replayer.
    pub prev_bin: PathBuf,
}

/// A stored chain, read back.
struct Stored {
    name: String,
    genesis_path: PathBuf,
    chain_path: PathBuf,
    genesis: Value,
    wires: Vec<Vec<u8>>,
}

impl Stored {
    fn read(work: &Path, name: &str) -> Res<Stored> {
        let genesis_path = work.join("genesis").join(format!("{name}.json"));
        let chain_path = work.join("chains").join(format!("{name}.json"));
        let read = |path: &Path| -> Res<Value> {
            let text =
                std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
        };
        let genesis = read(&genesis_path)?;
        let chain = read(&chain_path)?;
        let wires = chain["blocks"]
            .as_array()
            .ok_or("no blocks in the chain file")?
            .iter()
            .map(|wire| {
                hex::decode(wire.as_str().ok_or("a block is not text")?)
                    .map_err(|_| "a block is not hex".to_owned())
            })
            .collect::<Res<Vec<_>>>()?;
        Ok(Stored {
            name: name.to_owned(),
            genesis_path,
            chain_path,
            genesis,
            wires,
        })
    }

    fn ceremony(&self) -> Res<[u8; 32]> {
        hex::decode_array::<32>(
            self.genesis["ceremony_id"]
                .as_str()
                .ok_or("no ceremony_id in the genesis file")?,
        )
        .map_err(|_| "the ceremony id".to_owned())
    }

    fn genesis_block(&self) -> Res<Vec<u8>> {
        hex::decode(self.genesis["block"].as_str().ok_or("no genesis block")?)
            .map_err(|_| "the genesis block is not hex".to_owned())
    }

    fn chain_id(&self) -> Res<u64> {
        self.genesis["config"]["chain_id"]
            .as_u64()
            .ok_or_else(|| "no chain_id".to_owned())
    }

    /// `blockTime` of the chain's first entry.
    fn block_time(&self) -> Res<u32> {
        self.genesis["config"]["block_time"]
            .as_u64()
            .and_then(|t| u32::try_from(t).ok())
            .filter(|t| *t > 0)
            .ok_or_else(|| "no block_time".to_owned())
    }

    /// The height and slot of each block after the genesis block.
    fn places(&self) -> Res<Vec<(u32, u32)>> {
        let block_time = self.genesis["config"]["block_time"]
            .as_u64()
            .and_then(|t| u32::try_from(t).ok())
            .filter(|t| *t > 0)
            .ok_or("no block_time")?;
        self.wires
            .iter()
            .map(|wire| {
                let block = decode_block(wire, |version, _| version == 1, false)
                    .map_err(|e| format!("a stored block: {}", e.code()))?;
                Ok((block.header.height, block.header.timestamp / block_time))
            })
            .collect()
    }
}

/// Make the chain `index` of the run (or find it in the work directory) and give its name.
fn make_chain(opts: &Options, index: usize) -> Res<String> {
    let plan = drawn_plan(&opts.seed, index, opts.rounds)?;
    let name = plan.name.clone();
    let have = |sub: &str| opts.work.join(sub).join(format!("{name}.json")).is_file();
    if have("genesis") && have("chains") {
        return Ok(name);
    }
    let mut engines: Vec<Box<dyn Engine>> = vec![
        Box::new(Bridge::start_by_slot()?),
        Box::new(StateEngine::by_slot()),
    ];
    let run = run_slots(&mut engines, &plan)?;
    write_stored(&run, &opts.work)?;
    Ok(name)
}

/// The milestone whose switches the second entry of a chain can carry: `ac`, or 2 for a chain whose first
/// entry does not set `finality.rulesFrom`, since the hash-lock and swap switches need it (the loader
/// refuses them otherwise) and the chains of the lockstep plan are not enforced.
pub fn entry_milestone(ac: u8, first: &Value) -> u8 {
    if first.get("finality.rulesFrom").and_then(Value::as_bool) == Some(true) {
        ac
    } else {
        ac.min(2)
    }
}

/// The second entry of a crossing chain: the switches of the milestones 1 to [`entry_milestone`] and their
/// parameters, at `height`, with the surcharges of the production defaults under the values the chain's
/// own first entry has for the operations it already prices.
pub fn crossing_entry(ac: u8, height: u32, first: &Value) -> Res<Value> {
    let ac = entry_milestone(ac, first);
    let text = crate::subjects::assets_apply::rule_file(None)
        .map_err(|e| format!("the template of the asset release's entry: {e:?}"))?;
    let file: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let template = &file["milestones"][0];
    let mut entry = Map::new();
    entry.insert("height".to_owned(), json!(height));
    for (key, from) in [
        ("seedbed.assets", 1),
        ("seedbed.timeLocks", 2),
        ("seedbed.htlc", 3),
        ("seedbed.swaps", 4),
        ("timeLocks.maxEntries", 2),
        ("timeLocks.minEntryWholeUnits", 2),
        ("htlc.minLockBlocks", 3),
    ] {
        if ac >= from
            && let Some(value) = template.get(key)
        {
            entry.insert(key.to_owned(), value.clone());
        }
    }
    let mut addon = template["dynamicFees.addonBytes"]
        .as_object()
        .cloned()
        .ok_or("the template has no surcharges")?;
    for (name, bytes) in first["dynamicFees.addonBytes"]
        .as_object()
        .into_iter()
        .flatten()
    {
        addon.insert(name.clone(), bytes.clone());
    }
    entry.insert("dynamicFees.addonBytes".to_owned(), Value::Object(addon));
    Ok(Value::Object(entry))
}

/// What this release shows of one chain.
struct Current {
    digests: Vec<String>,
    /// The round of each block's opening: the heights of the blocks that open a round.
    openers: Vec<u32>,
    effective: Option<u32>,
    /// What this release's pool answered to the kinds of the entry's types at each height of the window, and the
    /// transactions that were asked (empty without an entry).
    window: window::Window,
    kinds: Vec<window::Kind>,
}

/// Replay `stored` by this release; with `entry` the chain has that second entry and the values in force
/// for each block come from the node's round-aware rules. Without it the replay is the previous
/// release's own ([`crate::ac_n1_replay::replay`]).
fn replay_current(stored: &Stored, entry: Option<&Value>, work: &Path) -> Res<Current> {
    let ceremony = stored.ceremony()?;
    let block = stored.genesis_block()?;
    let config = &stored.genesis["config"];
    let later: Vec<Value> = entry.cloned().into_iter().collect();
    let chain =
        Chain::start_entries(config, ceremony, &block, &later).map_err(|e| e.to_string())?;
    let milestones = chain.milestones();
    let places = stored.places()?;
    let rules = round_rules(milestones, 1).map_err(|e| e.to_string())?;
    let parent = rules.round_of_block(1, 0).map_err(|e| e.to_string())?;
    let entry_at = entry.map(|entry| {
        entry["height"]
            .as_u64()
            .and_then(|h| u32::try_from(h).ok())
            .unwrap_or(0)
    });
    let effective = match entry_at {
        Some(at) => effective_block(&rules, parent, &places, at).map_err(|e| e.to_string())?,
        None => None,
    };
    let mut window = window::Window::new();
    let mut kinds = Vec::new();
    let digests = match entry {
        None => crate::ac_n1_replay::replay(&stored.genesis, &stored.wires)
            .map_err(|e| format!("{}: {e}", stored.name))?,
        Some(entry) => {
            let mut file: Value =
                serde_json::from_str(&milestone_text(config)?).map_err(|e| e.to_string())?;
            if let Some(list) = file["milestones"].as_array_mut() {
                list.push(entry.clone());
            }
            let mut schedule = Schedule::at_parent(&file.to_string(), stored.chain_id()?, 1, 0)
                .map_err(|e| format!("the schedule: {e}"))?;
            let rules = tx_rules(config)?;
            let scope = SigningScope {
                chain: ChainIdentity {
                    chain_id: stored.chain_id()?,
                    genesis_hash: *chain.tip_id().as_bytes(),
                    hrp: Hrp::Tice,
                },
                context: SigningContext::Chain,
            };
            let mut state = chain.state().clone();
            let mut digests = vec![crate::ac_n1_replay::height_digest(&state)?];
            kinds = window::new_types(milestones, &scope)?;
            let mut pool = window::open_pool(work, &stored.name)?;
            let pool_rules = window::PoolRules {
                milestones,
                scope: &scope,
            };
            let block_time = stored.block_time()?;
            for (wire, (height, slot)) in stored.wires.iter().zip(&places) {
                // The tip is the block before this one: from the entry's height up to the effective block,
                // this release's pool is asked, with the clock at the start of this block's slot.
                if let (Some(at), Some(effective)) = (entry_at, effective)
                    && (at..effective).contains(height)
                {
                    let now = slot.saturating_mul(block_time);
                    let answers =
                        window::this_release(&pool_rules, &mut state, &mut pool, now, &kinds)?;
                    window.push((*height, answers));
                }
                let block = decode_block(wire, |version, _| version == 1, false)
                    .map_err(|e| format!("a block: {}", e.code()))?;
                let transactions: Vec<Transaction<Operation>> = block
                    .transactions
                    .iter()
                    .map(|bytes| Transaction::decode(bytes, &rules))
                    .collect::<Result<_, _>>()
                    .map_err(|e| format!("height {height}: a transaction: {}", e.code()))?;
                let input = BlockInput {
                    header: &block.header,
                    id: block.id,
                    transactions: &transactions,
                };
                let params = schedule.enter(*height, *slot)?;
                let round = round_rules(milestones, *height)
                    .map_err(|e| format!("height {height}: {e}"))?;
                state
                    .apply_block_in(
                        &round,
                        &Handlers,
                        params,
                        &scope,
                        &crate::ac_n1_replay::POLICY,
                        &input,
                    )
                    .map_err(|e| format!("{}: height {height}: {e}", stored.name))?;
                digests.push(crate::ac_n1_replay::height_digest(&state)?);
            }
            digests
        }
    };
    let mut openers = Vec::new();
    let mut round = parent;
    for (height, slot) in &places {
        let number = rules
            .round_of_block(*height, *slot)
            .map_err(|e| e.to_string())?;
        if number > round {
            openers.push(*height);
        }
        round = number;
    }
    Ok(Current {
        digests,
        openers,
        effective,
        window,
        kinds,
    })
}

/// The previous release's height digests of `stored`, from its replayer.
fn replay_previous(opts: &Options, stored: &Stored) -> Res<Vec<String>> {
    let done = Command::new(&opts.prev_bin)
        .arg(&stored.genesis_path)
        .arg(&stored.chain_path)
        .output()
        .map_err(|e| format!("{}: {e}", opts.prev_bin.display()))?;
    let text = String::from_utf8_lossy(&done.stdout);
    let mut digests = Vec::new();
    for line in text.lines() {
        if let Some(error) = line.strip_prefix("ERROR ") {
            return Err(format!(
                "the previous release refused {}: {error}",
                stored.name
            ));
        }
        let (height, digest) = line
            .split_once(' ')
            .ok_or_else(|| format!("a line of the replayer: {line}"))?;
        if height.parse::<usize>().ok() != Some(digests.len() + 1) {
            return Err(format!(
                "the replayer's line {line} is not height {}",
                digests.len() + 1
            ));
        }
        digests.push(digest.to_owned());
    }
    if !done.status.success() {
        return Err(format!("the replayer exited with {}", done.status));
    }
    Ok(digests)
}

/// The previous release's pool's verdict on each of `kinds`, from its own binary (`ac-n1-pool answers`, built beside
/// its replayer), in a directory of its own under `work` that it finds empty.
fn previous_answers(opts: &Options, name: &str, kinds: &[window::Kind]) -> Res<Vec<String>> {
    let bin = opts.prev_bin.with_file_name("ac-n1-pool");
    if !bin.is_file() {
        return Err(format!(
            "the previous release's pool probe {} is not built (make nminus1 builds it with tools/difftest/ac-n1-prev.sh)",
            bin.display()
        ));
    }
    let dir = opts.work.join("pool-window-previous").join(name);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let file = dir.join("kinds.hex");
    std::fs::write(&file, window::hex_lines(kinds))
        .map_err(|e| format!("{}: {e}", file.display()))?;
    let done = Command::new(&bin)
        .arg("answers")
        .arg(dir.join("pool"))
        .arg(&file)
        .output()
        .map_err(|e| format!("{}: {e}", bin.display()))?;
    let text = String::from_utf8_lossy(&done.stdout);
    let mut lines = Vec::new();
    for line in text.lines() {
        if let Some(error) = line.strip_prefix("ERROR ") {
            return Err(format!("the previous release's pool: {error}"));
        }
        lines.push(line.to_owned());
    }
    if !done.status.success() {
        return Err(format!("the pool probe exited with {}", done.status));
    }
    if lines.len() != kinds.len() {
        return Err(format!(
            "the previous release's pool judged {} transactions of {name}, {} were asked",
            lines.len(),
            kinds.len()
        ));
    }
    Ok(lines)
}

/// The two releases' answers to the types of the entry from its height up to the effective block, as the judge
/// reads them: the height, the previous release's code and this one's, one entry per kind and height.
fn new_type_refusals(
    opts: &Options,
    name: &str,
    current: &Current,
) -> Res<Vec<(u32, String, String)>> {
    if current.window.is_empty() {
        return Ok(Vec::new());
    }
    let before = previous_answers(opts, name, &current.kinds)?;
    let mut out = Vec::new();
    for (height, answers) in &current.window {
        for (previous, now) in before.iter().zip(answers) {
            out.push((*height, previous.clone(), now.clone()));
        }
    }
    Ok(out)
}

/// The entry height of the `which`-th crossing chain of `count`: the first half of them inside a round
/// (a height that opens none, so that the layer takes effect at a later block), the others at a block that
/// opens a round, over the later rounds of the chain.
fn entry_height(which: usize, count: usize, openers: &[u32]) -> Res<u32> {
    let inside = count.div_ceil(2);
    if openers.len() < 3 {
        return Err(format!(
            "the chain has {} round starts, three are needed",
            openers.len()
        ));
    }
    let pick = |k: usize| openers[1 + k % (openers.len() - 2)];
    if which < inside {
        let at = pick(which) + 5 + u32::try_from(which).map_err(|_| "a count")?;
        if openers.contains(&at) {
            return Err("an entry inside a round fell on a round start".to_owned());
        }
        Ok(at)
    } else {
        Ok(pick(which - inside))
    }
}

/// The pool's verdicts of the base operations on each release: the probe of `overlay/ac_n1_pool.rs`, run by this
/// release in this process and by the previous release's binary (`ac-n1-pool`, built beside its replayer), each in a
/// directory of its own under `work` that it finds empty. One sample per transaction.
pub fn pool_samples(opts: &Options) -> Res<Vec<PoolSample>> {
    let bin = opts.prev_bin.with_file_name("ac-n1-pool");
    if !bin.is_file() {
        return Err(format!(
            "the previous release's pool probe {} is not built (make nminus1 builds it with tools/difftest/ac-n1-prev.sh)",
            bin.display()
        ));
    }
    let fresh = |name: &str| -> Res<PathBuf> {
        let dir = opts.work.join(name);
        if dir.exists() {
            std::fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(dir)
    };
    let current = crate::ac_n1_pool::verdicts(&fresh("pool-current")?, crate::ac_n1_pool::CASES)
        .map_err(|e| format!("this release's pool: {e}"))?;
    let done = Command::new(&bin)
        .arg(fresh("pool-previous")?)
        .output()
        .map_err(|e| format!("{}: {e}", bin.display()))?;
    let text = String::from_utf8_lossy(&done.stdout);
    let mut previous = Vec::new();
    for line in text.lines() {
        if let Some(error) = line.strip_prefix("ERROR ") {
            return Err(format!("the previous release's pool: {error}"));
        }
        previous.push(line.to_owned());
    }
    if !done.status.success() {
        return Err(format!("the pool probe exited with {}", done.status));
    }
    if previous.len() != current.len() {
        return Err(format!(
            "the previous release's pool judged {} transactions, this one {}",
            previous.len(),
            current.len()
        ));
    }
    Ok(previous
        .into_iter()
        .zip(current)
        .map(|(previous, current)| PoolSample { previous, current })
        .collect())
}

/// What the window's answers must cover, which [`judge_chains`] does not read: a crossing chain whose entry is
/// below its effective block holds, for every height of `entry..effective`, one answer per kind (the same number of
/// kinds at every height). A run that asked nothing there is no pass.
pub fn window_coverage(chains: &[ChainResult]) -> Vec<String> {
    let mut out = Vec::new();
    for chain in chains.iter().filter(|chain| chain.crossing) {
        let (Some(entry), Some(effective)) = (chain.entry_height, chain.effective_block) else {
            continue;
        };
        let heights = effective.saturating_sub(entry);
        if heights == 0 {
            continue;
        }
        let wanted = usize::try_from(heights).unwrap_or(usize::MAX);
        let asked = chain.new_type_refusals.len();
        let per_height = |at: u32| {
            (chain.new_type_refusals.iter())
                .filter(|(height, _, _)| *height == at)
                .count()
        };
        let first = per_height(entry);
        if first == 0 || asked != wanted.saturating_mul(first) {
            out.push(format!(
                "{}: {asked} answers to the new types for the {heights} heights {entry} to {}, {first} kinds at the first",
                chain.id,
                effective - 1
            ));
        } else if let Some(at) = (entry..effective).find(|at| per_height(*at) != first) {
            out.push(format!(
                "{}: height {at} holds {} answers to the new types, the first holds {first}",
                chain.id,
                per_height(at)
            ));
        }
    }
    out
}

/// The result of a run.
#[derive(Debug)]
pub struct Report {
    /// One result per chain.
    pub results: Vec<ChainResult>,
    /// The pool's verdict on each release for each transaction of the probe.
    pub pool: Vec<PoolSample>,
    /// What the judge found wrong with them.
    pub defects: Vec<String>,
}

impl Report {
    /// The report as text.
    pub fn render(&self) -> String {
        let crossing = self.results.iter().filter(|r| r.crossing).count();
        let mut out = format!(
            "ac-n1: {} chains, {} crossing; digests compared on {} heights\n",
            self.results.len(),
            crossing,
            self.results.iter().map(|r| r.previous.len()).sum::<usize>()
        );
        out.push_str(&render_crossings(&self.results));
        let agreeing = self.pool.iter().filter(|s| s.previous == s.current).count();
        let _ = writeln!(
            out,
            "ac-n1: pool verdicts on {} transactions of the base operations: {agreeing} equal on both releases ({} of them accepted)",
            self.pool.len(),
            self.pool
                .iter()
                .filter(|s| s.current.ends_with(" ok"))
                .count()
        );
        let asked: usize = (self.results.iter())
            .map(|r| r.new_type_refusals.len())
            .sum();
        let alike: usize = (self.results.iter())
            .flat_map(|r| &r.new_type_refusals)
            .filter(|(_, previous, now)| previous == now && previous == "reserved_type")
            .count();
        let _ = writeln!(
            out,
            "ac-n1: pool answers to the types the entry adds, from its height to the effective block: {asked} asked on {} crossing chains, {alike} reserved_type on both releases",
            self.results
                .iter()
                .filter(|r| !r.new_type_refusals.is_empty())
                .count()
        );
        for defect in &self.defects {
            out.push_str(&format!("FAIL {defect}\n"));
        }
        out
    }
}

/// Run the comparison of the chains of one milestone.
pub fn run(opts: &Options) -> Res<Report> {
    if !opts.prev_bin.is_file() {
        return Err(format!(
            "the previous release's replayer {} is not built (make nminus1 builds it with tools/difftest/ac-n1-prev.sh)",
            opts.prev_bin.display()
        ));
    }
    std::fs::create_dir_all(&opts.work).map_err(|e| format!("{}: {e}", opts.work.display()))?;
    let crossing = if opts.chains == CHAINS {
        CROSSING
    } else {
        opts.chains / 5
    };
    let plain_count = opts.chains - crossing;
    let mut results = Vec::new();
    let mut noted = false;
    // The plain chains are the first `plain_count` of the draw. The crossing chains are the next ones that
    // have three round starts at least (a drawn chain with a whole silent round has fewer and is passed over).
    let (mut index, mut which) = (0usize, 0usize);
    while results.len() < opts.chains {
        if index > opts.chains + 40 {
            return Err("too many drawn chains have fewer than three round starts".to_owned());
        }
        let name = make_chain(opts, index)?;
        let stored = Stored::read(&opts.work, &name)?;
        let crosses = index >= plain_count;
        let plain = replay_current(&stored, None, &opts.work)?;
        if crosses && plain.openers.len() < 3 {
            println!(
                "ac-n1: {name}: passed over, {} round starts",
                plain.openers.len()
            );
            index += 1;
            continue;
        }
        let (current, entry_at, entry_opens) = if crosses {
            let at = entry_height(which, crossing, &plain.openers)?;
            which += 1;
            let first: Value = serde_json::from_str(&milestone_text(&stored.genesis["config"])?)
                .map_err(|e| e.to_string())?;
            let entry = crossing_entry(opts.ac, at, &first["milestones"][0])?;
            if entry_milestone(opts.ac, &first["milestones"][0]) < opts.ac && !noted {
                noted = true;
                println!(
                    "ac-n1: note: the entries of the crossing chains turn on the switches of the milestones 1 to 2 only; the chains' first entry sets no finality.rulesFrom, which the hash-lock and swap switches need"
                );
            }
            let current = replay_current(&stored, Some(&entry), &opts.work)?;
            let opens = current.effective == Some(at);
            (current, Some(at), Some(opens))
        } else {
            (plain, None, None)
        };
        let previous = replay_previous(opts, &stored)?;
        let refusals = new_type_refusals(opts, &name, &current)?;
        println!(
            "ac-n1: {name}: {} heights{}",
            current.digests.len(),
            match (entry_at, current.effective) {
                (Some(at), Some(effective)) => format!(", entry {at}, effective block {effective}"),
                (Some(at), None) => format!(", entry {at}, no block takes it"),
                _ => String::new(),
            }
        );
        results.push(ChainResult {
            id: name,
            crossing: crosses,
            previous,
            current: current.digests,
            entry_height: entry_at,
            effective_block: current.effective,
            entry_opens_round: entry_opens,
            new_type_refusals: refusals,
        });
        index += 1;
    }
    let pool = pool_samples(opts)?;
    let mut defects = judge_chains(&results);
    defects.extend(window_coverage(&results));
    defects.extend(judge_pool(&pool));
    Ok(Report {
        results,
        pool,
        defects,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_entries_of_a_chain_fall_inside_a_round_for_the_first_half_and_on_a_round_start_for_the_rest()
     {
        let openers = [54, 107, 160, 213];
        let heights: Vec<u32> = (0..10)
            .map(|w| entry_height(w, 10, &openers).expect("a height"))
            .collect();
        for height in &heights[..5] {
            assert!(!openers.contains(height), "{height}");
            assert!(*height > 54);
        }
        for height in &heights[5..] {
            assert!(openers[1..].contains(height), "{height}");
        }
        assert!(entry_height(0, 10, &[54, 107]).is_err());
    }

    #[test]
    fn the_pool_probe_posts_each_case_accepts_the_valid_ones_and_refuses_the_rest_with_the_pool_s_words()
     {
        let dir = crate::scratch::ScratchDir::new("ac-n1-pool").expect("a directory");
        let lines = crate::ac_n1_pool::verdicts(dir.path(), 40).expect("the probe");
        assert_eq!(lines.len(), 40);
        assert_eq!(lines[0], "0 ok", "a valid transfer is accepted");
        assert!(lines.iter().any(|line| line.ends_with(" ok")));
        // The cases a rule refuses are refused with a reason, never an empty one.
        assert!(
            lines
                .iter()
                .filter(|line| !line.ends_with(" ok"))
                .all(|line| line
                    .split_once(' ')
                    .is_some_and(|(_, reason)| !reason.is_empty())),
            "{lines:?}"
        );
        assert!(
            lines.iter().filter(|line| !line.ends_with(" ok")).count() >= 10,
            "{lines:?}"
        );
        // The hedged signatures change the bytes and not the verdicts.
        let again = crate::scratch::ScratchDir::new("ac-n1-pool").expect("a directory");
        assert_eq!(
            crate::ac_n1_pool::verdicts(again.path(), 40).expect("the probe"),
            lines
        );
    }

    #[test]
    fn the_crossing_entry_turns_on_the_switches_of_the_milestones_up_to_its_own() {
        let first = json!({"dynamicFees.addonBytes": {"transfer": 85}});
        let two = crossing_entry(2, 60, &first).expect("an entry");
        assert_eq!(two["height"], 60);
        assert_eq!(two["seedbed.assets"], true);
        assert_eq!(two["seedbed.timeLocks"], true);
        assert!(two.get("seedbed.htlc").is_none() && two.get("seedbed.swaps").is_none());
        assert_eq!(two["dynamicFees.addonBytes"]["transfer"], 85);
        let one = crossing_entry(1, 60, &first).expect("an entry");
        assert!(one.get("seedbed.timeLocks").is_none());
        assert!(one.get("timeLocks.maxEntries").is_none());
        // A chain that does not enforce finality cannot carry the hash-lock and swap switches.
        let four = crossing_entry(4, 60, &first).expect("an entry");
        assert!(four.get("seedbed.htlc").is_none() && four.get("seedbed.swaps").is_none());
        assert_eq!(four["seedbed.timeLocks"], true);
        let enforced =
            json!({"finality.rulesFrom": true, "dynamicFees.addonBytes": {"transfer": 85}});
        let four = crossing_entry(4, 60, &enforced).expect("an entry");
        assert_eq!(four["seedbed.htlc"], true);
        assert_eq!(four["seedbed.swaps"], true);
    }

    #[test]
    fn a_crossing_chain_must_hold_an_answer_for_every_kind_at_every_height_of_its_window() {
        let answer = |height: u32| {
            (
                height,
                "reserved_type".to_owned(),
                "reserved_type".to_owned(),
            )
        };
        let mut chain = ChainResult {
            id: "c".into(),
            crossing: true,
            entry_height: Some(6),
            effective_block: Some(9),
            entry_opens_round: Some(false),
            ..ChainResult::default()
        };
        assert_eq!(
            window_coverage(std::slice::from_ref(&chain)).len(),
            1,
            "nothing asked"
        );
        chain.new_type_refusals = (6..9).flat_map(|h| [answer(h), answer(h)]).collect();
        assert!(window_coverage(std::slice::from_ref(&chain)).is_empty());
        chain.new_type_refusals.pop();
        assert_eq!(
            window_coverage(std::slice::from_ref(&chain)).len(),
            1,
            "a missing answer"
        );
        // A chain whose entry opens a round has no window.
        chain.entry_height = Some(9);
        chain.new_type_refusals.clear();
        assert!(window_coverage(&[chain]).is_empty());
    }
}
