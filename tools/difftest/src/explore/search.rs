//! The search: layers of states by number of steps, deduplicated, every step checked.

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use super::action::{Action, ActionSet, authorizations, block_actions};
use super::build::Factory;
use super::invariants::Violation;
use super::universe::{GENESIS_HEIGHT, Profile, Universe};
use super::world::{BlockVerdict, World};

/// The bounds of one exploration.
#[derive(Debug, Clone)]
pub struct Config {
    /// The most blocks above the genesis block (the plan's bound is 8).
    pub depth: u32,
    /// The most transactions in a block (the plan's bound is 2).
    pub block_actions: usize,
    /// The actions drawn from.
    pub actions: ActionSet,
    /// The test milestone.
    pub profile: Profile,
    /// Stop after this many states have been expanded (None: exhaust the bound).
    pub max_expanded: Option<u64>,
    /// Stop after this long (None: no limit).
    pub time_limit: Option<Duration>,
    /// Stop at the first violation.
    pub stop_on_violation: bool,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            depth: 8,
            block_actions: 2,
            actions: ActionSet::Full,
            profile: Profile::Rounds4,
            max_expanded: None,
            time_limit: None,
            stop_on_violation: true,
        }
    }
}

/// What an exploration found and how far it got.
#[derive(Debug, Default)]
pub struct Report {
    /// New states found, by height above the genesis block.
    pub states_by_height: BTreeMap<u32, u64>,
    /// States expanded (every enabled step tried).
    pub expanded: u64,
    /// Blocks tried.
    pub blocks_tried: u64,
    /// Blocks applied.
    pub blocks_applied: u64,
    /// Blocks refused, by the refusal code of the transaction.
    pub refusals: BTreeMap<String, u64>,
    /// The first path to each refusal code: the steps, then the refused block.
    pub refusal_examples: BTreeMap<String, Vec<String>>,
    /// Transactions in applied blocks, by kind.
    pub accepted: BTreeMap<&'static str, u64>,
    /// Reverts checked: every applied block is reverted with its undo log and compared.
    pub reverts: u64,
    /// Authorizations issued.
    pub authorizations: u64,
    /// The violations found.
    pub violations: Vec<Violation>,
    /// Whether the whole bound was searched (no limit stopped it).
    pub exhausted: bool,
    /// How long it took.
    pub elapsed: Duration,
}

impl Report {
    /// The states found in all.
    pub fn states(&self) -> u64 {
        self.states_by_height.values().sum()
    }

    /// A text for a log.
    pub fn summary(&self) -> String {
        let mut text = format!(
            "states {} (by height {:?}), expanded {}, blocks tried {} applied {} refused {}, reverts {}, authorizations {}, exhausted {}, violations {}, {:.1?}\n",
            self.states(),
            self.states_by_height,
            self.expanded,
            self.blocks_tried,
            self.blocks_applied,
            self.refusals.values().sum::<u64>(),
            self.reverts,
            self.authorizations,
            self.exhausted,
            self.violations.len(),
            self.elapsed
        );
        text.push_str(&format!("accepted by kind {:?}\n", self.accepted));
        text.push_str(&format!("refusals by code {:?}\n", self.refusals));
        for v in &self.violations {
            text.push_str(&format!(
                "VIOLATION {} {}\n  trace {:?}\n",
                v.invariant, v.detail, v.trace
            ));
        }
        text
    }
}

/// Explore from the genesis state within `config`.
pub fn run(config: &Config) -> Result<Report, String> {
    let started = Instant::now();
    let universe = Universe::new(config.profile)?;
    let factory = Factory::new(&universe);
    let actions = block_actions(config.actions);
    let auths = authorizations();
    let mut report = Report::default();
    let genesis = World::genesis(&universe)?;
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    seen.insert(genesis.key());
    let mut layer = vec![genesis];
    let top = GENESIS_HEIGHT.checked_add(config.depth).ok_or("depth")?;
    let mut limited = false;
    while !layer.is_empty() && !limited {
        let mut next_layer = Vec::new();
        'states: for world in &layer {
            if let Some(limit) = config.max_expanded
                && report.expanded >= limit
            {
                limited = true;
                break;
            }
            if config.time_limit.is_some_and(|t| started.elapsed() >= t) {
                limited = true;
                break;
            }
            report.expanded += 1;
            let mut found = |world: World, report: &mut Report, layer: &mut Vec<World>| {
                if seen.insert(world.key()) {
                    let above = world.height().saturating_sub(GENESIS_HEIGHT);
                    *report.states_by_height.entry(above).or_default() += 1;
                    // A state at the top height is counted and checked (its block was applied and
                    // reverted) but not kept: nothing is applied above it, and the authorizations
                    // it could still issue change no record, so they cannot break an invariant.
                    if world.height() < top {
                        layer.push(world);
                    }
                }
            };
            for action in &auths {
                if let Some(issued) = world.authorize(&factory, action)? {
                    report.authorizations += 1;
                    found(issued, &mut report, &mut next_layer);
                }
            }
            if world.height() >= top {
                continue;
            }
            let mut blocks: Vec<Vec<Action>> = actions.iter().map(|a| vec![*a]).collect();
            if config.block_actions >= 2 {
                for first in &actions {
                    for second in &actions {
                        blocks.push(vec![*first, *second]);
                    }
                }
            }
            for block in blocks {
                report.blocks_tried += 1;
                match world.step_block(&universe, &factory, &block)? {
                    Err((invariant, detail)) => {
                        let mut trace = world.trace.clone();
                        trace.push(format!("{block:?}"));
                        report.violations.push(Violation {
                            invariant,
                            detail,
                            trace,
                        });
                        if config.stop_on_violation {
                            break 'states;
                        }
                    }
                    Ok((_, BlockVerdict::NotEnabled)) => {}
                    Ok((_, BlockVerdict::Refused { code, .. })) => {
                        report
                            .refusal_examples
                            .entry(code.clone())
                            .or_insert_with(|| {
                                let mut trace = world.trace.clone();
                                trace.push(format!("{block:?}"));
                                trace
                            });
                        *report.refusals.entry(code).or_default() += 1;
                    }
                    Ok((applied, BlockVerdict::Applied(kinds))) => {
                        report.blocks_applied += 1;
                        report.reverts += 1;
                        for kind in kinds {
                            *report.accepted.entry(kind).or_default() += 1;
                        }
                        found(applied, &mut report, &mut next_layer);
                    }
                }
            }
        }
        if config.stop_on_violation && !report.violations.is_empty() {
            break;
        }
        layer = next_layer;
    }
    report.exhausted = !limited && report.violations.is_empty();
    report.elapsed = started.elapsed();
    Ok(report)
}
