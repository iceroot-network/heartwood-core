//! The two-tip plans at the state level (`difftest fin-lockstep twotip --plan F`): the plan files of
//! `scenarios/fin-twotip` run as chains of the state machine instead of plain headers.
//!
//! A plan (`super::tree::TwotipPlan`) becomes a lockstep chain of 53 seats and the plan's rounds that
//! enforces finality from height 2 with an election check every round (the gate devnets' cadence) and
//! the jail and withheld lengths at their defaults (8 election checks, 128 rounds). The plan's numbers
//! are read as at the header level: a two-tip's producer is the forging index of its slot plus one, and
//! the voters are the genesis positions that forge (the others are down for the whole chain). The state
//! machine leads; a second state machine follows and is restarted by a replay at every round start.
//!
//! In each two-tip slot the producer signs a second block with the leader's own production path (a legal
//! double sign: nothing is edited), one node's view of the held tree decides where the chain goes, and
//! the `EVIDENCE` of the pair, built with the production builder, is a candidate of the blocks after it
//! (`super::slots`). The run is then judged twice: the view's records against the reference's views
//! (`twotip_compare.py`: the tally, the rules, the pair and its contradiction, the fork choice, the
//! demotion and the re-selection, each made header's fields), and the chain against the reference's
//! judge (`ref_check.py`: the chain's rounds, rewards and finality fields, the evidence verdicts, the
//! jail at every round start, the withheld share, the economics hash and the supply counters).

use std::collections::BTreeMap;

use super::entry_keys::EntryKeys;
use super::fin_scenario::{
    ReferenceReport, judge_against_reference, leader_parameter_differences, revert_and_replay,
    rust_led_engines,
};
use super::slots::{Down, SlotPlan, SlotRun, run_slots_mutated};
use super::tree::{self, Mutation, TwotipPlan};
use crate::n1::Res;
use crate::n1::mapping::SEATS;

/// The finality keys of a two-tip plan's chain: enforced from height 2, an election check every
/// round.
pub const KEYS: [&str; 3] = [
    "1:finality.fieldsFrom=true",
    "1:finality.rulesFrom=true",
    "1:finality.electionCheckRounds=1",
];

/// The keys of [`KEYS`].
pub fn keys() -> Res<EntryKeys> {
    EntryKeys::parse(&KEYS.iter().map(|k| (*k).to_owned()).collect::<Vec<_>>())
}

/// The lockstep chain of `plan`: 53 seats only (the lockstep producer seats the 53 genesis validators).
pub fn state_plan(plan: &TwotipPlan) -> Res<SlotPlan> {
    if u32::from(plan.seats) != SEATS {
        return Err(format!(
            "{}: {} seats; the state level runs the 53 seats of the lockstep chain",
            plan.id, plan.seats
        ));
    }
    let end = plan.rounds * SEATS;
    let down: Vec<Down> = (1..=SEATS)
        .filter(|p| !plan.forges(*p))
        .map(|p| Down {
            validator: format!("v{p}"),
            from: 1,
            to: end - 1,
        })
        .collect();
    let slots = SlotPlan {
        name: plan.id.to_lowercase(),
        seed: format!("fin-twotip-{}", plan.id.to_lowercase()),
        rounds: plan.rounds,
        accounts: Vec::new(),
        intents: Vec::new(),
        // the transfer of height 2 pays a genesis wallet the amount the scenario files pay their accounts
        funding: BTreeMap::from([("wallet2".to_owned(), 1_000_000_000_000)]),
        down,
        silent: Vec::new(),
        twotips: plan.twotips.clone(),
        recoveries: Vec::new(),
    };
    slots.check()?;
    Ok(slots)
}

/// What a state-level two-tip run shows.
#[derive(Debug, Clone)]
pub struct TwotipStateReport {
    /// The chain.
    pub run: SlotRun,
    /// The reference's judgement of the chain.
    pub reference: ReferenceReport,
    /// The counts of the view's records.
    pub view: tree::Counts,
}

impl TwotipStateReport {
    /// The line of the run.
    pub fn summary(&self) -> String {
        let c = &self.reference.counts;
        let n = |k: &str| c.get(k).copied().unwrap_or(0);
        let kinds: Vec<String> = self
            .view
            .pairs
            .iter()
            .map(|k| k.clone().unwrap_or_else(|| "none".to_owned()))
            .collect();
        let reverted: u64 = self.view.demotions.iter().map(|(n, _)| n).sum();
        let finalized = self
            .run
            .blocks
            .last()
            .and_then(|b| b.finality)
            .map_or(0, |f| f.finalized);
        format!(
            "{} blocks, {} pairs ({}), {} demotions ({} blocks taken back), {} evidence carried, {} refused, {} withheld blocks, {} headers refused by the reference, finalized {finalized}",
            self.run.blocks.len(),
            kinds.len(),
            kinds.join(", "),
            self.view.demotions.len(),
            reverted,
            n("evidence_applied"),
            n("evidence_refused"),
            n("withheld_blocks"),
            n("headers_refused"),
        )
    }
}

/// Run `plan` at the state level with the view changed by `mutation`, judge the chain and the view's
/// records against the reference, and take the last blocks back and replay them.
pub fn run_twotip_state(plan: &TwotipPlan, mutation: Mutation) -> Res<TwotipStateReport> {
    let slots = state_plan(plan)?;
    let keys = keys()?;
    let mut engines = rust_led_engines(&keys);
    let run = run_slots_mutated(&mut engines, &slots, mutation)?;
    let twotip = run
        .twotip
        .as_ref()
        .ok_or("the run holds no two-tip facts")?;
    tree::compare_run(&twotip.tree).map_err(|e| format!("the view: {e}"))?;
    let reference = judge_against_reference(&run)?;
    let parameters = leader_parameter_differences(&run);
    if !parameters.is_empty() {
        return Err(parameters.join("; "));
    }
    let since_restart = run
        .blocks
        .iter()
        .filter(|b| b.height > run.restarted_at)
        .count();
    revert_and_replay(&mut engines, &run, since_restart.min(7))?;
    let view = tree::counts(&twotip.tree);
    Ok(TwotipStateReport {
        run,
        reference,
        view,
    })
}

/// [`run_twotip_state`] as the node acts; the line of the run.
pub fn compare_twotip_state(plan: &TwotipPlan) -> Res<String> {
    Ok(run_twotip_state(plan, Mutation::None)?.summary())
}
