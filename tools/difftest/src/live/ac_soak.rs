//! What AC-SOAK plans and judges: five rounds with the full mix at an average of 20 or more
//! transactions a block, two forger restarts and one relay restart, memory read every block.
//!
//! The run (`recipes/ac-stage/ac-soak.json`) is the stage's one run at the cap of 5 rounds. Each
//! restart is followed by a full round in which the restarted process's validators attest again
//! before the next one. The judges take what the run read (the memory of each process once a
//! block, the transactions of each block, the restarts as they happened) and say what held; they
//! read no node.

use std::collections::BTreeMap;

use super::ac_ladder::Finding;
use super::rules;
use crate::scenario_id::ac_catalog::SEATS;

/// The rounds of the run.
pub const ROUNDS: u32 = 5;

/// The fewest transactions a block, on average.
pub const MIN_TX_PER_BLOCK: f64 = 20.0;

/// The most memory may grow across a stretch of one process, in percent.
pub const MAX_GROWTH_PERCENT: f64 = 25.0;

/// The blocks after a start that are not counted (a process warms its caches up).
pub const WARM_UP_BLOCKS: usize = 5;

/// The fewest samples a stretch must hold to be judged.
pub const MIN_STRETCH: usize = 20;

/// Which process of a node a restart touches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The relay.
    Relay,
    /// The forger.
    Forger,
}

/// A planned restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Restart {
    /// The node, from 1.
    pub node: u32,
    /// The process.
    pub part: Part,
    /// The round the restart is in.
    pub round: u32,
    /// The height at which the process is stopped (10 blocks into the round).
    pub height: u32,
}

impl Restart {
    /// The last height of the round that follows the restart, in which its validators attest again.
    pub fn attest_until(&self) -> u32 {
        rules::last_height(self.round + 1, SEATS)
    }
}

/// The restarts of the run: forgers of nodes 2 and 4 and the relay of node 3, one in each of
/// rounds 2, 3 and 4, 10 blocks into the round, each followed by a full round.
pub fn restart_plan() -> [Restart; 3] {
    let at = |node, part, round| Restart {
        node,
        part,
        round,
        height: rules::first_height(round, SEATS) + 10,
    };
    [
        at(2, Part::Forger, 2),
        at(3, Part::Relay, 3),
        at(4, Part::Forger, 4),
    ]
}

/// The average transactions a block over the blocks given.
pub fn average_tx(per_block: &[u32]) -> f64 {
    if per_block.is_empty() {
        return 0.0;
    }
    per_block.iter().map(|n| f64::from(*n)).sum::<f64>() / per_block.len() as f64
}

/// The median of a slice (the lower middle for an even length).
pub fn median(values: &[u64]) -> u64 {
    let mut v = values.to_vec();
    v.sort_unstable();
    v.get(v.len().saturating_sub(1) / 2).copied().unwrap_or(0)
}

/// The growth in percent of the last quarter of `samples` over the first quarter, after the
/// warm-up, by medians; `None` when the stretch is too short to judge.
pub fn stretch_growth(samples: &[u64]) -> Option<f64> {
    let body = samples.get(WARM_UP_BLOCKS..)?;
    if body.len() < MIN_STRETCH {
        return None;
    }
    let quarter = body.len() / 4;
    let first = median(&body[..quarter]);
    let last = median(&body[body.len() - quarter..]);
    if first == 0 {
        return None;
    }
    Some((last as f64 - first as f64) * 100.0 / first as f64)
}

/// One process's memory by height, in bytes.
pub type Series = Vec<(u32, u64)>;

/// Cut `series` at the heights where the process was restarted: the stretches between starts.
pub fn stretches(series: &[(u32, u64)], restarts: &[u32]) -> Vec<Vec<u64>> {
    let mut out: Vec<Vec<u64>> = vec![Vec::new()];
    let mut cuts = restarts.to_vec();
    cuts.sort_unstable();
    let mut next = 0;
    for (height, bytes) in series {
        while next < cuts.len() && *height > cuts[next] {
            out.push(Vec::new());
            next += 1;
        }
        out.last_mut().expect("one stretch").push(*bytes);
    }
    out
}

/// The judge of memory: each process, each stretch between its starts, grows at most 25 percent
/// by the medians of its first and last quarter, and the last stretch ends no more than 25
/// percent above where the first began. `restarts` names the heights at which each process was
/// restarted (by process name); a stretch too short to judge is a failure, not a pass.
pub fn judge_memory(
    series: &BTreeMap<String, Series>,
    restarts: &BTreeMap<String, Vec<u32>>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for (name, samples) in series {
        let cuts = restarts.get(name).cloned().unwrap_or_default();
        let parts = stretches(samples, &cuts);
        let mut worst: Option<f64> = None;
        let mut short = 0;
        for part in &parts {
            match stretch_growth(part) {
                Some(g) => worst = Some(worst.map_or(g, |w: f64| w.max(g))),
                None => short += 1,
            }
        }
        let across = match (
            parts.first().and_then(|p| p.get(WARM_UP_BLOCKS..)),
            parts.last(),
        ) {
            (Some(first), Some(last))
                if first.len() >= MIN_STRETCH && last.len() >= MIN_STRETCH =>
            {
                let a = median(&first[..first.len() / 4]);
                let b = median(&last[last.len() - last.len() / 4..]);
                (a > 0).then(|| (b as f64 - a as f64) * 100.0 / a as f64)
            }
            _ => None,
        };
        let ok = short == 0
            && worst.is_some_and(|w| w <= MAX_GROWTH_PERCENT)
            && across.is_some_and(|a| a <= MAX_GROWTH_PERCENT);
        out.push(Finding::new(
            &format!("soak-memory-{name}"),
            ok,
            format!(
                "{} stretches, {short} too short to judge, worst growth {} percent, across the run {} percent, limit {MAX_GROWTH_PERCENT}",
                parts.len(),
                worst.map_or("none".to_owned(), |w| format!("{w:.1}")),
                across.map_or("none".to_owned(), |a| format!("{a:.1}")),
            ),
        ));
    }
    if series.is_empty() {
        out.push(Finding::new(
            "soak-memory",
            false,
            "no process was sampled".to_owned(),
        ));
    }
    out
}

/// What the run read besides memory.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SoakFacts {
    /// The transactions of each block of the run, from height 1.
    pub tx_per_block: Vec<u32>,
    /// Whether any node left the others' tips.
    pub forked: bool,
    /// Whether any node stopped on an invariant.
    pub invariant_stop: bool,
    /// Whether every restarted process passed restart equality.
    pub restart_equal: bool,
    /// The validators of each restarted process that attested in the round after its restart, with
    /// the seats the process holds, in the order of [`restart_plan`].
    pub attested_after: Vec<(u32, u32)>,
    /// The disk bytes the stores held at the end and the open escrow entries then, for the record.
    pub disk_bytes_per_entry: Option<f64>,
    /// The height of the last block read.
    pub end_height: u32,
}

/// The judge of the run besides memory.
pub fn judge_run(f: &SoakFacts) -> Vec<Finding> {
    let avg = average_tx(&f.tx_per_block);
    let plan = restart_plan();
    let attested = f.attested_after.len() == plan.len()
        && f.attested_after
            .iter()
            .all(|(attested, seats)| attested == seats && *seats > 0);
    let mut out = vec![
        Finding::new(
            "soak-no-fork",
            !f.forked,
            "no node left the others' tips".to_owned(),
        ),
        Finding::new(
            "soak-no-invariant-stop",
            !f.invariant_stop,
            "no node stopped on an invariant".to_owned(),
        ),
        Finding::new(
            "soak-restart-equality",
            f.restart_equal,
            "every restarted process passed restart equality".to_owned(),
        ),
        Finding::new(
            "soak-rate",
            avg >= MIN_TX_PER_BLOCK,
            format!(
                "{avg:.1} transactions a block on average over {} blocks, at least {MIN_TX_PER_BLOCK}",
                f.tx_per_block.len()
            ),
        ),
        Finding::new(
            "soak-attest-after-restart",
            attested,
            format!(
                "attested after the restarts (validators, seats) {:?}",
                f.attested_after
            ),
        ),
        Finding::new(
            "soak-length",
            f.end_height == rules::end_height(ROUNDS, SEATS),
            format!(
                "the run read to height {}, expected {}",
                f.end_height,
                rules::end_height(ROUNDS, SEATS)
            ),
        ),
    ];
    // The disk figure is recorded, never judged: the line says RECORD and counts as a pass of its row.
    out.push(Finding::new(
        "soak-disk-per-entry",
        f.disk_bytes_per_entry.is_some(),
        match f.disk_bytes_per_entry {
            Some(b) => format!("RECORD {b:.0} bytes per open escrow entry"),
            None => "not recorded".to_owned(),
        },
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::super::ac_ladder::{StageRecipe, StageRun, all_held, default_dir};
    use super::*;

    fn flat(len: usize, bytes: u64) -> Series {
        (1..=len as u32).map(|h| (h, bytes)).collect()
    }

    #[test]
    fn the_restarts_fall_in_rounds_2_3_and_4_and_each_is_followed_by_a_full_round() {
        let plan = restart_plan();
        assert_eq!(plan.map(|r| r.height), [64, 117, 170]);
        assert_eq!(
            plan.map(|r| r.part),
            [Part::Forger, Part::Relay, Part::Forger]
        );
        let end = rules::end_height(ROUNDS, SEATS);
        for r in plan {
            assert!(r.attest_until() <= end, "{r:?}");
            assert!(
                r.attest_until() - r.height >= SEATS,
                "a full round after the restart: {r:?}"
            );
        }
        assert_eq!(plan.iter().filter(|r| r.part == Part::Forger).count(), 2);
    }

    #[test]
    fn the_recipe_holds_the_figures_of_the_constants() {
        let recipe = StageRecipe::load(&default_dir(), StageRun::Soak).unwrap();
        let get = |k: &str| recipe.limits.get(k).and_then(|v| v.as_u64()).unwrap();
        assert_eq!(get("min_tx_per_block") as f64, MIN_TX_PER_BLOCK);
        assert_eq!(get("max_memory_growth_percent") as f64, MAX_GROWTH_PERCENT);
        assert_eq!(get("forger_restarts"), 2);
        assert_eq!(get("relay_restarts"), 1);
        assert_eq!(recipe.run.rounds(), ROUNDS);
    }

    #[test]
    fn a_flat_series_passes_and_a_growing_one_fails() {
        let mut series = BTreeMap::new();
        series.insert("n1-relay".to_owned(), flat(265, 100_000_000));
        let findings = judge_memory(&series, &BTreeMap::new());
        assert!(all_held(&findings), "{findings:?}");
        let grown: Series = (1..=265u32)
            .map(|h| (h, 100_000_000 + u64::from(h) * 500_000))
            .collect();
        series.insert("n2-forger".to_owned(), grown);
        let findings = judge_memory(&series, &BTreeMap::new());
        let failed: Vec<&str> = findings
            .iter()
            .filter(|f| !f.ok)
            .map(|f| f.name.as_str())
            .collect();
        assert_eq!(failed, ["soak-memory-n2-forger"], "{findings:?}");
    }

    #[test]
    fn a_restart_cuts_the_series_so_the_fresh_process_does_not_hide_a_leak() {
        // Before the restart the process leaks 50 percent; after it, it is flat and low.
        let mut s: Series = (1..=100u32)
            .map(|h| (h, 100_000_000 + u64::from(h) * 500_000))
            .collect();
        s.extend((101..=265u32).map(|h| (h, 60_000_000)));
        let mut series = BTreeMap::new();
        series.insert("n2-forger".to_owned(), s);
        let uncut = judge_memory(&series, &BTreeMap::new());
        assert!(
            !all_held(&uncut) || uncut[0].detail.contains("across the run"),
            "{uncut:?}"
        );
        let mut cuts = BTreeMap::new();
        cuts.insert("n2-forger".to_owned(), vec![100]);
        let cut = judge_memory(&series, &cuts);
        assert!(
            !all_held(&cut),
            "the leak before the restart is judged by itself: {cut:?}"
        );
        assert!(cut[0].detail.contains("2 stretches"));
    }

    #[test]
    fn a_stretch_too_short_to_judge_is_a_failure_not_a_pass() {
        let mut series = BTreeMap::new();
        series.insert("n1-relay".to_owned(), flat(15, 1));
        assert!(!all_held(&judge_memory(&series, &BTreeMap::new())));
        assert!(!all_held(&judge_memory(&BTreeMap::new(), &BTreeMap::new())));
    }

    #[test]
    fn the_rate_the_restarts_the_forks_and_the_length_are_judged() {
        let facts = SoakFacts {
            tx_per_block: vec![22; 265],
            forked: false,
            invariant_stop: false,
            restart_equal: true,
            attested_after: vec![(11, 11), (10, 10), (10, 10)],
            disk_bytes_per_entry: Some(412.0),
            end_height: 265,
        };
        assert!(all_held(&judge_run(&facts)));
        let mut slow = facts.clone();
        slow.tx_per_block = vec![19; 265];
        assert_eq!(judge_run(&slow).iter().filter(|f| !f.ok).count(), 1);
        let mut silent = facts.clone();
        silent.attested_after[1] = (9, 10);
        assert!(!all_held(&judge_run(&silent)));
        let mut short = facts;
        short.end_height = 212;
        assert!(!all_held(&judge_run(&short)));
        assert_eq!(average_tx(&[]), 0.0);
    }

    #[test]
    fn the_median_of_a_series_and_the_growth_of_a_stretch() {
        assert_eq!(median(&[3, 1, 2]), 2);
        assert_eq!(median(&[]), 0);
        let s: Vec<u64> = std::iter::repeat_n(100, 10)
            .chain(std::iter::repeat_n(100, 30))
            .collect();
        assert_eq!(stretch_growth(&s), Some(0.0));
        assert_eq!(stretch_growth(&s[..10]), None);
    }
}
