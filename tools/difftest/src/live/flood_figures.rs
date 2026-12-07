//! The figures of a flood arm, read from the chain and the flood's reports after the run: the
//! slots missed in the settle round and in the flooded round, per hosting node, and how many blocks
//! each node's validators forged; and the requests the flood sent and how the nodes answered.
//!
//! These are records. The plan names no limit for the missed slots of a flooded round (it asks that
//! they are measured with and without sentries), so nothing here passes or fails on their number.
//! A figure that is missing does fail the run: a flood arm with no report of its flood, or a flood
//! none of whose requests was answered, measured nothing.

use std::collections::BTreeMap;

use super::checks::{ChainView, Context, Findings};
use super::exec::GRACE_MS;
use super::flood::{FloodEntry, Wave};
use super::rules;

/// What the chain shows about a flood arm.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Figures {
    /// The missed slots by round.
    pub missed_by_round: BTreeMap<u32, u32>,
    /// The missed slots by round and hosting node.
    pub missed_by_node: BTreeMap<(u32, u32), u32>,
    /// The missed slots that a flood window excuses: the slot began inside a wave in which the
    /// flood was answered, aimed at the node of the slot's validator, or within the grace that
    /// follows the wave (the same test that makes the window). Each is listed in the record.
    pub excused: Vec<Excused>,
    /// The blocks forged by the validators of each node, by round.
    pub forged_by_node: BTreeMap<(u32, u32), u32>,
    /// The blocks forged by each validator (by account address), by round.
    pub forged_by_validator: BTreeMap<(u32, String), u32>,
    /// The validators seated in each round, from the round's snapshot: a seated validator that
    /// forged nothing is listed with 0.
    pub seated_by_round: BTreeMap<u32, Vec<String>>,
    /// The slots of a flooded round in which no wave of the flood was aimed at the scheduled
    /// validator, because the flood began after the slot or ended before it.
    pub unflooded: Vec<Unflooded>,
    /// The blocks of each round.
    pub blocks_by_round: BTreeMap<u32, u32>,
}

/// A missed slot that a flood window excuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Excused {
    /// The slot.
    pub slot: u64,
    /// The height of the block that came after it.
    pub before_height: u32,
    /// The validator scheduled for it.
    pub validator: String,
    /// The node that hosts that validator.
    pub host: u32,
}

/// A slot of a flooded round that no wave of the flood covered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unflooded {
    /// The slot.
    pub slot: u64,
    /// The round it belongs to.
    pub round: u32,
    /// The validator scheduled for it.
    pub validator: String,
    /// The node that hosts that validator, when known.
    pub host: Option<u32>,
}

/// Whether `wave` makes a window over `host` at the instant `start`: the test of
/// [`super::exec::flood_windows`] and of the check on missed slots. A window reaches back one slot
/// before the wave (a slot that began that early is still being forged when the wave begins) and
/// forward by the grace; the record says so.
fn covers(wave: &Wave, host: u32, start: i64, slot_ms: i64) -> bool {
    wave.answered > 0
        && wave.hosts.contains(&host)
        && wave.from_ms - slot_ms <= start
        && start <= wave.to_ms + GRACE_MS
}

/// Read the figures from one node's chain.
pub fn of_chain(
    view: &ChainView,
    ctx: &Context,
    findings: &Findings,
    entries: &[FloodEntry],
) -> Figures {
    let mut out = Figures::default();
    let slot_ms = i64::try_from(rules::BLOCK_TIME * 1_000).unwrap_or(8_000);
    for missed in &findings.missed {
        let round = rules::round_of(missed.before_height, ctx.seats);
        *out.missed_by_round.entry(round).or_default() += 1;
        let host = missed
            .validator
            .as_ref()
            .and_then(|v| ctx.hosts.get(v))
            .copied();
        if let Some(host) = host {
            *out.missed_by_node.entry((round, host)).or_default() += 1;
            let start = ctx.epoch_ms + i64::try_from(missed.slot).unwrap_or(0) * slot_ms;
            let in_wave = entries
                .iter()
                .flat_map(|e| &e.report.waves)
                .any(|w| covers(w, host, start, slot_ms));
            if let (true, Some(validator)) = (in_wave, &missed.validator) {
                out.excused.push(Excused {
                    slot: missed.slot,
                    before_height: missed.before_height,
                    validator: validator.clone(),
                    host,
                });
            }
        }
    }
    for block in view.blocks.range(2..).map(|(_, b)| b) {
        *out.blocks_by_round.entry(block.round).or_default() += 1;
        *out.forged_by_validator
            .entry((block.round, block.producer.clone()))
            .or_default() += 1;
        if let Some(host) = ctx.hosts.get(&block.producer) {
            *out.forged_by_node.entry((block.round, *host)).or_default() += 1;
        }
    }
    for (round, snapshot) in &ctx.snapshots {
        out.seated_by_round.insert(*round, snapshot.seated.clone());
    }
    out.unflooded = unflooded(view, ctx, entries);
    out
}

/// The slots of the rounds a flood ran in that no wave covered. A wave of slot `s` is aimed at the
/// validators scheduled for the `ahead` slots after it, so a slot `t` is covered when a wave that
/// was answered has `s < t <= s + ahead`. The slots run from the first block of the round to its
/// last block on the chain (the whole round once it is complete).
fn unflooded(view: &ChainView, ctx: &Context, entries: &[FloodEntry]) -> Vec<Unflooded> {
    let mut out: Vec<Unflooded> = Vec::new();
    for entry in entries {
        let waves = &entry.report.waves;
        let (Some(first), Some(last)) = (waves.first(), waves.last()) else {
            continue;
        };
        let ahead = u64::from(entry.report.plan.ahead);
        let rounds: std::collections::BTreeSet<u32> = view
            .blocks
            .values()
            .filter(|b| {
                let slot = rules::slot_of(b.timestamp);
                first.slot <= slot && slot <= last.slot + ahead
            })
            .map(|b| b.round)
            .collect();
        for round in rounds {
            let Some(snapshot) = ctx.snapshots.get(&round) else {
                continue;
            };
            let slots = |height: u32| {
                view.blocks
                    .get(&height)
                    .map(|b| rules::slot_of(b.timestamp))
            };
            let (lo, hi) = (
                rules::first_height(round, ctx.seats),
                rules::last_height(round, ctx.seats),
            );
            let from = slots(lo).or_else(|| {
                view.blocks
                    .range(lo..=hi)
                    .next()
                    .map(|(_, b)| rules::slot_of(b.timestamp))
            });
            let to = slots(hi).or_else(|| {
                view.blocks
                    .range(lo..=hi)
                    .next_back()
                    .map(|(_, b)| rules::slot_of(b.timestamp))
            });
            let (Some(from), Some(to)) = (from, to) else {
                continue;
            };
            for slot in from..=to {
                let covered = waves
                    .iter()
                    .any(|w| w.answered > 0 && w.slot < slot && slot <= w.slot + ahead);
                if covered {
                    continue;
                }
                let Some(validator) = snapshot.scheduled(slot) else {
                    continue;
                };
                if out.iter().any(|x| x.slot == slot) {
                    continue;
                }
                out.push(Unflooded {
                    slot,
                    round,
                    validator: validator.clone(),
                    host: ctx.hosts.get(validator).copied(),
                });
            }
        }
    }
    out.sort_by_key(|x| x.slot);
    out
}

fn by_node(map: &BTreeMap<(u32, u32), u32>, round: u32) -> String {
    let parts: Vec<String> = map
        .iter()
        .filter(|((r, _), _)| *r == round)
        .map(|((_, node), n)| format!("node {node}: {n}"))
        .collect();
    if parts.is_empty() {
        "none".to_owned()
    } else {
        parts.join(", ")
    }
}

/// The blocks each validator of `round` forged: every seated validator (0 when it forged none)
/// and any producer the snapshot does not list.
fn by_validator(figures: &Figures, round: u32, seated: &[String]) -> String {
    let mut names: Vec<&String> = seated.iter().collect();
    for (r, producer) in figures.forged_by_validator.keys() {
        if *r == round && !seated.contains(producer) {
            names.push(producer);
        }
    }
    names
        .iter()
        .map(|name| {
            let n = figures
                .forged_by_validator
                .get(&(round, (*name).clone()))
                .copied()
                .unwrap_or(0);
            format!("{name}: {n}")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The record lines of a flood arm, and the problems that fail the run.
pub fn lines(figures: &Figures, entries: &[FloodEntry], arm: &str) -> (Vec<String>, Vec<String>) {
    let mut lines = vec![format!("flood arm {arm}")];
    let mut problems = Vec::new();
    if entries.is_empty() {
        problems.push("the run has no flood report: nothing was flooded".to_owned());
    }
    // A client thread that panicked took its requests out of the figures.
    for e in entries.iter().filter(|e| e.report.panicked > 0) {
        problems.push(format!(
            "{} client threads of the flood of step {} panicked",
            e.report.panicked, e.step
        ));
    }
    for e in entries {
        let r = &e.report;
        let seconds = (r.ended_ms - r.started_ms) / 1_000;
        lines.push(format!(
            "flood {} step {}: {} clients at {} a second to each loaded node, the hosts of the next {} forgers, {} waves over {} s{}",
            e.scenario.label(),
            e.step,
            r.plan.clients,
            r.plan.rate,
            r.plan.ahead,
            r.waves.len(),
            seconds,
            if r.stopped_early { " (stopped early)" } else { "" }
        ));
        lines.push(format!(
            "flood requests: {} sent, {} answered",
            r.sent(),
            r.answered()
        ));
        for (node, s) in &r.stats {
            let answered = s.sent - s.failed;
            lines.push(format!(
                "flood node {node}: {} sent, {} ok, {} rate-limited, {} refused, {} no answer; mean answer {} ms, slowest {} ms",
                s.sent,
                s.ok,
                s.rate_limited,
                s.refused,
                s.failed,
                s.total_ms.checked_div(answered).unwrap_or(0),
                s.slowest_ms
            ));
        }
        if r.answered() == 0 {
            problems.push(format!(
                "no request of the flood of step {} was answered: it loaded nobody",
                e.step
            ));
        }
    }
    let rounds: Vec<u32> = figures.blocks_by_round.keys().copied().collect();
    for round in rounds {
        lines.push(format!(
            "flood round {round}: {} blocks, {} missed slots; missed by node: {}; forged by node: {}",
            figures.blocks_by_round.get(&round).copied().unwrap_or(0),
            figures.missed_by_round.get(&round).copied().unwrap_or(0),
            by_node(&figures.missed_by_node, round),
            by_node(&figures.forged_by_node, round),
        ));
    }
    for (round, seated) in &figures.seated_by_round {
        if figures.blocks_by_round.contains_key(round) {
            lines.push(format!(
                "flood round {round} forged by validator: {}",
                by_validator(figures, *round, seated)
            ));
        }
    }
    // A slot of a flooded round that no wave reached is recorded: the arm did not flood that
    // validator's slot.
    lines.push(format!(
        "flood slots of the flooded rounds that fell in no wave (the flood began after the slot or ended before it): {}",
        figures.unflooded.len()
    ));
    for x in &figures.unflooded {
        let host = x.host.map_or("no node".to_owned(), |h| format!("node {h}"));
        lines.push(format!(
            "  slot {} (round {}): {} on {host}",
            x.slot, x.round, x.validator
        ));
    }
    // The slots a flood window excuses are not failures; they are listed, each, so that none passes
    // unseen.
    lines.push(format!(
        "flood missed slots excused by a flood window (a wave aimed at the validator's node, answered, with the slot before it and its grace): {}",
        figures.excused.len()
    ));
    for x in &figures.excused {
        lines.push(format!(
            "  slot {} (before block {}): {} on node {}",
            x.slot, x.before_height, x.validator, x.host
        ));
    }
    (lines, problems)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_id::api::BlockRecord;
    use crate::live_id::checks::{Missed, RoundSnapshot};
    use crate::live_id::flood::{FloodPlan, FloodReport, NodeStats, Wave};
    use crate::live_id::run::ScenarioId;

    fn block(height: u32, producer: &str, round: u32) -> BlockRecord {
        BlockRecord {
            height,
            id: format!("b{height}"),
            parent: String::new(),
            timestamp: u64::from(height) * 8,
            producer: producer.to_owned(),
            round,
            reward: 0,
            total_fee: 0,
            burned_fees: 0,
            forger_payout: 0,
            economics_hash: String::new(),
            types: Vec::new(),
            burned_by_burns: 0,
        }
    }

    fn entry(stopped: bool, sent: u64) -> FloodEntry {
        FloodEntry {
            scenario: ScenarioId(17),
            step: "flood-on".into(),
            report: FloodReport {
                plan: FloodPlan::new(32, 4, 3, 53).unwrap(),
                sentries: false,
                waves: vec![Wave {
                    slot: 2,
                    from_ms: 1_000_000 + 16_000,
                    to_ms: 1_000_000 + 24_000,
                    hosts: vec![2],
                    loaded: vec![2],
                    answered: sent,
                }],
                stats: BTreeMap::from([(
                    2,
                    NodeStats {
                        sent,
                        ok: sent,
                        total_ms: sent * 3,
                        slowest_ms: 40,
                        ..NodeStats::default()
                    },
                )]),
                started_ms: 1_000_000,
                ended_ms: 1_424_000,
                stopped_early: stopped,
                panicked: 0,
            },
        }
    }

    fn ctx() -> Context {
        Context {
            seats: 5,
            epoch_ms: 1_000_000,
            windows: Vec::new(),
            hosts: BTreeMap::from([("va".to_owned(), 1), ("vb".to_owned(), 2)]),
            snapshots: BTreeMap::<u32, RoundSnapshot>::new(),
        }
    }

    #[test]
    fn missed_slots_and_forged_blocks_are_counted_by_round_and_node_and_by_flood_wave() {
        let mut blocks = BTreeMap::new();
        for (h, p, r) in [
            (2, "va", 1),
            (3, "vb", 1),
            (4, "va", 1),
            (6, "vb", 2),
            (7, "vb", 2),
        ] {
            blocks.insert(h, block(h, p, r));
        }
        let view = ChainView { node: 1, blocks };
        let findings = Findings {
            missed: vec![
                // Slot 3 starts 24 s after the epoch: after the wave of slot 2 (16 s to 24 s) by 0 ms.
                Missed {
                    slot: 3,
                    before_height: 6,
                    validator: Some("vb".into()),
                    scheduled: true,
                },
                // Slot 5 starts 40 s after the epoch: 16 s after the wave ended, inside its grace.
                Missed {
                    slot: 5,
                    before_height: 6,
                    validator: Some("vb".into()),
                    scheduled: true,
                },
                // Slot 9 is far from every wave.
                Missed {
                    slot: 9,
                    before_height: 7,
                    validator: Some("vb".into()),
                    scheduled: true,
                },
                // A validator nobody hosts is counted by round only.
                Missed {
                    slot: 1,
                    before_height: 2,
                    validator: Some("vz".into()),
                    scheduled: true,
                },
            ],
            ..Findings::default()
        };
        let f = of_chain(&view, &ctx(), &findings, &[entry(false, 1_000)]);
        assert_eq!(f.missed_by_round, BTreeMap::from([(1, 1), (2, 3)]));
        assert_eq!(f.missed_by_node, BTreeMap::from([((2, 2), 3)]));
        let slots: Vec<u64> = f.excused.iter().map(|x| x.slot).collect();
        assert_eq!(
            slots,
            vec![3, 5],
            "slots 3 and 5 are inside the wave aimed at node 2 or its grace; slot 9 is not"
        );
        assert_eq!(f.excused[0].host, 2);
        // A flood in which nothing was answered excuses nothing.
        let none = of_chain(&view, &ctx(), &findings, &[entry(false, 0)]);
        assert!(none.excused.is_empty());
        assert_eq!(
            f.forged_by_node,
            BTreeMap::from([((1, 1), 2), ((1, 2), 1), ((2, 2), 2)])
        );
        assert_eq!(f.blocks_by_round, BTreeMap::from([(1, 3), (2, 2)]));
    }

    #[test]
    fn the_record_lines_carry_the_requests_the_rounds_and_the_nodes() {
        let mut f = Figures::default();
        f.excused.push(Excused {
            slot: 77,
            before_height: 80,
            validator: "vq".into(),
            host: 4,
        });
        f.blocks_by_round.insert(1, 52);
        f.blocks_by_round.insert(2, 50);
        f.missed_by_round.insert(2, 3);
        f.missed_by_node.insert((2, 4), 3);
        f.forged_by_node.insert((2, 4), 8);
        let (lines, problems) = lines(&f, &[entry(false, 1_000)], "sentries");
        assert!(problems.is_empty());
        let text = lines.join("\n");
        assert!(text.starts_with("flood arm sentries"), "{text}");
        assert!(
            text.contains("excused by a flood window (a wave aimed at the validator's node, answered, with the slot before it and its grace): 1"),
            "{text}"
        );
        assert!(
            text.contains("  slot 77 (before block 80): vq on node 4"),
            "{text}"
        );
        assert!(text.contains("32 clients at 4 a second to each loaded node, the hosts of the next 3 forgers, 1 waves over 424 s"), "{text}");
        assert!(
            text.contains("flood requests: 1000 sent, 1000 answered"),
            "{text}"
        );
        assert!(text.contains("flood node 2: 1000 sent, 1000 ok, 0 rate-limited, 0 refused, 0 no answer; mean answer 3 ms, slowest 40 ms"), "{text}");
        assert!(text.contains("flood round 1: 52 blocks, 0 missed slots; missed by node: none; forged by node: none"), "{text}");
        assert!(text.contains("flood round 2: 50 blocks, 3 missed slots; missed by node: node 4: 3; forged by node: node 4: 8"), "{text}");
    }

    #[test]
    fn every_excused_slot_is_listed_however_many_there_are() {
        let mut f = Figures::default();
        for slot in 0..150u64 {
            f.excused.push(Excused {
                slot,
                before_height: 2,
                validator: "vq".into(),
                host: 1,
            });
        }
        let (lines, _) = lines(&f, &[entry(false, 10)], "open");
        assert_eq!(
            lines.iter().filter(|l| l.starts_with("  slot ")).count(),
            150
        );
        assert!(lines.iter().any(|l| l.ends_with("and its grace): 150")));
    }

    #[test]
    fn a_flood_arm_with_no_report_or_a_flood_that_sent_nothing_is_a_problem() {
        let (_, problems) = lines(&Figures::default(), &[], "open");
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("nothing was flooded"));
        let (lines_out, problems) = lines(&Figures::default(), &[entry(true, 0)], "open");
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("was answered: it loaded nobody"));
        let mut panicked = entry(false, 10);
        panicked.report.panicked = 2;
        let (_, problems) = lines(&Figures::default(), &[panicked], "open");
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("2 client threads"));
        assert!(lines_out.join("\n").contains("(stopped early)"));
    }

    fn snapshot_of(round: u32, names: &[&str]) -> RoundSnapshot {
        RoundSnapshot {
            round,
            seated: names.iter().map(|n| (*n).to_owned()).collect(),
            positions: (0..u32::try_from(names.len()).unwrap()).collect(),
        }
    }

    #[test]
    fn a_validator_that_forged_twice_and_one_that_forged_none_both_appear_by_name() {
        let mut blocks = BTreeMap::new();
        for (h, p) in [(2, "va"), (3, "vb"), (4, "va"), (5, "vz")] {
            blocks.insert(h, block(h, p, 1));
        }
        let view = ChainView { node: 1, blocks };
        let mut context = ctx();
        context
            .snapshots
            .insert(1, snapshot_of(1, &["va", "vb", "vc"]));
        let f = of_chain(&view, &context, &Findings::default(), &[entry(false, 10)]);
        assert_eq!(f.forged_by_validator.get(&(1, "va".to_owned())), Some(&2));
        assert_eq!(f.forged_by_validator.get(&(1, "vb".to_owned())), Some(&1));
        assert_eq!(f.forged_by_validator.get(&(1, "vc".to_owned())), None);
        let (out, _) = lines(&f, &[entry(false, 10)], "open");
        let line = out
            .iter()
            .find(|l| l.starts_with("flood round 1 forged by validator:"))
            .expect("a line per round");
        assert_eq!(
            line, "flood round 1 forged by validator: va: 2, vb: 1, vc: 0, vz: 1",
            "the producer that is not seated is listed too"
        );
    }

    #[test]
    fn the_slots_of_the_flooded_round_that_no_wave_reached_are_recorded() {
        // Round 1 holds heights 1 to 5 at slots 1 to 5. The wave of `entry` began in slot 2 and is
        // aimed at the three slots after it: 3, 4 and 5. Slots 1 and 2 were not flooded.
        let mut blocks = BTreeMap::new();
        for h in 1..=5u32 {
            blocks.insert(h, block(h, "va", 1));
        }
        let view = ChainView { node: 1, blocks };
        let mut context = ctx();
        context
            .snapshots
            .insert(1, snapshot_of(1, &["va", "vb", "vc", "vd", "ve"]));
        let f = of_chain(&view, &context, &Findings::default(), &[entry(false, 10)]);
        let slots: Vec<u64> = f.unflooded.iter().map(|x| x.slot).collect();
        assert_eq!(slots, vec![1, 2]);
        assert!(f.unflooded.iter().all(|x| x.round == 1));
        let (out, _) = lines(&f, &[entry(false, 10)], "open");
        let text = out.join("\n");
        assert!(
            text.contains("fell in no wave (the flood began after the slot or ended before it): 2"),
            "{text}"
        );
        // A flood that was answered nowhere reached nobody: every slot of the round is listed.
        let none = of_chain(&view, &context, &Findings::default(), &[entry(false, 0)]);
        assert_eq!(none.unflooded.len(), 5);
        // Waves that cover the whole round list nothing.
        let mut whole = entry(false, 10);
        whole.report.waves[0].slot = 0;
        whole.report.plan.ahead = 5;
        let all = of_chain(&view, &context, &Findings::default(), &[whole]);
        assert!(all.unflooded.is_empty(), "{:?}", all.unflooded);
    }

    #[test]
    fn a_window_reaches_back_one_slot_before_its_wave_and_the_record_says_so() {
        let wave = &entry(false, 5).report.waves[0];
        let slot_ms = 8_000;
        // The wave began 16 s after the epoch: the slot that began 8 s after it is inside.
        assert!(covers(wave, 2, 1_000_000 + 8_000, slot_ms));
        assert!(!covers(wave, 2, 1_000_000 + 7_999, slot_ms));
        let (out, _) = lines(&Figures::default(), &[entry(false, 5)], "open");
        assert!(
            out.iter()
                .any(|l| l.contains("with the slot before it and its grace")),
            "{out:?}"
        );
    }
}
