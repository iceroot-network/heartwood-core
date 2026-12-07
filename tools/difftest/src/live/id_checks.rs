//! The checks every live run makes over the chains it observed, whatever scenarios it carried:
//! one chain on every node, a producer for every block that is the validator scheduled for its
//! slot, no missed slot outside the scheduled faults, the reward rule with its secondary reward,
//! and the supply counters following the blocks. Pure functions over what the run read.

use std::collections::BTreeMap;

use super::api::BlockRecord;
use super::digest::{DigestLine, NodeDigests};
use super::exec::Window;
use super::rules;

/// One ROOT in base units.
pub const ONE_ROOT: u128 = 1_000_000_000_000_000_000;

/// The block rewards by tier and the secondary reward (`economics.md`).
pub const TIER_REWARDS: [u128; 5] = [
    1_800_000_000_000_000_000,
    1_900_000_000_000_000_000,
    2_000_000_000_000_000_000,
    2_100_000_000_000_000_000,
    2_200_000_000_000_000_000,
];

/// The secondary reward: the lowest tier.
pub const SECONDARY_REWARD: u128 = TIER_REWARDS[0];

/// The supply the devnet starts with: 10^26 base units (`genesis.md`).
pub const GENESIS_SUPPLY: u128 = 100_000_000 * ONE_ROOT;

/// The seated validators of a round, read from `/round/validators` at its start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundSnapshot {
    /// The round.
    pub round: u32,
    /// The seated validators' account addresses, in rank order.
    pub seated: Vec<String>,
    /// Each seated validator's forging position, in rank order.
    pub positions: Vec<u32>,
}

impl RoundSnapshot {
    /// The address scheduled for `slot`, from the specification's forging order.
    pub fn scheduled(&self, slot: u64) -> Option<&String> {
        let order = rules::forging_order(self.round, self.seated.len());
        let rank = *order.get(rules::scheduled_index(
            slot,
            u32::try_from(self.seated.len()).ok()?,
        ))?;
        self.seated.get(rank)
    }

    /// The rank (from 0) of `address`.
    pub fn rank_of(&self, address: &str) -> Option<usize> {
        self.seated.iter().position(|a| a == address)
    }
}

/// A node's chain as the run read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainView {
    /// The node.
    pub node: u32,
    /// Its blocks by height.
    pub blocks: BTreeMap<u32, BlockRecord>,
}

/// What the checks read besides the chains.
#[derive(Debug, Clone, Default)]
pub struct Context {
    /// The seats of a round.
    pub seats: u32,
    /// The network epoch in unix milliseconds.
    pub epoch_ms: i64,
    /// The scheduled faults.
    pub windows: Vec<Window>,
    /// The node that hosts each validator account.
    pub hosts: BTreeMap<String, u32>,
    /// The seated validators of each round.
    pub snapshots: BTreeMap<u32, RoundSnapshot>,
}

/// A missed slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missed {
    /// The slot.
    pub slot: u64,
    /// The height of the block that came after it.
    pub before_height: u32,
    /// The validator scheduled for it, when the round's snapshot is known.
    pub validator: Option<String>,
    /// Whether a scheduled fault covers it.
    pub scheduled: bool,
}

/// What the checks found over one chain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Findings {
    /// Everything that is wrong.
    pub problems: Vec<String>,
    /// The missed slots.
    pub missed: Vec<Missed>,
    /// The blocks that paid the secondary reward.
    pub secondary: usize,
    /// The producers that produced at least one block, by address.
    pub producers: BTreeMap<String, usize>,
}

/// Equal block ids, parents and economic-results hashes on every node at every height up to the
/// lowest tip, and each node's chain linked.
pub fn chains_agree(views: &[ChainView]) -> Vec<String> {
    let mut problems = Vec::new();
    let Some(low) = views
        .iter()
        .filter_map(|v| v.blocks.keys().next_back().copied())
        .min()
    else {
        return vec!["no node returned a block".to_owned()];
    };
    for view in views {
        let mut previous: Option<&BlockRecord> = None;
        for (height, block) in &view.blocks {
            if let Some(p) = previous.filter(|p| p.height + 1 == *height)
                && block.parent != p.id
            {
                problems.push(format!(
                    "node {}: block {height} does not follow block {}",
                    view.node, p.height
                ));
            }
            previous = Some(block);
        }
    }
    for height in 2..=low {
        let first = views
            .iter()
            .find_map(|v| v.blocks.get(&height).map(|b| (v.node, b)));
        let Some((first_node, base)) = first else {
            continue;
        };
        for view in views {
            let Some(block) = view.blocks.get(&height) else {
                problems.push(format!("node {} has no block {height}", view.node));
                continue;
            };
            for (what, a, b) in [
                ("id", &base.id, &block.id),
                (
                    "economic-results hash",
                    &base.economics_hash,
                    &block.economics_hash,
                ),
                ("producer", &base.producer, &block.producer),
            ] {
                if a != b {
                    problems.push(format!(
                        "height {height}: the {what} of node {} differs from node {first_node}'s",
                        view.node
                    ));
                }
            }
        }
    }
    problems
}

/// A block's producer, its round, its slot, its reward and the missed slots before it, over one
/// chain.
pub fn over_chain(view: &ChainView, ctx: &Context) -> Findings {
    let mut out = Findings::default();
    let mut round_producers: BTreeMap<u32, Vec<&str>> = BTreeMap::new();
    let mut previous: Option<&BlockRecord> = None;
    for (height, block) in view.blocks.range(2..) {
        let expected_round = rules::round_of(*height, ctx.seats);
        if block.round != expected_round {
            out.problems.push(format!(
                "block {height}: round {} where height {height} is round {expected_round}",
                block.round
            ));
        }
        let slot = rules::slot_of(block.timestamp);
        if let Some(parent) = previous.filter(|p| p.height + 1 == *height) {
            let parent_slot = rules::slot_of(parent.timestamp);
            if slot <= parent_slot {
                out.problems.push(format!(
                    "block {height}: slot {slot} is not above its parent's {parent_slot}"
                ));
            }
            for missed in rules::missed_slots(parent_slot, slot) {
                out.missed
                    .push(missed_slot(missed, *height, expected_round, ctx));
            }
        } else if *height == 2 {
            for missed in rules::missed_slots(0, slot) {
                out.missed
                    .push(missed_slot(missed, *height, expected_round, ctx));
            }
        }
        let snapshot = ctx.snapshots.get(&block.round);
        if let Some(snapshot) = snapshot {
            match snapshot.scheduled(slot) {
                Some(scheduled) if *scheduled != block.producer => out.problems.push(format!(
                    "block {height}: produced by {} in slot {slot}, scheduled for {scheduled}",
                    block.producer
                )),
                None => out.problems.push(format!(
                    "block {height}: no validator scheduled for slot {slot}"
                )),
                _ => {}
            }
        }
        let seen = round_producers.entry(block.round).or_default();
        let again = seen.contains(&block.producer.as_str());
        seen.push(block.producer.as_str());
        *out.producers.entry(block.producer.clone()).or_default() += 1;
        out.problems
            .extend(reward_problems(*height, block, again, snapshot));
        if block.reward == SECONDARY_REWARD && again {
            out.secondary += 1;
        }
        previous = Some(block);
    }
    for missed in out.missed.iter().filter(|m| !m.scheduled) {
        out.problems.push(format!(
            "slot {} (before block {}) was missed outside every scheduled fault{}",
            missed.slot,
            missed.before_height,
            missed
                .validator
                .as_deref()
                .map_or(String::new(), |v| format!(", scheduled for {v}"))
        ));
    }
    out
}

fn missed_slot(slot: u64, before_height: u32, round: u32, ctx: &Context) -> Missed {
    let validator = ctx
        .snapshots
        .get(&round)
        .and_then(|s| s.scheduled(slot))
        .cloned();
    let start =
        ctx.epoch_ms + i64::try_from(slot).unwrap_or(0) * (rules::BLOCK_TIME as i64) * 1_000;
    let slot_ms = (rules::BLOCK_TIME as i64) * 1_000;
    let hoster = validator.as_ref().and_then(|v| ctx.hosts.get(v)).copied();
    let scheduled = ctx.windows.iter().any(|w| {
        w.from_ms - slot_ms <= start
            && start <= w.to_ms
            && (w.nodes.is_empty() || hoster.is_some_and(|o| w.nodes.contains(&o)))
    });
    Missed {
        slot,
        before_height,
        validator,
        scheduled,
    }
}

/// The reward rule for one block: the secondary reward for a producer's second and later block of
/// a round, else the tier of its seated rank; the payout never above the reward and the fees.
fn reward_problems(
    height: u32,
    block: &BlockRecord,
    again: bool,
    snapshot: Option<&RoundSnapshot>,
) -> Vec<String> {
    let mut out = Vec::new();
    let expected = if again {
        Some(SECONDARY_REWARD)
    } else {
        snapshot
            .and_then(|s| s.rank_of(&block.producer))
            .and_then(rules::tier_of)
            .map(|t| TIER_REWARDS[t])
    };
    match expected {
        Some(expected) if expected != block.reward => out.push(format!(
            "block {height}: reward {} where the rule pays {expected}{}",
            block.reward,
            if again { " (the secondary reward)" } else { "" }
        )),
        None if !TIER_REWARDS.contains(&block.reward) => {
            out.push(format!(
                "block {height}: reward {} is no tier's",
                block.reward
            ));
        }
        _ => {}
    }
    if block.forger_payout.saturating_add(block.burned_fees)
        > block.reward.saturating_add(block.total_fee)
    {
        out.push(format!(
            "block {height}: the payout and the burned fees exceed the reward and the fees"
        ));
    }
    if block.economics_hash.len() != 64 {
        out.push(format!("block {height}: no economic-results hash"));
    }
    out
}

/// The supply counters follow the blocks: ROOT `issued` rises by each block's `reward` and
/// `burned` by its `burned_fees` and its `BURN` amounts (`economics.md`, Supply counters), from
/// the supply of the genesis block.
pub fn supply_follows(view: &ChainView, node: &NodeDigests) -> Vec<String> {
    let mut digests: BTreeMap<u32, &DigestLine> = super::digest::final_chain(node);
    if let Some(genesis) = node
        .lines
        .iter()
        .find(|l| l.step == "genesis" && l.height == 1)
    {
        digests.entry(1).or_insert(genesis);
    }
    let mut problems = Vec::new();
    match digests.get(&1).and_then(|l| l.issued.zip(l.burned)) {
        Some((issued, burned)) if issued == GENESIS_SUPPLY && burned == 0 => {}
        other => problems.push(format!(
            "the genesis counters are {other:?}, not {GENESIS_SUPPLY} issued and 0 burned"
        )),
    }
    for (height, block) in view.blocks.range(2..) {
        let (Some(now), Some(before)) =
            (digests.get(height), digests.get(&height.saturating_sub(1)))
        else {
            continue;
        };
        let (Some((i1, b1)), Some((i0, b0))) =
            (now.issued.zip(now.burned), before.issued.zip(before.burned))
        else {
            problems.push(format!("height {height}: a digest line has no counters"));
            continue;
        };
        if i1.checked_sub(i0) != Some(block.reward) {
            problems.push(format!(
                "height {height}: issued rose by {:?}, the block's reward is {}",
                i1.checked_sub(i0),
                block.reward
            ));
        }
        let burned = block.burned_fees + block.burned_by_burns;
        if b1.checked_sub(b0) != Some(burned) {
            problems.push(format!(
                "height {height}: burned rose by {:?}, the block burns {burned}",
                b1.checked_sub(b0)
            ));
        }
    }
    problems
}

/// The forging positions the API reports for a round equal the specification's shuffle.
pub fn positions_match(snapshot: &RoundSnapshot) -> Vec<String> {
    let order = rules::forging_order(snapshot.round, snapshot.seated.len());
    let mut problems = Vec::new();
    for (rank, position) in snapshot.positions.iter().enumerate() {
        let at = usize::try_from(*position).ok().and_then(|p| order.get(p));
        if at != Some(&rank) {
            problems.push(format!("round {}: the validator of rank {} is at forging position {position}, the shuffle puts rank {at:?} there", snapshot.round, rank + 1));
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEATS: u32 = 5;

    fn addr(i: usize) -> String {
        format!("v{i}")
    }

    fn snapshot(round: u32) -> RoundSnapshot {
        let order = rules::forging_order(round, 5);
        let mut positions = vec![0; 5];
        for (pos, rank) in order.iter().enumerate() {
            positions[*rank] = pos as u32;
        }
        RoundSnapshot {
            round,
            seated: (0..5).map(addr).collect(),
            positions,
        }
    }

    /// A chain over `slots` (one block per slot given), every producer as scheduled.
    fn chain(slots: &[u64]) -> (ChainView, Context) {
        let mut ctx = Context {
            seats: SEATS,
            epoch_ms: 0,
            ..Context::default()
        };
        let mut blocks = BTreeMap::new();
        let mut parent = "g".to_owned();
        let mut seen: BTreeMap<u32, Vec<String>> = BTreeMap::new();
        for (i, slot) in slots.iter().enumerate() {
            let height = (i + 2) as u32;
            let round = rules::round_of(height, SEATS);
            let snap = ctx
                .snapshots
                .entry(round)
                .or_insert_with(|| snapshot(round))
                .clone();
            let producer = snap.scheduled(*slot).unwrap().clone();
            let again = seen.entry(round).or_default().contains(&producer);
            seen.get_mut(&round).unwrap().push(producer.clone());
            let reward = if again {
                SECONDARY_REWARD
            } else {
                TIER_REWARDS[rules::tier_of(snap.rank_of(&producer).unwrap()).unwrap()]
            };
            let id = format!("b{height}");
            blocks.insert(
                height,
                BlockRecord {
                    height,
                    id: id.clone(),
                    parent: parent.clone(),
                    timestamp: slot * 8,
                    producer,
                    round,
                    reward,
                    total_fee: 0,
                    burned_fees: 0,
                    forger_payout: reward,
                    economics_hash: "e".repeat(64),
                    types: Vec::new(),
                    burned_by_burns: 0,
                },
            );
            parent = id;
        }
        (ChainView { node: 1, blocks }, ctx)
    }

    #[test]
    fn a_chain_with_every_slot_filled_has_no_finding() {
        let (view, ctx) = chain(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        let f = over_chain(&view, &ctx);
        assert!(f.problems.is_empty(), "{:?}", f.problems);
        assert!(f.missed.is_empty());
    }

    #[test]
    fn a_missed_slot_outside_every_window_is_a_problem_and_inside_one_it_is_not() {
        let (view, mut ctx) = chain(&[1, 2, 4, 5, 6]);
        let f = over_chain(&view, &ctx);
        assert_eq!(f.missed.len(), 1);
        assert_eq!(f.missed[0].slot, 3);
        assert!(
            f.problems
                .iter()
                .any(|p| p.contains("slot 3") && p.contains("outside every scheduled fault"))
        );
        ctx.windows.push(Window {
            kind: "kill".into(),
            nodes: Vec::new(),
            from_ms: 20_000,
            to_ms: 40_000,
        });
        let g = over_chain(&view, &ctx);
        assert!(g.problems.is_empty(), "{:?}", g.problems);
        assert!(g.missed[0].scheduled);
    }

    #[test]
    fn a_window_of_another_node_does_not_cover_a_slot_of_this_one() {
        let (view, mut ctx) = chain(&[1, 2, 4, 5, 6]);
        let missed_validator = over_chain(&view, &ctx).missed[0].validator.clone().unwrap();
        ctx.hosts.insert(missed_validator, 2);
        ctx.windows.push(Window {
            kind: "kill".into(),
            nodes: vec![3],
            from_ms: 0,
            to_ms: 100_000,
        });
        assert!(!over_chain(&view, &ctx).problems.is_empty());
        ctx.windows[0].nodes = vec![2];
        assert!(over_chain(&view, &ctx).problems.is_empty());
    }

    #[test]
    fn the_secondary_reward_is_counted_for_a_producer_that_wraps_in_a_round() {
        // Five seats; slots 4 and 5 are missed, so the round's last block (slot 6) falls on the
        // producer of slot 1 again.
        let (view, mut ctx) = chain(&[1, 2, 3, 6]);
        ctx.windows.push(Window {
            kind: "kill".into(),
            nodes: Vec::new(),
            from_ms: 0,
            to_ms: 1_000_000,
        });
        let f = over_chain(&view, &ctx);
        assert!(f.problems.is_empty(), "{:?}", f.problems);
        assert!(f.secondary >= 1, "slot 6 wraps onto the producer of slot 1");
    }

    #[test]
    fn a_wrong_reward_or_producer_is_named() {
        let (mut view, ctx) = chain(&[1, 2, 3, 4, 5, 6]);
        view.blocks.get_mut(&3).unwrap().reward += 1;
        view.blocks.get_mut(&4).unwrap().producer = "nobody".into();
        let f = over_chain(&view, &ctx);
        assert!(f.problems.iter().any(|p| p.starts_with("block 3: reward")));
        assert!(
            f.problems
                .iter()
                .any(|p| p.contains("block 4: produced by nobody"))
        );
    }

    #[test]
    fn nodes_that_hold_different_blocks_disagree_at_the_height_and_node() {
        let (a, _) = chain(&[1, 2, 3, 4]);
        let mut b = a.clone();
        b.node = 2;
        assert!(chains_agree(&[a.clone(), b.clone()]).is_empty());
        b.blocks.get_mut(&3).unwrap().id = "other".into();
        let problems = chains_agree(&[a, b]);
        assert!(
            problems
                .iter()
                .any(|p| p.contains("height 3") && p.contains("node 2")),
            "{problems:?}"
        );
    }

    #[test]
    fn the_supply_counters_follow_the_rewards_and_the_burns() {
        let (view, _) = chain(&[1, 2, 3]);
        let mut issued = GENESIS_SUPPLY;
        let mut lines = vec![DigestLine {
            start: 1,
            line: 1,
            step: "genesis".into(),
            height: 1,
            id: "g".into(),
            csd: "c".into(),
            chain: "c".into(),
            issued: Some(issued),
            burned: Some(0),
            hosted: Some(issued),
        }];
        for (h, b) in &view.blocks {
            issued += b.reward;
            lines.push(DigestLine {
                start: 1,
                line: *h as usize,
                step: "apply".into(),
                height: *h,
                id: b.id.clone(),
                csd: "c".into(),
                chain: "c".into(),
                issued: Some(issued),
                burned: Some(0),
                hosted: Some(issued),
            });
        }
        let node = NodeDigests {
            node: 1,
            lines: lines.clone(),
            torn: Vec::new(),
        };
        assert!(supply_follows(&view, &node).is_empty());
        let mut off = lines.clone();
        off[2].issued = Some(off[2].issued.unwrap() + 1);
        let node = NodeDigests {
            node: 1,
            lines: off,
            torn: Vec::new(),
        };
        assert!(!supply_follows(&view, &node).is_empty());
    }

    #[test]
    fn the_positions_of_a_snapshot_must_be_the_shuffle() {
        let snap = snapshot(3);
        assert!(positions_match(&snap).is_empty());
        let mut off = snap;
        off.positions.swap(0, 1);
        assert_eq!(positions_match(&off).len(), 2);
    }
}
