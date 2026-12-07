//! What AC-GEN1 judges: the Team account's rehearsal on a chain built from ID's distribution
//! profile with every asset feature from height 1.
//!
//! The run (`recipes/ac-stage/ac-gen1.json`) builds the genesis, has the Team account vote in
//! round 1 (20 entries or more), submits the 16 drafts of the schedule tool as ordinary
//! transactions signed by 2 of the Team account's 3 keys, and reads the chain. The judges below
//! take the figures the run read and say what held. They start nothing and read no node.
//!
//! The figures are the draft constants of the distribution profile (`docs/spec/genesis.md`'s team
//! lock: 20,000,000 ROOT, 2,000,000 liquid, 16 tranches of 1,125,000): when the profile's draft
//! changes, the recipe's `limits` and these constants change with it, and the test that compares
//! them fails first.

use heartwood_primitives::asset::ONE_ROOT;

use super::ac_ladder::Finding;

/// The Team account's initial balance, in whole ROOT.
pub const TEAM_INITIAL_ROOT: u128 = 20_000_000;

/// The tranches of the schedule.
pub const TRANCHES: usize = 16;

/// One tranche, in whole ROOT.
pub const TRANCHE_ROOT: u128 = 1_125_000;

/// The sum the 16 drafts lock, in whole ROOT.
pub const LOCKED_ROOT: u128 = 18_000_000;

/// The balance that stays liquid before the fees, in whole ROOT.
pub const LIQUID_ROOT: u128 = 2_000_000;

/// The fewest entries of the Team account's round-1 vote.
pub const MIN_VOTE_ENTRIES: usize = 20;

/// The pool size from which a pool that voted carries no weight, in whole ROOT.
pub const POOL_NO_WEIGHT_ROOT: u128 = 10_000_000;

/// Whole ROOT in base units.
pub fn root(whole: u128) -> u128 {
    whole * ONE_ROOT.units()
}

/// What the run read after the 16 drafts were submitted and confirmed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TeamLockFacts {
    /// The amount of each open escrow entry of the Team account, in base units.
    pub open_entries: Vec<u128>,
    /// The Team account's liquid balance, in base units.
    pub liquid: u128,
    /// The fees the Team account actually paid for the 16 drafts, base units.
    pub fees_paid: u128,
    /// The Team account's balance at the start of round 1, base units.
    pub initial: u128,
    /// The eligibility weight at round 1's snapshot, base units.
    pub round1_weight: u128,
    /// The entries of the Team account's round-1 vote.
    pub vote_entries: usize,
}

/// The judge of the round-1 rehearsal: the initial balance, the zero weight at round 1's
/// snapshot, the vote's size and the lock (exactly 16 entries totalling 18,000,000 ROOT, the
/// liquid balance 2,000,000 ROOT less the fees actually paid).
pub fn judge_team_lock(f: &TeamLockFacts) -> Vec<Finding> {
    let total: u128 = f.open_entries.iter().sum();
    vec![
        Finding::new(
            "gen1-team-initial",
            f.initial == root(TEAM_INITIAL_ROOT),
            format!(
                "initial {} units, expected {} ROOT",
                f.initial, TEAM_INITIAL_ROOT
            ),
        ),
        Finding::new(
            "gen1-team-weight-round-1",
            f.round1_weight == 0,
            format!(
                "weight {} at round 1's snapshot, expected 0 (genesis has no votes)",
                f.round1_weight
            ),
        ),
        Finding::new(
            "gen1-team-vote",
            f.vote_entries >= MIN_VOTE_ENTRIES,
            format!("{} entries, at least {MIN_VOTE_ENTRIES}", f.vote_entries),
        ),
        Finding::new(
            "gen1-team-entries",
            f.open_entries.len() == TRANCHES,
            format!("{} open entries, expected {TRANCHES}", f.open_entries.len()),
        ),
        Finding::new(
            "gen1-team-locked",
            total == root(LOCKED_ROOT) && f.open_entries.iter().all(|e| *e == root(TRANCHE_ROOT)),
            format!(
                "{total} units open, expected {} ROOT in {TRANCHES} tranches of {TRANCHE_ROOT}",
                LOCKED_ROOT
            ),
        ),
        Finding::new(
            "gen1-team-liquid",
            f.fees_paid > 0 && f.liquid + f.fees_paid == root(LIQUID_ROOT),
            format!(
                "liquid {} + fees {} units, expected {} ROOT in all",
                f.liquid, f.fees_paid, LIQUID_ROOT
            ),
        ),
    ]
}

/// What the run read at round 2's snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotFacts {
    /// The weight counted for the Team account's recorded vote, base units.
    pub team_counted: u128,
    /// The Team account's liquid balance at the snapshot, base units.
    pub team_liquid: u128,
    /// The size of a pool that also voted, in whole ROOT.
    pub pool_size_root: u128,
    /// The weight counted for that pool's vote.
    pub pool_counted: u128,
}

/// The judge of round 2's snapshot: the Team account's recorded vote counts with its liquid
/// balance, a pool of 10,000,000 ROOT or more that also voted carries none.
pub fn judge_snapshot(f: &SnapshotFacts) -> Vec<Finding> {
    vec![
        Finding::new(
            "gen1-team-weight-round-2",
            f.team_counted == f.team_liquid && f.team_counted > 0,
            format!(
                "counted {} units for liquid {} units",
                f.team_counted, f.team_liquid
            ),
        ),
        Finding::new(
            "gen1-pool-no-weight",
            f.pool_size_root >= POOL_NO_WEIGHT_ROOT && f.pool_counted == 0,
            format!(
                "a pool of {} ROOT carries {} units, expected a pool of at least {POOL_NO_WEIGHT_ROOT} ROOT carrying 0",
                f.pool_size_root, f.pool_counted
            ),
        ),
    ]
}

/// The judge of the genesis refusals (D33): a genesis built with a group-3 body is refused by the
/// builder, and the same block by the processor.
pub fn judge_genesis_refusals(builder_refused: bool, processor_refused: bool) -> Vec<Finding> {
    vec![
        Finding::new(
            "gen1-genesis-builder",
            builder_refused,
            "a genesis with a group-3 body is refused by the builder".to_owned(),
        ),
        Finding::new(
            "gen1-genesis-processor",
            processor_refused,
            "the same block is refused by the processor".to_owned(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::super::ac_ladder::{StageRecipe, StageRun, all_held, default_dir};
    use super::*;

    fn honest() -> TeamLockFacts {
        TeamLockFacts {
            open_entries: vec![root(TRANCHE_ROOT); TRANCHES],
            liquid: root(LIQUID_ROOT) - 5_000,
            fees_paid: 5_000,
            initial: root(TEAM_INITIAL_ROOT),
            round1_weight: 0,
            vote_entries: 20,
        }
    }

    #[test]
    fn the_constants_agree_with_each_other_and_with_the_recipe() {
        assert_eq!(TRANCHES as u128 * TRANCHE_ROOT, LOCKED_ROOT);
        assert_eq!(LOCKED_ROOT + LIQUID_ROOT, TEAM_INITIAL_ROOT);
        let recipe = StageRecipe::load(&default_dir(), StageRun::Gen1).unwrap();
        let get = |k: &str| recipe.limits.get(k).and_then(|v| v.as_u64()).unwrap() as u128;
        assert_eq!(get("team_initial_root"), TEAM_INITIAL_ROOT);
        assert_eq!(get("team_tranches"), TRANCHES as u128);
        assert_eq!(get("team_tranche_root"), TRANCHE_ROOT);
        assert_eq!(get("team_locked_root"), LOCKED_ROOT);
        assert_eq!(get("team_liquid_root"), LIQUID_ROOT);
    }

    #[test]
    fn the_honest_rehearsal_holds_on_every_row() {
        let findings = judge_team_lock(&honest());
        assert!(all_held(&findings), "{findings:?}");
        assert!(findings[0].line().starts_with("PASS: gen1-team-initial: "));
    }

    #[test]
    fn each_deviation_fails_exactly_its_row() {
        type Change = Box<dyn Fn(&mut TeamLockFacts)>;
        let cases: [(&str, Change); 6] = [
            ("gen1-team-initial", Box::new(|f| f.initial += 1)),
            (
                "gen1-team-weight-round-1",
                Box::new(|f| f.round1_weight = 1),
            ),
            ("gen1-team-vote", Box::new(|f| f.vote_entries = 19)),
            (
                "gen1-team-entries",
                Box::new(|f| {
                    f.open_entries.pop();
                }),
            ),
            ("gen1-team-locked", Box::new(|f| f.open_entries[3] -= 1)),
            ("gen1-team-liquid", Box::new(|f| f.fees_paid = 0)),
        ];
        for (name, change) in cases {
            let mut facts = honest();
            change(&mut facts);
            let failed: Vec<String> = judge_team_lock(&facts)
                .into_iter()
                .filter(|f| !f.ok)
                .map(|f| f.name)
                .collect();
            assert!(failed.contains(&name.to_owned()), "{name}: {failed:?}");
        }
    }

    #[test]
    fn the_snapshot_counts_the_team_liquid_balance_and_no_big_pool() {
        let ok = SnapshotFacts {
            team_counted: root(1_999_000),
            team_liquid: root(1_999_000),
            pool_size_root: 10_000_000,
            pool_counted: 0,
        };
        assert!(all_held(&judge_snapshot(&ok)));
        let bad = SnapshotFacts {
            pool_counted: 1,
            ..ok
        };
        assert!(!all_held(&judge_snapshot(&bad)));
        let small = SnapshotFacts {
            pool_size_root: 9_999_999,
            ..ok
        };
        assert!(
            !all_held(&judge_snapshot(&small)),
            "a small pool says nothing about the pool rule"
        );
        let zero = SnapshotFacts {
            team_counted: 0,
            team_liquid: 0,
            ..ok
        };
        assert!(!all_held(&judge_snapshot(&zero)));
    }

    #[test]
    fn a_judge_with_nothing_to_judge_is_no_pass() {
        assert!(!all_held(&[]));
        assert!(all_held(&judge_genesis_refusals(true, true)));
        assert!(!all_held(&judge_genesis_refusals(true, false)));
    }
}
