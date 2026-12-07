//! What AC-UPG judges: the in-place upgrade of one node from the finality release to the asset
//! release, with one forger left on the finality release.
//!
//! The run (`recipes/ac-stage/ac-upg.json`) has eight nodes: five asset-release nodes (one of them
//! with its forger process still on the finality release, 9 seats), the sixth forging node (8
//! seats) that runs the finality release to about height 40 and is then stopped and started again
//! on the asset release on the same data directory, relay and forger both, and two relay-only
//! followers on the finality release. The 53 seats split 9/9/9/9/9/8 over the six forging nodes.
//! The activation is at round 2's first block. The judges take what the run read and say what held;
//! they read no node.
//!
//! How a follower is refused: PROVISIONAL (the version step is an open point). The finality release
//! and the asset release are one binary version, so a floor in `p2p.minimumVersions` cannot tell them
//! apart; every activation steps the protocol version, and the asset-release peers refuse the other
//! release's hello. The judge reads the text each follower logged and accepts a refusal on the
//! protocol version or on a version floor ([`is_follower_refusal`]).

use super::ac_ladder::Finding;

/// The seats of the finality-release forger that stays behind.
pub const FIN_FORGER_SEATS: u32 = 9;

/// The seats in all.
pub const SEATS: u32 = 53;

/// The forging gate (27 of 53) of the forging rule.
pub const GATE_FORGING: u32 = 27;

/// The seats finality needs (36 of 53).
pub const GATE_FINALITY: u32 = 36;

/// The refusal reason the relay names to a forger on the other release (FIN D28).
pub const REFUSAL_REASON: &str = "incompatible_protocol";

/// The seat split of `SEATS` over `nodes` forging nodes, front-heavy as `devnet init` spreads them.
pub fn seat_split(nodes: usize) -> Vec<u32> {
    super::dist::split(SEATS as usize, nodes)
        .into_iter()
        .map(|r| r.len() as u32)
        .collect()
}

/// The fewest seats that must forge after the activation: the 44 of the asset-release forgers less
/// the two a cut of the ladder's kind can empty. The upgraded node's own seats must all forge.
pub const SEATS_AFTER_MIN: u32 = 42;

/// The seats that go on forging after the activation when the forger of `fin_seats` is refused.
pub fn seats_after_refusal(fin_seats: u32) -> u32 {
    SEATS.saturating_sub(fin_seats)
}

/// Whether `height` is a fit height for the upgrade: after the chain has finalized nothing yet
/// but well inside round 1, before the activation at round 2's first block (54 without a missed
/// slot), with room for the restart to catch up (the plan says about 40).
pub fn upgrade_height_fits(height: u32, activation: u32) -> bool {
    (30..=50).contains(&height) && height + 3 < activation
}

/// Whether the text a follower logged is the refusal of the other release: the hello's refusal on the
/// protocol version, or a version floor.
pub fn is_follower_refusal(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    t.contains("incompatible_protocol")
        || t.contains("protocol version")
        || t.contains("minimumversions")
        || t.contains("minimum version")
}

/// What the run read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpgradeFacts {
    /// Before the activation all eight nodes were on the same tips at every height read.
    pub tips_equal_before: bool,
    /// The FIN-release forger kept forging through its asset-release relay before the activation.
    pub fin_forger_forged_before: bool,
    /// The upgraded node read the finality release's state rows.
    pub fin_rows_read: bool,
    /// `ac1-asset-record` ran at the activation on the upgraded node: its asset layer exists and
    /// answers as the asset-release nodes' do (the migrations run inside the activation block and
    /// are not logged, so the state is read, not the log).
    pub migrations_ran: bool,
    /// The recipe turns the time-lock or hash-lock switch on, so that `ac2-escrow` is due too.
    pub escrow_expected: bool,
    /// `ac2-escrow` ran: the upgraded node answers the escrow views.
    pub escrow_ran: bool,
    /// A validator of the finality-release forger's node forged at or after the activation.
    pub fin_seats_forged_after: bool,
    /// The seats the upgraded node holds (8) and how many of its validators forged at or after the
    /// activation: all of them must, or its forger was restarted without what it needed.
    pub upgraded_seats: u32,
    /// How many of the upgraded node's validators forged at or after the activation.
    pub upgraded_seats_forged: u32,
    /// The upgraded node stayed on the five asset nodes' tips after the activation.
    pub upgraded_on_tips: bool,
    /// The upgraded node passed restart equality after the activation.
    pub restart_equal: bool,
    /// For each finality-release follower, the refusal text its relay logged (`None`: none).
    pub follower_refusals: Vec<Option<String>>,
    /// The reason the relay named to the finality-release forger after the activation.
    pub forger_refusal: Option<String>,
    /// Whether the asset-release nodes forked among themselves.
    pub ac_nodes_forked: bool,
    /// Whether finality advanced after the activation.
    pub finality_advanced_after: bool,
    /// The seats still forging after the activation.
    pub seats_forging_after: u32,
}

/// The judge of the run (E10).
pub fn judge(f: &UpgradeFacts) -> Vec<Finding> {
    let refused = f
        .follower_refusals
        .iter()
        .filter(|r| r.as_deref().is_some_and(is_follower_refusal))
        .count();
    let reason = f.forger_refusal.as_deref().unwrap_or("none");
    vec![
        Finding::new(
            "upg-tips-before",
            f.tips_equal_before,
            "all 8 nodes on the same tips before the activation".to_owned(),
        ),
        Finding::new(
            "upg-fin-forger-before",
            f.fin_forger_forged_before,
            "the finality-release forger forged through its asset-release relay".to_owned(),
        ),
        Finding::new(
            "upg-state-rows",
            f.fin_rows_read,
            "the upgraded node read the finality release's state rows".to_owned(),
        ),
        Finding::new(
            "upg-migrations",
            f.migrations_ran && (!f.escrow_expected || f.escrow_ran),
            if f.escrow_expected {
                "ac1-asset-record and ac2-escrow ran at the activation: node 6's asset and escrow views answer as the asset nodes'".to_owned()
            } else {
                "ac1-asset-record ran at the activation: node 6's asset layer exists and answers as node 1's; ac2-escrow is not due, the recipe turns seedbed.assets on and not seedbed.timeLocks or seedbed.htlc".to_owned()
            },
        ),
        Finding::new(
            "upg-on-tips",
            f.upgraded_on_tips,
            "the upgraded node stayed on the asset nodes' tips".to_owned(),
        ),
        Finding::new(
            "upg-restart-equal",
            f.restart_equal,
            "restart equality after the activation".to_owned(),
        ),
        Finding::new(
            "upg-follower-refusals",
            !f.follower_refusals.is_empty() && refused == f.follower_refusals.len(),
            format!(
                "{refused} of {} followers logged the refusal of the other release",
                f.follower_refusals.len()
            ),
        ),
        Finding::new(
            "upg-forger-refused",
            reason == REFUSAL_REASON,
            format!(
                "the relay's reason to the finality-release forger is {reason:?}, expected {REFUSAL_REASON:?}"
            ),
        ),
        Finding::new(
            "upg-seats-after",
            !f.fin_seats_forged_after
                && f.seats_forging_after >= SEATS_AFTER_MIN
                && f.seats_forging_after >= GATE_FINALITY
                && f.seats_forging_after >= GATE_FORGING
                && f.seats_forging_after <= seats_after_refusal(FIN_FORGER_SEATS)
                && f.upgraded_seats > 0
                && f.upgraded_seats_forged == f.upgraded_seats,
            format!(
                "{} seats forging after the activation, none of the finality-release forger's (forged: {}); between {SEATS_AFTER_MIN} and {} (a slot lost to a cut leaves at most two seats of the others out of a round of one slot each); all {} of the upgraded node's validators forged, {} did",
                f.seats_forging_after,
                f.fin_seats_forged_after,
                seats_after_refusal(FIN_FORGER_SEATS),
                f.upgraded_seats,
                f.upgraded_seats_forged
            ),
        ),
        Finding::new(
            "upg-no-fork",
            !f.ac_nodes_forked,
            "no fork among the asset-release nodes".to_owned(),
        ),
        Finding::new(
            "upg-finality",
            f.finality_advanced_after,
            "finality moved after the activation".to_owned(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::super::ac_ladder::{StageRecipe, StageRun, all_held, default_dir};
    use super::*;

    fn honest() -> UpgradeFacts {
        UpgradeFacts {
            tips_equal_before: true,
            fin_forger_forged_before: true,
            fin_rows_read: true,
            migrations_ran: true,
            escrow_expected: false,
            escrow_ran: false,
            fin_seats_forged_after: false,
            upgraded_seats: 8,
            upgraded_seats_forged: 8,
            upgraded_on_tips: true,
            restart_equal: true,
            follower_refusals: vec![
                Some("hello refused: incompatible_protocol".to_owned()),
                Some("peer refused: protocol version differs".to_owned()),
            ],
            forger_refusal: Some(REFUSAL_REASON.to_owned()),
            ac_nodes_forked: false,
            finality_advanced_after: true,
            seats_forging_after: 44,
        }
    }

    #[test]
    fn the_seats_split_nine_nine_nine_nine_nine_eight_over_six_nodes() {
        assert_eq!(seat_split(6), [9, 9, 9, 9, 9, 8]);
        assert_eq!(seat_split(5), [11, 11, 11, 10, 10]);
        assert_eq!(seats_after_refusal(FIN_FORGER_SEATS), 44);
    }

    #[test]
    fn the_recipe_agrees_with_the_constants() {
        let recipe = StageRecipe::load(&default_dir(), StageRun::Upg).unwrap();
        let seats: Vec<u32> = recipe
            .nodes
            .iter()
            .filter(|n| n.seats > 0)
            .map(|n| n.seats)
            .collect();
        assert_eq!(seats, seat_split(6));
        let get = |k: &str| recipe.limits.get(k).and_then(|v| v.as_u64()).unwrap() as u32;
        assert_eq!(get("seats_fin_forger"), FIN_FORGER_SEATS);
        assert_eq!(get("gate_forging"), GATE_FORGING);
        assert_eq!(get("gate_finality"), GATE_FINALITY);
        let upgraded: Vec<_> = recipe.nodes.iter().filter_map(|n| n.upgrade_at).collect();
        assert_eq!(upgraded, [40]);
        assert!(upgrade_height_fits(40, 54));
        let fin_forger = recipe
            .nodes
            .iter()
            .find(|n| n.forger_release.is_some())
            .unwrap();
        assert_eq!(fin_forger.seats, FIN_FORGER_SEATS);
    }

    #[test]
    fn the_upgrade_height_must_leave_room_before_the_activation() {
        assert!(!upgrade_height_fits(29, 54));
        assert!(!upgrade_height_fits(51, 54));
        assert!(!upgrade_height_fits(40, 42));
        assert!(upgrade_height_fits(50, 54));
    }

    #[test]
    fn the_honest_run_holds_and_each_failure_fails_its_row() {
        assert!(all_held(&judge(&honest())));
        type Change = Box<dyn Fn(&mut UpgradeFacts)>;
        let cases: [(&str, Change); 6] = [
            (
                "upg-follower-refusals",
                Box::new(|f| f.follower_refusals[1] = Some("timed out".to_owned())),
            ),
            (
                "upg-forger-refused",
                Box::new(|f| f.forger_refusal = Some("paused".to_owned())),
            ),
            ("upg-seats-after", Box::new(|f| f.seats_forging_after = 53)),
            ("upg-no-fork", Box::new(|f| f.ac_nodes_forked = true)),
            (
                "upg-finality",
                Box::new(|f| f.finality_advanced_after = false),
            ),
            ("upg-restart-equal", Box::new(|f| f.restart_equal = false)),
        ];
        for (name, change) in cases {
            let mut facts = honest();
            change(&mut facts);
            let failed: Vec<String> = judge(&facts)
                .into_iter()
                .filter(|f| !f.ok)
                .map(|f| f.name)
                .collect();
            assert_eq!(failed, [name], "{name}");
        }
        assert!(!all_held(&judge(&UpgradeFacts::default())));
        // A slot lost to a cut leaves a seat out: 43 and 42 of the 44 still hold, 41 does not.
        for (seats, holds) in [(44, true), (43, true), (42, true), (41, false), (36, false)] {
            let mut lost = honest();
            lost.seats_forging_after = seats;
            assert_eq!(all_held(&judge(&lost)), holds, "{seats} seats");
        }
        // Every one of the upgraded node's 8 validators must forge: one short fails, and the
        // loss of all 8 (its forger restarted without the flag, no signing record) fails.
        for (forged, holds) in [(8, true), (7, false), (6, false), (0, false)] {
            let mut node6 = honest();
            node6.upgraded_seats_forged = forged;
            assert_eq!(all_held(&judge(&node6)), holds, "{forged} of 8");
        }
        let mut none = honest();
        none.seats_forging_after = 36;
        none.upgraded_seats_forged = 0;
        let failed: Vec<String> = judge(&none)
            .into_iter()
            .filter(|f| !f.ok)
            .map(|f| f.name)
            .collect();
        assert_eq!(failed, ["upg-seats-after"]);
        // No seat of the upgraded node to count is no pass.
        let mut empty = honest();
        empty.upgraded_seats = 0;
        empty.upgraded_seats_forged = 0;
        assert!(!all_held(&judge(&empty)));
        // The finality-release forger forging after the activation does not.
        let mut forged = honest();
        forged.fin_seats_forged_after = true;
        assert!(!all_held(&judge(&forged)));
        // The escrow migration is required only when the recipe turns the escrow on.
        let mut escrow = honest();
        escrow.escrow_expected = true;
        assert!(!all_held(&judge(&escrow)));
        escrow.escrow_ran = true;
        assert!(all_held(&judge(&escrow)));
    }

    #[test]
    fn a_floor_in_the_versions_and_a_hello_on_the_protocol_are_both_the_refusal_and_nothing_else_is()
     {
        for text in [
            "incompatible_protocol",
            "refused: protocol version 2 is not 1",
            "p2p.minimumVersions: >=0.2.0",
            "below the minimum version",
        ] {
            assert!(is_follower_refusal(text), "{text}");
        }
        for text in ["", "timed out", "connection reset"] {
            assert!(!is_follower_refusal(text), "{text}");
        }
    }

    #[test]
    fn no_follower_to_judge_is_no_pass() {
        let mut facts = honest();
        facts.follower_refusals.clear();
        assert!(!all_held(&judge(&facts)));
    }
}
