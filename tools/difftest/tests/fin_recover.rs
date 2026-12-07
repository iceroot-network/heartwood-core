//! The lockstep chains across a recovery record (`tools/difftest/scenarios/fin-recover/`, `docs/finality.md`
//! section 14.2): each chain is made by the state machine with the production builders, every block signed with
//! a real key, and a release appends the record to the milestone file while the chain runs (every engine reads
//! the entry from the next block on). A second state machine follows and is restarted by a replay from the
//! genesis block at every round start; the finality reference decides each due record again on plain values
//! (`ref_check.py`): the decision, the re-anchored tally, the set sequence, the seated set, the expected prevoted
//! height of the crossing block and the stall record. Nothing is altered after it is made.

use std::path::{Path, PathBuf};

use heartwood_difftest::lockstep::fin_scenario::{
    FinScenario, engines_of, judge_against_reference, load_dir, run_scenario,
};
use heartwood_difftest::lockstep::slots::SlotRun;

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/fin-recover")
}

fn source(id: &str) -> String {
    let path = std::fs::read_dir(dir())
        .expect("the scenario directory")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&id.to_lowercase()))
        })
        .unwrap_or_else(|| panic!("no scenario file for {id}"));
    std::fs::read_to_string(path).expect("the scenario file")
}

fn scenario(id: &str) -> FinScenario {
    load_dir(&dir())
        .expect("the scenario files")
        .into_iter()
        .find(|s| s.id == id)
        .unwrap_or_else(|| panic!("no scenario {id}"))
}

/// Run a scenario and require that the reference, the expectations and the revert and replay check pass.
fn passes(id: &str) -> SlotRun {
    let s = scenario(id);
    let mut e = engines_of(&s).expect("the engines start");
    let (run, verdicts) = run_scenario(&s, &mut e).expect("the chain is made");
    assert!(
        verdicts.differences.is_empty(),
        "{id}: {:?}",
        verdicts.differences
    );
    run
}

fn counts(run: &SlotRun) -> std::collections::BTreeMap<String, u64> {
    judge_against_reference(run)
        .expect("the reference agrees")
        .counts
}

#[test]
fn the_recovery_scenarios_are_the_five_files_led_by_the_state_machine() {
    let all = load_dir(&dir()).expect("the scenario files");
    let ids: Vec<&str> = all.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(
        ids,
        ["S-FIN-71", "S-FIN-72", "S-FIN-73", "S-FIN-74", "S-FIN-75"]
    );
    for s in &all {
        assert_eq!(
            s.leader,
            heartwood_difftest::lockstep::fin_scenario::Leader::Rust
        );
        assert_eq!(
            s.plan.recoveries.len(),
            if s.id == "S-FIN-75" { 2 } else { 1 },
            "{}",
            s.id
        );
        assert!(s.plan.rounds <= 5, "{}", s.id);
    }
}

#[test]
fn s_fin_71_a_record_seats_the_same_set_and_the_tally_is_anchored_at_the_last_block_of_round_two() {
    let run = passes("S-FIN-71");
    assert_eq!(run.recoveries.len(), 1);
    let made = &run.recoveries[0];
    assert_eq!((made.after_height, made.round, made.set_id), (106, 3, 2));
    assert_eq!(made.validators.len(), 53);
    let opener = run.blocks.iter().find(|b| b.height == 107).unwrap();
    assert!(opener.opens && opener.round == 3);
    // the crossing block's header carries the anchor as its expected prevoted height, and the finalized height
    // after it is at the anchor or above
    assert_eq!(opener.fields.mhp, 106);
    assert!(opener.finality.unwrap().finalized >= 106);
    let before = run.blocks.iter().find(|b| b.height == 106).unwrap();
    assert!(before.finality.unwrap().finalized < 106);
    let c = counts(&run);
    assert_eq!(c["recoveries_applied"], 1);
    assert_eq!(c["recoveries_void"], 0);
    assert_eq!(c["set_sequence"], 2);
    assert_eq!(c["headers_refused"], 0);
}

#[test]
fn s_fin_72_a_void_record_is_counted_and_changes_nothing() {
    let run = passes("S-FIN-72");
    let c = counts(&run);
    assert_eq!(c["recoveries_applied"], 0);
    assert_eq!(c["recoveries_void"], 1);
    assert_eq!(c["set_sequence"], 0);
    // the finalized height is never lowered: it grows from block to block
    let finalized: Vec<u32> = run
        .blocks
        .iter()
        .map(|b| b.finality.unwrap().finalized)
        .collect();
    assert!(finalized.windows(2).all(|w| w[0] <= w[1]));
    let opener = run.blocks.iter().find(|b| b.height == 107).unwrap();
    assert!(opener.finality.unwrap().finalized > 10);
}

#[test]
fn s_fin_73_the_crossing_block_after_a_stall_is_judged_free_of_the_pause() {
    let run = passes("S-FIN-73");
    let opener = run
        .blocks
        .iter()
        .find(|b| b.opens && b.round == 3)
        .expect("a block opens round 3");
    assert_eq!(opener.height, 89);
    assert_eq!(opener.fields.mhp, 53);
    // without the record the chain would be paused in round 3 (two rounds since the last advance): the record
    // re-initialises the stall record at its crossing block, so no block of round 3 is paused
    assert!(
        run.blocks
            .iter()
            .filter(|b| b.round == 3)
            .all(|b| !b.finality.unwrap().paused)
    );
    let paused_before = run
        .blocks
        .iter()
        .filter(|b| b.round == 2)
        .any(|b| b.finality.unwrap().paused);
    assert!(
        !paused_before,
        "round 2 is one round after the last advance: stalled, not paused"
    );
    let c = counts(&run);
    assert_eq!(c["recoveries_applied"], 1);
    assert_eq!(c["set_sequence"], 2);
    // the seated set of round 3 is the record's: the registered validator is in it, the dropped one is not
    let set: std::collections::BTreeSet<u32> = run.seating[&3].seated.iter().copied().collect();
    assert!(set.contains(&54), "c1 (position 54) is seated");
    assert!(!set.contains(&53), "v53 is not listed");
    assert_eq!(set.len(), 53);
}

#[test]
fn a_scenario_with_a_record_is_led_by_rust_and_a_stretch_of_validators_runs_forward() {
    let text = source("S-FIN-71");
    let by_model = text.replace("\"leader\": \"rust\"", "\"leader\": \"idref\"");
    let error = FinScenario::parse(&by_model).expect_err("refused");
    assert!(error.contains("led by rust"), "{error}");
    let backwards = text.replace("v1-v53", "v9-v2");
    let error = FinScenario::parse(&backwards).expect_err("refused");
    assert!(error.contains("backwards"), "{error}");
    let stranger = text.replace("\"setId\"", "\"setid\"");
    assert!(FinScenario::parse(&stranger).is_err());
}

#[test]
fn s_fin_74_the_crossing_block_stands_in_the_slot_after_a_silent_first_slot() {
    let run = passes("S-FIN-74");
    let opener = run
        .blocks
        .iter()
        .find(|b| b.opens && b.round == 3)
        .expect("a block opens round 3");
    assert_eq!((opener.height, opener.slot), (107, 107));
    assert_eq!(opener.fields.mhp, 106);
    let c = counts(&run);
    assert_eq!(c["recoveries_applied"], 1);
    assert_eq!(c["set_sequence"], 2);
}

#[test]
fn s_fin_75_one_block_decides_two_records_in_order_and_the_second_sees_the_first() {
    let run = passes("S-FIN-75");
    assert!(run.blocks.iter().all(|b| b.round != 3));
    let opener = run
        .blocks
        .iter()
        .find(|b| b.opens && b.round == 4)
        .expect("a block opens round 4");
    assert_eq!(opener.height, 107);
    assert_eq!(opener.fields.mhp, 106);
    assert_eq!(run.recoveries.len(), 2);
    assert_eq!(
        run.recoveries
            .iter()
            .map(|r| (r.round, r.set_id))
            .collect::<Vec<_>>(),
        [(3, 2), (4, 3)]
    );
    let c = counts(&run);
    assert_eq!(c["recoveries_applied"], 2);
    assert_eq!(c["recoveries_void"], 0);
    assert_eq!(c["set_sequence"], 3);
}
