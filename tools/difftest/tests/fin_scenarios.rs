//! The scenarios of the finality release, `S-FIN-01` to `S-FIN-04` (gate A1's headless runs), and gate A3's
//! `S-FIN-05` (the stall rule), `S-FIN-06` (enforcement from the lift), `S-FIN-07` (the alert without the pause),
//! `S-FIN-08` (the stall of eighteen seats) and `S-FIN-16` (the sticky prevoted height): each chain is built with
//! the rules model leading and the state machine following (the chains the state machine leads, `S-FIN-09` to
//! `S-FIN-12`, are tested in `fin_rust_led.rs`),
//! judged against the finality reference's round module and against what its file expects, then
//! reverted and replayed. The tests write no crafted input; the one scenario that fails on purpose
//! hands the expectation check a plan whose chain shows something else.

use heartwood_difftest::lockstep::entry_keys::EntryKeys;
use heartwood_difftest::lockstep::fin_scenario::{
    FinScenario, Range, check_expectations, engines_for, engines_of, judge_against_reference,
    load_dir, run_scenario, scenario_dir,
};
use heartwood_difftest::lockstep::id::{Engine, StateEngine};
use heartwood_difftest::lockstep::slots::{Down, SlotPlan, SlotRun, run_slots};
use heartwood_difftest::n1::bridge::Bridge;
use heartwood_difftest::n1::scenario::{Verdict, parse_intent};
use serde_json::{Value, json};

fn engines() -> Vec<Box<dyn Engine>> {
    vec![
        Box::new(Bridge::start_by_slot().expect("the rules model starts")),
        Box::new(StateEngine::by_slot()),
    ]
}

fn scenario(id: &str) -> FinScenario {
    load_dir(&scenario_dir())
        .expect("the scenario files")
        .into_iter()
        .find(|s| s.id == id)
        .unwrap_or_else(|| panic!("no scenario {id}"))
}

/// Run a scenario file and require that the reference, the expectations and the revert and replay
/// check all pass.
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

#[test]
fn s_fin_01_rounds_by_slot_with_validators_down() {
    let run = passes("S-FIN-01");
    // the round of every block follows from its slot, and the round numbers run 1 to 5
    assert_eq!(run.blocks.last().unwrap().round, 5);
    assert!(run.blocks.iter().all(|b| b.round == 1 + b.slot / 53));
}

#[test]
fn s_fin_02_a_round_no_block_opens() {
    let run = passes("S-FIN-02");
    // round 3 has no block: the block after the stop opens round 4
    assert!(run.blocks.iter().all(|b| b.round != 3));
    let opener = run.blocks.iter().find(|b| b.round == 4).unwrap();
    assert!(opener.opens && opener.slot == 166);
}

#[test]
fn s_fin_03_the_ranking_is_taken_before_the_opening_block() {
    let run = passes("S-FIN-03");
    // the vote carried by the block that opens round 2 (height 54) counts from round 3 only
    let opener = run.blocks.iter().find(|b| b.round == 2).unwrap();
    assert_eq!(opener.height, 54);
}

#[test]
fn s_fin_04_the_key_table_across_rounds() {
    let run = passes("S-FIN-04");
    assert_eq!(run.updates, vec![(7, 20), (8, 53), (9, 159)]);
}

#[test]
fn s_fin_05_the_stall_rule_pauses_the_blocks_the_reference_says_and_refuses_what_the_pause_list_does_not_hold()
 {
    let run = passes("S-FIN-05");
    let paused: Vec<_> = run
        .blocks
        .iter()
        .filter(|b| b.finality.is_some_and(|f| f.paused))
        .collect();
    assert!(!paused.is_empty() && paused.len() < run.blocks.len());
    // the pause starts in round 3 (two rounds past the genesis block, the first advance not yet made) and no
    // block of round 1 or 2 is paused
    assert!(paused.iter().all(|b| b.round >= 3));
    // a block that advances the finalized height under the pause is itself paused, and the next block is free
    let mut before = 1;
    let mut advanced = Vec::new();
    for (i, b) in run.blocks.iter().enumerate() {
        let f = b.finality.expect("the finality rules are held");
        if f.paused && f.finalized > before {
            advanced.push(i);
        }
        before = f.finalized;
    }
    assert!(
        !advanced.is_empty(),
        "no block advanced the finalized height under the pause"
    );
    for i in advanced {
        let next = run
            .blocks
            .get(i + 1)
            .and_then(|b| b.finality)
            .expect("a next block");
        assert!(
            !next.paused,
            "the first block after an advance is free of the filter"
        );
    }
    // every kind off the pause list was refused with `paused` at a paused height and taken at a free one; the
    // kinds on the list never were refused with it
    let s = scenario("S-FIN-05");
    let (mut refused_off_list, mut taken_off_list, mut on_list) = (0, 0, 0);
    for o in &run.outcomes {
        let at = run
            .blocks
            .iter()
            .find(|b| b.height == o.height)
            .expect("a block");
        let was_paused = at.finality.is_some_and(|f| f.paused);
        let off_list = run.pause_kinds[o.intent].is_none();
        let said_paused = o.verdict == Verdict::Refused("paused".to_owned());
        assert_eq!(said_paused, was_paused && off_list, "intent {}", o.intent);
        refused_off_list += usize::from(said_paused);
        taken_off_list += usize::from(!was_paused && off_list && o.verdict == Verdict::Accepted);
        on_list += usize::from(!off_list);
        assert!(s.plan.intents[o.intent].is_transaction());
    }
    assert!(refused_off_list >= 10 && taken_off_list >= 10 && on_list >= 5);
}

/// The pause is judged before the rule of the operation: a burn below the minimum is refused with `paused` in a
/// paused block and with its own code in a free one. The chain holds both heights.
#[test]
fn s_fin_05_judges_the_pause_before_the_rule_of_the_operation() {
    use heartwood_difftest::n1::scenario::Kind;
    let run = passes("S-FIN-05");
    let s = scenario("S-FIN-05");
    let mut seen = std::collections::BTreeMap::new();
    for o in &run.outcomes {
        let intent = &s.plan.intents[o.intent];
        if !matches!(intent.kind, Kind::Burn { amount } if amount < 2_000_000) {
            continue;
        }
        let paused = run
            .blocks
            .iter()
            .find(|b| b.height == o.height)
            .and_then(|b| b.finality)
            .is_some_and(|f| f.paused);
        seen.insert(paused, o.verdict.clone());
    }
    let refused = |code: &str| Verdict::Refused(code.to_owned());
    assert_eq!(seen.get(&true), Some(&refused("paused")));
    assert_eq!(seen.get(&false), Some(&refused("burn_below_minimum")));
}

/// The validator registration is on the pause list: it is taken at a paused height (round 4) and at a free one
/// (round 5). A registration makes a 54th active validator, so a resignation after it is taken where the ones
/// before it are refused with `too_few_validators`; the chain holds the one taken resignation in round 5, after
/// which no round starts, so no resignation moves the seated set.
#[test]
fn s_fin_05_takes_the_validator_registrations_at_a_paused_and_a_free_height() {
    use heartwood_difftest::n1::scenario::Kind;
    let run = passes("S-FIN-05");
    let s = scenario("S-FIN-05");
    let paused_at = |height: u32| {
        run.blocks
            .iter()
            .find(|b| b.height == height)
            .and_then(|b| b.finality)
            .is_some_and(|f| f.paused)
    };
    let mut registrations = Vec::new();
    let mut resignations = Vec::new();
    for o in &run.outcomes {
        match s.plan.intents[o.intent].kind {
            Kind::Register { .. } => registrations.push((paused_at(o.height), o.verdict.clone())),
            Kind::Resign { .. } => resignations.push((o.height, o.verdict.clone())),
            _ => {}
        }
    }
    assert_eq!(
        registrations,
        vec![(true, Verdict::Accepted), (false, Verdict::Accepted)]
    );
    let first_registration = run
        .outcomes
        .iter()
        .find(|o| matches!(s.plan.intents[o.intent].kind, Kind::Register { .. }))
        .expect("a registration")
        .height;
    let last_round_start = run
        .blocks
        .iter()
        .filter(|b| b.opens)
        .map(|b| b.height)
        .max()
        .expect("a round start");
    for (height, verdict) in &resignations {
        if *height <= first_registration {
            assert_eq!(
                verdict,
                &Verdict::Refused("too_few_validators".to_owned()),
                "{height}"
            );
        } else {
            assert_eq!(verdict, &Verdict::Accepted, "{height}");
            assert!(*height > last_round_start, "{height}");
        }
    }
    assert_eq!(
        resignations
            .iter()
            .filter(|(_, v)| *v == Verdict::Accepted)
            .count(),
        1
    );
}

/// The same plan without the enforcement key is not paused: the intents the scenario expects to be refused
/// with `paused` are taken, so the scenario's own expectations fail.
#[test]
fn s_fin_05_fails_on_a_chain_that_lifts_the_fields_and_does_not_enforce() {
    let mut s = scenario("S-FIN-05");
    s.milestone = EntryKeys::parse(&["1:finality.fieldsFrom=true".to_owned()]).expect("keys");
    let mut e = engines_for(&s.milestone).expect("the engines start");
    let (_, verdicts) = run_scenario(&s, &mut e).expect("the chain is made");
    assert!(
        verdicts
            .differences
            .iter()
            .any(|l| l.contains("expected Refused(\"paused\")")),
        "{:?}",
        verdicts.differences
    );
}

/// The checker names the rule when a real chain's record has one plain fact changed: a block's pause, the record
/// of the last advance, a verdict.
#[test]
fn the_reference_refuses_a_record_that_breaks_the_stall_rule() {
    use heartwood_difftest::lockstep::fin_scenario::{judge_request, reference_request};
    let run = passes("S-FIN-05");
    let good = reference_request(&run);
    assert!(judge_request(&good).is_ok());
    let first_paused = good["blocks"]
        .as_array()
        .expect("blocks")
        .iter()
        .position(|b| b["finality"]["paused"] == json!(true))
        .expect("a paused block");
    let mut bad = good.clone();
    bad["blocks"][first_paused]["finality"]["paused"] = json!(false);
    let error = judge_request(&bad).expect_err("a block judged free over a stall");
    assert!(error.contains("judged paused"), "{error}");
    let mut bad = good.clone();
    bad["blocks"][first_paused]["finality"]["last_advance"] = json!([2, 2]);
    let error = judge_request(&bad).expect_err("a record that is not the last advance");
    assert!(error.contains("the record of the last advance"), "{error}");
    let mut bad = good.clone();
    let refused = good["outcomes"]
        .as_array()
        .expect("outcomes")
        .iter()
        .position(|o| o["verdict"] == json!("refused:paused"))
        .expect("an intent refused with paused");
    bad["outcomes"][refused]["verdict"] = json!("accepted");
    let error = judge_request(&bad).expect_err("a kind off the pause list taken under the pause");
    assert!(error.contains("verdict accepted"), "{error}");
    let mut bad = good.clone();
    bad["blocks"][first_paused + 1]["mhp"] = json!(0);
    let error = judge_request(&bad).expect_err("a header without the expected prevoted height");
    assert!(error.contains("max_height_prevoted"), "{error}");
    // the header rules of the enforced phase: rule 2 refuses the header whose prevoted height is not the expected one
    assert!(
        error.contains("refuses the header by rule 2 (phase enforced)"),
        "{error}"
    );
}

/// The reference judges the header rules of every header in the chain's phase: on S-FIN-05 (enforced) every
/// header is judged and none refused, rule 3's floor is in play on most of them, and nothing is counted only; on
/// S-FIN-01 (no finality key) every header is judged by rule 0, and a header whose prevoted height is not zero
/// breaks it. The one changed value is a plain number of the record handed to the checker.
#[test]
fn the_reference_judges_the_header_rules_of_every_header_in_the_chain_s_phase() {
    use heartwood_difftest::lockstep::fin_scenario::{judge_request, reference_request};
    let run = passes("S-FIN-05");
    let request = reference_request(&run);
    assert_eq!(request["phase"], json!("enforced"));
    let report = judge_request(&request).expect("the reference agrees");
    let count = |name: &str| report.counts.get(name).copied();
    let blocks = run.blocks.len() as u64;
    assert_eq!(count("headers_judged"), Some(blocks));
    assert_eq!(count("headers_refused"), Some(0));
    assert_eq!(count("rules_counted"), Some(0));
    assert!(count("floor_in_reach").is_some_and(|n| n > blocks / 2));
    let paused = run
        .blocks
        .iter()
        .filter(|b| b.finality.is_some_and(|f| f.paused))
        .count() as u64;
    assert_eq!(count("level_paused"), Some(paused));
    assert_eq!(
        count("level_ok").unwrap_or(0) + count("level_stalled").unwrap_or(0) + paused,
        blocks
    );
    // the first block after which the finalized height is above the anchor
    let first = run
        .blocks
        .iter()
        .find(|b| b.finality.is_some_and(|f| f.finalized > 1))
        .map(|b| u64::from(b.height));
    assert_eq!(count("first_finalized"), first);
    // every header above the genesis block carries the fields from the lift
    let lift = &run.blocks[0];
    assert_eq!((lift.height, lift.fields.mhpf, lift.fields.mhp), (2, 0, 1));
    assert_ne!(lift.fields.set_hash, [0; 32]);

    let run = passes("S-FIN-01");
    let request = reference_request(&run);
    assert_eq!(request["phase"], json!("pre_lift"));
    let report = judge_request(&request).expect("the reference agrees");
    assert_eq!(
        report.counts.get("headers_judged"),
        Some(&(run.blocks.len() as u64))
    );
    assert_eq!(report.counts.get("headers_refused"), Some(&0));
    assert!(run.blocks.iter().all(|b| b.fields == Default::default()));
    let mut bad = request.clone();
    bad["blocks"][3]["mhp"] = json!(1);
    let error = judge_request(&bad).expect_err("a nonzero field before the lift");
    assert!(error.contains("breaks rule 0 before the lift"), "{error}");
}

/// The follower judges every header with the block processor's rule functions: the rules model's chain without
/// the finality keys (every header's three fields zero, as they must be there) followed by a state machine whose
/// first entry lifts the fields does not run, and the follower names rule 4 at the first block (the zero set
/// hash is not the hash of the round's seated set).
#[test]
fn a_follower_that_lifts_the_fields_refuses_the_zero_set_hash_of_a_chain_without_the_keys() {
    let s = scenario("S-FIN-01");
    let lifted = EntryKeys::parse(&["1:finality.fieldsFrom=true".to_owned()]).expect("keys");
    let mut e: Vec<Box<dyn Engine>> = vec![
        Box::new(Bridge::start_by_slot().expect("the rules model")),
        Box::new(StateEngine::by_slot_with(&lifted)),
    ];
    let error = run_slots(&mut e, &s.plan).expect_err("the run must fail");
    assert!(
        error.contains(
            "height 2: the processor's rule 1 or 4 refuses the header: set_hash_mismatch"
        ),
        "{error}"
    );
}

/// The state's own stall rule is compared with the model's, block by block: S-FIN-05 followed by a state machine
/// whose pause threshold is one round later does not run, and the follower names the first block the model judged
/// paused and the state did not.
#[test]
fn s_fin_05_fails_with_a_follower_whose_pause_comes_a_round_later() {
    let s = scenario("S-FIN-05");
    let later = EntryKeys::parse(&[
        "1:finality.fieldsFrom=true".to_owned(),
        "1:finality.rulesFrom=true".to_owned(),
        "1:finality.stallAlertRounds=1".to_owned(),
        "1:finality.stallPauseRounds=3".to_owned(),
    ])
    .expect("keys");
    let mut e: Vec<Box<dyn Engine>> = vec![
        Box::new(Bridge::start_by_slot_with(&s.milestone).expect("the rules model")),
        Box::new(StateEngine::by_slot_with(&later)),
    ];
    let error = run_slots(&mut e, &s.plan).expect_err("the run must fail");
    assert!(error.contains("the model judged it paused"), "{error}");
}

/// The scenario's kill for S-FIN-01: the same plan, followed by a state machine that counts the rounds
/// by height, does not run.
#[test]
fn s_fin_01_fails_with_a_follower_that_counts_rounds_by_height() {
    let s = scenario("S-FIN-01");
    let mut e: Vec<Box<dyn Engine>> = vec![
        Box::new(Bridge::start_by_slot().expect("the rules model")),
        Box::new(StateEngine::default()),
    ];
    let error = run_slots(&mut e, &s.plan).expect_err("the run must fail");
    assert!(error.contains("state at height"), "{error}");
}

#[test]
fn the_files_are_the_scenarios_built_so_far() {
    let all = load_dir(&scenario_dir()).expect("the scenario files");
    let listed: Vec<(&str, &str, u8)> = all
        .iter()
        .map(|s| (s.id.as_str(), s.gate.as_str(), s.format))
        .collect();
    assert_eq!(
        listed,
        [
            ("S-FIN-01", "A1", 1),
            ("S-FIN-02", "A1", 1),
            ("S-FIN-03", "A1", 1),
            ("S-FIN-04", "A1", 1),
            ("S-FIN-05", "A3", 2),
            ("S-FIN-06", "A3", 2),
            ("S-FIN-07", "A3", 2),
            ("S-FIN-08", "A3", 1),
            ("S-FIN-09", "A3", 2),
            ("S-FIN-10", "A3", 2),
            ("S-FIN-11", "A3", 2),
            ("S-FIN-12", "A3", 2),
            ("S-FIN-13", "A3", 2),
            ("S-FIN-14", "A3", 2),
            ("S-FIN-15", "A3", 2),
            ("S-FIN-16", "A3", 2),
            ("S-FIN-17", "A3", 2),
            ("S-FIN-18", "A3", 2),
            ("S-FIN-19", "A3", 2),
        ]
    );
    // the chains that move the seated set of an enforced chain, or carry evidence, are led by the state machine;
    // the others by the rules model
    let rust_led: Vec<&str> = all
        .iter()
        .filter(|s| s.leader == heartwood_difftest::lockstep::fin_scenario::Leader::Rust)
        .map(|s| s.id.as_str())
        .collect();
    assert_eq!(
        rust_led,
        [
            "S-FIN-09", "S-FIN-10", "S-FIN-11", "S-FIN-12", "S-FIN-13", "S-FIN-14", "S-FIN-15",
            "S-FIN-17", "S-FIN-18", "S-FIN-19"
        ]
    );
    // the two-tips are in the scenarios of the evidence only
    let with_twotips: Vec<&str> = all
        .iter()
        .filter(|s| !s.plan.twotips.is_empty())
        .map(|s| s.id.as_str())
        .collect();
    assert_eq!(
        with_twotips,
        [
            "S-FIN-13", "S-FIN-14", "S-FIN-15", "S-FIN-17", "S-FIN-18", "S-FIN-19"
        ]
    );
    for s in &all {
        assert!(s.plan.rounds <= 5, "{}", s.id);
        // the scenarios of the enforced chains are of format 2 and name both finality switches; the others name none
        assert_eq!(s.milestone.is_empty(), s.format == 1, "{}", s.id);
        assert_eq!(
            s.milestone.switch_is_on("finality.rulesFrom"),
            s.format == 2,
            "{}",
            s.id
        );
    }
}

/// The reference's counts of a run, for the tests that read them.
fn counts(run: &SlotRun) -> std::collections::BTreeMap<String, u64> {
    judge_against_reference(run)
        .expect("the reference agrees")
        .counts
}

/// `S-FIN-06`: finality enforced from the lift on an honest chain. The first finalization comes at or before
/// height 121, the finalized height then advances in every round, no block is paused or at the alert level, and
/// no header rule refuses a header on either side (the follower judges each one with the processor's rules and
/// would stop the run).
#[test]
fn s_fin_06_enforcement_from_the_lift_finalizes_in_every_round_and_no_header_rule_refuses() {
    let run = passes("S-FIN-06");
    let c = counts(&run);
    let first = c["first_finalized"];
    assert!((2..=121).contains(&first), "first finalization at {first}");
    assert_eq!((c["headers_refused"], c["rules_counted"]), (0, 0));
    assert_eq!(c["level_ok"], run.blocks.len() as u64);
    let finalized_at_end = |round: u32| {
        run.blocks
            .iter()
            .rfind(|b| b.round == round)
            .and_then(|b| b.finality)
            .map(|f| f.finalized)
            .expect("a block in the round")
    };
    for round in 2..=5 {
        assert!(
            finalized_at_end(round) > finalized_at_end(round - 1),
            "round {round} made no advance"
        );
    }
    // the header of every block carries the expected prevoted height after its parent
    let mut expected = 1;
    for b in &run.blocks {
        assert_eq!(b.fields.mhp, expected, "height {}", b.height);
        expected = b.finality.expect("the finality rules are held").expected;
    }

    // the expectations of format 2 fail when the chain shows something else
    let s = scenario("S-FIN-06");
    let reference = judge_against_reference(&run).expect("the reference agrees");
    let mut wrong = s.clone();
    wrong.expect.first_finalized = Some(Range { min: 2, max: 3 });
    wrong.expect.levels = [None, Some(Range { min: 1, max: 9 }), None];
    wrong.expect.verdicts = [None, None, Some(Range { min: 0, max: 1 })];
    wrong.expect.sticky_blocks = Some(Range { min: 1, max: 9 });
    let lines = check_expectations(&wrong, &run, &reference);
    for want in [
        "first finalization at height",
        "blocks at level stalled:",
        "headers floorInReach:",
        "blocks held by the sticky rule:",
    ] {
        assert!(
            lines.iter().any(|l| l.starts_with(want)),
            "{want}: {lines:?}"
        );
    }
    assert_eq!(lines.len(), 4, "{lines:?}");
}

/// `S-FIN-07`: the alert without the pause. With the alert after one round and the pause after three, a stall of
/// two rounds (eighteen validators down for slots 1 to 95, the first advance in round 3) puts rounds 2 and 3 at the
/// alert level and no block in the pause: every transfer is taken, the ones at the alert level among them.
#[test]
fn s_fin_07_the_alert_level_is_reached_and_the_pause_is_not() {
    let run = passes("S-FIN-07");
    let c = counts(&run);
    let first = c["first_finalized"];
    assert!(c["level_stalled"] > 0 && c["level_paused"] == 0);
    assert!(
        run.blocks
            .iter()
            .all(|b| b.finality.is_some_and(|f| !f.paused))
    );
    // the first advance is in round 3, two rounds past the record of the genesis block
    let advance = run
        .blocks
        .iter()
        .find(|b| u64::from(b.height) == first)
        .expect("the block of the first advance");
    assert_eq!(advance.round, 3);
    let in_stall = run
        .outcomes
        .iter()
        .filter(|o| {
            let round = run
                .blocks
                .iter()
                .find(|b| b.height == o.height)
                .map(|b| b.round);
            u64::from(o.height) < first && round >= Some(2)
        })
        .count();
    assert!(in_stall >= 3, "{in_stall} transfers stand in the stall");
    assert!(run.outcomes.iter().all(|o| o.verdict == Verdict::Accepted));
}

/// The kill of S-FIN-07: the same plan with the pause after two rounds pauses round 3, so its transfers are
/// refused with `paused` and the scenario's own expectations fail.
#[test]
fn s_fin_07_fails_when_the_pause_comes_after_two_rounds() {
    let mut s = scenario("S-FIN-07");
    s.milestone = EntryKeys::parse(&[
        "1:finality.fieldsFrom=true".to_owned(),
        "1:finality.rulesFrom=true".to_owned(),
        "1:finality.stallAlertRounds=1".to_owned(),
        "1:finality.stallPauseRounds=2".to_owned(),
    ])
    .expect("keys");
    let mut e = engines_for(&s.milestone).expect("the engines start");
    let (_, verdicts) = run_scenario(&s, &mut e).expect("the chain is made");
    for want in [
        "blocks judged paused, expected 0..=0",
        "Refused(\"paused\")",
    ] {
        assert!(
            verdicts.differences.iter().any(|l| l.contains(want)),
            "{want}: {:?}",
            verdicts.differences
        );
    }
}

/// `S-FIN-16`: with eighteen validators down from slot 6 nothing finalizes, and once the chain is more than the
/// reach (158 heights) past the expected prevoted height, no height within the reach holds 36 prevotes: the sticky
/// rule alone keeps the expected height, both sides write and accept it in every header, and it never decreases.
#[test]
fn s_fin_16_the_expected_prevoted_height_stays_sticky_past_the_reach() {
    let run = passes("S-FIN-16");
    let c = counts(&run);
    assert!(c["sticky_held"] > 0);
    assert_eq!((c["headers_refused"], c["first_finalized"]), (0, 0));
    let mut expected = 1;
    for b in &run.blocks {
        let f = b.finality.expect("the finality rules are held");
        assert_eq!(b.fields.mhp, expected, "height {}", b.height);
        assert!(
            f.expected >= expected,
            "height {}: the expected height fell",
            b.height
        );
        assert_eq!(f.finalized, 1, "height {}", b.height);
        expected = f.expected;
    }
    let tip = run.blocks.last().expect("a tip");
    assert!(
        expected > 1 && expected + 158 < tip.height,
        "expected {expected} at tip {}",
        tip.height
    );
}
/// `S-FIN-08`: the forgers of eighteen seats are off for rounds 2 and 3 (slots 53 to 158, 106 slots,
/// longer than the reach of 53) and back in rounds 4 and 5. The seats are a permutation of the 53
/// validators in each round, so each of the eighteen misses exactly its slot of each of the two
/// rounds; nobody else misses one. Round 1 holds slots 0 (the genesis block) to 52, so 52 blocks.
#[test]
fn s_fin_08_eighteen_seats_are_off_for_two_rounds_and_back() {
    let run = passes("S-FIN-08");
    let off = |producer: u32| (1..=18).contains(&producer);
    for block in &run.blocks {
        let stalled = (2..=3).contains(&block.round);
        assert!(
            !(stalled && off(block.producer)),
            "height {}: v{} forged in round {}",
            block.height,
            block.producer,
            block.round
        );
    }
    let per_round: Vec<usize> = (1..=5)
        .map(|round| run.blocks.iter().filter(|b| b.round == round).count())
        .collect();
    assert_eq!(per_round, [52, 35, 35, 53, 53], "{per_round:?}");
    let missed: usize = run.blocks.iter().map(|b| b.missed.len()).sum();
    assert_eq!(missed, 36);
    assert!(
        run.blocks
            .iter()
            .flat_map(|b| b.missed.iter())
            .all(|(slot, producer)| (53..=158).contains(slot) && off(*producer))
    );
}

/// The expectations of a scenario fail when the chain shows something else.
#[test]
fn a_scenario_fails_when_the_chain_shows_something_else() {
    let mut e = engines();
    let run = run_slots(&mut e, &short_plan()).expect("the chain is made");
    let reference = judge_against_reference(&run).expect("the reference agrees");
    let mut s = scenario("S-FIN-01");
    s.plan = short_plan();
    s.expect.blocks = Some(Range { min: 1, max: 2 });
    s.expect.empty_rounds = Some(vec![2]);
    s.expect.seated_top = vec![(2, vec![1, 2, 3])];
    s.expect.key_effective = vec![(9, 2)];
    let lines = check_expectations(&s, &run, &reference);
    assert!(
        lines.iter().any(|l| l.contains("blocks, expected")),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.contains("empty rounds")),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.contains("the first 3 seats")),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.contains("updated no key")),
        "{lines:?}"
    );
}

fn short_plan() -> SlotPlan {
    SlotPlan {
        name: "short".to_owned(),
        seed: "fin-short".to_owned(),
        rounds: 2,
        accounts: vec!["a1".to_owned(), "a2".to_owned()],
        intents: vec![
            parse_intent(
                0,
                &json!({"at": 3, "kind": "transfer", "sender": "a1", "to": [["a2", "100000000"]]}),
            )
            .unwrap(),
        ],
        funding: [("a1".to_owned(), 1_000_000_000_000u128)].into(),
        down: vec![Down {
            validator: "v5".to_owned(),
            from: 1,
            to: 105,
        }],
        silent: vec![(30, 33)],
        twotips: Vec::new(),
        recoveries: Vec::new(),
    }
}

/// `vectors/fin/{genesis,chains}/slots.json` has the structure the producer makes of
/// `chains/slots.json`: the same blocks in the same slots by the same producers, with the same
/// rewards. (Signatures are hedged, so a chain made again has other bytes and other ids; the stored
/// chain is a vector made once, replayed by the block processor with every signature verified.)
#[test]
fn the_stored_chain_by_slot_has_the_structure_the_producer_makes() {
    use heartwood_crypto::blocks::decode_header;
    let path = scenario_dir().join("../../chains/slots.json");
    let s = FinScenario::load(&path).expect("the chain's scenario");
    let mut e = engines();
    let (run, verdicts) = run_scenario(&s, &mut e).expect("the chain is made");
    assert!(
        verdicts.differences.is_empty(),
        "{:?}",
        verdicts.differences
    );
    let dir = heartwood_difftest::subjects::api_v2::fin_dir();
    let text =
        std::fs::read_to_string(dir.join("chains").join("slots.json")).expect("a stored file");
    let stored: Value = serde_json::from_str(&text).expect("JSON");
    let blocks = stored["blocks"].as_array().expect("blocks");
    assert_eq!(blocks.len(), run.blocks.len(), "the number of blocks");
    for (made, raw) in run.blocks.iter().zip(blocks) {
        let bytes = heartwood_primitives::hex::decode(raw.as_str().expect("hex")).expect("hex");
        let header =
            decode_header(&bytes[..249], |version, _| version == 1, false).expect("a header");
        assert_eq!(header.height, made.height);
        assert_eq!(header.timestamp / 8, made.slot, "height {}", made.height);
        assert_eq!(header.reward, made.reward, "height {}", made.height);
        let role = format!("v{}", made.producer);
        assert_eq!(
            heartwood_primitives::hex::encode(&header.producer),
            run.stored.accounts[&role],
            "height {}",
            made.height
        );
    }
}

/// The checker names each rule it applies when a real chain's record has one plain fact changed. The
/// record is the facts of S-FIN-04 (a key update in each of three places and an empty round): numbers
/// and positions, never a byte of a block or a signature and never a key id.
#[test]
fn the_reference_refuses_a_record_that_breaks_the_key_the_shuffle_or_the_empty_round() {
    use heartwood_difftest::lockstep::fin_scenario::{judge_request, reference_request};
    let s = scenario("S-FIN-04");
    let mut e = engines();
    let (run, verdicts) = run_scenario(&s, &mut e).expect("the chain is made");
    assert!(
        verdicts.differences.is_empty(),
        "{:?}",
        verdicts.differences
    );
    let good = reference_request(&run);
    judge_request(&good).expect("the record of the real chain is accepted");
    let refused = |edit: &dyn Fn(&mut Value)| -> String {
        let mut request = good.clone();
        edit(&mut request);
        judge_request(&request).expect_err("the record must be refused")
    };
    // the block of v7 in round 3, used for the producer rule below
    let late = run
        .blocks
        .iter()
        .position(|b| b.producer == 7 && b.round == 3)
        .expect("v7 forges in round 3");
    // a second key update while one is pending (v7's second, in the block after its first)
    assert!(
        refused(&|r| r["updates"]
            .as_array_mut()
            .unwrap()
            .push(json!({"validator": 7, "height": 21})))
        .contains("second pending key")
    );
    // the forging order of a round is the shuffle of its seated list for the round number
    assert!(
        refused(&|r| {
            let order = r["seating"]["2"]["order"].as_array_mut().unwrap();
            order.swap(0, 1);
        })
        .contains("shuffle")
    );
    // the slots of the empty round go to the seated validators in the shuffle of its number
    let after = run
        .blocks
        .iter()
        .position(|b| b.missed.len() >= 53)
        .expect("the block after the empty round");
    assert!(
        refused(&|r| {
            let missed = r["blocks"][after]["missed"].as_array_mut().unwrap();
            let first = missed[0][1].clone();
            missed[0][1] = missed[1][1].clone();
            missed[1][1] = first;
        })
        .contains("empty round")
    );
    // a validator that forges twice in a round
    assert!(
        refused(&|r| {
            let previous = r["blocks"][late - 1]["producer"].clone();
            r["blocks"][late]["producer"] = previous;
        })
        .contains("producer")
    );
}

/// Format 1 reads as it did: every file of format 1 loads, and a format-1 file that names a member of format 2
/// (the leader, or an expectation of the enforced chains) is refused by name. The texts are scenario files, plain
/// values: no block, key or signature.
#[test]
fn a_format_1_file_reads_as_it_did_and_refuses_the_members_of_format_2() {
    use heartwood_difftest::lockstep::fin_scenario::{FORMAT, Leader};
    let path = scenario_dir().join("s-fin-01-rounds-by-slot.json");
    let text = std::fs::read_to_string(&path).expect("the file");
    let s = FinScenario::parse(&text).expect("a format-1 file");
    assert_eq!((s.format, s.leader), (1, Leader::Idref));
    let value: Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(value["format"], json!(FORMAT));
    let mut with_leader = value.clone();
    with_leader["leader"] = json!("idref");
    let error = FinScenario::parse(&with_leader.to_string()).expect_err("no leader in format 1");
    assert!(error.contains("\"leader\" is not a field"), "{error}");
    for member in [
        "firstFinalized",
        "stickyBlocks",
        "setSequence",
        "withheldBlocks",
    ] {
        let mut more = value.clone();
        more["expect"][member] = json!({"min": 1, "max": 2});
        let error =
            FinScenario::parse(&more.to_string()).expect_err("no such expectation in format 1");
        assert!(
            error.contains(&format!("{member:?} is not a field")),
            "{error}"
        );
    }
    for member in ["levels", "verdicts", "seatChanges", "jailed", "evidence"] {
        let mut more = value.clone();
        more["expect"][member] = json!({});
        let error =
            FinScenario::parse(&more.to_string()).expect_err("no such expectation in format 1");
        assert!(
            error.contains(&format!("{member:?} is not a field")),
            "{error}"
        );
    }
}

/// Format 2 names its leader: the rules model (`idref`, also when the member is absent) or the state machine
/// (`rust`); any other name is refused; the new expectations take only their own members.
#[test]
fn a_format_2_file_names_its_leader_and_its_expectations() {
    use heartwood_difftest::lockstep::fin_scenario::{FORMAT_2, Leader};
    let path = scenario_dir().join("s-fin-01-rounds-by-slot.json");
    let mut value: Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("the file")).expect("JSON");
    value["format"] = json!(FORMAT_2);
    let s = FinScenario::parse(&value.to_string()).expect("format 2 without a leader");
    assert_eq!((s.format, s.leader), (2, Leader::Idref));
    value["leader"] = json!("idref");
    value["expect"]["firstFinalized"] = json!({"min": 2, "max": 121});
    value["expect"]["levels"] =
        json!({"ok": {"min": 0, "max": 300}, "paused": {"min": 0, "max": 0}});
    value["expect"]["verdicts"] = json!({"refused": {"min": 0, "max": 0}});
    value["expect"]["stickyBlocks"] = json!({"min": 0, "max": 0});
    let s = FinScenario::parse(&value.to_string()).expect("format 2 with its members");
    assert_eq!(s.expect.first_finalized, Some(Range { min: 2, max: 121 }));
    assert_eq!(
        s.expect.levels,
        [
            Some(Range { min: 0, max: 300 }),
            None,
            Some(Range { min: 0, max: 0 })
        ]
    );
    assert_eq!(
        s.expect.verdicts,
        [Some(Range { min: 0, max: 0 }), None, None]
    );
    let refused = |edit: &dyn Fn(&mut Value)| -> String {
        let mut v = value.clone();
        edit(&mut v);
        FinScenario::parse(&v.to_string()).expect_err("must be refused")
    };
    let mut led = value.clone();
    led["leader"] = json!("rust");
    led["expect"]["seatChanges"] = json!([
        {"electionRound": 2, "effectRound": 4, "leaving": "v26", "entering": "a1"},
        {"electionRound": 4, "effectRound": null, "leaving": "v3", "entering": "v26"}
    ]);
    led["expect"]["setSequence"] = json!({"min": 1, "max": 1});
    let s = FinScenario::parse(&led.to_string()).expect("a Rust-led file");
    assert_eq!(s.leader, Leader::Rust);
    assert_eq!(s.expect.set_sequence, Some(Range { min: 1, max: 1 }));
    let changes = s.expect.seat_changes.expect("seat changes");
    assert_eq!(changes.len(), 2);
    assert_eq!(
        (
            changes[0].election_round,
            changes[0].effect_round,
            changes[0].leaving.as_str(),
            changes[0].entering.as_str()
        ),
        (2, Some(4), "v26", "a1")
    );
    assert_eq!(changes[1].effect_round, None);
    assert!(refused(&|v| v["leader"] = json!("model")).contains("is not idref or rust"));
    assert!(
        refused(&|v| v["expect"]["seatChanges"] =
            json!([{"electionRound": 2, "leaving": "v1", "entering": "a1"}]))
        .contains("names its effectRound")
    );
    assert!(
        refused(
            &|v| v["expect"]["seatChanges"] = json!([{"electionRound": 2, "effectRound": 3,
            "leaving": "v1", "entering": "a1", "sequence": 1}])
        )
        .contains("\"sequence\" is not a field")
    );
    assert!(refused(&|v| v["expect"]["seatChanges"] = json!({})).contains("is a list"));
    assert!(
        refused(&|v| v["expect"]["levels"] = json!({"alert": {"min": 0, "max": 1}}))
            .contains("\"alert\" is not a field")
    );
    assert!(refused(&|v| v["expect"]["verdicts"] = json!({})).contains("names nothing"));
    assert!(
        refused(&|v| v["expect"]["firstFinalized"] = json!({"min": 3, "max": 2}))
            .contains("min is above max")
    );
    assert!(
        refused(&|v| v["twotips"] =
            json!([{"slot": 10, "producer": 11, "sibling": true, "child_on_second": false}]))
        .contains("led by rust")
    );
    assert!(
        refused(
            &|v| v["twotips"] = json!([{"slot": 10, "producer": 12, "sibling": true,
            "child_on_second": false}])
        )
        .contains("forging index is 11")
    );
    assert!(
        refused(&|v| v["expect"]["jailed"] = json!([{"validator": "v11", "slot": 10}]))
            .contains("is a whole number")
    );
    assert!(
        refused(&|v| v["expect"]["evidence"] = json!({"withheld": {"min": 0, "max": 0}}))
            .contains("\"withheld\" is not a field")
    );
    assert!(
        refused(&|v| v["format"] = json!("heartwood-fin-scenario/3")).contains("format is not")
    );
}
