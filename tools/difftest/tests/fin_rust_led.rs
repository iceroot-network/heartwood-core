//! The Rust-led lockstep (`src/lockstep/rust_led.rs`): chains by slot that the state machine forges and
//! applies through the node's block processor, followed by a second state machine that is restarted by a
//! replay from the genesis block at every round start, and judged by the finality reference alone
//! (`ref_check.py`, with the set-change judge over `finality_ref.setchange`).
//!
//! The scenarios are `S-FIN-09` to `S-FIN-12` (gate A3): the gated set change of `docs/finality.md`
//! section 11 at cadences 1 and 2, a resignation that frees its seat, and a stall across a pending change.
//! Every block is made by the production builders and signed by its producer's valid key; nothing is
//! altered after it is made. The kills are configurations (another cadence, another leader), never an
//! altered block.

use std::collections::BTreeSet;

use heartwood_difftest::lockstep::entry_keys::EntryKeys;
use heartwood_difftest::lockstep::fin_scenario::{
    FinScenario, Leader, ReferenceReport, engines_for, engines_of, judge_against_reference,
    leader_config_differences, load_dir, replay_restart_differences, restart_differences,
    revert_and_replay, role_of_position, run_scenario, rust_led_engines, scenario_dir,
};
use heartwood_difftest::lockstep::id::{Engine, StateEngine};
use heartwood_difftest::lockstep::slots::{Restart, SlotRun, run_slots};
use heartwood_difftest::n1::mapping::SEATS;

fn scenario(id: &str) -> FinScenario {
    load_dir(&scenario_dir())
        .expect("the scenario files")
        .into_iter()
        .find(|s| s.id == id)
        .unwrap_or_else(|| panic!("no scenario {id}"))
}

/// Run a scenario file with its engines and require that the reference, the expectations and the revert
/// and replay check all pass; answers the run and the reference's report.
fn passes(id: &str) -> (FinScenario, SlotRun, ReferenceReport) {
    let s = scenario(id);
    assert_eq!(s.leader, Leader::Rust, "{id} is led by the state machine");
    let mut e = engines_of(&s).expect("the engines start");
    let (run, verdicts) = run_scenario(&s, &mut e).expect("the chain is made");
    assert!(
        verdicts.differences.is_empty(),
        "{id}: {:?}",
        verdicts.differences
    );
    let reference = judge_against_reference(&run).expect("the reference agrees");
    (s, run, reference)
}

/// The finalized height after the block at `height` (the genesis block: 1).
fn finalized_after(run: &SlotRun, height: u32) -> u32 {
    if height <= 1 {
        return 1;
    }
    run.blocks
        .iter()
        .find(|b| b.height == height)
        .and_then(|b| b.finality)
        .map(|f| f.finalized)
        .expect("a finality record")
}

/// The height of the block that opened `round`.
fn opener(run: &SlotRun, round: u32) -> u32 {
    run.blocks
        .iter()
        .find(|b| b.round == round && b.opens)
        .map(|b| b.height)
        .unwrap_or_else(|| panic!("round {round} has no opening block"))
}

fn seated(run: &SlotRun, round: u32) -> BTreeSet<u32> {
    run.seating[&round].seated.iter().copied().collect()
}

/// The followers of a Rust-led chain: the one in the run is restarted by a replay from the genesis block at
/// every round start and must come back to the leader's digest after every block (the run stops otherwise);
/// a fresh state machine that follows the stored blocks from the genesis block reaches the leader's digest
/// after every block; and the last blocks are taken back from both engines and given again.
#[test]
fn the_followers_replay_a_rust_led_chain_with_equal_digests() {
    let s = scenario("S-FIN-09");
    let mut e = rust_led_engines(&s.milestone);
    let run = run_slots(&mut e, &s.plan).expect("the chain is made");
    assert_eq!(run.engines, ["state-leader", "state"]);
    // the follower was restarted at the opener of the last round, by a replay of the whole chain
    assert_eq!(run.restarted_at, opener(&run, 5));
    // the run's own follower was restarted at every round start after the first, each time by a replay of every
    // block it had followed from the genesis block
    let openers: Vec<u32> = (2..=5).map(|round| opener(&run, round)).collect();
    assert_eq!(
        run.restarts.iter().map(|r| r.height).collect::<Vec<_>>(),
        openers
    );
    assert!(run.restarts.iter().all(|r| r.engine == "state"));
    assert_eq!(
        run.restarts.iter().map(|r| r.replayed).sum::<u64>(),
        openers.iter().map(|h| u64::from(h - 1)).sum::<u64>()
    );
    assert_eq!(restart_differences(&s, &run), Vec::<String>::new());
    // a fresh follower, started from the same genesis block, reaches every digest of the run
    let made = run.genesis.build();
    let mut fresh = StateEngine::by_slot_with(&s.milestone);
    let started = fresh.init(&made, SEATS).expect("the genesis state");
    assert_eq!(started.digest, run.digests[0]);
    for (index, block) in run.followed.iter().enumerate() {
        let digest = fresh.follow(block).expect("the follower takes the block");
        assert_eq!(digest, run.digests[index + 1], "height {}", index + 2);
    }
    // a restart of a replaying follower replays every block it followed and lands on the same digest
    let mut again = StateEngine::replaying(&s.milestone);
    again.init(&made, SEATS).expect("the genesis state");
    for block in &run.followed[..100] {
        again.follow(block).expect("the follower takes the block");
    }
    assert_eq!(again.restart(), Ok(true));
    assert_eq!(again.replayed(), 100);
    for (index, block) in run.followed[100..].iter().enumerate() {
        let digest = again
            .follow(block)
            .expect("the restarted follower takes the block");
        assert_eq!(digest, run.digests[index + 101], "height {}", index + 102);
    }
    // both engines take back the blocks since the restart and the follower takes them again
    let since = run
        .blocks
        .iter()
        .filter(|b| b.height > run.restarted_at)
        .count();
    assert!(since >= 7, "{since} blocks since the restart");
    revert_and_replay(&mut e, &run, since).expect("the revert and the replay");
}

/// The check of the run's follower restarts, on plain values: a round start without a restart, a restart that
/// answered without replaying, one that replayed a block short, and one away from a round start are each a
/// difference; restarts that replayed every block followed are none.
#[test]
fn a_follower_restart_that_replays_short_is_a_difference() {
    let restart = |height: u32, replayed: u64| Restart {
        engine: "state",
        height,
        followed: height - 1,
        replayed,
    };
    assert_eq!(
        replay_restart_differences(&[54, 107], &[restart(54, 53), restart(107, 106)]),
        Vec::<String>::new()
    );
    let lines = replay_restart_differences(
        &[54, 107, 160],
        &[restart(54, 0), restart(107, 105), restart(150, 149)],
    );
    assert_eq!(
        lines,
        [
            "height 54: the restart of state replayed 0 blocks from the genesis block, it had followed 53",
            "height 107: the restart of state replayed 105 blocks from the genesis block, it had followed 106",
            "height 160: the follower was not restarted at the round start",
            "height 150: state was restarted away from a round start",
        ]
    );
}

/// `S-FIN-09`: at a cadence of one round the first check is the opener of round 2; it records one change, the
/// registrant entering for the lowest-ranked seated validator; the change takes effect at the first round start
/// whose parent already has the election block final and not at an earlier one; from then the entering validator
/// forges with the key it registered, and the set sequence is 1.
#[test]
fn one_seat_changes_after_the_election_block_is_final() {
    let (s, run, reference) = passes("S-FIN-09");
    assert_eq!(
        reference.seat_changes.len(),
        1,
        "{:?}",
        reference.seat_changes
    );
    let change = reference.seat_changes[0];
    assert_eq!(change.election_round, 2);
    assert_eq!(change.election_height, opener(&run, 2));
    assert_eq!(role_of_position(&s.plan, change.entering), "c1");
    let effect = change.effect_round.expect("the change takes effect");
    // the parent of the effect round's opener has the election block final; the opener of the round before did not
    assert!(finalized_after(&run, opener(&run, effect) - 1) >= change.election_height);
    assert!(finalized_after(&run, opener(&run, effect - 1) - 1) < change.election_height);
    // one seat differs, and only from the effect round
    for round in 2..effect {
        assert_eq!(seated(&run, round), seated(&run, 1), "round {round}");
    }
    let before = seated(&run, effect - 1);
    let after = seated(&run, effect);
    assert_eq!(
        before.difference(&after).copied().collect::<Vec<_>>(),
        [change.leaving]
    );
    assert_eq!(
        after.difference(&before).copied().collect::<Vec<_>>(),
        [change.entering]
    );
    // the entrant forges in the effect round or later, with the consensus key of its registration
    let (_, key) = &run.account_keys[&change.entering];
    let forged: Vec<_> = run
        .blocks
        .iter()
        .filter(|b| b.producer == change.entering)
        .collect();
    assert!(!forged.is_empty(), "the entrant forges");
    assert!(forged.iter().all(|b| b.round >= effect && b.key_id == *key));
    assert!(
        run.blocks
            .iter()
            .all(|b| b.round < effect || b.producer != change.leaving),
        "the leaving validator forges no block from the effect round"
    );
    assert_eq!(reference.counts["set_sequence"], 1);
    assert_eq!(run.seating[&5].gate.as_ref().expect("facts").sequence, 1);
    // the judge takes the cadence from the scenario's keys, not from the leader's milestone values: the same
    // chain judged as one of a cadence of three rounds is refused at the check the node made in round 2
    assert_eq!(run.milestone, s.milestone);
    let mut other = run.clone();
    other.milestone = EntryKeys::parse(&[
        "1:finality.fieldsFrom=true".to_owned(),
        "1:finality.rulesFrom=true".to_owned(),
        "1:finality.electionCheckRounds=3".to_owned(),
    ])
    .expect("keys");
    let error = judge_against_reference(&other).expect_err("another cadence is refused");
    assert!(
        error.contains(&format!("height {} (round 2)", opener(&run, 2))),
        "{error}"
    );
}

/// The leader's milestone values against the scenario's keys, on plain values: a switch the leader reports
/// otherwise (also one it leaves out) and a number of rounds the scenario sets that the leader reports otherwise
/// are each a difference; a number of rounds the scenario leaves out is the judge's default and not compared.
#[test]
fn a_leader_whose_milestone_values_are_not_the_scenario_s_keys_is_a_difference() {
    let keys = EntryKeys::parse(&[
        "1:finality.fieldsFrom=true".to_owned(),
        "1:finality.rulesFrom=true".to_owned(),
        "1:finality.electionCheckRounds=1".to_owned(),
    ])
    .expect("keys");
    let same = r#"{"fields_from":true,"rules_from":true,"election_check_rounds":1,
        "stall_alert_rounds":4,"stall_pause_rounds":24,"seats":53}"#;
    assert_eq!(leader_config_differences(&keys, same), Vec::<String>::new());
    let dropped = r#"{"fields_from":true,"election_check_rounds":24,
        "stall_alert_rounds":4,"stall_pause_rounds":24,"seats":53}"#;
    assert_eq!(
        leader_config_differences(&keys, dropped),
        [
            "the leader reports rules_from null, the scenario's finality.rulesFrom is true",
            "the leader reports election_check_rounds 24, the scenario sets finality.electionCheckRounds to 1",
        ]
    );
    let lifted = r#"{"fields_from":true,"rules_from":false}"#;
    assert_eq!(
        leader_config_differences(&EntryKeys::default(), lifted),
        ["the leader reports fields_from true, the scenario's finality.fieldsFrom is false"]
    );
}

/// A chain that moves no seat is the chain the rules model leads: `S-FIN-05` (the stall rule, ten kinds of
/// transactions, the pause) led by the state machine has the same blocks by slot, producers, ranks, rewards,
/// missed slots, finality fields and records, verdicts and seatings as when the rules model leads it (the block
/// signatures are hedged, so two runs of a plan differ in their bytes and digests, never in these).
#[test]
fn a_rust_led_chain_without_a_set_change_is_the_chain_the_model_leads() {
    let s = scenario("S-FIN-05");
    let mut by_model = engines_for(&s.milestone).expect("the engines start");
    let model = run_slots(&mut by_model, &s.plan).expect("the model's chain");
    let mut by_state = rust_led_engines(&s.milestone);
    let state = run_slots(&mut by_state, &s.plan).expect("the state machine's chain");
    let shape = |run: &SlotRun| -> Vec<String> {
        run.blocks
            .iter()
            .map(|b| {
                format!(
                    "{} {} {} {} {} {} {} {} {:?} {:?} {} {}",
                    b.height,
                    b.slot,
                    b.round,
                    b.opens,
                    b.producer,
                    b.index,
                    b.rank,
                    b.reward,
                    b.missed,
                    b.finality,
                    b.fields.mhpf,
                    b.fields.mhp
                )
            })
            .collect()
    };
    let (m, r) = (shape(&model), shape(&state));
    assert_eq!(m.len(), r.len());
    if let Some(at) = m.iter().zip(&r).position(|(a, b)| a != b) {
        panic!(
            "the chains part at block {at}: model {} / state {}",
            m[at], r[at]
        );
    }
    assert_eq!(model.outcomes, state.outcomes);
    let seats = |run: &SlotRun| -> Vec<(u32, Vec<u32>, Vec<u32>)> {
        run.seating
            .iter()
            .map(|(round, seat)| (*round, seat.seated.clone(), seat.order.clone()))
            .collect()
    };
    assert_eq!(seats(&model), seats(&state));
    // the state machine's leader also tells what each round start's election check read; nothing moved
    assert!(
        state
            .seating
            .values()
            .filter_map(|seat| seat.gate.as_ref())
            .all(|g| g.recorded.is_none() && g.sequence == 0)
    );
    let reference = judge_against_reference(&state).expect("the reference agrees");
    assert!(reference.seat_changes.is_empty());
}

/// The kill of `S-FIN-10`: the same plan at a cadence of one round records the change at the opener of round
/// 3, so the scenario's own expectation of the seat change fails.
#[test]
fn s_fin_10_fails_at_a_cadence_of_one_round() {
    let mut s = scenario("S-FIN-10");
    s.milestone = EntryKeys::parse(&[
        "1:finality.fieldsFrom=true".to_owned(),
        "1:finality.rulesFrom=true".to_owned(),
        "1:finality.electionCheckRounds=1".to_owned(),
    ])
    .expect("keys");
    let mut e = engines_of(&s).expect("the engines start");
    let (run, verdicts) = run_scenario(&s, &mut e).expect("the chain is made");
    let reference = judge_against_reference(&run).expect("the reference agrees with the chain");
    assert_eq!(reference.seat_changes[0].election_round, 3);
    assert!(
        verdicts
            .differences
            .iter()
            .any(|l| l.starts_with("seat changes ") && l.contains("elected in round 3")),
        "{:?}",
        verdicts.differences
    );
}

/// `S-FIN-10`: at a cadence of two rounds the check of round 2 finds the registrant last and records nothing,
/// round 3 runs no check although the vote of round 2 moved the registrant into the top seats, and the opener of
/// round 4 records the change.
#[test]
fn s_fin_10_the_change_is_recorded_at_the_next_check_round() {
    let (s, run, reference) = passes("S-FIN-10");
    let change = reference.seat_changes[0];
    assert_eq!(
        (change.election_round, change.election_height),
        (4, opener(&run, 4))
    );
    assert_eq!(role_of_position(&s.plan, change.entering), "c1");
    for round in [2, 3] {
        let gate = run.seating[&round].gate.as_ref().expect("facts");
        assert_eq!(gate.recorded, None, "round {round}");
    }
    // the vote of round 2 put the registrant above the lowest seated validator before the opener of round 3
    let read = &run.seating[&3].gate.as_ref().expect("facts").ranking;
    let place = |p: u32| read.iter().position(|x| *x == p).expect("ranked");
    assert!(place(change.entering) < place(change.leaving));
    assert_eq!(reference.counts["election_checks"], 2);
}

/// `S-FIN-11`: the resigned seated validator leaves at the next check, before any lower-ranked active one, and the
/// registrant, which no vote names, enters; until the change takes effect the resigned validator keeps its seat and
/// forges.
#[test]
fn s_fin_11_a_resignation_frees_its_seat_at_the_next_check() {
    let (s, run, reference) = passes("S-FIN-11");
    assert_eq!(reference.seat_changes.len(), 1);
    let change = reference.seat_changes[0];
    assert_eq!(role_of_position(&s.plan, change.leaving), "v20");
    assert_eq!(role_of_position(&s.plan, change.entering), "c1");
    assert_eq!(change.election_round, 2);
    let gate = run.seating[&2].gate.as_ref().expect("facts");
    assert!(gate.resigned.contains(&20));
    // the registrant ranks below every seated validator: only the resignation lets it in
    assert_eq!(gate.ranking.last(), Some(&change.entering));
    let effect = change.effect_round.expect("the change takes effect");
    assert!(
        run.blocks
            .iter()
            .any(|b| b.producer == 20 && (2..effect).contains(&b.round)),
        "the resigned validator forges until the change takes effect"
    );
}

/// `S-FIN-12`: the change recorded at the opener of round 2 stays pending while eighteen validators are down and
/// nothing finalizes: the checks of the stalled rounds record nothing, the stall rule reaches its levels, and the
/// change takes effect at the first round start whose parent has the election block final, later than on the same
/// chain without the stall (`S-FIN-09`'s round 4).
#[test]
fn s_fin_12_a_change_waits_through_a_stall() {
    let (_, run, reference) = passes("S-FIN-12");
    assert_eq!(reference.seat_changes.len(), 1);
    let change = reference.seat_changes[0];
    assert_eq!(change.election_round, 2);
    let effect = change.effect_round.expect("the change takes effect");
    assert!(effect > 4, "the stall delays the effect past round 4");
    for round in 3..effect {
        let gate = run.seating[&round].gate.as_ref().expect("facts");
        assert_eq!(
            gate.recorded, None,
            "round {round}: the pending change blocks the check"
        );
        assert!(finalized_after(&run, opener(&run, round) - 1) < change.election_height);
        assert_eq!(seated(&run, round), seated(&run, 1));
    }
    assert!(finalized_after(&run, opener(&run, effect) - 1) >= change.election_height);
    assert!(reference.counts["level_stalled"] > 0);
    assert!(reference.counts["level_paused"] > 0);
    assert_eq!(reference.counts["set_sequence"], 1);
}
