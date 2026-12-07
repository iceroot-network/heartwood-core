//! The two-tips at the state level (`src/lockstep/twotip_state.rs`, `slots.rs`): a producer's legal
//! double sign made by the state machine's own production path, the node's view of the held tree
//! deciding where the chain goes, the `EVIDENCE` of the pair built with the production builder and
//! carried by a later block, and the penalties: the jail at the election checks, the withheld share,
//! the economics hash and the supply counters, every one judged by the finality reference.
//!
//! The chains are the plan of the gate (`scenarios/fin-twotip/twotip-plan.json`, TT-01) and the
//! scenarios `S-FIN-13` to `S-FIN-15` and `S-FIN-17` to `S-FIN-19` (gate A3; the last three run one validator's
//! key in two forgers, each with a signing record of its own). Every block is made by the production builders
//! and signed once by its producer's valid key; nothing is altered after it is made. The kills are
//! configurations (another length of a penalty, a view that does not demote, a judge told nothing of the
//! two forgers), never an altered block.

use heartwood_difftest::lockstep::fin_scenario::{
    FinScenario, Leader, Penalty, ReferenceReport, engines_of, judge_against_reference,
    judge_request, load_dir, reference_request, role_of_position, run_scenario,
    scenario_differences, scenario_dir,
};
use heartwood_difftest::lockstep::slots::{SlotRun, run_slots_mutated};
use heartwood_difftest::lockstep::tree::{self, Forger, Mutation, Op, TwotipPlan};
use heartwood_difftest::lockstep::twotip_state::{self, run_twotip_state, state_plan};
use serde_json::{Value, json};

fn scenario(id: &str) -> FinScenario {
    load_dir(&scenario_dir())
        .expect("the scenario files")
        .into_iter()
        .find(|s| s.id == id)
        .unwrap_or_else(|| panic!("no scenario {id}"))
}

/// Run a scenario file with its engines and require that the reference, the expectations and the revert
/// and replay check all pass.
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

fn gate_plan() -> TwotipPlan {
    TwotipPlan::load(&tree::plan_dir().join("twotip-plan.json")).expect("the gate's plan")
}

fn count(reference: &ReferenceReport, key: &str) -> u64 {
    reference.counts.get(key).copied().unwrap_or(0)
}

/// The judge's answer on `request` changed by `change` (a configuration the chain was not made with).
fn judged_as(run: &SlotRun, change: impl FnOnce(&mut Value)) -> Result<ReferenceReport, String> {
    let mut request = reference_request(run);
    change(&mut request);
    judge_request(&request)
}

#[test]
fn the_gate_s_plan_at_the_state_level_agrees_with_the_reference() {
    let plan = gate_plan();
    let report = run_twotip_state(&plan, Mutation::None).expect("the plan at the state level");
    let state = report.run.twotip.as_ref().expect("the two-tip facts");
    // one pair per two-tip, each read as evidence by both sides, each demoted
    assert_eq!(state.pairs.len(), plan.twotips.len());
    assert_eq!(report.view.pairs.len(), plan.twotips.len());
    assert!(report.view.pairs.iter().all(Option::is_some));
    assert_eq!(report.view.demotions.len(), plan.twotips.len());
    assert_eq!(report.view.refused, 0);
    // every evidence is carried by a block that stays on the chain, and every accused is a different
    // validator (the plan's slots name six forging indices)
    assert_eq!(count(&report.reference, "evidence_applied"), 6);
    assert_eq!(count(&report.reference, "evidence_refused"), 0);
    assert_eq!(report.reference.penalties.len(), 6);
    assert_eq!(count(&report.reference, "headers_refused"), 0);
    // no first block of a pair stays on the chain
    for pair in &state.pairs {
        assert!(
            report.run.blocks.iter().all(|b| b.block_id != pair.first.1),
            "the first block of slot {} stays",
            pair.slot
        );
    }
    let line = report.summary();
    assert!(line.contains("6 pairs"), "{line}");
}

#[test]
fn the_gate_s_plan_at_the_state_level_shows_what_it_pins() {
    let report = run_twotip_state(&gate_plan(), Mutation::None).expect("the plan");
    assert_eq!(report.summary(), GATE_PLAN_LINE);
}

/// The line of TT-01 at the state level (measured; both sides agree on every record).
const GATE_PLAN_LINE: &str = "259 blocks, 6 pairs (DoubleForge, DoubleForge, OverlappingVotes, OverlappingVotes, DoubleForge, DoubleForge), 6 demotions (7 blocks taken back), 6 evidence carried, 0 refused, 11 withheld blocks, 0 headers refused by the reference, finalized 183";

#[test]
fn the_plans_of_other_seat_counts_are_not_run_at_the_state_level() {
    for name in ["tt-02-four-seats.json", "tt-03-ten-seats.json"] {
        let plan = TwotipPlan::load(&tree::plan_dir().join(name)).expect("a plan");
        let error = state_plan(&plan).expect_err(name);
        assert!(error.contains("53 seats"), "{name}: {error}");
    }
    let keys = twotip_state::keys().expect("the keys");
    assert!(keys.switch_is_on("finality.rulesFrom"));
    assert_eq!(keys.rounds("finality.electionCheckRounds"), Some(1));
}

#[test]
fn the_run_fails_when_the_view_does_not_demote() {
    let slots = state_plan(&gate_plan()).expect("the plan");
    let keys = twotip_state::keys().expect("the keys");
    let mut engines = heartwood_difftest::lockstep::fin_scenario::rust_led_engines(&keys);
    let error = run_slots_mutated(&mut engines, &slots, Mutation::NoDemotion)
        .expect_err("a view that keeps the first block");
    assert!(
        error.contains("slot 60") && error.contains("keeps the first block"),
        "{error}"
    );
}

#[test]
fn a_scenario_whose_view_does_not_demote_is_refused_by_its_judgement() {
    // the scenario's judgement compares the node's view of the held tree with the reference's views:
    // the same headers delivered again to a view that never demotes are refused at the pair's
    // second delivery by the reference itself (no guard of the run is in the way)
    let (s, run, _) = passes("S-FIN-14");
    let state = run.twotip.as_ref().expect("the two-tip facts");
    let same = tree::replay(&state.tree, Mutation::None).expect("the view again");
    assert_eq!(same.records, state.tree.records);
    let mut wrong = run.clone();
    if let Some(t) = wrong.twotip.as_mut() {
        t.tree = tree::replay(&state.tree, Mutation::NoDemotion).expect("a view that keeps");
    }
    let differences = scenario_differences(&s, &wrong);
    assert_eq!(differences.len(), 1, "{differences:?}");
    assert!(
        differences[0].starts_with("the view: ") && differences[0].contains("demotion: Rust null"),
        "{differences:?}"
    );
}

#[test]
fn the_evidence_of_a_double_sign_jails_and_withholds_as_the_reference() {
    let (s, run, reference) = passes("S-FIN-13");
    let state = run.twotip.as_ref().expect("the two-tip facts");
    let pair = &state.pairs[0];
    // the evidence is carried by the block after the pair, in the pair's round
    assert_eq!(state.evidence.len(), 1);
    let carried = &state.evidence[0];
    assert_eq!(carried.verdict, None);
    let block = run
        .blocks
        .iter()
        .find(|b| b.height == carried.height)
        .expect("the carrying block");
    assert_eq!(block.round, 1);
    // J = 1 check at cadence 1: jailed in rounds 1 and 2; R = 2: withheld until round 3
    let (accused, p) = &reference.penalties[0];
    assert_eq!(*accused, pair.producer);
    assert_eq!((p.round, p.jail_end, p.withheld_until), (1, 3, 3));
    assert_eq!(p.height, carried.height);
    // the round-2 check names it jailed and it leaves first for the registrant
    let gate = run.seating[&2].gate.as_ref().expect("round 2's start");
    assert_eq!(gate.jailed, vec![pair.producer]);
    let recorded = gate.recorded.expect("a change recorded at round 2");
    assert_eq!(recorded.0, pair.producer);
    assert_eq!(role_of_position(&s.plan, recorded.1), "c1");
    assert!(
        run.seating[&3]
            .gate
            .as_ref()
            .is_some_and(|g| g.jailed.is_empty())
    );
    // its block of round 2 burns its share; its blocks of other rounds do not
    let own: Vec<_> = run
        .blocks
        .iter()
        .filter(|b| b.producer == pair.producer && b.height > p.height)
        .collect();
    assert!(!own.is_empty());
    for b in own {
        let money = b.money.as_ref().expect("the money");
        let share = b.reward - money.donations.iter().map(|(_, x)| x).sum::<u128>();
        if b.round < p.withheld_until {
            assert_eq!(money.withheld, share, "height {}", b.height);
        } else {
            assert_eq!(money.withheld, 0, "height {}", b.height);
        }
    }
    assert_eq!(count(&reference, "withheld_blocks"), 1);
}

#[test]
fn the_economics_hash_and_supply_counters_match() {
    let (_, run, reference) = passes("S-FIN-13");
    assert_eq!(count(&reference, "money_blocks"), run.blocks.len() as u64);
    let withheld: Vec<_> = run
        .blocks
        .iter()
        .filter(|b| b.money.as_ref().is_some_and(|m| m.withheld > 0))
        .collect();
    assert_eq!(withheld.len(), 1);
    for pair in run.blocks.windows(2) {
        let (before, after) = (
            pair[0].money.as_ref().expect("money"),
            pair[1].money.as_ref().expect("money"),
        );
        assert_eq!(after.issued - before.issued, pair[1].reward);
        assert_eq!(
            after.burned - before.burned,
            after.burned_fees + after.withheld
        );
    }
    // the same chain judged with another withheld period: the reference names the block whose share the
    // chain burned where its book credits it
    let error = judged_as(&run, |r| r["penalties"]["withheld_rounds"] = json!(1))
        .expect_err("another withheld period");
    assert!(error.contains("the withheld share is"), "{error}");
    assert!(error.contains("economics hash"), "{error}");
    // and with another jail length, the jailed of round 3's start differ
    let error = judged_as(&run, |r| r["penalties"]["jail_checks"] = json!(2))
        .expect_err("another jail length");
    assert!(error.contains("the node reads the jailed"), "{error}");
}

#[test]
fn a_second_offence_after_release_is_applied() {
    let (s, run, reference) = passes("S-FIN-14");
    let state = run.twotip.as_ref().expect("the two-tip facts");
    assert_eq!(state.pairs.len(), 3);
    let accused = state.pairs[0].producer;
    assert!(state.pairs.iter().all(|p| p.producer == accused));
    // the evidence of the round-2 pair is refused while the accused is jailed; the round-3 one is applied
    let verdicts: Vec<Option<&str>> = state
        .evidence
        .iter()
        .map(|e| e.verdict.as_deref())
        .collect();
    assert_eq!(
        verdicts,
        [None, Some("evidence_accused_jailed"), None],
        "{:?}",
        state.evidence
    );
    let rounds: Vec<u32> = reference.penalties.iter().map(|(_, p)| p.round).collect();
    assert_eq!(rounds, [1, 3]);
    let want: Vec<Penalty> = s.expect.jailed.clone().expect("the pinned penalties");
    assert_eq!(want.len(), 2);
    assert!(
        want.iter()
            .all(|p| p.validator == role_of_position(&s.plan, accused))
    );
}

#[test]
fn two_jailed_validators_leave_at_consecutive_checks() {
    let (s, run, reference) = passes("S-FIN-15");
    let jailed: Vec<u32> = reference.penalties.iter().map(|(a, _)| *a).collect();
    assert_eq!(jailed.len(), 2);
    let changes = &reference.seat_changes;
    assert_eq!(changes.len(), 2, "{changes:?}");
    // the first leaves at round 2's check, the second at the next check that runs, never with the first
    assert_eq!(changes[0].election_round, 2);
    assert!(changes[1].election_round > 2);
    assert_eq!(Some(changes[1].election_round), changes[0].effect_round);
    let leaving: Vec<u32> = changes.iter().map(|c| c.leaving).collect();
    let mut both = leaving.clone();
    both.sort_unstable();
    let mut want = jailed.clone();
    want.sort_unstable();
    assert_eq!(both, want);
    // the lower-ranked of the two in round 2's ranking leaves first
    let ranking = &run.seating[&2].gate.as_ref().expect("round 2").ranking;
    let at = |v: u32| ranking.iter().position(|p| *p == v).expect("ranked");
    assert!(at(leaving[0]) > at(leaving[1]));
    for c in changes {
        assert!(["c1", "c2"].contains(&role_of_position(&s.plan, c.entering).as_str()));
    }
}

#[test]
fn a_scenario_with_two_tips_is_led_by_rust_and_of_format_2() {
    let mut value: Value = serde_json::from_str(
        &std::fs::read_to_string(
            scenario_dir().join("s-fin-13-a-double-sign-jailed-and-withheld.json"),
        )
        .expect("the file"),
    )
    .expect("JSON");
    value["leader"] = json!("idref");
    let error = FinScenario::parse(&value.to_string()).expect_err("an idref two-tip");
    assert!(error.contains("led by rust"), "{error}");
    value["format"] = json!("heartwood-fin-scenario/1");
    value.as_object_mut().expect("an object").remove("leader");
    let error = FinScenario::parse(&value.to_string()).expect_err("format 1");
    assert!(error.contains("twotips"), "{error}");
}

/// `S-FIN-17`: one validator's key in two forgers. In slot 10 the first forger signs the slot's block and
/// the second, under a record of its own started from the chain of the parent's parent, signs a second
/// block there; the node demotes the first and the next block carries the pair's evidence (jailed in
/// rounds 1 and 2, withheld until round 3). The validator's next slot (round 2) is signed by the second
/// forger, whose record holds the second block's height, one below the first's: that block contradicts
/// the first (a pair across slots). The node's view takes it by the fork choice and demotes nothing; the
/// observer offers its evidence to the next block and the state refuses it while the accused is jailed,
/// as the reference does; the block burns its share.
#[test]
fn the_double_signer_s_next_block_is_the_second_member_of_a_new_pair_refused_while_jailed() {
    let (s, run, reference) = passes("S-FIN-17");
    let state = run.twotip.as_ref().expect("the two-tip facts");
    assert_eq!(state.pairs.len(), 2, "{:?}", state.pairs);
    let (pair, new) = (&state.pairs[0], &state.pairs[1]);
    assert!(!pair.cross && !pair.sibling);
    assert!(new.cross);
    assert_eq!(new.producer, pair.producer);
    assert_eq!(
        new.first, pair.first,
        "the new pair's first member is the first block"
    );
    let accused = pair.producer;
    assert_eq!(role_of_position(&s.plan, accused), "v16");
    // the records that signed the blocks: the first by the first forger, the second and the next block by
    // the second forger
    let forger = |id: &[u8; 32]| {
        state
            .signed
            .iter()
            .find(|b| b.id == *id)
            .map(|b| b.forger)
            .expect("a signed block")
    };
    assert_eq!(forger(&pair.first.1), Forger::First);
    assert_eq!(forger(&pair.second.1), Forger::Second);
    assert_eq!(forger(&new.second.1), Forger::Second);
    assert!(
        state
            .signed
            .iter()
            .all(|b| (b.producer == accused && b.slot >= pair.slot) || b.forger == Forger::Only),
        "only the validator with two forgers names a forger, from its two-tip on"
    );
    // the second block's MHPF is the validator's latest block on the parent's parent's chain; the next
    // block's is the second block's height, one below the first's
    let block = |id: &[u8; 32]| run.blocks.iter().find(|b| b.block_id == *id);
    assert!(block(&pair.first.1).is_none(), "the first left the chain");
    let z = block(&new.second.1).expect("the next block stays on the chain");
    assert_eq!(z.round, 2);
    assert_eq!(pair.second.0 + 1, pair.first.0);
    assert_eq!(z.fields.mhpf, pair.second.0);
    let latest_below = run
        .blocks
        .iter()
        .filter(|b| b.producer == accused && b.height < pair.second.0)
        .map(|b| b.height)
        .max()
        .unwrap_or(0);
    let second_mhpf = state
        .tree
        .headers
        .get(&pair.second.1)
        .expect("the second block's header")
        .mhpf;
    assert_eq!(second_mhpf, latest_below);
    // the node's view: no pair of its book, taken by the fork choice, nothing demoted, the contradiction
    // with the first named by both sides (the scenario's judgement compares every record)
    let at = state
        .tree
        .ops
        .iter()
        .position(|op| matches!(op, Op::Deliver { id, .. } if *id == new.second.1))
        .expect("the view took the next block");
    let record = &state.tree.records[at];
    assert_eq!(record["pair"], Value::Null);
    assert_eq!(record["fork"], "TakeCandidate");
    assert_eq!(record["demotion"], Value::Null);
    assert_eq!(
        record["contradicts"],
        json!([[
            heartwood_primitives::hex::encode(&pair.first.1),
            "OverlappingVotes"
        ]])
    );
    // the evidence: the pair's carried in round 1, the new pair's refused at the block after the next one
    let verdicts: Vec<(usize, Option<&str>)> = state
        .evidence
        .iter()
        .map(|e| (e.pair, e.verdict.as_deref()))
        .collect();
    assert_eq!(verdicts, [(0, None), (1, Some("evidence_accused_jailed"))]);
    assert_eq!(state.evidence[1].height, z.height + 1);
    assert_eq!(count(&reference, "evidence_applied"), 1);
    assert_eq!(count(&reference, "evidence_refused"), 1);
    let (who, p) = &reference.penalties[0];
    assert_eq!(*who, accused);
    assert_eq!((p.round, p.jail_end, p.withheld_until), (1, 3, 3));
    assert_eq!(reference.penalties.len(), 1);
    // the next block is withheld: its share burned
    let money = z.money.as_ref().expect("the money");
    let share = z.reward - money.donations.iter().map(|(_, x)| x).sum::<u128>();
    assert_eq!(money.withheld, share);
    assert_eq!(count(&reference, "withheld_blocks"), 1);
}

/// `S-FIN-18`: as `S-FIN-17`, but the validator's slot of round 2 stays empty and its second forger signs
/// its slot of round 3, after the jail and the withheld period of the first penalty. The pair across slots
/// (the first block and the block of round 3) is found by the node's detector of a contradiction across
/// slots, fed with every block of the run; the evidence of the two headers it remembers is carried by the
/// next block and a second penalty applies, as the reference judges.
#[test]
fn the_second_forger_s_block_after_the_release_is_found_by_the_detector_and_penalized_again() {
    let (s, run, reference) = passes("S-FIN-18");
    let state = run.twotip.as_ref().expect("the two-tip facts");
    assert_eq!(state.pairs.len(), 2, "{:?}", state.pairs);
    let (pair, new) = (&state.pairs[0], &state.pairs[1]);
    assert!(!pair.cross && !pair.sibling);
    assert!(new.cross);
    assert_eq!(new.producer, pair.producer);
    assert_eq!(
        new.first, pair.first,
        "the new pair's first member is the first block"
    );
    let accused = pair.producer;
    assert_eq!(role_of_position(&s.plan, accused), "v16");
    // the validator signs three blocks: the pair of slot 10 and the block of round 3, by the second forger
    let own: Vec<(u32, Forger)> = state
        .signed
        .iter()
        .filter(|b| b.producer == accused && b.slot >= pair.slot)
        .map(|b| (b.height, b.forger))
        .collect();
    assert_eq!(
        own,
        [
            (pair.first.0, Forger::First),
            (pair.second.0, Forger::Second),
            (new.second.0, Forger::Second)
        ]
    );
    let block = |id: &[u8; 32]| run.blocks.iter().find(|b| b.block_id == *id);
    assert!(block(&pair.first.1).is_none(), "the first left the chain");
    let z = block(&new.second.1).expect("the block of round 3 stays on the chain");
    assert_eq!(z.round, 3);
    assert_eq!(z.fields.mhpf, pair.second.0);
    assert_eq!(pair.second.0 + 1, pair.first.0);
    // the object is the production builder's over the two signed headers, in the order of section 8
    let object = heartwood_finality::Evidence::decode(&new.object).expect("an object");
    assert_eq!(
        object.check_structure(2),
        Ok(heartwood_finality::Contradiction::OverlappingVotes)
    );
    assert_eq!(
        (
            *object.first().id().as_bytes(),
            *object.second().id().as_bytes()
        ),
        (pair.first.1, new.second.1)
    );
    // the node's view: no pair of its book, taken by the fork choice, nothing demoted, the contradiction
    // with the first named by both sides
    let at = state
        .tree
        .ops
        .iter()
        .position(|op| matches!(op, Op::Deliver { id, .. } if *id == new.second.1))
        .expect("the view took the block of round 3");
    let record = &state.tree.records[at];
    assert_eq!(record["pair"], Value::Null);
    assert_eq!(record["fork"], "TakeCandidate");
    assert_eq!(record["demotion"], Value::Null);
    assert_eq!(
        record["contradicts"],
        json!([[
            heartwood_primitives::hex::encode(&pair.first.1),
            "OverlappingVotes"
        ]])
    );
    // both evidences are carried: the pair's in round 1, the new pair's by the block after the block of
    // round 3
    let verdicts: Vec<(usize, Option<&str>)> = state
        .evidence
        .iter()
        .map(|e| (e.pair, e.verdict.as_deref()))
        .collect();
    assert_eq!(verdicts, [(0, None), (1, None)]);
    assert_eq!(state.evidence[1].height, z.height + 1);
    assert_eq!(count(&reference, "evidence_applied"), 2);
    assert_eq!(count(&reference, "evidence_refused"), 0);
    let penalties: Vec<(u32, u32, u32, u32)> = reference
        .penalties
        .iter()
        .map(|(who, p)| (*who, p.round, p.jail_end, p.withheld_until))
        .collect();
    assert_eq!(penalties, [(accused, 1, 3, 3), (accused, 3, 5, 5)]);
    assert_eq!(reference.penalties[1].1.height, z.height + 1);
    // the block of round 3 is paid in full: its round is not below the first bound
    let money = z.money.as_ref().expect("the money");
    assert_eq!(money.withheld, 0);
    assert_eq!(count(&reference, "withheld_blocks"), 0);
}

/// `S-FIN-19`: as `S-FIN-17`, with the relay's observer that keeps an evidence refused only because its
/// accused is jailed. The evidence of the pair across slots is refused in round 2
/// (`evidence_accused_jailed`), offered again to the block after the first block of round 3, where the
/// accused is neither jailed nor withheld, and carried: a second penalty applies, as the reference
/// judges. A judge told a longer jail refuses the block that carries it.
#[test]
fn the_evidence_refused_while_jailed_is_offered_again_after_the_release_and_carried() {
    let (s, run, reference) = passes("S-FIN-19");
    let state = run.twotip.as_ref().expect("the two-tip facts");
    assert_eq!(state.pairs.len(), 2, "{:?}", state.pairs);
    let (pair, new) = (&state.pairs[0], &state.pairs[1]);
    assert!(!pair.cross && new.cross);
    assert_eq!(new.first, pair.first);
    let accused = pair.producer;
    assert_eq!(role_of_position(&s.plan, accused), "v16");
    let block = |id: &[u8; 32]| run.blocks.iter().find(|b| b.block_id == *id);
    let z = block(&new.second.1).expect("the next block stays on the chain");
    assert_eq!(z.round, 2);
    // the same pair is judged twice: refused by the block after the next block, carried by the block
    // after the first block of round 3
    let verdicts: Vec<(usize, Option<&str>)> = state
        .evidence
        .iter()
        .map(|e| (e.pair, e.verdict.as_deref()))
        .collect();
    assert_eq!(
        verdicts,
        [(0, None), (1, Some("evidence_accused_jailed")), (1, None)]
    );
    assert_eq!(state.evidence[1].height, z.height + 1);
    let opens_round_3 = run
        .blocks
        .iter()
        .find(|b| b.round == 3)
        .expect("a block of round 3");
    let carrier = state.evidence[2].height;
    assert_eq!(carrier, opens_round_3.height + 1);
    assert_eq!(count(&reference, "evidence_applied"), 2);
    assert_eq!(count(&reference, "evidence_refused"), 1);
    let penalties: Vec<(u32, u32, u32, u32)> = reference
        .penalties
        .iter()
        .map(|(who, p)| (*who, p.round, p.jail_end, p.withheld_until))
        .collect();
    assert_eq!(penalties, [(accused, 1, 3, 3), (accused, 3, 5, 5)]);
    assert_eq!(reference.penalties[1].1.height, carrier);
    // the validator's block of round 2 burns its share under the first penalty, its block of round 3
    // under the second
    let withheld: Vec<(u32, u32)> = run
        .blocks
        .iter()
        .filter(|b| b.money.as_ref().is_some_and(|m| m.withheld > 0))
        .map(|b| (b.round, b.slot))
        .collect();
    assert_eq!(withheld, [(2, 69), (3, 145)]);
    assert!(
        run.blocks
            .iter()
            .filter(|b| b.money.as_ref().is_some_and(|m| m.withheld > 0))
            .all(|b| b.producer == accused)
    );
    assert_eq!(count(&reference, "withheld_blocks"), 2);
    // a judge told a jail of two checks still holds the accused jailed in round 3
    let error = judged_as(&run, |r| r["penalties"]["jail_checks"] = json!(2))
        .expect_err("the jail of another length");
    assert!(
        error.contains(&format!(
            "height {carrier}: the EVIDENCE of the pair at slot {} is carried by the node, \
             evidence_accused_jailed by the reference",
            new.slot
        )),
        "{error}"
    );
}

/// The judge without the two forgers: the same chain asked with the blocks' forgers left out is judged by
/// the convention (the highest height the validator signed), which names the next block's `MHPF`; and the
/// view's records asked without the contradictions across slots differ from the reference's.
#[test]
fn the_judges_told_nothing_of_the_two_forgers_name_the_next_block() {
    let (_, run, _) = passes("S-FIN-17");
    let state = run.twotip.as_ref().expect("the two-tip facts");
    let z = state.pairs[1].second;
    let error = judged_as(&run, |r| {
        for signed in r["twotip"]["signed"].as_array_mut().expect("signed") {
            if let Some(list) = signed.as_array_mut()
                && list.len() == 5
            {
                list.pop();
            }
        }
    })
    .expect_err("the convention's judge");
    assert!(
        error.contains(&format!(
            "height {}: max_height_previously_forged {}, the producer's previous signed block is {}",
            z.0,
            state.pairs[0].second.0,
            state.pairs[0].first.0
        )),
        "{error}"
    );
    let mut request = tree::reference_request(&state.tree);
    request.as_object_mut().expect("an object").remove("cross");
    let diff = tree::differences(
        &state.tree,
        &tree::run_reference(&request).expect("the reference"),
    );
    assert!(diff.iter().any(|l| l.contains("contradicts")), "{diff:?}");
}
