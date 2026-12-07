//! The lockstep producer for rounds by slot: chains built headless with the rules model leading and
//! the state machine following, judged against the finality reference's round arithmetic
//! (`src/lockstep/ref_check.py`).
//!
//! The tests write no crafted input. The "mutants" are an engine that counts rounds by height where
//! the chain counts them by slot (a configuration of the follower, not an altered block) and
//! records of plain values handed to the checker with one fact changed.

use heartwood_difftest::lockstep::fin_scenario::{judge_request, reference_request};
use heartwood_difftest::lockstep::id::{Engine, StateEngine};
use heartwood_difftest::lockstep::slots::{Down, SlotPlan, run_slots};
use heartwood_difftest::n1::bridge::Bridge;
use heartwood_difftest::n1::scenario::parse_intent;
use serde_json::{Value, json};

fn engines() -> Vec<Box<dyn Engine>> {
    vec![
        Box::new(Bridge::start_by_slot().expect("the rules model starts")),
        Box::new(StateEngine::by_slot()),
    ]
}

// ---- mutants of the harness: each makes a scenario fail ----

/// A chain that counts its rounds by slot, followed by a state machine that counts them by height.
#[test]
fn a_follower_that_counts_rounds_by_height_is_refused() {
    let mut e: Vec<Box<dyn Engine>> = vec![
        Box::new(Bridge::start_by_slot().expect("the rules model")),
        Box::new(StateEngine::default()),
    ];
    let error = run_slots(&mut e, &short_plan()).expect_err("the run must fail");
    assert!(error.contains("state at height"), "{error}");
}

/// A chain that counts its rounds by height (the leader) followed by a follower by slot: the
/// leader cannot forge by slot.
#[test]
fn a_leader_that_counts_rounds_by_height_cannot_forge_by_slot() {
    let mut e: Vec<Box<dyn Engine>> = vec![
        Box::new(Bridge::start().expect("the rules model")),
        Box::new(StateEngine::by_slot()),
    ];
    let error = run_slots(&mut e, &short_plan()).expect_err("the run must fail");
    assert!(error.contains("counts its rounds by height"), "{error}");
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

/// The checker, handed a record of a short real chain with one fact changed, says so. The record is
/// plain values (numbers and names); no block, signature or key byte is altered.
#[test]
fn the_reference_refuses_a_record_with_one_fact_wrong() {
    let mut e = engines();
    let run = run_slots(&mut e, &short_plan()).expect("the chain is made");
    let good = reference_request(&run);
    judge_request(&good).expect("the record of the real chain is accepted");

    let change = |edit: &dyn Fn(&mut Value)| -> String {
        let mut request = good.clone();
        edit(&mut request);
        judge_request(&request).expect_err("the record must be refused")
    };
    // the round of a block
    assert!(change(&|r| r["blocks"][10]["round"] = json!(2)).contains("round"));
    // a block that opens a round is said not to
    let opener = run.blocks.iter().position(|b| b.opens).unwrap();
    assert!(change(&|r| r["blocks"][opener]["opens"] = json!(false)).contains("opens"));
    // the producer index
    assert!(change(&|r| r["blocks"][10]["index"] = json!(40)).contains("index"));
    // a reward that is no tier's (the secondary reward of a chain by height is one of the five, so it is
    // judged by the rank: 1.85 ROOT is none of them)
    assert!(
        change(&|r| r["blocks"][10]["reward"] = json!("1850000000000000000")).contains("reward")
    );
    // the seated rank
    assert!(change(&|r| r["blocks"][10]["rank"] = json!(53)).contains("rank"));
    // a missed slot given to the wrong validator
    let with_miss = run
        .blocks
        .iter()
        .position(|b| !b.missed.is_empty())
        .unwrap();
    assert!(
        change(&|r| {
            let who = r["blocks"][with_miss]["missed"][0][1].as_u64().unwrap();
            r["blocks"][with_miss]["missed"][0][1] = json!(who % 53 + 1);
        })
        .contains("assigned")
    );
    // a slot left out of the missed slots
    assert!(
        change(&|r| {
            r["blocks"][with_miss]["missed"]
                .as_array_mut()
                .unwrap()
                .pop();
        })
        .contains("missed slots")
    );
}

#[test]
fn a_plan_outside_the_bounds_is_refused_before_anything_starts() {
    let mut plan = short_plan();
    plan.rounds = 6;
    assert!(plan.check().unwrap_err().contains("1 to 5 rounds"));
    let mut plan = short_plan();
    plan.silent = vec![(0, 3)];
    assert!(plan.check().unwrap_err().contains("silent"));
    let mut plan = short_plan();
    plan.down[0].validator = "a1".to_owned();
    assert!(plan.check().unwrap_err().contains("not a validator"));
    let mut plan = short_plan();
    plan.down[0].to = 106;
    assert!(plan.check().unwrap_err().contains("outside"));
    // and run_slots refuses it without starting an engine
    let mut plan = short_plan();
    plan.rounds = 6;
    let mut e = engines();
    assert!(run_slots(&mut e, &plan).is_err());
}

#[test]
fn a_drawn_plan_is_the_same_for_a_seed_stays_in_bounds_and_varies_with_the_seed() {
    use heartwood_difftest::lockstep::fin_cmd::drawn_plan;
    let mut shapes = std::collections::BTreeSet::new();
    for index in 0..60 {
        let a = drawn_plan("t", index, 5).expect("a plan");
        let b = drawn_plan("t", index, 5).expect("a plan");
        assert_eq!(format!("{a:?}"), format!("{b:?}"));
        a.check().expect("the plan is within bounds");
        assert!(a.silent.iter().map(|(f, t)| t - f + 1).sum::<u32>() <= 5 * 53 / 2);
        shapes.insert((a.down.len(), a.silent.len(), a.intents.len()));
    }
    assert!(shapes.len() > 6, "the draws hardly vary: {shapes:?}");
    // a chain of more than five rounds is not drawn
    assert!(drawn_plan("t", 0, 6).unwrap_err().contains("1 to 5 rounds"));
}

/// A following engine restarted from its records at the start of every round (an export and an
/// import of the state, checked against the digest) goes on to reach the leader's digest at every
/// later block: the run itself restarts the follower at each block that opens a round.
#[test]
fn a_follower_restarted_at_every_round_start_reaches_the_same_digests() {
    let mut e = engines();
    let run = run_slots(&mut e, &short_plan()).expect("the chain is made");
    // two rounds: the follower was restarted at the opener of round 2, and went on
    let opener = run.blocks.iter().find(|b| b.round == 2).expect("round 2");
    assert_eq!(run.restarted_at, opener.height);
    assert!(run.blocks.last().unwrap().height > opener.height);
    // the restart check itself: a state that is not the one the digest names would be refused
    assert!(e[1].restart().expect("a second restart"));
}

/// Every scheduled producer is down for one slot, next to a silent stretch: the block goes past the
/// stretch, not into it.
#[test]
fn a_silent_stretch_holds_when_every_validator_is_down_in_the_slot_before_it() {
    let mut plan = short_plan();
    plan.rounds = 1;
    plan.down = (1..=53)
        .map(|p| Down {
            validator: format!("v{p}"),
            from: 19,
            to: 19,
        })
        .collect();
    plan.silent = vec![(20, 24)];
    let mut e = engines();
    let run = run_slots(&mut e, &plan).expect("the chain is made");
    assert!(
        run.blocks.iter().all(|b| !(19..=24).contains(&b.slot)),
        "a block stands in slots 19 to 24"
    );
    let after = run
        .blocks
        .iter()
        .find(|b| b.slot > 24)
        .expect("a block after");
    assert_eq!(after.slot, 25);
    // the slots 19 to 24 are missed, each assigned by its round's order
    assert_eq!(
        after.missed.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
        (19..25).collect::<Vec<_>>()
    );
}

/// The transactions of the block that opens a round are judged after the round start: a second
/// consensus-key update of a validator whose first one the round start enacts is accepted.
#[test]
fn the_opening_block_is_judged_after_the_round_start() {
    let mut plan = short_plan();
    plan.rounds = 2;
    plan.down = Vec::new();
    plan.silent = Vec::new();
    plan.funding.insert("v7".to_owned(), 100_000_000_000);
    let update = |index: usize, at: u32| {
        parse_intent(
            index,
            &json!({"at": at, "kind": "update", "sender": "v7", "role": "consensus"}),
        )
        .unwrap()
    };
    // round 1 holds heights 2 to 53 (slots 1 to 52); the block of height 54 opens round 2
    plan.intents = vec![update(0, 20), update(1, 54)];
    let mut e = engines();
    let run = run_slots(&mut e, &plan).expect("the chain is made");
    let opener = run.blocks.iter().find(|b| b.round == 2).expect("round 2");
    assert_eq!(opener.height, 54);
    assert!(
        run.outcomes
            .iter()
            .all(|o| o.verdict == heartwood_difftest::n1::scenario::Verdict::Accepted),
        "{:?}",
        run.outcomes
    );
    assert_eq!(run.updates, vec![(7, 20), (7, 54)]);
}
