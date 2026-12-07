//! The generator of the property P-F4 (`tests/support/pf4_model.rs`): a seed gives the same run
//! every time, the runs have the shape the property relies on, and across seeds the generator
//! reaches every kind of event, every kind of relay answer and every point of a crash. Plain
//! values only: nothing is signed and no byte of any block exists here.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "support/pf4_model.rs"]
mod pf4_model;

use std::collections::BTreeSet;

use pf4_model::{Event, Own, Post, RELAYS, View, case_seed, generate};

#[test]
fn a_seed_gives_the_same_run_every_time_and_other_seeds_give_other_runs() {
    for case in 0..200 {
        let seed = case_seed(0xF4, case);
        assert_eq!(
            format!("{:?}", generate(seed)),
            format!("{:?}", generate(seed))
        );
    }
    let runs: BTreeSet<String> = (0..200)
        .map(|case| format!("{:?}", generate(case_seed(0xF4, case))))
        .collect();
    assert_eq!(runs.len(), 200);
    assert_ne!(case_seed(1, 5), case_seed(2, 5));
    assert_ne!(case_seed(1, 5), case_seed(1, 6));
}

#[test]
fn a_run_holds_one_to_three_validators_and_names_only_relays_and_validators_it_has() {
    for case in 0..2_000 {
        let run = generate(case_seed(0xF4, case));
        assert!((1..=3).contains(&run.validators));
        assert!((6..66).contains(&run.events.len()), "{}", run.events.len());
        for event in &run.events {
            match *event {
                Event::Grow { relay, by } => assert!(relay < RELAYS && (1..=4).contains(&by)),
                Event::Reorg { relay, back, grow } => {
                    assert!(relay < RELAYS && back < 12 && grow < 8);
                }
                Event::Adopt { relay, from } => assert!(relay < RELAYS && from < RELAYS),
                Event::Attempt {
                    relay,
                    validator,
                    advance,
                    ..
                } => assert!(relay < RELAYS && validator < run.validators && advance <= 3),
                Event::Confirm { relay, validator } => {
                    assert!(relay < RELAYS && validator < run.validators);
                }
                Event::LoseRecord { validator } => assert!(validator < run.validators),
                Event::Restart => {}
            }
        }
    }
}

#[test]
fn across_seeds_the_generator_reaches_every_event_every_answer_and_every_crash_point() {
    let mut kinds = BTreeSet::new();
    for case in 0..5_000 {
        for event in generate(case_seed(0xF4, case)).events {
            let kind = match event {
                Event::Grow { .. } => "grow",
                Event::Reorg { .. } => "reorg",
                Event::Adopt { .. } => "adopt",
                Event::Restart => "restart",
                Event::Confirm { .. } => "confirm",
                Event::LoseRecord { .. } => "lose-record",
                Event::Attempt {
                    view,
                    own,
                    post,
                    advance,
                    ..
                } => {
                    kinds.insert(format!("view {}", view_name(view)));
                    kinds.insert(format!("own {}", own_name(own)));
                    kinds.insert(format!("post {post:?}"));
                    kinds.insert(format!("retry {}", advance == 0));
                    "attempt"
                }
            };
            kinds.insert(kind.to_string());
        }
    }
    for wanted in [
        "grow",
        "reorg",
        "adopt",
        "restart",
        "confirm",
        "lose-record",
        "attempt",
        "view honest",
        "view below-record",
        "view fixed",
        "view at-height",
        "view none",
        "own true",
        "own zero",
        "own above",
        "post Taken",
        "post Lost",
        "post CrashBeforeRecord",
        "post CrashAfterRecord",
        "post CrashAfterSend",
        "retry true",
        "retry false",
    ] {
        assert!(
            kinds.contains(wanted),
            "never drawn: {wanted}; drawn: {kinds:?}"
        );
    }
    assert_eq!(Post::Taken, Post::Taken);
}

fn view_name(view: View) -> &'static str {
    match view {
        View::Honest => "honest",
        View::BelowRecord(_) => "below-record",
        View::Fixed(_) => "fixed",
        View::AtHeight(_) => "at-height",
        View::None => "none",
    }
}

fn own_name(own: Own) -> &'static str {
    match own {
        Own::True => "true",
        Own::Zero => "zero",
        Own::Above(_) => "above",
    }
}
