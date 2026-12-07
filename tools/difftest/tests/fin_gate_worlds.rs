//! P-F5, the one-seat bound of the gated set change (`docs/finality.md` section 11): in worlds drawn
//! from a seed (4, 7 and 53 seats; election checks every 1, 2, 3 and 24 rounds; changed rankings,
//! resignations, revokes, evidence, offline validators, whole rounds without a block and stalls
//! longer than the reach), between consecutive finalized heights the seated sets differ by one seat
//! at most, and the set sequence counts the changes that took effect (the driver refuses a world
//! where it does not). The negative control runs the reference's weakened gate (an effect at the
//! next round start, final or not) on the reference's world for it, where the bound must fail: a
//! setting of the driver, not an input.
//!
//! The worlds are also run by the reference (`finality_ref.worlds.run_world`) and compared output
//! for output, with evidence drawn in any round. The count is `FIN_GATE_WORLDS` (default 10,000 for
//! the bound, a tenth of it compared); the stage's cumulative count of 10^6 is a run with a larger
//! value.

use heartwood_difftest::lockstep::gate_world::{
    Evidence, Gate, World, WorldRound, compare, draw_world, run_world,
};
use heartwood_difftest::n1::rng::Rng;
use heartwood_finality::Params;

fn count() -> usize {
    std::env::var("FIN_GATE_WORLDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000)
}

#[test]
fn between_consecutive_finalized_heights_at_most_one_seat_differs() {
    let mut rng = Rng::new("p-f5 one seat");
    let cadences = [1, 2, 3, 24];
    let mut effects = 0usize;
    for index in 0..count() {
        let cadence = cadences[index % cadences.len()];
        let world = draw_world(&mut rng, cadence, Evidence::Anywhere);
        let out = run_world(&world, Gate::Final).expect("the world runs");
        assert_eq!(out["one_seat"], true, "world {index}: {out}");
        effects += out["log"]
            .as_array()
            .expect("a log")
            .iter()
            .filter(|e| e[0] == "effect")
            .count();
    }
    assert!(effects > 0, "the worlds changed seats");
}

/// The reference's world for the weakened gate: two of four seated validators offline for four
/// rounds, so nothing is finalized, while the ranking asks for two new seats.
fn stalled_world() -> World {
    let mut params = Params::scaled(4);
    params.election_check_rounds = 1;
    let mut rounds = vec![WorldRound {
        ranking: Some(vec![4, 5, 2, 3, 0, 1]),
        offline: vec![2, 3],
        ..WorldRound::default()
    }];
    for _ in 0..3 {
        rounds.push(WorldRound {
            offline: vec![2, 3],
            ..WorldRound::default()
        });
    }
    rounds.extend(std::iter::repeat_n(WorldRound::default(), 4));
    World {
        params,
        origin_round: 1,
        initial_ranking: (0..6).collect(),
        rounds,
    }
}

#[test]
fn the_weakened_gate_breaks_the_bound_and_the_gate_keeps_it() {
    let world = stalled_world();
    let good = run_world(&world, Gate::Final).expect("the world runs");
    assert_eq!(good["one_seat"], true);
    let late: Vec<u64> = (good["log"].as_array().expect("a log").iter())
        .filter(|e| e[0] == "effect")
        .map(|e| e[1].as_u64().expect("a round"))
        .collect();
    assert!(late.iter().all(|r| *r >= 4), "{late:?}");
    let weak = run_world(&world, Gate::Weakened).expect("the world runs");
    let early: Vec<u64> = (weak["log"].as_array().expect("a log").iter())
        .filter(|e| e[0] == "effect")
        .map(|e| e[1].as_u64().expect("a round"))
        .collect();
    assert_eq!(early.get(..2), Some(&[2, 3][..]));
    assert_eq!(weak["one_seat"], false);
}

#[test]
fn the_worlds_agree_with_the_reference_at_every_cadence() {
    let n = (count() / 10).max(1);
    for cadence in [1, 2, 24] {
        let note = compare(n, &format!("gate worlds {cadence}"), cadence)
            .unwrap_or_else(|e| panic!("cadence {cadence}: {e}"));
        assert!(note.contains("every output equal"), "{note}");
    }
}
