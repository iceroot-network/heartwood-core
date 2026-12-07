//! `difftest finality compare proof`: the finality reference draws worlds, honest proofs and the
//! edits that must break them, and the plain core of the proof rules judges every proof the same
//! way (verdict, reason, cause, finalizing height, successor point). A run of 25 worlds here; the
//! gate counts are `difftest finality compare proof --count 1000 --seed S`, cumulative over the stage.

use heartwood_difftest::lockstep::proof_compare::compare;

#[test]
fn the_rules_judge_the_references_proofs_as_it_does() {
    let note = compare(25, "fin-proof-compare-test").expect("alike");
    assert!(note.starts_with("25 worlds, "), "{note}");
    assert!(note.contains(" accepted, "), "{note}");
}

#[test]
fn a_seed_draws_the_same_worlds_every_time() {
    let first = compare(4, "fin-proof-compare-seed").expect("alike");
    let again = compare(4, "fin-proof-compare-seed").expect("alike");
    assert_eq!(first, again);
}
