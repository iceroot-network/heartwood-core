//! `difftest finality compare stall`: the stall rule of the finality crate against the finality
//! reference's after every header of abstract chains whose stall passes the pause threshold at the
//! public values (the alert at 4 rounds, the pause at 24): the level each block was judged under
//! and the record of the last advance after it agree, and every chain reaches the pause and leaves
//! it. The one "mutant" is the reference handed the same chain's plain values with the pause
//! threshold one round lower, which the comparison must report. No byte is altered and nothing starts a network.

use heartwood_difftest::lockstep::stall_compare::{
    compare_stall, run_reference_stall, run_rust_stall, stall_chain, stall_differences,
    stall_request,
};

#[test]
fn the_crate_and_the_reference_agree_on_the_stall_rule_of_long_stalls() {
    let mut seats = std::collections::BTreeSet::new();
    for index in 0..12 {
        let chain = stall_chain("stall", index).expect("a chain");
        let summary = compare_stall(&chain).unwrap_or_else(|e| panic!("{}: {e}", chain.name));
        eprintln!("{}: {summary}", chain.name);
        seats.insert(chain.params.seats);
        // The pause is left: the last header is judged free of it again.
        let rust = run_rust_stall(&chain).expect("the Rust side");
        let last = rust.last().expect("a header");
        assert_eq!(last.0, "ok", "{}", chain.name);
        assert!(rust.iter().any(|s| s.0 == "paused"), "{}", chain.name);
    }
    assert!(
        seats.len() >= 3,
        "the draws cover several seat counts: {seats:?}"
    );
}

#[test]
fn a_changed_threshold_is_reported() {
    let chain = stall_chain("stall", 0).expect("a chain");
    let rust = run_rust_stall(&chain).expect("the Rust side");
    let mut request = stall_request(&chain);
    request["params"]["pause"] = serde_json::json!(chain.params.stall_pause_rounds - 1);
    let reference = run_reference_stall(&request).expect("the reference");
    assert!(!stall_differences(&rust, &reference).is_empty());
    let same = run_reference_stall(&stall_request(&chain)).expect("the reference");
    assert!(stall_differences(&rust, &same).is_empty());
}
