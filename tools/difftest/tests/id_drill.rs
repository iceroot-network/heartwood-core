//! The migration drill, in process (feature `migration-drill`): the state half on the production
//! block processor and the node half on the node thread with a store in a temporary directory.
//! Nothing starts a network.

#![cfg(feature = "migration-drill")]

use heartwood_difftest::drill::{self, chain, node};

#[test]
fn the_state_half_of_the_drill_holds() {
    let built = chain::build().expect("the scripted chain");
    let lines = chain::check_state_half(&built).expect("the state half");
    assert_eq!(lines.len(), 10, "{lines:#?}");
}

#[test]
fn the_node_half_of_the_drill_holds() {
    let built = chain::build().expect("the scripted chain");
    let lines = node::check_node_half(&built).expect("the node half");
    assert_eq!(lines.len(), 6, "{lines:#?}");
}

#[test]
fn both_halves_run_in_order_and_say_what_they_found() {
    let lines = drill::run_all().expect("the drill");
    assert_eq!(lines.len(), 16);
    for line in &lines {
        println!("{line}");
    }
}
