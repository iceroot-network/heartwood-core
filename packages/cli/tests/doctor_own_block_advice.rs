//! The doctor's advice says only what it observed. `forger.one-key-one-forger` reads no line (the
//! node writes none when a key signs on another node), so it carries no advice that names an
//! "own block" or says why the forger restarted: such a text would state an inference the check
//! never observed.

use heartwood_cli::doctor::docs::docs;

#[test]
fn the_one_key_check_carries_no_advice_that_states_an_unobserved_cause() {
    let doc = docs()
        .unwrap()
        .checks
        .iter()
        .find(|doc| doc.id == "forger.one-key-one-forger")
        .unwrap();
    assert!(doc.advice.is_empty(), "{:?}", doc.advice);
    for text in doc.rules.values() {
        assert!(!text.contains("restarted inside a slot"), "{text}");
    }
    assert!(doc.rules["unknown"].contains("writes no log line"));
}
