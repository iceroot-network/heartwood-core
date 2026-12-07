//! The reference model as an oracle at small sizes: the properties of the rules and sequences of
//! blocks, from fixed seeds. The sizes here are those of a quick check; the gate sizes are asked for
//! on the command line (`difftest id-props --cases N`, `difftest id-model --seqs N`).
//!
//! The oracle is a python3 process running `tools/idref`; it reads no network. Its scenarios are
//! signed by a fixed pool of keys that the test process holds (valid signatures only), and the same
//! blocks are applied with the production state machine and compared with the model.

use heartwood_difftest::id_model::{self, Oracle, StateHalf};
use serde_json::json;

#[test]
fn every_property_agrees_with_the_model_on_a_few_hundred_cases() {
    for seed in [1, 2] {
        let rows = id_model::run_props(300, seed).expect("the oracle runs");
        assert_eq!(rows.len(), 6);
        for row in rows {
            assert_eq!(row.cases, 300, "{}", row.name);
            assert_eq!(row.mismatches, 0, "{}: {:?}", row.name, row.first);
            // refusals as well as acceptances are exercised
            assert!(row.verdicts.len() >= 2, "{}: {:?}", row.name, row.verdicts);
        }
    }
}

#[test]
fn sequences_of_blocks_read_back_equal_to_the_models() {
    let report = id_model::run_model(20, 5).expect("the oracle runs");
    assert_eq!(report.sequences, 20);
    assert_eq!(report.mismatch_count, 0, "{:?}", report.mismatches);
    assert!(report.blocks >= 20 && report.accepted > 100, "{report:?}");
    // the plain operations all take part
    for kind in ["1.6", "2.0", "4.0"] {
        assert!(
            report.kinds.contains_key(kind),
            "no {kind} in {:?}",
            report.kinds
        );
    }
    assert!(!report.refusals.is_empty(), "no ordinary refusal came up");
    // the production state machine applied the same blocks and agrees with the model's digests
    assert_eq!(
        report.state.mismatch_count, 0,
        "{:?}",
        report.state.mismatches
    );
    assert_eq!(report.state.chains, 20);
    assert_eq!(report.state.blocks, report.blocks);
    assert!(report.state.digests > report.state.blocks, "{report:?}");
    assert!(report.state.refusals > 0, "no refusal was judged");
    // every block was taken back and the state at each lower height was the model's
    assert_eq!(report.state.reverts, report.blocks);
}

#[test]
fn the_oracle_answers_the_documented_worked_cases() {
    let mut oracle = Oracle::start().expect("the oracle starts");
    // the allowance covers a short single-signature transaction: no size units, only the surcharge
    let fee = oracle
        .ask("fee_floor", json!({"length": 300, "signatures": 1, "allowance": 3000, "addon": "4", "min_fee": "10"}))
        .expect("an answer");
    assert_eq!(fee["fee"], "40");
    // a sum above u128 is a refusal, never a wrapped value
    let overflow = oracle
        .ask("fee_floor", json!({"length": 0, "signatures": 1, "allowance": 0, "addon": u128::MAX.to_string(), "min_fee": "2"}))
        .expect("an answer");
    assert_eq!(overflow["refusal"], "amount_overflow");
    // a request the oracle does not know is an error, not an answer
    assert!(oracle.ask("no_such_operation", json!({})).is_err());
}

#[test]
fn the_state_machine_applies_blocks_so_its_half_is_compared() {
    assert_eq!(id_model::state_half(), StateHalf::Compared);
}
