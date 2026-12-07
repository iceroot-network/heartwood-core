//! The specification vectors of the state rules and the block economics against Heartwood's code:
//! the forging order, the vote split, the vote weights and the sections of the state digest (gate
//! G-RULES), the reward tiers and block economics and the genesis builder (gate G-GEN-1), the genesis
//! rules (G-RULES) and the attestations (gate G-WIRE).
//!
//! Every record of these operations must pass in full. The stored chains are applied by the
//! production state machine and handlers, which verify the real signatures in them.

use heartwood_difftest::id_vectors::{self, Selection, Vectors};

fn vectors() -> Vectors {
    Vectors::load(&id_vectors::default_dir()).expect("the stored vectors load")
}

fn run(gate: &str, class: &str, op: &str, records: usize) {
    let report = id_vectors::run(
        &vectors(),
        &Selection {
            gate: Some(gate.into()),
            classes: vec![class.into()],
        },
    );
    assert!(report.failures.is_empty(), "{:#?}", report.failures);
    let counts = report
        .ops
        .get(&(class.to_string(), op.to_string()))
        .unwrap_or_else(|| panic!("{class} {op} did not run"));
    assert_eq!(
        (
            counts.pass,
            counts.partial,
            counts.not_implemented,
            counts.held_back
        ),
        (records, 0, 0, 0),
        "{class} {op}: {counts:?}"
    );
}

#[test]
fn the_forging_order_equals_the_vectors() {
    run("G-RULES", "I12", "forging_order", 24);
}

#[test]
fn the_sections_of_the_state_digest_of_every_stored_chain_equal_the_vectors() {
    run("G-RULES", "I12", "csd2_sections", 41);
}

#[test]
fn the_vote_split_equals_the_vectors() {
    run("G-RULES", "I08", "vote_split", 32);
}

#[test]
fn the_vote_weights_of_the_stored_chains_equal_the_vectors() {
    run("G-RULES", "I08", "vote_weights", 10);
}

#[test]
fn the_reward_tiers_equal_the_vectors() {
    run("G-GEN-1", "I05", "reward_tier", 55);
}

#[test]
fn the_block_economics_equal_the_vectors() {
    run("G-GEN-1", "I05", "block_economics", 37);
}

#[test]
fn the_genesis_blocks_the_builder_makes_equal_the_vectors() {
    run("G-GEN-1", "I10", "genesis_build", 10);
}

#[test]
fn the_genesis_rules_refuse_with_the_codes_of_the_vectors() {
    run("G-RULES", "I10", "genesis_refusal", 13);
}

#[test]
fn the_attestation_messages_equal_the_vectors() {
    run("G-WIRE", "I11", "attestation_message", 15);
}

#[test]
fn the_attestation_objects_equal_the_vectors() {
    run("G-WIRE", "I11", "attestation_object", 8);
}

#[test]
fn the_node_counts_and_ignores_the_attestations_of_the_vectors() {
    run("G-WIRE", "I11", "attestation_accept", 8);
}

#[test]
fn the_blocks_of_the_name_rule_records_are_judged_as_the_vectors_say() {
    run("G-RULES", "I07", "block_apply", 32);
}

#[test]
fn the_blocks_of_the_vote_records_are_judged_as_the_vectors_say() {
    run("G-RULES", "I08", "block_apply", 9);
}

#[test]
fn the_blocks_of_the_static_and_state_refusal_records_are_judged_as_the_vectors_say() {
    run("G-RULES", "I13", "block_apply", 54);
}

#[test]
fn the_blocks_of_the_name_transfer_records_are_judged_as_the_vectors_say() {
    run("G-RULES", "I17", "block_apply", 29);
}

#[test]
fn the_blocks_of_the_share_declaration_records_are_judged_as_the_vectors_say() {
    run("G-RULES", "I18", "block_apply", 24);
}

#[test]
fn the_replay_of_every_stored_chain_equals_the_vectors_height_by_height() {
    run("G-RULES", "I12", "chain_replay", 48);
}
