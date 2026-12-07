//! The rule classes of the asset vectors (`ac-rules`, `ac-swap`) run through the node: every
//! `apply` and `replay` record of the four milestones is judged on its signed twin by the
//! production decoder and rules, with the settlement and the digest sections of the state crate,
//! and none fails; the records of a later milestone are counted apart; the 46 stand-in signature
//! records and the records whose transaction the decoder itself refuses are held back with their
//! reasons.
//!
//! The entry points the records run through are also exercised alone: the parameters of the
//! records' network load through the production loader, and a stored setup block reaches the
//! production rules, which refuse its stand-in signature.

use std::collections::BTreeMap;

use heartwood_difftest::ac_vectors::signed::Signed;
use heartwood_difftest::ac_vectors::{self, Counts, Selection, Vectors, have};
use heartwood_difftest::id_vectors::judged::{TestCommand, TestOutput};
use heartwood_difftest::subjects::SubjectError;
use heartwood_difftest::subjects::assets_apply::{rules_of, world_of};
use heartwood_difftest::subjects::assets_world::StandIn;
use heartwood_state::milestone_values::params_of_round;
use serde_json::json;

/// No test file may run: the rule classes have no record judged in one.
struct NoCommand;

impl TestCommand for NoCommand {
    fn run(&self, package: &str, test: &str) -> Result<TestOutput, String> {
        panic!("a rule record started {package} {test}");
    }
}

fn rules(ac: Option<u8>) -> Selection {
    Selection {
        ac,
        classes: vec!["ac-rules".to_owned(), "ac-swap".to_owned()],
    }
}

fn stored() -> Vectors {
    Vectors::stored().expect("the stored vectors load")
}

#[test]
fn every_rule_record_runs_through_the_node_and_none_fails() {
    let vectors = stored();
    let report = ac_vectors::run_with(&vectors, &rules(None), &NoCommand);
    let text = report.render();
    let of = |name: &str| {
        let class = report.classes.iter().find(|(class, _)| class == name);
        class.expect("the class").1.clone()
    };
    // Every `apply` and `replay` record of the four milestones is judged through its signed twin
    // by the production decoder and rules; the 46 stand-in signature records are held back, and
    // 97 more records whose transaction the decoder itself refuses are held back with their
    // reason (the unsigned bytes no code can write).
    assert_eq!(
        of("ac-rules"),
        Counts {
            pass: 665,
            held_back: 143,
            ..Counts::default()
        },
        "{text}"
    );
    assert_eq!(
        of("ac-swap"),
        Counts {
            pass: 111,
            held_back: 21,
            // The offer file's records: no node code reads the file.
            outside: 73,
            ..Counts::default()
        },
        "{text}"
    );
    assert_eq!(
        report.waiting,
        BTreeMap::from([("sdk-offer-file", 73)]),
        "{text}"
    );
    assert_eq!(report.injected, 29, "{text}");
    assert!(
        text.contains("injected context: 29 (run through the injection entry point only)"),
        "{text}"
    );
    // 776 rule records judged through their twins; of the accepted ones, 297 were taken back and
    // the state had the setup's stored digest again.
    assert_eq!((report.twins, report.reverted), (776, 297), "{text}");
    assert!(!report.fails(true) && !report.fails(false), "{text}");
}

#[test]
fn the_first_milestone_judges_its_rule_records_and_counts_the_later_ones_apart() {
    let vectors = stored();
    let report = ac_vectors::run_with(&vectors, &rules(Some(1)), &NoCommand);
    let text = report.render();
    assert_eq!(
        report.totals(),
        Counts {
            pass: 265,
            held_back: 43,
            later: 632,
            outside: 73,
            ..Counts::default()
        },
        "{text}"
    );
    assert!(!report.fails(true), "{text}");
    assert_eq!(report.reverted, 130, "{text}");
}

#[test]
fn the_signed_set_is_in_the_tree_pairs_with_the_stored_records_and_its_token_is_on() {
    let signed = (Signed::stored().expect("the signed set loads")).expect("the set is in the tree");
    assert!(have::on("signed-records"));
    let vectors = stored();
    signed
        .check(&vectors)
        .expect("every twin pairs with its stored record");
    assert!(vectors.signed.is_some());
    // 876 `apply` and 18 `replay` twins; the 46 stand-in signature records have none.
    assert_eq!(
        (
            signed.records.len(),
            signed.setups.len(),
            signed.left_out.len()
        ),
        (894, 67, 46)
    );
    assert_eq!(signed.keys.len(), 535);
}

#[test]
fn the_parameters_of_the_records_network_load_through_the_production_loader() {
    let defaults = rules_of(None).expect("the default network loads");
    assert!(defaults.decoder.is_none());
    let params = params_of_round(&defaults.milestones, 1);
    let features = params.seedbed_features();
    assert!(features.assets && features.time_locks && features.htlc && features.swaps);
    assert_eq!(params.fee_basis_points, Some(9_000));
    assert_eq!(params.addon_bytes("assetCreate"), Some(2_400_000));
    assert!(params.donations.as_ref().is_none_or(Vec::is_empty));
    // A record's own values take the place of the defaults.
    let own = rules_of(Some(&json!({ "min_lock_blocks": 900, "max_entries": 4 })));
    let own = own.expect("the record's network loads");
    let params = params_of_round(&own.milestones, 1);
    assert_eq!(params.time_lock_params().map(|p| p.max_entries()), Some(4));
    // Switches named by a record reach the decoder, whether or not a file can hold them together.
    for (assets, htlc) in [(false, true), (true, false), (false, false)] {
        let named = json!({ "features": {
            "assets": assets, "timeLocks": true, "htlc": htlc, "swaps": true,
        }});
        let rules = rules_of(Some(&named)).expect("the record's network loads");
        let file = params_of_round(&rules.milestones, 1).seedbed_features();
        let read = rules.decoder.unwrap_or(file);
        assert_eq!((read.assets, read.htlc), (assets, htlc));
    }
}

#[test]
fn a_stored_setup_block_reaches_the_production_rules_which_refuse_its_stand_in_signature() {
    // The stored set's keys and signatures are stand-ins of exact length. Given to the node, the
    // first block of a setup is decoded by the production decoder and judged by the production
    // rules, which refuse it: this is why the rule records run on their signed twins. The bytes
    // are the stored ones, unedited.
    let vectors = stored();
    let defaults = rules_of(None).expect("the default network loads");
    let setup = &vectors.setups["S000"];
    let world = world_of(setup, &StandIn, &defaults.milestones);
    let Err(SubjectError::Failed(message)) = world.map(|world| world.height) else {
        panic!("a stand-in signature was not refused");
    };
    println!("the node's answer to a stand-in setup block: {message}");
    assert!(message.contains("is refused: "), "{message}");
}
