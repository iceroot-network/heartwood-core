//! The development milestones with the finality fields lifted from the first block: without the
//! switch the text is the one it always was, with it the entry at height 1 also sets
//! `finality.fieldsFrom` and the existing loader takes the file. Every input is a well-formed
//! fixture or a plain setting.

use heartwood_crypto::Milestones;
use heartwood_crypto::genesis::devnet::{self, DevnetSeeds, EntrySetting};
use heartwood_primitives::Hrp;
use serde_json::Value;

fn seeds() -> DevnetSeeds {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/devnet-fixtures/devnet-seeds.json"
    );
    let text = std::fs::read_to_string(path).expect("the fixture");
    DevnetSeeds::parse(&text).expect("the fixture parses")
}

fn made(recipients: Option<[u32; 2]>, by_slot: bool, fields_from: bool) -> String {
    devnet::milestones_json_fields(
        &seeds(),
        Hrp::Tice,
        53,
        recipients,
        by_slot,
        fields_from,
        &[],
    )
    .expect("the text")
}

#[test]
fn without_the_switch_the_text_is_the_one_it_always_was_byte_for_byte() {
    let seeds = seeds();
    for recipients in [None, Some([51, 52])] {
        for by_slot in [false, true] {
            let old =
                devnet::milestones_json_entries(&seeds, Hrp::Tice, 53, recipients, by_slot, &[]);
            assert_eq!(old.unwrap(), made(recipients, by_slot, false));
        }
    }
}

#[test]
fn the_switch_adds_one_key_to_the_entry_at_height_1_and_nothing_else() {
    let by_slot: Value = serde_json::from_str(&made(None, true, false)).unwrap();
    let lifted: Value = serde_json::from_str(&made(None, true, true)).unwrap();
    let mut want = by_slot;
    want["milestones"][0]["finality.fieldsFrom"] = Value::Bool(true);
    assert_eq!(lifted, want);
    assert_eq!(lifted["milestones"].as_array().unwrap().len(), 1);
}

#[test]
fn the_loader_takes_the_file_and_the_fields_are_lifted_above_the_genesis_block() {
    let text = made(None, true, true);
    let loaded = Milestones::load(&text, Hrp::Tice).expect("loads");
    loaded.require_complete().expect("complete");
    assert_eq!(loaded.at(1).rounds_by_slot, Some(true));
    // The genesis block is height 1; the fields are lifted from it on, so from the block above it.
    for height in [1, 2, 3, 1_000] {
        assert!(loaded.at(height).lifts_finality_fields(), "height {height}");
    }
    let default = devnet::milestones_json(&seeds(), Hrp::Tice, 53).unwrap();
    let default = Milestones::load(&default, Hrp::Tice).unwrap();
    assert!(!default.at(2).lifts_finality_fields());
    let slots = Milestones::load(&made(None, true, false), Hrp::Tice).unwrap();
    assert!(!slots.at(2).lifts_finality_fields());
}

#[test]
fn the_switch_without_rounds_by_slot_is_refused_and_one_with_an_extra_entry_is_taken() {
    let refused = devnet::milestones_json_fields(&seeds(), Hrp::Tice, 53, None, false, true, &[]);
    assert!(refused.is_err());
    let extra: EntrySetting = "54:protocolVersion=2".parse().expect("a setting");
    let text = devnet::milestones_json_fields(&seeds(), Hrp::Tice, 53, None, true, true, &[extra])
        .expect("written");
    let loaded = Milestones::load(&text, Hrp::Tice).expect("the loader takes it");
    assert!(loaded.at(2).lifts_finality_fields());
    assert_eq!(loaded.at(1).rounds_by_slot, Some(true));
}
