//! Settings of the first milestone entry of a development chain by slot: without them the text is
//! the one it always was; with them the entry at height 1 gets the keys, the existing loader takes
//! the file, and a key or a value the loader does not take is for the loader to refuse. Every
//! input is a well-formed fixture or a plain setting.

use heartwood_crypto::Milestones;
use heartwood_crypto::genesis::GenesisError;
use heartwood_crypto::genesis::devnet::{self, DevnetSeeds, EntrySetting};
use heartwood_primitives::Hrp;
use serde_json::{Value, json};

fn seeds() -> DevnetSeeds {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/devnet-fixtures/devnet-seeds.json"
    );
    let text = std::fs::read_to_string(path).expect("the fixture");
    DevnetSeeds::parse(&text).expect("the fixture parses")
}

fn setting(text: &str) -> EntrySetting {
    text.parse().expect("a setting")
}

fn by_slot(extra: &[EntrySetting]) -> Result<String, GenesisError> {
    devnet::milestones_json_fields(&seeds(), Hrp::Tice, 53, None, true, false, extra)
}

fn value(text: &str) -> Value {
    serde_json::from_str(text).expect("JSON")
}

#[test]
fn a_height_1_setting_parses_and_height_0_does_not() {
    let one = setting("1:finality.fieldsFrom=true");
    assert_eq!(
        (one.height, one.key.as_str(), one.value),
        (1, "finality.fieldsFrom", json!(true))
    );
    assert!(
        "0:finality.fieldsFrom=true"
            .parse::<EntrySetting>()
            .is_err()
    );
}

#[test]
fn without_settings_at_height_1_the_text_is_the_one_it_always_was() {
    assert_eq!(
        by_slot(&[]).unwrap(),
        devnet::milestones_json_with(&seeds(), Hrp::Tice, 53, None, true).unwrap()
    );
}

#[test]
fn a_setting_at_height_1_is_one_more_key_of_the_first_entry_and_the_loader_takes_it() {
    let plain = value(&by_slot(&[]).unwrap());
    let text = by_slot(&[
        setting("1:timeLocks.maxEntries=64"),
        setting("1:seedbed.htlc=true"),
    ])
    .unwrap();
    let mut want = plain;
    want["milestones"][0]["timeLocks.maxEntries"] = json!(64);
    want["milestones"][0]["seedbed.htlc"] = json!(true);
    assert_eq!(value(&text), want);
    assert!(text.ends_with("}\n"));
    let loaded = Milestones::load(&text, Hrp::Tice).expect("loads");
    loaded.require_complete().expect("complete");
    assert_eq!(loaded.entries().len(), 1);
}

#[test]
fn the_switch_and_the_setting_of_the_same_key_make_the_same_file() {
    let switch = devnet::milestones_json_fields(&seeds(), Hrp::Tice, 53, None, true, true, &[]);
    let named = by_slot(&[setting("1:finality.fieldsFrom=true")]);
    assert_eq!(value(&switch.unwrap()), value(&named.unwrap()));
}

#[test]
fn a_key_the_first_entry_sets_already_is_refused_not_overwritten() {
    for text in [
        "1:protocolVersion=2",
        "1:blockTime=4",
        "1:finality.roundsBySlot=true",
    ] {
        assert!(by_slot(&[setting(text)]).is_err(), "{text}");
    }
    // With the switch, the key it writes is set already.
    let both = devnet::milestones_json_fields(
        &seeds(),
        Hrp::Tice,
        53,
        None,
        true,
        true,
        &[setting("1:finality.fieldsFrom=true")],
    );
    assert!(both.is_err());
    let twice = [
        setting("1:seedbed.htlc=true"),
        setting("1:seedbed.htlc=false"),
    ];
    assert!(by_slot(&twice).is_err());
}

#[test]
fn the_scope_of_a_setting_follows_the_counting_of_the_rounds() {
    let first = [setting("1:seedbed.htlc=true")];
    let later = [setting("54:protocolVersion=2")];
    assert!(devnet::check_entry_scope(&first, true).is_ok());
    assert!(devnet::check_entry_scope(&later, false).is_ok());
    assert!(devnet::check_entry_scope(&[], true).is_ok());
    // A setting at height 1 is for a chain by slot; an entry above it is for either chain.
    assert!(devnet::check_entry_scope(&first, false).is_err());
    assert!(devnet::check_entry_scope(&later, true).is_ok());
    let mixed = [first[0].clone(), later[0].clone()];
    assert!(devnet::check_entry_scope(&mixed, true).is_ok());
    assert!(devnet::check_entry_scope(&mixed, false).is_err());
    let text = value(&by_slot(&mixed).unwrap());
    let entries = text["milestones"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        (entries[0]["height"].clone(), entries[1]["height"].clone()),
        (json!(1), json!(54))
    );
    assert_eq!(entries[1]["protocolVersion"], 2);
    assert_eq!(entries[0]["seedbed.htlc"], true);
    let chain_by_height =
        devnet::milestones_json_entries(&seeds(), Hrp::Tice, 53, None, false, &first);
    assert!(chain_by_height.is_err());
}

/// A chain by slot takes an entry at height 2 (the asset release's activation point in the
/// recipes) and the loader reads the file; a chain by height holds the same text as before.
#[test]
fn a_chain_by_slot_takes_an_entry_at_height_2_and_a_chain_by_height_is_as_it_was() {
    let entry = [setting("2:seedbed.assets=true")];
    let plain = value(&by_slot(&[]).unwrap());
    let text = by_slot(&entry).expect("an entry above height 1 on a chain by slot");
    let entries = value(&text)["milestones"].as_array().unwrap().clone();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        (entries[0]["height"].clone(), entries[1]["height"].clone()),
        (json!(1), json!(2))
    );
    assert_eq!(entries[1]["seedbed.assets"], true);
    assert_eq!(
        entries[0], plain["milestones"][0],
        "the first entry is untouched"
    );
    let loaded = Milestones::load(&text, Hrp::Tice).expect("loads");
    loaded.require_complete().expect("complete");
    assert_eq!(loaded.entries().len(), 2);
    // A chain by height: the same entry above height 1 was accepted before and gives the same text
    // as it does with no entry plus that entry, and no setting at height 1 is taken there.
    let by_height = devnet::milestones_json_entries(&seeds(), Hrp::Tice, 53, None, false, &entry)
        .expect("an entry above height 1 on a chain by height");
    let plain_height =
        devnet::milestones_json_entries(&seeds(), Hrp::Tice, 53, None, false, &[]).unwrap();
    let mut want = value(&plain_height);
    let first = want["milestones"][0].clone();
    assert_eq!(value(&by_height)["milestones"][0], first);
    assert_eq!(value(&by_height)["milestones"].as_array().unwrap().len(), 2);
    assert_eq!(value(&by_height)["milestones"][1]["height"], 2);
    want["milestones"].as_array_mut().unwrap().truncate(1);
    assert_eq!(want, value(&plain_height));
    assert!(
        devnet::milestones_json_entries(
            &seeds(),
            Hrp::Tice,
            53,
            None,
            false,
            &[setting("1:seedbed.htlc=true")]
        )
        .is_err()
    );
}

#[test]
fn a_key_or_value_the_loader_does_not_take_is_written_as_told_and_refused_by_the_loader() {
    for text in [
        "1:noSuchKey=1",
        "1:timeLocks.maxEntries=\"many\"",
        "1:seedbed.htlc=7",
    ] {
        let written = by_slot(&[setting(text)]).expect("written as told");
        assert!(Milestones::load(&written, Hrp::Tice).is_err(), "{text}");
    }
}

#[test]
fn surcharges_set_at_height_1_are_added_to_the_fee_table_and_a_name_it_holds_is_refused() {
    let plain = value(&by_slot(&[]).unwrap());
    let held = plain["milestones"][0]["dynamicFees.addonBytes"]
        .as_object()
        .unwrap()
        .len();
    let text = value(
        &by_slot(&[setting(
            r#"1:dynamicFees.addonBytes={"assetCreate":2400000,"swap":0}"#,
        )])
        .unwrap(),
    );
    let table = text["milestones"][0]["dynamicFees.addonBytes"]
        .as_object()
        .unwrap();
    assert_eq!(table.len(), held + 2);
    assert_eq!(table["assetCreate"], 2_400_000);
    assert_eq!(table["transfer"], 85);
    // A name the first entry holds already is not set twice.
    assert!(by_slot(&[setting(r#"1:dynamicFees.addonBytes={"transfer":1}"#)]).is_err());
    // A later entry carries its own table, as on a chain by height.
    let later = value(
        &by_slot(&[setting(
            r#"2:dynamicFees.addonBytes={"assetCreate":2400000}"#,
        )])
        .unwrap(),
    );
    assert_eq!(
        later["milestones"][1]["dynamicFees.addonBytes"]["assetCreate"],
        2_400_000
    );
}
