//! Extra milestone entries in the development milestones: without them the text is the one it
//! always was, and with them the file gets one more entry in the existing format that the
//! existing loader accepts. Every input is a well-formed fixture or a plain setting.

use heartwood_crypto::genesis::devnet::{self, DevnetSeeds, DevnetSpec, EntrySetting};
use heartwood_crypto::genesis::{GenesisInputs, GenesisProfile, build};
use heartwood_crypto::{Milestones, Network};
use heartwood_primitives::Hrp;
use serde_json::{Value, json};

const NONCE: [u8; 32] = [0x2b; 32];

fn seeds() -> DevnetSeeds {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/devnet-fixtures/devnet-seeds.json"
    );
    let text = std::fs::read_to_string(path).expect("the fixture");
    DevnetSeeds::parse(&text).expect("the fixture parses")
}

fn inputs(text: &str) -> GenesisInputs {
    let network = Network::load(
        r#"{"name": "iceroot-devnet", "chainId": 27668, "hrp": "tice", "genesisHash": null,
        "epoch": "2026-01-01T00:00:00Z", "token": {"symbol": "ROOT", "decimals": 18},
        "slip44": 1, "ports": {"p2p": 27668, "api": 27669, "indexer": 27670}}"#,
    )
    .expect("a network");
    GenesisInputs {
        network,
        milestones: Milestones::load(text, Hrp::Tice).expect("the milestones load"),
        profile: GenesisProfile::Devnet(DevnetSpec { seeds: seeds() }),
        ceremony_nonce: NONCE,
        validator_requests: Vec::new(),
        pool_conversions: Vec::new(),
        names: Vec::new(),
        excluded_keys: None,
    }
}

fn setting(text: &str) -> EntrySetting {
    text.parse().expect("a setting")
}

fn with(extra: &[EntrySetting]) -> Result<String, heartwood_crypto::genesis::GenesisError> {
    devnet::milestones_json_entries(&seeds(), Hrp::Tice, 53, None, false, extra)
}

#[test]
fn without_extra_entries_the_text_is_the_default_one_byte_for_byte() {
    let seeds = seeds();
    for recipients in [None, Some([51, 52])] {
        for by_slot in [false, true] {
            let old = devnet::milestones_json_with(&seeds, Hrp::Tice, 53, recipients, by_slot);
            let new =
                devnet::milestones_json_entries(&seeds, Hrp::Tice, 53, recipients, by_slot, &[]);
            assert_eq!(old.unwrap(), new.unwrap());
        }
    }
}

#[test]
fn an_extra_entry_is_the_second_entry_in_the_existing_format_and_the_loader_takes_it() {
    let plain = devnet::milestones_json(&seeds(), Hrp::Tice, 53).unwrap();
    let text = with(&[setting("54:protocolVersion=2")]).unwrap();
    let mut want: Value = serde_json::from_str(&plain).unwrap();
    want["milestones"]
        .as_array_mut()
        .unwrap()
        .push(json!({"height": 54, "protocolVersion": 2}));
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), want);
    assert!(text.ends_with("}\n"));
    let loaded = Milestones::load(&text, Hrp::Tice).expect("loads");
    loaded.require_complete().expect("complete");
    assert_eq!(loaded.entries().len(), 2);
    assert_eq!(loaded.at(53).protocol_version, Some(1));
    assert_eq!(loaded.at(54).protocol_version, Some(2));
    assert_eq!(loaded.at(1).protocol_version, Some(1));
}

#[test]
fn settings_at_one_height_make_one_entry_and_entries_are_in_height_order() {
    let extra = [
        setting("90:protocolVersion=3"),
        setting("54:protocolVersion=2"),
        setting("54:blockTime=8"),
    ];
    let text = with(&extra).unwrap();
    let value: Value = serde_json::from_str(&text).unwrap();
    let list = value["milestones"].as_array().unwrap();
    assert_eq!(list.len(), 3);
    assert_eq!(
        list[1],
        json!({"height": 54, "protocolVersion": 2, "blockTime": 8})
    );
    assert_eq!(list[2], json!({"height": 90, "protocolVersion": 3}));
    let loaded = Milestones::load(&text, Hrp::Tice).expect("loads");
    assert_eq!(loaded.at(90).protocol_version, Some(2));
    assert_eq!(loaded.at(107).protocol_version, Some(3));
}

#[test]
fn a_setting_is_height_key_and_json_value() {
    let ok = setting("54:protocolVersion=2");
    assert_eq!(
        (ok.height, ok.key.as_str(), ok.value),
        (54, "protocolVersion", json!(2))
    );
    let flag = setting("7:seedbed.htlc=true");
    assert_eq!((flag.height, flag.value), (7, json!(true)));
    for text in [
        "",
        "54",
        "54:",
        "54:protocolVersion",
        ":protocolVersion=2",
        "x:protocolVersion=2",
        "54:=2",
        "54:protocolVersion=",
        "54:protocolVersion=two",
        "-1:protocolVersion=2",
        "0:protocolVersion=2",
        "54:height=60",
        "99999999999:protocolVersion=2",
    ] {
        assert!(text.parse::<EntrySetting>().is_err(), "{text:?}");
    }
}

#[test]
fn a_key_twice_at_one_height_is_refused_and_the_loader_judges_the_rest() {
    let twice = [
        setting("54:protocolVersion=2"),
        setting("54:protocolVersion=3"),
    ];
    assert!(with(&twice).is_err());
    assert!(devnet::check_entry_settings(&twice).is_err());
    assert!(devnet::check_entry_settings(&twice[..1]).is_ok());
    let other_height = [
        setting("54:protocolVersion=2"),
        setting("60:protocolVersion=3"),
    ];
    assert!(devnet::check_entry_settings(&other_height).is_ok());
    // The writer writes what it is told; the loader refuses a key or value it does not know.
    for extra in [
        "54:noSuchKey=1",
        "54:protocolVersion=0",
        "54:protocolVersion=70000",
    ] {
        let text = with(&[setting(extra)]).expect("written");
        assert!(Milestones::load(&text, Hrp::Tice).is_err(), "{extra}");
    }
    let unsorted = with(&[
        setting("3:protocolVersion=2"),
        setting("2:protocolVersion=2"),
    ])
    .unwrap();
    assert!(Milestones::load(&unsorted, Hrp::Tice).is_ok());
}

#[test]
fn a_chain_by_slot_takes_an_extra_entry_above_height_one() {
    let extra = [setting("54:protocolVersion=2")];
    let text = devnet::milestones_json_entries(&seeds(), Hrp::Tice, 53, None, true, &extra)
        .expect("written");
    let loaded = Milestones::load(&text, Hrp::Tice).expect("the loader takes it");
    assert_eq!(loaded.at(1).rounds_by_slot, Some(true));
}

#[test]
fn the_manifest_digest_covers_the_extra_entry_and_the_genesis_hash_does_not() {
    let plain = devnet::milestones_json(&seeds(), Hrp::Tice, 53).unwrap();
    let text = with(&[setting("54:protocolVersion=2")]).unwrap();
    let before = build(&inputs(&plain)).expect("builds");
    let after = build(&inputs(&text)).expect("builds");
    assert_eq!(before.genesis_hash, after.genesis_hash);
    assert_eq!(before.block.bytes, after.block.bytes);
    assert!(!before.manifest.same_as(&after.manifest));
}
