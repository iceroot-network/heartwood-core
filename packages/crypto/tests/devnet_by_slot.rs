//! The switch for rounds by slot in the development milestones: without it the text is the one it
//! always was, and with it the entry at height 1 sets `finality.roundsBySlot` and nothing else
//! changes. Every input is a well-formed fixture or a plain flag.

use heartwood_crypto::genesis::devnet::{self, DevnetSeeds, DevnetSpec};
use heartwood_crypto::genesis::{GenesisInputs, GenesisProfile, build};
use heartwood_crypto::{Milestones, Network};
use heartwood_primitives::hash::sha256;
use heartwood_primitives::{Hrp, hex};
use serde_json::Value;

const NONCE: [u8; 32] = [0x2b; 32];

/// The SHA-256 of the default development milestones text for 53 seats.
const DEFAULT_TEXT_SHA256: &str =
    "6655c0697a55036700fdffd4d60aac9525f0ab6b47dc79bdac0c6c96a4033ad2";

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

#[test]
fn without_the_switch_the_text_is_the_default_one_byte_for_byte() {
    let seeds = seeds();
    let default = devnet::milestones_json(&seeds, Hrp::Tice, 53).expect("default");
    assert_eq!(
        hex::encode(&sha256(default.as_bytes())),
        DEFAULT_TEXT_SHA256
    );
    for recipients in [None, Some([51, 52])] {
        let old = devnet::milestones_json_for(&seeds, Hrp::Tice, 53, recipients).unwrap();
        let new = devnet::milestones_json_with(&seeds, Hrp::Tice, 53, recipients, false).unwrap();
        assert_eq!(old, new);
    }
    let few = devnet::milestones_json_with(&seeds, Hrp::Tice, 5, None, false).unwrap();
    assert_eq!(
        few,
        devnet::milestones_json(&seeds, Hrp::Tice, 5).expect("five seats")
    );
}

#[test]
fn the_switch_adds_one_key_to_the_first_entry_and_nothing_else() {
    let seeds = seeds();
    for recipients in [None, Some([51, 52])] {
        let plain = devnet::milestones_json_for(&seeds, Hrp::Tice, 53, recipients).unwrap();
        let by_slot =
            devnet::milestones_json_with(&seeds, Hrp::Tice, 53, recipients, true).unwrap();
        assert_ne!(plain, by_slot);
        let mut want: Value = serde_json::from_str(&plain).unwrap();
        want["milestones"][0]["finality.roundsBySlot"] = Value::Bool(true);
        let got: Value = serde_json::from_str(&by_slot).unwrap();
        assert_eq!(got, want);
        assert_eq!(got["milestones"].as_array().unwrap().len(), 1);
        assert!(by_slot.ends_with("}\n"));
    }
}

#[test]
fn a_file_by_slot_loads_and_keeps_the_round_length_of_its_first_entry() {
    let seeds = seeds();
    let text = devnet::milestones_json_with(&seeds, Hrp::Tice, 53, None, true).unwrap();
    let loaded = Milestones::load(&text, Hrp::Tice).expect("loads");
    loaded.require_complete().expect("complete");
    assert_eq!(loaded.at(1).rounds_by_slot, Some(true));
    assert_eq!(loaded.at(1).active_validators, Some(53));
    let default = devnet::milestones_json(&seeds, Hrp::Tice, 53).unwrap();
    let default = Milestones::load(&default, Hrp::Tice).unwrap();
    assert_eq!(default.at(1).rounds_by_slot, None);
}

#[test]
fn the_genesis_block_does_not_cover_the_milestones_but_the_manifest_does() {
    let seeds = seeds();
    let default = devnet::milestones_json(&seeds, Hrp::Tice, 53).unwrap();
    let by_slot = devnet::milestones_json_with(&seeds, Hrp::Tice, 53, None, true).unwrap();
    let plain = build(&inputs(&default)).expect("builds");
    let slots = build(&inputs(&by_slot)).expect("builds");
    assert_eq!(plain.genesis_hash, slots.genesis_hash);
    assert_eq!(plain.block.bytes, slots.block.bytes);
    assert!(!plain.manifest.same_as(&slots.manifest));
}
