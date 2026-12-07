//! The finality section of the state digest against the finality reference: the V-F3 state records
//! `csd2_height` (the height digest of the stored chains' states as the node computes them today,
//! without a finality section, and the same eight sections with one) and `finality_written` (where
//! the lift is, and whether the section and the undo record's tally part exist at a height), and of
//! the finality-rules section the records `csd2_height_rules` (the ten-section height digest) and
//! `rules_written` (where the tenth section and the rules parts exist).
//!
//! The vectors are written by `tools/finality-ref` (`vectors_state.py`); they are read here as data.
//! The other state records of V-F3 (the tally record, the tally part of the undo record and its
//! bound) are replayed by `heartwood-finality`'s `state_vectors` test. Nothing here holds a key or a
//! signature.

use std::fs;
use std::path::Path;

use heartwood_crypto::Milestones;
use heartwood_primitives::{Address, Hrp, hex};
use heartwood_state::digest::{
    FINALITY_RULES_SECTION, FINALITY_SECTION, height_digest, height_digest_all, section_hash,
};
use heartwood_state::finality::enforces;
use heartwood_state::tally_glue::{ANCHOR, FinalityParams, chain_finality, lifted};
use serde_json::Value;

fn records(op: &str) -> Vec<Value> {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/finality-ref/vectors/vf3.jsonl");
    let text = fs::read_to_string(path).expect("the vector file");
    text.lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("a JSON record"))
        .filter(|r| r["op"] == op)
        .collect()
}

fn hash32(v: &Value) -> [u8; 32] {
    let bytes = hex::decode(v.as_str().expect("hex")).expect("hex");
    bytes.try_into().expect("32 bytes")
}

#[test]
fn the_height_digest_with_and_without_the_finality_section() {
    let all = records("csd2_height");
    assert_eq!(all.len(), 29);
    let (mut with, mut without) = (0, 0);
    for (index, rec) in all.iter().enumerate() {
        let input = &rec["input"];
        let height = u32::try_from(input["height"].as_u64().expect("a height")).expect("a u32");
        let sections: Vec<[u8; 32]> = (input["sections"].as_array().expect("sections"))
            .iter()
            .map(hash32)
            .collect();
        let eight: [[u8; 32]; 8] = sections.try_into().expect("eight section hashes");
        let payload = (!input["finality"].is_null()).then(|| hash32(&input["finality"]));
        if payload.is_some() {
            with += 1;
        } else {
            without += 1;
        }
        let got = match payload.as_ref() {
            None => height_digest(height, &eight),
            Some(payload) => height_digest_all(
                height,
                &eight,
                [
                    Some(&section_hash(FINALITY_SECTION, payload)),
                    None,
                    None,
                    None,
                ],
            ),
        };
        assert_eq!(
            hex::encode(&got),
            rec["output"]["height_digest"].as_str().expect("hex"),
            "record {index}"
        );
    }
    assert!(with > 0 && without > 0);
}

/// A milestone file of four seats by slot, with `finality.fieldsFrom` in its first entry when
/// `key`, and `finality.rulesFrom` with it when `rules`.
fn milestones_with(key: bool, rules: bool) -> Milestones {
    let lift = match (key, rules) {
        (true, true) => r#", "finality.fieldsFrom": true, "finality.rulesFrom": true"#,
        (true, false) => r#", "finality.fieldsFrom": true"#,
        (false, _) => "",
    };
    let file = format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": 4, "blockTime": 8,
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85}}, "names.listVersion": 1,
        "burn.minimumAmount": "20000000000000000",
        "reward.tiers": ["1800000000000000000", "1900000000000000000", "2000000000000000000",
        "2100000000000000000", "2200000000000000000"], "reward.secondary": "1700000000000000000",
        "voteWeight.supplyThresholdBasisPoints": 500, "finality.roundsBySlot": true{lift},
        "donations": [{{"address": "{}", "basisPoints": 500}}]}}]}}"#,
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
    );
    Milestones::load(&file, Hrp::Tice).expect("the test milestones")
}

fn milestones(key: bool) -> Milestones {
    milestones_with(key, false)
}

#[test]
fn where_the_lift_is_and_what_is_written_at_a_height() {
    let all = records("finality_written");
    assert_eq!(all.len(), 7);
    let with_key = chain_finality(&milestones(true)).expect("the finality parameters");
    let without = chain_finality(&milestones(false)).expect("no finality parameters");
    assert_eq!(with_key, Some(FinalityParams::scaled(4)));
    assert_eq!(without, None);
    for (index, rec) in all.iter().enumerate() {
        let input = &rec["input"];
        let finality = match input["fields_from_entry"].as_u64() {
            None => None,
            Some(1) => with_key.as_ref(),
            Some(other) => panic!("record {index}: an entry at {other} does not load"),
        };
        let height = u32::try_from(input["height"].as_u64().expect("a height")).expect("a u32");
        let lift = finality.map(|_| ANCHOR + 1);
        assert_eq!(
            lift.map(u64::from),
            rec["output"]["lift"].as_u64(),
            "record {index}"
        );
        assert_eq!(
            Some(lifted(finality, height)),
            rec["output"]["written"].as_bool(),
            "record {index}"
        );
    }
}

#[test]
fn the_parameters_of_the_public_networks_are_the_finality_crate_s() {
    // 53 seats: T = 36 and the reach W = 3 N - 1 = 158 (docs/finality.md section 2).
    assert_eq!(FinalityParams::scaled(53), FinalityParams::iceroot());
}

#[test]
fn the_height_digest_with_the_finality_rules_section() {
    let all = records("csd2_height_rules");
    assert_eq!(all.len(), 24);
    for (index, rec) in all.iter().enumerate() {
        let input = &rec["input"];
        let height = u32::try_from(input["height"].as_u64().expect("a height")).expect("a u32");
        let sections: Vec<[u8; 32]> = (input["sections"].as_array().expect("sections"))
            .iter()
            .map(hash32)
            .collect();
        let eight: [[u8; 32]; 8] = sections.try_into().expect("eight section hashes");
        let (finality, rules) = (hash32(&input["finality"]), hash32(&input["rules"]));
        let finality_hash = section_hash(FINALITY_SECTION, &finality);
        let rules_hash = section_hash(FINALITY_RULES_SECTION, &rules);
        let got = height_digest_all(
            height,
            &eight,
            [Some(&finality_hash), Some(&rules_hash), None, None],
        );
        let want = &rec["output"];
        assert_eq!(
            hex::encode(&got),
            want["height_digest"].as_str().unwrap(),
            "record {index}"
        );
        let nine = height_digest_all(height, &eight, [Some(&finality_hash), None, None, None]);
        assert_eq!(
            hex::encode(&nine),
            want["without_rules"].as_str().unwrap(),
            "record {index}"
        );
    }
}

/// The tenth section and the rules parts exist at a height at or above the lift of a chain whose
/// first entry sets both keys, and nowhere else.
#[test]
fn where_the_finality_rules_section_is_written() {
    let all = records("rules_written");
    assert_eq!(all.len(), 8);
    for (index, rec) in all.iter().enumerate() {
        let input = &rec["input"];
        let rules = input["rules_from"].as_bool().expect("a flag");
        let key = match input["fields_from_entry"].as_u64() {
            None => false,
            Some(1) => true,
            Some(other) => panic!("record {index}: an entry at {other} does not load"),
        };
        let m = milestones_with(key, rules);
        let finality = chain_finality(&m).expect("the finality parameters");
        let height = u32::try_from(input["height"].as_u64().expect("a height")).expect("a u32");
        let enforcing = enforces(m.at(1));
        assert_eq!(enforcing, key && rules, "record {index}");
        let lift = enforcing.then_some(ANCHOR + 1);
        assert_eq!(
            lift.map(u64::from),
            rec["output"]["lift"].as_u64(),
            "record {index}"
        );
        let written = enforcing && lifted(finality.as_ref(), height);
        assert_eq!(
            Some(written),
            rec["output"]["written"].as_bool(),
            "record {index}"
        );
    }
}
