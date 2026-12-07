//! The donation recipients of the development milestones: the default text is the one it always
//! was, and a chain can name two fixture validators' accounts instead of `genesis-1` and
//! `genesis-2`. Every input is a well-formed fixture or a plain pair of indices.

use heartwood_crypto::Milestones;
use heartwood_crypto::genesis::devnet::{self, DevnetSeeds, address_of_seed};
use heartwood_primitives::hash::sha256;
use heartwood_primitives::{Address, Hrp, hex};
use serde_json::Value;

/// The SHA-256 of the default development milestones text for 53 seats, as it was before the
/// recipients could be named.
const DEFAULT_TEXT_SHA256: &str =
    "6655c0697a55036700fdffd4d60aac9525f0ab6b47dc79bdac0c6c96a4033ad2";

fn fixture_text() -> String {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/devnet-fixtures/devnet-seeds.json"
    );
    std::fs::read_to_string(path).expect("the fixture")
}

fn seeds() -> DevnetSeeds {
    DevnetSeeds::parse(&fixture_text()).expect("the fixture parses")
}

/// The addresses of the donation list of `text`, as text, in the order the file lists them.
fn donation_addresses(text: &str) -> Vec<String> {
    let document: Value = serde_json::from_str(text).expect("JSON");
    let entry = &document["milestones"][0];
    entry["donations"]
        .as_array()
        .expect("a donation list")
        .iter()
        .map(|donation| {
            assert_eq!(donation["basisPoints"], 500);
            donation["address"].as_str().expect("an address").to_owned()
        })
        .collect()
}

fn text_of(address: &Address) -> String {
    address.to_text(Hrp::Tice)
}

#[test]
fn the_default_text_is_unchanged_and_none_gives_the_same_bytes() {
    let old = devnet::milestones_json(&seeds(), Hrp::Tice, 53).expect("default");
    assert_eq!(hex::encode(&sha256(old.as_bytes())), DEFAULT_TEXT_SHA256);
    let none = devnet::milestones_json_for(&seeds(), Hrp::Tice, 53, None).expect("none");
    assert_eq!(none, old);
    let small = devnet::milestones_json(&seeds(), Hrp::Tice, 5).expect("five seats");
    let small_none = devnet::milestones_json_for(&seeds(), Hrp::Tice, 5, None).expect("none");
    assert_eq!(small, small_none);
}

#[test]
fn the_default_recipients_are_the_second_and_third_plain_accounts() {
    let seeds = seeds();
    let text = devnet::milestones_json(&seeds, Hrp::Tice, 53).expect("default");
    let mut want: Vec<Address> = seeds.accounts[1..3]
        .iter()
        .map(|account| address_of_seed(&account.seed))
        .collect();
    want.sort();
    let want: Vec<String> = want.iter().map(text_of).collect();
    assert_eq!(donation_addresses(&text), want);
}

#[test]
fn named_validators_receive_the_donations_sorted_as_the_default_sorts_them() {
    let seeds = seeds();
    for pair in [[51_u32, 52], [52, 51], [3, 40], [0, 52]] {
        let text = devnet::milestones_json_for(&seeds, Hrp::Tice, 53, Some(pair)).expect("named");
        let mut want: Vec<Address> = pair
            .iter()
            .map(|index| address_of_seed(&seeds.validators[*index as usize].account))
            .collect();
        want.sort();
        let want: Vec<String> = want.iter().map(text_of).collect();
        assert_eq!(donation_addresses(&text), want, "pair {pair:?}");
        // The file loads as a development milestones file does, and differs only in the list.
        let loaded = Milestones::load(&text, Hrp::Tice).expect("loads");
        loaded.require_complete().expect("complete");
        assert_eq!(loaded.at(1).active_validators, Some(53));
    }
    // The order of the pair does not matter.
    let one = devnet::milestones_json_for(&seeds, Hrp::Tice, 53, Some([51, 52])).unwrap();
    let two = devnet::milestones_json_for(&seeds, Hrp::Tice, 53, Some([52, 51])).unwrap();
    assert_eq!(one, two);
}

#[test]
fn no_plain_account_of_the_fixture_is_a_recipient_when_the_last_two_validators_are_named() {
    let seeds = seeds();
    let funders: Vec<String> = seeds
        .accounts
        .iter()
        .map(|account| text_of(&address_of_seed(&account.seed)))
        .collect();
    assert_eq!(funders.len(), 3);
    let text = devnet::milestones_json_for(&seeds, Hrp::Tice, 53, Some([51, 52])).unwrap();
    for recipient in donation_addresses(&text) {
        assert!(
            !funders.contains(&recipient),
            "{recipient} is a funder's account"
        );
    }
    // And, as a reading of the premise, the default list names two of the three.
    let default = devnet::milestones_json(&seeds, Hrp::Tice, 53).unwrap();
    let named = donation_addresses(&default);
    assert_eq!(funders.iter().filter(|f| named.contains(f)).count(), 2);
    // The declaring validators of the end-to-end legs (0 and 1) are not recipients either.
    let declaring: Vec<String> = [0_usize, 1]
        .iter()
        .map(|index| text_of(&address_of_seed(&seeds.validators[*index].account)))
        .collect();
    for recipient in donation_addresses(&text) {
        assert!(!declaring.contains(&recipient));
    }
}

#[test]
fn the_same_index_twice_and_an_index_with_no_validator_are_refused() {
    let seeds = seeds();
    let code = |pair: [u32; 2]| {
        devnet::milestones_json_for(&seeds, Hrp::Tice, 53, Some(pair))
            .expect_err("refused")
            .code()
            .to_owned()
    };
    assert_eq!(code([7, 7]), "bad_value");
    assert_eq!(code([0, 53]), "bad_value");
    assert_eq!(code([53, 0]), "bad_value");
    assert_eq!(code([u32::MAX, 1]), "bad_value");
    assert!(devnet::milestones_json_for(&seeds, Hrp::Tice, 53, Some([0, 52])).is_ok());
}

#[test]
fn an_index_is_judged_against_the_validators_the_fixture_holds() {
    // A fixture of ten validators (a legal one: the format allows 1 to 53).
    let mut document: Value = serde_json::from_str(&fixture_text()).unwrap();
    document["validators"].as_array_mut().unwrap().truncate(10);
    let small = DevnetSeeds::parse(&document.to_string()).expect("ten validators");
    assert!(devnet::milestones_json_for(&small, Hrp::Tice, 10, Some([8, 9])).is_ok());
    let refused = devnet::milestones_json_for(&small, Hrp::Tice, 10, Some([9, 10]));
    assert_eq!(refused.expect_err("refused").code(), "bad_value");
}

#[test]
fn the_pair_check_judges_a_count_and_repeats() {
    assert!(devnet::check_donation_validators([51, 52], devnet::MAX_FIXTURE_VALIDATORS).is_ok());
    assert!(devnet::check_donation_validators([0, 0], 53).is_err());
    assert!(devnet::check_donation_validators([0, 53], 53).is_err());
    assert!(devnet::check_donation_validators([0, 1], 0).is_err());
}
