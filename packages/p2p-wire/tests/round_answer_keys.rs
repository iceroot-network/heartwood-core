//! The validator wallets of the relay's round answer, as the forger reads the two things a version 1
//! block needs of them: the validator's address, and the id of the consensus key it has in force.
//! The field names and their forms are the seam between the relay, which writes them, and the
//! forger, which reads them: tests of either side build the other's answer with
//! `ValidatorWallet::of_validator`.

use heartwood_p2p_wire::internal::{
    CurrentRound, ValidatorWallet, WALLET_ADDRESS, WALLET_CONSENSUS_KEY_ID, decode, encode,
};
use heartwood_primitives::{Address, Hrp, KeyId, SchemeId};
use serde_json::{Value, json};

const HRP: Hrp = Hrp::Tice;

fn address() -> Address {
    Address::from_bytes([7u8; 32])
}

fn id(byte: u8) -> KeyId {
    KeyId::of(SchemeId::MlDsa65, &[byte; 1952])
}

#[test]
fn the_field_names_are_frozen() {
    assert_eq!(WALLET_ADDRESS, "address");
    assert_eq!(WALLET_CONSENSUS_KEY_ID, "consensusKeyId");
}

#[test]
fn a_wallet_with_a_consensus_key_in_force_gives_its_address_and_the_id() {
    let enacted = id(9);
    let wallet =
        ValidatorWallet::of_validator("02aa", "genesis_1", &address(), HRP, Some(&enacted));
    assert_eq!(wallet.address(HRP).unwrap(), address());
    assert_eq!(wallet.enacted_consensus_key_id().unwrap(), Some(enacted));
    // The id is 64 lowercase hexadecimal digits and the address text.
    let text = wallet.fields["consensusKeyId"].as_str().unwrap();
    assert_eq!(text.len(), 64);
    assert!(
        text.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_eq!(wallet.fields["address"], json!(address().to_text(HRP)));
}

#[test]
fn a_wallet_with_none_in_force_has_no_id_and_the_forger_reads_none() {
    let wallet = ValidatorWallet::of_validator("02aa", "genesis_1", &address(), HRP, None);
    assert!(!wallet.fields.contains_key("consensusKeyId"));
    assert_eq!(wallet.enacted_consensus_key_id().unwrap(), None);
    assert_eq!(wallet.address(HRP).unwrap(), address());
}

#[test]
fn a_wallet_that_the_relay_wrote_with_a_wrong_field_is_refused_where_it_is_read() {
    let wallet = ValidatorWallet::of_validator("02aa", "genesis_1", &address(), HRP, Some(&id(1)));
    let with = |name: &str, value: Value| {
        let mut fields = wallet.fields.clone();
        fields.insert(name.to_owned(), value);
        ValidatorWallet::new(fields).unwrap()
    };
    for bad in [json!(7), json!("not an address"), json!(null)] {
        assert!(with("address", bad).address(HRP).is_err());
    }
    for bad in [
        json!(7),
        json!("abcd"),
        json!("zz".repeat(32)),
        json!("AB".repeat(32)),
        json!(null),
    ] {
        assert!(
            with("consensusKeyId", bad.clone())
                .enacted_consensus_key_id()
                .is_err(),
            "{bad}"
        );
    }
    // A wallet of the earlier relay, with neither field, has no address to give: a forger that
    // needs one refuses the answer, and one that needs only the key reads the wallet as before.
    let mut fields = wallet.fields.clone();
    fields.remove("address");
    let old = ValidatorWallet::new(fields).unwrap();
    assert!(old.address(HRP).is_err());
    assert_eq!(old.public_key, "02aa");
}

#[test]
fn the_wallets_survive_the_round_answer_they_travel_in() {
    let first = ValidatorWallet::of_validator("02aa", "genesis_1", &address(), HRP, Some(&id(1)));
    let second = ValidatorWallet::of_validator("02bb", "genesis_2", &address(), HRP, None);
    // The names of the internal record's fields `allDelegates` and `delegates`, kept.
    let body = json!({
        "allDelegates": [first.fields, second.fields],
        "canForge": true, "current": 2,
        "delegates": [first.fields, second.fields],
        "lastBlock": { "height": 3 },
        "reward": "0", "timestamp": 10,
    });
    let bytes = serde_json::to_vec(&body).unwrap();
    let round: CurrentRound = decode(&bytes).unwrap();
    assert_eq!(round.validators.len(), 2);
    assert_eq!(
        round.validators[0].enacted_consensus_key_id().unwrap(),
        Some(id(1))
    );
    assert_eq!(
        round.validators[1].enacted_consensus_key_id().unwrap(),
        None
    );
    assert_eq!(round.validators[1].address(HRP).unwrap(), address());
    // Written again, the fields are the same.
    let again: CurrentRound = decode(&encode(&round)).unwrap();
    assert_eq!(again.validators, round.validators);
}
