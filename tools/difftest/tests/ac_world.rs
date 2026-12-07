//! The world builder of the asset vectors' rule records: the ledger a setup's steps build.
//!
//! The steps of plain values (`fund`, `auth`, `membership`, `reserve_key`) of every stored setup
//! are applied with the stand-in keys the stored set defines, and the ledger must hold what the
//! steps say. The `block` steps are handed back to the caller; applying them is the rule
//! subjects'. The digest of a world is compared with the setup's for every setup that has no block,
//! and the combined hash is judged over the stored section hashes of all of them.

use std::collections::BTreeMap;

use heartwood_crypto::managers::SeedbedFeatures;
use heartwood_difftest::ac_vectors::Vectors;
use heartwood_difftest::subjects::assets_apply::{digest_for, digest_of};
use heartwood_difftest::subjects::assets_world::{
    Fixture, Keys, SECTIONS, StandIn, Step, World, combined, sections,
};
use heartwood_primitives::{Amount, AssetId, hex};
use serde_json::{Value, json};

fn stored() -> Vectors {
    Vectors::stored().expect("the stored vectors load")
}

fn amount(value: &Value) -> u128 {
    value
        .as_str()
        .expect("a decimal string")
        .parse()
        .expect("an amount")
}

#[test]
fn the_plain_steps_of_every_setup_build_the_ledger_they_state() {
    let vectors = stored();
    let keys = StandIn;
    let mut steps: BTreeMap<&str, usize> = BTreeMap::new();
    let mut plain = 0;
    for (id, setup) in &vectors.setups {
        let mut world = World::new(&keys).expect("a world");
        let mut funded: BTreeMap<&str, u128> = BTreeMap::new();
        let mut nonces: BTreeMap<&str, u64> = BTreeMap::new();
        for step in setup["steps"].as_array().expect("steps") {
            let (name, body) = step
                .as_object()
                .expect("a step")
                .iter()
                .next()
                .expect("one");
            *steps.entry(name.as_str()).or_default() += 1;
            match world
                .step(step)
                .unwrap_or_else(|e| panic!("{id} {name}: {e:?}"))
            {
                Step::Block(block) => assert_eq!(block, body, "{id}"),
                Step::Applied => {
                    let account = body["account"].as_str();
                    match (name.as_str(), account) {
                        ("fund", Some(account)) => {
                            *funded.entry(account).or_default() += amount(&body["amount"]);
                        }
                        ("auth", Some(account)) => {
                            nonces.insert(account, body["nonce"].as_u64().expect("a nonce"));
                        }
                        _ => {}
                    }
                }
            }
        }
        // A setup with no block is the state its plain steps build: its digest is the setup's.
        let has_block = (setup["steps"].as_array().expect("steps").iter())
            .any(|step| step.get("block").is_some());
        if !has_block {
            plain += 1;
            assert_eq!(
                digest_of(&world).expect("a digest"),
                setup["digest"],
                "{id}"
            );
        }
        for (account, total) in &funded {
            let address = world.address(account).expect("an address");
            let balance =
                (world.ledger.account(&address)).map_or(Amount::ZERO, |a| a.balance(AssetId::ROOT));
            assert_eq!(balance, Amount::new(*total), "{id}: {account}");
            // A step named the account, so an answer prints it by its label.
            if *total > 0 {
                assert_eq!(world.print(&address), *account, "{id}");
            }
        }
        for (account, nonce) in &nonces {
            let address = world.address(account).expect("an address");
            let record = world
                .ledger
                .account(&address)
                .expect("an account with a key");
            assert_eq!(record.nonce(), *nonce, "{id}: {account}");
            assert!(!record.auth().is_none(), "{id}: {account}");
        }
        let total: u128 = funded.values().sum();
        let hosted = world.ledger.accounts().total_balance(AssetId::ROOT);
        assert_eq!(hosted.expect("a sum"), Amount::new(total), "{id}");
    }
    assert!(plain > 0, "no setup without a block");
    assert_eq!(
        steps,
        BTreeMap::from([
            ("auth", 345),
            ("block", 189),
            ("fund", 443),
            ("membership", 33),
            ("reserve_key", 2),
        ])
    );
}

#[test]
fn an_account_is_a_label_or_an_address_and_only_a_named_one_prints_by_its_label() {
    let keys = StandIn;
    let mut world = World::new(&keys).expect("a world");
    let by_label = world.address("alice").expect("the address of a label");
    let key = world.key_of("alice").expect("the key of a label");
    assert_eq!(key.as_bytes().len(), 1_952);
    assert_eq!(
        by_label,
        heartwood_primitives::Address::from_public_key(&key)
    );
    let text = hex::encode(by_label.as_bytes());
    assert_eq!(
        world.address(&text).expect("an address in hexadecimal"),
        by_label
    );
    // No step named alice yet.
    assert_eq!(world.print(&by_label), text);
    world
        .step(&json!({"fund": {"account": "alice", "amount": "5"}}))
        .expect("a fund step");
    assert_eq!(world.print(&by_label), "alice");
    assert!(world.step(&json!({"mint": {}})).is_err());
}

#[test]
fn the_combined_hash_of_every_stored_setup_digest_is_the_state_digests_function() {
    let vectors = stored();
    for (id, setup) in &vectors.setups {
        // The state's height is that of the setup's last block (10 when the step names none).
        let height = (setup["steps"].as_array().expect("steps").iter())
            .filter_map(|step| step.get("block"))
            .map(|block| {
                block["height"]
                    .as_u64()
                    .map_or(10, |h| u32::try_from(h).expect("u32"))
            })
            .next_back()
            .unwrap_or(0);
        let digest = &setup["digest"];
        let mut hashes = [None; 5];
        for (slot, name) in hashes.iter_mut().zip(SECTIONS) {
            if let Some(text) = digest["sections"][name].as_str() {
                let bytes = hex::decode(text).expect("hexadecimal");
                *slot = Some(<[u8; 32]>::try_from(bytes.as_slice()).expect("32 bytes"));
            }
        }
        assert_eq!(
            json!(hex::encode(&combined(height, &hashes))),
            digest["combined"],
            "{id} at height {height}"
        );
    }
}

#[test]
fn the_sections_of_a_fresh_world_are_all_present_and_a_switch_that_is_off_leaves_its_section_out() {
    let keys = StandIn;
    let world = World::new(&keys).expect("a world");
    let hashes = sections(&world.ledger).expect("the sections of a ledger");
    assert!(
        hashes.iter().all(Option::is_some),
        "the layers exist from the start"
    );
    let all = digest_of(&world).expect("a digest");
    assert_eq!(
        all["sections"].as_object().map(|s| s.len()),
        Some(SECTIONS.len())
    );
    let off = SeedbedFeatures {
        assets: false,
        time_locks: false,
        htlc: false,
        swaps: false,
    };
    let none = digest_for(&world, &off).expect("a digest");
    assert_eq!(none["sections"].as_object().map(|s| s.len()), Some(3));
    assert_ne!(none["combined"], all["combined"]);
}

#[test]
fn a_signature_fixture_gives_the_key_of_a_label_and_another_file_is_refused() {
    let key = StandIn.key("account/alice").expect("a key");
    let fixture = json!({
        "format": "heartwood-sign-fixture/1",
        "scheme": "ML-DSA-65",
        "keys": { "ac/account/alice": hex::encode(key.as_bytes()) },
    });
    let keys = Fixture::read(&fixture).expect("a fixture");
    assert_eq!(keys.len(), 1);
    assert_eq!(keys.key("account/alice").expect("the key"), key);
    assert!(keys.key("account/bob").is_err());
    assert!(Fixture::read(&json!({"format": "other", "keys": {}})).is_err());
}
