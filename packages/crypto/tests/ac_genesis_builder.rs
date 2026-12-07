//! The ceremony builder reads its requests under the switches of the height-1 entry (review
//! ac-step0 F2): a request that carries an asset operation, made by the production builder and
//! signed for the ceremony, is refused `genesis_type_not_allowed` where the entry sets
//! `seedbed.assets` (the type is active and no genesis block may hold it) and `reserved_type`
//! where it does not (the type is not in force). The node's reader answers the same for the same
//! bytes: that half is `heartwood-blockchain`'s `ac1_genesis_reader` test.
//!
//! Every input is well formed and correctly signed by the production builders; no byte of a
//! request or a block is altered, and no request is signed for another ceremony.

use heartwood_crypto::genesis::devnet::{self, DevnetSeeds, DevnetSpec};
use heartwood_crypto::genesis::{
    DistributionLine, DistributionSpec, GenesisError, GenesisInputs, GenesisProfile,
    SignedRegistration, SignedTransaction, build,
};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::codec::{Transaction, TxRules};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, public_key_of};
use heartwood_crypto::{Milestones, Network};
use heartwood_primitives::mldsa::{MlDsaSeed, selftest};
use heartwood_primitives::signing::{AnySecretKey, SigningScope};
use heartwood_primitives::{Address, Amount, ChainIdentity, Hrp, SigningContext};
use serde_json::{Value, json};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
const CHAIN_ID: u64 = 27_668;
const NONCE: [u8; 32] = [7; 32];

fn seeds() -> DevnetSeeds {
    let path = format!("{ROOT}/tools/devnet-fixtures/devnet-seeds.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"));
    DevnetSeeds::parse(&text).expect("the fixture")
}

fn network() -> Network {
    let text = format!(
        r#"{{"name": "iceroot-devnet", "chainId": {CHAIN_ID}, "hrp": "tice", "genesisHash": null,
        "epoch": "2026-01-01T00:00:00Z", "token": {{"symbol": "ROOT", "decimals": 18}},
        "slip44": 1, "ports": {{"p2p": 27668, "api": 27669, "indexer": 27670}}}}"#
    );
    Network::load(&text).expect("a network")
}

/// The development milestones of `seats` seats; with `assets` the entry at height 1 also sets
/// `seedbed.assets` and the seven surcharges the loader asks of it.
fn milestones(seats: u8, assets: bool) -> Milestones {
    let text = devnet::milestones_json(&seeds(), Hrp::Tice, seats).expect("milestones");
    if !assets {
        return Milestones::load_seedbed(&text, Hrp::Tice, CHAIN_ID).expect("the milestones");
    }
    let mut file: Value = serde_json::from_str(&text).expect("JSON");
    let entry = file["milestones"][0].as_object_mut().expect("an entry");
    entry.insert("seedbed.assets".to_owned(), json!(true));
    let addon = entry
        .entry("dynamicFees.addonBytes")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .expect("an object");
    for (name, bytes) in [
        ("assetCreate", 2_400_000),
        ("assetMetadataUpdate", 32_000),
        ("authorityPropose", 32_000),
        ("authorityAccept", 32_000),
        ("authorityCancel", 32_000),
        ("authorityRenounce", 32_000),
        ("assetExit", 0),
    ] {
        addon.insert(name.to_owned(), json!(bytes));
    }
    Milestones::load_seedbed(&file.to_string(), Hrp::Tice, CHAIN_ID)
        .expect("the milestones that set seedbed.assets")
}

/// The inputs of a distribution that holds the development genesis, under `milestones`.
fn inputs(seats: u8, milestones: Milestones) -> GenesisInputs {
    let mut inputs = GenesisInputs {
        network: network(),
        milestones: self::milestones(seats, false),
        profile: GenesisProfile::Devnet(DevnetSpec { seeds: seeds() }),
        ceremony_nonce: NONCE,
        validator_requests: Vec::new(),
        pool_conversions: Vec::new(),
        names: Vec::new(),
        excluded_keys: None,
    };
    let built = build(&inputs).expect("the development genesis builds");
    let listed = |version: u8, _height: u32| version == 1;
    let block = heartwood_crypto::blocks::decode_genesis_block(&built.block.bytes, listed)
        .expect("decodes");
    let rules = TxRules::default().for_genesis();
    let mut lines = Vec::new();
    let mut requests = Vec::new();
    for bytes in &block.transactions {
        let tx = Transaction::<Operation>::decode(bytes, &rules).expect("a transaction");
        match &tx.unsigned().operation {
            Operation::GenesisIssue(record) => {
                lines.extend(record.lines.iter().map(|line| DistributionLine {
                    recipient: line.recipient,
                    amount: line.amount,
                }));
            }
            _ => requests.push(SignedRegistration(SignedTransaction(bytes.to_vec()))),
        }
    }
    inputs.profile = GenesisProfile::Distribution(DistributionSpec {
        pools: Vec::new(),
        lines,
    });
    inputs.validator_requests = requests;
    inputs.milestones = milestones;
    inputs
}

fn ceremony_scope(inputs: &GenesisInputs) -> SigningScope {
    let built = build(inputs).expect("the genesis builds");
    SigningScope {
        chain: ChainIdentity {
            chain_id: inputs.network.chain_id,
            genesis_hash: [0; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Ceremony(built.ceremony_id),
    }
}

fn address_of(secret: &AnySecretKey) -> Address {
    Address::from_public_key(&public_key_of(secret))
}

/// An `ASSET_CREATE` request made by the production builder and signed for the ceremony. The
/// rules the builder reads it back under are the ones of a network whose entry sets the switch.
fn creation(scope: &SigningScope) -> SignedTransaction {
    let key = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let on = milestones(3, true);
    let rules = TxRules {
        seedbed: on.at(1).seedbed_features(),
        time_locks: heartwood_crypto::assets::TimeLockBounds::in_force(on.at(1)),
        ..TxRules::default()
    };
    let builder = Builder::new(address_of(&key), 1, Amount::new(0), scope, &rules);
    let unsigned = builder
        .asset_create("Test asset", "TST", 6, 1_000_000, None, &[])
        .expect("a creation");
    let tx = builder
        .sign(
            &unsigned,
            &[MemberKey {
                member: 0,
                secret: &key,
            }],
        )
        .expect("signed");
    SignedTransaction(tx.bytes().to_vec())
}

fn code(result: Result<heartwood_crypto::genesis::GenesisOutput, GenesisError>) -> String {
    match result {
        Err(error) => error.code().to_owned(),
        Ok(_) => "accepted".to_owned(),
    }
}

#[test]
fn a_creation_in_a_ceremony_request_is_refused_by_the_builder_under_both_settings() {
    selftest::run().expect("the verifier's self-test");
    // The ceremony of the three-seat development genesis, the same under both milestones.
    let off = inputs(3, milestones(3, false));
    let scope = ceremony_scope(&off);
    let request = creation(&scope);

    // The switch is on in the height-1 entry: the type is active, and genesis admits none.
    let mut on = inputs(3, milestones(3, true));
    on.names = vec![request.clone()];
    assert_eq!(code(build(&on)), "genesis_type_not_allowed");
    on.names.clear();
    on.pool_conversions = vec![request.clone()];
    assert_eq!(code(build(&on)), "genesis_type_not_allowed");
    on.pool_conversions.clear();
    on.validator_requests
        .push(SignedRegistration(request.clone()));
    assert_eq!(code(build(&on)), "genesis_type_not_allowed");

    // The switch is off: the type is reserved, as it is on every network of this release.
    let mut off = off;
    off.names = vec![request.clone()];
    assert_eq!(code(build(&off)), "reserved_type");
    off.names.clear();
    off.pool_conversions = vec![request.clone()];
    assert_eq!(code(build(&off)), "reserved_type");
    off.pool_conversions.clear();
    off.validator_requests.push(SignedRegistration(request));
    assert_eq!(code(build(&off)), "reserved_type");
}

#[test]
fn the_switches_of_the_height_one_entry_alone_decide_the_answer() {
    selftest::run().expect("the verifier's self-test");
    let off = inputs(3, milestones(3, false));
    let scope = ceremony_scope(&off);
    let request = creation(&scope);
    for assets in [true, false] {
        let mut inputs = inputs(3, milestones(3, assets));
        inputs.names = vec![request.clone()];
        let want = if assets {
            "genesis_type_not_allowed"
        } else {
            "reserved_type"
        };
        assert_eq!(code(build(&inputs)), want, "seedbed.assets {assets}");
    }
}
