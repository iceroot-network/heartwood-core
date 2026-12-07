//! The development genesis of the builder (53 validators from the public seed fixture) through the
//! processor: the pinned hash, the ceremony id, the first start, blocks signed with the fixture's
//! consensus keys, and a restart. Every key and signature is the builder's or the fixture's own.

mod common;

use common::{Actor, Net, Validator, scope};
use heartwood_blockchain::{ChainStore, RestorePath, restore};
use heartwood_crypto::genesis::devnet::{self, DevnetSeeds, DevnetSpec};
use heartwood_crypto::genesis::{GenesisInputs, GenesisProfile, build};
use heartwood_crypto::{Milestones, Network};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{AnySecretKey, Hrp, SigningContext};
use heartwood_state::persist::export_records;
use heartwood_transactions::pool_query::tx_rules;
use zeroize::Zeroizing;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tools/devnet-fixtures/devnet-seeds.json"
);

fn key(seed: &[u8; 32]) -> Actor {
    let secret = AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(*seed)));
    Actor {
        address: devnet::address_of_seed(seed),
        secret,
    }
}

/// The development network of the fixture as the test harness's `Net`.
fn devnet() -> Net {
    let seeds = DevnetSeeds::parse(&std::fs::read_to_string(FIXTURE).expect("the fixture"))
        .expect("parsed");
    let network = Network::load(
        r#"{"name": "iceroot-devnet", "chainId": 27668, "hrp": "tice", "genesisHash": null,
        "epoch": "2026-01-01T00:00:00Z", "token": {"symbol": "ROOT", "decimals": 18},
        "slip44": 1, "ports": {"p2p": 27668, "api": 27669, "indexer": 27670}}"#,
    )
    .expect("a network");
    let text = devnet::milestones_json(&seeds, Hrp::Tice, 53).expect("milestones");
    let milestones = Milestones::load(&text, Hrp::Tice).expect("loads");
    let inputs = GenesisInputs {
        network,
        milestones: milestones.clone(),
        profile: GenesisProfile::Devnet(DevnetSpec {
            seeds: seeds.clone(),
        }),
        ceremony_nonce: [0x5a; 32],
        validator_requests: Vec::new(),
        pool_conversions: Vec::new(),
        names: Vec::new(),
        excluded_keys: None,
    };
    let output = build(&inputs).expect("the builder");
    let validators = seeds
        .validators
        .iter()
        .map(|v| Validator {
            account: key(&v.account),
            consensus: AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(v.consensus))),
        })
        .collect();
    let others = seeds.accounts.iter().map(|a| key(&a.seed)).collect();
    Net {
        genesis_scope: scope(SigningContext::Ceremony(output.ceremony_id), [0; 32]),
        chain_scope: scope(SigningContext::Chain, output.genesis_hash),
        pinned: heartwood_blockchain::PinnedGenesis {
            genesis_hash: output.genesis_hash,
            ceremony_id: output.ceremony_id,
        },
        tx_rules: tx_rules(milestones.at(1)),
        milestones,
        validators,
        others,
        genesis: output.block,
        taken: common::Taken::default(),
    }
}

#[test]
fn the_builders_development_genesis_starts_a_node_and_the_fixtures_keys_forge_on_it() {
    let net = devnet();
    let scratch = common::Scratch::new("devnet");
    let mut store: ChainStore = scratch.open();
    let first = restore(&mut store, &net, &net.pinned, &net.genesis.bytes).expect("a start");
    assert_eq!(first.path, RestorePath::FirstStart);
    assert_eq!(first.state.round().seated().len(), 53);
    assert_eq!(first.state.tip().id.as_bytes(), &net.pinned.genesis_hash);
    let mut state = first.state;

    for n in 0..5 {
        let to = net.others[(n + 1) % 3].address;
        let transaction = net.transfer(&state, n % 3, to, 1_000 + n as u128);
        let bytes = net.forge(
            &state,
            &[transaction],
            &common::Knobs {
                skip: (n % 2) as u64,
                ..common::Knobs::default()
            },
        );
        let processed = net
            .process(&mut state, bytes, common::LATE)
            .expect("a valid block");
        let mut writer = store.begin().expect("a chunk");
        writer
            .write_applied(&processed.block, &state, &processed.applied)
            .expect("the rows");
        writer.commit().expect("the chunk");
    }
    assert_eq!(state.height(), 6);
    drop(store);

    let mut store = scratch.open();
    let again = restore(&mut store, &net, &net.pinned, &net.genesis.bytes).expect("a restart");
    assert_eq!(again.path, RestorePath::FromRecords);
    assert_eq!(again.state, state);
    assert_eq!(
        export_records(&again.state).expect("records"),
        export_records(&state).expect("records")
    );
}
