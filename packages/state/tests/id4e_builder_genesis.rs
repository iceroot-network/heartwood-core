//! The genesis blocks the builder makes are accepted by the rules of height 1: the development
//! genesis of 53 validators, and a genesis of all four groups (a pool converted to 2-of-3 that
//! names itself with two of its members' signatures, a validator that names itself first, and a
//! validator that names itself in its registration). The block's bytes are decoded again and
//! applied by the ordinary path with every signature and proof verified; the state afterwards
//! holds what `genesis.md` says it holds.
//!
//! Every request is well formed and correctly signed for its ceremony; nothing is altered.

#![allow(clippy::indexing_slicing)]

use heartwood_crypto::blocks::decode_genesis_block;
use heartwood_crypto::genesis::devnet::{self, DevnetSeeds, DevnetSpec};
use heartwood_crypto::genesis::{
    DistributionLine, DistributionSpec, GenesisInputs, GenesisOutput, GenesisProfile,
    SignedRegistration, SignedTransaction, build,
};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction, TxRules, public_key_of};
use heartwood_crypto::{Milestones, Network};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::signing::{AnySecretKey, SigningScope};
use heartwood_primitives::{Address, Amount, AssetId, ChainIdentity, Hrp, KeyRole, SigningContext};
use heartwood_state::ApplyContext;
use heartwood_state::machine::{BlockInput, State};
use heartwood_transactions::Handlers;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tools/devnet-fixtures/devnet-seeds.json"
);
const NONCE: [u8; 32] = [0x5a; 32];
const ONE_ROOT: u128 = 1_000_000_000_000_000_000;
const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 1 },
    consensus_objects: AfterAccept,
};

fn seeds() -> DevnetSeeds {
    DevnetSeeds::parse(&std::fs::read_to_string(FIXTURE).expect("the fixture")).expect("parsed")
}

fn inputs(seats: u8) -> GenesisInputs {
    let network = Network::load(
        r#"{"name": "iceroot-devnet", "chainId": 27668, "hrp": "tice", "genesisHash": null,
        "epoch": "2026-01-01T00:00:00Z", "token": {"symbol": "ROOT", "decimals": 18},
        "slip44": 1, "ports": {"p2p": 27668, "api": 27669, "indexer": 27670}}"#,
    )
    .expect("a network");
    let text = devnet::milestones_json(&seeds(), Hrp::Tice, seats).expect("milestones");
    GenesisInputs {
        network,
        milestones: Milestones::load(&text, Hrp::Tice).expect("loads"),
        profile: GenesisProfile::Devnet(DevnetSpec { seeds: seeds() }),
        ceremony_nonce: NONCE,
        validator_requests: Vec::new(),
        pool_conversions: Vec::new(),
        names: Vec::new(),
        excluded_keys: None,
    }
}

/// Apply the built block through the rules of height 1 and return the state.
fn apply(inputs: &GenesisInputs, output: &GenesisOutput) -> State {
    selftest::run().expect("the verifier's self-test");
    let listed = |version: u8, _height: u32| version == 1;
    let block = decode_genesis_block(&output.block.bytes, listed).expect("decodes");
    let rules = TxRules::default().for_genesis();
    let transactions: Vec<Transaction<Operation>> = block
        .transactions
        .iter()
        .map(|bytes| Transaction::decode(bytes, &rules).expect("a transaction"))
        .collect();
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id: inputs.network.chain_id,
            genesis_hash: [0; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Ceremony(output.ceremony_id),
    };
    let ctx = ApplyContext {
        height: 1,
        params: inputs.milestones.at(1),
        scope: &scope,
        policy: &POLICY,
        slot: 0,
        finalized_height: None,
    };
    let input = BlockInput {
        header: &block.header,
        id: block.id,
        transactions: &transactions,
    };
    let state = State::from_genesis(&Handlers, &ctx, &input).expect("the genesis block applies");
    state.check().expect("the state is consistent");
    state
}

fn balance(state: &State, address: &Address) -> u128 {
    state
        .ledger()
        .accounts()
        .get(address)
        .map_or(0, |account| account.balance(AssetId::ROOT).units())
}

#[test]
fn the_development_genesis_of_53_validators_applies() {
    let inputs = inputs(53);
    let output = build(&inputs).expect("builds");
    let state = apply(&inputs, &output);
    assert_eq!(state.height(), 1);
    assert_eq!(state.tip().id.as_bytes(), &output.genesis_hash);
    let seeds = seeds();
    let held = |seed: &[u8; 32]| balance(&state, &devnet::address_of_seed(seed));
    assert_eq!(held(&seeds.accounts[0].seed), 34_000_000 * ONE_ROOT);
    assert_eq!(held(&seeds.accounts[1].seed), 33_000_000 * ONE_ROOT);
    assert_eq!(held(&seeds.accounts[2].seed), 33_000_000 * ONE_ROOT);
    assert_eq!(state.round().seated().len(), 53);
}

fn fresh() -> AnySecretKey {
    AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"))
}

fn address_of(key: &AnySecretKey) -> Address {
    Address::from_public_key(&public_key_of(key))
}

#[test]
fn a_genesis_of_all_four_groups_applies() {
    let mut inputs = inputs(2);
    let ceremony = heartwood_primitives::signing::ceremony_id(
        inputs.network.chain_id,
        &inputs.network.name,
        inputs.network.epoch_seconds,
        &inputs.ceremony_nonce,
    )
    .expect("a ceremony id");
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id: inputs.network.chain_id,
            genesis_hash: [0; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Ceremony(ceremony),
    };
    let rules = TxRules::default();
    let signed = |key: &AnySecretKey, nonce: u64, make: &dyn Fn(&Builder<'_>) -> _| {
        let builder = Builder::new(address_of(key), nonce, Amount::ZERO, &scope, &rules);
        let unsigned = make(&builder);
        let tx = builder
            .sign(
                &unsigned,
                &[MemberKey {
                    member: 0,
                    secret: key,
                }],
            )
            .expect("signed");
        SignedTransaction(tx.bytes().to_vec())
    };
    let registration = |account: &AnySecretKey, nonce: u64, name: Option<&str>| {
        let (consensus, node) = (fresh(), fresh());
        SignedRegistration(signed(account, nonce, &|b| {
            let c = b.prove(KeyRole::Consensus, &consensus).expect("proof");
            let n = b.prove(KeyRole::Node, &node).expect("proof");
            b.validator_register(name, c, n).expect("a registration")
        }))
    };
    let (pool, members) = (fresh(), [fresh(), fresh(), fresh()]);
    let keys = members.each_ref().map(public_key_of);
    inputs.pool_conversions = vec![signed(&pool, 1, &|b| {
        b.multisig_register(2, &keys).expect("a conversion")
    })];
    let builder = Builder::new(address_of(&pool), 2, Amount::ZERO, &scope, &rules);
    let unsigned = builder.name_register("treasury").expect("a name");
    let by_two = builder
        .sign(
            &unsigned,
            &[
                MemberKey {
                    member: 0,
                    secret: &members[0],
                },
                MemberKey {
                    member: 2,
                    secret: &members[2],
                },
            ],
        )
        .expect("signed by two members");
    let (named, plain) = (fresh(), fresh());
    inputs.names = vec![
        SignedTransaction(by_two.bytes().to_vec()),
        signed(&named, 1, &|b| {
            b.name_register("validatorone").expect("a name")
        }),
    ];
    inputs.validator_requests = vec![
        registration(&named, 2, None),
        registration(&plain, 1, Some("validatortwo")),
    ];
    inputs.profile = GenesisProfile::Distribution(DistributionSpec {
        pools: Vec::new(),
        lines: vec![
            DistributionLine {
                recipient: *address_of(&pool).as_bytes(),
                amount: 60_000_000 * ONE_ROOT,
            },
            DistributionLine {
                recipient: *address_of(&plain).as_bytes(),
                amount: 40_000_000 * ONE_ROOT,
            },
        ],
    });
    let output = build(&inputs).expect("builds");
    let state = apply(&inputs, &output);
    assert_eq!(balance(&state, &address_of(&pool)), 60_000_000 * ONE_ROOT);
    assert_eq!(balance(&state, &address_of(&plain)), 40_000_000 * ONE_ROOT);
    assert_eq!(state.round().seated().len(), 2);
}
