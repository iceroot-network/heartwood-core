//! The rehearsal distribution genesis shared by the tests that need it: the synthetic keys and
//! labels, the signing desk of a ceremony, the plan of six pool accounts and five bound lines, the
//! 53 validator registrations, the eight conversions, the two team names, and `world()`, the genesis
//! built once from them.
//!
//! DRAFT: not approved for a public network. Every address, key and name here is a synthetic value
//! derived from a label by SHA-256 (`seed_bytes`); none is a real one. Every request is made by the
//! production builders with valid signatures, for the ceremony it is used in or, for another ceremony,
//! by a valid key. The module is included by path in the tests of the crates that need the genesis.

#![allow(dead_code, unreachable_pub)]

use std::sync::OnceLock;

use heartwood_crypto::genesis::devnet::{self, DevnetSeeds};
use heartwood_crypto::genesis::distribution::{
    DistributionPlan, Pool, PoolLine, Profile, build_distribution, request_context,
};
use heartwood_crypto::genesis::{
    GenesisInputs, GenesisOutput, GenesisProfile, SignedRegistration, SignedTransaction,
};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::codec::{Transaction, TxRules};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, public_key_of};
use heartwood_crypto::{Milestones, Network};
use heartwood_primitives::hash::sha256;
use heartwood_primitives::mldsa::{MlDsaSeed, selftest};
use heartwood_primitives::signing::AnySecretKey;
use heartwood_primitives::{Address, Amount, Hrp, KeyRole};
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub type Tx = Transaction<Operation>;

pub const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
pub const ONE_ROOT: u128 = 1_000_000_000_000_000_000;
pub const NONCE: [u8; 32] = [
    0xa0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
    25, 26, 27, 28, 29, 30, 31,
];
pub const OTHER_NONCE: [u8; 32] = [0xb1; 32];
pub const POOL_ACCOUNTS: [Pool; 6] = [
    Pool::Security,
    Pool::Developer,
    Pool::Participation,
    Pool::Campaigns,
    Pool::Reserve,
    Pool::Community,
];

/// The synthetic seed of `label`.
pub fn seed_bytes(label: &str) -> [u8; 32] {
    sha256(format!("heartwood-test-seed/distribution/{label}").as_bytes())
}

pub fn secret(label: &str) -> AnySecretKey {
    AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(seed_bytes(label))))
}

pub fn address(label: &str) -> [u8; 32] {
    *Address::from_public_key(&public_key_of(&secret(label))).as_bytes()
}

/// A synthetic address that no key stands behind.
pub fn raw_address(label: &str) -> [u8; 32] {
    sha256(format!("heartwood-test-address/distribution/{label}").as_bytes())
}

pub fn read(path: &str) -> String {
    let path = format!("{ROOT}/{path}");
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
}

pub fn fixture() -> DevnetSeeds {
    DevnetSeeds::parse(&read("tools/devnet-fixtures/devnet-seeds.json")).expect("the fixture")
}

pub fn network() -> Network {
    let text = r#"{"name": "iceroot-rehearsal", "chainId": 27668, "hrp": "tice", "genesisHash": null,
        "epoch": "2026-01-01T00:00:00Z", "token": {"symbol": "ROOT", "decimals": 18},
        "slip44": 1, "ports": {"p2p": 27668, "api": 27669, "indexer": 27670}}"#;
    Network::load(text).expect("a network")
}

/// The address of a donation account: the account key of its label.
pub fn donation_account(label: &str) -> [u8; 32] {
    address(&format!("{label}/account"))
}

pub fn donation_labels() -> [String; 2] {
    ["donation/0".to_owned(), "donation/1".to_owned()]
}

/// The development milestones with synthetic donation accounts.
pub fn milestones(seats: u8) -> Milestones {
    Milestones::load(&milestones_text(seats), Hrp::Tice).expect("milestones load")
}

/// The text of [`milestones`].
pub fn milestones_text(seats: u8) -> String {
    let text = devnet::milestones_json(&fixture(), Hrp::Tice, seats).expect("milestones");
    let mut value: Value = serde_json::from_str(&text).expect("json");
    let mut donations: Vec<[u8; 32]> = donation_labels()
        .iter()
        .map(|l| donation_account(l))
        .collect();
    donations.sort();
    value["milestones"][0]["donations"] = donations
        .iter()
        .map(|a| json!({"address": Address::from_bytes(*a).to_text(Hrp::Tice), "basisPoints": 500}))
        .collect();
    value.to_string()
}

pub fn letter(index: usize) -> char {
    char::from(b'a' + u8::try_from(index).unwrap_or(0))
}

pub fn validator_name(index: usize) -> String {
    format!("validator{}{}", letter(index / 26), letter(index % 26))
}

/// The signing desk of a ceremony.
pub struct Desk {
    pub scope: heartwood_primitives::signing::SigningScope,
    pub rules: TxRules,
}

impl Desk {
    pub fn new(nonce: [u8; 32]) -> Desk {
        Desk::on(&network(), nonce)
    }

    /// The desk of a ceremony on `network`.
    pub fn on(network: &Network, nonce: [u8; 32]) -> Desk {
        let context = request_context(network, &milestones(53), nonce).expect("context");
        Desk {
            scope: context.scope,
            rules: context.rules,
        }
    }

    pub fn signed(
        &self,
        key: &AnySecretKey,
        nonce: u64,
        make: impl FnOnce(
            &Builder<'_>,
        ) -> heartwood_crypto::transactions::UnsignedTransaction<Operation>,
    ) -> SignedTransaction {
        let builder = Builder::new(
            Address::from_public_key(&public_key_of(key)),
            nonce,
            Amount::ZERO,
            &self.scope,
            &self.rules,
        );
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
    }

    /// The conversion of the account of `label` to `threshold` of the members named.
    pub fn conversion(&self, label: &str, threshold: u8, members: &[String]) -> SignedTransaction {
        let keys: Vec<_> = members.iter().map(|m| public_key_of(&secret(m))).collect();
        self.signed(&secret(&format!("{label}/account")), 1, |b| {
            b.multisig_register(threshold, &keys).expect("a conversion")
        })
    }

    /// A request of the converted account of `label` at nonce 2, signed by members 0 and 2 of its
    /// 2-of-3 (no key is carried).
    pub fn by_two_members(
        &self,
        label: &str,
        make: impl FnOnce(
            &Builder<'_>,
        ) -> heartwood_crypto::transactions::UnsignedTransaction<Operation>,
    ) -> SignedTransaction {
        let builder = Builder::new(
            Address::from_bytes(address(&format!("{label}/account"))),
            2,
            Amount::ZERO,
            &self.scope,
            &self.rules,
        );
        let unsigned = make(&builder);
        let (first, third) = (
            secret(&format!("{label}/member/0")),
            secret(&format!("{label}/member/2")),
        );
        let tx = builder
            .sign(
                &unsigned,
                &[
                    MemberKey {
                        member: 0,
                        secret: &first,
                    },
                    MemberKey {
                        member: 2,
                        secret: &third,
                    },
                ],
            )
            .expect("signed by two members");
        SignedTransaction(tx.bytes().to_vec())
    }

    pub fn two_of_three(&self, label: &str) -> SignedTransaction {
        let members: Vec<String> = (0..3).map(|i| format!("{label}/member/{i}")).collect();
        self.conversion(label, 2, &members)
    }

    pub fn name(&self, label: &str, name: &str) -> SignedTransaction {
        self.signed(&secret(label), 1, |b| {
            b.name_register(name).expect("a name")
        })
    }

    pub fn registration(
        &self,
        account: &str,
        name: &str,
        consensus: &str,
        node: &str,
    ) -> SignedRegistration {
        SignedRegistration(self.signed(&secret(account), 1, |b| {
            let c = b
                .prove(KeyRole::Consensus, &secret(consensus))
                .expect("proof");
            let n = b.prove(KeyRole::Node, &secret(node)).expect("proof");
            b.validator_register(Some(name), c, n)
                .expect("a registration")
        }))
    }

    pub fn validator(&self, index: usize) -> SignedRegistration {
        self.registration(
            &format!("validator/{index}/account"),
            &validator_name(index),
            &format!("validator/{index}/consensus"),
            &format!("validator/{index}/node"),
        )
    }
}

/// The synthetic plan: six pool accounts, five bound lines.
pub fn plan() -> DistributionPlan {
    DistributionPlan {
        profile: Profile::V2,
        accounts: POOL_ACCOUNTS
            .iter()
            .map(|pool| (*pool, address(&format!("pool/{}/account", pool.key()))))
            .collect(),
        lines: vec![
            line(Pool::Participation, "participant/0", 1_000_000),
            line(Pool::Participation, "participant/1", 2_000_000),
            line(Pool::Participation, "participant/2", 500_000),
            line(Pool::Security, "hunter/0", 25_000),
            line(Pool::Developer, "contributor/0", 10_000),
        ],
    }
}

pub fn line(pool: Pool, label: &str, whole_root: u128) -> PoolLine {
    PoolLine {
        pool,
        recipient: raw_address(label),
        amount: whole_root * ONE_ROOT,
    }
}

pub fn inputs_for(desk: &Desk, plan: &DistributionPlan) -> GenesisInputs {
    let mut conversions: Vec<SignedTransaction> = POOL_ACCOUNTS
        .iter()
        .map(|pool| desk.two_of_three(&format!("pool/{}", pool.key())))
        .collect();
    conversions.extend(
        donation_labels()
            .iter()
            .map(|label| desk.two_of_three(label)),
    );
    GenesisInputs {
        network: network(),
        milestones: milestones(53),
        profile: GenesisProfile::Distribution(plan.spec().expect("spec")),
        ceremony_nonce: NONCE,
        validator_requests: (0..53).map(|i| desk.validator(i)).collect(),
        pool_conversions: conversions,
        names: vec![
            desk.name("team-name/0", "iceroottesta"),
            desk.name("team-name/1", "heartwoodtestb"),
        ],
        excluded_keys: None,
    }
}

pub struct World {
    pub inputs: GenesisInputs,
    pub plan: DistributionPlan,
    pub output: GenesisOutput,
}

/// The rehearsal genesis, made once.
pub fn world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(|| {
        selftest::run().expect("self-test");
        let desk = Desk::new(NONCE);
        let plan = plan();
        let inputs = inputs_for(&desk, &plan);
        let output = build_distribution(&inputs, &plan, &fixture()).expect("the genesis builds");
        World {
            inputs,
            plan,
            output,
        }
    })
}
