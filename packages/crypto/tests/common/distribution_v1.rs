//! The genesis a distribution file of the format `heartwood-genesis-distribution/1` stands for: its
//! seven pools as six accounts and bound lines, with the keys, labels and lines of
//! `distribution_world`. Every signature and proof is the deterministic form of ML-DSA-65, so each
//! run makes the same bytes and a test can pin the genesis hash.
//!
//! DRAFT: not approved for a public network. Every address, key and name is a synthetic value of
//! `distribution_world`; none is a real one.

use heartwood_crypto::Network;
use heartwood_crypto::genesis::distribution::{DistributionPlan, Pool, Profile, request_context};
use heartwood_crypto::genesis::{
    GenesisInputs, GenesisProfile, SignedRegistration, SignedTransaction, build,
};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::{Operation, ProvenKey, proof_digest};
use heartwood_crypto::transactions::{UnsignedTransaction, Witness, public_key_of};
use heartwood_primitives::mldsa::{AnySignature, selftest, sign_deterministic};
use heartwood_primitives::signing::{AnySecretKey, SigningMessage, SigningTag};
use heartwood_primitives::{Address, Amount, KeyRole, SchemeId};

use super::distribution_world::{
    Desk, NONCE, Tx, World, address, donation_labels, line, milestones, network, secret,
    validator_name,
};

/// The pools of the format that hold an account, in the order of the format.
const ACCOUNTS: [Pool; 6] = [
    Pool::Security,
    Pool::Team,
    Pool::Developer,
    Pool::Campaigns,
    Pool::Reserve,
    Pool::Community,
];

/// The rehearsal network under the chain id `chain_id`.
pub fn network_of(chain_id: u64) -> Network {
    Network {
        chain_id,
        ..network()
    }
}

/// The plan: six pool accounts and five bound lines.
pub fn plan() -> DistributionPlan {
    DistributionPlan {
        profile: Profile::V1,
        accounts: ACCOUNTS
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

fn signature(key: &AnySecretKey, message: &SigningMessage) -> AnySignature {
    let AnySecretKey::MlDsa65(seed) = key;
    sign_deterministic(seed, &[], message.as_bytes()).expect("a signature")
}

/// The first transaction of the account of `label`, signed by its key.
fn signed(
    desk: &Desk,
    label: &str,
    make: impl FnOnce(&Builder<'_>) -> UnsignedTransaction<Operation>,
) -> SignedTransaction {
    let key = secret(label);
    let public_key = public_key_of(&key);
    let sender = Address::from_public_key(&public_key);
    let unsigned = make(&Builder::new(
        sender,
        1,
        Amount::ZERO,
        &desk.scope,
        &desk.rules,
    ));
    let message = unsigned.signing_message(&desk.scope).expect("a message");
    let witness = Witness {
        scheme: SchemeId::MlDsa65,
        member: 0,
        public_key: Some(public_key),
        signature: signature(&key, &message),
    };
    let tx = Tx::from_parts(&unsigned, &[witness], &desk.rules).expect("a transaction");
    SignedTransaction(tx.bytes().to_vec())
}

/// The conversion of the account of `label` to 2 of its three members.
fn conversion(desk: &Desk, label: &str) -> SignedTransaction {
    let members: Vec<_> = (0..3)
        .map(|member| public_key_of(&secret(&format!("{label}/member/{member}"))))
        .collect();
    signed(desk, &format!("{label}/account"), |b| {
        b.multisig_register(2, &members).expect("a conversion")
    })
}

fn name(desk: &Desk, label: &str, name: &str) -> SignedTransaction {
    signed(desk, label, |b| b.name_register(name).expect("a name"))
}

/// The key of `label` with its proof of possession for `role`, given to the account `sender`.
fn proven(desk: &Desk, sender: &[u8; 32], role: KeyRole, label: &str) -> ProvenKey {
    let secret = secret(label);
    let key = public_key_of(&secret);
    let digest = proof_digest(role, sender, 1, &key);
    let proof = signature(
        &secret,
        &desk.scope.message(SigningTag::Proof(role), &digest),
    );
    ProvenKey { key, proof }
}

fn validator(desk: &Desk, index: usize) -> SignedRegistration {
    let label = |part: &str| format!("validator/{index}/{part}");
    let sender = address(&label("account"));
    let consensus = proven(desk, &sender, KeyRole::Consensus, &label("consensus"));
    let node = proven(desk, &sender, KeyRole::Node, &label("node"));
    SignedRegistration(signed(desk, &label("account"), |b| {
        b.validator_register(Some(&validator_name(index)), consensus, node)
            .expect("a registration")
    }))
}

/// The genesis of [`plan`] on `network`, made by the generic builder.
pub fn world(network: Network) -> World {
    selftest::run().expect("self-test");
    let context = request_context(&network, &milestones(53), NONCE).expect("context");
    let desk = Desk {
        scope: context.scope,
        rules: context.rules,
    };
    let plan = plan();
    let accounts = ACCOUNTS.iter().map(|pool| format!("pool/{}", pool.key()));
    let inputs = GenesisInputs {
        network,
        milestones: milestones(53),
        profile: GenesisProfile::Distribution(plan.spec().expect("spec")),
        ceremony_nonce: NONCE,
        validator_requests: (0..53).map(|index| validator(&desk, index)).collect(),
        pool_conversions: accounts
            .chain(donation_labels())
            .map(|label| conversion(&desk, &label))
            .collect(),
        names: vec![
            name(&desk, "team-name/0", "iceroottesta"),
            name(&desk, "team-name/1", "heartwoodtestb"),
        ],
        excluded_keys: None,
    };
    let output = build(&inputs).expect("the genesis builds");
    World {
        inputs,
        plan,
        output,
    }
}
