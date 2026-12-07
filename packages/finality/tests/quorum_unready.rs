//! The quorum helper before the verifier's start-up self-test has passed: the verifier does not
//! judge, and the helper says so instead of counting. One test in its own process, which never
//! runs the self-test.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use heartwood_finality::quorum::{QuorumError, verify};
use heartwood_finality::{Seat, SeatedSet};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling};
use heartwood_primitives::{
    Address, AnyPublicKey, AnySecretKey, ChainIdentity, Hrp, KeyId, SigningContext, SigningMessage,
    SigningTag, sign,
};
use zeroize::Zeroizing;

const CHAIN: ChainIdentity = ChainIdentity {
    chain_id: 27_668,
    genesis_hash: [7; 32],
    hrp: Hrp::Tice,
};

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

fn seed(n: u8) -> MlDsaSeed {
    MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))
}

fn message() -> SigningMessage {
    SigningMessage::new(
        SigningTag::Block,
        &CHAIN,
        SigningContext::Chain,
        &[0x5a; 32],
    )
}

/// The set of the 53 validators whose seeds are the bytes 1 to 53, and their keys.
fn set_and_keys() -> (SeatedSet, Vec<AnyPublicKey>) {
    let keys: Vec<AnyPublicKey> = (1..=53).map(|n| seed(n).public_key()).collect();
    let set = SeatedSet::new(
        0,
        1,
        keys.iter()
            .map(|k| Seat {
                validator: Address::from_public_key(k),
                consensus_key: k.key_id(),
            })
            .collect(),
    )
    .expect("distinct accounts");
    (set, keys)
}

#[test]
fn a_quorum_check_before_the_self_test_is_unavailable() {
    let message = message();
    let (set, keys) = set_and_keys();
    let entries: Vec<_> = (1..=36u8)
        .zip(&keys)
        .map(|(n, k)| {
            let signature = sign(&AnySecretKey::MlDsa65(seed(n)), &message).expect("a signature");
            (Address::from_public_key(k), signature)
        })
        .collect();
    let lookup = |id: &KeyId| keys.iter().find(|k| k.key_id() == *id).cloned();
    assert_eq!(
        verify(&set, &lookup, &POLICY, &message, &entries),
        Err(QuorumError::VerifierUnavailable)
    );
}

#[test]
fn a_list_with_nothing_to_verify_is_unavailable_before_the_self_test() {
    let message = message();
    let (set, keys) = set_and_keys();
    let lookup = |id: &KeyId| keys.iter().find(|k| k.key_id() == *id).cloned();
    // An empty list.
    assert_eq!(
        verify(&set, &lookup, &POLICY, &message, &[]),
        Err(QuorumError::VerifierUnavailable)
    );
    // One entry of an account that holds no seat, with its own valid signature (seed 101).
    let outsider = seed(101).public_key();
    let signature = sign(&AnySecretKey::MlDsa65(seed(101)), &message).expect("a signature");
    let entries = [(Address::from_public_key(&outsider), signature)];
    assert_eq!(
        verify(&set, &lookup, &POLICY, &message, &entries),
        Err(QuorumError::VerifierUnavailable)
    );
}
