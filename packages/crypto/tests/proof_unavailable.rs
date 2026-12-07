//! A proof of possession checked by a verifier that cannot judge. This file has one test and
//! never runs the self-test before it must, because the state of a process whose self-test has
//! not passed is process-wide: a verifier in that state is unavailable, which is a statement about
//! this node and not about the proof.

use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::codec::TxRules;
use heartwood_crypto::transactions::public_key_of;
use heartwood_crypto::transactions::types::BodyError;
use heartwood_primitives::mldsa::{
    AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, VerifyOutcome, selftest,
};
use heartwood_primitives::signing::AnySecretKey;
use heartwood_primitives::signing::SigningScope;
use heartwood_primitives::{Address, Amount, ChainIdentity, Hrp, KeyRole, SigningContext};

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

#[test]
fn a_verifier_that_cannot_judge_is_told_apart_from_a_proof_that_is_wrong() {
    assert!(!heartwood_primitives::mldsa::self_test_has_passed());
    let secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().unwrap());
    let sender = Address::from_public_key(&public_key_of(&secret));
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: [0x5c; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    };
    let rules = TxRules::default();
    let builder = Builder::new(sender, 1, Amount::new(1), &scope, &rules);
    // Signing checks its own signature with the library directly, so it needs no self-test.
    let proven = builder.prove(KeyRole::Consensus, &secret).unwrap();
    let account = *sender.as_bytes();

    // The proof is valid, and the verifier has not been tested: it cannot judge.
    let outcome = proven.verify_outcome(&POLICY, KeyRole::Consensus, &account, 1, &scope);
    assert_eq!(outcome, VerifyOutcome::Unavailable);
    // `verify` keeps its answer: no verdict is a refusal of the proof.
    assert_eq!(
        proven.verify(&POLICY, KeyRole::Consensus, &account, 1, &scope),
        Err(BodyError::BadProof)
    );

    selftest::run().unwrap();
    assert_eq!(
        proven.verify_outcome(&POLICY, KeyRole::Consensus, &account, 1, &scope),
        VerifyOutcome::Accepted
    );
    assert_eq!(
        proven.verify(&POLICY, KeyRole::Consensus, &account, 1, &scope),
        Ok(())
    );
    // A proof made for another role is wrong, and that is told as wrong.
    assert_eq!(
        proven.verify_outcome(&POLICY, KeyRole::Node, &account, 1, &scope),
        VerifyOutcome::Rejected
    );
}
