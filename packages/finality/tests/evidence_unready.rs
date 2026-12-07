//! The witness check before the verifier's start-up self-test has passed: the verifier does not
//! judge, and the check says so instead of accepting or refusing. One test in its own process,
//! which never runs the self-test.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/signed.rs"]
mod signed;

use heartwood_crypto::blocks::BlockHeader;
use heartwood_finality::evidence::{Side, VerifyError, WitnessError};
use heartwood_primitives::{Address, AnyPublicKey};
use signed::{CHAIN, POLICY, double_sign, key, object};

#[test]
fn a_verifier_that_has_not_passed_its_self_test_does_not_judge() {
    let (x, y) = double_sign(9, 300, 299, 250);
    let e = object(&x, &y, 9);
    let keys = |_: &Address, _: &BlockHeader| -> Option<AnyPublicKey> { Some(key(9)) };
    assert_eq!(
        e.check_witnesses(&CHAIN, &POLICY, &keys),
        Err(WitnessError::Unavailable(Side::A))
    );
    assert_eq!(
        e.verify(2, &CHAIN, &POLICY, &keys),
        Err(VerifyError::Witness(WitnessError::Unavailable(Side::A)))
    );
}
