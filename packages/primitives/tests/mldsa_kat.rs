//! ML-DSA-65 known-answer tests through the public API only: the Wycheproof vectors committed
//! under `vectors/`, the dispatch, the signing functions and the types. The paths that need a
//! test seam (call counters, `verify_recorded`, deterministic signing) are in tests of their own
//! behind the seam's feature; run them with `--all-features`.

use heartwood_primitives::hex;
use heartwood_primitives::mldsa::{
    AfterAccept, CrossCheckPolicy, InputKind, Sampling, disagreements, signer, verify,
};
use heartwood_primitives::{AnyPublicKey, AnySignature, MlDsaSeed, SchemeId};
use serde_json::Value;
use zeroize::Zeroizing;

const VERIFY: &str = include_str!("../vectors/wycheproof/mldsa_65_verify_test.json");
const SIGN: &str = include_str!("../vectors/wycheproof/mldsa_65_sign_seed_test.json");

const EVERY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 1 },
    consensus_objects: AfterAccept,
};

/// The start-up self-test, once per test binary: the dispatch refuses everything until it passes.
fn ready() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        heartwood_primitives::mldsa::selftest::run().expect("the start-up self-test passes");
    });
}

fn field(value: &Value, name: &str) -> Vec<u8> {
    hex::decode(value[name].as_str().unwrap()).unwrap()
}

fn groups(file: &str) -> Vec<Value> {
    let file: Value = serde_json::from_str(file).unwrap();
    file["testGroups"].as_array().unwrap().clone()
}

fn has_context(test: &Value) -> bool {
    test.get("ctx").is_some_and(|ctx| ctx != "")
}

/// What the types make of a vector's key and signature: both only when both are well formed.
fn parse(key: &[u8], signature: &[u8]) -> Option<(AnyPublicKey, AnySignature)> {
    Some((
        AnyPublicKey::from_bytes(SchemeId::MlDsa65, key).ok()?,
        AnySignature::from_bytes(SchemeId::MlDsa65, signature).ok()?,
    ))
}

#[test]
fn kat_the_dispatch_decides_every_empty_context_wycheproof_vector() {
    ready();
    let (mut decided, mut valid, mut refused_by_types, mut with_context) = (0, 0, 0, 0);
    for group in groups(VERIFY) {
        let key = field(&group, "publicKey");
        for test in group["tests"].as_array().unwrap() {
            let signature = field(test, "sig");
            let expected = test["result"] == "valid";
            if has_context(test) {
                // The dispatch has no context argument: a vector made under a context is not a
                // signature of the same message under the empty one.
                with_context += 1;
                if let Some((key, signature)) = parse(&key, &signature) {
                    let verdict = verify(
                        &EVERY,
                        InputKind::ConsensusObject,
                        &key,
                        &field(test, "msg"),
                        &signature,
                    );
                    assert!(!verdict, "tcId {}", test["tcId"]);
                }
                continue;
            }
            let verdict = match parse(&key, &signature) {
                Some((key, signature)) => verify(
                    &EVERY,
                    InputKind::ConsensusObject,
                    &key,
                    &field(test, "msg"),
                    &signature,
                ),
                // A weak key or a wrong length is refused by the types, as a rejection.
                None => {
                    refused_by_types += 1;
                    false
                }
            };
            decided += 1;
            valid += usize::from(verdict);
            // Two vectors marked valid carry an all-zero t1, which the key rule refuses.
            let weak_valid = expected && !verdict && parse(&key, &signature).is_none();
            assert!(verdict == expected || weak_valid, "tcId {}", test["tcId"]);
        }
    }
    assert_eq!((decided, with_context), (203, 7));
    assert_eq!((valid, refused_by_types), (75, 51 + 4 + 3));
}

#[test]
fn kat_a_dispatch_over_every_vector_never_moves_the_disagreement_counter() {
    ready();
    let before = disagreements();
    let (mut accepted, mut checked) = (0, 0);
    for group in groups(VERIFY) {
        let key = field(&group, "publicKey");
        for test in group["tests"].as_array().unwrap() {
            if has_context(test) {
                continue;
            }
            if let Some((key, signature)) = parse(&key, &field(test, "sig")) {
                let msg = field(test, "msg");
                accepted += usize::from(verify(
                    &EVERY,
                    InputKind::ConsensusObject,
                    &key,
                    &msg,
                    &signature,
                ));
                checked += 1;
            }
        }
    }
    assert!(accepted > 0 && checked > accepted);
    assert_eq!(disagreements(), before);
}

#[test]
fn kat_the_published_seeds_make_the_published_keys() {
    let mut checked = 0;
    for group in groups(SIGN) {
        let Ok(seed) = <[u8; 32]>::try_from(field(&group, "privateSeed").as_slice()) else {
            // The seed's type is 32 bytes: a seed of another length cannot be built.
            continue;
        };
        let key = MlDsaSeed::from_bytes(Zeroizing::new(seed)).public_key();
        assert_eq!(key.as_bytes(), field(&group, "publicKey"));
        checked += 1;
    }
    assert_eq!(checked, 39);
}

#[test]
fn kat_a_hedged_signature_verifies_and_two_of_them_differ() {
    ready();
    let seed = MlDsaSeed::from_bytes(Zeroizing::new([0x42; 32]));
    let key = seed.public_key();
    let first = heartwood_primitives::mldsa::sign_hedged(&seed, b"public api").unwrap();
    let second = heartwood_primitives::mldsa::sign_hedged(&seed, b"public api").unwrap();
    assert_ne!(first, second);
    for signature in [&first, &second] {
        assert!(verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"public api",
            signature
        ));
        assert!(!verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"other",
            signature
        ));
    }
}

#[test]
fn the_signer_is_the_one_the_target_names() {
    assert_eq!(
        signer(),
        if cfg!(target_arch = "wasm32") {
            "rustcrypto"
        } else {
            "aws-lc-rs"
        }
    );
}

#[cfg(feature = "mldsa-deterministic")]
#[test]
fn kat_the_deterministic_signatures_are_the_published_ones() {
    ready();
    use heartwood_primitives::mldsa::sign_deterministic;
    let (mut signed, mut refused, mut with_randomness, mut wrong_seed_length) = (0, 0, 0, 0);
    for group in groups(SIGN) {
        let tests = group["tests"].as_array().unwrap();
        let Ok(seed) = <[u8; 32]>::try_from(field(&group, "privateSeed").as_slice()) else {
            wrong_seed_length += tests.len();
            continue;
        };
        let seed = MlDsaSeed::from_bytes(Zeroizing::new(seed));
        for test in tests {
            // The vectors that sign mu alone use the internal algorithm, which has no public entry.
            if test.get("msg").is_none() {
                continue;
            }
            let context = if test.get("ctx").is_some() {
                field(test, "ctx")
            } else {
                Vec::new()
            };
            let message = field(test, "msg");
            if test["result"] == "invalid" {
                // A context of 256 bytes or more: no signature is made.
                assert!(sign_deterministic(&seed, &context, &message).is_err());
                refused += 1;
            } else if test.get("rnd").is_some() {
                // The public entry signs with zero randomness only.
                with_randomness += 1;
            } else {
                let ours = sign_deterministic(&seed, &context, &message).unwrap();
                assert_eq!(ours.as_bytes(), field(test, "sig"), "tcId {}", test["tcId"]);
                // And the public key of that seed verifies it, with the context it was made under:
                // under the empty one, only an empty-context signature verifies.
                if context.is_empty() {
                    assert!(verify(
                        &EVERY,
                        InputKind::ConsensusObject,
                        &seed.public_key(),
                        &message,
                        &ours
                    ));
                }
                signed += 1;
            }
        }
    }
    assert_eq!(
        (signed, refused, with_randomness, wrong_seed_length),
        (83, 1, 1, 3)
    );
}

#[cfg(feature = "difftest")]
mod with_seams {
    use super::*;
    use heartwood_primitives::mldsa::{
        Fault, call_counts, inject, public_key_by_cross_check, reset_call_counts, verify_recorded,
    };

    #[test]
    fn kat_the_cross_check_agrees_on_every_empty_context_vector_through_verify_recorded() {
        let (mut total, mut agreed_with_vector, mut agreed_with_authoritative) = (0, 0, 0);
        for group in groups(VERIFY) {
            let key = field(&group, "publicKey");
            for test in group["tests"].as_array().unwrap() {
                if has_context(test) {
                    continue;
                }
                let signature = field(test, "sig");
                let (Ok(key), Ok(signature)) = (
                    <&[u8; 1952]>::try_from(key.as_slice()),
                    <&[u8; 3309]>::try_from(signature.as_slice()),
                ) else {
                    continue;
                };
                let verdicts = verify_recorded(key, &field(test, "msg"), signature);
                total += 1;
                let cross_check = verdicts.cross_check.unwrap();
                agreed_with_vector += usize::from(cross_check == (test["result"] == "valid"));
                agreed_with_authoritative += usize::from(cross_check == verdicts.authoritative);
            }
        }
        // 203 vectors with an empty context, less the 4 keys and 3 signatures of the wrong
        // length that the arrays cannot hold. The two weak-key forgeries Wycheproof marks valid
        // are accepted by both libraries here, because this path has no key rule.
        assert_eq!(total, 196);
        assert_eq!(agreed_with_authoritative, total);
        assert!(agreed_with_vector >= total - 2);
    }

    #[test]
    fn kat_the_two_libraries_derive_the_same_public_key_from_every_published_seed() {
        for group in groups(SIGN) {
            let Ok(seed) = <[u8; 32]>::try_from(field(&group, "privateSeed").as_slice()) else {
                continue;
            };
            let seed = MlDsaSeed::from_bytes(Zeroizing::new(seed));
            assert_eq!(public_key_by_cross_check(&seed), Some(seed.public_key()));
        }
    }

    #[test]
    fn malformed_keys_and_signatures_never_reach_a_library() {
        super::ready();
        reset_call_counts();
        let (mut refused, mut reached) = (0usize, 0u64);
        for group in groups(VERIFY) {
            let key = field(&group, "publicKey");
            for test in group["tests"].as_array().unwrap() {
                let signature = field(test, "sig");
                match parse(&key, &signature) {
                    // The types refuse it; a caller has nothing to hand to the dispatch.
                    None => refused += 1,
                    Some((key, signature)) => {
                        let before = call_counts();
                        verify(
                            &EVERY,
                            InputKind::ConsensusObject,
                            &key,
                            &field(test, "msg"),
                            &signature,
                        );
                        assert_eq!(
                            call_counts().dispatch_authoritative,
                            before.dispatch_authoritative + 1
                        );
                        reached += 1;
                    }
                }
            }
        }
        let counts = call_counts();
        // Every library call came from a well-formed input, one authoritative call each, and the
        // cross-check ran at most on the ones that were accepted; none ran for a refused input.
        assert_eq!(counts.dispatch_authoritative, reached);
        assert!(counts.dispatch_cross_check <= reached);
        assert_eq!(
            (counts.recorded_authoritative, counts.recorded_cross_check),
            (0, 0)
        );
        assert_eq!(refused as u64 + reached, 210);
        assert_eq!(refused, 51 + 4 + 3);
    }

    #[test]
    fn the_cross_check_runs_exactly_on_the_accepted_inputs_and_never_on_a_rejected_one() {
        super::ready();
        reset_call_counts();
        let (mut accepted, mut rejected) = (0u64, 0u64);
        for group in groups(VERIFY) {
            let key = field(&group, "publicKey");
            for test in group["tests"].as_array().unwrap() {
                let Some((key, signature)) = parse(&key, &field(test, "sig")) else {
                    continue;
                };
                if verify(
                    &EVERY,
                    InputKind::ConsensusObject,
                    &key,
                    &field(test, "msg"),
                    &signature,
                ) {
                    accepted += 1;
                } else {
                    rejected += 1;
                }
            }
        }
        let counts = call_counts();
        assert!(rejected > 0);
        assert_eq!(counts.dispatch_cross_check, accepted);
        assert_eq!(counts.dispatch_authoritative, accepted + rejected);
    }

    #[test]
    fn the_signer_signs_through_the_library_the_target_names() {
        reset_call_counts();
        let seed = MlDsaSeed::from_bytes(Zeroizing::new([0x24; 32]));
        let signature = heartwood_primitives::mldsa::sign_hedged(&seed, b"which library").unwrap();
        assert_eq!(call_counts().signatures, 1);
        // On every target the other library verifies what the signer made.
        let public = seed.public_key();
        let key: &[u8; 1952] = public.as_bytes().try_into().unwrap();
        let verdicts = verify_recorded(
            key,
            b"which library",
            signature.as_bytes().try_into().unwrap(),
        );
        assert!(verdicts.authoritative);
        assert_eq!(verdicts.cross_check, Some(true));
        // A fault seam set for the dispatch does not reach the recorded path.
        inject(Some(Fault::CrossCheckFlips));
        let again = verify_recorded(
            key,
            b"which library",
            signature.as_bytes().try_into().unwrap(),
        );
        inject(None);
        assert_eq!(again.cross_check, Some(true));
    }
}
