//! The scheme and the verification entry point through the public API: the lengths and the wire
//! value of the scheme, the keys and signatures with their exact lengths, and `signing::verify`
//! with the policy and the kind of input its caller chooses.

use heartwood_primitives::errors::SigError;
#[cfg(feature = "difftest")]
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, InputKind, Sampling};
#[cfg(feature = "difftest")]
use heartwood_primitives::sig::SigningDomain;
#[cfg(feature = "difftest")]
use heartwood_primitives::signing;
use heartwood_primitives::{AnyPublicKey, AnySignature, SchemeId};

#[test]
fn the_lengths_of_the_scheme() {
    assert_eq!(SchemeId::MlDsa65.key_len(), 1952);
    assert_eq!(SchemeId::MlDsa65.signature_len(), 3309);
}

#[test]
fn a_wire_byte_names_the_scheme_only_when_it_is_two() {
    assert_eq!(SchemeId::from_wire(2), Ok(SchemeId::MlDsa65));
    // Zero is never a scheme on the wire, nor is the byte of the retired classical scheme or any
    // unassigned byte.
    for byte in [0, 1, 3, 4, 0x7f, 0xff] {
        assert_eq!(
            SchemeId::from_wire(byte),
            Err(SigError::UnknownScheme { byte })
        );
    }
}

#[test]
fn the_wire_value_of_the_scheme_round_trips() {
    assert_eq!(
        SchemeId::from_wire(SchemeId::MlDsa65.wire_value()),
        Ok(SchemeId::MlDsa65)
    );
}

#[test]
fn keys_and_signatures_have_the_schemes_exact_lengths() {
    let scheme = SchemeId::MlDsa65;
    let (key, signature) = (scheme.key_len(), scheme.signature_len());
    let bytes = |len: usize| vec![0x11u8; len];
    assert!(AnyPublicKey::from_bytes(scheme, &bytes(key)).is_ok());
    assert!(AnyPublicKey::from_bytes(scheme, &bytes(key - 1)).is_err());
    assert!(AnyPublicKey::from_bytes(scheme, &bytes(key + 1)).is_err());
    assert!(AnySignature::from_bytes(scheme, &bytes(signature)).is_ok());
    assert!(AnySignature::from_bytes(scheme, &bytes(signature - 1)).is_err());
    assert!(AnySignature::from_bytes(scheme, &bytes(signature + 1)).is_err());
    // A 33-byte string is no key.
    assert!(AnyPublicKey::from_bytes(SchemeId::MlDsa65, &[0x11; 33]).is_err());
}

#[cfg(feature = "difftest")]
const EVERY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 1 },
    consensus_objects: AfterAccept,
};

/// The start-up self-test, once per test binary: the dispatch refuses every ML-DSA signature
/// until it has passed.
#[cfg(feature = "difftest")]
fn ready() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        heartwood_primitives::mldsa::selftest::run().expect("the start-up self-test passes");
    });
}

#[cfg(feature = "difftest")]
fn payload(bytes: &[u8]) -> signing::SigningMessage {
    signing::raw(SigningDomain::Transaction, bytes.to_vec())
}

#[cfg(feature = "difftest")]
mod mldsa {
    use super::*;
    use heartwood_primitives::MlDsaSeed;
    use zeroize::Zeroizing;

    fn signed(message: &[u8]) -> (AnyPublicKey, AnySignature) {
        ready();
        let seed = MlDsaSeed::from_bytes(Zeroizing::new([0x33; 32]));
        let signature = heartwood_primitives::mldsa::sign_hedged(&seed, message).unwrap();
        (seed.public_key(), signature)
    }

    #[test]
    fn an_ml_dsa_signature_verifies_through_the_dispatch() {
        let (key, signature) = signed(b"the payload");
        for kind in [InputKind::Transaction, InputKind::ConsensusObject] {
            assert!(signing::verify(
                &EVERY,
                kind,
                &key,
                &payload(b"the payload"),
                &signature
            ));
            assert!(!signing::verify(
                &EVERY,
                kind,
                &key,
                &payload(b"another"),
                &signature
            ));
        }
    }

    #[test]
    fn the_caller_chooses_the_policy_and_the_kind_of_the_cross_check() {
        use heartwood_primitives::mldsa::{call_counts, reset_call_counts, reset_sampling};
        let (key, signature) = signed(b"the payload");
        let payload = payload(b"the payload");
        let never = CrossCheckPolicy {
            transactions: Sampling { every: 0 },
            consensus_objects: AfterAccept,
        };
        let cross_checks = |policy: &CrossCheckPolicy, kind| {
            reset_sampling();
            reset_call_counts();
            assert!(signing::verify(policy, kind, &key, &payload, &signature));
            call_counts().dispatch_cross_check
        };
        // A transaction under a period of 0 is never checked; a consensus object always is, and
        // so is a transaction under a period of 1.
        assert_eq!(cross_checks(&never, InputKind::Transaction), 0);
        assert_eq!(cross_checks(&never, InputKind::ConsensusObject), 1);
        assert_eq!(cross_checks(&EVERY, InputKind::Transaction), 1);
        // A rejected input reaches no cross-check whatever the policy.
        reset_call_counts();
        assert!(!signing::verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            &super::payload(b"x"),
            &signature
        ));
        assert_eq!(call_counts().dispatch_cross_check, 0);
    }

    #[test]
    fn a_block_is_always_cross_checked_whatever_kind_and_policy_the_caller_names() {
        use heartwood_primitives::mldsa::{call_counts, reset_call_counts, reset_sampling};
        let (key, signature) = signed(b"the header");
        let never = CrossCheckPolicy {
            transactions: Sampling { every: 0 },
            consensus_objects: AfterAccept,
        };
        let cross_checks = |domain, kind| {
            reset_sampling();
            reset_call_counts();
            let payload = signing::raw(domain, b"the header".to_vec());
            assert!(signing::verify(&never, kind, &key, &payload, &signature));
            call_counts().dispatch_cross_check
        };
        // Named a transaction under a period of 0, a payload in the block domain is still checked;
        // a payload in a transaction domain is not.
        assert_eq!(
            cross_checks(SigningDomain::Block, InputKind::Transaction),
            1
        );
        assert_eq!(
            cross_checks(SigningDomain::Block, InputKind::ConsensusObject),
            1
        );
        assert_eq!(
            cross_checks(SigningDomain::Transaction, InputKind::Transaction),
            0
        );
    }
}

// ---- the payloads and the signing entry points ----

mod payloads {
    use heartwood_primitives::address::Hrp;
    use heartwood_primitives::sig::SigningDomain;
    use heartwood_primitives::signing::{self, ChainIdentity, SigningContext};
    use heartwood_primitives::{hash, hex};

    const CHAIN: ChainIdentity = ChainIdentity {
        hrp: Hrp::Tice,
        chain_id: 0x0102_0304_0506_0708,
        genesis_hash: [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ],
    };

    /// `u8 len(tag) || tag || u64 LE chain id || genesis hash || SHA-256(text)`, computed outside
    /// this crate (Python's `hashlib`) for the text below.
    const MESSAGE: &str = "196865617274776f6f642f7369676e2f6d6573736167652f7631\
        0807060504030201\
        000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
        40e6bc4027b8fcf045ad32c3ee6993ca313129ab499da03feb7e9f4bbc9e5680";
    const TEXT: &str = "hello \u{2713} chain-bound";

    #[test]
    fn an_off_chain_message_is_the_tagged_envelope_of_the_hash_of_its_text() {
        let payload = signing::offchain_message(&CHAIN, SigningContext::Chain, TEXT);
        assert_eq!(hex::encode(payload.as_bytes()), MESSAGE);
        assert_eq!(payload.domain(), SigningDomain::Message);
    }

    #[test]
    fn the_bytes_of_an_envelope_passed_as_text_are_a_message_under_the_message_tag() {
        // A component asked to sign "a message" whose text is some other object's bytes (here an
        // envelope of its own) signs the message envelope of those bytes, never those bytes.
        let envelope = hex::decode(MESSAGE).unwrap();
        let text = String::from_utf8_lossy(&envelope).into_owned();
        let payload = signing::offchain_message(&CHAIN, SigningContext::Chain, &text);
        assert_ne!(payload.as_bytes(), envelope.as_slice());
        assert_eq!(payload.as_bytes().len(), envelope.len());
        let digest = hash::sha256(text.as_bytes());
        assert_eq!(
            payload.as_bytes().get(payload.as_bytes().len() - 32..),
            Some(digest.as_slice())
        );
        // Another chain, another payload.
        let other = ChainIdentity {
            chain_id: 2,
            ..CHAIN
        };
        assert_ne!(
            signing::offchain_message(&other, SigningContext::Chain, TEXT),
            signing::offchain_message(&CHAIN, SigningContext::Chain, TEXT)
        );
    }
}

#[cfg(feature = "difftest")]
mod entry_points {
    use super::*;
    use heartwood_primitives::MlDsaSeed;
    use heartwood_primitives::address::Hrp;
    use heartwood_primitives::signing::{self, AnySecretKey, ChainIdentity, SigningContext};
    use zeroize::Zeroizing;

    const CHAIN: ChainIdentity = ChainIdentity {
        hrp: Hrp::Tice,
        chain_id: 7,
        genesis_hash: [9; 32],
    };

    fn key_pair() -> (AnySecretKey, AnyPublicKey) {
        ready();
        let seed = MlDsaSeed::from_bytes(Zeroizing::new([0x44; 32]));
        let key = seed.public_key();
        (AnySecretKey::MlDsa65(seed), key)
    }

    #[test]
    fn a_signature_verifies_for_its_payload_only() {
        let payload = signing::offchain_message(&CHAIN, SigningContext::Chain, "sign me");
        let other = signing::offchain_message(&CHAIN, SigningContext::Chain, "not me");
        let (secret, key) = key_pair();
        let signature = signing::sign(&secret, &payload).unwrap();
        assert_eq!(signature.scheme(), key.scheme());
        assert_eq!(signature.as_bytes().len(), key.scheme().signature_len());
        let kind = InputKind::ConsensusObject;
        assert!(signing::verify(&EVERY, kind, &key, &payload, &signature));
        assert!(!signing::verify(&EVERY, kind, &key, &other, &signature));
    }

    #[test]
    fn a_signature_is_hedged() {
        let (secret, _) = key_pair();
        let payload = signing::offchain_message(&CHAIN, SigningContext::Chain, "twice");
        let first = signing::sign(&secret, &payload).unwrap();
        let second = signing::sign(&secret, &payload).unwrap();
        assert_ne!(first, second);
    }
}
