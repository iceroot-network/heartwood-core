//! The signer and the cross-check, aws-lc-rs, on every target but WebAssembly. Its verification
//! runs only on inputs the authoritative verifier accepted, and never decides. Only `mldsa` calls
//! it, and no type of the library leaves this file.

#![allow(clippy::disallowed_types)]

use aws_lc_rs::signature::{ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey};

use super::{PUBLIC_KEY_LEN, SIGNATURE_LEN};

/// Whether `signature` signs `message` for `public_key`, with the empty context: this library's
/// own verdict.
pub(super) fn verify(
    public_key: &[u8; PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> bool {
    UnparsedPublicKey::new(&ML_DSA_65, public_key)
        .verify(message, signature)
        .is_ok()
}

/// The hedged signature of `message` with the empty context by the seed `seed`: the library
/// draws fresh randomness for each signature.
pub(super) fn sign_hedged(seed: &[u8; 32], message: &[u8]) -> Option<[u8; SIGNATURE_LEN]> {
    let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).ok()?;
    let mut signature = [0u8; SIGNATURE_LEN];
    let written = key.sign(message, &mut signature).ok()?;
    (written == SIGNATURE_LEN).then_some(signature)
}

/// The public key of the seed `seed`, as this library derives it: for the self-test and the
/// differential tools and tests.
pub(super) fn public_key(seed: &[u8; 32]) -> Option<[u8; PUBLIC_KEY_LEN]> {
    use aws_lc_rs::signature::KeyPair;
    let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).ok()?;
    <[u8; PUBLIC_KEY_LEN]>::try_from(key.public_key().as_ref()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;
    use crate::mldsa::backend_rustcrypto;
    use serde_json::Value;

    const VERIFY: &str = include_str!("../../vectors/wycheproof/mldsa_65_verify_test.json");
    const SIGN: &str = include_str!("../../vectors/wycheproof/mldsa_65_sign_seed_test.json");

    fn field(value: &Value, name: &str) -> Vec<u8> {
        hex::decode(value[name].as_str().unwrap()).unwrap()
    }

    fn groups(file: &str) -> Vec<Value> {
        let file: Value = serde_json::from_str(file).unwrap();
        file["testGroups"].as_array().unwrap().clone()
    }

    #[test]
    fn kat_the_cross_check_agrees_on_every_wycheproof_vector_with_an_empty_context() {
        let (mut total, mut agreed) = (0, 0);
        for group in groups(VERIFY) {
            let key = field(&group, "publicKey");
            for test in group["tests"].as_array().unwrap() {
                // The cross-check has no context argument: the vectors with a context are the
                // authoritative verifier's alone.
                if test.get("ctx").is_some_and(|c| c != "") {
                    continue;
                }
                total += 1;
                let signature = field(test, "sig");
                let verdict = match (
                    <&[u8; PUBLIC_KEY_LEN]>::try_from(key.as_slice()),
                    <&[u8; SIGNATURE_LEN]>::try_from(signature.as_slice()),
                ) {
                    (Ok(key), Ok(signature)) => verify(key, &field(test, "msg"), signature),
                    _ => false,
                };
                if verdict == (test["result"] == "valid") {
                    agreed += 1;
                } else {
                    panic!("tcId {}: {}", test["tcId"], test["comment"]);
                }
            }
        }
        assert_eq!((total, agreed), (203, 203));
    }

    #[test]
    fn kat_the_seeds_give_the_published_keys_here_too() {
        for group in groups(SIGN) {
            let Ok(seed) = <[u8; 32]>::try_from(field(&group, "privateSeed").as_slice()) else {
                continue;
            };
            assert_eq!(
                public_key(&seed).unwrap().as_slice(),
                field(&group, "publicKey")
            );
        }
    }

    #[test]
    fn hedged_signatures_differ_and_the_authoritative_verifier_accepts_them() {
        let seed = [0x33; 32];
        let key = backend_rustcrypto::public_key(&seed).unwrap();
        assert_eq!(public_key(&seed), Some(key));
        let first = sign_hedged(&seed, b"hedged").unwrap();
        let second = sign_hedged(&seed, b"hedged").unwrap();
        assert_ne!(first, second);
        for signature in [&first, &second] {
            assert!(backend_rustcrypto::verify(&key, b"hedged", signature));
            assert!(verify(&key, b"hedged", signature));
            assert!(!backend_rustcrypto::verify(&key, b"other", signature));
            assert!(!verify(&key, b"other", signature));
        }
    }

    #[cfg(feature = "mldsa-deterministic")]
    #[test]
    fn kat_the_two_libraries_verify_each_others_signatures() {
        for (index, group) in groups(SIGN).into_iter().enumerate() {
            let Ok(seed) = <[u8; 32]>::try_from(field(&group, "privateSeed").as_slice()) else {
                continue;
            };
            let key = backend_rustcrypto::public_key(&seed).unwrap();
            let message = format!("cross path {index}").into_bytes();
            let deterministic =
                backend_rustcrypto::sign_deterministic(&seed, &[], &message).unwrap();
            assert!(verify(&key, &message, &deterministic), "group {index}");
            assert_eq!(
                backend_rustcrypto::sign_deterministic(&seed, &[], &message),
                Some(deterministic)
            );
            let hedged = sign_hedged(&seed, &message).unwrap();
            assert!(
                backend_rustcrypto::verify(&key, &message, &hedged),
                "group {index}"
            );
        }
    }
}
