//! The authoritative verifier, RustCrypto `ml-dsa`, on every target; it signs only on WebAssembly
//! and under the test seam `mldsa-deterministic`. Only `mldsa` calls it, and no type of the library
//! leaves this file.
//!
//! The lengths and the weak-key rule are checked by the callers' types before anything here runs;
//! this file only turns exact-length byte arrays into the library's types and back.

#![allow(clippy::disallowed_types)]

use ml_dsa::{B32, EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use super::{PUBLIC_KEY_LEN, SIGNATURE_LEN};

/// Whether `signature` signs `message` for `public_key`, with the empty context.
pub(super) fn verify(
    public_key: &[u8; PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> bool {
    verify_in_context(public_key, &[], message, signature)
}

/// Whether `signature` signs `message` under the context `context` for `public_key`. A context
/// of more than 255 bytes verifies nothing.
pub(super) fn verify_in_context(
    public_key: &[u8; PUBLIC_KEY_LEN],
    context: &[u8],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> bool {
    let Ok(encoded) = EncodedVerifyingKey::<MlDsa65>::try_from(public_key.as_slice()) else {
        return false;
    };
    // A signature whose hint or z encoding is not canonical does not decode: it is invalid.
    let Ok(signature) = Signature::<MlDsa65>::try_from(signature.as_slice()) else {
        return false;
    };
    VerifyingKey::<MlDsa65>::decode(&encoded).verify_with_context(message, context, &signature)
}

/// The key of `seed`. This wrapper wipes its seed copy. The backend can leave key-expansion
/// temporaries on the stack.
fn signing_key(seed: &[u8; 32]) -> SigningKey<MlDsa65> {
    let mut copy = Zeroizing::new(B32::default());
    copy.as_mut_slice().copy_from_slice(seed);
    SigningKey::<MlDsa65>::from_seed(&copy)
}

/// The public key of the seed `seed` (FIPS 204 KeyGen_internal).
pub(super) fn public_key(seed: &[u8; 32]) -> Option<[u8; PUBLIC_KEY_LEN]> {
    let key = signing_key(seed);
    let encoded = key.expanded_key().verifying_key().encode();
    <[u8; PUBLIC_KEY_LEN]>::try_from(encoded.as_slice()).ok()
}

/// The signature of `message` under the context `context` by the seed `seed`, with the 32 bytes
/// `rnd` of FIPS 204's randomness (all zero for the deterministic form). `None` for a context of
/// more than 255 bytes.
#[cfg(any(feature = "mldsa-deterministic", target_arch = "wasm32"))]
fn sign_with(
    seed: &[u8; 32],
    context: &[u8],
    message: &[u8],
    rnd: &[u8; 32],
) -> Option<[u8; SIGNATURE_LEN]> {
    let context_len = u8::try_from(context.len()).ok()?;
    let key = signing_key(seed);
    // FIPS 204 Algorithm 2: the message is framed as 0, the context's length, the context, then
    // the message, and signed by the internal algorithm.
    let signature = key
        .expanded_key()
        .sign_internal(&[&[0, context_len], context, message], &(*rnd).into());
    <[u8; SIGNATURE_LEN]>::try_from(signature.encode().as_slice()).ok()
}

/// The deterministic signature (randomness all zero) of `message` under the context `context`
/// by the seed `seed`: the test seam for known-answer tests and reproducible vectors.
#[cfg(feature = "mldsa-deterministic")]
pub(super) fn sign_deterministic(
    seed: &[u8; 32],
    context: &[u8],
    message: &[u8],
) -> Option<[u8; SIGNATURE_LEN]> {
    sign_with(seed, context, message, &[0; 32])
}

/// The hedged signature of `message` with the empty context by the seed `seed`, with fresh
/// randomness from the operating system: the signer on WebAssembly, where aws-lc-rs is not built.
#[cfg(target_arch = "wasm32")]
pub(super) fn sign_hedged(seed: &[u8; 32], message: &[u8]) -> Option<[u8; SIGNATURE_LEN]> {
    let mut rnd = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(rnd.as_mut_slice()).ok()?;
    sign_with(seed, &[], message, &rnd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;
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
    fn kat_the_library_decides_every_wycheproof_verification_vector() {
        let (mut total, mut agreed) = (0, 0);
        for group in groups(VERIFY) {
            let key = field(&group, "publicKey");
            for test in group["tests"].as_array().unwrap() {
                total += 1;
                let valid = test["result"] == "valid";
                let context = if test.get("ctx").is_some() {
                    field(test, "ctx")
                } else {
                    Vec::new()
                };
                let signature = field(test, "sig");
                let verdict = match (
                    <&[u8; PUBLIC_KEY_LEN]>::try_from(key.as_slice()),
                    <&[u8; SIGNATURE_LEN]>::try_from(signature.as_slice()),
                ) {
                    (Ok(key), Ok(signature)) => {
                        verify_in_context(key, &context, &field(test, "msg"), signature)
                    }
                    // A key or a signature of the wrong length never reaches the library.
                    _ => false,
                };
                if verdict == valid {
                    agreed += 1;
                } else {
                    panic!("tcId {}: {}", test["tcId"], test["comment"]);
                }
            }
        }
        assert_eq!((total, agreed), (210, 210));
    }

    #[test]
    fn kat_the_seeds_give_the_published_keys() {
        let mut checked = 0;
        for group in groups(SIGN) {
            let seed = field(&group, "privateSeed");
            let Ok(seed) = <[u8; 32]>::try_from(seed.as_slice()) else {
                continue;
            };
            assert_eq!(
                public_key(&seed).unwrap().as_slice(),
                field(&group, "publicKey")
            );
            checked += 1;
        }
        assert_eq!(checked, 39);
    }

    #[cfg(feature = "mldsa-deterministic")]
    #[test]
    fn kat_the_deterministic_signatures_are_the_published_ones() {
        let (mut signed, mut refused, mut wrong_seed_length) = (0, 0, 0);
        for group in groups(SIGN) {
            let Ok(seed) = <[u8; 32]>::try_from(field(&group, "privateSeed").as_slice()) else {
                // The seed's type is 32 bytes, so a seed of another length cannot be built.
                wrong_seed_length += group["tests"].as_array().unwrap().len();
                continue;
            };
            for test in group["tests"].as_array().unwrap() {
                let context = if test.get("ctx").is_some() {
                    field(test, "ctx")
                } else {
                    Vec::new()
                };
                if test["result"] == "invalid" {
                    // A context of 256 bytes or more: no signature is made.
                    assert!(sign_deterministic(&seed, &context, b"").is_none());
                    refused += 1;
                } else if test.get("msg").is_some() {
                    let rnd = match test.get("rnd") {
                        Some(_) => <[u8; 32]>::try_from(field(test, "rnd").as_slice()).unwrap(),
                        None => [0; 32],
                    };
                    let ours = sign_with(&seed, &context, &field(test, "msg"), &rnd).unwrap();
                    assert_eq!(ours.as_slice(), field(test, "sig"), "tcId {}", test["tcId"]);
                    signed += 1;
                } else {
                    // The internal algorithm, on mu alone.
                    let key = SigningKey::<MlDsa65>::from_seed(&seed.into());
                    let mu = <[u8; 64]>::try_from(field(test, "mu").as_slice()).unwrap();
                    let ours = key.expanded_key().sign_mu_deterministic(&mu.into());
                    assert_eq!(
                        ours.encode().as_slice(),
                        field(test, "sig"),
                        "tcId {}",
                        test["tcId"]
                    );
                    signed += 1;
                }
            }
        }
        assert_eq!((signed, refused, wrong_seed_length), (101, 1, 3));
    }
}
