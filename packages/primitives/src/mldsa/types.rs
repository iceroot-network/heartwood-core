//! The ML-DSA-65 key, seed and signature types.

use std::sync::OnceLock;

use zeroize::Zeroizing;

use crate::errors::{KeyError, SigError};
use crate::keyid::KeyId;
use crate::mldsa::backend_rustcrypto;
use crate::sig::SchemeId;

/// The length of an ML-DSA-65 public key in bytes.
pub const PUBLIC_KEY_LEN: usize = 1952;

/// The length of the seed rho at the start of an ML-DSA-65 public key; t1 follows it.
const RHO_LEN: usize = 32;

/// The length of an ML-DSA-65 signature in bytes.
pub const SIGNATURE_LEN: usize = 3309;

/// A public key: its exact length checked, DER never accepted, and a key whose t1 is all zero
/// refused, each before any library call. The t1 rule is a hygiene rule against the published
/// weak-key vectors (an all-zero t1); it does not promise that no one else can sign for an
/// accepted key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AnyPublicKey {
    scheme: SchemeId,
    bytes: Box<[u8]>,
}

impl AnyPublicKey {
    /// The key of `scheme` in `bytes`, if it is one.
    pub fn from_bytes(scheme: SchemeId, bytes: &[u8]) -> Result<AnyPublicKey, KeyError> {
        match scheme {
            SchemeId::MlDsa65 => {
                // The exact length, so a DER wrapper (1,974 bytes) is refused by its length, and
                // then the weak-key rule: t1 is bytes 32 to 1951, and a key whose t1 is all zero is
                // refused, the one weak-key class with published vectors. The rule refuses
                // exactly that; it is no proof that an accepted key cannot be signed for by
                // others. This is the one copy of the rule. Both before any library call.
                if bytes.len() != PUBLIC_KEY_LEN {
                    return Err(KeyError::InvalidPublicKey);
                }
                if bytes
                    .get(RHO_LEN..)
                    .is_none_or(|t1| t1.iter().all(|&b| b == 0))
                {
                    return Err(KeyError::InvalidPublicKey);
                }
                Ok(AnyPublicKey {
                    scheme,
                    bytes: bytes.into(),
                })
            }
        }
    }

    /// The key's scheme.
    pub fn scheme(&self) -> SchemeId {
        self.scheme
    }

    /// The key's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The key's id.
    pub fn key_id(&self) -> KeyId {
        KeyId::of(self.scheme, &self.bytes)
    }
}

/// A signature, of its scheme's exact length. It has no hash and no order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnySignature {
    scheme: SchemeId,
    bytes: Box<[u8]>,
}

impl AnySignature {
    /// The signature of `scheme` in `bytes`, if it has the scheme's length.
    pub fn from_bytes(scheme: SchemeId, bytes: &[u8]) -> Result<AnySignature, SigError> {
        match scheme {
            SchemeId::MlDsa65 if bytes.len() == SIGNATURE_LEN => Ok(AnySignature {
                scheme,
                bytes: bytes.into(),
            }),
            SchemeId::MlDsa65 => Err(SigError::InvalidLength {
                actual: bytes.len(),
            }),
        }
    }

    /// The signature's scheme.
    pub fn scheme(&self) -> SchemeId {
        self.scheme
    }

    /// The signature's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// The secret of an ML-DSA-65 key: its 32-byte seed only, wiped when dropped. It is not `Clone`,
/// `Debug` or serialisable, which these doctests keep true:
///
/// ```compile_fail
/// fn is_clone<T: Clone>() {}
/// is_clone::<heartwood_primitives::MlDsaSeed>();
/// ```
///
/// ```compile_fail
/// fn is_debug<T: std::fmt::Debug>() {}
/// is_debug::<heartwood_primitives::MlDsaSeed>();
/// ```
pub struct MlDsaSeed {
    seed: Zeroizing<[u8; 32]>,
    public_key: OnceLock<AnyPublicKey>,
}

impl MlDsaSeed {
    /// A new seed from the operating system's randomness.
    pub fn generate() -> Result<MlDsaSeed, SigError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| SigError::Randomness)?;
        Ok(MlDsaSeed::from_bytes(seed))
    }

    /// The seed in `bytes`.
    pub fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> MlDsaSeed {
        MlDsaSeed {
            seed: bytes,
            public_key: OnceLock::new(),
        }
    }

    /// The seed's public key (FIPS 204 KeyGen_internal), made once.
    pub fn public_key(&self) -> AnyPublicKey {
        self.public_key
            .get_or_init(|| {
                super::seam::count_derivation();
                // The library returns a key of the exact length, so the fallback is never taken.
                let bytes =
                    backend_rustcrypto::public_key(&self.seed).unwrap_or([0; PUBLIC_KEY_LEN]);
                AnyPublicKey {
                    scheme: SchemeId::MlDsa65,
                    bytes: Box::new(bytes),
                }
            })
            .clone()
    }

    /// This seed with its public key given, so that signing with it does not derive the key again.
    /// The derivation runs on the secret seed, so a holder that lends short-lived copies of one
    /// seed gives each copy the key it derived once. The caller vouches that `public_key` is the
    /// seed's: a signature is checked against it before it is returned, so a wrong key fails the
    /// signing instead of passing a bad signature. A key of another scheme is not taken.
    pub fn with_known_public_key(self, public_key: AnyPublicKey) -> MlDsaSeed {
        if public_key.scheme() == SchemeId::MlDsa65 {
            // A key the cell already holds stays: it came from the seed.
            let _ = self.public_key.set(public_key);
        }
        self
    }

    /// The seed's 32 bytes, for the signing entry point of this crate.
    pub(crate) fn expose(&self) -> &[u8; 32] {
        &self.seed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn key() -> Vec<u8> {
        (0..PUBLIC_KEY_LEN).map(|i| (i % 251) as u8 + 1).collect()
    }

    #[test]
    fn a_public_key_has_exactly_the_scheme_length() {
        let bytes = key();
        let parsed = AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).unwrap();
        assert_eq!(parsed.scheme(), SchemeId::MlDsa65);
        assert_eq!(parsed.as_bytes(), &bytes[..]);
        for length in [0, 1, 31, 32, 33, 1951, 1953, 1974, 3309] {
            let other: Vec<u8> = bytes.iter().copied().cycle().take(length).collect();
            assert_eq!(
                AnyPublicKey::from_bytes(SchemeId::MlDsa65, &other),
                Err(KeyError::InvalidPublicKey),
                "{length}"
            );
        }
    }

    #[test]
    fn a_der_wrapped_key_is_refused_by_its_length() {
        // The SubjectPublicKeyInfo of an ML-DSA-65 key: 22 bytes of header, then the key.
        let mut der = hex_prefix();
        der.extend_from_slice(&key());
        assert_eq!(der.len(), 1974);
        assert_eq!(
            AnyPublicKey::from_bytes(SchemeId::MlDsa65, &der),
            Err(KeyError::InvalidPublicKey)
        );
    }

    fn hex_prefix() -> Vec<u8> {
        crate::hex::decode("308207b2300b0609608648016503040312038207a100").unwrap()
    }

    #[test]
    fn a_key_with_t1_all_zero_is_refused() {
        let mut bytes = key();
        bytes[RHO_LEN..].fill(0);
        assert_eq!(
            AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes),
            Err(KeyError::InvalidPublicKey)
        );
        // rho alone does not make a key, and one non-zero byte of t1 anywhere does not refuse it.
        bytes[..RHO_LEN].fill(7);
        assert!(AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).is_err());
        for at in [RHO_LEN, 1000, PUBLIC_KEY_LEN - 1] {
            let mut one = vec![0u8; PUBLIC_KEY_LEN];
            one[at] = 1;
            assert!(
                AnyPublicKey::from_bytes(SchemeId::MlDsa65, &one).is_ok(),
                "{at}"
            );
        }
        // A zero rho is not a weak key.
        let mut zero_rho = key();
        zero_rho[..RHO_LEN].fill(0);
        assert!(AnyPublicKey::from_bytes(SchemeId::MlDsa65, &zero_rho).is_ok());
    }

    #[test]
    fn a_signature_has_exactly_the_scheme_length() {
        let bytes = vec![9u8; SIGNATURE_LEN];
        let parsed = AnySignature::from_bytes(SchemeId::MlDsa65, &bytes).unwrap();
        assert_eq!(parsed.scheme(), SchemeId::MlDsa65);
        assert_eq!(parsed.as_bytes(), &bytes[..]);
        for length in [0, 64, SIGNATURE_LEN - 1, SIGNATURE_LEN + 1, 1952] {
            assert_eq!(
                AnySignature::from_bytes(SchemeId::MlDsa65, &vec![9u8; length]),
                Err(SigError::InvalidLength { actual: length })
            );
        }
    }

    #[test]
    fn a_seed_makes_the_same_key_every_time_and_a_new_seed_another() {
        let seed = MlDsaSeed::from_bytes(Zeroizing::new([5; 32]));
        let key = seed.public_key();
        assert_eq!(key.scheme(), SchemeId::MlDsa65);
        assert_eq!(key.as_bytes().len(), PUBLIC_KEY_LEN);
        assert_eq!(seed.public_key(), key);
        assert_eq!(
            MlDsaSeed::from_bytes(Zeroizing::new([5; 32])).public_key(),
            key
        );
        assert_ne!(
            MlDsaSeed::from_bytes(Zeroizing::new([6; 32])).public_key(),
            key
        );
        // A key made from a seed is always one a verifier accepts as a key.
        assert_eq!(
            AnyPublicKey::from_bytes(SchemeId::MlDsa65, key.as_bytes()),
            Ok(key)
        );
    }

    #[test]
    fn generated_seeds_differ() {
        let a = MlDsaSeed::generate().unwrap();
        let b = MlDsaSeed::generate().unwrap();
        assert_ne!(a.expose(), b.expose());
        assert_ne!(a.expose(), &[0; 32]);
    }

    #[test]
    fn kat_the_published_seeds_make_the_published_keys_through_the_types() {
        let file: Value = serde_json::from_str(include_str!(
            "../../vectors/wycheproof/mldsa_65_sign_seed_test.json"
        ))
        .unwrap();
        let mut checked = 0;
        for group in file["testGroups"].as_array().unwrap() {
            let seed = crate::hex::decode(group["privateSeed"].as_str().unwrap()).unwrap();
            let Ok(seed) = <[u8; 32]>::try_from(seed.as_slice()) else {
                continue;
            };
            let key = MlDsaSeed::from_bytes(Zeroizing::new(seed)).public_key();
            assert_eq!(
                key.as_bytes(),
                crate::hex::decode(group["publicKey"].as_str().unwrap()).unwrap()
            );
            checked += 1;
        }
        assert_eq!(checked, 39);
    }

    #[test]
    fn kat_the_key_rules_refuse_exactly_the_wrong_length_and_all_zero_t1_keys() {
        let file: Value = serde_json::from_str(include_str!(
            "../../vectors/wycheproof/mldsa_65_verify_test.json"
        ))
        .unwrap();
        let (mut accepted, mut wrong_length, mut weak, mut weak_valid) = (0, 0, 0, 0);
        for group in file["testGroups"].as_array().unwrap() {
            let bytes = crate::hex::decode(group["publicKey"].as_str().unwrap()).unwrap();
            let tests = group["tests"].as_array().unwrap();
            // The DER form in the same vector is never a key either.
            let der = crate::hex::decode(group["publicKeyDer"].as_str().unwrap()).unwrap();
            assert!(AnyPublicKey::from_bytes(SchemeId::MlDsa65, &der).is_err());
            match AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes) {
                Ok(_) => accepted += tests.len(),
                Err(_) if bytes.len() != PUBLIC_KEY_LEN => wrong_length += tests.len(),
                Err(_) => {
                    assert!(bytes[RHO_LEN..].iter().all(|&b| b == 0));
                    weak += tests.len();
                    weak_valid += tests.iter().filter(|t| t["result"] == "valid").count();
                }
            }
        }
        // Two of the weak-key vectors are forgeries the library accepts: the rule refuses them.
        assert_eq!((accepted, wrong_length, weak, weak_valid), (155, 4, 51, 2));
    }
}
