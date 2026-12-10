//! The node release keys and the check of a detached release signature.
//!
//! Two ML-DSA-65 keys are pinned in the binary as `SubjectPublicKeyInfo` DER (RFC 9881): the
//! primary key that signs releases now, and a standby key, so that the signing key can be rotated
//! without a release that nobody could verify. A signature from either is accepted.
//!
//! A signature file holds the 3,309 raw bytes of a pure ML-DSA-65 signature with the empty context
//! over the exact bytes of the signed file, as `openssl pkeyutl -sign -rawin` writes it. Nothing is
//! hashed first and no text is normalised.

use heartwood_primitives::SchemeId;
use heartwood_primitives::mldsa::{
    self, AfterAccept, AnyPublicKey, AnySignature, CrossCheckPolicy, InputKind, Sampling,
    VerifyOutcome, selftest,
};

use crate::UpdateError;

/// The primary node release key (SHA-256 of the DER
/// `62bf76052765edd245524b3985fb17289f5c35feb118444e213073a817fbe190`).
pub const PRIMARY_SPKI: &[u8] = include_bytes!("../keys/primary.spki.der");

/// The standby node release key (SHA-256 of the DER
/// `f7a3487d637f6cbe18ef6217018f5d31451bbff24fe20e5f72c215a3493cb931`).
pub const STANDBY_SPKI: &[u8] = include_bytes!("../keys/standby.spki.der");

/// The fixed bytes before an ML-DSA-65 key in its `SubjectPublicKeyInfo`: the outer sequence, the
/// algorithm identifier 2.16.840.1.101.3.4.3.18 without parameters, and the bit string's header
/// with no unused bits.
const SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];

/// The ML-DSA-65 key in the DER `SubjectPublicKeyInfo` `spki`, named `name` in an error.
pub fn public_key_of_spki(name: &str, spki: &[u8]) -> Result<AnyPublicKey, UpdateError> {
    let raw = spki
        .strip_prefix(SPKI_PREFIX.as_slice())
        .ok_or_else(|| UpdateError::BadKey(name.to_owned()))?;
    AnyPublicKey::from_bytes(SchemeId::MlDsa65, raw)
        .map_err(|_| UpdateError::BadKey(name.to_owned()))
}

/// The DER `SubjectPublicKeyInfo` of `key`.
pub fn spki_of(key: &AnyPublicKey) -> Vec<u8> {
    [SPKI_PREFIX.as_slice(), key.as_bytes()].concat()
}

/// The keys whose signatures a release may carry, each with the name of its slot.
#[derive(Debug, Clone)]
pub struct TrustedKeys {
    slots: Vec<(String, AnyPublicKey)>,
}

impl TrustedKeys {
    /// The two pinned keys: `primary` and `standby`.
    pub fn pinned() -> Result<TrustedKeys, UpdateError> {
        TrustedKeys::from_spki(&[("primary", PRIMARY_SPKI), ("standby", STANDBY_SPKI)])
    }

    /// Keys from DER `SubjectPublicKeyInfo`s, each with its slot name.
    pub fn from_spki(slots: &[(&str, &[u8])]) -> Result<TrustedKeys, UpdateError> {
        let slots = slots
            .iter()
            .map(|(name, spki)| Ok(((*name).to_owned(), public_key_of_spki(name, spki)?)))
            .collect::<Result<Vec<_>, UpdateError>>()?;
        Ok(TrustedKeys { slots })
    }

    /// Keys given as public keys, each with its slot name.
    pub fn from_keys(slots: Vec<(String, AnyPublicKey)>) -> TrustedKeys {
        TrustedKeys { slots }
    }

    /// The slot names, in order.
    pub fn slot_names(&self) -> Vec<&str> {
        self.slots.iter().map(|(name, _)| name.as_str()).collect()
    }

    /// The slot of the key whose signature `signature` is over `message`. `what` names the signed
    /// file in an error. The verifier's start-up self-test runs first if it has not passed in this
    /// process; a verifier that cannot judge is an error of its own, never a bad signature.
    pub fn verify(
        &self,
        what: &str,
        message: &[u8],
        signature: &[u8],
    ) -> Result<&str, UpdateError> {
        ready_verifier()?;
        let bad = || UpdateError::BadSignature(what.to_owned());
        let signature =
            AnySignature::from_bytes(SchemeId::MlDsa65, signature).map_err(|_| bad())?;
        let policy = CrossCheckPolicy {
            transactions: Sampling { every: 1 },
            consensus_objects: AfterAccept,
        };
        for (name, key) in &self.slots {
            let kind = InputKind::ConsensusObject;
            match mldsa::verify_outcome(&policy, kind, key, message, &signature) {
                VerifyOutcome::Accepted => return Ok(name),
                VerifyOutcome::Rejected => {}
                VerifyOutcome::Unavailable => {
                    return Err(UpdateError::VerifierUnavailable(format!(
                        "it could not judge {what}"
                    )));
                }
            }
        }
        Err(bad())
    }
}

/// Run the verifier's self-test once in this process.
fn ready_verifier() -> Result<(), UpdateError> {
    if !mldsa::self_test_has_passed() {
        selftest::run().map_err(|error| {
            UpdateError::VerifierUnavailable(format!("its self-test failed: {error:?}"))
        })?;
    }
    Ok(())
}
