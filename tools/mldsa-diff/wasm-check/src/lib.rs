//! The functions of the check, shared by the native binary and the WebAssembly module.
//!
//! Under wasm32 the primitives crate signs with the pure-Rust library (hedged, with the host's
//! randomness) and has no cross-check; natively aws-lc-rs signs. The module exports the functions
//! below to Node, which runs the cases.

use heartwood_primitives::mldsa::{
    AfterAccept, CrossCheckPolicy, InputKind, Sampling, selftest, sign_hedged, verify,
};
use heartwood_primitives::{AnyPublicKey, AnySignature, MlDsaSeed, SchemeId};
use zeroize::Zeroizing;

/// The policy of the check: every input cross-checked where a cross-check exists.
const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 1 },
    consensus_objects: AfterAccept,
};

fn seed_of(bytes: &[u8]) -> Option<MlDsaSeed> {
    let seed: [u8; 32] = bytes.try_into().ok()?;
    Some(MlDsaSeed::from_bytes(Zeroizing::new(seed)))
}

/// The self-test's result as a line: `pass ...` with the counts, or `fail ...` with the reason.
pub fn selftest_line() -> String {
    match selftest::run() {
        Ok(r) => format!(
            "pass wycheproof {}/{} keygen {}/{} signing {}/{} cross-check {}/{} keccak {}",
            r.wycheproof.0,
            r.wycheproof.1,
            r.keygen.0,
            r.keygen.1,
            r.signing.0,
            r.signing.1,
            r.cross_check.0,
            r.cross_check.1,
            r.keccak_backend
        ),
        Err(e) => format!("fail {e}"),
    }
}

/// The public key of a 32-byte seed; empty for any other length.
pub fn public_key(seed: &[u8]) -> Vec<u8> {
    seed_of(seed).map_or_else(Vec::new, |s| s.public_key().as_bytes().to_vec())
}

/// A hedged signature of `message` by the key of a 32-byte seed; empty on any failure.
pub fn sign(seed: &[u8], message: &[u8]) -> Vec<u8> {
    seed_of(seed)
        .and_then(|s| sign_hedged(&s, message).ok())
        .map_or_else(Vec::new, |s| s.as_bytes().to_vec())
}

/// Whether the start-up self-test has passed in this process (run once): the dispatch refuses
/// everything before it has, so the check runs it first.
fn self_test_passed() -> bool {
    static PASSED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *PASSED.get_or_init(|| selftest::run().is_ok())
}

/// Whether `signature` is valid for `key` and `message`, through the dispatch.
pub fn verify_signature(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if !self_test_passed() {
        return false;
    }
    match (
        AnyPublicKey::from_bytes(SchemeId::MlDsa65, key),
        AnySignature::from_bytes(SchemeId::MlDsa65, signature),
    ) {
        (Ok(key), Ok(signature)) => verify(
            &POLICY,
            InputKind::ConsensusObject,
            &key,
            message,
            &signature,
        ),
        _ => false,
    }
}

#[cfg(target_arch = "wasm32")]
mod exports {
    use wasm_bindgen::prelude::wasm_bindgen;

    #[wasm_bindgen]
    pub fn selftest() -> String {
        super::selftest_line()
    }

    #[wasm_bindgen]
    pub fn public_key(seed: &[u8]) -> Vec<u8> {
        super::public_key(seed)
    }

    #[wasm_bindgen]
    pub fn sign(seed: &[u8], message: &[u8]) -> Vec<u8> {
        super::sign(seed, message)
    }

    #[wasm_bindgen]
    pub fn verify(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        super::verify_signature(key, message, signature)
    }
}
