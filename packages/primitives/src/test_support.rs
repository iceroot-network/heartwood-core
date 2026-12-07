//! Helpers shared by the unit tests: the example keys of the specification.

use crate::hash::sha256;
use crate::mldsa::AnyPublicKey;
use crate::sig::SchemeId;

/// The example key for a text label: the first 1,952 bytes of
/// `SHA-256(seed || u32(0)) || SHA-256(seed || u32(1)) || ...` with the seed
/// `"spec-example/key/" || label` (`docs/spec/primitives.md`, "Example keys"). Nobody holds a
/// secret key for it.
pub fn example_key(label: &str) -> AnyPublicKey {
    let seed = format!("spec-example/key/{label}");
    let mut key = Vec::new();
    let mut counter = 0u32;
    while key.len() < 1952 {
        let mut input = seed.clone().into_bytes();
        input.extend_from_slice(&counter.to_le_bytes());
        key.extend_from_slice(&sha256(&input));
        counter += 1;
    }
    key.truncate(1952);
    AnyPublicKey::from_bytes(SchemeId::MlDsa65, &key).unwrap()
}
