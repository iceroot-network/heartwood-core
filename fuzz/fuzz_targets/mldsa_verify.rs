//! Fuzz ML-DSA-65 verification: both verifiers on every input, where a disagreement is a crash.
//!
//! The input's first byte picks the form:
//!
//! - an even byte: the key (1,952 bytes), the signature (3,309 bytes) and the message are cut from
//!   the rest of the input in that order, each zero-padded when the input ends early;
//! - an odd byte: the next 32 bytes are a seed, the rest is the message; the key is the seed's, the
//!   signature is a fresh hedged one. Such an input
//!   must verify in both. With the first byte's high bit set it flips the bits of
//!   the signature that the message's bytes name, so a near-valid signature is judged too.
//!
//! The target calls `verify_recorded`, which calls both backends on every input.

#![no_main]

use heartwood_primitives::mldsa::{
    MlDsaSeed, PUBLIC_KEY_LEN, SIGNATURE_LEN, sign_hedged, verify_recorded,
};
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

fn cut<const N: usize>(data: &[u8]) -> ([u8; N], &[u8]) {
    let mut out = [0u8; N];
    let take = data.len().min(N);
    out[..take].copy_from_slice(&data[..take]);
    (out, &data[take..])
}

fuzz_target!(|data: &[u8]| {
    let Some((&form, rest)) = data.split_first() else {
        return;
    };
    if form & 1 == 0 {
        let (key, rest) = cut::<PUBLIC_KEY_LEN>(rest);
        let (signature, message) = cut::<SIGNATURE_LEN>(rest);
        let v = verify_recorded(&key, message, &signature);
        assert_eq!(Some(v.authoritative), v.cross_check, "backends disagree");
    } else {
        let (seed, message) = cut::<32>(rest);
        let seed = MlDsaSeed::from_bytes(Zeroizing::new(seed));
        let Ok(signature) = sign_hedged(&seed, message) else {
            return;
        };
        let key = seed.public_key();
        let (Ok(key), Ok(mut sig)) = (
            <[u8; PUBLIC_KEY_LEN]>::try_from(key.as_bytes()),
            <[u8; SIGNATURE_LEN]>::try_from(signature.as_bytes()),
        ) else {
            return;
        };
        let flipped = form & 0x80 != 0;
        if flipped {
            for byte in message {
                let bit = usize::from(*byte) * 31 % (SIGNATURE_LEN * 8);
                sig[bit / 8] ^= 1 << (bit % 8);
            }
        }
        let v = verify_recorded(&key, message, &sig);
        assert_eq!(Some(v.authoritative), v.cross_check, "backends disagree");
        if !flipped || message.is_empty() {
            assert!(v.authoritative, "a fresh signature was refused");
        }
    }
});
