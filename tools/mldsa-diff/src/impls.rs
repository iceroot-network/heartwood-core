//! The implementations behind one set of functions: key from a seed, signature, verdict.
//!
//! "rustcrypto" is the authoritative verifier and "aws-lc" the cross-check, both reached through
//! the primitives crate's recorded entry. The third is fips204. libcrux is the fourth, in two code
//! paths: the portable one and the 256-bit SIMD one (x86-64 AVX2, which the program refuses to run
//! without).

use fips204::ml_dsa_65 as fips;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use heartwood_primitives::MlDsaSeed;
use heartwood_primitives::mldsa::{
    PUBLIC_KEY_LEN, SIGNATURE_LEN, public_key_by_cross_check, sign_hedged, verify_recorded,
};
use libcrux_ml_dsa::ml_dsa_65 as libcrux;
use zeroize::Zeroizing;

pub type Key = [u8; PUBLIC_KEY_LEN];
pub type Sig = [u8; SIGNATURE_LEN];

/// The verifiers, in the order of a verdict array.
///
/// "aws-lc-direct" is aws-lc-rs called from this tool itself, not through the primitives crate: it
/// shows that the primitives crate's cross-check verdict is the library's own and not a copy of
/// the authoritative one.
pub const VERIFIERS: [&str; 6] = [
    "rustcrypto",
    "aws-lc",
    "fips204",
    "aws-lc-direct",
    "libcrux-portable",
    "libcrux-simd256",
];

/// The number of verifiers, and of the key derivations of [`keys_from_seed`] (the last two
/// verifiers derive a key too; the cross-check and aws-lc-direct share one derivation).
pub const VERIFIER_COUNT: usize = VERIFIERS.len();
pub const KEY_PATHS: usize = 5;

/// Whether the 256-bit SIMD code of libcrux may be called on this machine. Its functions are
/// compiled for AVX2 and must not run without it.
pub fn simd256_available() -> bool {
    std::is_x86_feature_detected!("avx2")
}

/// The verdict of each verifier on one input, in the order of [`VERIFIERS`].
pub fn verify_all(key: &Key, message: &[u8], signature: &Sig) -> [bool; VERIFIER_COUNT] {
    let v = verify_recorded(key, message, signature);
    let fips_verdict = fips::PublicKey::try_from_bytes(*key)
        .map(|pk| pk.verify(message, signature, b""))
        .unwrap_or(false);
    [
        v.authoritative,
        v.cross_check.unwrap_or(v.authoritative),
        fips_verdict,
        aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ML_DSA_65, key)
            .verify(message, signature)
            .is_ok(),
        libcrux::portable::verify(
            &libcrux::MLDSA65VerificationKey::new(*key),
            message,
            b"",
            &libcrux::MLDSA65Signature::new(*signature),
        )
        .is_ok(),
        libcrux::avx2::verify(
            &libcrux::MLDSA65VerificationKey::new(*key),
            message,
            b"",
            &libcrux::MLDSA65Signature::new(*signature),
        )
        .is_ok(),
    ]
}

/// The public key of `seed` by each implementation: the authoritative one, the cross-check,
/// fips204, libcrux portable and libcrux 256-bit SIMD.
pub fn keys_from_seed(seed: &[u8; 32]) -> [Key; KEY_PATHS] {
    let own = MlDsaSeed::from_bytes(Zeroizing::new(*seed));
    let a = key_bytes(own.public_key().as_bytes());
    let b =
        public_key_by_cross_check(&own).map_or([0; PUBLIC_KEY_LEN], |k| key_bytes(k.as_bytes()));
    let c = fips::KG::keygen_from_seed(seed).0.into_bytes();
    let d = *libcrux::portable::generate_key_pair(*seed)
        .verification_key
        .as_ref();
    let e = *libcrux::avx2::generate_key_pair(*seed)
        .verification_key
        .as_ref();
    [a, b, c, d, e]
}

fn key_bytes(bytes: &[u8]) -> Key {
    let mut out = [0; PUBLIC_KEY_LEN];
    if bytes.len() == PUBLIC_KEY_LEN {
        out.copy_from_slice(bytes);
    }
    out
}

/// The signers, in order: the primitives crate's hedged signer and fips204.
pub const SIGNERS: [&str; 2] = ["primitives", "fips204"];

/// Each signer's signature of `message` under `seed`'s key; `None` where a signer refused.
/// `randomness` is the 32 bytes fips204 signs with.
pub fn sign_all(seed: &[u8; 32], message: &[u8], randomness: [u8; 32]) -> [Option<Sig>; 2] {
    let own = MlDsaSeed::from_bytes(Zeroizing::new(*seed));
    let primitives = sign_hedged(&own, message)
        .ok()
        .and_then(|s| Sig::try_from(s.as_bytes()).ok());
    let (_, sk) = fips::KG::keygen_from_seed(seed);
    let fips_sig = sk.try_sign_with_seed(&randomness, message, b"").ok();
    [primitives, fips_sig]
}
