//! The start-up self-test: every embedded known-answer vector on this CPU, through both
//! verifiers, and the hash known answers, before any component of a node starts. A failure
//! refuses the start with the vector's id.
//!
//! The vectors are the Wycheproof ML-DSA-65 verification and key-generation sets in a compact
//! binary form (`vectors/mldsa-selftest.bin`, made from the committed JSON by the generator in
//! `tests/selftest.rs`, whose header describes the form); no JSON is read at run time. This and
//! `verify_recorded` are the only places where both verifiers see every input.
//!
//! A passing [`run`] is what lets [`super::verify`] decide: until one has passed in the process,
//! the dispatch refuses every signature. A run over other vectors (`run_with`, `difftest` builds)
//! does not count.
//!
//! The crate has no clock: [`Report::millis`] is 0 here and the caller that timed the run sets it
//! with [`Report::timed`].

use thiserror::Error;

use super::{PUBLIC_KEY_LEN, SIGNATURE_LEN, backend_rustcrypto};
use crate::hash;

#[cfg(not(target_arch = "wasm32"))]
use super::backend_awslc;

/// The embedded set.
static EMBEDDED: &[u8] = include_bytes!("../../vectors/mldsa-selftest.bin");

const VERIFICATION_VECTORS: u32 = 147;
const CROSS_CHECK_VECTORS: u32 = if cfg!(target_arch = "wasm32") { 0 } else { 145 };
const KEYGEN_VECTORS: u32 = 39;

/// The form's first eight bytes.
const MAGIC: &[u8; 8] = b"HWSELFT1";

/// How many of the set's seeds the signing check signs with (one hedged signature each, verified
/// by both verifiers): the rest of the self-test's time is the verifications.
const SIGNING_SEEDS: usize = 8;

/// What a passed self-test ran: (passed, run) for each part, the Keccak backend in use and the
/// time it took.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The Wycheproof verification vectors, through the authoritative verifier.
    pub wycheproof: (u32, u32),
    /// The key-generation vectors, through both libraries.
    pub keygen: (u32, u32),
    /// The hedged signatures made by the signer and verified by both verifiers.
    pub signing: (u32, u32),
    /// The cross-check's runs over the verification vectors with an empty context (none on
    /// WebAssembly, which has no cross-check).
    pub cross_check: (u32, u32),
    /// The Keccak backend in use: "portable", or "portable (forced)" on aarch64, where the build
    /// must force it.
    pub keccak_backend: &'static str,
    /// The time the self-test took, in milliseconds; 0 until the caller that timed it sets it.
    pub millis: u64,
}

impl Report {
    /// This report with the time the caller measured.
    #[must_use]
    pub fn timed(mut self, millis: u64) -> Report {
        self.millis = millis;
        self
    }
}

/// Why the self-test refused the start.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SelfTestFailure {
    /// A vector gave another result than its expected one.
    #[error("the self-test's vector {id} failed")]
    Vector {
        /// The vector's id.
        id: String,
    },
    /// A hash gave another answer than its known one.
    #[error("the self-test's hash {name} failed")]
    Hash {
        /// The hash's name.
        name: &'static str,
    },
    /// The set of vectors cannot be read.
    #[error("the self-test's vectors cannot be read")]
    Unreadable,
    /// The Keccak code is not the portable code, or is left to a run-time choice.
    #[error(
        "the build's Keccak code is {selected}, not the portable code (aarch64 builds need --cfg keccak_backend=\"soft\")"
    )]
    KeccakBackend {
        /// What the build selected.
        selected: &'static str,
    },
}

/// One verification vector: a key, a message, an optional context, a signature, and whether the
/// signature is valid.
struct Verification<'a> {
    id: u32,
    valid: bool,
    /// Where the flags byte is, for the test seam that turns a verdict over.
    #[cfg_attr(not(feature = "difftest"), allow(dead_code))]
    flags_at: usize,
    key: &'a [u8; PUBLIC_KEY_LEN],
    context: &'a [u8],
    message: &'a [u8],
    signature: &'a [u8; SIGNATURE_LEN],
}

/// One key-generation vector: a seed and the public key it makes, with a message to sign.
struct Generation<'a> {
    id: u32,
    seed: &'a [u8; 32],
    /// Where the key is, for the test seam that alters it.
    #[cfg_attr(not(feature = "difftest"), allow(dead_code))]
    key_at: usize,
    key: &'a [u8; PUBLIC_KEY_LEN],
    message: &'a [u8],
}

/// A cursor over the form; every read is checked.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(count)?;
        let taken = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(taken)
    }

    fn array<const N: usize>(&mut self) -> Option<&'a [u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn byte(&mut self) -> Option<u8> {
        self.array::<1>().map(|bytes| bytes[0])
    }

    fn u16(&mut self) -> Option<usize> {
        self.array()
            .map(|bytes| usize::from(u16::from_le_bytes(*bytes)))
    }

    fn u32(&mut self) -> Option<usize> {
        let value = self.array().map(|bytes| u32::from_le_bytes(*bytes))?;
        usize::try_from(value).ok()
    }

    fn id(&mut self) -> Option<u32> {
        self.array().map(|bytes| u32::from_le_bytes(*bytes))
    }
}

/// The two lists of `bytes`, or `None` when it is not exactly one well-formed set.
fn parse(bytes: &[u8]) -> Option<(Vec<Verification<'_>>, Vec<Generation<'_>>)> {
    let mut reader = Reader { bytes, at: 0 };
    (reader.array::<8>()? == MAGIC).then_some(())?;
    let (mut verifications, mut generations) = (Vec::new(), Vec::new());
    for _ in 0..reader.u16()? {
        let key = reader.array()?;
        for _ in 0..reader.u16()? {
            let id = reader.id()?;
            let flags_at = reader.at;
            let flags = reader.byte()?;
            let context = match flags & 2 {
                0 => &[][..],
                _ => {
                    let length = usize::from(reader.byte()?);
                    reader.take(length)?
                }
            };
            let length = reader.u32()?;
            let message = reader.take(length)?;
            let signature = reader.array()?;
            verifications.push(Verification {
                id,
                valid: flags & 1 == 1,
                flags_at,
                key,
                context,
                message,
                signature,
            });
        }
    }
    for _ in 0..reader.u16()? {
        let id = reader.id()?;
        let seed = reader.array()?;
        let key_at = reader.at;
        let key = reader.array()?;
        let length = reader.u32()?;
        let message = reader.take(length)?;
        generations.push(Generation {
            id,
            seed,
            key_at,
            key,
            message,
        });
    }
    (reader.at == bytes.len()).then_some((verifications, generations))
}

fn vector(kind: &str, id: u32) -> SelfTestFailure {
    SelfTestFailure::Vector {
        id: format!("{kind}-{id}"),
    }
}

/// The hash known answers: SHA-256 of "abc".
fn check_hashes() -> Result<(), SelfTestFailure> {
    use crate::hex;
    let known = [(
        "sha256",
        hex::encode(&hash::sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    )];
    for (name, got, expected) in known {
        if got != expected {
            return Err(SelfTestFailure::Hash { name });
        }
    }
    Ok(())
}

/// The Keccak codes the build was told to use, from the `keccak_backend` cfgs the build passes to
/// every crate (`--cfg keccak_backend="soft"`, set for aarch64 in `.cargo/config.toml`): one entry
/// for each of the three kinds that is set, in no order. The keccak crate itself picks by its own
/// precedence (the portable-SIMD code, then the SHA-3 instructions, then the portable code), so a
/// build that sets more than one runs a code this list's first entry may not name; it is
/// therefore refused, not resolved.
fn selected_keccak_backends(soft: bool, sha3: bool, simd: bool) -> Vec<&'static str> {
    [(soft, "soft"), (sha3, "aarch64_sha3"), (simd, "simd")]
        .into_iter()
        .filter_map(|(set, name)| set.then_some(name))
        .collect()
}

/// The `keccak_backend` cfgs this build was compiled with.
fn build_keccak_backends() -> Vec<&'static str> {
    selected_keccak_backends(
        cfg!(keccak_backend = "soft"),
        cfg!(keccak_backend = "aarch64_sha3"),
        cfg!(any(
            keccak_backend = "simd128",
            keccak_backend = "simd256",
            keccak_backend = "simd512"
        )),
    )
}

/// The Keccak backend a build on `aarch64` (or not) that was told `selected` runs, or why that
/// build is refused. Only the portable code decides validity, and only when it is the one code the
/// build selected: on aarch64 the library otherwise chooses between it and the CPU's SHA-3
/// instructions at run time, so the verdict would depend on the CPU; any other selected code (the
/// SHA-3 instructions, the portable-SIMD code) is not the code the known answers vouch for; and
/// two selected codes leave the choice to the keccak crate's precedence, not to this check.
fn keccak_backend_for(
    aarch64: bool,
    selected: &[&'static str],
) -> Result<&'static str, SelfTestFailure> {
    match selected {
        ["soft"] => Ok(if aarch64 {
            "portable (forced)"
        } else {
            "portable"
        }),
        [] if !aarch64 => Ok("portable"),
        [] => Err(SelfTestFailure::KeccakBackend {
            selected: "run-time choice",
        }),
        [only] => Err(SelfTestFailure::KeccakBackend { selected: only }),
        _ => Err(SelfTestFailure::KeccakBackend {
            selected: "more than one code",
        }),
    }
}

/// The Keccak backend this build uses, or the refusal.
fn keccak_backend() -> Result<&'static str, SelfTestFailure> {
    keccak_backend_for(cfg!(target_arch = "aarch64"), &build_keccak_backends())
}

fn run_bytes(bytes: &[u8]) -> Result<Report, SelfTestFailure> {
    let keccak_backend = keccak_backend()?;
    check_hashes()?;
    let (verifications, generations) = parse(bytes).ok_or(SelfTestFailure::Unreadable)?;
    let mut report = Report {
        wycheproof: (0, 0),
        keygen: (0, 0),
        signing: (0, 0),
        cross_check: (0, 0),
        keccak_backend,
        millis: 0,
    };
    for v in &verifications {
        super::seam::count_selftest(false);
        let verdict =
            backend_rustcrypto::verify_in_context(v.key, v.context, v.message, v.signature);
        report.wycheproof.1 += 1;
        if verdict != v.valid {
            return Err(vector("verify", v.id));
        }
        report.wycheproof.0 += 1;
        #[cfg(not(target_arch = "wasm32"))]
        if v.context.is_empty() {
            super::seam::count_selftest(true);
            report.cross_check.1 += 1;
            let cross =
                super::seam::flip_cross_check(backend_awslc::verify(v.key, v.message, v.signature));
            if cross != v.valid {
                return Err(vector("cross-check", v.id));
            }
            report.cross_check.0 += 1;
        }
    }
    for g in &generations {
        report.keygen.1 += 1;
        if backend_rustcrypto::public_key(g.seed).as_ref() != Some(g.key) {
            return Err(vector("keygen", g.id));
        }
        #[cfg(not(target_arch = "wasm32"))]
        if backend_awslc::public_key(g.seed).as_ref() != Some(g.key) {
            return Err(vector("keygen", g.id));
        }
        report.keygen.0 += 1;
    }
    for g in generations.iter().take(SIGNING_SEEDS) {
        report.signing.1 += 1;
        let seed = super::MlDsaSeed::from_bytes(zeroize::Zeroizing::new(*g.seed));
        let signature = super::sign_hedged(&seed, g.message).map_err(|_| vector("sign", g.id))?;
        let Ok(signature) = <&[u8; SIGNATURE_LEN]>::try_from(signature.as_bytes()) else {
            return Err(vector("sign", g.id));
        };
        if !backend_rustcrypto::verify(g.key, g.message, signature) {
            return Err(vector("sign", g.id));
        }
        #[cfg(not(target_arch = "wasm32"))]
        if !backend_awslc::verify(g.key, g.message, signature) {
            return Err(vector("sign", g.id));
        }
        report.signing.0 += 1;
    }
    let all_passed = |total| (total, total);
    if report.wycheproof != all_passed(VERIFICATION_VECTORS)
        || report.cross_check != all_passed(CROSS_CHECK_VECTORS)
        || report.keygen != all_passed(KEYGEN_VECTORS)
        || report.signing != all_passed(SIGNING_SEEDS as u32)
    {
        return Err(SelfTestFailure::Unreadable);
    }
    Ok(report)
}

/// A set of vectors that replaces the embedded one, for the tests of the refusal; a release build
/// does not have it.
#[cfg(feature = "difftest")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VectorSet {
    bytes: Vec<u8>,
}

#[cfg(feature = "difftest")]
impl VectorSet {
    /// The embedded set.
    pub fn embedded() -> VectorSet {
        VectorSet {
            bytes: EMBEDDED.to_vec(),
        }
    }

    /// The set in `bytes` (the embedded form), or `None` when it is not exactly one well-formed
    /// set.
    pub fn from_bytes(bytes: Vec<u8>) -> Option<VectorSet> {
        parse(&bytes)?;
        Some(VectorSet { bytes })
    }

    /// The set's bytes, to write them to a file.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The ids of the vectors whose expected result [`VectorSet::flipped`] can change.
    pub fn ids(&self) -> Vec<String> {
        let Some((verifications, generations)) = parse(&self.bytes) else {
            return Vec::new();
        };
        let verify = verifications.iter().map(|v| format!("verify-{}", v.id));
        let keygen = generations.iter().map(|g| format!("keygen-{}", g.id));
        verify.chain(keygen).collect()
    }

    /// This set with the expected result of the vector `id` changed (a verification's verdict
    /// turned over, a key generation's key altered), or `None` for an id it does not hold.
    pub fn flipped(&self, id: &str) -> Option<VectorSet> {
        let (verifications, generations) = parse(&self.bytes)?;
        let (kind, number) = id.split_once('-')?;
        let number: u32 = number.parse().ok()?;
        let (at, mask) = match kind {
            "verify" => (verifications.iter().find(|v| v.id == number)?.flags_at, 1),
            "keygen" => (generations.iter().find(|g| g.id == number)?.key_at, 0x80),
            _ => return None,
        };
        let mut bytes = self.bytes.clone();
        *bytes.get_mut(at)? ^= mask;
        Some(VectorSet { bytes })
    }
}

/// Run the self-test over the embedded vectors. A pass lets [`super::verify`] decide in this
/// process; a failure leaves it refusing everything.
pub fn run() -> Result<Report, SelfTestFailure> {
    let report = run_bytes(EMBEDDED)?;
    super::self_test_passed();
    Ok(report)
}

/// Run the self-test over `vectors` instead of the embedded ones (feature `difftest` only).
#[cfg(feature = "difftest")]
pub fn run_with(vectors: &VectorSet) -> Result<Report, SelfTestFailure> {
    run_bytes(&vectors.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_portable_code_is_accepted() {
        assert_eq!(keccak_backend_for(false, &[]), Ok("portable"));
        assert_eq!(keccak_backend_for(false, &["soft"]), Ok("portable"));
        assert_eq!(keccak_backend_for(true, &["soft"]), Ok("portable (forced)"));
        for (aarch64, selected) in [
            (true, &[][..]),
            (true, &["aarch64_sha3"][..]),
            (true, &["simd"][..]),
            (false, &["simd"][..]),
            (false, &["aarch64_sha3"][..]),
        ] {
            assert!(
                matches!(
                    keccak_backend_for(aarch64, selected),
                    Err(SelfTestFailure::KeccakBackend { .. })
                ),
                "{aarch64} {selected:?}"
            );
        }
    }

    #[test]
    fn the_refusal_names_what_was_selected_and_the_flag_that_fixes_it() {
        let text = keccak_backend_for(true, &[]).unwrap_err().to_string();
        assert!(text.contains("run-time choice") && text.contains("keccak_backend"));
    }

    #[test]
    fn a_build_that_selects_more_than_one_code_is_refused_whichever_the_crate_would_pick() {
        // The keccak crate picks the portable-SIMD code over the SHA-3 instructions over the
        // portable code, whatever order the cfgs came in; "soft" listed with another code must
        // not pass as the portable build.
        for (soft, sha3, simd) in [
            (true, true, false),
            (true, false, true),
            (false, true, true),
            (true, true, true),
        ] {
            let selected = selected_keccak_backends(soft, sha3, simd);
            assert!(selected.len() > 1, "{selected:?}");
            for aarch64 in [false, true] {
                assert!(
                    matches!(
                        keccak_backend_for(aarch64, &selected),
                        Err(SelfTestFailure::KeccakBackend { .. })
                    ),
                    "{aarch64} {selected:?}"
                );
            }
        }
        assert_eq!(
            selected_keccak_backends(false, false, false),
            Vec::<&str>::new()
        );
        assert_eq!(selected_keccak_backends(true, false, false), ["soft"]);
        assert_eq!(
            selected_keccak_backends(false, true, false),
            ["aarch64_sha3"]
        );
        assert_eq!(selected_keccak_backends(false, false, true), ["simd"]);
    }

    #[test]
    fn this_build_is_accepted() {
        // Linux x86-64 and WebAssembly builds: the library has no run-time choice there.
        if !cfg!(target_arch = "aarch64") {
            assert_eq!(keccak_backend(), Ok("portable"));
        }
    }
}
