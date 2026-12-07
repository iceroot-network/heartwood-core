//! The start-up self-test through the public API: the embedded vector set is exactly what the
//! generator below makes from the committed Wycheproof files, a run over it passes with the
//! counts that set holds, and (feature `difftest`) a set with one wrong expectation, a truncated
//! or a malformed set refuses the start.
//!
//! The generator: `HEARTWOOD_REGENERATE_SELFTEST=1 cargo test -p heartwood-primitives --test
//! selftest the_embedded_form` rewrites `vectors/mldsa-selftest.bin`; without the variable the
//! test only compares.
//!
//! The form (all integers little-endian): the 8 bytes `HWSELFT1`; a u16 count of verification
//! groups, each a 1,952-byte key, a u16 count of tests, and per test its tcId (u32), a flags
//! byte (bit 0: the signature is valid; bit 1: a context follows), the context as a length byte
//! and bytes, the message as a u32 length and bytes, and the 3,309-byte signature; then a u16 count
//! of seeds, each a tcId (u32), the 32-byte seed, its 1,952-byte public key, and a message as a
//! u32 length and bytes. Left out: tests with a context of more than 255 bytes, groups whose key has an all-zero t1 (the key type refuses
//! them before any library runs), and keys, signatures and seeds of another length.

use heartwood_primitives::hex;
use heartwood_primitives::mldsa::selftest;
use serde_json::Value;

const VERIFY: &str = include_str!("../vectors/wycheproof/mldsa_65_verify_test.json");
const SIGN: &str = include_str!("../vectors/wycheproof/mldsa_65_sign_seed_test.json");
const EMBEDDED: &[u8] = include_bytes!("../vectors/mldsa-selftest.bin");

const KEY: usize = 1952;
const SIGNATURE: usize = 3309;

fn field(value: &Value, name: &str) -> Vec<u8> {
    hex::decode(value[name].as_str().unwrap()).unwrap()
}

fn groups(file: &str) -> Vec<Value> {
    let file: Value = serde_json::from_str(file).unwrap();
    file["testGroups"].as_array().unwrap().clone()
}

/// What the set holds, counted from the JSON while it is made.
#[derive(Debug, Default, PartialEq, Eq)]
struct Counts {
    verify: u32,
    with_empty_context: u32,
    seeds: u32,
}

fn generate() -> (Vec<u8>, Counts) {
    let mut counts = Counts::default();
    let mut out = b"HWSELFT1".to_vec();
    let mut kept = Vec::new();
    for group in groups(VERIFY) {
        let key = field(&group, "publicKey");
        // The key type refuses a key whose t1 (bytes 32 to 1951) is all zero.
        if key.len() != KEY || key[32..].iter().all(|byte| *byte == 0) {
            continue;
        }
        let tests: Vec<Value> = group["tests"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|test| field(test, "sig").len() == SIGNATURE)
            .filter(|test| {
                test.get("ctx")
                    .is_none_or(|ctx| ctx.as_str().unwrap().len() <= 510)
            })
            .cloned()
            .collect();
        if !tests.is_empty() {
            kept.push((key, tests));
        }
    }
    out.extend(u16::try_from(kept.len()).unwrap().to_le_bytes());
    for (key, tests) in &kept {
        out.extend(key);
        out.extend(u16::try_from(tests.len()).unwrap().to_le_bytes());
        for test in tests {
            let context = if test.get("ctx").is_some() {
                field(test, "ctx")
            } else {
                Vec::new()
            };
            let message = field(test, "msg");
            let valid = test["result"] == "valid";
            out.extend(
                u32::try_from(test["tcId"].as_u64().unwrap())
                    .unwrap()
                    .to_le_bytes(),
            );
            out.push(u8::from(valid) | (u8::from(!context.is_empty()) << 1));
            if !context.is_empty() {
                out.push(u8::try_from(context.len()).unwrap());
                out.extend(&context);
            }
            out.extend(u32::try_from(message.len()).unwrap().to_le_bytes());
            out.extend(&message);
            out.extend(field(test, "sig"));
            counts.verify += 1;
            counts.with_empty_context += u32::from(context.is_empty());
        }
    }
    let mut seeds = Vec::new();
    for group in groups(SIGN) {
        // The three groups with a seed of another length have no public key.
        let seed = field(&group, "privateSeed");
        if seed.len() != 32 || group["publicKey"].is_null() {
            continue;
        }
        let key = field(&group, "publicKey");
        assert_eq!(key.len(), KEY);
        let tests = group["tests"].as_array().unwrap();
        let first = tests
            .iter()
            .find(|test| test.get("msg").is_some() && test["result"] == "valid");
        // A group with no message of its own (its tests sign a digest) signs the empty message.
        let message = first.map_or_else(Vec::new, |first| field(first, "msg"));
        seeds.push((tests[0]["tcId"].as_u64().unwrap(), seed, key, message));
    }
    out.extend(u16::try_from(seeds.len()).unwrap().to_le_bytes());
    for (id, seed, key, message) in &seeds {
        out.extend(u32::try_from(*id).unwrap().to_le_bytes());
        out.extend(seed);
        out.extend(key);
        out.extend(u32::try_from(message.len()).unwrap().to_le_bytes());
        out.extend(message);
        counts.seeds += 1;
    }
    (out, counts)
}

#[test]
fn the_embedded_form_is_what_the_generator_makes_from_the_committed_json() {
    let (made, _) = generate();
    if std::env::var_os("HEARTWOOD_REGENERATE_SELFTEST").is_some() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/mldsa-selftest.bin");
        std::fs::write(path, &made).unwrap();
    }
    assert!(
        made == EMBEDDED,
        "the embedded form is stale: run the generator (see this file's header), then test again"
    );
}

#[test]
fn a_run_over_the_embedded_vectors_passes_with_the_counts_the_set_holds() {
    let (_, counts) = generate();
    let report = selftest::run().expect("the self-test passes");
    assert_eq!(report.wycheproof, (counts.verify, counts.verify));
    assert_eq!(
        report.cross_check,
        if cfg!(target_arch = "wasm32") {
            (0, 0)
        } else {
            (counts.with_empty_context, counts.with_empty_context)
        }
    );
    assert_eq!(report.keygen, (counts.seeds, counts.seeds));
    assert!(report.signing.1 > 0 && report.signing.0 == report.signing.1);
    assert_eq!(
        counts,
        Counts {
            verify: 147,
            with_empty_context: 145,
            seeds: 39
        }
    );
    assert!(!report.keccak_backend.is_empty());
    // The primitives crate has no clock: the caller times the run.
    assert_eq!(report.millis, 0);
}

#[cfg(feature = "difftest")]
mod override_seam {
    use super::*;
    use heartwood_primitives::mldsa::selftest::{SelfTestFailure, VectorSet};
    use heartwood_primitives::mldsa::{call_counts, reset_call_counts};

    fn set() -> VectorSet {
        VectorSet::from_bytes(EMBEDDED.to_vec()).expect("the embedded form reads")
    }

    #[test]
    fn the_embedded_set_read_back_is_the_embedded_set() {
        assert_eq!(set(), VectorSet::embedded());
        assert!(selftest::run_with(&set()).is_ok());
    }

    #[test]
    fn a_set_with_no_verification_vectors_is_unreadable() {
        let empty = VectorSet::from_bytes(b"HWSELFT1\0\0\0\0".to_vec()).unwrap();
        assert_eq!(selftest::run_with(&empty), Err(SelfTestFailure::Unreadable));
    }

    #[test]
    fn a_vector_with_a_wrong_expectation_refuses_the_run_with_its_id() {
        let ids = set().ids();
        assert!(ids.len() > 150, "{}", ids.len());
        // Every kind of vector: valid and invalid verifications, with and without a context,
        // and a key generation.
        // A sample, since each run is a whole self-test: every ninth, and the last of each kind.
        let last_verify = ids
            .iter()
            .rposition(|id| id.starts_with("verify-"))
            .unwrap();
        let sample = ids.iter().enumerate();
        let sample =
            sample.filter(|(at, _)| at % 9 == 0 || *at == last_verify || *at + 1 == ids.len());
        for (_, id) in sample {
            let corrupted = set().flipped(id).expect("a known id");
            let failure = selftest::run_with(&corrupted).unwrap_err();
            assert_eq!(failure, SelfTestFailure::Vector { id: id.clone() });
            assert!(failure.to_string().contains(id.as_str()));
        }
        assert!(set().flipped("no-such-vector").is_none());
    }

    #[test]
    fn a_set_that_cannot_be_read_is_refused_not_run() {
        assert_eq!(VectorSet::from_bytes(Vec::new()), None);
        assert_eq!(VectorSet::from_bytes(b"HWSELFT2rest".to_vec()), None);
        // Every cut of the form, at a step, is refused and none panics.
        for cut in (0..EMBEDDED.len()).step_by(997) {
            assert_eq!(
                VectorSet::from_bytes(EMBEDDED[..cut].to_vec()),
                None,
                "cut at {cut}"
            );
        }
        let mut longer = EMBEDDED.to_vec();
        longer.push(0);
        assert_eq!(VectorSet::from_bytes(longer), None, "trailing bytes");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn a_cross_check_that_disagrees_refuses_the_run_with_the_vector() {
        use heartwood_primitives::mldsa::{Fault, inject};
        inject(Some(Fault::CrossCheckFlips));
        let failure = selftest::run().unwrap_err();
        inject(None);
        // The first vector with an empty context, whose id the cross-check names.
        let SelfTestFailure::Vector { id } = failure else {
            panic!("{failure:?}")
        };
        assert!(id.starts_with("cross-check-"), "{id}");
        assert!(selftest::run().is_ok());
    }

    #[test]
    fn both_verifiers_see_every_embedded_vector_with_an_empty_context() {
        let (_, counts) = generate();
        reset_call_counts();
        selftest::run().unwrap();
        let seen = call_counts();
        assert_eq!(seen.selftest_authoritative, u64::from(counts.verify));
        assert_eq!(
            seen.selftest_cross_check,
            u64::from(counts.with_empty_context)
        );
        // The product dispatch took no part.
        assert_eq!(
            (seen.dispatch_authoritative, seen.dispatch_cross_check),
            (0, 0)
        );
    }
}
