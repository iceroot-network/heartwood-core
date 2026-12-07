//! The benchmarks of the ML-DSA-65 primitives: verification from bytes and with a cached key, and
//! hedged signing, each timed over `MLDSA_BENCH_ROUNDS` rounds (default 200) and reported as the
//! median and the 99th percentile in microseconds. Verification uses the dispatch with the
//! cross-check off, so it times the authoritative verifier alone.
//!
//! The signing tail, a million signatures with the 50th, 99th, 99.9th percentile and the maximum,
//! runs only with `MLDSA_TAIL=1` (it takes minutes) and is not part of a normal run.
//!
//! These are timings of one machine at one moment, not results: a recorded figure needs a quiet
//! machine and the build profile it names.

// A benchmark is not consensus code: it reads the clock to time the calls.
#![allow(clippy::disallowed_types)]

use std::time::{Duration, Instant};

use heartwood_primitives::mldsa::{
    AfterAccept, CrossCheckPolicy, InputKind, Sampling, selftest, sign_hedged, verify,
};
use heartwood_primitives::{AnyPublicKey, AnySignature, MlDsaSeed, SchemeId};
use zeroize::Zeroizing;

const NEVER: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

fn percentile(sorted: &[Duration], per_mille: usize) -> Duration {
    sorted[(sorted.len() * per_mille / 1000).min(sorted.len() - 1)]
}

fn report(name: &str, mut times: Vec<Duration>) {
    times.sort();
    println!(
        "{name:<34} median {:>9.1} us   p99 {:>9.1} us   ({} runs)",
        percentile(&times, 500).as_secs_f64() * 1e6,
        percentile(&times, 990).as_secs_f64() * 1e6,
        times.len()
    );
}

fn time<T>(rounds: usize, mut f: impl FnMut() -> T) -> Vec<Duration> {
    (0..rounds)
        .map(|_| {
            let start = Instant::now();
            std::hint::black_box(f());
            start.elapsed()
        })
        .collect()
}

fn main() {
    // The dispatch refuses everything until the start-up self-test has passed.
    selftest::run().expect("the start-up self-test passes");
    let rounds = std::env::var("MLDSA_BENCH_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);
    let seed = MlDsaSeed::from_bytes(Zeroizing::new([7; 32]));
    let message = [0x5au8; 200];
    let key = seed.public_key();
    let signature = sign_hedged(&seed, &message).expect("signing");
    let (key_bytes, signature_bytes) = (key.as_bytes().to_vec(), signature.as_bytes().to_vec());

    report(
        "verify from bytes",
        time(rounds, || {
            let key = AnyPublicKey::from_bytes(SchemeId::MlDsa65, &key_bytes).expect("key");
            let signature =
                AnySignature::from_bytes(SchemeId::MlDsa65, &signature_bytes).expect("signature");
            verify(&NEVER, InputKind::Transaction, &key, &message, &signature)
        }),
    );
    report(
        "verify with a cached key",
        time(rounds, || {
            verify(&NEVER, InputKind::Transaction, &key, &message, &signature)
        }),
    );
    report(
        "hedged signing",
        time(rounds, || sign_hedged(&seed, &message)),
    );

    if std::env::var("MLDSA_TAIL").is_ok_and(|v| v == "1") {
        let total = 1_000_000;
        println!("signing tail: {total} signatures");
        let mut times = time(total, || sign_hedged(&seed, &message));
        times.sort();
        println!(
            "tail: p50 {:.1} us   p99 {:.1} us   p99.9 {:.1} us   max {:.1} us",
            percentile(&times, 500).as_secs_f64() * 1e6,
            percentile(&times, 990).as_secs_f64() * 1e6,
            percentile(&times, 999).as_secs_f64() * 1e6,
            times.last().map_or(0.0, |t| t.as_secs_f64() * 1e6)
        );
    }
}
