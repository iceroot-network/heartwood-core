//! The test seams of the start-up self-test (feature `difftest`, which no release build has):
//! `HEARTWOOD_SELFTEST_VECTORS` names a directory whose `mldsa-selftest.bin` replaces the embedded
//! vectors, and `HEARTWOOD_PANIC_SEAM` names a panic scenario run in the role's process once the
//! hook is in, which declares the dispatch's self-test passed itself. Counted apart from the composition roots by the line ceilings, like the harness.

use heartwood_primitives::mldsa::selftest::{self, Report};

use crate::selftest::Refusal;

/// The self-test over the vectors in `$HEARTWOOD_SELFTEST_VECTORS/mldsa-selftest.bin`, when the
/// variable is set.
pub(crate) fn vectors() -> Option<Result<Report, Refusal>> {
    let dir = std::env::var_os("HEARTWOOD_SELFTEST_VECTORS")?;
    let file = std::path::Path::new(&dir).join("mldsa-selftest.bin");
    let read = |e: String| Refusal::Vectors(e);
    let set = std::fs::read(&file).map_err(|e| read(e.to_string()));
    let set = set.and_then(|bytes| {
        selftest::VectorSet::from_bytes(bytes)
            .ok_or_else(|| read("not a self-test vector set".into()))
    });
    Some(set.and_then(|set| Ok(selftest::run_with(&set)?)))
}

/// The panic scenario `HEARTWOOD_PANIC_SEAM` names, run in the role's process after the hook is
/// in; the process ends when it is done, with status 0 if it survived it.
///
/// - `verifier`: a panic inside the verifier is caught, the signature refused, the panic counter
///   moved and the disagreement counter not.
/// - `cross-check`: a panic inside the cross-check leaves the verdict, and moves the
///   disagreement counter.
/// - `marker`: after a caught panic, a panic outside the dispatch on the same thread ends the
///   process (the thread's mark was cleared).
/// - `outside`: a panic outside the dispatch ends the process.
/// - `thread`: a panic on an unrelated thread ends the process.
#[cfg(feature = "difftest")]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a test seam: the panics are the point"
)]
pub(crate) fn panic_scenario() {
    use heartwood_primitives::mldsa::{self, Fault, InputKind, MlDsaSeed, inject};
    let Some(scenario) = std::env::var_os("HEARTWOOD_PANIC_SEAM") else {
        return;
    };
    let scenario = scenario.to_string_lossy().into_owned();
    // The scenarios call the dispatch on their own, whether or not the vectors were replaced.
    mldsa::assume_self_test_passed();
    let signed = || {
        let seed = MlDsaSeed::generate().expect("randomness");
        let signature = mldsa::sign_hedged(&seed, b"seam").expect("a signature");
        (seed.public_key(), signature)
    };
    let policy = mldsa::CrossCheckPolicy {
        transactions: mldsa::Sampling { every: 1 },
        consensus_objects: mldsa::AfterAccept,
    };
    let verify = |key, signature| {
        mldsa::verify(&policy, InputKind::ConsensusObject, key, b"seam", signature)
    };
    match scenario.as_str() {
        "verifier" | "marker" => {
            let (key, signature) = signed();
            assert!(verify(&key, &signature), "a good signature verifies");
            inject(Some(Fault::VerifierPanic));
            let refused = !verify(&key, &signature);
            inject(None);
            println!(
                "panic seam {scenario}: refused={refused} panics={} disagreements={}",
                mldsa::verifier_panics(),
                mldsa::disagreements()
            );
            if scenario == "marker" {
                panic!("a panic outside the dispatch, after a caught one");
            }
        }
        "cross-check" => {
            let (key, signature) = signed();
            inject(Some(Fault::CrossCheckPanic));
            let accepted = verify(&key, &signature);
            inject(None);
            println!(
                "panic seam {scenario}: accepted={accepted} panics={} disagreements={}",
                mldsa::verifier_panics(),
                mldsa::disagreements()
            );
        }
        "outside" => panic!("a panic outside the dispatch"),
        "thread" => {
            let _ = std::thread::spawn(|| panic!("a panic on an unrelated thread")).join();
            std::thread::sleep(std::time::Duration::from_secs(30));
        }
        other => panic!("no panic scenario {other}"),
    }
    println!("panic seam {scenario}: survived");
    // The logger writes through a queue that a process::exit does not drain: give it the time to
    // write what the scenario logged before the process ends.
    std::thread::sleep(std::time::Duration::from_millis(500));
    std::process::exit(0);
}
