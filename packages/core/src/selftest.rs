//! The start-up self-test of the signature scheme, run in every role (the relay, the forger and the
//! core process) after the logger starts and before any component does: the embedded known
//! answers through both verifiers, the hash known answers, and the process's environment. A
//! failure refuses the start with its reason; a pass logs one line of counts, the Keccak backend
//! and the milliseconds it took (never a key or a signature). Then the panic hook goes in, last:
//! a panic outside the signature dispatch ends the process, as `panic = "abort"` did before the
//! release profile unwound for the dispatch's guard.
//!
//! A disagreement of the cross-check, a caught verifier panic, a signature discarded after it was
//! made and a verification refused for want of a self-test each log one error line, with the
//! counters, from the sink installed here once the self-test has passed. What a node does about a
//! nonzero count (halting, alerting, exporting a metric) is not decided here.
//!
//! Features: `difftest` adds `HEARTWOOD_SELFTEST_VECTORS` (a directory whose `mldsa-selftest.bin`
//! replaces the embedded vectors) and `HEARTWOOD_PANIC_SEAM` (a panic scenario run after the hook
//! is in), for the tests of this module; a release build has neither.

use heartwood_kernel::clock::{Clock, SystemClock};
use heartwood_primitives::mldsa::selftest::{self, SelfTestFailure};
use heartwood_primitives::mldsa::{self, Event, Health};
use thiserror::Error;

/// Variables that change what the signature libraries do; a start with one set is refused.
/// `OPENSSL_ia32cap` masks the CPU features aws-lc-rs chooses its code by, and `SSLKEYLOGFILE`
/// makes the TLS stack write its secrets to a file.
const REFUSED_VARIABLES: [&str; 2] = ["OPENSSL_ia32cap", "SSLKEYLOGFILE"];

/// Why the self-test refused the start.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub(crate) enum Refusal {
    /// A variable that must not be set is set.
    #[error("the self-test refused the start: the variable {0} is set")]
    Variable(&'static str),
    /// A vector or a hash failed.
    #[error("the self-test refused the start: {0}")]
    Failed(#[from] SelfTestFailure),
    /// The replacement vectors cannot be read.
    #[cfg(feature = "difftest")]
    #[error("the self-test refused the start: the vectors of HEARTWOOD_SELFTEST_VECTORS: {0}")]
    Vectors(String),
}

/// The first of the refused variables that `is_set` reports as set.
fn refused_variable(is_set: impl Fn(&str) -> bool) -> Option<&'static str> {
    REFUSED_VARIABLES.into_iter().find(|name| is_set(name))
}

/// The self-test's run, and whether it ran over vectors other than the embedded ones: over the
/// vectors the variable names in a `difftest` build, else the embedded ones. A run over other
/// vectors does not open the signature dispatch.
fn run() -> Result<(selftest::Report, bool), Refusal> {
    #[cfg(feature = "difftest")]
    if let Some(run) = crate::selftest_seams::vectors() {
        return run.map(|report| (report, true));
    }
    Ok((selftest::run()?, false))
}

/// What the node logs when the signature path reports an event.
fn log_event(event: Event, health: Health) {
    let Health {
        disagreements,
        verifier_panics,
        refused_before_self_test,
        signing_faults,
    } = health;
    let what = match event {
        Event::Disagreement { panicked: false } => {
            "the cross-check disagreed with the verifier on an accepted signature; the verdict stands"
        }
        Event::Disagreement { panicked: true } => {
            "the cross-check panicked on an accepted signature; the verdict stands"
        }
        Event::VerifierPanic => "the verifier panicked; the signature was refused",
        Event::SelfTestMissing => {
            "a signature was checked before the self-test passed; every signature is refused until it has"
        }
        Event::SigningFault => {
            "a signature failed its check right after it was made and was discarded"
        }
    };
    heartwood_kernel::error!(
        "Signature path: {what} (totals: {disagreements} disagreements, {verifier_panics} verifier panics, {refused_before_self_test} refused before the self-test, {signing_faults} signing faults)"
    );
}

/// Run the self-test for `role`, log its line, and put the panic hook in. The last thing a role's
/// composition root does before its components start.
pub(crate) fn at_start(role: &str) -> Result<(), Refusal> {
    let clock = SystemClock;
    if let Some(name) = refused_variable(|name| std::env::var_os(name).is_some()) {
        let refusal = Refusal::Variable(name);
        heartwood_kernel::error!("{refusal}");
        return Err(refusal);
    }
    let started = clock.now_ms();
    let (report, replaced) = run().inspect_err(|refusal| heartwood_kernel::error!("{refusal}"))?;
    if replaced {
        heartwood_kernel::warning!(
            "Self-test of the {role} ran over the vectors of HEARTWOOD_SELFTEST_VECTORS, not the embedded set: this is a test build, and signatures are refused unless a test seam declares the self-test passed"
        );
    }
    let report = report.timed(u64::try_from(clock.now_ms() - started).unwrap_or(0));
    let ((a, b), (c, d), (e, f), (g, h)) = (
        report.wycheproof,
        report.cross_check,
        report.keygen,
        report.signing,
    );
    heartwood_kernel::info!(
        "Self-test of the {role} passed: {a}/{b} verifications, {c}/{d} cross-checks, {e}/{f} key generations, {g}/{h} signatures; Keccak {}; signer {}; {} ms",
        report.keccak_backend,
        heartwood_primitives::mldsa::signer(),
        report.millis
    );
    mldsa::set_event_sink(log_event);
    install_abort_hook();
    #[cfg(feature = "difftest")]
    crate::selftest_seams::panic_scenario();
    Ok(())
}

/// Make a panic outside the signature dispatch end the process. Installed again, last, by each
/// role; the binary installs it first of all, for the commands that are not roles.
pub fn install_abort_hook() {
    heartwood_primitives::mldsa::install_abort_hook();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_refused_variable_is_named_and_none_set_is_passed() {
        assert_eq!(refused_variable(|_| false), None);
        assert_eq!(
            refused_variable(|name| name == "SSLKEYLOGFILE"),
            Some("SSLKEYLOGFILE")
        );
        assert_eq!(
            refused_variable(|name| name == "OPENSSL_ia32cap"),
            Some("OPENSSL_ia32cap")
        );
        assert_eq!(refused_variable(|_| true), Some("OPENSSL_ia32cap"));
    }

    #[test]
    fn a_refusal_says_what_was_refused() {
        let text = Refusal::Variable("SSLKEYLOGFILE").to_string();
        assert!(text.contains("SSLKEYLOGFILE") && text.contains("refused the start"));
        let failed = Refusal::Failed(SelfTestFailure::Vector {
            id: "verify-7".into(),
        });
        assert!(failed.to_string().contains("verify-7"));
    }
}
