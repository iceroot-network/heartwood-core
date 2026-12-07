//! ML-DSA-65 (FIPS 204): its key, seed and signature types, its two backends, the one verifier
//! that decides and the cross-check, and the start-up self-test.
//!
//! - The RustCrypto `ml-dsa` crate is the authoritative verifier on every target, with no
//!   run-time dispatch; it signs only on WebAssembly and under the test seam
//!   `mldsa-deterministic`.
//! - aws-lc-rs signs (hedged) on every other target and cross-checks signatures the authoritative
//!   verifier accepted. It never decides: a disagreement moves [`disagreements`], is reported to
//!   the event sink if one is installed ([`set_event_sink`]), and a rejected input never reaches
//!   it. What the node does about a nonzero count (halt, alert, an exported metric) is not
//!   decided here.
//! - `verify_recorded` (test and `difftest` builds only) calls both backends on every input,
//!   rejected and malformed ones included, and returns each verdict.
//!
//! - The dispatch [`verify`] is the one function in which the authoritative verifier decides; a
//!   panic inside it is an invalid signature (effective under unwinding), moves
//!   [`verifier_panics`] and is reported to the event sink. [`install_abort_hook`] makes every
//!   panic outside the dispatch end the process; the roles install it once their self-test has
//!   passed.
//! - [`verify`] fails closed: until [`selftest::run`] has passed in this process it refuses every
//!   signature (and says so once through the event sink), so a role that skipped the start-up
//!   self-test cannot accept anything. The test seams that bypass the self-test say so explicitly
//!   (`assume_self_test_passed`).
//! - Signing at this layer can run before the self-test, including during the self-test itself.
//!   Node roles run the start-up self-test before using their keys.
//!
//! Only this module calls the backends, and no type of either library appears outside them.

use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::errors::SigError;
use crate::sig::SchemeId;

#[cfg(not(target_arch = "wasm32"))]
mod backend_awslc;
mod backend_rustcrypto;
pub mod selftest;
mod types;

pub use self::types::{AnyPublicKey, AnySignature, MlDsaSeed, PUBLIC_KEY_LEN, SIGNATURE_LEN};

/// The verdicts of both backends on one input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdicts {
    /// The authoritative verifier's verdict.
    pub authoritative: bool,
    /// The cross-check's own verdict, when it ran.
    pub cross_check: Option<bool>,
}

/// When the cross-check runs. It runs only after the authoritative verifier accepted, and never
/// changes a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrossCheckPolicy {
    /// Accepted transaction witnesses: the share that is cross-checked.
    pub transactions: Sampling,
    /// Accepted consensus objects (blocks and the proofs they carry): every one.
    pub consensus_objects: AfterAccept,
}

/// Every `every`-th accepted input, counted by a process-wide counter of accepted transactions
/// (never by randomness); 1 checks every input and 0 none. A single thread sees the same
/// cross-checks on every replay; with several threads which transaction is the n-th depends on how
/// they interleave. The verdict never depends on it: the cross-check only reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sampling {
    /// The period of the counter.
    pub every: u32,
}

/// Every accepted input is cross-checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AfterAccept;

/// Which kind of accepted input the cross-check policy applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    /// A transaction witness: cross-checked by the policy's sampling.
    Transaction,
    /// A block or a proof a block carries: always cross-checked.
    ConsensusObject,
    /// A signature of a transport handshake (a peer's CertificateVerify): the authoritative
    /// verifier decides and the cross-check is not run. It takes no part in the sampling of
    /// transactions and does not move the counter that sampling uses, so a peer that completes
    /// handshakes cannot shift which transactions are cross-checked.
    Handshake,
    /// A signature of a validator's attestation of its consensus key: the authoritative verifier
    /// decides and the cross-check is not run (not sampled at a rate of its own either). It takes
    /// no part in the sampling of transactions and does not move the counter that sampling uses,
    /// so attestations a peer relays cannot shift which transactions are cross-checked.
    Attestation,
}

/// The cross-check's disagreements with the authoritative verifier since the process started.
static DISAGREEMENTS: AtomicU64 = AtomicU64::new(0);

/// The panics of the authoritative verifier or the cross-check inside the dispatch since the
/// process started; each was counted as an invalid signature (or, for the cross-check, as a
/// disagreement).
static VERIFIER_PANICS: AtomicU64 = AtomicU64::new(0);

/// The accepted transaction witnesses the dispatch has seen: the sampling counter.
static ACCEPTED_TRANSACTIONS: AtomicU64 = AtomicU64::new(0);

/// Whether the start-up self-test has passed in this process; [`verify`] refuses everything until
/// it has.
static SELF_TEST_PASSED: AtomicBool = AtomicBool::new(false);

/// The verifications [`verify`] refused because the self-test had not passed.
static REFUSED_UNTESTED: AtomicU64 = AtomicU64::new(0);

/// The signatures [`sign_hedged`] discarded because they did not verify.
static SIGNING_FAULTS: AtomicU64 = AtomicU64::new(0);

/// What happened to the verifier path that a node should hear about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// The cross-check disagreed with the authoritative verifier on an accepted input, or panicked
    /// (`panicked`); the verdict stood.
    Disagreement {
        /// Whether the cross-check panicked instead of returning a verdict.
        panicked: bool,
    },
    /// The authoritative verifier panicked; the signature was refused.
    VerifierPanic,
    /// [`verify`] was called before the self-test passed and refused the signature. Reported once.
    SelfTestMissing,
    /// A signature the signer made did not verify under the authoritative verifier and was
    /// discarded (a fault in the signer or the hardware); the signing call failed.
    SigningFault,
}

/// The counters of the verifier path since the process started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Health {
    /// The cross-check's disagreements, panics of the cross-check included.
    pub disagreements: u64,
    /// The authoritative verifier's panics.
    pub verifier_panics: u64,
    /// The verifications refused because the self-test had not passed.
    pub refused_before_self_test: u64,
    /// The signatures discarded because they did not verify right after they were made.
    pub signing_faults: u64,
}

/// The function that hears of [`Event`]s, with the counters after the event.
type EventSink = fn(Event, Health);

/// The installed sink; the first installation wins.
static EVENT_SINK: OnceLock<EventSink> = OnceLock::new();

/// Install the function that hears of disagreements, caught panics and a missing self-test. The
/// first installation wins and later ones are ignored (it returns whether this one took). The
/// sink runs on the thread that verified, outside the verdict: a panic in it is caught and
/// dropped. It must be quick and must not call [`verify`].
pub fn set_event_sink(sink: EventSink) -> bool {
    EVENT_SINK.set(sink).is_ok()
}

/// Whether the start-up self-test has passed in this process, so that [`verify`] decides.
pub fn self_test_has_passed() -> bool {
    SELF_TEST_PASSED.load(Ordering::Acquire)
}

/// The counters of the verifier path.
pub fn health() -> Health {
    Health {
        disagreements: disagreements(),
        verifier_panics: verifier_panics(),
        refused_before_self_test: REFUSED_UNTESTED.load(Ordering::Relaxed),
        signing_faults: SIGNING_FAULTS.load(Ordering::Relaxed),
    }
}

/// Report `event` to the sink, if there is one.
fn report(event: Event) {
    if let Some(sink) = EVENT_SINK.get() {
        let health = health();
        let _ = guarded(|| sink(event, health));
    }
}

/// Record that the self-test passed in this process: [`verify`] then decides. Only
/// [`selftest::run`] calls it.
fn self_test_passed() {
    SELF_TEST_PASSED.store(true, Ordering::Release);
}

/// Declare the self-test passed without running it, for the test seams that call [`verify`] on
/// their own (the panic scenarios of the difftest build, tests of the dispatch itself); a release
/// build does not have it.
#[cfg(any(test, feature = "difftest"))]
pub fn assume_self_test_passed() {
    self_test_passed();
}

thread_local! {
    /// Set while this thread is inside the dispatch's guarded calls; the abort hook reads it.
    static IN_DISPATCH: Cell<bool> = const { Cell::new(false) };
}

/// The cross-check's disagreements with the authoritative verifier since the process started.
pub fn disagreements() -> u64 {
    DISAGREEMENTS.load(Ordering::Relaxed)
}

/// The panics inside the dispatch since the process started.
pub fn verifier_panics() -> u64 {
    VERIFIER_PANICS.load(Ordering::Relaxed)
}

/// Marks this thread as inside the dispatch, and clears the mark when dropped, caught panic or not.
struct Marker(bool);

impl Marker {
    fn enter() -> Marker {
        Marker(
            IN_DISPATCH
                .try_with(|inside| inside.replace(true))
                .unwrap_or(false),
        )
    }
}

impl Drop for Marker {
    fn drop(&mut self) {
        let _ = IN_DISPATCH.try_with(|inside| inside.set(self.0));
    }
}

/// Whether this thread is inside the dispatch.
fn in_dispatch() -> bool {
    IN_DISPATCH.try_with(Cell::get).unwrap_or(false)
}

/// Run `call` with the mark set and a panic caught: `None` when it panicked. Under `panic =
/// "abort"` nothing unwinds, so a panic ends the process before this returns.
fn guarded<T>(call: impl FnOnce() -> T) -> Option<T> {
    let _marker = Marker::enter();
    catch_unwind(AssertUnwindSafe(call)).ok()
}

/// Make every panic outside the dispatch end the process, after the previous hook has reported it.
/// A panic inside the dispatch, on the thread that is in it, is left to the guard. Written and
/// tested here; the node's composition root installs it once release builds unwind.
pub fn install_abort_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        previous(info);
        if !in_dispatch() {
            std::process::abort();
        }
    }));
}

/// What the dispatch decided about one input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// The authoritative verifier accepted the signature.
    Accepted,
    /// The signature is not valid for the key and message (or the key or signature is not of this
    /// scheme): the fault of whoever made the input.
    Rejected,
    /// The verifier could not judge here: the self-test has not passed in this process, or the
    /// verifier panicked. Neither says anything about the input.
    Unavailable,
}

/// Whether `signature` signs `message` for `key` (the empty context): the one verification path of
/// a product. The authoritative verifier decides, and a panic in it is an invalid signature. After
/// it accepted, the cross-check runs as `policy` says for `kind`; it never changes the verdict,
/// and a rejected input never reaches it. A key or signature that is not of this scheme verifies
/// nothing, and nothing verifies until the self-test has passed in this process.
pub fn verify(
    policy: &CrossCheckPolicy,
    kind: InputKind,
    key: &AnyPublicKey,
    message: &[u8],
    signature: &AnySignature,
) -> bool {
    verify_outcome(policy, kind, key, message, signature) == VerifyOutcome::Accepted
}

/// [`verify`], telling a verifier that could not judge ([`VerifyOutcome::Unavailable`]: the
/// self-test has not passed, or the verifier panicked) from a signature that is not valid. A
/// caller that blames the sender of a bad signature uses this one, so that a fault of this node is
/// never put on a peer.
pub fn verify_outcome(
    policy: &CrossCheckPolicy,
    kind: InputKind,
    key: &AnyPublicKey,
    message: &[u8],
    signature: &AnySignature,
) -> VerifyOutcome {
    if key.scheme() != SchemeId::MlDsa65 || signature.scheme() != SchemeId::MlDsa65 {
        return VerifyOutcome::Rejected;
    }
    if !SELF_TEST_PASSED.load(Ordering::Acquire) {
        if REFUSED_UNTESTED.fetch_add(1, Ordering::Relaxed) == 0 {
            report(Event::SelfTestMissing);
        }
        return VerifyOutcome::Unavailable;
    }
    let (Ok(key), Ok(signature)) = (
        <&[u8; PUBLIC_KEY_LEN]>::try_from(key.as_bytes()),
        <&[u8; SIGNATURE_LEN]>::try_from(signature.as_bytes()),
    ) else {
        return VerifyOutcome::Rejected;
    };
    let accepted = match guarded(|| {
        seam::before_authoritative();
        backend_rustcrypto::verify(key, message, signature)
    }) {
        Some(verdict) => verdict,
        None => {
            VERIFIER_PANICS.fetch_add(1, Ordering::Relaxed);
            report(Event::VerifierPanic);
            return VerifyOutcome::Unavailable;
        }
    };
    if !accepted {
        return VerifyOutcome::Rejected;
    }
    if cross_check_due(policy, kind) {
        cross_check(key, message, signature);
    }
    VerifyOutcome::Accepted
}

/// Whether the cross-check is due for one accepted input of `kind`. Sampling counts accepted
/// transactions only, in a process-wide counter (see [`Sampling`]); a period of 0 never checks. A
/// handshake or attestation signature is never checked and never counted.
fn cross_check_due(policy: &CrossCheckPolicy, kind: InputKind) -> bool {
    match kind {
        InputKind::Handshake | InputKind::Attestation => false,
        InputKind::ConsensusObject => {
            let AfterAccept = policy.consensus_objects;
            true
        }
        InputKind::Transaction => {
            let seen = ACCEPTED_TRANSACTIONS.fetch_add(1, Ordering::Relaxed);
            match u64::from(policy.transactions.every) {
                0 => false,
                every => seen.is_multiple_of(every),
            }
        }
    }
}

/// The cross-check on an input the authoritative verifier accepted: a rejection, or a panic,
/// moves the disagreement counter. The verdict is not touched.
#[cfg(not(target_arch = "wasm32"))]
fn cross_check(key: &[u8; PUBLIC_KEY_LEN], message: &[u8], signature: &[u8; SIGNATURE_LEN]) {
    let agreed = guarded(|| {
        seam::before_cross_check();
        seam::flip_cross_check(backend_awslc::verify(key, message, signature))
    });
    if agreed != Some(true) {
        DISAGREEMENTS.fetch_add(1, Ordering::Relaxed);
        report(Event::Disagreement {
            panicked: agreed.is_none(),
        });
    }
}

/// WebAssembly has no second library: nothing to cross-check with.
#[cfg(target_arch = "wasm32")]
fn cross_check(key: &[u8; PUBLIC_KEY_LEN], message: &[u8], signature: &[u8; SIGNATURE_LEN]) {
    let _ = (key, message, signature);
}

/// The library that signs on this target: aws-lc-rs on every target but WebAssembly, where it is
/// not built and RustCrypto's `ml-dsa` signs.
pub fn signer() -> &'static str {
    if cfg!(target_arch = "wasm32") {
        "rustcrypto"
    } else {
        "aws-lc-rs"
    }
}

/// A hedged signature of `message` (empty context) by `seed`, made by the library [`signer`] names
/// and verified at once by the authoritative verifier (the usual defence against a fault in the
/// signer or the hardware): a signature that does not verify is discarded, counted, reported to the
/// event sink and returned as [`SigError::SigningFailed`]. The check calls the backend directly.
/// It leaves the verification counters alone and can run before the self-test has passed.
pub fn sign_hedged(seed: &MlDsaSeed, message: &[u8]) -> Result<AnySignature, SigError> {
    seam::count_sign();
    #[cfg(not(target_arch = "wasm32"))]
    let made = backend_awslc::sign_hedged(seed.expose(), message);
    #[cfg(target_arch = "wasm32")]
    let made = backend_rustcrypto::sign_hedged(seed.expose(), message);
    let mut made = made.ok_or(SigError::SigningFailed)?;
    seam::corrupt_signature(&mut made);
    let key = seed.public_key();
    let verified = <&[u8; PUBLIC_KEY_LEN]>::try_from(key.as_bytes())
        .ok()
        .and_then(|key| guarded(|| backend_rustcrypto::verify(key, message, &made)))
        == Some(true);
    if !verified {
        SIGNING_FAULTS.fetch_add(1, Ordering::Relaxed);
        report(Event::SigningFault);
        return Err(SigError::SigningFailed);
    }
    AnySignature::from_bytes(SchemeId::MlDsa65, &made)
}

/// The deterministic signature of `message` under `context` (at most 255 bytes) by `seed`: the
/// test seam for known-answer tests and reproducible vectors; a release build does not have it.
#[cfg(feature = "mldsa-deterministic")]
pub fn sign_deterministic(
    seed: &MlDsaSeed,
    context: &[u8],
    message: &[u8],
) -> Result<AnySignature, SigError> {
    let made = backend_rustcrypto::sign_deterministic(seed.expose(), context, message);
    AnySignature::from_bytes(SchemeId::MlDsa65, &made.ok_or(SigError::SigningFailed)?)
}

/// Both backends' verdicts on one input, rejected and malformed ones included, for the
/// differential tools and tests; a release build does not have it. Its calls are counted apart
/// from the dispatch's, and it never touches the disagreement counter: the caller compares.
#[cfg(any(test, feature = "difftest"))]
pub fn verify_recorded(
    public_key: &[u8; PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Verdicts {
    seam::count(|counts| counts.recorded_authoritative += 1);
    let authoritative = backend_rustcrypto::verify(public_key, message, signature);
    #[cfg(not(target_arch = "wasm32"))]
    let cross_check = {
        seam::count(|counts| counts.recorded_cross_check += 1);
        Some(seam::flip_recorded_cross_check(backend_awslc::verify(
            public_key, message, signature,
        )))
    };
    #[cfg(target_arch = "wasm32")]
    let cross_check = None;
    Verdicts {
        authoritative,
        cross_check,
    }
}

/// The public key of `seed` as aws-lc-rs derives it, for the differential tools; a release build
/// does not have it.
#[cfg(all(any(test, feature = "difftest"), not(target_arch = "wasm32")))]
pub fn public_key_by_cross_check(seed: &MlDsaSeed) -> Option<AnyPublicKey> {
    let bytes = backend_awslc::public_key(seed.expose())?;
    AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).ok()
}

#[cfg(any(test, feature = "difftest"))]
pub use self::seam::*;

/// The test seams of the dispatch: call counters per path and faults to inject, all per thread so
/// that parallel tests do not see each other. Compiled to nothing in a release build.
mod seam {
    #[cfg(any(test, feature = "difftest"))]
    use std::cell::Cell;

    /// How many times each path called a library, on this thread.
    #[cfg(any(test, feature = "difftest"))]
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct CallCounts {
        /// The dispatch's calls to the authoritative verifier.
        pub dispatch_authoritative: u64,
        /// The dispatch's calls to the cross-check.
        pub dispatch_cross_check: u64,
        /// `verify_recorded`'s calls to the authoritative verifier.
        pub recorded_authoritative: u64,
        /// `verify_recorded`'s calls to the cross-check.
        pub recorded_cross_check: u64,
        /// The hedged signatures requested.
        pub signatures: u64,
        /// The self-test's calls to the authoritative verifier.
        pub selftest_authoritative: u64,
        /// The self-test's calls to the cross-check.
        pub selftest_cross_check: u64,
        /// The public keys derived from a seed (FIPS 204 KeyGen_internal): a key given to the seed
        /// beforehand is not derived again.
        pub derivations: u64,
    }

    /// A fault the dispatch's next verification on this thread suffers.
    #[cfg(any(test, feature = "difftest"))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Fault {
        /// The authoritative verifier panics.
        VerifierPanic,
        /// The cross-check panics.
        CrossCheckPanic,
        /// The cross-check says the opposite of what the library said.
        CrossCheckFlips,
        /// The same, in `verify_recorded` only: it shows that the recorded cross-check verdict is
        /// the library's own and not a copy of the authoritative one.
        RecordedCrossCheckFlips,
        /// The signer's next signature has one bit changed, as a fault in the signer would.
        CorruptSignature,
    }

    #[cfg(any(test, feature = "difftest"))]
    thread_local! {
        static COUNTS: Cell<CallCounts> = const { Cell::new(CallCounts {
            dispatch_authoritative: 0,
            dispatch_cross_check: 0,
            recorded_authoritative: 0,
            recorded_cross_check: 0,
            signatures: 0,
            selftest_authoritative: 0,
            selftest_cross_check: 0,
            derivations: 0,
        }) };
        static FAULT: Cell<Option<Fault>> = const { Cell::new(None) };
    }

    /// This thread's call counts.
    #[cfg(any(test, feature = "difftest"))]
    pub fn call_counts() -> CallCounts {
        COUNTS.with(Cell::get)
    }

    /// Zero this thread's call counts.
    #[cfg(any(test, feature = "difftest"))]
    pub fn reset_call_counts() {
        COUNTS.with(|counts| counts.set(CallCounts::default()));
    }

    /// Set (or, with `None`, clear) the fault of this thread's dispatch calls.
    #[cfg(any(test, feature = "difftest"))]
    pub fn inject(fault: Option<Fault>) {
        FAULT.with(|slot| slot.set(fault));
    }

    /// Restart the sampling counter of accepted transactions, so a test sees the same cross-checks
    /// whatever ran before it.
    #[cfg(any(test, feature = "difftest"))]
    pub fn reset_sampling() {
        super::ACCEPTED_TRANSACTIONS.store(0, std::sync::atomic::Ordering::Relaxed);
    }

    /// The value of the sampling counter of accepted transactions.
    #[cfg(any(test, feature = "difftest"))]
    pub fn accepted_transactions() -> u64 {
        super::ACCEPTED_TRANSACTIONS.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(any(test, feature = "difftest"))]
    pub(super) fn count(update: impl FnOnce(&mut CallCounts)) {
        COUNTS.with(|counts| {
            let mut value = counts.get();
            update(&mut value);
            counts.set(value);
        });
    }

    #[cfg(any(test, feature = "difftest"))]
    #[allow(clippy::panic)]
    pub(super) fn before_authoritative() {
        count(|counts| counts.dispatch_authoritative += 1);
        if FAULT.with(Cell::get) == Some(Fault::VerifierPanic) {
            panic!("injected verifier panic");
        }
    }

    #[cfg(any(test, feature = "difftest"))]
    #[allow(clippy::panic)]
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn before_cross_check() {
        count(|counts| counts.dispatch_cross_check += 1);
        if FAULT.with(Cell::get) == Some(Fault::CrossCheckPanic) {
            panic!("injected cross-check panic");
        }
    }

    #[cfg(any(test, feature = "difftest"))]
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn flip_cross_check(verdict: bool) -> bool {
        if FAULT.with(Cell::get) == Some(Fault::CrossCheckFlips) {
            !verdict
        } else {
            verdict
        }
    }

    #[cfg(any(test, feature = "difftest"))]
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn flip_recorded_cross_check(verdict: bool) -> bool {
        if FAULT.with(Cell::get) == Some(Fault::RecordedCrossCheckFlips) {
            !verdict
        } else {
            verdict
        }
    }

    #[cfg(any(test, feature = "difftest"))]
    pub(super) fn count_sign() {
        count(|counts| counts.signatures += 1);
    }

    #[cfg(any(test, feature = "difftest"))]
    pub(super) fn count_derivation() {
        count(|counts| counts.derivations += 1);
    }

    #[cfg(any(test, feature = "difftest"))]
    pub(super) fn corrupt_signature(signature: &mut [u8]) {
        if FAULT.with(Cell::get) == Some(Fault::CorruptSignature)
            && let Some(byte) = signature.get_mut(100)
        {
            *byte ^= 1;
        }
    }

    #[cfg(any(test, feature = "difftest"))]
    pub(super) fn count_selftest(cross_check: bool) {
        count(|counts| {
            if cross_check {
                counts.selftest_cross_check += 1;
            } else {
                counts.selftest_authoritative += 1;
            }
        });
    }

    #[cfg(not(any(test, feature = "difftest")))]
    pub(super) fn before_authoritative() {}

    #[cfg(not(any(test, feature = "difftest")))]
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn before_cross_check() {}

    #[cfg(not(any(test, feature = "difftest")))]
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn flip_cross_check(verdict: bool) -> bool {
        verdict
    }

    #[cfg(not(any(test, feature = "difftest")))]
    pub(super) fn count_sign() {}

    #[cfg(not(any(test, feature = "difftest")))]
    pub(super) fn count_derivation() {}

    #[cfg(not(any(test, feature = "difftest")))]
    pub(super) fn corrupt_signature(_signature: &mut [u8]) {}

    #[cfg(not(any(test, feature = "difftest")))]
    pub(super) fn count_selftest(_cross_check: bool) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;
    use std::sync::Mutex;
    use zeroize::Zeroizing;

    const EVERY: CrossCheckPolicy = CrossCheckPolicy {
        transactions: Sampling { every: 1 },
        consensus_objects: AfterAccept,
    };

    /// Tests that move or read the process-wide sampling counter take turns.
    static SAMPLING: Mutex<()> = Mutex::new(());

    /// A key and its signature of `message`, without touching the self-test flag.
    fn pair(tag: u8, message: &[u8]) -> (AnyPublicKey, AnySignature) {
        let seed = MlDsaSeed::from_bytes(Zeroizing::new([tag; 32]));
        let signature = sign_hedged(&seed, message).unwrap();
        (seed.public_key(), signature)
    }

    /// The same, for the tests of the dispatch itself, which declare the self-test passed (the
    /// tests of that flag use [`pair`] and a child process of their own).
    fn signed(tag: u8, message: &[u8]) -> (AnyPublicKey, AnySignature) {
        assume_self_test_passed();
        pair(tag, message)
    }

    fn corrupt(signature: &AnySignature) -> AnySignature {
        let mut bytes = signature.as_bytes().to_vec();
        bytes[100] ^= 1;
        AnySignature::from_bytes(SchemeId::MlDsa65, &bytes).unwrap()
    }

    #[test]
    fn an_accepted_consensus_object_is_always_cross_checked_and_the_verdict_is_true() {
        let (key, signature) = signed(1, b"block");
        reset_call_counts();
        let before = disagreements();
        for _ in 0..3 {
            assert!(verify(
                &EVERY,
                InputKind::ConsensusObject,
                &key,
                b"block",
                &signature
            ));
        }
        let counts = call_counts();
        assert_eq!(
            (counts.dispatch_authoritative, counts.dispatch_cross_check),
            (3, 3)
        );
        assert_eq!(
            (counts.recorded_authoritative, counts.recorded_cross_check),
            (0, 0)
        );
        assert_eq!(disagreements(), before);
    }

    #[test]
    fn a_rejected_input_never_reaches_the_cross_check() {
        let (key, signature) = signed(2, b"message");
        reset_call_counts();
        assert!(!verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"other",
            &signature
        ));
        assert!(!verify(
            &EVERY,
            InputKind::Transaction,
            &key,
            b"message",
            &corrupt(&signature)
        ));
        let other_key = signed(3, b"message").0;
        assert!(!verify(
            &EVERY,
            InputKind::ConsensusObject,
            &other_key,
            b"message",
            &signature
        ));
        let counts = call_counts();
        assert_eq!(counts.dispatch_authoritative, 3);
        assert_eq!(counts.dispatch_cross_check, 0);
    }

    #[test]
    fn the_cross_check_never_changes_the_verdict_and_a_disagreement_is_counted() {
        // The process-wide disagreement counter moves, so this runs in a child of its own.
        const NAME: &str =
            "mldsa::tests::the_cross_check_never_changes_the_verdict_and_a_disagreement_is_counted";
        if !is_child(NAME) {
            assert_eq!(child(NAME), (Some(0), None));
            return;
        }
        let (key, signature) = signed(4, b"message");
        reset_call_counts();
        inject(Some(Fault::CrossCheckFlips));
        let before = disagreements();
        assert!(verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"message",
            &signature
        ));
        inject(None);
        assert_eq!(disagreements(), before + 1);
        assert_eq!(call_counts().dispatch_cross_check, 1);
        // The flip also leaves a rejection alone: the cross-check is not even asked.
        inject(Some(Fault::CrossCheckFlips));
        assert!(!verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"other",
            &signature
        ));
        inject(None);
        assert_eq!(disagreements(), before + 1);
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn the_recorded_entry_takes_the_cross_checks_own_verdict() {
        // A recorded verdict that were a copy of the authoritative one would hide a disagreement;
        // the recorded flip fault reaches the cross-check's call and nothing else, so it shows the verdict
        // comes from that call.
        let (key, signature) = signed(9, b"message");
        let key: [u8; PUBLIC_KEY_LEN] = key.as_bytes().try_into().unwrap();
        let signature: [u8; SIGNATURE_LEN] = signature.as_bytes().try_into().unwrap();
        let plain = verify_recorded(&key, b"message", &signature);
        assert_eq!((plain.authoritative, plain.cross_check), (true, Some(true)));
        inject(Some(Fault::RecordedCrossCheckFlips));
        let flipped = verify_recorded(&key, b"message", &signature);
        inject(None);
        assert_eq!(
            (flipped.authoritative, flipped.cross_check),
            (true, Some(false))
        );
    }

    #[test]
    fn transactions_are_sampled_by_a_counter_that_replays_the_same() {
        let _turn = SAMPLING.lock().unwrap_or_else(|e| e.into_inner());
        let (key, signature) = signed(5, b"tx");
        let policy = CrossCheckPolicy {
            transactions: Sampling { every: 4 },
            consensus_objects: AfterAccept,
        };
        let run = |count: usize| {
            reset_sampling();
            reset_call_counts();
            let mut checked = Vec::new();
            for index in 0..count {
                let before = call_counts().dispatch_cross_check;
                assert!(verify(
                    &policy,
                    InputKind::Transaction,
                    &key,
                    b"tx",
                    &signature
                ));
                checked.push(call_counts().dispatch_cross_check > before);
                // A rejected input does not move the counter.
                assert!(
                    !verify(&policy, InputKind::Transaction, &key, b"no", &signature),
                    "{index}"
                );
            }
            checked
        };
        let first = run(9);
        assert_eq!(first, run(9));
        assert_eq!(
            first,
            [true, false, false, false, true, false, false, false, true]
        );
        // A consensus object does not move it either, and a period of 1 checks every input.
        reset_sampling();
        assert!(verify(
            &policy,
            InputKind::ConsensusObject,
            &key,
            b"tx",
            &signature
        ));
        reset_call_counts();
        assert!(verify(
            &policy,
            InputKind::Transaction,
            &key,
            b"tx",
            &signature
        ));
        assert_eq!(call_counts().dispatch_cross_check, 1);
        reset_sampling();
        reset_call_counts();
        let never = CrossCheckPolicy {
            transactions: Sampling { every: 0 },
            consensus_objects: AfterAccept,
        };
        assert!(verify(
            &never,
            InputKind::Transaction,
            &key,
            b"tx",
            &signature
        ));
        assert_eq!(call_counts().dispatch_cross_check, 0);
    }

    #[test]
    fn a_handshake_signature_is_never_cross_checked_and_never_moves_the_sampling() {
        let _turn = SAMPLING.lock().unwrap_or_else(|e| e.into_inner());
        let (key, signature) = signed(5, b"hs");
        let every_other = CrossCheckPolicy {
            transactions: Sampling { every: 2 },
            consensus_objects: AfterAccept,
        };
        reset_sampling();
        reset_call_counts();
        for _ in 0..5 {
            assert!(verify(
                &EVERY,
                InputKind::Handshake,
                &key,
                b"hs",
                &signature
            ));
        }
        // The authoritative verifier ran each time; no cross-check ran, and the counter stayed.
        assert_eq!(call_counts().dispatch_authoritative, 5);
        assert_eq!(call_counts().dispatch_cross_check, 0);
        assert_eq!(accepted_transactions(), 0);
        // The transactions that follow are sampled as if no handshake had happened.
        let mut checked = Vec::new();
        for _ in 0..4 {
            let before = call_counts().dispatch_cross_check;
            assert!(verify(
                &every_other,
                InputKind::Transaction,
                &key,
                b"hs",
                &signature
            ));
            assert!(verify(
                &every_other,
                InputKind::Handshake,
                &key,
                b"hs",
                &signature
            ));
            checked.push(call_counts().dispatch_cross_check > before);
        }
        assert_eq!(checked, [true, false, true, false]);
        assert_eq!(accepted_transactions(), 4);
    }

    #[test]
    fn an_attestation_signature_is_never_cross_checked_and_never_moves_the_sampling() {
        let _turn = SAMPLING.lock().unwrap_or_else(|e| e.into_inner());
        let (key, signature) = signed(5, b"at");
        let every_other = CrossCheckPolicy {
            transactions: Sampling { every: 2 },
            consensus_objects: AfterAccept,
        };
        reset_sampling();
        reset_call_counts();
        for _ in 0..5 {
            assert!(verify(
                &EVERY,
                InputKind::Attestation,
                &key,
                b"at",
                &signature
            ));
        }
        // The authoritative verifier ran each time; no cross-check ran, and the counter stayed.
        assert_eq!(call_counts().dispatch_authoritative, 5);
        assert_eq!(call_counts().dispatch_cross_check, 0);
        assert_eq!(accepted_transactions(), 0);
        // The transactions that follow are sampled as if no attestation had been verified.
        let mut checked = Vec::new();
        for _ in 0..4 {
            let before = call_counts().dispatch_cross_check;
            assert!(verify(
                &every_other,
                InputKind::Transaction,
                &key,
                b"at",
                &signature
            ));
            assert!(verify(
                &every_other,
                InputKind::Attestation,
                &key,
                b"at",
                &signature
            ));
            checked.push(call_counts().dispatch_cross_check > before);
        }
        assert_eq!(checked, [true, false, true, false]);
        assert_eq!(accepted_transactions(), 4);
    }

    #[test]
    fn verify_recorded_calls_both_backends_on_every_input_and_reports_each_verdict() {
        let (key, signature) = signed(6, b"message");
        let key: &[u8; PUBLIC_KEY_LEN] = key.as_bytes().try_into().unwrap();
        let signature: &[u8; SIGNATURE_LEN] = signature.as_bytes().try_into().unwrap();
        reset_call_counts();
        assert_eq!(
            verify_recorded(key, b"message", signature),
            Verdicts {
                authoritative: true,
                cross_check: Some(true)
            }
        );
        // Rejected, malformed and weak-key inputs are all handed to both libraries.
        assert_eq!(
            verify_recorded(key, b"other", signature),
            Verdicts {
                authoritative: false,
                cross_check: Some(false)
            }
        );
        let zero_signature = [0u8; SIGNATURE_LEN];
        let mut weak_key = [0u8; PUBLIC_KEY_LEN];
        weak_key[..32].fill(9);
        let verdicts = verify_recorded(&weak_key, b"x", &zero_signature);
        assert!(!verdicts.authoritative);
        assert!(verdicts.cross_check.is_some());
        let counts = call_counts();
        assert_eq!(
            (counts.recorded_authoritative, counts.recorded_cross_check),
            (3, 3)
        );
        // Kept apart from the dispatch's counters.
        assert_eq!(
            (counts.dispatch_authoritative, counts.dispatch_cross_check),
            (0, 0)
        );
    }

    #[test]
    fn verify_recorded_reports_the_cross_checks_own_verdict_not_a_copy() {
        // The two libraries disagree on a real input only if one has a bug; what can be shown is
        // that the dispatch's fault seam does not leak into the recorded path.
        let (key, signature) = signed(7, b"message");
        let key: &[u8; PUBLIC_KEY_LEN] = key.as_bytes().try_into().unwrap();
        let signature: &[u8; SIGNATURE_LEN] = signature.as_bytes().try_into().unwrap();
        inject(Some(Fault::CrossCheckFlips));
        let verdicts = verify_recorded(key, b"message", signature);
        inject(None);
        assert_eq!(verdicts.cross_check, Some(true));
    }

    #[test]
    fn the_signer_is_the_one_the_target_names() {
        reset_call_counts();
        let seed = MlDsaSeed::from_bytes(Zeroizing::new([8; 32]));
        let a = sign_hedged(&seed, b"m").unwrap();
        let b = sign_hedged(&seed, b"m").unwrap();
        assert_ne!(a, b, "a hedged signature draws fresh randomness");
        assert_eq!(call_counts().signatures, 2);
        if cfg!(target_arch = "wasm32") {
            assert_eq!(signer(), "rustcrypto");
        } else {
            assert_eq!(signer(), "aws-lc-rs");
        }
        let key = seed.public_key();
        assume_self_test_passed();
        assert!(verify(&EVERY, InputKind::ConsensusObject, &key, b"m", &a));
        assert!(verify(&EVERY, InputKind::ConsensusObject, &key, b"m", &b));
    }

    #[test]
    fn a_key_of_another_scheme_or_a_foreign_signature_verifies_nothing() {
        let (key, signature) = signed(9, b"m");
        assert!(verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"m",
            &signature
        ));
        reset_call_counts();
        assert!(!verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"m",
            &AnySignature::from_bytes(SchemeId::MlDsa65, &[0u8; SIGNATURE_LEN]).unwrap()
        ));
        assert_eq!(call_counts().dispatch_cross_check, 0);
    }

    #[test]
    fn verify_refuses_every_signature_until_the_self_test_has_passed() {
        // The process-wide flag is read by every other test, so this runs in a child of its own.
        const NAME: &str =
            "mldsa::tests::verify_refuses_every_signature_until_the_self_test_has_passed";
        if !is_child(NAME) {
            assert_eq!(child(NAME), (Some(0), None));
            return;
        }
        let (key, signature) = pair(20, b"m");
        reset_call_counts();
        for kind in [InputKind::Transaction, InputKind::ConsensusObject] {
            assert!(!verify(&EVERY, kind, &key, b"m", &signature));
        }
        // Refused before the verifier was asked at all, and said to be unavailable, not invalid.
        assert_eq!(call_counts().dispatch_authoritative, 0);
        assert_eq!(
            verify_outcome(&EVERY, InputKind::ConsensusObject, &key, b"m", &signature),
            VerifyOutcome::Unavailable
        );
        selftest::run().unwrap();
        assert_eq!(
            verify_outcome(&EVERY, InputKind::ConsensusObject, &key, b"m", &signature),
            VerifyOutcome::Accepted
        );
        assert_eq!(
            verify_outcome(&EVERY, InputKind::ConsensusObject, &key, b"n", &signature),
            VerifyOutcome::Rejected
        );
        assert!(verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"m",
            &signature
        ));
        assert!(!verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"n",
            &signature
        ));
    }

    #[test]
    fn the_refusals_before_the_self_test_are_counted_and_reported_once() {
        const NAME: &str =
            "mldsa::tests::the_refusals_before_the_self_test_are_counted_and_reported_once";
        if !is_child(NAME) {
            assert_eq!(child(NAME), (Some(0), None));
            return;
        }
        static HEARD: Mutex<Vec<(Event, Health)>> = Mutex::new(Vec::new());
        assert!(set_event_sink(|event, health| {
            HEARD.lock().unwrap().push((event, health));
        }));
        assert!(!set_event_sink(|_, _| {}), "the first sink stays");
        let (key, signature) = pair(21, b"m");
        for _ in 0..3 {
            assert!(!verify(
                &EVERY,
                InputKind::Transaction,
                &key,
                b"m",
                &signature
            ));
        }
        assert_eq!(health().refused_before_self_test, 3);
        let heard = HEARD.lock().unwrap().clone();
        assert_eq!(heard.len(), 1, "{heard:?}");
        assert_eq!(heard[0].0, Event::SelfTestMissing);
        assert_eq!(heard[0].1.refused_before_self_test, 1);
    }

    #[test]
    fn a_disagreement_and_a_caught_panic_reach_the_event_sink_with_the_counters() {
        const NAME: &str = "mldsa::tests::a_disagreement_and_a_caught_panic_reach_the_event_sink_with_the_counters";
        if !is_child(NAME) {
            assert_eq!(child(NAME), (Some(0), None));
            return;
        }
        static HEARD: Mutex<Vec<(Event, Health)>> = Mutex::new(Vec::new());
        assert!(set_event_sink(|event, health| {
            HEARD.lock().unwrap().push((event, health));
        }));
        let (key, signature) = signed(22, b"m");
        // A plain accept is silent.
        assert!(verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"m",
            &signature
        ));
        assert!(HEARD.lock().unwrap().is_empty());
        // The cross-check says the opposite: the verdict stands, the sink hears of it.
        inject(Some(Fault::CrossCheckFlips));
        assert!(verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"m",
            &signature
        ));
        // The cross-check panics: also a disagreement, and the sink is told it panicked.
        inject(Some(Fault::CrossCheckPanic));
        assert!(verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"m",
            &signature
        ));
        // The verifier panics: the signature is refused.
        inject(Some(Fault::VerifierPanic));
        assert!(!verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"m",
            &signature
        ));
        inject(None);
        let heard = HEARD.lock().unwrap().clone();
        let events: Vec<Event> = heard.iter().map(|(event, _)| *event).collect();
        assert_eq!(
            events,
            [
                Event::Disagreement { panicked: false },
                Event::Disagreement { panicked: true },
                Event::VerifierPanic
            ]
        );
        // Each carries the counters after it: the last has both.
        let last = heard[2].1;
        assert_eq!((last.disagreements, last.verifier_panics), (2, 1));
        assert_eq!(health(), last);
    }

    #[test]
    fn a_sink_that_panics_does_not_change_a_verdict() {
        const NAME: &str = "mldsa::tests::a_sink_that_panics_does_not_change_a_verdict";
        if !is_child(NAME) {
            assert_eq!(child(NAME), (Some(0), None));
            return;
        }
        #[allow(clippy::panic)]
        fn sink(_: Event, _: Health) {
            panic!("a sink that fails");
        }
        assert!(set_event_sink(sink));
        let (key, signature) = signed(23, b"m");
        inject(Some(Fault::CrossCheckFlips));
        assert!(verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"m",
            &signature
        ));
        inject(None);
        assert_eq!(disagreements(), 1);
        assert!(!in_dispatch());
    }

    #[test]
    fn a_signature_that_does_not_verify_when_made_is_discarded_and_counted() {
        let seed = MlDsaSeed::from_bytes(Zeroizing::new([24; 32]));
        let before = health().signing_faults;
        inject(Some(Fault::CorruptSignature));
        let refused = sign_hedged(&seed, b"m");
        inject(None);
        assert_eq!(refused, Err(SigError::SigningFailed));
        assert_eq!(health().signing_faults, before + 1);
        // The next signature is whole, and verifies.
        let signature = sign_hedged(&seed, b"m").unwrap();
        assume_self_test_passed();
        assert!(verify(
            &EVERY,
            InputKind::ConsensusObject,
            &seed.public_key(),
            b"m",
            &signature
        ));
        assert_eq!(health().signing_faults, before + 1);
    }

    // --- Panic guard and hook, in child processes of the unwinding test profile. ---

    /// Run the test `name` again in a child process with the child switch set, and return how it
    /// ended: (exit code, signal). The child must have run exactly that one test: a name that
    /// matches nothing would exit 0 having run nothing, so the output is checked first.
    fn child(name: &str) -> (Option<i32>, Option<i32>) {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env("HW_MLDSA_CHILD", name)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("running 1 test\n"),
            "the child ran no single test named {name}:\n{stdout}"
        );
        let (code, signal) = (output.status.code(), output.status.signal());
        if code == Some(0) {
            assert!(
                stdout.contains("test result: ok. 1 passed; 0 failed"),
                "the child did not report its test as passed:\n{stdout}"
            );
        }
        (code, signal)
    }

    fn is_child(name: &str) -> bool {
        std::env::var("HW_MLDSA_CHILD").is_ok_and(|value| value == name)
    }

    const SIGABRT: i32 = 6;

    #[test]
    fn a_verifier_panic_is_an_invalid_signature_and_moves_the_alert_counter() {
        const NAME: &str =
            "mldsa::tests::a_verifier_panic_is_an_invalid_signature_and_moves_the_alert_counter";
        if !is_child(NAME) {
            assert_eq!(child(NAME), (Some(0), None));
            return;
        }
        let (key, signature) = signed(10, b"m");
        assert!(verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"m",
            &signature
        ));
        let (panics, disagreed) = (verifier_panics(), disagreements());
        inject(Some(Fault::VerifierPanic));
        reset_call_counts();
        assert!(!verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"m",
            &signature
        ));
        assert_eq!(
            verify_outcome(&EVERY, InputKind::ConsensusObject, &key, b"m", &signature),
            VerifyOutcome::Unavailable
        );
        inject(None);
        assert_eq!(verifier_panics(), panics + 2);
        assert_eq!(disagreements(), disagreed);
        // The panic ended the call before the cross-check, and the mark is cleared.
        assert_eq!(call_counts().dispatch_cross_check, 0);
        assert!(!in_dispatch());
        assert!(verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"m",
            &signature
        ));
    }

    #[test]
    fn a_cross_check_panic_is_a_disagreement_and_the_verdict_stands() {
        const NAME: &str =
            "mldsa::tests::a_cross_check_panic_is_a_disagreement_and_the_verdict_stands";
        if !is_child(NAME) {
            assert_eq!(child(NAME), (Some(0), None));
            return;
        }
        let (key, signature) = signed(11, b"m");
        let (panics, disagreed) = (verifier_panics(), disagreements());
        inject(Some(Fault::CrossCheckPanic));
        assert!(verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"m",
            &signature
        ));
        inject(None);
        assert_eq!(disagreements(), disagreed + 1);
        assert_eq!(verifier_panics(), panics);
        assert!(!in_dispatch());
    }

    #[test]
    fn the_hook_lets_a_panic_inside_the_dispatch_be_caught() {
        const NAME: &str = "mldsa::tests::the_hook_lets_a_panic_inside_the_dispatch_be_caught";
        if !is_child(NAME) {
            assert_eq!(child(NAME), (Some(0), None));
            return;
        }
        install_abort_hook();
        let (key, signature) = signed(12, b"m");
        inject(Some(Fault::VerifierPanic));
        assert!(!verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"m",
            &signature
        ));
        inject(None);
        assert_eq!(verifier_panics(), 1);
    }

    #[test]
    fn the_hook_aborts_on_a_panic_outside_the_dispatch() {
        const NAME: &str = "mldsa::tests::the_hook_aborts_on_a_panic_outside_the_dispatch";
        if !is_child(NAME) {
            assert_eq!(child(NAME), (None, Some(SIGABRT)));
            return;
        }
        install_abort_hook();
        #[allow(clippy::panic)]
        {
            panic!("outside the dispatch");
        }
    }

    #[test]
    fn the_hook_aborts_on_a_panic_on_an_unrelated_thread() {
        const NAME: &str = "mldsa::tests::the_hook_aborts_on_a_panic_on_an_unrelated_thread";
        if !is_child(NAME) {
            assert_eq!(child(NAME), (None, Some(SIGABRT)));
            return;
        }
        install_abort_hook();
        let _ = std::thread::spawn(|| {
            #[allow(clippy::panic)]
            {
                panic!("elsewhere");
            }
        })
        .join();
        // Not reached: the abort comes first.
    }

    #[test]
    fn the_mark_is_cleared_after_a_caught_panic_so_a_later_panic_aborts() {
        const NAME: &str =
            "mldsa::tests::the_mark_is_cleared_after_a_caught_panic_so_a_later_panic_aborts";
        if !is_child(NAME) {
            assert_eq!(child(NAME), (None, Some(SIGABRT)));
            return;
        }
        install_abort_hook();
        let (key, signature) = signed(13, b"m");
        inject(Some(Fault::VerifierPanic));
        assert!(!verify(
            &EVERY,
            InputKind::ConsensusObject,
            &key,
            b"m",
            &signature
        ));
        inject(None);
        assert!(!in_dispatch());
        #[allow(clippy::panic)]
        {
            panic!("after the dispatch");
        }
    }

    #[test]
    fn a_nested_marker_restores_the_mark_of_the_outer_one() {
        assert!(!in_dispatch());
        {
            let _outer = Marker::enter();
            assert!(in_dispatch());
            {
                let _inner = Marker::enter();
                assert!(in_dispatch());
            }
            assert!(in_dispatch());
            assert_eq!(guarded(in_dispatch), Some(true));
            assert!(in_dispatch());
        }
        assert!(!in_dispatch());
    }

    #[test]
    fn a_panic_on_another_thread_while_this_one_is_in_the_dispatch_still_aborts() {
        const NAME: &str = "mldsa::tests::a_panic_on_another_thread_while_this_one_is_in_the_dispatch_still_aborts";
        if !is_child(NAME) {
            assert_eq!(child(NAME), (None, Some(SIGABRT)));
            return;
        }
        install_abort_hook();
        let _marker = Marker::enter();
        let _ = std::thread::spawn(|| {
            #[allow(clippy::panic)]
            {
                panic!("not in the dispatch");
            }
        })
        .join();
    }

    #[test]
    fn a_seed_given_its_public_key_signs_without_deriving_it_again() {
        let known = MlDsaSeed::from_bytes(Zeroizing::new([21; 32])).public_key();
        reset_call_counts();
        // Each signature of a plain seed after the first reuses the key it derived.
        let plain = MlDsaSeed::from_bytes(Zeroizing::new([21; 32]));
        for _ in 0..3 {
            sign_hedged(&plain, b"m").unwrap();
        }
        assert_eq!(call_counts().derivations, 1);
        // A copy that was given the key derives nothing, however many times it signs.
        reset_call_counts();
        for _ in 0..3 {
            let copy = MlDsaSeed::from_bytes(Zeroizing::new([21; 32]))
                .with_known_public_key(known.clone());
            sign_hedged(&copy, b"m").unwrap();
        }
        assert_eq!(call_counts().derivations, 0);
        assert_eq!(call_counts().signatures, 3);
    }
}
