//! A panic in the signature verifier during a TLS handshake. The primitives crate's dispatch
//! catches it and says the signature is invalid, so the handshake ends with an alert on both sides,
//! the node goes on, and the next handshake works. A panic anywhere else ends the process once the
//! node's hook is installed (children below), and a panic inside the dispatch does not.
//!
//! The panic is injected by the dispatch's own test seam into the verification of an honest
//! peer's signature: no signature here is altered, and no message is made up. Alone in its file,
//! because the count of verifier panics is the process's.

#![cfg(all(feature = "node", feature = "difftest"))]

use std::os::unix::process::ExitStatusExt;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use heartwood_p2p::tls::{self, AnyNode, NodeIdentity, TlsError, TlsProfile};
use heartwood_primitives::mldsa::{self, Fault, MlDsaSeed, inject, verifier_panics};
use zeroize::Zeroizing;

const LIMIT: Duration = Duration::from_secs(10);
const SIGABRT: i32 = 6;

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
}

/// One handshake between `a` (the server) and `b` (the client, pinned to `a`) over an in-memory
/// pair, on this thread: each side's outcome.
async fn handshake(
    a: &NodeIdentity,
    b: &NodeIdentity,
) -> (Result<(), TlsError>, Result<(), TlsError>) {
    let server = Arc::new(TlsProfile::server(a, Arc::new(AnyNode)).expect("a server"));
    let client = Arc::new(TlsProfile::client_pinned(b, a.node_id()).expect("a client"));
    let (near, far) = tokio::io::duplex(256 * 1024);
    let serving = tls::accept(server, far, LIMIT);
    let dialling = tls::connect(client, near, LIMIT);
    let (served, dialled) = tokio::join!(serving, dialling);
    (served.map(|_| ()), dialled.map(|_| ()))
}

#[tokio::test]
async fn a_verifier_panic_in_a_handshake_is_an_invalid_signature_and_the_node_goes_on() {
    mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    let (a, b) = (identity(1), identity(2));
    let before = verifier_panics();

    inject(Some(Fault::VerifierPanic));
    let (served, dialled) = handshake(&a, &b).await;
    inject(None);

    // The dialling side verifies the server's signature first and ends the handshake with an
    // alert; the server hears it. Neither side finished, and nothing unwound past the dispatch.
    assert!(
        matches!(dialled, Err(TlsError::Handshake(_))),
        "the client: {dialled:?}"
    );
    assert!(
        matches!(served, Err(TlsError::Handshake(_))),
        "the server: {served:?}"
    );
    assert!(
        verifier_panics() > before,
        "the dispatch counted the caught panic"
    );

    // The next handshake of the same two nodes is a full one.
    let (served, dialled) = handshake(&a, &b).await;
    assert_eq!((served, dialled), (Ok(()), Ok(())));
}

#[tokio::test]
async fn the_panic_fails_only_the_handshake_it_hit() {
    mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    let (a, b) = (identity(3), identity(4));
    for round in 0..3 {
        inject(Some(Fault::VerifierPanic));
        let (served, dialled) = handshake(&a, &b).await;
        inject(None);
        assert!(served.is_err() && dialled.is_err(), "round {round}");
        let (served, dialled) = handshake(&a, &b).await;
        assert_eq!((served, dialled), (Ok(()), Ok(())), "round {round}");
    }
}

// The children: processes with the node's hook installed.

/// A child that catches a verifier panic inside a handshake and then ends normally.
#[tokio::test]
#[ignore = "run by a_panic_inside_the_dispatch_does_not_end_the_process, as a child process"]
async fn child_catches_a_verifier_panic_with_the_hook_installed() {
    mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    mldsa::install_abort_hook();
    let (a, b) = (identity(5), identity(6));
    inject(Some(Fault::VerifierPanic));
    let (served, dialled) = handshake(&a, &b).await;
    inject(None);
    assert!(served.is_err() && dialled.is_err());
    println!("child: caught, handshake refused");
}

/// A child that panics outside the dispatch with the hook installed: it must not return.
#[test]
#[ignore = "run by a_panic_outside_the_dispatch_ends_the_process, as a child process"]
fn child_panics_outside_the_dispatch_with_the_hook_installed() {
    mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    mldsa::install_abort_hook();
    // The test harness catches an unwinding panic and reports a failure; the hook runs first and
    // ends the process, so nothing below the panic is reached.
    let result = std::panic::catch_unwind(|| {
        let numbers: Vec<u32> = Vec::new();
        numbers[std::hint::black_box(0)]
    });
    println!("child: survived {result:?}");
}

fn run_child(name: &str) -> std::process::Output {
    Command::new(std::env::current_exe().expect("this test"))
        .args([
            "--ignored",
            "--exact",
            name,
            "--nocapture",
            "--test-threads=1",
        ])
        .output()
        .expect("the child runs")
}

#[test]
fn a_panic_inside_the_dispatch_does_not_end_the_process() {
    let output = run_child("child_catches_a_verifier_panic_with_the_hook_installed");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{:?} {text}", output.status);
    assert!(text.contains("child: caught, handshake refused"), "{text}");
}

#[test]
fn a_panic_outside_the_dispatch_ends_the_process() {
    let output = run_child("child_panics_outside_the_dispatch_with_the_hook_installed");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        !output.status.success(),
        "the child must not finish: {text}"
    );
    assert_eq!(output.status.signal(), Some(SIGABRT), "{:?}", output.status);
    assert!(!text.contains("child: survived"), "{text}");
}
