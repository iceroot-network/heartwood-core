//! A child that forks and does not exec reads zeros in place of a secret buffer, and the parent
//! keeps its bytes. One test, Linux only; the fork is made from the only thread that touches
//! memory and the child calls nothing but a comparison and `_exit`.
#![cfg(target_os = "linux")]
#![allow(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use heartwood_memlock::{SecretBuf, failure_count};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{ForkResult, fork};

#[test]
fn a_forked_child_reads_zeros_and_the_parent_keeps_its_bytes() {
    let secret = [0xa7u8; 32];
    let buffer = SecretBuf::from_slice(&secret);
    // A kernel without the advice (before 4.14, a filtering sandbox) reports it; then the child
    // would see the bytes and there is nothing to check.
    if failure_count() > 0 && !buffer.is_locked() {
        return;
    }
    // SAFETY: the test binary has one test, so the harness's other threads only wait; the child
    // reads the buffer and calls `_exit`, which are async-signal-safe and allocate nothing.
    match unsafe { fork() }.unwrap() {
        ForkResult::Child => {
            let zeros = buffer.as_slice().iter().all(|byte| *byte == 0);
            // SAFETY: `_exit` ends the child at once without running destructors.
            unsafe { nix::libc::_exit(if zeros { 0 } else { 3 }) }
        }
        ForkResult::Parent { child } => {
            let status = waitpid(child, None).unwrap();
            assert_eq!(
                status,
                WaitStatus::Exited(child, 0),
                "the child saw the secret"
            );
            assert_eq!(buffer.as_slice(), &secret);
        }
    }
}
