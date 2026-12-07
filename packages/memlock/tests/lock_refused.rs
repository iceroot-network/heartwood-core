//! A system that refuses to lock memory: the buffer works unlocked, nothing is fatal, and the
//! refusal is reported once. One test, because it lowers the process's limit. Unix only.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use heartwood_memlock::{SecretBuf, failure_count, take_failure_note};
use nix::sys::resource::{Resource, getrlimit, setrlimit};

#[test]
fn a_refused_lock_is_not_fatal_is_reported_once_and_the_buffer_still_works() {
    let (_, hard) = getrlimit(Resource::RLIMIT_MEMLOCK).unwrap();
    setrlimit(Resource::RLIMIT_MEMLOCK, 0, hard).unwrap();

    let mut buffer = SecretBuf::with_capacity(32);
    buffer
        .extend_from_slice(b"a secret that must still work")
        .unwrap();
    assert_eq!(buffer.as_slice(), b"a secret that must still work");
    if buffer.is_locked() {
        // A process allowed to lock whatever the limit (CAP_IPC_LOCK, root): nothing was refused.
        assert_eq!(failure_count(), 0);
        assert_eq!(take_failure_note(), None);
        return;
    }

    assert!(failure_count() >= 1);
    let note = take_failure_note().expect("the first refusal is reported");
    assert!(note.contains("could not lock"), "{note}");
    // Once only, however many buffers are refused.
    let more = SecretBuf::from_slice(&[1; 32]);
    assert!(!more.is_locked());
    assert!(failure_count() >= 2);
    assert_eq!(take_failure_note(), None);
}
