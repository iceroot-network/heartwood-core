use std::cell::RefCell;
use std::sync::{Mutex, MutexGuard};

use nix::errno::Errno;

use super::*;

/// The failure counter is the process's: the tests that make buffers take turns, so that one test's
/// refused buffer is not counted in another's before-and-after.
fn serial() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

thread_local! {
    /// For each buffer dropped on this thread, the number of its bytes that were not zero when the
    /// wipe was done (see `Drop for SecretBuf`).
    static DROPPED: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

/// Called by `Drop for SecretBuf` with the whole capacity after the wipe.
pub(super) fn dropped(whole: &[u8]) {
    let left = whole.iter().filter(|byte| **byte != 0).count();
    DROPPED.with(|seen| seen.borrow_mut().push(left));
}

fn unlockable(capacity: usize) -> SecretBuf {
    SecretBuf::build(
        capacity,
        Mapping::new,
        |_| Err(Errno::ENOMEM),
        |mapping| mapping.advise_private(),
    )
}

fn unmappable(capacity: usize) -> SecretBuf {
    SecretBuf::build(
        capacity,
        |_| Err(Errno::ENOMEM),
        |mapping| mapping.lock(),
        |mapping| mapping.advise_private(),
    )
}

#[test]
fn a_new_buffer_is_empty_and_zeroed_and_takes_up_to_its_capacity() {
    let _turn = serial();
    let mut buffer = SecretBuf::with_capacity(4);
    assert!(buffer.is_empty());
    assert_eq!(buffer.capacity(), 4);
    assert_eq!(buffer.whole_mut(), &[0u8; 4]);
    for byte in 1..=4u8 {
        buffer.push(byte).unwrap();
    }
    assert_eq!(buffer.as_slice(), &[1, 2, 3, 4]);
    assert_eq!(buffer.push(5), Err(CapacityError));
    assert_eq!(buffer.extend_from_slice(&[6]), Err(CapacityError));
    // A refused append changes nothing.
    assert_eq!(&*buffer, &[1u8, 2, 3, 4]);
}

#[test]
fn an_append_that_does_not_all_fit_appends_nothing() {
    let _turn = serial();
    let mut buffer = SecretBuf::with_capacity(4);
    buffer.extend_from_slice(&[9, 9]).unwrap();
    assert_eq!(buffer.extend_from_slice(&[1, 2, 3]), Err(CapacityError));
    assert_eq!(buffer.as_slice(), &[9, 9]);
    assert_eq!(buffer.whole_mut(), &[9, 9, 0, 0]);
}

#[test]
fn what_is_taken_off_is_overwritten_in_place() {
    let _turn = serial();
    for mut buffer in [SecretBuf::with_capacity(6), unmappable(6)] {
        buffer.extend_from_slice(&[1, 2, 3, 4, 5, 6]).unwrap();
        assert_eq!(buffer.pop(), Some(6));
        assert_eq!(buffer.whole_mut(), &[1, 2, 3, 4, 5, 0]);
        buffer.truncate(2);
        assert_eq!(buffer.whole_mut(), &[1, 2, 0, 0, 0, 0]);
        buffer.truncate(5);
        assert_eq!(buffer.len(), 2);
        buffer.clear();
        assert!(buffer.is_empty());
        assert_eq!(buffer.whole_mut(), &[0u8; 6]);
        assert_eq!(buffer.pop(), None);
    }
}

#[test]
fn dropping_a_buffer_zeroes_every_byte_before_the_pages_are_given_back() {
    let _turn = serial();
    for mut buffer in [SecretBuf::with_capacity(32), unmappable(32), unlockable(32)] {
        buffer.extend_from_slice(&[0xa5; 32]).unwrap();
        let seen = RefCell::new(Vec::new());
        buffer.release(|whole| seen.borrow_mut().extend_from_slice(whole));
        assert_eq!(*seen.borrow(), vec![0u8; 32]);
        assert!(buffer.is_empty());
        assert!(!buffer.is_locked());
    }
}

#[test]
fn a_buffer_that_could_not_be_locked_works_and_says_so() {
    let _turn = serial();
    let before = failure_count();
    let mut buffer = unlockable(32);
    assert!(!buffer.is_locked());
    assert!(failure_count() > before);
    buffer.extend_from_slice(b"still holds a secret").unwrap();
    assert_eq!(buffer.as_slice(), b"still holds a secret");
    // The clone is a buffer of its own, with the bytes.
    assert_eq!(buffer.clone().as_slice(), buffer.as_slice());
}

#[test]
fn a_buffer_that_could_not_be_mapped_lives_in_the_heap_and_works() {
    let _turn = serial();
    let before = failure_count();
    let mut buffer = unmappable(16);
    assert!(matches!(buffer.store, Store::Heap(_)));
    assert!(!buffer.is_locked());
    assert!(failure_count() > before);
    buffer.extend_from_slice(&[7; 16]).unwrap();
    assert_eq!(buffer.as_slice(), &[7u8; 16]);
}

#[test]
fn a_buffer_of_no_capacity_holds_nothing_and_fails_nothing() {
    let _turn = serial();
    let before = failure_count();
    let mut buffer = SecretBuf::with_capacity(0);
    assert_eq!(failure_count(), before);
    assert!(buffer.is_empty());
    assert_eq!(buffer.push(1), Err(CapacityError));
    assert_eq!(buffer.as_slice(), &[] as &[u8]);
}

#[test]
fn from_slice_and_from_vec_copy_and_the_vector_is_wiped() {
    let _turn = serial();
    let buffer = SecretBuf::from_slice(b"abc");
    assert_eq!(buffer.as_slice(), b"abc");
    assert_eq!(buffer.capacity(), 3);
    let vector = b"secret".to_vec();
    let address = vector.as_ptr();
    let buffer = SecretBuf::from_vec(vector);
    assert_eq!(buffer.as_slice(), b"secret");
    // The vector was moved into the call and wiped there; the buffer's bytes are elsewhere.
    assert_ne!(buffer.as_slice().as_ptr(), address);
}

#[test]
fn a_clone_is_a_buffer_of_its_own_pages() {
    let _turn = serial();
    let mut original = SecretBuf::from_slice(b"seed bytes");
    let copy = original.clone();
    assert_ne!(original.as_slice().as_ptr(), copy.as_slice().as_ptr());
    original.clear();
    assert_eq!(copy.as_slice(), b"seed bytes");
    assert_eq!(copy.capacity(), 10);
}

#[test]
fn debug_shows_neither_the_bytes_nor_their_number() {
    let _turn = serial();
    let buffer = SecretBuf::from_slice(b"hunter2 hunter2");
    let text = format!("{buffer:?}");
    assert_eq!(text, "SecretBuf(..)");
}

#[test]
fn a_refused_advice_is_reported_and_the_buffer_works() {
    let _turn = serial();
    let before = failure_count();
    let mut buffer = SecretBuf::build(
        16,
        Mapping::new,
        |mapping| mapping.lock(),
        |_| Err(Errno::EINVAL),
    );
    assert!(failure_count() > before);
    buffer.extend_from_slice(&[3; 16]).unwrap();
    assert_eq!(buffer.as_slice(), &[3u8; 16]);
}

#[test]
fn a_buffer_that_is_dropped_has_been_wiped_whole_however_it_is_held() {
    let _turn = serial();
    DROPPED.with(|seen| seen.borrow_mut().clear());
    for mut buffer in [SecretBuf::with_capacity(32), unmappable(32), unlockable(32)] {
        buffer.extend_from_slice(&[0xa5; 32]).unwrap();
        // A buffer that was emptied only in part: the rest still holds bytes.
        buffer.truncate(20);
        drop(buffer);
    }
    drop(SecretBuf::from_slice(&[0x5a; 100]));
    // One entry per buffer: the drop ran the wipe and nothing was left.
    DROPPED.with(|seen| assert_eq!(*seen.borrow(), vec![0, 0, 0, 0]));
}

#[test]
fn the_vector_a_secret_is_moved_from_is_wiped_to_its_whole_allocation() {
    let _turn = serial();
    let mut vector = vec![0xc3u8; 40];
    let address = vector.as_ptr();
    let capacity = vector.capacity();
    let buffer = SecretBuf::move_from(&mut vector);
    assert_eq!(buffer.as_slice(), &[0xc3u8; 40]);
    assert!(vector.is_empty());
    assert_eq!(vector.as_ptr(), address);
    // SAFETY: the vector still owns its allocation of `capacity` bytes (it was emptied, not freed
    // or shrunk), and every one of them was initialised (they held the secret before the wipe).
    #[allow(unsafe_code)]
    let whole = unsafe { std::slice::from_raw_parts(address, capacity) };
    assert!(whole.iter().all(|byte| *byte == 0), "{whole:?}");
}
