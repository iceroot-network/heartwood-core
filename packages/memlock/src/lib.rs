//! `heartwood-memlock`: memory for secrets that a node keeps out of swap and out of core files.
//!
//! A [`SecretBuf`] is a fixed-capacity byte buffer for a passphrase or a decrypted seed. Where the
//! platform allows, its bytes live in a private anonymous mapping of their own (whole pages that
//! nothing else uses) that is
//!
//! - locked in memory (`mlock`), so that the pages are never written to a swap area,
//! - left out of core files (`MADV_DONTDUMP`) and given to a forked child as zeros
//!   (`MADV_WIPEONFORK`), on Linux (a child that forks and does not exec therefore reads zeros: a
//!   holder checks its bytes before it uses them for long),
//! - overwritten with zeros, then unlocked and unmapped, when the buffer is dropped.
//!
//! Locking is best effort and never fatal. When the system refuses (the process's
//! `RLIMIT_MEMLOCK` is used up, a container forbids it, a kernel lacks an advice), the buffer
//! still works, in the same mapping with what was refused missing, and the first refusal is kept
//! for the caller to log once ([`take_failure_note`]); when the mapping itself cannot be made the bytes live in the heap,
//! overwritten on drop all the same. [`SecretBuf::is_locked`] says which a buffer got.
//!
//! What this does not cover: a copy that other code makes of the bytes (a slice copied into a
//! stack array or a `Vec`, an intermediate value of a key derivation) is outside the buffer, and
//! so is outside the lock. The callers keep their copies few, short and wiped, and the service
//! unit turns swap off as the sturdy guard (`MemorySwapMax=0`).
//!
//! The crate holds all the unsafe code of the secret handling in one file, `src/map.rs` (see its
//! audit list); everything else here is safe code, and the rest of the workspace stays
//! `forbid(unsafe_code)`.

#![deny(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]

mod map;
#[cfg(test)]
mod tests;

use std::fmt;
use std::num::NonZeroUsize;
use std::ops::{Deref, DerefMut};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use nix::errno::Errno;
use zeroize::Zeroize;

use crate::map::Mapping;

/// The buffer is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapacityError;

impl fmt::Display for CapacityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the secret buffer is full")
    }
}

impl std::error::Error for CapacityError {}

enum Store {
    /// Pages of their own, locked if the system allowed.
    Mapped(Mapping),
    /// The fallback when no mapping could be made: an ordinary vector of the full capacity.
    Heap(Vec<u8>),
}

/// A byte buffer of fixed capacity for a secret, in locked pages where the platform allows, wiped
/// when dropped. It holds up to its capacity and never grows, so no earlier copy of the bytes is
/// left behind by a move to a larger allocation. `Debug` shows nothing of the contents or their
/// length. `Clone` makes another buffer of its own pages.
pub struct SecretBuf {
    store: Store,
    capacity: usize,
    len: usize,
}

/// The first refusal of the system (a mapping or a lock), for the caller to log once.
static FIRST_FAILURE: OnceLock<String> = OnceLock::new();
static NOTE_TAKEN: AtomicBool = AtomicBool::new(false);
static FAILURES: AtomicUsize = AtomicUsize::new(0);

fn record_failure(what: &str, errno: Errno) {
    FAILURES.fetch_add(1, Ordering::Relaxed);
    let _ = FIRST_FAILURE.set(format!("{what}: {}", errno.desc()));
}

/// The first time a secret buffer could not be locked, kept out of core files or mapped, the reason as a line of text;
/// every later call, and every call when nothing failed, gives `None`. A caller that logs
/// warnings calls this after it made its buffers and logs what it returns, so a refusal is
/// logged once.
pub fn take_failure_note() -> Option<&'static str> {
    let note = FIRST_FAILURE.get()?;
    match NOTE_TAKEN.swap(true, Ordering::Relaxed) {
        true => None,
        false => Some(note.as_str()),
    }
}

/// How many times a buffer could not be locked, kept out of core files or mapped in this process.
pub fn failure_count() -> usize {
    FAILURES.load(Ordering::Relaxed)
}

impl SecretBuf {
    /// An empty buffer that takes up to `capacity` bytes, in locked pages if the system allows.
    pub fn with_capacity(capacity: usize) -> SecretBuf {
        SecretBuf::build(
            capacity,
            Mapping::new,
            |mapping| mapping.lock(),
            |mapping| mapping.advise_private(),
        )
    }

    /// A buffer holding a copy of `bytes`, whose capacity is their number.
    pub fn from_slice(bytes: &[u8]) -> SecretBuf {
        let mut buffer = SecretBuf::with_capacity(bytes.len());
        // The capacity is the length: this cannot be refused.
        let _ = buffer.extend_from_slice(bytes);
        buffer
    }

    /// A buffer holding `bytes`, which are overwritten: the vector's allocation is wiped, so the
    /// secret is left only in the buffer.
    pub fn from_vec(mut bytes: Vec<u8>) -> SecretBuf {
        SecretBuf::move_from(&mut bytes)
    }

    /// The buffer of the bytes of `bytes`, whose whole allocation is then overwritten (and the
    /// vector emptied).
    fn move_from(bytes: &mut Vec<u8>) -> SecretBuf {
        let buffer = SecretBuf::from_slice(bytes);
        bytes.zeroize();
        buffer
    }

    /// The builder, with the system calls as parameters so that a test can make them fail.
    fn build(
        capacity: usize,
        map: impl FnOnce(NonZeroUsize) -> Result<Mapping, Errno>,
        lock: impl FnOnce(&mut Mapping) -> Result<(), Errno>,
        advise: impl FnOnce(&Mapping) -> Result<(), Errno>,
    ) -> SecretBuf {
        let store = match NonZeroUsize::new(capacity) {
            // Nothing to hold, nothing to protect.
            None => Store::Heap(Vec::new()),
            Some(size) => match map(size) {
                Ok(mut mapping) => {
                    if let Err(errno) = lock(&mut mapping) {
                        record_failure("could not lock the secret memory", errno);
                    }
                    // Best effort too: a kernel without these advices (before 4.14, or a sandbox
                    // that filters them) leaves the pages in a core file or a forked child; the
                    // process hardening covers the core file the same way. Reported like a lock.
                    if let Err(errno) = advise(&mapping) {
                        record_failure("could not keep the secret memory out of core files", errno);
                    }
                    Store::Mapped(mapping)
                }
                Err(errno) => {
                    record_failure("could not map memory for a secret", errno);
                    Store::Heap(vec![0u8; capacity])
                }
            },
        };
        SecretBuf {
            store,
            capacity,
            len: 0,
        }
    }

    /// The most bytes the buffer takes.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// The number of bytes held.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether no byte is held.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether the pages are locked in memory (the other protections are best effort and are
    /// reported through [`failure_count`] and [`take_failure_note`]). A buffer of no capacity
    /// holds nothing and says `false`.
    pub fn is_locked(&self) -> bool {
        match &self.store {
            Store::Mapped(mapping) => mapping.is_locked(),
            Store::Heap(_) => false,
        }
    }

    /// The bytes held.
    pub fn as_slice(&self) -> &[u8] {
        match &self.store {
            Store::Mapped(mapping) => mapping.bytes(self.len),
            Store::Heap(vector) => vector.get(..self.len).unwrap_or(&[]),
        }
    }

    /// The bytes held, writable.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let len = self.len;
        match &mut self.store {
            Store::Mapped(mapping) => mapping.bytes_mut(len),
            Store::Heap(vector) => vector.get_mut(..len).unwrap_or(&mut []),
        }
    }

    /// The whole capacity, held or not (the tests look at the vacated part).
    fn whole_mut(&mut self) -> &mut [u8] {
        let capacity = self.capacity;
        match &mut self.store {
            Store::Mapped(mapping) => mapping.bytes_mut(capacity),
            Store::Heap(vector) => vector.as_mut_slice(),
        }
    }

    /// Append `byte`.
    pub fn push(&mut self, byte: u8) -> Result<(), CapacityError> {
        self.extend_from_slice(&[byte])
    }

    /// Append `bytes`; nothing is appended when they do not all fit.
    pub fn extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), CapacityError> {
        let end = self
            .len
            .checked_add(bytes.len())
            .filter(|end| *end <= self.capacity)
            .ok_or(CapacityError)?;
        let from = self.len;
        if let Some(room) = self.whole_mut().get_mut(from..end) {
            room.copy_from_slice(bytes);
        }
        self.len = end;
        Ok(())
    }

    /// Take the last byte off; its place is overwritten.
    pub fn pop(&mut self) -> Option<u8> {
        let last = *self.as_slice().last()?;
        self.truncate(self.len.saturating_sub(1));
        Some(last)
    }

    /// Keep the first `len` bytes; the rest is overwritten.
    pub fn truncate(&mut self, len: usize) {
        if len < self.len {
            let from = len;
            if let Some(tail) = self.whole_mut().get_mut(from..) {
                tail.zeroize();
            }
            self.len = len;
        }
    }

    /// Drop every byte held; all of it is overwritten.
    pub fn clear(&mut self) {
        self.truncate(0);
    }

    /// Wipe, then unlock and release. The `probe` sees the whole capacity after the wipe and
    /// before the pages are given back (the test of the wipe). Called by `drop` with nothing.
    fn release(&mut self, probe: impl FnOnce(&[u8])) {
        self.whole_mut().zeroize();
        self.len = 0;
        match &mut self.store {
            Store::Mapped(mapping) => {
                probe(mapping.bytes(usize::MAX));
                mapping.unlock();
            }
            Store::Heap(vector) => probe(vector.as_slice()),
        }
        // The mapping is unmapped, and a vector freed, when the field drops.
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        self.release(|whole| {
            // The tests see what a dropped buffer held after the wipe.
            #[cfg(test)]
            tests::dropped(whole);
            #[cfg(not(test))]
            let _ = whole;
        });
    }
}

impl Clone for SecretBuf {
    /// Another buffer of its own pages with the same bytes and the same capacity.
    fn clone(&self) -> SecretBuf {
        let mut copy = SecretBuf::with_capacity(self.capacity);
        let _ = copy.extend_from_slice(self.as_slice());
        copy
    }
}

impl Deref for SecretBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl DerefMut for SecretBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

impl AsRef<[u8]> for SecretBuf {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl fmt::Debug for SecretBuf {
    /// Neither the bytes nor their number.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBuf(..)")
    }
}
