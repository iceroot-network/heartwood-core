//! The one file of this crate that holds unsafe code: a private anonymous mapping, its lock, its
//! exclusion from core files, and its release. Everything else in the crate is safe code over
//! [`Mapping`].
//!
//! A mapping of its own, not a lock on a part of the heap, because `munlock` unlocks a page for
//! every holder: two secrets that shared a page would unlock each other when the first was
//! dropped. One mapping per buffer is one or more whole pages that nothing else uses.
//!
//! Audit list (the whole of the unsafe code of the crate; each block has a SAFETY comment):
//! 1. `mmap_anonymous` of a length that is not zero, at an address the kernel chooses.
//! 2. `mlock`, `munlock` and `madvise` (two calls) of exactly the range returned by 1.
//! 3. `from_raw_parts` and `from_raw_parts_mut`, over the bytes of the mapping, which are
//!    initialised (an anonymous mapping reads as zeros) and owned by the `Mapping`.
//! 4. `munmap` of exactly that range, once, in `drop`.
//! 5. `unsafe impl Send` and `Sync` for `Mapping`, which owns its range alone.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::num::NonZeroUsize;
use std::ptr::NonNull;

use nix::errno::Errno;
use nix::sys::mman::{MapFlags, ProtFlags, mlock, mmap_anonymous, munlock, munmap};

/// A private anonymous read-write mapping of `size` bytes, owned by this value. The kernel gives
/// whole pages, zero-filled; `size` is the length asked for.
pub(crate) struct Mapping {
    ptr: NonNull<c_void>,
    size: NonZeroUsize,
    locked: bool,
}

// SAFETY: the mapping is owned by the value alone (a private anonymous mapping that no other
// value holds a pointer into), the value hands out the bytes only through `&self` or `&mut self`,
// and the kernel calls made on it are thread safe. Moving it to another thread, or reading it from
// two, is as safe as it is for a `Vec<u8>`.
unsafe impl Send for Mapping {}
// SAFETY: see `Send`; `&Mapping` only reads.
unsafe impl Sync for Mapping {}

impl Mapping {
    /// Map `size` bytes of zeros.
    pub(crate) fn new(size: NonZeroUsize) -> Result<Mapping, Errno> {
        // SAFETY: a null address (the kernel chooses), a non-zero length, a private anonymous
        // mapping of read-write pages: no existing mapping is replaced (no MAP_FIXED) and no file
        // is involved.
        let ptr = unsafe {
            mmap_anonymous(
                None,
                size,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_PRIVATE,
            )
        }?;
        Ok(Mapping {
            ptr,
            size,
            locked: false,
        })
    }

    /// Lock the pages in memory (`mlock`), so that they are never written to swap. Fails when the
    /// process's `RLIMIT_MEMLOCK` or the system's room is used up.
    pub(crate) fn lock(&mut self) -> Result<(), Errno> {
        // SAFETY: `ptr` and `size` are the range this value mapped and still owns.
        if let Err(errno) = unsafe { mlock(self.ptr, self.size.get()) } {
            // A refused lock may have locked some of the pages: take them back, so that the
            // state is "not locked" for all of them and the limit is not charged for part.
            // SAFETY: the same range; unlocking pages that are not locked does nothing.
            let _ = unsafe { munlock(self.ptr, self.size.get()) };
            return Err(errno);
        }
        self.locked = true;
        Ok(())
    }

    /// Whether `lock` took.
    pub(crate) fn is_locked(&self) -> bool {
        self.locked
    }

    /// Keep the pages out of core files (`MADV_DONTDUMP`) and give a forked child zeros in place
    /// of them (`MADV_WIPEONFORK`). Best effort: the first error is returned, the second advice
    /// is tried either way, so a kernel that has only one of them still gets it. Linux only;
    /// elsewhere nothing is done.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn advise_private(&self) -> Result<(), Errno> {
        use nix::sys::mman::{MmapAdvise, madvise};
        // SAFETY: the range this value mapped and still owns; MADV_DONTDUMP only changes how the
        // kernel treats the pages in a dump.
        let dump = unsafe { madvise(self.ptr, self.size.get(), MmapAdvise::MADV_DONTDUMP) };
        // SAFETY: the same range; MADV_WIPEONFORK is valid on a private anonymous mapping, which
        // this is, and only changes what a forked child sees.
        let fork = unsafe { madvise(self.ptr, self.size.get(), MmapAdvise::MADV_WIPEONFORK) };
        dump.and(fork)
    }

    /// Nothing to do on a system without these advices.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub(crate) fn advise_private(&self) -> Result<(), Errno> {
        Ok(())
    }

    /// The mapping's first `len` bytes (at most the size asked for).
    pub(crate) fn bytes(&self, len: usize) -> &[u8] {
        let len = len.min(self.size.get());
        // SAFETY: `ptr` is valid for `size` bytes, which are initialised (zero-filled by the
        // kernel, or written through `bytes_mut`), `len` does not exceed `size`, the pointer is
        // not null, and the borrow of `self` keeps the mapping alive and unwritten meanwhile.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr().cast::<u8>(), len) }
    }

    /// The mapping's first `len` bytes, writable.
    pub(crate) fn bytes_mut(&mut self, len: usize) -> &mut [u8] {
        let len = len.min(self.size.get());
        // SAFETY: as `bytes`; the exclusive borrow of `self` means no other reference to these
        // bytes exists.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr().cast::<u8>(), len) }
    }

    /// Unlock the pages if they were locked. The caller wipes the bytes before.
    pub(crate) fn unlock(&mut self) {
        if self.locked {
            // SAFETY: the range this value mapped and still owns, locked by `lock`.
            let _ = unsafe { munlock(self.ptr, self.size.get()) };
            self.locked = false;
        }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        self.unlock();
        // SAFETY: the range this value mapped, unmapped here once (the value is being dropped),
        // and no reference to its bytes outlives the value.
        let _ = unsafe { munmap(self.ptr, self.size.get()) };
    }
}
