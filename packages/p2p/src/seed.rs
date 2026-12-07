//! How a key's seed is held and lent: a node key can keep its seed outside this crate, in memory
//! of the caller's choosing (locked pages, for one), and lend a copy for as long as a signature
//! takes.

use std::ops::Deref;

use heartwood_primitives::mldsa::MlDsaSeed;

/// A seed that is lent: a reference to one that is held as an [`MlDsaSeed`], or a copy that a
/// [`SeedKeeper`] made and that is wiped when this value is dropped.
pub enum SeedRef<'a> {
    /// The holder keeps an `MlDsaSeed`.
    Borrowed(&'a MlDsaSeed),
    /// The holder keeps the bytes elsewhere and made a copy for this loan.
    Owned(MlDsaSeed),
}

impl Deref for SeedRef<'_> {
    type Target = MlDsaSeed;

    fn deref(&self) -> &MlDsaSeed {
        match self {
            SeedRef::Borrowed(seed) => seed,
            SeedRef::Owned(seed) => seed,
        }
    }
}

/// Something that keeps the 32 bytes of a seed and makes a copy of it when asked: the seed of a
/// node key held in locked memory. The copy is an ordinary `MlDsaSeed`, wiped when dropped.
pub trait SeedKeeper: Send + Sync + 'static {
    /// A copy of the seed.
    fn copy(&self) -> MlDsaSeed;

    /// Whether the bytes are in memory that is locked out of swap.
    fn is_locked(&self) -> bool {
        false
    }
}
