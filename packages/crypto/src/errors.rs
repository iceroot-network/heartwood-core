//! Error types of the crate.
//!
//! Each area keeps its error enums in its own file below `errors/`, and this module re-exports
//! them all, so callers write `heartwood_crypto::errors::ConfigError` whatever file defines it.
//! The byte cursors' error is defined here.

mod config;

pub use self::config::*;

/// A read went past the end of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnexpectedEnd {
    /// Offset of the read that failed.
    pub offset: usize,
    /// Bytes the read needed, larger than `remaining`; 0 when the reader of a body, which does
    /// not report the size of the read that failed, built this value. A read of nothing never
    /// fails, so 0 is never a real count, and the text then gives no count.
    pub needed: usize,
    /// Bytes that were left.
    pub remaining: usize,
}

impl std::fmt::Display for UnexpectedEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unexpected end of input at offset {}", self.offset)?;
        if self.needed == 0 {
            write!(f, ", {} left", self.remaining)
        } else {
            write!(f, ": {} bytes needed, {} left", self.needed, self.remaining)
        }
    }
}

impl std::error::Error for UnexpectedEnd {}
