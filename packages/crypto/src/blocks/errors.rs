//! The refusals of the block codecs and the genesis header check.
//!
//! The codes are the stable lowercase codes of `docs/spec/blocks.md` and `genesis.md`.

use thiserror::Error;

/// A block, a header or a block witness was refused while reading it or checking its fixed
/// fields. Each variant has the specification's code ([`BlockError::code`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BlockError {
    /// The version byte is not listed at the block's height, or no layout of this
    /// specification reads it.
    #[error("the header version is not listed at the block's height")]
    HeaderVersionUnlisted,
    /// The bytes end before the header, the block witness or the body is complete.
    #[error("the bytes end before the block is complete")]
    Truncated,
    /// Bytes are left after the last field or the last transaction.
    #[error("bytes are left after the end of the block")]
    TrailingBytes,
    /// A finality field or the validator-set hash is nonzero before finality is switched on.
    #[error("a reserved header field is nonzero")]
    ReservedFieldNonzero,
    /// Above height 1, the block witness does not start with the ML-DSA-65 scheme byte.
    #[error("the block witness names no usable signature scheme")]
    BadScheme,
    /// Above height 1, the block witness signature does not have the scheme's length.
    #[error("the block witness signature has the wrong length")]
    BadSignatureLength,
    /// At height 1, the block witness is not the three bytes `00 00 00`.
    #[error("the genesis block witness is not 00 00 00")]
    BadBlockWitness,
    /// A field of the genesis header differs from the genesis table.
    #[error("the genesis header differs from the genesis table")]
    BadGenesisHeader,
    /// The genesis header's `previous_block` is not the ceremony id.
    #[error("the genesis header does not carry the ceremony id")]
    BadPrevious,
    /// The genesis header's economic-results hash is not the hash of zero values.
    #[error("the genesis header's economic-results hash is wrong")]
    BadEconomics,
}

impl BlockError {
    /// The specification's code of the refusal.
    pub const fn code(self) -> &'static str {
        match self {
            BlockError::HeaderVersionUnlisted => "header_version_unlisted",
            BlockError::Truncated => "truncated",
            BlockError::TrailingBytes => "trailing_bytes",
            BlockError::ReservedFieldNonzero => "reserved_field_nonzero",
            BlockError::BadScheme => "bad_scheme",
            BlockError::BadSignatureLength => "bad_signature_length",
            BlockError::BadBlockWitness => "bad_block_witness",
            BlockError::BadGenesisHeader => "bad_genesis_header",
            BlockError::BadPrevious => "bad_previous",
            BlockError::BadEconomics => "bad_economics",
        }
    }
}

/// Something cannot be written: a mistake of the caller, never a refusal of received bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EncodeError {
    /// No layout of this specification writes the header version.
    #[error("no layout writes this header version")]
    UnsupportedVersion,
    /// The block witness signature is not an ML-DSA-65 signature's length.
    #[error("the block witness signature has the wrong length")]
    SignatureLength,
    /// The header's transaction count differs from the number of transactions given.
    #[error("the header's transaction count differs from the transactions given")]
    CountMismatch,
    /// A transaction, or the list of them, does not fit its `u32` length.
    #[error("a length does not fit its field")]
    TooLarge,
    /// More than 255 donation payouts: the count is one byte.
    #[error("more than 255 donations")]
    TooManyDonations,
}
