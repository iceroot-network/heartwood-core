//! The asset layer's formats (`docs/spec/assets.md`): the field rules, the native AssetID, the
//! bodies of the asset operations and the fee keys of the asset release.
//!
//! Every decoder here is strict: it reads from the first byte to the last, checks each field as
//! soon as it is read, returns the first refusal and never panics on untrusted bytes. A refusal is
//! an [`AssetBodyError`], whose [`AssetBodyError::code`] is the stable code of the specification.
//!
//! The bodies are the operations 3/0 to 3/12 of a transaction (`Operation`'s asset variants). The
//! decoder takes one only at a height at which its feature switch is on; no network of this
//! release turns one on, so nothing in this module changes the bytes or the verdicts of any
//! network.

pub mod bodies;
pub mod exit_read;
pub mod fees;
pub mod fields;
pub mod hash_locks;
pub mod id;
pub mod swap;
pub mod time_locks;

use thiserror::Error;

use crate::errors::UnexpectedEnd;
use crate::transactions::codec::EntryError;

pub use bodies::{AssetCreate, AssetExit, AssetMetadataUpdate, AuthorityPropose, AuthorityTarget};
pub use fees::AssetFeeKey;
pub use fields::{AssetName, AssetSymbol, AuthorityRole, Decimals, DistributionEntry};
pub use fields::{MetadataRef, MetadataUri};
pub use hash_locks::{HtlcClaim, HtlcLock, HtlcRefund};
pub use id::{EscrowId, OfferId, hash_lock, native_asset_id};
pub use swap::{Swap, SwapOffer};
pub use time_locks::{TimeLockBounds, TimeLockClaim, TimeLockEntry, TimeLockTransfer};

/// A field or a body of the asset layer was refused. Each variant is one stable refusal code of
/// `docs/spec/assets.md` ([`AssetBodyError::code`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AssetBodyError {
    /// The bytes end inside a field.
    #[error("the body ends inside a field")]
    Truncated,
    /// Bytes follow the last field of the body.
    #[error("bytes follow the body")]
    TrailingBytes,
    /// A name is not 1 to 32 bytes of well-formed UTF-8 within the rules of section 3.
    #[error("the asset name is not allowed")]
    InvalidAssetName,
    /// A symbol is not 1 to 12 bytes of `A` to `Z` and `0` to `9`.
    #[error("the asset symbol is not allowed")]
    InvalidAssetSymbol,
    /// Decimals above 18.
    #[error("the decimals are above 18")]
    InvalidDecimals,
    /// A supply of 0.
    #[error("the supply is 0")]
    InvalidSupply,
    /// A flag byte above 1.
    #[error("a flag is neither 0 nor 1")]
    BadFlag,
    /// A metadata URI outside the rules of section 3.
    #[error("the metadata URI is not allowed")]
    InvalidMetadataUri,
    /// A role byte other than 0.
    #[error("the role is not the asset authority")]
    InvalidRole,
    /// A distribution list of more than 256 entries, a time-locked transfer of 0 entries or of
    /// more than the milestone's entry limit, or a claim of 0 or more than 256 ids.
    #[error("a count is out of range")]
    CountOutOfRange,
    /// A distribution entry whose recipient is not above the previous one, or whose amount is 0.
    #[error("the distribution list is not allowed")]
    InvalidDistribution,
    /// The distribution list gives more than the supply.
    #[error("the distribution list exceeds the supply")]
    DistributionExceedsSupply,
    /// An exit of 0 base units.
    #[error("the exit amount is 0")]
    InvalidExitAmount,
    /// An amount of 0 base units where at least 1 is required (an entry, a lock, an offer's side).
    #[error("an amount is 0")]
    AmountZero,
    /// An unlock slot above the last slot a header can express.
    #[error("the unlock slot is after the last slot")]
    InvalidUnlockSlot,
    /// An id that a claim names twice.
    #[error("an id is repeated")]
    DuplicateEntry,
    /// An offer whose version is not 1.
    #[error("the offer's version is not 1")]
    InvalidOfferVersion,
    /// An offer whose two assets are the same.
    #[error("the offer gives and wants the same asset")]
    SwapSameAsset,
    /// An offer's witness has no entries.
    #[error("the witness has no entries")]
    WitnessCountZero,
    /// An offer's witness has more entries than the milestone's `multisig.maxKeys`.
    #[error("the witness has too many entries")]
    WitnessCountHigh,
    /// A witness entry's scheme is not ML-DSA-65.
    #[error("a witness entry's scheme is not allowed")]
    BadScheme,
    /// A witness entry's member is not below the witness limit.
    #[error("a witness entry's member is out of range")]
    MemberOutOfRange,
    /// A witness entry's member is not above the previous entry's.
    #[error("the witness entries' members do not increase")]
    MemberOrder,
    /// A witness entry's key length is neither 0 nor 1,952.
    #[error("a witness entry's key length is not allowed")]
    BadKeyLength,
    /// A witness entry's signature length is not 3,309.
    #[error("a witness entry's signature length is not allowed")]
    BadSignatureLength,
    /// A key on a witness entry that may not carry one: any entry but the first, or a first entry
    /// whose member is not 0.
    #[error("a witness entry carries a key it may not carry")]
    KeyNotAllowed,
    /// A carried key whose t1 part is all zero.
    #[error("the carried key is a weak key")]
    KeyT1Zero,
}

impl AssetBodyError {
    /// The stable refusal code of the specification.
    pub const fn code(self) -> &'static str {
        match self {
            AssetBodyError::Truncated => "truncated",
            AssetBodyError::TrailingBytes => "trailing_bytes",
            AssetBodyError::InvalidAssetName => "invalid_asset_name",
            AssetBodyError::InvalidAssetSymbol => "invalid_asset_symbol",
            AssetBodyError::InvalidDecimals => "invalid_decimals",
            AssetBodyError::InvalidSupply => "invalid_supply",
            AssetBodyError::BadFlag => "bad_flag",
            AssetBodyError::InvalidMetadataUri => "invalid_metadata_uri",
            AssetBodyError::InvalidRole => "invalid_role",
            AssetBodyError::CountOutOfRange => "count_out_of_range",
            AssetBodyError::InvalidDistribution => "invalid_distribution",
            AssetBodyError::DistributionExceedsSupply => "distribution_exceeds_supply",
            AssetBodyError::InvalidExitAmount => "invalid_exit_amount",
            AssetBodyError::AmountZero => "amount_zero",
            AssetBodyError::InvalidUnlockSlot => "invalid_unlock_slot",
            AssetBodyError::DuplicateEntry => "duplicate_entry",
            AssetBodyError::InvalidOfferVersion => "invalid_offer_version",
            AssetBodyError::SwapSameAsset => "swap_same_asset",
            AssetBodyError::WitnessCountZero => "witness_count_zero",
            AssetBodyError::WitnessCountHigh => "witness_count_high",
            AssetBodyError::BadScheme => "bad_scheme",
            AssetBodyError::MemberOutOfRange => "member_out_of_range",
            AssetBodyError::MemberOrder => "member_order",
            AssetBodyError::BadKeyLength => "bad_key_length",
            AssetBodyError::BadSignatureLength => "bad_signature_length",
            AssetBodyError::KeyNotAllowed => "key_not_allowed",
            AssetBodyError::KeyT1Zero => "key_t1_zero",
        }
    }
}

impl From<UnexpectedEnd> for AssetBodyError {
    fn from(_: UnexpectedEnd) -> AssetBodyError {
        AssetBodyError::Truncated
    }
}

/// The witness reader's refusals keep their codes; a witness that ends early is `truncated`.
impl From<EntryError> for AssetBodyError {
    fn from(error: EntryError) -> AssetBodyError {
        match error {
            EntryError::CountZero => AssetBodyError::WitnessCountZero,
            EntryError::CountHigh => AssetBodyError::WitnessCountHigh,
            EntryError::BadScheme => AssetBodyError::BadScheme,
            EntryError::MemberOutOfRange => AssetBodyError::MemberOutOfRange,
            EntryError::MemberOrder => AssetBodyError::MemberOrder,
            EntryError::BadKeyLength => AssetBodyError::BadKeyLength,
            EntryError::BadSignatureLength => AssetBodyError::BadSignatureLength,
            EntryError::Truncated(_) => AssetBodyError::Truncated,
        }
    }
}
