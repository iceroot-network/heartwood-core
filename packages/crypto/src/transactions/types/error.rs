//! The refusals of reading an operation's body.

use thiserror::Error;

use crate::assets::AssetBodyError;
use crate::errors::UnexpectedEnd;

/// A body was refused while it was read, or a proof of possession did not verify. Each variant is
/// one stable refusal code of the specification ([`BodyError::code`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BodyError {
    /// A field's own bytes are not all there.
    #[error("the body ends inside a field")]
    Truncated,
    /// A key's scheme byte is not ML-DSA-65's.
    #[error("the key scheme is not listed")]
    BadScheme,
    /// A key's length is not 1,952 (or, in an authorization entry, 0).
    #[error("the key has the wrong length")]
    BadKeyLength,
    /// The part of a key after its first 32 bytes is all zero.
    #[error("the key is weak: its t1 part is zero")]
    KeyT1Zero,
    /// A proof's or a signature's length is not 3,309.
    #[error("the signature has the wrong length")]
    BadSignatureLength,
    /// An asset other than ROOT.
    #[error("only ROOT is accepted")]
    AssetNotAccepted,
    /// A count is outside its range.
    #[error("a count is out of range")]
    CountOutOfRange,
    /// An amount is zero.
    #[error("an amount is zero")]
    AmountZero,
    /// Entries are not strictly increasing.
    #[error("entries are not strictly increasing")]
    NotIncreasing,
    /// A role byte names a role other than the slot's.
    #[error("the role does not belong to the slot")]
    RoleMismatch,
    /// A role byte is 4, the role an earlier format used and no key has.
    #[error("the role is retired")]
    RetiredRole,
    /// A role byte is 5 or above.
    #[error("the role is unknown")]
    UnknownRole,
    /// A flag or enumeration byte has a value the field does not allow.
    #[error("a flag has an unlisted value")]
    BadFlag,
    /// A name is not 1 to 20 letters.
    #[error("the name is malformed")]
    BadName,
    /// A multisig threshold is not 1 to the member count.
    #[error("the threshold is out of range")]
    ThresholdRange,
    /// Two members of a multisig record are the same key.
    #[error("a member appears twice")]
    DuplicateMember,
    /// A validator registration names the same key for its consensus and node slots.
    #[error("the two keys of a registration are the same key")]
    DuplicateKey,
    /// Reward-sharing basis points above 10,000.
    #[error("the share is out of range")]
    ShareRange,
    /// A sum does not fit in 128 bits.
    #[error("an amount overflows")]
    AmountOverflow,
    /// A vote body is longer than the milestone's limit.
    #[error("the vote is too large")]
    VoteTooLarge,
    /// A vote entry's basis points are outside 1 to the milestone's limit.
    #[error("a vote share is out of range")]
    VoteShareRange,
    /// The basis points of a vote do not sum to 10,000.
    #[error("the vote shares do not sum to 10,000")]
    VoteSum,
    /// An embedded authorization has no entries.
    #[error("the authorization has no entries")]
    WitnessCountZero,
    /// An embedded authorization has more entries than the witness limit.
    #[error("the authorization has too many entries")]
    WitnessCountHigh,
    /// An authorization entry names a member beyond the limit.
    #[error("an authorization member is out of range")]
    MemberOutOfRange,
    /// Authorization entries are not in increasing member order.
    #[error("authorization members are not increasing")]
    MemberOrder,
    /// An authorization entry carries a key.
    #[error("an authorization entry carries a key")]
    KeyNotAllowed,
    /// A proof of possession does not verify for its role, account, nonce and key.
    #[error("the proof of possession does not verify")]
    BadProof,
    /// The kind byte of an evidence object is not 0x01.
    #[error("the evidence kind is not 0x01")]
    EvidenceKind,
    /// A header length field of an evidence object is not 249.
    #[error("a header length field of the evidence object is not 249")]
    EvidenceHeaderLength,
    /// A header of an evidence object is not of version 1.
    #[error("a header of the evidence object is not of version 1")]
    EvidenceHeaderVersion,
    /// The two headers of an evidence object are the same header.
    #[error("the two headers of the evidence object are the same header")]
    EvidenceIdentical,
    /// The headers of an evidence object are not in their order.
    #[error("the headers of the evidence object are not in their order")]
    EvidenceOrder,
    /// A body of the asset group was refused with the asset layer's own code
    /// (`docs/spec/assets.md`); a body that ends inside a field is [`BodyError::Truncated`].
    #[error("{0}")]
    Asset(AssetBodyError),
}

impl BodyError {
    /// The stable refusal code of the specification.
    pub const fn code(self) -> &'static str {
        match self {
            BodyError::Truncated => "truncated",
            BodyError::BadScheme => "bad_scheme",
            BodyError::BadKeyLength => "bad_key_length",
            BodyError::KeyT1Zero => "key_t1_zero",
            BodyError::BadSignatureLength => "bad_signature_length",
            BodyError::AssetNotAccepted => "asset_not_accepted",
            BodyError::CountOutOfRange => "count_out_of_range",
            BodyError::AmountZero => "amount_zero",
            BodyError::NotIncreasing => "not_increasing",
            BodyError::RoleMismatch => "role_mismatch",
            BodyError::RetiredRole => "retired_role",
            BodyError::UnknownRole => "unknown_role",
            BodyError::BadFlag => "bad_flag",
            BodyError::BadName => "bad_name",
            BodyError::ThresholdRange => "threshold_range",
            BodyError::DuplicateMember => "duplicate_member",
            BodyError::DuplicateKey => "duplicate_key",
            BodyError::ShareRange => "share_range",
            BodyError::AmountOverflow => "amount_overflow",
            BodyError::VoteTooLarge => "vote_too_large",
            BodyError::VoteShareRange => "vote_share_range",
            BodyError::VoteSum => "vote_sum",
            BodyError::WitnessCountZero => "witness_count_zero",
            BodyError::WitnessCountHigh => "witness_count_high",
            BodyError::MemberOutOfRange => "member_out_of_range",
            BodyError::MemberOrder => "member_order",
            BodyError::KeyNotAllowed => "key_not_allowed",
            BodyError::BadProof => "bad_proof",
            BodyError::EvidenceKind => "evidence_kind",
            BodyError::EvidenceHeaderLength => "evidence_header_length",
            BodyError::EvidenceHeaderVersion => "evidence_header_version",
            BodyError::EvidenceIdentical => "evidence_identical",
            BodyError::EvidenceOrder => "evidence_order",
            BodyError::Asset(error) => error.code(),
        }
    }
}

impl From<UnexpectedEnd> for BodyError {
    fn from(_: UnexpectedEnd) -> BodyError {
        BodyError::Truncated
    }
}

/// An asset body's refusal keeps its code; one that ends inside a field is `truncated`, as every
/// other body's.
impl From<AssetBodyError> for BodyError {
    fn from(error: AssetBodyError) -> BodyError {
        match error {
            AssetBodyError::Truncated => BodyError::Truncated,
            other => BodyError::Asset(other),
        }
    }
}
