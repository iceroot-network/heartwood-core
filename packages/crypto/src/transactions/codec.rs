//! The common part of the transaction wire format: the constants of `U` and `W`, the types every
//! transaction is made of, the rules a decoder is given, and the seam to the operation bodies.
//!
//! A transaction's bytes are `T = U ‖ W` (`docs/spec/transactions.md`). This module holds what is
//! the same for every operation: the header fields, the memo, the witness entries and the id.
//! The body of each operation is the operations' own code and reaches this module through
//! [`OperationBody`], so the envelope is written and tested without it.

use core::fmt;

use heartwood_primitives::hex;
use heartwood_primitives::mldsa::{PUBLIC_KEY_LEN, SIGNATURE_LEN};
use heartwood_primitives::{AnyPublicKey, AnySignature, SchemeId};

use crate::assets::TimeLockBounds;
use crate::errors::UnexpectedEnd;
use crate::managers::SeedbedFeatures;
use crate::transactions::registry::{OperationKind, SeedbedFeature};
use crate::utils::bytes::{Reader, Writer};

/// The only transaction format. A format byte other than this is refused whether a milestone
/// lists it or not, because no other layout is defined.
pub const FORMAT_V1: u8 = 1;
/// The longest memo in bytes.
pub const MEMO_MAX_BYTES: usize = 255;
/// The most witness entries: the milestone's `multisig.maxKeys` at its default.
pub const MAX_WITNESS_ENTRIES: u8 = 5;
/// The fee estimate counts signatures in the body as well as the witness (fees.md, section 2).
pub const MAX_TX_SIGNATURES: u8 = 7;
/// The fee estimate of a `SWAP` also counts the offer's witness: at most 9, five signatures on one
/// side and four on the other, the largest that fits `MAX_TRANSACTION_BYTES` (fees.md, section 1;
/// assets.md, section 4.9). It bounds the estimate only, not a transaction.
pub const MAX_SWAP_SIGNATURES: u8 = 9;
/// The longest transaction in bytes: the milestone's `block.maxTransactionBytes` at its default.
pub const MAX_TRANSACTION_BYTES: usize = 32_768;
/// The length of a public key in a witness entry that carries one.
pub const WITNESS_KEY_LEN: usize = PUBLIC_KEY_LEN;
/// The length of a witness entry's signature.
pub const WITNESS_SIGNATURE_LEN: usize = SIGNATURE_LEN;
/// The key length as the `u16` field of a witness entry.
const WITNESS_KEY_LEN_FIELD: u16 = 1_952;
/// The signature length as the `u16` field of a witness entry.
const WITNESS_SIGNATURE_LEN_FIELD: u16 = 3_309;
/// The type pair of the genesis issuance: group 0, type 0.
pub const GENESIS_ISSUE_PAIR: (u32, u16) = (0, 0);
/// The type pair of the evidence transaction, the other sender-less type (`operations.md`, 7.14).
pub const EVIDENCE_PAIR: (u32, u16) = (0, 1);
/// The type pairs the genesis block admits: the issuance, `MULTISIG_REGISTER`, `NAME_REGISTER` and
/// `VALIDATOR_REGISTER`.
pub const GENESIS_PAIRS: [(u32, u16); 4] = [(0, 0), (2, 5), (4, 0), (1, 2)];

/// An address: the 32 bytes of a hash of a public key. The primitives address module provides
/// this alias when it lands.
pub type Address = [u8; 32];

/// The id of a transaction: the tagged hash of its unsigned bytes `U`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TransactionId(pub [u8; 32]);

impl TransactionId {
    /// The id as 64 lowercase hex characters.
    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }
}

impl fmt::Debug for TransactionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TransactionId({})", self.to_hex())
    }
}

impl fmt::Display for TransactionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// A memo: 0 to 255 bytes of well-formed UTF-8.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Memo(String);

/// A memo was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoError {
    /// More than 255 bytes (`memo_too_long`).
    TooLong {
        /// The length given.
        len: usize,
    },
    /// The bytes are not well-formed UTF-8 (`bad_utf8`).
    BadUtf8,
}

impl fmt::Display for MemoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemoError::TooLong { len } => write!(f, "a memo is at most 255 bytes, got {len}"),
            MemoError::BadUtf8 => f.write_str("a memo is not well-formed UTF-8"),
        }
    }
}

impl std::error::Error for MemoError {}

impl Memo {
    /// A memo of `text`.
    pub fn new(text: &str) -> Result<Memo, MemoError> {
        if text.len() > MEMO_MAX_BYTES {
            return Err(MemoError::TooLong { len: text.len() });
        }
        Ok(Memo(text.to_owned()))
    }

    /// A memo of the bytes `bytes`, which must be well-formed UTF-8.
    pub fn from_bytes(bytes: &[u8]) -> Result<Memo, MemoError> {
        if bytes.len() > MEMO_MAX_BYTES {
            return Err(MemoError::TooLong { len: bytes.len() });
        }
        let text = core::str::from_utf8(bytes).map_err(|_| MemoError::BadUtf8)?;
        Ok(Memo(text.to_owned()))
    }

    /// The memo's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The memo's length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the memo is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// One entry of a transaction's witness: a signature by one member, and, in the first entry of a
/// transaction with nonce 1, the account key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witness {
    /// The signature scheme: ML-DSA-65.
    pub scheme: SchemeId,
    /// 0 the account key, 1 the second key, or the index of a multisig member.
    pub member: u8,
    /// The account key, carried exactly in member 0 of a transaction with nonce 1.
    pub public_key: Option<AnyPublicKey>,
    /// The signature over the transaction's signing message.
    pub signature: AnySignature,
}

/// The fields of `U` that every operation shares, and the operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedTransaction<O> {
    /// The sender's nonce plus one; 0 only for the genesis issuance.
    pub nonce: u64,
    /// The sender.
    pub sender: Address,
    /// The fee in ROOT base units.
    pub fee: u128,
    /// The memo.
    pub memo: Memo,
    /// The operation and its body.
    pub operation: O,
}

/// A complete transaction: `U`, the witness entries and the bytes they encode to.
///
/// The only ways to hold one are [`Transaction::decode`] and [`Transaction::from_parts`], and the
/// second encodes the parts and decodes them again, so every value of this type is a transaction
/// a decoder accepts and its bytes are the canonical bytes of its fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction<O> {
    pub(crate) unsigned: UnsignedTransaction<O>,
    pub(crate) witnesses: Vec<Witness>,
    pub(crate) bytes: Vec<u8>,
    pub(crate) unsigned_len: usize,
    pub(crate) id: TransactionId,
}

impl<O> Transaction<O> {
    /// The unsigned part.
    pub fn unsigned(&self) -> &UnsignedTransaction<O> {
        &self.unsigned
    }

    /// The witness entries, by increasing member.
    pub fn witnesses(&self) -> &[Witness] {
        &self.witnesses
    }

    /// The transaction's id.
    pub fn id(&self) -> TransactionId {
        self.id
    }

    /// All the bytes, `U ‖ W`.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The length of the whole transaction in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the transaction has no bytes. It never has: the value exists only when decoded.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The unsigned bytes `U`, which the id covers.
    pub fn unsigned_bytes(&self) -> &[u8] {
        self.bytes.get(..self.unsigned_len).unwrap_or_default()
    }

    /// The witness bytes `W`, which the block's witness root covers.
    pub fn witness_bytes(&self) -> &[u8] {
        self.bytes.get(self.unsigned_len..).unwrap_or_default()
    }

    /// The account key the transaction carries, if its nonce is 1.
    pub fn carried_key(&self) -> Option<&AnyPublicKey> {
        self.witnesses.first().and_then(|w| w.public_key.as_ref())
    }
}

/// The milestone's limits on a vote body (`vote.*`), which the vote's decoder reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoteLimits {
    /// The fewest entries of a vote that names validators.
    pub min_entries: usize,
    /// The most entries.
    pub max_entries: usize,
    /// The most basis points for one validator.
    pub max_basis_points: u16,
    /// The most bytes of a vote body.
    pub max_content_bytes: usize,
}

impl Default for VoteLimits {
    fn default() -> VoteLimits {
        VoteLimits {
            min_entries: 20,
            max_entries: 53,
            max_basis_points: 500,
            max_content_bytes: 1_280,
        }
    }
}

/// The rules a decoder reads the bytes by: the values of the milestone at the block's height. A
/// transaction that is not yet in a block is checked against the milestone of the next block's
/// height.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxRules {
    /// The formats the milestone lists (`transaction.formats`).
    pub listed_formats: Vec<u8>,
    /// The longest transaction in bytes (`block.maxTransactionBytes`).
    pub max_transaction_bytes: usize,
    /// The most witness entries, and the bound of a member index (`multisig.maxKeys`).
    pub max_witness_entries: u8,
    /// Whether the bytes are read for the genesis block, which admits four types only.
    pub in_genesis: bool,
    /// The limits on a vote body.
    pub votes: VoteLimits,
    /// Whether the network takes `EVIDENCE` (0/1): on a network whose milestone values set
    /// `finality.rulesFrom`, above height 1. Elsewhere the pair is `reserved_type`.
    pub evidence_active: bool,
    /// The feature switches of the asset release in force (`seedbed.*`): an operation of the asset
    /// group is taken only where its switch is on, and is `reserved_type` elsewhere
    /// (`docs/spec/assets.md` section 2). All off unless the milestone values turn one on.
    pub seedbed: SeedbedFeatures,
    /// The bounds a time-locked transfer is read under (`timeLocks.maxEntries` and the last slot
    /// of the block time in force), `None` where the milestone values set no time-lock
    /// parameters. A loaded milestone that turns `seedbed.timeLocks` on always sets them.
    pub time_locks: Option<TimeLockBounds>,
}

impl Default for TxRules {
    fn default() -> TxRules {
        TxRules {
            listed_formats: vec![FORMAT_V1],
            max_transaction_bytes: MAX_TRANSACTION_BYTES,
            max_witness_entries: MAX_WITNESS_ENTRIES,
            in_genesis: false,
            votes: VoteLimits::default(),
            evidence_active: false,
            seedbed: SeedbedFeatures::default(),
            time_locks: None,
        }
    }
}

impl TxRules {
    /// The same rules, read for the genesis block, which never takes `EVIDENCE`. The asset
    /// release's switches stay as they are: an operation of the asset group whose switch is on is
    /// refused in the genesis block with `genesis_type_not_allowed`, one whose switch is off keeps
    /// `reserved_type` (`docs/spec/assets.md` section 2).
    pub fn for_genesis(mut self) -> TxRules {
        self.in_genesis = true;
        self.evidence_active = false;
        self
    }

    /// Whether the decoder takes the pair `group`/`ty` of the asset group: the pair names one of
    /// the thirteen operations and its feature switch is on (a time-locked operation also needs
    /// the time-lock bounds, which a loaded milestone always sets with the switch).
    pub fn takes_asset_pair(&self, group: u32, ty: u16) -> bool {
        let feature = OperationKind::from_pair(group, ty).and_then(OperationKind::feature);
        match feature {
            Some(SeedbedFeature::TimeLocks) => self.seedbed.time_locks && self.time_locks.is_some(),
            Some(feature) => feature.is_on(&self.seedbed),
            None => false,
        }
    }
}

/// What the registry says of a type pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeClass {
    /// Defined and active.
    Registered,
    /// Not yet: finality evidence, the asset types and the groups from 5 (`reserved_type`).
    Reserved,
    /// Never defined (`unknown_type`).
    Unknown,
}

/// The fields of the header that a body's decoder may need.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyContext {
    /// The fee: a transfer checks that its amounts and the fee do not overflow together.
    pub fee: u128,
    /// The nonce.
    pub nonce: u64,
    /// The sender.
    pub sender: Address,
    /// The longest transaction in bytes, which bounds the genesis issuance's record count.
    pub max_transaction_bytes: usize,
    /// The most witness entries, which bounds a name claim's embedded authorization and the
    /// members of a multisig account (`multisig.maxKeys`).
    pub max_witness_entries: u8,
    /// The limits on a vote body.
    pub votes: VoteLimits,
    /// The bounds a time-locked transfer is read under ([`TxRules::time_locks`]).
    pub time_locks: Option<TimeLockBounds>,
    /// Whether a `TRANSFER` and a `BURN` may name an asset other than ROOT
    /// ([`SeedbedFeatures::assets`] of the rules).
    pub other_assets: bool,
}

/// A refusal with a stable code of the specification.
pub trait Refusal: fmt::Debug + fmt::Display + Clone + PartialEq {
    /// The code, a lowercase identifier that never changes (`docs/spec`).
    fn code(&self) -> &'static str;
}

/// A body's decoder stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyError<E> {
    /// A field's bytes are not all there (`truncated`).
    Truncated(UnexpectedEnd),
    /// The body is refused with the operation's own code.
    Refused(E),
}

impl<E> From<UnexpectedEnd> for BodyError<E> {
    fn from(end: UnexpectedEnd) -> BodyError<E> {
        BodyError::Truncated(end)
    }
}

/// The operations, as the transaction codec sees them. The operation type of the operations'
/// module implements this; the codec reads and writes the header, the memo and the witness, and
/// leaves the body to the implementation.
pub trait OperationBody: Sized + Clone + PartialEq + fmt::Debug {
    /// The operation's own refusals.
    type Error: Refusal;

    /// What the registry says of the pair `(group, ty)`.
    fn classify(group: u32, ty: u16) -> TypeClass;

    /// Read the body of the registered pair `(group, ty)` from `reader`, field by field, refusing
    /// each field as soon as it is read. The reader is left after the body.
    fn decode_body(
        group: u32,
        ty: u16,
        reader: &mut Reader<'_>,
        context: &BodyContext,
    ) -> Result<Self, BodyError<Self::Error>>;

    /// Write the body.
    fn encode_body(&self, out: &mut Writer) -> Result<(), Self::Error>;

    /// The operation's `(type_group, type)`.
    fn type_pair(&self) -> (u32, u16);

    /// The operation's name (`GENESIS_ISSUE`, `TRANSFER`, ...).
    fn type_name(&self) -> &'static str;

    /// The signatures inside the body that count towards the fee floor's allowance: the proofs of
    /// possession of a key operation and the entries of a name claim's authorization.
    fn signatures_in_body(&self) -> usize;
}

/// A transaction was refused by the decoder. The first refusal in byte order wins
/// (`docs/spec/transactions.md`, "Decoding order").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError<E> {
    /// Above the transaction limit (`tx_too_large`).
    TxTooLarge {
        /// The length given.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// The format is not listed (`format_unlisted`).
    FormatUnlisted(u8),
    /// The type pair is reserved (`reserved_type`).
    ReservedType,
    /// The type pair is not defined (`unknown_type`).
    UnknownType,
    /// A defined type that the genesis block does not admit (`genesis_type_not_allowed`).
    GenesisTypeNotAllowed,
    /// Nonce 0 on an operation but the issuance (`nonce_zero`).
    NonceZero,
    /// A nonce other than 0 on the issuance (`nonce_zero_only`).
    NonceZeroOnly,
    /// A sender other than all zero on the issuance (`sender_not_zero`).
    SenderNotZero,
    /// A fee other than 0 on the issuance (`fee_not_zero`).
    FeeNotZero,
    /// A memo on the issuance (`memo_not_empty`).
    MemoNotEmpty,
    /// The memo is not well-formed UTF-8 (`bad_utf8`).
    BadUtf8,
    /// The body is refused by its operation.
    Body(E),
    /// A witness of no entries on an operation that needs one (`witness_count_zero`).
    WitnessCountZero,
    /// More witness entries than the milestone allows (`witness_count_high`).
    WitnessCountHigh,
    /// A witness on the issuance (`witness_count_unexpected`).
    WitnessCountUnexpected,
    /// An entry's scheme is not ML-DSA-65 (`bad_scheme`).
    BadScheme,
    /// An entry's member is not below the entry limit (`member_out_of_range`).
    MemberOutOfRange,
    /// The members are not strictly increasing (`member_order`).
    MemberOrder,
    /// A key length other than 0 or 1,952 (`bad_key_length`).
    BadKeyLength,
    /// A signature length other than 3,309 (`bad_signature_length`).
    BadSignatureLength,
    /// The transaction has nonce 1 and the first entry is not member 0 with a key (`key_missing`).
    KeyMissing,
    /// The carried key's t1 part is all zero (`key_t1_zero`).
    KeyT1Zero,
    /// The carried key does not hash to the sender (`key_address_mismatch`).
    KeyAddressMismatch,
    /// A key where none is allowed (`key_not_allowed`).
    KeyNotAllowed,
    /// Bytes after the witness (`trailing_bytes`).
    TrailingBytes,
    /// A field's bytes are not all there (`truncated`).
    Truncated(UnexpectedEnd),
    /// A decoded transaction does not encode to its input (`not_canonical`): a guard that no input
    /// reaches.
    NotCanonical,
}

impl<E: Refusal> DecodeError<E> {
    /// The stable code of the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            DecodeError::TxTooLarge { .. } => "tx_too_large",
            DecodeError::FormatUnlisted(_) => "format_unlisted",
            DecodeError::ReservedType => "reserved_type",
            DecodeError::UnknownType => "unknown_type",
            DecodeError::GenesisTypeNotAllowed => "genesis_type_not_allowed",
            DecodeError::NonceZero => "nonce_zero",
            DecodeError::NonceZeroOnly => "nonce_zero_only",
            DecodeError::SenderNotZero => "sender_not_zero",
            DecodeError::FeeNotZero => "fee_not_zero",
            DecodeError::MemoNotEmpty => "memo_not_empty",
            DecodeError::BadUtf8 => "bad_utf8",
            DecodeError::Body(e) => e.code(),
            DecodeError::WitnessCountZero => "witness_count_zero",
            DecodeError::WitnessCountHigh => "witness_count_high",
            DecodeError::WitnessCountUnexpected => "witness_count_unexpected",
            DecodeError::BadScheme => "bad_scheme",
            DecodeError::MemberOutOfRange => "member_out_of_range",
            DecodeError::MemberOrder => "member_order",
            DecodeError::BadKeyLength => "bad_key_length",
            DecodeError::BadSignatureLength => "bad_signature_length",
            DecodeError::KeyMissing => "key_missing",
            DecodeError::KeyT1Zero => "key_t1_zero",
            DecodeError::KeyAddressMismatch => "key_address_mismatch",
            DecodeError::KeyNotAllowed => "key_not_allowed",
            DecodeError::TrailingBytes => "trailing_bytes",
            DecodeError::Truncated(_) => "truncated",
            DecodeError::NotCanonical => "not_canonical",
        }
    }
}

impl<E: Refusal> fmt::Display for DecodeError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::Body(e) => write!(f, "{}: {e}", e.code()),
            DecodeError::Truncated(end) => write!(f, "truncated: {end}"),
            DecodeError::TxTooLarge { len, max } => {
                write!(f, "tx_too_large: {len} bytes, at most {max}")
            }
            DecodeError::FormatUnlisted(byte) => write!(f, "format_unlisted: format {byte}"),
            other => f.write_str(other.code()),
        }
    }
}

impl<E: Refusal> std::error::Error for DecodeError<E> {}

/// A transaction could not be written or assembled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodeError<E> {
    /// The body would not encode.
    Body(E),
    /// More than 255 witness entries.
    TooManyWitnesses,
    /// The assembled bytes are not a transaction a decoder accepts.
    Invalid(DecodeError<E>),
}

impl<E> From<crate::transactions::serialiser::TooManyWitnesses> for EncodeError<E> {
    fn from(_: crate::transactions::serialiser::TooManyWitnesses) -> EncodeError<E> {
        EncodeError::TooManyWitnesses
    }
}

impl<E: Refusal> fmt::Display for EncodeError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncodeError::Body(e) => write!(f, "body: {e}"),
            EncodeError::TooManyWitnesses => f.write_str("too many witness entries"),
            EncodeError::Invalid(e) => write!(f, "not a valid transaction: {e}"),
        }
    }
}

impl<E: Refusal> std::error::Error for EncodeError<E> {}

/// A witness entry as read: the key bytes are not yet judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEntry<'a> {
    /// The member.
    pub member: u8,
    /// The key bytes, when the entry carries one.
    pub key: Option<&'a [u8]>,
    /// The signature bytes, 3,309 of them.
    pub signature: &'a [u8],
}

/// Why a run of witness entries could not be read. The codes are the transaction decoder's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryError {
    /// No entries (`witness_count_zero`).
    CountZero,
    /// Too many entries (`witness_count_high`).
    CountHigh,
    /// A scheme byte other than ML-DSA-65's (`bad_scheme`).
    BadScheme,
    /// A member at or above the limit (`member_out_of_range`).
    MemberOutOfRange,
    /// A member not above the one before (`member_order`).
    MemberOrder,
    /// A key length other than 0 or 1,952 (`bad_key_length`).
    BadKeyLength,
    /// A signature length other than 3,309 (`bad_signature_length`).
    BadSignatureLength,
    /// The bytes ran out (`truncated`).
    Truncated(UnexpectedEnd),
}

impl From<UnexpectedEnd> for EntryError {
    fn from(end: UnexpectedEnd) -> EntryError {
        EntryError::Truncated(end)
    }
}

impl<E> From<EntryError> for DecodeError<E> {
    fn from(error: EntryError) -> DecodeError<E> {
        match error {
            EntryError::CountZero => DecodeError::WitnessCountZero,
            EntryError::CountHigh => DecodeError::WitnessCountHigh,
            EntryError::BadScheme => DecodeError::BadScheme,
            EntryError::MemberOutOfRange => DecodeError::MemberOutOfRange,
            EntryError::MemberOrder => DecodeError::MemberOrder,
            EntryError::BadKeyLength => DecodeError::BadKeyLength,
            EntryError::BadSignatureLength => DecodeError::BadSignatureLength,
            EntryError::Truncated(end) => DecodeError::Truncated(end),
        }
    }
}

impl EntryError {
    /// The stable code of the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            EntryError::CountZero => "witness_count_zero",
            EntryError::CountHigh => "witness_count_high",
            EntryError::BadScheme => "bad_scheme",
            EntryError::MemberOutOfRange => "member_out_of_range",
            EntryError::MemberOrder => "member_order",
            EntryError::BadKeyLength => "bad_key_length",
            EntryError::BadSignatureLength => "bad_signature_length",
            EntryError::Truncated(_) => "truncated",
        }
    }
}

/// Read the count and the entries of a witness: `u8 count ‖ count × (u8 scheme ‖ u8 member ‖
/// u16 key_len ‖ key ‖ u16 sig_len ‖ signature)`, each field refused as soon as it is read. The
/// count is 1 to `max_entries`; the members are strictly increasing and below `max_entries`; a
/// key length is 0 or 1,952; a signature length is 3,309. The caller judges the keys (a
/// transaction's witness carries one in its first entry at nonce 1; a name claim's authorization
/// carries none) after the last entry has been read.
pub fn read_entries<'a>(
    reader: &mut Reader<'a>,
    max_entries: u8,
) -> Result<Vec<RawEntry<'a>>, EntryError> {
    let count = reader.u8()?;
    if count == 0 {
        return Err(EntryError::CountZero);
    }
    if count > max_entries {
        return Err(EntryError::CountHigh);
    }
    let mut entries = Vec::with_capacity(usize::from(count));
    let mut previous: Option<u8> = None;
    for _ in 0..count {
        if reader.u8()? != SchemeId::MlDsa65.wire_value() {
            return Err(EntryError::BadScheme);
        }
        let member = reader.u8()?;
        if member >= max_entries {
            return Err(EntryError::MemberOutOfRange);
        }
        if previous.is_some_and(|p| member <= p) {
            return Err(EntryError::MemberOrder);
        }
        previous = Some(member);
        let key_len = usize::from(reader.u16_le()?);
        if key_len != 0 && key_len != WITNESS_KEY_LEN {
            return Err(EntryError::BadKeyLength);
        }
        let key = if key_len == 0 {
            None
        } else {
            Some(reader.bytes(key_len)?)
        };
        if usize::from(reader.u16_le()?) != WITNESS_SIGNATURE_LEN {
            return Err(EntryError::BadSignatureLength);
        }
        let signature = reader.bytes(WITNESS_SIGNATURE_LEN)?;
        entries.push(RawEntry {
            member,
            key,
            signature,
        });
    }
    Ok(entries)
}

/// Write one witness entry. A key is always 1,952 bytes and a signature always 3,309 (the types
/// check it), so the length fields are constants.
pub(crate) fn write_entry(out: &mut Writer, witness: &Witness) {
    out.u8(witness.scheme.wire_value());
    out.u8(witness.member);
    debug_assert_eq!(witness.signature.as_bytes().len(), WITNESS_SIGNATURE_LEN);
    match &witness.public_key {
        Some(key) => {
            debug_assert_eq!(key.as_bytes().len(), WITNESS_KEY_LEN);
            out.u16_le(WITNESS_KEY_LEN_FIELD);
            out.bytes(key.as_bytes());
        }
        None => out.u16_le(0),
    }
    out.u16_le(WITNESS_SIGNATURE_LEN_FIELD);
    out.bytes(witness.signature.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_memo_is_at_most_255_bytes_of_utf8() {
        assert!(Memo::new("").unwrap().is_empty());
        assert_eq!(Memo::new(&"a".repeat(255)).unwrap().len(), 255);
        assert_eq!(
            Memo::new(&"a".repeat(256)),
            Err(MemoError::TooLong { len: 256 })
        );
        // 128 two-byte characters are 256 bytes.
        assert!(Memo::new(&"\u{e9}".repeat(128)).is_err());
        assert_eq!(Memo::from_bytes(&[0xff]), Err(MemoError::BadUtf8));
        assert_eq!(Memo::from_bytes(&[0xc0, 0x80]), Err(MemoError::BadUtf8));
        assert_eq!(
            Memo::from_bytes("na\u{ef}ve".as_bytes()).unwrap().as_str(),
            "na\u{ef}ve"
        );
    }

    #[test]
    fn the_length_fields_are_the_lengths_of_the_types() {
        assert_eq!(usize::from(WITNESS_KEY_LEN_FIELD), WITNESS_KEY_LEN);
        assert_eq!(
            usize::from(WITNESS_SIGNATURE_LEN_FIELD),
            WITNESS_SIGNATURE_LEN
        );
    }

    #[test]
    fn the_genesis_pairs_are_the_four_types() {
        assert_eq!(GENESIS_PAIRS.len(), 4);
        assert!(GENESIS_PAIRS.contains(&GENESIS_ISSUE_PAIR));
    }
}
