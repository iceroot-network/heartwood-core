//! Finality proofs (docs/finality.md section 15): the bytes of a proof and of a trusted point, and
//! the codes a verifier answers with.
//!
//! - [`codec`]: the proof's bytes and the trusted point's bytes, each read with its limits checked
//!   before anything is allocated.
//! - [`rules`]: the rules of section 15 on plain values: the replay of the segments from a trusted
//!   state, with the signature and authorization verdicts taken from outside.
//! - [`verify`]: the verifier of a proof's bytes from a trusted point, and the successor point.
//! - [`TrustedPoint::genesis`]: the first trusted point, derived from the genesis block alone.
//!
//! A proof carries segments of consecutive signed headers above a trusted point that the caller
//! keeps; the caller pins the chain (its id and genesis hash), the trusted point and the target.

pub mod codec;
mod genesis;
pub mod rules;
pub mod verify;

use heartwood_crypto::blocks::BlockId;
use heartwood_primitives::{Address, KeyId};

/// The version byte of a proof.
pub const PROOF_VERSION: u8 = 1;
/// The version byte of a trusted point.
pub const TRUSTED_POINT_VERSION: u8 = 1;
/// The most bytes a proof may have.
pub const MAX_PROOF_BYTES: usize = 4_194_304;
/// The most headers of all segments together.
pub const MAX_HEADERS: usize = 1_100;
/// The most segments.
pub const MAX_SEGMENTS: usize = 32;
/// The most keys of the dictionary.
pub const MAX_KEYS: usize = 256;
/// The most events one header may carry.
pub const MAX_EVENTS: usize = 256;
/// The most steps of an inclusion path.
pub const MAX_PATH: usize = 32;
/// The longest transaction an event may carry (`block.maxTransactionBytes`).
pub const MAX_TRANSACTION_BYTES: usize = 32_768;

coded_enum! {
    /// Why a proof or a trusted point is refused, by the codes of section 15 and of the Rust verifier.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RefusalCode;
    pub const fn code = "The code's name, as the reference and the API write it.";
    /// The proof, or the trusted point, names another chain than the caller's.
    Binding = "binding",
    /// The trusted point is not one a verifier can start from.
    TrustShape = "trust_shape",
    /// The proof names another trusted point than the caller's.
    TrustMismatch = "trust_mismatch",
    /// Segments out of order, overlapping, empty, or a segment after the one with the target.
    SegmentOrder = "segment_order",
    /// Heights of a segment that do not follow one another.
    NotContiguous = "not_contiguous",
    /// A header whose identifier is not the hash of its fields (abstract records only).
    HeaderId = "header_id",
    /// A header that does not name the block before it.
    Link = "link",
    /// The header at the target's height is another block than the target.
    TargetId = "target_id",
    /// A header of a round before the round of the header before it.
    RoundOrder = "round_order",
    /// A header whose producer holds no seat in the derived table.
    UnknownProducer = "unknown_producer",
    /// A header not signed under the derived table's key of its producer.
    KeyMismatch = "key_mismatch",
    /// A header whose set hash is not the hash of the derived table.
    SetHashMismatch = "set_hash_mismatch",
    /// An event the account's authorization does not carry.
    EventUnauthorized = "event_unauthorized",
    /// An event of a form the verifier does not accept.
    EventShape = "event_shape",
    /// A consensus-key update of an account that holds no seat.
    RotationNotSeated = "rotation_not_seated",
    /// A second consensus-key update of one validator while one is waiting.
    RotationPending = "rotation_pending",
    /// An election off a check round.
    ElectionNotCheckRound = "election_not_check_round",
    /// An election on a header that opens no round.
    ElectionNotRoundStart = "election_not_round_start",
    /// An election while another one is waiting for its effect.
    ElectionPending = "election_pending",
    /// An election whose leaving account holds no seat or whose entering account holds one.
    ElectionMembership = "election_membership",
    /// A segment that does not make its first block's change final.
    SegmentNotFinal = "segment_not_final",
    /// No segment holds the target.
    TargetMissing = "target_missing",
    /// The target is not final in its segment.
    TargetNotFinal = "target_not_final",
    /// The tally refused a header.
    Tally = "tally",
    /// A count or a length above its limit.
    ProofLimit = "proof_limit",
    /// A key of the dictionary that the verifier never read.
    KeyUnreferenced = "key_unreferenced",
    /// The bytes end inside a field.
    Truncated = "truncated",
    /// Bytes after the end.
    TrailingBytes = "trailing_bytes",
    /// A version byte other than 1.
    ProofVersion = "proof_version",
    /// A key scheme the verifier does not know. A key's length is fixed by its scheme, so no code
    /// names a wrong length: a dictionary that ends inside a key is `truncated`.
    KeyScheme = "key_scheme",
    /// A key the scheme refuses (its weak-key rule).
    KeyWeak = "key_weak",
    /// Keys out of the ascending order of their ids, or a key twice.
    KeyOrder = "key_order",
    /// An event kind other than 01, 02 and 03.
    EventKind = "event_kind",
    /// A header that is not of version 1.
    HeaderVersion = "header_version",
    /// The signature verifier cannot judge (its self-test has not passed): no verdict.
    VerifierUnavailable = "verifier_unavailable",
}

coded_enum! {
    /// Why an event is unauthorized.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Cause;
    pub const fn code = "The cause's name, as the reference writes it.";
    /// The transaction is not in the header's payload root by its path.
    Inclusion = "inclusion",
    /// The proof of possession of the new key does not verify.
    Possession = "possession",
    /// The witness does not satisfy the account's record.
    Authorization = "authorization",
    /// The account holds no record and the proof carries no key whose address is the account.
    RecordUnknown = "record_unknown",
}

/// A refusal: its code, the cause of an unauthorized event, and where it was found (the segment and
/// the header inside it, counted from 0) when it belongs to one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    /// The code.
    pub code: RefusalCode,
    /// The cause, for [`RefusalCode::EventUnauthorized`].
    pub cause: Option<Cause>,
    /// The segment.
    pub segment: Option<u16>,
    /// The header inside the segment.
    pub header: Option<u16>,
}

impl Refusal {
    /// A refusal with no place.
    pub const fn of(code: RefusalCode) -> Refusal {
        Refusal {
            code,
            cause: None,
            segment: None,
            header: None,
        }
    }

    /// The same refusal at `segment` and `header`.
    #[must_use]
    pub fn at(self, segment: usize, header: usize) -> Refusal {
        Refusal {
            segment: u16::try_from(segment).ok(),
            header: u16::try_from(header).ok(),
            ..self
        }
    }
}

impl From<RefusalCode> for Refusal {
    fn from(code: RefusalCode) -> Refusal {
        Refusal::of(code)
    }
}

/// An account's authentication record, as a trusted point keeps it by key ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// Not recorded: only the key whose address is the account authorizes.
    Unrecorded,
    /// The account key.
    Key(KeyId),
    /// The account key and a second key, both.
    KeyAndSecond(KeyId, KeyId),
    /// At least `threshold` distinct members of `members`.
    Multisig {
        /// The number of members that must sign, from 1 to the number of members.
        threshold: u8,
        /// The member keys, in their order.
        members: Vec<KeyId>,
    },
    /// Unbound: the verifier holds no record of the account that the chain binds (a validator
    /// seated by an election, section 15). Its updates are judged by inclusion and possession
    /// only, its record changes have no effect, and its headers add no votes while a key update of
    /// it is in force and not yet final.
    Unbound,
}

/// A key change still waiting for its round: from `effect_round` on, `account` signs with `key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingKey {
    /// The round from which the key is in force.
    pub effect_round: u32,
    /// The validator account.
    pub account: Address,
    /// The new consensus key's id.
    pub key: KeyId,
}

/// An election recorded and waiting for its effect, with the header at which its block became final.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingElection {
    /// The height of the round-opening block that recorded it.
    pub height: u32,
    /// The account that leaves.
    pub leaving: Address,
    /// The account that enters.
    pub entering: Address,
    /// The entrant's consensus key in the key table of the effect round.
    pub entrant_key: KeyId,
    /// The height of the header at which the election's block became final.
    pub fin_height: u32,
    /// That header's round.
    pub fin_round: u32,
}

/// A seat of a trusted point: the account, its consensus key and its authentication record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedSeat {
    /// The validator account.
    pub account: Address,
    /// Its consensus key's id.
    pub consensus_key: KeyId,
    /// Its authentication record.
    pub record: Record,
}

/// A trusted point (section 15): a final block with its seated table, the set sequence, the key
/// changes still waiting for their round and a pending election, each seat's account record, and the
/// height from which the records were last taken from a trusted source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedPoint {
    /// The chain id.
    pub chain_id: u64,
    /// The genesis block's id.
    pub genesis_hash: [u8; 32],
    /// The block's height.
    pub height: u32,
    /// The block's round.
    pub round: u32,
    /// The block's id.
    pub block_id: BlockId,
    /// The hash of the seated table at the set sequence.
    pub set_hash: [u8; 32],
    /// The set sequence.
    pub sequence: u32,
    /// The height from which the account records were last taken from a trusted source.
    pub records_from: u32,
    /// The seats, ascending by account.
    pub seats: Vec<TrustedSeat>,
    /// The key changes waiting for their round, ascending by account.
    pub pending: Vec<PendingKey>,
    /// The election waiting for its effect.
    pub election: Option<PendingElection>,
}
