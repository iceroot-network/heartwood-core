//! Error types of the crate.
//!
//! A transaction the pool does not take is a [`Refusal`]: an error code and a message, which the
//! batch result reports for its entry. A failure of `pool.sqlite` is a [`StorageError`], which is
//! fatal for the node. A post with more transactions than the pool's per-request count is refused
//! as a whole ([`AddError::TooManyEntries`]).

use std::fmt;
use std::path::PathBuf;

use thiserror::Error;

/// The error codes of the pool.
///
/// There is no `ERR_EXPIRED`: no transaction carries an expiration, so none expires. There is no
/// network code either: a transaction names no network, and one signed for another chain fails its
/// witness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PoolCode {
    /// `ERR_DUPLICATE`: the transaction is already in the pool.
    Duplicate,
    /// `ERR_TOO_LARGE`: the transaction is longer than `block.maxTransactionBytes`.
    TooLarge,
    /// `ERR_LOW_FEE`: the fee is below the floor of `fees.md`.
    LowFee,
    /// `ERR_POOL_FULL`: the pool is full and the fee is not above the lowest. The transaction was
    /// valid (an `excess` of the API's answer).
    PoolFull,
    /// `ERR_EXCEEDS_MAX_COUNT`: the sender has `maxTransactionsPerSender` transactions in the
    /// pool. The transaction was valid (an `excess` of the API's answer).
    ExceedsMaxCount,
    /// `ERR_APPLY`: the transaction cannot be applied to its sender's view, or may not enter the
    /// pool (a claim against a holder with something pending included).
    Apply,
    /// `ERR_BAD_DATA`: the entry does not decode.
    BadData,
    /// `ERR_RETRY`: the sender's view cannot be built now (a pending transaction of the sender no
    /// longer applies and awaits the next clean-up), or the signature verifier is unavailable in
    /// this process. Nothing is said against the transaction: send it again later.
    Retry,
    /// `ERR_OTHER`: any other refusal, such as a transaction of a type that is reserved or not
    /// defined, or a pool that is switched off.
    Other,
    /// `ERR_BAD_WITNESS`: a transaction whose witness the sender's keys do not authorise (a member
    /// the account lacks, a carried key that is not its key, a signature that does not verify).
    /// Whether it counts against the peer or client that sent it is [`Refusal::attributable`].
    BadWitness,
    /// `ERR_BAD_PROOF`: a transaction whose witness verified but whose body carries a proof of
    /// possession that does not, or whose claim carries an authorization that does not.
    BadProof,
    /// `ERR_OFFLINE`: a vote for a validator, or a revoke by one, that the attestations do not show
    /// online (attestation v2).
    Offline,
}

impl PoolCode {
    /// The code as text.
    pub const fn as_str(self) -> &'static str {
        match self {
            PoolCode::Duplicate => "ERR_DUPLICATE",
            PoolCode::TooLarge => "ERR_TOO_LARGE",
            PoolCode::LowFee => "ERR_LOW_FEE",
            PoolCode::PoolFull => "ERR_POOL_FULL",
            PoolCode::ExceedsMaxCount => "ERR_EXCEEDS_MAX_COUNT",
            PoolCode::Apply => "ERR_APPLY",
            PoolCode::BadData => "ERR_BAD_DATA",
            PoolCode::Retry => "ERR_RETRY",
            PoolCode::Other => "ERR_OTHER",
            PoolCode::BadWitness => "ERR_BAD_WITNESS",
            PoolCode::BadProof => "ERR_BAD_PROOF",
            PoolCode::Offline => "ERR_OFFLINE",
        }
    }

    /// Whether the transaction was not admitted for lack of room (valid, or at its sender's next
    /// nonce, where the room is judged before the view): the API reports it as an `excess` and not
    /// as an invalid transaction.
    pub const fn is_excess(self) -> bool {
        matches!(self, PoolCode::PoolFull | PoolCode::ExceedsMaxCount)
    }
}

impl fmt::Display for PoolCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A transaction the pool does not take: a code, the stable reason, and a message.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{code}: {message}")]
pub struct Refusal {
    /// The code.
    pub code: PoolCode,
    /// The stable lower-case reason: the refusal code of `operations.md`, `transactions.md` or
    /// `fees.md` that the rules gave (`bad_nonce`, `fee_too_low`, `bad_proof`), or the pool's own
    /// (`already_in_pool`, `pool_full`, `sender_pool_limit`, `validator_offline`,
    /// `holder_pending`, `claim_pending`, `pool_disabled`, `verifier_unavailable`,
    /// `view_unavailable`).
    pub reason: &'static str,
    /// The message: it begins with the reason and goes on with the particulars. It never carries
    /// a key's or a signature's bytes.
    pub message: String,
    /// Whether the refusal is a failure that counts against whoever submitted the transaction: a
    /// witness, a proof of possession or an authorization that did not verify, judged where the
    /// sender's next nonce was the transaction's and the state the verification used held no
    /// pending key change of the account whose key it was. Decided where the verification ran.
    pub attributable: bool,
}

impl Refusal {
    /// A refusal with `code`, `reason` and `message` (which begins with the reason), which counts
    /// against no one.
    pub fn new(code: PoolCode, reason: &'static str, message: impl Into<String>) -> Refusal {
        Refusal {
            code,
            reason,
            message: message.into(),
            attributable: false,
        }
    }

    /// This refusal, marked as counting against whoever submitted the transaction when `counts`.
    pub fn attributed(mut self, counts: bool) -> Refusal {
        self.attributable = counts;
        self
    }
}

/// Why a transaction was not added to the pool.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AddError {
    /// The pool refused it.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// The storage failed (fatal).
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// A post carries more transactions than the pool's per-request count (`wire.md`, limits).
    /// Nothing in it is admitted.
    #[error("{count} transactions in one request, at most {max}")]
    TooManyEntries {
        /// How many the request carries.
        count: usize,
        /// The pool's per-request count.
        max: usize,
    },
}

/// `pool.sqlite` could not be opened, written or read. Fatal for the node.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StorageError {
    /// SQLite could not open the file or refused a statement.
    #[error("pool storage: SQLite: {0}")]
    Sqlite(String),
    /// A file of the pool's storage could not be created or removed.
    #[error("pool storage: {}: {detail}", path.display())]
    File {
        /// The file or directory.
        path: PathBuf,
        /// Why.
        detail: String,
    },
    /// A stored row cannot be read back.
    #[error("pool storage: a stored row cannot be read: {0}")]
    CorruptRow(String),
}

impl From<rusqlite::Error> for StorageError {
    fn from(error: rusqlite::Error) -> StorageError {
        StorageError::Sqlite(error.to_string())
    }
}
