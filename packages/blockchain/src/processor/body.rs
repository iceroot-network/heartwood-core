//! A block's body against its header: the transactions read as transactions (row 0) and the checks
//! of row 6 of `blocks.md`, Validity, in the order of the specification.
//!
//! These are plain functions over the decoded header and transactions, with no state and no key.

use heartwood_crypto::Params;
use heartwood_crypto::blocks::BlockHeader;
use heartwood_crypto::blocks::merkle::{payload_root, witness_root};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};

/// The limits of a block above height 1 (`block.maxTransactions` and `block.maxPayload`); at
/// height 1 neither applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyLimits {
    /// The most transactions in a block.
    pub max_transactions: u32,
    /// The most payload bytes in a block.
    pub max_payload: u32,
}

impl BodyLimits {
    /// The limits `params` give, or `None` while either is unset.
    pub fn of(params: &Params) -> Option<BodyLimits> {
        match (params.max_transactions, params.max_payload) {
            (Some(max_transactions), Some(max_payload)) => Some(BodyLimits {
                max_transactions,
                max_payload,
            }),
            _ => None,
        }
    }

    /// Whether a header that claims `count` transactions and a payload of `payload_length` bytes
    /// is within the limits. Plain values: a header over a limit has no body that can satisfy
    /// row 6, so it is refused on the header's own claim, before any signature work.
    pub const fn holds(self, count: u32, payload_length: u32) -> bool {
        count <= self.max_transactions && payload_length <= self.max_payload
    }
}

/// The refusals of row 6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyRefusal {
    /// `payload_length` is not the sum of the framed transactions' byte lengths.
    PayloadLengthMismatch,
    /// More than `block.maxTransactions` transactions.
    TooManyTransactions,
    /// The payload is longer than `block.maxPayload`.
    PayloadTooLarge,
    /// The fees add up to more than `2^128 - 1`.
    AmountOverflow,
    /// `total_fee` is not the sum of the fees.
    TotalFeeMismatch,
    /// `payload_root` is not the root over the transaction ids.
    PayloadRootMismatch,
    /// `witness_root` is not the root over the witness leaves.
    WitnessRootMismatch,
}

impl BodyRefusal {
    /// Whether the refusal compares the header with the body, so that a peer that serves the
    /// header with another body causes it: those are a bad body (the block id stays valid). The
    /// count and payload limits are judged on a payload length that already equals the header's,
    /// so they depend on the header alone and refuse the id.
    pub const fn is_body_defect(self) -> bool {
        !matches!(
            self,
            BodyRefusal::TooManyTransactions | BodyRefusal::PayloadTooLarge
        )
    }

    /// The specification's code.
    pub const fn code(self) -> &'static str {
        match self {
            BodyRefusal::PayloadLengthMismatch => "payload_length_mismatch",
            BodyRefusal::TooManyTransactions => "too_many_transactions",
            BodyRefusal::PayloadTooLarge => "payload_too_large",
            BodyRefusal::AmountOverflow => "amount_overflow",
            BodyRefusal::TotalFeeMismatch => "total_fee_mismatch",
            BodyRefusal::PayloadRootMismatch => "payload_root_mismatch",
            BodyRefusal::WitnessRootMismatch => "witness_root_mismatch",
        }
    }
}

/// Row 0 for the body: every transaction decoded under `rules`, in block order. The first one that
/// does not decode is refused with its code and position.
pub fn decode_transactions(
    bytes: &[&[u8]],
    rules: &TxRules,
) -> Result<Vec<Transaction<Operation>>, (usize, &'static str)> {
    let mut transactions = Vec::with_capacity(bytes.len());
    for (index, bytes) in bytes.iter().enumerate() {
        match Transaction::<Operation>::decode(bytes, rules) {
            Ok(transaction) => transactions.push(transaction),
            Err(error) => return Err((index, error.code())),
        }
    }
    Ok(transactions)
}

/// Row 6, in the order of the specification: the payload length, then (above height 1, `limits`
/// given) the count and the payload against their limits, then the fee sum, `total_fee`, the payload
/// root and the witness root. A block that fails two checks is refused with the earlier.
pub fn check_body(
    header: &BlockHeader,
    transactions: &[Transaction<Operation>],
    limits: Option<BodyLimits>,
) -> Result<(), BodyRefusal> {
    let payload = transactions
        .iter()
        .try_fold(0_u64, |sum, transaction| {
            u64::try_from(transaction.len())
                .ok()
                .and_then(|length| sum.checked_add(length))
        })
        .ok_or(BodyRefusal::PayloadLengthMismatch)?;
    if payload != u64::from(header.payload_length) {
        return Err(BodyRefusal::PayloadLengthMismatch);
    }
    if let Some(limits) = limits {
        if u64::try_from(transactions.len())
            .map_or(true, |count| count > u64::from(limits.max_transactions))
        {
            return Err(BodyRefusal::TooManyTransactions);
        }
        if payload > u64::from(limits.max_payload) {
            return Err(BodyRefusal::PayloadTooLarge);
        }
    }
    let total_fee = transactions
        .iter()
        .try_fold(0_u128, |sum, transaction| {
            sum.checked_add(transaction.unsigned().fee)
        })
        .ok_or(BodyRefusal::AmountOverflow)?;
    if total_fee != header.total_fee {
        return Err(BodyRefusal::TotalFeeMismatch);
    }
    let ids: Vec<[u8; 32]> = transactions.iter().map(|t| t.id().0).collect();
    if payload_root(&ids) != header.payload_root {
        return Err(BodyRefusal::PayloadRootMismatch);
    }
    let witnesses: Vec<&[u8]> = transactions
        .iter()
        .map(Transaction::witness_bytes)
        .collect();
    if witness_root(&witnesses) != header.witness_root {
        return Err(BodyRefusal::WitnessRootMismatch);
    }
    Ok(())
}
