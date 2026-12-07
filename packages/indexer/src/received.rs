//! The received table (`indexer.md`, section 3): "received" means "credited", and a row exists for
//! an address exactly when a block credits it.
//!
//! [`rows`] is the table as a function of plain values: a block's height and time, the credits of
//! its transactions, its donations, its producer and the producer's payout. The vectors of class
//! I20 judge it, and the writer's derivation ([`crate::effects`]) is the same code, so the rows
//! the index stores are the rows the vectors describe.

use crate::effects::{self, Credit};

/// The kinds of row the transactions cause, in table order (the asset group's kinds last).
pub const TRANSACTION_KINDS: [&str; 7] = [
    "issue",
    "transfer",
    "asset_create",
    "time_lock_claim",
    "htlc_claim",
    "htlc_refund",
    "swap",
];

/// [`TRANSACTION_KINDS`] as the list of an SQL `IN`.
pub const TRANSACTION_KINDS_SQL: &str = "'issue', 'transfer', 'asset_create', 'time_lock_claim', \
     'htlc_claim', 'htlc_refund', 'swap'";

/// Every kind, in table order.
pub const ALL_KINDS: [&str; 9] = [
    "issue",
    "transfer",
    "donation",
    "reward",
    "asset_create",
    "time_lock_claim",
    "htlc_claim",
    "htlc_refund",
    "swap",
];

/// A transaction as the table sees it: what it sends and to whom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxCredits {
    /// The transaction's id.
    pub id: [u8; 32],
    /// `GENESIS_ISSUE`, `TRANSFER`, or any other operation name (which causes no row).
    pub kind: String,
    /// The sending account.
    pub sender: [u8; 32],
    /// The asset.
    pub asset: [u8; 32],
    /// The records or outputs, in body order: recipient and amount.
    pub outputs: Vec<([u8; 32], u128)>,
}

/// One row of the table with its block and transaction, in the form of the vectors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The block's height.
    pub height: u32,
    /// The block's time, in seconds since the network epoch.
    pub timestamp: u32,
    /// The transaction, none for a block-level row.
    pub transaction: Option<[u8; 32]>,
    /// The transaction's position, or the block's transaction count for a block-level row.
    pub index: u32,
    /// `issue`, `transfer`, `donation` or `reward`.
    pub kind: &'static str,
    /// The credited address.
    pub address: [u8; 32],
    /// The sending account, for `transfer`.
    pub sender: Option<[u8; 32]>,
    /// The amount, above zero.
    pub amount: u128,
    /// The asset.
    pub currency: [u8; 32],
}

/// The credits of one transaction at `position`: one row per record of a `GENESIS_ISSUE`, one per
/// output of a `TRANSFER`, none for any other operation.
pub fn credits_of_outputs(position: u32, transaction: &TxCredits) -> Vec<Credit> {
    let (kind, sender) = match transaction.kind.as_str() {
        "GENESIS_ISSUE" => ("issue", None),
        "TRANSFER" => ("transfer", Some(transaction.sender)),
        _ => return Vec::new(),
    };
    (transaction.outputs.iter())
        .map(|(recipient, amount)| Credit {
            index: position,
            kind,
            address: *recipient,
            sender,
            asset: transaction.asset,
            amount: *amount,
        })
        .collect()
}

/// The rows of the block at `height`, in table order: the transactions' rows in block order, then
/// the donations in ascending address order, then the producer's payout (not at height 1). A
/// donation or payout of nothing has no row.
pub fn rows(
    height: u32,
    timestamp: u32,
    transactions: &[TxCredits],
    donations: &[([u8; 32], u128)],
    producer: [u8; 32],
    forger_payout: u128,
) -> Vec<Row> {
    let mut credits: Vec<(Credit, Option<[u8; 32]>)> = Vec::new();
    for (position, transaction) in transactions.iter().enumerate() {
        let position = u32::try_from(position).unwrap_or(u32::MAX);
        for credit in credits_of_outputs(position, transaction) {
            credits.push((credit, Some(transaction.id)));
        }
    }
    let count = u32::try_from(transactions.len()).unwrap_or(u32::MAX);
    let mut sorted = donations.to_vec();
    sorted.sort_unstable();
    let payout = if height > 1 { forger_payout } else { 0 };
    for credit in effects::block_credits(count, &sorted, producer, payout) {
        credits.push((credit, None));
    }
    (credits.into_iter())
        .map(|(credit, transaction)| Row {
            height,
            timestamp,
            transaction,
            index: credit.index,
            kind: credit.kind,
            address: credit.address,
            sender: credit.sender,
            amount: credit.amount,
            currency: credit.asset,
        })
        .collect()
}
