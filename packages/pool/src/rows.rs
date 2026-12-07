//! The work a transaction does on balances: how many balance rows the accounts it writes hold.
//!
//! An account keeps all its balances in one record, so a write to it costs time and undo memory in
//! proportion to the assets it holds, a number any sender can raise for any account. The pool
//! therefore refuses, at admission, and leaves out of a collation, a transaction whose accounts
//! hold more rows than [`Options::max_touched_balance_rows`](crate::Options). It is a rule of this
//! node's pool, not of a block: a block that carries such a transaction is judged by the rules of
//! the operation alone.

use std::collections::BTreeSet;

use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_state::Ledger;
use heartwood_transactions::pool_query::balance_rows;

use crate::errors::{PoolCode, Refusal};

/// The accounts `transaction` writes, besides its sender, on `ledger`: the recipients of a transfer
/// and of an asset creation, the maker of a swap, the recipient and the sender of the escrow
/// entries a claim or a refund closes.
fn written(ledger: &Ledger, transaction: &Transaction<Operation>) -> BTreeSet<[u8; 32]> {
    let mut accounts = BTreeSet::new();
    accounts.insert(transaction.unsigned().sender);
    let entry = |id| ledger.escrow().and_then(|escrow| escrow.get(id));
    match &transaction.unsigned().operation {
        Operation::Transfer(transfer) => {
            accounts.extend(transfer.lines.iter().map(|line| line.recipient));
        }
        Operation::AssetCreate(creation) => {
            accounts.extend(
                creation
                    .distribution()
                    .iter()
                    .map(|entry| *entry.recipient.as_bytes()),
            );
        }
        Operation::Swap(swap) => {
            accounts.insert(*swap.offer().maker().as_bytes());
        }
        Operation::TimeLockClaim(claim) => {
            for id in claim.ids() {
                if let Some(held) = entry(id) {
                    accounts.insert(*held.recipient.as_bytes());
                }
            }
        }
        Operation::HtlcClaim(claim) => {
            if let Some(held) = entry(&claim.escrow) {
                accounts.insert(*held.recipient.as_bytes());
            }
        }
        Operation::HtlcRefund(refund) => {
            if let Some(held) = entry(&refund.escrow) {
                accounts.insert(*held.sender.as_bytes());
            }
        }
        _ => {}
    }
    accounts
}

/// The balance rows held by the accounts `transaction` writes, on `ledger`.
pub(crate) fn touched_rows(ledger: &Ledger, transaction: &Transaction<Operation>) -> usize {
    written(ledger, transaction)
        .iter()
        .map(|account| balance_rows(ledger, account))
        .sum()
}

/// The refusal of a transaction whose accounts hold more rows than `max`.
pub(crate) fn refusal(max: usize) -> Refusal {
    Refusal::new(
        PoolCode::Apply,
        "too_many_balance_rows",
        format!(
            "too_many_balance_rows: the accounts the transaction writes hold more than {max} balances in all"
        ),
    )
}
