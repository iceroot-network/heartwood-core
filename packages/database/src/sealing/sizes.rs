//! Lengths justified by what remains of a sealed block.
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::codec::{
    MAX_TRANSACTION_BYTES, MAX_WITNESS_ENTRIES, WITNESS_KEY_LEN, WITNESS_SIGNATURE_LEN,
};
use heartwood_crypto::transactions::types::Operation;

use super::authority;

const ENTRY: usize = 6 + WITNESS_SIGNATURE_LEN;

/// Original lengths for a decoded sealed block, in body order. Only the full authority
/// rows have a directly measurable witness. First sends carry one key and signature.
/// Evidence has a count byte only. Other rows need at least one signature, so an exact
/// aggregate minimum fixes every length. A surplus with several possible recipients
/// needs historical key thresholds to disambiguate and stays unknown here.
pub fn signed_sizes(
    transactions: &[Transaction<Operation>],
    payload_length: u32,
) -> Result<Vec<Option<usize>>, String> {
    let mut left = usize::try_from(payload_length).map_err(|_| "payload length")?;
    let mut capacity = 0usize;
    let mut sizes = Vec::with_capacity(transactions.len());
    for tx in transactions {
        let operation = &tx.unsigned().operation;
        let unsigned = tx.unsigned_bytes().len();
        let (minimum, fixed) = if authority(operation.kind()) {
            (tx.len(), true)
        } else if matches!(operation, Operation::Evidence(_)) {
            (unsigned + 1, true)
        } else if tx.unsigned().nonce == 1 {
            (unsigned + 1 + WITNESS_KEY_LEN + ENTRY, true)
        } else {
            (unsigned + 1 + ENTRY, false)
        };
        left = left.checked_sub(minimum).ok_or("short signed payload")?;
        let room = MAX_TRANSACTION_BYTES
            .checked_sub(minimum)
            .ok_or("long signed transaction")?;
        let extra = if fixed {
            0
        } else {
            (room / ENTRY).min(usize::from(MAX_WITNESS_ENTRIES) - 1)
        };
        capacity += extra;
        sizes.push((minimum, extra));
    }
    if !left.is_multiple_of(ENTRY) || left / ENTRY > capacity {
        return Err("impossible signed payload".into());
    }
    let surplus = left / ENTRY;
    Ok(sizes
        .into_iter()
        .map(|(minimum, extra)| {
            let least = surplus.saturating_sub(capacity - extra);
            let greatest = surplus.min(extra);
            (least == greatest).then_some(minimum + least * ENTRY)
        })
        .collect())
}
