//! Read the header, tag, vector and transaction rows in one snapshot.
use heartwood_crypto::assets::TimeLockBounds;
use heartwood_crypto::blocks::merkle::{payload_root, root, witness_leaf};
use heartwood_crypto::managers::SeedbedFeatures;
use heartwood_crypto::transactions::{TxRules, VoteLimits};
use rusqlite::{Connection, OptionalExtension};
use std::collections::BTreeSet;

use super::{HistoryBlock, Tx, cursor, decode_row, join, split};
use crate::{DatabaseError, StoredBlock, TransactionRow, read, write};

pub(super) fn bad(s: impl Into<String>) -> DatabaseError {
    crate::values::corrupt("sealed history", s)
}

/// Structural v1 decoding of previously validated records. Execution and proof replay
/// separately apply the actual, potentially tighter rules for the historical opener.
pub fn storage_rules() -> TxRules {
    TxRules {
        max_witness_entries: u8::MAX,
        evidence_active: true,
        seedbed: SeedbedFeatures {
            assets: true,
            time_locks: true,
            htlc: true,
            swaps: true,
        },
        time_locks: Some(TimeLockBounds {
            max_entries: 256,
            last_slot: u32::MAX,
        }),
        votes: VoteLimits {
            min_entries: 1,
            max_entries: 255,
            max_basis_points: 10_000,
            max_content_bytes: 32_768,
        },
        ..TxRules::default()
    }
}

pub(crate) fn history(
    c: &Connection,
    activation: Option<u32>,
    load: impl FnOnce() -> Result<Option<StoredBlock>, DatabaseError>,
) -> Result<Option<HistoryBlock>, DatabaseError> {
    if activation.is_none() {
        return Ok(load()?.map(HistoryBlock::full));
    }
    read::in_snapshot(c, || load()?.map(|b| materialize(c, b)).transpose())
}

/// Bound both stores' disposable BLOBs against the signed header before
/// SQLite returns their bytes. An out-of-range row yields a type error,
/// distinct from the absence of a row.
pub fn read_vector(
    c: &Connection,
    height: u32,
    count: u32,
    payload: u32,
) -> Result<Option<Vec<u8>>, DatabaseError> {
    let bound = if height <= 1 || count == 0 {
        0
    } else {
        if count > 150 || payload > 4_194_304 {
            return Err(bad("unsupported history block"));
        }
        count
            .checked_mul(8)
            .and_then(|n| n.checked_add(5))
            .and_then(|n| n.checked_add(payload))
            .ok_or_else(|| bad("vector bound"))?
    };
    Ok(c.prepare_cached(
        "SELECT CASE WHEN typeof(bytes)='blob' AND length(bytes) BETWEEN 14 AND ?2
           THEN bytes ELSE NULL END FROM block_witnesses WHERE height=?1",
    )?
    .query_row([height, bound], |r| r.get(0))
    .optional()?)
}

pub(super) fn vector(
    c: &Connection,
    stored: &StoredBlock,
) -> Result<Option<Vec<u8>>, DatabaseError> {
    let b = &stored.block;
    read_vector(c, b.height, b.number_of_transactions, b.payload_length)
}

pub(crate) fn materialize(
    c: &Connection,
    mut stored: StoredBlock,
) -> Result<HistoryBlock, DatabaseError> {
    let h = stored.block.height;
    let tag: u32 = c
        .prepare_cached("SELECT storage_tag FROM blocks WHERE height=?1")?
        .query_row([h], |r| r.get(0))?;
    let sealed = tag == 2;
    if tag > 2 || h == 0 || (h == 1 && tag != 0) || sealed != (h > 1 && h <= cursor(c)?) {
        return Err(bad("tag conflicts with cursor"));
    }
    let vector = vector(c, &stored)?;
    if tag == 1 {
        let rows: Vec<_> = stored
            .transactions
            .iter_mut()
            .map(|t| std::mem::take(&mut t.bytes))
            .collect();
        let joined = join(&rows, vector.as_deref(), &storage_rules()).map_err(bad)?;
        for (t, b) in stored.transactions.iter_mut().zip(joined) {
            t.bytes = b;
        }
    } else if vector.is_some() {
        return Err(bad("unexpected disposable row"));
    }
    if h > 1 {
        check_rows(&stored, sealed)?;
    }
    Ok(HistoryBlock { stored, sealed })
}

pub(super) fn check_rows(stored: &StoredBlock, sealed: bool) -> Result<(), DatabaseError> {
    let b = &stored.block;
    if b.version != 1
        || b.number_of_transactions > 150
        || b.payload_length > 4_194_304
        || usize::try_from(b.number_of_transactions).ok() != Some(stored.transactions.len())
    {
        return Err(bad("unsupported history block"));
    }
    let (mut seen, mut ids, mut leaves) = (BTreeSet::new(), Vec::new(), Vec::new());
    let (mut fees, mut payload) = (0u128, 0usize);
    let rules = storage_rules();
    for (position, t) in (0u32..).zip(&stored.transactions) {
        let (tx, d) = if sealed {
            decode_row(&t.bytes, &rules).map_err(bad)?
        } else {
            let tx = Tx::decode(&t.bytes, &rules).map_err(|e| bad(e.code()))?;
            let leaf = witness_leaf(tx.witness_bytes());
            (tx, leaf)
        };
        let u = tx.unsigned();
        if t.id != tx.id().0
            || !seen.insert(t.id)
            || t.sequence != position
            || t.block_height != b.height
            || t.sender != u.sender
            || t.fee != u.fee
            || (t.type_group, t.type_id) != u.operation.type_pair()
        {
            return Err(bad("historical transaction columns disagree"));
        }
        ids.push(t.id);
        leaves.push(d);
        fees = fees.checked_add(t.fee).ok_or_else(|| bad("fee overflow"))?;
        payload = payload
            .checked_add(t.bytes.len())
            .ok_or_else(|| bad("length overflow"))?;
    }
    if fees != b.total_fee
        || (!sealed && u32::try_from(payload).ok() != Some(b.payload_length))
        || payload_root(&ids) != b.payload_root
        || root(&leaves) != b.witness_root
    {
        return Err(bad("historical body differs from header"));
    }
    Ok(())
}

pub(crate) fn transactions(
    c: &Connection,
    rows: Vec<TransactionRow>,
) -> Result<Vec<TransactionRow>, DatabaseError> {
    let mut current = None;
    rows.into_iter()
        .map(|row| {
            let h = row.block_height;
            if current
                .as_ref()
                .is_none_or(|b: &StoredBlock| b.block.height != h)
            {
                current = Some(
                    materialize(
                        c,
                        read::block_at(c, h)?.ok_or_else(|| bad("missing parent"))?,
                    )?
                    .stored,
                );
            }
            let i = usize::try_from(row.sequence).map_err(|_| bad("sequence"))?;
            current
                .as_ref()
                .and_then(|b| b.transactions.get(i))
                .filter(|t| t.id == row.id)
                .cloned()
                .ok_or_else(|| bad("missing transaction"))
        })
        .collect()
}

pub(crate) fn transaction(
    c: &Connection,
    row: TransactionRow,
) -> Result<TransactionRow, DatabaseError> {
    transactions(c, vec![row])?
        .pop()
        .ok_or_else(|| bad("missing transaction"))
}

pub(crate) fn put(c: &Connection, stored: &StoredBlock) -> Result<(), DatabaseError> {
    check_rows(stored, false)?;
    let mut packed = stored.clone();
    let full: Vec<_> = packed
        .transactions
        .iter_mut()
        .map(|t| std::mem::take(&mut t.bytes))
        .collect();
    let split = split(&full, &storage_rules()).map_err(bad)?;
    for (row, raw) in packed.transactions.iter_mut().zip(split.rows) {
        row.bytes = raw;
    }
    write::put_block(c, &packed)?;
    let h = stored.block.height;
    c.execute("UPDATE blocks SET storage_tag=1 WHERE height=?1", [h])?;
    if let Some(vector) = split.vector {
        c.execute(
            "INSERT INTO block_witnesses(height,bytes) VALUES(?1,?2)",
            rusqlite::params![h, vector],
        )?;
    }
    Ok(())
}
