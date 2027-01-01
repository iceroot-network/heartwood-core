//! The v1 projection and witness vector. All lengths and positions are checked before use.
use heartwood_crypto::blocks::merkle::witness_leaf;
use heartwood_crypto::transactions::codec::{FORMAT_V1, WITNESS_KEY_LEN, WITNESS_SIGNATURE_LEN};
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_crypto::utils::bytes::Reader;
use std::collections::BTreeSet;

/// A transaction decoded under the supplied historical rules.
pub type Tx = Transaction<Operation>;
type Hash = [u8; 32];

/// Exhaustive so that adding an operation requires a new retention decision.
pub fn authority(kind: OperationKind) -> bool {
    use OperationKind::*;
    match kind {
        SecondKeyRegister | ValidatorRegister | ValidatorResign | KeyRotate | ValidatorUpdate
        | MultisigRegister => true,
        GenesisIssue | Evidence | Transfer | Burn | Vote | NameRegister | NameClaim
        | ShareDeclare | AssetCreate | AssetMetadataUpdate | AuthorityPropose | AuthorityAccept
        | AuthorityCancel | AuthorityRenounce | TimeLockTransfer | TimeLockClaim | HtlcLock
        | HtlcClaim | HtlcRefund | Swap | AssetExit => false,
    }
}

/// Decode a historical unsigned body with space for a feasible witness shape.
/// Empty signature slots serve only to exercise the canonical transaction decoder.
/// They are never evidence, original bytes, a signed size or an input to a root.
pub fn project(u: &[u8], key: &[u8], count: u8, rules: &TxRules) -> Result<Tx, String> {
    if count > rules.max_witness_entries
        || u.len() > rules.max_transaction_bytes
        || (!key.is_empty() && key.len() != WITNESS_KEY_LEN)
    {
        return Err("invalid historical shape".into());
    }
    let mut bytes = u.to_vec();
    bytes.push(count);
    for member in 0..count {
        bytes.extend([0x02, member]);
        let carried = if member == 0 { key } else { &[] };
        bytes.extend(
            u16::try_from(carried.len())
                .map_err(|_| "key length")?
                .to_le_bytes(),
        );
        bytes.extend(carried);
        bytes.extend(
            u16::try_from(WITNESS_SIGNATURE_LEN)
                .map_err(|_| "signature length")?
                .to_le_bytes(),
        );
        bytes.resize(bytes.len() + WITNESS_SIGNATURE_LEN, 0);
    }
    let tx = Tx::decode(&bytes, rules).map_err(|err| err.code())?;
    if tx.unsigned_bytes() != u {
        return Err("incorrect unsigned boundary".into());
    }
    Ok(tx)
}

/// Decode one historical row. The transaction is a projection for non-authority rows.
/// Only the returned leaf belongs in a witness tree.
pub fn decode_row(row: &[u8], rules: &TxRules) -> Result<(Tx, Hash), String> {
    // Evidence expands from 00 to d. A recorded size is never an original size.
    if row.len() > rules.max_transaction_bytes.saturating_add(31) {
        return Err("history row too large".into());
    }
    let mut reader = Reader::new(row);
    if reader.u8().ok() != Some(FORMAT_V1) {
        return Err("history format".into());
    }
    let group = reader.u32_le().map_err(|_| "group")?;
    let ty = reader.u16_le().map_err(|_| "type")?;
    let kind = OperationKind::from_pair(group, ty).ok_or("unknown kind")?;
    if kind == OperationKind::GenesisIssue {
        return Err("genesis only".into());
    }
    if authority(kind) {
        let tx = Tx::decode(row, rules).map_err(|err| err.code())?;
        let d = witness_leaf(tx.witness_bytes());
        return Ok((tx, d));
    }
    let first = reader.u64_le().map_err(|_| "nonce")? == 1;
    let key_len = if first { WITNESS_KEY_LEN } else { 0 };
    let end = row
        .len()
        .checked_sub(key_len + 32)
        .ok_or("short history row")?;
    let (u, tail) = row.split_at(end);
    let (digest, key) = tail.split_at(32);
    let d: Hash = digest.try_into().map_err(|_| "digest length")?;
    let evidence = kind == OperationKind::Evidence;
    if evidence && d != witness_leaf(&[0]) {
        return Err("nonempty evidence witness".into());
    }
    let tx = project(u, key, u8::from(!evidence), rules)?;
    Ok((tx, d))
}

/// Permanent rows and the optionally present v1 vector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Split {
    /// Permanent rows, in transaction order.
    pub rows: Vec<Vec<u8>>,
    /// Absent exactly when no witness is removable.
    pub vector: Option<Vec<u8>>,
}

const MAX_VECTOR: usize = 4_195_509;

/// Split canonical full transactions in block order.
pub fn split(rows: &[Vec<u8>], rules: &TxRules) -> Result<Split, String> {
    if rules.in_genesis || rows.len() > 150 {
        return Err("unsupported block".into());
    }
    let mut seen = BTreeSet::new();
    let mut permanent = Vec::with_capacity(rows.len());
    let mut bytes = vec![1, 0, 0, 0, 0];
    let mut count = 0u32;
    let mut budget = 4_194_304usize;
    for (i, raw) in (0u32..).zip(rows) {
        budget = budget.checked_sub(raw.len()).ok_or("payload over budget")?;
        let tx = Tx::decode(raw, rules).map_err(|e| e.code())?;
        let kind = tx.unsigned().operation.kind();
        if kind == OperationKind::GenesisIssue || !seen.insert(tx.id()) {
            return Err("issuance or duplicate id".into());
        }
        if authority(kind) {
            permanent.push(raw.clone());
        } else {
            let mut row = tx.unsigned_bytes().to_vec();
            row.extend(witness_leaf(tx.witness_bytes()));
            if let Some(key) = tx.carried_key() {
                row.extend(key.as_bytes());
            }
            permanent.push(row);
            let w = tx.witness_bytes();
            let len = u32::try_from(w.len()).map_err(|_| "length")?;
            if len == 0
                || bytes
                    .len()
                    .checked_add(8)
                    .and_then(|n| n.checked_add(w.len()))
                    .is_none_or(|v| v > MAX_VECTOR)
            {
                return Err("invalid witness length".into());
            }
            bytes.extend(i.to_le_bytes());
            bytes.extend(len.to_le_bytes());
            bytes.extend(w);
            count = count.checked_add(1).ok_or("count")?;
        }
    }
    bytes
        .get_mut(1..5)
        .ok_or("count")?
        .copy_from_slice(&count.to_le_bytes());
    Ok(Split {
        rows: permanent,
        vector: (count > 0).then_some(bytes),
    })
}

type ResultFrame<T> = Result<T, String>;
fn start<'a>(bytes: Option<&'a [u8]>, n: u32, max: usize) -> ResultFrame<(Reader<'a>, u32)> {
    let Some(bytes) = bytes else {
        return Ok((Reader::new(&[]), 0));
    };
    if !(14..=max.min(MAX_VECTOR)).contains(&bytes.len()) {
        return Err("vector size".into());
    }
    let mut r = Reader::new(bytes);
    if r.u8().map_err(|_| "version")? != 1 {
        return Err("vector version".into());
    }
    let count = r.u32_le().map_err(|_| "frame")?;
    if count == 0 || count > n {
        return Err("vector count".into());
    }
    Ok((r, count))
}

fn entry<'a>(r: &mut Reader<'a>, pos: u32, budget: usize) -> ResultFrame<&'a [u8]> {
    if r.u32_le().map_err(|_| "frame")? != pos {
        return Err("wrong sequence".into());
    }
    let len = usize::try_from(r.u32_le().map_err(|_| "frame")?).map_err(|_| "length")?;
    if len == 0 || len > budget {
        return Err("witness over budget".into());
    }
    Ok(r.bytes(len).map_err(|_| "truncated witness")?)
}

/// Reassemble a full block body. A missing witness never changes the interpretation.
pub fn join(
    rows: &[Vec<u8>],
    bytes: Option<&[u8]>,
    rules: &TxRules,
) -> Result<Vec<Vec<u8>>, String> {
    let n = u32::try_from(rows.len()).map_err(|_| "count")?;
    if n > 150 || rules.in_genesis {
        return Err("unsupported block".into());
    }
    let (mut reader, mut left) = start(bytes, n, MAX_VECTOR)?;
    let mut full = Vec::new();
    for (pos, row) in (0u32..).zip(rows) {
        let (tx, d) = decode_row(row, rules)?;
        if authority(tx.unsigned().operation.kind()) {
            full.push(tx);
            continue;
        }
        left = left.checked_sub(1).ok_or("missing witness")?;
        let u = tx.unsigned_bytes();
        let w = entry(
            &mut reader,
            pos,
            rules
                .max_transaction_bytes
                .checked_sub(u.len())
                .ok_or("oversize U")?,
        )?;
        if witness_leaf(w) != d {
            return Err("digest differs".into());
        }
        let original = Tx::decode(&[u, w].concat(), rules).map_err(|e| e.code())?;
        if original.unsigned_bytes() != u || original.carried_key() != tx.carried_key() {
            return Err("unsigned boundary or first key differs".into());
        }
        full.push(original);
    }
    if left != 0 || !reader.is_empty() {
        return Err("surplus witnesses or bytes".into());
    }
    let mut budget = 4_194_304usize;
    let mut seen = BTreeSet::new();
    for tx in &full {
        budget = budget.checked_sub(tx.len()).ok_or("payload over budget")?;
        if !seen.insert(tx.id()) {
            return Err("duplicate id".into());
        }
    }
    Ok(full.iter().map(|tx| tx.bytes().to_vec()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signing_authority_registry() {
        let kept: Vec<_> = OperationKind::ALL
            .into_iter()
            .chain(OperationKind::ASSETS)
            .filter(|k| authority(*k))
            .map(|k| (k.group(), k.type_id()))
            .collect();
        assert_eq!(kept, [(1, 1), (1, 2), (1, 7), (2, 3), (2, 4), (2, 5)]);
    }
    #[test]
    fn evidence_frame() {
        use heartwood_crypto::blocks::merkle::root;
        use heartwood_primitives::hex;
        let bytes = hex::decode("0101000000010000000100000000").unwrap();
        let (mut reader, count) = start(Some(&bytes), 2, 22).unwrap();
        assert_eq!(count, 1);
        let w = entry(&mut reader, 1, 1).unwrap();
        assert_eq!(w, [0]);
        assert!(reader.is_empty());
        let d = witness_leaf(w);
        assert_eq!(
            hex::encode(&d),
            "e5bcb2527c7a7ab7a0d09d5aaa85567da16d53c39ce86eeea2666602fa8b8005"
        );
        assert_eq!(
            hex::encode(&root(&[d])),
            "db920c1a1c9e99fc4d1e51a6cd040f30cd2f3d57a104290f25d0f44c0f51468a"
        );
    }

    #[test]
    fn blob_length_is_bounded_by_the_header_before_copying() {
        use crate::sealing::read_vector;
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE block_witnesses(height INTEGER PRIMARY KEY, bytes BLOB);
        INSERT INTO block_witnesses VALUES(2,zeroblob(22));",
        )
        .unwrap();
        assert!(read_vector(&db, 3, 1, 1).unwrap().is_none());
        assert!(read_vector(&db, 2, 2, 1).unwrap().is_some());
        for (n, length) in [(0, 100), (1, 8), (2, 0), (151, 1), (1, 4_194_305)] {
            assert!(read_vector(&db, 2, n, length).is_err());
        }
    }
}
