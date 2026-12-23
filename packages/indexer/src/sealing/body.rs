//! Read and check a whole physical block before rendering, or before asking to seal it.
use heartwood_blockchain::sealing::{Tx, authority, decode_row, join, signed_sizes, split};
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::merkle::{payload_root, root, witness_leaf};
use heartwood_crypto::transactions::TxRules;
use heartwood_state::milestone_values::params_of_block;
use heartwood_transactions::pool_query::tx_rules;
use rusqlite::{Connection, OptionalExtension};

use super::{corrupt, ensure};
use crate::writer::IndexError;

type Hash = [u8; 32];

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Frame {
    pub(super) tag: u8,
    pub(super) id: Hash,
    pub(super) parent: Hash,
    pub(super) payload: u32,
    pub(super) root: Hash,
    pub(super) witness: Hash,
    pub(super) ids: Vec<Hash>,
    pub(super) rows: Vec<Vec<u8>>,
    pub(super) vector: Option<Vec<u8>>,
    fees: u128,
    sizes: Vec<Option<usize>>,
    facts: Vec<Facts>,
}

#[derive(Debug, PartialEq, Eq)]
struct Facts {
    kind: (u32, u16),
    name: String,
    sender: Hash,
    nonce: u64,
    fee: u128,
    memo: String,
}

impl Facts {
    fn matches(&self, tx: &Tx) -> bool {
        let unsigned = tx.unsigned();
        self.kind == unsigned.operation.type_pair()
            && self.name == unsigned.operation.type_name()
            && self.sender == unsigned.sender
            && self.nonce == unsigned.nonce
            && self.fee == unsigned.fee
            && self.memo == unsigned.memo.as_str()
    }
}

pub(crate) struct Row {
    pub(crate) tx: Tx,
    pub(crate) digest: Hash,
    pub(crate) sealed: bool,
    pub(crate) size: Option<usize>,
}

pub(crate) struct Body {
    pub(crate) rows: Vec<Row>,
    pub(super) permanent: Vec<Vec<u8>>,
}

impl Frame {
    pub(super) fn read(db: &Connection, height: u32, through: u32) -> Result<Self, IndexError> {
        let select = "SELECT storage_tag,id,previous,payload_length,payload_root,
                            witness_root,total_fee,transactions FROM blocks WHERE height=?1";
        let (mut frame, count) = db.query_row(select, [height], |r| {
            let frame = Self {
                tag: r.get(0)?,
                id: r.get(1)?,
                parent: r.get(2)?,
                payload: r.get(3)?,
                root: r.get(4)?,
                witness: r.get(5)?,
                fees: u128::from_be_bytes(r.get(6)?),
                ids: Vec::new(),
                rows: Vec::new(),
                sizes: Vec::new(),
                facts: Vec::new(),
                vector: None,
            };
            Ok((frame, r.get::<_, u32>(7)?))
        })?;
        ensure(
            match height {
                1 => frame.tag == 0,
                _ if height <= through => frame.tag == 2,
                _ => frame.tag <= 1,
            },
            "storage tag conflicts with cursor",
        )?;
        ensure(
            height == 1 || (count <= 150 && frame.payload <= 4_194_304),
            "history exceeds block limits",
        )?;
        let count = usize::try_from(count).map_err(corrupt)?;
        let mut query = db.prepare(
            "SELECT position,id,bytes,size,size_known,type_group,type_id,type_name,sender,nonce,fee,memo
               FROM transactions WHERE height=?1 ORDER BY position",
        )?;
        let mut rows = query.query([height])?;
        let mut budget = usize::try_from(frame.payload)
            .map_err(corrupt)?
            .saturating_add(count.saturating_mul(31));
        while let Some(row) = rows.next()? {
            let position = usize::try_from(row.get::<_, u32>(0)?).map_err(corrupt)?;
            ensure(
                position == frame.ids.len() && position < count,
                "index sequence",
            )?;
            let raw = row.get_ref(2)?.as_blob().map_err(corrupt)?;
            budget = budget
                .checked_sub(raw.len())
                .ok_or_else(|| corrupt("oversize indexed rows"))?;
            let size = usize::try_from(row.get::<_, u32>(3)?).map_err(corrupt)?;
            ensure(
                row.get::<_, i64>(4)? == i64::from(size > 0),
                "index size flag",
            )?;
            frame.facts.push(Facts {
                kind: (row.get(5)?, row.get(6)?),
                name: row.get(7)?,
                sender: row.get(8)?,
                nonce: u64::from_be_bytes(row.get(9)?),
                fee: u128::from_be_bytes(row.get(10)?),
                memo: row.get(11)?,
            });
            frame.ids.push(row.get(1)?);
            frame.rows.push(raw.to_vec());
            frame.sizes.push((size > 0).then_some(size));
        }
        ensure(frame.ids.len() == count, "missing index transaction")?;
        frame.vector = db
            .query_row(
                "SELECT bytes FROM block_witnesses WHERE height=?1",
                [height],
                |r| r.get(0),
            )
            .optional()?;
        ensure(
            frame.tag == 1 || frame.vector.is_none(),
            "unexpected witness vector",
        )?;
        Ok(frame)
    }

    pub(super) fn checked(&self, rules: &TxRules, mask: bool) -> Result<Body, IndexError> {
        let restored;
        let rows = if self.tag == 1 {
            restored = join(&self.rows, self.vector.as_deref(), rules).map_err(corrupt)?;
            &restored
        } else {
            &self.rows
        };
        let mut txs = Vec::with_capacity(rows.len());
        let mut digests = Vec::with_capacity(rows.len());
        let mut fees = 0u128;
        let mut total = 0usize;
        for ((id, bytes), facts) in self.ids.iter().zip(rows).zip(&self.facts) {
            let (tx, digest) = if self.tag == 2 {
                decode_row(bytes, rules).map_err(corrupt)?
            } else {
                let tx = Tx::decode(bytes, rules).map_err(corrupt)?;
                let digest = witness_leaf(tx.witness_bytes());
                (tx, digest)
            };
            ensure(tx.id().0 == *id, "different index transaction id")?;
            ensure(facts.matches(&tx), "different indexed transaction facts")?;
            total = total
                .checked_add(tx.len())
                .ok_or_else(|| corrupt("payload sum"))?;
            fees = fees
                .checked_add(tx.unsigned().fee)
                .ok_or_else(|| corrupt("fee sum"))?;
            digests.push(digest);
            txs.push(tx);
        }
        ensure(
            fees == self.fees
                && payload_root(&self.ids) == self.root
                && root(&digests) == self.witness,
            "index commitments",
        )?;
        if self.tag != 2 {
            ensure(
                u32::try_from(total).ok() == Some(self.payload),
                "index payload length",
            )?;
            ensure(
                txs.iter()
                    .zip(&self.sizes)
                    .all(|(tx, size)| Some(tx.len()) == *size),
                "incorrect full index size",
            )?;
        }
        let sizes = if mask {
            signed_sizes(&txs, self.payload).map_err(corrupt)?
        } else {
            self.sizes.clone()
        };
        ensure(
            sizes.len() == rows.len() && (self.tag != 2 || (mask && sizes == self.sizes)),
            "incorrect sealed index size",
        )?;
        let permanent = if mask && self.tag == 0 {
            split(rows, rules).map_err(corrupt)?.rows
        } else if mask {
            self.rows.clone()
        } else {
            Vec::new()
        };
        let rows = txs
            .into_iter()
            .zip(digests)
            .zip(sizes)
            .map(|((tx, digest), size)| Row {
                sealed: mask && !authority(tx.unsigned().operation.kind()),
                tx,
                digest,
                size,
            })
            .collect();
        Ok(Body { rows, permanent })
    }
}

pub(super) fn rules(
    db: &Connection,
    height: u32,
    milestones: &Milestones,
) -> Result<TxRules, IndexError> {
    let params = params_of_block(milestones, height, |at| {
        db.query_row("SELECT round FROM blocks WHERE height=?1", [at], |r| {
            r.get(0)
        })
        .ok()
    })
    .ok_or_else(|| corrupt("undefined historical rules"))?;
    let rules = tx_rules(params);
    Ok(if height == 1 {
        rules.for_genesis()
    } else {
        rules
    })
}

impl Body {
    pub(crate) fn read(
        db: &Connection,
        height: u32,
        milestones: &Milestones,
    ) -> Result<Self, IndexError> {
        let (index, primary) = super::cursors(db)?;
        let frame = Frame::read(db, height, index)?;
        let mask = height > 1 && height <= primary;
        let matches: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM chain.blocks
            WHERE height=?1 AND id=?2 AND payload_root=?3 AND witness_root=?4 AND payload_length=?5
            AND (storage_tag=2)=?6)",
            rusqlite::params![
                height,
                frame.id,
                frame.root,
                frame.witness,
                frame.payload,
                mask
            ],
            |r| r.get(0),
        )?;
        ensure(matches, "different primary block")?;
        frame.checked(&rules(db, height, milestones)?, mask)
    }

    pub(crate) fn row(&self, position: u32) -> Result<&Row, IndexError> {
        self.rows
            .get(usize::try_from(position).map_err(corrupt)?)
            .ok_or_else(|| corrupt("missing indexed transaction"))
    }
}
