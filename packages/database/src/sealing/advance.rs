//! Atomic conversion. Expensive projection and proof work precedes the immediate transaction.

use super::{
    MARGIN, materialize,
    reclaim::{busy, zero_wait},
    rows::{bad, vector},
    schema::check_line,
    split, storage_rules,
};
use crate::{Chunk, Database, DatabaseError, StoredBlock, read};
use rusqlite::{Connection, TransactionBehavior, params};

type Point = (u32, [u8; 32]);

/// Independent replay points supplied by the local blockchain verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coverage {
    /// Verified finalized block, also required to be durable.
    pub finalized: Point,
    /// Highest independently covered finalized height and id.
    pub covered: Point,
    /// Applied fingerprint at the configured activation height.
    pub milestone: [u8; 32],
}

/// A single bounded height, including the exact rows and vector to recheck.
pub struct Prepared {
    raw: StoredBlock,
    vector: Option<Vec<u8>>,
    legacy: Option<Vec<Vec<u8>>>,
    tag: u32,
    proof: Coverage,
    previous: Point,
}

/// Elapsed times on the writer, in microseconds.
#[derive(Debug, Default, Clone, Copy)]
pub struct CommitTimes {
    /// Immediate transaction start.
    pub wait: u128,
    /// Rechecks and row changes.
    pub hold: u128,
    /// Synchronous commit.
    pub sync: u128,
}

fn floor(c: &Connection) -> Result<u32, DatabaseError> {
    Ok(c.query_row("SELECT height FROM seal_finality f WHERE singleton=1 AND
        ((height=0 AND id=zeroblob(32)) OR EXISTS(SELECT 1 FROM blocks b WHERE b.height=f.height AND b.id=f.id))",[],|r|r.get(0))?)
}

impl crate::Reader {
    /// The committed finality floor and its canonical-id check, without a writer.
    pub fn history_floor(&self) -> Result<u32, DatabaseError> {
        if self.activation.is_none() {
            return Ok(0);
        }
        floor(self.connection())
    }
}

impl Chunk<'_> {
    /// Record execution finality with the block. Never take this height from a peer,
    /// an anchor waiting to be reached, or the fork-choice floor.
    pub fn record_finality(&mut self, height: u32) -> Result<(), DatabaseError> {
        // Removing an unfinalized voting suffix can lower the execution tally.
        // The previously finalized block must still be the same one.
        if self.activation.is_none() || height <= floor(&self.transaction)? {
            return Ok(());
        }
        let id = read::block_id_at(&self.transaction, height)?
            .ok_or_else(|| bad("missing finality id"))?;
        if self.transaction.execute(
            "UPDATE seal_finality SET height=?1,id=?2 WHERE singleton=1 AND
            height<?1",
            params![height, id],
        )? != 1
        {
            return Err(bad("finality regression"));
        }
        Ok(())
    }
}

fn guard(c: &Connection, activation: u32, proof: Coverage) -> Result<Point, DatabaseError> {
    check_line(c, activation)?;
    let (f, anchor) = proof.finalized;
    let (coverage, id) = proof.covered;
    if f < activation
        || coverage > f
        || read::block_id_at(c, f)? != Some(anchor)
        || read::block_id_at(c, coverage)? != Some(id)
    {
        return Err(bad("unconfirmed proof points"));
    }
    let (through,last):Point=c.query_row("SELECT through,last_id FROM seal_line JOIN seal_proof USING(singleton)
        WHERE singleton=1 AND activation=?1 AND finalized<=?2 AND coverage<=?3
        AND EXISTS (SELECT 1 FROM milestone_entries WHERE height=?1 AND digest=?4)
        AND EXISTS (SELECT 1 FROM seal_finality WHERE height=?2 AND id=?5)
        AND EXISTS (SELECT 1 FROM chain_state WHERE height>=?2 AND height=(SELECT max(height) FROM blocks))",
        params![activation,f,coverage,proof.milestone,anchor],|r|Ok((r.get(0)?,r.get(1)?)))?;
    if through >= coverage.min(f.saturating_sub(MARGIN)) {
        return Err(bad("no proved height due"));
    }
    Ok((through, last))
}

impl Database {
    /// Coverage recorded by the latest seal. A fresh projection must reach it
    /// before preparing another seal. The transaction checks this again.
    pub fn history_coverage(&self) -> Result<u32, DatabaseError> {
        if self.activation.is_none() {
            return Ok(0);
        }
        Ok(self
            .connection
            .prepare_cached("SELECT coverage FROM seal_proof WHERE singleton=1")?
            .query_row([], |r| r.get(0))?)
    }

    /// Highest execution finality committed to this chain. This can exceed the
    /// current tally after removal of unfinalized votes, never after an id change.
    pub fn history_floor(&self) -> Result<u32, DatabaseError> {
        if self.activation.is_none() {
            return Ok(0);
        }
        floor(&self.connection)
    }

    /// Prepare one contiguous height under a short read transaction. Leave no snapshot open.
    pub fn prepare_seal(&self, proof: Coverage) -> Result<Prepared, DatabaseError> {
        let activation = self.activation.ok_or_else(|| bad("history disabled"))?;
        let c = &self.connection;
        read::in_snapshot(c, || {
            let previous = guard(c, activation, proof)?;
            let h = previous.0.saturating_add(1);
            let raw = read::block_at(c, h)?.ok_or_else(|| bad("missing height"))?;
            if raw.block.previous_block != previous.1 {
                return Err(bad("cursor ancestry"));
            }
            let tag: u32 =
                c.query_row("SELECT storage_tag FROM blocks WHERE height=?1", [h], |r| {
                    r.get(0)
                })?;
            let full = materialize(c, raw.clone())?.require_full()?;
            let legacy = if h > 1 && tag == 0 {
                let rows: Vec<_> = full.transactions.into_iter().map(|t| t.bytes).collect();
                Some(split(&rows, &storage_rules()).map_err(bad)?.rows)
            } else {
                None
            };
            Ok(Prepared {
                vector: vector(c, &raw)?,
                raw,
                legacy,
                tag,
                proof,
                previous,
            })
        })
    }

    /// Commit only the exact verified inputs. A busy writer costs no lock wait.
    pub fn commit_seal(
        &mut self,
        p: Prepared,
        now: &dyn Fn() -> u128,
    ) -> Result<CommitTimes, DatabaseError> {
        let activation = self.activation.ok_or_else(|| bad("history disabled"))?;
        zero_wait(&mut self.connection, |c| {
            let wait = now();
            let tx = c
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(busy)?;
            let wait = now().saturating_sub(wait);
            let hold = now();
            let h = p.raw.block.height;
            if guard(&tx, activation, p.proof)? != p.previous
                || tx.query_row(
                    "SELECT storage_tag FROM blocks WHERE height=?1",
                    [h],
                    |row| row.get::<_, u32>(0),
                )? != p.tag
                || read::block_at(&tx, h)?.as_ref() != Some(&p.raw)
                || vector(&tx, &p.raw)? != p.vector
            {
                return Err(bad("stale prepared history"));
            }
            if let Some(rows) = p.legacy {
                for (old, new) in p.raw.transactions.iter().zip(rows) {
                    if old.bytes == new {
                        continue;
                    }
                    if tx.execute(
                        "DELETE FROM transactions WHERE id=?1 AND block_height=?2 AND sequence=?3",
                        params![old.id, h, old.sequence],
                    )? != 1
                    {
                        return Err(bad("legacy row changed"));
                    }
                    tx.execute("INSERT INTO transactions(id,block_height,sequence,sender,type_group,type_id,fee,bytes) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                        params![old.id,h,old.sequence,old.sender,old.type_group,old.type_id,old.fee.to_be_bytes(),new])?;
                }
            }
            if tx.execute("DELETE FROM block_witnesses WHERE height=?1", [h])?
                != usize::from(p.vector.is_some())
            {
                return Err(bad("vector deletion count"));
            }
            if h > 1
                && tx.execute(
                    "UPDATE blocks SET storage_tag=2 WHERE height=?1 AND id=?2 AND storage_tag=?3",
                    params![h, p.raw.block.id, p.tag],
                )? != 1
            {
                return Err(bad("stale tag"));
            }
            let (f, anchor) = p.proof.finalized;
            let (coverage, id) = p.proof.covered;
            if tx.execute("UPDATE seal_proof SET finalized=?1,anchor=?2,coverage=?3,covered_id=?4,milestone=?5 WHERE singleton=1",params![f,anchor,coverage,id,p.proof.milestone])?!=1 ||
                tx.execute("UPDATE seal_line SET through=?1,last_id=?2 WHERE singleton=1 AND through=?3 AND last_id=?4",
                    params![h,p.raw.block.id,p.previous.0,p.previous.1])?!=1{return Err(bad("stale cursor"));}
            let hold = now().saturating_sub(hold);
            let sync = now();
            tx.commit()?;
            Ok(CommitTimes {
                wait,
                hold,
                sync: now().saturating_sub(sync),
            })
        })
    }
}
