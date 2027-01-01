//! A staging primary has no cursor row. Even a fully signed but incomplete
//! download therefore fails the schema check on the next open. Only the
//! final transaction can install the cursor with its verification evidence.
use super::{
    Coverage,
    rows::{bad, check_rows},
    schema,
};
use crate::{ChainWrite, Chunk, DatabaseError, StoredBlock, write};
use rusqlite::params;

type Point = (u32, [u8; 32]);

impl Chunk<'_> {
    /// Mark an empty history store as provisional in its genesis transaction.
    pub fn begin_import(&mut self) -> Result<(), DatabaseError> {
        if self.activation.is_none()
            || self.transaction.execute(
                "DELETE FROM seal_line WHERE singleton=1 AND through=0 AND activation=?1
             AND NOT EXISTS(SELECT 1 FROM blocks) AND NOT EXISTS(SELECT 1 FROM meta)",
                [self.activation],
            )? != 1
        {
            return Err(bad("history staging requires a fresh store"));
        }
        Ok(())
    }

    /// Append exact verified history bytes. Only full rows can enter the
    /// ordinary split writer. The outer transaction must include their effects.
    pub fn put_imported(
        &mut self,
        stored: &StoredBlock,
        sealed: bool,
    ) -> Result<(), DatabaseError> {
        let c = &self.transaction;
        let h = stored.block.height;
        if h <= 1
            || self.activation.is_none()
            || c.prepare_cached("SELECT 1 FROM seal_line")?.exists([])?
        {
            return Err(bad("not a provisional history store"));
        }
        if !sealed {
            return self.put_block(stored);
        }
        check_rows(stored, true)?;
        write::put_block(c, stored)?;
        if c.execute(
            "UPDATE blocks SET storage_tag=2 WHERE height=?1 AND id=?2 AND storage_tag=0",
            params![h, stored.block.id],
        )? != 1
        {
            return Err(bad("missing staged block"));
        }
        Ok(())
    }

    /// Install the line exactly once. Its proof must be reproducible by the
    /// maintenance writer, whose replay ends at the durable finalized height.
    pub fn finish_import(
        self,
        tip: Point,
        cursor: Point,
        proof: Coverage,
    ) -> Result<(), DatabaseError> {
        let activation = self.activation.ok_or_else(|| bad("history disabled"))?;
        let c = &self.transaction;
        let (through, last) = cursor;
        let (f, anchor) = proof.finalized;
        let (coverage, covered_id) = proof.covered;
        if c.execute(
            "INSERT INTO seal_line(singleton,activation,through,last_id)
             SELECT 1,?1,?2,?3 WHERE EXISTS(
                 SELECT 1 FROM chain_state WHERE height=?4 AND block_id=?5
                 AND height=(SELECT MAX(height) FROM blocks))
             AND EXISTS(SELECT 1 FROM blocks WHERE height=?4 AND id=?5)
             AND EXISTS(SELECT 1 FROM seal_finality WHERE singleton=1 AND height=?6 AND id=?7)",
            params![activation, through, last, tip.0, tip.1, f, anchor],
        )? != 1
        {
            return Err(bad("staged endpoints changed"));
        }
        if through != 0 && c.execute(
            "UPDATE seal_proof SET finalized=?1,anchor=?2,coverage=?3,covered_id=?4,milestone=?5
             WHERE singleton=1 AND coverage=0 AND finalized=0",
            params![f, anchor, coverage, covered_id, proof.milestone],
        )? != 1 {
            return Err(bad("staged coverage changed"));
        }
        schema::validate(c, activation)?;
        self.commit()
    }
}
