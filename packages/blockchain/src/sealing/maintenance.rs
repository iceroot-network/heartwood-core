//! One projected replay step, one prepared height or one atomic change per idle turn.
use super::{
    ChainRead, CommitTimes, Coverage, Database, MARGIN, Prepared, Reclaim, Stage, split,
    storage_rules,
};
use crate::{
    ChainRules, PinnedGenesis,
    branch::{chain_block, stored_bytes},
};

/// Optional maintenance owned by the writer thread. Only contiguous, verified,
/// already finalized ancestry enters the independent tally.
pub struct Maintenance {
    stage: Stage,
    prepared: Option<(Prepared, u32)>,
    /// Last successful commit measurements.
    pub commit: CommitTimes,
    /// Passive checkpoint and free-page samples.
    pub reclaim: Reclaim,
}

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

impl Maintenance {
    /// Start the independent tally from the local pin. Never load votes from a peer.
    pub fn new(
        rules: &impl ChainRules,
        pin: &PinnedGenesis,
        genesis: &[u8],
    ) -> Result<Self, String> {
        Ok(Self {
            stage: Stage::new(rules, pin, genesis)?,
            prepared: None,
            commit: CommitTimes::default(),
            reclaim: Reclaim::default(),
        })
    }

    /// Independent coverage of the projected prefix.
    pub fn covered(&self) -> u32 {
        self.stage.covered()
    }

    /// One unit of work. The caller checks the inbox, disk reserve and slot deadline
    /// again before the next unit. False means no progress is due or proof is stalled.
    pub fn turn(
        &mut self,
        db: &mut Database,
        rules: &impl ChainRules,
        finalized: u32,
    ) -> Result<bool, String> {
        let Some(activation) = db.activation() else {
            return Ok(false);
        };
        let target = finalized.saturating_sub(MARGIN);
        if finalized < activation {
            return Ok(false);
        }
        let started = tokio::time::Instant::now();
        let now = || started.elapsed().as_micros();
        if db.reclaim(&mut self.reclaim, &now).map_err(text)? {
            return Ok(true);
        }
        let cursor = db.seal_cursor().map_err(text)?.ok_or("history disabled")?;
        if cursor >= target || finalized != db.history_floor().map_err(text)? {
            self.prepared = None;
            return Ok(false);
        }

        if let Some((prepared, f)) = self.prepared.take() {
            if f == finalized {
                self.commit = db.commit_seal(prepared, &now).map_err(text)?;
            }
            return Ok(true);
        }
        let height = self.stage.state().height();
        let id = |h| {
            db.block_id_at(h)
                .map_err(text)?
                .ok_or_else(|| "missing proof block".to_owned())
        };
        if id(height)? != *self.stage.state().tip().id.as_bytes() {
            return Err("proof branch changed".into());
        }
        let covered = self.covered();
        // Wait for projected replay to match every installed receipt. A
        // restarted projection can also trail the previous commit's proof
        // even after it covers the next height (for example after a jump).
        if !self.stage.awaiting_refresh()
            && covered > cursor
            && covered >= db.history_coverage().map_err(text)?
        {
            let milestone = rules
                .milestones()
                .entries()
                .iter()
                .find(|e| e.height == activation)
                .ok_or("missing activation milestone")?
                .fingerprint;
            let proof = Coverage {
                finalized: (finalized, id(finalized)?),
                covered: (covered, id(covered)?),
                milestone,
            };
            self.prepared = Some((db.prepare_seal(proof).map_err(text)?, finalized));
            return Ok(true);
        }
        if height >= finalized || self.stage.stalled() {
            return Ok(false);
        }
        let next = height.saturating_add(1);
        let mut row = db
            .history_at(next)
            .map_err(text)?
            .ok_or("missing proof input")?;
        if !row.sealed {
            let raw: Vec<_> = row
                .stored
                .transactions
                .iter_mut()
                .map(|t| std::mem::take(&mut t.bytes))
                .collect();
            let packed = split(&raw, &storage_rules())?;
            for (tx, bytes) in row.stored.transactions.iter_mut().zip(packed.rows) {
                tx.bytes = bytes;
            }
        }
        let bytes = stored_bytes(&row.stored)?;
        self.stage
            .push(rules, &bytes, true, &|at| chain_block(db.producer_at(at)))?;
        if *self.stage.state().tip().id.as_bytes() != row.stored.block.id {
            return Err("proof header mismatch".into());
        }
        Ok(true)
    }
}
