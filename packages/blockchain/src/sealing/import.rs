//! Offline reconstruction of a disposable, unpublished primary. Each committed
//! page supplies disk-backed ancestry for later verification. No path here moves
//! the profile's selector, starts a node or installs trust.
use super::{ChainRead, Coverage, PRIMARY_VERSION, Refresh, Stage};
use crate::{ChainRules, ChainStore, PinnedGenesis, branch::chain_block, commit::stored_rows};
use heartwood_crypto::Milestones;
use heartwood_database::{BLOCKS_PER_READ, ChainMeta, Settings};
use std::{fs, io::ErrorKind};

type Point = (u32, [u8; 32]);
type Result<T> = std::result::Result<T, String>;

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn reserve(settings: &Settings) -> Result<()> {
    let path = &settings.path;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(text)?;
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        match fs::symlink_metadata(name) {
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(text(e)),
            Ok(_) => return Err("staging primary has sidecars".into()),
        }
    }
    fs::File::create_new(path).map_err(text)?;
    Ok(())
}

/// One offline history download. A failed page permanently invalidates it.
/// Always retry in a new generation under the same stable operator locks.
pub struct Import {
    store: ChainStore,
    stage: Stage,
    ceremony: [u8; 32],
    milestones: Milestones,
    milestone: [u8; 32],
    refresh: Vec<Refresh>,
    point: Point,
    expected_finality: u32,
    coverage_at_finality: Option<u32>,
    failed: bool,
}

impl Import {
    /// Check local pinned genesis and initialize a fresh provisional primary.
    /// The claimed finality height selects where to sample the independent
    /// tally. It confers no trust and must match execution at the tip.
    pub fn new(
        settings: &Settings,
        rules: &impl ChainRules,
        pin: &PinnedGenesis,
        genesis: &[u8],
        activation: u32,
        expected_finality: u32,
    ) -> Result<Self> {
        let ms = rules.milestones();
        let chain = rules.block_context(2).scope.chain;
        if activation == 0
            || expected_finality == 0
            || rules.sealing_height().is_some_and(|h| h != activation)
            || chain.genesis_hash != pin.genesis_hash
            || chain.chain_id != rules.genesis_context().scope.chain.chain_id
            || !ms.enforces_finality_rules_at(2)
            || !crate::chain_state::round_rules(ms, 1)
                .map_err(text)?
                .is_by_slot()
        {
            return Err("unsupported history configuration".into());
        }
        let milestone = ms
            .entries()
            .iter()
            .find(|e| e.height == activation)
            .ok_or("missing history milestone")?
            .fingerprint;
        let (stage, block) = Stage::initialized(rules, pin, genesis)?;
        reserve(settings)?;
        let mut store = ChainStore::open_sealing(settings, activation).map_err(text)?;
        store.set_milestone_entries(crate::milestones::entry_rows(ms));
        store.set_rounds_by_slot(true);
        let mut chunk = store.begin().map_err(text)?;
        chunk.begin_import().map_err(text)?;
        chunk
            .put_meta(&ChainMeta {
                schema_version: PRIMARY_VERSION,
                chain_id: chain.chain_id,
                genesis_id: pin.genesis_hash,
                state_format: u32::from(heartwood_state::persist::RECORD_FORMAT),
            })
            .map_err(text)?;
        chunk.write_genesis(&block, stage.state()).map_err(text)?;
        chunk.commit().map_err(text)?;
        let coverage_at_finality = (expected_finality == 1).then(|| stage.covered());
        Ok(Self {
            store,
            stage,
            ceremony: pin.ceremony_id,
            milestones: ms.clone(),
            milestone,
            refresh: rules.history_refresh().to_vec(),
            point: (1, pin.genesis_hash),
            expected_finality,
            coverage_at_finality,
            failed: false,
        })
    }

    /// Last committed page endpoint, initially the pinned genesis.
    pub fn point(&self) -> Point {
        self.point
    }

    /// The committed ancestor at this height, with the ceremony at zero.
    pub fn id(&self, height: u32) -> Result<[u8; 32]> {
        if height == 0 {
            return Ok(self.ceremony);
        }
        self.store
            .database()
            .block_id_at(height)
            .map_err(text)?
            .ok_or_else(|| "missing staged ancestor".into())
    }

    /// Verify and atomically persist a contiguous page of one representation.
    /// The transport also enforces its own, tighter encoded frame budget.
    pub fn page(
        &mut self,
        rules: &impl ChainRules,
        blocks: &[Vec<u8>],
        sealed: bool,
    ) -> Result<()> {
        if self.failed {
            return Err("discard invalid history import".into());
        }
        self.failed = true;
        if blocks.is_empty()
            || u32::try_from(blocks.len()).map_err(text)? > BLOCKS_PER_READ
            || blocks
                .iter()
                .try_fold(20usize * 1024 * 1024, |n, b| n.checked_sub(b.len()))
                .is_none()
            || rules.milestones() != &self.milestones
            || rules.history_refresh() != self.refresh.as_slice()
        {
            return Err("invalid history page or changed local rules".into());
        }
        let mut chunk = self.store.begin().map_err(text)?;
        for bytes in blocks {
            let (applied, txs, b) = self
                .stage
                .push_block(rules, bytes, sealed, &|h| chain_block(chunk.producer_at(h)))?;
            // Maintenance replays only finalized headers. Never persist credit
            // from an unfinalized voting suffix as a prerequisite for restart.
            if b.header.height == self.expected_finality {
                self.coverage_at_finality = Some(self.stage.covered());
            }
            let row = stored_rows(&b.header, b.id, &b.witness, txs.iter().zip(b.transactions));
            chunk
                .write_imported(&row, self.stage.state(), &applied, &txs, sealed)
                .map_err(text)?;
        }
        let state = self.stage.state();
        chunk.record_tip(state).map_err(text)?;
        chunk.commit().map_err(text)?;
        self.point = (state.height(), *state.tip().id.as_bytes());
        self.failed = false;
        Ok(())
    }

    /// Check both endpoints, the exact prefix, independent proof and execution
    /// margin. Commit the evidence, checkpoint and close. Returns the replayed
    /// CSD-2 height digest for the caller's independent reopen check.
    pub fn finish(mut self, expected: Point, finalized: Point, through: u32) -> Result<[u8; 32]> {
        let state = self.stage.state();
        if self.failed
            || expected.0 <= 1
            || expected != self.point
            || self.id(expected.0)? != expected.1
            || finalized.0 != self.expected_finality
            || state.finalized_height() != Some(finalized.0)
            || self.id(finalized.0)? != finalized.1
        {
            return Err("history endpoints differ from replay".into());
        }
        self.stage.verify(through)?;
        let covered = self
            .coverage_at_finality
            .ok_or("missing finalized proof sample")?;
        if through > covered || covered > finalized.0 {
            return Err("cursor unsupported by finalized headers".into());
        }
        let proof = Coverage {
            finalized,
            covered: (covered, self.id(covered)?),
            milestone: self.milestone,
        };
        let digest = Refresh::at(state)?.context;
        let last = self.id(through)?;
        let db = self.store.database_mut();
        db.begin()
            .map_err(text)?
            .finish_import(expected, (through, last), proof)
            .map_err(text)?;
        let checkpoint = db.checkpoint_log().map_err(text)?;
        if !checkpoint.completed || checkpoint.bytes_after != 0 {
            return Err("staged primary checkpoint incomplete".into());
        }
        drop(self);
        Ok(digest)
    }
}
