//! Stopped, isolated history import. Never publish the provisional state.
//! One page in memory. The candidate stores ancestry and an unlinked file
//! holds forward references made by the donor as its cursor moves.
use super::{
    generation::{self, Candidate},
    history_peer::Donor,
    indexer::index_path,
    network::{NetworkRules, pinned_genesis},
    store_upgrade,
};
use heartwood_blockchain::{
    ChainRules, ChainStore, PinnedGenesis, RestorePath, finality_anchor as anchor, restore,
    sealing::{Import, MARGIN},
};
use heartwood_cli::Instance;
use heartwood_database::{
    ChainRead, Reader, Settings,
    sealing::{Upgrade, require_ready},
};
use heartwood_indexer::{ChainPin, Health, Index, IndexerObserver, Ingest};
use heartwood_kernel::config::crypto::CryptoFiles;
use heartwood_p2p_wire::codecs::history::{self, Page, Point};
use heartwood_primitives::ChainIdentity;
use std::{
    fs::{self, File},
    io::{BufReader, Read, Seek, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Both points arrive independently of the history channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Endpoint {
    pub(crate) tip: Point,
    pub(crate) finalized: Point,
}

struct Plan<'a> {
    files: &'a CryptoFiles,
    token: &'a str,
    temp: &'a Path,
    rules: NetworkRules,
    pin: PinnedGenesis,
    genesis: Vec<u8>,
    activation: u32,
    end: Endpoint,
    versions: Vec<String>,
}

impl<'a> Plan<'a> {
    fn new(
        files: &'a CryptoFiles,
        token: &'a str,
        temp: &'a Path,
        activation: u32,
        end: Endpoint,
    ) -> Result<Self> {
        let (pin, genesis) = pinned_genesis(files)?;
        let rules = NetworkRules::for_profile(files, &pin, token)?;
        if end.tip.0 < 2
            || !(1..end.tip.0).contains(&end.finalized.0)
            || (end.finalized.0 == 1 && end.finalized.1 != pin.genesis_hash)
            || rules
                .history_refresh()
                .last()
                .is_some_and(|p| p.height > end.finalized.0)
        {
            return Err("invalid independent history endpoint".into());
        }
        Ok(Self {
            files,
            token,
            temp,
            rules,
            pin,
            genesis,
            activation,
            end,
            versions: crate::options::own_version_floor(crate::VERSION)
                .into_iter()
                .collect(),
        })
    }

    fn reserve(&self, dir: &Path) -> Result<()> {
        let (total, free) = self
            .rules
            .history_volume(dir)
            .ok_or("unknown candidate disk capacity")?;
        if total == 0
            || free > total
            || free
                <= (2u64 << 30)
                    .max(total.div_ceil(20))
                    .saturating_add(512 << 20)
        {
            return Err("insufficient free space to stage history".into());
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Protection {
    selected: PathBuf,
    cursor: u32,
    durable: Option<Point>,
    external: Option<Point>,
}

impl Protection {
    // Keep anchor paths stable across generation changes. Only read the old
    // primary, even on a repair attempt with a lagging derived index.
    fn read(data: &Path, plan: &Plan<'_>) -> Result<Self> {
        let selected = generation::selected(data)?;
        generation::no_debt(data, &selected)?;
        store_upgrade::clear_markers_absent(plan.temp)?;
        require_ready(&selected, plan.activation)?;
        let external = anchor::read(
            &anchor::path_in(data),
            plan.files.network.chain_id,
            &plan.pin.genesis_hash,
        )?
        .map(|a| (a.height, *a.block_id.as_bytes()));
        let settings = Settings::in_data_dir(&selected);
        let mut cursor = 0;
        let mut durable = None;
        if settings.path.try_exists()? {
            let db = Reader::open_sealing(&settings, plan.activation)?;
            let tip = db.tip_height()?.unwrap_or(0);
            if tip > 0 {
                let meta = db.meta()?.ok_or("missing prior identity")?;
                if meta.genesis_id != plan.pin.genesis_hash
                    || meta.chain_id != plan.files.network.chain_id
                    || db.block_id_at(1)? != Some(meta.genesis_id)
                    || tip > plan.end.tip.0
                {
                    return Err("different or newer prior history".into());
                }
                if let Some((height, id)) = external
                    && height <= tip
                    && db.block_id_at(height)? != Some(id)
                {
                    return Err("prior history conflicts with external anchor".into());
                }
            }
            cursor = db.seal_cursor()?.ok_or("missing prior cursor")?;
            let f = db.history_floor()?;
            if f > 0 {
                durable = Some((f, db.block_id_at(f)?.ok_or("missing prior finality")?));
            }
        }
        if [external, durable]
            .into_iter()
            .flatten()
            .any(|p| p.0 > plan.end.finalized.0)
        {
            return Err("endpoint below protected finality".into());
        }
        Ok(Self {
            selected,
            cursor,
            durable,
            external,
        })
    }
}

struct Claims {
    file: File,
    count: u64,
    previous: Option<(Point, Endpoint)>,
    through: u32,
}

impl Claims {
    fn new(dir: &Path) -> Result<Self> {
        let path = dir.join("claims");
        let file = File::create_new(&path)?;
        fs::remove_file(path)?;
        Ok(Self {
            file,
            count: 0,
            previous: None,
            through: 0,
        })
    }

    fn page(&mut self, page: &Page, end: Endpoint, parent: u32) -> Result<bool> {
        let cursor = page.cursor;
        let donor = Endpoint {
            tip: page.tip,
            finalized: page.finalized,
        };
        let advances = |a: Point, b: Point| b.0 > a.0 || b == a;
        if !advances(end.tip, donor.tip)
            || !advances(end.finalized, donor.finalized)
            || (donor.tip == end.tip && donor.finalized != end.finalized)
            || cursor.0 > end.finalized.0.saturating_sub(MARGIN)
            || self.previous.is_some_and(|(c, d)| {
                !advances(c, cursor)
                    || !advances(d.tip, donor.tip)
                    || !advances(d.finalized, donor.finalized)
                    || (d.tip == donor.tip && d.finalized != donor.finalized)
            })
        {
            return Err("moving history endpoints conflict or exceed this tail, retry".into());
        }
        // A later donor tip beyond our independent endpoint grants no authority.
        // Check every claimed id within the range against the final staged ancestry.
        for (height, id) in [cursor, donor.finalized, donor.tip] {
            if height <= end.tip.0 {
                self.file.write_all(&height.to_le_bytes())?;
                self.file.write_all(&id)?;
                self.count += 1;
            }
        }
        self.previous = Some((cursor, donor));
        let sealed = parent < cursor.0;
        if sealed && parent > self.through.max(1) {
            return Err("history cursor overtook the full tail, retry".into());
        }
        if sealed {
            self.through = parent
                .checked_add(u32::try_from(page.blocks.len())?)
                .ok_or("height overflow")?;
        } else if cursor.0 >= 1 {
            self.through = self.through.max(1);
        }
        Ok(sealed)
    }

    fn verify(mut self, import: &Import, protected: &Protection) -> Result<u32> {
        if self.through < protected.cursor {
            return Err("candidate would retreat the sealed cursor".into());
        }
        for (height, id) in [protected.durable, protected.external]
            .into_iter()
            .flatten()
        {
            if import.id(height)? != id {
                return Err("candidate conflicts with protected ancestry".into());
            }
        }
        self.file.rewind()?;
        let mut reader = BufReader::new(self.file);
        for _ in 0..self.count {
            let mut height = [0; 4];
            let mut id = [0; 32];
            reader.read_exact(&mut height)?;
            reader.read_exact(&mut id)?;
            if import.id(u32::from_le_bytes(height))? != id {
                return Err("history claim conflicts with staged ancestry".into());
            }
        }
        Ok(self.through)
    }
}

struct Verified {
    digest: [u8; 32],
    through: u32,
}

impl Plan<'_> {
    fn reopen(&self, dir: &Path, verified: &Verified, create_index: bool) -> Result<()> {
        self.reserve(dir)?;
        let settings = Settings::in_data_dir(dir);
        if !settings.path.is_file() || (!create_index && !index_path(dir).is_file()) {
            return Err("missing staged history store".into());
        }
        let mut store = ChainStore::open_sealing(&settings, self.activation)?;
        let db = store.database();
        if db.history_floor()? != self.end.finalized.0
            || db.seal_cursor()? != Some(verified.through)
            || db.tip_height()? != Some(self.end.tip.0)
            || db.block_id_at(self.end.tip.0)? != Some(self.end.tip.1)
            || db.block_id_at(self.end.finalized.0)? != Some(self.end.finalized.1)
        {
            return Err("reopened history endpoints differ".into());
        }
        // Even a fully signed candidate at cursor zero must pass contiguous
        // replay. Otherwise restore itself performs this check before loading.
        if verified.through == 0 && self.rules.history_refresh().is_empty() {
            restore::check_before_clear(db, &self.rules, &self.pin, &self.genesis)?;
        }
        let restored = restore::restore(&mut store, &self.rules, &self.pin, &self.genesis)?;
        let state = &restored.state;
        if restored.path != RestorePath::FromRecords
            || state.finalized_height() != Some(self.end.finalized.0)
            || heartwood_state::digest::csd2(state)?.height_digest != verified.digest
        {
            return Err("reopened history state or undo differs".into());
        }
        super::check_floor_at_tip(
            &self.files.milestones,
            &self.files.network.name,
            state.round(),
            state.height(),
            &self.versions,
        )?;
        let db = store.database();
        let pin = ChainPin {
            chain_id: self.files.network.chain_id,
            genesis_hash: self.pin.genesis_hash,
            ceremony_id: self.pin.ceremony_id,
        };
        let mut index = Index::open_sealing(&index_path(dir), db)?;
        if create_index {
            index.pin(&pin)?;
        } else if index.pinned()?.as_ref() != Some(&pin)
            || index.tip()?.map(|t| (t.height, t.id)) != Some(self.end.tip)
        {
            return Err("reopened history index differs".into());
        }
        let observer = IndexerObserver::new(
            Arc::new(Mutex::new(index)),
            Ingest::new(Arc::new(self.files.milestones.clone())),
            self.genesis.clone(),
            Health::new(),
        );
        observer.recover(db, &self.rules, &self.pin, self.end.tip.0)?;
        Ok(())
    }
}

async fn stage_history(
    dir: &Path,
    plan: &Plan<'_>,
    protected: &Protection,
    mut fetch: impl AsyncFnMut(Point, u32) -> std::result::Result<Vec<u8>, String>,
    #[cfg(test)] fence: &mut impl FnMut(&str) -> Result<()>,
) -> Result<Verified> {
    let chain = ChainIdentity {
        chain_id: plan.files.network.chain_id,
        genesis_hash: plan.pin.genesis_hash,
        hrp: plan.files.network.hrp,
    };
    let preset = history::preset(&plan.files.milestones, plan.activation);
    let mut claims = Claims::new(dir)?;
    let mut import = Import::new(
        &Settings::in_data_dir(dir),
        &plan.rules,
        &plan.pin,
        &plan.genesis,
        plan.activation,
        plan.end.finalized.0,
    )?;
    #[cfg(test)]
    fence("genesis")?;
    while import.point().0 < plan.end.tip.0 {
        plan.reserve(dir)?;
        let parent = import.point();
        let from = parent.0.checked_add(1).ok_or("history height overflow")?;
        let limit = (plan.end.tip.0 - parent.0).min(heartwood_database::BLOCKS_PER_READ);
        let raw = fetch(parent, limit).await?;
        let page = Page::decode(&raw, &chain, from, limit)
            .ok_or("malformed or discontinuous history page")?;
        drop(raw);
        if page.preset != preset {
            return Err("wrong history settings".into());
        }
        let sealed = claims.page(&page, plan.end, parent.0)?;
        import.page(&plan.rules, &page.blocks, sealed)?;
        #[cfg(test)]
        fence("page")?;
        tokio::task::yield_now().await;
    }
    let through = claims.verify(&import, protected)?;
    let digest = import.finish(plan.end.tip, plan.end.finalized, through)?;
    #[cfg(test)]
    fence("primary")?;
    Ok(Verified { digest, through })
}

async fn replace(
    data: &Path,
    plan: &Plan<'_>,
    fetch: impl AsyncFnMut(Point, u32) -> std::result::Result<Vec<u8>, String>,
    #[cfg(test)] mut fence: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    plan.reserve(data)?;
    let protected = Protection::read(data, plan)?;
    let candidate = Candidate::new(data)?;
    #[cfg(test)]
    fence("candidate")?;
    let dir = candidate.path();
    let verified = stage_history(
        dir,
        plan,
        &protected,
        fetch,
        #[cfg(test)]
        &mut fence,
    )
    .await?;
    plan.reopen(dir, &verified, true)?;
    #[cfg(test)]
    fence("index")?;
    candidate.sync()?;
    #[cfg(test)]
    fence("synced")?;
    let _ = Upgrade::inspect_selected(dir, plan.activation, &plan.pin.ceremony_id)?;
    plan.reopen(dir, &verified, false)?;
    #[cfg(test)]
    fence("reopened")?;
    if Protection::read(data, plan)? != protected
        || crate::commands::sealing::refresh::accepted(plan.files, plan.token)?
            != plan.rules.history_refresh()
    {
        return Err("prior protection changed during import".into());
    }
    candidate.select()?;
    Ok(())
}

pub(crate) fn stopped(
    profile: &Instance,
    activation: u32,
    peer: usize,
    end: Endpoint,
) -> Result<()> {
    let _locks = store_upgrade::stopped_locks(std::slice::from_ref(profile))?;
    let files = crate::config::load_node_crypto("devnet", &profile.paths.config)?;
    let mut plan = Plan::new(&files, &profile.token, &profile.paths.temp, activation, end)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let donor = Donor::new(profile, &files, &plan.genesis, peer)?;
        plan.versions = donor.minimum_versions().to_vec();
        replace(
            &profile.paths.data,
            &plan,
            async |parent, limit| donor.fetch(parent, limit).await,
            #[cfg(test)]
            |_| Ok(()),
        )
        .await
    })
}

#[cfg(test)]
mod tests;
