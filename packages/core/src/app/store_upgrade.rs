//! Lock each selected role before backing up and rehearsing a stopped upgrade.
use super::network::{NetworkRules, pinned_genesis};
use heartwood_blockchain::{ChainRules, ChainStore, finality_anchor as anchor, restore};
use heartwood_cli::{
    seams::{Instance, Role},
    supervisor,
};
use heartwood_database::{ChainRead, Settings, sealing::Upgrade};
use std::fs::File;

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Keep the process locks until the caller has installed the compatible binary.
pub fn stopped(profiles: &[Instance]) -> Result<Vec<File>, String> {
    let Some(height) = heartwood_crypto::managers::config::SEALING_HEIGHT else {
        return Ok(Vec::new());
    };
    let mut locks = Vec::new();
    let mut selected = std::collections::BTreeSet::new();
    for profile in profiles {
        if !selected.insert(&profile.paths.data) {
            continue;
        }
        locks.extend(lock_roles(profile)?);
    }
    let mut plans = Vec::new();
    for profile in profiles {
        let data = &profile.paths.data;
        if !selected.remove(data) {
            continue;
        }
        let settings = Settings::in_data_dir(data);
        let index = super::indexer::index_path(data);
        if !settings.path.try_exists().map_err(text)? && !index.try_exists().map_err(text)? {
            continue;
        }
        for path in anchor::markers_in(data)
            .into_iter()
            .chain([profile.paths.temp.join("clear-saved-states.lock")])
        {
            if path.try_exists().map_err(text)? {
                return Err(format!("pending recovery marker {}", path.display()));
            }
        }
        let files = crate::config::load_node_crypto(&profile.network, &profile.paths.config)?;
        let (pin, genesis) = pinned_genesis(&files)?;
        let rules = NetworkRules::new(&files, &pin);
        let entries = files.milestones.entries();
        if !entries.iter().any(|e| e.height == height) {
            return Err("missing sealing milestone".into());
        }
        let path = anchor::path_in(data);
        let chain = files.network.chain_id;
        let external = anchor::read(&path, chain, &pin.genesis_hash).map_err(text)?;
        let (total, free) = rules.history_volume(data).ok_or("unknown store capacity")?;
        let mut size = 0u64;
        for path in [&settings.path, &index] {
            let mut wal = path.as_os_str().to_owned();
            wal.push("-wal");
            for p in [path.as_path(), std::path::Path::new(&wal)] {
                if p.try_exists().map_err(text)? {
                    size = size.saturating_add(p.metadata().map_err(text)?.len());
                }
            }
        }
        let reserve = (2u64 << 30).max(total.div_ceil(20));
        if free <= reserve.saturating_add(size.saturating_mul(3)) {
            return Err("insufficient space for stopped backup and rehearsal".into());
        }
        let verify = |trial: &Settings| {
            let mut store = ChainStore::open_sealing(trial, height).map_err(text)?;
            restore::check_before_clear(store.database(), &rules, &pin, &genesis).map_err(text)?;
            let restored = restore::restore(&mut store, &rules, &pin, &genesis).map_err(text)?;
            if let Some(a) = external {
                let id = store.database().block_id_at(a.height).map_err(text)?;
                if a.height > restored.state.finalized_height().unwrap_or(0)
                    || id.as_ref() != Some(a.block_id.as_bytes())
                {
                    return Err("backup conflicts with external finality anchor".into());
                }
            }
            Ok(())
        };
        if let Some(plan) =
            Upgrade::prepare(data, height, &pin.ceremony_id, verify).map_err(text)?
        {
            plans.push(plan);
        }
    }
    Upgrade::apply(&plans).map_err(text)?;
    Ok(locks)
}

/// Hold all process and supervisor locks during an offline store operation.
pub(crate) fn lock_roles(profile: &Instance) -> Result<Vec<File>, String> {
    let mut locks = Vec::new();
    supervisor::run_dir(profile).map_err(text)?;
    let mut instance = profile.clone();
    for role in [Role::Forger, Role::Indexer, Role::Relay, Role::Core] {
        instance.role = role;
        for path in [instance.supervisor_lock_path(), instance.lock_path()] {
            let file = supervisor::signals::take_lock(&path)
                .map_err(text)?
                .ok_or_else(|| format!("stop {} before upgrading history", instance.name()))?;
            locks.push(file);
        }
    }
    Ok(locks)
}
