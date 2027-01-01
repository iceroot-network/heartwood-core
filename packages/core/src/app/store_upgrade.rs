//! Lock each selected role before backing up and rehearsing a stopped upgrade.
use super::network::{NetworkRules, pinned_genesis};
use heartwood_blockchain::{
    ChainRules, ChainStore, finality_anchor as anchor, milestones, restore,
};
use heartwood_cli::{
    seams::{Instance, Role},
    supervisor,
};
use heartwood_database::{ChainRead, Settings, sealing::Upgrade};
use std::{collections::BTreeMap, fs::File, io::ErrorKind, os::unix::fs::MetadataExt, path::Path};

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Keep the process locks until the caller has installed the compatible binary.
pub fn stopped(profiles: &[Instance]) -> Result<Vec<File>, String> {
    let Some(height) = heartwood_crypto::managers::config::SEALING_HEIGHT else {
        return Ok(Vec::new());
    };
    stopped_at(profiles, height)
}

fn present(path: &Path) -> Result<bool, String> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(text(e)),
    }
}

fn charge(
    needed: &mut u64,
    size: u64,
    executable: u64,
    total: u64,
    free: u64,
) -> Result<(), String> {
    *needed = needed
        .saturating_add(size.saturating_mul(3))
        .saturating_add(executable);
    let reserve = (2u64 << 30).max(total.div_ceil(20));
    if free <= reserve.saturating_add(*needed) {
        return Err("insufficient space for stopped backup and rehearsal".into());
    }
    Ok(())
}

pub(crate) fn stopped_locks(profiles: &[Instance]) -> Result<Vec<File>, String> {
    if profiles.is_empty() {
        return Err("no selected profiles".into());
    }
    let mut locks = Vec::new();
    let mut selected = std::collections::BTreeSet::new();
    for profile in profiles {
        let data = &profile.paths.data;
        let meta = data.symlink_metadata().map_err(text)?;
        if !meta.is_dir() || !selected.insert((meta.dev(), meta.ino())) {
            return Err("duplicate or invalid profile".into());
        }
        let dir = supervisor::RunDir::open(profile).map_err(text)?;
        for role in [Role::Forger, Role::Indexer, Role::Relay, Role::Core] {
            let instance = Instance {
                role,
                ..profile.clone()
            };
            for path in [instance.supervisor_lock_path(), instance.lock_path()] {
                let file = supervisor::signals::take_lock_in(&dir, &path)
                    .map_err(text)?
                    .ok_or_else(|| format!("stop {} before upgrading history", instance.name()))?;
                locks.push(file);
            }
        }
    }

    for profile in profiles {
        let data = &profile.paths.data;
        let stores = super::generation::selected(data)?;
        super::generation::no_debt(data, &stores)?;
        clear_markers_absent(&profile.paths.temp)?;
    }
    Ok(locks)
}

pub(crate) fn clear_markers_absent(temp: &Path) -> Result<(), String> {
    for path in ["clear-saved-states.lock", "clear-pool.lock"].map(|name| temp.join(name)) {
        if present(&path)? {
            return Err(format!("pending recovery marker {}", path.display()));
        }
    }
    Ok(())
}

pub(crate) fn stopped_at(profiles: &[Instance], height: u32) -> Result<Vec<File>, String> {
    let locks = stopped_locks(profiles)?;
    let mut checked = Vec::new();
    let mut volumes = BTreeMap::new();
    let executable = std::fs::metadata("/proc/self/exe").map_err(text)?.len();
    for profile in profiles {
        let data = &profile.paths.data;
        if profile.network != "devnet" {
            return Err("history requires a development network".into());
        }
        if profile
            .paths
            .config
            .join("validators.json")
            .try_exists()
            .map_err(text)?
        {
            super::forger::check_record(&profile.paths.config, data, &profile.network)
                .map_err(text)?;
        }
        let files = crate::config::load_node_crypto(&profile.network, &profile.paths.config)?;
        let (pin, genesis) = pinned_genesis(&files)?;
        let rules = NetworkRules::for_profile(&files, &pin, &profile.token)?;
        if !files.milestones.enforces_finality_rules_at(2)
            || !files
                .milestones
                .entries()
                .iter()
                .any(|e| e.height == height)
        {
            return Err("missing sealing milestone".into());
        }
        let external = anchor::read(
            &anchor::path_in(data),
            files.network.chain_id,
            &pin.genesis_hash,
        )
        .map_err(text)?;
        let stores = super::generation::selected(data)?;
        let reader = Upgrade::inspect_selected(&stores, height, &pin.ceremony_id).map_err(text)?;
        let tip = reader.tip_height().map_err(text)?.ok_or("empty primary")?;
        let meta = reader
            .meta()
            .map_err(text)?
            .ok_or("missing store identity")?;
        let stored = reader.milestone_entries().map_err(text)?;
        let configured = milestones::entry_rows(&files.milestones);
        if meta.chain_id != files.network.chain_id
            || meta.genesis_id != pin.genesis_hash
            || meta.state_format != u32::from(heartwood_state::persist::RECORD_FORMAT)
            || reader.block_id_at(1).map_err(text)? != Some(pin.genesis_hash)
            || milestones::first_changed(&stored, &configured, tip).is_some()
        {
            return Err("wrong chain or applied milestones".into());
        }
        if let Some(a) = &external
            && (a.height > tip
                || reader.block_id_at(a.height).map_err(text)?.as_ref()
                    != Some(a.block_id.as_bytes()))
        {
            return Err("primary conflicts with external finality anchor".into());
        }

        let (total, free) = rules.history_volume(data).ok_or("unknown store capacity")?;
        let dev = data.metadata().map_err(text)?.dev();
        let dir = data.parent().ok_or("missing profile directory")?;
        if dir.metadata().map_err(text)?.dev() != dev {
            return Err("executable and data on different volumes".into());
        }
        let binary = dir.join("heartwood");
        if present(&binary)? {
            let meta = binary.symlink_metadata().map_err(text)?;
            if !meta.is_file() || meta.nlink() != 1 {
                return Err("invalid executable destination".into());
            }
        }
        let mut size = 0u64;
        for path in [
            Settings::in_data_dir(&stores).path,
            super::indexer::index_path(&stores),
        ] {
            let exists = present(&path)?;
            for suffix in ["", "-wal", "-shm", "-journal"] {
                let mut name = path.as_os_str().to_owned();
                name.push(suffix);
                let file = Path::new(&name);
                if present(file)? {
                    let meta = file.symlink_metadata().map_err(text)?;
                    if !exists || !meta.is_file() || meta.nlink() != 1 || meta.dev() != dev {
                        return Err("unexpected store file or volume".into());
                    }
                    size = size.saturating_add(meta.len());
                }
            }
        }
        charge(
            volumes.entry(dev).or_default(),
            size,
            executable,
            total,
            free,
        )?;
        checked.push((stores, rules, pin, genesis, external));
    }

    let mut plans = Vec::new();
    for (data, rules, pin, genesis, external) in checked {
        let verify = |trial: &Settings, derived: Option<&Path>| {
            let mut store = ChainStore::open_sealing(trial, height).map_err(text)?;
            restore::check_before_clear(store.database(), &rules, &pin, &genesis).map_err(text)?;
            let restored = restore::restore(&mut store, &rules, &pin, &genesis).map_err(text)?;
            if let Some(a) = external
                && (a.height > restored.state.finalized_height().unwrap_or(0)
                    || store
                        .database()
                        .block_id_at(a.height)
                        .map_err(text)?
                        .as_ref()
                        != Some(a.block_id.as_bytes()))
            {
                return Err("backup conflicts with external finality anchor".into());
            }
            if let Some(path) = derived {
                use heartwood_indexer::{Health, Index, IndexerObserver, Ingest};
                use std::sync::{Arc, Mutex};
                let index = Index::open_sealing(path, store.database()).map_err(text)?;
                let observer = IndexerObserver::new(
                    Arc::new(Mutex::new(index)),
                    Ingest::new(Arc::new(rules.milestones().clone())),
                    genesis,
                    Health::new(),
                );
                observer
                    .recover(store.database(), &rules, &pin, restored.state.height())
                    .map_err(text)?;
            }
            Ok(())
        };
        plans.push(
            Upgrade::prepare_selected(&data, height, &pin.ceremony_id, verify)
                .map_err(text)?
                .ok_or("missing selected store")?,
        );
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

#[cfg(test)]
mod tests {
    use super::charge;

    #[test]
    fn profiles_on_one_volume_share_the_space_above_the_reserve() {
        let mut needed = 0;
        let free = (2 << 30) + 602;
        charge(&mut needed, 100, 1, 10 << 30, free).unwrap();
        assert!(charge(&mut needed, 100, 1, 10 << 30, free).is_err());
        assert!(charge(&mut 0, 1, 0, 100 << 30, free).is_err());
        assert!(charge(&mut 0, u64::MAX, 1, 0, u64::MAX).is_err());
    }
}
