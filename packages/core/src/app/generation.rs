//! A stopped import selects a single closed primary and index. Only the two
//! store paths move. All process locks and local trust stay under their
//! original roots. The caller holds every role lock until selection returns.
use heartwood_blockchain::finality_anchor as anchor;
use heartwood_crypto::managers::config::SEALING_HEIGHT;
use heartwood_database::{ChainRead, Settings};
use heartwood_primitives::hash::sha256;
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, ErrorKind, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const CURRENT: &str = "history.current";
const ROOT: &str = "history";
const SLOTS: u64 = 4096;
#[cfg(test)]
type Fence<'a> = &'a mut dyn FnMut() -> io::Result<()>;

fn bad() -> io::Error {
    io::Error::other("invalid or incomplete history generation")
}

fn text(e: impl std::fmt::Display) -> String {
    format!("history generation: {e}")
}

fn inspect(path: &Path) -> io::Result<Option<Metadata>> {
    match path.symlink_metadata() {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn directory(path: &Path, base: &Metadata) -> io::Result<()> {
    let m = path.symlink_metadata()?;
    if !m.is_dir() || m.dev() != base.dev() || m.uid() != base.uid() || m.mode() & 0o077 != 0 {
        return Err(bad());
    }
    Ok(())
}

fn regular(m: &Metadata, base: &Metadata) -> io::Result<()> {
    if !m.is_file() || m.nlink() != 1 || m.dev() != base.dev() || m.uid() != base.uid() {
        return Err(bad());
    }
    Ok(())
}

fn pair(root: &Path, base: &Metadata) -> io::Result<[PathBuf; 2]> {
    directory(root, base)?;
    let files = [
        Settings::in_data_dir(root).path,
        super::indexer::index_path(root),
    ];
    for file in &files {
        let parent = file.parent().ok_or_else(bad)?.symlink_metadata()?;
        if !parent.is_dir() || parent.dev() != base.dev() || parent.uid() != base.uid() {
            return Err(bad());
        }
        let m = file.symlink_metadata()?;
        regular(&m, base)?;
        if m.len() == 0 {
            return Err(bad());
        }
    }
    Ok(files)
}

fn record(slot: u64) -> Vec<u8> {
    let mut bytes = b"HGEN\x01".to_vec();
    bytes.extend_from_slice(&slot.to_le_bytes());
    bytes.extend_from_slice(&sha256(&bytes));
    bytes
}

fn resolve(data: &Path, #[cfg(test)] fence: Fence<'_>) -> io::Result<(PathBuf, Option<u64>)> {
    let path = data.join(CURRENT);
    let root = data.join(ROOT);
    let base = data.symlink_metadata()?;
    if !base.is_dir() {
        return Err(bad());
    }
    let Some(meta) = inspect(&path)? else {
        // The first import durably selects the original before creating the
        // history directory. Never fall back to it after losing a selector.
        if inspect(&root)?.is_some() {
            return Err(bad());
        }
        return Ok((data.to_owned(), None));
    };
    regular(&meta, &base)?;
    if meta.mode() & 0o077 != 0 || meta.len() != 45 {
        return Err(bad());
    }
    let mut bytes = [0; 45];
    File::open(path)?.read_exact(&mut bytes)?;
    let slot = u64::from_le_bytes(
        *bytes
            .get(5..)
            .and_then(|b| b.first_chunk())
            .ok_or_else(bad)?,
    );
    if slot > SLOTS || record(slot) != bytes {
        return Err(bad());
    }
    let stores = if slot == 0 {
        data.to_owned()
    } else {
        directory(&root, &base)?;
        let stores = root.join(slot.to_string());
        pair(&stores, &base)?;
        stores
    };
    // A prior process may have exited after rename and before directory sync.
    File::open(data)?.sync_all()?;
    #[cfg(test)]
    fence()?;
    Ok((stores, Some(slot)))
}

pub(crate) fn selected(data: &Path) -> Result<PathBuf, String> {
    resolve(
        data,
        #[cfg(test)]
        &mut || Ok(()),
    )
    .map(|(path, _)| path)
    .map_err(text)
}

// Ordinary builds never inspect new files or reserve names in a data directory.
pub(crate) fn configured(data: &Path) -> Result<PathBuf, String> {
    match SEALING_HEIGHT {
        None => Ok(data.to_owned()),
        Some(_) => selected(data),
    }
}

fn publish(data: &Path, slot: u64, #[cfg(test)] fence: Fence<'_>) -> io::Result<()> {
    for attempt in 0..SLOTS {
        let tmp = data.join(format!(".history-current-{attempt}"));
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
        {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            result => result?,
        };
        #[cfg(test)]
        fence()?;
        file.write_all(&record(slot))?;
        #[cfg(test)]
        fence()?;
        file.sync_all()?;
        #[cfg(test)]
        fence()?;
        drop(file);
        fs::rename(tmp, data.join(CURRENT))?;
        #[cfg(test)]
        fence()?;
        File::open(data)?.sync_all()?;
        #[cfg(test)]
        fence()?;
        return Ok(());
    }
    Err(bad())
}

pub(crate) struct Candidate {
    data: PathBuf,
    path: PathBuf,
    previous: u64,
    slot: u64,
}

impl Candidate {
    pub(crate) fn new(data: &Path) -> Result<Self, String> {
        Self::begin(
            data,
            #[cfg(test)]
            &mut || Ok(()),
        )
        .map_err(text)
    }

    fn begin(data: &Path, #[cfg(test)] fence: Fence<'_>) -> io::Result<Self> {
        let (_, previous) = resolve(
            data,
            #[cfg(test)]
            fence,
        )?;
        if previous.is_none() {
            publish(
                data,
                0,
                #[cfg(test)]
                fence,
            )?;
        }
        let previous = previous.unwrap_or(0);
        let root = data.join(ROOT);
        let mut create = fs::DirBuilder::new();
        create.mode(0o700);
        if inspect(&root)?.is_none() {
            create.create(&root)?;
            #[cfg(test)]
            fence()?;
        }
        directory(&root, &data.symlink_metadata()?)?;
        File::open(data)?.sync_all()?;
        #[cfg(test)]
        fence()?;
        for slot in previous + 1..=SLOTS {
            let path = root.join(slot.to_string());
            match create.create(&path) {
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                result => result?,
            }
            #[cfg(test)]
            fence()?;
            File::open(&root)?.sync_all()?;
            #[cfg(test)]
            fence()?;
            return Ok(Self {
                data: data.to_owned(),
                path,
                previous,
                slot,
            });
        }
        Err(io::Error::other("no fresh history generation available"))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn sync(&self) -> Result<(), String> {
        self.flush(
            #[cfg(test)]
            &mut || Ok(()),
        )
        .map_err(text)
    }

    fn flush(&self, #[cfg(test)] fence: Fence<'_>) -> io::Result<()> {
        let base = self.data.symlink_metadata()?;
        let root = self.data.join(ROOT);
        directory(&root, &base)?;
        for file in pair(&self.path, &base)? {
            // Never select a pair that still depends on an open writer,
            // journal recovery or an unsynced write-ahead log.
            for ext in ["-wal", "-journal", "-shm"] {
                let mut name = file.as_os_str().to_owned();
                name.push(ext);
                let path = Path::new(&name);
                if let Some(meta) = inspect(path)? {
                    regular(&meta, &base)?;
                    if ext != "-shm" && meta.len() != 0 {
                        return Err(bad());
                    }
                    File::open(path)?.sync_all()?;
                    #[cfg(test)]
                    fence()?;
                }
            }
            File::open(&file)?.sync_all()?;
            #[cfg(test)]
            fence()?;
            File::open(file.parent().ok_or_else(bad)?)?.sync_all()?;
            #[cfg(test)]
            fence()?;
        }
        File::open(&self.path)?.sync_all()?;
        #[cfg(test)]
        fence()?;
        File::open(root)?.sync_all()?;
        #[cfg(test)]
        fence()?;
        Ok(())
    }

    /// Call after independent reopen and verification, with both stores closed.
    pub(crate) fn select(self) -> Result<(), String> {
        self.commit(
            #[cfg(test)]
            &mut || Ok(()),
        )
        .map_err(text)
    }

    fn commit(self, #[cfg(test)] fence: Fence<'_>) -> io::Result<()> {
        if resolve(
            &self.data,
            #[cfg(test)]
            fence,
        )?
        .1 != Some(self.previous)
        {
            return Err(bad());
        }
        self.flush(
            #[cfg(test)]
            fence,
        )?;
        publish(
            &self.data,
            self.slot,
            #[cfg(test)]
            fence,
        )
    }
}

// A restored data directory can lag the current external anchor. The
// indexer's node has no anchor writer of its own, so check here too.
pub(crate) fn check_anchor(
    data: &Path,
    chain_id: u64,
    genesis: &[u8; 32],
    db: &impl ChainRead,
    floor: u32,
) -> Result<(), String> {
    if let Some(a) = anchor::read(&anchor::path_in(data), chain_id, genesis).map_err(text)?
        && (a.height > floor
            || db.block_id_at(a.height).map_err(text)?.as_ref() != Some(a.block_id.as_bytes()))
    {
        return Err("selected history conflicts with the external anchor".into());
    }
    Ok(())
}

pub(crate) fn no_debt(data: &Path, stores: &Path) -> Result<(), String> {
    for marker in anchor::markers_in(data)
        .into_iter()
        .chain(anchor::markers_in(stores))
    {
        if inspect(&marker).map_err(text)?.is_some() {
            return Err(format!("pending recovery marker {}", marker.display()));
        }
    }
    Ok(())
}

// Standalone forgers may share the relay's data directory but cannot open a
// second writer. Check the selected profile and trusted points read-only.
// The authenticated relay still has to reach a synced view before signing.
pub(crate) fn check_signing(
    data: &Path,
    files: &heartwood_kernel::config::crypto::CryptoFiles,
    token: &str,
) -> Result<(), String> {
    use heartwood_database::Reader;

    let Some(height) = SEALING_HEIGHT else {
        return Ok(());
    };
    let refresh = crate::commands::sealing::refresh::accepted(files, token).map_err(text)?;
    let stores = selected(data)?;
    if stores == data {
        return Ok(());
    }
    no_debt(data, &stores)?;
    heartwood_database::sealing::require_ready(&stores, height).map_err(text)?;
    let (pin, _) = super::network::pinned_genesis(files)?;
    let mut reader = Reader::open_sealing(&Settings::in_data_dir(&stores), height).map_err(text)?;
    let floor = reader.history_floor().map_err(text)?;
    let chain = reader.snapshot().map_err(text)?;
    if chain
        .meta()
        .map_err(text)?
        .is_none_or(|m| m.chain_id != files.network.chain_id || m.genesis_id != pin.genesis_hash)
        || chain.block_id_at(1).map_err(text)? != Some(pin.genesis_hash)
    {
        return Err("selected signing history has the wrong genesis".into());
    }
    for point in refresh {
        if point.height > floor || chain.block_id_at(point.height).map_err(text)? != Some(point.id)
        {
            return Err("selected signing history conflicts with the refresh register".into());
        }
    }
    check_anchor(
        data,
        files.network.chain_id,
        &pin.genesis_hash,
        &chain,
        floor,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::testing::Scratch;
    use heartwood_cli::{Instance, Role};
    use heartwood_kernel::paths::Paths;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn files(root: &Path) -> [PathBuf; 2] {
        [
            Settings::in_data_dir(root).path,
            super::super::indexer::index_path(root),
        ]
    }

    fn write_pair(root: &Path, byte: u8) {
        for (index, path) in files(root).into_iter().enumerate() {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, [byte, index as u8]).unwrap();
            for suffix in ["-wal", "-journal", "-shm"] {
                let mut name = path.as_os_str().to_owned();
                name.push(suffix);
                fs::write(name, []).unwrap();
            }
        }
    }

    fn assert_pair(root: &Path, byte: u8) {
        for (index, path) in files(root).into_iter().enumerate() {
            assert_eq!(fs::read(path).unwrap(), [byte, index as u8]);
        }
    }

    fn attempt(data: &Path, byte: u8, stop: usize) -> (usize, io::Result<()>) {
        let mut count = 0;
        let mut fence = || {
            count += 1;
            if count == stop {
                Err(io::Error::other("interruption"))
            } else {
                Ok(())
            }
        };
        let result = (|| {
            let candidate = Candidate::begin(data, &mut fence)?;
            write_pair(candidate.path(), byte);
            candidate.flush(&mut fence)?;
            candidate.commit(&mut fence)
        })();
        (count, result)
    }

    #[test]
    fn interruption_at_each_generation_fence_preserves_a_complete_pair() {
        for replacement in [false, true] {
            let prepare = || {
                let root = Scratch::new("generation-fences");
                let data = root.path();
                write_pair(data, 1);
                fs::write(data.join("signing-bound"), b"current").unwrap();
                fs::write(anchor::path_in(data), b"anchor").unwrap();
                if replacement {
                    let first = Candidate::new(data).unwrap();
                    write_pair(first.path(), 2);
                    first.sync().unwrap();
                    first.select().unwrap();
                }
                root
            };
            let (last, ok) = attempt(prepare().path(), 3, usize::MAX);
            ok.unwrap();
            // Both sync passes include each file, SQLite sidecars and all
            // directory levels. The final rename is the penultimate fence.
            assert_eq!(last, if replacement { 34 } else { 39 });
            for stop in 1..=last {
                let root = prepare();
                let data = root.path();
                let prior = selected(data).unwrap();
                let (count, interrupted) = attempt(data, 3, stop);
                assert!(interrupted.is_err());
                assert_eq!(count, stop);
                let before = if replacement { 2 } else { 1 };
                assert_pair(&prior, before);
                let visible = selected(data).unwrap();
                if stop < last - 1 {
                    assert_eq!(visible, prior);
                    assert_pair(&visible, before);
                } else {
                    assert_ne!(visible, prior);
                    assert_pair(&visible, 3);
                }
                attempt(data, 4, usize::MAX).1.unwrap();
                assert_pair(&selected(data).unwrap(), 4);
                assert_pair(&prior, before);
                assert_pair(data, 1);
                assert_eq!(fs::read(data.join("signing-bound")).unwrap(), b"current");
                assert_eq!(fs::read(anchor::path_in(data)).unwrap(), b"anchor");
            }
        }
    }

    #[test]
    fn refuse_stale_candidate_hot_wal_and_missing_selected_files() {
        let root = Scratch::new("generation-stale");
        let data = root.path();
        let first = Candidate::new(data).unwrap();
        let second = Candidate::new(data).unwrap();
        assert!(first.sync().is_err());
        write_pair(first.path(), 1);
        write_pair(second.path(), 2);
        let path = first.path().to_owned();
        let wal = path.join("database/blockchain.db-wal");
        fs::write(&wal, [1]).unwrap();
        assert!(first.sync().is_err());
        fs::write(wal, []).unwrap();
        first.sync().unwrap();
        first.select().unwrap();
        assert!(second.select().is_err());
        assert_eq!(selected(data).unwrap(), path);
        for file in files(&path) {
            let saved = fs::read(&file).unwrap();
            fs::remove_file(&file).unwrap();
            assert!(selected(data).is_err());
            assert!(Candidate::new(data).is_err());
            fs::write(&file, saved).unwrap();
        }
        assert_pair(&selected(data).unwrap(), 1);
    }

    #[test]
    fn malformed_selector_or_links_never_fall_back() {
        let root = Scratch::new("generation-selector");
        let data = root.path();
        let first = Candidate::new(data).unwrap();
        write_pair(first.path(), 1);
        first.sync().unwrap();
        first.select().unwrap();
        let current = data.join(CURRENT);
        let saved = fs::read(&current).unwrap();
        let mut corrupt = saved.clone();
        corrupt[5] ^= 1;
        for bytes in [
            corrupt,
            vec![0; 45],
            record(SLOTS + 1),
            record(2),
            saved[..44].to_vec(),
        ] {
            fs::write(&current, bytes).unwrap();
            assert!(selected(data).is_err());
            assert!(Candidate::new(data).is_err());
        }
        fs::remove_file(&current).unwrap();
        assert!(selected(data).is_err());
        assert!(Candidate::new(data).is_err());
        fs::write(data.join("copy"), saved).unwrap();
        fs::set_permissions(data.join("copy"), fs::Permissions::from_mode(0o600)).unwrap();
        symlink(data.join("copy"), &current).unwrap();
        assert!(selected(data).is_err());
        fs::remove_file(&current).unwrap();
        fs::hard_link(data.join("copy"), &current).unwrap();
        assert!(selected(data).is_err());
        fs::remove_file(data.join("copy")).unwrap();
        let stores = selected(data).unwrap();
        let index = super::super::indexer::index_path(&stores);
        fs::rename(&index, data.join("index-copy")).unwrap();
        symlink(data.join("index-copy"), index).unwrap();
        assert!(selected(data).is_err());
        if SEALING_HEIGHT.is_none() {
            assert_eq!(configured(data).unwrap(), data);
        }
    }

    #[test]
    fn stopped_operations_hold_original_locks_and_refuse_all_owed_locations() {
        use crate::app::store_upgrade::stopped_locks;
        let root = Scratch::new("generation-locks");
        let data = root.path();
        let first = Candidate::new(data).unwrap();
        write_pair(first.path(), 1);
        first.sync().unwrap();
        first.select().unwrap();
        let stores = selected(data).unwrap();
        let profile = Instance {
            token: "node1".into(),
            network: "devnet".into(),
            role: Role::Relay,
            paths: Paths {
                config: data.join("config"),
                data: data.to_owned(),
                cache: data.join("cache"),
                log: data.join("log"),
                temp: data.join("temp"),
            },
        };
        let lock = || stopped_locks(std::slice::from_ref(&profile));
        let held = lock().unwrap();
        assert_eq!(held.len(), 8);
        assert!(lock().is_err());
        assert!(data.join("run").is_dir());
        assert!(!stores.join("run").exists());
        drop(held);
        for marker in anchor::markers_in(data)
            .into_iter()
            .chain(anchor::markers_in(&stores))
        {
            fs::create_dir_all(marker.parent().unwrap()).unwrap();
            fs::write(&marker, b"1\n").unwrap();
            assert!(lock().is_err());
            fs::remove_file(marker).unwrap();
            assert!(lock().is_ok());
        }
    }
}
