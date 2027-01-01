//! A stopped import selects a single closed primary and index. Only the two
//! store paths move. All process locks and local trust stay under their
//! original roots. The caller holds every role lock until selection returns.
use heartwood_blockchain::finality_anchor as anchor;
use heartwood_crypto::managers::config::SEALING_HEIGHT;
use heartwood_database::{ChainRead, Settings};
use heartwood_primitives::hash::sha256;
use std::{
    fs::{File, Metadata},
    io::{self, ErrorKind, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

const CURRENT: &str = "history.current";
const ROOT: &str = "history";
const SLOTS: u64 = 4096;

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

fn resolve(data: &Path) -> io::Result<(PathBuf, Option<u64>)> {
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

    Ok((stores, Some(slot)))
}

pub(crate) fn selected(data: &Path) -> Result<PathBuf, String> {
    resolve(data).map(|(path, _)| path).map_err(text)
}

// Ordinary builds never inspect new files or reserve names in a data directory.
pub(crate) fn configured(data: &Path) -> Result<PathBuf, String> {
    match SEALING_HEIGHT {
        None => Ok(data.to_owned()),
        Some(_) => selected(data),
    }
}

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
