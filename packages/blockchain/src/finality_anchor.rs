//! The persisted finality anchor (docs/finality.md section 7, Persisted anchor): the file
//! `<data>/finality-anchor.json` of a relay on a network that enforces finality, with the chain it
//! belongs to and a finalized height and the id of the block there.
//!
//! The relay writes it at a start, before it serves a finalized height, after every commit, before
//! the first revert of a removal or a branch switch and at a clean stop, whenever its local
//! finalized height is above the file's, with that height, so that the floor of a restart is the
//! highest finalized height it has served; it never writes a lower height, and while the file
//! holds that height it writes nothing. It is written by the durable write of the
//! signing record: a temporary file readable by the node's own user only, synced, renamed over the
//! file, the directory synced. The file is not state and is in no digest; a missing file is the
//! genesis anchor (height 1). Only the relay writes and reads it.
//!
//! A write that fails leaves the marker `<data>/finality-anchor.owed` beside the file and a second
//! one, `<data>/database/finality-anchor.owed`, in the store's directory: each a file for the
//! node's own user only that holds the owed height (the highest finalized height the relay served
//! that the file does not hold yet) as one decimal line, raised by later failures and never
//! lowered. A write that succeeds removes each marker whose height the file then holds; a start
//! raises its floor to a marker's height when the stored chain holds a block there, so that it
//! writes the file at least at that height before the marker goes, and stops, naming the
//! marker, when it cannot read one. A marker that does not read as a height is owed with the height unknown: it is left, and counts as not made. A marker is
//! replaced by a rename over it and never removed first: one that cannot be raised stays as it
//! is, with its height, and counts as not made, and so does one that is there and cannot be
//! read; where there was none and its height cannot be written, none is made (never a marker
//! without a height). While either is there the file may be below a finalized height the relay
//! served, and the operator's `snapshot rollback` refuses.
//! When the file is not written and no marker can be made either, the height is recorded nowhere:
//! the relay ends on [`Unrecorded`], naming the three paths, before it serves that height.
//!
//! At every start, before the node accepts a block, the file is read ([`read`]) and judged against
//! the stored chain ([`standing`]): a file of another format, chain or genesis stops the start
//! naming the file; a stored block at the file's height with another id stops it naming the
//! height; a stored chain below the file's height is synced again, and the node does not forge
//! until it applies the anchored block at that height.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use heartwood_crypto::blocks::BlockId;
use heartwood_database::{ChainRead, Settings};
use serde_json::Value;
use thiserror::Error;

use crate::errors::{StartError, StoreError};

/// The file's name in the relay's data directory.
pub const FILE_NAME: &str = "finality-anchor.json";

/// The value of the file's `format` member.
pub const FORMAT: &str = "heartwood-finality-anchor/1";

/// The name of the marker of an owed write, beside the file.
pub const OWED_NAME: &str = "finality-anchor.owed";

/// The longest file that is read, in bytes.
pub const MAX_BYTES: u64 = 1_024;

/// The longest marker that is read, in bytes.
const OWED_MAX_BYTES: u64 = 16;

/// The largest `chainId` the file holds: below 2^53, a number every JSON reader reads exactly.
const CHAIN_ID_BOUND: u64 = 1 << 53;

/// The anchor a file holds: the chain it belongs to, a finalized height and the id of the block at
/// that height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorRecord {
    /// The network's chain id.
    pub chain_id: u64,
    /// The network's genesis hash.
    pub genesis_hash: [u8; 32],
    /// The finalized height, at least 1.
    pub height: u32,
    /// The id of the block at that height.
    pub block_id: BlockId,
}

impl AnchorRecord {
    /// The file's text: the five members sorted by name, no spaces, one trailing newline.
    pub fn text(&self) -> String {
        format!(
            "{{\"blockId\":\"{}\",\"chainId\":{},\"format\":\"{FORMAT}\",\"genesisHash\":\"{}\",\"height\":{}}}\n",
            hex(self.block_id.as_bytes()),
            self.chain_id,
            hex(&self.genesis_hash),
            self.height
        )
    }
}

/// A file at the anchor's path that the start refuses: the path and why.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{}: {reason}", path.display())]
pub struct AnchorFileError {
    /// The file.
    pub path: PathBuf,
    /// Why it is refused.
    pub reason: String,
}

/// A finalized height recorded nowhere: the file was not written and no marker of the owed write
/// could be made. The relay ends on it before it serves the height.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "the finalized height {height} is recorded nowhere, so it is not served: the finality anchor file {} was not written ({reason}) and no marker of the owed write was made: {}",
    path.display(),
    markers.join(", ")
)]
pub struct Unrecorded {
    /// The finalized height.
    pub height: u32,
    /// The file.
    pub path: PathBuf,
    /// Why the file was not written.
    pub reason: String,
    /// Each marker that was not made, with the system's error: `<path> (<error>)`.
    pub markers: Vec<String>,
}

/// What a marker of an owed write holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owed {
    /// The owed height: the highest finalized height the relay served that the file did not hold.
    Height(u32),
    /// Anything that does not read as a height: owed, with the height unknown.
    Unknown,
}

/// Where the stored chain stands against the anchor, at a start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// There is no file: the genesis anchor.
    Genesis,
    /// The stored chain holds the anchored block at its height.
    Held(AnchorRecord),
    /// The stored chain ends below the anchor's height: the node syncs, and does not forge until it
    /// applies the anchored block there.
    Below(AnchorRecord),
}

impl Standing {
    /// The file's record, when there is one.
    pub fn record(&self) -> Option<&AnchorRecord> {
        match self {
            Standing::Genesis => None,
            Standing::Held(record) | Standing::Below(record) => Some(record),
        }
    }
}

/// The file's path in the data directory `data`.
pub fn path_in(data: &Path) -> PathBuf {
    data.join(FILE_NAME)
}

/// The marker of an owed write in the data directory `data`.
pub fn owed_in(data: &Path) -> PathBuf {
    data.join(OWED_NAME)
}

/// The marker of an owed write beside the file `path`.
pub fn owed_beside(path: &Path) -> PathBuf {
    path.with_file_name(OWED_NAME)
}

/// The two markers of an owed write of the relay whose data directory is `data`, in the order
/// they are looked at: the one beside the file and the one in the store's directory.
pub fn markers_in(data: &Path) -> [PathBuf; 2] {
    [
        owed_in(data),
        owed_beside(&Settings::in_data_dir(data).path),
    ]
}

/// The temporary file a write goes through, beside the file.
pub fn temporary(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    PathBuf::from(name)
}

/// The marker at `path`: `None` when there is none; a height when it is a regular file of one
/// decimal height of at least 1 (no sign, no leading zero) and a newline; anything else at the
/// path (a link, a directory, an empty file, other text) is [`Owed::Unknown`]. An error when the
/// path cannot be looked at, and when a regular file there cannot be opened or read: what it
/// holds is then not known, a height included.
pub fn owed_at(path: &Path) -> std::io::Result<Option<Owed>> {
    let metadata = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        metadata => metadata?,
    };
    if !metadata.is_file() {
        return Ok(Some(Owed::Unknown));
    }
    let mut bytes = Vec::new();
    step("reading")?;
    (File::open(path)?.take(OWED_MAX_BYTES.saturating_add(1))).read_to_end(&mut bytes)?;
    Ok(Some(
        owed_height(&bytes).map_or(Owed::Unknown, Owed::Height),
    ))
}

/// The height a marker's bytes hold: one decimal height of at least 1, written as the node
/// writes it, and a newline.
fn owed_height(bytes: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
    let height = text.parse::<u32>().ok().filter(|&height| height >= 1)?;
    (height.to_string() == text).then_some(height)
}

/// Read the file at `path` for the chain `chain_id` with the genesis hash `genesis_hash`: `None`
/// when there is none (the genesis anchor). A symbolic link, anything but a regular file, a file
/// that gives its group or others any access, a file longer than [`MAX_BYTES`], one that is not a
/// JSON object of exactly the five members in their forms, and a file of another chain or genesis
/// are refused, naming the file. The temporary file of a write is never read.
pub fn read(
    path: &Path,
    chain_id: u64,
    genesis_hash: &[u8; 32],
) -> Result<Option<AnchorRecord>, AnchorFileError> {
    let refused = |reason: String| AnchorFileError {
        path: path.to_owned(),
        reason,
    };
    let metadata = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        metadata => metadata.map_err(|error| refused(error.to_string()))?,
    };
    if metadata.file_type().is_symlink() {
        return Err(refused("a symbolic link, not the anchor file".to_owned()));
    }
    if !metadata.is_file() {
        return Err(refused("not a regular file".to_owned()));
    }
    #[cfg(unix)]
    if std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o077 != 0 {
        return Err(refused(
            "the file gives its group or others access: it must be readable by the node's own user only"
                .to_owned(),
        ));
    }
    let mut bytes = Vec::new();
    let file = File::open(path).map_err(|error| refused(error.to_string()))?;
    (file
        .take(MAX_BYTES.saturating_add(1))
        .read_to_end(&mut bytes))
    .map_err(|error| refused(error.to_string()))?;
    if u64::try_from(bytes.len()).map_or(true, |length| length > MAX_BYTES) {
        return Err(refused(format!(
            "longer than {MAX_BYTES} bytes, so not an anchor file"
        )));
    }
    let record = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|value| record_of(&value))
        .ok_or_else(|| refused(format!("not a file of the format {FORMAT}")))?;
    if record.chain_id != chain_id {
        return Err(refused(format!(
            "the file is of the chain id {}, not of this network's {chain_id}",
            record.chain_id
        )));
    }
    if record.genesis_hash != *genesis_hash {
        return Err(refused(format!(
            "the file is of the genesis hash {}, not of this network's {}",
            hex(&record.genesis_hash),
            hex(genesis_hash)
        )));
    }
    Ok(Some(record))
}

/// The record a file's value holds: an object of exactly the five members, `format` the format's
/// name, `genesisHash` and `blockId` 64 lower-case hexadecimal digits, `chainId` an integer below
/// 2^53 and `height` an integer of 1 to 2^32 - 1.
fn record_of(value: &Value) -> Option<AnchorRecord> {
    let object = value.as_object()?;
    let members = ["blockId", "chainId", "format", "genesisHash", "height"];
    if object.len() != members.len() || !members.iter().all(|name| object.contains_key(*name)) {
        return None;
    }
    if object.get("format")?.as_str()? != FORMAT {
        return None;
    }
    let hash = |name: &str| object.get(name)?.as_str().and_then(unhex);
    let chain_id = object.get("chainId")?.as_u64()?;
    let height = u32::try_from(object.get("height")?.as_u64()?).ok()?;
    if chain_id >= CHAIN_ID_BOUND || height == 0 {
        return None;
    }
    Some(AnchorRecord {
        chain_id,
        genesis_hash: hash("genesisHash")?,
        height,
        block_id: BlockId::from_bytes(hash("blockId")?),
    })
}

/// Write `record` to `path`: the temporary file (any leftover there is removed first, never
/// followed) is created for the node's own user only, written, synced and renamed over `path`, and
/// the directory is synced.
pub fn write(path: &Path, record: &AnchorRecord) -> std::io::Result<()> {
    write_through(path, &temporary(path), record.text().as_bytes())
}

/// The durable write of `bytes` to `path` ([`write()`]) for a file that more than one thread may
/// write at once, as the node's other files of its own are: the temporary file is named by the
/// process and a count, so no two writes meet in one, and one that fails removes its own.
pub fn write_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tag = format!("{}.{count}", std::process::id());
    let temporary = temporary(path).with_added_extension(tag);
    write_through(path, &temporary, bytes).inspect_err(|_| drop(fs::remove_file(&temporary)))
}

/// The write of `bytes` to `path` through the file `temporary` beside it, which only one writer
/// at a time may use.
fn write_through(path: &Path, temporary: &Path, bytes: &[u8]) -> std::io::Result<()> {
    match fs::remove_file(temporary) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    step("started")?;
    let mut file = options.open(temporary)?;
    file.write_all(bytes)?;
    step("written")?;
    file.sync_all()?;
    step("synced")?;
    fs::rename(temporary, path)?;
    step("renamed")?;
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    File::open(directory.unwrap_or(Path::new(".")))?.sync_all()?;
    step("directory synced")
}

/// Why a marker that is there and holds no height is not made: its height is not known.
const NO_HEIGHT: &str = "it holds no height";

/// Remove the temporary file a write of `path` that failed may have left (an empty one, on a
/// full disk); one that cannot be removed is left, and the next write of `path` removes it.
fn discard(path: &Path) {
    let _ = fs::remove_file(temporary(path));
}

/// Make the marker `marker` hold `height`: one that holds that height or a higher one is left as
/// it is; one that is there and holds no height, or that cannot be read, is the error: it is
/// not made, and it is left as it is and never written over. Otherwise the height is written by
/// the durable write, for the node's own user only: a temporary file beside the marker, renamed
/// over it, so a marker that is there is replaced and never removed first (one that has lost its
/// write bit is replaced too, where its directory takes a file). When that write fails the
/// marker is not made, which is the error: one that is there is left exactly as it is, with its
/// lower height, and where there was none nothing is made in its place (never a marker without
/// a height); the write's temporary file is removed.
fn make_marker(marker: &Path, height: u32) -> std::io::Result<()> {
    match owed_at(marker)? {
        Some(Owed::Height(held)) if held >= height => Ok(()),
        Some(Owed::Unknown) => Err(std::io::Error::other(NO_HEIGHT)),
        _ => write_through(marker, &temporary(marker), format!("{height}\n").as_bytes())
            .inspect_err(|_| discard(marker)),
    }
}

/// What the markers of an owed write hold: the highest height, with that marker, and the first
/// marker that holds no height.
pub(crate) type Owing<'a> = (Option<(u32, &'a Path)>, Option<&'a Path>);

/// The relay's writer of the file on the node thread: the file, the chain it belongs to and the
/// height it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Writer {
    path: PathBuf,
    markers: Vec<PathBuf>,
    chain_id: u64,
    genesis_hash: [u8; 32],
    written: u32,
}

impl Writer {
    /// The writer of the file `path` of the chain `(chain id, genesis hash)` that holds `record`
    /// (none: the genesis anchor, height 1), with its markers beside it and beside the store's
    /// file `store`.
    pub(crate) fn new(
        path: PathBuf,
        store: &Path,
        (chain_id, genesis_hash): (u64, [u8; 32]),
        record: Option<&AnchorRecord>,
    ) -> Writer {
        let mut markers = vec![owed_beside(&path)];
        let second = owed_beside(store);
        if !markers.contains(&second) {
            markers.push(second);
        }
        Writer {
            path,
            markers,
            chain_id,
            genesis_hash,
            written: record.map_or(1, |record| record.height),
        }
    }

    /// The height the file holds, as this node last wrote or read it.
    pub(crate) fn written(&self) -> u32 {
        self.written
    }

    /// Note that the file holds `height`, written by the node (or reached again).
    pub(crate) fn hold(&mut self, height: u32) {
        self.written = self.written.max(height);
    }

    /// The file.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The highest height the markers hold, with that marker, and the first marker that holds
    /// no height; the first marker whose path cannot be looked at, or that is there and cannot
    /// be read, is the error, with the system's error: what it holds is not known.
    pub(crate) fn owed(&self) -> Result<Owing<'_>, (&Path, std::io::Error)> {
        let mut highest: Option<(u32, &Path)> = None;
        let mut unknown = None;
        for marker in &self.markers {
            match owed_at(marker).map_err(|error| (marker.as_path(), error))? {
                None => {}
                Some(Owed::Height(height)) => {
                    if highest.is_none_or(|(held, _)| height > held) {
                        highest = Some((height, marker));
                    }
                }
                Some(Owed::Unknown) => unknown = unknown.or(Some(marker.as_path())),
            }
        }
        Ok((highest, unknown))
    }

    /// Remove each marker whose height the file holds (a removal that fails is logged); a marker
    /// whose height is above the file's, or unknown, or that cannot be read, is left.
    pub(crate) fn settle(&self) {
        for marker in &self.markers {
            let Ok(Some(Owed::Height(height))) = owed_at(marker) else {
                continue;
            };
            if height > self.written {
                continue;
            }
            match fs::remove_file(marker) {
                Err(error) if error.kind() != ErrorKind::NotFound => {
                    heartwood_kernel::error!(
                        "The marker {} of an owed finality anchor write was not removed: {error}",
                        marker.display()
                    );
                }
                _ => {}
            }
        }
    }

    /// Write the anchor at `height` with `block_id` when that is above the file's height; a write
    /// that fails is logged as an error, its temporary file is removed, and it leaves the markers
    /// of an owed write beside the file and beside the store's file, holding at least `height` (a marker that cannot be made is
    /// logged as an error naming it), and the next attempt while the local finalized height is
    /// above the file's tries again; when no marker can be made either the height is recorded
    /// nowhere, which is the error. A write that succeeds removes each marker whose height the
    /// file then holds ([`Writer::settle`]; a removal that fails is logged, and the next write
    /// that succeeds tries again).
    pub(crate) fn advance(&mut self, height: u32, block_id: BlockId) -> Result<(), Unrecorded> {
        if height <= self.written {
            return Ok(());
        }
        let record = AnchorRecord {
            chain_id: self.chain_id,
            genesis_hash: self.genesis_hash,
            height,
            block_id,
        };
        match write(&self.path, &record) {
            Ok(()) => {
                self.written = height;
                self.settle();
                Ok(())
            }
            Err(error) => {
                discard(&self.path);
                heartwood_kernel::error!(
                    "The finality anchor file {} was not written: {error}",
                    self.path.display()
                );
                self.mark(height).map_err(|markers| Unrecorded {
                    height,
                    path: self.path.clone(),
                    reason: error.to_string(),
                    markers,
                })
            }
        }
    }

    /// Make the markers of an owed write of `height`: each one that cannot be made is logged as
    /// an error naming it (one that is still there with a lower height, or with no height, or
    /// that cannot be read, is left as it is, and the line says so). When none can be made they
    /// are the error, each with the system's error (or that it holds no height): the height is
    /// then recorded nowhere, although a marker left as it is still refuses the operator's
    /// rollback.
    fn mark(&self, height: u32) -> Result<(), Vec<String>> {
        let mut failed: Vec<String> = Vec::new();
        for marker in &self.markers {
            let Err(error) = make_marker(marker, height) else {
                continue;
            };
            match owed_at(marker) {
                Ok(Some(Owed::Height(held))) => heartwood_kernel::error!(
                    "The marker {} of an owed finality anchor write holds the older height {held} and was not raised to {height}: {error}",
                    marker.display()
                ),
                Ok(Some(Owed::Unknown)) => heartwood_kernel::error!(
                    "The marker {} of an owed finality anchor write holds no height, so it is left as it is and counts as not made",
                    marker.display()
                ),
                Err(error) => heartwood_kernel::error!(
                    "The marker {} of an owed finality anchor write cannot be read, so it is left as it is and counts as not made: {error}",
                    marker.display()
                ),
                Ok(None) => heartwood_kernel::error!(
                    "The marker {} of an owed finality anchor write was not made: {error}",
                    marker.display()
                ),
            }
            failed.push(format!("{} ({error})", marker.display()));
        }
        if failed.len() < self.markers.len() {
            return Ok(());
        }
        Err(failed)
    }
}

/// Where the stored chain, whose tip is at `tip`, stands against the file's `record`: the block
/// the store holds at the record's height must be the record's (else the start stops, naming the
/// height); a record above the tip leaves the chain below the anchor.
pub fn standing(
    database: &impl ChainRead,
    record: Option<AnchorRecord>,
    tip: u32,
) -> Result<Standing, StartError> {
    let Some(record) = record else {
        return Ok(Standing::Genesis);
    };
    if record.height > tip {
        return Ok(Standing::Below(record));
    }
    let stored = (database.block_id_at(record.height)).map_err(StoreError::from)?;
    match stored {
        Some(id) if id == *record.block_id.as_bytes() => Ok(Standing::Held(record)),
        Some(_) => Err(StartError::AnchorBlock {
            height: record.height,
            id: hex(record.block_id.as_bytes()),
        }),
        None => Err(StartError::Store(StoreError::Corrupt(format!(
            "the store holds no block at height {} below its tip {tip}",
            record.height
        )))),
    }
}

/// The warning of a start whose stored chain ends at `tip`, below the anchor.
pub fn start_below(tip: u32, record: &AnchorRecord) -> String {
    let (height, id) = (record.height, hex(record.block_id.as_bytes()));
    format!(
        "The stored chain ends at height {tip}, below the finality anchor at height {height} ({id}): the relay syncs and does not forge until it applies that block"
    )
}

/// The warning at each round start while the chain is below the anchor at `height` with `id`.
pub fn still_below(height: u32, id: &BlockId) -> String {
    let id = hex(id.as_bytes());
    format!(
        "Below the finality anchor at height {height} ({id}): height {height} is still to be reached, and the relay does not forge"
    )
}

/// The line of the anchored block applied again.
pub fn reached(height: u32, id: &BlockId) -> String {
    let id = hex(id.as_bytes());
    format!("The finality anchor at height {height} ({id}) is reached again")
}

/// The warning of a block at the anchor's height with another id, which is not applied.
pub fn not_applied(height: u32, id: &BlockId) -> String {
    let id = hex(id.as_bytes());
    format!(
        "A block at height {height} that is not the finality anchor's block {id} was not applied"
    )
}

/// The lower-case hexadecimal digits of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        for nibble in [byte.wrapping_shr(4), byte & 0x0f] {
            text.push(char::from(
                DIGITS.get(usize::from(nibble)).copied().unwrap_or(b'0'),
            ));
        }
    }
    text
}

/// The 32 bytes of 64 lower-case hexadecimal digits.
fn unhex(text: &str) -> Option<[u8; 32]> {
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(byte.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    };
    let digits = text.as_bytes();
    if digits.len() != 64 {
        return None;
    }
    let mut bytes = [0_u8; 32];
    for (byte, [high, low]) in bytes.iter_mut().zip(digits.as_chunks::<2>().0) {
        *byte = digit(*high)?.wrapping_shl(4) | digit(*low)?;
    }
    Some(bytes)
}

/// A step of a write, of the making of a marker or of the reading of one: the crash tests stop
/// the write at each one, and fail every step as a system that gives no new file would (the
/// reading too where it gives no descriptor).
#[cfg(not(test))]
fn step(_: &'static str) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
use tests::step;

#[cfg(test)]
mod tests;
