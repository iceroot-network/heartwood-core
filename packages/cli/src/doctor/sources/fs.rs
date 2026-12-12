//! Files: [`Readable`], the only path [`DoctorFs::read`] and [`DoctorFs::tail`] accept;
//! [`KeyFile`], which yields metadata and nothing else; [`HostFs`], the real [`DoctorFs`]; and the
//! signing record's parser.
//!
//! [`Readable::new`] refuses a path that is not absolute, that has a `.` or `..` component, whose
//! file name is on [`KEY_FILE_NAMES`] in any letter case, or that is outside [`ReadableRoots`]:
//! the instance's five directories and exactly two files the firewall and clock checks read. The
//! fixed files of `/proc` and `/sys` are read through [`ProcFile`] alone, never as a `Readable`.
//! A name check alone can be beaten by a link with an innocent name, so [`HostFs`] opens every
//! file with `O_NOFOLLOW`, takes the open descriptor's device and inode, and closes it unread when
//! they are a key file's ([`FsError::KeyFile`]).

use std::ffi::OsString;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use heartwood_kernel::paths::Paths;
use nix::fcntl::OFlag;
use serde_json::Value;

use crate::doctor::report::{Id, IdKind};
use crate::doctor::seams::{DoctorFs, FileFacts, FileKind, FsError, FsStats, Meta, ProcFile, Tail};
use crate::doctor::sources::ParseError;

/// The file names the node loads as key files, never opened by the doctor: the forger's key file
/// and the node key.
pub const KEY_FILE_NAMES: &[&str] = &["validators.json", "node-key.json"];

/// The two files outside the instance's directories that the doctor reads.
pub const READABLE_FILES: [&str; 2] = ["/etc/ufw/ufw.conf", "/run/systemd/timesync/synchronized"];

/// Where the doctor may read: directories whose descendants it may read, and single files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadableRoots {
    dirs: Vec<PathBuf>,
    files: Vec<PathBuf>,
}

impl ReadableRoots {
    /// The roots of an instance with the directories `paths`: its five directories and
    /// [`READABLE_FILES`].
    pub fn for_paths(paths: &Paths) -> ReadableRoots {
        let own = [
            &paths.config,
            &paths.data,
            &paths.cache,
            &paths.log,
            &paths.temp,
        ];
        ReadableRoots {
            dirs: own.into_iter().cloned().collect(),
            files: READABLE_FILES.map(PathBuf::from).to_vec(),
        }
    }

    /// Whether `path` (absolute, without `.` or `..`) is under a root directory or is a root file.
    pub fn admits(&self, path: &Path) -> bool {
        self.files.iter().any(|file| file == path)
            || self.dirs.iter().any(|dir| path.starts_with(dir))
    }
}

/// Why [`Readable::new`] refused a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RefusedPath {
    /// The path is relative.
    #[error("the path is not absolute")]
    NotAbsolute,
    /// The path has a `.` or `..` component.
    #[error("the path has a . or .. component")]
    DotComponent,
    /// The file name is a key file's.
    #[error("the path names a key file")]
    KeyFileName,
    /// The path is outside the readable roots.
    #[error("the path is outside the instance's directories")]
    OutsideRoots,
}

/// A path the doctor may open and read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Readable(PathBuf);

impl Readable {
    /// `path` as a readable path under `roots`, or why not.
    pub fn new(path: &Path, roots: &ReadableRoots) -> Result<Readable, RefusedPath> {
        if !path.is_absolute() {
            return Err(RefusedPath::NotAbsolute);
        }
        let plain = |c: Component<'_>| matches!(c, Component::RootDir | Component::Normal(_));
        if !path.components().all(plain) {
            return Err(RefusedPath::DotComponent);
        }
        if is_key_file_name(path) {
            return Err(RefusedPath::KeyFileName);
        }
        if !roots.admits(path) {
            return Err(RefusedPath::OutsideRoots);
        }
        Ok(Readable(path.to_path_buf()))
    }

    /// The path.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

/// Whether the file name of `path` is on [`KEY_FILE_NAMES`], in any letter case.
pub fn is_key_file_name(path: &Path) -> bool {
    let name = path.file_name().and_then(|name| name.to_str());
    name.is_some_and(|name| {
        KEY_FILE_NAMES
            .iter()
            .any(|key| key.eq_ignore_ascii_case(name))
    })
}

/// A key file's path. It has no method that yields the file's bytes: only its metadata.
///
/// ```no_run
/// # use heartwood_cli::doctor::seams::{DoctorFs, KeyFile};
/// fn file_uid(key: &KeyFile, fs: &dyn DoctorFs) -> Option<u32> {
///     key.facts(fs).ok().map(|facts| facts.own.uid)
/// }
/// ```
///
/// Neither the doctor's reads nor the standard library's accept one:
///
/// ```compile_fail
/// # use heartwood_cli::doctor::seams::{DoctorFs, KeyFile};
/// fn bytes(key: &KeyFile, fs: &dyn DoctorFs) -> Vec<u8> {
///     fs.read(key, 1024).unwrap_or_default()
/// }
/// ```
///
/// ```compile_fail
/// # use heartwood_cli::doctor::seams::KeyFile;
/// fn bytes(key: &KeyFile) -> Vec<u8> {
///     std::fs::read(key).unwrap_or_default()
/// }
/// ```
///
/// ```compile_fail
/// # use heartwood_cli::doctor::seams::{KeyFile, Readable};
/// fn readable(key: KeyFile) -> Readable {
///     Readable::from(key)
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFile(PathBuf);

impl KeyFile {
    /// The key file at `path`.
    pub fn new(path: PathBuf) -> KeyFile {
        KeyFile(path)
    }

    /// The path, to name it in a finding.
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// The file's metadata (`lstat`, `stat`, `readlink`); never opens it.
    pub fn facts(&self, fs: &dyn DoctorFs) -> io::Result<FileFacts> {
        fs.facts(&self.0)
    }
}

/// The real [`DoctorFs`] over the host's filesystem, refusing every descriptor that is one of
/// `key_files`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFs {
    key_files: Vec<KeyFile>,
}

impl HostFs {
    /// The filesystem, with the key files whose identity every open is checked against.
    pub fn new(key_files: Vec<KeyFile>) -> HostFs {
        HostFs { key_files }
    }

    /// The key files.
    pub fn key_files(&self) -> &[KeyFile] {
        &self.key_files
    }

    /// `file` opened with [`open_plain`], refused and closed unread when the open descriptor has
    /// the device and inode of a key file or of its link's target. A key file whose identity
    /// cannot be read (other than a missing one) refuses every open.
    fn open(&self, file: &Readable) -> Result<(File, Metadata), FsError> {
        let (handle, meta) = open_plain(file.path())?;
        let same = |key: &Meta| key.dev == meta.dev() && key.ino == meta.ino();
        for key in &self.key_files {
            match key.facts(self) {
                Ok(facts) if same(&facts.own) || facts.target.as_ref().is_some_and(same) => {
                    return Err(FsError::KeyFile);
                }
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    return Err(io_error(error));
                }
                _ => {}
            }
        }
        Ok((handle, meta))
    }
}

impl DoctorFs for HostFs {
    fn facts(&self, path: &Path) -> io::Result<FileFacts> {
        let own = meta_of(&std::fs::symlink_metadata(path)?);
        let link = own.kind == FileKind::Symlink;
        let target = link.then(|| std::fs::metadata(path).ok()).flatten();
        Ok(FileFacts {
            path: path.to_path_buf(),
            own,
            target: target.as_ref().map(meta_of),
            link_target: link.then(|| std::fs::read_link(path).ok()).flatten(),
        })
    }

    fn read(&self, file: &Readable, max: u64) -> Result<Vec<u8>, FsError> {
        self.open(file)
            .and_then(|(handle, _)| read_bounded(handle, max))
    }

    fn tail(&self, file: &Readable, max: u64) -> Result<Tail, FsError> {
        let (mut handle, meta) = self.open(file)?;
        let (len, mut bytes) = (meta.len(), Vec::new());
        let start = len.saturating_sub(max);
        handle.seek(SeekFrom::Start(start)).map_err(io_error)?;
        let read = handle.take(len - start).read_to_end(&mut bytes);
        read.map_err(io_error)?;
        Ok(Tail { bytes, start, len })
    }

    fn list(&self, dir: &Readable) -> Result<Vec<OsString>, FsError> {
        let own = std::fs::symlink_metadata(dir.path()).map_err(io_error)?;
        match own.is_dir() {
            true => list_names(dir.path()),
            false => Err(FsError::Io(io::ErrorKind::NotADirectory)),
        }
    }

    fn stats(&self, path: &Path) -> Result<FsStats, FsError> {
        let stats = nix::sys::statvfs::statvfs(path);
        let stats = stats.map_err(|errno| io_error(errno.into()))?;
        let block = wide(stats.fragment_size());
        Ok(FsStats {
            total_bytes: wide(stats.blocks()).saturating_mul(block),
            available_bytes: wide(stats.blocks_available()).saturating_mul(block),
            total_inodes: wide(stats.files()),
            available_inodes: wide(stats.files_available()),
        })
    }
}

/// A count of any unsigned width as `u64`.
fn wide(count: impl Into<u64>) -> u64 {
    count.into()
}

fn io_error(error: io::Error) -> FsError {
    FsError::Io(error.kind())
}

/// The doctor's view of `meta`.
fn meta_of(meta: &Metadata) -> Meta {
    let kind = meta.file_type();
    let kind = match (kind.is_symlink(), kind.is_dir(), kind.is_file()) {
        (true, _, _) => FileKind::Symlink,
        (_, true, _) => FileKind::Dir,
        (_, _, true) => FileKind::File,
        _ => FileKind::Other,
    };
    let modified_ms = meta.mtime().saturating_mul(1000);
    Meta {
        kind,
        mode: meta.mode() & 0o7777,
        uid: meta.uid(),
        gid: meta.gid(),
        size: meta.size(),
        dev: meta.dev(),
        ino: meta.ino(),
        nlink: meta.nlink(),
        modified_ms: modified_ms.saturating_add(meta.mtime_nsec() / 1_000_000),
    }
}

/// `path` opened for reading without following a final symbolic link (a link fails to open),
/// without waiting on a pipe or becoming a terminal's, and only when the descriptor is a regular
/// file.
fn open_plain(path: &Path) -> Result<(File, Metadata), FsError> {
    let flags = OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_NOCTTY;
    let mut options = OpenOptions::new();
    let handle = options.read(true).custom_flags(flags.bits()).open(path);
    let handle = handle.map_err(io_error)?;
    let meta = handle.metadata().map_err(io_error)?;
    match meta.is_file() {
        true => Ok((handle, meta)),
        false => Err(FsError::Io(io::ErrorKind::InvalidInput)),
    }
}

/// The rest of `handle`, refused when longer than `max` bytes (a file of `/proc` says its size
/// is 0, so the length is what is read).
fn read_bounded(handle: File, max: u64) -> Result<Vec<u8>, FsError> {
    let mut bytes = Vec::new();
    let read = handle.take(max.saturating_add(1)).read_to_end(&mut bytes);
    read.map_err(io_error)?;
    match u64::try_from(bytes.len()).map_or(true, |len| len > max) {
        true => Err(FsError::TooLarge { max }),
        false => Ok(bytes),
    }
}

/// The names in the directory `path`, sorted.
fn list_names(path: &Path) -> Result<Vec<OsString>, FsError> {
    let entries = std::fs::read_dir(path).map_err(io_error)?;
    let names = entries.map(|entry| entry.map(|entry| entry.file_name()));
    let mut names = names.collect::<Result<Vec<_>, _>>().map_err(io_error)?;
    names.sort();
    Ok(names)
}

/// The numeric names in the directory `path`, in numeric order.
fn numbers(path: &Path) -> Result<Vec<u32>, FsError> {
    let names = list_names(path)?;
    let numbers = names.iter().filter_map(|n| n.to_str()?.parse().ok());
    let mut numbers: Vec<u32> = numbers.collect();
    numbers.sort_unstable();
    Ok(numbers)
}

/// The most a file of `/proc` or `/sys` gives.
pub const MAX_PROC: u64 = 4 * 1024 * 1024;

/// One of the fixed files of `/proc` and `/sys`, opened as [`HostFs`] opens a file; the only
/// path `crate::doctor::sources::procfs::HostProc` reads.
pub(crate) fn read_proc(file: ProcFile) -> Result<Vec<u8>, FsError> {
    let (handle, _) = open_plain(&file.path())?;
    read_bounded(handle, MAX_PROC)
}

/// The targets of `/proc/<pid>/fd/*` (`readlink` only), in descriptor order; a descriptor closed
/// meanwhile is left out.
pub(crate) fn proc_fd_targets(pid: u32) -> Result<Vec<OsString>, FsError> {
    let dir = PathBuf::from(format!("/proc/{pid}/fd"));
    let links = numbers(&dir)?.into_iter();
    let links = links.filter_map(|fd| std::fs::read_link(dir.join(fd.to_string())).ok());
    Ok(links.map(PathBuf::into_os_string).collect())
}

/// The pids in `/proc`, in order.
pub(crate) fn proc_pids() -> Result<Vec<u32>, FsError> {
    numbers(Path::new("/proc"))
}

/// The longest key file of the signing record read.
pub const MAX_SIGNING_RECORD: u64 = 16 * 1024 * 1024;

/// The most bytes of the signing record's files read in one run.
pub const MAX_SIGNING_RECORD_TOTAL: u64 = 64 * 1024 * 1024;

/// The most files the key files' directory of the signing record may hold, as the forger reads it.
pub const MAX_SIGNING_RECORD_FILES: usize = 16_384;

/// The key files' directory of the signing record, beside its marker.
pub const SIGNING_RECORD_KEYS: &str = "signing-record-by-key";

/// The directory of the records indexed by validator address.
pub const SIGNING_RECORD_VALIDATORS: &str = "signing-record-by-validator";

/// The per-validator record directory limit used by the forger's `ValidatorRecords`.
pub const MAX_VALIDATOR_RECORD_FILES: usize = 1_024;

/// One key's entry of the signing record: public chain data only; the block's bytes are dropped
/// while parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEntry {
    /// The consensus key's id, 64 lowercase hex digits.
    pub key_id: String,
    /// The height of the last block the forger signed with this key.
    pub height: u32,
    /// Its slot.
    pub slot: i64,
    /// Its id, 64 lowercase hex digits.
    pub block_id: String,
}

/// The forger's signing record, from the marker and key files or from the validator files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningRecordFacts {
    /// Whether every file has a format the forger reads.
    pub known_format: bool,
    /// The genesis hash of the chain the record belongs to; empty when its files name different
    /// ones, or one that is not 64 lowercase hex digits.
    pub genesis_hash: String,
    /// The chain id the record belongs to; `None` when its files name different ones, or none.
    pub chain_id: Option<u64>,
    /// The entries, by key id.
    pub entries: Vec<SignedEntry>,
    /// The permission bits any key file has (0 when none is read).
    pub key_mode: u32,
}

/// The format of the marker, `signing-record-by-key.json`, naming the key files' directory.
pub const SIGNING_RECORD_MARKER_FORMAT: &str = "heartwood-signing-record-by-key/1";

/// The format of a key file, `signing-record-by-key/<key id>.json`.
pub const SIGNING_RECORD_KEY_FORMAT: &str = "heartwood-signing-record-by-key-key/1";

/// The keys of the marker, and no others: the forger refuses a marker with another key.
pub const SIGNING_RECORD_MARKER_KEYS: [&str; 4] = ["format", "keys", "chainId", "genesisHash"];

/// The keys of a key file, and no others: the forger refuses a key file with another key (a key
/// of the earlier layout included).
pub const SIGNING_RECORD_KEY_FILE_KEYS: [&str; 9] = [
    "format",
    "key",
    "height",
    "slot",
    "id",
    "bytes",
    "chainId",
    "genesisHash",
    "validator",
];

/// What a file of the signing record is, by its format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordFile {
    Marker,
    Key,
    Other,
}

/// One file of the signing record in `bytes`; the blocks' bytes are not kept. A file of another
/// format gives `known_format` false and nothing else; a genesis hash that is not 64 lowercase hex
/// digits is kept as empty (it matches no chain, as the forger reads it); an entry the forger would
/// refuse, or a key outside the forger's sets ([`SIGNING_RECORD_MARKER_KEYS`],
/// [`SIGNING_RECORD_KEY_FILE_KEYS`]), makes the whole file [`ParseError::Malformed`], as it makes
/// the forger refuse to start.
pub fn parse_signing_record(bytes: &[u8]) -> Result<SigningRecordFacts, ParseError> {
    parse_record_file(bytes).map(|(_, facts)| facts)
}

/// Whether `name` in the key files' directory is a temporary file, which the forger removes: a
/// name with a stem and the extension `tmp`, the forger's rule.
pub fn is_signing_record_temporary(name: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|extension| extension == "tmp")
}

/// The file `name` of the key files' directory, of `bytes`: a key file of another kind or under
/// another key's name is [`ParseError::Malformed`], as the forger refuses to start on it.
pub fn parse_signing_record_key(
    name: &str,
    bytes: &[u8],
) -> Result<SigningRecordFacts, ParseError> {
    let (kind, facts) = parse_record_file(bytes)?;
    let named = (facts.entries.first()).map(|e| format!("{}.json", e.key_id));
    match kind == RecordFile::Key && named.as_deref() == Some(name) {
        true => Ok(facts),
        false => Err(ParseError::Malformed("signing record")),
    }
}

/// The signing record from its files: `marker`, the bytes at `signing-record-by-key.json`, and
/// `keys`, the name and bytes of each file of the key files' directory.
/// More than [`MAX_SIGNING_RECORD_FILES`] files, temporary files counted, are
/// [`ParseError::Malformed`], as the forger counts them; temporary files are then left out, as
/// the forger leaves them. See [`merge_signing_record`].
pub fn parse_signing_record_files(
    marker: Option<&[u8]>,
    keys: &[(String, Vec<u8>)],
) -> Result<Option<SigningRecordFacts>, ParseError> {
    if keys.len() > MAX_SIGNING_RECORD_FILES {
        return Err(ParseError::Malformed("signing record"));
    }
    let keys = (keys.iter())
        .filter(|(name, _)| !is_signing_record_temporary(name))
        .map(|(name, bytes)| parse_signing_record_key(name, bytes));
    merge_signing_record(marker, keys.collect::<Result<_, _>>()?)
}

/// The signing record from `marker`, the bytes at `signing-record-by-key.json`, and `keys`, its key
/// files (each from [`parse_signing_record_key`]). The entries are the key files'; a key file at
/// the marker's path, or two blocks of one key, are [`ParseError::Malformed`]. `None` when the
/// record has neither a marker nor a key file.
pub fn merge_signing_record(
    marker: Option<&[u8]>,
    mut files: Vec<SigningRecordFacts>,
) -> Result<Option<SigningRecordFacts>, ParseError> {
    let bad = ParseError::Malformed("signing record");
    // The key files first, then the marker's chain binding.
    if let Some((kind, facts)) = marker.map(parse_record_file).transpose()? {
        if kind == RecordFile::Key {
            return Err(bad);
        }
        files.push(facts);
    }
    let Some(first) = files.first() else {
        return Ok(None);
    };
    let mut record = SigningRecordFacts {
        known_format: true,
        genesis_hash: first.genesis_hash.clone(),
        chain_id: first.chain_id,
        entries: Vec::new(),
        key_mode: 0,
    };
    let mut entries = std::collections::BTreeMap::new();
    for facts in &files {
        record.known_format &= facts.known_format;
        if facts.genesis_hash != record.genesis_hash {
            record.genesis_hash = String::new();
        }
        if facts.chain_id != record.chain_id {
            record.chain_id = None;
        }
        for entry in &facts.entries {
            match entries.get(&entry.key_id) {
                Some(kept) if kept == entry => {}
                Some(SignedEntry { slot, .. }) if *slot == entry.slot => return Err(bad),
                Some(SignedEntry { slot, .. }) if *slot > entry.slot => {}
                _ => {
                    entries.insert(entry.key_id.clone(), entry.clone());
                }
            }
        }
    }
    record.entries = entries.into_values().collect();
    Ok(Some(record))
}

/// Combine records from distinct validator files. Keep every slot and consensus key, including
/// files left on disk from earlier validator configurations.
pub fn merge_validator_records(records: Vec<SigningRecordFacts>) -> Option<SigningRecordFacts> {
    let mut records = records.into_iter();
    let mut merged = records.next()?;
    for record in records {
        if record.genesis_hash != merged.genesis_hash {
            merged.genesis_hash.clear();
        }
        if record.chain_id != merged.chain_id {
            merged.chain_id = None;
        }
        merged.entries.extend(record.entries);
    }
    Some(merged)
}

/// One file of the signing record, with its kind.
fn parse_record_file(bytes: &[u8]) -> Result<(RecordFile, SigningRecordFacts), ParseError> {
    let bad = ParseError::Malformed("signing record");
    let value: Value = serde_json::from_slice(bytes).map_err(|_| bad)?;
    let text = |value: &Value, key: &str| value.get(key).and_then(Value::as_str).map(str::to_owned);
    let id = |kind, text: &str| Some(Id::new(kind, &text.to_ascii_lowercase())?.as_str().into());
    let kind = match text(&value, "format").as_deref() {
        Some(SIGNING_RECORD_MARKER_FORMAT) => RecordFile::Marker,
        Some(SIGNING_RECORD_KEY_FORMAT) => RecordFile::Key,
        _ => RecordFile::Other,
    };
    let mut facts = SigningRecordFacts {
        known_format: kind != RecordFile::Other,
        genesis_hash: String::new(),
        chain_id: None,
        entries: Vec::new(),
        key_mode: 0,
    };
    if kind == RecordFile::Other {
        return Ok((kind, facts));
    }
    // A key outside the forger's set stops its start, so the record is not one it would read.
    let allowed: &[&str] = match kind {
        RecordFile::Key => &SIGNING_RECORD_KEY_FILE_KEYS,
        _ => &SIGNING_RECORD_MARKER_KEYS,
    };
    let object = value.as_object().ok_or(bad)?;
    if object.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(bad);
    }
    // The genesis hash as the forger reads it: lowercase only, so a hash in capitals is no hash.
    let genesis_hash = text(&value, "genesisHash")
        .filter(|hash| !hash.bytes().any(|b| b.is_ascii_uppercase()))
        .and_then(|hash| id(IdKind::Hex64, &hash));
    let entry = |(key, entry): (&String, &Value)| {
        // Even-length hex, as the forger decodes it.
        let bytes = text(entry, "bytes")?;
        let hex = bytes.len() % 2 == 0 && bytes.bytes().all(|byte| byte.is_ascii_hexdigit());
        hex.then_some(())?;
        Some(SignedEntry {
            key_id: id(IdKind::Hex64, key)?,
            height: u32::try_from(entry.get("height")?.as_u64()?).ok()?,
            slot: entry.get("slot")?.as_i64()?,
            block_id: id(IdKind::Hex64, &text(entry, "id")?)?,
        })
    };
    let entries: Option<Vec<SignedEntry>> = match kind {
        RecordFile::Key => {
            let key = text(&value, "key").ok_or(bad)?;
            entry((&key, &value)).map(|entry| vec![entry])
        }
        _ => Some(Vec::new()),
    };
    facts.entries = entries.ok_or(bad)?;
    facts.entries.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    facts.genesis_hash = genesis_hash.unwrap_or_default();
    facts.chain_id = value.get("chainId").and_then(Value::as_u64);
    Ok((kind, facts))
}
