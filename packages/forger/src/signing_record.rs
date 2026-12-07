//! The shared parts of the signing record: the refusals' decision, the file helpers and the entry
//! reader that the per-key record ([`crate::signing_record_by_key`]) builds on.
//!
//! The record itself is one file per key id, written and synced before a block leaves the forger
//! (see [`crate::signing_record_by_key`]); the earlier record keyed by public key is gone.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use heartwood_crypto::blocks::BlockId;
use heartwood_primitives::{ChainIdentity, hex};
use serde_json::Value;

use crate::errors::RecordError;
use crate::seams::Signed;

/// The record's directory under the node's data directory.
pub const DIRECTORY: &str = "forger";
/// The marker's file name, where earlier versions kept the whole record.
pub const FILE: &str = "signing-record.json";
/// The key files' directory, beside [`FILE`].
pub const KEYS: &str = "signing-record";
/// `O_NOFOLLOW` as the platform spells it: an open of a link fails. The standard library has no name
/// for it and the crates may not depend on `libc`; Heartwood runs on Linux only (the same value as
/// the key store's).
#[cfg(unix)]
const NOFOLLOW: i32 = if cfg!(any(
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "powerpc",
    target_arch = "powerpc64"
)) {
    0o100000
} else if cfg!(any(
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "sparc",
    target_arch = "sparc64"
)) {
    0x20000
} else {
    // x86, riscv, s390x, loongarch.
    0o400000
};

/// The longest key file that is read.
pub const MAX_FILE: u64 = 16 * 1024 * 1024;

/// The record's marker path under the data directory `data_dir`.
pub fn path(data_dir: &Path) -> PathBuf {
    data_dir.join(DIRECTORY).join(FILE)
}

/// The chain a record belongs to: the network's chain id and genesis hash, as the network profile
/// writes them (`chainId` a number, `genesisHash` 64 lowercase hexadecimal digits). A record is
/// opened for one chain and refuses the files of any other. It is read off a [`ChainIdentity`]:
/// the address prefix is no part of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Bound {
    chain_id: u64,
    genesis_hash: [u8; 32],
}

impl Bound {
    /// The chain id and genesis hash of `chain`.
    pub(crate) fn of(chain: &ChainIdentity) -> Bound {
        Bound {
            chain_id: chain.chain_id,
            genesis_hash: chain.genesis_hash,
        }
    }

    /// The chain a per-validator record names.
    pub(crate) fn of_record(
        record: &crate::signing_record_by_validator::SigningRecordByValidator,
    ) -> Bound {
        Bound {
            chain_id: record.chain_id,
            genesis_hash: record.genesis_hash,
        }
    }

    /// The chain id and genesis hash as the record's errors spell them.
    pub(crate) fn describe(&self) -> String {
        format!(
            "chain id {}, genesis hash {}",
            self.chain_id,
            hex::encode(&self.genesis_hash)
        )
    }

    /// The two fields of a record file.
    pub(crate) fn fields(&self) -> [(&'static str, Value); 2] {
        [
            ("chainId", self.chain_id.into()),
            ("genesisHash", hex::encode(&self.genesis_hash).into()),
        ]
    }

    /// The chain a record file's value names: `None` when it names no chain id or no genesis
    /// hash, or names them in another form.
    pub(crate) fn read(value: &Value) -> Option<Bound> {
        let hash =
            text(value, "genesisHash").filter(|t| !t.bytes().any(|b| b.is_ascii_uppercase()));
        Some(Bound {
            chain_id: value.get("chainId")?.as_u64()?,
            genesis_hash: hex::decode_array::<32>(hash?).ok()?,
        })
    }
}

/// What the record allows for a key and a slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Sign a new block for the slot.
    SignNew,
    /// Send the block recorded for this slot again.
    Resend(Signed),
    /// Refuse: the key has signed a later slot.
    Refuse {
        /// The key's recorded slot.
        recorded_slot: i64,
    },
    /// Refuse: the slot is more than one away from the forger's own slot.
    OutOfWindow {
        /// The slot of the forger's clock.
        own_slot: i64,
    },
}

pub(crate) fn io_error(path: &Path, error: std::io::Error) -> RecordError {
    RecordError::Io {
        path: path.to_owned(),
        message: error.to_string(),
    }
}

pub(crate) fn corrupt(path: &Path, reason: &str) -> RecordError {
    RecordError::Corrupt {
        path: path.to_owned(),
        reason: reason.to_owned(),
    }
}

/// The text of `value`'s field `key`.
pub(crate) fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

/// The bytes of the file `path`, at most `max`, and their JSON value; `None` when it does not
/// exist.
pub(crate) fn read(path: &Path, max: u64) -> Result<Option<(Vec<u8>, Value)>, RecordError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_error(path, error)),
        Ok(_) => refuse_unless_file(path)?,
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, NOFOLLOW);
    let file = options.open(path).map_err(|error| io_error(path, error))?;
    let mut bytes = Vec::new();
    let read = file.take(max.saturating_add(1)).read_to_end(&mut bytes);
    read.map_err(|error| io_error(path, error))?;
    if u64::try_from(bytes.len()).map_or(true, |length| length > max) {
        return Err(corrupt(path, "longer than a signing record can be"));
    }
    let value = serde_json::from_slice(&bytes).map_err(|_| corrupt(path, "not JSON"))?;
    Ok(Some((bytes, value)))
}

/// Refuse the entry `path` of a record's directory unless it is a regular file readable by the user
/// running the forger only: a symbolic link, a directory or a pipe is not a record (a pipe would
/// hold the start for good), and a record any other user can read or write is not trusted.
pub(crate) fn refuse_unless_file(path: &Path) -> Result<(), RecordError> {
    let kind = fs::symlink_metadata(path).map_err(|error| io_error(path, error))?;
    match kind.file_type() {
        found if found.is_symlink() => Err(corrupt(path, "it is a symbolic link")),
        found if found.is_file() => refuse_open_mode(path, 0o600),
        _ => Err(corrupt(path, "it is not a regular file")),
    }
}

/// Refuse `path` when its mode gives the group or others any access: the record and its
/// directory are for that user only (`wanted` is the mode they are created with). The start
/// stops, and the operator sets the mode; nothing is changed on disk here.
pub(crate) fn refuse_open_mode(path: &Path, wanted: u32) -> Result<(), RecordError> {
    use std::os::unix::fs::PermissionsExt;
    let found = fs::metadata(path)
        .map_err(|error| io_error(path, error))?
        .permissions()
        .mode()
        & 0o777;
    match found & 0o077 {
        0 => Ok(()),
        _ => Err(corrupt(
            path,
            &format!(
                "its mode is {found:03o}, and it is for the user running the forger only ({wanted:03o})"
            ),
        )),
    }
}

/// Refuse `path` when it is a symbolic link; a path that does not exist is no link.
pub(crate) fn refuse_link(path: &Path) -> Result<(), RecordError> {
    match fs::symlink_metadata(path) {
        Ok(found) if found.file_type().is_symlink() => Err(corrupt(path, "it is a symbolic link")),
        _ => Ok(()),
    }
}

/// Write `text` to `path`: a temporary file, synced, renamed over `path`, then the directory
/// synced. A temporary file that is already there (left behind or planted) is removed, and the new
/// one is created exclusively with mode 0600 and never through a link, so its bytes and its mode
/// are the write's own.
pub(crate) fn write_file(path: &Path, text: &[u8]) -> std::io::Result<()> {
    let temporary = temporary(path);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(NOFOLLOW);
    }
    step("started")?;
    match fs::symlink_metadata(&temporary) {
        Ok(_) => fs::remove_file(&temporary)?,
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut file = options.open(&temporary)?;
    file.write_all(text)?;
    step("written")?;
    sync(&file, &temporary, "synced")?;
    fs::rename(&temporary, path)?;
    step("renamed")?;
    sync_directory(parent(path))
}

/// Create `dir` and its missing parents (mode 0700), then sync its parent so a new entry lasts.
pub(crate) fn create_directory(dir: &Path) -> std::io::Result<()> {
    let mut directory = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut directory, 0o700);
    directory.recursive(true).create(dir)?;
    sync_directory(parent(dir))
}

/// Sync the directory `dir`.
pub(crate) fn sync_directory(dir: &Path) -> std::io::Result<()> {
    sync(&File::open(dir)?, dir, "directory synced")
}

/// A step of a write: the crash tests stop the record at each one.
#[cfg(not(test))]
fn step(_: &'static str) -> std::io::Result<()> {
    Ok(())
}

/// Sync `file`, opened from `path`, to disk: the step `name` of a write, which the crash tests
/// see with the path it synced.
#[cfg(not(test))]
fn sync(file: &File, _: &Path, _: &'static str) -> std::io::Result<()> {
    file.sync_all()
}

#[cfg(test)]
use tests::{step, sync};

/// The directory of the record's file.
pub(crate) fn parent(path: &Path) -> &Path {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    parent.unwrap_or(Path::new("."))
}

/// `path` with `suffix` appended to its name.
fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(path.as_os_str());
    name.push(suffix);
    PathBuf::from(name)
}

/// The temporary file a write goes through.
pub(crate) fn temporary(path: &Path) -> PathBuf {
    suffixed(path, ".tmp")
}

/// Whether `file` is a temporary file: a name with a stem and the extension `tmp` (the doctor
/// tells them apart by the same rule).
pub(crate) fn is_temporary(file: &Path) -> bool {
    file.extension().is_some_and(|extension| extension == "tmp")
}

/// An entry of a file.
pub(crate) fn entry_of(entry: &Value) -> Option<Signed> {
    Some(Signed {
        height: u32::try_from(entry.get("height")?.as_u64()?).ok()?,
        slot: entry.get("slot")?.as_i64()?,
        id: BlockId::from_bytes(hex::decode_array::<32>(text(entry, "id")?).ok()?),
        bytes: hex::decode(text(entry, "bytes")?).ok()?,
    })
}

#[cfg(test)]
pub(crate) mod tests;
