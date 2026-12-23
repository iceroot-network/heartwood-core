//! `key new|encrypt|change-passphrase|inspect`: the encrypted key file's commands.
//!
//! - `new` makes a key from the operating system's randomness and writes it to a key file; the
//!   seed exists in that file and nowhere else.
//! - `encrypt` seals a plain seed file (64 hexadecimal digits, or a JSON object with a `seed`
//!   member such as the relay's `node-key.json`) into a key file. The plain file is left where it
//!   is: delete it once the key file is in use.
//! - `change-passphrase` seals the key file's seed under a new passphrase, written beside the
//!   file and renamed over it, so that no failure leaves a truncated file.
//! - `inspect` shows what a key file says about itself, never the seed; with the passphrase it
//!   also opens the file, which proves the file and shows the public key.
//!
//! A passphrase is typed at the terminal (read from `/dev/tty` with the echo off, asked twice for a
//! new one), or read from a file with `--passphrase-file`, meant for a service manager's
//! credentials (systemd's `LoadCredentialEncrypted=` puts one at `$CREDENTIALS_DIRECTORY/<name>`).
//! The file is read through the checked descriptor: a link, or a file that its group or others can
//! reach, is refused. There is no environment variable and no flag that takes the passphrase
//! itself: either would leave it in the process table or the shell's history.
//!
//! The library behind it is `heartwood-keystore`; the format is in `docs/keystore-format.md`.

use std::fmt;
use std::path::{Path, PathBuf};

pub use heartwood_keystore::KeyKind;
pub use heartwood_keystore::Passphrase;
use heartwood_keystore::file::{self, read_private};
use heartwood_keystore::{KdfParams, Keystore, KeystoreError};
use serde_json::Value;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::key_prompt;

/// Keep what a key command holds in memory out of other processes' reach, before it reads a
/// passphrase or a seed: the limit on core files is set to zero (no dump of the process to a file),
/// and the process is made not dumpable (`PR_SET_DUMPABLE 0`: no `ptrace` attach by a process of the
/// same user, and `/proc/<pid>/mem` closed to it). Best effort: whether both took is returned, and
/// a command carries on if one did not.
pub fn harden_process() -> bool {
    let dumpable = nix::sys::prctl::set_dumpable(false).is_ok();
    let core = nix::sys::resource::setrlimit(nix::sys::resource::Resource::RLIMIT_CORE, 0, 0);
    dumpable && core.is_ok()
}

/// The first time a passphrase or a key could not be held in locked pages (or in a mapping of its
/// own), as a line of text for a log, and `None` every time after and when nothing failed. Never
/// fatal: the secret was held in unlocked memory instead, still overwritten when dropped.
pub fn secret_memory_note() -> Option<&'static str> {
    heartwood_memlock::take_failure_note()
}

/// The passphrase that opens a forger's encrypted key files: read from the private file
/// `file` (the service manager's credential), or typed at the terminal, the echo off, when there is
/// no file. Without a file and without a terminal the error says both what is missing and what to
/// give.
pub fn unlock_passphrase(file: Option<&Path>) -> Result<Passphrase, KeyError> {
    let from = match file {
        Some(path) => PassphraseFrom::File(path.to_path_buf()),
        None => PassphraseFrom::Terminal,
    };
    passphrase(&from, "Passphrase of the key files", false).map_err(|error| match (file, error) {
        (None, KeyError::Input(why)) => input(format!(
            "the key files are encrypted and need their passphrase: {why}"
        )),
        (_, other) => other,
    })
}

/// The longest passphrase file or plain seed file that is read.
const INPUT_LIMIT: u64 = 64 * 1024;

/// Where a passphrase comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PassphraseFrom {
    /// Typed at the terminal.
    Terminal,
    /// Read from a private file.
    File(PathBuf),
}

/// What a key command can fail on. No variant carries a secret.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KeyError {
    /// The key file library refused.
    #[error("{0}")]
    Keystore(#[from] KeystoreError),
    /// The command's input is wrong.
    #[error("{0}")]
    Input(String),
}

fn input(message: impl Into<String>) -> KeyError {
    KeyError::Input(message.into())
}

/// The cost flags of the commands: Argon2id's memory in MiB and passes (one lane).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    /// Memory in MiB.
    pub memory_mib: u32,
    /// Passes.
    pub iterations: u32,
}

/// The default memory in MiB, from the library's default cost: the one source of the flags'.
pub const DEFAULT_MEMORY_MIB: u32 = KdfParams::DEFAULT.memory_kib / 1024;

/// The default passes, from the library's default cost.
pub const DEFAULT_ITERATIONS: u32 = KdfParams::DEFAULT.iterations;

impl Default for Cost {
    fn default() -> Cost {
        Cost {
            memory_mib: DEFAULT_MEMORY_MIB,
            iterations: DEFAULT_ITERATIONS,
        }
    }
}

impl Cost {
    /// The parameters these flags give.
    pub fn params(self) -> Result<KdfParams, KeyError> {
        let memory_kib = (self.memory_mib.checked_mul(1024))
            .ok_or_else(|| input("--memory-mib is too large"))?;
        Ok(KdfParams {
            memory_kib,
            iterations: self.iterations,
            lanes: 1,
        })
    }
}

/// What a command reports about a key file: nothing of the seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The file.
    pub path: PathBuf,
    /// What the command did, in a few words (`Wrote`, `Changed the passphrase of`, `Inspected`).
    pub did: &'static str,
    /// The kind of key.
    pub kind: KeyKind,
    /// The key derivation's cost.
    pub kdf: KdfParams,
    /// The id of the key, in hex.
    pub key_id: String,
    /// The public key in hex, when the file was opened.
    pub public_key: Option<String>,
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kdf, path) = (&self.kdf, self.path.display());
        writeln!(f, "{} the key file {path}", self.did)?;
        writeln!(f, "key kind: {}", self.kind.name())?;
        writeln!(
            f,
            "key derivation: argon2id, {} MiB, {} passes, {} lane",
            kdf.memory_kib / 1024,
            kdf.iterations,
            kdf.lanes
        )?;
        match &self.public_key {
            Some(public) => {
                writeln!(f, "key id: {}", self.key_id)?;
                write!(f, "public key: {public}")
            }
            None if self.did == "Inspected" => write!(
                f,
                "key id: {} (as the file states it; open the file with --unlock to check it)",
                self.key_id
            ),
            None => write!(f, "key id: {}", self.key_id),
        }
    }
}

/// The passphrase from `from`: typed (twice when `confirm`), or read from a private file whose one
/// trailing newline is not part of it. `what` names the passphrase at the prompt.
pub fn passphrase(
    from: &PassphraseFrom,
    what: &str,
    confirm: bool,
) -> Result<Passphrase, KeyError> {
    match from {
        PassphraseFrom::File(path) => {
            let mut bytes = file::read_passphrase_file(path, INPUT_LIMIT).map_err(|error| match error {
                KeystoreError::Unsafe(_) => input(format!(
                    "The passphrase file {} is a link, is not a regular file, or can be read or written by others: make it private (mode 0600 or 0400, owned by this user or root), or give a systemd credential from $CREDENTIALS_DIRECTORY",
                    path.display()
                )),
                KeystoreError::Format(_) => input(format!(
                    "The passphrase file {} is longer than {} KiB, the most the command reads",
                    path.display(),
                    INPUT_LIMIT / 1024
                )),
                other => other.into(),
            })?;
            if bytes.last() == Some(&b'\n') {
                bytes.pop();
                if bytes.last() == Some(&b'\r') {
                    bytes.pop();
                }
            }
            Ok(Passphrase::new(std::mem::take(&mut *bytes)))
        }
        PassphraseFrom::Terminal => {
            let first = key_prompt::ask(&format!("{what}: ")).map_err(|e| input(e.to_string()))?;
            if confirm {
                let again = key_prompt::ask(&format!("{what} again: "));
                let again = again.map_err(|e| input(e.to_string()))?;
                if first.as_slice() != again.as_slice() {
                    return Err(input("the two passphrases differ"));
                }
            }
            Ok(Passphrase::from_secret(first))
        }
    }
}

/// A report of the file at `path` that `did` something to, opened with `passphrase` when given
/// (which proves the file is a key file that opens, and gives the public key).
fn report(path: &Path, did: &'static str, unlock: Option<&Passphrase>) -> Result<Report, KeyError> {
    let store = file::read(path)?;
    let info = store.info();
    let public_key = match unlock {
        Some(passphrase) => {
            let opened = store.open(passphrase)?;
            let public = opened.public_key()?;
            Some(heartwood_primitives::hex::encode(public.as_bytes()))
        }
        None => None,
    };
    Ok(Report {
        path: path.to_path_buf(),
        did,
        kind: info.kind,
        kdf: info.kdf,
        key_id: heartwood_primitives::hex::encode(&info.key_id.0),
        public_key,
    })
}

/// `key new`: a key of `kind` from the operating system's randomness, sealed under `passphrase`
/// and written to the new file `path` (an existing file is never replaced). The file is read back
/// and opened before the command reports success.
pub fn new(
    path: &Path,
    kind: KeyKind,
    cost: Cost,
    passphrase: &Passphrase,
) -> Result<Report, KeyError> {
    let store = Keystore::generate(kind, passphrase, cost.params()?)?;
    file::write_new(path, &store)?;
    written(path, "Wrote", Some(passphrase))
}

/// [`report`] of a file that was just written: a failure to read it back says that the file is
/// there, so that the command is not taken to have written nothing.
fn written(
    path: &Path,
    did: &'static str,
    unlock: Option<&Passphrase>,
) -> Result<Report, KeyError> {
    report(path, did, unlock).map_err(|error| {
        input(format!(
            "the key file {} was written but could not be read back and opened: {error}",
            path.display()
        ))
    })
}

/// `key encrypt`: the plain seed in `seed_file` of `kind`, sealed under `passphrase` and written to
/// the new file `out`. The plain file is left alone.
pub fn encrypt(
    seed_file: &Path,
    out: &Path,
    kind: KeyKind,
    cost: Cost,
    passphrase: &Passphrase,
) -> Result<Report, KeyError> {
    let seed = read_seed(seed_file)?;
    let store = Keystore::seal(kind, &seed, passphrase, cost.params()?)?;
    file::write_new(out, &store)?;
    written(out, "Wrote", Some(passphrase))
}

/// `key change-passphrase`: the key file at `path` sealed under `new` instead of `old`, with the
/// cost `cost`. The file is replaced only after the new one is whole on disk; a wrong `old`
/// changes nothing.
pub fn change_passphrase(
    path: &Path,
    old: &Passphrase,
    new: &Passphrase,
    cost: Cost,
) -> Result<Report, KeyError> {
    // One command at a time changes the file: a second would read the old seal and write over
    // the first's.
    let _lock = file::lock(path)?;
    let store = file::read(path)?;
    let changed = store.change_passphrase(old, new, cost.params()?)?;
    file::replace(path, &changed)?;
    // The file read back must be the one written. It is not opened again: the new seal was made
    // from a seed that opened, and a second derivation would only double the command's time.
    let back = file::read(path).ok().filter(|back| *back == changed);
    let info = changed.info();
    if back.is_none() {
        return Err(input(format!(
            "the passphrase of {} was changed, but the file read back is not the file written: check it with `key inspect --unlock`",
            path.display()
        )));
    }
    Ok(Report {
        path: path.to_path_buf(),
        did: "Changed the passphrase of",
        kind: info.kind,
        kdf: info.kdf,
        key_id: heartwood_primitives::hex::encode(&info.key_id.0),
        public_key: None,
    })
}

/// `key inspect`: what the file at `path` says about itself; with `unlock`, the file is opened as
/// well and its public key shown.
pub fn inspect(path: &Path, unlock: Option<&Passphrase>) -> Result<Report, KeyError> {
    report(path, "Inspected", unlock)
}

/// The 32-byte seed in the plain file at `path`: 64 hexadecimal digits (white space around them
/// ignored), or a JSON object with a `seed` member of 64 hexadecimal digits. The file is read
/// through the checked descriptor and every buffer that held the seed is overwritten.
fn read_seed(path: &Path) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    let bytes = read_private(path, INPUT_LIMIT)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| input("the seed file is not text"))?;
    let text = text.trim();
    if text.starts_with('{') {
        let mut value: Value =
            serde_json::from_str(text).map_err(|_| input("the seed file is not JSON"))?;
        let seed = value
            .get("seed")
            .and_then(Value::as_str)
            .map(decode_seed)
            .unwrap_or_else(|| Err(input("the seed file holds no `seed` member")));
        wipe(&mut value);
        return seed;
    }
    decode_seed(text)
}

/// 64 hexadecimal digits as 32 bytes, wiped when dropped.
fn decode_seed(text: &str) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    hex_seed(text).ok_or_else(|| input("a seed is 64 hexadecimal digits"))
}

/// The seed in `text`, 64 hexadecimal digits, wiped when dropped; `None` when `text` is anything
/// else. Every digit is checked before the text is decoded, so that the decoder never stops half
/// way with the first digits of a seed in a buffer that nothing overwrites.
pub(crate) fn hex_seed(text: &str) -> Option<Zeroizing<[u8; 32]>> {
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    // The decoded vector holds the seed: it is wiped when it goes, as the array it is copied to.
    let decoded = Zeroizing::new(heartwood_primitives::hex::decode(text).ok()?);
    let mut seed = Zeroizing::new([0u8; 32]);
    if decoded.len() != seed.len() {
        return None;
    }
    seed.copy_from_slice(&decoded);
    Some(seed)
}

/// Overwrite every string of `value`.
fn wipe(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Object(object) => object.values_mut().for_each(wipe),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}
