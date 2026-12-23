//! The signing record of the validator milestone: per consensus key, keyed by the key's id, the
//! last block the forger signed with it, so that it never signs two different blocks for one slot
//! and a retry sends the same bytes again.
//!
//! One file per key id, holding only the newest slot's block (a signature of a version 1 block is
//! about 3.3 KB and a full block about 515 KB, so a record that rewrote every key's last block at
//! each signature would write megabytes per block). Writes are as durable as the earlier record's:
//! a temporary file, synced, renamed over its file, the directory synced, all before the block
//! leaves the forger. The decisions are [`Decision`]'s.
//!
//! The record has a marker of its own, `<data>/forger/signing-record-by-key.json`, and a directory
//! of key files, `<data>/forger/signing-record-by-key/<key id>.json`, beside the record of the
//! earlier milestone, whose files it never reads or writes (the earlier record is by public key,
//! and a block signed by an account key before the block scheme moved is not a block signed by a
//! consensus key). A start finds the marker and the directory or creates both, the marker last; a
//! marker without its directory, a file of another chain or of none, a file that is not a key's record, a
//! file whose name is not its key id and a directory of more than [`MAX_KEY_FILES`] files stop the
//! start; a temporary file left by a write that did not finish is removed.
//!
//! A file holds the keys of the marker and of a key file that this module defines, and no others.
//! A key of the earlier layout (`names::OLD_RECORD_KEYS`) stops the start with the key to use
//! instead, and so does any other key: nothing is read under an old name, and a forger starting on
//! a fresh chain has no such file. The record of the earlier layout, a single file beside this record's marker,
//! is not read or written, and its presence is no reason to stop.
//! [`KeyIdRecord::decide`] is the single-record decision of `signing_record` by key id.
//!
//! A validator's keys are one validator: a key file can name the validator it was signed for
//! ([`KeyIdRecord::record_for`]), and [`KeyIdRecord::validator_through`] gives the latest slot any
//! other key of that validator signed, which stays on disk after a key has left the key file. A
//! write that failed in this process refuses its slot and every earlier one for the key for the
//! rest of the process, whether or not the file was replaced before the failure: the block of a
//! failed write is never sent, and none is signed for its slot again until the next start has
//! read what is on disk.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use heartwood_kernel::config::names::replacement_for_record_key;
use heartwood_primitives::hex;
use heartwood_primitives::keyid::KeyId;
use heartwood_primitives::{Address, ChainIdentity};
use serde_json::{Value, json};

use crate::errors::RecordError;
use crate::seams::Signed;
use crate::signing_record::{
    self as common, Bound, Decision, MAX_FILE, corrupt, create_directory, entry_of, io_error,
    is_temporary, parent, refuse_link, refuse_open_mode, sync_directory, text, write_file,
};

/// The most key files the directory may hold: a key is a file for good (a retired key's file keeps
/// its slot and its validator's name, [`KeyIdRecord::retire_except`] drops its block).
pub const MAX_KEY_FILES: usize = 16_384;
/// How many slots a retired key's file is kept: past it the file is removed ([`KeyIdRecord::retire_except`]).
pub const FORGET_AFTER_SLOTS: i64 = 10_000;
/// How far from the forger's clock a slot can be and still be signed or sent again (the signer's
/// window is one slot; one more for the clock's drift).
const RESEND_WINDOW: i64 = 2;
/// The marker's file name, beside the earlier record's.
pub const FILE: &str = "signing-record-by-key.json";
/// The key files' directory, beside the marker.
pub const KEYS: &str = "signing-record-by-key";
/// The format of the marker.
pub const FORMAT: &str = "heartwood-signing-record-by-key/1";
/// The format of a key's file.
pub const KEY_FORMAT: &str = "heartwood-signing-record-by-key-key/1";
/// The keys of the marker, and no others.
pub const MARKER_KEYS: [&str; 4] = ["format", "keys", "chainId", "genesisHash"];
/// The keys of a key's file, and no others.
pub const KEY_FILE_KEYS: [&str; 9] = [
    "format",
    "key",
    "height",
    "slot",
    "id",
    "bytes",
    "chainId",
    "genesisHash",
    VALIDATOR,
];
/// The key of a key's file that names the validator the block was signed for.
const VALIDATOR: &str = "validator";
/// A write that takes longer is logged.
const SLOW_WRITE: Duration = Duration::from_millis(250);

/// The record's marker path under the data directory `data_dir`.
pub fn path(data_dir: &Path) -> PathBuf {
    data_dir.join(common::DIRECTORY).join(FILE)
}

/// The signing record of one forger, by consensus key id.
#[derive(Debug)]
pub struct KeyIdRecord {
    path: PathBuf,
    chain: Bound,
    /// The most key files the directory may hold.
    limit: usize,
    entries: BTreeMap<KeyId, Entry>,
    /// The latest slot whose write failed in this process, by key, with the validator it was for.
    failed: BTreeMap<KeyId, (Option<Address>, i64)>,
}

/// A key's last block, and the validator it was signed for when the file says.
#[derive(Debug)]
struct Entry {
    validator: Option<Address>,
    signed: Signed,
}

impl KeyIdRecord {
    /// Open the record whose marker is `path` for the chain `chain`, creating it when it does not
    /// exist. A marker or key file of another chain id or genesis hash stops the start, and so does
    /// one that holds no chain id or no genesis hash.
    pub fn open(path: &Path, chain: &ChainIdentity) -> Result<KeyIdRecord, RecordError> {
        KeyIdRecord::open_with_limit(path, chain, MAX_KEY_FILES)
    }

    /// [`KeyIdRecord::open`]'s refusals without its writes, for a forger that may be running: a
    /// temporary file is left where it is (the forger may be writing it), nothing is created or
    /// synced, and a record not made yet is no refusal.
    pub fn check(path: &Path, chain: &ChainIdentity) -> Result<(), RecordError> {
        KeyIdRecord::read(path, chain, MAX_KEY_FILES, false).map(drop)
    }

    /// [`KeyIdRecord::open`] for a directory of at most `limit` key files.
    pub fn open_with_limit(
        path: &Path,
        chain: &ChainIdentity,
        limit: usize,
    ) -> Result<KeyIdRecord, RecordError> {
        // A temporary file that was never renamed is a write that did not finish: ignored.
        let _ = fs::remove_file(common::temporary(path));
        let (record, found) = KeyIdRecord::read(path, chain, limit, true)?;
        let keys = record.keys();
        // The directory lasts before a block is signed on what it holds.
        sync_directory(&keys).map_err(|error| io_error(&keys, error))?;
        if !found {
            let mut marker = json!({"format": FORMAT, "keys": KEYS});
            extend(&mut marker, Bound::of(chain).fields());
            write_file(path, marker.to_string().as_bytes())
                .map_err(|error| io_error(path, error))?;
        }
        heartwood_kernel::info!(
            "Key files read from the signing record {}: {}",
            keys.display(),
            record.entries.len()
        );
        Ok(record)
    }

    /// The record whose marker is `path`, read with every refusal of a start, and whether its
    /// marker was there. Only a start (`start`) creates the missing directories and removes the
    /// temporary files.
    fn read(
        path: &Path,
        chain: &ChainIdentity,
        limit: usize,
        start: bool,
    ) -> Result<(KeyIdRecord, bool), RecordError> {
        let mut record = KeyIdRecord {
            path: path.to_owned(),
            chain: Bound::of(chain),
            limit,
            entries: BTreeMap::new(),
            failed: BTreeMap::new(),
        };
        let found = common::read(path, MAX_FILE)?;
        if let Some((_, marker)) = &found {
            if text(marker, "format") != Some(FORMAT) {
                return Err(corrupt(path, "not a signing record by key id"));
            }
            check_keys(path, marker, &MARKER_KEYS)?;
            record.check_network(path, marker)?;
        }
        let keys = record.keys();
        let io = |error| io_error(&keys, error);
        // The directory that holds the key files is the forger's alone: not a link, and no mode
        // that gives the group or others any access (`docs/finality.md` section 12).
        refuse_link(&keys)?;
        let exists = keys.try_exists().map_err(io)?;
        if found.is_some() && !exists {
            return Err(corrupt(&keys, "the key files' directory is missing"));
        }
        if start {
            create_directory(parent(path))
                .and_then(|()| create_directory(&keys))
                .map_err(io)?;
        } else if !exists {
            return Ok((record, false));
        }
        refuse_open_mode(&keys, 0o700)?;
        record.load_keys(&keys, start)?;
        Ok((record, found.is_some()))
    }

    /// What the record allows for `key` at `slot`, `own_slot` being the slot of the forger's
    /// clock.
    pub fn decide(&self, key: &KeyId, slot: i64, own_slot: i64) -> Decision {
        if slot.abs_diff(own_slot) > 1 {
            return Decision::OutOfWindow { own_slot };
        }
        if let Some((_, failed)) = self.failed.get(key).filter(|(_, failed)| slot <= *failed) {
            return Decision::Refuse {
                recorded_slot: *failed,
            };
        }
        match self.entries.get(key).map(|entry| &entry.signed) {
            Some(last) if slot < last.slot => Decision::Refuse {
                recorded_slot: last.slot,
            },
            // A retired key's block is gone: the slot is refused, not signed again.
            Some(last) if slot == last.slot && last.bytes.is_empty() => Decision::Refuse {
                recorded_slot: last.slot,
            },
            Some(last) if slot == last.slot => Decision::Resend(last.clone()),
            _ => Decision::SignNew,
        }
    }

    /// Record `signed` as `key`'s last block, durably, before it is sent.
    pub fn record(&mut self, key: &KeyId, signed: Signed) -> Result<(), RecordError> {
        self.record_for(None, key, signed)
    }

    /// [`KeyIdRecord::record`] for a block signed for `validator`, whose name goes into the key's
    /// file.
    pub fn record_for(
        &mut self,
        validator: Option<&Address>,
        key: &KeyId,
        signed: Signed,
    ) -> Result<(), RecordError> {
        let started = tokio::time::Instant::now();
        // A key the directory does not hold yet needs room for its file.
        if !self.entries.contains_key(key) && self.entries.len() >= self.limit {
            let reason = format!("it holds the most key files it can: {}", self.limit);
            return Err(corrupt(&self.keys(), &reason));
        }
        let file = self.key_file(key);
        let text = self.key_text(key, validator, &signed);
        if let Err(error) = write_file(&file, text.as_bytes()) {
            // The file may have been replaced before the error: this process signs nothing more
            // for the slot, or an earlier one, with this key.
            let slot = signed
                .slot
                .max(self.failed.get(key).map_or(i64::MIN, |f| f.1));
            self.failed.insert(*key, (validator.copied(), slot));
            return Err(io_error(&file, error));
        }
        let validator = validator.copied();
        self.entries.insert(*key, Entry { validator, signed });
        let took = started.elapsed();
        if took > SLOW_WRITE {
            heartwood_kernel::warning!("Writing the signing record took {} ms", took.as_millis());
        }
        Ok(())
    }

    /// The latest slot that a key of `validator` other than `except` signed, as far as this record
    /// knows: the blocks on disk that were signed for the validator, whether or not the key is
    /// still in the key file, and the slots whose write failed in this process.
    pub fn validator_through(&self, validator: &Address, except: &KeyId) -> Option<i64> {
        let signed = (self.entries.iter())
            .filter(|(key, entry)| *key != except && entry.validator.as_ref() == Some(validator))
            .map(|(_, entry)| entry.signed.slot);
        let failed = (self.failed.iter())
            .filter(|(key, (who, _))| *key != except && who.as_ref() == Some(validator))
            .map(|(_, (_, slot))| *slot);
        signed.chain(failed).max()
    }

    /// Trim the record of the keys other than `held` (the keys the key file holds). The reference
    /// is the latest slot this record has signed, whatever the key: a fact on disk that no clock
    /// can move, since each slot it holds passed the signer's window against the clock when it was
    /// signed. A retired key's block is dropped, from memory and from its file (rewritten through
    /// the usual write, keeping the slot, the id and the validator's name), once its slot is more
    /// than the signer's window behind that slot: nothing can ask for it again. A block of up to
    /// 515 KB for each of the many keys a long rotation history leaves would fill the disk and the
    /// memory. A key's whole file is forgotten once its slot is [`FORGET_AFTER_SLOTS`] behind,
    /// since a reorganisation that deep does not happen; until then its slot stays on record, so
    /// the validator's other keys still refuse it and the retired key refuses it too. A key of the
    /// file, and a block still within reach of a restart in its slot, are never touched. Returns
    /// how many files were rewritten or removed.
    pub fn retire_except(&mut self, held: &[KeyId]) -> Result<usize, RecordError> {
        let latest = (self.entries.values()).map(|entry| entry.signed.slot).max();
        let Some(latest) = latest else {
            return Ok(0);
        };
        let old = latest.saturating_sub(RESEND_WINDOW);
        let forgotten = latest.saturating_sub(FORGET_AFTER_SLOTS);
        let mut changed: usize = 0;
        let retired: Vec<(KeyId, bool, bool)> = (self.entries.iter())
            .filter(|(key, entry)| !held.contains(key) && entry.signed.slot < old)
            .map(|(key, entry)| {
                (
                    *key,
                    entry.signed.slot < forgotten,
                    !entry.signed.bytes.is_empty(),
                )
            })
            .collect();
        for (key, forget, has_block) in retired {
            let file = self.key_file(&key);
            if forget {
                fs::remove_file(&file).map_err(|error| io_error(&file, error))?;
                self.entries.remove(&key);
                self.failed.remove(&key);
                changed = changed.saturating_add(1);
            } else if has_block {
                let Some(entry) = self.entries.get_mut(&key) else {
                    continue;
                };
                let signed = Signed {
                    bytes: Vec::new(),
                    ..entry.signed.clone()
                };
                let validator = entry.validator;
                let text = self.key_text(&key, validator.as_ref(), &signed);
                write_file(&file, text.as_bytes()).map_err(|error| io_error(&file, error))?;
                if let Some(entry) = self.entries.get_mut(&key) {
                    entry.signed = signed;
                }
                changed = changed.saturating_add(1);
            }
        }
        if changed > 0 {
            sync_directory(&self.keys()).map_err(|error| io_error(&self.keys(), error))?;
        }
        Ok(changed)
    }

    /// The block last recorded for `key`.
    pub fn last(&self, key: &KeyId) -> Option<&Signed> {
        self.entries.get(key).map(|entry| &entry.signed)
    }

    /// The key files' directory.
    fn keys(&self) -> PathBuf {
        parent(&self.path).join(KEYS)
    }

    /// The file of `key`.
    fn key_file(&self, key: &KeyId) -> PathBuf {
        self.keys().join(format!("{}.json", hex::encode(&key.0)))
    }

    /// Refuse `value`, read from `path`, when it names another chain, or none.
    fn check_network(&self, path: &Path, value: &Value) -> Result<(), RecordError> {
        let Some(recorded) = Bound::read(value) else {
            return Err(corrupt(
                path,
                "not a record of this release: it names no chain",
            ));
        };
        if recorded == self.chain {
            return Ok(());
        }
        Err(RecordError::Network {
            path: path.to_owned(),
            recorded: recorded.describe(),
            expected: self.chain.describe(),
        })
    }

    /// Read every key file of `keys`; a temporary file is skipped, and removed at a `start`.
    fn load_keys(&mut self, keys: &Path, start: bool) -> Result<(), RecordError> {
        let io = |error| io_error(keys, error);
        for (count, entry) in fs::read_dir(keys).map_err(io)?.enumerate() {
            if count == self.limit {
                return Err(corrupt(
                    keys,
                    &format!("it holds more than {} files", self.limit),
                ));
            }
            let file = entry.map_err(io)?.path();
            if is_temporary(&file) {
                if start {
                    let _ = fs::remove_file(&file);
                }
                continue;
            }
            let (_, value) =
                common::read(&file, MAX_FILE)?.ok_or_else(|| corrupt(&file, "not found"))?;
            if text(&value, "format") != Some(KEY_FORMAT) {
                return Err(corrupt(&file, "not a key's signing record"));
            }
            check_keys(&file, &value, &KEY_FILE_KEYS)?;
            self.check_network(&file, &value)?;
            let key = text(&value, "key").and_then(|key| hex::decode_array::<32>(key).ok());
            let key = key.map(KeyId).filter(|key| self.key_file(key) == file);
            let parsed = key.zip(entry_of(&value));
            let (key, signed) = parsed.ok_or_else(|| corrupt(&file, "the entry is not valid"))?;
            // The validator is named by a file that was written for one, and by no other.
            let validator = match value.get(VALIDATOR) {
                None => None,
                Some(name) => {
                    let named = name
                        .as_str()
                        .and_then(|text| hex::decode_array::<32>(text).ok())
                        .map(Address::from_bytes);
                    Some(named.ok_or_else(|| corrupt(&file, "the validator is not an address"))?)
                }
            };
            self.entries.insert(key, Entry { validator, signed });
        }
        Ok(())
    }

    /// The text of the file of `key` holding `signed`, for `validator` when there is one.
    fn key_text(&self, key: &KeyId, validator: Option<&Address>, signed: &Signed) -> String {
        let mut text = json!({
            "format": KEY_FORMAT, "key": hex::encode(&key.0),
            "height": signed.height, "slot": signed.slot,
            "id": hex::encode(signed.id.as_bytes()), "bytes": hex::encode(&signed.bytes),
        });
        extend(&mut text, self.chain.fields());
        if let (Some(validator), Some(fields)) = (validator, text.as_object_mut()) {
            fields.insert(
                VALIDATOR.to_owned(),
                hex::encode(validator.as_bytes()).into(),
            );
        }
        text.to_string()
    }
}

/// Refuse the object `value`, read from `path`, when it holds a key that is not in `allowed`: a
/// key of the earlier layout is named together with the key to use, any other by itself.
fn check_keys(path: &Path, value: &Value, allowed: &[&str]) -> Result<(), RecordError> {
    let Some(object) = value.as_object() else {
        return Err(corrupt(path, "not an object"));
    };
    let unknown = object.keys().find(|key| !allowed.contains(&key.as_str()));
    if let Some(key) = unknown {
        let reason = match replacement_for_record_key(key) {
            Some(renamed) => format!("{renamed}; a record of the earlier layout is not read"),
            None => format!("{key} is not a key of a signing record"),
        };
        return Err(corrupt(path, &reason));
    }
    Ok(())
}

/// Add `fields` to the object `value`.
fn extend(value: &mut Value, fields: [(&'static str, Value); 2]) {
    if let Some(object) = value.as_object_mut() {
        object.extend(
            fields
                .into_iter()
                .map(|(name, field)| (name.to_owned(), field)),
        );
    }
}

#[cfg(test)]
mod tests;
