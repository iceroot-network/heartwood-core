//! The directory of the per-validator record files: [`ValidatorRecords`].
//!
//! A start reads every file of the directory, refusing the whole start for a file that is not a
//! valid record of this layout, a file whose name is not its validator's, a record of another
//! chain, a symbolic link and a directory of more files than [`MAX_FILES`]; a temporary file left
//! by a write that did not finish is removed. Writes are as durable as the earlier record's (a
//! temporary file, synced, renamed over its file, the directory synced, all before a block leaves
//! the forger), and a write that failed in this process refuses its slot and every earlier one
//! for the validator for the rest of the process, whether or not the file was replaced before the
//! failure.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use heartwood_kernel::{Clock, SystemClock};
use heartwood_primitives::{Address, ChainIdentity, hex};

use super::{SigningRecordByValidator, record_path};
use crate::errors::RecordError;
use crate::signing_record::{
    self as common, Bound, Decision, MAX_FILE, corrupt, create_directory, io_error, is_temporary,
    parent, refuse_link, refuse_open_mode, write_file,
};
use crate::signing_record_by_key;

/// The most record files the directory may hold: one for each validator account.
pub const MAX_FILES: usize = 1_024;
/// How far from the forger's clock a slot can be and still be signed or sent again (the signer's
/// window of the earlier record).
const WINDOW: u64 = 1;
/// How long after its last write a record file is called old at a start. A validator that forges
/// writes its record in every round it sits in, and a round is minutes; a day without a write
/// means the validator is not seated, or the file is not the one the forger last wrote.
pub const STALE_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

/// The records of the validators this forger signs for, as the directory holds them.
#[derive(Debug)]
pub struct ValidatorRecords {
    directory: PathBuf,
    chain: Bound,
    earlier_layout: bool,
    records: BTreeMap<Address, SigningRecordByValidator>,
    /// The latest slot whose write failed in this process, by validator.
    failed: BTreeMap<Address, i64>,
    /// The highest latest-block height the relay showed for a validator, in this process, above
    /// the height bound of its record: evidence that the record is older than the chain.
    seen_above: BTreeMap<Address, u32>,
    /// The validators whose file was last written at least [`STALE_AFTER`] before this start, with
    /// the time since.
    stale: Vec<(Address, Duration)>,
}

impl ValidatorRecords {
    /// Open the directory of `data_dir` for the chain `chain`, creating it when it does not exist.
    /// A file of another chain id or genesis hash, a file that is no valid record, a name that is
    /// not the validator's and a symbolic link stop the start.
    pub fn open(data_dir: &Path, chain: &ChainIdentity) -> Result<ValidatorRecords, RecordError> {
        let directory = record_path(data_dir, &Address::ZERO);
        let directory = parent(&directory).to_owned();
        refuse_link(&directory)?;
        create_directory(&directory).map_err(|error| io_error(&directory, error))?;
        refuse_open_mode(&directory, 0o700)?;
        let earlier_layout = [
            signing_record_by_key::path(data_dir),
            common::path(data_dir),
            data_dir
                .join(common::DIRECTORY)
                .join(signing_record_by_key::KEYS),
            data_dir.join(common::DIRECTORY).join(common::KEYS),
        ]
        .iter()
        .any(|earlier| fs::symlink_metadata(earlier).is_ok());
        let mut opened = ValidatorRecords::empty(directory, chain, earlier_layout);
        opened.load(true)?;
        for (validator, age) in &opened.stale {
            let days = age.as_secs() / (24 * 60 * 60);
            let hours = age.as_secs() / (60 * 60);
            let ago = match days {
                0 => format!("{hours} hours"),
                1 => "1 day".to_owned(),
                days => format!("{days} days"),
            };
            heartwood_kernel::warning!(
                "The signing record of validator {} was last written {ago} ago. A validator that forges writes it in every round it sits in, so if this validator is seated, check that the file is the one this forger last wrote: never restore a record from a backup or an old copy, because a block signed after the copy was made could be signed again",
                validator.to_text(chain.hrp)
            );
        }
        heartwood_kernel::info!(
            "Validator records read from the signing record {}: {}",
            opened.directory.display(),
            opened.records.len()
        );
        Ok(opened)
    }

    /// [`ValidatorRecords::open`]'s refusals without its writes, for a forger that may be running:
    /// a temporary file is left where it is (the forger may be writing it), nothing is created, and
    /// a directory not made yet is no refusal.
    pub fn check(data_dir: &Path, chain: &ChainIdentity) -> Result<(), RecordError> {
        let directory = record_path(data_dir, &Address::ZERO);
        let directory = parent(&directory).to_owned();
        refuse_link(&directory)?;
        if !(directory.try_exists()).map_err(|error| io_error(&directory, error))? {
            return Ok(());
        }
        refuse_open_mode(&directory, 0o700)?;
        ValidatorRecords::empty(directory, chain, false).load(false)
    }

    /// The records of `directory` for `chain`, none read yet.
    fn empty(directory: PathBuf, chain: &ChainIdentity, earlier_layout: bool) -> Self {
        ValidatorRecords {
            directory,
            chain: Bound::of(chain),
            earlier_layout,
            records: BTreeMap::new(),
            failed: BTreeMap::new(),
            seen_above: BTreeMap::new(),
            stale: Vec::new(),
        }
    }

    /// Whether files of the earlier layout (by key) are on disk. Nothing converts them: they are
    /// the reason the restart rule names when a validator has no record.
    pub fn earlier_layout_present(&self) -> bool {
        self.earlier_layout
    }

    /// The validators whose record file was last written at least one day before this
    /// start, with the time since: the start has told the operator of each.
    pub fn stale_at_open(&self) -> &[(Address, Duration)] {
        &self.stale
    }

    /// The directory of the record files.
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// The record of `validator`, if it has one.
    pub fn get(&self, validator: &Address) -> Option<&SigningRecordByValidator> {
        self.records.get(validator)
    }

    /// The validators that have a record.
    pub fn validators(&self) -> impl Iterator<Item = &Address> {
        self.records.keys()
    }

    /// The height of `validator`'s latest block on a relay's chain as it was shown in this
    /// process when it was above the height bound of the record, or 0. A refusal of the restart
    /// rule holds until the forger is stopped and the record confirmed: a relay that later shows
    /// a lower height (another relay, a reorganisation) does not lift it.
    pub fn seen_above(&self, validator: &Address) -> u32 {
        self.seen_above.get(validator).copied().unwrap_or(0)
    }

    /// Keep that `own_latest`, a height above the record's bound, was shown for `validator`.
    /// Whether it is higher than any height kept before.
    pub fn note_above(&mut self, validator: &Address, own_latest: u32) -> bool {
        let seen = self.seen_above.entry(*validator).or_insert(0);
        let raised = own_latest > *seen;
        *seen = (*seen).max(own_latest);
        raised
    }

    /// What the record allows for `validator` at `slot`, `own_slot` being the slot of the forger's
    /// clock: the earlier record's decisions, by validator.
    pub fn decide(&self, validator: &Address, slot: i64, own_slot: i64) -> Decision {
        if slot.abs_diff(own_slot) > WINDOW {
            return Decision::OutOfWindow { own_slot };
        }
        if let Some(failed) = self.failed.get(validator).filter(|failed| slot <= **failed) {
            return Decision::Refuse {
                recorded_slot: *failed,
            };
        }
        Self::signed_slot_decision(
            self.records.get(validator),
            slot,
            heartwood_crypto::managers::config::SEALING_HEIGHT.is_some(),
        )
    }

    pub(super) fn signed_slot_decision(
        record: Option<&SigningRecordByValidator>,
        slot: i64,
        history: bool,
    ) -> Decision {
        match record.map(|record| &record.last) {
            Some(last)
                if slot < last.slot
                    || (slot == last.slot
                        && history
                        && last.bytes.starts_with(crate::first_start::BOUND)) =>
            {
                Decision::Refuse {
                    recorded_slot: last.slot,
                }
            }
            Some(last) if slot == last.slot => Decision::Resend(last.clone()),
            _ => Decision::SignNew,
        }
    }

    /// Write `record` as its validator's file, durably, and keep it. The record is checked as the
    /// reader checks it, must belong to this chain, must not take the validator's record below its
    /// slot or put another block in it, and the file and its directory must not be symbolic links. A write that fails refuses the record's slot and every earlier one for the
    /// validator for the rest of the process.
    pub fn record(&mut self, record: SigningRecordByValidator) -> Result<(), RecordError> {
        let file = self.file_of(&record.validator);
        record
            .check()
            .map_err(|refusal| corrupt(&file, refusal.reason()))?;
        if Bound::of_record(&record) != self.chain {
            return Err(RecordError::Network {
                path: file,
                recorded: Bound::of_record(&record).describe(),
                expected: self.chain.describe(),
            });
        }
        // A record never takes a validator's record below the slot it holds, and never puts a
        // different block in the slot it holds: a start would then sign a slot that was signed.
        // The bounds are the confirmation's to move.
        if let Some(held) = self.records.get(&record.validator) {
            let below = record.last.slot < held.last.slot;
            let other = record.last.slot == held.last.slot && record.last.id != held.last.id;
            if below || other {
                let why = "it would take the record below its slot, or put another block in it";
                return Err(corrupt(&file, why));
            }
        }
        let written = self.write(&file, &record);
        if let Err(error) = written {
            // The file may have been replaced before the error: this process signs nothing more
            // for the slot, or an earlier one, for this validator.
            let latest = self.failed.get(&record.validator).copied();
            let slot = record.last.slot.max(latest.unwrap_or(i64::MIN));
            self.failed.insert(record.validator, slot);
            return Err(error);
        }
        self.records.insert(record.validator, record);
        Ok(())
    }

    fn write(&self, file: &Path, record: &SigningRecordByValidator) -> Result<(), RecordError> {
        refuse_link(&self.directory)?;
        refuse_link(file)?;
        // A temporary file left behind (or planted) is removed before the write opens its own.
        let temporary = common::temporary(file);
        if fs::symlink_metadata(&temporary).is_ok() {
            fs::remove_file(&temporary).map_err(|error| io_error(&temporary, error))?;
        }
        write_file(file, record.to_text().as_bytes()).map_err(|error| io_error(file, error))
    }

    fn file_of(&self, validator: &Address) -> PathBuf {
        self.directory
            .join(format!("{}.json", hex::encode(validator.as_bytes())))
    }

    /// Read every record file of the directory; a temporary file is skipped, and removed at a
    /// `start`.
    fn load(&mut self, start: bool) -> Result<(), RecordError> {
        let directory = self.directory.clone();
        let io = |error| io_error(&directory, error);
        for (count, entry) in fs::read_dir(&directory).map_err(io)?.enumerate() {
            if count == MAX_FILES {
                return Err(corrupt(
                    &directory,
                    &format!("it holds more than {MAX_FILES} files"),
                ));
            }
            let file = entry.map_err(io)?.path();
            if is_temporary(&file) {
                // A write that never reached its rename (or, while the forger runs, may yet reach
                // it): not a record.
                if start {
                    let _ = fs::remove_file(&file);
                }
                continue;
            }
            let (_, value) =
                common::read(&file, MAX_FILE)?.ok_or_else(|| corrupt(&file, "not found"))?;
            let record = SigningRecordByValidator::from_value(&value)
                .map_err(|refusal| corrupt(&file, refusal.reason()))?;
            if self.file_of(&record.validator) != file {
                return Err(corrupt(&file, "the file is not named by its validator"));
            }
            if Bound::of_record(&record) != self.chain {
                return Err(RecordError::Network {
                    path: file,
                    recorded: Bound::of_record(&record).describe(),
                    expected: self.chain.describe(),
                });
            }
            let written = (fs::symlink_metadata(&file).ok())
                .and_then(|meta| meta.modified().ok())
                .and_then(|written| written.duration_since(UNIX_EPOCH).ok());
            let now =
                Duration::from_millis(u64::try_from(SystemClock.now_ms()).unwrap_or_default());
            let age = written.and_then(|written| now.checked_sub(written));
            if let Some(age) = age.filter(|age| *age >= STALE_AFTER) {
                self.stale.push((record.validator, age));
            }
            self.records.insert(record.validator, record);
        }
        Ok(())
    }
}
