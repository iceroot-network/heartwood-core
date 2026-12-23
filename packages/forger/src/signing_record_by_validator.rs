//! The signing record of the finality release: one file per validator account, holding the full
//! last signed triple (`FIN-PLAN` sections 3.9 and 5.8, "Signing record").
//!
//! This module holds the record as a value, its JSON text and its reader with every refusal of the
//! specification's record check (`docs/finality.md` section 12; the reference's `check` in
//! `signingrecord.py` and the `record_check` rows of the vectors), and [`ValidatorRecords`], the
//! directory of the files: one file per validator, written as the earlier record is written (a
//! temporary file, synced, renamed, the directory synced, mode 0600 in a 0700 directory) and
//! refusing symbolic links.
//!
//! The format name is fixed: `heartwood-signing-record-by-validator/1`, files
//! `<data>/forger/signing-record-by-validator/<address hex>.json`, in the family of this tree's
//! own `heartwood-signing-record-by-key/1`. The in-tree `docs/finality.md` section 12, the
//! reference's `signingrecord.py` and the vectors `vf7` say the same name and directory, with the
//! text ending in one newline and a slot that is an unsigned 32-bit value.
//!
//! The record of the earlier layout (by key, [`crate::signing_record_by_key`]) is never read here
//! and nothing converts it: a chain whose genesis is the finality release's own starts without
//! such files, and a forger that finds them and no file of this layout refuses to forge until the
//! operator confirms the record ([`crate::restart`]).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use heartwood_crypto::blocks::BlockId;
use heartwood_primitives::{Address, KeyId, hex};
use serde_json::{Value, json};

use crate::restart::ConfirmValues;
use crate::seams::Signed;
use crate::signing_record::{DIRECTORY, MAX_FILE};

/// The format of a validator's record file.
pub const RECORD_FORMAT: &str = "heartwood-signing-record-by-validator/1";
/// A signed header retained as a lower bound only. Old clients refuse this format.
const BOUND_FORMAT: &str = "heartwood-signing-record-by-validator/2";
/// The directory of the record files, under the forger's directory in the data directory
/// ([`crate::signing_record::DIRECTORY`]).
pub const RECORD_DIRECTORY: &str = "signing-record-by-validator";
/// The chain id of a record is a JSON number and is below this bound, so that a reader that holds
/// numbers as doubles reads it exactly (`docs/finality.md` section 12).
pub const MAX_CHAIN_ID: u64 = 1 << 53;
/// The keys of a record file, in the order the plan lists them, and no others. The text of the
/// file writes them sorted ([`SigningRecordByValidator::to_text`]).
pub const RECORD_KEYS: [&str; 12] = [
    "format",
    "chainId",
    "genesisHash",
    "validator",
    "keyId",
    "height",
    "slot",
    "blockId",
    "bytes",
    "maxHeightPreviouslyForged",
    "maxHeightPrevoted",
    "confirmedAt",
];

/// The lowercase hexadecimal digits: the block's bytes are most of the file.
const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// The digit of a nibble (0 to 15).
fn digit(nibble: u8) -> u8 {
    DIGITS.get(usize::from(nibble)).copied().unwrap_or(b'0')
}

/// A validator's record: the newest block it signed and the two heights its next header must
/// not contradict.
///
/// The fields are public and nothing checks them on construction. [`SigningRecordByValidator::check`]
/// is the writer's check and [`SigningRecordByValidator::from_value`] the reader's: both refuse
/// what `docs/finality.md` section 12 and the reference's `check` (`signingrecord.py`) refuse,
/// with the reference's reason ([`RecordRefusal::reason`]): the `format` and the exact member set
/// (`format`, `fields`); a chain id that is not an unsigned number below 2^53 (`bad_chainId`);
/// `genesisHash`, `validator`, `keyId` and `blockId` that are not 64 lowercase hexadecimal digits;
/// empty or non-hexadecimal `bytes` (`bad_bytes`); a height, a `maxHeightPreviouslyForged`, a
/// `maxHeightPrevoted`, a slot or a `confirmedAt` outside the unsigned 32-bit range; a `height` of 0
/// (`bad_height`); and `maxHeightPreviouslyForged` above `height` while `confirmedAt` is `None`
/// (`triple_above_height`, because only a confirmation sets a bound above the block).
///
/// A rotation of the consensus key keeps the file and changes `key_id`, so that the two heights
/// carry across it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningRecordByValidator {
    /// The chain id of the chain the record belongs to.
    pub chain_id: u64,
    /// The genesis hash of that chain.
    pub genesis_hash: [u8; 32],
    /// The validator account the file belongs to.
    pub validator: Address,
    /// The id of the consensus key that signed the newest block.
    pub key_id: KeyId,
    /// The newest slot's block, with its height, slot, id and bytes.
    pub last: Signed,
    /// `maxHeightPreviouslyForged` of the newest signed header.
    pub max_height_previously_forged: u32,
    /// `maxHeightPrevoted` of the newest signed header.
    pub max_height_prevoted: u32,
    /// The height of the tip when `heartwood forger confirm-record` wrote the record; `None` for
    /// a record written by signing.
    pub confirmed_at: Option<u32>,
}

impl SigningRecordByValidator {
    fn format(&self) -> &'static str {
        if heartwood_crypto::managers::config::SEALING_HEIGHT.is_some()
            && self.last.bytes.starts_with(crate::first_start::BOUND)
        {
            BOUND_FORMAT
        } else {
            RECORD_FORMAT
        }
    }

    fn check_bound(&self) -> Result<(), RecordRefusal> {
        use heartwood_crypto::blocks::{BLOCK_WITNESS_LEN, HEADER_V1_LEN, decode_block_head};
        let bytes = self
            .last
            .bytes
            .strip_prefix(crate::first_start::BOUND)
            .ok_or(RecordRefusal::BadBytes)?;
        let head =
            decode_block_head(bytes, |v, _| v == 1, true).map_err(|_| RecordRefusal::BadBytes)?;
        if bytes.len() != HEADER_V1_LEN + BLOCK_WITNESS_LEN
            || self.last.height < 2
            || head.id != self.last.id
            || head.header.height != self.last.height
            || head.header.producer != *self.validator.as_bytes()
            || head.header.max_height_previously_forged > self.max_height_previously_forged
            || head.header.max_height_prevoted > self.max_height_prevoted
        {
            return Err(RecordRefusal::BadBytes);
        }
        Ok(())
    }

    /// The record as the value of its file, every key of [`RECORD_KEYS`] once: numbers for the
    /// heights, the slot and the chain id, lowercase hexadecimal text for the hashes, the
    /// account, the key id and the block bytes, `null` for a record that was never confirmed.
    /// The members are in sorted order, as the specification writes the file
    /// (`docs/finality.md`, record file); [`SigningRecordByValidator::to_text`] is the text.
    pub fn to_value(&self) -> Value {
        let fields = json!({
            "format": self.format(),
            "chainId": self.chain_id,
            "genesisHash": hex::encode(&self.genesis_hash),
            "validator": hex::encode(self.validator.as_bytes()),
            "keyId": hex::encode(&self.key_id.0),
            "height": self.last.height,
            "slot": self.last.slot,
            "blockId": hex::encode(self.last.id.as_bytes()),
            "bytes": hex::encode(&self.last.bytes),
            "maxHeightPreviouslyForged": self.max_height_previously_forged,
            "maxHeightPrevoted": self.max_height_prevoted,
            "confirmedAt": self.confirmed_at,
        });
        // The workspace keeps the order of members as inserted: sort them by name here.
        let sorted: BTreeMap<String, Value> = match fields {
            Value::Object(map) => map.into_iter().collect(),
            other => return other,
        };
        Value::Object(sorted.into_iter().collect())
    }

    /// The text of the file: the members sorted by name, no spaces and one trailing newline
    /// (`docs/finality.md`, record file; the reference and the record vectors write the same).
    ///
    /// The text is written in one pass into one buffer of its exact size, without a value or an
    /// escape pass (every string is lowercase hexadecimal or [`RECORD_FORMAT`]): it is the bytes
    /// of `to_value().to_string()` and a newline, which the unit tests hold it to.
    pub fn to_text(&self) -> String {
        let (head, tail) = self.text_ends();
        let size = [
            head.len(),
            self.last.bytes.len().saturating_mul(2),
            tail.len(),
        ];
        let mut text = Vec::with_capacity(size.iter().sum());
        text.extend_from_slice(head.as_bytes());
        for byte in &self.last.bytes {
            text.extend([digit(byte >> 4), digit(byte & 15)]);
        }
        text.extend_from_slice(tail.as_bytes());
        String::from_utf8(text)
            .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
    }

    /// The text of the file before and after the hexadecimal text of the block's bytes.
    fn text_ends(&self) -> (String, String) {
        let last = &self.last;
        let head = format!(
            r#"{{"blockId":"{}","bytes":""#,
            hex::encode(last.id.as_bytes())
        );
        let confirmed = self
            .confirmed_at
            .map_or("null".to_owned(), |at| at.to_string());
        let tail = format!(
            concat!(
                r#"","chainId":{},"confirmedAt":{},"format":"{}","genesisHash":"{}","#,
                r#""height":{},"keyId":"{}","maxHeightPreviouslyForged":{},"maxHeightPrevoted":{},"#,
                r#""slot":{},"validator":"{}"}}"#,
                "\n"
            ),
            self.chain_id,
            confirmed,
            self.format(),
            hex::encode(&self.genesis_hash),
            last.height,
            hex::encode(&self.key_id.0),
            self.max_height_previously_forged,
            self.max_height_prevoted,
            last.slot,
            hex::encode(self.validator.as_bytes()),
        );
        (head, tail)
    }

    /// The length of [`SigningRecordByValidator::to_text`], without making the text.
    fn text_len(&self) -> usize {
        let (head, tail) = self.text_ends();
        head.len()
            .saturating_add(self.last.bytes.len().saturating_mul(2))
            .saturating_add(tail.len())
    }

    /// The newest block's slot as the unsigned 32-bit value the specification gives a slot in a
    /// record (`docs/finality.md`, 3.4), or `None` for a slot outside that range. The writer refuses
    /// a record whose slot is outside it ([`SigningRecordByValidator::check`]).
    pub fn slot_u32(&self) -> Option<u32> {
        u32::try_from(self.last.slot).ok()
    }
}

impl SigningRecordByValidator {
    /// The record a value read from a file holds, with every refusal of the specification's record
    /// check, in the order the reference checks them.
    pub fn from_value(value: &Value) -> Result<SigningRecordByValidator, RecordRefusal> {
        Self::read_record(
            value,
            heartwood_crypto::managers::config::SEALING_HEIGHT.is_some(),
        )
    }

    fn read_record(value: &Value, history: bool) -> Result<Self, RecordRefusal> {
        let object = value.as_object().ok_or(RecordRefusal::NotAnObject)?;
        let bound = match object.get("format").and_then(Value::as_str) {
            Some(RECORD_FORMAT) => false,
            Some(BOUND_FORMAT) if history => true,
            _ => return Err(RecordRefusal::Format),
        };
        let members = RECORD_KEYS.iter().all(|key| object.contains_key(*key));
        if !members || object.len() != RECORD_KEYS.len() {
            return Err(RecordRefusal::Fields);
        }
        let member = |key: &str| object.get(key).unwrap_or(&Value::Null);
        let chain_id = (member("chainId").as_u64())
            .filter(|id| *id < MAX_CHAIN_ID)
            .ok_or(RecordRefusal::BadChainId)?;
        let hash = |key: &str, refusal: RecordRefusal| {
            lower_hex(member(key))
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(refusal)
        };
        let genesis_hash = hash("genesisHash", RecordRefusal::BadGenesisHash)?;
        let validator = hash("validator", RecordRefusal::BadValidator)?;
        let key_id = hash("keyId", RecordRefusal::BadKeyId)?;
        let block_id = hash("blockId", RecordRefusal::BadBlockId)?;
        let bytes = lower_hex(member("bytes"))
            .filter(|bytes| !bytes.is_empty())
            .ok_or(RecordRefusal::BadBytes)?;
        let unsigned = |key: &str, refusal: RecordRefusal| {
            (member(key).as_u64())
                .and_then(|number| u32::try_from(number).ok())
                .ok_or(refusal)
        };
        let height = unsigned("height", RecordRefusal::BadHeight)?;
        let forged = unsigned(
            "maxHeightPreviouslyForged",
            RecordRefusal::BadMaxHeightPreviouslyForged,
        )?;
        let prevoted = unsigned("maxHeightPrevoted", RecordRefusal::BadMaxHeightPrevoted)?;
        if height < 1 {
            return Err(RecordRefusal::BadHeight);
        }
        let slot = unsigned("slot", RecordRefusal::BadSlot)?;
        let confirmed_at = match member("confirmedAt") {
            Value::Null => None,
            _ => Some(unsigned("confirmedAt", RecordRefusal::BadConfirmedAt)?),
        };
        if confirmed_at.is_none() && forged > height {
            return Err(RecordRefusal::TripleAboveHeight);
        }
        let record = SigningRecordByValidator {
            chain_id,
            genesis_hash,
            validator: Address::from_bytes(validator),
            key_id: KeyId(key_id),
            last: Signed {
                height,
                slot: i64::from(slot),
                id: BlockId::from_bytes(block_id),
                bytes,
            },
            max_height_previously_forged: forged,
            max_height_prevoted: prevoted,
            confirmed_at,
        };
        if bound {
            record.check_bound()?;
        } else if history && record.last.bytes.starts_with(crate::first_start::BOUND) {
            return Err(RecordRefusal::Format);
        }
        Ok(record)
    }

    /// The record the text of a file holds: JSON, then [`SigningRecordByValidator::from_value`].
    pub fn from_text(text: &[u8]) -> Result<SigningRecordByValidator, RecordRefusal> {
        let value = serde_json::from_slice(text).map_err(|_| RecordRefusal::NotJson)?;
        SigningRecordByValidator::from_value(&value)
    }

    /// The writer's check: the refusals the reader would make of the text of this record. A record
    /// with a slot outside 32 bits, a height of 0, empty bytes, a chain id of 2^53 or more, or a
    /// bound above its height that no confirmation set is not written.
    pub fn check(&self) -> Result<(), RecordRefusal> {
        self.check_fields()?;
        if self.format() == BOUND_FORMAT {
            self.check_bound()?;
        }
        Ok(())
    }

    /// The reader's refusals of the fields, in the reader's order, without making the text: the
    /// hashes, the account and the key id are fixed arrays, the heights and `confirmedAt` are
    /// 32-bit numbers, and the text of `bytes` is hexadecimal, so none of those can be refused.
    fn check_fields(&self) -> Result<(), RecordRefusal> {
        if self.chain_id >= MAX_CHAIN_ID {
            return Err(RecordRefusal::BadChainId);
        }
        if self.last.bytes.is_empty() {
            return Err(RecordRefusal::BadBytes);
        }
        // The reader refuses a file longer than this ([`MAX_FILE`]), and a refused file stops the
        // start of every validator of the directory: the writer does not make one.
        if u64::try_from(self.text_len()).map_or(true, |length| length > MAX_FILE) {
            return Err(RecordRefusal::BadBytes);
        }
        if self.last.height < 1 {
            return Err(RecordRefusal::BadHeight);
        }
        if self.slot_u32().is_none() {
            return Err(RecordRefusal::BadSlot);
        }
        if self.confirmed_at.is_none() && self.max_height_previously_forged > self.last.height {
            return Err(RecordRefusal::TripleAboveHeight);
        }
        Ok(())
    }

    /// The height that the next header's previous forged height must not be below: the block's
    /// height, or the bound a confirmation set above it.
    pub fn height_bound(&self) -> u32 {
        self.last.height.max(self.max_height_previously_forged)
    }

    /// This record after a confirmation at the tip height `at_height` with `values`
    /// ([`crate::restart::ConfirmValues`]): the stored block stays as it was, each of the two
    /// bounds is the larger of the confirmation's value and the bound on file (a confirmation
    /// raises a bound and never lowers one) and `confirmedAt` is the height of the confirmation.
    pub fn confirmed(
        &self,
        values: ConfirmValues,
        at_height: u32,
    ) -> Result<SigningRecordByValidator, RecordRefusal> {
        let confirmed = SigningRecordByValidator {
            max_height_previously_forged: values.height.max(self.max_height_previously_forged),
            max_height_prevoted: values.prevoted.max(self.max_height_prevoted),
            confirmed_at: Some(at_height),
            ..self.clone()
        };
        confirmed.check()?;
        Ok(confirmed)
    }
}

/// The bytes of `value` when it is lowercase hexadecimal text of whole bytes (empty text gives no
/// bytes): the reference's `^(?:[0-9a-f]{2})*$`.
fn lower_hex(value: &Value) -> Option<Vec<u8>> {
    let text = value.as_str()?;
    let lowercase = text
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !lowercase {
        return None;
    }
    hex::decode(text).ok()
}

/// Why a record file is refused: the reference's reasons ([`RecordRefusal::reason`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordRefusal {
    /// The text is not JSON (`not_json`).
    NotJson,
    /// The value is not an object (`not_an_object`).
    NotAnObject,
    /// The `format` is not this record's (`format`).
    Format,
    /// The members are not exactly the record's (`fields`).
    Fields,
    /// `chainId` is not an unsigned number below 2^53 (`bad_chainId`).
    BadChainId,
    /// `genesisHash` is not 64 lowercase hexadecimal digits (`bad_genesisHash`).
    BadGenesisHash,
    /// `validator` is not 64 lowercase hexadecimal digits (`bad_validator`).
    BadValidator,
    /// `keyId` is not 64 lowercase hexadecimal digits (`bad_keyId`).
    BadKeyId,
    /// `blockId` is not 64 lowercase hexadecimal digits (`bad_blockId`).
    BadBlockId,
    /// `bytes` is empty, not lowercase hexadecimal of whole bytes, or so long that the file passes
    /// the reader's length limit (`bad_bytes`).
    BadBytes,
    /// `height` is 0 or not an unsigned 32-bit number (`bad_height`).
    BadHeight,
    /// `maxHeightPreviouslyForged` is not an unsigned 32-bit number
    /// (`bad_maxHeightPreviouslyForged`).
    BadMaxHeightPreviouslyForged,
    /// `maxHeightPrevoted` is not an unsigned 32-bit number (`bad_maxHeightPrevoted`).
    BadMaxHeightPrevoted,
    /// `slot` is not an unsigned 32-bit number (`bad_slot`).
    BadSlot,
    /// `confirmedAt` is neither null nor an unsigned 32-bit number (`bad_confirmedAt`).
    BadConfirmedAt,
    /// `maxHeightPreviouslyForged` is above `height` and the record was never confirmed
    /// (`triple_above_height`).
    TripleAboveHeight,
}

impl RecordRefusal {
    /// The reason the reference gives for the refusal.
    pub fn reason(self) -> &'static str {
        match self {
            RecordRefusal::NotJson => "not_json",
            RecordRefusal::NotAnObject => "not_an_object",
            RecordRefusal::Format => "format",
            RecordRefusal::Fields => "fields",
            RecordRefusal::BadChainId => "bad_chainId",
            RecordRefusal::BadGenesisHash => "bad_genesisHash",
            RecordRefusal::BadValidator => "bad_validator",
            RecordRefusal::BadKeyId => "bad_keyId",
            RecordRefusal::BadBlockId => "bad_blockId",
            RecordRefusal::BadBytes => "bad_bytes",
            RecordRefusal::BadHeight => "bad_height",
            RecordRefusal::BadMaxHeightPreviouslyForged => "bad_maxHeightPreviouslyForged",
            RecordRefusal::BadMaxHeightPrevoted => "bad_maxHeightPrevoted",
            RecordRefusal::BadSlot => "bad_slot",
            RecordRefusal::BadConfirmedAt => "bad_confirmedAt",
            RecordRefusal::TripleAboveHeight => "triple_above_height",
        }
    }
}

impl std::fmt::Display for RecordRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason())
    }
}

/// The path of `validator`'s record under the data directory `data_dir`:
/// `<data>/forger/signing-record-by-validator/<address hex>.json`.
pub fn record_path(data_dir: &Path, validator: &Address) -> PathBuf {
    data_dir
        .join(DIRECTORY)
        .join(RECORD_DIRECTORY)
        .join(format!("{}.json", hex::encode(validator.as_bytes())))
}

mod store;

pub use store::ValidatorRecords;

#[cfg(test)]
mod tests;
