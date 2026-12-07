//! The records a store keeps of the state, version 1 of the IceRoot record format, and the checks
//! of a state read back from them.
//!
//! Group ID2-G. The state is stored as independent records so that a store can write what a block
//! changed: one record per account, validator, key-index entry and name, one for the supply
//! counters, one for the round, and one for the tip and the missed slots. Each is a byte string
//! whose layout this module owns and versions ([`RECORD_FORMAT`]): it starts with the format as a
//! little-endian `u16`, a reader refuses a format it does not know, a record that is cut, has bytes
//! left over, lists its entries out of order or holds a value out of range is malformed, and a
//! record that decodes encodes back to the same bytes. Importing checks what no single record can
//! show: the indexes agree with the accounts, the counters balance against the balances
//! ([`State::check`]), and the digest of the imported state equals the one stored beside the tip.
//! The store itself (SQLite, the schema) is `heartwood-database`.
//!
//! Records, after the format (all integers little-endian):
//!
//! | Record | Key | Layout |
//! |---|---|---|
//! | account | address | `u64 nonce ‖ u32 b ‖ b × ([32] asset ‖ u128) ‖ auth ‖ name ‖ vote ‖ u8 ever_validator` |
//! | validator | account | `name ‖ key ‖ u32 since ‖ key ‖ u32 since ‖ pending ‖ u8 status ‖ u32 resigned ‖ terms ‖ u32 registered ‖ u32 produced ‖ 4 × u128 ‖ last_block` (consensus key, then node key) |
//! | key index | key id | `u32 m ‖ m × (u8 code ‖ [32] holder)` |
//! | name | name bytes | `[32] holder ‖ u32 registered ‖ u32 transfers ‖ u32 last claim` |
//! | supply | none | `u32 n ‖ n × ([32] asset ‖ 4 × u128 [‖ 3 × u128 for ROOT])` |
//! | round | none | `u32 number ‖ u32 n ‖ n × [32] seated ‖ u32 m ‖ m × [32] order ‖ u32 p ‖ p × ([32] account ‖ u32)` |
//! | chain | none | `u32 height ‖ [32] id ‖ u32 timestamp ‖ u32 n ‖ n × (u32 start ‖ [32] account) ‖ [32] digest [‖ tally part]` |
//!
//! `key` is `u8 scheme ‖ the key's bytes` (the account, second, consensus, node and multisig
//! member keys are stored whole: a key id alone cannot give the key back); `name`, `vote`, `auth`,
//! `pending`, `terms` and `last_block` are the forms of `state.md` with the key id of `auth` and
//! `pending` replaced by the key. The undo record of a block ([`encode_block_undo`]) holds the
//! before-images of the records its transactions, payout and round start touched in the same forms.
//!
//! The asset layer (`docs/spec/assets.md` section 14) changes no record above. Its state is stored in
//! records of its own kinds, each with its own format number ([`LAYER_FORMAT`]): one asset record per
//! native asset (key: the AssetID; `u16 format ‖ the record's body of [`AssetRecord::put_body`]`)
//! and one singleton marker, `u16 format ‖ u8 flags ‖ [u32 assets_since] ‖ [u32 escrow_since]`,
//! that says from which block the layer exists (the records of a state without the layer are the
//! records of the release before, and its marker is empty). The undo record of a block at or above
//! that block ends with the layer part, whose length is the last four bytes of the record: the
//! images of the layer of each log of the record, in the order of the record's logs. A reader
//! expects the part exactly when the marker says the block is at or above the layer's first block
//! ([`StoreForms::assets_from`]), and every record before it is byte for byte what it was. The part
//! has two forms (`docs/spec/state.md`, "The undo record of a block: the layer part"): in form 1 the
//! base record of each log holds the whole supply as it was when the log's scope began; in form 2,
//! which a block from the layer's first block on is written in, the base record holds none and the
//! part holds the counters of the assets the log touched, so that the record does not grow with the
//! number of assets. A reader reads both, and a record of form 1 is written back as the same bytes.
//!
//! On a chain whose milestone values set `finality.fieldsFrom`, the record of a tip at or above the
//! lift and the undo record of a block at or above it end with a tally part (`docs/spec/state.md`,
//! the chain record's and the undo record's tally parts); on a chain whose first entry also sets
//! `finality.rulesFrom` a rules part follows the tally part (the chain record's and the undo
//! record's rules parts). A reader knows from the record's height and the chain's forms
//! ([`StoreForms`]) whether each part is there; every other record is byte for byte the record
//! without the finality release and is read as such. On a chain whose first entry sets
//! `finality.rulesFrom`, every validator and key-index record also ends with a tail, from the
//! genesis block on (the store records of a chain that enforces finality): the validator's key
//! history start and its penalty with the pairs recorded against it ([`validator_record`]), and a
//! replaced consensus key with the rounds it was in force ([`key_record`]); the import builds the
//! book of the penalties from them.

use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::assets::{
    AssetName, AssetSymbol, Decimals, EscrowId, MetadataRef, MetadataUri,
};
use heartwood_crypto::blocks::BlockId;
use heartwood_crypto::transactions::types::VOTE_TOTAL_BASIS_POINTS;
use heartwood_crypto::utils::bytes::{Reader, Writer};
use heartwood_primitives::{Address, Amount, AnyPublicKey, AssetId, KeyId, Name, SchemeId};
use thiserror::Error;

use crate::accounts::{Account, AuthRecord, VoteEntry};
use crate::assets::record::{AssetRecord, Authorities, AuthoritySlot};
use crate::assets::registry::AssetRegistry;
use crate::digest;
use crate::errors::StateError;
use crate::escrow::{Escrow, EscrowEntry, EscrowKind};
use crate::finality::penalties::{KeyHistory, PenaltyBook, PenaltyDelta, PenaltyRecord, penalty};
use crate::finality::stall::{LastAdvance, stall_params};
use crate::finality::{RulesState, RulesUndoPart, SetChangeState};
use crate::key_index::{Membership, MembershipRole};
use crate::ledger::Ledger;
use crate::machine::{State, Tip};
use crate::names::NameRecord;
use crate::round_state::{MissedSlot, RoundState};
use crate::supply::{RootCounters, SupplyCounters, SupplyLedger};
use crate::tally_glue::{self, BlockTallyUndo, FinalityParams, Tally};
use crate::undo::assets::AssetImages;
use crate::undo::escrow::EscrowImages;
use crate::undo::{BlockUndo, SupplyImage, UndoLog};
use crate::validators::{
    KeyRecord, Production, ShareTerms, ValidatorKeys, ValidatorRecord, ValidatorStatus,
};
use heartwood_finality::penalty::KeyEntry;
use heartwood_finality::record::PART_FORM;
use heartwood_finality::rules_record::decode_chain_part;
use heartwood_finality::rules_record::encode_chain_part;

/// The version of the record format written by this module.
pub const RECORD_FORMAT: u16 = 1;

/// The version of the records of the asset layer (the marker and the asset records): a number of
/// their own, so that no record of the identity or finality layers steps.
pub const LAYER_FORMAT: u16 = 1;

/// The forms of the layer part of a block's undo record. In form 1 the supply counters are in the
/// base record of each log, as the whole supply when the log's scope began (the form of the builds
/// before form 2, still read and written back as they are). In form 2, which a block from the asset
/// layer's first block on is written in, the base record holds none and each log's layer image holds
/// the counters of the assets the log touched.
const LAYER_PART_FORM: u8 = 1;
const LAYER_PART_FORM_COUNTERS: u8 = 2;

/// A record that cannot be read back.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PersistError {
    /// The record is for a format this reader does not know.
    #[error("record format {0} is not known")]
    UnknownFormat(u16),
    /// The record is cut, has bytes left over, lists entries out of order or holds a value out of
    /// range.
    #[error("malformed record: {0}")]
    Malformed(&'static str),
    /// The records are well formed but the state they make breaks an invariant.
    #[error(transparent)]
    State(#[from] StateError),
    /// The digest of the imported state is not the one stored with the tip.
    #[error("the digest of the imported state differs from the stored digest")]
    DigestMismatch,
}

/// The forms of a chain's stored records: the finality parameters of the tally part (a chain whose
/// milestone values set `finality.fieldsFrom`) and the parameters of the rules part (`C`, `J`, `R`
/// and the stall thresholds of a chain whose first entry sets `finality.rulesFrom`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StoreForms {
    /// The tally part's parameters; `None` without the finality fields key.
    pub finality: Option<FinalityParams>,
    /// The rules part's parameters; `None` on a chain that does not enforce finality.
    pub rules: Option<FinalityParams>,
    /// The height of the block at which the asset layer came into being, from the store's marker
    /// record ([`StoreForms::with_layers`]); the undo record of a block at or above it carries the
    /// layer part. `None` where the layer does not exist.
    pub assets_from: Option<u32>,
}

impl StoreForms {
    /// The forms of the chain of `milestones`.
    pub fn of(milestones: &heartwood_crypto::Milestones) -> Result<StoreForms, StateError> {
        Ok(StoreForms {
            finality: tally_glue::chain_finality(milestones)?,
            rules: stall_params(milestones.at(1)),
            assets_from: None,
        })
    }

    /// The forms of a chain that does not enforce finality, with the tally parameters `finality`.
    pub fn tally(finality: Option<&FinalityParams>) -> StoreForms {
        StoreForms {
            finality: finality.copied(),
            rules: None,
            assets_from: None,
        }
    }

    /// These forms for a store whose layer marker record is `marker` (empty: no layer).
    pub fn with_layers(mut self, marker: &[u8]) -> Result<StoreForms, PersistError> {
        self.assets_from = decode_layers(marker)?.assets_since;
        Ok(self)
    }

    /// The rules part's parameters when a record at `height` holds a rules part.
    fn rules_at(&self, height: u32) -> Option<&FinalityParams> {
        self.rules
            .as_ref()
            .filter(|_| tally_glue::lifted(self.finality.as_ref(), height))
    }
}

/// Every record of a state, as `(key, bytes)` pairs ascending by key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StateRecords {
    /// Accounts, by address.
    pub accounts: Vec<(Address, Vec<u8>)>,
    /// Validators, by account.
    pub validators: Vec<(Address, Vec<u8>)>,
    /// Key-index entries, by key id.
    pub key_index: Vec<(KeyId, Vec<u8>)>,
    /// Names, by the name's bytes.
    pub names: Vec<(Vec<u8>, Vec<u8>)>,
    /// The supply counters.
    pub supply: Vec<u8>,
    /// The round state.
    pub round: Vec<u8>,
    /// The tip, the missed slots and the digest of the state at the tip.
    pub chain: Vec<u8>,
}

/// The records of the asset layer, beside the [`StateRecords`] (which are the records of the release
/// before): the marker that says from which block the layer exists, and the asset records. Empty
/// while the layer does not exist.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LayerRecords {
    /// The layer marker ([`encode_layers`]); empty while the asset layer does not exist.
    pub marker: Vec<u8>,
    /// The asset records, by AssetID.
    pub assets: Vec<(AssetId, Vec<u8>)>,
    /// The open escrow entries, by escrow id.
    pub escrow: Vec<([u8; 32], Vec<u8>)>,
}

impl LayerRecords {
    /// The records of the asset layer of a store, whose keys are plain 32-byte arrays: the marker
    /// record, the asset records by AssetID and the open escrow entries by escrow id, each list
    /// ascending by key as a store reads it ([`import_records_with`] checks it).
    pub fn from_raw(
        marker: Vec<u8>,
        assets: Vec<([u8; 32], Vec<u8>)>,
        escrow: Vec<([u8; 32], Vec<u8>)>,
    ) -> LayerRecords {
        LayerRecords {
            marker,
            assets: assets
                .into_iter()
                .map(|(key, record)| (AssetId::from_bytes(key), record))
                .collect(),
            escrow,
        }
    }
}

impl StateRecords {
    /// The records of a store, whose keys are plain 32-byte arrays: accounts, validators and
    /// key-index entries by their key, names by their bytes, then the supply, round and chain
    /// records. The lists must ascend by key, as a store reads them; [`import_records`] checks it.
    pub fn from_raw(
        accounts: Vec<([u8; 32], Vec<u8>)>,
        validators: Vec<([u8; 32], Vec<u8>)>,
        key_index: Vec<([u8; 32], Vec<u8>)>,
        names: Vec<(Vec<u8>, Vec<u8>)>,
        supply: Vec<u8>,
        round: Vec<u8>,
        chain: Vec<u8>,
    ) -> StateRecords {
        StateRecords {
            accounts: accounts
                .into_iter()
                .map(|(key, record)| (Address::from_bytes(key), record))
                .collect(),
            validators: validators
                .into_iter()
                .map(|(key, record)| (Address::from_bytes(key), record))
                .collect(),
            key_index: key_index
                .into_iter()
                .map(|(key, record)| (KeyId(key), record))
                .collect(),
            names,
            supply,
            round,
            chain,
        }
    }
}

// ---- reading and writing -------------------------------------------------------------------------

fn malformed(what: &'static str) -> PersistError {
    PersistError::Malformed(what)
}

fn count(length: usize) -> Result<u32, PersistError> {
    u32::try_from(length).map_err(|_| malformed("a list is longer than a record can count"))
}

fn small_count(length: usize) -> Result<u8, PersistError> {
    u8::try_from(length).map_err(|_| malformed("a list is longer than 255 entries"))
}

/// A cursor over one record: every read that runs out of bytes is the same malformed record.
struct Cursor<'a> {
    reader: Reader<'a>,
}

impl<'a> Cursor<'a> {
    fn new(record: &'a [u8]) -> Cursor<'a> {
        Cursor {
            reader: Reader::new(record),
        }
    }

    /// The format at the start of a stored record.
    fn format(record: &'a [u8]) -> Result<Cursor<'a>, PersistError> {
        Cursor::expecting(record, RECORD_FORMAT)
    }

    /// The format at the start of a stored record of the asset layer.
    fn layer_format(record: &'a [u8]) -> Result<Cursor<'a>, PersistError> {
        Cursor::expecting(record, LAYER_FORMAT)
    }

    fn expecting(record: &'a [u8], expected: u16) -> Result<Cursor<'a>, PersistError> {
        let mut cursor = Cursor::new(record);
        let format = cursor.u16()?;
        if format != expected {
            return Err(PersistError::UnknownFormat(format));
        }
        Ok(cursor)
    }

    fn u8(&mut self) -> Result<u8, PersistError> {
        cut(self.reader.u8())
    }

    fn u16(&mut self) -> Result<u16, PersistError> {
        cut(self.reader.u16_le())
    }

    fn u32(&mut self) -> Result<u32, PersistError> {
        cut(self.reader.u32_le())
    }

    fn u64(&mut self) -> Result<u64, PersistError> {
        cut(self.reader.u64_le())
    }

    fn array32(&mut self) -> Result<[u8; 32], PersistError> {
        cut(self.reader.array::<32>())
    }

    fn bytes(&mut self, length: usize) -> Result<&'a [u8], PersistError> {
        cut(self.reader.bytes(length))
    }

    fn amount(&mut self) -> Result<Amount, PersistError> {
        cut(self.reader.array::<16>()).map(Amount::from_le_bytes)
    }

    fn address(&mut self) -> Result<Address, PersistError> {
        Ok(Address::from_bytes(self.array32()?))
    }

    /// A flag, and the value `read` gives when it is 1.
    fn optional<T>(
        &mut self,
        read: impl FnOnce(&mut Cursor<'a>) -> Result<T, PersistError>,
    ) -> Result<Option<T>, PersistError> {
        if self.flag()? {
            read(self).map(Some)
        } else {
            Ok(None)
        }
    }

    /// `0` or `1`.
    fn flag(&mut self) -> Result<bool, PersistError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(malformed("a flag is neither 0 nor 1")),
        }
    }

    /// `u8 len ‖ bytes`, a name.
    fn name(&mut self) -> Result<Name, PersistError> {
        let length = usize::from(self.u8()?);
        let bytes = self.bytes(length)?;
        Name::from_bytes(bytes).map_err(|_| malformed("a name is not a name"))
    }

    /// `00` for none, or a name.
    fn optional_name(&mut self) -> Result<Option<Name>, PersistError> {
        if cut(self.reader.peek_u8())? == 0 {
            self.u8()?;
            return Ok(None);
        }
        self.name().map(Some)
    }

    /// `u8 scheme ‖ key bytes`.
    fn key(&mut self) -> Result<AnyPublicKey, PersistError> {
        let scheme =
            SchemeId::from_wire(self.u8()?).map_err(|_| malformed("unknown key scheme"))?;
        let bytes = self.bytes(scheme.key_len())?;
        AnyPublicKey::from_bytes(scheme, bytes).map_err(|_| malformed("a public key is not valid"))
    }

    /// The record must end here.
    fn end(self) -> Result<(), PersistError> {
        if self.reader.is_empty() {
            Ok(())
        } else {
            Err(malformed("bytes are left over after the record"))
        }
    }
}

/// A read past the end of the record.
fn cut<T, E>(read: Result<T, E>) -> Result<T, PersistError> {
    read.map_err(|_| malformed("the record is cut off"))
}

/// A new key must come after the previous one: keys are listed ascending and once.
fn ascending<T: Ord>(
    previous: &mut Option<T>,
    next: T,
    what: &'static str,
) -> Result<(), PersistError> {
    if previous.as_ref().is_some_and(|previous| *previous >= next) {
        return Err(malformed(what));
    }
    *previous = Some(next);
    Ok(())
}

/// A count, then that many images in ascending key order: the key, a flag and the record when the
/// flag is 1. `what` names the images in the error of a key that is out of order.
fn read_images<'a, K: Ord + Clone, V>(
    cursor: &mut Cursor<'a>,
    what: &'static str,
    key: impl Fn(&mut Cursor<'a>) -> Result<K, PersistError>,
    read: impl Fn(&mut Cursor<'a>, &K) -> Result<V, PersistError>,
) -> Result<BTreeMap<K, Option<V>>, PersistError> {
    let mut images = BTreeMap::new();
    let mut previous = None;
    for _ in 0..cursor.u32()? {
        let key = key(cursor)?;
        ascending(&mut previous, key.clone(), what)?;
        let image = cursor.optional(|cursor| read(cursor, &key))?;
        images.insert(key, image);
    }
    Ok(images)
}

fn begin() -> Writer {
    let mut writer = Writer::new();
    writer.u16_le(RECORD_FORMAT);
    writer
}

/// A flag, then `put` of the value when there is one.
fn put_option<T>(
    writer: &mut Writer,
    value: Option<&T>,
    put: impl FnOnce(&mut Writer, &T) -> Result<(), PersistError>,
) -> Result<(), PersistError> {
    match value {
        Some(value) => {
            writer.u8(1);
            put(writer, value)
        }
        None => {
            writer.u8(0);
            Ok(())
        }
    }
}

fn put_amount(writer: &mut Writer, amount: Amount) {
    writer.bytes(&amount.to_le_bytes());
}

fn put_name(writer: &mut Writer, name: Option<&Name>) {
    match name {
        Some(name) => writer.bytes(&name.encode()),
        None => writer.u8(0),
    }
}

fn put_key(writer: &mut Writer, key: &AnyPublicKey) {
    writer.u8(key.scheme().wire_value());
    writer.bytes(key.as_bytes());
}

// ---- accounts ------------------------------------------------------------------------------------

/// A vote's entries are above 0 and sum to 10,000: the rule of a `VOTE`, kept by every vote in the
/// state, so a record that breaks it is refused when it is written as well as when it is read.
fn check_vote(entries: &[VoteEntry]) -> Result<(), PersistError> {
    let mut total = 0u32;
    for entry in entries {
        if entry.basis_points == 0 {
            return Err(malformed("a vote entry is 0 basis points"));
        }
        total = total.saturating_add(u32::from(entry.basis_points));
    }
    if total != VOTE_TOTAL_BASIS_POINTS {
        return Err(malformed("a vote does not sum to 10,000 basis points"));
    }
    Ok(())
}

/// Reward-sharing terms: a share of at most 10,000 basis points paid every 1 or 7 days.
fn check_terms(terms: &ShareTerms) -> Result<(), PersistError> {
    if !terms.in_range() {
        return Err(malformed("reward-sharing terms are out of range"));
    }
    Ok(())
}

fn put_account(writer: &mut Writer, account: &Account) -> Result<(), PersistError> {
    writer.u64_le(account.nonce());
    let balances: Vec<(&AssetId, &Amount)> = account.balances().collect();
    writer.u32_le(count(balances.len())?);
    for (asset, balance) in balances {
        writer.bytes(asset.as_bytes());
        put_amount(writer, *balance);
    }
    match account.auth() {
        AuthRecord::None => writer.u8(0),
        AuthRecord::Key(key) => {
            writer.u8(1);
            put_key(writer, key);
        }
        AuthRecord::KeyAndSecond { account, second } => {
            writer.u8(2);
            put_key(writer, account);
            put_key(writer, second);
        }
        AuthRecord::Multisig { threshold, members } => {
            writer.u8(3);
            writer.u8(*threshold);
            writer.u8(small_count(members.len())?);
            for member in members {
                put_key(writer, member);
            }
        }
    }
    put_name(writer, account.name());
    match account.vote() {
        Some(entries) if !entries.is_empty() => {
            check_vote(entries)?;
            writer.u8(small_count(entries.len())?);
            for entry in entries {
                put_name(writer, Some(&entry.validator));
                writer.u16_le(entry.basis_points);
            }
        }
        _ => writer.u8(0),
    }
    writer.u8(u8::from(account.ever_validator()));
    Ok(())
}

fn read_account(cursor: &mut Cursor<'_>, address: Address) -> Result<Account, PersistError> {
    let mut account = Account::empty(address);
    account.set_nonce(cursor.u64()?);
    let balances = cursor.u32()?;
    let mut previous = None;
    for _ in 0..balances {
        let asset = AssetId::from_bytes(cursor.array32()?);
        ascending(&mut previous, asset, "balances are out of order")?;
        let balance = cursor.amount()?;
        if balance == Amount::ZERO {
            return Err(malformed("a stored balance is 0"));
        }
        account.credit(asset, balance)?;
    }
    let auth = match cursor.u8()? {
        0 => AuthRecord::None,
        1 => AuthRecord::Key(cursor.key()?),
        2 => AuthRecord::KeyAndSecond {
            account: cursor.key()?,
            second: cursor.key()?,
        },
        3 => {
            let threshold = cursor.u8()?;
            let members = cursor.u8()?;
            if threshold == 0 || threshold > members {
                return Err(malformed("a multisig threshold is out of range"));
            }
            let mut keys = Vec::new();
            for _ in 0..members {
                keys.push(cursor.key()?);
            }
            AuthRecord::Multisig {
                threshold,
                members: keys,
            }
        }
        _ => return Err(malformed("unknown authentication record")),
    };
    account.set_auth(auth);
    account.set_name(cursor.optional_name()?);
    let votes = cursor.u8()?;
    if votes > 0 {
        let mut entries = Vec::new();
        let mut previous = None;
        for _ in 0..votes {
            let validator = cursor.name()?;
            ascending(
                &mut previous,
                validator.clone(),
                "vote entries are out of order",
            )?;
            entries.push(VoteEntry {
                validator,
                basis_points: cursor.u16()?,
            });
        }
        check_vote(&entries)?;
        account.set_vote(Some(entries));
    }
    if cursor.flag()? {
        account.mark_validator();
    }
    if !account.exists() {
        return Err(malformed("the record is of an account that does not exist"));
    }
    account.check()?;
    Ok(account)
}

/// The record of one account.
pub fn encode_account(account: &Account) -> Result<Vec<u8>, PersistError> {
    let mut writer = begin();
    put_account(&mut writer, account)?;
    Ok(writer.into_vec())
}

/// The account of `address` from its record.
pub fn decode_account(address: Address, record: &[u8]) -> Result<Account, PersistError> {
    let mut cursor = Cursor::format(record)?;
    let account = read_account(&mut cursor, address)?;
    cursor.end()?;
    Ok(account)
}

// ---- validators ----------------------------------------------------------------------------------

fn put_validator(writer: &mut Writer, record: &ValidatorRecord) -> Result<(), PersistError> {
    put_name(writer, Some(&record.name));
    put_key(writer, &record.keys.consensus.key);
    writer.u32_le(record.keys.consensus.since);
    put_key(writer, &record.keys.node.key);
    writer.u32_le(record.keys.node.since);
    put_option(
        writer,
        record.keys.pending_consensus.as_ref(),
        |writer, (key, at_round)| {
            put_key(writer, &key.key);
            writer.u32_le(key.since);
            writer.u32_le(*at_round);
            Ok(())
        },
    )?;
    writer.u8(record.status.code());
    writer.u32_le(record.resigned);
    if let Some(terms) = &record.terms {
        check_terms(terms)?;
    }
    put_option(writer, record.terms.as_ref(), |writer, terms| {
        writer.u16_le(terms.share_bp);
        writer.u8(terms.interval_days);
        writer.bytes(terms.payout.as_bytes());
        writer.u32_le(terms.changed_at);
        Ok(())
    })?;
    writer.u32_le(record.registered);
    let production = &record.production;
    writer.u32_le(production.produced);
    put_amount(writer, production.forged_fees);
    put_amount(writer, production.burned_fees);
    put_amount(writer, production.forged_rewards);
    put_amount(writer, production.donations);
    put_option(writer, production.last_block.as_ref(), |writer, id| {
        writer.bytes(id);
        Ok(())
    })
}

fn read_validator(
    cursor: &mut Cursor<'_>,
    account: Address,
) -> Result<ValidatorRecord, PersistError> {
    let name = cursor.name()?;
    let consensus = KeyRecord {
        key: cursor.key()?,
        since: cursor.u32()?,
    };
    let node = KeyRecord {
        key: cursor.key()?,
        since: cursor.u32()?,
    };
    let pending_consensus = cursor.optional(|cursor| {
        let key = cursor.key()?;
        let since = cursor.u32()?;
        let at_round = cursor.u32()?;
        Ok((KeyRecord { key, since }, at_round))
    })?;
    let status = match cursor.u8()? {
        0 => ValidatorStatus::Active,
        1 => ValidatorStatus::ResignedTemporarily,
        2 => ValidatorStatus::ResignedPermanently,
        _ => return Err(malformed("unknown validator status")),
    };
    let resigned = cursor.u32()?;
    let terms = cursor.optional(|cursor| {
        let terms = ShareTerms {
            share_bp: cursor.u16()?,
            interval_days: cursor.u8()?,
            payout: cursor.address()?,
            changed_at: cursor.u32()?,
        };
        check_terms(&terms)?;
        Ok(terms)
    })?;
    let registered = cursor.u32()?;
    let produced = cursor.u32()?;
    let forged_fees = cursor.amount()?;
    let burned_fees = cursor.amount()?;
    let forged_rewards = cursor.amount()?;
    let donations = cursor.amount()?;
    let last_block = cursor.optional(Cursor::array32)?;
    Ok(ValidatorRecord {
        account,
        name,
        keys: ValidatorKeys {
            consensus,
            node,
            pending_consensus,
        },
        status,
        resigned,
        terms,
        registered,
        production: Production {
            produced,
            forged_fees,
            burned_fees,
            forged_rewards,
            donations,
            last_block,
        },
    })
}

/// The record of one validator.
pub fn encode_validator(record: &ValidatorRecord) -> Result<Vec<u8>, PersistError> {
    let mut writer = begin();
    put_validator(&mut writer, record)?;
    Ok(writer.into_vec())
}

/// The validator of `account` from its record.
pub fn decode_validator(account: Address, record: &[u8]) -> Result<ValidatorRecord, PersistError> {
    let mut cursor = Cursor::format(record)?;
    let validator = read_validator(&mut cursor, account)?;
    cursor.end()?;
    Ok(validator)
}

// ---- key index, names ----------------------------------------------------------------------------

fn put_memberships(
    writer: &mut Writer,
    memberships: &BTreeSet<Membership>,
) -> Result<(), PersistError> {
    writer.u32_le(count(memberships.len())?);
    for membership in memberships {
        writer.u8(membership.role.code());
        writer.bytes(membership.holder.as_bytes());
    }
    Ok(())
}

fn read_memberships(cursor: &mut Cursor<'_>) -> Result<BTreeSet<Membership>, PersistError> {
    let length = cursor.u32()?;
    if length == 0 {
        return Err(malformed("a key-index entry holds no membership"));
    }
    let mut memberships = BTreeSet::new();
    let mut previous = None;
    for _ in 0..length {
        let role = MembershipRole::from_code(cursor.u8()?)
            .ok_or_else(|| malformed("unknown membership role"))?;
        let membership = Membership {
            role,
            holder: cursor.address()?,
        };
        ascending(&mut previous, membership, "memberships are out of order")?;
        memberships.insert(membership);
    }
    Ok(memberships)
}

/// The record of one key-index entry.
pub fn encode_key_entry(memberships: &BTreeSet<Membership>) -> Result<Vec<u8>, PersistError> {
    let mut writer = begin();
    put_memberships(&mut writer, memberships)?;
    Ok(writer.into_vec())
}

fn put_name_record(writer: &mut Writer, record: &NameRecord) {
    writer.bytes(record.holder.as_bytes());
    writer.u32_le(record.registered_at);
    writer.u32_le(record.transfer_count);
    writer.u32_le(record.last_claim_at);
}

fn read_name_record(cursor: &mut Cursor<'_>) -> Result<NameRecord, PersistError> {
    Ok(NameRecord {
        holder: cursor.address()?,
        registered_at: cursor.u32()?,
        transfer_count: cursor.u32()?,
        last_claim_at: cursor.u32()?,
    })
}

/// The record of one name.
pub fn encode_name_record(record: &NameRecord) -> Vec<u8> {
    let mut writer = begin();
    put_name_record(&mut writer, record);
    writer.into_vec()
}

/// A name's record from its bytes.
pub fn decode_name_record(record: &[u8]) -> Result<NameRecord, PersistError> {
    let mut cursor = Cursor::format(record)?;
    let name = read_name_record(&mut cursor)?;
    cursor.end()?;
    Ok(name)
}

// ---- the tails of the records of a chain that enforces finality ----------------------------------

/// The pairs recorded against one accused, ascending.
type Pairs = Vec<([u8; 32], [u8; 32])>;

/// A validator record's tail: the first round of its current key, and its penalty record with the
/// pairs recorded against it.
type ValidatorTail = (u32, Option<(PenaltyRecord, Pairs)>);

/// The record of `record`, ending on a chain whose rules state is `rules` (a chain that enforces
/// finality) with its tail: `u8 form (1) ‖ u32 since_round ‖ penalty`, `penalty = 00 | 01 ‖ u32
/// jail_end ‖ u32 withheld_until ‖ u32 evidence_height ‖ u32 last_round ‖ u32 p ‖ p × ([32] a ‖
/// [32] b)` (`docs/spec/state.md`, the store records of a chain that enforces finality).
pub fn validator_record(
    record: &ValidatorRecord,
    rules: Option<&RulesState>,
) -> Result<Vec<u8>, PersistError> {
    let mut writer = begin();
    put_validator(&mut writer, record)?;
    if let Some(book) = rules.map(RulesState::penalties) {
        let account = &record.account;
        let history = (book.history_of(account))
            .ok_or(StateError::Invariant("a validator has no key history"))?;
        writer.u8(PART_FORM);
        writer.u32_le(history.since_round);
        writer.u8(u8::from(book.record_of(account).is_some()));
        if let Some(r) = book.record_of(account) {
            for value in [
                r.jail_end,
                r.withheld_until,
                r.evidence_height,
                r.last_round,
            ] {
                writer.u32_le(value);
            }
            let pairs: Pairs = book.pairs_of(account).collect();
            writer.u32_le(count(pairs.len())?);
            for (a, b) in &pairs {
                writer.bytes(a);
                writer.bytes(b);
            }
        }
    }
    Ok(writer.into_vec())
}

/// The record of the key-index entry `memberships`, ending with the tail `tail` when it is given
/// (a chain that enforces finality): `00`, or `01 ‖ u32 first ‖ u32 last ‖ key` for a replaced
/// consensus key with the rounds it was in force.
fn key_record_with(
    memberships: &BTreeSet<Membership>,
    tail: Option<Option<&KeyEntry>>,
) -> Result<Vec<u8>, PersistError> {
    let mut writer = begin();
    put_memberships(&mut writer, memberships)?;
    if let Some(replaced) = tail {
        writer.u8(u8::from(replaced.is_some()));
        if let Some(entry) = replaced {
            writer.u32_le(entry.first);
            writer.u32_le(entry.last);
            put_key(&mut writer, &entry.key);
        }
    }
    Ok(writer.into_vec())
}

/// The record of the key-index entry of `key`, `memberships`, ending on a chain whose rules state is
/// `rules` with its tail: the replaced consensus key of the key history of its holder, or `00`.
pub fn key_record(
    key: &KeyId,
    memberships: &BTreeSet<Membership>,
    rules: Option<&RulesState>,
) -> Result<Vec<u8>, PersistError> {
    let tail = rules.map(|rules| {
        (memberships.iter())
            .filter(|m| m.role == MembershipRole::Consensus)
            .filter_map(|m| rules.penalties().history_of(&m.holder))
            .flat_map(|history| &history.entries)
            .find(|entry| entry.key.key_id() == *key)
    });
    key_record_with(memberships, tail)
}

/// The validator and key-index records whose tails the rules part of `undo` changed, besides the
/// records its logs name, read in `state` (the state after the block, or after its revert): the
/// accused and the accounts whose key history changed, the current consensus key of each and the
/// keys its round start moved into the history (after a revert, its current key again).
pub fn rules_rows(state: &State, undo: &BlockUndo) -> (BTreeSet<Address>, BTreeSet<KeyId>) {
    let (mut validators, mut keys) = (BTreeSet::new(), BTreeSet::new());
    let (Some(part), Some(rules)) = (&undo.rules, state.rules()) else {
        return (validators, keys);
    };
    validators.extend(part.penalties.records().map(|(account, _)| *account));
    for (account, before) in part.penalties.histories() {
        validators.insert(*account);
        if let Some(record) = state.ledger().validators().get(account) {
            keys.insert(record.keys.consensus.key_id());
        }
        let kept = before.map_or(0, |(_, n)| usize::try_from(n).unwrap_or(usize::MAX));
        let history = rules.penalties().history_of(account).into_iter();
        keys.extend(history.flat_map(|h| h.entries.iter().skip(kept).map(|e| e.key.key_id())));
    }
    (validators, keys)
}

/// The tail of a validator record, with the checks of its reader: the form, a first round of 1 or
/// more, a penalty of its round under `params` at or above the lift, and its pairs: at least one,
/// strictly ascending, each of two block ids.
fn read_validator_tail(
    cursor: &mut Cursor<'_>,
    params: &FinalityParams,
) -> Result<ValidatorTail, PersistError> {
    let (form, since_round) = (cursor.u8()?, cursor.u32()?);
    if form != PART_FORM || since_round < 1 {
        return Err(malformed(
            "a validator tail of another form or before round 1",
        ));
    }
    if !cursor.flag()? {
        return Ok((since_round, None));
    }
    let (jail_end, withheld_until) = (cursor.u32()?, cursor.u32()?);
    let (evidence_height, last_round) = (cursor.u32()?, cursor.u32()?);
    let record = PenaltyRecord {
        jail_end,
        withheld_until,
        evidence_height,
        last_round,
    };
    if evidence_height <= tally_glue::ANCHOR
        || penalty(last_round, evidence_height, params).ok() != Some(record)
    {
        return Err(malformed("a penalty not of its round or below the lift"));
    }
    let (mut pairs, mut previous) = (Pairs::new(), None);
    for _ in 0..cursor.u32()? {
        let pair = (cursor.array32()?, cursor.array32()?);
        if pair.0 == pair.1 {
            return Err(malformed("a pair of one block id"));
        }
        ascending(&mut previous, pair, "pairs are out of order")?;
        pairs.push(pair);
    }
    if pairs.is_empty() {
        return Err(malformed("a penalty with no pair"));
    }
    Ok((since_round, Some((record, pairs))))
}

/// The tail of the key-index record of `key`, with the checks of its reader: a flag of 0 or 1; a
/// replaced key's first round 1 or more and not above its last, the key of the record's key id, and
/// a record of exactly one consensus membership, whose holder it answers.
fn read_key_tail(
    cursor: &mut Cursor<'_>,
    key: &KeyId,
    memberships: &BTreeSet<Membership>,
) -> Result<Option<(Address, KeyEntry)>, PersistError> {
    if !cursor.flag()? {
        return Ok(None);
    }
    let (first, last, replaced) = (cursor.u32()?, cursor.u32()?, cursor.key()?);
    let mut holders = (memberships.iter()).filter(|m| m.role == MembershipRole::Consensus);
    match (holders.next(), holders.next()) {
        (Some(holder), None) if first >= 1 && first <= last && replaced.key_id() == *key => {
            Ok(Some((
                holder.holder,
                KeyEntry {
                    key: replaced,
                    first,
                    last,
                },
            )))
        }
        _ => Err(malformed(
            "a replaced key not of its record, its rounds or one holder",
        )),
    }
}

/// The key history of a validator whose current key is in force from `since_round`, from the
/// replaced keys `entries` of the key-index tails: they follow on, the last up to `since_round`.
fn history_of(since_round: u32, mut entries: Vec<KeyEntry>) -> Result<KeyHistory, PersistError> {
    entries.sort_by_key(|entry| entry.first);
    let next = entries.iter().skip(1).map(|e| e.first).chain([since_round]);
    if (entries.iter().zip(next)).any(|(entry, next)| entry.last.checked_add(1) != Some(next)) {
        return Err(malformed(
            "the replaced keys of a validator do not follow on",
        ));
    }
    Ok(KeyHistory {
        since_round,
        entries,
    })
}

// ---- the asset layer's records ---------------------------------------------------------------------

/// From which block each layer of the asset release exists: the content of the marker record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LayerMarker {
    /// The block at which the asset layer came into being.
    pub assets_since: Option<u32>,
    /// The block at which the escrow came into being (never without the asset layer).
    pub escrow_since: Option<u32>,
}

/// The marker record: empty for a state without any layer, `u16 format ‖ u8 flags ‖ [u32] ‖ [u32]`
/// otherwise (bit 0: the asset layer, bit 1: the escrow, each followed by its first block).
pub fn encode_layers(marker: &LayerMarker) -> Vec<u8> {
    if marker.assets_since.is_none() && marker.escrow_since.is_none() {
        return Vec::new();
    }
    let mut writer = Writer::new();
    writer.u16_le(LAYER_FORMAT);
    let flag = |present: bool, bit: u8| if present { bit } else { 0 };
    writer.u8(flag(marker.assets_since.is_some(), 1) | flag(marker.escrow_since.is_some(), 2));
    for since in [marker.assets_since, marker.escrow_since]
        .into_iter()
        .flatten()
    {
        writer.u32_le(since);
    }
    writer.into_vec()
}

/// The marker record's content; a form, a flag or a layer order that no writer makes is malformed.
pub fn decode_layers(record: &[u8]) -> Result<LayerMarker, PersistError> {
    if record.is_empty() {
        return Ok(LayerMarker::default());
    }
    let mut cursor = Cursor::layer_format(record)?;
    let flags = cursor.u8()?;
    if flags == 0 || flags > 3 || (flags & 1 == 0 && flags & 2 != 0) {
        return Err(malformed(
            "the layer marker names no layer, or an escrow without the assets",
        ));
    }
    let assets_since = (flags & 1 != 0).then(|| cursor.u32()).transpose()?;
    let escrow_since = (flags & 2 != 0).then(|| cursor.u32()).transpose()?;
    cursor.end()?;
    Ok(LayerMarker {
        assets_since,
        escrow_since,
    })
}

fn read_asset_body(cursor: &mut Cursor<'_>, id: AssetId) -> Result<AssetRecord, PersistError> {
    if cursor.u8()? != 0 {
        return Err(malformed("an asset record's origin is not native"));
    }
    let length = usize::from(cursor.u8()?);
    let name = AssetName::parse(cursor.bytes(length)?)
        .map_err(|_| malformed("an asset name is not valid"))?;
    let length = usize::from(cursor.u8()?);
    let symbol = AssetSymbol::parse(cursor.bytes(length)?)
        .map_err(|_| malformed("an asset symbol is not valid"))?;
    let decimals = Decimals::new(cursor.u8()?)
        .map_err(|_| malformed("an asset's decimals are out of range"))?;
    let metadata = cursor.optional(|cursor| {
        let length = usize::from(cursor.u16()?);
        let uri = MetadataUri::parse(cursor.bytes(length)?)
            .map_err(|_| malformed("a metadata URI is not valid"))?;
        Ok(MetadataRef {
            uri,
            content_hash: cursor.array32()?,
        })
    })?;
    let slot = match cursor.u8()? {
        0 => AuthoritySlot::Protocol,
        1 => AuthoritySlot::Held {
            holder: cursor.address()?,
            pending: cursor.optional(Cursor::address)?,
        },
        2 => AuthoritySlot::Renounced,
        _ => {
            return Err(malformed(
                "an authority slot is not protocol, held or renounced",
            ));
        }
    };
    Ok(AssetRecord {
        id,
        name,
        symbol,
        decimals,
        metadata,
        authorities: Authorities { asset: slot },
    })
}

/// The record of one native asset: `u16 format ‖ the body` of [`AssetRecord::put_body`]; its key is
/// the AssetID.
pub fn encode_asset_record(record: &AssetRecord) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.u16_le(LAYER_FORMAT);
    record.put_body(&mut writer);
    writer.into_vec()
}

/// The record of the asset `id` from its stored bytes.
pub fn decode_asset_record(id: AssetId, record: &[u8]) -> Result<AssetRecord, PersistError> {
    let mut cursor = Cursor::layer_format(record)?;
    let read = read_asset_body(&mut cursor, id)?;
    cursor.end()?;
    Ok(read)
}

fn put_escrow_body(writer: &mut Writer, entry: &EscrowEntry) {
    writer.u8(match entry.kind {
        EscrowKind::TimeLock { .. } => 0,
        EscrowKind::Htlc { .. } => 1,
    });
    writer.bytes(entry.asset.as_bytes());
    writer.bytes(&entry.amount.to_le_bytes());
    writer.bytes(entry.sender.as_bytes());
    writer.bytes(entry.recipient.as_bytes());
    match entry.kind {
        EscrowKind::TimeLock { unlock_slot } => writer.u32_le(unlock_slot),
        EscrowKind::Htlc {
            hash_lock,
            expiry_height,
        } => {
            writer.bytes(&hash_lock);
            writer.u32_le(expiry_height);
        }
    }
}

fn read_escrow_body(cursor: &mut Cursor<'_>) -> Result<EscrowEntry, PersistError> {
    let kind = cursor.u8()?;
    let asset = AssetId::from_bytes(cursor.array32()?);
    let amount = cursor.amount()?.units();
    let (sender, recipient) = (cursor.address()?, cursor.address()?);
    let kind = match kind {
        0 => EscrowKind::TimeLock {
            unlock_slot: cursor.u32()?,
        },
        1 => EscrowKind::Htlc {
            hash_lock: cursor.array32()?,
            expiry_height: cursor.u32()?,
        },
        _ => {
            return Err(malformed(
                "an escrow entry is neither time-locked nor hash-locked",
            ));
        }
    };
    if amount == 0 {
        return Err(malformed("an escrow entry holds nothing"));
    }
    Ok(EscrowEntry {
        kind,
        asset,
        amount,
        sender,
        recipient,
    })
}

/// The record of one open escrow entry: `u16 format ‖ u8 kind ‖ [32] asset ‖ u128 amount ‖ [32]
/// sender ‖ [32] recipient ‖` the kind's fields; its key is the escrow id.
pub fn encode_escrow_record(entry: &EscrowEntry) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.u16_le(LAYER_FORMAT);
    put_escrow_body(&mut writer, entry);
    writer.into_vec()
}

/// The open entry that a stored record holds.
pub fn decode_escrow_record(record: &[u8]) -> Result<EscrowEntry, PersistError> {
    let mut cursor = Cursor::layer_format(record)?;
    let entry = read_escrow_body(&mut cursor)?;
    cursor.end()?;
    Ok(entry)
}

/// The layer images of one log: `u8 flags` (bit 0: the asset images, bit 1: the escrow images), then
/// each part present. Assets: `u8 layer` (0 not touched, 1 absent before, 2 present before), `u32 n`
/// and per touched asset ascending `[32] id ‖ u8 flag ‖ [body]`. Escrow: `u8 layer`, `u32 n` and per
/// touched entry ascending `[32] id ‖ u8 flag ‖ [body]`, `u32 m` and per touched total ascending
/// `[32] asset ‖ u8 flag ‖ [u128]`.
///
/// In form 2 (`counters`) bit 2 adds the supply images, after the escrow's: `u32 k` and per touched
/// asset ascending `[32] asset ‖ u8 flag ‖ [4 × u128, and for ROOT 3 × u128 more]`.
fn put_layer_images(
    writer: &mut Writer,
    log: &UndoLog,
    counters: bool,
) -> Result<(), PersistError> {
    let (assets, escrow) = (log.asset_images(), log.escrow_images());
    let supply = match log.supply_images() {
        SupplyImage::Counters(images) if counters => Some(images),
        _ => None,
    };
    let flag = |present: bool, bit: u8| if present { bit } else { 0 };
    writer
        .u8(flag(!assets.is_empty(), 1) | flag(!escrow.is_empty(), 2) | flag(supply.is_some(), 4));
    let presence = |layer: Option<bool>| match layer {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    };
    if !assets.is_empty() {
        writer.u8(presence(assets.layer));
        writer.u32_le(count(assets.records.len())?);
        for (id, image) in &assets.records {
            writer.bytes(id.as_bytes());
            put_option(writer, image.as_ref(), |writer, record| {
                record.put_body(writer);
                Ok(())
            })?;
        }
    }
    if !escrow.is_empty() {
        writer.u8(presence(escrow.layer));
        writer.u32_le(count(escrow.entries.len())?);
        for (id, image) in &escrow.entries {
            writer.bytes(id.as_bytes());
            put_option(writer, image.as_ref(), |writer, entry| {
                put_escrow_body(writer, entry);
                Ok(())
            })?;
        }
        writer.u32_le(count(escrow.totals.len())?);
        for (asset, image) in &escrow.totals {
            writer.bytes(asset.as_bytes());
            put_option(writer, image.as_ref(), |writer, total| {
                writer.bytes(&total.to_le_bytes());
                Ok(())
            })?;
        }
    }
    if let Some(images) = supply {
        writer.u32_le(count(images.len())?);
        for (asset, image) in images {
            writer.bytes(asset.as_bytes());
            put_option(writer, image.as_ref(), |writer, counters| {
                put_counters(writer, asset, counters)
            })?;
        }
    }
    Ok(())
}

fn read_presence(cursor: &mut Cursor<'_>) -> Result<Option<bool>, PersistError> {
    match cursor.u8()? {
        0 => Ok(None),
        1 => Ok(Some(false)),
        2 => Ok(Some(true)),
        _ => Err(malformed("a layer image's presence is not 0, 1 or 2")),
    }
}

/// The images of one log's layer part, and in form 2 its supply images.
type LayerImages = (
    AssetImages,
    EscrowImages,
    Option<BTreeMap<AssetId, Option<SupplyCounters>>>,
);

fn read_layer_images(cursor: &mut Cursor<'_>, form: u8) -> Result<LayerImages, PersistError> {
    let flags = cursor.u8()?;
    let known = if form == LAYER_PART_FORM_COUNTERS {
        7
    } else {
        3
    };
    if flags > known {
        return Err(malformed(
            "a layer image names a part this reader does not know",
        ));
    }
    let (mut assets, mut escrow) = (AssetImages::default(), EscrowImages::default());
    if flags & 1 != 0 {
        assets.layer = read_presence(cursor)?;
        assets.records = read_images(
            cursor,
            "asset images are out of order",
            |cursor| Ok(AssetId::from_bytes(cursor.array32()?)),
            |cursor, id| read_asset_body(cursor, *id),
        )?;
        if assets.is_empty() {
            return Err(malformed("an empty layer image is written as a flag of 0"));
        }
    }
    if flags & 2 != 0 {
        escrow.layer = read_presence(cursor)?;
        let mut previous = None;
        for _ in 0..cursor.u32()? {
            let id = cursor.array32()?;
            ascending(&mut previous, id, "escrow images are out of order")?;
            let image = cursor.optional(read_escrow_body)?;
            escrow.entries.insert(EscrowId::from_bytes(id), image);
        }
        escrow.totals = read_images(
            cursor,
            "escrow total images are out of order",
            |cursor| Ok(AssetId::from_bytes(cursor.array32()?)),
            |cursor, _| Ok(cursor.amount()?.units()),
        )?;
        if escrow.is_empty() {
            return Err(malformed("an empty layer image is written as a flag of 0"));
        }
    }
    let supply = if flags & 4 != 0 {
        let images = read_images(
            cursor,
            "supply images are out of order",
            |cursor| Ok(AssetId::from_bytes(cursor.array32()?)),
            |cursor, asset| read_counters(cursor, *asset),
        )?;
        if images.is_empty() {
            return Err(malformed("an empty layer image is written as a flag of 0"));
        }
        if images.get(&AssetId::ROOT) == Some(&None) {
            return Err(malformed("ROOT is always registered"));
        }
        Some(images)
    } else {
        None
    };
    Ok((assets, escrow, supply))
}

// ---- supply, round, chain ------------------------------------------------------------------------

/// The counters of one asset: `4 × u128`, and for ROOT `3 × u128` more.
fn put_counters(
    writer: &mut Writer,
    asset: &AssetId,
    counters: &SupplyCounters,
) -> Result<(), PersistError> {
    put_amount(writer, counters.issued);
    put_amount(writer, counters.burned);
    put_amount(writer, counters.migrated_out);
    put_amount(writer, counters.hosted);
    match (asset.is_root(), &counters.root) {
        (true, Some(root)) => {
            put_amount(writer, root.block_rewards);
            put_amount(writer, root.burned_fees);
            put_amount(writer, root.donations);
        }
        (false, None) => {}
        _ => return Err(malformed("ROOT's subtotals are on the wrong asset")),
    }
    Ok(())
}

fn read_counters(cursor: &mut Cursor<'_>, asset: AssetId) -> Result<SupplyCounters, PersistError> {
    let issued = cursor.amount()?;
    let burned = cursor.amount()?;
    let migrated_out = cursor.amount()?;
    let hosted = cursor.amount()?;
    let root = if asset.is_root() {
        Some(RootCounters {
            block_rewards: cursor.amount()?,
            burned_fees: cursor.amount()?,
            donations: cursor.amount()?,
        })
    } else {
        None
    };
    Ok(SupplyCounters {
        issued,
        burned,
        migrated_out,
        hosted,
        root,
    })
}

fn put_supply(writer: &mut Writer, supply: &SupplyLedger) -> Result<(), PersistError> {
    writer.u32_le(count(supply.iter().count())?);
    for (asset, counters) in supply.iter() {
        writer.bytes(asset.as_bytes());
        put_counters(writer, asset, counters)?;
    }
    Ok(())
}

fn read_supply(cursor: &mut Cursor<'_>) -> Result<SupplyLedger, PersistError> {
    let assets = cursor.u32()?;
    let mut counters = BTreeMap::new();
    let mut previous = None;
    for _ in 0..assets {
        let asset = AssetId::from_bytes(cursor.array32()?);
        ascending(&mut previous, asset, "assets are out of order")?;
        counters.insert(asset, read_counters(cursor, asset)?);
    }
    if !counters.contains_key(&AssetId::ROOT) {
        return Err(malformed("ROOT is not among the assets"));
    }
    Ok(SupplyLedger::from_counters(counters)?)
}

fn put_round(writer: &mut Writer, round: &RoundState) -> Result<(), PersistError> {
    writer.u32_le(round.number());
    writer.u32_le(count(round.seated().len())?);
    for account in round.seated() {
        writer.bytes(account.as_bytes());
    }
    writer.u32_le(count(round.order().len())?);
    for account in round.order() {
        writer.bytes(account.as_bytes());
    }
    writer.u32_le(count(round.produced().len())?);
    for (account, blocks) in round.produced() {
        if *blocks == 0 {
            return Err(malformed("a production count is 0"));
        }
        writer.bytes(account.as_bytes());
        writer.u32_le(*blocks);
    }
    Ok(())
}

fn read_round(cursor: &mut Cursor<'_>) -> Result<RoundState, PersistError> {
    let number = cursor.u32()?;
    let seated_count = cursor.u32()?;
    let mut seated = Vec::new();
    for _ in 0..seated_count {
        seated.push(cursor.address()?);
    }
    let order_count = cursor.u32()?;
    let mut order = Vec::new();
    for _ in 0..order_count {
        order.push(cursor.address()?);
    }
    let produced_count = cursor.u32()?;
    let mut produced = BTreeMap::new();
    let mut previous = None;
    for _ in 0..produced_count {
        let account = cursor.address()?;
        ascending(&mut previous, account, "production counts are out of order")?;
        let blocks = cursor.u32()?;
        if blocks == 0 {
            return Err(malformed("a production count is 0"));
        }
        produced.insert(account, blocks);
    }
    Ok(RoundState::from_parts(number, seated, order, produced))
}

/// The forging order is the seated validators in another order, each once, and only seated
/// validators have produced.
fn check_round(round: &RoundState) -> Result<(), PersistError> {
    let seated: BTreeSet<&Address> = round.seated().iter().collect();
    if seated.len() != round.seated().len() {
        return Err(malformed("a validator is seated twice"));
    }
    let order: BTreeSet<&Address> = round.order().iter().collect();
    if order != seated || order.len() != round.order().len() {
        return Err(malformed(
            "the forging order is not a permutation of the seats",
        ));
    }
    if round
        .produced()
        .keys()
        .any(|account| !seated.contains(account))
    {
        return Err(malformed("a validator that is not seated has produced"));
    }
    Ok(())
}

fn put_tip(writer: &mut Writer, tip: &Tip) {
    writer.u32_le(tip.height);
    writer.bytes(tip.id.as_bytes());
    writer.u32_le(tip.timestamp);
}

fn read_tip(cursor: &mut Cursor<'_>) -> Result<Tip, PersistError> {
    Ok(Tip {
        height: cursor.u32()?,
        id: BlockId::from_bytes(cursor.array32()?),
        timestamp: cursor.u32()?,
    })
}

fn put_missed(writer: &mut Writer, missed: &[MissedSlot]) -> Result<(), PersistError> {
    writer.u32_le(count(missed.len())?);
    for slot in missed {
        writer.u32_le(slot.start_time);
        writer.bytes(slot.account.as_bytes());
    }
    Ok(())
}

fn read_missed(cursor: &mut Cursor<'_>) -> Result<Vec<MissedSlot>, PersistError> {
    let slots = cursor.u32()?;
    let mut missed = Vec::new();
    let mut previous = None;
    for _ in 0..slots {
        let start_time = cursor.u32()?;
        ascending(&mut previous, start_time, "missed slots are out of order")?;
        missed.push(MissedSlot {
            start_time,
            account: cursor.address()?,
        });
    }
    Ok(missed)
}

/// The supply counters' record.
pub fn encode_supply(supply: &SupplyLedger) -> Result<Vec<u8>, PersistError> {
    let mut writer = begin();
    put_supply(&mut writer, supply)?;
    Ok(writer.into_vec())
}

/// The supply counters from their record.
pub fn decode_supply(record: &[u8]) -> Result<SupplyLedger, PersistError> {
    let mut cursor = Cursor::format(record)?;
    let supply = read_supply(&mut cursor)?;
    cursor.end()?;
    Ok(supply)
}

/// The round state's record.
pub fn encode_round(round: &RoundState) -> Result<Vec<u8>, PersistError> {
    let mut writer = begin();
    put_round(&mut writer, round)?;
    Ok(writer.into_vec())
}

/// The round state from its record.
pub fn decode_round(record: &[u8]) -> Result<RoundState, PersistError> {
    let mut cursor = Cursor::format(record)?;
    let round = read_round(&mut cursor)?;
    cursor.end()?;
    check_round(&round)?;
    Ok(round)
}

/// The rules part of a chain record: the set change's part and the record of the last advance.
pub type ChainRules = (SetChangeState, LastAdvance);

/// The tip's record: the tip, the missed slots and the digest of the state at the tip, the tally's
/// part when `tally` is given (a tip at or above the lift) and the rules part after it when `rules`
/// is given (a tip at or above the lift of a chain that enforces finality).
pub fn encode_chain(
    tip: &Tip,
    missed: &[MissedSlot],
    digest: &[u8; 32],
    tally: Option<&Tally>,
    rules: Option<ChainRules>,
) -> Result<Vec<u8>, PersistError> {
    let mut writer = begin();
    put_tip(&mut writer, tip);
    put_missed(&mut writer, missed)?;
    writer.bytes(digest);
    if let Some(tally) = tally {
        writer.bytes(&tally.chain_part());
    }
    if let Some((set_change, stall)) = rules {
        writer.bytes(&encode_chain_part(&set_change, stall));
    }
    Ok(writer.into_vec())
}

/// The tip's record of `state`, with the digest of the state and, from the lift, the tally part and
/// on a chain that enforces finality the rules part.
pub fn chain_record(state: &State) -> Result<Vec<u8>, PersistError> {
    let digest = digest::csd2(state)?;
    let lifted = state.height() > tally_glue::ANCHOR;
    let tally = state.tally().filter(|_| lifted);
    let rules =
        (state.rules().filter(|_| lifted)).map(|rules| (*rules.set_change(), rules.stall().last()));
    encode_chain(
        state.tip(),
        state.missed(),
        &digest.height_digest,
        tally,
        rules,
    )
}

/// What the tip's record holds: the tip, the missed slots, the stored digest, at or above the lift
/// the tally and, on a chain that enforces finality, the rules part.
pub type ChainRecord = (
    Tip,
    Vec<MissedSlot>,
    [u8; 32],
    Option<Tally>,
    Option<ChainRules>,
);

/// The tip's record of a chain with the forms `forms`.
pub fn decode_chain(record: &[u8], forms: &StoreForms) -> Result<ChainRecord, PersistError> {
    let mut cursor = Cursor::format(record)?;
    let tip = read_tip(&mut cursor)?;
    let missed = read_missed(&mut cursor)?;
    let digest = cursor.array32()?;
    let finality = forms.finality.as_ref();
    let rest = cursor.reader.rest();
    let (tally, rules) = match finality.filter(|_| tally_glue::lifted(finality, tip.height)) {
        Some(params) => {
            let (tally, rest) = Tally::from_chain_part_prefix(params, rest, tip.height)
                .map_err(|refused| malformed(refused.0))?;
            let rules = match forms.rules_at(tip.height) {
                Some(_) => Some(decode_chain_part(rest, tip.height)),
                None => cursor_end(rest).map(|()| None)?,
            };
            let rules = rules.transpose().map_err(|refused| malformed(refused.0))?;
            (Some(tally), rules)
        }
        None => {
            cursor.end()?;
            (None, None)
        }
    };
    Ok((tip, missed, digest, tally, rules))
}

/// Refuses bytes left over after the last part of a record.
fn cursor_end(rest: &[u8]) -> Result<(), PersistError> {
    if rest.is_empty() {
        Ok(())
    } else {
        Err(malformed("bytes left over"))
    }
}

// ---- the whole state -----------------------------------------------------------------------------

/// Every record of `state`.
pub fn export_records(state: &State) -> Result<StateRecords, PersistError> {
    let ledger = state.ledger();
    let mut records = StateRecords::default();
    for (address, account) in ledger.accounts().iter() {
        if account.exists() {
            records.accounts.push((*address, encode_account(account)?));
        }
    }
    for record in ledger.validators().iter() {
        let bytes = validator_record(record, state.rules())?;
        records.validators.push((record.account, bytes));
    }
    // The replaced consensus keys of every key history, by key id, for the key-index tails.
    let replaced: BTreeMap<KeyId, &KeyEntry> = (state.rules().into_iter())
        .flat_map(|rules| rules.penalties().histories())
        .flat_map(|(_, history)| &history.entries)
        .map(|entry| (entry.key.key_id(), entry))
        .collect();
    for (key, memberships) in ledger.key_index().iter() {
        if !memberships.is_empty() {
            let tail = state.rules().map(|_| replaced.get(key).copied());
            records
                .key_index
                .push((*key, key_record_with(memberships, tail)?));
        }
    }
    for (name, record) in ledger.names().iter() {
        records
            .names
            .push((name.as_bytes().to_vec(), encode_name_record(record)));
    }
    records.supply = encode_supply(ledger.supply())?;
    records.round = encode_round(state.round())?;
    records.chain = chain_record(state)?;
    Ok(records)
}

/// The records of the asset layer of `state`: empty for a state without it.
pub fn export_layers(state: &State) -> LayerRecords {
    let ledger = state.ledger();
    let mut layers = LayerRecords {
        marker: encode_layers(&LayerMarker {
            assets_since: ledger.assets().map(AssetRegistry::since),
            escrow_since: ledger.escrow().map(Escrow::since),
        }),
        assets: Vec::new(),
        escrow: Vec::new(),
    };
    if let Some(registry) = ledger.assets() {
        for (id, record) in registry.iter() {
            layers.assets.push((*id, encode_asset_record(record)));
        }
    }
    if let Some(escrow) = ledger.escrow() {
        for (id, entry) in escrow.iter() {
            layers
                .escrow
                .push((*id.as_bytes(), encode_escrow_record(entry)));
        }
    }
    layers
}

/// Load `ledger` from the account, validator, key-index and name records of a chain with the forms
/// `forms`; on a chain that enforces finality, the book of the penalties their tails hold.
fn load_ledger(
    ledger: &mut Ledger,
    records: &StateRecords,
    layers: &LayerRecords,
    forms: &StoreForms,
) -> Result<Option<PenaltyBook>, PersistError> {
    let parts = ledger.parts_mut();
    *parts.supply = decode_supply(&records.supply)?;
    let marker = decode_layers(&layers.marker)?;
    match marker.assets_since {
        Some(since) => {
            let mut registry = AssetRegistry::new(since);
            let mut previous = None;
            for (id, bytes) in &layers.assets {
                ascending(&mut previous, *id, "asset records are out of order")?;
                registry.register_native(decode_asset_record(*id, bytes)?)?;
            }
            *parts.assets = Some(registry);
        }
        None if !layers.assets.is_empty() => {
            return Err(malformed(
                "asset records of a state without the asset layer",
            ));
        }
        None => {}
    }
    match marker.escrow_since {
        Some(since) => {
            let mut escrow = Escrow::new(since);
            let mut previous = None;
            for (id, bytes) in &layers.escrow {
                ascending(&mut previous, *id, "escrow records are out of order")?;
                let entry = decode_escrow_record(bytes)?;
                escrow
                    .open(EscrowId::from_bytes(*id), entry)
                    .map_err(StateError::from)?;
            }
            *parts.escrow = Some(escrow);
        }
        None if !layers.escrow.is_empty() => {
            return Err(malformed("escrow records of a state without the escrow"));
        }
        None => {}
    }
    let mut previous = None;
    for (address, bytes) in &records.accounts {
        ascending(&mut previous, *address, "account records are out of order")?;
        let account = decode_account(*address, bytes)?;
        parts.vote_weights.account_changed(None, Some(&account))?;
        parts.accounts.put(account)?;
    }
    let (mut delta, mut since, mut replaced) = (PenaltyDelta::default(), Vec::new(), Vec::new());
    let mut previous = None;
    for (account, bytes) in &records.validators {
        ascending(
            &mut previous,
            *account,
            "validator records are out of order",
        )?;
        let mut cursor = Cursor::format(bytes)?;
        parts.validators.put(read_validator(&mut cursor, *account)?);
        if let Some(params) = &forms.rules {
            let (since_round, penalty) = read_validator_tail(&mut cursor, params)?;
            for (record, pair) in penalty
                .iter()
                .flat_map(|(r, p)| p.iter().map(move |p| (r, p)))
            {
                delta.record(*account, *pair, *record);
            }
            since.push((*account, since_round));
        }
        cursor.end()?;
    }
    let mut previous = None;
    for (key, bytes) in &records.key_index {
        ascending(&mut previous, *key, "key-index records are out of order")?;
        let mut cursor = Cursor::format(bytes)?;
        let memberships = read_memberships(&mut cursor)?;
        if forms.rules.is_some() {
            replaced.extend(read_key_tail(&mut cursor, key, &memberships)?);
        }
        cursor.end()?;
        for membership in memberships {
            parts.key_index.add(*key, membership);
        }
    }
    let mut previous: Option<&[u8]> = None;
    for (name, bytes) in &records.names {
        ascending(
            &mut previous,
            name.as_slice(),
            "name records are out of order",
        )?;
        let name = Name::from_bytes(name).map_err(|_| malformed("a name key is not a name"))?;
        parts.names.set(name, Some(decode_name_record(bytes)?));
    }
    if forms.rules.is_none() {
        return Ok(None);
    }
    // The key history of each validator: its replaced keys follow on up to its current key.
    let mut by_holder: BTreeMap<Address, Vec<KeyEntry>> = BTreeMap::new();
    for (holder, entry) in replaced {
        by_holder.entry(holder).or_default().push(entry);
    }
    for (account, since_round) in since {
        let entries = by_holder.remove(&account).unwrap_or_default();
        delta.set_history(account, history_of(since_round, entries)?);
    }
    if !by_holder.is_empty() {
        return Err(malformed("a replaced key's holder is not a validator"));
    }
    let mut book = PenaltyBook::default();
    book.apply(delta);
    Ok(Some(book))
}

/// The state the records make, after the checks of the module documentation, on a chain with the
/// forms `forms`. On a chain that enforces finality the rules state is the chain record's rules part
/// (at the genesis tip, the one at the lift: sequence 0, nothing pending, the stall record `(1, 1)`)
/// with the book of the penalties that the tails of the validator and key-index records hold.
///
/// The state is built outside any undo scope and with an empty journal: a node that starts from
/// records has the undo records of the last blocks put back from the store, or replays them. From
/// the lift the tally is the chain record's; at the genesis block it is anchored on the round. The
/// digest check covers it, and the rules state.
pub fn import_records(records: &StateRecords, forms: &StoreForms) -> Result<State, PersistError> {
    import_records_with(records, &LayerRecords::default(), forms)
}

/// [`import_records`] for a store that also holds the records of the asset layer: the marker and the
/// asset records are read, the layer's checks are made (every counter has its record and every record
/// its counters, every balance names a registered asset, the invariant holds), and the digest of the
/// state, the layer's sections included, equals the one stored beside the tip.
pub fn import_records_with(
    records: &StateRecords,
    layers: &LayerRecords,
    forms: &StoreForms,
) -> Result<State, PersistError> {
    let (tip, missed, stored_digest, tally, rules_part) = decode_chain(&records.chain, forms)?;
    let finality = forms.finality.as_ref();
    let round = decode_round(&records.round)?;
    let mut ledger = Ledger::new();
    let book = load_ledger(&mut ledger, records, layers, forms)?;
    let tally = match (finality, tally) {
        (Some(params), None) => Some(tally_glue::anchor_with(params, &round)?),
        (_, tally) => tally,
    };
    let rules = match (forms.rules, book) {
        (Some(params), Some(book)) => {
            let anchor = LastAdvance::at_anchor(tally_glue::ANCHOR, tally_glue::ANCHOR);
            let (set_change, last) = rules_part.unwrap_or((SetChangeState::default(), anchor));
            let finalized = tally.as_ref().map(Tally::finalized_height);
            if (last.height == tally_glue::ANCHOR && last.round != 1)
                || finalized.is_some_and(|f| f >= last.height && (f, last.height) != (1, 1))
            {
                return Err(malformed(
                    "the record of the last advance does not fit the tally",
                ));
            }
            Some(RulesState::from_parts(params, set_change, last, book))
        }
        _ => None,
    };
    let state = State::from_parts(ledger, round, missed, tip, tally).with_rules(rules);
    state.check()?;
    if digest::csd2(&state)?.height_digest != stored_digest {
        return Err(PersistError::DigestMismatch);
    }
    Ok(state)
}

// ---- the undo record of a block ------------------------------------------------------------------

/// One log of an undo record: its images, and `supply` as the image of the whole supply the base
/// record holds (form 1).
fn put_log(
    writer: &mut Writer,
    log: &UndoLog,
    supply: Option<&SupplyLedger>,
) -> Result<(), PersistError> {
    writer.u32_le(count(log.account_images().len())?);
    for (address, image) in log.account_images() {
        writer.bytes(address.as_bytes());
        put_option(writer, image.as_ref(), put_account)?;
    }
    writer.u32_le(count(log.validator_images().len())?);
    for (account, image) in log.validator_images() {
        writer.bytes(account.as_bytes());
        put_option(writer, image.as_ref(), put_validator)?;
    }
    writer.u32_le(count(log.membership_images().len())?);
    for (key, image) in log.membership_images() {
        writer.bytes(&key.0);
        put_option(
            writer,
            image.as_ref().filter(|memberships| !memberships.is_empty()),
            put_memberships,
        )?;
    }
    writer.u32_le(count(log.name_images().len())?);
    for (name, image) in log.name_images() {
        put_name(writer, Some(name));
        put_option(writer, image.as_ref(), |writer, record| {
            put_name_record(writer, record);
            Ok(())
        })?;
    }
    put_option(writer, supply, put_supply)
}

fn read_log(cursor: &mut Cursor<'_>) -> Result<UndoLog, PersistError> {
    let accounts = read_images(
        cursor,
        "account images are out of order",
        Cursor::address,
        |cursor, address| read_account(cursor, *address),
    )?;
    let validators = read_images(
        cursor,
        "validator images are out of order",
        Cursor::address,
        |cursor, account| read_validator(cursor, *account),
    )?;
    let memberships = read_images(
        cursor,
        "membership images are out of order",
        |cursor| Ok(KeyId(cursor.array32()?)),
        |cursor, _| read_memberships(cursor),
    )?;
    let names = read_images(
        cursor,
        "name images are out of order",
        Cursor::name,
        |cursor, _| read_name_record(cursor),
    )?;
    let supply = match cursor.optional(read_supply)? {
        Some(image) => SupplyImage::Full(image),
        None => SupplyImage::None,
    };
    Ok(UndoLog::from_images(
        accounts,
        validators,
        memberships,
        names,
        supply,
    ))
}

/// How the supply images of a block's logs are held, and the images of the base record.
///
/// A block from the asset layer's first block on, whose logs hold touched counters (what a live log
/// holds), is written in form 2 (`true`): the base record holds no supply image, and the counters are
/// in the layer part. A block whose logs hold whole images (read back from a record of form 1) is
/// written back in form 1 (`false`) with those images, the same bytes. A block before the layer is
/// written in the base record's form: the supply is ROOT alone there, so a log's image is its ROOT
/// counters. A record that mixes the two kinds of image is refused.
pub(crate) fn base_supply_images(
    logs: &[&UndoLog],
    layers: bool,
) -> Result<(bool, Vec<Option<SupplyLedger>>), PersistError> {
    let mut images: Vec<Option<SupplyLedger>> = logs.iter().map(|_| None).collect();
    let live = logs
        .iter()
        .any(|log| matches!(log.supply_images(), SupplyImage::Counters(_)));
    let stored = logs
        .iter()
        .any(|log| matches!(log.supply_images(), SupplyImage::Full(_)));
    if live && stored {
        return Err(malformed("a record mixes whole and touched supply images"));
    }
    if layers && !stored {
        return Ok((true, images));
    }
    for (image, log) in images.iter_mut().zip(logs) {
        match log.supply_images() {
            SupplyImage::None => {}
            SupplyImage::Full(full) => *image = Some(full.clone()),
            SupplyImage::Counters(touched) => {
                let root = match touched.iter().collect::<Vec<_>>().as_slice() {
                    [(asset, Some(counters))] if asset.is_root() => *counters,
                    _ => {
                        return Err(malformed(
                            "a block before the asset layer touched a counter but ROOT's",
                        ));
                    }
                };
                *image = Some(SupplyLedger::from_counters([(AssetId::ROOT, root)])?);
            }
        }
    }
    Ok((false, images))
}

/// The stored undo record of one block.
pub fn encode_block_undo(undo: &BlockUndo) -> Result<Vec<u8>, PersistError> {
    let logs: Vec<&UndoLog> = undo
        .transactions
        .iter()
        .chain([&undo.payout])
        .chain(undo.round_start.as_ref())
        .collect();
    let (counters, images) = base_supply_images(&logs, undo.layers)?;
    let image_at = |at: usize| images.get(at).and_then(Option::as_ref);
    let mut writer = begin();
    writer.bytes(undo.block.as_bytes());
    put_tip(&mut writer, &undo.tip);
    put_round(&mut writer, &undo.round)?;
    put_missed(&mut writer, &undo.missed)?;
    writer.u32_le(count(undo.transactions.len())?);
    for (at, log) in undo.transactions.iter().enumerate() {
        put_log(&mut writer, log, image_at(at))?;
    }
    let payout_at = undo.transactions.len();
    put_log(&mut writer, &undo.payout, image_at(payout_at))?;
    put_option(&mut writer, undo.round_start.as_ref(), |writer, log| {
        put_log(writer, log, image_at(payout_at.saturating_add(1)))
    })?;
    let mut bytes = writer.into_vec();
    if let Some(part) = &undo.tally {
        part.encode(&mut bytes);
    }
    if let Some(part) = &undo.rules {
        part.encode(&mut bytes);
    }
    if undo.layers {
        let mut part = Writer::new();
        part.u8(if counters {
            LAYER_PART_FORM_COUNTERS
        } else {
            LAYER_PART_FORM
        });
        for log in &logs {
            put_layer_images(&mut part, log, counters)?;
        }
        let part = part.into_vec();
        let length = count(part.len())?;
        bytes.extend_from_slice(&part);
        bytes.extend_from_slice(&length.to_le_bytes());
    }
    Ok(bytes)
}

/// The undo record of the block at `height` from its stored bytes, on a chain with the forms
/// `forms`. A record at or above the lift ends with the tally part, and on a chain that enforces
/// finality with the rules part after it, each read with the reader's checks of
/// `docs/spec/state.md`; any other record ends after its round-start log. The tally part is read
/// in form 1 only: the record of a block that applied a recovery record is read by
/// [`decode_block_undo_at`], which is told the round of its block.
pub fn decode_block_undo(
    record: &[u8],
    height: u32,
    forms: &StoreForms,
) -> Result<BlockUndo, PersistError> {
    decode_undo(record, height, forms, None)
}

/// [`decode_block_undo`] for the block at `height` whose round is `block_round` (the round of the
/// state standing at the block): on a chain that enforces finality the tally part may be of form
/// 2, the undo of a recovery record's re-anchor, and the reader refuses that form at a block that
/// opened no round (the record's own round, the one before the block, is `block_round`).
pub fn decode_block_undo_at(
    record: &[u8],
    height: u32,
    forms: &StoreForms,
    block_round: u32,
) -> Result<BlockUndo, PersistError> {
    decode_undo(record, height, forms, Some(block_round))
}

fn decode_undo(
    record: &[u8],
    height: u32,
    forms: &StoreForms,
    block_round: Option<u32>,
) -> Result<BlockUndo, PersistError> {
    let finality = forms.finality.as_ref();
    let layers = forms.assets_from.is_some_and(|from| height >= from);
    let (record, layer_part) = match layers {
        true => {
            let (rest, tail) = record
                .split_last_chunk::<4>()
                .ok_or_else(|| malformed("the undo record has no layer part"))?;
            let length = usize::try_from(u32::from_le_bytes(*tail))
                .map_err(|_| malformed("the layer part is longer than the record"))?;
            let at = rest
                .len()
                .checked_sub(length)
                .ok_or_else(|| malformed("the layer part is longer than the record"))?;
            let (body, part) = rest.split_at(at);
            (body, Some(part))
        }
        false => (record, None),
    };
    let mut cursor = Cursor::format(record)?;
    let block = BlockId::from_bytes(cursor.array32()?);
    let tip = read_tip(&mut cursor)?;
    let round = read_round(&mut cursor)?;
    check_round(&round)?;
    let missed = read_missed(&mut cursor)?;
    let mut transactions = Vec::new();
    for _ in 0..cursor.u32()? {
        transactions.push(read_log(&mut cursor)?);
    }
    let payout = read_log(&mut cursor)?;
    let round_start = cursor.optional(read_log)?;
    let mut rules = None;
    let tally = match finality.filter(|_| tally_glue::lifted(finality, height)) {
        Some(params) => {
            if tip.height.checked_add(1) != Some(height) {
                return Err(malformed(
                    "the undo record is not of the block at its height",
                ));
            }
            // Form 2 (the undo of a recovery record's re-anchor) only on a chain that enforces
            // finality, the only chain a record applies on, at a block that opened a round, and
            // only for a reader that was told the block's round.
            let reanchor = block_round.is_some() && forms.rules_at(height).is_some();
            let opened = block_round.is_some_and(|at| at != round.number());
            let (part, rest) = BlockTallyUndo::decode_prefix_in(
                cursor.reader.rest(),
                height,
                params,
                reanchor,
                opened,
            )
            .map_err(|refused| malformed(refused.0))?;
            rules = match forms.rules_at(height) {
                Some(rules) => Some(
                    RulesUndoPart::decode(rest, height, rules)
                        .map_err(|refused| malformed(refused.0))?,
                ),
                None => cursor_end(rest).map(|()| None)?,
            };
            Some(part)
        }
        None => {
            cursor.end()?;
            None
        }
    };
    let (mut transactions, mut payout, mut round_start) = (transactions, payout, round_start);
    if !layers {
        // Before the asset layer the supply is ROOT alone: an image of it is ROOT's counters, which
        // is what a live log holds (and writes back as the same bytes).
        for log in &mut transactions {
            *log = std::mem::take(log).with_root_only_supply();
        }
        payout = std::mem::take(&mut payout).with_root_only_supply();
        round_start = round_start.map(UndoLog::with_root_only_supply);
    }
    if let Some(part) = layer_part {
        let mut cursor = Cursor::new(part);
        let form = cursor.u8()?;
        if form != LAYER_PART_FORM && form != LAYER_PART_FORM_COUNTERS {
            return Err(malformed(
                "the layer part is of a form this reader does not know",
            ));
        }
        let mut layered = |log: &mut UndoLog| -> Result<(), PersistError> {
            let (assets, escrow, supply) = read_layer_images(&mut cursor, form)?;
            if form == LAYER_PART_FORM_COUNTERS && log.supply_images().is_some() {
                return Err(malformed(
                    "form 2 keeps the supply images in the layer part, not in the base record",
                ));
            }
            *log = std::mem::take(log).with_layer_images(assets, escrow, supply);
            Ok(())
        };
        for log in &mut transactions {
            layered(log)?;
        }
        layered(&mut payout)?;
        if let Some(log) = round_start.as_mut() {
            layered(log)?;
        }
        cursor.end()?;
    }
    Ok(BlockUndo {
        transactions,
        payout,
        round_start,
        round,
        missed,
        tip,
        block,
        tally,
        rules,
        layers,
    })
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::testkit::{Rng, address, example_key, name, random_state, tip};

    fn account() -> Account {
        let mut account = Account::empty(address(1));
        account.set_nonce(5);
        account
            .credit(AssetId::ROOT, Amount::new(100))
            .expect("credit");
        account
            .credit(AssetId::from_bytes([7; 32]), Amount::new(3))
            .expect("credit");
        account.set_auth(AuthRecord::KeyAndSecond {
            account: example_key("a"),
            second: example_key("b"),
        });
        account.set_name(Some(name("alice")));
        account.set_vote(Some(vec![
            VoteEntry {
                validator: name("bob"),
                basis_points: 4000,
            },
            VoteEntry {
                validator: name("carol"),
                basis_points: 6000,
            },
        ]));
        account
    }

    #[test]
    fn an_account_record_reads_back_and_the_format_is_first() {
        let bytes = encode_account(&account()).expect("encode");
        assert_eq!(&bytes[..2], &RECORD_FORMAT.to_le_bytes());
        assert_eq!(
            decode_account(address(1), &bytes).expect("decode"),
            account()
        );
    }

    #[test]
    fn votes_and_terms_out_of_range_are_refused_when_written() {
        let mut broken = account();
        broken.set_vote(Some(vec![VoteEntry {
            validator: name("bob"),
            basis_points: 9_999,
        }]));
        assert_eq!(
            encode_account(&broken).err(),
            Some(PersistError::Malformed(
                "a vote does not sum to 10,000 basis points"
            ))
        );
        broken.set_vote(Some(vec![
            VoteEntry {
                validator: name("bob"),
                basis_points: 0,
            },
            VoteEntry {
                validator: name("carol"),
                basis_points: 10_000,
            },
        ]));
        assert_eq!(
            encode_account(&broken).err(),
            Some(PersistError::Malformed("a vote entry is 0 basis points"))
        );
        let mut rng = Rng::new(61);
        let state = random_state(&mut rng, 8);
        let mut validator = state
            .ledger()
            .validators()
            .iter()
            .next()
            .expect("a validator")
            .clone();
        for (share_bp, interval_days) in [(10_001, 1), (5_000, 0), (5_000, 3), (5_000, 8)] {
            validator.terms = Some(ShareTerms {
                share_bp,
                interval_days,
                payout: address(4),
                changed_at: 1,
            });
            assert_eq!(
                encode_validator(&validator).err(),
                Some(PersistError::Malformed(
                    "reward-sharing terms are out of range"
                ))
            );
        }
        validator.terms = Some(ShareTerms {
            share_bp: 10_000,
            interval_days: 7,
            payout: address(4),
            changed_at: 1,
        });
        let bytes = encode_validator(&validator).expect("the largest share, weekly");
        assert_eq!(
            decode_validator(validator.account, &bytes).expect("read"),
            validator
        );
    }

    #[test]
    fn a_stored_round_cannot_hold_a_production_count_of_zero() {
        let round = RoundState::from_parts(
            2,
            vec![address(1)],
            vec![address(1)],
            [(address(1), 0)].into(),
        );
        assert_eq!(
            encode_round(&round).err(),
            Some(PersistError::Malformed("a production count is 0"))
        );
    }

    #[test]
    fn the_chain_record_holds_slots_in_order() {
        let slot = |time: u32, byte: u8| MissedSlot {
            start_time: time,
            account: address(byte),
        };
        let digest = [4u8; 32];
        let good = encode_chain(
            &tip(7, 1, 70),
            &[slot(10, 1), slot(20, 2)],
            &digest,
            None,
            None,
        )
        .expect("encode");
        assert_eq!(
            decode_chain(&good, &StoreForms::tally(None)).expect("decode"),
            (
                tip(7, 1, 70),
                vec![slot(10, 1), slot(20, 2)],
                digest,
                None,
                None
            )
        );
        let unordered = encode_chain(
            &tip(7, 1, 70),
            &[slot(20, 1), slot(10, 2)],
            &digest,
            None,
            None,
        )
        .expect("encode");
        assert_eq!(
            decode_chain(&unordered, &StoreForms::tally(None)),
            Err(PersistError::Malformed("missed slots are out of order"))
        );
        let repeated = encode_chain(
            &tip(7, 1, 70),
            &[slot(10, 1), slot(10, 2)],
            &digest,
            None,
            None,
        )
        .expect("encode");
        assert_eq!(
            decode_chain(&repeated, &StoreForms::tally(None)),
            Err(PersistError::Malformed("missed slots are out of order"))
        );
    }

    #[test]
    fn the_round_record_needs_a_forging_order_that_is_a_permutation_of_the_seats() {
        let round = |seated: &[u8], order: &[u8], produced: &[(u8, u32)]| {
            RoundState::from_parts(
                2,
                seated.iter().map(|b| address(*b)).collect(),
                order.iter().map(|b| address(*b)).collect(),
                produced.iter().map(|(b, n)| (address(*b), *n)).collect(),
            )
        };
        let read = |round: RoundState| decode_round(&encode_round(&round).expect("encode"));
        assert!(read(round(&[1, 2, 3], &[3, 1, 2], &[(2, 1)])).is_ok());
        assert!(read(round(&[], &[], &[])).is_ok());
        for bad in [
            round(&[1, 2], &[1], &[]),
            round(&[1, 2], &[1, 3], &[]),
            round(&[1, 1], &[1, 1], &[]),
            round(&[1, 2], &[2, 1], &[(3, 1)]),
        ] {
            assert!(matches!(read(bad), Err(PersistError::Malformed(_))));
        }
    }

    #[test]
    fn the_supply_record_needs_root_and_its_subtotals() {
        let mut rng = Rng::new(5);
        let state = random_state(&mut rng, 3);
        let bytes = encode_supply(state.ledger().supply()).expect("encode");
        assert_eq!(
            decode_supply(&bytes).expect("decode"),
            state.ledger().supply().clone()
        );
    }

    fn records(seed: u64, size: usize) -> StateRecords {
        let mut rng = Rng::new(seed);
        export_records(&random_state(&mut rng, size)).expect("export")
    }

    #[test]
    fn an_empty_state_is_stored_and_read_back() {
        let state = State::new();
        let records = export_records(&state).expect("export");
        assert!(
            records.accounts.is_empty()
                && records.validators.is_empty()
                && records.key_index.is_empty()
        );
        assert_eq!(
            import_records(&records, &StoreForms::tally(None)).expect("import"),
            state
        );
    }

    #[test]
    fn records_out_of_order_or_repeated_are_refused_on_import() {
        let base = records(21, 10);
        assert!(base.accounts.len() >= 2 && base.key_index.len() >= 2);
        let refused =
            |records: StateRecords| match import_records(&records, &StoreForms::tally(None)) {
                Err(PersistError::Malformed(why)) => why,
                other => panic!("{other:?}"),
            };
        let mut swapped = base.clone();
        swapped.accounts.swap(0, 1);
        assert_eq!(refused(swapped), "account records are out of order");
        let mut repeated = base.clone();
        repeated.accounts[1] = repeated.accounts[0].clone();
        assert_eq!(refused(repeated), "account records are out of order");
        let mut swapped = base.clone();
        swapped.key_index.swap(0, 1);
        assert_eq!(refused(swapped), "key-index records are out of order");
        if base.validators.len() >= 2 {
            let mut swapped = base.clone();
            swapped.validators.swap(0, 1);
            assert_eq!(refused(swapped), "validator records are out of order");
        }
        if base.names.len() >= 2 {
            let mut swapped = base.clone();
            swapped.names.swap(0, 1);
            assert_eq!(refused(swapped), "name records are out of order");
        }
        let mut not_a_name = base.clone();
        not_a_name.names = vec![(
            b"NotAName".to_vec(),
            encode_name_record(&NameRecord {
                holder: address(1),
                registered_at: 1,
                transfer_count: 0,
                last_claim_at: 0,
            }),
        )];
        assert_eq!(refused(not_a_name), "a name key is not a name");
    }

    #[test]
    fn the_stored_digest_is_checked() {
        let base = records(22, 8);
        // A change of a record that no invariant sees: a nonce. The digest does.
        let mut changed = base.clone();
        let (address, bytes) = changed.accounts[0].clone();
        let mut account = decode_account(address, &bytes).expect("decode");
        account.set_nonce(account.nonce() ^ 1);
        changed.accounts[0] = (address, encode_account(&account).expect("encode"));
        assert_eq!(
            import_records(&changed, &StoreForms::tally(None)),
            Err(PersistError::DigestMismatch)
        );
    }

    #[test]
    fn a_change_that_breaks_an_invariant_is_refused_before_the_digest() {
        let base = records(23, 8);
        let mut changed = base.clone();
        let index = changed
            .accounts
            .iter()
            .position(|(address, bytes)| {
                decode_account(*address, bytes)
                    .is_ok_and(|a| a.balance(AssetId::ROOT) != Amount::ZERO)
            })
            .expect("an account with ROOT");
        let (address, bytes) = changed.accounts[index].clone();
        let mut account = decode_account(address, &bytes).expect("decode");
        account
            .credit(AssetId::ROOT, Amount::new(1))
            .expect("credit");
        changed.accounts[index] = (address, encode_account(&account).expect("encode"));
        // The balances no longer add up to what the counters say.
        assert!(matches!(
            import_records(&changed, &StoreForms::tally(None)),
            Err(PersistError::State(_))
        ));
    }

    #[test]
    fn a_record_of_a_name_that_no_account_holds_is_refused() {
        let mut base = records(24, 8);
        base.names.push((
            b"zzzzzzzzz".to_vec(),
            encode_name_record(&NameRecord {
                holder: address(0xEE),
                registered_at: 1,
                transfer_count: 0,
                last_claim_at: 0,
            }),
        ));
        base.names.sort();
        assert!(matches!(
            import_records(&base, &StoreForms::tally(None)),
            Err(PersistError::State(_))
        ));
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
#[allow(clippy::indexing_slicing)]
mod undo_record {
    use super::*;
    use crate::testkit::{Rng, random_parts};

    #[test]
    fn an_undo_record_reads_back() {
        let mut rng = Rng::new(77);
        let parts = random_parts(&mut rng, 6);
        let mut log = UndoLog::new();
        for (address, _) in parts.ledger.accounts().iter().take(3) {
            log.capture_account(parts.ledger.accounts(), address);
        }
        for validator in parts.ledger.validators().iter().take(2) {
            log.capture_validator(parts.ledger.validators(), &validator.account);
        }
        log.capture_supply(parts.ledger.supply(), &AssetId::ROOT);
        let undo = BlockUndo {
            transactions: vec![log.clone(), UndoLog::new()],
            payout: log,
            round_start: Some(UndoLog::new()),
            round: parts.round.clone(),
            missed: parts.missed.clone(),
            tip: parts.tip,
            block: BlockId::from_bytes([9; 32]),
            tally: None,
            rules: None,
            layers: false,
        };
        let bytes = encode_block_undo(&undo).expect("encode");
        let height = parts.tip.height + 1;
        assert_eq!(
            decode_block_undo(&bytes, height, &StoreForms::tally(None)).expect("decode"),
            undo
        );
    }
}
