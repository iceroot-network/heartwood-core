//! The history database's writer: one SQLite file, one writer, and a block's data saved in one
//! commit.
//!
//! [`Index::apply`] saves a block with everything derived from it (transactions, operations, the
//! received table, votes, terms, registrations, the balances it changed, its events) in one
//! transaction; a block is visible to every reader only after that commit. [`Index::revert_to`]
//! takes blocks back, newest first, in one transaction: every derived row above the height goes,
//! and the event logs, which are never rewritten, gain the inverse events. The writer judges
//! nothing about the chain (the node's state rules do); it only refuses a block that does not
//! follow its tip, and a balance that would go below zero.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;

use rusqlite::config::DbConfig;
use rusqlite::{
    Connection, ErrorCode, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use thiserror::Error;

use crate::assets::{LockFact, LockTerms};
use crate::effects::{
    Credit, KeyRow, Op, RegistrationRow, RoundRow, Sign, StatusRow, TermsRow, VoteRow, WeightRow,
};
use crate::schema::{DERIVED, HOLDERS_SCHEMA, HOLDERS_TIP_KEY, SCHEMA, SCHEMA_VERSION};
use crate::sealing::{self, SEALING_HEIGHT};

/// The index shared by the observer on the node thread, the sink and the process around them.
pub type Shared = Arc<Mutex<Index>>;

/// The chain the index is bound to, recorded at its first block (`indexer.md`, section 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainPin {
    /// The chain id.
    pub chain_id: u64,
    /// The genesis block's id.
    pub genesis_hash: [u8; 32],
    /// The ceremony id.
    pub ceremony_id: [u8; 32],
}

/// What the writer could not do.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IndexError {
    /// The configured index has saved a chunk that the primary has yet to commit.
    #[error("waiting for the primary commit")]
    PrimaryPending,
    /// Preserve the scheduler's busy signal when a reader pins the log.
    #[error(transparent)]
    Maintenance(#[from] heartwood_blockchain::sealing::DatabaseError),
    /// SQLite refused.
    #[error("the index database: {0}")]
    Sqlite(String),
    /// SQLite could not read or write the file for now: an I/O error, a full disk, a file that is
    /// locked or cannot be opened, or no memory. A start later may find it in order.
    #[error("the index database: {0}")]
    Storage(String),
    /// SQLite found the file damaged. The text says what the operator does.
    #[error("the index database: {}: check the disk first, then {}", .0, clear("the `indexer` and `database` directories of the data directory"))]
    Damaged(String),
    /// SQLite stopped a read whose time was spent (`reader::READ_BUDGET`): the index is fine and
    /// the same read may succeed later.
    #[error("a read was stopped at its time budget")]
    Interrupted,
    /// The directory of the file could not be made.
    #[error("{}: {detail}", path.display())]
    Directory {
        /// The directory.
        path: PathBuf,
        /// Why.
        detail: String,
    },
    /// The file is not an index of this version.
    #[error("{}: the index file has schema version {found}; this indexer reads {expected}{}", file.display(), way_out(.found, .file, .expected))]
    SchemaVersion {
        /// The index file.
        file: PathBuf,
        /// What the file says.
        found: String,
        /// What this indexer reads.
        expected: u32,
    },
    /// The index is bound to another chain.
    #[error(
        "the index belongs to another chain (genesis {stored}), not the one configured ({configured})"
    )]
    ChainMismatch {
        /// The genesis hash in the file, hex.
        stored: String,
        /// The configured genesis hash, hex.
        configured: String,
    },
    /// A block does not follow the index's tip.
    #[error("block {height} does not follow the indexed tip {tip}")]
    NotNext {
        /// The block's height.
        height: u32,
        /// The indexed tip's height (0 for an empty index).
        tip: u32,
    },
    /// A block's parent is not the indexed tip.
    #[error("block {height} does not chain to the indexed block {parent_height}")]
    NotChained {
        /// The block's height.
        height: u32,
        /// The height of the indexed tip.
        parent_height: u32,
    },
    /// The index and the state disagree about a balance, or a balance would go below zero.
    #[error("reconciliation failed at block {height}: {detail}")]
    Reconciliation {
        /// The block's height.
        height: u32,
        /// What disagrees.
        detail: String,
    },
    /// The file holds a row that is not what this indexer writes.
    #[error("the index holds a malformed row: {0}")]
    Corrupt(String),
}

impl From<rusqlite::Error> for IndexError {
    fn from(error: rusqlite::Error) -> IndexError {
        if error.sqlite_error_code() == Some(rusqlite::ErrorCode::OperationInterrupted) {
            return IndexError::Interrupted;
        }
        if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseCorrupt) {
            return IndexError::Damaged(error.to_string());
        }
        if let Some(
            ErrorCode::SystemIoFailure
            | ErrorCode::DiskFull
            | ErrorCode::DatabaseBusy
            | ErrorCode::DatabaseLocked
            | ErrorCode::CannotOpen
            | ErrorCode::OutOfMemory,
        ) = error.sqlite_error_code()
        {
            return IndexError::Storage(error.to_string());
        }
        IndexError::Sqlite(error.to_string())
    }
}

/// A transaction as the index keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxRecord {
    /// The transaction id.
    pub id: [u8; 32],
    /// The registered group number.
    pub type_group: u32,
    /// The registered type number.
    pub type_id: u16,
    /// The operation's type name.
    pub type_name: &'static str,
    /// The sender.
    pub sender: [u8; 32],
    /// The nonce.
    pub nonce: u64,
    /// The fee.
    pub fee: u128,
    /// The memo.
    pub memo: String,
    /// The length of the whole transaction in bytes.
    pub size: usize,
    /// The whole transaction, witness included.
    pub bytes: Vec<u8>,
    /// Its operations.
    pub operations: Vec<Op>,
}

/// A block as the index keeps it, with everything derived from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRecord {
    /// The height.
    pub height: u32,
    /// The id.
    pub id: [u8; 32],
    /// The header's `previous_block`.
    pub previous: [u8; 32],
    /// Seconds since the network epoch.
    pub timestamp: u32,
    /// The header version.
    pub version: u8,
    /// The producer's account.
    pub producer: [u8; 32],
    /// The block's round.
    pub round: u32,
    /// The length of the payload.
    pub payload_length: u32,
    /// The block's length in bytes.
    pub size: usize,
    /// The sum of the fees.
    pub total_fee: u128,
    /// The block reward.
    pub reward: u128,
    /// The burned part of the fees.
    pub burned_fees: u128,
    /// The producer's payout.
    pub forger_payout: u128,
    /// The payload root.
    pub payload_root: [u8; 32],
    /// The witness root.
    pub witness_root: [u8; 32],
    /// The economic-results hash.
    pub economics_hash: [u8; 32],
    /// The slots missed before the block: start time and scheduled validator.
    pub missed: Vec<(u32, [u8; 32])>,
    /// The transactions in block order.
    pub transactions: Vec<TxRecord>,
    /// The block-level operations.
    pub block_operations: Vec<Op>,
    /// The rows of the received table in table order.
    pub credits: Vec<Credit>,
    /// The votes.
    pub votes: Vec<VoteRow>,
    /// The reward-sharing declarations.
    pub terms: Vec<TermsRow>,
    /// The validator registrations.
    pub registrations: Vec<RegistrationRow>,
    /// The key events of the block's transactions, in order.
    pub keys: Vec<KeyRow>,
    /// The nonces the block's transactions raised for accounts that did not send them.
    pub nonces: Vec<crate::effects::NonceRow>,
    /// The ranking of the round the block started, when it started one (or is the genesis block).
    pub rounds: Vec<RoundRow>,
    /// Status changes at the round opening and in the block's `VALIDATOR_RESIGN` transactions.
    pub statuses: Vec<StatusRow>,
    /// What each voter gave each ranked or seated validator at the snapshot the block started
    /// (empty when the block started no round).
    pub weights: Vec<WeightRow>,
    /// What the block derived for the finality tables, on a network that enforces finality only.
    pub finality: Option<crate::finality::FinalityParts>,
    /// What the block's transactions of the asset group derived: the native assets, locks and swaps
    /// (empty where the asset layer is not in force).
    pub assets: crate::assets::AssetRows,
}

/// The balance of an account in an asset after a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Balance {
    /// The account.
    pub address: [u8; 32],
    /// The asset.
    pub asset: [u8; 32],
    /// The balance after the block.
    pub balance: u128,
}

/// The state of the index as `/indexer/status` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexState {
    /// Synced with the relay.
    Following,
    /// Behind the relay, or the relay not heard yet.
    CatchingUp,
    /// The configured relay is of another chain, or the file is.
    ChainMismatch,
    /// A block was refused by the state rules.
    Halted,
}

impl IndexState {
    /// The state's name in the API.
    pub const fn name(self) -> &'static str {
        match self {
            IndexState::Following => "following",
            IndexState::CatchingUp => "catching_up",
            IndexState::ChainMismatch => "chain_mismatch",
            IndexState::Halted => "halted",
        }
    }
}

/// What the indexer last saw of its relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayTip {
    /// The relay's tip height.
    pub tip_index: u32,
    /// Whether the follower reports itself synced.
    pub synced: bool,
}

/// Why the indexer stopped following.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Halt {
    /// The refusal's code.
    pub code: String,
    /// The height of the block refused, when known.
    pub height: u32,
    /// The refused block's id.
    pub id: [u8; 32],
}

/// The indexed tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tip {
    /// The height.
    pub height: u32,
    /// The id.
    pub id: [u8; 32],
    /// The block's time, seconds since the network epoch.
    pub timestamp: u32,
}

/// What `/indexer/status` reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// The chain the index is bound to.
    pub pin: Option<ChainPin>,
    /// The indexed tip.
    pub tip: Option<Tip>,
    /// The state.
    pub state: IndexState,
    /// The relay progress the follower recorded, cleared on restart and when stale.
    pub relay: Option<RelayTip>,
    /// Why it halted.
    pub halt: Option<Halt>,
    /// The retained range of the event stream: oldest and newest id.
    pub events: Option<(u64, u64)>,
}

/// The index database, with its one writer connection.
#[derive(Debug)]
pub struct Index {
    pub(crate) connection: Connection,
    pub(crate) history: Option<sealing::Maintenance>,
    path: PathBuf,
    /// The newest id of the event stream (0 when it is empty), set after each commit that
    /// changed it: what a waiting stream wakes on.
    newest_event: watch::Sender<u64>,
}

/// How many events of the stream the index keeps (`indexer.md` section 4 requires at least
/// 10,000). The older ones are deleted in the commit that adds newer ones; the ids go on.
pub const EVENT_RETENTION: u64 = 100_000;

pub(crate) fn blob16(value: u128) -> [u8; 16] {
    value.to_be_bytes()
}

pub(crate) fn read16(bytes: &[u8]) -> Result<u128, IndexError> {
    let array: [u8; 16] = bytes
        .try_into()
        .map_err(|_| IndexError::Corrupt("an amount that is not 16 bytes".to_owned()))?;
    Ok(u128::from_be_bytes(array))
}

pub(crate) fn read32(bytes: &[u8]) -> Result<[u8; 32], IndexError> {
    bytes
        .try_into()
        .map_err(|_| IndexError::Corrupt("an id that is not 32 bytes".to_owned()))
}

pub(crate) fn int(value: u32) -> i64 {
    i64::from(value)
}

pub(crate) fn height_of(value: i64) -> Result<u32, IndexError> {
    u32::try_from(value).map_err(|_| IndexError::Corrupt("a height out of range".to_owned()))
}

fn position(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

impl Index {
    /// Open the index at `path`, creating the file, its directory and the schema when the file does
    /// not exist or is empty. A file of another schema version, or one that is not an index, is
    /// refused.
    pub fn open(path: &Path) -> Result<Index, IndexError> {
        Self::open_for(path, SEALING_HEIGHT)
    }

    pub(crate) fn open_for(path: &Path, activation: Option<u32>) -> Result<Index, IndexError> {
        if let Some(height) = activation {
            sealing::primary_first(path, height)?;
        }
        if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|error| IndexError::Directory {
                path: dir.to_path_buf(),
                detail: error.to_string(),
            })?;
        }
        // No URI file names: the path is a path.
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let connection = Connection::open_with_flags(path, flags)?;
        connection.busy_timeout(Duration::from_millis(5000))?;
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
        // A file that is not an index is refused before anything is changed in it, the journal
        // mode included.
        let fresh = empty_index(&connection, path, activation)?;
        if activation.is_some() {
            connection.pragma_update(None, "foreign_keys", true)?;
            if fresh {
                connection.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
            }
        }
        let mode: String =
            connection.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(IndexError::Sqlite(format!(
                "the file cannot use WAL mode (journal mode {mode})"
            )));
        }
        connection.pragma_update(None, "synchronous", "FULL")?;
        connection.pragma_update(None, "mmap_size", 0)?;
        connection.pragma_update(None, "cache_size", -8000)?;
        connection.pragma_update(None, "journal_size_limit", 16 * 1024 * 1024)?;
        let (newest_event, _) = watch::channel(0);
        let mut index = Index {
            connection,
            history: activation.map(sealing::Maintenance::new),
            path: path.to_path_buf(),
            newest_event,
        };
        index.check_schema(activation)?;
        if let Some(activation) = activation {
            sealing::verify(&index.connection, activation)?;
        }
        let newest: Option<i64> =
            (index.connection)
                .query_row("SELECT MAX(id) FROM stream_events", [], |row| row.get(0))?;
        index
            .newest_event
            .send_replace(newest.map_or(0, i64::unsigned_abs));
        Ok(index)
    }

    /// The file the index was opened on: a reader of the stream opens its own connection to it.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A receiver of the newest id of the event stream. It changes only after the commit that
    /// saved the events, so a stream that wakes on it reads data that is saved.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.newest_event.subscribe()
    }

    /// Tell the waiting streams about the newest id, after the commit that saved it.
    fn events_saved(&self, cursor: &Cursor) {
        let newest = cursor.stream.saturating_sub(1);
        let newest = newest.unsigned_abs();
        self.newest_event.send_if_modified(|held| {
            let changed = *held != newest;
            *held = newest;
            changed
        });
    }

    fn check_schema(&mut self, activation: Option<u32>) -> Result<(), IndexError> {
        // Repeat the check under the writer lock before initializing an empty file.
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if empty_index(&transaction, &self.path, activation)? {
            transaction.execute_batch(SCHEMA)?;
            if let Some(activation) = activation {
                sealing::install(&transaction, activation)?;
            } else {
                transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            }
        } else if let Some(activation) = activation {
            sealing::check_height(&transaction, activation)?;
            epoch_of(&transaction)?;
        }
        // The holders table is added to a file that has none and rebuilt where it does not match
        // the tip: a file written by an indexer that does not keep it, or a hand-edited one.
        transaction.execute_batch(HOLDERS_SCHEMA)?;
        if !holders_current(&transaction)? {
            rebuild_holders(&transaction)?;
        }
        // The event stream's epoch (`indexer.md` section 4): chosen once for the file, kept
        // across restarts; SQLite draws it from the system's source of randomness.
        transaction.execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES (?1, randomblob(8))",
            [STREAM_EPOCH_KEY],
        )?;
        // A row that is not 8 bytes is not repaired: the file is refused here, not at a stream.
        epoch_of(&transaction)?;
        transaction.commit()?;
        Ok(())
    }

    /// The file's stream epoch (`indexer.md` section 4): the same for every restart of the file.
    pub fn stream_epoch(&self) -> Result<u64, IndexError> {
        epoch_of(&self.connection)
    }

    fn meta(&self, key: &str) -> Result<Option<Vec<u8>>, IndexError> {
        meta_of(&self.connection, key)
    }

    fn set_meta(&self, key: &str, value: &[u8]) -> Result<(), IndexError> {
        self.set_metas(&[(key, value)])
    }

    /// Set several facts in one commit: they are all there or none is.
    fn set_metas(&self, facts: &[(&str, &[u8])]) -> Result<(), IndexError> {
        let transaction = self.connection.unchecked_transaction()?;
        for (key, value) in facts {
            transaction.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )?;
        }
        Ok(transaction.commit()?)
    }

    fn clear_meta(&self, key: &str) -> Result<(), IndexError> {
        self.connection
            .execute("DELETE FROM meta WHERE key = ?1", [key])?;
        Ok(())
    }

    /// The chain the index is bound to, when it has been bound.
    pub fn pinned(&self) -> Result<Option<ChainPin>, IndexError> {
        pinned_of(&self.connection)
    }

    /// Bind the index to `pin` when it is not bound yet; when it is, refuse another chain (and say
    /// so in the status). The same chain again changes nothing.
    pub fn pin(&mut self, pin: &ChainPin) -> Result<(), IndexError> {
        match self.pinned()? {
            None => {
                let transaction = self
                    .connection
                    .transaction_with_behavior(TransactionBehavior::Immediate)?;
                for (key, value) in [
                    ("chain_id", pin.chain_id.to_be_bytes().to_vec()),
                    ("genesis_hash", pin.genesis_hash.to_vec()),
                    ("ceremony_id", pin.ceremony_id.to_vec()),
                ] {
                    transaction.execute(
                        "INSERT INTO meta (key, value) VALUES (?1, ?2)",
                        params![key, value],
                    )?;
                }
                if self.history.is_some()
                    && transaction.execute(
                        "UPDATE seal_line SET last_id=?1 WHERE singleton=1 AND through=0 AND last_id=zeroblob(32)",
                        [pin.ceremony_id],
                    )? != 1
                {
                    return Err(IndexError::Corrupt("invalid initial index cursor".into()));
                }
                transaction.commit()?;
                Ok(())
            }
            Some(stored) if stored == *pin => self.clear_meta("mismatch"),
            Some(stored) => {
                self.set_meta("mismatch", &pin.genesis_hash)?;
                Err(IndexError::ChainMismatch {
                    stored: hex(&stored.genesis_hash),
                    configured: hex(&pin.genesis_hash),
                })
            }
        }
    }

    /// The lock `id` as the index holds it from the block that opened it (a claim or a refund reads
    /// the asset, the amount and the two accounts of it).
    pub fn lock_fact(&self, id: &[u8; 32]) -> Result<Option<LockFact>, IndexError> {
        let row: Option<crate::assets::LockColumns> = self
            .connection
            .query_row(
                "SELECT asset, amount, sender, recipient FROM locks WHERE id = ?1",
                [id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        row.map(|(asset, amount, sender, recipient)| {
            let amount: [u8; 16] = amount
                .as_slice()
                .try_into()
                .map_err(|_| IndexError::Corrupt("an amount that is not 16 bytes".to_owned()))?;
            Ok(LockFact {
                asset: read32(&asset)?,
                amount: u128::from_be_bytes(amount),
                sender: read32(&sender)?,
                recipient: read32(&recipient)?,
            })
        })
        .transpose()
    }

    /// The newest round whose snapshot the index holds from blocks below `height`, none before
    /// the first block.
    pub fn latest_round(&self, height: u32) -> Result<Option<u32>, IndexError> {
        let round: Option<i64> = self
            .connection
            .query_row(
                "SELECT round FROM snapshot_rounds WHERE height < ?1
             ORDER BY height DESC, round DESC LIMIT 1",
                [int(height)],
                |row| row.get(0),
            )
            .optional()?;
        round
            .map(|round| {
                u32::try_from(round)
                    .map_err(|_| IndexError::Corrupt("a round out of range".to_owned()))
            })
            .transpose()
    }

    /// The indexed tip, none for an empty index.
    pub fn tip(&self) -> Result<Option<Tip>, IndexError> {
        tip_of(&self.connection)
    }

    /// The id of the indexed block at `height`.
    pub fn id_at(&self, height: u32) -> Result<Option<[u8; 32]>, IndexError> {
        id_of(&self.connection, height)
    }

    /// The balance of `address` in `asset` after the block at `height`, from the newest row at or
    /// below it; 0 for an account that never held any.
    pub fn balance_at(
        &self,
        address: &[u8; 32],
        asset: &[u8; 32],
        height: u32,
    ) -> Result<u128, IndexError> {
        balance_before(&self.connection, address, asset, height.saturating_add(1))
    }

    /// Save `block` with everything derived from it in one commit. `verify` sees the balances the
    /// block changed, before the commit: an error from it drops the whole block.
    pub fn apply(
        &mut self,
        block: &BlockRecord,
        verify: impl FnOnce(&[Balance]) -> Result<(), String>,
    ) -> Result<(), IndexError> {
        self.write_block(block, verify, false, None, false)
    }

    /// As [`Index::apply`], but a block the index holds at the same height is dealt with in the
    /// same commit: the same block is kept as it is, another is taken back with everything after
    /// it and replaced, so a failure of the new block leaves the old chain whole.
    pub fn apply_over(
        &mut self,
        block: &BlockRecord,
        verify: impl FnOnce(&[Balance]) -> Result<(), String>,
    ) -> Result<(), IndexError> {
        self.write_block(block, verify, true, None, false)
    }

    pub(crate) fn write_block(
        &mut self,
        block: &BlockRecord,
        verify: impl FnOnce(&[Balance]) -> Result<(), String>,
        replace: bool,
        rules: Option<&heartwood_crypto::transactions::TxRules>,
        sealed: bool,
    ) -> Result<(), IndexError> {
        let split = match &self.history {
            Some(_) if !sealed && block.height > 1 => {
                let fallback;
                let rules = if let Some(rules) = rules {
                    rules
                } else {
                    fallback = heartwood_blockchain::sealing::storage_rules();
                    &fallback
                };
                Some(sealing::split_block(block, rules)?)
            }
            _ => None,
        };
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut cursor = Cursor::load(&transaction)?;
        if replace {
            match id_of(&transaction, block.height)? {
                Some(held) if held == block.id => return Ok(()),
                Some(_) => {
                    if let Some(history) = &self.history {
                        sealing::guard_revert(
                            &transaction,
                            history.activation,
                            block.height.saturating_sub(1),
                        )?;
                    }
                    revert_in(&transaction, block.height.saturating_sub(1), &mut cursor)?;
                }
                None => {}
            }
        }
        let tip = tip_of(&transaction)?;
        let tip_height = tip.map_or(0, |tip| tip.height);
        if tip_height.checked_add(1) != Some(block.height) {
            return Err(IndexError::NotNext {
                height: block.height,
                tip: tip_height,
            });
        }
        if let Some(tip) = tip.filter(|tip| tip.id != block.previous) {
            return Err(IndexError::NotChained {
                height: block.height,
                parent_height: tip.height,
            });
        }
        insert_block(&transaction, block, split.as_ref())?;
        if sealed {
            let history = self
                .history
                .as_ref()
                .ok_or_else(|| IndexError::Corrupt("no history configuration".into()))?;
            sealing::write_replayed(&transaction, history.activation, block)?;
        }
        let balances = insert_balances(&transaction, block)?;
        set_holders_tip(&transaction, Some((block.height, &block.id)))?;
        verify(&balances).map_err(|detail| IndexError::Reconciliation {
            height: block.height,
            detail,
        })?;
        insert_applied_events(&transaction, block, &mut cursor)?;
        insert_finalized_events(&transaction, block, &mut cursor)?;
        prune_stream(&transaction, &cursor)?;
        transaction.commit()?;
        self.events_saved(&cursor);
        Ok(())
    }

    /// Take the blocks above `height` back, newest first, in one commit; the number taken back.
    pub fn revert_to(&mut self, height: u32) -> Result<u32, IndexError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut cursor = Cursor::load(&transaction)?;
        if let Some(history) = &self.history {
            sealing::guard_revert(&transaction, history.activation, height)?;
        }
        let removed = revert_in(&transaction, height, &mut cursor)?;
        if removed == 0 {
            return Ok(0);
        }
        prune_stream(&transaction, &cursor)?;
        transaction.commit()?;
        self.events_saved(&cursor);
        Ok(removed)
    }

    /// Record what was last heard of the relay.
    pub fn set_relay(&self, tip_index: u32, synced: bool) -> Result<(), IndexError> {
        self.set_metas(&[
            ("relay_tip", &tip_index.to_be_bytes()),
            ("relay_synced", &[u8::from(synced)]),
        ])
    }

    /// Forget progress when starting the follower or losing its configured relay.
    pub fn clear_relay(&self) -> Result<(), IndexError> {
        self.connection.execute(
            "DELETE FROM meta WHERE key IN ('relay_tip', 'relay_synced')",
            [],
        )?;
        Ok(())
    }

    /// Record that the node's state rules refused a block: the indexer stops following.
    pub fn halt(&self, code: &str, height: u32, id: &[u8; 32]) -> Result<(), IndexError> {
        if self.meta("halt_code")?.is_some() {
            return Ok(());
        }
        self.set_metas(&[
            ("halt_code", code.as_bytes()),
            ("halt_height", &height.to_be_bytes()),
            ("halt_id", id),
        ])
    }

    /// Forget a halt (the process starts again from the node's state).
    pub fn clear_halt(&self) -> Result<(), IndexError> {
        let transaction = self.connection.unchecked_transaction()?;
        for key in ["halt_code", "halt_height", "halt_id"] {
            transaction.execute("DELETE FROM meta WHERE key = ?1", [key])?;
        }
        Ok(transaction.commit()?)
    }

    /// What `/indexer/status` reports.
    pub fn status(&self) -> Result<Status, IndexError> {
        status_of(&self.connection)
    }

    /// The number of rows of `table`: for tests and for the process's log line.
    pub fn count(&self, table: &str) -> Result<u64, IndexError> {
        if !DERIVED.contains(&table)
            && !["meta", "block_events", "stream_events", "asset_holders"].contains(&table)
        {
            return Err(IndexError::Sqlite(format!(
                "{table} is not a table of the index"
            )));
        }
        let rows: i64 =
            self.connection
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })?;
        Ok(rows.unsigned_abs())
    }

    /// The connection, for the read side of the routes and the tests.
    pub fn connection(&self) -> &Connection {
        &self.connection
    }
}

impl Drop for Index {
    /// Copy the log's committed pages into the file as the writer closes.
    fn drop(&mut self) {
        let _ = (self.connection).query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()));
    }
}

/// How an operator lets the indexer build its index again: `dirs` are the directories of the index
/// and of its copy of the chain (see [`way_out`]).
fn clear(dirs: &str) -> String {
    format!(
        "stop the indexer, delete {dirs} and nothing else in the data \
         directory (the forger's signing record is kept there), and start it again to index \
         the chain from its relay. Do this only for an indexer whose token is its own: a \
         relay or core of the same token keeps its store in that same database directory, \
         and deleting it deletes that store too"
    )
}

/// What an operator does with an index file of an older schema version: the index is derived data
/// and is not converted. The indexer's own copy of the chain lies beside the file and no longer
/// fits an empty index (the start halts as `behind_store`), so both directories go. The data
/// directory also holds the forger's signing record, which stays: the message names the two
/// directories (`<data>/indexer`, `<data>/database`) and nothing else. The directories do not depend
/// on the role, so a relay or core of the same token keeps its store in that `<data>/database`: the
/// message says that the way out is only for an indexer whose token is its own.
fn way_out(found: &str, file: &Path, expected: &u32) -> String {
    let earlier = found
        .parse()
        .is_ok_and(|version| (1..SCHEMA_VERSION).contains(&version));
    if *expected == sealing::VERSION && !earlier {
        return ": stop the indexer and upgrade its primary database before the index".to_owned();
    }
    match found.parse::<u32>() {
        Ok(version) if (1..SCHEMA_VERSION).contains(&version) => {
            let dirs = match file.parent().filter(|dir| !dir.as_os_str().is_empty()) {
                Some(index) => match index.parent().filter(|dir| !dir.as_os_str().is_empty()) {
                    Some(data) => format!(
                        "{} (the index file) and {} (its copy of the chain)",
                        index.display(),
                        data.join("database").display()
                    ),
                    None => {
                        "the `indexer` and `database` directories of the data directory".to_owned()
                    }
                },
                None => "the `indexer` and `database` directories of the data directory".to_owned(),
            };
            format!(": it is not converted; {}", clear(&dirs))
        }
        Ok(_) => ": it was written by a newer indexer".to_owned(),
        Err(_) => String::new(),
    }
}

/// True for an empty file, false for this version, an error for any other file.
/// Check before selecting WAL mode and again before creating tables.
pub(crate) fn empty_index(
    connection: &Connection,
    file: &Path,
    activation: Option<u32>,
) -> Result<bool, IndexError> {
    let expected = if activation.is_some() {
        sealing::VERSION
    } else {
        SCHEMA_VERSION
    };
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version == i64::from(expected) {
        return Ok(false);
    }
    let found = if version == 0 {
        let objects: i64 =
            connection.query_row("SELECT COUNT(*) FROM sqlite_schema", [], |row| row.get(0))?;
        if objects == 0 {
            return Ok(true);
        }
        "none (the file holds tables of another program)".to_owned()
    } else {
        version.to_string()
    };
    Err(IndexError::SchemaVersion {
        file: file.to_path_buf(),
        found,
        expected,
    })
}

/// The lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// The `meta` key of the stream epoch.
const STREAM_EPOCH_KEY: &str = "stream_epoch";

/// The stream epoch kept in the file's metadata.
pub(crate) fn epoch_of(connection: &Connection) -> Result<u64, IndexError> {
    let bytes = meta_of(connection, STREAM_EPOCH_KEY)?.ok_or_else(|| {
        IndexError::Corrupt(
            "the file has no stream epoch (the indexer has not opened it yet)".to_owned(),
        )
    })?;
    let array: [u8; 8] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| IndexError::Corrupt("a stream epoch that is not 8 bytes".to_owned()))?;
    Ok(u64::from_be_bytes(array))
}

pub(crate) fn meta_of(connection: &Connection, key: &str) -> Result<Option<Vec<u8>>, IndexError> {
    Ok(connection
        .query_row("SELECT value FROM meta WHERE key = ?1", [key], |row| {
            row.get(0)
        })
        .optional()?)
}

pub(crate) fn pinned_of(connection: &Connection) -> Result<Option<ChainPin>, IndexError> {
    let (Some(id), Some(genesis), Some(ceremony)) = (
        meta_of(connection, "chain_id")?,
        meta_of(connection, "genesis_hash")?,
        meta_of(connection, "ceremony_id")?,
    ) else {
        return Ok(None);
    };
    let id: [u8; 8] = id
        .as_slice()
        .try_into()
        .map_err(|_| IndexError::Corrupt("a chain id that is not 8 bytes".to_owned()))?;
    Ok(Some(ChainPin {
        chain_id: u64::from_be_bytes(id),
        genesis_hash: read32(&genesis)?,
        ceremony_id: read32(&ceremony)?,
    }))
}

pub(crate) fn status_of(connection: &Connection) -> Result<Status, IndexError> {
    let tip = tip_of(connection)?;
    let relay = match (
        meta_of(connection, "relay_tip")?,
        meta_of(connection, "relay_synced")?,
    ) {
        (Some(tip), Some(synced)) => {
            let tip: [u8; 4] = tip
                .as_slice()
                .try_into()
                .map_err(|_| IndexError::Corrupt("a relay tip that is not 4 bytes".to_owned()))?;
            Some(RelayTip {
                tip_index: u32::from_be_bytes(tip),
                synced: synced.first() == Some(&1),
            })
        }
        _ => None,
    };
    let halt = match meta_of(connection, "halt_code")? {
        Some(code) => {
            let height: [u8; 4] = meta_of(connection, "halt_height")?
                .and_then(|height| height.as_slice().try_into().ok())
                .unwrap_or([0; 4]);
            let id = meta_of(connection, "halt_id")?
                .and_then(|id| read32(&id).ok())
                .unwrap_or([0; 32]);
            Some(Halt {
                code: String::from_utf8_lossy(&code).into_owned(),
                height: u32::from_be_bytes(height),
                id,
            })
        }
        None => None,
    };
    let state = if halt.is_some() {
        IndexState::Halted
    } else if meta_of(connection, "mismatch")?.is_some() {
        IndexState::ChainMismatch
    } else {
        match (relay, tip) {
            (Some(relay), Some(tip)) if relay.synced && tip.height >= relay.tip_index => {
                IndexState::Following
            }
            _ => IndexState::CatchingUp,
        }
    };
    let events: Option<(Option<i64>, Option<i64>)> = connection
        .query_row("SELECT MIN(id), MAX(id) FROM stream_events", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()?;
    let events = match events {
        Some((Some(oldest), Some(newest))) => Some((oldest.unsigned_abs(), newest.unsigned_abs())),
        _ => None,
    };
    Ok(Status {
        pin: pinned_of(connection)?,
        tip,
        state,
        relay,
        halt,
        events,
    })
}

pub(crate) fn tip_of(connection: &Connection) -> Result<Option<Tip>, IndexError> {
    let row = connection
        .query_row(
            "SELECT height, id, timestamp FROM blocks ORDER BY height DESC LIMIT 1",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?;
    row.map(|(height, id, timestamp)| {
        Ok(Tip {
            height: height_of(height)?,
            id: read32(&id)?,
            timestamp: height_of(timestamp)?,
        })
    })
    .transpose()
}

pub(crate) fn id_of(connection: &Connection, height: u32) -> Result<Option<[u8; 32]>, IndexError> {
    let id: Option<Vec<u8>> = connection
        .query_row(
            "SELECT id FROM blocks WHERE height = ?1",
            [int(height)],
            |row| row.get(0),
        )
        .optional()?;
    id.map(|id| read32(&id)).transpose()
}

/// Take the blocks above `height` back inside `transaction`; the number taken back.
fn revert_in(
    transaction: &Transaction<'_>,
    height: u32,
    cursor: &mut Cursor,
) -> Result<u32, IndexError> {
    let Some(tip) = tip_of(transaction)? else {
        return Ok(0);
    };
    let mut removed = 0_u32;
    let mut at = tip.height;
    while at > height {
        insert_reverted_events(transaction, at, cursor)?;
        removed = removed.saturating_add(1);
        at = at.saturating_sub(1);
    }
    if removed > 0 {
        // The accounts the blocks taken back changed: their holder rows are put back from the
        // balances that stay.
        let touched = {
            let mut statement = transaction
                .prepare("SELECT DISTINCT address, asset FROM balances WHERE height > ?1")?;
            let rows = statement.query_map([int(height)], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        for table in DERIVED {
            // The table names are this file's own constants.
            transaction.execute(
                &format!("DELETE FROM {table} WHERE height > ?1"),
                [int(height)],
            )?;
        }
        for (address, asset) in &touched {
            restore_holder(transaction, address, asset)?;
        }
        let kept = tip_of(transaction)?;
        set_holders_tip(transaction, kept.as_ref().map(|tip| (tip.height, &tip.id)))?;
    }
    Ok(removed)
}

/// The next ids of the two event logs, read once per commit and counted in memory.
struct Cursor {
    block_events: i64,
    stream: i64,
}

impl Cursor {
    fn load(transaction: &Transaction<'_>) -> Result<Cursor, IndexError> {
        let next = |sql: &str, first: i64| -> Result<i64, IndexError> {
            let newest: Option<i64> = transaction.query_row(sql, [], |row| row.get(0))?;
            Ok(newest.map_or(first, |newest| newest.saturating_add(1)))
        };
        Ok(Cursor {
            block_events: next("SELECT MAX(sequence) FROM block_events", 0)?,
            stream: next("SELECT MAX(id) FROM stream_events", 1)?,
        })
    }

    fn block_event(&mut self) -> i64 {
        let id = self.block_events;
        self.block_events = id.saturating_add(1);
        id
    }

    fn stream_event(&mut self) -> i64 {
        let id = self.stream;
        self.stream = id.saturating_add(1);
        id
    }
}

/// Delete the stream events older than the retention. The newest id is kept, so the ids go on.
fn prune_stream(transaction: &Transaction<'_>, cursor: &Cursor) -> Result<(), IndexError> {
    let newest = cursor.stream.saturating_sub(1);
    let keep = i64::try_from(EVENT_RETENTION).unwrap_or(i64::MAX);
    let oldest_kept = newest.saturating_sub(keep).saturating_add(1);
    if oldest_kept > 1 {
        transaction.execute("DELETE FROM stream_events WHERE id < ?1", [oldest_kept])?;
    }
    Ok(())
}

fn balance_before(
    connection: &Connection,
    address: &[u8; 32],
    asset: &[u8; 32],
    below: u32,
) -> Result<u128, IndexError> {
    let row: Option<Vec<u8>> = connection
        .query_row(
            "SELECT balance FROM balances WHERE address = ?1 AND asset = ?2 AND height < ?3
             ORDER BY height DESC LIMIT 1",
            params![address.as_slice(), asset.as_slice(), int(below)],
            |row| row.get(0),
        )
        .optional()?;
    row.map_or(Ok(0), |bytes| read16(&bytes))
}

fn insert_block(
    transaction: &Transaction<'_>,
    block: &BlockRecord,
    split: Option<&heartwood_blockchain::sealing::Split>,
) -> Result<(), IndexError> {
    let transactions = position(block.transactions.len());
    transaction.execute(
        "INSERT INTO blocks (height, id, previous, timestamp, version, producer, round,
            transactions, payload_length, size, total_fee, reward, burned_fees, forger_payout,
            payload_root, witness_root, economics_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        params![
            int(block.height),
            block.id.as_slice(),
            block.previous.as_slice(),
            int(block.timestamp),
            i64::from(block.version),
            block.producer.as_slice(),
            int(block.round),
            transactions,
            int(block.payload_length),
            position(block.size),
            blob16(block.total_fee).as_slice(),
            blob16(block.reward).as_slice(),
            blob16(block.burned_fees).as_slice(),
            blob16(block.forger_payout).as_slice(),
            block.payload_root.as_slice(),
            block.witness_root.as_slice(),
            block.economics_hash.as_slice(),
        ],
    )?;
    for (ordinal, (start, validator)) in block.missed.iter().enumerate() {
        transaction.execute(
            "INSERT INTO missed_slots (height, ordinal, start_time, validator)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                int(block.height),
                position(ordinal),
                int(*start),
                validator.as_slice()
            ],
        )?;
    }
    if let Some(split) = split {
        sealing::write_split(transaction, block.height, split)?;
    }
    for (at, record) in block.transactions.iter().enumerate() {
        let bytes = match split {
            Some(split) => split
                .rows
                .get(at)
                .ok_or_else(|| IndexError::Corrupt("missing permanent row".to_owned()))?,
            None => &record.bytes,
        };
        transaction.execute(
            "INSERT INTO transactions (height, position, id, type_group, type_id, type_name,
                sender, nonce, fee, memo, size, bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                int(block.height),
                position(at),
                record.id.as_slice(),
                int(record.type_group),
                i64::from(record.type_id),
                record.type_name,
                record.sender.as_slice(),
                record.nonce.to_be_bytes().as_slice(),
                blob16(record.fee).as_slice(),
                record.memo,
                position(record.size),
                bytes,
            ],
        )?;
        insert_operations(transaction, block.height, position(at), &record.operations)?;
    }
    insert_operations(
        transaction,
        block.height,
        transactions,
        &block.block_operations,
    )?;
    for (ordinal, credit) in block.credits.iter().enumerate() {
        transaction.execute(
            "INSERT INTO received (height, ordinal, idx, kind, address, sender, asset, amount)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                int(block.height),
                position(ordinal),
                int(credit.index),
                credit.kind,
                credit.address.as_slice(),
                credit.sender.as_ref().map(<[u8; 32]>::as_slice),
                credit.asset.as_slice(),
                blob16(credit.amount).as_slice(),
            ],
        )?;
    }
    for vote in &block.votes {
        transaction.execute(
            "INSERT INTO votes (height, position, voter) VALUES (?1, ?2, ?3)",
            params![int(block.height), int(vote.position), vote.voter.as_slice()],
        )?;
        for (idx, (validator, basis_points)) in vote.entries.iter().enumerate() {
            transaction.execute(
                "INSERT INTO vote_entries (height, position, idx, validator, basis_points)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    int(block.height),
                    int(vote.position),
                    position(idx),
                    validator,
                    i64::from(*basis_points)
                ],
            )?;
        }
    }
    for terms in &block.terms {
        transaction.execute(
            "INSERT INTO share_terms (height, position, validator, timestamp, share_bp,
                interval_days, payout)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                int(block.height),
                int(terms.position),
                terms.validator.as_slice(),
                int(block.timestamp),
                i64::from(terms.share_basis_points),
                i64::from(terms.interval_days),
                terms.payout.as_slice(),
            ],
        )?;
    }
    for registration in &block.registrations {
        transaction.execute(
            "INSERT INTO validator_registrations (height, position, address, name)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                int(block.height),
                int(registration.position),
                registration.address.as_slice(),
                registration.name
            ],
        )?;
    }
    for key in &block.keys {
        // A key a nonce-1 transaction carries is the account's key only when the account had no
        // key event yet (a converted multisig account has one); the rows of this block's earlier
        // transactions are already in the transaction.
        if key.event == "account_key_carried" {
            let known: i64 = transaction.query_row(
                "SELECT COUNT(*) FROM key_events WHERE account = ?1",
                [key.account.as_slice()],
                |row| row.get(0),
            )?;
            if known > 0 {
                continue;
            }
        }
        let members: Option<Vec<u8>> = (key.event == "multisig_registered").then(|| {
            key.members.iter().fold(Vec::new(), |mut out, (id, key)| {
                out.extend_from_slice(id);
                out.extend_from_slice(&u16::try_from(key.len()).unwrap_or(u16::MAX).to_be_bytes());
                out.extend_from_slice(key);
                out
            })
        });
        transaction.execute(
            "INSERT INTO key_events (height, position, ordinal, account, event, key_id, public_key,
                threshold, members)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                int(block.height),
                int(key.position),
                int(key.ordinal),
                key.account.as_slice(),
                key.event,
                key.key_id.as_ref().map(<[u8; 32]>::as_slice),
                key.public_key,
                key.threshold.map(i64::from),
                members,
            ],
        )?;
    }
    for raised in &block.nonces {
        transaction.execute(
            "INSERT INTO account_nonces (height, position, account, nonce) VALUES (?1, ?2, ?3, ?4)",
            params![
                int(block.height),
                int(raised.position),
                raised.account.as_slice(),
                raised.nonce.to_be_bytes().as_slice(),
            ],
        )?;
    }
    crate::snapshots::insert_statuses(transaction, block)?;
    crate::snapshots::insert_rounds(transaction, block)?;
    crate::finality::insert(transaction, block)?;
    insert_assets(transaction, block)?;
    Ok(())
}

/// Save the native assets, the asset history, the locks and their closures and the swaps the block
/// derived (`indexer.md` sections 2.19 to 2.22).
fn insert_assets(transaction: &Transaction<'_>, block: &BlockRecord) -> Result<(), IndexError> {
    let height = int(block.height);
    for asset in &block.assets.assets {
        transaction.execute(
            "INSERT INTO native_assets (asset, height, position, tx_id, creator, symbol, decimals)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                asset.asset.as_slice(),
                height,
                int(asset.position),
                asset.tx_id.as_slice(),
                asset.creator.as_slice(),
                asset.symbol,
                i64::from(asset.decimals),
            ],
        )?;
    }
    for (position, asset) in &block.assets.named {
        transaction.execute(
            "INSERT OR IGNORE INTO asset_transactions (asset, height, position)
             VALUES (?1, ?2, ?3)",
            params![asset.as_slice(), height, int(*position)],
        )?;
    }
    for lock in &block.assets.locks {
        let (kind, slot, hash, expiry) = match lock.terms {
            LockTerms::TimeLock { unlock_slot } => (0_i64, Some(int(unlock_slot)), None, None),
            LockTerms::Htlc {
                hash_lock,
                expiry_height,
            } => (
                1_i64,
                None,
                Some(hash_lock.to_vec()),
                Some(int(expiry_height)),
            ),
        };
        transaction.execute(
            "INSERT INTO locks (id, height, position, tx_id, kind, asset, amount, sender, recipient,
                unlock_slot, hash_lock, expiry_height)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                lock.id.as_slice(),
                height,
                int(lock.position),
                lock.tx_id.as_slice(),
                kind,
                lock.fact.asset.as_slice(),
                blob16(lock.fact.amount).as_slice(),
                lock.fact.sender.as_slice(),
                lock.fact.recipient.as_slice(),
                slot,
                hash,
                expiry,
            ],
        )?;
    }
    for closure in &block.assets.closures {
        transaction.execute(
            "INSERT INTO lock_closures (id, height, position, tx_id, state, secret)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                closure.id.as_slice(),
                height,
                int(closure.position),
                closure.tx_id.as_slice(),
                if closure.refunded { 2_i64 } else { 1_i64 },
                closure.secret.as_ref().map(<[u8; 32]>::as_slice),
            ],
        )?;
    }
    for swap in &block.assets.swaps {
        transaction.execute(
            "INSERT INTO swaps (offer_id, height, position, tx_id, maker, taker, give_asset,
                give_amount, want_asset, want_amount)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                swap.offer_id.as_slice(),
                height,
                int(swap.position),
                swap.tx_id.as_slice(),
                swap.maker.as_slice(),
                swap.taker.as_slice(),
                swap.give_asset.as_slice(),
                blob16(swap.give_amount).as_slice(),
                swap.want_asset.as_slice(),
                blob16(swap.want_amount).as_slice(),
            ],
        )?;
    }
    Ok(())
}

fn insert_operations(
    transaction: &Transaction<'_>,
    height: u32,
    at: i64,
    operations: &[Op],
) -> Result<(), IndexError> {
    for (idx, op) in operations.iter().enumerate() {
        let change = op.change.as_ref();
        transaction.execute(
            "INSERT INTO operations (height, position, idx, type, address, asset, amount, sign,
                related)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                int(height),
                at,
                position(idx),
                op.kind,
                op.address.as_slice(),
                change.map(|change| change.asset.to_vec()),
                change.map(|change| blob16(change.amount).to_vec()),
                change.map(|change| change.sign.stored()),
                op.related.map(int),
            ],
        )?;
    }
    Ok(())
}

/// Save the balance each touched account has after the block, and answer them.
fn insert_balances(
    transaction: &Transaction<'_>,
    block: &BlockRecord,
) -> Result<Vec<Balance>, IndexError> {
    let mut net: BTreeMap<([u8; 32], [u8; 32]), (Wide, Wide)> = BTreeMap::new();
    let all = (block
        .transactions
        .iter()
        .flat_map(|record| &record.operations))
    .chain(&block.block_operations);
    for op in all {
        let Some(change) = &op.change else { continue };
        let entry = net.entry((op.address, change.asset)).or_default();
        let side = match change.sign {
            Sign::Credit => &mut entry.0,
            Sign::Debit => &mut entry.1,
        };
        side.add(change.amount)
            .ok_or_else(|| reconciliation(block.height, "a sum of amounts over 2^256 - 1"))?;
    }
    let mut changed = Vec::with_capacity(net.len());
    for ((address, asset), (credits, debits)) in net {
        let before = balance_before(transaction, &address, &asset, block.height)?;
        // The state applies the operations one after the other, so only the block's net change
        // and the final balance have to fit; the gross sums may pass 2^128 - 1.
        let after = credits
            .net_of(debits)
            .and_then(|change| change.apply_to(before))
            .ok_or_else(|| {
                reconciliation(block.height, "a balance below zero or above 2^128 - 1")
            })?;
        transaction.execute(
            "INSERT INTO balances (address, asset, height, balance) VALUES (?1, ?2, ?3, ?4)",
            params![
                address.as_slice(),
                asset.as_slice(),
                int(block.height),
                blob16(after).as_slice()
            ],
        )?;
        write_holder(transaction, &address, &asset, block.height, after)?;
        changed.push(Balance {
            address,
            asset,
            balance: after,
        });
    }
    Ok(changed)
}

/// Make the holder row of the account `address` for `asset` what the balance `after` says, as of
/// the block at `height`: the row is there while the balance is above zero.
fn write_holder(
    connection: &Connection,
    address: &[u8],
    asset: &[u8],
    height: u32,
    after: u128,
) -> Result<(), IndexError> {
    if after == 0 {
        connection
            .prepare_cached("DELETE FROM asset_holders WHERE asset = ?1 AND address = ?2")?
            .execute(params![asset, address])?;
    } else {
        connection
            .prepare_cached(
                "INSERT INTO asset_holders (asset, address, height, balance)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (asset, address)
                 DO UPDATE SET height = excluded.height, balance = excluded.balance",
            )?
            .execute(params![
                asset,
                address,
                int(height),
                blob16(after).as_slice()
            ])?;
    }
    Ok(())
}

/// Put the holder row of an account back from its newest row of `balances` (after a revert).
fn restore_holder(connection: &Connection, address: &[u8], asset: &[u8]) -> Result<(), IndexError> {
    let newest: Option<(i64, Vec<u8>)> = connection
        .prepare_cached(
            "SELECT height, balance FROM balances WHERE address = ?1 AND asset = ?2
             ORDER BY height DESC LIMIT 1",
        )?
        .query_row(params![address, asset], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()?;
    match newest {
        Some((height, balance)) => write_holder(
            connection,
            address,
            asset,
            height_of(height)?,
            read16(&balance)?,
        ),
        None => write_holder(connection, address, asset, 0, 0),
    }
}

/// Say which block the holders table is exact for (`None`: the index holds no block).
fn set_holders_tip(
    connection: &Connection,
    tip: Option<(u32, &[u8; 32])>,
) -> Result<(), IndexError> {
    match tip {
        Some((height, id)) => {
            let mut value = height.to_be_bytes().to_vec();
            value.extend_from_slice(id);
            connection.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![HOLDERS_TIP_KEY, value],
            )?;
        }
        None => {
            connection.execute("DELETE FROM meta WHERE key = ?1", [HOLDERS_TIP_KEY])?;
        }
    }
    Ok(())
}

/// Whether the holders table is exact for the indexed tip: the file's marker names it.
pub(crate) fn holders_current(connection: &Connection) -> Result<bool, IndexError> {
    let marker = meta_of(connection, HOLDERS_TIP_KEY)?;
    Ok(match tip_of(connection)? {
        Some(tip) => {
            let mut expected = tip.height.to_be_bytes().to_vec();
            expected.extend_from_slice(&tip.id);
            marker.as_deref() == Some(expected.as_slice())
        }
        None => marker.is_none(),
    })
}

/// Make the holders table what the balances at the indexed tip say, and name the tip; the number
/// of rows. One pass over `balances`, only when the table does not match the tip.
fn rebuild_holders(transaction: &Connection) -> Result<usize, IndexError> {
    transaction.execute("DELETE FROM asset_holders", [])?;
    let rows = transaction.execute(
        "INSERT INTO asset_holders (asset, address, height, balance)
         SELECT b.asset, b.address, b.height, b.balance FROM balances b
         WHERE b.balance != X'00000000000000000000000000000000'
           AND b.height = (SELECT MAX(c.height) FROM balances c
                           WHERE c.address = b.address AND c.asset = b.asset)",
        [],
    )?;
    let tip = tip_of(transaction)?;
    set_holders_tip(transaction, tip.as_ref().map(|tip| (tip.height, &tip.id)))?;
    Ok(rows)
}

/// A sum of amounts of a block: up to 2^256 - 1, so a block's gross credits or debits of one
/// account never overflow even when every amount is near 2^128 - 1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Wide {
    high: u128,
    low: u128,
}

impl Wide {
    fn add(&mut self, amount: u128) -> Option<()> {
        let (low, carry) = self.low.overflowing_add(amount);
        self.high = self.high.checked_add(u128::from(carry))?;
        self.low = low;
        Some(())
    }

    /// `self - other` as a signed change that fits 128 bits of magnitude: a credit surplus
    /// (`true`) or a debit surplus (`false`) with its size.
    fn net_of(self, other: Wide) -> Option<Net> {
        let (larger, smaller, credit) = if self >= other {
            (self, other, true)
        } else {
            (other, self, false)
        };
        let (low, borrow) = larger.low.overflowing_sub(smaller.low);
        let high = larger
            .high
            .checked_sub(smaller.high)?
            .checked_sub(u128::from(borrow))?;
        (high == 0).then_some(Net {
            credit,
            amount: low,
        })
    }
}

impl PartialOrd for Wide {
    fn partial_cmp(&self, other: &Wide) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Wide {
    fn cmp(&self, other: &Wide) -> std::cmp::Ordering {
        (self.high, self.low).cmp(&(other.high, other.low))
    }
}

/// The net change of one account in one asset over a block.
#[derive(Debug, Clone, Copy)]
struct Net {
    credit: bool,
    amount: u128,
}

impl Net {
    fn apply_to(self, before: u128) -> Option<u128> {
        if self.credit {
            before.checked_add(self.amount)
        } else {
            before.checked_sub(self.amount)
        }
    }
}

fn reconciliation(height: u32, detail: &str) -> IndexError {
    IndexError::Reconciliation {
        height,
        detail: detail.to_owned(),
    }
}

fn add_block_event(
    transaction: &Transaction<'_>,
    cursor: &mut Cursor,
    kind: &str,
    height: u32,
    id: &[u8],
) -> Result<(), IndexError> {
    transaction.execute(
        "INSERT INTO block_events (sequence, kind, height, id) VALUES (?1, ?2, ?3, ?4)",
        params![cursor.block_event(), kind, int(height), id],
    )?;
    Ok(())
}

struct StreamEvent<'a> {
    name: &'a str,
    height: u32,
    block_id: &'a [u8],
    timestamp: u32,
    count: Option<i64>,
    transaction: Option<(&'a [u8], i64, &'a str, &'a [u8])>,
}

fn add_stream_event(
    transaction: &Transaction<'_>,
    cursor: &mut Cursor,
    event: &StreamEvent<'_>,
) -> Result<(), IndexError> {
    let id = cursor.stream_event();
    let (tx_id, at, type_name, sender) = match event.transaction {
        Some((tx_id, at, type_name, sender)) => {
            (Some(tx_id), Some(at), Some(type_name), Some(sender))
        }
        None => (None, None, None, None),
    };
    transaction.execute(
        "INSERT INTO stream_events (id, name, height, block_id, timestamp, count, tx_id,
            position, type_name, sender)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            id,
            event.name,
            int(event.height),
            event.block_id,
            int(event.timestamp),
            event.count,
            tx_id,
            at,
            type_name,
            sender
        ],
    )?;
    Ok(())
}

fn insert_applied_events(
    transaction: &Transaction<'_>,
    block: &BlockRecord,
    cursor: &mut Cursor,
) -> Result<(), IndexError> {
    add_block_event(transaction, cursor, "block_added", block.height, &block.id)?;
    add_stream_event(
        transaction,
        cursor,
        &StreamEvent {
            name: "block.applied",
            height: block.height,
            block_id: &block.id,
            timestamp: block.timestamp,
            count: Some(position(block.transactions.len())),
            transaction: None,
        },
    )?;
    for (at, record) in block.transactions.iter().enumerate() {
        add_stream_event(
            transaction,
            cursor,
            &StreamEvent {
                name: "transaction.applied",
                height: block.height,
                block_id: &block.id,
                timestamp: block.timestamp,
                count: None,
                transaction: Some((&record.id, position(at), record.type_name, &record.sender)),
            },
        )?;
    }
    Ok(())
}

/// On a network that enforces finality, `block.finalized` once for each height the tally of `block`
/// holds final and no event of this file named yet, in height order, after the block's applied
/// events (`indexer.md` section 4): the highest height named is kept in the meta table, never
/// lowered (a revert leaves it), so a switch that makes the tally reach a height again sends
/// nothing twice, and the genesis block's event follows its own applied events.
fn insert_finalized_events(
    transaction: &Transaction<'_>,
    block: &BlockRecord,
    cursor: &mut Cursor,
) -> Result<(), IndexError> {
    let Some(parts) = &block.finality else {
        return Ok(());
    };
    let sent =
        match meta_of(transaction, "finalized_sent")? {
            Some(bytes) => u32::from_be_bytes(bytes.as_slice().try_into().map_err(|_| {
                IndexError::Corrupt("a finalized mark that is not 4 bytes".to_owned())
            })?),
            None => 0,
        };
    if parts.finalized <= sent {
        return Ok(());
    }
    for height in sent.saturating_add(1)..=parts.finalized {
        let (id, timestamp): (Vec<u8>, i64) = transaction.query_row(
            "SELECT id, timestamp FROM blocks WHERE height = ?1",
            [int(height)],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let timestamp = u32::try_from(timestamp)
            .map_err(|_| IndexError::Corrupt("a block time out of range".to_owned()))?;
        add_stream_event(
            transaction,
            cursor,
            &StreamEvent {
                name: "block.finalized",
                height,
                block_id: &id,
                timestamp,
                count: None,
                transaction: None,
            },
        )?;
    }
    transaction.execute(
        "INSERT INTO meta (key, value) VALUES ('finalized_sent', ?1)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        [parts.finalized.to_be_bytes().as_slice()],
    )?;
    Ok(())
}

/// The inverse events of the block at `height`: its transactions from the last to the first, then
/// the block.
fn insert_reverted_events(
    transaction: &Transaction<'_>,
    height: u32,
    cursor: &mut Cursor,
) -> Result<(), IndexError> {
    let (id, timestamp, count): (Vec<u8>, i64, i64) = transaction.query_row(
        "SELECT id, timestamp, transactions FROM blocks WHERE height = ?1",
        [int(height)],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    let timestamp = height_of(timestamp)?;
    let mut statement = transaction.prepare(
        "SELECT position, id, type_name, sender FROM transactions WHERE height = ?1
         ORDER BY position DESC",
    )?;
    let rows: Vec<(i64, Vec<u8>, String, Vec<u8>)> = statement
        .query_map([int(height)], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?
        .collect::<Result<_, _>>()?;
    drop(statement);
    for (at, tx_id, type_name, sender) in &rows {
        add_stream_event(
            transaction,
            cursor,
            &StreamEvent {
                name: "transaction.reverted",
                height,
                block_id: &id,
                timestamp,
                count: None,
                transaction: Some((tx_id, *at, type_name, sender)),
            },
        )?;
    }
    add_stream_event(
        transaction,
        cursor,
        &StreamEvent {
            name: "block.reverted",
            height,
            block_id: &id,
            timestamp,
            count: Some(count),
            transaction: None,
        },
    )?;
    add_block_event(transaction, cursor, "block_removed", height, &id)
}
