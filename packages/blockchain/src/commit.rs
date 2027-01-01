//! Committing: a block's rows, the records it changed, its undo record, the round and missed rows
//! and the applied milestone entries, all in one chunk's one transaction.
//!
//! The mapping from the state to the store's rows is here (the store knows no state type):
//! `heartwood_state::persist` encodes the records, `heartwood_database` keeps them. A block's
//! records are not found by comparing two exports of the whole state: the undo record the state
//! keeps for the block names every record the block touched, and only those are written. One
//! SQLite savepoint holds a block's writes, so a block that fails halfway leaves the chunk's other
//! blocks; a chunk that is dropped, or a process that dies before [`ChunkWriter::commit`] returns,
//! leaves none of its blocks.

use std::collections::BTreeSet;

use heartwood_crypto::assets::{EscrowId, TimeLockBounds};
use heartwood_crypto::blocks::{BlockHeader, BlockId, BlockWitness, encode_block_witness};
use heartwood_crypto::managers::SeedbedFeatures;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_database::{
    AssetExitRow, AssetIndexRow, BalanceRow, ChainMeta, ChainRead, ChainRow, ChainWrite, Chunk,
    Database, ESCROW_CLAIMED, ESCROW_HTLC, ESCROW_OPEN, ESCROW_REFUNDED, ESCROW_TIME_LOCK,
    EscrowClose, EscrowIndexRow, FinalityChangeRow, MilestoneEntryRow, MissedRow, ProducerRow,
    RecordWrite, RecoveryRow, RoundKeyRow, RoundRow, Settings, StateWrite, StoredBlock,
    TransactionRow, UndoRow,
};
use heartwood_state::State;
use heartwood_state::accounts::Account;
use heartwood_state::machine::{Applied, JOURNAL_RECORDS};
use heartwood_state::persist::{
    LayerMarker, chain_record, decode_name_record, encode_account, encode_asset_record,
    encode_block_undo, encode_escrow_record, encode_layers, encode_name_record, encode_round,
    encode_supply, export_layers, export_records, key_record, rules_rows, validator_record,
};
use heartwood_state::round_keys::RoundKeyTable;
use heartwood_state::round_state::{MissedSlot, RoundState};
use heartwood_state::undo::{BlockUndo, UndoLog};

use crate::errors::StoreError;

/// The node's store: the one writer connection and the writes of a chunk.
#[derive(Debug)]
pub struct ChainStore {
    database: Database,
    entries: Vec<MilestoneEntryRow>,
    by_slot: bool,
}

impl ChainStore {
    /// Open the store at `settings`.
    pub fn open(settings: &Settings) -> Result<ChainStore, StoreError> {
        Ok(ChainStore {
            database: Database::open(settings)?,
            entries: Vec::new(),
            by_slot: false,
        })
    }

    /// A chain store for an explicitly configured history milestone.
    pub fn open_sealing(settings: &Settings, height: u32) -> Result<Self, StoreError> {
        Ok(Self {
            database: Database::open_sealing(settings, height)?,
            entries: Vec::new(),
            by_slot: false,
        })
    }

    /// The digests of the configured milestone entries: a block whose height an entry starts at
    /// records that entry's digest in its chunk.
    pub fn set_milestone_entries(&mut self, entries: Vec<MilestoneEntryRow>) {
        self.entries = entries;
    }

    /// Whether the chain counts its rounds by slot: the store then keeps the key table of every
    /// round beside the round's seated list, starting with the genesis block's round. A chain by
    /// height keeps none.
    pub fn set_rounds_by_slot(&mut self, by_slot: bool) {
        self.by_slot = by_slot;
    }

    /// The database, for reads.
    pub fn database(&self) -> &Database {
        &self.database
    }

    /// The database, for the writes that are not a chunk of blocks (the identity, a reset).
    pub fn database_mut(&mut self) -> &mut Database {
        &mut self.database
    }

    /// The forms of the stored records of a chain with `milestones`: the finality parameters of
    /// its undo records and the layers its store's marker names (from which block each exists).
    pub fn forms(
        &self,
        milestones: &heartwood_crypto::Milestones,
    ) -> Result<heartwood_state::persist::StoreForms, StoreError> {
        let forms = crate::milestones::store_forms(milestones, self.database())?;
        let marker = self.database.layers_marker()?;
        Ok(forms.with_layers(&marker)?)
    }

    /// Start a chunk of blocks.
    pub fn begin(&mut self) -> Result<ChunkWriter<'_>, StoreError> {
        Ok(ChunkWriter {
            chunk: self.database.begin()?,
            entries: &self.entries,
            by_slot: self.by_slot,
        })
    }
}

/// The block as the store keeps it: the header's columns, the id, the block witness bytes and the
/// transactions with their bytes.
pub fn stored_block(
    header: &BlockHeader,
    id: BlockId,
    witness: &BlockWitness,
    transactions: &[Transaction<Operation>],
) -> Result<StoredBlock, StoreError> {
    Ok(stored_rows(
        header,
        id,
        witness,
        transactions.iter().map(|tx| (tx, tx.bytes())),
    ))
}

// A decoded projection supplies the columns, never the bytes to persist.
pub(crate) fn stored_rows<'a>(
    header: &BlockHeader,
    id: BlockId,
    witness: &BlockWitness,
    transactions: impl Iterator<Item = (&'a Transaction<Operation>, &'a [u8])>,
) -> StoredBlock {
    let witness = encode_block_witness(witness);
    let rows = (0_u32..)
        .zip(transactions)
        .map(|(sequence, (transaction, bytes))| {
            let (type_group, type_id) = transaction.unsigned().operation.type_pair();
            TransactionRow {
                id: transaction.id().0,
                block_height: header.height,
                sequence,
                sender: transaction.unsigned().sender,
                type_group,
                type_id,
                fee: transaction.unsigned().fee,
                bytes: bytes.to_vec(),
            }
        })
        .collect();
    StoredBlock {
        block: heartwood_database::BlockRow {
            height: header.height,
            id: *id.as_bytes(),
            version: header.version,
            timestamp: header.timestamp,
            previous_block: header.previous_block,
            number_of_transactions: header.number_of_transactions,
            total_fee: header.total_fee,
            reward: header.reward,
            payload_length: header.payload_length,
            payload_root: header.payload_root,
            witness_root: header.witness_root,
            economics_hash: header.economics_hash,
            producer: header.producer,
            max_height_previously_forged: header.max_height_previously_forged,
            max_height_prevoted: header.max_height_prevoted,
            validator_set_hash: header.validator_set_hash,
            witness,
        },
        transactions: rows,
    }
}

/// One chunk of blocks being written.
#[derive(Debug)]
pub struct ChunkWriter<'d> {
    chunk: Chunk<'d>,
    entries: &'d [MilestoneEntryRow],
    by_slot: bool,
}

impl ChunkWriter<'_> {
    /// Run `work` in a savepoint of the chunk, given the milestone entries and the by-slot flag,
    /// and keep what it wrote.
    fn within(
        &mut self,
        work: impl FnOnce(&mut Chunk<'_>, &[MilestoneEntryRow], bool) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let mut savepoint = self.chunk.savepoint()?;
        work(&mut savepoint, self.entries, self.by_slot)?;
        savepoint.commit()?;
        Ok(())
    }

    /// Write the genesis block: its rows, the whole state after it (every record, the round 1
    /// seated list, the chain record) and the milestone entries at height 1.
    pub fn write_genesis(&mut self, block: &StoredBlock, state: &State) -> Result<(), StoreError> {
        self.within(|chunk, entries, by_slot| {
            chunk.put_block(block)?;
            write_genesis_effects(chunk, entries, state, by_slot)
        })
    }

    pub(crate) fn begin_import(&mut self) -> Result<(), StoreError> {
        Ok(self.chunk.begin_import()?)
    }

    pub(crate) fn write_imported(
        &mut self,
        block: &StoredBlock,
        state: &State,
        applied: &Applied,
        transactions: &[Transaction<Operation>],
        sealed: bool,
    ) -> Result<(), StoreError> {
        self.within(|chunk, entries, by_slot| {
            chunk.put_imported(block, sealed)?;
            chunk.record_finality(state.finalized_height().unwrap_or(0))?;
            let rows = Transactions::Decoded(transactions);
            write_effects(chunk, entries, state, applied, rows, by_slot, false)
        })
    }

    /// Write the whole state after the genesis block for a block that is already stored (a replay
    /// from the genesis block after the state tables were cleared).
    pub fn write_genesis_state(&mut self, state: &State) -> Result<(), StoreError> {
        self.within(|chunk, entries, by_slot| write_genesis_effects(chunk, entries, state, by_slot))
    }

    /// Write an applied block: its rows, the state records it changed, its undo record, the round
    /// it started and the slots it missed. `state` is the state after the block, whose journal
    /// holds the block's undo record.
    pub fn write_applied(
        &mut self,
        block: &StoredBlock,
        state: &State,
        applied: &Applied,
    ) -> Result<(), StoreError> {
        self.within(|chunk, entries, by_slot| {
            chunk.put_block(block)?;
            chunk.record_finality(state.finalized_height().unwrap_or(0))?;
            let rows = Transactions::Rows(&block.transactions);
            write_effects(chunk, entries, state, applied, rows, by_slot, true)
        })
    }

    /// Write what an applied block changed for a block that is already stored (a replay), without
    /// the chain record: the digest of the whole state is the costly part of a block's write and
    /// is only read for the tip, so a replay writes it once per chunk with
    /// [`ChunkWriter::record_tip`] instead of after every block. The chunk must end with
    /// `record_tip`, or the store holds the chain record of an earlier block.
    pub fn write_applied_state_unrecorded(
        &mut self,
        state: &State,
        applied: &Applied,
        transactions: &[Transaction<Operation>],
    ) -> Result<(), StoreError> {
        self.within(|chunk, entries, by_slot| {
            let rows = Transactions::Decoded(transactions);
            write_effects(chunk, entries, state, applied, rows, by_slot, false)
        })
    }

    /// Write the chain record (the tip, the missed slots and the state digest) of `state`.
    pub fn record_tip(&mut self, state: &State) -> Result<(), StoreError> {
        self.within(|chunk, _, _| {
            chunk.put_state(&StateWrite {
                chain: Some(chain_row(state)?),
                ..StateWrite::default()
            })?;
            Ok(())
        })
    }

    /// Write a reverted block: the rows above the new tip are deleted (blocks, transactions, undo
    /// records, missed slots and milestone entries) and the records the block touched are written
    /// as `state`, the state after the revert, holds them. `reverted` is the block's undo record,
    /// taken from the journal before the revert.
    pub fn write_reverted(
        &mut self,
        state: &State,
        reverted: &BlockUndo,
    ) -> Result<(), StoreError> {
        self.within(|chunk, _, _| {
            chunk.delete_blocks_above(state.height())?;
            chunk.put_state(&state_write(state, reverted, true)?)?;
            Ok(())
        })
    }

    /// Delete every block above `height` with what hangs on it (the rollback of a stored chain).
    pub fn delete_blocks_above(&mut self, height: u32) -> Result<(), StoreError> {
        Ok(self.chunk.delete_blocks_above(height)?)
    }

    /// Delete the tables the blocks determine (`state clear`, `snapshot rollback`); the applied
    /// milestone entries at or below the stored tip stay.
    pub fn delete_state(&mut self) -> Result<(), StoreError> {
        Ok(self.chunk.delete_state()?)
    }

    /// Delete every applied milestone entry (a replay that adopts the configured ones).
    pub fn delete_milestone_entries(&mut self) -> Result<(), StoreError> {
        Ok(self.chunk.delete_milestone_entries()?)
    }

    pub(crate) fn history_at(
        &self,
        height: u32,
    ) -> Result<Option<crate::sealing::HistoryBlock>, StoreError> {
        Ok(self.chunk.history_at(height)?)
    }

    /// The block at `height`, as the chunk sees it (its own uncommitted rows included).
    pub fn block_at(&self, height: u32) -> Result<Option<StoredBlock>, StoreError> {
        Ok(self.chunk.block_at(height)?)
    }

    /// The id and the producer of the block at `height`, as the chunk sees it (its own uncommitted
    /// rows included), without the rest of the block or its transactions.
    pub fn producer_at(&self, height: u32) -> Result<Option<ProducerRow>, StoreError> {
        Ok(self.chunk.producer_at(height)?)
    }

    /// The undo record row of the block at `height`, as the chunk sees it.
    pub fn undo_at(&self, height: u32) -> Result<Option<UndoRow>, StoreError> {
        Ok(self.chunk.undo(height)?)
    }

    /// Commit the chunk: every row it wrote is stored, durably, before this returns.
    pub fn commit(self) -> Result<(), StoreError> {
        Ok(self.chunk.commit()?)
    }

    /// Store the chain's identity (the same again is accepted; anything else is refused).
    pub fn put_meta(&mut self, meta: &ChainMeta) -> Result<(), StoreError> {
        Ok(self.chunk.put_meta(meta)?)
    }
}

/// The records a block touched, as the logs of its undo record show them.
fn block_logs(undo: &BlockUndo) -> Vec<&UndoLog> {
    let mut logs: Vec<&UndoLog> = undo.transactions.iter().collect();
    logs.push(&undo.payout);
    if let Some(start) = &undo.round_start {
        logs.push(start);
    }
    logs
}

/// What a block changed in the state tables, read from `state` for the records its undo record
/// `undo` names: those its logs touched and, on a chain that enforces finality, those whose tails
/// its rules part changed.
fn state_write(
    state: &State,
    undo: &BlockUndo,
    record_chain: bool,
) -> Result<StateWrite, StoreError> {
    let ledger = state.ledger();
    let mut accounts = BTreeSet::new();
    let (mut validators, mut keys) = rules_rows(state, undo);
    let mut names = BTreeSet::new();
    let (mut assets, mut escrow) = (BTreeSet::new(), BTreeSet::new());
    let mut layer_began = false;
    for log in block_logs(undo) {
        accounts.extend(log.touched_accounts().copied());
        validators.extend(log.touched_validators().copied());
        keys.extend(log.touched_keys().copied());
        names.extend(log.touched_names().cloned());
        assets.extend(log.asset_images().records.keys().copied());
        escrow.extend(log.escrow_images().entries.keys().copied());
        // A log whose image says a layer did not exist when the scope began is a log of the block
        // that created it (an apply) or of the block whose revert takes it away.
        layer_began |=
            log.asset_images().layer == Some(false) || log.escrow_images().layer == Some(false);
    }
    let mut write = StateWrite::default();
    for id in &assets {
        write.assets.push(RecordWrite {
            key: *id.as_bytes(),
            record: ledger
                .assets()
                .and_then(|registry| registry.get(id))
                .map(encode_asset_record),
        });
    }
    for id in &escrow {
        write.escrow.push(RecordWrite {
            key: *id.as_bytes(),
            record: ledger
                .escrow()
                .and_then(|escrow| escrow.get(id))
                .map(encode_escrow_record),
        });
    }
    if layer_began {
        let marker = layer_marker(state);
        write.asset_layer = Some((!marker.is_empty()).then_some(marker));
    }
    for address in &accounts {
        let account = ledger.account(address).filter(|account| account.exists());
        write.accounts.push(RecordWrite {
            key: *address.as_bytes(),
            record: account.map(encode_account).transpose()?,
        });
        push_balances(&mut write, *address.as_bytes(), account);
    }
    for account in &validators {
        write.validators.push(RecordWrite {
            key: *account.as_bytes(),
            record: ledger
                .validators()
                .get(account)
                .map(|record| validator_record(record, state.rules()))
                .transpose()?,
        });
    }
    for key in &keys {
        let memberships = ledger
            .key_index()
            .memberships(key)
            .filter(|set| !set.is_empty());
        write.key_index.push(RecordWrite {
            key: key.0,
            record: (memberships.map(|set| key_record(key, set, state.rules()))).transpose()?,
        });
    }
    for name in &names {
        let record = ledger.names().get(name);
        write.names.push(RecordWrite {
            key: name.as_bytes().to_vec(),
            record: record.map(encode_name_record),
        });
        write
            .name_holders
            .push(record.map_or([0; 32], |record| *record.holder.as_bytes()));
    }
    write.supply = Some(encode_supply(ledger.supply())?);
    write.round = Some((state.round().number(), encode_round(state.round())?));
    if record_chain {
        write.chain = Some(chain_row(state)?);
    }
    Ok(write)
}

/// The chain record: the tip, the missed slots and the digest of the state at the tip, and from
/// the lift the tally.
fn chain_row(state: &State) -> Result<ChainRow, StoreError> {
    Ok(ChainRow {
        height: state.tip().height,
        block_id: *state.tip().id.as_bytes(),
        record: chain_record(state)?,
    })
}

/// The seated validators of the round `state` is in, in forging order.
fn round_row(state: &State) -> RoundRow {
    RoundRow {
        round: state.round().number(),
        validators: state
            .round()
            .order()
            .iter()
            .map(|a| *a.as_bytes())
            .collect(),
    }
}

/// The rows of a round's key table: the key id of each seat, by position in the forging order.
fn round_key_rows(
    round: &RoundState,
    table: &RoundKeyTable,
) -> Result<Vec<RoundKeyRow>, StoreError> {
    let ids = table.in_order(round.order()).ok_or_else(|| {
        StoreError::Corrupt(format!(
            "the key table of round {} does not name the seated validators",
            round.number()
        ))
    })?;
    Ok((0_u32..)
        .zip(ids)
        .map(|(position, key_id)| RoundKeyRow {
            round: round.number(),
            position,
            key_id: key_id.0,
        })
        .collect())
}

fn missed_rows(height: u32, missed: &[MissedSlot]) -> Vec<MissedRow> {
    missed
        .iter()
        .map(|slot| MissedRow {
            timestamp: slot.start_time,
            height,
            validator: *slot.account.as_bytes(),
        })
        .collect()
}

fn entry_rows(
    entries: &[MilestoneEntryRow],
    height: u32,
) -> impl Iterator<Item = &MilestoneEntryRow> {
    entries.iter().filter(move |entry| entry.height == height)
}

/// The non-zero balances of `account` as rows of `address` in `write`.
fn push_balances(write: &mut StateWrite, address: [u8; 32], account: Option<&Account>) {
    for (asset, amount) in account.into_iter().flat_map(Account::balances) {
        if amount.units() > 0 {
            write.balances.push(BalanceRow {
                address,
                asset_id: *asset.as_bytes(),
                amount: amount.units(),
            });
        }
    }
}

/// Everything the genesis block leaves in the state tables.
fn write_genesis_effects(
    writer: &mut impl ChainWrite,
    entries: &[MilestoneEntryRow],
    state: &State,
    by_slot: bool,
) -> Result<(), StoreError> {
    let records = export_records(state)?;
    let ledger = state.ledger();
    let mut write = StateWrite::default();
    for (address, record) in &records.accounts {
        write.accounts.push(RecordWrite {
            key: *address.as_bytes(),
            record: Some(record.clone()),
        });
        push_balances(&mut write, *address.as_bytes(), ledger.account(address));
    }
    for (account, record) in &records.validators {
        write.validators.push(RecordWrite {
            key: *account.as_bytes(),
            record: Some(record.clone()),
        });
    }
    for (key, record) in &records.key_index {
        write.key_index.push(RecordWrite {
            key: key.0,
            record: Some(record.clone()),
        });
    }
    for (name, record) in &records.names {
        let holder = decode_name_record(record)?.holder;
        write.names.push(RecordWrite {
            key: name.clone(),
            record: Some(record.clone()),
        });
        write.name_holders.push(*holder.as_bytes());
    }
    let layers = export_layers(state);
    for (id, record) in &layers.assets {
        write.assets.push(RecordWrite {
            key: *id.as_bytes(),
            record: Some(record.clone()),
        });
    }
    for (id, record) in &layers.escrow {
        write.escrow.push(RecordWrite {
            key: *id,
            record: Some(record.clone()),
        });
    }
    if !layers.marker.is_empty() {
        write.asset_layer = Some(Some(layers.marker.clone()));
    }
    write.supply = Some(records.supply.clone());
    write.round = Some((state.round().number(), records.round.clone()));
    write.chain = Some(ChainRow {
        height: state.tip().height,
        block_id: *state.tip().id.as_bytes(),
        record: records.chain.clone(),
    });
    writer.put_state(&write)?;
    writer.put_round(&round_row(state))?;
    if by_slot {
        // The genesis block opens round 1 and goes through no block apply, so its key table is
        // taken from the state.
        let table = state.round_keys()?;
        writer.put_round_keys(&round_key_rows(state.round(), &table)?)?;
    }
    for entry in entry_rows(entries, state.height()) {
        writer.put_milestone_entry(entry)?;
    }
    Ok(())
}

/// What a block above the genesis block left in the state tables: the records its undo record
/// names, the round it started, the slots it missed, its undo record and the milestone entries
/// that start at its height.
fn write_effects(
    writer: &mut impl ChainWrite,
    entries: &[MilestoneEntryRow],
    state: &State,
    applied: &Applied,
    transactions: Transactions<'_>,
    by_slot: bool,
    record_chain: bool,
) -> Result<(), StoreError> {
    let height = state.height();
    let Some((undo_height, undo)) = state.newest_undo() else {
        return Err(StoreError::Corrupt(
            "the state holds no undo record for the block just applied".to_owned(),
        ));
    };
    if undo_height != height || undo.block != state.tip().id {
        return Err(StoreError::Corrupt(
            "the newest undo record is not the tip's".to_owned(),
        ));
    }
    writer.put_state(&state_write(state, undo, record_chain)?)?;
    // The derived rows of the asset layer, once it exists: none of a block of a chain without it.
    if undo.layers {
        let derived = derived_rows(state, applied, &transactions.decoded()?)?;
        writer.put_asset_index(&derived.assets)?;
        writer.put_asset_exits(&derived.exits)?;
        writer.put_escrow_index(&derived.opened)?;
        writer.close_escrow_index(&derived.closed)?;
    }
    if undo.round.number() != state.round().number() {
        writer.put_round(&round_row(state))?;
    }
    // A block by slot that opened a round: its key table, beside the seated list just written.
    // A round no block opened has neither, so the round numbers stored can skip.
    if by_slot && let Some(started) = &applied.round_started {
        let table = applied.round_keys.as_ref().ok_or_else(|| {
            StoreError::Corrupt(format!(
                "the block that opened round {} reports no key table",
                started.number()
            ))
        })?;
        writer.put_round_keys(&round_key_rows(started, table)?)?;
    }
    let rows = missed_rows(height, &applied.missed);
    if !rows.is_empty() {
        writer.put_missed(&rows)?;
    }
    writer.put_undo(&UndoRow {
        height,
        record: encode_block_undo(undo)?,
    })?;
    // The journal holds the newest `JOURNAL_RECORDS` records and the start reads back no more, so
    // an older undo record is of no use: the table stays as long as the journal.
    let oldest = oldest_undo_kept(height);
    if oldest > 0 {
        writer.delete_undo_below(oldest)?;
    }
    for entry in entry_rows(entries, height) {
        writer.put_milestone_entry(entry)?;
    }
    // The recovery records the block's round start decided, with the block: a revert of the block
    // deletes them with it.
    for decided in &applied.recovery {
        writer.put_recovery_decision(&RecoveryRow {
            round: decided.record.round(),
            set_id: decided.record.set_id(),
            record_hash: decided.hash,
            applied: decided.applied,
            height,
        })?;
    }
    // The set change the block's round start applied, for the proofs of finality: node-local, and
    // removed by the round record of a revert.
    let effect = applied.set_change.as_ref().and_then(|change| change.effect);
    if let (Some(started), Some(effect), Some(keys)) =
        (&applied.round_started, effect, &applied.round_keys)
    {
        let entrant = keys.key_of(&effect.entering).ok_or_else(|| {
            StoreError::Corrupt("the entrant of a set change holds no key of its round".to_owned())
        })?;
        writer.put_finality_change(&FinalityChangeRow {
            effect_round: started.number(),
            election_height: effect.election_height,
            leaving: *effect.leaving.as_bytes(),
            entering: *effect.entering.as_bytes(),
            entrant_key_id: entrant.0,
            sequence: state.set_sequence(),
        })?;
    }
    Ok(())
}

/// A block's transactions, as the commit has them: the stored rows of a block just applied, or the
/// decoded transactions of a block a replay applies.
#[derive(Clone, Copy)]
enum Transactions<'a> {
    Rows(&'a [TransactionRow]),
    Decoded(&'a [Transaction<Operation>]),
}

impl Transactions<'_> {
    /// The transactions of the asset group, decoded, each at its place in the block (the others
    /// are `None`: the derived rows read no other).
    fn decoded(&self) -> Result<Vec<Option<Transaction<Operation>>>, StoreError> {
        match self {
            Transactions::Decoded(transactions) => {
                Ok(transactions.iter().cloned().map(Some).collect())
            }
            Transactions::Rows(rows) => {
                let rules = index_rules();
                rows.iter()
                    .map(|row| {
                        if row.type_group != ASSET_GROUP {
                            return Ok(None);
                        }
                        Transaction::<Operation>::decode(&row.bytes, &rules)
                            .map(Some)
                            .map_err(|error| {
                                StoreError::Corrupt(format!(
                                    "a stored transaction of the asset group does not decode: {}",
                                    error.code()
                                ))
                            })
                    })
                    .collect()
            }
        }
    }
}

/// The type group of the asset release's operations.
const ASSET_GROUP: u32 = 3;

/// The rules a block's stored transactions are read by to write the derived rows: the block was
/// judged under the rules in force at it, so every limit is lifted and every switch is on here.
fn index_rules() -> TxRules {
    TxRules {
        max_transaction_bytes: usize::MAX,
        max_witness_entries: u8::MAX,
        seedbed: SeedbedFeatures {
            assets: true,
            time_locks: true,
            htlc: true,
            swaps: true,
        },
        time_locks: Some(TimeLockBounds {
            max_entries: 256,
            last_slot: u32::MAX,
        }),
        ..TxRules::default()
    }
}

/// The marker record of the layers `state` holds: from which block each exists; empty for neither.
fn layer_marker(state: &State) -> Vec<u8> {
    let ledger = state.ledger();
    encode_layers(&LayerMarker {
        assets_since: ledger.assets().map(|registry| registry.since()),
        escrow_since: ledger.escrow().map(|escrow| escrow.since()),
    })
}

/// The derived rows of one block (`docs/spec/assets.md` section 14): who created each asset, the
/// exits, the escrow entries the block opened and the ones it closed.
#[derive(Debug, Default)]
struct Derived {
    assets: Vec<AssetIndexRow>,
    exits: Vec<AssetExitRow>,
    opened: Vec<EscrowIndexRow>,
    closed: Vec<EscrowClose>,
}

/// The derived rows of the block just applied, from its transactions (`None` for one outside the
/// asset group) and the assets they created, as the apply reports them.
fn derived_rows(
    state: &State,
    applied: &Applied,
    transactions: &[Option<Transaction<Operation>>],
) -> Result<Derived, StoreError> {
    let corrupt = |what: &str| StoreError::Corrupt(what.to_owned());
    let height = state.height();
    let mut derived = Derived::default();
    for (sequence, transaction) in transactions.iter().enumerate() {
        let Some(transaction) = transaction else {
            continue;
        };
        let unsigned = transaction.unsigned();
        let txid = transaction.id();
        let sender = unsigned.sender;
        let opened =
            |id: EscrowId, kind: u8, asset: [u8; 32], recipient: [u8; 32], amount: u128| {
                EscrowIndexRow {
                    escrow_id: *id.as_bytes(),
                    kind,
                    asset_id: asset,
                    sender,
                    recipient,
                    amount,
                    opened_height: height,
                    opened_transaction: txid.0,
                    state: ESCROW_OPEN,
                    closed_height: None,
                    closed_transaction: None,
                    secret: None,
                }
            };
        let close = |id: &EscrowId, state: u8, secret: Option<[u8; 32]>| EscrowClose {
            escrow_id: *id.as_bytes(),
            state,
            closed_height: height,
            closed_transaction: txid.0,
            secret,
        };
        match &unsigned.operation {
            Operation::AssetCreate(_) => {
                for (_, id) in (applied.created_assets.iter()).filter(|(at, _)| *at == sequence) {
                    let record = (state.ledger().assets())
                        .and_then(|registry| registry.get(id))
                        .ok_or_else(|| corrupt("a created asset has no record after its block"))?;
                    derived.assets.push(AssetIndexRow {
                        asset_id: *id.as_bytes(),
                        transaction_id: txid.0,
                        height,
                        creator: sender,
                        symbol: record.symbol.as_str().as_bytes().to_vec(),
                    });
                }
            }
            Operation::AssetExit(exit) => {
                let sequence = u16::try_from(sequence)
                    .map_err(|_| corrupt("a block has more transactions than a sequence holds"))?;
                derived.exits.push(AssetExitRow {
                    transaction_id: txid.0,
                    height,
                    sequence,
                    asset_id: *exit.asset.as_bytes(),
                    sender,
                    amount: exit.amount(),
                    memo: unsigned.memo.as_str().as_bytes().to_vec(),
                });
            }
            Operation::TimeLockTransfer(body) => {
                for (index, entry) in body.entries().iter().enumerate() {
                    let index = u16::try_from(index).map_err(|_| {
                        corrupt("a time-locked transfer has more entries than an index holds")
                    })?;
                    derived.opened.push(opened(
                        EscrowId::time_lock(&txid, index),
                        ESCROW_TIME_LOCK,
                        *body.asset.as_bytes(),
                        *entry.recipient().as_bytes(),
                        entry.amount(),
                    ));
                }
            }
            Operation::HtlcLock(body) => derived.opened.push(opened(
                EscrowId::htlc(&txid),
                ESCROW_HTLC,
                *body.asset.as_bytes(),
                *body.recipient.as_bytes(),
                body.amount(),
            )),
            Operation::TimeLockClaim(body) => derived
                .closed
                .extend(body.ids().iter().map(|id| close(id, ESCROW_CLAIMED, None))),
            Operation::HtlcClaim(body) => {
                derived
                    .closed
                    .push(close(&body.escrow, ESCROW_CLAIMED, Some(body.secret)))
            }
            Operation::HtlcRefund(body) => {
                derived
                    .closed
                    .push(close(&body.escrow, ESCROW_REFUNDED, None))
            }
            _ => {}
        }
    }
    Ok(derived)
}

/// The lowest height whose undo record is kept once the block at `height` is written: the journal
/// holds the newest `JOURNAL_RECORDS` records, so those of `height` and the records before it.
fn oldest_undo_kept(height: u32) -> u32 {
    let kept = u32::try_from(JOURNAL_RECORDS.saturating_sub(1)).unwrap_or(u32::MAX);
    height.saturating_sub(kept)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_undo_table_keeps_as_many_records_as_the_journal() {
        assert_eq!(oldest_undo_kept(0), 0);
        assert_eq!(oldest_undo_kept(2), 0);
        let records = u32::try_from(JOURNAL_RECORDS).unwrap();
        // At height `records` the records of heights 1 to `records` are kept; one block later the
        // oldest kept is height 2.
        assert_eq!(oldest_undo_kept(records), 1);
        assert_eq!(oldest_undo_kept(records + 1), 2);
        assert_eq!(oldest_undo_kept(u32::MAX), u32::MAX - (records - 1));
    }

    #[test]
    fn a_chunk_opens_and_commits_empty() {
        let dir =
            std::env::temp_dir().join(format!("heartwood-chain-commit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = ChainStore::open(&Settings::in_data_dir(&dir)).unwrap();
        let writer = store.begin().unwrap();
        writer.commit().unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
