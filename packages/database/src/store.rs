//! The store's reads and writes as traits, so that the processor and the node's services can be
//! tested against a fake, and the signatures they share are fixed before the SQL is written.
//!
//! Reads are on [`ChainRead`], implemented for [`Database`] (committed rows) and for [`Chunk`]
//! (the chunk's own uncommitted rows too); writes are on [`ChainWrite`], implemented for
//! [`Chunk`] (a block's savepoint derefs to its chunk).

use rusqlite::Connection;

use crate::connection::{Chunk, Database};
use crate::errors::DatabaseError;
use crate::reader::{Reader, Snapshot};
use crate::records::{
    AssetExitRow, AssetFilter, AssetIndexRow, BlockRow, ChainMeta, EscrowClose, EscrowFilter,
    EscrowIndexRow, FinalityChangeRow, IntegrityReport, KeyedRecords, MilestoneEntryRow, MissedRow,
    ProducerRow, RecoveryRow, RoundKeyRow, RoundRow, StateWrite, StoredBlock, StoredState,
    TransactionRow, UndoRow, ValidatorVersionRow,
};
use crate::{integrity, read, write};

/// The most blocks one read of a segment is asked for: the download chunk of the wire (400).
pub const BLOCKS_PER_READ: u32 = 400;

/// What a node reads from its store.
pub trait ChainRead {
    /// Cursor for a configured reader, including zero before the first seal.
    fn seal_cursor(&self) -> Result<Option<u32>, DatabaseError> {
        Ok(None)
    }
    /// An explicitly tagged historical block.
    fn history_at(
        &self,
        height: u32,
    ) -> Result<Option<crate::sealing::HistoryBlock>, DatabaseError> {
        Ok(self
            .block_at(height)?
            .map(crate::sealing::HistoryBlock::full))
    }
    /// The historical block identified by its original header id.
    fn history_by_id(
        &self,
        id: &[u8; 32],
    ) -> Result<Option<crate::sealing::HistoryBlock>, DatabaseError> {
        Ok(self
            .block_by_id(id)?
            .map(crate::sealing::HistoryBlock::full))
    }

    /// The last block, with its transactions.
    fn last_block(&self) -> Result<Option<StoredBlock>, DatabaseError>;
    /// The height of the last block.
    fn tip_height(&self) -> Result<Option<u32>, DatabaseError>;
    /// The block at `height`.
    fn block_at(&self, height: u32) -> Result<Option<StoredBlock>, DatabaseError>;
    /// The block with this id.
    fn block_by_id(&self, id: &[u8; 32]) -> Result<Option<StoredBlock>, DatabaseError>;
    /// The blocks from height `from` to `to`, both included, ascending, at most `limit` of them
    /// (the lowest heights): a segment, read in one snapshot of the committed rows, so that a
    /// commit or a rollback during the read cannot split it.
    fn blocks(&self, from: u32, to: u32, limit: u32) -> Result<Vec<StoredBlock>, DatabaseError>;
    /// The id of the block at `height`.
    fn block_id_at(&self, height: u32) -> Result<Option<[u8; 32]>, DatabaseError>;
    /// The id and the producer of the block at `height`, without the rest of its row or its
    /// transactions.
    fn producer_at(&self, height: u32) -> Result<Option<ProducerRow>, DatabaseError>;
    /// The rows of the blocks from `from` to `to`, both included, ascending, at most `limit` of them
    /// (the lowest heights), without their transactions.
    fn block_rows(&self, from: u32, to: u32, limit: u32) -> Result<Vec<BlockRow>, DatabaseError>;
    /// The stored transactions of the blocks from `from` to `to`, both included, whose type
    /// (group, id) is one of `types`, in chain order, at most `limit` of them (the first).
    fn transactions_of_types(
        &self,
        from: u32,
        to: u32,
        types: &[(u32, u16)],
        limit: u32,
    ) -> Result<Vec<TransactionRow>, DatabaseError>;
    /// The stored transactions of `sender` whose type (group, id) is one of `types`, and its first
    /// transaction whatever its type (the one whose witness carries its account key), in chain
    /// order, read through the sender index, at most `limit` of them (the first).
    fn sender_transactions(
        &self,
        sender: &[u8; 32],
        types: &[(u32, u16)],
        limit: u32,
    ) -> Result<Vec<TransactionRow>, DatabaseError>;
    /// The ids of the transactions of the blocks from `from` to `to`, both included, in chain
    /// order, at most `limit` of them (the first).
    fn forged_transaction_ids(
        &self,
        from: u32,
        to: u32,
        limit: u32,
    ) -> Result<Vec<[u8; 32]>, DatabaseError>;
    /// A transaction by id.
    fn transaction(&self, id: &[u8; 32]) -> Result<Option<TransactionRow>, DatabaseError>;
    /// The stored transactions of type `group`/`id` whose sender is `sender`, in chain order (by
    /// height, then by place in the block), read through the sender index, at most `limit` of
    /// them (the first). `after` is the place `(block height, sequence)` of the last row of the
    /// page before: the rows after it are read, so that a caller pages by passing the last place
    /// it was given; `None` starts at the first row.
    fn transactions_by_sender_type(
        &self,
        sender: &[u8; 32],
        group: u32,
        id: u16,
        after: Option<(u32, u32)>,
        limit: u32,
    ) -> Result<Vec<TransactionRow>, DatabaseError>;
    /// Every state record, ascending by key, for `heartwood-state`'s import. A store that never
    /// held a state answers all-empty records; state records without a chain record, or a chain
    /// record without a supply or round record, are [`DatabaseError::CorruptRow`].
    fn state_records(&self) -> Result<StoredState, DatabaseError>;
    /// The undo record of the block at `height`.
    fn undo(&self, height: u32) -> Result<Option<UndoRow>, DatabaseError>;
    /// The lowest and highest height that has an undo record.
    fn undo_window(&self) -> Result<Option<(u32, u32)>, DatabaseError>;
    /// The seated validators of `round`, in forging order (the order the blocks of the round are
    /// scheduled in, not the rank order).
    fn round(&self, round: u32) -> Result<Option<RoundRow>, DatabaseError>;
    /// The key table of `round`: the consensus key id of each seat, ascending by position (the
    /// position of [`ChainRead::round`]). `None` for a round that has no key table, as every round
    /// counted by height does.
    fn round_keys(&self, round: u32) -> Result<Option<Vec<RoundKeyRow>>, DatabaseError>;
    /// The missed slots at time `from` or later, ascending by time, at most `limit` of them (the
    /// first; the next page starts at the last one's time plus one).
    fn missed_blocks(&self, from: u32, limit: u32) -> Result<Vec<MissedRow>, DatabaseError>;
    /// The chain's identity, once the first start has written it.
    fn meta(&self) -> Result<Option<ChainMeta>, DatabaseError>;
    /// The applied milestone entries' digests.
    fn milestone_entries(&self) -> Result<Vec<MilestoneEntryRow>, DatabaseError>;
    /// The recovery records the chain decided, ascending by round.
    fn recovery_decisions(&self) -> Result<Vec<RecoveryRow>, DatabaseError>;
    /// The set changes that took effect, ascending by the round of the effect.
    fn finality_changes(&self) -> Result<Vec<FinalityChangeRow>, DatabaseError>;
    /// The node-local validator versions.
    fn validator_versions(&self) -> Result<Vec<ValidatorVersionRow>, DatabaseError>;
    /// The index row of the asset `asset_id`: who created it, in which transaction and block.
    fn asset_index_row(&self, asset_id: &[u8; 32]) -> Result<Option<AssetIndexRow>, DatabaseError>;
    /// A page of the asset index in creation order (height, then asset id) under `filter`, with
    /// the number of rows the filter matches in all.
    fn asset_index_page(
        &self,
        filter: &AssetFilter,
        offset: u32,
        limit: u32,
    ) -> Result<(Vec<AssetIndexRow>, u64), DatabaseError>;
    /// A page of the asset index in the order of the asset id under `filter`, with the number of
    /// rows the filter matches in all (the order of the asset list of the API).
    fn asset_index_id_page(
        &self,
        filter: &AssetFilter,
        offset: u32,
        limit: u32,
    ) -> Result<(Vec<AssetIndexRow>, u64), DatabaseError>;
    /// A page of the exits of `asset_id` in block order, with the number of its exits in all.
    fn asset_exits(
        &self,
        asset_id: &[u8; 32],
        offset: u32,
        limit: u32,
    ) -> Result<(Vec<AssetExitRow>, u64), DatabaseError>;
    /// The layers' marker record (the asset layer and the escrow), empty while neither exists.
    fn layers_marker(&self) -> Result<Vec<u8>, DatabaseError>;
    /// The index row of the escrow entry `escrow_id`, open or closed.
    fn escrow_index_row(
        &self,
        escrow_id: &[u8; 32],
    ) -> Result<Option<EscrowIndexRow>, DatabaseError>;
    /// A page of the escrow index in opening order (height, then id) under `filter`, with the
    /// number of rows the filter matches in all.
    fn escrow_index_page(
        &self,
        filter: &EscrowFilter,
        offset: u32,
        limit: u32,
    ) -> Result<(Vec<EscrowIndexRow>, u64), DatabaseError>;
    /// Up to `limit` rows of the escrow index in opening order under `filter`, the ones after the
    /// place `after` (an opening height and an id) when it is given. No count, no offset: the cost
    /// is the rows read.
    fn escrow_index_after(
        &self,
        filter: &EscrowFilter,
        after: Option<(u32, [u8; 32])>,
        limit: u32,
    ) -> Result<Vec<EscrowIndexRow>, DatabaseError>;
    /// The checks a node runs on every start: SQLite's quick and foreign-key checks, a chain
    /// without gaps in which each block names its parent, counts its transactions and is later
    /// than its parent, and state tables that belong together and to the stored tip. Problems
    /// are listed, not raised; the digest of the state is `heartwood-state`'s import check.
    fn integrity(&self) -> Result<IntegrityReport, DatabaseError>;
}

/// The point reads of the state tables that a reader of the committed state needs, without the
/// whole of the records: one account, one name, the supply, the tip the state describes and a
/// walk over the accounts. The records are the bytes `heartwood-state` wrote.
pub trait StateRead {
    /// The record of the account at `address`.
    fn account_record(&self, address: &[u8; 32]) -> Result<Option<Vec<u8>>, DatabaseError>;
    /// The record of the name whose key bytes are `name`.
    fn name_record(&self, name: &[u8]) -> Result<Option<Vec<u8>>, DatabaseError>;
    /// The supply record; `None` for a store that never held a state.
    fn supply_record(&self) -> Result<Option<Vec<u8>>, DatabaseError>;
    /// The height and block id of the tip the state tables describe (the chain record).
    fn state_tip(&self) -> Result<Option<(u32, [u8; 32])>, DatabaseError>;
    /// The record of the native asset `asset_id` (ROOT has none).
    fn asset_record(&self, asset_id: &[u8; 32]) -> Result<Option<Vec<u8>>, DatabaseError>;
    /// The record of the open escrow entry `escrow_id`.
    fn escrow_record(&self, escrow_id: &[u8; 32]) -> Result<Option<Vec<u8>>, DatabaseError>;
    /// Up to `limit` open escrow records ascending by id, after `after` when it is given.
    fn escrow_records_page(
        &self,
        after: Option<&[u8; 32]>,
        limit: u32,
    ) -> Result<KeyedRecords, DatabaseError>;
    /// Up to `limit` asset records ascending by asset id, after `after` when it is given.
    fn asset_records_page(
        &self,
        after: Option<&[u8; 32]>,
        limit: u32,
    ) -> Result<KeyedRecords, DatabaseError>;
    /// Visit the account records ascending by address, one row at a time, until `visit` answers
    /// `false`.
    fn each_account(
        &self,
        visit: &mut dyn FnMut(&[u8; 32], &[u8]) -> bool,
    ) -> Result<(), DatabaseError>;
}

/// What a node writes to its store, inside a chunk and, for a block, inside its savepoint.
pub trait ChainWrite {
    /// Store a block and its transactions. The chain stays contiguous: the first block is at
    /// height 1, each later one is the stored tip's height plus 1 and names the tip as its
    /// parent, the block's transaction count is the rows it carries, and the rows stand at their
    /// positions. Anything else is [`DatabaseError::InvalidRow`].
    fn put_block(&mut self, block: &StoredBlock) -> Result<(), DatabaseError>;
    /// Store what a block changed in the state tables: records replaced or deleted by key, the
    /// balance rows of the written accounts, the names with their holders, the supply, round and
    /// chain records. A chain record must name a stored block. Rows that contradict each other
    /// (a balance of an account not written, a zero balance, a key written twice) are
    /// [`DatabaseError::InvalidRow`] and nothing of the call is kept by the caller's savepoint.
    fn put_state(&mut self, write: &StateWrite) -> Result<(), DatabaseError>;
    /// Store the asset index rows of a stored block (derived rows). An asset has one row; a
    /// second row for it is [`DatabaseError::InvalidRow`].
    fn put_asset_index(&mut self, rows: &[AssetIndexRow]) -> Result<(), DatabaseError>;
    /// Store the exit rows of a stored block (derived rows).
    fn put_asset_exits(&mut self, rows: &[AssetExitRow]) -> Result<(), DatabaseError>;
    /// Store the escrow index rows of the entries a stored block opened (derived rows).
    fn put_escrow_index(&mut self, rows: &[EscrowIndexRow]) -> Result<(), DatabaseError>;
    /// Close open escrow entries in the index, with the stored block that closes them; an entry
    /// that is not open is [`DatabaseError::InvalidRow`].
    fn close_escrow_index(&mut self, closes: &[EscrowClose]) -> Result<(), DatabaseError>;
    /// Store the undo record of a stored block; a second write for a height replaces the first.
    fn put_undo(&mut self, row: &UndoRow) -> Result<(), DatabaseError>;
    /// Delete the undo records below `height`; the number deleted.
    fn delete_undo_below(&mut self, height: u32) -> Result<usize, DatabaseError>;
    /// Delete every block above `height` with its transactions and undo records, and the missed
    /// slots and milestone entries recorded above it. `height` is at least 1: the genesis block
    /// stays. The state tables are not touched: the caller writes the records of the state it
    /// rolled back to in the same chunk.
    fn delete_blocks_above(&mut self, height: u32) -> Result<(), DatabaseError>;
    /// Store a round's seated validators in forging order, replacing the round's earlier list.
    fn put_round(&mut self, row: &RoundRow) -> Result<(), DatabaseError>;
    /// Store the key table of one round, replacing the round's earlier table: the rows of one
    /// round, positions 0 to n - 1 once each, with distinct key ids.
    fn put_round_keys(&mut self, rows: &[RoundKeyRow]) -> Result<(), DatabaseError>;
    /// Store missed slots (replacing a slot already stored); each is at or below the stored tip.
    fn put_missed(&mut self, rows: &[MissedRow]) -> Result<(), DatabaseError>;
    /// Delete every table that the blocks determine (`state clear`, `snapshot rollback`):
    /// accounts, balances, names, validators, key index, supply, round and chain records, seated
    /// lists, missed slots, undo records and the set changes that took effect. The blocks, the chain's identity, the node-local
    /// validator versions and the applied milestone entries at or below the stored tip stay, so
    /// that the next start can compare the entries with the configured ones.
    fn delete_state(&mut self) -> Result<(), DatabaseError>;
    /// Delete every applied milestone entry (a replay that adopts the configured entries, which
    /// it writes again in the same transaction as the blocks reach them).
    fn delete_milestone_entries(&mut self) -> Result<(), DatabaseError>;
    /// Store the chain's identity. A store keeps one identity: the same again is accepted, any
    /// other chain id, genesis id or state format is [`DatabaseError::InvalidRow`] (reset the
    /// store first).
    fn put_meta(&mut self, meta: &ChainMeta) -> Result<(), DatabaseError>;
    /// Store a milestone entry's digest; the height is at or below the stored tip.
    fn put_milestone_entry(&mut self, row: &MilestoneEntryRow) -> Result<(), DatabaseError>;
    /// Store a recovery record the block at `row.height` decided; the height is a stored block's.
    /// The row goes with that block: deleting the block deletes it.
    fn put_recovery_decision(&mut self, row: &RecoveryRow) -> Result<(), DatabaseError>;
    /// Store the set change whose effect the round `row.effect_round` started, replacing a row of
    /// that round; the round is at most the stored round record's. A later round record that names
    /// an earlier round removes it ([`ChainWrite::put_state`]), and a state clear removes every row.
    fn put_finality_change(&mut self, row: &FinalityChangeRow) -> Result<(), DatabaseError>;
    /// Store a node-local validator version.
    fn put_validator_version(&mut self, row: &ValidatorVersionRow) -> Result<(), DatabaseError>;
}

/// The reads of both implementations: one body, over the connection the store runs on.
macro_rules! chain_read {
    ($self:ident, $connection:expr) => {
        fn seal_cursor(&$self)->Result<Option<u32>, DatabaseError>{
            if $self.activation.is_none(){return Ok(None);}
            crate::sealing::cursor($connection).map(Some)
        }
        fn history_at(&$self,height:u32)->Result<Option<crate::sealing::HistoryBlock>,DatabaseError>{
            let c=$connection;
            crate::sealing::history(c,$self.activation,||read::block_at(c,height))
        }
        fn history_by_id(&$self,id:&[u8;32])->Result<Option<crate::sealing::HistoryBlock>,DatabaseError>{
            let c=$connection;
            crate::sealing::history(c,$self.activation,||read::block_by_id(c,id))
        }
        fn last_block(&$self) -> Result<Option<StoredBlock>, DatabaseError> {
            if $self.activation.is_none(){return read::last_block($connection);}
            let c=$connection;
            crate::sealing::history(c,$self.activation,||read::last_block(c))?.map(crate::sealing::HistoryBlock::require_full).transpose()
        }
        fn tip_height(&$self) -> Result<Option<u32>, DatabaseError> {
            read::tip_height($connection)
        }
        fn block_at(&$self, height: u32) -> Result<Option<StoredBlock>, DatabaseError> {
            if $self.activation.is_none(){return read::block_at($connection,height);}
            $self.history_at(height)?.map(crate::sealing::HistoryBlock::require_full).transpose()
        }
        fn block_by_id(&$self, id: &[u8; 32]) -> Result<Option<StoredBlock>, DatabaseError> {
            if $self.activation.is_none(){return read::block_by_id($connection,id);}
            $self.history_by_id(id)?.map(crate::sealing::HistoryBlock::require_full).transpose()
        }
        fn blocks(&$self, from: u32, to: u32, limit: u32) -> Result<Vec<StoredBlock>, DatabaseError> {
            if $self.activation.is_none(){return read::blocks($connection,from,to,limit);}
            let c=$connection;
            read::in_snapshot(c,||read::blocks(c,from,to,limit)?.into_iter().map(|b|crate::sealing::materialize(c,b)?.require_full()).collect())
        }
        fn block_id_at(&$self, height: u32) -> Result<Option<[u8; 32]>, DatabaseError> {
            read::block_id_at($connection, height)
        }
        fn producer_at(&$self, height: u32) -> Result<Option<ProducerRow>, DatabaseError> {
            read::producer_at($connection, height)
        }
        fn block_rows(&$self, from: u32, to: u32, limit: u32) -> Result<Vec<BlockRow>, DatabaseError> {
            read::block_rows($connection, from, to, limit)
        }
        fn transactions_of_types(
            &$self,
            from: u32,
            to: u32,
            types: &[(u32, u16)],
            limit: u32,
        ) -> Result<Vec<TransactionRow>, DatabaseError> {
            if $self.activation.is_none(){return read::transactions_of_types($connection, from, to, types, limit);}
            let c=$connection;
            read::in_snapshot(c,||crate::sealing::transactions(c,read::transactions_of_types(c,from, to, types, limit)?))
        }
        fn sender_transactions(
            &$self,
            sender: &[u8; 32],
            types: &[(u32, u16)],
            limit: u32,
        ) -> Result<Vec<TransactionRow>, DatabaseError> {
            if $self.activation.is_none(){return read::sender_transactions($connection, sender, types, limit);}
            let c=$connection;
            read::in_snapshot(c,||crate::sealing::transactions(c,read::sender_transactions(c,sender, types, limit)?))
        }
        fn forged_transaction_ids(
            &$self,
            from: u32,
            to: u32,
            limit: u32,
        ) -> Result<Vec<[u8; 32]>, DatabaseError> {
            read::forged_transaction_ids($connection, from, to, limit)
        }
        fn transaction(&$self, id: &[u8; 32]) -> Result<Option<TransactionRow>, DatabaseError> {
            if $self.activation.is_none(){return read::transaction($connection,id);}
            let c=$connection;
            read::in_snapshot(c,||read::transaction(c,id)?.map(|t|crate::sealing::transaction(c,t)).transpose())
        }
        fn transactions_by_sender_type(
            &$self,
            sender: &[u8; 32],
            group: u32,
            id: u16,
            after: Option<(u32, u32)>,
            limit: u32,
        ) -> Result<Vec<TransactionRow>, DatabaseError> {
            if $self.activation.is_none(){return read::transactions_by_sender_type($connection, sender, group, id, after, limit);}
            let c=$connection;
            read::in_snapshot(c,||crate::sealing::transactions(c,read::transactions_by_sender_type(c,sender, group, id, after, limit)?))
        }
        fn state_records(&$self) -> Result<StoredState, DatabaseError> {
            read::state_records($connection)
        }
        fn undo(&$self, height: u32) -> Result<Option<UndoRow>, DatabaseError> {
            read::undo($connection, height)
        }
        fn undo_window(&$self) -> Result<Option<(u32, u32)>, DatabaseError> {
            read::undo_window($connection)
        }
        fn round(&$self, round: u32) -> Result<Option<RoundRow>, DatabaseError> {
            read::round($connection, round)
        }
        fn round_keys(&$self, round: u32) -> Result<Option<Vec<RoundKeyRow>>, DatabaseError> {
            read::round_keys($connection, round)
        }
        fn missed_blocks(&$self, from: u32, limit: u32) -> Result<Vec<MissedRow>, DatabaseError> {
            read::missed_blocks($connection, from, limit)
        }
        fn meta(&$self) -> Result<Option<ChainMeta>, DatabaseError> {
            read::meta($connection)
        }
        fn milestone_entries(&$self) -> Result<Vec<MilestoneEntryRow>, DatabaseError> {
            read::milestone_entries($connection)
        }
        fn recovery_decisions(&$self) -> Result<Vec<RecoveryRow>, DatabaseError> {
            read::recovery_decisions($connection)
        }
        fn finality_changes(&$self) -> Result<Vec<FinalityChangeRow>, DatabaseError> {
            read::finality_changes($connection)
        }
        fn validator_versions(&$self) -> Result<Vec<ValidatorVersionRow>, DatabaseError> {
            read::validator_versions($connection)
        }
        fn asset_index_row(
            &$self,
            asset_id: &[u8; 32],
        ) -> Result<Option<AssetIndexRow>, DatabaseError> {
            read::asset_index_row($connection, asset_id)
        }
        fn asset_index_page(
            &$self,
            filter: &AssetFilter,
            offset: u32,
            limit: u32,
        ) -> Result<(Vec<AssetIndexRow>, u64), DatabaseError> {
            read::asset_index_page($connection, filter, offset, limit)
        }
        fn asset_index_id_page(
            &$self,
            filter: &AssetFilter,
            offset: u32,
            limit: u32,
        ) -> Result<(Vec<AssetIndexRow>, u64), DatabaseError> {
            read::asset_index_id_page($connection, filter, offset, limit)
        }
        fn asset_exits(
            &$self,
            asset_id: &[u8; 32],
            offset: u32,
            limit: u32,
        ) -> Result<(Vec<AssetExitRow>, u64), DatabaseError> {
            read::asset_exits($connection, asset_id, offset, limit)
        }
        fn layers_marker(&$self) -> Result<Vec<u8>, DatabaseError> {
            read::layers_marker($connection)
        }
        fn escrow_index_row(
            &$self,
            escrow_id: &[u8; 32],
        ) -> Result<Option<EscrowIndexRow>, DatabaseError> {
            read::escrow_index_row($connection, escrow_id)
        }
        fn escrow_index_page(
            &$self,
            filter: &EscrowFilter,
            offset: u32,
            limit: u32,
        ) -> Result<(Vec<EscrowIndexRow>, u64), DatabaseError> {
            read::escrow_index_page($connection, filter, offset, limit)
        }
        fn escrow_index_after(
            &$self,
            filter: &EscrowFilter,
            after: Option<(u32, [u8; 32])>,
            limit: u32,
        ) -> Result<Vec<EscrowIndexRow>, DatabaseError> {
            read::escrow_index_after($connection, filter, after, limit)
        }
        fn integrity(&$self) -> Result<IntegrityReport, DatabaseError> {
            integrity::integrity($connection, $self.activation)
        }
    };
}

/// The state reads of every implementation: one body, over the connection the store runs on.
macro_rules! state_read {
    ($self:ident, $connection:expr, $expired:expr) => {
        fn account_record(&$self, address: &[u8; 32]) -> Result<Option<Vec<u8>>, DatabaseError> {
            read::account_record($connection, address)
        }
        fn name_record(&$self, name: &[u8]) -> Result<Option<Vec<u8>>, DatabaseError> {
            read::name_record($connection, name)
        }
        fn supply_record(&$self) -> Result<Option<Vec<u8>>, DatabaseError> {
            read::supply_record($connection)
        }
        fn state_tip(&$self) -> Result<Option<(u32, [u8; 32])>, DatabaseError> {
            read::state_tip($connection)
        }
        fn asset_record(&$self, asset_id: &[u8; 32]) -> Result<Option<Vec<u8>>, DatabaseError> {
            read::asset_record($connection, asset_id)
        }
        fn escrow_record(&$self, escrow_id: &[u8; 32]) -> Result<Option<Vec<u8>>, DatabaseError> {
            read::escrow_record($connection, escrow_id)
        }
        fn escrow_records_page(
            &$self,
            after: Option<&[u8; 32]>,
            limit: u32,
        ) -> Result<KeyedRecords, DatabaseError> {
            read::escrow_records_page($connection, after, limit)
        }
        fn asset_records_page(
            &$self,
            after: Option<&[u8; 32]>,
            limit: u32,
        ) -> Result<KeyedRecords, DatabaseError> {
            read::asset_records_page($connection, after, limit)
        }
        fn each_account(
            &$self,
            visit: &mut dyn FnMut(&[u8; 32], &[u8]) -> bool,
        ) -> Result<(), DatabaseError> {
            let connection = $connection;
            // A walk of a snapshot that outlives its cap stops at the next row and answers Busy.
            let mut cut = false;
            read::each_account(connection, &mut |address, record| {
                if ($expired)($self) {
                    cut = true;
                    return false;
                }
                visit(address, record)
            })?;
            if cut { Err(DatabaseError::Busy) } else { Ok(()) }
        }
    };
}

impl ChainRead for Database {
    chain_read!(self, &self.connection);
}

impl StateRead for Database {
    state_read!(self, &self.connection, |_| false);
}

impl ChainRead for Reader {
    chain_read!(self, self.connection());
}

impl StateRead for Reader {
    state_read!(self, self.connection(), |_| false);
}

impl ChainRead for Snapshot<'_> {
    chain_read!(self, self.connection()?);
}

impl StateRead for Snapshot<'_> {
    state_read!(self, self.connection()?, Snapshot::expired);
}

impl ChainRead for Chunk<'_> {
    chain_read!(self, connection_of(self));
}

/// The connection a chunk's transaction runs on.
fn connection_of<'a>(chunk: &'a Chunk<'_>) -> &'a Connection {
    &chunk.transaction
}

impl ChainWrite for Chunk<'_> {
    fn put_block(&mut self, block: &StoredBlock) -> Result<(), DatabaseError> {
        if self.activation.is_some() && block.block.height > 1 {
            return crate::sealing::put(connection_of(self), block);
        }
        write::put_block(connection_of(self), block)?;
        if self.activation.is_some() && block.block.height == 1 {
            // An unpublished import has no line until its final commit.
            connection_of(self).execute(
                "UPDATE seal_line SET last_id=?1 WHERE singleton=1 AND through=0",
                [block.block.previous_block],
            )?;
        }
        Ok(())
    }
    fn put_state(&mut self, state: &StateWrite) -> Result<(), DatabaseError> {
        write::put_state(connection_of(self), state)
    }
    fn put_asset_index(&mut self, rows: &[AssetIndexRow]) -> Result<(), DatabaseError> {
        write::put_asset_index(connection_of(self), rows)
    }
    fn put_asset_exits(&mut self, rows: &[AssetExitRow]) -> Result<(), DatabaseError> {
        write::put_asset_exits(connection_of(self), rows)
    }
    fn put_escrow_index(&mut self, rows: &[EscrowIndexRow]) -> Result<(), DatabaseError> {
        write::put_escrow_index(connection_of(self), rows)
    }
    fn close_escrow_index(&mut self, closes: &[EscrowClose]) -> Result<(), DatabaseError> {
        write::close_escrow_index(connection_of(self), closes)
    }
    fn put_undo(&mut self, row: &UndoRow) -> Result<(), DatabaseError> {
        write::put_undo(connection_of(self), row)
    }
    fn delete_undo_below(&mut self, height: u32) -> Result<usize, DatabaseError> {
        write::delete_undo_below(connection_of(self), height)
    }
    fn delete_blocks_above(&mut self, height: u32) -> Result<(), DatabaseError> {
        if self.activation.is_some() {
            crate::sealing::guard_rollback(connection_of(self), height)?;
        }
        write::delete_blocks_above(connection_of(self), height)
    }
    fn put_round(&mut self, row: &RoundRow) -> Result<(), DatabaseError> {
        write::put_round(connection_of(self), row)
    }
    fn put_round_keys(&mut self, rows: &[RoundKeyRow]) -> Result<(), DatabaseError> {
        write::put_round_keys(connection_of(self), rows)
    }
    fn put_missed(&mut self, rows: &[MissedRow]) -> Result<(), DatabaseError> {
        write::put_missed(connection_of(self), rows)
    }
    fn delete_state(&mut self) -> Result<(), DatabaseError> {
        write::delete_state(connection_of(self))
    }
    fn delete_milestone_entries(&mut self) -> Result<(), DatabaseError> {
        write::delete_milestone_entries(connection_of(self))
    }
    fn put_meta(&mut self, meta: &ChainMeta) -> Result<(), DatabaseError> {
        write::put_meta(connection_of(self), meta, self.activation)
    }
    fn put_milestone_entry(&mut self, row: &MilestoneEntryRow) -> Result<(), DatabaseError> {
        write::put_milestone_entry(connection_of(self), row)
    }
    fn put_recovery_decision(&mut self, row: &RecoveryRow) -> Result<(), DatabaseError> {
        write::put_recovery_decision(connection_of(self), row)
    }
    fn put_finality_change(&mut self, row: &FinalityChangeRow) -> Result<(), DatabaseError> {
        write::put_finality_change(connection_of(self), row)
    }
    fn put_validator_version(&mut self, row: &ValidatorVersionRow) -> Result<(), DatabaseError> {
        write::put_validator_version(connection_of(self), row)
    }
}
