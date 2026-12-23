//! The rows the store keeps, in the shapes the processor writes and reads.
//!
//! Ids, keys, hashes and addresses are plain 32-byte arrays; amounts are `u128` in memory and
//! 16-byte big-endian BLOBs in the file (`schema.sql`). A state record is the byte string
//! `heartwood-state` writes (`persist.rs`); the store keeps it whole and never reads inside it.
//! The store knows no state type: the blockchain crate maps the state to these rows.

/// A block's row: the header's fields (`docs/spec/blocks.md`), the block id and the block witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRow {
    /// The block's height.
    pub height: u32,
    /// The block id.
    pub id: [u8; 32],
    /// The header version.
    pub version: u8,
    /// Seconds since the network epoch.
    pub timestamp: u32,
    /// The parent's id; at height 1 the ceremony id.
    pub previous_block: [u8; 32],
    /// The number of transactions in the body.
    pub number_of_transactions: u32,
    /// The sum of the transactions' fees.
    pub total_fee: u128,
    /// The block reward.
    pub reward: u128,
    /// The sum of the transactions' byte lengths.
    pub payload_length: u32,
    /// The Merkle root over the transaction ids.
    pub payload_root: [u8; 32],
    /// The Merkle root over the witness leaves.
    pub witness_root: [u8; 32],
    /// The economic-results hash.
    pub economics_hash: [u8; 32],
    /// The address of the validator account scheduled for the slot.
    pub producer: [u8; 32],
    /// Zero until finality is switched on.
    pub max_height_previously_forged: u32,
    /// Zero until finality is switched on.
    pub max_height_prevoted: u32,
    /// Zero until finality is switched on.
    pub validator_set_hash: [u8; 32],
    /// The block witness bytes (scheme byte, length and signature; three zero bytes at genesis).
    pub witness: Vec<u8>,
}

/// A transaction's row: the indexed columns and the whole transaction's bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionRow {
    /// The transaction id.
    pub id: [u8; 32],
    /// The height of the block that holds it.
    pub block_height: u32,
    /// Its position in the block, from 0.
    pub sequence: u32,
    /// The sender's address.
    pub sender: [u8; 32],
    /// The type group (`u32` on the wire, `transactions.md`).
    pub type_group: u32,
    /// The type within the group.
    pub type_id: u16,
    /// The fee.
    pub fee: u128,
    /// The transaction's wire bytes.
    pub bytes: Vec<u8>,
}

/// The id and the producer of a stored block: two columns of its row, read without the rest of the
/// row or its transactions (a walk down the chain that needs only who made each block).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProducerRow {
    /// The block id.
    pub id: [u8; 32],
    /// The address of the validator account scheduled for the slot.
    pub producer: [u8; 32],
}

/// A block with its transactions, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBlock {
    /// The block's row.
    pub block: BlockRow,
    /// Its transactions in block order.
    pub transactions: Vec<TransactionRow>,
}

/// One record of a state table, written or deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordWrite<K> {
    /// The record's key.
    pub key: K,
    /// The new bytes, or `None` to delete the record.
    pub record: Option<Vec<u8>>,
}

/// A balance row, the projection of an account record's balances that the ordered index reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BalanceRow {
    /// The account.
    pub address: [u8; 32],
    /// The asset.
    pub asset_id: [u8; 32],
    /// The amount; a zero balance has no row.
    pub amount: u128,
}

/// What one block changed in the state tables, written in the block's savepoint.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StateWrite {
    /// Account records changed.
    pub accounts: Vec<RecordWrite<[u8; 32]>>,
    /// The balance rows of each written account: every row the account now has (none for a zero
    /// balance); the account's old rows are deleted first, and an account deleted in the same
    /// write has none.
    pub balances: Vec<BalanceRow>,
    /// Validator records changed, by account.
    pub validators: Vec<RecordWrite<[u8; 32]>>,
    /// Key-index records changed, by key id.
    pub key_index: Vec<RecordWrite<[u8; 32]>>,
    /// Name records changed, with the holder's address beside the key; a delete has no holder.
    pub names: Vec<RecordWrite<Vec<u8>>>,
    /// The name holders, parallel to `names` (zero for a delete).
    pub name_holders: Vec<[u8; 32]>,
    /// Asset records changed (version 4), by asset id. ROOT has no record here.
    pub assets: Vec<RecordWrite<[u8; 32]>>,
    /// The layers' marker (the asset layer and the escrow), when the block wrote it or took it
    /// back: `Some(Some(bytes))` stores it, `Some(None)` deletes it, `None` leaves it as it is.
    pub asset_layer: Option<Option<Vec<u8>>>,
    /// Escrow records changed (version 4), by escrow id: an entry opened, or closed (a delete).
    pub escrow: Vec<RecordWrite<[u8; 32]>>,
    /// The supply record, when it changed.
    pub supply: Option<Vec<u8>>,
    /// The round record and its number, when the round changed. Writing it removes the seated
    /// lists of every later round: after a rollback the record names an earlier round.
    pub round: Option<(u32, Vec<u8>)>,
    /// The chain record (tip, missed slots, digest) and the tip's height and id. A block always
    /// writes it; `None` leaves the stored record. The tip must be a stored block.
    pub chain: Option<ChainRow>,
}

/// The chain record and the tip it describes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainRow {
    /// The tip's height.
    pub height: u32,
    /// The tip's block id.
    pub block_id: [u8; 32],
    /// The record bytes.
    pub record: Vec<u8>,
}

/// Every state record of a store, ascending by key, as `heartwood-state` imports them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredState {
    /// Accounts, by address.
    pub accounts: Vec<([u8; 32], Vec<u8>)>,
    /// Validators, by account.
    pub validators: Vec<([u8; 32], Vec<u8>)>,
    /// Key-index entries, by key id.
    pub key_index: Vec<([u8; 32], Vec<u8>)>,
    /// Names, by the name's bytes.
    pub names: Vec<(Vec<u8>, Vec<u8>)>,
    /// Asset records, by asset id (version 4; none before the asset layer exists).
    pub assets: Vec<([u8; 32], Vec<u8>)>,
    /// The layers' marker, once a block has written it.
    pub asset_layer: Option<Vec<u8>>,
    /// Open escrow entries, by escrow id (version 4; none before the escrow layer exists).
    pub escrow: Vec<([u8; 32], Vec<u8>)>,
    /// The supply record.
    pub supply: Vec<u8>,
    /// The round record.
    pub round: Vec<u8>,
    /// The chain record.
    pub chain: Vec<u8>,
}

/// Records by their 32-byte key, as a page of a record table reads them.
pub type KeyedRecords = Vec<([u8; 32], Vec<u8>)>;

/// A row of `asset_index` (derived, not consensus): who created an asset, and in which block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetIndexRow {
    /// The asset.
    pub asset_id: [u8; 32],
    /// The creating transaction.
    pub transaction_id: [u8; 32],
    /// The height of the block that carries it.
    pub height: u32,
    /// The creator's account.
    pub creator: [u8; 32],
    /// The symbol, as the creation body wrote it.
    pub symbol: Vec<u8>,
}

/// A row of `asset_exits` (derived, not consensus): one exit of an asset, in block order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetExitRow {
    /// The exit transaction.
    pub transaction_id: [u8; 32],
    /// The height of the block that carries it.
    pub height: u32,
    /// The transaction's place in the block.
    pub sequence: u16,
    /// The asset that left.
    pub asset_id: [u8; 32],
    /// The account that sent it.
    pub sender: [u8; 32],
    /// The amount.
    pub amount: u128,
    /// The memo.
    pub memo: Vec<u8>,
}

/// What kind of escrow an index row holds.
pub const ESCROW_TIME_LOCK: u8 = 1;
/// A hash time-locked entry.
pub const ESCROW_HTLC: u8 = 2;
/// An entry that is open.
pub const ESCROW_OPEN: u8 = 0;
/// An entry that was claimed.
pub const ESCROW_CLAIMED: u8 = 1;
/// An entry that was refunded.
pub const ESCROW_REFUNDED: u8 = 2;

/// A row of `escrow_index` (derived, not consensus): one escrow entry, open or closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscrowIndexRow {
    /// The entry's id.
    pub escrow_id: [u8; 32],
    /// [`ESCROW_TIME_LOCK`] or [`ESCROW_HTLC`].
    pub kind: u8,
    /// The asset locked.
    pub asset_id: [u8; 32],
    /// The account that locked it.
    pub sender: [u8; 32],
    /// The account that may claim it.
    pub recipient: [u8; 32],
    /// The amount.
    pub amount: u128,
    /// The height of the block that opened the entry.
    pub opened_height: u32,
    /// The transaction that opened it.
    pub opened_transaction: [u8; 32],
    /// [`ESCROW_OPEN`], [`ESCROW_CLAIMED`] or [`ESCROW_REFUNDED`].
    pub state: u8,
    /// The height of the block that closed it.
    pub closed_height: Option<u32>,
    /// The transaction that closed it.
    pub closed_transaction: Option<[u8; 32]>,
    /// The secret a hash-lock claim revealed.
    pub secret: Option<[u8; 32]>,
}

/// The closing of an open escrow entry, written with the block that closes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscrowClose {
    /// The entry.
    pub escrow_id: [u8; 32],
    /// [`ESCROW_CLAIMED`] or [`ESCROW_REFUNDED`].
    pub state: u8,
    /// The height of the closing block.
    pub closed_height: u32,
    /// The closing transaction.
    pub closed_transaction: [u8; 32],
    /// The secret a claim revealed.
    pub secret: Option<[u8; 32]>,
}

/// Which side of an entry an account is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscrowRole {
    /// The account locked it.
    Sender,
    /// The account may claim it.
    Recipient,
    /// Either.
    Either,
}

/// Which entries of the escrow index a page lists: every field that is set must match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EscrowFilter {
    /// An account and the side it is on.
    pub account: Option<([u8; 32], EscrowRole)>,
    /// [`ESCROW_TIME_LOCK`] or [`ESCROW_HTLC`].
    pub kind: Option<u8>,
    /// [`ESCROW_OPEN`], [`ESCROW_CLAIMED`] or [`ESCROW_REFUNDED`].
    pub state: Option<u8>,
    /// An asset.
    pub asset: Option<[u8; 32]>,
}

/// Which assets of the index a page lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssetFilter {
    /// Every asset.
    All,
    /// The assets one account created.
    Creator([u8; 32]),
    /// The assets with this symbol.
    Symbol(Vec<u8>),
    /// The assets one account created with this symbol.
    CreatorSymbol([u8; 32], Vec<u8>),
}

/// The seated validators of one round, in forging order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundRow {
    /// The round number.
    pub round: u32,
    /// The accounts, in forging order.
    pub validators: Vec<[u8; 32]>,
}

/// The consensus key of one seat of a round: the key table of the finality release, one row per
/// seat (`FIN-PLAN` sections 3.2 and 5.3, `heartwood-database`).
///
/// The store has one row per seat and no row per round, so the table is a table of its own,
/// `round_keys`, beside the `rounds` rows and keyed like them by round and position (the ruling
/// of the plan's step 0: no change to `rounds`). A round has all its rows or none: the rows of a
/// round are written together at its start ([`crate::ChainWrite::put_round_keys`]) and read
/// together ([`crate::ChainRead::round_keys`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoundKeyRow {
    /// The round number.
    pub round: u32,
    /// The seat's position in the round's forging order, as in [`RoundRow::validators`].
    pub position: u32,
    /// The id of the consensus key in force for the seat in this round.
    pub key_id: [u8; 32],
}

/// A slot whose validator did not forge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissedRow {
    /// The slot's start (seconds since the epoch).
    pub timestamp: u32,
    /// The height of the block after the gap.
    pub height: u32,
    /// The validator that missed the slot.
    pub validator: [u8; 32],
}

/// A row of `validator_versions`: node-local, never consensus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorVersionRow {
    /// The validator's account.
    pub validator: [u8; 32],
    /// The round in which the version was announced.
    pub round: u32,
    /// The announced software version.
    pub version: String,
}

/// What `meta` holds: which chain the store belongs to, and the formats of its tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainMeta {
    /// The schema version of the file.
    pub schema_version: u32,
    /// The network's chain id.
    pub chain_id: u64,
    /// The id of the genesis block.
    pub genesis_id: [u8; 32],
    /// The format of the state records.
    pub state_format: u32,
}

/// The digest of the milestone entry at `height`, recorded when the tip reached that height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MilestoneEntryRow {
    /// The entry's height.
    pub height: u32,
    /// The entry's digest.
    pub digest: [u8; 32],
}

/// A recovery record the chain decided (`docs/finality.md` section 14.2), written with the block
/// whose round start decided it and deleted with that block. Node-local bookkeeping: no digest
/// covers it; the start compares it with the release's records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryRow {
    /// The record's round, which identifies it on the chain.
    pub round: u32,
    /// The record's set id.
    pub set_id: u32,
    /// The record's hash.
    pub record_hash: [u8; 32],
    /// Whether the record was applied (`true`, stored as 1) or void (stored as 2).
    pub applied: bool,
    /// The height of the block that decided it.
    pub height: u32,
}

/// A set change that took effect (`docs/finality.md` section 11), written with the block whose round
/// start applied it: the election the builder of finality proofs shows. Node-local bookkeeping: no
/// digest covers it, and the replay from the genesis block writes it again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalityChangeRow {
    /// The round whose start applied the change.
    pub effect_round: u32,
    /// The height of the round-opening block that recorded the election (`E`).
    pub election_height: u32,
    /// The account that left.
    pub leaving: [u8; 32],
    /// The account that entered.
    pub entering: [u8; 32],
    /// The entrant's consensus key id in the key table of the effect round.
    pub entrant_key_id: [u8; 32],
    /// The set sequence from the effect round.
    pub sequence: u32,
}

/// The undo record of one block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoRow {
    /// The height of the block the record reverts.
    pub height: u32,
    /// The record bytes (`heartwood-state`'s block undo record).
    pub record: Vec<u8>,
}

/// What an integrity check of a store found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IntegrityReport {
    /// The problems, one text each; empty when the store is sound.
    pub problems: Vec<String>,
}

impl IntegrityReport {
    /// Whether the check found nothing.
    pub fn is_ok(&self) -> bool {
        self.problems.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::RoundKeyRow;

    #[test]
    fn a_key_row_is_named_by_its_round_and_position_and_holds_one_key_id() {
        let row = RoundKeyRow {
            round: 3,
            position: 52,
            key_id: [9; 32],
        };
        let same_seat_other_key = RoundKeyRow {
            key_id: [8; 32],
            ..row
        };
        assert_eq!((row.round, row.position), (3, 52));
        assert_ne!(row, same_seat_other_key);
        let copy = row;
        assert_eq!(copy, row);
    }
}
