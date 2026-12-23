//! The reads, as functions of a connection: the same text serves the database (committed rows)
//! and a chunk (its own uncommitted rows too, since a chunk is a transaction on the connection).

use rusqlite::{Connection, OptionalExtension, Row};

use crate::errors::DatabaseError;
use crate::records::{
    AssetExitRow, AssetFilter, AssetIndexRow, BlockRow, ChainMeta, EscrowFilter, EscrowIndexRow,
    EscrowRole, FinalityChangeRow, KeyedRecords, MilestoneEntryRow, MissedRow, ProducerRow,
    RecoveryRow, RoundKeyRow, RoundRow, StoredBlock, StoredState, TransactionRow, UndoRow,
    ValidatorVersionRow,
};
use crate::values::{corrupt, parse_hex32, read_amount, read_array, read_u8, read_u16, read_u32};

const BLOCK_COLUMNS: &str = "height, id, version, timestamp, previous_block, \
    number_of_transactions, total_fee, reward, payload_length, payload_root, witness_root, \
    economics_hash, producer, max_height_previously_forged, max_height_prevoted, \
    validator_set_hash, witness";

const TRANSACTION_COLUMNS: &str =
    "id, block_height, sequence, sender, type_group, type_id, fee, bytes";

/// A block row as SQLite returns it, before its values are range-checked.
struct RawBlock {
    height: i64,
    id: Vec<u8>,
    version: i64,
    timestamp: i64,
    previous_block: Vec<u8>,
    number_of_transactions: i64,
    total_fee: Vec<u8>,
    reward: Vec<u8>,
    payload_length: i64,
    payload_root: Vec<u8>,
    witness_root: Vec<u8>,
    economics_hash: Vec<u8>,
    producer: Vec<u8>,
    max_height_previously_forged: i64,
    max_height_prevoted: i64,
    validator_set_hash: Vec<u8>,
    witness: Vec<u8>,
}

fn raw_block(row: &Row<'_>) -> rusqlite::Result<RawBlock> {
    Ok(RawBlock {
        height: row.get(0)?,
        id: row.get(1)?,
        version: row.get(2)?,
        timestamp: row.get(3)?,
        previous_block: row.get(4)?,
        number_of_transactions: row.get(5)?,
        total_fee: row.get(6)?,
        reward: row.get(7)?,
        payload_length: row.get(8)?,
        payload_root: row.get(9)?,
        witness_root: row.get(10)?,
        economics_hash: row.get(11)?,
        producer: row.get(12)?,
        max_height_previously_forged: row.get(13)?,
        max_height_prevoted: row.get(14)?,
        validator_set_hash: row.get(15)?,
        witness: row.get(16)?,
    })
}

fn block_row(raw: RawBlock) -> Result<BlockRow, DatabaseError> {
    const T: &str = "blocks";
    Ok(BlockRow {
        height: read_u32(T, "height", raw.height)?,
        id: read_array(T, "id", &raw.id)?,
        version: read_u8(T, "version", raw.version)?,
        timestamp: read_u32(T, "timestamp", raw.timestamp)?,
        previous_block: read_array(T, "previous_block", &raw.previous_block)?,
        number_of_transactions: read_u32(T, "number_of_transactions", raw.number_of_transactions)?,
        total_fee: read_amount(T, &raw.total_fee)?,
        reward: read_amount(T, &raw.reward)?,
        payload_length: read_u32(T, "payload_length", raw.payload_length)?,
        payload_root: read_array(T, "payload_root", &raw.payload_root)?,
        witness_root: read_array(T, "witness_root", &raw.witness_root)?,
        economics_hash: read_array(T, "economics_hash", &raw.economics_hash)?,
        producer: read_array(T, "producer", &raw.producer)?,
        max_height_previously_forged: read_u32(
            T,
            "max_height_previously_forged",
            raw.max_height_previously_forged,
        )?,
        max_height_prevoted: read_u32(T, "max_height_prevoted", raw.max_height_prevoted)?,
        validator_set_hash: read_array(T, "validator_set_hash", &raw.validator_set_hash)?,
        witness: raw.witness,
    })
}

/// A transaction row as SQLite returns it.
struct RawTransaction {
    id: Vec<u8>,
    block_height: i64,
    sequence: i64,
    sender: Vec<u8>,
    type_group: i64,
    type_id: i64,
    fee: Vec<u8>,
    bytes: Vec<u8>,
}

fn raw_transaction(row: &Row<'_>) -> rusqlite::Result<RawTransaction> {
    Ok(RawTransaction {
        id: row.get(0)?,
        block_height: row.get(1)?,
        sequence: row.get(2)?,
        sender: row.get(3)?,
        type_group: row.get(4)?,
        type_id: row.get(5)?,
        fee: row.get(6)?,
        bytes: row.get(7)?,
    })
}

fn transaction_row(raw: RawTransaction) -> Result<TransactionRow, DatabaseError> {
    const T: &str = "transactions";
    Ok(TransactionRow {
        id: read_array(T, "id", &raw.id)?,
        block_height: read_u32(T, "block_height", raw.block_height)?,
        sequence: read_u32(T, "sequence", raw.sequence)?,
        sender: read_array(T, "sender", &raw.sender)?,
        type_group: read_u32(T, "type_group", raw.type_group)?,
        type_id: read_u16(T, "type_id", raw.type_id)?,
        fee: read_amount(T, &raw.fee)?,
        bytes: raw.bytes,
    })
}

/// The transactions of the block at `height`, in block order.
fn block_transactions(
    connection: &Connection,
    height: u32,
) -> Result<Vec<TransactionRow>, DatabaseError> {
    let mut statement = connection.prepare_cached(&format!(
        "SELECT {TRANSACTION_COLUMNS} FROM transactions WHERE block_height = ?1 ORDER BY sequence"
    ))?;
    let raws = statement
        .query_map([i64::from(height)], raw_transaction)?
        .collect::<Result<Vec<_>, _>>()?;
    raws.into_iter().map(transaction_row).collect()
}

fn with_transactions(
    connection: &Connection,
    raw: Option<RawBlock>,
) -> Result<Option<StoredBlock>, DatabaseError> {
    let Some(raw) = raw else { return Ok(None) };
    let block = block_row(raw)?;
    let transactions = block_transactions(connection, block.height)?;
    if u32::try_from(transactions.len()).ok() != Some(block.number_of_transactions) {
        return Err(corrupt(
            "transactions",
            format!(
                "block {} counts {} transactions and has {} rows",
                block.height,
                block.number_of_transactions,
                transactions.len()
            ),
        ));
    }
    Ok(Some(StoredBlock {
        block,
        transactions,
    }))
}

/// Runs `read` inside one read transaction when the connection is in autocommit mode, so that a
/// block row and its transaction rows come from one snapshot; inside a chunk the chunk's own
/// transaction already is one.
pub(crate) fn in_snapshot<T>(
    connection: &Connection,
    read: impl FnOnce() -> Result<T, DatabaseError>,
) -> Result<T, DatabaseError> {
    if !connection.is_autocommit() {
        return read();
    }
    let snapshot = connection.unchecked_transaction()?;
    let value = read()?;
    snapshot.commit()?;
    Ok(value)
}

pub(crate) fn last_block(connection: &Connection) -> Result<Option<StoredBlock>, DatabaseError> {
    in_snapshot(connection, || last_block_in(connection))
}

fn last_block_in(connection: &Connection) -> Result<Option<StoredBlock>, DatabaseError> {
    let raw = connection
        .prepare_cached(&format!(
            "SELECT {BLOCK_COLUMNS} FROM blocks ORDER BY height DESC LIMIT 1"
        ))?
        .query_row([], raw_block)
        .optional()?;
    with_transactions(connection, raw)
}

pub(crate) fn tip_height(connection: &Connection) -> Result<Option<u32>, DatabaseError> {
    let height: Option<i64> =
        connection.query_row("SELECT MAX(height) FROM blocks", [], |row| row.get(0))?;
    height
        .map(|height| read_u32("blocks", "height", height))
        .transpose()
}

pub(crate) fn block_at(
    connection: &Connection,
    height: u32,
) -> Result<Option<StoredBlock>, DatabaseError> {
    in_snapshot(connection, || block_at_in(connection, height))
}

fn block_at_in(connection: &Connection, height: u32) -> Result<Option<StoredBlock>, DatabaseError> {
    let raw = connection
        .prepare_cached(&format!(
            "SELECT {BLOCK_COLUMNS} FROM blocks WHERE height = ?1"
        ))?
        .query_row([i64::from(height)], raw_block)
        .optional()?;
    with_transactions(connection, raw)
}

pub(crate) fn block_by_id(
    connection: &Connection,
    id: &[u8; 32],
) -> Result<Option<StoredBlock>, DatabaseError> {
    in_snapshot(connection, || block_by_id_in(connection, id))
}

fn block_by_id_in(
    connection: &Connection,
    id: &[u8; 32],
) -> Result<Option<StoredBlock>, DatabaseError> {
    let raw = connection
        .prepare_cached(&format!("SELECT {BLOCK_COLUMNS} FROM blocks WHERE id = ?1"))?
        .query_row([id.as_slice()], raw_block)
        .optional()?;
    with_transactions(connection, raw)
}

pub(crate) fn blocks(
    connection: &Connection,
    from: u32,
    to: u32,
    limit: u32,
) -> Result<Vec<StoredBlock>, DatabaseError> {
    // A read outside a write transaction takes one deferred read transaction, so that the blocks
    // and their transactions come from one snapshot; inside a chunk the chunk's own transaction
    // already is one.
    let snapshot = if connection.is_autocommit() {
        Some(connection.unchecked_transaction()?)
    } else {
        None
    };
    let mut statement = connection.prepare_cached(&format!(
        "SELECT {BLOCK_COLUMNS} FROM blocks WHERE height BETWEEN ?1 AND ?2 ORDER BY height LIMIT ?3"
    ))?;
    let raws = statement
        .query_map(
            [i64::from(from), i64::from(to), i64::from(limit)],
            raw_block,
        )?
        .collect::<Result<Vec<_>, _>>()?;
    let mut blocks = Vec::with_capacity(raws.len());
    for raw in raws {
        blocks.extend(with_transactions(connection, Some(raw))?);
    }
    drop(statement);
    if let Some(snapshot) = snapshot {
        snapshot.commit()?;
    }
    Ok(blocks)
}

pub(crate) fn block_id_at(
    connection: &Connection,
    height: u32,
) -> Result<Option<[u8; 32]>, DatabaseError> {
    let id: Option<Vec<u8>> = connection
        .prepare_cached("SELECT id FROM blocks WHERE height = ?1")?
        .query_row([i64::from(height)], |row| row.get(0))
        .optional()?;
    id.map(|id| read_array("blocks", "id", &id)).transpose()
}

pub(crate) fn producer_at(
    connection: &Connection,
    height: u32,
) -> Result<Option<ProducerRow>, DatabaseError> {
    let row: Option<(Vec<u8>, Vec<u8>)> = connection
        .prepare_cached("SELECT id, producer FROM blocks WHERE height = ?1")?
        .query_row([i64::from(height)], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?;
    row.map(|(id, producer)| {
        Ok(ProducerRow {
            id: read_array("blocks", "id", &id)?,
            producer: read_array("blocks", "producer", &producer)?,
        })
    })
    .transpose()
}

pub(crate) fn forged_transaction_ids(
    connection: &Connection,
    from: u32,
    to: u32,
    limit: u32,
) -> Result<Vec<[u8; 32]>, DatabaseError> {
    let mut statement = connection.prepare_cached(
        "SELECT id FROM transactions WHERE block_height BETWEEN ?1 AND ?2 \
         ORDER BY block_height, sequence LIMIT ?3",
    )?;
    let ids = statement
        .query_map([i64::from(from), i64::from(to), i64::from(limit)], |row| {
            row.get::<_, Vec<u8>>(0)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    ids.iter()
        .map(|id| read_array("transactions", "id", id))
        .collect()
}

pub(crate) fn transaction(
    connection: &Connection,
    id: &[u8; 32],
) -> Result<Option<TransactionRow>, DatabaseError> {
    let raw = connection
        .prepare_cached(&format!(
            "SELECT {TRANSACTION_COLUMNS} FROM transactions WHERE id = ?1"
        ))?
        .query_row([id.as_slice()], raw_transaction)
        .optional()?;
    raw.map(transaction_row).transpose()
}

/// The transactions of type `group`/`id` sent by `sender`, by height then sequence, the rows after
/// the place `after` (`(height, sequence)` of the last row of the page before), at most `limit`.
pub(crate) fn transactions_by_sender_type(
    connection: &Connection,
    sender: &[u8; 32],
    group: u32,
    id: u16,
    after: Option<(u32, u32)>,
    limit: u32,
) -> Result<Vec<TransactionRow>, DatabaseError> {
    let (height, sequence) = after.map_or((-1, -1), |(height, sequence)| {
        (i64::from(height), i64::from(sequence))
    });
    let mut statement = connection.prepare_cached(&format!(
        "SELECT {TRANSACTION_COLUMNS} FROM transactions \
         WHERE sender = ?1 AND type_group = ?2 AND type_id = ?3 \
         AND (block_height > ?4 OR (block_height = ?4 AND sequence > ?5)) \
         ORDER BY block_height, sequence LIMIT ?6"
    ))?;
    let raws = statement
        .query_map(
            rusqlite::params![
                sender.as_slice(),
                i64::from(group),
                i64::from(id),
                height,
                sequence,
                i64::from(limit)
            ],
            raw_transaction,
        )?
        .collect::<Result<Vec<_>, _>>()?;
    raws.into_iter().map(transaction_row).collect()
}

/// The rows of the blocks from `from` to `to`, both included, ascending, at most `limit` of them,
/// without their transactions.
pub(crate) fn block_rows(
    connection: &Connection,
    from: u32,
    to: u32,
    limit: u32,
) -> Result<Vec<BlockRow>, DatabaseError> {
    let mut statement = connection.prepare_cached(&format!(
        "SELECT {BLOCK_COLUMNS} FROM blocks WHERE height BETWEEN ?1 AND ?2 ORDER BY height LIMIT ?3"
    ))?;
    let raws = statement
        .query_map(
            [i64::from(from), i64::from(to), i64::from(limit)],
            raw_block,
        )?
        .collect::<Result<Vec<_>, _>>()?;
    raws.into_iter().map(block_row).collect()
}

/// The SQL condition that a transaction's type is one of the types in the JSON array bound to the
/// parameter `?{param}` (see [`types_json`]): the statement text is one for every list, so the
/// statement cache holds it once.
fn of_types(param: u8) -> String {
    format!("(type_group, type_id) IN (SELECT value ->> 0, value ->> 1 FROM json_each(?{param}))")
}

/// `types` as the JSON array of pairs that [`of_types`] reads (numbers only).
fn types_json(types: &[(u32, u16)]) -> String {
    let pairs: Vec<String> = types.iter().map(|(g, t)| format!("[{g},{t}]")).collect();
    format!("[{}]", pairs.join(","))
}

pub(crate) fn transactions_of_types(
    connection: &Connection,
    from: u32,
    to: u32,
    types: &[(u32, u16)],
    limit: u32,
) -> Result<Vec<TransactionRow>, DatabaseError> {
    let mut statement = connection.prepare_cached(&format!(
        "SELECT {TRANSACTION_COLUMNS} FROM transactions \
         WHERE block_height BETWEEN ?1 AND ?2 AND {} ORDER BY block_height, sequence LIMIT ?4",
        of_types(3)
    ))?;
    let raws = statement
        .query_map(
            rusqlite::params![
                i64::from(from),
                i64::from(to),
                types_json(types),
                i64::from(limit)
            ],
            raw_transaction,
        )?
        .collect::<Result<Vec<_>, _>>()?;
    raws.into_iter().map(transaction_row).collect()
}

pub(crate) fn sender_transactions(
    connection: &Connection,
    sender: &[u8; 32],
    types: &[(u32, u16)],
    limit: u32,
) -> Result<Vec<TransactionRow>, DatabaseError> {
    let mut statement = connection.prepare_cached(&format!(
        "SELECT {TRANSACTION_COLUMNS} FROM transactions WHERE sender = ?1 AND ({} OR rowid = \
         (SELECT rowid FROM transactions WHERE sender = ?1 ORDER BY block_height, sequence LIMIT 1)) \
         ORDER BY block_height, sequence LIMIT ?3",
        of_types(2)
    ))?;
    let raws = statement
        .query_map(
            rusqlite::params![sender.as_slice(), types_json(types), i64::from(limit)],
            raw_transaction,
        )?
        .collect::<Result<Vec<_>, _>>()?;
    raws.into_iter().map(transaction_row).collect()
}

/// The `(key, record)` rows of a table with a key of any length.
type Keyed = Vec<(Vec<u8>, Vec<u8>)>;

/// The `(key, record)` rows of a table with a 32-byte key.
type Keyed32 = Vec<([u8; 32], Vec<u8>)>;

/// Every `(key, record)` row of a table, ascending by key.
fn keyed_records(connection: &Connection, sql: &str) -> Result<Keyed, DatabaseError> {
    let mut statement = connection.prepare_cached(sql)?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn keyed32(table: &'static str, rows: Keyed) -> Result<Keyed32, DatabaseError> {
    rows.into_iter()
        .map(|(key, record)| Ok((read_array(table, "a key", &key)?, record)))
        .collect()
}

/// The one record of a singleton table (`supply`, `round_state` or `chain_state`).
fn singleton(connection: &Connection, sql: &str) -> Result<Option<Vec<u8>>, DatabaseError> {
    Ok(connection
        .prepare_cached(sql)?
        .query_row([], |row| row.get::<_, Vec<u8>>(0))
        .optional()?)
}

/// The record of the account at `address`.
pub(crate) fn account_record(
    connection: &Connection,
    address: &[u8; 32],
) -> Result<Option<Vec<u8>>, DatabaseError> {
    Ok(connection
        .prepare_cached("SELECT record FROM accounts WHERE address = ?1")?
        .query_row([address.as_slice()], |row| row.get::<_, Vec<u8>>(0))
        .optional()?)
}

/// The record of the name `name` (its bytes as the state keys them).
pub(crate) fn name_record(
    connection: &Connection,
    name: &[u8],
) -> Result<Option<Vec<u8>>, DatabaseError> {
    Ok(connection
        .prepare_cached("SELECT record FROM names WHERE name = ?1")?
        .query_row([name], |row| row.get::<_, Vec<u8>>(0))
        .optional()?)
}

/// The supply record, when the store holds a state.
pub(crate) fn supply_record(connection: &Connection) -> Result<Option<Vec<u8>>, DatabaseError> {
    singleton(connection, "SELECT record FROM supply WHERE id = 1")
}

/// The tip the state tables describe: the chain record's height and block id.
pub(crate) fn state_tip(connection: &Connection) -> Result<Option<(u32, [u8; 32])>, DatabaseError> {
    let row: Option<(i64, Vec<u8>)> = connection
        .prepare_cached("SELECT height, block_id FROM chain_state WHERE id = 1")?
        .query_row([], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?;
    row.map(|(height, id)| {
        Ok((
            read_u32("chain_state", "height", height)?,
            read_array("chain_state", "block_id", &id)?,
        ))
    })
    .transpose()
}

/// Visit the account records ascending by address, one row at a time (no table is held in
/// memory), until `visit` answers `false`.
pub(crate) fn each_account(
    connection: &Connection,
    visit: &mut dyn FnMut(&[u8; 32], &[u8]) -> bool,
) -> Result<(), DatabaseError> {
    let mut statement =
        connection.prepare_cached("SELECT address, record FROM accounts ORDER BY address")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let key = row
            .get_ref(0)?
            .as_blob()
            .map_err(|error| corrupt("accounts", error.to_string()))?;
        let address: [u8; 32] = read_array("accounts", "a key", key)?;
        let record = row
            .get_ref(1)?
            .as_blob()
            .map_err(|error| corrupt("accounts", error.to_string()))?;
        if !visit(&address, record) {
            break;
        }
    }
    Ok(())
}

pub(crate) fn state_records(connection: &Connection) -> Result<StoredState, DatabaseError> {
    let chain = singleton(connection, "SELECT record FROM chain_state WHERE id = 1")?;
    let supply = singleton(connection, "SELECT record FROM supply WHERE id = 1")?;
    let round = singleton(connection, "SELECT record FROM round_state WHERE id = 1")?;
    let accounts = keyed32(
        "accounts",
        keyed_records(
            connection,
            "SELECT address, record FROM accounts ORDER BY address",
        )?,
    )?;
    let validators = keyed32(
        "validators",
        keyed_records(
            connection,
            "SELECT account, record FROM validators ORDER BY account",
        )?,
    )?;
    let key_index = keyed32(
        "key_index",
        keyed_records(
            connection,
            "SELECT key_id, record FROM key_index ORDER BY key_id",
        )?,
    )?;
    let names = keyed_records(connection, "SELECT name, record FROM names ORDER BY name")?;
    let assets = keyed32(
        "asset_records",
        keyed_records(
            connection,
            "SELECT asset_id, record FROM asset_records ORDER BY asset_id",
        )?,
    )?;
    let asset_layer = singleton(connection, "SELECT record FROM asset_layer WHERE id = 1")?;
    let escrow = keyed32(
        "escrow_entries",
        keyed_records(
            connection,
            "SELECT escrow_id, record FROM escrow_entries ORDER BY escrow_id",
        )?,
    )?;
    let Some(chain) = chain else {
        // A store that has never held a state has no state row at all.
        if accounts.is_empty()
            && validators.is_empty()
            && key_index.is_empty()
            && names.is_empty()
            && assets.is_empty()
            && asset_layer.is_none()
            && escrow.is_empty()
            && supply.is_none()
            && round.is_none()
        {
            return Ok(StoredState::default());
        }
        return Err(corrupt(
            "chain_state",
            "state records are stored without a chain record",
        ));
    };
    let supply =
        supply.ok_or_else(|| corrupt("supply", "the chain record has no supply record"))?;
    let round =
        round.ok_or_else(|| corrupt("round_state", "the chain record has no round record"))?;
    Ok(StoredState {
        accounts,
        validators,
        key_index,
        names,
        assets,
        asset_layer,
        escrow,
        supply,
        round,
        chain,
    })
}

/// The layers' marker record, empty where no block has written one.
pub(crate) fn layers_marker(connection: &Connection) -> Result<Vec<u8>, DatabaseError> {
    Ok(singleton(connection, "SELECT record FROM asset_layer WHERE id = 1")?.unwrap_or_default())
}

/// The record of the open escrow entry `escrow_id`.
pub(crate) fn escrow_record(
    connection: &Connection,
    escrow_id: &[u8; 32],
) -> Result<Option<Vec<u8>>, DatabaseError> {
    Ok(connection
        .prepare_cached("SELECT record FROM escrow_entries WHERE escrow_id = ?1")?
        .query_row([escrow_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))
        .optional()?)
}

/// Up to `limit` open escrow records ascending by id, after `after` when it is given.
pub(crate) fn escrow_records_page(
    connection: &Connection,
    after: Option<&[u8; 32]>,
    limit: u32,
) -> Result<KeyedRecords, DatabaseError> {
    let map = |row: &Row<'_>| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?));
    let rows = match after {
        Some(after) => connection
            .prepare_cached(
                "SELECT escrow_id, record FROM escrow_entries WHERE escrow_id > ?1 \
                 ORDER BY escrow_id LIMIT ?2",
            )?
            .query_map(rusqlite::params![after.as_slice(), i64::from(limit)], map)?
            .collect::<Result<Vec<_>, _>>()?,
        None => connection
            .prepare_cached(
                "SELECT escrow_id, record FROM escrow_entries ORDER BY escrow_id LIMIT ?1",
            )?
            .query_map([i64::from(limit)], map)?
            .collect::<Result<Vec<_>, _>>()?,
    };
    keyed32("escrow_entries", rows)
}

const ESCROW_COLUMNS: &str = "escrow_id, kind, asset_id, sender, recipient, amount, opened_height, \
    opened_transaction, state, closed_height, closed_transaction, secret";

/// An escrow index row as SQLite returns it, before its values are range-checked.
type RawEscrow = (
    Vec<u8>,
    i64,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    i64,
    Vec<u8>,
    i64,
    Option<i64>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

fn escrow_raw(row: &Row<'_>) -> rusqlite::Result<RawEscrow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
    ))
}

fn escrow_row(raw: RawEscrow) -> Result<EscrowIndexRow, DatabaseError> {
    const T: &str = "escrow_index";
    let (
        id,
        kind,
        asset,
        sender,
        recipient,
        amount,
        opened,
        opened_tx,
        state,
        closed,
        closed_tx,
        secret,
    ) = raw;
    Ok(EscrowIndexRow {
        escrow_id: read_array(T, "escrow_id", &id)?,
        kind: read_u8(T, "kind", kind)?,
        asset_id: read_array(T, "asset_id", &asset)?,
        sender: read_array(T, "sender", &sender)?,
        recipient: read_array(T, "recipient", &recipient)?,
        amount: read_amount(T, &amount)?,
        opened_height: read_u32(T, "opened_height", opened)?,
        opened_transaction: read_array(T, "opened_transaction", &opened_tx)?,
        state: read_u8(T, "state", state)?,
        closed_height: closed
            .map(|h| read_u32(T, "closed_height", h))
            .transpose()?,
        closed_transaction: closed_tx
            .map(|bytes| read_array(T, "closed_transaction", &bytes))
            .transpose()?,
        secret: secret
            .map(|bytes| read_array(T, "secret", &bytes))
            .transpose()?,
    })
}

/// The index row of the escrow entry `escrow_id`.
pub(crate) fn escrow_index_row(
    connection: &Connection,
    escrow_id: &[u8; 32],
) -> Result<Option<EscrowIndexRow>, DatabaseError> {
    connection
        .prepare_cached(&format!(
            "SELECT {ESCROW_COLUMNS} FROM escrow_index WHERE escrow_id = ?1"
        ))?
        .query_row([escrow_id.as_slice()], escrow_raw)
        .optional()?
        .map(escrow_row)
        .transpose()
}

/// The conditions of `filter` as a fragment (empty, or ` WHERE ...`) and its values, in order.
/// The conditions are fixed fragments; every value is a parameter.
fn escrow_conditions(
    filter: &EscrowFilter,
    after: Option<(u32, [u8; 32])>,
) -> (String, Vec<rusqlite::types::Value>) {
    let mut conditions: Vec<&str> = Vec::new();
    let mut values: Vec<rusqlite::types::Value> = Vec::new();
    if let Some((account, role)) = &filter.account {
        let account = account.to_vec();
        conditions.push(match role {
            EscrowRole::Sender => "sender = ?",
            EscrowRole::Recipient => "recipient = ?",
            EscrowRole::Either => "(sender = ? OR recipient = ?)",
        });
        values.push(account.clone().into());
        if *role == EscrowRole::Either {
            values.push(account.into());
        }
    }
    if let Some(kind) = filter.kind {
        conditions.push("kind = ?");
        values.push(i64::from(kind).into());
    }
    if let Some(state) = filter.state {
        conditions.push("state = ?");
        values.push(i64::from(state).into());
    }
    if let Some(asset) = &filter.asset {
        conditions.push("asset_id = ?");
        values.push(asset.to_vec().into());
    }
    if let Some((height, id)) = after {
        // The first condition lets the index seek to the height; the second is the exact place.
        conditions.push("opened_height >= ?");
        values.push(i64::from(height).into());
        conditions.push("(opened_height, escrow_id) > (?, ?)");
        values.push(i64::from(height).into());
        values.push(id.to_vec().into());
    }
    let wher = if conditions.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", conditions.join(" AND "))
    };
    (wher, values)
}

/// A page of the escrow index in opening order (height, then id) under `filter`, with the number
/// of rows the filter matches in all.
pub(crate) fn escrow_index_page(
    connection: &Connection,
    filter: &EscrowFilter,
    offset: u32,
    limit: u32,
) -> Result<(Vec<EscrowIndexRow>, u64), DatabaseError> {
    let (wher, values) = escrow_conditions(filter, None);
    let total: i64 = connection
        .prepare_cached(&format!("SELECT COUNT(*) FROM escrow_index{wher}"))?
        .query_row(rusqlite::params_from_iter(values.iter()), |row| row.get(0))?;
    let mut page_values = values;
    page_values.push(i64::from(limit).into());
    page_values.push(i64::from(offset).into());
    let raw = connection
        .prepare_cached(&format!(
            "SELECT {ESCROW_COLUMNS} FROM escrow_index{wher} \
             ORDER BY opened_height, escrow_id LIMIT ? OFFSET ?"
        ))?
        .query_map(rusqlite::params_from_iter(page_values.iter()), escrow_raw)?
        .collect::<Result<Vec<_>, _>>()?;
    let rows = raw.into_iter().map(escrow_row).collect::<Result<_, _>>()?;
    let total = u64::try_from(total).map_err(|_| corrupt("escrow_index", "a negative count"))?;
    Ok((rows, total))
}

/// Up to `limit` rows of the escrow index in opening order (height, then id) under `filter`, the
/// ones after the place `after` (an opening height and an id) when it is given. It counts nothing
/// and skips nothing: the cost is the rows read, whatever the place.
pub(crate) fn escrow_index_after(
    connection: &Connection,
    filter: &EscrowFilter,
    after: Option<(u32, [u8; 32])>,
    limit: u32,
) -> Result<Vec<EscrowIndexRow>, DatabaseError> {
    let (wher, mut values) = escrow_conditions(filter, after);
    values.push(i64::from(limit).into());
    let raw = connection
        .prepare_cached(&format!(
            "SELECT {ESCROW_COLUMNS} FROM escrow_index{wher} \
             ORDER BY opened_height, escrow_id LIMIT ?"
        ))?
        .query_map(rusqlite::params_from_iter(values.iter()), escrow_raw)?
        .collect::<Result<Vec<_>, _>>()?;
    raw.into_iter().map(escrow_row).collect()
}

/// The record of the asset `asset_id`.
pub(crate) fn asset_record(
    connection: &Connection,
    asset_id: &[u8; 32],
) -> Result<Option<Vec<u8>>, DatabaseError> {
    Ok(connection
        .prepare_cached("SELECT record FROM asset_records WHERE asset_id = ?1")?
        .query_row([asset_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))
        .optional()?)
}

/// Up to `limit` asset records ascending by asset id, after `after` when it is given.
pub(crate) fn asset_records_page(
    connection: &Connection,
    after: Option<&[u8; 32]>,
    limit: u32,
) -> Result<KeyedRecords, DatabaseError> {
    let map = |row: &Row<'_>| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?));
    let rows = match after {
        Some(after) => connection
            .prepare_cached(
                "SELECT asset_id, record FROM asset_records WHERE asset_id > ?1 \
                 ORDER BY asset_id LIMIT ?2",
            )?
            .query_map(rusqlite::params![after.as_slice(), i64::from(limit)], map)?
            .collect::<Result<Vec<_>, _>>()?,
        None => connection
            .prepare_cached(
                "SELECT asset_id, record FROM asset_records ORDER BY asset_id LIMIT ?1",
            )?
            .query_map([i64::from(limit)], map)?
            .collect::<Result<Vec<_>, _>>()?,
    };
    keyed32("asset_records", rows)
}

fn asset_index_of(row: &Row<'_>) -> rusqlite::Result<RawIndex> {
    Ok(RawIndex {
        asset_id: row.get(0)?,
        transaction_id: row.get(1)?,
        height: row.get(2)?,
        creator: row.get(3)?,
        symbol: row.get(4)?,
    })
}

/// An index row as SQLite returns it, before its values are range-checked.
struct RawIndex {
    asset_id: Vec<u8>,
    transaction_id: Vec<u8>,
    height: i64,
    creator: Vec<u8>,
    symbol: Vec<u8>,
}

fn index_row(raw: RawIndex) -> Result<AssetIndexRow, DatabaseError> {
    const T: &str = "asset_index";
    Ok(AssetIndexRow {
        asset_id: read_array(T, "asset_id", &raw.asset_id)?,
        transaction_id: read_array(T, "transaction_id", &raw.transaction_id)?,
        height: read_u32(T, "height", raw.height)?,
        creator: read_array(T, "creator", &raw.creator)?,
        symbol: raw.symbol,
    })
}

const INDEX_COLUMNS: &str = "asset_id, transaction_id, height, creator, symbol";

/// The index row of the asset `asset_id`.
pub(crate) fn asset_index_row(
    connection: &Connection,
    asset_id: &[u8; 32],
) -> Result<Option<AssetIndexRow>, DatabaseError> {
    connection
        .prepare_cached(&format!(
            "SELECT {INDEX_COLUMNS} FROM asset_index WHERE asset_id = ?1"
        ))?
        .query_row([asset_id.as_slice()], asset_index_of)
        .optional()?
        .map(index_row)
        .transpose()
}

/// A page of the asset index in creation order (height, then asset id), with the number of rows
/// the filter matches in all.
pub(crate) fn asset_index_page(
    connection: &Connection,
    filter: &AssetFilter,
    offset: u32,
    limit: u32,
) -> Result<(Vec<AssetIndexRow>, u64), DatabaseError> {
    asset_index_ordered(connection, filter, offset, limit, "height, asset_id")
}

/// A page of the asset index in the order of the asset id, with the number of rows the filter
/// matches in all.
pub(crate) fn asset_index_id_page(
    connection: &Connection,
    filter: &AssetFilter,
    offset: u32,
    limit: u32,
) -> Result<(Vec<AssetIndexRow>, u64), DatabaseError> {
    asset_index_ordered(connection, filter, offset, limit, "asset_id")
}

/// A page of the asset index cut from the rows of `filter` in the order `order` (a column list of
/// this module, never a request's text), with the number of rows the filter matches in all.
fn asset_index_ordered(
    connection: &Connection,
    filter: &AssetFilter,
    offset: u32,
    limit: u32,
    order: &str,
) -> Result<(Vec<AssetIndexRow>, u64), DatabaseError> {
    let (condition, keys): (&str, &[&dyn rusqlite::ToSql]) = match filter {
        AssetFilter::All => ("1", &[]),
        AssetFilter::Creator(creator) => ("creator = ?", &[creator]),
        AssetFilter::Symbol(symbol) => ("symbol = ?", &[symbol]),
        AssetFilter::CreatorSymbol(creator, symbol) => {
            ("creator = ? AND symbol = ?", &[creator, symbol])
        }
    };
    let total: i64 = connection
        .prepare_cached(&format!(
            "SELECT COUNT(*) FROM asset_index WHERE {condition}"
        ))?
        .query_row(keys, |row| row.get(0))?;
    let mut statement = connection.prepare_cached(&format!(
        "SELECT {INDEX_COLUMNS} FROM asset_index WHERE {condition} \
         ORDER BY {order} LIMIT ? OFFSET ?"
    ))?;
    let bounds: [&dyn rusqlite::ToSql; 2] = [&limit, &offset];
    let params = rusqlite::params_from_iter(keys.iter().copied().chain(bounds));
    let raw = statement
        .query_map(params, asset_index_of)?
        .collect::<Result<Vec<_>, _>>()?;
    let rows = raw.into_iter().map(index_row).collect::<Result<_, _>>()?;
    let total = u64::try_from(total).map_err(|_| corrupt("asset_index", "a negative count"))?;
    Ok((rows, total))
}

/// A page of the exits of one asset in block order, with the number of its exits in all.
pub(crate) fn asset_exits(
    connection: &Connection,
    asset_id: &[u8; 32],
    offset: u32,
    limit: u32,
) -> Result<(Vec<AssetExitRow>, u64), DatabaseError> {
    const T: &str = "asset_exits";
    let total: i64 = connection
        .prepare_cached("SELECT COUNT(*) FROM asset_exits WHERE asset_id = ?1")?
        .query_row([asset_id.as_slice()], |row| row.get(0))?;
    let mut statement = connection.prepare_cached(
        "SELECT transaction_id, height, sequence, sender, amount, memo FROM asset_exits \
         WHERE asset_id = ?1 ORDER BY height, sequence LIMIT ?2 OFFSET ?3",
    )?;
    let raw = statement
        .query_map(
            rusqlite::params![asset_id.as_slice(), i64::from(limit), i64::from(offset)],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                ))
            },
        )?
        .collect::<Result<Vec<_>, _>>()?;
    let mut rows = Vec::with_capacity(raw.len());
    for (transaction_id, height, sequence, sender, amount, memo) in raw {
        rows.push(AssetExitRow {
            transaction_id: read_array(T, "transaction_id", &transaction_id)?,
            height: read_u32(T, "height", height)?,
            sequence: read_u16(T, "sequence", sequence)?,
            asset_id: *asset_id,
            sender: read_array(T, "sender", &sender)?,
            amount: read_amount(T, &amount)?,
            memo,
        });
    }
    let total = u64::try_from(total).map_err(|_| corrupt(T, "a negative count"))?;
    Ok((rows, total))
}

pub(crate) fn undo(connection: &Connection, height: u32) -> Result<Option<UndoRow>, DatabaseError> {
    let record: Option<Vec<u8>> = connection
        .prepare_cached("SELECT record FROM undo WHERE height = ?1")?
        .query_row([i64::from(height)], |row| row.get(0))
        .optional()?;
    Ok(record.map(|record| UndoRow { height, record }))
}

pub(crate) fn undo_window(connection: &Connection) -> Result<Option<(u32, u32)>, DatabaseError> {
    let (low, high): (Option<i64>, Option<i64>) =
        connection.query_row("SELECT MIN(height), MAX(height) FROM undo", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
    match (low, high) {
        (Some(low), Some(high)) => Ok(Some((
            read_u32("undo", "height", low)?,
            read_u32("undo", "height", high)?,
        ))),
        _ => Ok(None),
    }
}

pub(crate) fn round(
    connection: &Connection,
    round: u32,
) -> Result<Option<RoundRow>, DatabaseError> {
    let mut statement = connection.prepare_cached(
        "SELECT position, validator FROM rounds WHERE round = ?1 ORDER BY position",
    )?;
    let rows = statement
        .query_map([i64::from(round)], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if rows.is_empty() {
        return Ok(None);
    }
    let mut validators = Vec::with_capacity(rows.len());
    for (expected, (position, validator)) in (0i64..).zip(rows) {
        if position != expected {
            return Err(corrupt(
                "rounds",
                format!("round {round} skips position {expected}"),
            ));
        }
        validators.push(read_array("rounds", "validator", &validator)?);
    }
    Ok(Some(RoundRow { round, validators }))
}

pub(crate) fn round_keys(
    connection: &Connection,
    round: u32,
) -> Result<Option<Vec<RoundKeyRow>>, DatabaseError> {
    let mut statement = connection.prepare_cached(
        "SELECT position, key_id FROM round_keys WHERE round = ?1 ORDER BY position",
    )?;
    let rows = statement
        .query_map([i64::from(round)], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if rows.is_empty() {
        return Ok(None);
    }
    let mut keys = Vec::with_capacity(rows.len());
    for (expected, (position, key_id)) in (0i64..).zip(rows) {
        if position != expected {
            return Err(corrupt(
                "round_keys",
                format!("round {round} skips position {expected}"),
            ));
        }
        keys.push(RoundKeyRow {
            round,
            position: read_u32("round_keys", "position", position)?,
            key_id: read_array("round_keys", "key_id", &key_id)?,
        });
    }
    Ok(Some(keys))
}

pub(crate) fn missed_blocks(
    connection: &Connection,
    from: u32,
    limit: u32,
) -> Result<Vec<MissedRow>, DatabaseError> {
    let mut statement = connection.prepare_cached(
        "SELECT timestamp, height, validator FROM missed_blocks WHERE timestamp >= ?1 \
         ORDER BY timestamp LIMIT ?2",
    )?;
    let rows = statement
        .query_map([i64::from(from), i64::from(limit)], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(timestamp, height, validator)| {
            Ok(MissedRow {
                timestamp: read_u32("missed_blocks", "timestamp", timestamp)?,
                height: read_u32("missed_blocks", "height", height)?,
                validator: read_array("missed_blocks", "validator", &validator)?,
            })
        })
        .collect()
}

fn meta_value(connection: &Connection, key: &str) -> Result<Option<String>, DatabaseError> {
    Ok(connection
        .prepare_cached("SELECT value FROM meta WHERE key = ?1")?
        .query_row([key], |row| row.get::<_, String>(0))
        .optional()?)
}

pub(crate) fn meta(connection: &Connection) -> Result<Option<ChainMeta>, DatabaseError> {
    let schema = meta_value(connection, "schema_version")?;
    let chain_id = meta_value(connection, "chain_id")?;
    let genesis_id = meta_value(connection, "genesis_id")?;
    let state_format = meta_value(connection, "state_format")?;
    if schema.is_none() && chain_id.is_none() && genesis_id.is_none() && state_format.is_none() {
        return Ok(None);
    }
    let (Some(schema), Some(chain_id), Some(genesis_id), Some(state_format)) =
        (schema, chain_id, genesis_id, state_format)
    else {
        return Err(corrupt(
            "meta",
            "the chain's identity is only partly stored",
        ));
    };
    let number = |what: &'static str, text: &str| -> Result<u64, DatabaseError> {
        text.parse::<u64>()
            .map_err(|_| corrupt("meta", format!("{what} is not a number")))
    };
    Ok(Some(ChainMeta {
        schema_version: u32::try_from(number("schema_version", &schema)?)
            .map_err(|_| corrupt("meta", "schema_version is out of range"))?,
        chain_id: number("chain_id", &chain_id)?,
        genesis_id: parse_hex32("meta", &genesis_id)?,
        state_format: u32::try_from(number("state_format", &state_format)?)
            .map_err(|_| corrupt("meta", "state_format is out of range"))?,
    }))
}

pub(crate) fn milestone_entries(
    connection: &Connection,
) -> Result<Vec<MilestoneEntryRow>, DatabaseError> {
    let mut statement = connection
        .prepare_cached("SELECT height, digest FROM milestone_entries ORDER BY height")?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(height, digest)| {
            Ok(MilestoneEntryRow {
                height: read_u32("milestone_entries", "height", height)?,
                digest: read_array("milestone_entries", "digest", &digest)?,
            })
        })
        .collect()
}

pub(crate) fn recovery_decisions(
    connection: &Connection,
) -> Result<Vec<RecoveryRow>, DatabaseError> {
    let mut statement = connection.prepare_cached(
        "SELECT round, set_id, record_hash, outcome, height FROM recovery_decisions ORDER BY round",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let table = "recovery_decisions";
    rows.into_iter()
        .map(|(round, set_id, hash, outcome, height)| {
            Ok(RecoveryRow {
                round: read_u32(table, "round", round)?,
                set_id: read_u32(table, "set_id", set_id)?,
                record_hash: read_array(table, "record_hash", &hash)?,
                applied: match outcome {
                    1 => true,
                    2 => false,
                    _ => return Err(corrupt(table, "an outcome other than 1 or 2")),
                },
                height: read_u32(table, "height", height)?,
            })
        })
        .collect()
}

pub(crate) fn finality_changes(
    connection: &Connection,
) -> Result<Vec<FinalityChangeRow>, DatabaseError> {
    let mut statement = connection.prepare_cached(
        "SELECT effect_round, election_height, leaving, entering, entrant_key_id, sequence
         FROM finality_changes ORDER BY effect_round",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, Vec<u8>>(4)?,
                row.get::<_, i64>(5)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let table = "finality_changes";
    rows.into_iter()
        .map(|(round, election, leaving, entering, key, sequence)| {
            Ok(FinalityChangeRow {
                effect_round: read_u32(table, "effect_round", round)?,
                election_height: read_u32(table, "election_height", election)?,
                leaving: read_array(table, "leaving", &leaving)?,
                entering: read_array(table, "entering", &entering)?,
                entrant_key_id: read_array(table, "entrant_key_id", &key)?,
                sequence: read_u32(table, "sequence", sequence)?,
            })
        })
        .collect()
}

pub(crate) fn validator_versions(
    connection: &Connection,
) -> Result<Vec<ValidatorVersionRow>, DatabaseError> {
    let mut statement = connection.prepare_cached(
        "SELECT validator, round, version FROM validator_versions ORDER BY validator",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(validator, round, version)| {
            Ok(ValidatorVersionRow {
                validator: read_array("validator_versions", "validator", &validator)?,
                round: read_u32("validator_versions", "round", round)?,
                version,
            })
        })
        .collect()
}
