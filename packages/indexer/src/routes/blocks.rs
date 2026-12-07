//! `/block` and `/block/transaction` (`docs/spec/api.md` sections 4.6 and 4.7), read from the
//! index: the header columns of the block, its stored transactions decoded from their bytes, and
//! the block-level transaction from the operations the index stored for it.
//!
//! A block above the indexed tip is `indexer_behind`: the indexer has not reached the height the
//! request names (`indexer.md` section 1, "Stamp"). The tip the confirmations count from is the
//! indexed tip.

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};

use super::errors::{ApiCode, ApiError};
use super::facts::{self, Facts};
use super::render::{self, block_identifier, transaction_identifier};
use super::request::{Fields, PartialBlock};
use super::search::{block_credits, corrupt, height_of, id32, u128_of};
use super::{Answer, Context, text};
use crate::writer::Tip;

/// The most operations the transactions of one `/block` answer carry before the rest are left to
/// `/block/transaction` (section 4.6).
const BLOCK_OPERATION_BOUND: usize = 2_000;

/// The columns of a block row.
const COLUMNS: &str = "height, id, previous, timestamp, version, producer, round, transactions,
    payload_length, size, total_fee, reward, burned_fees, forger_payout, payload_root,
    witness_root, economics_hash";

/// A block as the index stored it.
pub(super) struct StoredBlock {
    pub(super) height: u32,
    pub(super) id: [u8; 32],
    previous: [u8; 32],
    pub(super) timestamp: u32,
    version: i64,
    producer: [u8; 32],
    round: i64,
    pub(super) transactions: i64,
    payload_length: i64,
    size: i64,
    total_fee: u128,
    reward: u128,
    burned_fees: u128,
    forger_payout: u128,
    payload_root: [u8; 32],
    witness_root: [u8; 32],
    economics_hash: [u8; 32],
}

impl StoredBlock {
    /// The block as a stamp reads it.
    pub(super) fn tip(&self) -> Tip {
        Tip {
            height: self.height,
            id: self.id,
            timestamp: self.timestamp,
        }
    }
}

fn stored(row: &rusqlite::Row<'_>) -> Result<StoredBlock, ApiError> {
    Ok(StoredBlock {
        height: height_of(row.get(0)?)?,
        id: id32(row.get(1)?)?,
        previous: id32(row.get(2)?)?,
        timestamp: u32::try_from(row.get::<_, i64>(3)?).map_err(|_| corrupt("a block time"))?,
        version: row.get(4)?,
        producer: id32(row.get(5)?)?,
        round: row.get(6)?,
        transactions: row.get(7)?,
        payload_length: row.get(8)?,
        size: row.get(9)?,
        total_fee: u128_of(row.get(10)?)?,
        reward: u128_of(row.get(11)?)?,
        burned_fees: u128_of(row.get(12)?)?,
        forger_payout: u128_of(row.get(13)?)?,
        payload_root: id32(row.get(14)?)?,
        witness_root: id32(row.get(15)?)?,
        economics_hash: id32(row.get(16)?)?,
    })
}

fn load(
    connection: &Connection,
    key: &str,
    value: impl rusqlite::ToSql,
) -> Result<Option<StoredBlock>, ApiError> {
    connection
        .query_row(
            &format!("SELECT {COLUMNS} FROM blocks WHERE {key} = ?1"),
            [value],
            |row| Ok(stored(row)),
        )
        .optional()?
        .transpose()
}

/// The block the partial identifier names, within the blocks up to the indexed `tip`:
///
/// - neither part: the tip;
/// - an index: `block_not_found` below 1, `indexer_behind` above the indexed tip, else that block;
/// - a hash: that block, or `block_not_found`;
/// - both: `indexer_behind` when the index is above the indexed tip, whatever the hash; else the
///   block of the hash when it is at the index, and `block_identifier_conflict` when it is at
///   another height or names no block while the index is within the chain.
pub(super) fn resolve(
    connection: &Connection,
    tip: Tip,
    partial: PartialBlock,
) -> Result<StoredBlock, ApiError> {
    let not_found = || ApiError::new(ApiCode::BlockNotFound);
    let behind = || ApiError::new(ApiCode::IndexerBehind);
    let found = match (partial.index, partial.hash) {
        (None, None) => load(connection, "height", i64::from(tip.height))?,
        (Some(index), None) => {
            if index < 1 {
                return Err(not_found());
            }
            if index > tip.height {
                return Err(behind());
            }
            load(connection, "height", i64::from(index))?
        }
        (None, Some(hash)) => load(connection, "id", hash.as_slice())?,
        (Some(index), Some(_)) if index > tip.height => return Err(behind()),
        (Some(index), Some(hash)) => match load(connection, "id", hash.as_slice())? {
            Some(block) if block.height == index => Some(block),
            Some(_) => return Err(ApiError::new(ApiCode::BlockIdentifierConflict)),
            None if index >= 1 => return Err(ApiError::new(ApiCode::BlockIdentifierConflict)),
            None => None,
        },
    };
    found.ok_or_else(not_found)
}

/// `raw` added to the metadata of a rendered transaction.
fn with_raw(mut value: Value, bytes: &[u8]) -> Value {
    if let Some(metadata) = value.get_mut("metadata").and_then(Value::as_object_mut) {
        metadata.insert("raw".into(), Value::from(text::hex_text(bytes)));
    }
    value
}

fn operation_count(value: &Value) -> usize {
    value
        .get("operations")
        .and_then(Value::as_array)
        .map_or(0, Vec::len)
}

/// The block-level transaction of `row`, when it has operations.
fn block_level(
    context: &Context,
    connection: &Connection,
    row: &StoredBlock,
) -> Result<Option<Value>, ApiError> {
    let credits = block_credits(connection, row.height, row.transactions)?;
    let count = u32::try_from(row.transactions).map_err(|_| corrupt("a position"))?;
    render::block_level(context, &row.id, count, &credits)
}

/// The `metadata` of a block (section 2).
fn block_metadata(
    context: &Context,
    connection: &Connection,
    row: &StoredBlock,
    tip: u32,
    finalized: Option<u32>,
) -> Result<Value, ApiError> {
    let mut metadata = json!({
        "header_version": row.version,
        "timestamp_seconds": row.timestamp,
        "previous_block": text::hex_text(&row.previous),
        "number_of_transactions": row.transactions,
        "total_fee": text::amount_text(row.total_fee),
        "reward": text::amount_text(row.reward),
        "burned_fees": text::amount_text(row.burned_fees),
        "forger_payout": text::amount_text(row.forger_payout),
        "payload_length": row.payload_length,
        "payload_root": text::hex_text(&row.payload_root),
        "witness_root": text::hex_text(&row.witness_root),
        "economics_hash": text::hex_text(&row.economics_hash),
        "producer": render::address(context, &row.producer),
        "round": row.round,
        "confirmations": text::confirmations(tip, row.height),
    });
    if let Value::Object(map) = &mut metadata {
        if let Some(finalized) = finalized {
            map.insert("finalized".into(), Value::from(row.height <= finalized));
        }
        map.insert("size".into(), Value::from(row.size));
        // The per-asset totals, where the asset layer is in force for the block.
        let params = render::params_of_indexed(context, connection, row.height)?;
        if params.seedbed_features().any() {
            let totals = facts::totals_at(connection, row.height, None)?;
            let facts = Facts::for_assets(connection, true, totals.keys().copied())?;
            map.insert("asset_totals".into(), facts::totals_value(&totals, &facts)?);
        }
    }
    Ok(metadata)
}

/// `/block` (section 4.6): the block with its transactions until the operations so far would
/// exceed 2,000, and the identifiers of the transactions left out, in block order.
pub fn block(context: &Context, fields: &Fields) -> Answer {
    let partial = PartialBlock::read(fields, "block_identifier")?;
    let include_raw = fields.flag("include_raw", false)?;
    context.read_tip(|connection, tip| {
        let finalized = render::finalized_at(connection, tip.height)?;
        let row = resolve(connection, tip, partial)?;
        let mut statement = connection.prepare(
            "SELECT position, id, bytes FROM transactions WHERE height = ?1 ORDER BY position",
        )?;
        let stored = statement
            .query_map([i64::from(row.height)], |each| {
                Ok((
                    each.get::<_, i64>(0)?,
                    each.get::<_, Vec<u8>>(1)?,
                    each.get::<_, Vec<u8>>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut shown: Vec<Value> = Vec::new();
        let mut left_out: Vec<Value> = Vec::new();
        let mut operations = 0_usize;
        let mut full = false;
        for (position, id, bytes) in stored {
            let id = id32(id)?;
            // Once the bound is reached the rest are named and not rendered.
            if full {
                left_out.push(transaction_identifier(&id));
                continue;
            }
            let decoded = render::decode(context, connection, row.height, &bytes)?;
            let position = u32::try_from(position).map_err(|_| corrupt("a position"))?;
            let mut value = render::transaction(
                context, connection, &decoded, row.height, position, tip.height, finalized,
            )?;
            if include_raw {
                value = with_raw(value, &bytes);
            }
            let count = operation_count(&value);
            if operations.saturating_add(count) <= BLOCK_OPERATION_BOUND {
                operations = operations.saturating_add(count);
                shown.push(value);
            } else {
                full = true;
                left_out.push(transaction_identifier(&id));
            }
        }
        if let Some(value) = block_level(context, connection, &row)? {
            if !full && operations.saturating_add(operation_count(&value)) <= BLOCK_OPERATION_BOUND
            {
                shown.push(value);
            } else {
                left_out.push(transaction_identifier(&row.id));
            }
        }
        // The genesis block's parent is itself.
        let parent = if row.height <= 1 {
            block_identifier(1, &row.id)
        } else {
            block_identifier(row.height.saturating_sub(1), &row.previous)
        };
        let mut answer = Map::new();
        answer.insert(
            "block".into(),
            json!({
                "block_identifier": block_identifier(row.height, &row.id),
                "parent_block_identifier": parent,
                "timestamp": text::unix_ms(context.network.epoch_seconds, row.timestamp),
                "transactions": shown,
                "metadata": block_metadata(context, connection, &row, tip.height, finalized)?,
            }),
        );
        if !left_out.is_empty() {
            answer.insert("other_transactions".into(), Value::Array(left_out));
        }
        Ok(answer)
    })
}

/// `/block/transaction` (section 4.7): one transaction of a block, the block-level one by giving
/// the block's own hash.
pub fn transaction(context: &Context, fields: &Fields) -> Answer {
    // The block identifier is a full one: both fields, judged before anything is read.
    fields.req_object("block_identifier", &["index", "hash"], &["index", "hash"])?;
    let partial = PartialBlock::read(fields, "block_identifier")?;
    let wanted = fields.req_object("transaction_identifier", &["hash"], &["hash"])?;
    let id = text::parse_hash(wanted.req_text("hash")?, &wanted.path_of("hash"))?;
    let include_raw = fields.flag("include_raw", false)?;
    let (Some(index), Some(hash)) = (partial.index, partial.hash) else {
        return Err(ApiError::new(ApiCode::BlockNotFound));
    };
    context.read_tip(|connection, tip| {
        // A block identifier whose two parts name different blocks is not on the chain; one
        // whose index the indexer has not reached is `indexer_behind`.
        if index > tip.height {
            return Err(ApiError::new(ApiCode::IndexerBehind));
        }
        let row = match load(connection, "id", hash.as_slice())? {
            Some(block) if block.height == index => block,
            _ => return Err(ApiError::new(ApiCode::BlockNotFound)),
        };
        let found = if id == row.id {
            block_level(context, connection, &row)?
        } else {
            let stored: Option<(i64, Vec<u8>)> = connection
                .query_row(
                    "SELECT position, bytes FROM transactions WHERE id = ?1 AND height = ?2",
                    params![id.as_slice(), i64::from(row.height)],
                    |each| Ok((each.get(0)?, each.get(1)?)),
                )
                .optional()?;
            match stored {
                None => None,
                Some((position, bytes)) => {
                    let decoded = render::decode(context, connection, row.height, &bytes)?;
                    let position = u32::try_from(position).map_err(|_| corrupt("a position"))?;
                    let finalized = render::finalized_at(connection, tip.height)?;
                    let value = render::transaction(
                        context, connection, &decoded, row.height, position, tip.height, finalized,
                    )?;
                    Some(if include_raw {
                        with_raw(value, &bytes)
                    } else {
                        value
                    })
                }
            }
        };
        let transaction = found.ok_or_else(|| ApiError::new(ApiCode::TransactionNotFound))?;
        let mut answer = Map::new();
        answer.insert("transaction".into(), transaction);
        Ok(answer)
    })
}
