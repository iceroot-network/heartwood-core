//! The history routes of the asset release (`docs/spec/indexer.md` sections 2.19 to 2.22):
//! `/asset/transactions`, `/asset/holders`, `/lock/list` and `/swap/list`, read from the tables
//! the index keeps for native assets, locks and swaps. Each is served only where its feature is in
//! force for the next block ([`served_now`]); elsewhere it is `route_not_found`, as on every
//! network before the release.

use heartwood_crypto::managers::seedbed::SeedbedFeatures;
use heartwood_primitives::AssetId;
use serde_json::{Map, Value, json};

use super::blocks::resolve;
use super::errors::{ApiCode, ApiError};
use super::facts::{Facts, native_currency};
use super::render::{self, block_identifier, transaction_identifier};
use super::request::{Fields, PartialBlock, address_field, heights};
use super::search::{
    Where, blob, counted, finish, height_of, id32, int, page_rows, read_at, start, u128_of,
};
use super::{Answer, Context, RouteSpec, text};
use crate::schema::HOLDERS_TIP_KEY;
use crate::writer::Tip;

/// The features of the asset release in force for the block after the indexed tip.
pub fn features_next(context: &Context) -> Result<SeedbedFeatures, ApiError> {
    context.read(|snapshot| {
        let params = match snapshot.tip {
            Some(tip) => render::params_after_indexed(context, snapshot.connection, tip.height)?,
            None => context.milestones.at(1),
        };
        Ok(params.seedbed_features())
    })
}

/// Whether the route of `spec` is served now. The history routes of the asset release exist only
/// where a feature of it is in force for the next block; every other route always is.
pub fn served_now(context: &Context, spec: &RouteSpec) -> Result<bool, ApiError> {
    match feature_of(spec) {
        Some(wanted) => Ok(wanted(&features_next(context)?)),
        None => Ok(true),
    }
}

/// Whether the route of `spec` is one of the asset release, whose existence depends on a feature.
pub fn gated(spec: &RouteSpec) -> bool {
    feature_of(spec).is_some()
}

fn feature_of(spec: &RouteSpec) -> Option<fn(&SeedbedFeatures) -> bool> {
    match spec.path {
        "/asset/transactions" | "/asset/holders" => Some(|features| features.assets),
        "/lock/list" => Some(|features| features.time_locks || features.htlc),
        "/swap/list" => Some(|features| features.swaps),
        _ => None,
    }
}

/// Whether the asset is one the index knows: ROOT, or a native asset it has seen created.
fn known(connection: &rusqlite::Connection, asset: &[u8; 32]) -> Result<bool, ApiError> {
    Ok(AssetId::from_bytes(*asset).is_root() || native_currency(connection, asset)?.is_some())
}

fn asset_field(fields: &Fields, name: &str) -> Result<Option<[u8; 32]>, ApiError> {
    match fields.text(name)? {
        Some(value) => {
            text::parse_asset(value, &fields.path_of(name)).map(|id| Some(*id.as_bytes()))
        }
        None => Ok(None),
    }
}

/// `/asset/transactions` (section 2.19): the transactions that name the asset in their body or
/// move it, newest first.
pub fn asset_transactions(context: &Context, fields: &Fields) -> Answer {
    let asset = asset_field(fields, "asset_id")?.ok_or_else(|| fields.missing("asset_id"))?;
    let page = fields.paging()?;
    context.read(|snapshot| {
        let tip = snapshot.tip.ok_or_else(ApiError::unavailable)?;
        let (min, max) = heights(fields, tip.height)?;
        let connection = snapshot.connection;
        if !known(connection, &asset)? {
            return Err(ApiError::new(ApiCode::AssetNotFound));
        }
        let indexed = tip;
        let tip = read_at(connection, tip, max)?;
        let mut filter = Where::default();
        filter.and("a.asset = ?", [blob(&asset)]);
        filter.and("a.height >= ? AND a.height <= ?", [int(min), int(max)]);
        let total = counted(
            context,
            indexed,
            connection,
            "asset_transactions a",
            &filter,
        )?;
        let sql = format!(
            "SELECT a.height, b.id, b.timestamp, t.id, t.type_name, t.sender
             FROM asset_transactions a JOIN blocks b ON b.height = a.height
             JOIN transactions t ON t.height = a.height AND t.position = a.position {}
             ORDER BY a.height DESC, a.position DESC LIMIT ? OFFSET ?",
            filter.sql()
        );
        let found = page_rows(connection, &sql, &filter, &page, |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Vec<u8>>(5)?,
            ))
        })?;
        let mut list = Vec::with_capacity(found.len());
        for (height, block, time, id, type_name, sender) in found {
            list.push(json!({
                "block_identifier": block_identifier(height_of(height)?, &id32(block)?),
                "timestamp": text::unix_ms(
                    context.network.epoch_seconds,
                    u32::try_from(time).map_err(|_| ApiError::internal())?
                ),
                "transaction_identifier": transaction_identifier(&id32(id)?),
                "type_name": type_name,
                "sender": render::address(context, &id32(sender)?),
            }));
        }
        let mut answer = start(context, tip)?;
        let returned = list.len();
        answer.insert("asset_id".into(), Value::from(text::hex_text(&asset)));
        answer.insert("transactions".into(), Value::Array(list));
        finish(&mut answer, &page, returned, total);
        Ok(answer)
    })
}

/// The condition that selects the holders of `asset` at the height `?2` from `balances b`: the
/// newest row of each account at or below it, above zero.
const HOLDERS: &str = "b.asset = ?1 AND b.height <= ?2
    AND b.balance != X'00000000000000000000000000000000'
    AND b.height = (SELECT MAX(c.height) FROM balances c
                    WHERE c.address = b.address AND c.asset = b.asset AND c.height <= ?2)";

/// Whether the table of current holders is exact for the indexed `tip` the snapshot reads: the
/// table exists and the file's marker names that tip (see `schema::HOLDERS_TIP_KEY`). A file the
/// writer has not extended yet, or one an indexer that does not keep the table wrote to, has no
/// such table or marker, and is read by scanning the balances.
fn holders_table_is_exact(connection: &rusqlite::Connection, tip: Tip) -> Result<bool, ApiError> {
    use rusqlite::OptionalExtension;
    let table: Option<i64> = connection
        .query_row(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'asset_holders'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if table.is_none() {
        return Ok(false);
    }
    let marker: Option<Vec<u8>> = connection
        .query_row(
            "SELECT value FROM meta WHERE key = ?1",
            [HOLDERS_TIP_KEY],
            |row| row.get(0),
        )
        .optional()?;
    let mut expected = tip.height.to_be_bytes().to_vec();
    expected.extend_from_slice(&tip.id);
    Ok(marker.as_deref() == Some(expected.as_slice()))
}

/// `/asset/holders` (section 2.20): the accounts whose liquid balance of the asset is above zero
/// at a block, by balance (descending) and then by address. At the indexed tip the page is read
/// from the table of current holders, in the order of its index, so the work is the page and the
/// holders it skips, not the history of the asset; any other block is read by scanning the
/// balances up to it.
pub fn asset_holders(context: &Context, fields: &Fields) -> Answer {
    let asset = asset_field(fields, "asset_id")?.ok_or_else(|| fields.missing("asset_id"))?;
    let partial = PartialBlock::read(fields, "block_identifier")?;
    let page = fields.paging()?;
    context.read_tip(|connection, tip| {
        if !known(connection, &asset)? {
            return Err(ApiError::new(ApiCode::AssetNotFound));
        }
        let at = resolve(connection, tip, partial)?.tip();
        let current = at.height == tip.height && holders_table_is_exact(connection, tip)?;
        // The total is a function of the asset and the block it is read at: it is remembered for
        // the indexed tip, with the height in the key.
        let key = format!("holders|{}|{}", text::hex_text(&asset), at.height);
        let total = context.reader.cached_count(tip, key, || {
            let total: i64 = if current {
                connection.query_row(
                    "SELECT COUNT(*) FROM asset_holders WHERE asset = ?1",
                    [asset.as_slice()],
                    |row| row.get(0),
                )?
            } else {
                connection.query_row(
                    &format!("SELECT COUNT(*) FROM balances b WHERE {HOLDERS}"),
                    rusqlite::params![asset.as_slice(), i64::from(at.height)],
                    |row| row.get(0),
                )?
            };
            Ok::<_, ApiError>(total.unsigned_abs())
        })?;
        let limit = i64::try_from(page.limit).unwrap_or(i64::MAX);
        let offset = i64::try_from(page.offset).unwrap_or(i64::MAX);
        let found = if current {
            let mut statement = connection.prepare(
                "SELECT address, balance FROM asset_holders WHERE asset = ?1
                 ORDER BY balance DESC, address LIMIT ?2 OFFSET ?3",
            )?;
            statement
                .query_map(rusqlite::params![asset.as_slice(), limit, offset], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                })?
                .collect::<Result<Vec<_>, _>>()?
        } else {
            let mut statement = connection.prepare(&format!(
                "SELECT b.address, b.balance FROM balances b WHERE {HOLDERS}
                 ORDER BY b.balance DESC, b.address LIMIT ?3 OFFSET ?4"
            ))?;
            statement
                .query_map(
                    rusqlite::params![asset.as_slice(), i64::from(at.height), limit, offset],
                    |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
                )?
                .collect::<Result<Vec<_>, _>>()?
        };
        let mut holders = Vec::with_capacity(found.len());
        for (address, balance) in found {
            holders.push(json!({
                "address": render::address(context, &id32(address)?),
                "balance": text::amount_text(u128_of(balance)?),
            }));
        }
        let mut answer = render::stamp(context, at);
        let returned = holders.len();
        answer.insert("asset_id".into(), Value::from(text::hex_text(&asset)));
        answer.insert("holders".into(), Value::Array(holders));
        finish(&mut answer, &page, returned, total);
        Ok(answer)
    })
}

/// One row of `locks` joined with its closure, as the query returns it.
type LockRowRaw = (
    Vec<u8>,
    i64,
    Vec<u8>,
    i64,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Option<i64>,
    Option<Vec<u8>>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

/// `/lock/list` (section 2.21): the locks the index has seen opened, open or closed, newest
/// creation first.
pub fn lock_list(context: &Context, fields: &Fields) -> Answer {
    let asset = asset_field(fields, "asset_id")?;
    let sender = address_field(context, fields, "sender")?;
    let recipient = address_field(context, fields, "recipient")?;
    let kind = match fields.text("kind")? {
        None => None,
        Some("time-lock") => Some(0_i64),
        Some("htlc") => Some(1_i64),
        Some(_) => return Err(fields.bad_json("kind")),
    };
    let state = match fields.text("state")? {
        None => None,
        Some("open") => Some(0_i64),
        Some("claimed") => Some(1_i64),
        Some("refunded") => Some(2_i64),
        Some(_) => return Err(fields.bad_json("state")),
    };
    let page = fields.paging()?;
    context.read(|snapshot| {
        let tip = snapshot.tip.ok_or_else(ApiError::unavailable)?;
        let (min, max) = heights(fields, tip.height)?;
        let connection = snapshot.connection;
        if let Some(asset) = &asset
            && !known(connection, asset)?
        {
            return Err(ApiError::new(ApiCode::AssetNotFound));
        }
        let mut filter = Where::default();
        filter.and("l.height >= ? AND l.height <= ?", [int(min), int(max)]);
        if let Some(asset) = &asset {
            filter.and("l.asset = ?", [blob(asset)]);
        }
        if let Some(sender) = &sender {
            filter.and("l.sender = ?", [blob(sender)]);
        }
        if let Some(recipient) = &recipient {
            filter.and("l.recipient = ?", [blob(recipient)]);
        }
        if let Some(kind) = kind {
            filter.and("l.kind = ?", [int(kind)]);
        }
        match state {
            Some(0) => filter.and("c.id IS NULL", std::iter::empty()),
            Some(closed) => filter.and("c.state = ?", [int(closed)]),
            None => {}
        }
        let from = "locks l LEFT JOIN lock_closures c ON c.id = l.id";
        let total = counted(context, tip, connection, from, &filter)?;
        let sql = format!(
            "SELECT l.id, l.height, l.tx_id, l.kind, l.asset, l.amount, l.sender, l.recipient,
                    l.unlock_slot, l.hash_lock, l.expiry_height,
                    c.state, c.height, c.tx_id, c.secret
             FROM {from} {}
             ORDER BY l.height DESC, l.position DESC, l.id LIMIT ? OFFSET ?",
            filter.sql()
        );
        let found = page_rows(connection, &sql, &filter, &page, |row| {
            Ok::<LockRowRaw, rusqlite::Error>((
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
                row.get(12)?,
                row.get(13)?,
                row.get(14)?,
            ))
        })?;
        let assets = found
            .iter()
            .map(|row| id32(row.4.clone()))
            .collect::<Result<Vec<_>, _>>()?;
        let facts = Facts::for_assets(connection, true, assets)?;
        let params = render::params_after_indexed(context, connection, tip.height)?;
        let finalized = render::finalized_at(connection, tip.height)?;
        let mut locks = Vec::with_capacity(found.len());
        for row in found {
            locks.push(lock_object(
                context,
                &facts,
                params.block_time,
                finalized,
                row,
            )?);
        }
        let mut answer = start(context, tip)?;
        let returned = locks.len();
        answer.insert("locks".into(), Value::Array(locks));
        finish(&mut answer, &page, returned, total);
        Ok(answer)
    })
}

/// The `lock` object of `/lock` (`api.md` 4.28) for a row of the index.
fn lock_object(
    context: &Context,
    facts: &Facts,
    block_time: Option<u16>,
    finalized: Option<u32>,
    row: LockRowRaw,
) -> Result<Value, ApiError> {
    let (id, height, tx, kind, asset, amount, sender, recipient) = (
        id32(row.0)?,
        row.1,
        id32(row.2)?,
        row.3,
        id32(row.4)?,
        row.5,
        row.6,
        row.7,
    );
    let currency = facts.currency(&asset).ok_or_else(ApiError::internal)?;
    let event = |tx: &[u8; 32], height: i64| -> Result<Value, ApiError> {
        Ok(json!({
            "transaction_identifier": transaction_identifier(tx),
            "height": height_of(height)?,
        }))
    };
    let mut object = Map::new();
    object.insert("lock_id".into(), Value::from(text::hex_text(&id)));
    object.insert(
        "kind".into(),
        Value::from(if kind == 0 { "time-lock" } else { "htlc" }),
    );
    object.insert("currency".into(), currency);
    object.insert(
        "amount".into(),
        Value::from(text::amount_text(u128_of(amount)?)),
    );
    object.insert(
        "sender".into(),
        Value::from(render::address(context, &id32(sender)?)),
    );
    object.insert(
        "recipient".into(),
        Value::from(render::address(context, &id32(recipient)?)),
    );
    let state = match row.11 {
        None => "open",
        Some(1) => "claimed",
        Some(_) => "refunded",
    };
    object.insert("state".into(), Value::from(state));
    object.insert("created".into(), event(&tx, height)?);
    let closed = match (row.12, row.13) {
        (Some(closed_height), Some(closed_tx)) => event(&id32(closed_tx)?, closed_height)?,
        _ => Value::Null,
    };
    object.insert("closed".into(), closed);
    let secret = match row.14 {
        Some(secret) => Value::from(text::hex_text(&id32(secret)?)),
        None => Value::Null,
    };
    object.insert("secret".into(), secret);
    if kind == 0 {
        let slot = row
            .8
            .ok_or_else(|| super::search::corrupt("a time lock without a slot"))?;
        let slot = u32::try_from(slot).map_err(|_| ApiError::internal())?;
        let block_time = block_time.ok_or_else(ApiError::internal)?;
        object.insert("unlock_slot".into(), Value::from(slot));
        let time = u64::from(slot)
            .checked_mul(u64::from(block_time))
            .ok_or_else(ApiError::internal)?;
        object.insert("unlock_time".into(), Value::from(time));
    } else {
        let hash = row
            .9
            .ok_or_else(|| super::search::corrupt("a hash lock without a hash"))?;
        let expiry = row
            .10
            .ok_or_else(|| super::search::corrupt("a hash lock without an expiry"))?;
        let expiry = u32::try_from(expiry).map_err(|_| ApiError::internal())?;
        object.insert(
            "hash_lock".into(),
            Value::from(text::hex_text(&id32(hash)?)),
        );
        object.insert("expiry_height".into(), Value::from(expiry));
        object.insert(
            "expiry_final".into(),
            Value::from(finalized.is_some_and(|height| height >= expiry)),
        );
        object.insert("safe_claim_until_height".into(), Value::from(expiry));
    }
    Ok(Value::Object(object))
}

/// `/swap/list` (section 2.22): the swaps the index has seen executed, newest first.
pub fn swap_list(context: &Context, fields: &Fields) -> Answer {
    let offer = match fields.text("offer_id")? {
        Some(value) => Some(text::parse_hash(value, &fields.path_of("offer_id"))?),
        None => None,
    };
    let maker = address_field(context, fields, "maker")?;
    let taker = address_field(context, fields, "taker")?;
    let page = fields.paging()?;
    context.read(|snapshot| {
        let tip = snapshot.tip.ok_or_else(ApiError::unavailable)?;
        let (min, max) = heights(fields, tip.height)?;
        let connection = snapshot.connection;
        // Read as if `max_block` were the tip, as every search is (`indexer.md` section 1).
        let indexed = tip;
        let tip = read_at(connection, tip, max)?;
        let mut filter = Where::default();
        filter.and("s.height >= ? AND s.height <= ?", [int(min), int(max)]);
        if let Some(offer) = &offer {
            filter.and("s.offer_id = ?", [blob(offer)]);
        }
        if let Some(maker) = &maker {
            filter.and("s.maker = ?", [blob(maker)]);
        }
        if let Some(taker) = &taker {
            filter.and("s.taker = ?", [blob(taker)]);
        }
        let total = counted(context, indexed, connection, "swaps s", &filter)?;
        let sql = format!(
            "SELECT s.offer_id, s.tx_id, s.height, b.id, b.timestamp, s.maker, s.taker,
                    s.give_asset, s.give_amount, s.want_asset, s.want_amount
             FROM swaps s JOIN blocks b ON b.height = s.height {}
             ORDER BY s.height DESC, s.position DESC LIMIT ? OFFSET ?",
            filter.sql()
        );
        let found = page_rows(connection, &sql, &filter, &page, |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, Vec<u8>>(5)?,
                row.get::<_, Vec<u8>>(6)?,
                row.get::<_, Vec<u8>>(7)?,
                row.get::<_, Vec<u8>>(8)?,
                row.get::<_, Vec<u8>>(9)?,
                row.get::<_, Vec<u8>>(10)?,
            ))
        })?;
        let mut assets = Vec::new();
        for row in &found {
            assets.push(id32(row.7.clone())?);
            assets.push(id32(row.9.clone())?);
        }
        let facts = Facts::for_assets(connection, true, assets)?;
        let mut swaps = Vec::with_capacity(found.len());
        for (
            offer_id,
            tx,
            height,
            block,
            time,
            maker,
            taker,
            give,
            give_amount,
            want,
            want_amount,
        ) in found
        {
            swaps.push(json!({
                "offer_id": text::hex_text(&id32(offer_id)?),
                "transaction_identifier": transaction_identifier(&id32(tx)?),
                "block_identifier": block_identifier(height_of(height)?, &id32(block)?),
                "timestamp": text::unix_ms(
                    context.network.epoch_seconds,
                    u32::try_from(time).map_err(|_| ApiError::internal())?
                ),
                "maker": render::address(context, &id32(maker)?),
                "taker": render::address(context, &id32(taker)?),
                "gave": render::amount_with(&facts, u128_of(give_amount)?, false, &id32(give)?)?,
                "wanted": render::amount_with(&facts, u128_of(want_amount)?, false, &id32(want)?)?,
            }));
        }
        let mut answer = start(context, tip)?;
        let returned = swaps.len();
        answer.insert("swaps".into(), Value::Array(swaps));
        finish(&mut answer, &page, returned, total);
        Ok(answer)
    })
}
