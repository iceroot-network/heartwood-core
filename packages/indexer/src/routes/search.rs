//! The search routes (`docs/spec/indexer.md` sections 2.1, 2.4, 2.5 and 2.6): transactions,
//! blocks, missed slots and votes. A search is ordered from the newest block to the oldest, and
//! within a block the later position first; every answer is read on one snapshot of the index and
//! carries its stamp.

use rusqlite::types::Value as Sql;
use rusqlite::{Connection, params_from_iter};
use serde_json::{Map, Value, json};

use super::errors::{ApiCode, ApiError};
use super::render::{self, block_identifier, transaction_identifier};
use super::request::{
    AskedCurrency, Fields, Paging, ValidatorKey, address_field, currency, heights, seconds_range,
};
use super::{Answer, Context, text};
use crate::writer::Tip;

/// A WHERE clause under construction: conditions with `?` marks and their values in order.
#[derive(Default)]
pub(super) struct Where {
    clauses: Vec<String>,
    args: Vec<Sql>,
}

impl Where {
    /// Add a condition; `args` are the values of its `?` marks, in order.
    pub(super) fn and(&mut self, clause: &str, args: impl IntoIterator<Item = Sql>) {
        self.clauses.push(clause.to_owned());
        self.args.extend(args);
    }

    /// The clause (`WHERE ...` or nothing) and its values.
    pub(super) fn sql(&self) -> String {
        if self.clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", self.clauses.join(" AND "))
        }
    }

    pub(super) fn values(&self) -> Vec<Sql> {
        self.args.clone()
    }
}

pub(super) fn blob(bytes: &[u8]) -> Sql {
    Sql::Blob(bytes.to_vec())
}

pub(super) fn int(value: impl Into<i64>) -> Sql {
    Sql::Integer(value.into())
}

/// The largest round a request may name.
pub(super) const ROUND_MAX: u64 = 4_294_967_295;

/// A round bound of a request as an SQL value.
pub(super) fn round_value(round: u64) -> Sql {
    int(i64::try_from(round).unwrap_or(i64::MAX))
}

pub(super) fn id32(bytes: Vec<u8>) -> Result<[u8; 32], ApiError> {
    bytes.try_into().map_err(|_| corrupt("an id"))
}

pub(super) fn u128_of(bytes: Vec<u8>) -> Result<u128, ApiError> {
    let array: [u8; 16] = bytes.try_into().map_err(|_| corrupt("an amount"))?;
    Ok(u128::from_be_bytes(array))
}

pub(super) fn height_of(value: i64) -> Result<u32, ApiError> {
    u32::try_from(value).map_err(|_| corrupt("a height"))
}

pub(super) fn corrupt(what: &str) -> ApiError {
    heartwood_kernel::error!("Indexer: the index holds {what} that is not what it writes");
    ApiError::internal()
}

/// `COUNT(*)` of `FROM ...` with the same conditions as the page.
pub(super) fn count(connection: &Connection, from: &str, filter: &Where) -> Result<u64, ApiError> {
    let sql = format!("SELECT COUNT(*) FROM {from} {}", filter.sql());
    let total: i64 =
        connection.query_row(&sql, params_from_iter(filter.values()), |row| row.get(0))?;
    Ok(total.unsigned_abs())
}

/// [`count`], remembered for the tip the snapshot reads (see [`crate::reader::Reader::cached_count`]): a search
/// repeated at the same tip does not count its range again.
pub(super) fn counted(
    context: &Context,
    snapshot_tip: Tip,
    connection: &Connection,
    from: &str,
    filter: &Where,
) -> Result<u64, ApiError> {
    let key = format!("{from}|{}|{:?}", filter.sql(), filter.args);
    context
        .reader
        .cached_count(snapshot_tip, key, || count(connection, from, filter))
}

/// The answer object that starts from the stamp.
pub(super) fn start(context: &Context, tip: Tip) -> Answer {
    Ok(render::stamp(context, tip))
}

/// The block a search is read at: the indexed tip, or the block `max_block` names (`max`, as
/// [`heights`] returned it) when that is below the tip: the answer is then computed as if that
/// block were the tip, so its stamp and the confirmations in it are that block's. A `max_block`
/// of 0 names no block and changes nothing.
pub(super) fn read_at(connection: &Connection, tip: Tip, max: u32) -> Result<Tip, ApiError> {
    if max == 0 || max >= tip.height {
        return Ok(tip);
    }
    let (id, timestamp): (Vec<u8>, i64) = connection.query_row(
        "SELECT id, timestamp FROM blocks WHERE height = ?1",
        [i64::from(max)],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    Ok(Tip {
        height: max,
        id: id32(id)?,
        timestamp: u32::try_from(timestamp).map_err(|_| corrupt("a block time"))?,
    })
}

/// The account and name of the validator `key` names, or `validator_not_found`.
pub(super) fn find_validator(
    connection: &Connection,
    key: &ValidatorKey,
) -> Result<([u8; 32], String), ApiError> {
    use rusqlite::OptionalExtension;
    let (sql, arg) = match key {
        ValidatorKey::Name(name) => (
            "SELECT address, name FROM validator_registrations WHERE name = ?1
             ORDER BY height DESC, position DESC LIMIT 1",
            Sql::Text(name.clone()),
        ),
        ValidatorKey::Address(address) => (
            "SELECT address, name FROM validator_registrations WHERE address = ?1
             ORDER BY height DESC, position DESC LIMIT 1",
            blob(address),
        ),
    };
    let found: Option<(Vec<u8>, String)> = connection
        .query_row(sql, [arg], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?;
    match found {
        Some((address, name)) => Ok((id32(address)?, name)),
        None => Err(ApiError::new(ApiCode::ValidatorNotFound)),
    }
}

/// The page `list` under `key`, with its `next_offset` and `total_count`.
pub(super) fn finish_list(
    answer: &mut Map<String, Value>,
    key: &str,
    list: Vec<Value>,
    page: &Paging,
    total: u64,
) {
    let returned = list.len();
    answer.insert(key.into(), Value::Array(list));
    finish(answer, page, returned, total);
}

/// `next_offset` and `total_count` of a page of `returned` entries.
pub(super) fn finish(answer: &mut Map<String, Value>, page: &Paging, returned: usize, total: u64) {
    page.finish(
        answer,
        returned,
        usize::try_from(total).unwrap_or(usize::MAX),
    );
}

/// The rows of one page: `sql` is run with the values of `filter` and then the limit and offset
/// of `page`, and `read` makes a row of each result.
pub(super) fn page_rows<T>(
    connection: &Connection,
    sql: &str,
    filter: &Where,
    page: &Paging,
    read: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>, ApiError> {
    let mut values = filter.values();
    values.extend(page_args(page));
    let mut statement = connection.prepare(sql)?;
    let rows = statement.query_map(params_from_iter(values), read)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

fn page_args(page: &Paging) -> [Sql; 2] {
    [
        Sql::Integer(i64::try_from(page.limit).unwrap_or(i64::MAX)),
        Sql::Integer(i64::try_from(page.offset).unwrap_or(i64::MAX)),
    ]
}

// ---- /search/blocks -----------------------------------------------------------------------------

/// `/search/blocks` (section 2.4).
pub fn blocks(context: &Context, fields: &Fields) -> Answer {
    let validator = ValidatorKey::read(context, fields, "validator_identifier")?;
    let seconds = seconds_range(context, fields)?;
    let page = fields.paging()?;
    context.read(|snapshot| {
        let tip = snapshot.tip.ok_or_else(ApiError::unavailable)?;
        let (min, max) = heights(fields, tip.height)?;
        let connection = snapshot.connection;
        let indexed = tip;
        let tip = read_at(connection, tip, max)?;
        let mut filter = Where::default();
        filter.and("height >= ? AND height <= ?", [int(min), int(max)]);
        if let Some(key) = &validator {
            let (address, _) = find_validator(connection, key)?;
            filter.and("producer = ?", [blob(&address)]);
        }
        let mut answer = start(context, tip)?;
        let Some((low, high)) = seconds else {
            answer.insert("blocks".into(), Value::Array(Vec::new()));
            finish(&mut answer, &page, 0, 0);
            return Ok(answer);
        };
        filter.and("timestamp >= ? AND timestamp <= ?", [int(low), int(high)]);
        let total = counted(context, indexed, connection, "blocks", &filter)?;
        let sql = format!(
            "SELECT height, id, timestamp, producer, round, transactions, payload_length,
                    total_fee, reward, forger_payout
             FROM blocks {} ORDER BY height DESC LIMIT ? OFFSET ?",
            filter.sql()
        );
        let rows = page_rows(connection, &sql, &filter, &page, |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, Vec<u8>>(7)?,
                row.get::<_, Vec<u8>>(8)?,
                row.get::<_, Vec<u8>>(9)?,
            ))
        })?;
        let mut list = Vec::new();
        for row in rows {
            let (height, id, time, producer, round, count, payload, fee, reward, payout) = row;
            let (height, id) = (height_of(height)?, id32(id)?);
            list.push(json!({
                "block_identifier": block_identifier(height, &id),
                "timestamp": text::unix_ms(
                    context.network.epoch_seconds,
                    u32::try_from(time).map_err(|_| corrupt("a time"))?
                ),
                "producer": render::address(context, &id32(producer)?),
                "round": round,
                "number_of_transactions": count,
                "payload_length": payload,
                "total_fee": text::amount_text(u128_of(fee)?),
                "reward": text::amount_text(u128_of(reward)?),
                "forger_payout": text::amount_text(u128_of(payout)?),
            }));
        }
        finish_list(&mut answer, "blocks", list, &page, total);
        Ok(answer)
    })
}

// ---- /search/missed-slots -----------------------------------------------------------------------

/// `/search/missed-slots` (section 2.5).
pub fn missed_slots(context: &Context, fields: &Fields) -> Answer {
    let validator = ValidatorKey::read(context, fields, "validator_identifier")?;
    let seconds = seconds_range(context, fields)?;
    let page = fields.paging()?;
    context.read(|snapshot| {
        let tip = snapshot.tip.ok_or_else(ApiError::unavailable)?;
        let (min, max) = heights(fields, tip.height)?;
        let connection = snapshot.connection;
        let indexed = tip;
        let tip = read_at(connection, tip, max)?;
        let mut filter = Where::default();
        filter.and("m.height >= ? AND m.height <= ?", [int(min), int(max)]);
        if let Some(key) = &validator {
            let (address, _) = find_validator(connection, key)?;
            filter.and("m.validator = ?", [blob(&address)]);
        }
        let mut answer = start(context, tip)?;
        let Some((low, high)) = seconds else {
            answer.insert("missed_slots".into(), Value::Array(Vec::new()));
            finish(&mut answer, &page, 0, 0);
            return Ok(answer);
        };
        filter.and(
            "m.start_time >= ? AND m.start_time <= ?",
            [int(low), int(high)],
        );
        let total = counted(context, indexed, connection, "missed_slots m", &filter)?;
        // Newest first. The key order (height, ordinal) is the time order, and without a
        // validator it is read as it lies; with one, the index on (validator, start_time) is.
        let order = if validator.is_some() {
            "m.start_time DESC"
        } else {
            "m.height DESC, m.ordinal DESC"
        };
        let sql = format!(
            "SELECT m.height, m.start_time, m.validator, b.id,
                    (SELECT r.name FROM validator_registrations r WHERE r.address = m.validator
                     ORDER BY r.height DESC, r.position DESC LIMIT 1)
             FROM missed_slots m JOIN blocks b ON b.height = m.height {}
             ORDER BY {order} LIMIT ? OFFSET ?",
            filter.sql()
        );
        let rows = page_rows(connection, &sql, &filter, &page, |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, Option<String>>(4)?,
            ))
        })?;
        let mut list = Vec::new();
        for row in rows {
            let (height, start_time, validator, next_id, name) = row;
            let height = height_of(height)?;
            let block_time = context
                .milestones
                .at(height)
                .block_time
                .ok_or_else(|| corrupt("a block time"))?;
            let slot = start_time
                .checked_div(i64::from(block_time))
                .ok_or_else(|| corrupt("a block time"))?;
            let seconds = u32::try_from(start_time).map_err(|_| corrupt("a time"))?;
            list.push(json!({
                "slot": slot,
                "time_ms": text::unix_ms(context.network.epoch_seconds, seconds),
                "time_seconds": seconds,
                "validator": {
                    "name": name.unwrap_or_default(),
                    "address": render::address(context, &id32(validator)?),
                },
                "next_block_identifier": block_identifier(height, &id32(next_id)?),
            }));
        }
        finish_list(&mut answer, "missed_slots", list, &page, total);
        Ok(answer)
    })
}

// ---- /search/votes ------------------------------------------------------------------------------

/// `/search/votes` (section 2.6).
pub fn votes(context: &Context, fields: &Fields) -> Answer {
    let voter = address_field(context, fields, "voter")?;
    let validator = ValidatorKey::read(context, fields, "validator_identifier")?;
    let page = fields.paging()?;
    context.read(|snapshot| {
        let tip = snapshot.tip.ok_or_else(ApiError::unavailable)?;
        let (min, max) = heights(fields, tip.height)?;
        let connection = snapshot.connection;
        let indexed = tip;
        let tip = read_at(connection, tip, max)?;
        let mut filter = Where::default();
        filter.and("v.height >= ? AND v.height <= ?", [int(min), int(max)]);
        if let Some(voter) = voter {
            filter.and("v.voter = ?", [blob(&voter)]);
        }
        if let Some(key) = &validator {
            let (_, name) = find_validator(connection, key)?;
            filter.and(
                "EXISTS (SELECT 1 FROM vote_entries e WHERE e.height = v.height
                         AND e.position = v.position AND e.validator = ?)",
                [Sql::Text(name)],
            );
        }
        let total = counted(context, indexed, connection, "votes v", &filter)?;
        let sql = format!(
            "SELECT v.height, v.position, v.voter, b.id, b.timestamp, t.id
             FROM votes v JOIN blocks b ON b.height = v.height
             JOIN transactions t ON t.height = v.height AND t.position = v.position {}
             ORDER BY v.height DESC, v.position DESC LIMIT ? OFFSET ?",
            filter.sql()
        );
        let found = page_rows(connection, &sql, &filter, &page, |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, Vec<u8>>(5)?,
            ))
        })?;
        let mut entries = connection.prepare(
            "SELECT validator, basis_points FROM vote_entries
             WHERE height = ?1 AND position = ?2 ORDER BY idx",
        )?;
        let mut list = Vec::new();
        for (height, position, voter, block, time, tx) in found {
            let named: Vec<Value> = entries
                .query_map([height, position], |row| {
                    Ok(json!({
                        "validator": row.get::<_, String>(0)?,
                        "basis_points": row.get::<_, i64>(1)?,
                    }))
                })?
                .collect::<Result<_, _>>()?;
            list.push(json!({
                "block_identifier": block_identifier(height_of(height)?, &id32(block)?),
                "timestamp": text::unix_ms(
                    context.network.epoch_seconds,
                    u32::try_from(time).map_err(|_| corrupt("a time"))?
                ),
                "transaction_identifier": transaction_identifier(&id32(tx)?),
                "position": position,
                "voter": render::address(context, &id32(voter)?),
                "votes": named,
            }));
        }
        let mut answer = start(context, tip)?;
        finish_list(&mut answer, "votes", list, &page, total);
        Ok(answer)
    })
}

// ---- /search/transactions -----------------------------------------------------------------------

/// The conditions of a transaction search.
struct TxQuery {
    or: bool,
    id: Option<[u8; 32]>,
    sender: Option<[u8; 32]>,
    memo: Option<String>,
    recipient: Option<[u8; 32]>,
    /// The operation conditions: the account, the asset, the type; `status` and `success` are
    /// folded into `never`.
    account: Vec<[u8; 32]>,
    /// The `currency` of the request, judged against the index when the query runs.
    asked: Option<AskedCurrency>,
    /// The asset of the judged `currency`.
    asset: Option<[u8; 32]>,
    kind: Option<String>,
    /// A given operation condition no operation can satisfy (`success` false, a status other
    /// than `SUCCESS`).
    never: bool,
    /// Whether `status` or `success` asked for `SUCCESS` (every operation has it).
    success: bool,
}

impl TxQuery {
    fn read(context: &Context, fields: &Fields) -> Result<TxQuery, ApiError> {
        let or = match fields.text("operator")? {
            None | Some("and") => false,
            Some("or") => true,
            Some(_) => return Err(ApiError::invalid("bad_json", Some("operator"))),
        };
        let id = match fields.object("transaction_identifier", &["hash"], &["hash"])? {
            Some(object) => Some(text::parse_hash(
                object.req_text("hash")?,
                &object.path_of("hash"),
            )?),
            None => None,
        };
        let mut account = Vec::new();
        if let Some(object) =
            fields.object("account_identifier", &["address", "sub_account"], &[])?
        {
            if object.get("sub_account").is_some() {
                return Err(ApiError::new(ApiCode::SubAccountUnknown));
            }
            account.push(
                *text::parse_address(
                    object.req_text("address")?,
                    context.network.hrp,
                    &object.path_of("address"),
                )?
                .as_bytes(),
            );
        }
        account.extend(address_field(context, fields, "address")?);
        let asked = currency(fields, "currency")?;
        let mut never = false;
        let mut success = false;
        match fields.text("status")? {
            None => {}
            Some("SUCCESS") => success = true,
            Some(_) => never = true,
        }
        match fields.get("success") {
            None => {}
            Some(Value::Bool(true)) => success = true,
            Some(Value::Bool(false)) => never = true,
            Some(_) => return Err(fields.bad_json("success")),
        }
        Ok(TxQuery {
            or,
            id,
            sender: address_field(context, fields, "sender")?,
            memo: fields.text("memo")?.map(str::to_owned),
            recipient: address_field(context, fields, "recipient")?,
            account,
            asked,
            asset: None,
            kind: fields.text("type")?.map(str::to_owned),
            never,
            success,
        })
    }

    /// Whether no block-level transaction can match: under `and`, a sender or a memo is asked
    /// for and a block-level transaction has neither.
    fn never_block_level(&self) -> bool {
        !self.or && (self.sender.is_some() || self.memo.is_some())
    }

    /// The conditions as SQL over a leg of the transactions `t` (see [`TRANSACTION_LEG`]), and
    /// their values.
    fn condition(&self) -> (Option<String>, Vec<Sql>) {
        let mut parts: Vec<String> = Vec::new();
        let mut args: Vec<Sql> = Vec::new();
        if let Some(id) = &self.id {
            parts.push("t.id = ?".into());
            args.push(blob(id));
        }
        if let Some(sender) = &self.sender {
            parts.push("t.sender = ?".into());
            args.push(blob(sender));
        }
        if let Some(memo) = &self.memo {
            parts.push("t.memo = ?".into());
            args.push(Sql::Text(memo.clone()));
        }
        if let Some(recipient) = &self.recipient {
            parts.push(format!(
                "EXISTS (SELECT 1 FROM received r WHERE r.height = t.height
                         AND r.idx = t.position AND r.address = ?
                         AND r.kind IN ({}))",
                crate::received::TRANSACTION_KINDS_SQL
            ));
            args.push(blob(recipient));
        }
        // Operation conditions: with `and`, one single operation satisfies all of them; with
        // `or`, each is tested on any operation on its own.
        let mut operation: Vec<(String, Vec<Sql>)> = Vec::new();
        for account in &self.account {
            operation.push(("o.address = ?".into(), vec![blob(account)]));
        }
        if let Some(asset) = &self.asset {
            operation.push(("o.asset = ?".into(), vec![blob(asset)]));
        }
        if let Some(kind) = &self.kind {
            operation.push(("o.type = ?".into(), vec![Sql::Text(kind.clone())]));
        }
        if self.success {
            // Every indexed operation was applied.
            operation.push(("1 = 1".into(), Vec::new()));
        }
        if self.never {
            operation.push(("0 = 1".into(), Vec::new()));
        }
        let exists = |condition: &str| {
            format!(
                "EXISTS (SELECT 1 FROM operations o WHERE o.height = t.height
                         AND o.position = t.position AND {condition})"
            )
        };
        if self.or {
            for (condition, values) in operation {
                parts.push(exists(&condition));
                args.extend(values);
            }
        } else if !operation.is_empty() {
            let joined: Vec<String> = operation.iter().map(|(sql, _)| sql.clone()).collect();
            parts.push(exists(&joined.join(" AND ")));
            args.extend(operation.into_iter().flat_map(|(_, values)| values));
        }
        if parts.is_empty() {
            return (None, args);
        }
        let joined = parts.join(if self.or { " OR " } else { " AND " });
        (Some(format!("({joined})")), args)
    }
}

/// The relations a transaction search reads, each as `t`: the stored transactions, and the
/// block-level transactions (a block with operations of its own, at the position after its last
/// transaction). They are read apart and merged by the page, so a page costs what it holds and
/// not the chain: a union of the two cannot be read in key order by SQLite.
const TRANSACTION_LEG: &str = "transactions t";
const BLOCK_LEG: &str = "(
    SELECT b.height AS height, b.transactions AS position, b.id AS id,
           NULL AS sender, NULL AS memo
    FROM blocks b
    WHERE EXISTS (SELECT 1 FROM operations o WHERE o.height = b.height
                  AND o.position = b.transactions)
) t";

/// `/search/transactions` (section 2.1).
pub fn transactions(context: &Context, fields: &Fields) -> Answer {
    let query = TxQuery::read(context, fields)?;
    let page = fields.paging()?;
    context.read(|snapshot| {
        let tip = snapshot.tip.ok_or_else(ApiError::unavailable)?;
        let (min, max) = heights(fields, tip.height)?;
        let connection = snapshot.connection;
        let mut query = query;
        query.asset = (query.asked.as_ref())
            .map(|asked| asked.judge(connection))
            .transpose()?;
        let indexed = tip;
        let tip = read_at(connection, tip, max)?;
        let mut filter = Where::default();
        filter.and("t.height >= ? AND t.height <= ?", [int(min), int(max)]);
        let (condition, values) = query.condition();
        if let Some(condition) = condition {
            filter.and(&condition, values);
        }
        // The newest `offset + limit` of each leg are enough to find the page in their merge.
        let wanted = page.offset.saturating_add(page.limit);
        let mut total: u64 = 0;
        let mut found: Vec<(u32, i64, bool)> = Vec::new();
        for (relation, block_level) in [(TRANSACTION_LEG, false), (BLOCK_LEG, true)] {
            if block_level && query.never_block_level() {
                continue;
            }
            total = total.saturating_add(counted(context, indexed, connection, relation, &filter)?);
            let sql = format!(
                "SELECT t.height, t.position FROM {relation} {}
                 ORDER BY t.height DESC, t.position DESC LIMIT ?",
                filter.sql()
            );
            let mut args = filter.values();
            args.push(Sql::Integer(i64::try_from(wanted).unwrap_or(i64::MAX)));
            let mut statement = connection.prepare(&sql)?;
            let rows = statement
                .query_map(params_from_iter(args), |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for (height, position) in rows {
                found.push((height_of(height)?, position, block_level));
            }
        }
        // Newest block first, and in a block the later position first: the block-level
        // transaction is after the block's transactions, so it comes first.
        found.sort_by_key(|found| std::cmp::Reverse((found.0, found.1)));
        // As the confirmations: the figure of the block the search is read at.
        let finalized = render::finalized_at(connection, tip.height)?;
        let mut list = Vec::new();
        for (height, position, block_level) in found
            .into_iter()
            .skip(usize::try_from(page.offset).unwrap_or(usize::MAX))
            .take(usize::try_from(page.limit).unwrap_or(usize::MAX))
        {
            let (block, count): (Vec<u8>, i64) = connection.query_row(
                "SELECT id, transactions FROM blocks WHERE height = ?1",
                [i64::from(height)],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let block = id32(block)?;
            let transaction = if block_level {
                block_level_transaction(context, connection, height, &block, count)?
            } else {
                stored_transaction(context, connection, height, position, tip.height, finalized)?
            };
            list.push(json!({
                "block_identifier": block_identifier(height, &block),
                "transaction": transaction,
            }));
        }
        let mut answer = start(context, tip)?;
        finish_list(&mut answer, "transactions", list, &page, total);
        Ok(answer)
    })
}

/// The transaction at `position` of the block at `height`, decoded from the stored bytes.
pub(super) fn stored_transaction(
    context: &Context,
    connection: &Connection,
    height: u32,
    position: i64,
    tip: u32,
    finalized: Option<u32>,
) -> Result<Value, ApiError> {
    let bytes: Vec<u8> = connection.query_row(
        "SELECT bytes FROM transactions WHERE height = ?1 AND position = ?2",
        [i64::from(height), position],
        |row| row.get(0),
    )?;
    let decoded = render::decode(context, connection, height, &bytes)?;
    let position = u32::try_from(position).map_err(|_| corrupt("a position"))?;
    render::transaction(
        context, connection, &decoded, height, position, tip, finalized,
    )
}

/// The credits of the block at `height` whose transactions number `count`, as the index stored
/// them: type, account and amount, in operation order. Empty when the block has no block-level
/// transaction.
pub(super) fn block_credits(
    connection: &Connection,
    height: u32,
    count: i64,
) -> Result<Vec<(String, [u8; 32], u128)>, ApiError> {
    let mut statement = connection.prepare(
        "SELECT type, address, amount FROM operations
         WHERE height = ?1 AND position = ?2 ORDER BY idx",
    )?;
    let credits = statement
        .query_map([i64::from(height), count], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Option<Vec<u8>>>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    credits
        .into_iter()
        .map(|(kind, address, amount)| {
            let amount = amount.ok_or_else(|| corrupt("a block-level operation"))?;
            Ok((kind, id32(address)?, u128_of(amount)?))
        })
        .collect()
}

/// The block-level transaction of the block at `height`, from the operations the index stored.
pub(super) fn block_level_transaction(
    context: &Context,
    connection: &Connection,
    height: u32,
    block: &[u8; 32],
    count: i64,
) -> Result<Value, ApiError> {
    let credits = block_credits(connection, height, count)?;
    let count = u32::try_from(count).map_err(|_| corrupt("a position"))?;
    render::block_level(context, block, count, &credits)?
        .ok_or_else(|| corrupt("a block-level transaction without operations"))
}
