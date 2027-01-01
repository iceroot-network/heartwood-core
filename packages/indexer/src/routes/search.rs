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
use heartwood_crypto::transactions::codec::MEMO_MAX_BYTES;
use heartwood_crypto::transactions::registry::OperationKind;

/// A WHERE clause under construction: conditions with `?` marks and their values in order.
#[derive(Default, Clone)]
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

/// The account and name of the validator `key` names, registered in a block at or below
/// `height`, or `validator_not_found`.
pub(super) fn find_validator(
    connection: &Connection,
    key: &ValidatorKey,
    height: u32,
) -> Result<([u8; 32], String), ApiError> {
    use rusqlite::OptionalExtension;
    let (sql, arg) = match key {
        ValidatorKey::Name(name) => (
            "SELECT address, name FROM validator_registrations WHERE name = ?1
             AND height <= ?2 ORDER BY height DESC, position DESC LIMIT 1",
            Sql::Text(name.clone()),
        ),
        ValidatorKey::Address(address) => (
            "SELECT address, name FROM validator_registrations WHERE address = ?1
             AND height <= ?2 ORDER BY height DESC, position DESC LIMIT 1",
            blob(address),
        ),
    };
    let found: Option<(Vec<u8>, String)> = connection
        .query_row(sql, [arg, Sql::Integer(i64::from(height))], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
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
            let (address, _) = find_validator(connection, key, tip.height)?;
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
            let (address, _) = find_validator(connection, key, tip.height)?;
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
            let (_, name) = find_validator(connection, key, tip.height)?;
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
    /// A `memo` was given that is longer than a memo can be: a condition no transaction satisfies.
    long_memo: bool,
    recipient: Option<[u8; 32]>,
    /// The operation conditions: the account, the asset, the type; `status`, `success` and a type
    /// that is no operation type are folded into `never`.
    account: Vec<[u8; 32]>,
    /// The `currency` of the request, judged against the index when the query runs.
    asked: Option<AskedCurrency>,
    /// The asset of the judged `currency`.
    asset: Option<[u8; 32]>,
    kind: Option<String>,
    /// A given operation condition no operation can satisfy (`success` false, a status other
    /// than `SUCCESS`, a type that is no operation type).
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
        // A memo longer than a memo can be, or a type that is no operation type, matches no
        // transaction; neither goes into the search as it came.
        let memo = fields.text("memo")?;
        let long_memo = memo.is_some_and(|memo| memo.len() > MEMO_MAX_BYTES);
        let asked_kind = fields.text("type")?;
        let kind = asked_kind.filter(|kind| is_operation_type(kind));
        never |= asked_kind.is_some() && kind.is_none();
        Ok(TxQuery {
            or,
            id,
            sender: address_field(context, fields, "sender")?,
            memo: memo.filter(|_| !long_memo).map(str::to_owned),
            long_memo,
            recipient: address_field(context, fields, "recipient")?,
            account,
            asked,
            asset: None,
            kind: kind.map(str::to_owned),
            never,
            success,
        })
    }

    /// Whether no transaction can match, so the search has nothing to count: under `and`, one
    /// condition no transaction satisfies, or two accounts for one operation; under `or`, only
    /// such conditions.
    fn matches_nothing(&self) -> bool {
        if !self.or && self.account.first() != self.account.last() {
            return true;
        }
        let unmatched = self.never || self.long_memo;
        let other = self.id.is_some()
            || self.sender.is_some()
            || self.memo.is_some()
            || self.recipient.is_some()
            || !self.account.is_empty()
            || self.asked.is_some()
            || self.kind.is_some()
            || self.success;
        unmatched && (!self.or || !other)
    }

    /// Whether no block-level transaction can match: under `and`, a sender or a memo is asked
    /// for and a block-level transaction has neither.
    fn never_block_level(&self) -> bool {
        !self.or && (self.sender.is_some() || self.memo.is_some() || self.long_memo)
    }

    /// A condition that the conditions of [`TxQuery::condition`] imply and that an address index
    /// answers, so the leg is read from the recipient's own rows and not the whole range: none
    /// under `or`, or where a transaction key (id, sender, memo) already narrows the leg. A search
    /// by account without such a key reads no leg at all ([`TxQuery::account_rows`]).
    fn driving(&self, block_level: bool, range: (u32, u32)) -> Option<(String, Vec<Sql>)> {
        if self.or || self.id.is_some() || self.sender.is_some() || self.memo.is_some() {
            return None;
        }
        let recipient = self.recipient.as_ref()?;
        // A block-level transaction is its block's row: the height finds it.
        let (key, rows) = match block_level {
            false => ("(t.height, t.position)", "a.height, a.idx"),
            true => ("t.height", "a.height"),
        };
        let clause = format!(
            "{key} IN (SELECT {rows} FROM received a INDEXED BY received_by_address
                       WHERE a.address = ? AND a.height >= ? AND a.height <= ?
                       AND a.kind IN ({}))",
            crate::received::TRANSACTION_KINDS_SQL
        );
        Some((clause, vec![blob(recipient), int(range.0), int(range.1)]))
    }

    /// The conditions on an operation `o`, each with its values.
    fn operation(&self) -> Vec<(String, Vec<Sql>)> {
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
        operation
    }

    /// The conditions on the rows of [`ACCOUNT_ROWS`] that answer this search between the heights
    /// `range`: none unless an account is asked for, alone or with an asset or a type of the same
    /// operation or a recipient, and no key of the transaction itself (id, sender, memo).
    fn account_rows(&self, range: (u32, u32)) -> Option<Where> {
        let keyed = self.id.is_some() || self.sender.is_some() || self.memo.is_some();
        if self.or || keyed || self.long_memo || self.account.is_empty() {
            return None;
        }
        let mut rows = Where::default();
        rows.and(
            "o.height >= ? AND o.height <= ?",
            [int(range.0), int(range.1)],
        );
        for (condition, values) in self.operation() {
            rows.and(&condition, values);
        }
        if let Some(recipient) = &self.recipient {
            rows.and(&credited("o"), [blob(recipient)]);
        }
        Some(rows)
    }

    /// The conditions as SQL over a leg of the transactions `t` (see [`TRANSACTION_LEG`]), and
    /// their values. The key of `t` stands behind a plus sign in the tests on operations and
    /// received rows ([`credited`]): without it SQLite carries the bounds of the search and the
    /// list of [`TxQuery::driving`] over to the tested rows, and walks the account's rows again
    /// for each transaction.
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
        if self.long_memo {
            parts.push("0 = 1".into());
        }
        if let Some(recipient) = &self.recipient {
            parts.push(credited("t"));
            args.push(blob(recipient));
        }
        // Operation conditions: with `and`, one single operation satisfies all of them; with
        // `or`, each is tested on any operation on its own.
        let operation = self.operation();
        let exists = |condition: &str| {
            format!(
                "EXISTS (SELECT 1 FROM operations o WHERE o.height = +t.height
                         AND o.position = +t.position AND {condition})"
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

/// The condition that the transaction at the key of the relation `of` credits an address (its `?`).
fn credited(of: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM received r INDEXED BY received_by_address
                 WHERE r.height = +{of}.height AND r.idx = +{of}.position AND r.address = ?
                 AND r.kind IN ({}))",
        crate::received::TRANSACTION_KINDS_SQL
    )
}

/// Whether `name` is an operation type the index holds: a type of the registry (the asset group's
/// included), or a fee, a reward or a donation.
fn is_operation_type(name: &str) -> bool {
    OperationKind::from_name(name).is_some() || ["FEE", "REWARD", "DONATION"].contains(&name)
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

/// The transactions with an operation of one account, each once, from the account's own rows. The
/// index holds them in the order of a search, so a page is read from its first row on, and it is
/// named here because SQLite would take the index by type for a search with a type, and read the
/// rows of that type of every account.
const ACCOUNT_ROWS: &str = "SELECT DISTINCT o.height, o.position
    FROM operations o INDEXED BY operations_by_address";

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
        let (total, found) = page_of(connection, &query, &filter, (min, max), &page, |rows, f| {
            counted(context, indexed, connection, rows, f)
        })?;
        // As the confirmations: the figure of the block the search is read at.
        let finalized = render::finalized_at(connection, tip.height)?;
        let mut list = Vec::new();
        let mut transactions =
            render::Transactions::new(context, connection, tip.height, finalized, false, fields);
        for (height, position) in found {
            let (block, count): (Vec<u8>, i64) = connection.query_row(
                "SELECT id, transactions FROM blocks WHERE height = ?1",
                [i64::from(height)],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let block = id32(block)?;
            // The block-level transaction has the position after the block's last transaction.
            let transaction = if position == count {
                block_level_transaction(context, connection, height, &block, count)?
            } else {
                stored_transaction(&mut transactions, connection, height, position)?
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

/// The total of the transaction search `query` under `filter`, between the heights `range`, and
/// the rows (height, position) of its page, newest block first and in a block the later position
/// first. `count` counts a relation under a filter.
fn page_of(
    connection: &Connection,
    query: &TxQuery,
    filter: &Where,
    range: (u32, u32),
    page: &Paging,
    mut count: impl FnMut(&str, &Where) -> Result<u64, ApiError>,
) -> Result<(u64, Vec<(u32, i64)>), ApiError> {
    if query.matches_nothing() {
        return Ok((0, Vec::new()));
    }
    if let Some(rows) = query.account_rows(range) {
        let own = format!("{ACCOUNT_ROWS} {}", rows.sql());
        let values = Where {
            clauses: Vec::new(),
            args: rows.values(),
        };
        let total = count(&format!("({own})"), &values)?;
        if total <= page.offset {
            // Finding that there is no row to show would read all rows of the account again.
            return Ok((total, Vec::new()));
        }
        let sql = format!("{own} ORDER BY o.height DESC, o.position DESC LIMIT ? OFFSET ?");
        let found = page_rows(connection, &sql, &rows, page, |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        })?;
        let found = (found.into_iter())
            .map(|(height, position)| Ok((height_of(height)?, position)))
            .collect::<Result<_, ApiError>>()?;
        return Ok((total, found));
    }
    // The newest `offset + limit` of each leg are enough to find the page in their merge.
    let wanted = page.offset.saturating_add(page.limit);
    let (total, mut found) = legs(connection, query, filter, range, wanted, count)?;
    // The block-level transaction is after the block's transactions, so it comes first.
    found.sort_by_key(|found| std::cmp::Reverse((found.0, found.1)));
    let page = (found.into_iter())
        .map(|(height, position, _)| (height, position))
        .skip(usize::try_from(page.offset).unwrap_or(usize::MAX))
        .take(usize::try_from(page.limit).unwrap_or(usize::MAX));
    Ok((total, page.collect()))
}

/// Rows of a transaction search: height, position and whether the row is block-level.
type Found = Vec<(u32, i64, bool)>;

/// The total and the newest `wanted` rows (height, position, block-level) of each leg of the
/// transaction search `query` under `filter`, between the heights `range`. `count` counts a leg.
fn legs(
    connection: &Connection,
    query: &TxQuery,
    filter: &Where,
    range: (u32, u32),
    wanted: u64,
    mut count: impl FnMut(&str, &Where) -> Result<u64, ApiError>,
) -> Result<(u64, Found), ApiError> {
    let mut total: u64 = 0;
    let mut found: Found = Vec::new();
    for (relation, block_level) in [(TRANSACTION_LEG, false), (BLOCK_LEG, true)] {
        if block_level && query.never_block_level() {
            continue;
        }
        let mut filter = filter.clone();
        if let Some((clause, values)) = query.driving(block_level, range) {
            filter.and(&clause, values);
        }
        total = total.saturating_add(count(relation, &filter)?);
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
    Ok((total, found))
}

/// The transaction at `position` of the block at `height`, decoded from the stored bytes.
fn stored_transaction(
    transactions: &mut render::Transactions<'_>,
    connection: &Connection,
    height: u32,
    position: i64,
) -> Result<Value, ApiError> {
    let bytes: Vec<u8> = connection.query_row(
        "SELECT bytes FROM transactions WHERE height = ?1 AND position = ?2",
        [i64::from(height), position],
        |row| row.get(0),
    )?;
    transactions.item(height, position, &bytes)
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

#[cfg(test)]
mod account_tests;

#[cfg(test)]
mod address_tests {
    //! The transaction search by account or recipient: the same rows and totals as the search
    //! tested on every transaction of the range, and a plan that reads the recipient's index.

    use super::*;
    use crate::sealing::tests::support::{BlockSpec, Fixture, actor, genesis_transaction, sign};
    use heartwood_primitives::Amount;

    /// Four blocks: transfers between alice, bob and carol, a donation to carol and the producer's
    /// payouts (block-level transactions), and a burn.
    fn fixture(name: &str) -> (Fixture, [[u8; 32]; 4]) {
        let mut fixture = Fixture::new(name);
        let (alice, bob, carol, producer) = (actor(), actor(), actor(), actor());
        let val = *producer.address.as_bytes();
        let issue = genesis_transaction(&[(&alice, 1_000_000_000), (&bob, 1_000_000_000)]);
        fixture.push(&BlockSpec::new(1, val, vec![issue]));
        let pay = |from: &crate::sealing::tests::support::Actor,
                   nonce: u64,
                   to: &crate::sealing::tests::support::Actor,
                   amount: u128| {
            sign(from, &from.secret, nonce, 1, "", |b| {
                b.transfer(&[(to.address, Amount::new(amount))]).unwrap()
            })
        };
        let mut spec = BlockSpec::new(
            2,
            val,
            vec![pay(&alice, 1, &bob, 7), pay(&bob, 1, &carol, 3)],
        );
        spec.donations = vec![(*carol.address.as_bytes(), 5)];
        spec.payout = 90;
        fixture.push(&spec);
        let mut spec = BlockSpec::new(3, val, vec![pay(&carol, 1, &alice, 1)]);
        spec.payout = 90;
        fixture.push(&spec);
        let burn = sign(&alice, &alice.secret, 2, 0, "", |b| {
            b.burn(Amount::new(20)).unwrap()
        });
        let mut spec = BlockSpec::new(4, val, vec![burn, pay(&bob, 2, &alice, 2)]);
        spec.payout = 90;
        fixture.push(&spec);
        let addresses = [&alice, &bob, &carol, &producer].map(|a| *a.address.as_bytes());
        (fixture, addresses)
    }

    pub(super) fn query(or: bool) -> TxQuery {
        TxQuery {
            or,
            id: None,
            sender: None,
            memo: None,
            long_memo: false,
            recipient: None,
            account: Vec::new(),
            asked: None,
            asset: None,
            kind: None,
            never: false,
            success: false,
        }
    }

    pub(super) fn filter_of(query: &TxQuery, (min, max): (u32, u32)) -> Where {
        let mut filter = Where::default();
        filter.and("t.height >= ? AND t.height <= ?", [int(min), int(max)]);
        if let (Some(condition), values) = query.condition() {
            filter.and(&condition, values);
        }
        filter
    }

    /// The search as it was before the address indexes drove it: every leg read with the
    /// conditions alone.
    pub(super) fn reference(
        connection: &Connection,
        query: &TxQuery,
        filter: &Where,
        wanted: u64,
    ) -> (u64, Found) {
        let mut total = 0;
        let mut found = Vec::new();
        for (relation, block_level) in [(TRANSACTION_LEG, false), (BLOCK_LEG, true)] {
            if block_level && query.never_block_level() {
                continue;
            }
            total = count(connection, relation, filter)
                .unwrap()
                .saturating_add(total);
            let sql = format!(
                "SELECT t.height, t.position FROM {relation} {}
                 ORDER BY t.height DESC, t.position DESC LIMIT ?",
                filter.sql()
            );
            let mut args = filter.values();
            args.push(Sql::Integer(i64::try_from(wanted).unwrap()));
            let mut statement = connection.prepare(&sql).unwrap();
            let rows: Vec<(i64, i64)> = statement
                .query_map(params_from_iter(args), |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            for (height, position) in rows {
                found.push((u32::try_from(height).unwrap(), position, block_level));
            }
        }
        (total, found)
    }

    /// The queries of the matrix: each address as account, as recipient and both, alone and with
    /// a type, an asset, a status or a sender, joined by `and` and by `or`.
    fn queries(addresses: &[[u8; 32]; 4], kinds: &[String]) -> Vec<TxQuery> {
        let mut out = Vec::new();
        for or in [false, true] {
            for address in addresses {
                let mut q = query(or);
                q.account = vec![*address];
                out.push(q);
                let mut q = query(or);
                q.recipient = Some(*address);
                out.push(q);
                for other in addresses {
                    let mut q = query(or);
                    q.account = vec![*address];
                    q.recipient = Some(*other);
                    out.push(q);
                    let mut q = query(or);
                    q.account = vec![*address, *other];
                    out.push(q);
                    let mut q = query(or);
                    q.recipient = Some(*address);
                    q.sender = Some(*other);
                    out.push(q);
                }
                for kind in kinds {
                    let mut q = query(or);
                    q.account = vec![*address];
                    q.kind = Some(kind.clone());
                    out.push(q);
                }
                let mut q = query(or);
                q.account = vec![*address];
                q.asset = Some([0; 32]);
                q.success = true;
                out.push(q);
                let mut q = query(or);
                q.recipient = Some(*address);
                q.never = true;
                out.push(q);
            }
        }
        out
    }

    #[test]
    fn an_address_search_finds_the_rows_and_totals_of_the_search_of_the_whole_range() {
        let (fixture, addresses) = fixture("address-equivalence");
        let connection = Connection::open(&fixture.path).unwrap();
        let mut statement = connection
            .prepare("SELECT DISTINCT type FROM operations ORDER BY type")
            .unwrap();
        let kinds: Vec<String> = statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(kinds.contains(&"REWARD".to_owned()), "{kinds:?}");
        let mut compared: u32 = 0;
        let mut block_level: usize = 0;
        for query in queries(&addresses, &kinds) {
            for range in [(1, 4), (2, 2), (3, 4), (0, 1)] {
                let filter = filter_of(&query, range);
                for wanted in [1, 2, 100] {
                    let (total, mut rows) = reference(&connection, &query, &filter, wanted);
                    // The page is the newest `wanted` rows of the merged legs.
                    rows.sort_by_key(|row| std::cmp::Reverse((row.0, row.1)));
                    rows.truncate(usize::try_from(wanted).unwrap());
                    let expected = rows.iter().map(|row| (row.0, row.1)).collect();
                    let page = Paging {
                        offset: 0,
                        limit: wanted,
                    };
                    let found = page_of(&connection, &query, &filter, range, &page, |rows, f| {
                        count(&connection, rows, f)
                    })
                    .unwrap();
                    assert_eq!(
                        found,
                        (total, expected),
                        "{:?} {range:?} {wanted}",
                        query.condition()
                    );
                    compared = compared.saturating_add(1);
                    let rows = rows.iter().filter(|row| row.2).count();
                    block_level = block_level.saturating_add(rows);
                }
            }
        }
        // The matrix reaches the block-level leg and rows of every kind.
        assert!(compared > 1_000, "{compared}");
        assert!(block_level > 0);
    }

    /// The plan of `sql`, one line per step.
    pub(super) fn plan(connection: &Connection, sql: &str, args: Vec<Sql>) -> Vec<String> {
        let mut statement = connection
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap();
        statement
            .query_map(params_from_iter(args), |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    #[test]
    fn a_recipient_alone_is_read_from_an_address_index() {
        let (fixture, addresses) = fixture("address-plans");
        let connection = Connection::open(&fixture.path).unwrap();
        let mut query = query(false);
        query.recipient = Some(addresses[1]);
        let range = (1, 4);
        for (relation, block_level) in [(TRANSACTION_LEG, false), (BLOCK_LEG, true)] {
            let mut filter = filter_of(&query, range);
            if let Some((clause, values)) = query.driving(block_level, range) {
                filter.and(&clause, values);
            }
            let count = format!("SELECT COUNT(*) FROM {relation} {}", filter.sql());
            let page = format!(
                "SELECT t.height, t.position FROM {relation} {}
                 ORDER BY t.height DESC, t.position DESC LIMIT 10",
                filter.sql()
            );
            for sql in [count, page] {
                let steps = plan(&connection, &sql, filter.values());
                let all = steps.join(" | ");
                assert!(all.contains("received_by_address"), "{all}");
                for step in &steps {
                    // Neither the transactions nor the blocks are scanned, also not as a range of
                    // heights: each row is looked up by its key.
                    assert!(
                        !step.starts_with("SCAN t") && !step.starts_with("SCAN b"),
                        "{all}"
                    );
                    let read = step.starts_with("SEARCH t ") || step.starts_with("SEARCH b ");
                    assert!(!read || !step.contains('>') && !step.contains('<'), "{all}");
                }
            }
        }
    }
}

#[cfg(test)]
mod unmatched_tests {
    //! A memo longer than a memo can be and a type that is no operation type match nothing: the
    //! search answers as a search that finds nothing, and counts nothing.

    use crate::reader::tests::remembered;
    use crate::sealing::tests::support::{BlockSpec, Fixture, actor, genesis_transaction, sign};
    use heartwood_crypto::transactions::codec::MEMO_MAX_BYTES;
    use heartwood_primitives::Amount;
    use serde_json::{Value, json};

    fn search(fixture: &Fixture, fields: Value) -> Value {
        let reply = fixture.ask("/search/transactions", fields);
        assert_eq!(reply.status, 200, "{}", reply.body);
        reply.body
    }

    #[test]
    fn a_memo_or_a_type_no_transaction_has_matches_nothing_without_a_count() {
        let mut fixture = Fixture::new("unmatched");
        let (alice, bob) = (actor(), actor());
        let val = *bob.address.as_bytes();
        let issue = genesis_transaction(&[(&alice, 1_000_000)]);
        fixture.push(&BlockSpec::new(1, val, vec![issue]));
        let longest = "m".repeat(MEMO_MAX_BYTES);
        let pay = sign(&alice, &alice.secret, 1, 1, &longest, |b| {
            b.transfer(&[(bob.address, Amount::new(7))]).unwrap()
        });
        fixture.push(&BlockSpec::new(2, val, vec![pay]));
        let reader = &fixture.context.reader;
        // The longest memo is found, and counted.
        let found = search(&fixture, json!({ "memo": longest }));
        assert_eq!(found["total_count"], 1);
        assert_eq!(remembered(reader), 1);
        let too_long = "m".repeat(MEMO_MAX_BYTES + 1);
        let none = search(&fixture, json!({ "memo": "absent" }));
        assert_eq!(none["total_count"], 0);
        let counted = remembered(reader);
        for (fields, like) in [
            (json!({ "memo": too_long }), &none),
            (json!({ "type": "NOT_A_TYPE" }), &none),
            (json!({ "memo": too_long, "type": "TRANSFER" }), &none),
            (json!({ "operator": "or", "memo": too_long }), &none),
            (json!({ "operator": "or", "type": "NOT_A_TYPE" }), &none),
        ] {
            assert_eq!(search(&fixture, fields.clone()), *like, "{fields}");
            assert_eq!(remembered(reader), counted, "{fields}");
        }
        // Under `or` the other conditions still hold.
        let transfer = search(&fixture, json!({ "operator": "or", "type": "TRANSFER" }));
        assert_eq!(transfer["total_count"], 1);
        for fields in [
            json!({ "operator": "or", "type": "TRANSFER", "memo": too_long }),
            json!({ "operator": "or", "type": "TRANSFER", "status": "FAILED" }),
        ] {
            assert_eq!(search(&fixture, fields.clone()), transfer, "{fields}");
        }
    }
}
