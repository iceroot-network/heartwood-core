//! `/account/balance` and `/account/all-balances` (`docs/spec/api.md` sections 4.10 and 4.11),
//! with the history the indexer keeps (`indexer.md` section 1): a `block_identifier` names any
//! block from the genesis block to the indexed tip, and the balance is the account's balance in
//! that block, the sum of its operations in the currency in blocks 1 to that block (check C3).
//! A block above the indexed tip is `indexer_behind`.
//!
//! The balance at a height is the newest `balances` row at or below it. The nonce is the nonce of
//! the newest transaction the account sent at or below the height, or the nonce a later swap of
//! its offer or claim of its name set (`account_nonces`), whichever is newer, and the account
//! exists when it holds a balance above zero or its nonce is above zero (`state.md`).

use std::collections::BTreeMap;
use std::time::Instant;

use heartwood_primitives::{Address, AssetId};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};

use super::blocks::resolve;
use super::errors::ApiError;
use super::facts::Facts;
use super::render;
use super::request::{AskedCurrency, Fields, PartialBlock, account_identifier, asked_currency};
use super::search::{corrupt, id32, u128_of};
use super::{Answer, Context};
use crate::writer::Tip;

/// The most entries `currencies` may hold.
const CURRENCIES_MAX: usize = 100;

/// What both routes ask: the account, the block and the currencies, in request order, when named.
struct Query {
    address: Address,
    block: PartialBlock,
    currencies: Option<Vec<AskedCurrency>>,
}

impl Query {
    fn read(context: &Context, fields: &Fields) -> Result<Query, ApiError> {
        let address = account_identifier(context, fields, "account_identifier")?;
        let block = PartialBlock::read(fields, "block_identifier")?;
        let currencies = match fields.list("currencies")? {
            None => None,
            Some(items) => Some({
                if items.len() > CURRENCIES_MAX {
                    return Err(ApiError::invalid(
                        "bad_number",
                        Some(&fields.path_of("currencies")),
                    ));
                }
                items
                    .iter()
                    .enumerate()
                    .map(|(index, item)| asked(fields, index, item))
                    .collect::<Result<Vec<_>, _>>()?
            }),
        };
        Ok(Query {
            address,
            block,
            currencies,
        })
    }
}

fn asked(fields: &Fields, index: usize, item: &Value) -> Result<AskedCurrency, ApiError> {
    let object = fields.element(
        "currencies",
        index,
        item,
        &["symbol", "decimals", "metadata"],
        &["symbol", "decimals", "metadata"],
    )?;
    asked_currency(&object)
}

/// The assets of the currencies of a request, each judged: an asset id that does not exist is
/// `currency_unknown`, a symbol or decimals that differ from the asset's `currency_mismatch`. ROOT
/// and the native assets the index holds have a currency.
fn judge(connection: &Connection, currencies: &[AskedCurrency]) -> Result<Vec<AssetId>, ApiError> {
    (currencies.iter())
        .map(|each| each.judge(connection).map(AssetId::from_bytes))
        .collect()
}

/// Stop a walk whose read has spent its time (`deadline`): its statements are each too short for
/// SQLite's guard to look at the clock, so the walk looks before each asset. The read answers
/// `unavailable`, as a long statement stopped by the guard does.
fn look(deadline: Option<Instant>) -> Result<(), ApiError> {
    match deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        true => Err(crate::writer::IndexError::Interrupted.into()),
        false => Ok(()),
    }
}

/// The assets other than ROOT that `address` holds after the block at `height`, with the balance
/// of each (above zero), by asset id: as in `credited`, one seek on the primary key to the next
/// asset and one to its newest row at or below the height, so the cost is the number of assets the
/// account ever held, not the length of its history; the walk ends at `deadline` (`look`).
fn other_assets(
    connection: &Connection,
    address: &Address,
    height: u32,
    deadline: Option<Instant>,
) -> Result<Vec<(AssetId, u128)>, ApiError> {
    let mut held = Vec::new();
    let mut after: Vec<u8> = Vec::new();
    loop {
        look(deadline)?;
        let next: Option<Vec<u8>> = connection
            .query_row(
                "SELECT asset FROM balances WHERE address = ?1 AND asset > ?2
                 ORDER BY asset LIMIT 1",
                params![address.as_bytes().as_slice(), after],
                |row| row.get(0),
            )
            .optional()?;
        let Some(asset) = next else {
            return Ok(held);
        };
        if asset.as_slice() != AssetId::ROOT.as_bytes().as_slice() {
            let newest: Option<Vec<u8>> = connection
                .query_row(
                    "SELECT balance FROM balances WHERE address = ?1 AND asset = ?2
                     AND height <= ?3 ORDER BY height DESC LIMIT 1",
                    params![address.as_bytes().as_slice(), asset, i64::from(height)],
                    |row| row.get(0),
                )
                .optional()?;
            let units = newest.map_or(Ok(0), u128_of)?;
            if units > 0 {
                held.push((AssetId::from_bytes(id32(asset.clone())?), units));
            }
        }
        after = asset;
    }
}

/// The balance of `address` in `asset` after the block at `height`: the newest row at or below it.
fn held(
    connection: &Connection,
    address: &Address,
    asset: &AssetId,
    height: u32,
) -> Result<u128, ApiError> {
    let balance: Option<Vec<u8>> = connection
        .query_row(
            "SELECT balance FROM balances WHERE address = ?1 AND asset = ?2 AND height <= ?3
             ORDER BY height DESC LIMIT 1",
            params![
                address.as_bytes().as_slice(),
                asset.as_bytes().as_slice(),
                i64::from(height)
            ],
            |row| row.get(0),
        )
        .optional()?;
    balance.map_or(Ok(0), u128_of)
}

/// Whether `address` holds a balance above zero in some asset after the block at `height`: the
/// newest row of each asset at or below it is one seek on the primary key, so the cost is the number
/// of assets the account ever held, not the length of its history; the walk ends at `deadline`.
fn credited(
    connection: &Connection,
    address: &Address,
    height: u32,
    deadline: Option<Instant>,
) -> Result<bool, ApiError> {
    let mut after: Vec<u8> = Vec::new();
    loop {
        look(deadline)?;
        let next: Option<Vec<u8>> = connection
            .query_row(
                "SELECT asset FROM balances WHERE address = ?1 AND asset > ?2
                 ORDER BY asset LIMIT 1",
                params![address.as_bytes().as_slice(), after],
                |row| row.get(0),
            )
            .optional()?;
        let Some(asset) = next else {
            return Ok(false);
        };
        let newest: Option<Vec<u8>> = connection
            .query_row(
                "SELECT balance FROM balances WHERE address = ?1 AND asset = ?2 AND height <= ?3
                 ORDER BY height DESC LIMIT 1",
                params![address.as_bytes().as_slice(), asset, i64::from(height)],
                |row| row.get(0),
            )
            .optional()?;
        if newest
            .map(u128_of)
            .transpose()?
            .is_some_and(|value| value != 0)
        {
            return Ok(true);
        }
        after = asset;
    }
}

/// `{ "nonce", "exists" }` of the account after the block at `height`.
fn nonce_metadata(
    connection: &Connection,
    address: &Address,
    height: u32,
    deadline: Option<Instant>,
) -> Result<Value, ApiError> {
    // The newest of the transactions the account sent and the transactions that raised its
    // nonce without being sent by it (a swap of its offer, a claim of its name), by block order.
    // Each half gives only its newest row, one seek on its index by account, and the newer of the
    // two wins: the cost does not grow with the account's history.
    let sent: Option<Vec<u8>> = connection
        .query_row(
            "SELECT nonce FROM (
                 SELECT * FROM (SELECT height, position, nonce FROM transactions
                     WHERE sender = ?1 AND height <= ?2
                     ORDER BY height DESC, position DESC LIMIT 1)
                 UNION ALL
                 SELECT * FROM (SELECT height, position, nonce FROM account_nonces
                     WHERE account = ?1 AND height <= ?2
                     ORDER BY height DESC, position DESC LIMIT 1))
             ORDER BY height DESC, position DESC LIMIT 1",
            params![address.as_bytes().as_slice(), i64::from(height)],
            |row| row.get(0),
        )
        .optional()?;
    let nonce = match sent {
        None => 0,
        Some(bytes) => {
            let array: [u8; 8] = bytes.try_into().map_err(|_| corrupt("a nonce"))?;
            u64::from_be_bytes(array)
        }
    };
    // An account exists when it holds a balance above zero (the newest row of an asset), or has
    // sent a transaction (`state.md`): a row of zero, as a donation of nothing leaves, does not
    // make one.
    let credited = credited(connection, address, height, deadline)?;
    Ok(json!({
        "nonce": nonce.to_string(),
        "exists": credited || nonce > 0,
    }))
}

/// What both routes read: the stamp of the block read at, the balances, the metadata and, for
/// `/account/all-balances`, the entries of the locks.
struct Read {
    stamp: Map<String, Value>,
    balances: Vec<Value>,
    metadata: Value,
    locked: Vec<Value>,
}

/// The answer of both routes; the entries of the locks only when `locks`.
fn answer(context: &Context, fields: &Fields, locks: bool) -> Result<Read, ApiError> {
    let query = Query::read(context, fields)?;
    context.read(|snapshot| {
        let (connection, deadline) = (snapshot.connection, snapshot.deadline);
        let tip = snapshot.tip.ok_or_else(ApiError::unavailable)?;
        let at = resolve(connection, tip, query.block)?.tip();
        let locked = match locks {
            true => locked_entries(context, connection, &query.address, at)?,
            false => Vec::new(),
        };
        let requested = match &query.currencies {
            Some(currencies) => Some(judge(connection, currencies)?),
            None => None,
        };
        // Where the asset layer is in force the currencies of the native assets the account holds
        // are known to the index.
        let layer = render::params_of_indexed(context, connection, at.height)?
            .seedbed_features()
            .any();
        let others = match (&requested, layer) {
            (None, true) => other_assets(connection, &query.address, at.height, deadline)?,
            _ => Vec::new(),
        };
        let facts = Facts::for_assets(
            connection,
            layer,
            requested
                .iter()
                .flatten()
                .map(|asset| *asset.as_bytes())
                .chain(others.iter().map(|(asset, _)| *asset.as_bytes())),
        )?;
        // Without `currencies`: ROOT, also when it is zero, then every other asset the account
        // holds, by asset id (an asset the index has no currency for is left out, as on the relay).
        let list = match requested {
            Some(assets) => assets
                .iter()
                .map(|asset| {
                    render::amount_with(
                        &facts,
                        held(connection, &query.address, asset, at.height)?,
                        false,
                        asset.as_bytes(),
                    )
                })
                .collect::<Result<Vec<_>, _>>()?,
            None => {
                let mut list = vec![render::amount(
                    held(connection, &query.address, &AssetId::ROOT, at.height)?,
                    false,
                    AssetId::ROOT.as_bytes(),
                )?];
                for (asset, units) in &others {
                    if let Ok(shown) = render::amount_with(&facts, *units, false, asset.as_bytes())
                    {
                        list.push(shown);
                    }
                }
                list
            }
        };
        let metadata = nonce_metadata(connection, &query.address, at.height, deadline)?;
        Ok(Read {
            stamp: render::stamp(context, at),
            balances: list,
            metadata,
            locked,
        })
    })
}

/// The entries `/account/all-balances` adds after `spendable` where a time-lock or hash-lock feature
/// is in force for the block after `at` (`api.md` 4.11), read as if `at` were the tip, as every
/// answer read at an earlier block is: `locked_as_sender` and `locked_as_recipient` over the locks
/// opened at or below `at` and not closed at or below it, one amount per asset by asset id, and the
/// `claimable_now` part of the second by the relay's rule for the block after `at` (a time lock
/// whose unlock slot is at most that block's admission slot, a hash lock whose expiry is above the
/// finalized height). An entry with no amount is not written.
fn locked_entries(
    context: &Context,
    connection: &Connection,
    address: &Address,
    at: Tip,
) -> Result<Vec<Value>, ApiError> {
    let params = render::params_after_indexed(context, connection, at.height)?;
    let features = params.seedbed_features();
    if !(features.time_locks || features.htlc) {
        return Ok(Vec::new());
    }
    let block_time = params.block_time.ok_or_else(ApiError::internal)?;
    let slot = heartwood_state::slot_rounds::slot_of(at.timestamp, block_time)
        .map_err(|_| ApiError::internal())?
        .saturating_add(1);
    let finalized = render::finalized_at(connection, at.height)?.unwrap_or(0);
    let mut statement = connection.prepare(
        "SELECT l.asset, l.amount, l.sender = ?1, l.recipient = ?1, l.kind, l.unlock_slot,
                l.expiry_height
         FROM locks l LEFT JOIN lock_closures c ON c.id = l.id AND c.height <= ?2
         WHERE (l.sender = ?1 OR l.recipient = ?1) AND l.height <= ?2 AND c.id IS NULL",
    )?;
    type Row = (Vec<u8>, Vec<u8>, bool, bool, i64, Option<i64>, Option<i64>);
    let rows = statement.query_map(
        params![address.as_bytes().as_slice(), i64::from(at.height)],
        |row| -> rusqlite::Result<Row> {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
            ))
        },
    )?;
    // Held as sender, payable to the account, and the claimable part of the payable.
    let mut totals: [BTreeMap<[u8; 32], u128>; 3] = Default::default();
    for row in rows {
        let (asset, amount, sent, payable, kind, unlock, expiry) = row?;
        let (asset, amount) = (id32(asset)?, u128_of(amount)?);
        let claimable = match (kind, unlock, expiry) {
            (0, Some(unlock), _) => unlock <= i64::from(slot),
            (_, _, Some(expiry)) if kind != 0 => i64::from(finalized) < expiry,
            _ => return Err(corrupt("a lock without its slot or expiry")),
        };
        let wanted = [sent, payable, payable && claimable];
        for (total, wanted) in totals.iter_mut().zip(wanted) {
            if wanted {
                let sum = total.entry(asset).or_default();
                *sum = sum.checked_add(amount).ok_or_else(ApiError::internal)?;
            }
        }
    }
    let assets = totals.iter().flat_map(|total| total.keys().copied());
    let facts = Facts::for_assets(connection, true, assets.collect::<Vec<_>>())?;
    let list = |total: &BTreeMap<[u8; 32], u128>| {
        (total.iter())
            .map(|(asset, units)| render::amount_with(&facts, *units, false, asset))
            .collect::<Result<Vec<_>, _>>()
    };
    let [held, payable, claimable] = &totals;
    let mut entries = Vec::new();
    if !held.is_empty() {
        let balances = list(held)?;
        entries.push(
            json!({ "balance_type": "locked_as_sender", "balances": balances, "metadata": {} }),
        );
    }
    if !payable.is_empty() {
        entries.push(json!({
            "balance_type": "locked_as_recipient",
            "balances": list(payable)?,
            "metadata": { "claimable_now": list(claimable)? },
        }));
    }
    Ok(entries)
}

/// `/account/balance` (section 4.10).
pub fn balance(context: &Context, fields: &Fields) -> Answer {
    let read = answer(context, fields, false)?;
    let mut answer = read.stamp;
    answer.insert("balances".into(), Value::from(read.balances));
    answer.insert("metadata".into(), read.metadata);
    Ok(answer)
}

/// `/account/all-balances` (section 4.11): one `spendable` entry with the same balances, then the
/// entries of the locks where a lock feature is in force.
pub fn all_balances(context: &Context, fields: &Fields) -> Answer {
    let read = answer(context, fields, true)?;
    let mut answer = read.stamp;
    let spendable =
        json!({ "balance_type": "spendable", "balances": read.balances, "metadata": {} });
    let entries: Vec<Value> = std::iter::once(spendable).chain(read.locked).collect();
    answer.insert("account_balances".into(), Value::Array(entries));
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    /// A database whose `address` has `rows` rows of ROOT, one per height from 1, each of `balance`
    /// but the last, which is `last`.
    fn history(rows: u32, last: u128) -> Connection {
        let connection = Connection::open_in_memory().expect("a database");
        connection
            .execute_batch(crate::schema::SCHEMA)
            .expect("the schema");
        let mut insert = connection
            .prepare(
                "INSERT INTO balances (address, asset, height, balance) VALUES (?1, ?2, ?3, ?4)",
            )
            .expect("a statement");
        for height in 1..=rows {
            let balance = if height == rows { last } else { 5 };
            insert
                .execute(params![
                    [7_u8; 32].as_slice(),
                    AssetId::ROOT.as_bytes().as_slice(),
                    i64::from(height),
                    balance.to_be_bytes().as_slice()
                ])
                .expect("a row");
        }
        drop(insert);
        connection
    }

    /// The virtual machine instructions `credited` runs.
    fn steps(connection: &mut Connection, height: u32) -> (u64, bool) {
        let count = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&count);
        connection
            .progress_handler(
                1,
                Some(move || {
                    seen.fetch_add(1, Ordering::Relaxed);
                    false
                }),
            )
            .expect("a handler");
        let answer =
            credited(connection, &Address::from_bytes([7; 32]), height, None).expect("a read");
        connection
            .progress_handler(1, None::<fn() -> bool>)
            .expect("a handler");
        (count.load(Ordering::Relaxed), answer)
    }

    #[test]
    fn the_cost_of_exists_does_not_grow_with_the_history_of_the_account() {
        let mut short = history(10, 5);
        let mut long = history(5_000, 5);
        let (few, answer) = steps(&mut short, 10);
        let (many, other) = steps(&mut long, 5_000);
        assert!(answer && other);
        assert!(
            many <= few + 50,
            "{many} instructions over 5000 rows, {few} over 10"
        );
    }

    /// The query of the nonce before it read only the newest row of each half: both halves whole,
    /// sorted together.
    const NONCE_OF_BOTH_HALVES: &str = "SELECT nonce FROM (
             SELECT height, position, nonce FROM transactions
             WHERE sender = ?1 AND height <= ?2
             UNION ALL
             SELECT height, position, nonce FROM account_nonces
             WHERE account = ?1 AND height <= ?2)
         ORDER BY height DESC, position DESC LIMIT 1";

    /// A transaction at `height` and `position` sent by `sender` with `nonce`.
    fn sent(connection: &Connection, height: u32, position: u32, sender: u8, nonce: u64) {
        connection
            .execute(
                "INSERT INTO transactions (height, position, id, type_group, type_id, type_name,
                 sender, nonce, fee, memo, size, bytes)
                 VALUES (?1, ?2, ?3, 1, 0, 'transfer', ?4, ?5, X'00', '', 0, X'')",
                params![
                    i64::from(height),
                    i64::from(position),
                    [&height.to_be_bytes()[..], &position.to_be_bytes()[..]].concat(),
                    [sender; 32].as_slice(),
                    nonce.to_be_bytes().as_slice()
                ],
            )
            .expect("a transaction");
    }

    /// A nonce a transaction at `height` and `position` raised for `account`, which did not send it.
    fn raised(connection: &Connection, height: u32, position: u32, account: u8, nonce: u64) {
        connection
            .execute(
                "INSERT INTO account_nonces (height, position, account, nonce)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    i64::from(height),
                    i64::from(position),
                    [account; 32].as_slice(),
                    nonce.to_be_bytes().as_slice()
                ],
            )
            .expect("a raised nonce");
    }

    /// A database where account 7 sent one transaction at each height from 1 to `heights` and had
    /// its nonce raised by another account's transaction at every third height.
    fn nonces(heights: u32) -> Connection {
        let connection = Connection::open_in_memory().expect("a database");
        connection
            .execute_batch(crate::schema::SCHEMA)
            .expect("the schema");
        let mut nonce: u64 = 0;
        for height in 1..=heights {
            nonce = nonce.checked_add(1).expect("a nonce");
            sent(&connection, height, 0, 7, nonce);
            if height.is_multiple_of(3) {
                sent(&connection, height, 1, 9, u64::from(height));
                nonce = nonce.checked_add(1).expect("a nonce");
                raised(&connection, height, 1, 7, nonce);
            }
        }
        connection
    }

    /// The virtual machine instructions `nonce_metadata` runs, and its answer.
    fn nonce_steps(connection: &mut Connection, height: u32) -> (u64, Value) {
        let count = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&count);
        connection
            .progress_handler(
                1,
                Some(move || {
                    seen.fetch_add(1, Ordering::Relaxed);
                    false
                }),
            )
            .expect("a handler");
        let answer = nonce_metadata(connection, &Address::from_bytes([7; 32]), height, None)
            .expect("a read");
        connection
            .progress_handler(1, None::<fn() -> bool>)
            .expect("a handler");
        (count.load(Ordering::Relaxed), answer)
    }

    #[test]
    fn the_cost_of_the_nonce_does_not_grow_with_the_history_of_the_account() {
        let mut short = nonces(9);
        let mut long = nonces(6_000);
        let (few, answer) = nonce_steps(&mut short, 9);
        let (many, other) = nonce_steps(&mut long, 6_000);
        assert_eq!(answer["nonce"], "12");
        assert_eq!(other["nonce"], "8000");
        assert!(
            many <= few + 50,
            "{many} instructions over 8000 rows, {few} over 12"
        );
    }

    /// The next number of a xorshift generator: drawn data that every run draws the same.
    fn draw(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    #[test]
    fn the_nonce_is_the_newest_row_of_both_halves_over_drawn_data() {
        let connection = Connection::open_in_memory().expect("a database");
        connection
            .execute_batch(crate::schema::SCHEMA)
            .expect("the schema");
        let mut state = 0x9e37_79b9_7f4a_7c15;
        // Up to four transactions a height from six senders; each may raise the nonce of some of
        // the other accounts, as a swap raises its maker's.
        for height in 1..=120 {
            for position in 0..draw(&mut state) % 5 {
                let position = u32::try_from(position).expect("a position");
                let sender = u8::try_from(draw(&mut state) % 6).expect("an account");
                sent(&connection, height, position, sender, draw(&mut state));
                for account in 0..6 {
                    if account != sender && draw(&mut state).is_multiple_of(4) {
                        raised(&connection, height, position, account, draw(&mut state));
                    }
                }
            }
        }
        for table in ["transactions", "account_nonces"] {
            let rows: i64 = connection
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .expect("a count");
            assert!(rows > 50, "{rows} rows in {table}");
        }
        let mut compared = 0;
        for account in 0..7_u8 {
            for height in 0..=121 {
                let expected: Option<Vec<u8>> = connection
                    .query_row(
                        NONCE_OF_BOTH_HALVES,
                        params![[account; 32].as_slice(), i64::from(height)],
                        |row| row.get(0),
                    )
                    .optional()
                    .expect("a read");
                let expected = expected.map_or(0, |bytes| {
                    u64::from_be_bytes(bytes.try_into().expect("8 bytes"))
                });
                let answer = nonce_metadata(
                    &connection,
                    &Address::from_bytes([account; 32]),
                    height,
                    None,
                )
                .expect("a read");
                assert_eq!(
                    answer["nonce"],
                    expected.to_string(),
                    "account {account} at {height}"
                );
                compared += 1;
            }
        }
        assert_eq!(compared, 7 * 122);
    }

    #[test]
    fn exists_follows_the_newest_row_at_or_below_the_height() {
        let connection = history(40, 0);
        let address = Address::from_bytes([7; 32]);
        // The balance fell to zero in the last row only.
        assert!(credited(&connection, &address, 39, None).expect("a read"));
        assert!(!credited(&connection, &address, 40, None).expect("a read"));
        assert!(!credited(&connection, &address, 0, None).expect("a read"));
        assert!(!credited(&connection, &Address::from_bytes([8; 32]), 40, None).expect("a read"));
    }

    /// The query of the other assets before it stepped from asset to asset: every row of the
    /// account at or below the height, each with the newest row of its asset.
    const OTHER_ASSETS_OF_EVERY_ROW: &str = "SELECT b.asset, b.balance FROM balances b
         WHERE b.address = ?1 AND b.height <= ?2 AND b.asset != ?3
               AND b.height = (SELECT MAX(c.height) FROM balances c
                               WHERE c.address = b.address AND c.asset = b.asset AND c.height <= ?2)
         ORDER BY b.asset";

    /// A database with the schema and no rows.
    fn empty() -> Connection {
        let connection = Connection::open_in_memory().expect("a database");
        connection
            .execute_batch(crate::schema::SCHEMA)
            .expect("the schema");
        connection
    }

    /// The row of `address` in `asset` at `height`, of `balance`.
    fn row(connection: &Connection, address: u8, asset: &AssetId, height: u32, balance: u128) {
        connection
            .execute(
                "INSERT INTO balances (address, asset, height, balance) VALUES (?1, ?2, ?3, ?4)",
                params![
                    [address; 32].as_slice(),
                    asset.as_bytes().as_slice(),
                    i64::from(height),
                    balance.to_be_bytes().as_slice()
                ],
            )
            .expect("a row");
    }

    /// A database where account 7 has a row of ROOT and a row of asset 3 at each height from 1 to
    /// `heights`, the balance of asset 3 being its height.
    fn one_other_asset(heights: u32) -> Connection {
        let connection = empty();
        for height in 1..=heights {
            row(&connection, 7, &AssetId::ROOT, height, 5);
            row(
                &connection,
                7,
                &AssetId::from_bytes([3; 32]),
                height,
                u128::from(height),
            );
        }
        connection
    }

    /// The virtual machine instructions `other_assets` runs, and its answer.
    fn other_steps(connection: &mut Connection, height: u32) -> (u64, Vec<(AssetId, u128)>) {
        let count = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&count);
        connection
            .progress_handler(
                1,
                Some(move || {
                    seen.fetch_add(1, Ordering::Relaxed);
                    false
                }),
            )
            .expect("a handler");
        let answer =
            other_assets(connection, &Address::from_bytes([7; 32]), height, None).expect("a read");
        connection
            .progress_handler(1, None::<fn() -> bool>)
            .expect("a handler");
        (count.load(Ordering::Relaxed), answer)
    }

    #[test]
    fn the_cost_of_the_other_assets_does_not_grow_with_the_history_of_the_account() {
        let mut short = one_other_asset(10);
        let mut long = one_other_asset(5_000);
        let (few, answer) = other_steps(&mut short, 10);
        let (many, other) = other_steps(&mut long, 5_000);
        assert_eq!(answer, vec![(AssetId::from_bytes([3; 32]), 10)]);
        assert_eq!(other, vec![(AssetId::from_bytes([3; 32]), 5_000)]);
        assert!(
            many <= few + 50,
            "{many} instructions over 5000 heights, {few} over 10"
        );
    }

    /// The next number of a xorshift generator, from `state`: the same numbers on every run.
    fn drawn(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    #[test]
    fn the_other_assets_are_those_of_the_old_query_over_drawn_data() {
        let connection = empty();
        let assets: Vec<AssetId> = std::iter::once(AssetId::ROOT)
            .chain([1_u8, 2, 0x80, 0xff].map(|byte| AssetId::from_bytes([byte; 32])))
            .collect();
        let mut state = 0x2545_f491_4f6c_dd1d;
        // Six accounts; at each height each may get a row in each asset, of zero one time in four.
        let mut rows: u32 = 0;
        for height in 1..=150 {
            for address in 0..6 {
                for asset in &assets {
                    if drawn(&mut state).is_multiple_of(3) {
                        let balance = match drawn(&mut state) % 4 {
                            0 => 0,
                            _ => u128::from(drawn(&mut state)),
                        };
                        row(&connection, address, asset, height, balance);
                        rows = rows.checked_add(1).expect("a count");
                    }
                }
            }
        }
        assert!(rows > 1_000, "{rows} rows");
        let mut compared: u32 = 0;
        let mut held_some: u32 = 0;
        let mut statement = connection
            .prepare(OTHER_ASSETS_OF_EVERY_ROW)
            .expect("a statement");
        for address in 0..7_u8 {
            for height in 0..=151 {
                let expected: Vec<(AssetId, u128)> = statement
                    .query_map(
                        params![
                            [address; 32].as_slice(),
                            i64::from(height),
                            AssetId::ROOT.as_bytes().as_slice()
                        ],
                        |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
                    )
                    .expect("a read")
                    .map(|each| {
                        let (asset, balance) = each.expect("a row");
                        let asset = AssetId::from_bytes(id32(asset).expect("an asset"));
                        (asset, u128_of(balance).expect("a balance"))
                    })
                    .filter(|(_, balance)| *balance > 0)
                    .collect();
                let answer = other_assets(
                    &connection,
                    &Address::from_bytes([address; 32]),
                    height,
                    None,
                )
                .expect("a read");
                assert_eq!(answer, expected, "account {address} at {height}");
                compared = compared.checked_add(1).expect("a count");
                if !answer.is_empty() {
                    held_some = held_some.checked_add(1).expect("a count");
                }
            }
        }
        assert_eq!(compared, 7 * 152);
        assert!(held_some > 500, "{held_some} answers with an asset");
    }

    /// A database where account 7 ever held `assets` distinct assets, each with one row of zero.
    fn dusted(assets: u32) -> Connection {
        let connection = empty();
        connection.execute_batch("BEGIN").expect("begin");
        for n in 0..assets {
            let mut asset = [0x55_u8; 32];
            asset[..4].copy_from_slice(&n.to_be_bytes());
            row(&connection, 7, &AssetId::from_bytes(asset), 1, 0);
        }
        connection.execute_batch("COMMIT").expect("commit");
        connection
    }

    #[test]
    fn a_spent_read_budget_stops_the_walk_over_the_assets_an_account_ever_held() {
        let connection = dusted(20_000);
        let address = Address::from_bytes([7; 32]);
        // Each statement of the walk is far below the steps between two looks of SQLite's guard,
        // so the walk looks at the clock itself: with the time spent it stops at once.
        let spent = Some(Instant::now());
        for stopped in [
            other_assets(&connection, &address, 1, spent).map(|_| ()),
            credited(&connection, &address, 1, spent).map(|_| ()),
        ] {
            let error = stopped.expect_err("a stopped walk");
            assert_eq!(error, ApiError::unavailable());
        }
        // With time left it walks every asset; none holds anything.
        let left = Instant::now().checked_add(std::time::Duration::from_secs(600));
        assert!(
            other_assets(&connection, &address, 1, left)
                .expect("a read")
                .is_empty()
        );
        assert!(!credited(&connection, &address, 1, left).expect("a read"));
    }
}
