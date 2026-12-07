//! `/account/balance` and `/account/all-balances` (`docs/spec/api.md` sections 4.10 and 4.11),
//! with the history the indexer keeps (`indexer.md` section 1): a `block_identifier` names any
//! block from the genesis block to the indexed tip, and the balance is the account's balance in
//! that block, the sum of its operations in the currency in blocks 1 to that block (check C3).
//! A block above the indexed tip is `indexer_behind`.
//!
//! The balance at a height is the newest `balances` row at or below it. The nonce is the nonce of
//! the newest transaction the account sent at or below the height (the nonce is the number of
//! transactions the account has sent), and the account exists when it holds a balance above zero
//! or has sent a transaction (`state.md`).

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

/// The assets other than ROOT that `address` holds after the block at `height`, with the balance
/// of each (above zero), by asset id.
fn other_assets(
    connection: &Connection,
    address: &Address,
    height: u32,
) -> Result<Vec<(AssetId, u128)>, ApiError> {
    let mut statement = connection.prepare(
        "SELECT b.asset, b.balance FROM balances b
         WHERE b.address = ?1 AND b.height <= ?2 AND b.asset != ?3
               AND b.height = (SELECT MAX(c.height) FROM balances c
                               WHERE c.address = b.address AND c.asset = b.asset AND c.height <= ?2)
         ORDER BY b.asset",
    )?;
    let rows = statement
        .query_map(
            params![
                address.as_bytes().as_slice(),
                i64::from(height),
                AssetId::ROOT.as_bytes().as_slice()
            ],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )?
        .collect::<Result<Vec<_>, _>>()?;
    let mut held = Vec::new();
    for (asset, balance) in rows {
        let units = u128_of(balance)?;
        if units > 0 {
            held.push((AssetId::from_bytes(id32(asset)?), units));
        }
    }
    Ok(held)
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
/// of assets the account ever held, not the length of its history.
fn credited(connection: &Connection, address: &Address, height: u32) -> Result<bool, ApiError> {
    let mut after: Vec<u8> = Vec::new();
    loop {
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
) -> Result<Value, ApiError> {
    let sent: Option<Vec<u8>> = connection
        .query_row(
            "SELECT nonce FROM transactions WHERE sender = ?1 AND height <= ?2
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
    let credited = credited(connection, address, height)?;
    Ok(json!({
        "nonce": nonce.to_string(),
        "exists": credited || nonce > 0,
    }))
}

/// What both routes read: the stamp of the block read at, the balances and the metadata.
struct Read {
    stamp: Map<String, Value>,
    balances: Vec<Value>,
    metadata: Value,
}

/// The answer of both routes.
fn answer(context: &Context, fields: &Fields) -> Result<Read, ApiError> {
    let query = Query::read(context, fields)?;
    context.read_tip(|connection, tip| {
        let at = resolve(connection, tip, query.block)?.tip();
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
            (None, true) => other_assets(connection, &query.address, at.height)?,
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
        let metadata = nonce_metadata(connection, &query.address, at.height)?;
        Ok(Read {
            stamp: render::stamp(context, at),
            balances: list,
            metadata,
        })
    })
}

/// `/account/balance` (section 4.10).
pub fn balance(context: &Context, fields: &Fields) -> Answer {
    let read = answer(context, fields)?;
    let mut answer = read.stamp;
    answer.insert("balances".into(), Value::from(read.balances));
    answer.insert("metadata".into(), read.metadata);
    Ok(answer)
}

/// `/account/all-balances` (section 4.11): one `spendable` entry with the same balances.
pub fn all_balances(context: &Context, fields: &Fields) -> Answer {
    let read = answer(context, fields)?;
    let mut answer = read.stamp;
    answer.insert(
        "account_balances".into(),
        json!([{ "balance_type": "spendable", "balances": read.balances, "metadata": {} }]),
    );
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
        let answer = credited(connection, &Address::from_bytes([7; 32]), height).expect("a read");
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

    #[test]
    fn exists_follows_the_newest_row_at_or_below_the_height() {
        let connection = history(40, 0);
        let address = Address::from_bytes([7; 32]);
        // The balance fell to zero in the last row only.
        assert!(credited(&connection, &address, 39).expect("a read"));
        assert!(!credited(&connection, &address, 40).expect("a read"));
        assert!(!credited(&connection, &address, 0).expect("a read"));
        assert!(!credited(&connection, &Address::from_bytes([8; 32]), 40).expect("a read"));
    }
}
