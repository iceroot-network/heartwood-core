//! Account routes: balances and details (`docs/spec/api.md` sections 4.10 to 4.12).
//!
//! Written by group A of the API; the other group does not edit this file. The dispatcher has
//! judged the shape of the request and its `network_identifier` before a function here runs.

use heartwood_primitives::{Address, Amount, AssetId};
use heartwood_state::accounts::{Account, AuthRecord};
use serde_json::{Map, Value, json};

use super::locks::{self, LockClock};
use super::state_read::{at_one_tip, key_id_text, public_key_text, validator_summary};
use crate::context::ApiContext;
use crate::errors::{ApiCode, ApiError};
use crate::facts::{Facts, currency_of};
use crate::request::{Fields, PartialBlock, account_identifier, resolve_block_at};
use crate::response::{self, Answer, Reply, currency};
use crate::text;

/// What `/account/balance` and `/account/all-balances` ask: the account, the block (the tip is
/// the only one the relay reads) and the currencies, in request order, when named.
struct BalanceQuery {
    address: Address,
    block: PartialBlock,
    currencies: Option<Vec<Currency>>,
}

/// The most entries `currencies` may hold.
const CURRENCIES_MAX: usize = 100;

/// A `Currency` of a request.
struct Currency {
    asset: AssetId,
    symbol: String,
    decimals: u64,
}

impl BalanceQuery {
    fn read(context: &ApiContext, fields: &Fields) -> Result<BalanceQuery, ApiError> {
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
                    .map(|(index, item)| read_currency(fields, index, item))
                    .collect::<Result<Vec<_>, _>>()?
            }),
        };
        Ok(BalanceQuery {
            address,
            block,
            currencies,
        })
    }
}

fn read_currency(fields: &Fields, index: usize, item: &Value) -> Result<Currency, ApiError> {
    let object = fields.element(
        "currencies",
        index,
        item,
        &["symbol", "decimals", "metadata"],
        &["symbol", "decimals", "metadata"],
    )?;
    let symbol = object.req_text("symbol")?.to_owned();
    let decimals = object
        .number("decimals", 0, u64::from(u8::MAX))?
        .ok_or_else(|| object.missing("decimals"))?;
    let metadata = object.req_object("metadata", &["asset_id"], &["asset_id"])?;
    let asset = text::parse_asset(
        metadata.req_text("asset_id")?,
        &metadata.path_of("asset_id"),
    )?;
    Ok(Currency {
        asset,
        symbol,
        decimals,
    })
}

/// The relay reads the tip only: a block identifier that names the tip is accepted, one that
/// names another block of the chain is `historical_lookup_unsupported`, one that names no block
/// is `block_not_found` and one whose index and hash differ is `block_identifier_conflict`.
async fn require_tip(context: &ApiContext, block: PartialBlock) -> Result<(), ApiError> {
    let tip = context.chain.tip();
    match (block.index, block.hash) {
        (None, None) => return Ok(()),
        (Some(index), None) => {
            if index < 1 || index > tip.height {
                return Err(ApiError::new(ApiCode::BlockNotFound));
            }
            if index == tip.height {
                return Ok(());
            }
            // A block of the chain before the tip: no history on the relay, and no read needed.
            return Err(ApiError::new(ApiCode::HistoricalLookupUnsupported));
        }
        (None, Some(hash)) if hash == *tip.id.as_bytes() => return Ok(()),
        (Some(index), Some(hash)) if index == tip.height && hash == *tip.id.as_bytes() => {
            return Ok(());
        }
        _ => {}
    }
    // Any other identifier is judged against the chain: not found or conflicting, or a block
    // before the tip, which the relay does not read.
    let found = resolve_block_at(context, tip, block).await?;
    if found.block.height == tip.height {
        Ok(())
    } else {
        Err(ApiError::new(ApiCode::HistoricalLookupUnsupported))
    }
}

/// The `Amount` of `units` of `asset` in the currency the facts hold for it; an asset without a
/// currency cannot be shown, which is a fault of the node.
fn amount_in(facts: &Facts, units: Amount, asset: &AssetId) -> Result<Value, ApiError> {
    facts
        .currency(asset)
        .map(|currency| json!({ "value": text::amount_text(units.units()), "currency": currency }))
        .ok_or_else(|| {
            heartwood_kernel::error!("an asset without a currency is held: {}", asset.to_hex());
            ApiError::internal()
        })
}

/// The balances of the answer. Without `requested`: ROOT, also when it is zero, then every other
/// asset the account holds, by asset id. With it: exactly those currencies in request order, zero
/// where the account holds none.
fn balances(
    account: Option<&Account>,
    requested: Option<&[AssetId]>,
    facts: &Facts,
) -> Result<Vec<Value>, ApiError> {
    let held = |asset: &AssetId| account.map_or(Amount::ZERO, |account| account.balance(*asset));
    match requested {
        Some(assets) => assets
            .iter()
            .map(|asset| amount_in(facts, held(asset), asset))
            .collect(),
        None => {
            let mut list = vec![amount_in(facts, held(&AssetId::ROOT), &AssetId::ROOT)?];
            if let Some(account) = account {
                // An asset the specification has no currency for is left out of the list (and
                // logged by `amount_in`); it fails only a request that names it.
                for (asset, amount) in account.balances() {
                    if !asset.is_root()
                        && let Ok(shown) = amount_in(facts, *amount, asset)
                    {
                        list.push(shown);
                    }
                }
            }
            Ok(list)
        }
    }
}

/// The assets of the `currencies` of a request, each judged: an asset id that does not exist is
/// `currency_unknown`, a symbol or decimals that differ from the asset's `currency_mismatch`. Where
/// the asset layer is present the registry's record is the asset's currency.
async fn judge_currencies(
    context: &ApiContext,
    currencies: &[Currency],
    layer: bool,
) -> Result<Vec<AssetId>, ApiError> {
    let existing = context.state.assets().await?;
    let mut judged = Vec::with_capacity(currencies.len());
    for asked in currencies {
        if !existing.contains(&asked.asset) {
            return Err(ApiError::new(ApiCode::CurrencyUnknown));
        }
        let record = match layer && !asked.asset.is_root() {
            true => context.state.asset_record(asked.asset).await?,
            false => None,
        };
        let shown = match &record {
            Some(record) => Some(currency_of(
                &asked.asset,
                record.symbol.as_str(),
                record.decimals.get(),
            )),
            None => currency(&asked.asset),
        }
        .ok_or_else(|| ApiError::new(ApiCode::CurrencyUnknown))?;
        let symbol = shown.get("symbol").and_then(Value::as_str);
        let decimals = shown.get("decimals").and_then(Value::as_u64);
        if symbol != Some(asked.symbol.as_str()) || decimals != Some(asked.decimals) {
            return Err(ApiError::new(ApiCode::CurrencyMismatch));
        }
        judged.push(asked.asset);
    }
    Ok(judged)
}

/// The balances and the nonce of the account of the query, with the stamp.
async fn balance_answer(
    context: &ApiContext,
    query: &BalanceQuery,
) -> Result<(Map<String, Value>, Option<Account>, Vec<Value>), ApiError> {
    require_tip(context, query.block).await?;
    let layer = context.state.asset_layer().await?;
    let requested = match &query.currencies {
        Some(currencies) => Some(judge_currencies(context, currencies, layer).await?),
        None => None,
    };
    let account = context.state.account(query.address).await?;
    let stamp = response::stamp(context)?;
    let held: Vec<AssetId> = account
        .iter()
        .flat_map(|account| account.balances().map(|(asset, _)| *asset))
        .chain(requested.iter().flatten().copied())
        .collect();
    let facts = Facts::for_assets(context, held, layer).await?;
    let list = balances(account.as_ref(), requested.as_deref(), &facts)?;
    Ok((stamp, account, list))
}

/// `/account/balance`.
pub async fn balance(context: &ApiContext, fields: &Fields) -> Answer {
    let query = BalanceQuery::read(context, fields)?;
    at_one_tip(context, || async {
        let (mut answer, account, list) = balance_answer(context, &query).await?;
        answer.insert("balances".into(), Value::from(list));
        answer.insert("metadata".into(), nonce_metadata(account.as_ref()));
        Ok(Reply::ok(answer))
    })
    .await
}

/// `{ "nonce", "exists" }`.
fn nonce_metadata(account: Option<&Account>) -> Value {
    json!({
        "nonce": account.map_or(0, Account::nonce).to_string(),
        "exists": account.is_some_and(Account::exists),
    })
}

/// `/account/all-balances`.
pub async fn all_balances(context: &ApiContext, fields: &Fields) -> Answer {
    let query = BalanceQuery::read(context, fields)?;
    at_one_tip(context, || async {
        let (mut answer, _, list) = balance_answer(context, &query).await?;
        let mut entries =
            vec![json!({ "balance_type": "spendable", "balances": list, "metadata": {} })];
        if locks::locks_in_force(context) {
            let clock = LockClock::read(context).await?;
            entries.extend(locks::balance_entries(context, query.address, &clock).await?);
        }
        answer.insert("account_balances".into(), Value::Array(entries));
        Ok(Reply::ok(answer))
    })
    .await
}

/// The `authentication` record of an account.
fn authentication(record: &AuthRecord, include_keys: bool) -> Value {
    let mut object = Map::new();
    match record {
        AuthRecord::None => {
            object.insert("state".into(), Value::from("none"));
        }
        AuthRecord::Key(key) => {
            object.insert("state".into(), Value::from("key"));
            object.insert("key_id".into(), Value::from(key_id_text(&key.key_id())));
            if include_keys {
                object.insert("key".into(), Value::from(public_key_text(key)));
            }
        }
        AuthRecord::KeyAndSecond { account, second } => {
            object.insert("state".into(), Value::from("key_and_second"));
            object.insert("key_id".into(), Value::from(key_id_text(&account.key_id())));
            object.insert(
                "second_key_id".into(),
                Value::from(key_id_text(&second.key_id())),
            );
            if include_keys {
                object.insert("key".into(), Value::from(public_key_text(account)));
                object.insert("second_key".into(), Value::from(public_key_text(second)));
            }
        }
        AuthRecord::Multisig { threshold, members } => {
            object.insert("state".into(), Value::from("multisig"));
            object.insert("threshold".into(), Value::from(*threshold));
            let members: Vec<Value> = members
                .iter()
                .enumerate()
                .map(|(member, key)| {
                    let mut entry = Map::new();
                    entry.insert("member".into(), Value::from(member));
                    entry.insert("key_id".into(), Value::from(key_id_text(&key.key_id())));
                    if include_keys {
                        entry.insert("public_key".into(), Value::from(public_key_text(key)));
                    }
                    Value::Object(entry)
                })
                .collect();
            object.insert("members".into(), Value::from(members));
        }
    }
    Value::Object(object)
}

/// `/account/details`.
pub async fn details(context: &ApiContext, fields: &Fields) -> Answer {
    let address = account_identifier(context, fields, "account_identifier")?;
    let include_keys = fields.flag("include_keys", false)?;
    at_one_tip(context, || async {
        let account = context.state.account(address).await?;
        let pooled = context.pool.highest_nonce(address).await?;
        let mut answer = response::stamp(context)?;
        let nonce = account.as_ref().map_or(0, Account::nonce);
        answer.insert(
            "address".into(),
            Value::from(text::address_text(&address, context.network.hrp)),
        );
        answer.insert(
            "exists".into(),
            Value::from(account.as_ref().is_some_and(Account::exists)),
        );
        answer.insert("nonce".into(), Value::from(nonce.to_string()));
        answer.insert(
            "mempool_nonce".into(),
            Value::from(pooled.map_or(nonce, |pooled| pooled.max(nonce)).to_string()),
        );
        let record = account.as_ref().map(Account::auth);
        answer.insert(
            "authentication".into(),
            authentication(record.unwrap_or(&AuthRecord::None), include_keys),
        );
        if let Some(name) = account.as_ref().and_then(Account::name) {
            answer.insert("name".into(), Value::from(name.as_str()));
        }
        if let Some(vote) = account.as_ref().and_then(Account::vote) {
            let entries: Vec<Value> = vote
                .iter()
                .map(|entry| {
                    json!({ "validator": entry.validator.as_str(), "basis_points": entry.basis_points })
                })
                .collect();
            answer.insert("vote".into(), Value::from(entries));
        }
        if let Some(record) = context.chain.validators().get(&address) {
            answer.insert("validator".into(), validator_summary(record));
        }
        answer.insert(
            "ever_validator".into(),
            Value::from(account.as_ref().is_some_and(Account::ever_validator)),
        );
        // The members the asset layer adds: the balances by asset, and the open locks.
        let layer = context.state.asset_layer().await?;
        if layer {
            let held: Vec<AssetId> = account
                .iter()
                .flat_map(|account| account.balances().map(|(asset, _)| *asset))
                .collect();
            let facts = Facts::for_assets(context, held, true).await?;
            answer.insert(
                "balances".into(),
                Value::Array(balances(account.as_ref(), None, &facts)?),
            );
        }
        if locks::locks_in_force(context) {
            let clock = LockClock::read(context).await?;
            answer.insert(
                "locks".into(),
                locks::details_member(context, address, &clock).await?,
            );
        }
        Ok(Reply::ok(answer))
    })
    .await
}
