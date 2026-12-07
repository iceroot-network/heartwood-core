//! Reading a request: the JSON object of a route, its fields, the paging of a list route and the
//! identifiers every route shares (`docs/spec/api.md` section 1 and 2).
//!
//! A request object holds exactly the fields its route lists. The refusals are judged in the
//! order the specification gives for the typed form (section 6.1): the object itself (not an
//! object `bad_json`), an unknown field (`unknown_field`, the first in the order of the object),
//! a missing required field (`missing_field`, the first in the route's order), and then the values
//! in the route's order (`bad_json` for a value of the wrong JSON type, `bad_number` for a value
//! out of range, the codes of `primitives.md` for hexadecimal, addresses and amounts).
//! [`Fields::shape`] is the first two judgements; the dispatcher runs it before a controller sees
//! the request.
//!
//! This is the relay's request reader, written again for the indexer: the two crates share no code
//! (the indexer has no edge to the API crate), and the stored corpus keeps them equal.

use heartwood_primitives::{Address, AssetId};
use serde_json::{Map, Value};

use super::Context;
use super::errors::{ApiCode, ApiError};
use super::text;

/// The largest `offset` of a list route.
pub const OFFSET_MAX: u64 = 1_000_000;
/// The default and the largest `limit` of a list route.
pub const LIMIT_MAX: u64 = 100;

/// The fields of a request object, or of an object inside it.
#[derive(Debug, Clone, PartialEq)]
pub struct Fields {
    map: Map<String, Value>,
    /// The dotted path of this object inside the request, empty at the top.
    path: String,
}

impl Fields {
    /// The object of the request body `bytes`: one JSON object in UTF-8.
    pub fn from_body(bytes: &[u8]) -> Result<Fields, ApiError> {
        match serde_json::from_slice::<Value>(bytes) {
            Ok(value) => Fields::from_value(value),
            Err(_) => Err(ApiError::invalid("bad_json", None)),
        }
    }

    /// The fields of `value`, which must be an object.
    pub fn from_value(value: Value) -> Result<Fields, ApiError> {
        match value {
            Value::Object(map) => Ok(Fields {
                map,
                path: String::new(),
            }),
            _ => Err(ApiError::invalid("bad_json", None)),
        }
    }

    /// The name of `field` as `details.field` shows it.
    pub fn path_of(&self, field: &str) -> String {
        if self.path.is_empty() {
            field.to_owned()
        } else {
            format!("{}.{field}", self.path)
        }
    }

    /// The first two judgements: no field outside `allowed` (`unknown_field`), then every field
    /// of `required` present (`missing_field`).
    pub fn shape(&self, allowed: &[&str], required: &[&str]) -> Result<(), ApiError> {
        if let Some(unknown) = self.map.keys().find(|key| !allowed.contains(&key.as_str())) {
            return Err(ApiError::invalid(
                "unknown_field",
                Some(&self.path_of(unknown)),
            ));
        }
        if let Some(missing) = required.iter().find(|name| !self.map.contains_key(**name)) {
            return Err(ApiError::invalid(
                "missing_field",
                Some(&self.path_of(missing)),
            ));
        }
        Ok(())
    }

    /// The names of the fields, in the order of the object.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.map.keys().map(String::as_str)
    }

    /// The element `index` of the list `name`, which must be an object, with its shape judged
    /// against `allowed` and `required`; its fields are named `name[index].field`.
    pub fn element(
        &self,
        name: &str,
        index: usize,
        value: &Value,
        allowed: &[&str],
        required: &[&str],
    ) -> Result<Fields, ApiError> {
        let path = format!("{}[{index}]", self.path_of(name));
        match value {
            Value::Object(map) => {
                let inner = Fields {
                    map: map.clone(),
                    path,
                };
                inner.shape(allowed, required)?;
                Ok(inner)
            }
            _ => Err(ApiError::invalid("bad_json", Some(&path))),
        }
    }

    /// The value of `name`, if present.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.map.get(name)
    }

    /// The text of `name`; `bad_json` when it is not a string.
    pub fn text(&self, name: &str) -> Result<Option<&str>, ApiError> {
        match self.map.get(name) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.as_str())),
            Some(_) => Err(self.bad_json(name)),
        }
    }

    /// The text of `name`, which the route requires.
    pub fn req_text(&self, name: &str) -> Result<&str, ApiError> {
        self.text(name)?.ok_or_else(|| self.missing(name))
    }

    /// The boolean `name`, or `default` when it is absent; `bad_json` when it is not a boolean.
    pub fn flag(&self, name: &str, default: bool) -> Result<bool, ApiError> {
        match self.map.get(name) {
            None => Ok(default),
            Some(Value::Bool(flag)) => Ok(*flag),
            Some(_) => Err(self.bad_json(name)),
        }
    }

    /// The whole number `name` from `min` to `max`: `bad_json` for a value that is not a number,
    /// `bad_number` for one that is not a whole number or is out of range.
    pub fn number(&self, name: &str, min: u64, max: u64) -> Result<Option<u64>, ApiError> {
        match self.map.get(name) {
            None => Ok(None),
            Some(Value::Number(number)) => match number.as_u64() {
                Some(value) if (min..=max).contains(&value) => Ok(Some(value)),
                _ => Err(ApiError::invalid("bad_number", Some(&self.path_of(name)))),
            },
            Some(_) => Err(self.bad_json(name)),
        }
    }

    /// The list `name`; `bad_json` when it is not a list.
    pub fn list(&self, name: &str) -> Result<Option<&[Value]>, ApiError> {
        match self.map.get(name) {
            None => Ok(None),
            Some(Value::Array(items)) => Ok(Some(items.as_slice())),
            Some(_) => Err(self.bad_json(name)),
        }
    }

    /// The object `name`, with its shape judged against `allowed` and `required`; `bad_json`
    /// when it is not an object.
    pub fn object(
        &self,
        name: &str,
        allowed: &[&str],
        required: &[&str],
    ) -> Result<Option<Fields>, ApiError> {
        match self.map.get(name) {
            None => Ok(None),
            Some(Value::Object(map)) => {
                let inner = Fields {
                    map: map.clone(),
                    path: self.path_of(name),
                };
                inner.shape(allowed, required)?;
                Ok(Some(inner))
            }
            Some(_) => Err(self.bad_json(name)),
        }
    }

    /// The object `name`, which the route requires.
    pub fn req_object(
        &self,
        name: &str,
        allowed: &[&str],
        required: &[&str],
    ) -> Result<Fields, ApiError> {
        self.object(name, allowed, required)?
            .ok_or_else(|| self.missing(name))
    }

    /// `offset` and `limit` of a list route (section 1, "Paging").
    pub fn paging(&self) -> Result<Paging, ApiError> {
        let offset = self.number("offset", 0, OFFSET_MAX)?.unwrap_or(0);
        let limit = self.number("limit", 1, LIMIT_MAX)?.unwrap_or(LIMIT_MAX);
        Ok(Paging { offset, limit })
    }

    /// `bad_json` for `name`.
    pub fn bad_json(&self, name: &str) -> ApiError {
        ApiError::invalid("bad_json", Some(&self.path_of(name)))
    }

    /// `missing_field` for `name`.
    pub fn missing(&self, name: &str) -> ApiError {
        ApiError::invalid("missing_field", Some(&self.path_of(name)))
    }
}

/// The page a list route was asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Paging {
    /// The first entry, 0 to 1,000,000.
    pub offset: u64,
    /// The most entries, 1 to 100.
    pub limit: u64,
}

impl Paging {
    /// The entries of a list of `total` that this page holds, as `(start, end)` indexes with
    /// `start <= end <= total`.
    pub fn window(&self, total: usize) -> (usize, usize) {
        let start = usize::try_from(self.offset).map_or(total, |offset| offset.min(total));
        let count = usize::try_from(self.limit).unwrap_or(usize::MAX);
        (start, start.saturating_add(count).min(total))
    }

    /// The `next_offset` of an answer that returned `returned` entries of `total`: present only
    /// when entries remain.
    pub fn next_offset(&self, returned: usize, total: usize) -> Option<u64> {
        let next = self.offset.checked_add(u64::try_from(returned).ok()?)?;
        (next < u64::try_from(total).ok()?).then_some(next)
    }

    /// The paging fields of an answer: `total_count` and, when entries remain, `next_offset`,
    /// added to `answer`.
    pub fn finish(&self, answer: &mut Map<String, Value>, returned: usize, total: usize) {
        answer.insert("total_count".into(), Value::from(total));
        if let Some(next) = self.next_offset(returned, total) {
            answer.insert("next_offset".into(), Value::from(next));
        }
    }
}

/// Judge `network_identifier` against the node's network (`network_mismatch`).
pub fn check_network(context: &Context, fields: &Fields) -> Result<(), ApiError> {
    let identifier = fields.req_object(
        "network_identifier",
        &["blockchain", "network"],
        &["blockchain", "network"],
    )?;
    let blockchain = identifier.req_text("blockchain")?;
    let network = identifier.req_text("network")?;
    if blockchain == text::BLOCKCHAIN && network == context.network.name {
        Ok(())
    } else {
        Err(ApiError::new(ApiCode::NetworkMismatch))
    }
}

/// A `PartialBlockIdentifier`: an index, a hash, both or neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PartialBlock {
    /// The height, when named.
    pub index: Option<u32>,
    /// The block id, when named.
    pub hash: Option<[u8; 32]>,
}

impl PartialBlock {
    /// The identifier in the object `name` of `fields` (absent: the tip).
    pub fn read(fields: &Fields, name: &str) -> Result<PartialBlock, ApiError> {
        let Some(object) = fields.object(name, &["index", "hash"], &[])? else {
            return Ok(PartialBlock::default());
        };
        // An index below 1 or above the width of a height cannot name a block: `block_not_found`,
        // as for an index above the tip. A number that is not a whole number is `bad_number`.
        let index = match object.get("index") {
            None => None,
            Some(Value::Number(number)) => {
                if let Some(value) = number.as_u64() {
                    Some(u32::try_from(value).unwrap_or(u32::MAX))
                } else if number.as_i64().is_some() {
                    Some(0)
                } else {
                    return Err(ApiError::invalid(
                        "bad_number",
                        Some(&object.path_of("index")),
                    ));
                }
            }
            Some(_) => return Err(object.bad_json("index")),
        };
        let hash = match object.text("hash")? {
            Some(value) => Some(text::parse_hash(value, &object.path_of("hash"))?),
            None => None,
        };
        Ok(PartialBlock { index, hash })
    }
}

/// The address in the `AccountIdentifier` object `name`: `sub_account_unknown` when a
/// sub-account is named, the address codes of `primitives.md` otherwise.
pub fn account_identifier(
    context: &Context,
    fields: &Fields,
    name: &str,
) -> Result<Address, ApiError> {
    // `sub_account` is not a field of the object, but the specification answers it with its own
    // code, so it is allowed through the shape and judged here.
    let object = fields.req_object(name, &["address", "sub_account"], &["address"])?;
    if object.get("sub_account").is_some() {
        return Err(ApiError::new(ApiCode::SubAccountUnknown));
    }
    text::parse_address(
        object.req_text("address")?,
        context.network.hrp,
        &object.path_of("address"),
    )
}

/// A `Currency` of a request, not yet judged against the index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskedCurrency {
    /// The asset.
    pub asset: [u8; 32],
    /// The symbol the request names.
    pub symbol: String,
    /// The decimals the request names.
    pub decimals: u64,
}

impl AskedCurrency {
    /// Judge the currency: an asset id the index does not know (ROOT, or a native asset it has
    /// seen created) is `currency_unknown`, a symbol or decimals that differ from the asset's
    /// `currency_mismatch`. The asset id is returned.
    pub fn judge(&self, connection: &rusqlite::Connection) -> Result<[u8; 32], ApiError> {
        let known =
            match super::render::currency(&AssetId::from_bytes(self.asset)) {
                Some(shown) => Some(shown),
                None => super::facts::native_currency(connection, &self.asset)?.map(
                    |(symbol, decimals)| super::facts::currency_of(&self.asset, &symbol, decimals),
                ),
            };
        let shown = known.ok_or_else(|| ApiError::new(ApiCode::CurrencyUnknown))?;
        if shown.get("symbol").and_then(Value::as_str) != Some(self.symbol.as_str())
            || shown.get("decimals").and_then(Value::as_u64) != Some(self.decimals)
        {
            return Err(ApiError::new(ApiCode::CurrencyMismatch));
        }
        Ok(self.asset)
    }
}

/// A `Currency` of a request, read but not judged: [`AskedCurrency::judge`] does that where the
/// index is at hand.
pub fn currency(fields: &Fields, name: &str) -> Result<Option<AskedCurrency>, ApiError> {
    let Some(object) = fields.object(
        name,
        &["symbol", "decimals", "metadata"],
        &["symbol", "decimals", "metadata"],
    )?
    else {
        return Ok(None);
    };
    asked_currency(&object).map(Some)
}

/// The currency in `object`, an object that has had its fields shaped: symbol, decimals and the
/// asset id of its metadata.
pub fn asked_currency(object: &Fields) -> Result<AskedCurrency, ApiError> {
    let symbol = object.req_text("symbol")?;
    let decimals = object
        .number("decimals", 0, u64::from(u8::MAX))?
        .ok_or_else(|| object.missing("decimals"))?;
    let metadata = object.req_object("metadata", &["asset_id"], &["asset_id"])?;
    let asset = text::parse_asset(
        metadata.req_text("asset_id")?,
        &metadata.path_of("asset_id"),
    )?;
    Ok(AskedCurrency {
        asset: *asset.as_bytes(),
        symbol: symbol.to_owned(),
        decimals,
    })
}

/// A `ValidatorIdentifier`: a name or an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatorKey {
    /// The validator's name.
    Name(String),
    /// The validator's account address.
    Address([u8; 32]),
}

impl ValidatorKey {
    /// The identifier in the object `name` of `fields`: exactly one of `name` and `address`.
    /// Neither is `missing_field`, both is `unknown_field` for the second key of the object.
    pub fn read(
        context: &Context,
        fields: &Fields,
        name: &str,
    ) -> Result<Option<ValidatorKey>, ApiError> {
        let Some(identifier) = fields.object(name, &["name", "address"], &[])? else {
            return Ok(None);
        };
        let given: Vec<&str> = identifier.keys().collect();
        match given.as_slice() {
            [] => Err(identifier.missing("name")),
            [_, second, ..] => Err(ApiError::invalid(
                "unknown_field",
                Some(&identifier.path_of(second)),
            )),
            ["name"] => text::parse_name(identifier.req_text("name")?, &identifier.path_of("name"))
                .map(|parsed| Some(ValidatorKey::Name(parsed.as_str().to_owned()))),
            _ => text::parse_address(
                identifier.req_text("address")?,
                context.network.hrp,
                &identifier.path_of("address"),
            )
            .map(|parsed| Some(ValidatorKey::Address(*parsed.as_bytes()))),
        }
    }
}

/// An optional address in the text field `name`.
pub fn address_field(
    context: &Context,
    fields: &Fields,
    name: &str,
) -> Result<Option<[u8; 32]>, ApiError> {
    match fields.text(name)? {
        Some(value) => text::parse_address(value, context.network.hrp, &fields.path_of(name))
            .map(|parsed| Some(*parsed.as_bytes())),
        None => Ok(None),
    }
}

/// The heights a search covers: `min_block` and `max_block`, both inclusive. With neither the
/// whole indexed chain. A bound above the indexed tip is `indexer_behind`.
pub fn heights(fields: &Fields, tip: u32) -> Result<(u32, u32), ApiError> {
    let bound = |name: &str| -> Result<Option<u32>, ApiError> {
        Ok(fields
            .number(name, 0, u64::from(u32::MAX))?
            .map(|value| u32::try_from(value).unwrap_or(u32::MAX)))
    };
    let (min, max) = (bound("min_block")?, bound("max_block")?);
    if min.is_some_and(|height| height > tip) || max.is_some_and(|height| height > tip) {
        return Err(ApiError::new(ApiCode::IndexerBehind));
    }
    Ok((min.unwrap_or(0), max.unwrap_or(tip)))
}

/// The largest time in milliseconds a request may name (below 2^53, `api.md` section 1).
pub const TIME_MAX: u64 = 9_007_199_254_740_991;

/// The times a search covers as protocol seconds since the network epoch, inclusive: `min_time_ms`
/// rounded up and `max_time_ms` rounded down to a whole second. A bound before the epoch is
/// clamped; a `max_time_ms` before the epoch leaves nothing (`None`).
pub fn seconds_range(context: &Context, fields: &Fields) -> Result<Option<(i64, i64)>, ApiError> {
    let epoch = i64::from(context.network.epoch_seconds);
    let min = fields.number("min_time_ms", 0, TIME_MAX)?;
    let max = fields.number("max_time_ms", 0, TIME_MAX)?;
    let low = min.map_or(0, |ms| {
        i64::try_from(ms.div_ceil(1000))
            .unwrap_or(i64::MAX)
            .saturating_sub(epoch)
            .max(0)
    });
    let high = max.map_or(i64::from(u32::MAX), |ms| {
        i64::try_from(ms / 1000)
            .unwrap_or(i64::MAX)
            .saturating_sub(epoch)
    });
    Ok((high >= 0).then_some((low, high)))
}
