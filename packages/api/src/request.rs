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

use std::sync::Arc;

use heartwood_database::StoredBlock;
use heartwood_primitives::Address;
use heartwood_state::machine::Tip;
use serde_json::{Map, Value};

use crate::context::ApiContext;
use crate::errors::{ApiCode, ApiError};
use crate::text;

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
    /// An object without a field, for a route that takes no body.
    pub fn empty() -> Fields {
        Fields {
            map: Map::new(),
            path: String::new(),
        }
    }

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

    /// The object `map` at `path`, with its shape judged.
    fn judged(
        map: &Map<String, Value>,
        path: String,
        allowed: &[&str],
        required: &[&str],
    ) -> Result<Fields, ApiError> {
        let inner = Fields {
            map: map.clone(),
            path,
        };
        inner.shape(allowed, required)?;
        Ok(inner)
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
            Value::Object(map) => Fields::judged(map, path, allowed, required),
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
                Fields::judged(map, self.path_of(name), allowed, required).map(Some)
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
    /// The offset and the limit as sizes (saturating where a size is narrower than 64 bits).
    pub fn bounds(&self) -> (usize, usize) {
        (
            usize::try_from(self.offset).unwrap_or(usize::MAX),
            usize::try_from(self.limit).unwrap_or(usize::MAX),
        )
    }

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
pub fn check_network(context: &ApiContext, fields: &Fields) -> Result<(), ApiError> {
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

/// The block a [`PartialBlock`] names on the canonical chain: `block_not_found` for an index
/// below 1 or above the tip or a hash that is not on the chain, `block_identifier_conflict`
/// when both are given and name different blocks, the tip when neither is.
pub async fn resolve_block(
    context: &ApiContext,
    partial: PartialBlock,
) -> Result<Arc<StoredBlock>, ApiError> {
    resolve_block_at(context, context.chain.tip(), partial).await
}

/// [`resolve_block`] against a tip the caller has read once and keeps using.
pub async fn resolve_block_at(
    context: &ApiContext,
    tip: Tip,
    partial: PartialBlock,
) -> Result<Arc<StoredBlock>, ApiError> {
    Ok(resolve_history(context, tip, partial).await?.0)
}

/// Resolve the identifier and read the transaction representation in the same snapshot.
pub async fn resolve_history(
    context: &ApiContext,
    tip: Tip,
    partial: PartialBlock,
) -> Result<crate::views::History, ApiError> {
    let found = match (partial.index, partial.hash) {
        (None, None) => context.chain.history(tip.height, None).await?,
        (Some(index), None) => {
            if index < 1 || index > tip.height {
                return Err(ApiError::new(ApiCode::BlockNotFound));
            }
            context.chain.history(index, None).await?
        }
        (None, Some(hash)) => context.chain.history(0, Some(hash)).await?,
        (Some(index), Some(hash)) => {
            let by_hash = context.chain.history(index, Some(hash)).await?;
            match by_hash {
                Some(block) if block.0.block.height == index => Some(block),
                Some(_) => return Err(ApiError::new(ApiCode::BlockIdentifierConflict)),
                None if index >= 1 && index <= tip.height => {
                    return Err(ApiError::new(ApiCode::BlockIdentifierConflict));
                }
                None => None,
            }
        }
    };
    found.ok_or_else(|| ApiError::new(ApiCode::BlockNotFound))
}

/// The address in the `AccountIdentifier` object `name`: `sub_account_unknown` when a
/// sub-account is named, the address codes of `primitives.md` otherwise.
pub fn account_identifier(
    context: &ApiContext,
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn fields(value: Value) -> Fields {
        Fields::from_value(value).unwrap_or_else(|_| unreachable!())
    }

    fn refusal(error: &ApiError) -> (&str, &str) {
        let refusal = error
            .details
            .get("refusal")
            .and_then(Value::as_str)
            .unwrap_or("");
        let field = error
            .details
            .get("field")
            .and_then(Value::as_str)
            .unwrap_or("");
        (refusal, field)
    }

    #[test]
    fn an_unknown_field_is_judged_before_a_missing_one() {
        let request = fields(json!({ "extra": 1 }));
        let error = request.shape(&["a", "b"], &["a"]).unwrap_err();
        assert_eq!(refusal(&error), ("unknown_field", "extra"));
        let request = fields(json!({ "b": 1 }));
        let error = request.shape(&["a", "b"], &["a"]).unwrap_err();
        assert_eq!(refusal(&error), ("missing_field", "a"));
        assert!(fields(json!({ "a": 1 })).shape(&["a", "b"], &["a"]).is_ok());
    }

    #[test]
    fn a_nested_field_is_named_by_its_path() {
        let request = fields(json!({ "block_identifier": { "height": 3 } }));
        let error = request
            .object("block_identifier", &["index", "hash"], &[])
            .unwrap_err();
        assert_eq!(
            refusal(&error),
            ("unknown_field", "block_identifier.height")
        );
    }

    #[test]
    fn paging_defaults_and_bounds_follow_the_specification() {
        let defaults = fields(json!({})).paging().unwrap();
        assert_eq!(
            defaults,
            Paging {
                offset: 0,
                limit: 100
            }
        );
        let top = fields(json!({ "offset": 1_000_000, "limit": 100 }))
            .paging()
            .unwrap();
        assert_eq!(
            top,
            Paging {
                offset: 1_000_000,
                limit: 100
            }
        );
        for (name, value) in [("limit", 0), ("limit", 101), ("offset", 1_000_001)] {
            let error = fields(json!({ name: value })).paging().unwrap_err();
            assert_eq!(refusal(&error), ("bad_number", name));
        }
        let error = fields(json!({ "limit": "5" })).paging().unwrap_err();
        assert_eq!(refusal(&error), ("bad_json", "limit"));
    }

    #[test]
    fn a_page_window_and_next_offset() {
        let page = Paging {
            offset: 2,
            limit: 3,
        };
        assert_eq!(page.window(10), (2, 5));
        assert_eq!(page.next_offset(3, 10), Some(5));
        assert_eq!(page.window(4), (2, 4));
        assert_eq!(page.next_offset(2, 4), None);
        assert_eq!(page.window(1), (1, 1));
        let mut answer = Map::new();
        page.finish(&mut answer, 3, 10);
        assert_eq!(
            Value::Object(answer),
            json!({ "total_count": 10, "next_offset": 5 })
        );
    }

    #[test]
    fn a_partial_block_reads_an_index_a_hash_both_or_neither() {
        let hash = "ab".repeat(32);
        let request = fields(json!({ "block_identifier": { "index": 7, "hash": hash } }));
        let partial = PartialBlock::read(&request, "block_identifier").unwrap();
        assert_eq!(partial.index, Some(7));
        assert_eq!(partial.hash, Some([0xab; 32]));
        let tip = fields(json!({ "block_identifier": {} }));
        assert_eq!(
            PartialBlock::read(&tip, "block_identifier").unwrap(),
            PartialBlock::default()
        );
        let below = fields(json!({ "block_identifier": { "index": -3 } }));
        let partial = PartialBlock::read(&below, "block_identifier").unwrap();
        assert_eq!(partial.index, Some(0));
        let none = fields(json!({}));
        assert_eq!(
            PartialBlock::read(&none, "block_identifier").unwrap(),
            PartialBlock::default()
        );
    }

    #[test]
    fn a_hash_in_upper_case_or_of_the_wrong_length_is_refused_with_the_two_codes() {
        let upper = fields(json!({ "block_identifier": { "hash": "AB".repeat(32) } }));
        let error = PartialBlock::read(&upper, "block_identifier").unwrap_err();
        assert_eq!(refusal(&error), ("bad_hex", "block_identifier.hash"));
        let short = fields(json!({ "block_identifier": { "hash": "ab" } }));
        let error = PartialBlock::read(&short, "block_identifier").unwrap_err();
        assert_eq!(refusal(&error), ("bad_length", "block_identifier.hash"));
    }

    use crate::testkit::{NETWORK, context};

    #[tokio::test]
    async fn a_block_is_resolved_by_index_hash_both_or_neither() {
        let context = context();
        let tip = resolve_block(&context, PartialBlock::default())
            .await
            .unwrap();
        assert_eq!(tip.block.height, 1);
        let by_index = resolve_block(
            &context,
            PartialBlock {
                index: Some(1),
                hash: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(by_index.block.id, [7; 32]);
        let by_hash = resolve_block(
            &context,
            PartialBlock {
                index: None,
                hash: Some([7; 32]),
            },
        )
        .await
        .unwrap();
        assert_eq!(by_hash.block.height, 1);
        let both = PartialBlock {
            index: Some(1),
            hash: Some([7; 32]),
        };
        assert!(resolve_block(&context, both).await.is_ok());
    }

    #[tokio::test]
    async fn a_block_that_is_not_on_the_chain_is_not_found_and_two_names_for_two_blocks_conflict() {
        let context = context();
        for partial in [
            PartialBlock {
                index: Some(2),
                hash: None,
            },
            PartialBlock {
                index: Some(0),
                hash: None,
            },
            PartialBlock {
                index: None,
                hash: Some([9; 32]),
            },
            PartialBlock {
                index: Some(2),
                hash: Some([9; 32]),
            },
        ] {
            let error = resolve_block(&context, partial).await.unwrap_err();
            assert_eq!(error.code, ApiCode::BlockNotFound, "{partial:?}");
        }
        let conflict = PartialBlock {
            index: Some(1),
            hash: Some([9; 32]),
        };
        let error = resolve_block(&context, conflict).await.unwrap_err();
        assert_eq!(error.code, ApiCode::BlockIdentifierConflict);
    }

    #[test]
    fn the_network_identifier_is_judged_against_the_nodes() {
        let context = context();
        let same = fields(
            json!({ "network_identifier": { "blockchain": "iceroot", "network": NETWORK } }),
        );
        assert!(check_network(&context, &same).is_ok());
        let other =
            fields(json!({ "network_identifier": { "blockchain": "iceroot", "network": "x" } }));
        assert_eq!(
            check_network(&context, &other).unwrap_err().code,
            ApiCode::NetworkMismatch
        );
        let chain =
            fields(json!({ "network_identifier": { "blockchain": "solar", "network": NETWORK } }));
        assert_eq!(
            check_network(&context, &chain).unwrap_err().code,
            ApiCode::NetworkMismatch
        );
    }

    #[test]
    fn an_account_identifier_reads_an_address_of_the_network_and_refuses_a_sub_account() {
        let context = context();
        let text = "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry";
        let good = fields(json!({ "account_identifier": { "address": text } }));
        let address = account_identifier(&context, &good, "account_identifier").unwrap();
        assert_eq!(text::address_text(&address, context.network.hrp), text);
        let sub = fields(
            json!({ "account_identifier": { "address": text, "sub_account": { "address": "x" } } }),
        );
        assert_eq!(
            account_identifier(&context, &sub, "account_identifier")
                .unwrap_err()
                .code,
            ApiCode::SubAccountUnknown
        );
        let mainnet = text::address_text(&address, heartwood_primitives::Hrp::Ice);
        let wrong = fields(json!({ "account_identifier": { "address": mainnet } }));
        let error = account_identifier(&context, &wrong, "account_identifier").unwrap_err();
        assert_eq!(
            refusal(&error),
            ("wrong_network", "account_identifier.address")
        );
    }
}
