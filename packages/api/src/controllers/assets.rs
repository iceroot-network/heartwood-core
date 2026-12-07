//! Asset routes (`docs/spec/api.md` section 4.19).
//!
//! Written by group A of the API; the other group does not edit this file. On a network where the
//! asset layer is not in force only ROOT exists, has a currency and is shown, with the members of the
//! release before the layer. Where the state holds the layer ([`crate::views::StateView::asset_layer`]) every
//! registered asset is shown with the members the layer adds, `/asset/list` takes the filters
//! `creator` and `symbol`, and `/asset/exits` is served.

use heartwood_primitives::AssetId;
use heartwood_state::assets::record::{AssetRecord, AuthoritySlot};
use serde_json::{Map, Value, json};

use super::state_read::at_one_tip;
use crate::context::ApiContext;
use crate::errors::{ApiCode, ApiError};
use crate::facts::currency_of;
use crate::request::Fields;
use crate::response::{self, Answer, Reply, currency};
use crate::text;
use crate::views::AssetQuery;

/// The name ROOT's record gives it in the views of the layer.
const ROOT_NAME: &str = "Root";

/// The note of `/asset/exits` for an asset that can exit.
const EXIT_NOTE: &str = "the chain does not check the memo or the destination";

/// The note of `/asset/exits` for ROOT.
const ROOT_EXIT_NOTE: &str = "ROOT never exits (root_cannot_exit)";

/// The text of an authority slot.
fn authority_value(slot: &AuthoritySlot, context: &ApiContext) -> Value {
    let hrp = context.network.hrp;
    match slot {
        AuthoritySlot::Protocol => Value::from("protocol"),
        AuthoritySlot::Renounced => Value::from("renounced"),
        AuthoritySlot::Held { holder, pending } => json!({
            "holder": text::address_text(holder, hrp),
            "pending": pending.as_ref().map(|address| text::address_text(address, hrp)),
        }),
    }
}

/// The `Currency` of `asset`: ROOT's, or the record's.
fn currency_of_record(asset: &AssetId, record: Option<&AssetRecord>) -> Option<Value> {
    match record {
        Some(record) if !asset.is_root() => Some(currency_of(
            asset,
            record.symbol.as_str(),
            record.decimals.get(),
        )),
        _ => currency(asset),
    }
}

/// The members the layer adds to the `Asset` of `asset`.
async fn layer_members(
    context: &ApiContext,
    asset: AssetId,
    record: Option<&AssetRecord>,
    object: &mut Map<String, Value>,
) -> Result<(), ApiError> {
    if asset.is_root() {
        object.insert("name".into(), Value::from(ROOT_NAME));
        object.insert("supply_policy".into(), Value::from("protocol"));
        object.insert("metadata".into(), Value::Null);
        object.insert("authorities".into(), json!({ "asset": "protocol" }));
    } else {
        let record = record.ok_or_else(ApiError::internal)?;
        object.insert("name".into(), Value::from(record.name.as_str()));
        object.insert("supply_policy".into(), Value::from("fixed"));
        object.insert(
            "metadata".into(),
            record.metadata.as_ref().map_or(Value::Null, |pointer| {
                json!({
                    "uri": pointer.uri.as_str(),
                    "content_hash": text::hex_text(&pointer.content_hash),
                })
            }),
        );
        object.insert(
            "authorities".into(),
            json!({ "asset": authority_value(&record.authorities.asset, context) }),
        );
    }
    let locked = context.state.asset_locked(asset).await?;
    object.insert("locked".into(), Value::from(text::amount_text(locked)));
    if !asset.is_root() {
        let created = context.state.asset_created(asset).await?.ok_or_else(|| {
            heartwood_kernel::error!("API: a registered asset has no creation in the asset index");
            ApiError::internal()
        })?;
        object.insert(
            "created".into(),
            json!({
                "transaction_identifier": response::transaction_identifier(&created.transaction_id),
                "height": created.height,
                "creator": text::address_text(&created.creator, context.network.hrp),
            }),
        );
    }
    Ok(())
}

/// The `Asset` object of `asset`, or `None` when the state holds no counters for it or it has no
/// currency. `layer` says whether the state holds the asset layer.
async fn asset_object(
    context: &ApiContext,
    asset: AssetId,
    layer: bool,
) -> Result<Option<Value>, ApiError> {
    let record = match layer {
        true => context.state.asset_record(asset).await?,
        false => None,
    };
    let Some(shown) = currency_of_record(&asset, record.as_ref()) else {
        return Ok(None);
    };
    let Some(counters) = context.state.supply(asset).await? else {
        return Ok(None);
    };
    let supply = counters.expected_hosted().ok_or_else(|| {
        heartwood_kernel::error!("the counters of an asset burn more than they issued");
        ApiError::internal()
    })?;
    let mut object = Map::new();
    object.insert("currency".into(), shown);
    object.insert(
        "counters".into(),
        serde_json::json!({
            "issued": text::amount_text(counters.issued.units()),
            "burned": text::amount_text(counters.burned.units()),
            "migrated_out": text::amount_text(counters.migrated_out.units()),
            "hosted": text::amount_text(counters.hosted.units()),
        }),
    );
    object.insert(
        "supply".into(),
        Value::from(text::amount_text(supply.units())),
    );
    if let (true, Some(root)) = (asset.is_root(), counters.root) {
        object.insert(
            "root".into(),
            serde_json::json!({
                "block_rewards": text::amount_text(root.block_rewards.units()),
                "burned_fees": text::amount_text(root.burned_fees.units()),
                "donations": text::amount_text(root.donations.units()),
            }),
        );
    }
    if layer {
        layer_members(context, asset, record.as_ref(), &mut object).await?;
    }
    Ok(Some(Value::Object(object)))
}

/// The filters of `/asset/list`: the creator and the symbol the request names.
struct Filters {
    creator: Option<heartwood_primitives::Address>,
    symbol: Option<String>,
}

impl Filters {
    /// Read the filters; a malformed one is `invalid_request` with its code.
    fn read(context: &ApiContext, fields: &Fields) -> Result<Filters, ApiError> {
        let creator = fields
            .text("creator")?
            .map(|value| {
                text::parse_address(value, context.network.hrp, &fields.path_of("creator"))
            })
            .transpose()?;
        let symbol = match fields.text("symbol")? {
            None => None,
            Some(value) => {
                heartwood_crypto::assets::AssetSymbol::parse(value.as_bytes()).map_err(
                    |error| ApiError::invalid(error.code(), Some(&fields.path_of("symbol"))),
                )?;
                Some(value.to_owned())
            }
        };
        Ok(Filters { creator, symbol })
    }

    fn none(&self) -> bool {
        self.creator.is_none() && self.symbol.is_none()
    }

    /// Whether `asset` passes.
    async fn keeps(
        &self,
        context: &ApiContext,
        asset: AssetId,
        record: Option<&AssetRecord>,
    ) -> Result<bool, ApiError> {
        if let Some(wanted) = &self.symbol {
            let symbol = match (asset.is_root(), record) {
                (true, _) => response::ROOT_SYMBOL,
                (false, Some(record)) => record.symbol.as_str(),
                (false, None) => return Ok(false),
            };
            if symbol != wanted {
                return Ok(false);
            }
        }
        if let Some(wanted) = &self.creator {
            let created = context.state.asset_created(asset).await?;
            if created.is_none_or(|created| created.creator != *wanted) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// The assets `/asset/list` shows, by asset id, read one by one: those with a currency that pass
/// the filters. Used by a view that has no paged read.
async fn scan(
    context: &ApiContext,
    filters: &Filters,
    layer: bool,
) -> Result<Vec<AssetId>, ApiError> {
    let mut candidates: Vec<AssetId> = context.state.assets().await?;
    candidates.sort();
    let mut shown: Vec<AssetId> = Vec::new();
    for asset in candidates {
        if layer {
            let record = context.state.asset_record(asset).await?;
            if currency_of_record(&asset, record.as_ref()).is_none() {
                continue;
            }
            if !filters.none() && !filters.keeps(context, asset, record.as_ref()).await? {
                continue;
            }
        } else if currency(&asset).is_none() {
            continue;
        }
        shown.push(asset);
    }
    Ok(shown)
}

/// `/asset/list`: the assets by asset id.
pub async fn list(context: &ApiContext, fields: &Fields) -> Answer {
    let paging = fields.paging()?;
    at_one_tip(context, || async {
        let layer = context.state.asset_layer().await?;
        if !layer && (fields.get("creator").is_some() || fields.get("symbol").is_some()) {
            // The filters are fields of the request only where the layer is in force.
            fields.shape(&["network_identifier", "offset", "limit"], &[])?;
        }
        let filters = match layer {
            true => Filters::read(context, fields)?,
            false => Filters {
                creator: None,
                symbol: None,
            },
        };
        // A view that reads the page with the filters pushed into the read is asked for the page
        // alone; any other is read asset by asset.
        let (offset, limit) = paging.bounds();
        let query = AssetQuery {
            creator: filters.creator,
            symbol: filters.symbol.clone(),
            offset,
            limit,
        };
        let paged = match layer {
            true => context.state.asset_page(query).await?,
            false => None,
        };
        let (window, total) = match paged {
            Some(page) => (page.assets, page.total),
            None => {
                let shown = scan(context, &filters, layer).await?;
                let (start, end) = paging.window(shown.len());
                let window = shown.get(start..end).unwrap_or_default().to_vec();
                (window, shown.len())
            }
        };
        let mut page = Vec::new();
        for asset in &window {
            if let Some(object) = asset_object(context, *asset, layer).await? {
                page.push(object);
            }
        }
        let mut answer = response::stamp(context)?;
        paging.finish(&mut answer, page.len(), total);
        answer.insert("assets".into(), Value::from(page));
        Ok(Reply::ok(answer))
    })
    .await
}

/// `/asset`.
pub async fn one(context: &ApiContext, fields: &Fields) -> Answer {
    let asset = text::parse_asset(fields.req_text("asset_id")?, "asset_id")?;
    at_one_tip(context, || async {
        let layer = context.state.asset_layer().await?;
        let object = asset_object(context, asset, layer)
            .await?
            .ok_or_else(|| ApiError::new(ApiCode::AssetNotFound))?;
        let mut answer = response::stamp(context)?;
        answer.insert("asset".into(), object);
        Ok(Reply::ok(answer))
    })
    .await
}

/// `/asset/exits`: the exits of an asset in block order.
pub async fn exits(context: &ApiContext, fields: &Fields) -> Answer {
    let asset = text::parse_asset(fields.req_text("asset_id")?, "asset_id")?;
    let paging = fields.paging()?;
    at_one_tip(context, || async {
        let counters = context
            .state
            .supply(asset)
            .await?
            .ok_or_else(|| ApiError::new(ApiCode::AssetNotFound))?;
        let mut answer = response::stamp(context)?;
        answer.insert("asset_id".into(), Value::from(asset.to_hex()));
        if asset.is_root() {
            answer.insert("migrated_out".into(), Value::from("0"));
            answer.insert("exits".into(), Value::Array(Vec::new()));
            paging.finish(&mut answer, 0, 0);
            answer.insert("note".into(), Value::from(ROOT_EXIT_NOTE));
            return Ok(Reply::ok(answer));
        }
        let (offset, limit) = paging.bounds();
        let page = context.state.asset_exits(asset, offset, limit).await?;
        let mut rows = Vec::with_capacity(page.rows.len());
        for row in &page.rows {
            let memo = std::str::from_utf8(&row.memo).map_err(|_| {
                heartwood_kernel::error!("API: the memo of a stored exit is not UTF-8");
                ApiError::internal()
            })?;
            rows.push(json!({
                "transaction_identifier": response::transaction_identifier(&row.transaction_id),
                "height": row.height,
                "sender": text::address_text(&row.sender, context.network.hrp),
                "amount": text::amount_text(row.amount),
                "memo": { "text": memo, "hex": text::hex_text(&row.memo) },
            }));
        }
        answer.insert(
            "migrated_out".into(),
            Value::from(text::amount_text(counters.migrated_out.units())),
        );
        paging.finish(&mut answer, rows.len(), page.total);
        answer.insert("exits".into(), Value::Array(rows));
        answer.insert("note".into(), Value::from(EXIT_NOTE));
        Ok(Reply::ok(answer))
    })
    .await
}
