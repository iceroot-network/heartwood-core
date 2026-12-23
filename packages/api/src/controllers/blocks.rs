//! Block routes.
//!
//! Written by group B of the API; the other group does not edit this file.
//! `/block` and `/block/transaction` (`docs/spec/api.md` sections 4.6 and 4.7), over the
//! committed view of the chain. The indexer serves the same two routes over its own database.

use serde_json::{Map, Value};

use crate::context::ApiContext;
use crate::controllers::{finality, state_read::consistent};
use crate::errors::{ApiCode, ApiError};
use crate::render::{self, Placement};
use crate::request::{Fields, PartialBlock, resolve_history};
use crate::response::{Answer, Reply};
use crate::text;

/// The parent of the block at `height` whose parent id is `previous`: the genesis block's parent
/// is itself.
fn parent_of(height: u32, id: &[u8; 32], previous: &[u8; 32]) -> (u32, [u8; 32]) {
    if height <= 1 {
        (1, *id)
    } else {
        (height.saturating_sub(1), *previous)
    }
}

/// `/block`.
pub async fn block(context: &ApiContext, fields: &Fields) -> Answer {
    let partial = PartialBlock::read(fields, "block_identifier")?;
    let include_raw = fields.flag("include_raw", false)?;
    consistent(
        || finality::tip_finalized(context),
        |(tip, finalized)| async move {
            let (stored, sealed) = resolve_history(context, tip, partial).await?;
            let tip = tip.height;
            let history = context.chain.history_enabled()
                && fields.number("history_version", 1, 1)?.is_some();
            let opened = render::open_history(context, &stored, sealed, history).await?;
            let row = &stored.block;
            let parent = parent_of(row.height, &row.id, &row.previous_block);
            let (block, left_out) =
                render::block(context, &opened, tip, finalized, parent, include_raw)?;
            let mut answer = Map::new();
            answer.insert("block".into(), block);
            if !left_out.is_empty() {
                answer.insert("other_transactions".into(), Value::Array(left_out));
            }
            Ok(Reply::ok(answer))
        },
    )
    .await
}

/// `/block/transaction`.
pub async fn transaction(context: &ApiContext, fields: &Fields) -> Answer {
    // The block identifier is a full one: both fields, judged before anything is read.
    fields.req_object("block_identifier", &["index", "hash"], &["index", "hash"])?;
    let partial = PartialBlock::read(fields, "block_identifier")?;
    let wanted = fields.req_object("transaction_identifier", &["hash"], &["hash"])?;
    let id = text::parse_hash(wanted.req_text("hash")?, &wanted.path_of("hash"))?;
    let include_raw = fields.flag("include_raw", false)?;

    // A block identifier whose two parts name different blocks is not on the chain.
    let (Some(index), Some(hash)) = (partial.index, partial.hash) else {
        return Err(ApiError::new(ApiCode::BlockNotFound));
    };
    consistent(
        || finality::tip_finalized(context),
        |(tip, finalized)| async move {
            let (stored, sealed) = context
                .chain
                .history(index, Some(hash))
                .await?
                .filter(|(found, _)| found.block.height == index)
                .ok_or_else(|| ApiError::new(ApiCode::BlockNotFound))?;
            let tip = tip.height;
            let history = context.chain.history_enabled()
                && fields.number("history_version", 1, 1)?.is_some();
            // Locate the requested row before deciding whether its witness is
            // required. The separate credit and a retained authority row still work.
            let opened = render::open_history(context, &stored, sealed, history || sealed).await?;
            let row = &stored.block;

            let missing = || ApiError::new(ApiCode::TransactionNotFound);
            let transaction = if id == row.id {
                render::block_level(context, row, &opened.credits)?.ok_or_else(missing)?
            } else {
                let (position, decoded) = opened
                    .transactions
                    .iter()
                    .enumerate()
                    .find(|(_, each)| each.id().0 == id)
                    .ok_or_else(missing)?;
                let available = opened.availability(position)?;
                if !history && available.is_some_and(|row| row.sealed) {
                    return Err(ApiError::invalid(
                        "history_version_required",
                        Some("history_version"),
                    ));
                }
                let placement = Placement::Block {
                    height: row.height,
                    position: u32::try_from(position).unwrap_or(u32::MAX),
                    tip,
                    finalized: finalized.map(|height| row.height <= height),
                };
                render::placed(
                    context,
                    decoded,
                    placement,
                    include_raw,
                    &opened.facts,
                    if history { available } else { None },
                )?
            };
            Ok(Reply::ok(Map::from_iter([(
                "transaction".into(),
                transaction,
            )])))
        },
    )
    .await
}
