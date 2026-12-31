//! Transaction routes: the pool and the submission.
//!
//! Written by group B of the API; the other group does not edit this file.
//! `/mempool`, `/mempool/transaction` and `/transaction/submit` (`docs/spec/api.md` sections
//! 4.8, 4.9 and 4.13). The pool is read and written through the seams of [`crate::views`].

use heartwood_crypto::Params;
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::json::from_submit_json;
use heartwood_crypto::transactions::types::Operation;
use heartwood_pool::Entry;
use heartwood_state::milestone_values::params_next_either;
use serde_json::{Map, Value, json};

use crate::context::ApiContext;
use crate::errors::{ApiCode, ApiError};
use crate::facts::Facts;
use crate::items::Item;
use crate::plugins::rate_limit::ClientKey;
use crate::render::{self, Placement};
use crate::request::Fields;
use crate::response::{Answer, Reply, transaction_identifier};
use crate::text;

/// `/mempool`.
pub async fn mempool(context: &ApiContext, fields: &Fields) -> Answer {
    let paging = fields.paging()?;
    let (offset, limit) = paging.bounds();
    // The page and the count are read in one moment, so a block or an arrival cannot come
    // between them (`docs/spec/api.md` section 4.8).
    let (ids, total) = context.pool.by_arrival(offset, limit).await?;
    let identifiers: Vec<Value> = ids.iter().map(transaction_identifier).collect();
    let mut answer = Map::new();
    answer.insert("transaction_identifiers".into(), Value::Array(identifiers));
    paging.finish(&mut answer, ids.len(), total);
    Ok(Reply::ok(answer))
}

/// `/mempool/transaction`.
pub async fn mempool_transaction(context: &ApiContext, fields: &Fields) -> Answer {
    let wanted = fields.req_object("transaction_identifier", &["hash"], &["hash"])?;
    let id = text::parse_hash(wanted.req_text("hash")?, &wanted.path_of("hash"))?;
    let include_raw = fields.flag("include_raw", false)?;
    let (tip, round) = render::head(context);
    let layer = render::next_params(context, &round, tip.height)
        .seedbed_features()
        .assets;
    let Some(bytes) = context.pool.get(id).await? else {
        // Where the asset layer is in force, a transaction the pool took out because the tip moved
        // under it is not found with the code of its eviction (`docs/spec/assets.md` section 13).
        if layer && let Some(code) = context.pool.dropped(id).await? {
            return Err(ApiError::new(ApiCode::TransactionNotFound).with("dropped", code));
        }
        return Err(ApiError::new(ApiCode::TransactionNotFound));
    };
    let next = tip.height.saturating_add(1);
    let either = params_next_either(&context.milestones, &round, tip.height);
    let decoded = render::decode_either(either, next, &bytes)?;
    let facts = Facts::gather(context, std::slice::from_ref(&decoded), layer).await?;
    let mut answer = Map::new();
    answer.insert(
        "transaction".into(),
        render::transaction(context, &decoded, Placement::Pool, include_raw, &facts)?,
    );
    Ok(Reply::ok(answer))
}

/// A submission that was refused before the pool saw it, or by the pool.
struct Invalid {
    index: usize,
    id: Option<[u8; 32]>,
    refusal: String,
    /// The pool's text, where the code alone does not say what to do.
    description: Option<String>,
}

impl Invalid {
    fn value(&self) -> Value {
        let mut error =
            ApiError::new(ApiCode::TransactionRefused).with("refusal", self.refusal.as_str());
        error.description.clone_from(&self.description);
        let mut object = Map::new();
        object.insert("index".into(), json!(self.index));
        if let Some(id) = &self.id {
            object.insert("transaction_identifier".into(), transaction_identifier(id));
        }
        object.insert("error".into(), error.body());
        Value::Object(object)
    }
}

/// The refusal code an [`ApiError`] of the text readers carries.
fn refusal_of(error: &ApiError) -> String {
    error
        .details
        .get("refusal")
        .and_then(Value::as_str)
        .unwrap_or("bad_json")
        .to_owned()
}

/// The shape of the submissions: a list of 1 to the pool's per-request count of objects, each
/// with exactly one of `signed_transaction` and `transaction`.
fn submissions<'a>(context: &ApiContext, fields: &'a Fields) -> Result<Vec<Item<'a>>, ApiError> {
    let items = fields
        .list("transactions")?
        .ok_or_else(|| fields.missing("transactions"))?;
    if items.is_empty() {
        return Err(ApiError::invalid(
            "bad_number",
            Some(&fields.path_of("transactions")),
        ));
    }
    if items.len() > context.submitter.max_per_request() {
        return Err(ApiError::invalid(
            "submission_too_large",
            Some(&fields.path_of("transactions")),
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for (index, value) in items.iter().enumerate() {
        let item = Item::of(value, "transactions", index)?;
        item.shape(&["signed_transaction", "transaction"], &[])?;
        match (item.get("signed_transaction"), item.get("transaction")) {
            (None, None) => {
                return Err(ApiError::invalid(
                    "missing_field",
                    Some(&item.path_of("signed_transaction")),
                ));
            }
            (Some(_), Some(_)) => {
                return Err(ApiError::invalid(
                    "unknown_field",
                    Some(&item.path_of("transaction")),
                ));
            }
            (Some(_), None) => {
                item.text("signed_transaction")?;
            }
            (None, Some(_)) => {}
        }
        out.push(item);
    }
    Ok(out)
}

/// The transaction one submission carries: the bytes read as a transaction, or the typed form
/// encoded and read again.
fn read_submission(
    context: &ApiContext,
    item: &Item<'_>,
    params: &Params,
    next: u32,
) -> Result<Transaction<Operation>, String> {
    let rules = render::rules_in(params, next);
    if let Ok(Some(hex)) = item.text("signed_transaction") {
        let bytes =
            text::parse_variable(hex, "signed_transaction").map_err(|error| refusal_of(&error))?;
        Transaction::<Operation>::decode(&bytes, &rules).map_err(|error| error.code().to_owned())
    } else {
        let value = item.get("transaction").unwrap_or(&Value::Null);
        from_submit_json(value, context.network.hrp, &rules)
            .map_err(|error| error.code().to_owned())
    }
}

/// `/transaction/submit` from `client`.
pub async fn submit(context: &ApiContext, fields: &Fields, client: ClientKey) -> Answer {
    let items = submissions(context, fields)?;
    if context.peers.sync().far_behind {
        return Err(ApiError::new(ApiCode::NodeSyncing));
    }
    let (tip, round) = render::head(context);
    let params = render::next_params(context, &round, tip.height);
    let next = tip.height.saturating_add(1);

    let mut invalid: Vec<Invalid> = Vec::new();
    // `(submission index, id)` of the entries offered to the pool, in the order offered.
    let mut offered: Vec<(usize, [u8; 32])> = Vec::new();
    let mut entries: Vec<Entry> = Vec::new();
    for (index, item) in items.iter().enumerate() {
        match read_submission(context, item, params, next) {
            Err(refusal) => invalid.push(Invalid {
                index,
                id: None,
                refusal,
                description: None,
            }),
            Ok(transaction) => {
                let id = transaction.id().0;
                if context.submitter.confirmed(id).await? {
                    invalid.push(Invalid {
                        index,
                        id: Some(id),
                        refusal: "already_confirmed".into(),
                        description: None,
                    });
                } else {
                    offered.push((index, id));
                    entries.push(Entry {
                        bytes: transaction.bytes().to_vec(),
                    });
                }
            }
        }
    }

    let mut accepted: Vec<Value> = Vec::new();
    let mut broadcast: Vec<Value> = Vec::new();
    let mut excess: Vec<Value> = Vec::new();
    if !entries.is_empty() {
        let result = context.submitter.submit(client, entries).await?;
        accepted = result
            .accepted
            .iter()
            .map(|id| transaction_identifier(&id.0))
            .collect();
        broadcast = result
            .broadcast
            .iter()
            .map(|id| transaction_identifier(&id.0))
            .collect();
        for refused in &result.refused {
            let Some((index, offered_id)) = offered.get(refused.index).copied() else {
                continue;
            };
            let id = refused.id.map_or(offered_id, |id| id.0);
            if refused.refusal.code.is_excess() {
                excess.push(json!({
                    "transaction_identifier": transaction_identifier(&id),
                    "reason": refused.refusal.reason,
                }));
            } else {
                invalid.push(Invalid {
                    index,
                    id: Some(id),
                    refusal: refused.refusal.reason.to_owned(),
                    description: (refused.refusal.reason == "too_many_balance_rows")
                        .then(|| refused.refusal.message.clone()),
                });
            }
        }
    }
    invalid.sort_by_key(|each| each.index);

    let status = if accepted.is_empty() { 422 } else { 200 };
    let mut answer = Map::new();
    answer.insert("accepted".into(), Value::Array(accepted));
    answer.insert("broadcast".into(), Value::Array(broadcast));
    answer.insert("excess".into(), Value::Array(excess));
    answer.insert(
        "invalid".into(),
        Value::Array(invalid.iter().map(Invalid::value).collect()),
    );
    Ok(Reply::with_status(status, answer))
}
