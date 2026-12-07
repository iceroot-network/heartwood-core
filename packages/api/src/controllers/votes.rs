//! Vote routes: the voters of a validator (`docs/spec/api.md` section 4.16).
//!
//! Written by group A of the API; the other group does not edit this file.

use serde_json::{Value, json};

use super::state_read::{ValidatorKey, at_one_tip};
use crate::context::ApiContext;
use crate::request::Fields;
use crate::response::{self, Answer, Reply};
use crate::text;

/// `/validator/voters`: the accounts whose recorded vote names the validator, by weight
/// descending then address. The state view pages the voters itself; the route reads one page.
pub async fn voters(context: &ApiContext, fields: &Fields) -> Answer {
    let key = ValidatorKey::read(context, fields)?;
    let paging = fields.paging()?;
    at_one_tip(context, || async {
        let validator = key.find(context)?;
        let (offset, limit) = paging.bounds();
        let found = context
            .state
            .voters(validator.name.clone(), offset, limit)
            .await?;
        let ranking = context.state.ranking().await?;
        let page: Vec<Value> = found
            .rows
            .iter()
            .map(|voter| {
                json!({
                    "address": text::address_text(&voter.address, context.network.hrp),
                    "balance": text::amount_text(voter.balance),
                    "basis_points": voter.basis_points,
                    "weight": text::amount_text(voter.weight),
                    "counts": !ranking.over_threshold.contains(&voter.address),
                })
            })
            .collect();
        let mut answer = response::stamp(context)?;
        paging.finish(&mut answer, page.len(), found.total);
        answer.insert("voters".into(), Value::from(page));
        Ok(Reply::ok(answer))
    })
    .await
}
