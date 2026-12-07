//! Name routes (`docs/spec/api.md` section 4.18).
//!
//! Written by group A of the API; the other group does not edit this file.

use serde_json::json;

use super::state_read::at_one_tip;
use crate::context::ApiContext;
use crate::errors::{ApiCode, ApiError};
use crate::request::Fields;
use crate::response::{self, Answer, Reply};
use crate::text;

/// `/name`: the record of a name that is held.
pub async fn name(context: &ApiContext, fields: &Fields) -> Answer {
    let name = text::parse_name(fields.req_text("name")?, "name")?;
    at_one_tip(context, || async {
        let record = context
            .state
            .name(name.clone())
            .await?
            .ok_or_else(|| ApiError::new(ApiCode::NameNotFound))?;
        // A name of a validator never moves, and the validator records never leave the set.
        let validator = context.chain.validators().get(&record.holder).is_some();
        let mut answer = response::stamp(context)?;
        answer.insert(
            "name".into(),
            json!({
                "name": name.as_str(),
                "holder": text::address_text(&record.holder, context.network.hrp),
                "registration_height": record.registered_at,
                "transfer_count": record.transfer_count,
                "last_claim_height": record.last_claim_at,
                "validator": validator,
            }),
        );
        Ok(Reply::ok(answer))
    })
    .await
}
