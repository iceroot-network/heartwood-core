//! `/validator/terms` (`indexer.md` section 2.10): the timeline of a validator's reward-sharing
//! terms, every `SHARE_DECLARE` it sent with the time the terms take effect (section 6.1).

use serde_json::{Map, Value};

use super::render::{block_identifier, transaction_identifier};
use super::request::Fields;
use super::search::{finish, start};
use super::sharing::{read_block, terms_json, time_ms, time32, validator_at};
use super::{Answer, Context};
use crate::source::{self, Declared1};
use crate::terms;

fn entry(context: &Context, item: &Declared1) -> Value {
    let declaration = &item.declaration;
    let effective = declaration.effective_from();
    let mut out = match terms_json(context, declaration) {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    out.insert(
        "block_identifier".into(),
        block_identifier(declaration.height, &item.block),
    );
    out.insert(
        "timestamp".into(),
        Value::from(time_ms(context, declaration.time)),
    );
    out.insert(
        "transaction_identifier".into(),
        transaction_identifier(&item.transaction),
    );
    out.insert(
        "effective_from_ms".into(),
        Value::from(time_ms(context, effective)),
    );
    out.insert(
        "effective_from_seconds".into(),
        Value::from(time32(effective)),
    );
    Value::Object(out)
}

/// `/validator/terms`.
pub fn terms(context: &Context, fields: &Fields) -> Answer {
    let page = fields.paging()?;
    context.read_tip(|connection, tip| {
        let at = read_block(connection, tip, fields)?;
        let validator = validator_at(context, connection, fields, at.height)?;
        let declared = source::terms_of(connection, &validator.address, at.height)?;
        let plain: Vec<_> = declared.iter().map(|item| item.declaration).collect();
        let mut answer = start(context, at)?;
        let current = terms::in_force(&plain, i64::from(at.timestamp))
            .and_then(|found| declared.iter().find(|item| item.declaration == *found));
        if let Some(item) = current {
            answer.insert("in_force".into(), entry(context, item));
        }
        let (first, last) = page.window(declared.len());
        let list: Vec<Value> = (declared.get(first..last).unwrap_or(&[]))
            .iter()
            .map(|item| entry(context, item))
            .collect();
        let returned = list.len();
        answer.insert("terms".into(), Value::Array(list));
        finish(
            &mut answer,
            &page,
            returned,
            u64::try_from(declared.len()).unwrap_or(u64::MAX),
        );
        Ok(answer)
    })
}
