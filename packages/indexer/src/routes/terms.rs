//! `/validator/terms` (`indexer.md` section 2.10): the timeline of a validator's reward-sharing
//! terms, every `SHARE_DECLARE` it sent with the time the terms take effect (section 6.1).

use serde_json::{Map, Value};

use super::render::{block_identifier, transaction_identifier};
use super::request::Fields;
use super::search::{Where, blob, counted, finish_list, int, start};
use super::sharing::{read_block, terms_json, time_ms, time32, validator_at};
use super::{Answer, Context};
use crate::source::{self, Declared1};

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
        let mut sent = Where::default();
        sent.and(
            "s.validator = ? AND s.height <= ?",
            [blob(&validator.address), int(at.height)],
        );
        let total = counted(context, tip, connection, "share_terms s", &sent)?;
        let mut answer = start(context, at)?;
        let now = i64::from(at.timestamp);
        let current = source::terms_in_force(connection, &validator.address, at.height, now)?;
        if let Some(item) = &current {
            answer.insert("in_force".into(), entry(context, item));
        }
        let (offset, limit) = (page.offset, page.limit);
        let found = source::terms_page(connection, &validator.address, at.height, offset, limit)?;
        let list = found.iter().map(|item| entry(context, item)).collect();
        finish_list(&mut answer, "terms", list, &page, total);
        Ok(answer)
    })
}
