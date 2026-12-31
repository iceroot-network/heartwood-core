//! `/validator/declarations` (`indexer.md` section 2.12): the identity declarations of a
//! validator, from the memos of the transactions its account sent (section 5).

use serde_json::{Map, Value};

use super::render::{block_identifier, transaction_identifier};
use super::request::Fields;
use super::search::{Where, blob, counted, finish_list, int, start};
use super::sharing::{read_block, time_ms, validator_at};
use super::{Answer, Context};
use crate::declarations::Declared;
use crate::source::{self, Candidate};

/// The identity `declared` names, as the members `operator`, `host` and `country` it gave and
/// `complete`.
pub(super) fn declared_into(out: &mut Map<String, Value>, declared: &Declared) {
    for (name, value) in [
        ("operator", &declared.operator),
        ("host", &declared.host),
        ("country", &declared.country),
    ] {
        if let Some(value) = value {
            out.insert(name.into(), Value::from(value.clone()));
        }
    }
    out.insert("complete".into(), Value::from(declared.complete()));
}

fn entry(context: &Context, item: &Candidate) -> Value {
    let mut out = Map::new();
    out.insert(
        "block_identifier".into(),
        block_identifier(item.height, &item.block),
    );
    out.insert("timestamp".into(), Value::from(time_ms(context, item.time)));
    out.insert(
        "transaction_identifier".into(),
        transaction_identifier(&item.transaction),
    );
    out.insert("memo".into(), Value::from(item.memo.clone()));
    out.insert("parsed".into(), Value::from(item.declared.is_some()));
    if let Some(declared) = &item.declared {
        declared_into(&mut out, declared);
    }
    Value::Object(out)
}

/// `/validator/declarations`.
pub fn declarations(context: &Context, fields: &Fields) -> Answer {
    let page = fields.paging()?;
    context.read_tip(|connection, tip| {
        let at = read_block(connection, tip, fields)?;
        let validator = validator_at(context, connection, fields, at.height)?;
        let between = source::declaring(connection, &validator, at.height)?;
        let mut memos = Where::default();
        memos.and("t.sender = ?", [blob(&validator.address)]);
        memos.and("t.memo <> ''", []);
        memos.and(
            "t.height >= ? AND t.height <= ?",
            [int(between.0), int(between.1)],
        );
        let total = counted(context, tip, connection, "transactions t", &memos)?;
        // newest first
        let (current, found) =
            source::candidates(connection, &validator, between, page.offset, page.limit)?;
        let mut answer = start(context, at)?;
        if let Some(current) = &current {
            answer.insert("current".into(), entry(context, current));
        }
        let list = found.iter().map(|item| entry(context, item)).collect();
        finish_list(&mut answer, "declarations", list, &page, total);
        Ok(answer)
    })
}
