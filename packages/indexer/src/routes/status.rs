//! `/indexer/status` (`indexer.md` section 2.16) and `/events/blocks` (section 2.2).

use rusqlite::OptionalExtension;
use serde_json::{Map, Value, json};

use super::errors::ApiError;
use super::render::block_identifier;
use super::request::Fields;
use super::search::{height_of, id32};
use super::{Answer, Context, text};
use crate::writer::status_of;

/// The largest `offset` of `/events/blocks`.
const SEQUENCE_MAX: u64 = 9_007_199_254_740_991;

/// `/indexer/status` (section 2.16).
pub fn indexer_status(context: &Context, _fields: &Fields) -> Answer {
    context.read(|snapshot| {
        let status = status_of(snapshot.connection)?;
        // An index that was never bound to a chain has nothing to report yet.
        let pin = status.pin.ok_or_else(ApiError::unavailable)?;
        let mut answer = Map::from_iter([
            ("chain_id".into(), json!(pin.chain_id)),
            (
                "genesis_hash".into(),
                json!(text::hex_text(&pin.genesis_hash)),
            ),
            (
                "ceremony_id".into(),
                json!(text::hex_text(&pin.ceremony_id)),
            ),
            ("software_version".into(), json!(context.software_version)),
            ("state".into(), json!(status.state.name())),
        ]);
        if let Some(release) = context.release {
            answer.insert("release".into(), json!(release));
        }
        if let Some(tip) = status.tip {
            let timestamp = text::unix_ms(context.network.epoch_seconds, tip.timestamp);
            let block = block_identifier(tip.height, &tip.id);
            answer.insert("indexed_block_identifier".into(), block);
            answer.insert("indexed_timestamp".into(), json!(timestamp));
        }
        if let Some(halt) = &status.halt {
            let block = block_identifier(halt.height, &halt.id);
            let details = json!({ "code": halt.code, "block_identifier": block });
            answer.insert("halt".into(), details);
        }
        if let Some(relay) = status.relay {
            let seen = json!({ "tip_index": relay.tip_index, "synced": relay.synced });
            answer.insert("relay".into(), seen);
        }
        if let Some((oldest, newest)) = status.events {
            let events = json!({ "oldest_id": oldest, "newest_id": newest });
            answer.insert("events".into(), events);
        }
        if context.reader.activation.is_some() {
            let (index, primary) = crate::sealing::cursors(snapshot.connection)?;
            answer.insert("sealing".into(),json!({
                "primary_cursor":primary, "index_cursor":index, "lag":primary.saturating_sub(index),
            }));
        }
        Ok(answer)
    })
}

/// `/events/blocks` (section 2.2). With `offset` absent the last `limit` events, with `offset` the
/// events from that sequence number, in sequence order.
pub fn block_events(context: &Context, fields: &Fields) -> Answer {
    let offset = fields.number("offset", 0, SEQUENCE_MAX)?;
    let limit = fields.number("limit", 1, 100)?.unwrap_or(100);
    context.read(|snapshot| {
        let connection = snapshot.connection;
        let newest: Option<i64> = connection
            .query_row("SELECT MAX(sequence) FROM block_events", [], |row| {
                row.get(0)
            })
            .optional()?
            .flatten();
        let max_sequence = newest.unwrap_or(0);
        let from = match offset {
            Some(offset) => i64::try_from(offset).unwrap_or(i64::MAX),
            None => max_sequence
                .saturating_sub(i64::try_from(limit).unwrap_or(100))
                .saturating_add(1)
                .max(0),
        };
        let mut statement = connection.prepare(
            "SELECT sequence, kind, height, id FROM block_events
             WHERE sequence >= ?1 ORDER BY sequence LIMIT ?2",
        )?;
        let rows = statement.query_map([from, i64::try_from(limit).unwrap_or(100)], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Vec<u8>>(3)?,
            ))
        })?;
        let mut events = Vec::new();
        for row in rows {
            let (sequence, kind, height, id) = row?;
            events.push(json!({
                "sequence": sequence,
                "block_identifier": block_identifier(height_of(height)?, &id32(id)?),
                "type": kind,
            }));
        }
        let mut answer = Map::new();
        answer.insert("max_sequence".into(), Value::from(max_sequence));
        answer.insert("events".into(), Value::Array(events));
        Ok(answer)
    })
}
