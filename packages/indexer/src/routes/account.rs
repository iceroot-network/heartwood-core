//! The account routes of the indexer: the received table (`indexer.md` section 2.7) and the key
//! history (section 2.8).

use serde_json::{Value, json};

use super::errors::ApiError;
use super::facts::Facts;
use super::render::{self, block_identifier, transaction_identifier};
use super::request::{Fields, Paging, currency, heights};
use super::search::{
    Where, blob, counted, finish, finish_list, height_of, id32, int, page_rows, start, u128_of,
};
use super::{Answer, Context, text};
use crate::received::{ALL_KINDS, TRANSACTION_KINDS, TRANSACTION_KINDS_SQL};

/// The kinds named in `kinds`, in the order of the request; the transaction-borne kinds when the
/// field is absent. A text that is not a kind of the table is `bad_json` for its entry.
fn kinds(fields: &Fields) -> Result<Vec<&'static str>, ApiError> {
    let Some(items) = fields.list("kinds")? else {
        return Ok(TRANSACTION_KINDS.to_vec());
    };
    let mut named: Vec<&'static str> = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let kind = (|| {
            let path = format!("{}[{index}]", fields.path_of("kinds"));
            let name = item
                .as_str()
                .ok_or_else(|| ApiError::invalid("bad_json", Some(&path)))?;
            ALL_KINDS
                .iter()
                .find(|kind| **kind == name)
                .copied()
                .ok_or_else(|| ApiError::invalid("bad_json", Some(&path)))
        })()?;
        // A kind named twice is one kind: the list the query is built from has at most as many
        // entries as the table has kinds, however long the request's list is.
        if !named.contains(&kind) {
            named.push(kind);
        }
    }
    Ok(named)
}

/// `/account/received` (section 2.7).
pub fn received(context: &Context, fields: &Fields) -> Answer {
    let account = super::request::account_identifier(context, fields, "account_identifier")?;
    let kinds = kinds(fields)?;
    let asked = currency(fields, "currency")?;
    let page = fields.paging()?;
    context.read(|snapshot| {
        let tip = snapshot.tip.ok_or_else(ApiError::unavailable)?;
        let (min, max) = heights(fields, tip.height)?;
        let connection = snapshot.connection;
        let asset = asked
            .as_ref()
            .map(|asked| asked.judge(connection))
            .transpose()?;
        let mut filter = Where::default();
        filter.and("r.address = ?", [blob(account.as_bytes())]);
        filter.and("r.height >= ? AND r.height <= ?", [int(min), int(max)]);
        let marks = vec!["?"; kinds.len()].join(", ");
        filter.and(
            &format!("r.kind IN ({marks})"),
            kinds
                .iter()
                .map(|kind| rusqlite::types::Value::Text((*kind).to_owned())),
        );
        if let Some(asset) = &asset {
            filter.and("r.asset = ?", [blob(asset)]);
        }
        let total = counted(context, tip, connection, "received r", &filter)?;
        let sql = format!(
            "SELECT r.height, r.idx, r.kind, r.address, r.sender, r.asset, r.amount,
                    b.id, b.timestamp, t.id
             FROM received r JOIN blocks b ON b.height = r.height
             LEFT JOIN transactions t ON t.height = r.height AND t.position = r.idx
                  AND r.kind IN ({}) {}
             ORDER BY r.height DESC, r.ordinal DESC LIMIT ? OFFSET ?",
            TRANSACTION_KINDS_SQL,
            filter.sql()
        );
        let found = page_rows(connection, &sql, &filter, &page, |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, Option<Vec<u8>>>(4)?,
                row.get::<_, Vec<u8>>(5)?,
                row.get::<_, Vec<u8>>(6)?,
                row.get::<_, Vec<u8>>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, Option<Vec<u8>>>(9)?,
            ))
        })?;
        // The currencies of the assets the rows are in (native assets are known to the index).
        let mut asked = Vec::with_capacity(found.len());
        for row in &found {
            asked.push(id32(row.5.clone())?);
        }
        let facts = Facts::for_assets(connection, true, asked)?;
        let mut list = Vec::new();
        for (height, index, kind, address, sender, asset, amount, block, time, tx) in found {
            let (height, block) = (height_of(height)?, id32(block)?);
            let identifier = match tx {
                Some(tx) => id32(tx)?,
                None => block,
            };
            let mut row = json!({
                "block_identifier": block_identifier(height, &block),
                "timestamp": text::unix_ms(
                    context.network.epoch_seconds,
                    u32::try_from(time).map_err(|_| ApiError::internal())?
                ),
                "transaction_identifier": transaction_identifier(&identifier),
                "index": index,
                "kind": kind,
                "address": render::address(context, &id32(address)?),
            });
            if let (Some(sender), Some(object)) = (sender, row.as_object_mut()) {
                object.insert(
                    "sender".into(),
                    Value::from(render::address(context, &id32(sender)?)),
                );
            }
            if let Some(object) = row.as_object_mut() {
                object.insert(
                    "amount".into(),
                    render::amount_with(&facts, u128_of(amount)?, false, &id32(asset)?)?,
                );
            }
            list.push(row);
        }
        let mut answer = start(context, tip)?;
        finish_list(&mut answer, "rows", list, &page, total);
        Ok(answer)
    })
}

// ---- /account/keys ------------------------------------------------------------------------------

/// One key event as the index stored it.
struct StoredKeyEvent {
    height: i64,
    event: String,
    key_id: Option<[u8; 32]>,
    public_key: Option<Vec<u8>>,
    threshold: Option<i64>,
    members: Option<Vec<u8>>,
    block: [u8; 32],
    time: i64,
    transaction: [u8; 32],
}

/// The members of a multisig as the writer packs them: key id, key length, key.
/// A multisig's members: key id and key, in member order.
type Members = Vec<([u8; 32], Vec<u8>)>;

fn unpack_members(mut packed: &[u8]) -> Result<Members, ApiError> {
    let mut members = Vec::new();
    while !packed.is_empty() {
        let (id, rest) = packed.split_at_checked(32).ok_or_else(ApiError::internal)?;
        let (length, rest) = rest.split_at_checked(2).ok_or_else(ApiError::internal)?;
        let length = usize::from(u16::from_be_bytes([
            *length.first().ok_or_else(ApiError::internal)?,
            *length.get(1).ok_or_else(ApiError::internal)?,
        ]));
        let (key, rest) = rest
            .split_at_checked(length)
            .ok_or_else(ApiError::internal)?;
        members.push((id32(id.to_vec())?, key.to_vec()));
        packed = rest;
    }
    Ok(members)
}

/// What an account authenticates with, replayed from its key events.
#[derive(Default)]
struct Authentication {
    key: Option<([u8; 32], Vec<u8>)>,
    second: Option<([u8; 32], Vec<u8>)>,
    multisig: Option<(i64, Members)>,
}

impl Authentication {
    /// Apply `event`, answering the key it replaced.
    fn apply(&mut self, event: &StoredKeyEvent) -> Result<Option<[u8; 32]>, ApiError> {
        // The key's bytes are read only when the request asks for them.
        let new = event
            .key_id
            .map(|id| (id, event.public_key.clone().unwrap_or_default()));
        match event.event.as_str() {
            "account_key_carried" => {
                self.key = new;
                Ok(None)
            }
            "account_key_rotated" => Ok(std::mem::replace(&mut self.key, new).map(|key| key.0)),
            "second_key_registered" | "second_key_rotated" => {
                Ok(std::mem::replace(&mut self.second, new).map(|key| key.0))
            }
            "multisig_registered" => {
                let members = unpack_members(event.members.as_deref().unwrap_or_default())?;
                self.multisig = Some((event.threshold.unwrap_or(0), members));
                self.key = None;
                self.second = None;
                Ok(None)
            }
            _ => Err(ApiError::internal()),
        }
    }

    fn record(&self, include_keys: bool) -> Value {
        let mut object = serde_json::Map::new();
        if let Some((threshold, members)) = &self.multisig {
            object.insert("state".into(), Value::from("multisig"));
            object.insert("threshold".into(), Value::from(*threshold));
            let list: Vec<Value> = members
                .iter()
                .enumerate()
                .map(|(member, (id, key))| {
                    let mut entry = json!({ "member": member, "key_id": text::hex_text(id) });
                    if let (true, Some(entry)) = (include_keys, entry.as_object_mut()) {
                        entry.insert("public_key".into(), Value::from(text::hex_text(key)));
                    }
                    entry
                })
                .collect();
            object.insert("members".into(), Value::Array(list));
        } else if let Some((id, key)) = &self.key {
            let state = if self.second.is_some() {
                "key_and_second"
            } else {
                "key"
            };
            object.insert("state".into(), Value::from(state));
            object.insert("key_id".into(), Value::from(text::hex_text(id)));
            if let Some((second, _)) = &self.second {
                object.insert("second_key_id".into(), Value::from(text::hex_text(second)));
            }
            if include_keys {
                object.insert("key".into(), Value::from(text::hex_text(key)));
                if let Some((_, second)) = &self.second {
                    object.insert("second_key".into(), Value::from(text::hex_text(second)));
                }
            }
        } else {
            object.insert("state".into(), Value::from("none"));
        }
        Value::Object(object)
    }
}

/// The most events of an answer of `/account/keys` to a request that asks for no page.
const EVENTS_MAX: u64 = 1_000;

/// `/account/keys` (section 2.8). The authentication record is the account's at the stamp; the
/// events are those of `min_block` to `max_block`, in chronological order: a page of them, or the
/// first 1,000 of them.
pub fn keys(context: &Context, fields: &Fields) -> Answer {
    let account = super::request::account_identifier(context, fields, "account_identifier")?;
    let include_keys = fields.flag("include_keys", false)?;
    let paged = fields.get("offset").is_some() || fields.get("limit").is_some();
    let page = match paged {
        true => fields.paging()?,
        false => Paging {
            offset: 0,
            limit: EVENTS_MAX,
        },
    };
    let shown = page.offset..page.offset.saturating_add(page.limit);
    context.read(|snapshot| {
        let tip = snapshot.tip.ok_or_else(ApiError::unavailable)?;
        let (min, max) = heights(fields, tip.height)?;
        let connection = snapshot.connection;
        let mut statement = connection.prepare(
            "SELECT e.height, e.event, e.key_id,
                    CASE WHEN ?2 = 1 THEN e.public_key END, e.threshold, e.members,
                    b.id, b.timestamp, t.id
             FROM key_events e JOIN blocks b ON b.height = e.height
             JOIN transactions t ON t.height = e.height AND t.position = e.position
             WHERE e.account = ?1 ORDER BY e.height, e.position, e.ordinal",
        )?;
        let mut rows = statement.query(rusqlite::params![
            account.as_bytes().as_slice(),
            i64::from(include_keys)
        ])?;
        let mut authentication = Authentication::default();
        let mut events = Vec::new();
        let mut matching: u64 = 0;
        // One row at a time: an event outside the range is replayed and not held.
        while let Some(row) = rows.next()? {
            let event = StoredKeyEvent {
                height: row.get(0)?,
                event: row.get(1)?,
                key_id: row.get::<_, Option<Vec<u8>>>(2)?.map(id32).transpose()?,
                public_key: row.get(3)?,
                threshold: row.get(4)?,
                members: row.get(5)?,
                block: id32(row.get(6)?)?,
                time: row.get(7)?,
                transaction: id32(row.get(8)?)?,
            };
            let replaced = authentication.apply(&event)?;
            let at = height_of(event.height)?;
            if at < min || at > max {
                continue;
            }
            let entry = matching;
            matching = matching.saturating_add(1);
            if !shown.contains(&entry) {
                continue;
            }
            let mut entry = json!({
                "block_identifier": block_identifier(at, &event.block),
                "timestamp": text::unix_ms(
                    context.network.epoch_seconds,
                    u32::try_from(event.time).map_err(|_| ApiError::internal())?
                ),
                "transaction_identifier": transaction_identifier(&event.transaction),
                "event": event.event,
            });
            if let Some(object) = entry.as_object_mut() {
                if let Some(id) = &event.key_id {
                    object.insert("key_id".into(), Value::from(text::hex_text(id)));
                }
                if let Some(id) = &replaced {
                    object.insert("replaced_key_id".into(), Value::from(text::hex_text(id)));
                }
                if let Some(threshold) = event.threshold {
                    object.insert("threshold".into(), Value::from(threshold));
                    let members = unpack_members(event.members.as_deref().unwrap_or_default())?;
                    let ids: Vec<Value> = members
                        .iter()
                        .map(|(id, _)| Value::from(text::hex_text(id)))
                        .collect();
                    object.insert("members".into(), Value::Array(ids));
                }
                if let (true, Some(key)) = (include_keys, &event.public_key) {
                    object.insert("public_key".into(), Value::from(text::hex_text(key)));
                }
            }
            events.push(entry);
        }
        let mut answer = start(context, tip)?;
        answer.insert("authentication".into(), authentication.record(include_keys));
        let returned = events.len();
        answer.insert("events".into(), Value::Array(events));
        // An answer that holds every event to a request without a page has neither count.
        if paged || matching > EVENTS_MAX {
            finish(&mut answer, &page, returned, matching);
        }
        Ok(answer)
    })
}
