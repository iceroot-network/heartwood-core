//! `/validator/rounds` (`indexer.md` section 2.9): the round history of a validator.

use heartwood_kernel::{RoundScheme, SlotOrigin};
use serde_json::{Value, json};

use super::errors::ApiError;
use super::render::block_identifier;
use super::request::{Fields, ValidatorKey};
use super::search::{
    ROUND_MAX, Where, blob, count, find_validator, finish_list, height_of, id32, page_rows,
    round_value, start, u128_of,
};
use super::{Answer, Context, text};

/// `/validator/rounds`: one entry per round at whose snapshot the validator was active, newest
/// round first. A standby validator has entries with `seated` false.
pub fn rounds(context: &Context, fields: &Fields) -> Answer {
    let key = ValidatorKey::read(context, fields, "validator_identifier")?
        .ok_or_else(|| fields.missing("validator_identifier"))?;
    let min_round = fields.number("min_round", 0, ROUND_MAX)?;
    let max_round = fields.number("max_round", 0, ROUND_MAX)?;
    let page = fields.paging()?;
    context.read_tip(|connection, tip| {
        let (validator, _) = find_validator(connection, &key)?;
        let mut filter = Where::default();
        filter.and("s.validator = ?", [blob(&validator)]);
        if let Some(round) = min_round {
            filter.and("s.round >= ?", [round_value(round)]);
        }
        if let Some(round) = max_round {
            filter.and("s.round <= ?", [round_value(round)]);
        }
        let total = count(connection, "round_snapshots s", &filter)?;
        let sql = format!(
            "SELECT s.round, s.height, b.id, b.timestamp, s.rank, s.seated, s.vote_weight, s.voters,
                s.consensus_key
             FROM round_snapshots s JOIN blocks b ON b.height = s.height {}
             ORDER BY s.round DESC LIMIT ? OFFSET ?",
            filter.sql()
        );
        let found = page_rows(connection, &sql, &filter, &page, |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, Vec<u8>>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, Option<Vec<u8>>>(8)?,
            ))
        })?;
        let mut list = Vec::new();
        for (round, height, id, time, rank, seated, weight, voters, key) in found {
            let by_slot = by_slot_at(context, height)?;
            // Under rounds by slot the rows stay with the block that opened the round, and the
            // snapshot is the state after that block's parent: the route names the parent.
            let (height, id, time) = snapshot_block(connection, context, (height, id, time))?;
            let seconds = u32::try_from(time).map_err(|_| ApiError::internal())?;
            let mut entry = json!({
                "round": round,
                "snapshot_block_identifier": block_identifier(height_of(height)?, &id32(id)?),
                "snapshot_time_ms": text::unix_ms(context.network.epoch_seconds, seconds),
                "snapshot_time_seconds": seconds,
                "rank": rank,
                "seated": seated == 1,
                "vote_weight": text::amount_text(u128_of(weight)?),
                "voters": voters,
            });
            // Rounds by slot: the rank in the ranking of all validators (the stored rank is that
            // ranking's), and the seat's consensus key id, absent for a validator without a seat.
            if let (true, Value::Object(object)) = (by_slot, &mut entry) {
                object.insert("ranking_rank".into(), json!(rank));
                if let Some(key) = key {
                    let id = text::hex_text(&id32(key)?);
                    object.insert("consensus_key_id".into(), json!(id));
                }
            }
            list.push(entry);
        }
        let mut answer = start(context, tip)?;
        finish_list(&mut answer, "rounds", list, &page, total);
        Ok(answer)
    })
}

/// The block after which a stored round row was taken: the block the row is stored with on a
/// chain that counts its rounds by height (the last block of the previous round), and the parent of
/// that block on a chain that counts them by slot, where the row stays with the block that opened
/// the round (`indexer.md`, section 2.9).
fn snapshot_block(
    connection: &rusqlite::Connection,
    context: &Context,
    stored: (i64, Vec<u8>, i64),
) -> Result<(i64, Vec<u8>, i64), ApiError> {
    let (height, id, time) = stored;
    if height <= 1 || !by_slot_at(context, height)? {
        return Ok((height, id, time));
    }
    let parent = height.saturating_sub(1);
    connection
        .query_row(
            "SELECT id, timestamp FROM blocks WHERE height = ?",
            [parent],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
        )
        .map(|(parent_id, parent_time)| (parent, parent_id, parent_time))
        .map_err(|_| ApiError::internal())
}

/// Whether the chain counts its rounds by slot at `height`.
fn by_slot_at(context: &Context, height: i64) -> Result<bool, ApiError> {
    let at = u32::try_from(height).map_err(|_| ApiError::internal())?;
    let scheme = RoundScheme::in_force(&context.milestones, at, SlotOrigin::FRESH_GENESIS);
    Ok(matches!(scheme, RoundScheme::BySlot { .. }))
}
