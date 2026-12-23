//! The finality history of a network that enforces finality (`indexer.md` sections 2.17 and 2.18):
//! `/validator/penalties`, each evidence recorded against a validator with the bounds of its
//! penalty, and `/finality/rounds`, each round a block opened with its set sequence, its election
//! check, the change it recorded and its seats. A network that does not enforce finality holds no
//! row of their tables, so both answer an empty list there.

use serde_json::{Value, json};

use super::render::{address, block_identifier, transaction_identifier};
use super::request::Fields;
use super::search::{
    ROUND_MAX, Where, blob, counted, finish_list, height_of, id32, int, page_rows, round_value,
    start, u128_of,
};
use super::sharing::{read_block, time_ms, validator_at};
use super::{Answer, Context, text};

/// `/validator/penalties`: oldest first, read at the indexed tip or at the earlier block
/// `block_identifier` names, as if that block were the tip.
pub fn penalties(context: &Context, fields: &Fields) -> Answer {
    let page = fields.paging()?;
    context.read_tip(|connection, tip| {
        let at = read_block(connection, tip, fields)?;
        let validator = validator_at(context, connection, fields, at.height)?;
        let mut filter = Where::default();
        filter.and("p.validator = ?", [blob(&validator.address)]);
        filter.and("p.height <= ?", [int(at.height)]);
        let total = counted(context, tip, connection, "penalties p", &filter)?;
        let sql = format!(
            "SELECT p.height, b.id, b.timestamp, p.tx_id, p.kind, p.jail_start_round,
                p.jail_end_round, p.withheld_until_round
             FROM penalties p JOIN blocks b ON b.height = p.height {}
             ORDER BY p.height, p.position LIMIT ? OFFSET ?",
            filter.sql()
        );
        let found = page_rows(connection, &sql, &filter, &page, |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, String>(4)?,
                [
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                ],
            ))
        })?;
        let mut list = Vec::new();
        for (height, id, time, tx_id, kind, [start_round, end_round, withheld]) in found {
            list.push(json!({
                "block_identifier": block_identifier(height_of(height)?, &id32(id)?),
                "timestamp": time_ms(context, time),
                "transaction_identifier": transaction_identifier(&id32(tx_id)?),
                "kind": kind,
                "jail_start_round": start_round,
                "jail_end_round": end_round,
                "withheld_until_round": withheld,
            }));
        }
        let mut answer = start(context, at)?;
        finish_list(&mut answer, "penalties", list, &page, total);
        Ok(answer)
    })
}

/// `/finality/rounds`: newest round first, each with its seats in seated-rank order.
pub fn rounds(context: &Context, fields: &Fields) -> Answer {
    let min_round = fields.number("min_round", 0, ROUND_MAX)?;
    let max_round = fields.number("max_round", 0, ROUND_MAX)?;
    let page = fields.paging()?;
    context.read_tip(|connection, tip| {
        let mut filter = Where::default();
        if let Some(round) = min_round {
            filter.and("round >= ?", [round_value(round)]);
        }
        if let Some(round) = max_round {
            filter.and("round <= ?", [round_value(round)]);
        }
        let total = counted(context, tip, connection, "finality_rounds", &filter)?;
        let sql = format!(
            "SELECT round, sequence, checked, election_height, leaving, entering
             FROM finality_rounds {} ORDER BY round DESC LIMIT ? OFFSET ?",
            filter.sql()
        );
        let found = page_rows(connection, &sql, &filter, &page, |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<i64>>(3)?,
                row.get::<_, Option<Vec<u8>>>(4)?,
                row.get::<_, Option<Vec<u8>>>(5)?,
            ))
        })?;
        let mut seats = connection.prepare(
            "SELECT seat, validator, ranking_rank, vote_weight FROM finality_seats
             WHERE round = ?1 ORDER BY seat",
        )?;
        let mut list = Vec::new();
        for (round, sequence, checked, election, leaving, entering) in found {
            let change = match (election, leaving, entering) {
                (Some(height), Some(leaving), Some(entering)) => json!({
                    "election_height": height,
                    "leaving": address(context, &id32(leaving)?),
                    "entering": address(context, &id32(entering)?),
                }),
                _ => Value::Null,
            };
            let rows = seats
                .query_map([round], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            let mut held = Vec::new();
            for (seat, validator, ranking_rank, weight) in rows {
                held.push(json!({
                    "address": address(context, &id32(validator)?),
                    "seated_rank": seat,
                    "ranking_rank": ranking_rank,
                    "vote_weight": text::amount_text(u128_of(weight)?),
                }));
            }
            list.push(json!({
                "round": round,
                "sequence": sequence,
                "checked": checked == 1,
                "change": change,
                "seats": held,
            }));
        }
        let mut answer = start(context, tip)?;
        finish_list(&mut answer, "rounds", list, &page, total);
        Ok(answer)
    })
}
