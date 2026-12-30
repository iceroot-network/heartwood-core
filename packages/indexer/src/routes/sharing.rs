//! `/validator/sharing`, `/validator/funding` and `/validator/reliability` (`indexer.md`
//! sections 2.11, 2.13 and 2.14): the measurements of sections 6 to 8, computed from the index at
//! the block the answer is stamped with ([`crate::source`], [`crate::measure`],
//! [`crate::reliability`]). The helpers at the top are the ones the other measurement routes
//! share.

use std::collections::BTreeMap;
use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension};
use serde_json::{Map, Value, json};

use super::errors::{ApiCode, ApiError};
use super::render::stamp;
use super::request::{Fields, PartialBlock, ValidatorKey, address_field};
use super::search::{finish, id32, start};
use super::{Answer, Context, text};
use crate::measure::{self, Measured, Settled, Step, Summary, WeightLog, ratio_ppm};
use crate::ratio::{Overflow, mul_div_rem};
use crate::reliability::{self, Figure};
use crate::source::{self, Registered};
use crate::terms;
use crate::writer::Tip;

/// The windows `window_days` may name.
const WINDOWS: [u64; 3] = [30, 90, 365];

impl From<Overflow> for ApiError {
    fn from(_: Overflow) -> ApiError {
        heartwood_kernel::error!("Indexer: a measurement does not fit 128 bits");
        ApiError::internal()
    }
}

/// A time of the chain in the integers of a response.
pub(super) fn time32(value: i64) -> u32 {
    u32::try_from(value.max(0)).unwrap_or(u32::MAX)
}

/// A time of the chain as milliseconds since 1970.
pub(super) fn time_ms(context: &Context, value: i64) -> u64 {
    text::unix_ms(context.network.epoch_seconds, time32(value))
}

/// The block a measurement is read at: the tip, or the earlier block `block_identifier` names.
pub(super) fn read_block(
    connection: &Connection,
    tip: Tip,
    fields: &Fields,
) -> Result<Tip, ApiError> {
    let named = PartialBlock::read(fields, "block_identifier")?;
    let row = |sql: &str, key: rusqlite::types::Value| -> Result<Option<Tip>, ApiError> {
        let found: Option<(i64, Vec<u8>, i64)> = connection
            .query_row(sql, [key], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .optional()?;
        found
            .map(|(height, id, time)| {
                Ok(Tip {
                    height: u32::try_from(height).map_err(|_| ApiError::internal())?,
                    id: id32(id)?,
                    timestamp: u32::try_from(time).map_err(|_| ApiError::internal())?,
                })
            })
            .transpose()
    };
    let by_height = |height: u32| {
        row(
            "SELECT height, id, timestamp FROM blocks WHERE height = ?1",
            rusqlite::types::Value::Integer(i64::from(height)),
        )
    };
    let by_hash = |hash: &[u8; 32]| {
        row(
            "SELECT height, id, timestamp FROM blocks WHERE id = ?1",
            rusqlite::types::Value::Blob(hash.to_vec()),
        )
    };
    match (named.index, named.hash) {
        (None, None) => Ok(tip),
        (Some(index), hash) => {
            if index > tip.height {
                return Err(ApiError::new(ApiCode::IndexerBehind));
            }
            let found = by_height(index)?.ok_or_else(|| ApiError::new(ApiCode::BlockNotFound))?;
            match hash {
                Some(hash) if hash != found.id => {
                    Err(ApiError::new(ApiCode::BlockIdentifierConflict))
                }
                _ => Ok(found),
            }
        }
        (None, Some(hash)) => by_hash(&hash)?.ok_or_else(|| ApiError::new(ApiCode::BlockNotFound)),
    }
}

/// The validator the request names, as registered at or before `height`.
pub(super) fn validator_at(
    context: &Context,
    connection: &Connection,
    fields: &Fields,
    height: u32,
) -> Result<Registered, ApiError> {
    let key = ValidatorKey::read(context, fields, "validator_identifier")?
        .ok_or_else(|| fields.missing("validator_identifier"))?;
    let found = match &key {
        ValidatorKey::Name(name) => source::registered(connection, Some(name), None, height)?,
        ValidatorKey::Address(address) => {
            source::registered(connection, None, Some(address), height)?
        }
    };
    found.ok_or_else(|| ApiError::new(ApiCode::ValidatorNotFound))
}

/// The figures of every interval of a validator at the as-of block `at`, oldest first. All of them
/// are measured whatever window a reader wants: a payment is credited to the oldest interval of its
/// payout address that holds it, so an interval's credit depends on the older ones. The
/// measurement at an earlier block of the same chain is kept ([`crate::reader::Reader`]), and only
/// what came after it is read and measured.
pub(super) fn measure_at(
    context: &Context,
    connection: &Connection,
    validator: &Registered,
    at: Tip,
) -> Result<Arc<Settled>, ApiError> {
    let mut stale = false;
    let mut before = (0, Arc::new(Settled::default()));
    if let Some((tip, settled)) = context.reader.settled(&validator.address) {
        let id: Option<Vec<u8>> = connection
            .query_row(
                "SELECT id FROM blocks WHERE height = ?1",
                [i64::from(tip.height)],
                |row| row.get(0),
            )
            .optional()?;
        if id.as_deref() != Some(tip.id.as_slice()) {
            stale = true;
        } else if tip == at {
            return Ok(settled);
        } else if tip.height < at.height {
            before = (tip.height, settled);
        }
    }
    let settled = Arc::new(measure_after(context, connection, validator, at, before)?);
    let kept = Arc::clone(&settled);
    context
        .reader
        .keep_settled(validator.address, at, kept, stale);
    Ok(settled)
}

/// The measurement at `at` from the one at the earlier block of the height `after` (the default
/// one at 0): the intervals since its cursor, and the rows of the blocks after it.
fn measure_after(
    context: &Context,
    connection: &Connection,
    validator: &Registered,
    at: Tip,
    (after, before): (u32, Arc<Settled>),
) -> Result<Settled, ApiError> {
    let as_of = i64::from(at.timestamp);
    let declared = source::terms_of(connection, &validator.address, at.height)?;
    let list: Vec<_> = declared.iter().map(|item| item.declaration).collect();
    let intervals = terms::intervals_from(&list, before.cursor(), as_of);
    let first = before.measured().first().map(|item| item.interval);
    let Some(first_start) = first.or(intervals.first().copied()).map(|item| item.start) else {
        return Ok(Settled::default());
    };
    let (mut blocks, mut snapshots, mut weights) = (Vec::new(), Vec::new(), WeightLog::default());
    if let Some(start) = intervals.first().map(|interval| interval.start) {
        let from = source::first_at(connection, start, at.height)?.unwrap_or(at.height);
        blocks = source::blocks_of(connection, &validator.address, from, at.height)?;
        let rounds = source::rounds(connection, from, at.height, &context.milestones)?;
        snapshots = rounds.iter().map(|round| round.at).collect();
        let applied = before.weights_applied();
        weights = source::weight_log(connection, &validator.address, applied, at.height)?;
    }
    let mut payers: Vec<[u8; 32]> = intervals.iter().map(|item| item.terms.payout).collect();
    payers.extend(before.payers());
    payers.sort_unstable();
    payers.dedup();
    let fresh = source::payments(connection, &payers, (after, first_start), at.height)?;
    let mut earlier = BTreeMap::new();
    for interval in intervals
        .iter()
        .filter(|item| after > 0 && !before.pays_from(&item.terms.payout))
    {
        let payer = interval.terms.payout;
        if !earlier.contains_key(&payer) {
            let found = source::payments(connection, &[payer], (0, interval.start), after)?;
            earlier.extend(found);
        }
    }
    let step = Step {
        as_of,
        intervals: &intervals,
        blocks: &blocks,
        snapshots: &snapshots,
        weights: &weights,
        fresh: &fresh,
        earlier: &earlier,
    };
    Ok(measure::advance(&before, &step)?)
}

/// `⌊ 10,000 × own / weight ⌋`, 0 when the weight is 0 (section 7).
pub(super) fn self_funded_bp(own: u128, weight: u128) -> Result<u64, ApiError> {
    if weight == 0 {
        return Ok(0);
    }
    let (quotient, _) = mul_div_rem(own, 10_000, weight)?;
    u64::try_from(quotient).map_err(|_| ApiError::internal())
}

/// The reliability figure of a validator in one window.
pub(super) fn reliability_of(
    connection: &Connection,
    validator: &[u8; 32],
    at: Tip,
    days: u32,
    periods: &[(i64, i64)],
) -> Result<Figure, ApiError> {
    let as_of = i64::from(at.timestamp);
    let (low, high) = reliability::bounds(as_of, days);
    let produced = source::produced_in(connection, validator, at.height, low, high)?;
    let missed = source::missed_in(connection, validator, at.height, low, high)?;
    let seated = reliability::seated_seconds(as_of, days, periods);
    Ok(reliability::figure(days, seated, produced, missed))
}

/// The JSON of a terms record.
pub(super) fn terms_json(context: &Context, declaration: &crate::terms::Declaration) -> Value {
    json!({
        "share_basis_points": declaration.share_basis_points,
        "interval_days": declaration.interval_days,
        "payout_address": super::render::address(context, &declaration.payout),
    })
}

fn interval_json(
    context: &Context,
    item: &Measured,
    voter: Option<&[u8; 32]>,
) -> Result<Value, ApiError> {
    let interval = &item.interval;
    let expected = item.expected_total();
    let credited = item.credited_total();
    let mut out = Map::new();
    out.insert("start_seconds".into(), Value::from(time32(interval.start)));
    out.insert("end_seconds".into(), Value::from(time32(interval.end)));
    out.insert(
        "start_ms".into(),
        Value::from(time_ms(context, interval.start)),
    );
    out.insert("end_ms".into(), Value::from(time_ms(context, interval.end)));
    out.insert(
        "state".into(),
        Value::from(if item.closed { "closed" } else { "settling" }),
    );
    out.insert("terms".into(), terms_json(context, &interval.terms));
    out.insert("pool".into(), Value::from(text::amount_text(item.pool)));
    out.insert("owed".into(), Value::from(text::amount_text(item.owed)));
    out.insert("expected".into(), Value::from(text::amount_text(expected)));
    out.insert("credited".into(), Value::from(text::amount_text(credited)));
    out.insert(
        "shortfall".into(),
        Value::from(text::amount_text(item.shortfall())),
    );
    out.insert(
        "paid_total".into(),
        Value::from(text::amount_text(item.paid_total)),
    );
    out.insert(
        "ratio_ppm".into(),
        Value::from(ratio_ppm(credited, expected)?),
    );
    if item.closed {
        out.insert("shows_shortfall".into(), Value::from(item.shortfall() > 0));
    }
    out.insert("snapshots".into(), Value::from(item.snapshots));
    if let Some(voter) = voter {
        let (expected, credited, shortfall) = item.line(voter);
        out.insert("voter".into(), voter_json(expected, credited, shortfall));
    }
    Ok(Value::Object(out))
}

/// What a voter was owed, was credited and fell short of.
fn voter_json(expected: u128, credited: u128, shortfall: u128) -> Value {
    json!({
        "expected": text::amount_text(expected),
        "credited": text::amount_text(credited),
        "shortfall": text::amount_text(shortfall),
    })
}

fn summary_json(summary: &Summary, voter: Option<&Summary>) -> Result<Value, ApiError> {
    let mut out = Map::new();
    out.insert(
        "closed_intervals".into(),
        Value::from(summary.closed_intervals),
    );
    out.insert(
        "intervals_with_shortfall".into(),
        Value::from(summary.intervals_with_shortfall),
    );
    out.insert(
        "expected".into(),
        Value::from(text::amount_text(summary.expected)),
    );
    out.insert(
        "credited".into(),
        Value::from(text::amount_text(summary.credited)),
    );
    out.insert(
        "shortfall".into(),
        Value::from(text::amount_text(summary.shortfall())),
    );
    out.insert("ratio_ppm".into(), Value::from(summary.ratio_ppm()?));
    if let Some(voter) = voter {
        let (expected, credited, shortfall) = (voter.expected, voter.credited, voter.shortfall());
        out.insert("voter".into(), voter_json(expected, credited, shortfall));
    }
    Ok(Value::Object(out))
}

fn window_days(fields: &Fields) -> Result<Option<u32>, ApiError> {
    match fields.number("window_days", 0, 1_000_000)? {
        None => Ok(None),
        Some(days) if WINDOWS.contains(&days) => Ok(u32::try_from(days).ok()),
        Some(_) => Err(ApiError::invalid(
            "bad_number",
            Some(&fields.path_of("window_days")),
        )),
    }
}

/// `/validator/sharing` (section 2.11).
pub fn sharing(context: &Context, fields: &Fields) -> Answer {
    let voter = address_field(context, fields, "voter")?;
    let days = window_days(fields)?;
    let page = fields.paging()?;
    context.read_tip(|connection, tip| {
        let at = read_block(connection, tip, fields)?;
        let validator = validator_at(context, connection, fields, at.height)?;
        let settled = measure_at(context, connection, &validator, at)?;
        let selected = measure::in_window(settled.measured(), i64::from(at.timestamp), days);
        let closed = measure::closed_of(&selected);
        let overall = Summary::of(&closed, None);
        let of_voter = voter
            .as_ref()
            .map(|voter| Summary::of(&closed, Some(voter)));
        let (first, last) = page.window(selected.len());
        let mut list = Vec::new();
        // newest first
        for item in selected
            .iter()
            .rev()
            .skip(first)
            .take(last.saturating_sub(first))
        {
            list.push(interval_json(context, item, voter.as_ref())?);
        }
        let mut answer = start(context, at)?;
        let returned = list.len();
        answer.insert("intervals".into(), Value::Array(list));
        answer.insert("summary".into(), summary_json(&overall, of_voter.as_ref())?);
        finish(
            &mut answer,
            &page,
            returned,
            u64::try_from(selected.len()).unwrap_or(u64::MAX),
        );
        Ok(answer)
    })
}

/// `/validator/funding` (section 2.13).
pub fn funding(context: &Context, fields: &Fields) -> Answer {
    context.read_tip(|connection, tip| {
        let at = read_block(connection, tip, fields)?;
        let validator = validator_at(context, connection, fields, at.height)?;
        let latest = source::latest_round(connection, at.height)?;
        let latest = latest.ok_or_else(ApiError::internal)?;
        let place = source::place(connection, &validator.address, latest, at.height)?;
        let (weight, own, funded) = place.map_or((0, 0, 0), |place| {
            (place.weight, place.self_funded, place.funded_voters)
        });
        let basis_points = self_funded_bp(own, weight)?;
        let mut answer = stamp(context, at);
        answer.insert(
            "funding".into(),
            json!({
                "snapshot_round": latest,
                "vote_weight": text::amount_text(weight),
                "self_funded_weight": text::amount_text(own),
                "self_funded_bp": basis_points,
                "funded_voters": funded,
            }),
        );
        Ok(answer)
    })
}

fn windows_asked(fields: &Fields) -> Result<Vec<u32>, ApiError> {
    let Some(list) = fields.list("windows")? else {
        return Ok(reliability::WINDOWS.to_vec());
    };
    if list.is_empty() {
        return Err(fields.bad_json("windows"));
    }
    let mut out: Vec<u32> = Vec::new();
    for (at, item) in list.iter().enumerate() {
        let path = format!("{}[{at}]", fields.path_of("windows"));
        let days = match item.as_u64() {
            Some(days) if WINDOWS.contains(&days) => {
                u32::try_from(days).map_err(|_| ApiError::invalid("bad_number", Some(&path)))?
            }
            _ if item.is_number() => return Err(ApiError::invalid("bad_number", Some(&path))),
            _ => return Err(ApiError::invalid("bad_json", Some(&path))),
        };
        if !out.contains(&days) {
            out.push(days);
        }
    }
    Ok(out)
}

/// The JSON of a reliability figure.
pub(super) fn figure_json(figure: &Figure) -> Value {
    let mut out = Map::new();
    out.insert("days".into(), Value::from(figure.days));
    out.insert("produced".into(), Value::from(figure.produced));
    out.insert("missed".into(), Value::from(figure.missed));
    out.insert("seated_seconds".into(), Value::from(figure.seated_seconds));
    match figure.ppm {
        Ok(ppm) => out.insert("ppm".into(), Value::from(ppm)),
        Err(reason) => out.insert("reason".into(), Value::from(reason.code())),
    };
    Value::Object(out)
}

/// `/validator/reliability` (section 2.14).
pub fn reliability(context: &Context, fields: &Fields) -> Answer {
    let asked = windows_asked(fields)?;
    context.read_tip(|connection, tip| {
        let at = read_block(connection, tip, fields)?;
        let validator = validator_at(context, connection, fields, at.height)?;
        let history = source::seat_history(
            connection,
            at,
            context.milestones.enforces_finality_rules_at(2),
            asked.iter().copied().max().unwrap_or_default(),
            Some(&validator.address),
        )?
        .remove(&validator.address)
        .unwrap_or_default();
        let mut windows = Vec::new();
        for days in asked {
            let figure =
                reliability_of(connection, &validator.address, at, days, &history.periods)?;
            windows.push(figure_json(&figure));
        }
        let mut answer = stamp(context, at);
        answer.insert("as_of_seconds".into(), Value::from(at.timestamp));
        answer.insert("windows".into(), Value::Array(windows));
        Ok(answer)
    })
}
