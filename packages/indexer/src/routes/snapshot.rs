//! `/validator/snapshot` (`indexer.md` section 2.15): the record the wallets' vote library reads
//! for every registered validator, computed by the formulas of sections 5 to 8 at the stamp's
//! block, so two indexers at one block return the same record.

use serde_json::{Map, Value, json};

use super::declarations::declared_into;
use super::errors::ApiError;
use super::request::{Fields, Paging};
use super::search::{finish, start};
use super::sharing::{measure_at, read_block, reliability_of, self_funded_bp};
use super::{Answer, Context, text};
use crate::measure;
use crate::source::{self, Registered};
use crate::writer::Tip;

/// The window of the record, in days.
const WINDOW_DAYS: u32 = 30;

fn record(
    context: &Context,
    connection: &rusqlite::Connection,
    validator: &Registered,
    at: Tip,
    rounds: &[source::Round],
) -> Result<Value, ApiError> {
    let as_of = i64::from(at.timestamp);
    let places = source::places(connection, &validator.address, at.height)?;
    let periods = source::seat_periods(rounds, &places, as_of);
    let figure = reliability_of(connection, &validator.address, at, WINDOW_DAYS, &periods)?;
    let latest = rounds
        .last()
        .and_then(|round| places.get(&round.round))
        .copied();
    let status = match source::status_at(connection, &validator.address, at.height)? {
        0 => "active",
        1 => "resigned_temporary",
        _ => "resigned_permanent",
    };
    let mut out = Map::new();
    out.insert("name".into(), Value::from(validator.name.clone()));
    out.insert(
        "address".into(),
        Value::from(super::render::address(context, &validator.address)),
    );
    out.insert("status".into(), Value::from(status));
    out.insert("registration_height".into(), Value::from(validator.height));
    if let Some(place) = latest {
        out.insert("rank".into(), Value::from(place.rank));
    }
    out.insert(
        "seated".into(),
        Value::from(latest.is_some_and(|place| place.seated)),
    );
    out.insert("seated_seconds".into(), Value::from(figure.seated_seconds));
    out.insert(
        "vote_weight".into(),
        Value::from(text::amount_text(latest.map_or(0, |place| place.weight))),
    );
    out.insert(
        "voters".into(),
        Value::from(latest.map_or(0, |place| place.voters)),
    );
    out.insert(
        "production".into(),
        json!({
            "forged": figure.produced,
            "assigned": figure.produced.saturating_add(figure.missed),
        }),
    );
    let candidates = source::candidates(connection, validator, at.height)?;
    if let Some(declared) = candidates
        .iter()
        .rev()
        .find_map(|item| item.declared.as_ref())
    {
        let mut shown = Map::new();
        declared_into(&mut shown, declared);
        out.insert("declarations".into(), Value::Object(shown));
    }
    let measured = measure_at(connection, validator, at, rounds)?;
    let closed = measure::closed_in_window(&measured, as_of, WINDOW_DAYS);
    if let Some(payouts) = measure::payouts(&closed)? {
        let mut shown = Map::new();
        shown.insert("intervals".into(), Value::from(payouts.intervals));
        shown.insert(
            "expected".into(),
            Value::from(text::amount_text(payouts.expected)),
        );
        shown.insert(
            "credited".into(),
            Value::from(text::amount_text(payouts.credited)),
        );
        shown.insert(
            "weight_days".into(),
            Value::from(text::amount_text(payouts.weight_days)),
        );
        if let Some(per) = payouts.per_weight_ppb {
            shown.insert("per_weight_ppb".into(), Value::from(per));
        }
        out.insert("payouts".into(), Value::Object(shown));
    }
    let (weight, own) = latest.map_or((0, 0), |place| (place.weight, place.self_funded));
    out.insert(
        "self_funded_bp".into(),
        Value::from(self_funded_bp(own, weight)?),
    );
    Ok(Value::Object(out))
}

/// `/validator/snapshot`.
pub fn snapshot(context: &Context, fields: &Fields) -> Answer {
    let page = fields.paging()?;
    context.read_tip(|connection, tip| {
        let at = read_block(connection, tip, fields)?;
        // The record of a validator is a function of the block it is read at, so the page is
        // measured once per block and page, whoever asks.
        let key = format!("snapshot|{}|{}", page.offset, page.limit);
        context
            .reader
            .cached_answer(at, &key, || page_at(context, connection, at, &page))
    })
}

/// The page of the snapshot at the block `at`.
fn page_at(context: &Context, connection: &rusqlite::Connection, at: Tip, page: &Paging) -> Answer {
    {
        let all = source::all_registered(connection, at.height)?;
        let rounds = source::rounds(connection, at.height)?;
        let (first, last) = page.window(all.len());
        let mut list = Vec::new();
        for validator in all.get(first..last).unwrap_or(&[]) {
            list.push(record(context, connection, validator, at, &rounds)?);
        }
        let params = context.milestones.at(at.height);
        let mut answer = start(context, at)?;
        answer.insert("window_days".into(), Value::from(WINDOW_DAYS));
        answer.insert(
            "seats".into(),
            Value::from(params.active_validators.map_or(0, u64::from)),
        );
        answer.insert(
            "block_time_seconds".into(),
            Value::from(params.block_time.map_or(0, u64::from)),
        );
        answer.insert("source".into(), Value::from("indexer"));
        let returned = list.len();
        answer.insert("validators".into(), Value::Array(list));
        finish(
            &mut answer,
            page,
            returned,
            u64::try_from(all.len()).unwrap_or(u64::MAX),
        );
        Ok(answer)
    }
}
