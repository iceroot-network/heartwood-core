//! `/validator/snapshot` (`indexer.md` section 2.15): the record the wallets' vote library reads
//! for every registered validator, computed by the formulas of sections 5 to 8 at the stamp's
//! block, so two indexers at one block return the same record.

use serde_json::{Map, Value, json};

use super::declarations::declared_into;
use super::errors::ApiError;
use super::request::{Fields, Paging};
use super::search::start;
use super::sharing::{measure_at, read_block, reliability_of, self_funded_bp};
use super::text::amount_text;
use super::{Answer, Context};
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
    history: source::SeatHistory,
    delay: Option<u32>,
) -> Result<Value, ApiError> {
    let as_of = i64::from(at.timestamp);
    let places = source::places(connection, &validator.address, at.height)?;
    let periods = &history.periods;
    let figure = reliability_of(connection, &validator.address, at, WINDOW_DAYS, periods)?;
    let latest = rounds
        .last()
        .and_then(|round| places.get(&round.round))
        .copied();
    let details = source::status_details(connection, &validator.address, at.height)?;
    let status = match details.code {
        0 => "active",
        1 => "resigned_temporary",
        _ => "resigned_permanent",
    };
    let (weight, own) = latest.map_or((0, 0), |place| (place.weight, place.self_funded));
    let production = json!({
        "forged": figure.produced,
        "assigned": figure.produced.saturating_add(figure.missed),
    });
    let address = super::render::address(context, &validator.address);
    let mut out = Map::from_iter([
        ("name".into(), json!(validator.name)),
        ("address".into(), Value::from(address)),
        ("status".into(), Value::from(status)),
        ("registration_height".into(), Value::from(validator.height)),
        ("seated".into(), Value::from(history.current)),
        ("seated_seconds".into(), Value::from(figure.seated_seconds)),
        ("vote_weight".into(), Value::from(amount_text(weight))),
        (
            "voters".into(),
            json!(latest.map_or(0, |place| place.voters)),
        ),
        ("self_funded_bp".into(), json!(self_funded_bp(own, weight)?)),
        ("production".into(), production),
    ]);
    if let Some((height, round)) = details.inactivity {
        let earliest = delay.and_then(|d| height.checked_add(d)?.checked_add(1));
        out.insert(
            "resignation".into(),
            json!({
                "reason": "inactivity", "height": height,
                "last_inactive_round": round, "earliest_revoke_height": earliest,
            }),
        );
    }
    if let Some(place) = latest {
        out.insert("rank".into(), Value::from(place.rank));
    }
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
        let mut shown = Map::from_iter([
            ("intervals".into(), Value::from(payouts.intervals)),
            ("expected".into(), json!(amount_text(payouts.expected))),
            ("credited".into(), json!(amount_text(payouts.credited))),
            (
                "weight_days".into(),
                json!(amount_text(payouts.weight_days)),
            ),
        ]);
        if let Some(per) = payouts.per_weight_ppb {
            shown.insert("per_weight_ppb".into(), Value::from(per));
        }
        out.insert("payouts".into(), Value::Object(shown));
    }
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
    let all = source::all_registered(connection, at.height)?;
    let rounds = source::rounds(connection, at.height, &context.milestones)?;
    let (first, last) = page.window(all.len());
    let mut histories = source::seat_history(
        connection,
        at,
        context.milestones.enforces_finality_rules_at(2),
        WINDOW_DAYS,
        None,
    )?;
    let params = super::render::params_of_indexed(context, connection, at.height)?;
    let mut list = Vec::new();
    for validator in all.get(first..last).unwrap_or(&[]) {
        let history = histories.remove(&validator.address).unwrap_or_default();
        list.push(record(
            context,
            connection,
            validator,
            at,
            &rounds,
            history,
            params.revoke_delay,
        )?);
    }
    let mut answer = start(context, at)?;
    let seats = params.active_validators.map_or(0, u64::from);
    let seconds = params.block_time.map_or(0, u64::from);
    answer.insert("window_days".into(), Value::from(WINDOW_DAYS));
    answer.insert("seats".into(), Value::from(seats));
    answer.insert("block_time_seconds".into(), Value::from(seconds));
    answer.insert("source".into(), Value::from("indexer"));
    page.finish(&mut answer, list.len(), all.len());
    answer.insert("validators".into(), Value::Array(list));
    Ok(answer)
}
