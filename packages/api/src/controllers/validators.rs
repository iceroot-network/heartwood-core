//! Validator routes: the list and one validator (`docs/spec/api.md` sections 4.14 and 4.15).
//!
//! Written by group A of the API; the other group does not edit this file.

use std::collections::HashMap;

use heartwood_pool::VersionEntry;
use heartwood_primitives::Name;
use heartwood_state::validators::{ValidatorRecord, ValidatorStatus};
use serde_json::{Map, Value, json};

use super::pending_key::pending_round;
use super::state_read::{ValidatorKey, at_one_tip, key_object, ranking_object, status_text};
use crate::context::ApiContext;
use crate::errors::ApiError;
use crate::request::Fields;
use crate::response::{self, Answer, Reply};
use crate::text;
use crate::views::Ranking;

/// The statuses a request can name, with their text.
const STATUSES: [(&str, ValidatorStatus); 3] = [
    ("active", ValidatorStatus::Active),
    ("resigned_temporary", ValidatorStatus::ResignedTemporarily),
    ("resigned_permanent", ValidatorStatus::ResignedPermanently),
];

/// The most items the list `status` of `/validator/list` may hold; the statuses are three and the
/// filter is a set, so a longer list is a request that is not worth walking.
const MAX_STATUS_ITEMS: usize = 16;

/// The `Validator` object of `record` (section 4.14); `pending_round` is the round its pending
/// consensus key takes effect from ([`pending_round`]).
fn validator_object(
    context: &ApiContext,
    record: &ValidatorRecord,
    ranking: &Ranking,
    attestation: Option<&VersionEntry>,
    pending_round: Option<u32>,
    include_keys: bool,
) -> Value {
    let hrp = context.network.hrp;
    let mut keys = Map::new();
    keys.insert(
        "consensus".into(),
        Value::Object(key_object(&record.keys.consensus, include_keys)),
    );
    keys.insert(
        "node".into(),
        Value::Object(key_object(&record.keys.node, include_keys)),
    );
    if let Some((pending, stored)) = &record.keys.pending_consensus {
        let mut object = key_object(pending, include_keys);
        let round = pending_round.unwrap_or(*stored);
        object.insert("active_from_round".into(), Value::from(round));
        keys.insert("pending_consensus".into(), Value::Object(object));
    }
    let mut object = Map::new();
    object.insert("name".into(), Value::from(record.name.as_str()));
    object.insert(
        "address".into(),
        Value::from(text::address_text(&record.account, hrp)),
    );
    object.insert("status".into(), Value::from(status_text(record.status)));
    object.insert("registration_height".into(), Value::from(record.registered));
    object.insert("keys".into(), Value::Object(keys));
    if let Some(terms) = &record.terms {
        object.insert(
            "terms".into(),
            json!({
                "share_basis_points": terms.share_bp,
                "interval_days": terms.interval_days,
                "payout_address": text::address_text(&terms.payout, hrp),
                "change_height": terms.changed_at,
            }),
        );
    }
    object.insert(
        "ranking".into(),
        Value::Object(ranking_object(ranking, record)),
    );
    if let Some(entry) = attestation {
        object.insert(
            "attestation".into(),
            json!({ "round": entry.round, "software_version": entry.version }),
        );
    }
    Value::Object(object)
}

/// The statuses of the list `status` of a request; absent or empty is every status.
fn statuses(fields: &Fields) -> Result<Vec<ValidatorStatus>, ApiError> {
    let Some(items) = fields.list("status")? else {
        return Ok(STATUSES.iter().map(|(_, status)| *status).collect());
    };
    if items.len() > MAX_STATUS_ITEMS {
        return Err(ApiError::invalid("bad_json", Some("status")));
    }
    let mut wanted = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let name = item
            .as_str()
            .ok_or_else(|| ApiError::invalid("bad_json", Some(&format!("status[{index}]"))))?;
        let status = STATUSES
            .iter()
            .find(|(text, _)| *text == name)
            .map(|(_, status)| *status)
            .ok_or_else(|| ApiError::invalid("bad_json", Some(&format!("status[{index}]"))))?;
        wanted.push(status);
    }
    if wanted.is_empty() {
        return Ok(STATUSES.iter().map(|(_, status)| *status).collect());
    }
    Ok(wanted)
}

/// `/validator/list`: the active validators by rank, then the others by name.
pub async fn list(context: &ApiContext, fields: &Fields) -> Answer {
    let wanted = statuses(fields)?;
    let paging = fields.paging()?;
    let include_keys = fields.flag("include_keys", false)?;
    at_one_tip(context, || async {
        let ranking = context.state.ranking().await?;
        let validators = context.chain.validators();
        // One lookup table per request: the sort asks for a rank on every comparison.
        let ranks: HashMap<&Name, u32> = ranking
            .entries
            .iter()
            .filter_map(|entry| entry.rank.map(|rank| (&entry.name, rank)))
            .collect();
        let rank_of = |record: &ValidatorRecord| -> Option<u32> {
            if record.status != ValidatorStatus::Active {
                return None;
            }
            ranks.get(&record.name).copied()
        };
        let mut chosen: Vec<&ValidatorRecord> = validators
            .iter()
            .filter(|record| wanted.contains(&record.status))
            .collect();
        chosen.sort_by(|a, b| match (rank_of(a), rank_of(b)) {
            (Some(left), Some(right)) => left.cmp(&right),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.name.cmp(&b.name),
        });
        let (start, end) = paging.window(chosen.len());
        let mut page = Vec::new();
        for record in chosen.get(start..end).unwrap_or_default() {
            let attestation = context.state.attestation(record.account).await?;
            let pending = pending_round(context, record).await?;
            page.push(validator_object(
                context,
                record,
                &ranking,
                attestation.as_ref(),
                pending,
                include_keys,
            ));
        }
        let mut answer = response::stamp(context)?;
        paging.finish(&mut answer, page.len(), chosen.len());
        answer.insert("validators".into(), Value::from(page));
        Ok(Reply::ok(answer))
    })
    .await
}

/// `/validator`.
pub async fn one(context: &ApiContext, fields: &Fields) -> Answer {
    // The values are judged in the order of the request: the identifier, then the options.
    let key = ValidatorKey::read(context, fields)?;
    let include_keys = fields.flag("include_keys", false)?;
    at_one_tip(context, || async {
        let record = key.find(context)?;
        let ranking = context.state.ranking().await?;
        let attestation = context.state.attestation(record.account).await?;
        let pending = pending_round(context, &record).await?;
        let mut answer = response::stamp(context)?;
        answer.insert(
            "validator".into(),
            validator_object(
                context,
                &record,
                &ranking,
                attestation.as_ref(),
                pending,
                include_keys,
            ),
        );
        Ok(Reply::ok(answer))
    })
    .await
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_status_list_is_bounded_and_a_set() {
        let fields = |items: Vec<&str>| Fields::from_value(json!({ "status": items }));
        let long = fields(vec!["active"; MAX_STATUS_ITEMS + 1]).expect("fields");
        let error = statuses(&long).expect_err("a list over the bound is refused");
        assert_eq!(error.details.get("refusal"), Some(&json!("bad_json")));
        assert_eq!(error.details.get("field"), Some(&json!("status")));
        let limit = fields(vec!["active"; MAX_STATUS_ITEMS]).expect("fields");
        assert_eq!(
            statuses(&limit).expect("at the bound").len(),
            MAX_STATUS_ITEMS
        );
    }
}
