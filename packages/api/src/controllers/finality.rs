//! `/finality/status` (`docs/spec/api.md` section 4.22): the figures of the node's tally, in the
//! shadow mode and, on a network whose first milestone entry sets `finality.rulesFrom`, in the
//! enforced mode (no recorder runs there, so the counters are `null`).
//!
//! The route is a route of its own, so that no answer of another route gains a member. The figures
//! come from the context's chain view through [`crate::views::FinalityStatusSource`]; a node that
//! supplies none answers `unavailable`.

use serde_json::{Map, Value, json};

use crate::context::ApiContext;
use crate::controllers::node;
use crate::errors::ApiError;
use crate::render;
use crate::request::Fields;
use crate::response::{self, Answer, Reply};
use crate::views::ShadowCounters;
use heartwood_crypto::blocks::GENESIS_HEIGHT;
use heartwood_state::machine::Tip;
use heartwood_state::milestone_values::params_at_tip;
use heartwood_state::round_state::RoundState;

/// The mode the route reports until the finality rules are enforced.
pub const MODE_SHADOW: &str = "shadow";

/// The mode the route reports on a network that enforces the finality rules, at every tip.
pub const MODE_ENFORCED: &str = "enforced";

/// Whether the network enforces finality: its first milestone entry sets `finality.rulesFrom`
/// (the loader accepts the key there only, and never turned off), the genesis block included.
pub fn enforced(context: &ApiContext) -> bool {
    context
        .milestones
        .enforces_finality_rules_at(GENESIS_HEIGHT.saturating_add(1))
}

/// The members of the answer beyond the stamp, in the order the answer writes them.
pub const MEMBERS: [&str; 8] = [
    "mode",
    "finalized_height",
    "expected_max_height_prevoted",
    "anchor",
    "window_lag",
    "fields_from",
    "fields_from_height",
    "counters",
];

/// The tip an answer is read at, the round the state is in there and, on a network that enforces
/// finality, the finalized height of the answering process: the node's tally at that tip. On such a
/// network the three come from ONE read of the node's figures, so a block committed between two
/// reads cannot make the answer `unavailable`; a node that supplies no figures answers
/// `unavailable`. Every other network reads the head ([`render::head`]) and no answer there carries a
/// finalized member.
pub fn head_finalized(context: &ApiContext) -> Result<(Tip, RoundState, Option<u32>), ApiError> {
    if !enforced(context) {
        let (tip, round) = render::head(context);
        return Ok((tip, round, None));
    }
    let source = (context.chain.finality_rules()).ok_or_else(ApiError::unavailable)?;
    let figures = source.enforced_tip()?.ok_or_else(ApiError::unavailable)?;
    Ok((figures.tip, figures.round, Some(figures.finalized_height)))
}

/// [`head_finalized`] without the round: every other network reads the tip once.
pub fn tip_finalized(context: &ApiContext) -> Result<(Tip, Option<u32>), ApiError> {
    if !enforced(context) {
        return Ok((context.chain.tip(), None));
    }
    let (tip, _, finalized) = head_finalized(context)?;
    Ok((tip, finalized))
}

/// The counters as the answer writes them.
fn counters_value(counters: Option<ShadowCounters>) -> Value {
    match counters {
        Some(counters) => json!({
            "tip_below_finalized": counters.tip_below_finalized,
            "prevote_unexpected": counters.prevote_unexpected,
            "contradicting_pairs": counters.contradicting_pairs,
            "branch_verdict_differs": counters.branch_verdict_differs,
            "previous_forged_below_latest": counters.previous_forged_below_latest,
        }),
        None => Value::Null,
    }
}

/// `/finality/status`.
pub async fn status(context: &ApiContext, fields: &Fields) -> Answer {
    node::check_metadata(fields)?;
    let source = context
        .chain
        .finality_source()
        .ok_or_else(ApiError::unavailable)?;
    let (tip, round) = render::head(context);
    let tally = source
        .finality_status()?
        .ok_or_else(ApiError::unavailable)?;
    // Figures of another tip are a view caught between two commits: the request may be repeated.
    if tally.tip != tip {
        return Err(ApiError::unavailable());
    }
    // A tally that holds a block final above its own tip is a fault of the node.
    let lag = (tip.height.checked_sub(tally.finalized_height)).ok_or_else(ApiError::internal)?;
    let lift = (context.milestones.entries().iter())
        .find(|entry| entry.values.lifts_finality_fields())
        .map(|entry| entry.height);
    let enforced = enforced(context);
    let mut answer: Map<String, Value> = response::stamp_at(context, tip)?;
    let mode = if enforced { MODE_ENFORCED } else { MODE_SHADOW };
    answer.insert("mode".into(), json!(mode));
    answer.insert("finalized_height".into(), json!(tally.finalized_height));
    answer.insert(
        "expected_max_height_prevoted".into(),
        json!(tally.expected_max_height_prevoted),
    );
    answer.insert("anchor".into(), json!(tally.anchor));
    answer.insert("window_lag".into(), json!(lag));
    // The genesis block is never judged by the lift: the fields are in force from the block above it.
    let fields = tip.height > GENESIS_HEIGHT
        && params_at_tip(&context.milestones, &round, tip.height).lifts_finality_fields();
    answer.insert("fields_from".into(), json!(fields));
    answer.insert("fields_from_height".into(), json!(lift));
    // A network that enforces finality runs no recorder of the shadow period.
    let counters = if enforced { None } else { tally.counters };
    answer.insert("counters".into(), counters_value(counters));
    Ok(Reply::ok(answer))
}

pub mod proof;

#[cfg(test)]
mod tests;
