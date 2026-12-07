//! Round routes (`docs/spec/api.md` section 4.17).
//!
//! Written by group A of the API; the other group does not edit this file.

use std::collections::HashMap;

use heartwood_kernel::{RoundScheme, SlotOrigin};
use heartwood_primitives::Name;
use heartwood_state::machine::Tip;
use heartwood_state::round_state::RoundState;
use serde_json::{Map, Value, json};

use super::state_read::{at_one_tip, key_id_text};
use crate::context::ApiContext;
use crate::controllers::finality::enforced;
use crate::errors::{ApiCode, ApiError};
use crate::request::Fields;
use crate::response::{self, Answer, Reply};
use crate::text;
use crate::views::StartRanking;

/// Whether the chain counts its rounds by slot (the milestone `finality.roundsBySlot`, read where
/// the kernel reads it) for the block after the tip.
fn by_slot(context: &ApiContext) -> bool {
    let next = context.chain.tip().height.saturating_add(1);
    matches!(
        RoundScheme::in_force(&context.milestones, next, SlotOrigin::FRESH_GENESIS),
        RoundScheme::BySlot { .. }
    )
}

/// `/round/validators`: the seated validators of the round the state is in, in rank order.
///
/// The round the state is in is the round of the next block: the state starts a round when the
/// last block of the one before it is applied, so the count of produced blocks is the round's
/// own. The first height is the next height less the blocks produced so far; round 1 starts at
/// the genesis block, which no validator produced.
///
/// On a chain that counts its rounds by slot the round the state is in is the round of the tip's
/// slot: a block opens it, and that block is the first of the blocks counted, so the same
/// subtraction gives the opener's height. Each seat then also carries the id of its consensus key
/// for the round, its vote weight at the round start and its rank in the ranking of all
/// validators (`rank` stays the seated rank, which the order of the list is). A chain by height
/// answers exactly as before.
///
/// On a network that enforces finality the weight and the rank are those of the ranking of every
/// registered validator at the round's start (`docs/finality.md` section 11, the election check's
/// ranking), in which a seated validator that resigned keeps its place until it leaves the seats;
/// every other network reads the round's ranking table, which lists the active validators.
pub async fn validators(context: &ApiContext, fields: &Fields) -> Answer {
    let asked = fields.number("round", 0, u64::from(u32::MAX))?;
    at_one_tip(context, || async {
        let round = context.chain.round();
        if round.number() == 0 {
            return Err(ApiError::unavailable());
        }
        if asked.is_some_and(|asked| asked != u64::from(round.number())) {
            return Err(ApiError::new(ApiCode::RoundNotFound).with("current_round", round.number()));
        }
        let tip = context.chain.tip();
        let validators = context.chain.validators();
        let by_slot = by_slot(context);
        let start = match by_slot && enforced(context) {
            true => Some(start_at(context, tip, round.number())?),
            false => None,
        };
        let ranking = match by_slot && start.is_none() {
            true => Some(context.state.ranking().await?),
            false => None,
        };
        // The ranking table is the round's own; a table of another round is a view caught between
        // two commits, and the read may be asked again.
        if ranking
            .as_ref()
            .is_some_and(|table| table.round != round.number())
        {
            return Err(ApiError::unavailable());
        }
        let mut ranked: HashMap<&Name, (u128, u32)> = (ranking.iter())
            .flat_map(|table| table.entries.iter())
            .filter_map(|entry| Some((&entry.name, (entry.vote_weight, entry.rank?))))
            .collect();
        ranked.extend(
            (start
                .iter()
                .flat_map(|start| start.ranked.iter().zip(1_u32..)))
            .map(|(entry, rank)| (&entry.name, (entry.weight.units(), rank))),
        );
        let first_height = first_height(tip, &round);
        let mut seated: Vec<Value> = Vec::with_capacity(round.seated().len());
        for (index, account) in round.seated().iter().enumerate() {
            // A seated validator is registered and is in the round's order; if the state says
            // otherwise the node is at fault, and the answer is an error, not a wrong-looking row.
            let (Some(record), Some(position)) = (
                validators.get(account),
                round.order().iter().position(|a| a == account),
            ) else {
                heartwood_kernel::error!("a seated validator is missing from the round's records");
                return Err(ApiError::internal());
            };
            let mut seat = Map::new();
            seat.insert("rank".into(), json!(index.saturating_add(1)));
            seat.insert("name".into(), json!(record.name.as_str()));
            seat.insert(
                "address".into(),
                json!(text::address_text(account, context.network.hrp)),
            );
            seat.insert("forging_position".into(), json!(position));
            let produced = round.produced().get(account).copied().unwrap_or(0);
            seat.insert("blocks_produced".into(), json!(produced));
            if by_slot {
                // A seated validator is ranked; a table without it is a view that is not whole.
                let Some(&(weight, rank)) = ranked.get(&record.name) else {
                    return Err(ApiError::unavailable());
                };
                let key = key_id_text(&record.keys.consensus.key_id());
                seat.insert(finality_fields::CONSENSUS_KEY_ID.into(), json!(key));
                let weight = text::amount_text(weight);
                seat.insert(finality_fields::VOTE_WEIGHT.into(), json!(weight));
                seat.insert(finality_fields::RANKING_RANK.into(), json!(rank));
            }
            seated.push(Value::Object(seat));
        }
        let mut answer = response::stamp(context)?;
        answer.insert("round".into(), Value::from(round.number()));
        answer.insert("first_height".into(), Value::from(first_height));
        answer.insert("seats".into(), Value::from(round.seated().len()));
        answer.insert("validators".into(), Value::from(seated));
        Ok(Reply::ok(answer))
    })
    .await
}

/// The round-start ranking of round `number` at `tip` on a network that enforces finality; a view
/// of another tip or round is a view caught between two commits, and the read may be asked again.
fn start_at(context: &ApiContext, tip: Tip, number: u32) -> Result<StartRanking, ApiError> {
    let source = (context.chain.finality_rules()).ok_or_else(ApiError::unavailable)?;
    let figures = source.enforced_tip()?.ok_or_else(ApiError::unavailable)?;
    (figures.start)
        .filter(|start| figures.tip == tip && start.round == number)
        .ok_or_else(ApiError::unavailable)
}

/// The height of the block that opened `round`, the round the state is in at `tip`: the next height
/// less the blocks the round has produced (round 1 starts at the genesis block, which no validator
/// produced).
pub fn first_height(tip: Tip, round: &RoundState) -> u32 {
    let produced: u32 = round.produced().values().sum();
    if round.number() == 1 {
        1
    } else {
        tip.height.saturating_add(1).saturating_sub(produced)
    }
}

/// The field names that the finality release adds to a seat of `/round/validators` on a chain with
/// rounds by slot, and to the round snapshots of the indexer (`FIN-PLAN` section 5.9,
/// "/rounds/{id}/validators"): the id of the seat's consensus key, its vote weight at the round
/// start and its rank in the round-start ranking of all validators. Spelled as the other fields of
/// the answer are (lower case with underscores).
///
/// The plan's `seatedRank` is the answer's existing `rank`, which is the seat's place among the
/// seated validators (the order of the list), so no second name carries it (decided in the
/// first-activation design of the finality work). PROVISIONAL (the plan's spelling): the plan
/// writes the names in camel case under a route this API does not have; the node API reads like
/// Mesh in its spelling.
pub mod finality_fields {
    /// The id of the seat's consensus key in force for the round.
    pub const CONSENSUS_KEY_ID: &str = "consensus_key_id";
    /// The seat's vote weight at the round start, as a decimal string.
    pub const VOTE_WEIGHT: &str = "vote_weight";
    /// The seat's rank in the round-start ranking of all validators, from 1.
    pub const RANKING_RANK: &str = "ranking_rank";
    /// The three names, in the order of the plan's list.
    pub const ALL: [&str; 3] = [CONSENSUS_KEY_ID, VOTE_WEIGHT, RANKING_RANK];
}

#[cfg(test)]
mod tests {
    use super::finality_fields::ALL;

    #[test]
    fn the_new_field_names_are_three_and_differ_from_the_existing_ones() {
        let mut names = ALL.to_vec();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 3);
        for existing in [
            "rank",
            "name",
            "address",
            "forging_position",
            "blocks_produced",
        ] {
            assert!(!ALL.contains(&existing), "{existing}");
        }
    }
}
