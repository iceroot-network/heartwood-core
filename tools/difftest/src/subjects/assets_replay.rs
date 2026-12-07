//! `replay`: the blocks of a rule record applied in order at the state level, with a verdict per
//! transaction and a digest per block.
//!
//! A record gives each block as a height, a slot, a finalized height and the stored bytes of its
//! transactions; there is no header and no validator set. Per block the entry point writes the
//! record's context, takes the values in force from the node, applies each stored transaction by
//! the production rules ([`super::assets_apply::judge`]) and settles the block. A block with a
//! refused transaction is invalid and leaves the state as it was.
//!
//! **The values in force.** A record may carry `milestones`: a milestone file and the parent of
//! its first block. The file is loaded by the production loader and the node is asked, block by
//! block, which values are in force ([`crate::activation::Schedule`]): an entry takes effect at the
//! first block at or after its height that opens a round, which the block at the entry's height
//! need not do. No height is compared with an entry's height here. A record without the member
//! runs under the default network of the vectors.
//!
//! **No injected context.** A block whose finalized height is at or above its height is no block
//! of a chain. Such a context exists only in `apply` records, which the context-injection entry
//! point judges; this entry point refuses it as a fault before it builds or applies anything.

use std::collections::BTreeMap;

use heartwood_crypto::Params;
use heartwood_primitives::hash::sha256;
use heartwood_primitives::{Amount, hex};
use heartwood_state::milestone_values::params_of_round;
use serde_json::{Map, Value, json};

use super::assets::Ctx;
use super::assets_apply::{
    BlockAt, CHAIN_ID, Judged, asset_effects, block_at, checked_world, digest_for, first_entry,
    judge, rules_of, settle,
};
use super::assets_world::{Keys, World};
use super::{Outcome, SubjectError, Verdict, bytes, failed, output};
use crate::ac_vectors::injected;
use crate::activation::{Schedule, file_of_entries};

/// The schedule of a record's `milestones` member: the file as stored (`file`), or built from the
/// entries with a first entry for a node (`active_validators`, absent for a round length of 1, and
/// `rounds`); then the node's count of entries in force at the parent against the record's.
pub fn schedule_of(member: &Value) -> Outcome<Schedule> {
    let text = match member.get("file") {
        Some(file) => file.to_string(),
        None => {
            let seats = match member.get("active_validators") {
                None => 1,
                Some(count) => (count.as_u64().and_then(|n| u8::try_from(n).ok()))
                    .ok_or_else(|| failed("active_validators is not 1 to 53"))?,
            };
            let by_slot = match member["rounds"].as_str() {
                Some("slot") => true,
                Some("height") => false,
                _ => return Err(failed("rounds is neither slot nor height")),
            };
            file_of_entries(first_entry(seats, by_slot)?, &member["entries"]).map_err(failed)?
        }
    };
    let parent = &member["parent"];
    let small = |key: &str| {
        (parent[key].as_u64().and_then(|n| u32::try_from(n).ok()))
            .ok_or_else(|| failed(format!("the parent has no {key}")))
    };
    let schedule =
        Schedule::at_parent(&text, CHAIN_ID, small("height")?, small("slot")?).map_err(failed)?;
    let stated = small("entries_in_force")?;
    let found = schedule.entries_in_force();
    if u32::try_from(found).ok() != Some(stated) {
        return Err(failed(format!(
            "the node has {found} entries in force at the parent, the record says {stated}"
        )));
    }
    Ok(schedule)
}

/// The state-level replay entry point: the answer of the production rules to the blocks of a
/// `replay` record (`stored` is the record's output, read for the `tx_hex` of every result), in
/// the record's form.
pub fn replay_blocks(
    input: &Value,
    stored: &Value,
    setups: &BTreeMap<String, Value>,
    keys: &dyn Keys,
) -> Outcome<Verdict> {
    let blocks = (input["blocks"].as_array()).ok_or_else(|| failed("a replay without blocks"))?;
    if let Some(block) = blocks.iter().find(|block| injected(block)) {
        return Err(failed(format!(
            "the block at height {} names a finalized height at or above its height: no chain \
             produces that context, and a record with it belongs to the injection entry point",
            block["height"]
        )));
    }
    let defaults = rules_of(None)?;
    let mut schedule = match input.get("milestones") {
        Some(member) => Some(schedule_of(member)?),
        None => None,
    };
    let mut world = checked_world(input, setups, keys, &defaults.milestones)?;
    let stored_blocks = (stored["blocks"].as_array())
        .filter(|stored| stored.len() == blocks.len())
        .ok_or_else(|| failed("the stored blocks are not the record's blocks"))?;
    let mut answers = Vec::new();
    for (block, stored_block) in blocks.iter().zip(stored_blocks) {
        let at = block_at(&mut world, block)?;
        let params: &Params = match &mut schedule {
            Some(schedule) => schedule.enter(at.height, at.slot).map_err(failed)?,
            // The default network has one entry: the values of the round opened at height 1.
            None => params_of_round(&defaults.milestones, 1),
        };
        let features = params.seedbed_features();
        world.ledger.begin_scope();
        let judged = block_results(&mut world, params, &at, stored_block);
        let settled = match &judged {
            Ok((_, fees, false)) => settle(&mut world.ledger, params, &at, fees),
            _ => Ok(()),
        };
        let log = world.ledger.end_scope();
        let (results, _, refused) = judged?;
        settled?;
        if refused {
            (world.ledger.restore(&log))
                .map_err(|e| failed(format!("an invalid block could not be taken back: {e}")))?;
        } else {
            world.height = at.height;
        }
        answers.push(json!({
            "digest": digest_for(&world, &features)?,
            "height": at.height,
            "results": results,
        }));
    }
    output(json!({ "blocks": answers }))
}

/// What applying the stored transactions of one block gives: the result entries in the record's
/// form, the fees of the accepted ones, and whether one was refused (the block is then invalid).
type BlockResults = (Vec<Map<String, Value>>, Vec<Amount>, bool);

/// The results of the stored transactions of one block, applied in order up to the first refusal.
fn block_results(
    world: &mut World<'_>,
    params: &Params,
    at: &BlockAt,
    stored_block: &Value,
) -> Outcome<BlockResults> {
    let (mut results, mut fees) = (Vec::new(), Vec::new());
    for result in stored_block["results"].as_array().into_iter().flatten() {
        let raw = bytes(result, "tx_hex")?;
        let mut entry = Map::new();
        entry.insert("tx_hex".to_owned(), json!(hex::encode(&raw)));
        entry.insert("tx_sha256".to_owned(), json!(hex::encode(&sha256(&raw))));
        let before = world.ledger.clone();
        match judge(&mut world.ledger, params, None, at, &raw)? {
            Judged::Accepted { txid, fee, .. } => {
                let [opened, closed, _] = asset_effects(&before, &world.ledger)?;
                fees.push(fee);
                entry.insert("ok".to_owned(), json!(true));
                entry.insert("txid".to_owned(), json!(txid));
                entry.insert("escrow_opened".to_owned(), json!(opened));
                entry.insert("escrow_closed".to_owned(), json!(closed));
                results.push(entry);
            }
            Judged::Refused { code, .. } => {
                entry.insert("error".to_owned(), json!(code));
                results.push(entry);
                return Ok((results, fees, true));
            }
        }
    }
    Ok((results, fees, false))
}

/// `replay`: the record's signed twin through [`replay_blocks`].
pub(super) fn replay(ctx: &Ctx<'_>) -> Outcome<Verdict> {
    let signed = ctx.signed.ok_or(SubjectError::NotImplemented)?;
    replay_blocks(ctx.input, ctx.expected, &signed.setups, &signed.keys)
}
