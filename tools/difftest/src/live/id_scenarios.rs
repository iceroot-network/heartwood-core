//! The checks the scenario files name, by kind. A check reads the live network through [`Reads`]
//! and the facts the steps recorded, and answers with a [`Verdict`]. The kinds:
//!
//! | kind | parameters | passes when |
//! |---|---|---|
//! | `nodes-agree` | `within` | every running node's tip is within `within` blocks of the highest, and the nodes hold one block at the lowest tip |
//! | `txgen-ok` | `step` | the generator step exited 0 (for a negative set: every refusal as expected) |
//! | `chain-has` | `types`, `min`, `from` | node 1's chain from `from` holds at least `min` (default 1) transactions of each operation named |
//! | `empty-blocks` | `from`, `to` | no block in the range carries a transaction |
//! | `loaded-block` | `minTx` | some block carries at least `minTx` transactions |
//! | `validator` | `ref`, `status`, `attested` | the validator has that status, and is (or is not) attested in the newest round |
//! | `record-rel` | `a`, `b`, `field`, `rel` | the recorded row `a`'s `voters` or `weight` stands in relation `eq`, `ne`, `lt` or `gt` to `b`'s |
//! | `secondary-reward-seen` | `min` | at least `min` blocks paid the secondary reward to a producer that had already produced in the round |
//! | `missed-between` | `from`, `to`, `min`, `max` | the missed slots before the blocks of the range number between `min` and `max` |
//! | `links` | `forger`, `relay`, `equals` | the forger of node `forger` holds `equals` established links to the relay of node `relay` |
//! | `hosted-produced` | `node`, `from`, `to`, `min` | at least `min` of the validators node `node` hosts produced a block in the range |
//! | `counted` | `node` | every validator node `node` hosts is attested in the newest round on node 1 |
//! | `flood-delivered` | `step`, `min` | the flood that step `step` started had at least `min` of its requests answered, with any status (it ran, and ended before this check) |
//! | `genesis-block` | none | every node's block at height 1 is the assembled genesis block (distribution genesis only) |
//! | `genesis-supply` | none | the genesis block issues 10^26 on every node and the counters balance (distribution genesis only) |
//! | `pool-authentication` | `threshold`, `members` | the six pool accounts and the two donation accounts are multisig with the ceremony's members (distribution genesis only) |
//! | `pool-balances` | none | the pool accounts and the lines' recipients hold the distribution's amounts (distribution genesis only) |

use serde_json::Value;

use super::api::{Authentication, BlockRecord, RootSupply, Tip, ValidatorRow};
use super::checks::SECONDARY_REWARD;
use super::exec::{Facts, Verdict};
use super::genesis::{self, Distribution};
use super::rules;
use super::run::{Res, ScenarioId};
use crate::scenario_id::format::{CheckSpec, ValidatorRef};

/// What the checks read from the live network.
pub trait Reads {
    /// The tip of every node that answers, by node.
    fn tips(&mut self) -> Vec<(u32, Res<Tip>)>;
    /// The block of `node` at `height`.
    fn block_of(&mut self, node: u32, height: u32) -> Res<BlockRecord>;
    /// The validators, as the first answering node lists them.
    fn validators(&mut self) -> Res<Vec<ValidatorRow>>;
    /// The names of the validators node `node` hosts.
    fn hosted(&self, node: u32) -> Vec<String>;
    /// The established links from the forger of node `forger` to the relay of node `relay`.
    fn links(&mut self, forger: u32, relay: u32) -> Res<usize>;
    /// The seats of a round.
    fn seats(&self) -> u32;
    /// What the distribution genesis of the run promises; an error for a run that has none.
    fn distribution(&mut self) -> Res<Distribution> {
        Err("the run has no distribution genesis".to_owned())
    }
    /// The authentication record of `address` as node `node` gives it.
    fn authentication(&mut self, _node: u32, _address: &str) -> Res<Authentication> {
        Err("this reader does not read accounts".to_owned())
    }
    /// The liquid ROOT balance of `address` on node `node`.
    fn balance(&mut self, _node: u32, _address: &str) -> Res<u128> {
        Err("this reader does not read accounts".to_owned())
    }
    /// The ROOT the genesis block of node `node` issues.
    fn genesis_issued(&mut self, _node: u32) -> Res<u128> {
        Err("this reader does not read the genesis block".to_owned())
    }
    /// The ROOT supply of node `node`: the counters and the subtotal of the block rewards.
    fn supply(&mut self, _node: u32) -> Res<RootSupply> {
        Err("this reader does not read the supply".to_owned())
    }
    /// The number of nodes the run has, when the reader knows it.
    fn node_count(&self) -> Option<usize> {
        None
    }
}

fn param_u32(check: &CheckSpec, key: &str) -> Option<u32> {
    check
        .params
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
}

fn param_text<'a>(check: &'a CheckSpec, key: &str) -> Option<&'a str> {
    check.params.get(key).and_then(Value::as_str)
}

/// The kinds a check may have.
pub const KINDS: [&str; 17] = [
    "nodes-agree",
    "txgen-ok",
    "chain-has",
    "empty-blocks",
    "loaded-block",
    "validator",
    "record-rel",
    "secondary-reward-seen",
    "missed-between",
    "links",
    "hosted-produced",
    "counted",
    "flood-delivered",
    "genesis-block",
    "genesis-supply",
    "pool-authentication",
    "pool-balances",
];

/// Whether a check's parameters are complete for its kind (checked when the files are loaded, not
/// when the run is under way).
pub fn well_formed(check: &CheckSpec) -> Res<()> {
    let need = |keys: &[&str]| {
        keys.iter()
            .find(|k| !check.params.contains_key(**k))
            .map_or(Ok(()), |k| {
                Err(format!("the check {:?} needs {k:?}", check.kind))
            })
    };
    match check.kind.as_str() {
        "nodes-agree" => need(&["within"]),
        "txgen-ok" => need(&["step"]),
        "chain-has" => need(&["types"]),
        "empty-blocks" => need(&["from", "to"]),
        "loaded-block" => need(&["minTx"]),
        "validator" => need(&["ref"]),
        "record-rel" => need(&["a", "b", "field", "rel"]),
        "secondary-reward-seen" => need(&["min"]),
        "missed-between" => need(&["from", "to", "min", "max"]),
        "links" => need(&["forger", "relay", "equals"]),
        "hosted-produced" => need(&["node", "from", "to", "min"]),
        "counted" => need(&["node"]),
        "flood-delivered" => need(&["step", "min"]),
        "genesis-block" | "genesis-supply" | "pool-balances" => Ok(()),
        "pool-authentication" => need(&["threshold", "members"]).and_then(|()| {
            ["threshold", "members"]
                .iter()
                .find(|k| check.params[**k].as_u64().is_none())
                .map_or(Ok(()), |k| {
                    Err(format!(
                        "the check {:?} needs {k:?} to be a number",
                        check.kind
                    ))
                })
        }),
        other => Err(format!("unknown check kind {other:?}")),
    }
}

/// Evaluate `check` of `scenario`.
pub fn evaluate(
    reads: &mut dyn Reads,
    scenario: ScenarioId,
    check: &CheckSpec,
    facts: &Facts,
) -> Verdict {
    if let Err(error) = well_formed(check) {
        return Verdict::fail(error);
    }
    let outcome = match check.kind.as_str() {
        "nodes-agree" => nodes_agree(reads, param_u32(check, "within").unwrap_or(1)),
        "txgen-ok" => txgen_ok(scenario, check, facts),
        "chain-has" => chain_has(reads, check),
        "empty-blocks" => empty_blocks(reads, check),
        "loaded-block" => loaded_block(reads, check),
        "validator" => validator(reads, scenario, check, facts),
        "record-rel" => record_rel(check, facts),
        "secondary-reward-seen" => secondary_seen(reads, check),
        "missed-between" => missed_between(reads, check),
        "links" => links(reads, check),
        "hosted-produced" => hosted_produced(reads, check),
        "counted" => counted(reads, check),
        "flood-delivered" => flood_delivered(scenario, check, facts),
        "genesis-block" => genesis::genesis_block(reads),
        "genesis-supply" => genesis::genesis_supply(reads),
        "pool-authentication" => genesis::pool_authentication(reads, check),
        "pool-balances" => genesis::pool_balances(reads),
        other => Err(format!("unknown check kind {other:?}")),
    };
    outcome.unwrap_or_else(Verdict::fail)
}

fn nodes_agree(reads: &mut dyn Reads, within: u32) -> Res<Verdict> {
    let tips: Vec<(u32, Tip)> = reads
        .tips()
        .into_iter()
        .filter_map(|(n, t)| t.ok().map(|t| (n, t)))
        .collect();
    let (Some(high), Some(low)) = (
        tips.iter().map(|(_, t)| t.height).max(),
        tips.iter().map(|(_, t)| t.height).min(),
    ) else {
        return Ok(Verdict::fail("no node answered"));
    };
    if high - low > within {
        return Ok(Verdict::fail(format!(
            "tips run from {low} to {high}, more than {within} apart"
        )));
    }
    let first = reads.block_of(tips[0].0, low)?;
    for (node, _) in &tips[1..] {
        let block = reads.block_of(*node, low)?;
        if block.id != first.id {
            return Ok(Verdict::fail(format!(
                "node {node} holds another block at height {low} than node {}",
                tips[0].0
            )));
        }
    }
    Ok(Verdict::pass(format!(
        "{} nodes at {low}..{high}, one block at {low}",
        tips.len()
    )))
}

fn txgen_ok(scenario: ScenarioId, check: &CheckSpec, facts: &Facts) -> Res<Verdict> {
    let step = param_text(check, "step").unwrap_or("");
    // What the step waited for before it voted, so that the steps file carries it too.
    let waited: String = (facts.waits.iter())
        .filter(|(s, name, _)| *s == scenario && name == step)
        .map(|(_, _, text)| format!("; waited: {text}"))
        .collect();
    match facts.txgen.get(&(scenario, step.to_owned())) {
        Some(r) if r.ok => Ok(Verdict::pass(format!(
            "{step}: {} lines{waited}",
            r.lines.len()
        ))),
        Some(r) => Ok(Verdict::fail(format!(
            "{step} failed: {}",
            r.lines.last().cloned().unwrap_or_default()
        ))),
        None => Ok(Verdict::fail(format!("no generator step {step:?} ran"))),
    }
}

fn flood_delivered(scenario: ScenarioId, check: &CheckSpec, facts: &Facts) -> Res<Verdict> {
    let step = param_text(check, "step").unwrap_or("");
    let min = u64::from(param_u32(check, "min").unwrap_or(1));
    Ok(
        match super::flood::delivered_by(&facts.floods, scenario, step) {
            Some((sent, answered)) if answered >= min => Verdict::pass(format!(
                "{step}: {sent} requests sent, {answered} answered, at least {min}"
            )),
            Some((sent, answered)) => Verdict::fail(format!(
                "{step}: {sent} requests sent, {answered} answered, fewer than {min}"
            )),
            None => Verdict::fail(format!("no flood started by step {step:?} ended")),
        },
    )
}

/// The node with the highest tip (the first of equals), and that tip. A range of blocks is read
/// from this one node, so that no height is asked of a node that has not reached it.
fn highest(reads: &mut dyn Reads) -> Res<(u32, u32)> {
    let mut best: Option<(u32, u32)> = None;
    for (node, tip) in reads.tips() {
        if let Ok(t) = tip
            && best.is_none_or(|(_, h)| t.height > h)
        {
            best = Some((node, t.height));
        }
    }
    best.ok_or_else(|| "no node answered".to_owned())
}

fn tip_height(reads: &mut dyn Reads) -> Res<u32> {
    highest(reads).map(|(_, h)| h)
}

fn range_blocks(reads: &mut dyn Reads, from: u32, to: u32) -> Res<Vec<BlockRecord>> {
    let (node, tip) = highest(reads)?;
    (from.max(2)..=to.min(tip))
        .map(|h| reads.block_of(node, h))
        .collect()
}

fn chain_has(reads: &mut dyn Reads, check: &CheckSpec) -> Res<Verdict> {
    let types: Vec<&str> = check.params["types"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let min = param_u32(check, "min").unwrap_or(1) as usize;
    let tip = tip_height(reads)?;
    let blocks = range_blocks(reads, param_u32(check, "from").unwrap_or(2), tip)?;
    let mut missing = Vec::new();
    for t in &types {
        let n: usize = blocks
            .iter()
            .map(|b| b.types.iter().filter(|x| x == t).count())
            .sum();
        if n < min {
            missing.push(format!("{t} x{n}"));
        }
    }
    Ok(if missing.is_empty() {
        Verdict::pass(format!(
            "{} found in {} blocks",
            types.join(", "),
            blocks.len()
        ))
    } else {
        Verdict::fail(format!("fewer than {min}: {}", missing.join(", ")))
    })
}

fn empty_blocks(reads: &mut dyn Reads, check: &CheckSpec) -> Res<Verdict> {
    let (from, to) = (
        param_u32(check, "from").unwrap_or(2),
        param_u32(check, "to").unwrap_or(2),
    );
    let blocks = range_blocks(reads, from, to)?;
    match blocks.iter().find(|b| !b.types.is_empty()) {
        Some(b) => Ok(Verdict::fail(format!(
            "block {} carries {} transactions",
            b.height,
            b.types.len()
        ))),
        None if blocks.is_empty() => Ok(Verdict::fail("no block in the range")),
        None => Ok(Verdict::pass(format!("{} empty blocks", blocks.len()))),
    }
}

fn loaded_block(reads: &mut dyn Reads, check: &CheckSpec) -> Res<Verdict> {
    let min = param_u32(check, "minTx").unwrap_or(1) as usize;
    let tip = tip_height(reads)?;
    let blocks = range_blocks(reads, 2, tip)?;
    let most = blocks.iter().max_by_key(|b| b.types.len());
    Ok(match most {
        Some(b) if b.types.len() >= min => {
            Verdict::pass(format!("block {} carries {}", b.height, b.types.len()))
        }
        Some(b) => Verdict::fail(format!(
            "the fullest block ({}) carries {}",
            b.height,
            b.types.len()
        )),
        None => Verdict::fail("no block"),
    })
}

/// The name or address a validator reference stands for. A `posted` reference that names a step
/// counts only what that step of `scenario` posted.
fn resolve(
    reads: &dyn Reads,
    facts: &Facts,
    scenario: ScenarioId,
    r: &ValidatorRef,
) -> Res<(Option<String>, Option<String>)> {
    match r {
        ValidatorRef::Name(n) => Ok((Some(n.clone()), None)),
        ValidatorRef::Hosted { node, index } => reads
            .hosted(*node)
            .get(*index as usize)
            .cloned()
            .map(|n| (Some(n), None))
            .ok_or_else(|| format!("node {node} hosts no validator {index}")),
        ValidatorRef::Posted {
            op,
            index,
            step: None,
        } => facts
            .posted
            .iter()
            .filter(|(_, o, _)| o == op)
            .nth(*index as usize)
            .map(|(_, _, sender)| (None, Some(sender.clone())))
            .ok_or_else(|| format!("the generator posted no {op} number {index}")),
        ValidatorRef::Posted {
            op,
            index,
            step: Some(step),
        } => facts
            .posted_by_step
            .iter()
            .filter(|(sc, st, o, _)| *sc == scenario && st == step && o == op)
            .nth(*index as usize)
            .map(|(_, _, _, sender)| (None, Some(sender.clone())))
            .ok_or_else(|| format!("step {step} posted no {op} number {index}")),
    }
}

/// The validator a reference names, in the list. A `posted` reference without a step reads the
/// senders the generator posted in any scenario of the run (the registrations of one traffic run
/// serve the scenarios that check them); with a step it reads that step of `scenario` alone.
pub fn find_validator(
    reads: &mut dyn Reads,
    facts: &Facts,
    scenario: ScenarioId,
    r: &ValidatorRef,
) -> Res<ValidatorRow> {
    let (name, address) = resolve(reads, facts, scenario, r)?;
    let list = reads.validators()?;
    list.into_iter()
        .find(|v| {
            name.as_deref() == Some(v.name.as_str())
                || address.as_deref() == Some(v.address.as_str())
        })
        .ok_or_else(|| format!("no such validator: {name:?} {address:?}"))
}

/// The reference a check's `ref` parameter holds: `{"name": ..}`, `{"node": n, "index": i}` or
/// `{"posted": "VALIDATOR_REGISTER", "index": i}` (with `"step": name` to count only what that
/// step of the scenario posted).
pub fn validator_ref(value: &Value) -> Res<ValidatorRef> {
    let map = value.as_object().ok_or("ref is not an object")?;
    if let Some(n) = map.get("name").and_then(Value::as_str) {
        return Ok(ValidatorRef::Name(n.to_owned()));
    }
    let index = map
        .get("index")
        .and_then(Value::as_u64)
        .and_then(|i| u32::try_from(i).ok())
        .unwrap_or(0);
    if let Some(op) = map.get("posted").and_then(Value::as_str) {
        return Ok(ValidatorRef::Posted {
            op: op.to_owned(),
            index,
            step: map.get("step").and_then(Value::as_str).map(str::to_owned),
        });
    }
    let node = map
        .get("node")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("ref names no validator")?;
    Ok(ValidatorRef::Hosted { node, index })
}

fn validator(
    reads: &mut dyn Reads,
    scenario: ScenarioId,
    check: &CheckSpec,
    facts: &Facts,
) -> Res<Verdict> {
    let r = validator_ref(&check.params["ref"])?;
    let row = find_validator(reads, facts, scenario, &r)?;
    if let Some(want) = param_text(check, "status")
        && row.status != want
    {
        return Ok(Verdict::fail(format!(
            "{} is {}, not {want}",
            row.name, row.status
        )));
    }
    if let Some(want) = check.params.get("attested").and_then(Value::as_bool) {
        let round = reads
            .tips()
            .into_iter()
            .filter_map(|(_, t)| t.ok())
            .map(|t| t.round)
            .max()
            .unwrap_or(1);
        let attested = row.attested_round.is_some_and(|a| a + 1 >= round);
        if attested != want {
            return Ok(Verdict::fail(format!(
                "{} attested is {attested}, wanted {want} (round {round}, newest attestation {:?})",
                row.name, row.attested_round
            )));
        }
    }
    Ok(Verdict::pass(format!("{} is {}", row.name, row.status)))
}

fn record_rel(check: &CheckSpec, facts: &Facts) -> Res<Verdict> {
    let get = |key: &str| {
        let label = param_text(check, key).unwrap_or("");
        facts
            .records
            .get(label)
            .ok_or_else(|| format!("no record {label:?}"))
    };
    let (a, b) = (get("a")?, get("b")?);
    let pick = |r: &super::exec::Record| match param_text(check, "field") {
        Some("weight") => r.weight,
        _ => r.voters,
    };
    let (x, y) = (
        pick(a).ok_or("the record has no value")?,
        pick(b).ok_or("the record has no value")?,
    );
    let ok = match param_text(check, "rel") {
        Some("eq") => x == y,
        Some("ne") => x != y,
        Some("lt") => x < y,
        Some("gt") => x > y,
        other => return Err(format!("unknown relation {other:?}")),
    };
    Ok(if ok {
        Verdict::pass(format!(
            "{x} {} {y}",
            param_text(check, "rel").unwrap_or("")
        ))
    } else {
        Verdict::fail(format!(
            "{x} is not {} {y}",
            param_text(check, "rel").unwrap_or("")
        ))
    })
}

fn secondary_seen(reads: &mut dyn Reads, check: &CheckSpec) -> Res<Verdict> {
    let min = param_u32(check, "min").unwrap_or(1) as usize;
    let seats = reads.seats();
    let tip = tip_height(reads)?;
    let blocks = range_blocks(reads, 2, tip)?;
    let mut seen: std::collections::BTreeSet<(u32, String)> = std::collections::BTreeSet::new();
    let mut count = 0;
    for b in &blocks {
        let again = !seen.insert((rules::round_of(b.height, seats), b.producer.clone()));
        if again && b.reward == SECONDARY_REWARD {
            count += 1;
        }
    }
    Ok(if count >= min {
        Verdict::pass(format!("{count} secondary rewards"))
    } else {
        Verdict::fail(format!("{count} secondary rewards, wanted {min}"))
    })
}

fn missed_between(reads: &mut dyn Reads, check: &CheckSpec) -> Res<Verdict> {
    let (from, to) = (
        param_u32(check, "from").unwrap_or(2),
        param_u32(check, "to").unwrap_or(2),
    );
    let (min, max) = (
        param_u32(check, "min").unwrap_or(0) as usize,
        param_u32(check, "max").unwrap_or(u32::MAX) as usize,
    );
    let blocks = range_blocks(reads, from.saturating_sub(1).max(2), to)?;
    let mut count = 0;
    for pair in blocks.windows(2) {
        count += rules::missed_slots(
            rules::slot_of(pair[0].timestamp),
            rules::slot_of(pair[1].timestamp),
        )
        .count();
    }
    Ok(if (min..=max).contains(&count) {
        Verdict::pass(format!("{count} missed slots in {from}..{to}"))
    } else {
        Verdict::fail(format!(
            "{count} missed slots in {from}..{to}, wanted {min} to {max}"
        ))
    })
}

fn links(reads: &mut dyn Reads, check: &CheckSpec) -> Res<Verdict> {
    let (forger, relay, want) = (
        param_u32(check, "forger").unwrap_or(0),
        param_u32(check, "relay").unwrap_or(0),
        param_u32(check, "equals").unwrap_or(0) as usize,
    );
    let got = reads.links(forger, relay)?;
    Ok(if got == want {
        Verdict::pass(format!("{got} links from forger {forger} to relay {relay}"))
    } else {
        Verdict::fail(format!(
            "{got} links from forger {forger} to relay {relay}, wanted {want}"
        ))
    })
}

fn hosted_produced(reads: &mut dyn Reads, check: &CheckSpec) -> Res<Verdict> {
    let node = param_u32(check, "node").unwrap_or(0);
    let (from, to) = (
        param_u32(check, "from").unwrap_or(2),
        param_u32(check, "to").unwrap_or(2),
    );
    let min = param_u32(check, "min").unwrap_or(1) as usize;
    let names = reads.hosted(node);
    let by_name: std::collections::BTreeMap<String, String> = reads
        .validators()?
        .into_iter()
        .map(|v| (v.name, v.address))
        .collect();
    let producers: std::collections::BTreeSet<String> = range_blocks(reads, from, to)?
        .into_iter()
        .map(|b| b.producer)
        .collect();
    let n = names
        .iter()
        .filter(|name| by_name.get(*name).is_some_and(|a| producers.contains(a)))
        .count();
    Ok(if n >= min {
        Verdict::pass(format!(
            "{n} of {} validators of node {node} produced in {from}..{to}",
            names.len()
        ))
    } else {
        Verdict::fail(format!(
            "{n} of {} validators of node {node} produced in {from}..{to}, wanted {min}",
            names.len()
        ))
    })
}

fn counted(reads: &mut dyn Reads, check: &CheckSpec) -> Res<Verdict> {
    let node = param_u32(check, "node").unwrap_or(0);
    let names = reads.hosted(node);
    let round = reads
        .tips()
        .into_iter()
        .filter_map(|(_, t)| t.ok())
        .map(|t| t.round)
        .max()
        .unwrap_or(1);
    let rows = reads.validators()?;
    let silent: Vec<&str> = names
        .iter()
        .filter(|n| {
            !rows
                .iter()
                .any(|v| &v.name == *n && v.attested_round.is_some_and(|a| a + 1 >= round))
        })
        .map(String::as_str)
        .collect();
    Ok(if silent.is_empty() && !names.is_empty() {
        Verdict::pass(format!(
            "all {} validators of node {node} attested in round {round}",
            names.len()
        ))
    } else {
        Verdict::fail(format!(
            "{} of node {node}'s validators have no attestation in round {round}",
            silent.len()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_id::exec::{Record, TxgenResult};
    use std::collections::BTreeMap;

    struct Fake {
        tip: u32,
        blocks: BTreeMap<u32, BlockRecord>,
        rows: Vec<ValidatorRow>,
        hosted: BTreeMap<u32, Vec<String>>,
        links: usize,
        other_id: Option<(u32, String)>,
        /// How many blocks node 2's tip is above node 1's.
        ahead: u32,
    }

    fn block(h: u32, ts: u64, producer: &str, reward: u128, types: &[&str]) -> BlockRecord {
        BlockRecord {
            height: h,
            id: format!("b{h}"),
            parent: format!("b{}", h - 1),
            timestamp: ts,
            producer: producer.into(),
            round: rules::round_of(h, 3),
            reward,
            total_fee: 0,
            burned_fees: 0,
            forger_payout: reward,
            economics_hash: "e".repeat(64),
            types: types.iter().map(|t| (*t).to_owned()).collect(),
            burned_by_burns: 0,
        }
    }

    fn row(name: &str, status: &str, attested: Option<u32>) -> ValidatorRow {
        ValidatorRow {
            name: name.into(),
            address: format!("a-{name}"),
            status: status.into(),
            weight: None,
            voters: None,
            rank: None,
            attested_round: attested,
        }
    }

    fn fake() -> Fake {
        let blocks = [
            block(2, 8, "a-x", SECONDARY_REWARD + 1, &[]),
            block(3, 16, "a-y", SECONDARY_REWARD + 1, &["TRANSFER", "BURN"]),
            block(4, 40, "a-x", SECONDARY_REWARD, &["TRANSFER"]),
        ];
        Fake {
            tip: 4,
            blocks: blocks.into_iter().map(|b| (b.height, b)).collect(),
            rows: vec![
                row("x", "active", Some(2)),
                row("y", "resigned_temporary", None),
            ],
            hosted: BTreeMap::from([(1, vec!["x".to_owned()]), (2, vec!["y".to_owned()])]),
            links: 11,
            other_id: None,
            ahead: 0,
        }
    }

    impl Reads for Fake {
        fn tips(&mut self) -> Vec<(u32, Res<Tip>)> {
            (1..=2)
                .map(|n| {
                    (
                        n,
                        Ok(Tip {
                            height: self.tip + if n == 2 { self.ahead } else { 0 },
                            id: "t".into(),
                            round: 2,
                            seats: 3,
                            synced: true,
                        }),
                    )
                })
                .collect()
        }
        fn block_of(&mut self, node: u32, h: u32) -> Res<BlockRecord> {
            let own_tip = self.tip + if node == 2 { self.ahead } else { 0 };
            if h > own_tip {
                return Err(format!("node {node} has not reached {h}"));
            }
            let mut b = self
                .blocks
                .get(&h)
                .cloned()
                .ok_or_else(|| format!("no block {h}"))?;
            if let Some((n, id)) = &self.other_id
                && *n == node
            {
                b.id = id.clone();
            }
            Ok(b)
        }
        fn validators(&mut self) -> Res<Vec<ValidatorRow>> {
            Ok(self.rows.clone())
        }
        fn hosted(&self, node: u32) -> Vec<String> {
            self.hosted.get(&node).cloned().unwrap_or_default()
        }
        fn links(&mut self, _: u32, _: u32) -> Res<usize> {
            Ok(self.links)
        }
        fn seats(&self) -> u32 {
            3
        }
    }

    fn check(json: &str) -> CheckSpec {
        let v: Value = serde_json::from_str(json).unwrap();
        let params = v
            .as_object()
            .unwrap()
            .iter()
            .filter(|(k, _)| *k != "kind")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        CheckSpec {
            kind: v["kind"].as_str().unwrap().into(),
            params,
        }
    }

    fn run(f: &mut Fake, json: &str) -> Verdict {
        evaluate(f, ScenarioId(1), &check(json), &Facts::default())
    }

    #[test]
    fn a_flood_check_passes_only_when_enough_requests_of_the_flood_of_its_step_were_answered() {
        use crate::live_id::flood::{FloodEntry, FloodPlan, FloodReport, NodeStats};
        let mut f = fake();
        let entry = |sent: u64, answered: u64| FloodEntry {
            scenario: ScenarioId(17),
            step: "flood-on".into(),
            report: FloodReport {
                plan: FloodPlan::new(2, 2, 2, 5).unwrap(),
                sentries: false,
                waves: Vec::new(),
                stats: BTreeMap::from([(
                    1,
                    NodeStats {
                        sent,
                        ok: answered,
                        failed: sent - answered,
                        ..NodeStats::default()
                    },
                )]),
                started_ms: 0,
                ended_ms: 1,
                stopped_early: false,
                panicked: 0,
            },
        };
        let mut on =
            |facts: &Facts, json: &str| evaluate(&mut f, ScenarioId(17), &check(json), facts);
        let facts = Facts {
            floods: vec![entry(150, 120)],
            ..Facts::default()
        };
        let enough = r#"{"kind":"flood-delivered","step":"flood-on","min":100}"#;
        assert!(on(&facts, enough).ok);
        let more = r#"{"kind":"flood-delivered","step":"flood-on","min":121}"#;
        assert!(!on(&facts, more).ok);
        // Requests that nobody answered do not make a flood.
        let unanswered = Facts {
            floods: vec![entry(5_000, 0)],
            ..Facts::default()
        };
        assert!(!on(&unanswered, enough).ok);
        let other = r#"{"kind":"flood-delivered","step":"other","min":1}"#;
        assert!(!on(&facts, other).ok);
        assert!(!on(&Facts::default(), enough).ok, "no flood ended");
        // A check without its `min` is not well formed.
        assert!(!on(&facts, r#"{"kind":"flood-delivered","step":"flood-on"}"#).ok);
        // Another scenario's flood does not count.
        assert!(!evaluate(&mut fake(), ScenarioId(16), &check(enough), &facts).ok);
    }

    #[test]
    fn chain_content_checks_read_node_ones_blocks() {
        let mut f = fake();
        assert!(
            run(
                &mut f,
                r#"{"kind":"chain-has","types":["TRANSFER","BURN"]}"#
            )
            .ok
        );
        assert!(!run(&mut f, r#"{"kind":"chain-has","types":["VOTE"]}"#).ok);
        assert!(
            !run(
                &mut f,
                r#"{"kind":"chain-has","types":["TRANSFER"],"min":3}"#
            )
            .ok
        );
        assert!(run(&mut f, r#"{"kind":"empty-blocks","from":2,"to":2}"#).ok);
        assert!(!run(&mut f, r#"{"kind":"empty-blocks","from":2,"to":3}"#).ok);
        assert!(run(&mut f, r#"{"kind":"loaded-block","minTx":2}"#).ok);
        assert!(!run(&mut f, r#"{"kind":"loaded-block","minTx":3}"#).ok);
    }

    #[test]
    fn a_range_is_read_from_the_node_with_the_highest_tip_so_a_lagging_node_one_is_never_asked_ahead()
     {
        let mut f = fake();
        f.blocks
            .insert(5, block(5, 48, "a-x", SECONDARY_REWARD, &["VOTE"]));
        f.ahead = 1;
        // Node 2 holds block 5, node 1 does not; the scan goes to node 2.
        let v = run(&mut f, r#"{"kind":"chain-has","types":["VOTE"]}"#);
        assert!(v.ok, "{}", v.detail);
        assert!(run(&mut f, r#"{"kind":"empty-blocks","from":2,"to":2}"#).ok);
    }

    #[test]
    fn the_secondary_reward_and_the_missed_slots_are_counted_from_the_blocks() {
        let mut f = fake();
        // Block 4 is producer x's second block of round 2 (heights 4..6 with 3 seats) only if
        // block 3 is in round 1: heights 1..3 are round 1, so block 4 opens round 2 and pays a tier.
        assert!(!run(&mut f, r#"{"kind":"secondary-reward-seen","min":1}"#).ok);
        f.blocks
            .insert(5, block(5, 48, "a-x", SECONDARY_REWARD, &[]));
        f.tip = 5;
        assert!(run(&mut f, r#"{"kind":"secondary-reward-seen","min":1}"#).ok);
        // Slots: 1, 2, 5, 6: slots 3 and 4 are missed before block 4.
        assert!(
            run(
                &mut f,
                r#"{"kind":"missed-between","from":2,"to":4,"min":2,"max":2}"#
            )
            .ok
        );
        assert!(
            !run(
                &mut f,
                r#"{"kind":"missed-between","from":2,"to":4,"min":0,"max":1}"#
            )
            .ok
        );
    }

    #[test]
    fn validator_status_and_attestation_checks() {
        let mut f = fake();
        assert!(
            run(
                &mut f,
                r#"{"kind":"validator","ref":{"name":"x"},"status":"active","attested":true}"#
            )
            .ok
        );
        assert!(run(&mut f, r#"{"kind":"validator","ref":{"node":2,"index":0},"status":"resigned_temporary","attested":false}"#).ok);
        assert!(
            !run(
                &mut f,
                r#"{"kind":"validator","ref":{"name":"y"},"status":"active"}"#
            )
            .ok
        );
        assert!(!run(&mut f, r#"{"kind":"validator","ref":{"name":"nobody"}}"#).ok);
        assert!(run(&mut f, r#"{"kind":"counted","node":1}"#).ok);
        assert!(!run(&mut f, r#"{"kind":"counted","node":2}"#).ok);
        let mut facts = Facts::default();
        facts
            .posted
            .push((ScenarioId(1), "VALIDATOR_REGISTER".into(), "a-x".into()));
        let ok = evaluate(
            &mut f,
            ScenarioId(1),
            &check(
                r#"{"kind":"validator","ref":{"posted":"VALIDATOR_REGISTER","index":0},"status":"active"}"#,
            ),
            &facts,
        );
        assert!(ok.ok, "{}", ok.detail);
    }

    #[test]
    fn a_posted_reference_with_a_step_counts_only_that_step_of_the_scenario() {
        let mut f = fake();
        let mut facts = Facts::default();
        // Scenario 2's traffic registered "y" first; scenario 1's step "offline-vote" registered "x".
        facts.note_posted(
            ScenarioId(2),
            "traffic",
            "VALIDATOR_REGISTER".into(),
            "a-y".into(),
        );
        facts.note_posted(
            ScenarioId(1),
            "offline-vote",
            "VALIDATOR_REGISTER".into(),
            "a-x".into(),
        );
        let ev = |f: &mut Fake, scenario: u8, json: &str| {
            evaluate(f, ScenarioId(scenario), &check(json), &facts)
        };
        // Without a step the first registration of the run is read: "y".
        let any = r#"{"kind":"validator","ref":{"posted":"VALIDATOR_REGISTER","index":0},"status":"resigned_temporary"}"#;
        assert!(ev(&mut f, 1, any).ok);
        // With the step, index 0 is the step's own registration: "x".
        let scoped = r#"{"kind":"validator","ref":{"posted":"VALIDATOR_REGISTER","step":"offline-vote","index":0},"status":"active"}"#;
        assert!(ev(&mut f, 1, scoped).ok);
        // Another scenario's step of the same name is not read, nor is a second registration.
        assert!(!ev(&mut f, 2, scoped).ok);
        let second = r#"{"kind":"validator","ref":{"posted":"VALIDATOR_REGISTER","step":"offline-vote","index":1},"status":"active"}"#;
        let verdict = ev(&mut f, 1, second);
        assert!(
            !verdict.ok && verdict.detail.contains("posted no"),
            "{}",
            verdict.detail
        );
    }

    #[test]
    fn a_posted_reference_reads_back_with_its_step() {
        let value: Value = serde_json::from_str(
            r#"{"posted":"VALIDATOR_REGISTER","step":"offline-vote","index":2}"#,
        )
        .unwrap();
        assert_eq!(
            validator_ref(&value).unwrap(),
            ValidatorRef::Posted {
                op: "VALIDATOR_REGISTER".into(),
                index: 2,
                step: Some("offline-vote".into()),
            }
        );
        let plain: Value = serde_json::from_str(r#"{"posted":"VOTE"}"#).unwrap();
        assert!(matches!(
            validator_ref(&plain).unwrap(),
            ValidatorRef::Posted {
                step: None,
                index: 0,
                ..
            }
        ));
    }

    #[test]
    fn nodes_agree_compares_tips_and_the_block_at_the_lowest() {
        let mut f = fake();
        assert!(run(&mut f, r#"{"kind":"nodes-agree","within":1}"#).ok);
        f.other_id = Some((2, "fork".into()));
        assert!(!run(&mut f, r#"{"kind":"nodes-agree","within":1}"#).ok);
    }

    #[test]
    fn links_hosted_production_and_recorded_rows() {
        let mut f = fake();
        assert!(
            run(
                &mut f,
                r#"{"kind":"links","forger":1,"relay":2,"equals":11}"#
            )
            .ok
        );
        assert!(
            !run(
                &mut f,
                r#"{"kind":"links","forger":1,"relay":2,"equals":10}"#
            )
            .ok
        );
        assert!(
            run(
                &mut f,
                r#"{"kind":"hosted-produced","node":1,"from":2,"to":4,"min":1}"#
            )
            .ok
        );
        assert!(
            run(
                &mut f,
                r#"{"kind":"hosted-produced","node":2,"from":2,"to":4,"min":1}"#
            )
            .ok,
            "y produced block 3"
        );
        assert!(
            !run(
                &mut f,
                r#"{"kind":"hosted-produced","node":2,"from":2,"to":2,"min":1}"#
            )
            .ok,
            "only x produced block 2"
        );
        let mut facts = Facts::default();
        let rec = |voters| Record {
            height: 5,
            status: "active".into(),
            weight: Some(10),
            voters: Some(voters),
        };
        facts.records.insert("before".into(), rec(3));
        facts.records.insert("after".into(), rec(2));
        let lt = evaluate(
            &mut f,
            ScenarioId(5),
            &check(r#"{"kind":"record-rel","a":"after","b":"before","field":"voters","rel":"lt"}"#),
            &facts,
        );
        assert!(lt.ok, "{}", lt.detail);
        let eq = evaluate(
            &mut f,
            ScenarioId(5),
            &check(r#"{"kind":"record-rel","a":"after","b":"before","field":"voters","rel":"eq"}"#),
            &facts,
        );
        assert!(!eq.ok);
    }

    #[test]
    fn the_genesis_kinds_are_known_and_fail_on_a_reader_without_a_distribution() {
        let mut f = fake();
        for json in [
            r#"{"kind":"genesis-block"}"#,
            r#"{"kind":"genesis-supply"}"#,
            r#"{"kind":"pool-balances"}"#,
            r#"{"kind":"pool-authentication","threshold":2,"members":3}"#,
        ] {
            assert!(well_formed(&check(json)).is_ok(), "{json}");
            assert!(KINDS.contains(&check(json).kind.as_str()));
        }
        assert!(well_formed(&check(r#"{"kind":"pool-authentication","threshold":2}"#)).is_err());
        assert!(
            well_formed(&check(
                r#"{"kind":"pool-authentication","threshold":"2","members":3}"#
            ))
            .unwrap_err()
            .contains("to be a number")
        );
        let v = run(&mut f, r#"{"kind":"genesis-block"}"#);
        assert!(
            !v.ok && v.detail.contains("no distribution genesis"),
            "{}",
            v.detail
        );
        let v = run(&mut f, r#"{"kind":"pool-balances"}"#);
        assert!(
            !v.ok && v.detail.contains("no distribution genesis"),
            "{}",
            v.detail
        );
        let v = run(&mut f, r#"{"kind":"genesis-supply"}"#);
        assert!(!v.ok, "{}", v.detail);
    }

    #[test]
    fn a_generator_step_and_an_incomplete_check_are_judged() {
        let mut f = fake();
        let mut facts = Facts::default();
        facts.txgen.insert(
            (ScenarioId(1), "fund".into()),
            TxgenResult {
                ok: true,
                lines: vec!["posted".into()],
            },
        );
        facts.txgen.insert(
            (ScenarioId(1), "neg".into()),
            TxgenResult {
                ok: false,
                lines: vec!["0\tx\tMISMATCH".into()],
            },
        );
        let ev = |f: &mut Fake, json: &str| evaluate(f, ScenarioId(1), &check(json), &facts);
        assert!(ev(&mut f, r#"{"kind":"txgen-ok","step":"fund"}"#).ok);
        assert!(!ev(&mut f, r#"{"kind":"txgen-ok","step":"neg"}"#).ok);
        assert!(!ev(&mut f, r#"{"kind":"txgen-ok","step":"missing"}"#).ok);
        assert!(
            ev(&mut f, r#"{"kind":"txgen-ok"}"#)
                .detail
                .contains("needs")
        );
        assert!(
            ev(&mut f, r#"{"kind":"warp"}"#)
                .detail
                .contains("unknown check kind")
        );
    }
}
