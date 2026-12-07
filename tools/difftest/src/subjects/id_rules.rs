//! The operations of the specification vectors on the state rules, votes, state digest and forging order.
//!
//! Each operation that `vectors/id/manifest.json` assigns to heartwood-state and heartwood-blockchain has an entry in the
//! table below. The ones whose code exists answer here; the others report that Heartwood has no
//! implementation of them yet, as an unregistered operation does. The work that writes an operation
//! replaces its entry with the function that answers it; the test of `subjects` keeps the table and
//! the manifest in step.
//!
//! `forging_order` and `vote_split` call the rules of the state crate on the record's numbers.
//! `csd2_sections` and `vote_weights` name a stored chain: the genesis block and the blocks of
//! `vectors/id/genesis/<chain>.json` and `vectors/id/chains/<chain>.json` are applied by the
//! production state machine and handlers (the signatures in them are the real ones, judged by the
//! handlers), once per chain, and the digests and snapshots of every height are kept. `chain_replay`
//! answers from the same replay: the block id, the two digests and the supply counters of every
//! height.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

use heartwood_primitives::hex;
use heartwood_primitives::{Amount, AssetId, Name};
use heartwood_state::accounts::{VoteEntry, VoteWeightRules, split_shares};
use heartwood_state::dpos::ranking::rank_by_weight;
use heartwood_state::dpos::shuffle_indices;
use heartwood_state::dpos::snapshot::take_snapshot;
use serde_json::{Value, json};

use super::{
    Case, Outcome, Run, Verdict, failed, id_block_apply, id_genesis_build, number, output, small,
    text, wide,
};
use crate::id_model_world::Chain;

/// The operations of this module, by the name the manifest gives them. The comment of each entry
/// names the vector classes that use it and the code that will answer it.
pub(super) const OPS: &[(&str, Run)] = &[
    // I07, I08, I13, I17, I18: heartwood-state (rules); heartwood-state (rules) / heartwood-crypto::validation::names
    ("block_apply", id_block_apply::block_apply),
    // I08: heartwood-state (votes)
    ("vote_split", vote_split),
    // I08: heartwood-state (votes)
    ("vote_weights", vote_weights),
    // I10: heartwood-state (genesis rules)
    ("genesis_refusal", id_genesis_build::genesis_refusal),
    // I12: heartwood-state / heartwood-blockchain (CSD-2)
    ("chain_replay", chain_replay),
    // I12: heartwood-state (CSD-2)
    ("csd2_sections", csd2_sections),
    // I12: heartwood-state (rounds)
    ("forging_order", forging_order),
];

/// `forging_order`: the indices into the rank order, in forging order, and the words of the hash
/// stream that the unbiased draw threw away.
fn forging_order(case: &Case<'_>) -> Outcome<Verdict> {
    let seats =
        usize::try_from(number(case.input, "seats")?).map_err(|_| failed("seats does not fit"))?;
    let round = small(case.input, "round")?;
    let shuffle = shuffle_indices(round, seats).map_err(|e| failed(format!("{e}")))?;
    output(json!({"order": shuffle.order, "rejected_draws": shuffle.rejected_draws}))
}

/// The name of the validator number `index`: letters only.
fn nth_name(index: usize) -> Result<Name, super::SubjectError> {
    let mut letters = Vec::new();
    let mut rest = index;
    loop {
        letters.push(b'a' + u8::try_from(rest % 26).map_err(|_| failed("letter"))?);
        rest /= 26;
        if rest == 0 {
            break;
        }
    }
    letters.reverse();
    Name::from_bytes(&letters).map_err(|e| failed(format!("a name: {e}")))
}

/// `vote_split`: the shares of a balance over the entries of a vote (floor shares, the leftover
/// units one each to the first entries).
fn vote_split(case: &Case<'_>) -> Outcome<Verdict> {
    let balance = Amount::new(wide(case.input, "balance")?);
    let entries = case
        .input
        .get("basis_points")
        .and_then(Value::as_array)
        .ok_or_else(|| failed("no basis_points"))?
        .iter()
        .enumerate()
        .map(|(index, bp)| {
            Ok(VoteEntry {
                validator: nth_name(index)?,
                basis_points: bp
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or_else(|| failed("a basis-point value"))?,
            })
        })
        .collect::<Outcome<Vec<_>>>()?;
    let shares = split_shares(balance, &entries).map_err(|e| failed(format!("{e}")))?;
    output(json!({"shares": shares.iter().map(|s| s.units().to_string()).collect::<Vec<_>>()}))
}

/// What the stored chains give, per height from 1: the sections of the digest and the snapshot.
struct Replayed {
    sections: Vec<Value>,
    height_digests: Vec<String>,
    chain_digests: Vec<String>,
    block_ids: Vec<String>,
    supplies: Vec<Value>,
    snapshots: Vec<Value>,
}

type Cache = Mutex<BTreeMap<String, Arc<Result<Replayed, String>>>>;

/// The chain `name` of the vectors, replayed once.
fn replayed(name: &str) -> Arc<Result<Replayed, String>> {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    let cache = CACHE.get_or_init(Cache::default);
    let mut map = match cache.lock() {
        Ok(map) => map,
        Err(poisoned) => poisoned.into_inner(),
    };
    map.entry(name.to_string())
        .or_insert_with(|| Arc::new(replay(name)))
        .clone()
}

pub(super) fn read(path: &std::path::Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn snapshot_of(chain: &Chain) -> Result<Value, String> {
    let state = chain.state();
    let rules = VoteWeightRules::from_params(chain.params()).map_err(|e| format!("{e}"))?;
    let snapshot = take_snapshot(state.ledger(), &rules).map_err(|e| format!("{e}"))?;
    let mut weights: Vec<(String, u128)> = snapshot
        .weights
        .iter()
        .map(|(name, weight)| (name.as_str().to_string(), weight.units()))
        .collect();
    weights.sort();
    let ranking: Vec<String> = rank_by_weight(state.ledger().validators(), &snapshot.weights)
        .iter()
        .map(|ranked| ranked.name.as_str().to_string())
        .collect();
    Ok(json!({
        "threshold": snapshot.threshold.units().to_string(),
        "weights": weights
            .iter()
            .map(|(name, weight)| json!({"validator": name, "weight": weight.to_string()}))
            .collect::<Vec<_>>(),
        "ranking": ranking,
    }))
}

/// The genesis file and the later blocks of the stored chain `name`, and the chain after its
/// genesis block.
pub(super) fn start(name: &str) -> Result<(Chain, Vec<Vec<u8>>), String> {
    let dir = crate::id_vectors::default_dir();
    let genesis = read(&dir.join("genesis").join(format!("{name}.json")))?;
    let chain_file = read(&dir.join("chains").join(format!("{name}.json")))?;
    let ceremony = hex::decode_array::<32>(
        genesis["ceremony_id"]
            .as_str()
            .ok_or("no ceremony_id in the genesis file")?,
    )
    .map_err(|_| "the ceremony id")?;
    let block = hex::decode(genesis["block"].as_str().ok_or("no genesis block")?)
        .map_err(|_| "the genesis block is not hex")?;
    let chain = Chain::start(&genesis["config"], ceremony, &block)?;
    let blocks = chain_file["blocks"]
        .as_array()
        .ok_or("no blocks in the chain file")?
        .iter()
        .map(|wire| {
            hex::decode(wire.as_str().ok_or("a block is not text")?)
                .map_err(|_| "a block is not hex".to_string())
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok((chain, blocks))
}

/// The supply counters of ROOT as the vectors write them.
fn supply_of(chain: &Chain) -> Result<Value, String> {
    let counters = chain
        .state()
        .ledger()
        .supply()
        .get(&AssetId::ROOT)
        .ok_or("ROOT is not registered")?;
    let root = counters.root.ok_or("ROOT carries no subtotals")?;
    let units = |amount: Amount| amount.units().to_string();
    Ok(json!({
        "block_rewards": units(root.block_rewards),
        "burned": units(counters.burned),
        "burned_fees": units(root.burned_fees),
        "donations": units(root.donations),
        "hosted": units(counters.hosted),
        "issued": units(counters.issued),
        "migrated_out": units(counters.migrated_out),
    }))
}

fn replay(name: &str) -> Result<Replayed, String> {
    let (mut chain, blocks) = start(name)?;
    let mut out = Replayed {
        sections: Vec::new(),
        height_digests: Vec::new(),
        chain_digests: Vec::new(),
        block_ids: Vec::new(),
        supplies: Vec::new(),
        snapshots: Vec::new(),
    };
    let mut keep = |chain: &Chain| -> Result<(), String> {
        let digests = chain.digests()?;
        out.sections.push(digests.sections_json());
        out.height_digests.push(hex::encode(&digests.height_digest));
        out.chain_digests.push(hex::encode(&digests.chain_digest));
        out.block_ids.push(hex::encode(chain.tip_id().as_bytes()));
        out.supplies.push(supply_of(chain)?);
        out.snapshots.push(snapshot_of(chain)?);
        Ok(())
    };
    keep(&chain)?;
    for (index, wire) in blocks.iter().enumerate() {
        chain
            .apply(wire)
            .map_err(|e| format!("{name}: block {}: {e}", index.saturating_add(2)))?;
        keep(&chain)?;
    }
    Ok(out)
}

fn at_height<'a>(
    case: &Case<'_>,
    key: &str,
    replay: &'a Replayed,
) -> Outcome<(usize, &'a Replayed)> {
    let height = usize::try_from(number(case.input, key)?).map_err(|_| failed("height"))?;
    if height == 0 || height > replay.height_digests.len() {
        return Err(failed(format!("the chain has no height {height}")));
    }
    Ok((height.saturating_sub(1), replay))
}

/// `csd2_sections`: the sections of the digest of a stored chain after `height` blocks.
fn csd2_sections(case: &Case<'_>) -> Outcome<Verdict> {
    let name = text(case.input, "chain")?;
    let replay = replayed(name);
    let replay = replay.as_ref().as_ref().map_err(|e| failed(e.clone()))?;
    let (index, replay) = at_height(case, "height", replay)?;
    output(json!({
        "sections": replay.sections.get(index),
        "height_digest": replay.height_digests.get(index),
    }))
}

/// `vote_weights`: the snapshot taken from the state of a stored chain after `after_height` blocks.
fn vote_weights(case: &Case<'_>) -> Outcome<Verdict> {
    let name = text(case.input, "chain")?;
    let replay = replayed(name);
    let replay = replay.as_ref().as_ref().map_err(|e| failed(e.clone()))?;
    let (index, replay) = at_height(case, "after_height", replay)?;
    output(replay.snapshots.get(index).cloned().unwrap_or(Value::Null))
}

/// `chain_replay`: the first `heights` heights of a stored chain, each with its block id, its two
/// digests and the supply counters, from the genesis block and the blocks applied one by one.
fn chain_replay(case: &Case<'_>) -> Outcome<Verdict> {
    let name = text(case.input, "chain")?;
    let heights = usize::try_from(number(case.input, "heights")?).map_err(|_| failed("heights"))?;
    let replay = replayed(name);
    let replay = replay.as_ref().as_ref().map_err(|e| failed(e.clone()))?;
    if heights == 0 || heights > replay.height_digests.len() {
        return Err(failed(format!("the chain has no height {heights}")));
    }
    let step = |index: usize| -> Option<Value> {
        Some(json!({
            "height": index.checked_add(1)?,
            "block_id": replay.block_ids.get(index)?,
            "csd2_height_digest": replay.height_digests.get(index)?,
            "csd2_chain_digest": replay.chain_digests.get(index)?,
            "supply": replay.supplies.get(index)?,
        }))
    };
    let steps = (0..heights)
        .map(|index| step(index).ok_or_else(|| failed("a step is missing")))
        .collect::<Outcome<Vec<_>>>()?;
    output(json!({ "steps": steps }))
}
