//! The operations of the specification vectors on the block producer and the genesis builder.
//!
//! Each operation that `vectors/id/manifest.json` assigns to heartwood-forger, heartwood-state and heartwood-crypto has an entry in the
//! table below. `reward_tier` and `block_economics` call the rules of the state crate; the genesis
//! builder is in `id_genesis_build`. The test of `subjects` keeps the table and the manifest in
//! step.
//!
//! The records of the two block-production operations do not carry the milestone values they were
//! made under: they are the ones of `docs/spec/economics.md` (the five reward tiers of 1.8 to 2.2
//! ROOT, the secondary reward of 1.8 ROOT, a fee burn of 9,000 basis points).

use std::collections::BTreeMap;

use heartwood_crypto::blocks::economics_hash;
use heartwood_primitives::hex;
use heartwood_primitives::{Address, Amount};
use heartwood_state::economics::{EconomicsRules, block_economics as economics_of};
use heartwood_state::round_state::{RewardRules, RoundState, reward_for};
use serde_json::{Value, json};

use super::{
    Case, Outcome, Run, Verdict, array32, failed, id_genesis_build, number, output, small, wide,
};

/// The operations of this module, by the name the manifest gives them. The comment of each entry
/// names the vector classes that use it and the code that will answer it.
pub(super) const OPS: &[(&str, Run)] = &[
    // I05: heartwood-forger / heartwood-state (block production)
    ("block_economics", block_economics),
    // I05: heartwood-forger / heartwood-state (block production)
    ("reward_tier", reward_tier),
    // I10: heartwood-crypto::genesis (devnet profile)
    ("genesis_build", id_genesis_build::genesis_build),
];

/// The burned share of a fee in the milestone of the economics vectors (`economics.md`).
const FEE_BASIS_POINTS: u16 = 9_000;

/// The reward rules of the economics vectors (`economics.md`, Rewards): 1.8, 1.9, 2.0, 2.1 and 2.2
/// ROOT for ranks 1 to 10, 11 to 21, 22 to 32, 33 to 43 and 44 to 53, and 1.8 ROOT for a block
/// after the first of a producer in a round.
fn reward_rules() -> RewardRules {
    RewardRules {
        tiers: [
            Amount::new(1_800_000_000_000_000_000),
            Amount::new(1_900_000_000_000_000_000),
            Amount::new(2_000_000_000_000_000_000),
            Amount::new(2_100_000_000_000_000_000),
            Amount::new(2_200_000_000_000_000_000),
        ],
        secondary: Amount::new(1_800_000_000_000_000_000),
        active_validators: 53,
        block_time: 8,
    }
}

/// `reward_tier`: the reward of the block of the validator of seated `rank` that has produced
/// `produced_before` blocks in the round.
fn reward_tier(case: &Case<'_>) -> Outcome<Verdict> {
    let rank = small(case.input, "rank")?;
    let produced = small(case.input, "produced_before")?;
    let seats: Vec<Address> = (0..53u8)
        .map(|n| Address::from_bytes([n.saturating_add(1); 32]))
        .collect();
    let index = usize::try_from(rank.saturating_sub(1)).map_err(|_| failed("rank"))?;
    let producer = *seats
        .get(index)
        .ok_or_else(|| failed("rank above the seats"))?;
    let produced_map = BTreeMap::from([(producer, produced)]);
    let round = RoundState::from_parts(1, seats.clone(), seats, produced_map);
    let reward =
        reward_for(&round, &producer, &reward_rules()).map_err(|e| failed(format!("{e}")))?;
    output(json!({"reward": reward.units().to_string()}))
}

/// `block_economics`: the donations, the burned fees and the producer's payout of a block, and the
/// hash the header carries.
fn block_economics(case: &Case<'_>) -> Outcome<Verdict> {
    let input = case.input;
    let reward = Amount::new(wide(input, "reward")?);
    let producer = Address::from_bytes(array32(input, "producer")?);
    let fees = input
        .get("fees")
        .and_then(Value::as_array)
        .ok_or_else(|| failed("no fees"))?
        .iter()
        .map(|fee| {
            fee.as_str()
                .and_then(|s| s.parse::<u128>().ok())
                .map(Amount::new)
                .ok_or_else(|| failed("a fee"))
        })
        .collect::<Outcome<Vec<_>>>()?;
    let donations = input
        .get("donation_bp")
        .and_then(Value::as_array)
        .ok_or_else(|| failed("no donation_bp"))?
        .iter()
        .map(|entry| {
            let address = array32(entry, "address")?;
            let bp = u16::try_from(number(entry, "bp")?).map_err(|_| failed("bp"))?;
            Ok((Address::from_bytes(address), bp))
        })
        .collect::<Outcome<Vec<_>>>()?;
    let rules =
        EconomicsRules::new(FEE_BASIS_POINTS, donations).map_err(|e| failed(format!("{e}")))?;
    let results =
        economics_of(&rules, producer, reward, &fees).map_err(|e| failed(format!("{e}")))?;
    let hash = economics_hash(&results.results()).map_err(|e| failed(format!("{e}")))?;
    output(json!({
        "total_fee": results.total_fee.units().to_string(),
        "burned_fees": results.burned_fees.units().to_string(),
        "donations": results
            .donations
            .iter()
            .map(|(address, amount)| json!({
                "address": hex::encode(address.as_bytes()),
                "amount": amount.units().to_string(),
            }))
            .collect::<Vec<_>>(),
        "forger_payout": results.forger_payout.units().to_string(),
        "hash": hex::encode(&hash),
    }))
}
