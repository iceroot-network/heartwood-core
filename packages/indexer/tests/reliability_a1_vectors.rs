//! The reliability cases across the first activation of the finality vectors (V-F1, operation
//! `reliability_across_a1`, `tools/finality-ref/vectors/vf1.jsonl`), run through the code that
//! assigns the missed slots and the indexer's own figure.
//!
//! Each case is a chain that counted its rounds by height up to a height `a1_height` and counts
//! them by slot from it, with the blocks as (height, slot, producer) and the produced and missed
//! counts, the reliability figure and the slots assigned per complete round that the reference
//! (`finality_ref/reliability.py`) gives. The missed slots are assigned here by the state's own
//! functions on model rounds (no signed block, no chain): `missed_slots` for the gaps before the
//! activation and `missed_slots_by_slot` from it; the figure is `reliability::figure`.
//!
//! NOT RUN: a case whose gap of empty slots lies between the last block by height and the
//! activation block. That gap is assigned by the in-place transition rule, which the tree does not
//! build (the processor refuses a switch above height 1); it is counted and named below. The part
//! of each case from the activation on is a chain by slot like the chain of a fresh genesis (a
//! different origin slot and first round, the same arithmetic), and runs in full.

use std::collections::BTreeMap;
use std::path::Path;

use heartwood_indexer::reliability::{Reason, figure};
use heartwood_kernel::{RoundScheme, SlotOrigin};
use heartwood_primitives::Address;
use heartwood_state::round_state::{RoundState, missed_slots, round_of};
use heartwood_state::slot_rounds::{RoundRules, missed_slots_by_slot};
use serde_json::Value;

/// Seven days to the second: the seated history the figure needs.
const SEATED: u64 = 604_800;

fn address(validator: u32) -> Address {
    Address::from_bytes([u8::try_from(validator + 1).expect("a small index"); 32])
}

/// The round `number` of `n` seats: the validators rotated left by `number mod n`, the order the
/// reference gives a round (a real node shuffles; no count here depends on the order).
fn round(number: u32, n: u32) -> RoundState {
    let seated: Vec<Address> = (0..n).map(address).collect();
    let k = usize::try_from(number % n).expect("an index");
    let mut order = seated.clone();
    order.rotate_left(k);
    RoundState::from_parts(number, seated, order, BTreeMap::new())
}

fn number(value: &Value) -> u32 {
    u32::try_from(value.as_u64().expect("a number")).expect("a u32")
}

fn index_of(account: &Address) -> usize {
    usize::from(account.as_bytes()[0] - 1)
}

/// What the case says the code must give: per validator the produced and missed counts and the
/// figure, and the slots assigned per complete round.
struct Counted {
    produced: Vec<u64>,
    missed: Vec<u64>,
    per_round: BTreeMap<u32, Vec<u64>>,
}

/// The case counted, or `None` when it is a case of the in-place transition.
fn count(input: &Value) -> Option<Counted> {
    let n = number(&input["n"]);
    let (a1_height, a1_slot) = (number(&input["a1_height"]), number(&input["a1_slot"]));
    let blocks: Vec<(u32, u32, u32)> = input["blocks"]
        .as_array()
        .expect("blocks")
        .iter()
        .map(|b| (number(&b[0]), number(&b[1]), number(&b[2])))
        .collect();
    // The activation block is a round start by height; the round numbers go on from its round.
    let origin = SlotOrigin {
        slot: a1_slot,
        round: (a1_height - 1) / n + 1,
    };
    let rules = RoundRules::new(RoundScheme::by_slot(origin), n).expect("rules");
    let seats = u8::try_from(n).expect("seats");
    let round_of_block = |height: u32, slot: u32| {
        if height < a1_height {
            round_of(height, seats).expect("a round")
        } else {
            rules.round_of_block(height, slot).expect("a round")
        }
    };
    let n_usize = usize::try_from(n).expect("seats");
    let mut counted = Counted {
        produced: vec![0; n_usize],
        missed: vec![0; n_usize],
        per_round: BTreeMap::new(),
    };
    for &(height, slot, producer) in &blocks {
        counted.produced[usize::try_from(producer).expect("an index")] += 1;
        if height >= a1_height {
            let row = counted
                .per_round
                .entry(round_of_block(height, slot))
                .or_insert_with(|| vec![0; n_usize]);
            row[usize::try_from(producer).expect("an index")] += 1;
        }
    }
    for pair in blocks.windows(2) {
        let ((h0, s0, _), (h1, s1, _)) = (pair[0], pair[1]);
        if s1 == s0 + 1 {
            continue;
        }
        let (r0, r1) = (round_of_block(h0, s0), round_of_block(h1, s1));
        let lost = if h1 < a1_height {
            missed_slots(&round(r1, n), s0, s1, 1).expect("missed slots")
        } else if h0 >= a1_height {
            missed_slots_by_slot(&rules, &round(r0, n), &round(r1, n), s0, s1, 1)
                .expect("missed slots by slot")
        } else {
            // the gap before the activation block: the in-place transition rule
            return None;
        };
        for slot in lost {
            counted.missed[index_of(&slot.account)] += 1;
            if slot.start_time >= a1_slot {
                let r = rules
                    .scheme()
                    .round_of_slot(slot.start_time, n)
                    .expect("a round");
                counted
                    .per_round
                    .entry(r)
                    .or_insert_with(|| vec![0; n_usize])[index_of(&slot.account)] += 1;
            }
        }
    }
    // only the rounds that are complete: those before the round of the last block
    let (last_height, last_slot, _) = *blocks.last().expect("a block");
    let last = round_of_block(last_height, last_slot);
    counted.per_round.retain(|r, _| *r < last);
    Some(counted)
}

#[test]
fn the_cases_across_the_first_activation_give_the_counts_and_figures_of_the_reference() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/finality-ref/vectors/vf1.jsonl");
    let text = std::fs::read_to_string(path).expect("the vector file");
    let (mut ran, mut not_run, mut complete_rounds) = (0, 0, 0);
    for line in text.lines() {
        let record: Value = serde_json::from_str(line).expect("a record");
        if record["op"] != "reliability_across_a1" {
            continue;
        }
        let Some(counted) = count(&record["input"]) else {
            not_run += 1;
            continue;
        };
        ran += 1;
        let out = &record["output"];
        let list = |key: &str| -> Vec<u64> {
            out[key]
                .as_array()
                .expect("a list")
                .iter()
                .map(|v| v.as_u64().expect("a count"))
                .collect()
        };
        assert_eq!(counted.produced, list("produced"), "{record}");
        assert_eq!(counted.missed, list("missed"), "{record}");
        // the indexer's figure, from the counts, for a validator seated long enough
        let wanted = out["ppm"].as_array().expect("figures");
        for (v, want) in wanted.iter().enumerate() {
            let made = figure(30, SEATED, counted.produced[v], counted.missed[v]).ppm;
            match want.as_u64() {
                Some(ppm) => assert_eq!(made, Ok(ppm), "validator {v}: {record}"),
                None => assert_eq!(made, Err(Reason::NoSlots), "validator {v}: {record}"),
            }
        }
        let rounds: Vec<(u32, Vec<u64>)> = out["assigned_per_round"]
            .as_array()
            .expect("rounds")
            .iter()
            .map(|r| {
                let counts = r[1].as_array().expect("counts");
                (
                    number(&r[0]),
                    counts
                        .iter()
                        .map(|c| c.as_u64().expect("a count"))
                        .collect(),
                )
            })
            .collect();
        let made: Vec<(u32, Vec<u64>)> = counted.per_round.into_iter().collect();
        assert_eq!(made, rounds, "{record}");
        // every complete round from the activation gives each validator one slot
        for (_, counts) in &rounds {
            assert!(counts.iter().all(|c| *c == 1), "{record}");
            complete_rounds += 1;
        }
    }
    // The split is that of the reference: 11 cases put a gap of empty slots before the
    // activation block, and a shift in the classification must fail here.
    assert_eq!((ran, not_run), (49, 11));
    assert!(complete_rounds > 0);
    println!(
        "reliability_across_a1: run {ran}, not run {not_run} (gap before the activation block)"
    );
}
