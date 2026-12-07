//! Group ID2-B: the economics of a block. The burned part of each fee, the donations, the
//! producer's payout and the economic-results hash, against the specification's worked examples,
//! the I05 vectors (`block_economics`), an independent big-integer oracle over the whole `u128`
//! range, and the identity `forger_payout + Σ donations + burned_fees = reward + total_fee`
//! (P-ID5). The reference implementation `tools/idref` computes the same figures in the vectors;
//! the ignored test at the end replays any cases it generated.

#![allow(clippy::arithmetic_side_effects)]

use heartwood_crypto::blocks::economics_hash;
use heartwood_primitives::{Address, Amount};
use heartwood_state::StateError;
use heartwood_state::economics::{BlockEconomics, EconomicsRules, block_economics, burned_part};
use num_bigint::BigUint;
use proptest::prelude::*;
use serde_json::Value;

const IDS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/id");

fn address(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

fn amount(units: u128) -> Amount {
    Amount::new(units)
}

fn rules(fee_bp: u16, list: &[(u8, u16)]) -> EconomicsRules {
    EconomicsRules::new(
        fee_bp,
        list.iter().map(|(b, bp)| (address(*b), *bp)).collect(),
    )
    .expect("a valid rule set")
}

fn hash_of(economics: &BlockEconomics) -> [u8; 32] {
    economics_hash(&economics.results()).expect("at most 255 donations")
}

fn hex32(text: &str) -> [u8; 32] {
    hex::decode(text)
        .expect("hex")
        .try_into()
        .expect("32 bytes")
}

fn u128_of(value: &Value) -> u128 {
    value
        .as_str()
        .expect("a decimal string")
        .parse()
        .expect("u128")
}

// ---- the specification's worked examples ----------------------------------------------------------

#[test]
fn the_first_example_of_economics_md() {
    // Rank 12, first block of its round: reward 1.9 ROOT, two recipients at 500 basis points, two
    // transactions of fee 1,000,001 each. Flooring the total instead would burn 1,800,001.
    let rules = rules(9_000, &[(0x0d, 500), (0x0e, 500)]);
    let economics = block_economics(
        &rules,
        address(0x42),
        amount(1_900_000_000_000_000_000),
        &[amount(1_000_001), amount(1_000_001)],
    )
    .unwrap();
    assert_eq!(economics.total_fee, amount(2_000_002));
    assert_eq!(economics.burned_fees, amount(1_800_000));
    assert_eq!(
        economics.donations,
        vec![
            (address(0x0d), amount(95_000_000_000_000_000)),
            (address(0x0e), amount(95_000_000_000_000_000)),
        ]
    );
    assert_eq!(economics.forger_payout, amount(1_710_000_000_000_200_002));
    assert_eq!(
        economics.donated().unwrap(),
        amount(190_000_000_000_000_000)
    );
    assert_eq!(
        hash_of(&economics),
        hex32("66de11453c535f796e3278a895c7d9b04de6f1a98760e98fdd713f2232761902")
    );
}

#[test]
fn the_second_block_in_a_round_example() {
    let rules = rules(9_000, &[(0x0d, 500), (0x0e, 500)]);
    let economics = block_economics(
        &rules,
        address(0x42),
        amount(1_800_000_000_000_000_000),
        &[amount(1_000_001)],
    )
    .unwrap();
    assert_eq!(economics.total_fee, amount(1_000_001));
    assert_eq!(economics.burned_fees, amount(900_000));
    assert_eq!(economics.donations[0].1, amount(90_000_000_000_000_000));
    assert_eq!(economics.forger_payout, amount(1_620_000_000_000_100_001));
    assert_eq!(
        hash_of(&economics),
        hex32("ddaf558ebad3fe3be0cb5c8c0cb28ffe3d0e211632b2126ad4830eb6290bac13")
    );
}

#[test]
fn the_genesis_figures_hash_to_the_genesis_value() {
    // No donations, no fees, a zero producer: the same value as the header of block 1.
    let economics = block_economics(&rules(9_000, &[]), Address::ZERO, Amount::ZERO, &[]).unwrap();
    assert_eq!(economics.forger_payout, Amount::ZERO);
    assert_eq!(
        hash_of(&economics),
        hex32("16c34a9ffb5218718e4dae5870aab6ea41d53ed8bd3820391f7af75178779d06")
    );
}

// ---- the rules by hand --------------------------------------------------------------------------------

#[test]
fn a_fee_burns_its_floor_per_transaction() {
    assert_eq!(
        burned_part(amount(1_000_001), 9_000).unwrap(),
        amount(900_000)
    );
    assert_eq!(burned_part(amount(0), 9_000).unwrap(), amount(0));
    assert_eq!(burned_part(amount(1), 9_000).unwrap(), amount(0));
    assert_eq!(burned_part(amount(3), 9_000).unwrap(), amount(2));
    assert_eq!(burned_part(amount(7), 10_000).unwrap(), amount(7));
    assert_eq!(burned_part(amount(7), 0).unwrap(), amount(0));
    // The product is 256 bits wide: the largest fee at 9,000 basis points does not overflow.
    let burned = burned_part(Amount::MAX, 9_000).unwrap();
    assert_eq!(
        BigUint::from(burned.units()),
        BigUint::from(u128::MAX) * 9_000u32 / 10_000u32
    );
    // More than the whole fee can never be burned.
    assert!(matches!(
        burned_part(amount(10), 10_001),
        Err(StateError::Invariant(_))
    ));
}

#[test]
fn burning_each_fee_differs_from_burning_the_total() {
    let rules = rules(9_000, &[]);
    let fees = [amount(3), amount(3), amount(3), amount(3)];
    let economics = block_economics(&rules, address(1), amount(10), &fees).unwrap();
    assert_eq!(economics.burned_fees, amount(8), "four terms of 2");
    assert_eq!(burned_part(economics.total_fee, 9_000).unwrap(), amount(10));
}

#[test]
fn every_donation_is_listed_zero_amounts_included() {
    let rules = rules(9_000, &[(1, 1), (2, 500)]);
    let economics = block_economics(&rules, address(9), amount(9_999), &[]).unwrap();
    assert_eq!(
        economics.donations,
        vec![(address(1), amount(0)), (address(2), amount(499))]
    );
    assert_eq!(economics.forger_payout, amount(9_999 - 499));
    assert_eq!(economics.results().donations.len(), 2);
}

#[test]
fn the_remainder_of_a_donation_stays_with_the_producer() {
    let rules = rules(9_000, &[(1, 333)]);
    let economics = block_economics(&rules, address(9), amount(1_000), &[]).unwrap();
    assert_eq!(economics.donations[0].1, amount(33));
    assert_eq!(economics.forger_payout, amount(967));
}

#[test]
fn one_recipient_of_everything_leaves_the_producer_the_fees_only() {
    let rules = rules(9_000, &[(1, 10_000)]);
    let economics = block_economics(&rules, address(9), amount(2_000), &[amount(100)]).unwrap();
    assert_eq!(economics.donations[0].1, amount(2_000));
    assert_eq!(economics.forger_payout, amount(10));
}

#[test]
fn sums_past_128_bits_are_amount_overflow() {
    let rules = rules(9_000, &[]);
    assert_eq!(
        block_economics(&rules, address(1), amount(1), &[Amount::MAX, amount(1)]),
        Err(StateError::AmountOverflow),
        "the fees"
    );
    assert_eq!(
        block_economics(&rules, address(1), Amount::MAX, &[Amount::MAX]),
        Err(StateError::AmountOverflow),
        "the payout: the largest reward and the tenth of the largest fee that is kept"
    );
    // A small reward with the same fee fits: the payout is the reward plus the kept tenth, though
    // the plain sum of reward and fee is past 128 bits.
    let kept = Amount::MAX.units() - burned_part(Amount::MAX, 9_000).unwrap().units();
    let economics = block_economics(&rules, address(1), amount(1), &[Amount::MAX]).unwrap();
    assert!(Amount::MAX.checked_add(amount(1)).is_err());
    assert_eq!(economics.forger_payout, amount(kept + 1));
}

#[test]
fn the_rule_set_refuses_what_the_loader_refuses() {
    let list = |entries: &[(u8, u16)]| -> Vec<(Address, u16)> {
        entries.iter().map(|(b, bp)| (address(*b), *bp)).collect()
    };
    assert!(EconomicsRules::new(10_001, vec![]).is_err());
    assert!(
        EconomicsRules::new(9_000, list(&[(2, 1), (1, 1)])).is_err(),
        "unsorted"
    );
    assert!(
        EconomicsRules::new(9_000, list(&[(1, 1), (1, 1)])).is_err(),
        "repeated"
    );
    assert!(
        EconomicsRules::new(9_000, list(&[(1, 5_001), (2, 5_000)])).is_err(),
        "over 10,000 in total"
    );
    assert!(EconomicsRules::new(9_000, list(&[(1, 5_000), (2, 5_000)])).is_ok());
    let many: Vec<(Address, u16)> = (0..=255u32)
        .map(|i| {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&i.to_be_bytes());
            (Address::from_bytes(bytes), 0)
        })
        .collect();
    assert_eq!(many.len(), 256);
    assert!(
        EconomicsRules::new(9_000, many.clone()).is_err(),
        "256 entries"
    );
    assert!(
        EconomicsRules::new(9_000, many[..255].to_vec()).is_ok(),
        "255 entries"
    );
}

#[test]
fn donations_above_the_reward_cannot_pay_out() {
    // Fields are public, so a hand-built set can break the loader's bounds; the payout refuses.
    let broken = EconomicsRules {
        fee_basis_points: 9_000,
        donations: vec![(address(1), 6_000), (address(2), 6_000)],
    };
    assert_eq!(
        block_economics(&broken, address(9), amount(1_000), &[]),
        Err(StateError::AmountOverflow)
    );
}

// ---- the milestone's own values --------------------------------------------------------------------

#[test]
fn the_rules_of_a_milestone_file() {
    use heartwood_crypto::{Hrp, Milestones};
    let recipient = address(0x30);
    let text = format!(
        r#"{{"milestones": [
        {{"height": 1, "activeValidators": 3, "blockTime": 8, "feeBasisPoints": 9000,
          "donations": [{{"address": "{}", "basisPoints": 500}}]}}
    ]}}"#,
        recipient.to_text(Hrp::Tice)
    );
    let milestones = Milestones::load(&text, Hrp::Tice).expect("a valid milestone file");
    let rules = EconomicsRules::from_params(milestones.at(1)).unwrap();
    assert_eq!(rules.fee_basis_points, 9_000);
    assert_eq!(rules.donations, vec![(recipient, 500)]);

    // A file that sets neither key pays no donation and burns no fee.
    let bare = r#"{"milestones": [{"height": 1, "activeValidators": 3, "blockTime": 8}]}"#;
    let milestones = Milestones::load(bare, Hrp::Tice).expect("a valid milestone file");
    let rules = EconomicsRules::from_params(milestones.at(1)).unwrap();
    assert_eq!(rules.fee_basis_points, 0);
    assert!(rules.donations.is_empty());
}

// ---- I05: block_economics -----------------------------------------------------------------------------

fn records(class: &str) -> Vec<Value> {
    let path = format!("{IDS}/{class}.jsonl");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .filter(|record| record.get("meta").is_none())
        .collect()
}

#[test]
fn i05_block_economics_equals_the_reference() {
    let mut checked = 0;
    for record in records("I05") {
        if record["op"] != "block_economics" {
            continue;
        }
        let input = &record["input"];
        let list: Vec<(Address, u16)> = input["donation_bp"]
            .as_array()
            .expect("list")
            .iter()
            .map(|d| {
                (
                    Address::from_bytes(hex32(d["address"].as_str().expect("hex"))),
                    u16::try_from(d["bp"].as_u64().expect("number")).expect("u16"),
                )
            })
            .collect();
        let fees: Vec<Amount> = input["fees"]
            .as_array()
            .expect("list")
            .iter()
            .map(|f| amount(u128_of(f)))
            .collect();
        // The reference applies the fee burn of the devnet milestone, 9,000.
        let rules = EconomicsRules::new(9_000, list).expect("a loadable list");
        let producer = Address::from_bytes(hex32(input["producer"].as_str().expect("hex")));
        let economics =
            block_economics(&rules, producer, amount(u128_of(&input["reward"])), &fees).unwrap();
        let output = &record["output"];
        let note = record["note"].as_str().unwrap_or("");
        assert_eq!(
            economics.burned_fees.units(),
            u128_of(&output["burned_fees"]),
            "{note}"
        );
        assert_eq!(
            economics.total_fee.units(),
            u128_of(&output["total_fee"]),
            "{note}"
        );
        assert_eq!(
            economics.forger_payout.units(),
            u128_of(&output["forger_payout"]),
            "{note}"
        );
        let expected: Vec<(Address, u128)> = output["donations"]
            .as_array()
            .expect("list")
            .iter()
            .map(|d| {
                (
                    Address::from_bytes(hex32(d["address"].as_str().expect("hex"))),
                    u128_of(&d["amount"]),
                )
            })
            .collect();
        let got: Vec<(Address, u128)> = economics
            .donations
            .iter()
            .map(|(a, m)| (*a, m.units()))
            .collect();
        assert_eq!(got, expected, "{note}");
        assert_eq!(
            hash_of(&economics),
            hex32(output["hash"].as_str().expect("hex")),
            "{note}"
        );
        checked += 1;
    }
    assert_eq!(checked, 37);
}

// ---- P-ID5: the identity and the oracle ---------------------------------------------------------------

fn big(units: u128) -> BigUint {
    BigUint::from(units)
}

/// The rule in unbounded integers, as the reference computes it; `None` where a checked
/// `u128` sum would overflow.
fn oracle(
    reward: u128,
    fees: &[u128],
    fee_bp: u16,
    list: &[(Address, u16)],
) -> Option<(u128, u128, Vec<u128>, u128)> {
    let total: BigUint = fees.iter().map(|f| big(*f)).sum();
    let burned: BigUint = fees.iter().map(|f| big(*f) * fee_bp / 10_000u32).sum();
    let donations: Vec<BigUint> = list
        .iter()
        .map(|(_, bp)| big(reward) * *bp / 10_000u32)
        .collect();
    let donated: BigUint = donations.iter().sum();
    let payout = big(reward) + &total - &donated - &burned;
    let fits = |n: &BigUint| n <= &big(u128::MAX);
    if !(fits(&total) && fits(&burned) && fits(&donated) && fits(&payout)) {
        return None;
    }
    let to_u128 = |n: &BigUint| -> u128 { u128::try_from(n.clone()).expect("fits") };
    Some((
        to_u128(&total),
        to_u128(&burned),
        donations.iter().map(to_u128).collect(),
        to_u128(&payout),
    ))
}

fn arbitrary_amount() -> impl Strategy<Value = u128> {
    prop_oneof![
        0u128..1_000,
        0u128..(1u128 << 64),
        0u128..(1u128 << 100),
        any::<u128>(),
        Just(u128::MAX),
        Just(0u128),
    ]
}

fn arbitrary_list() -> impl Strategy<Value = Vec<(Address, u16)>> {
    prop::collection::vec(0u16..=10_000, 0..6).prop_map(|mut bps| {
        // Make the total at most 10,000 by scaling down from the end.
        let mut total: u32 = bps.iter().map(|b| u32::from(*b)).sum();
        for bp in bps.iter_mut().rev() {
            if total <= 10_000 {
                break;
            }
            let cut = (total - 10_000).min(u32::from(*bp));
            *bp -= u16::try_from(cut).expect("small");
            total -= cut;
        }
        bps.into_iter()
            .enumerate()
            .map(|(i, bp)| (address(u8::try_from(i + 1).expect("small")), bp))
            .collect()
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    #[test]
    fn p_id5_the_figures_equal_the_oracle_and_balance(
        reward in arbitrary_amount(),
        fees in prop::collection::vec(arbitrary_amount(), 0..8),
        fee_bp in prop_oneof![Just(9_000u16), Just(0u16), Just(10_000u16), 0u16..=10_000],
        list in arbitrary_list(),
        producer in any::<u8>(),
    ) {
        let rules = EconomicsRules::new(fee_bp, list.clone()).expect("a valid set");
        let fee_amounts: Vec<Amount> = fees.iter().map(|f| amount(*f)).collect();
        let result = block_economics(&rules, address(producer), amount(reward), &fee_amounts);
        match oracle(reward, &fees, fee_bp, &list) {
            None => prop_assert_eq!(result, Err(StateError::AmountOverflow)),
            Some((total, burned, donations, payout)) => {
                let economics = result.expect("the oracle fits");
                prop_assert_eq!(economics.total_fee.units(), total);
                prop_assert_eq!(economics.burned_fees.units(), burned);
                prop_assert_eq!(
                    economics.donations.iter().map(|(_, m)| m.units()).collect::<Vec<_>>(),
                    donations
                );
                prop_assert_eq!(economics.forger_payout.units(), payout);
                // P-ID5: payout + donations + burned_fees = reward + total_fee.
                let donated = economics.donated().expect("fits");
                prop_assert_eq!(
                    big(economics.forger_payout.units()) + big(donated.units()) + big(burned),
                    big(reward) + big(total)
                );
                // The hash does not depend on the order the donations are held in.
                let mut results = economics.results();
                let forward = economics_hash(&results).unwrap();
                results.donations.reverse();
                prop_assert_eq!(economics_hash(&results).unwrap(), forward);
            }
        }
    }
}

/// Replays the cases that `tools/idref` generated (`data/economics-cases.json`, made by
/// `data/make-cases.py`): a JSON list of `{reward, fees, fee_bp, donations: [[address hex, bp]],
/// producer, burned_fees, forger_payout, donation_amounts, hash}`.
#[test]
fn p_id5_against_generated_reference_cases() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("data/economics-cases.json")).expect("json");
    assert!(!cases.is_empty());
    for case in &cases {
        let list: Vec<(Address, u16)> = case["donations"]
            .as_array()
            .expect("list")
            .iter()
            .map(|d| {
                (
                    Address::from_bytes(hex32(d[0].as_str().expect("hex"))),
                    u16::try_from(d[1].as_u64().expect("number")).expect("u16"),
                )
            })
            .collect();
        let rules = EconomicsRules::new(
            u16::try_from(case["fee_bp"].as_u64().unwrap()).unwrap(),
            list,
        )
        .unwrap();
        let fees: Vec<Amount> = case["fees"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| amount(u128_of(f)))
            .collect();
        let economics = block_economics(
            &rules,
            Address::from_bytes(hex32(case["producer"].as_str().unwrap())),
            amount(u128_of(&case["reward"])),
            &fees,
        )
        .unwrap();
        assert_eq!(economics.burned_fees.units(), u128_of(&case["burned_fees"]));
        assert_eq!(
            economics.forger_payout.units(),
            u128_of(&case["forger_payout"])
        );
        let amounts: Vec<u128> = economics.donations.iter().map(|(_, m)| m.units()).collect();
        let expected: Vec<u128> = case["donation_amounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(u128_of)
            .collect();
        assert_eq!(amounts, expected);
        assert_eq!(hash_of(&economics), hex32(case["hash"].as_str().unwrap()));
    }
    println!("replayed {} cases", cases.len());
}
