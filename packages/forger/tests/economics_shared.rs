//! The block economics are made by one function (`heartwood_crypto::blocks::block_figures`) that
//! the forger (producing) and the state (judging) both call. This test holds the figures fixed
//! across that change: every case of the I05 vectors and of a seeded corpus (boundary values of
//! `u128`, fee burns of 0 to 10,000, donation lists with up to six entries, paid and withheld) is
//! run through
//!
//! - the public functions of the forger and of the state (`economics`, `block_economics`,
//!   `withhold`),
//! - the shared function, and
//! - a verbatim reference copy of the two separate implementations that existed before the
//!   change (`reference_state`, `reference_forger`),
//!
//! and the three must agree on every value, every hash and every error; a digest of all outcomes is
//! pinned too, so a changed figure fails even if the three were changed together.

#![allow(clippy::arithmetic_side_effects)]

use heartwood_crypto::blocks::economics::EconomicResults;
use heartwood_crypto::blocks::{block_figures, economics_hash, withhold_split};
use heartwood_forger::block::{BlockRules, ForgeError, economics, withhold};
use heartwood_primitives::hash::sha256;
use heartwood_primitives::{Address, Amount};
use heartwood_state::StateError;
use heartwood_state::economics::{EconomicsRules, block_economics};

const SCALE: u128 = 10_000;

/// The pinned digest of every outcome of the corpus, captured from the code before the change.
const DIGEST: &str = "4725720d710be3e3335344e43a006932a4e13961e347abb0e9484407544b69ce";

// ---- the reference copies: the two implementations as they were -----------------------------------

type Donations = Vec<([u8; 32], u16)>;

/// The state's `block_economics` as it was: `(total_fee, results)`.
fn reference_state(
    fee_bp: u16,
    list: &Donations,
    producer: [u8; 32],
    reward: u128,
    fees: &[u128],
) -> Result<(u128, EconomicResults), StateError> {
    let burned_part = |fee: Amount| -> Result<Amount, StateError> {
        if fee_bp > 10_000 {
            return Err(StateError::Invariant("feeBasisPoints is above 10,000"));
        }
        Ok(fee.mul_div(u128::from(fee_bp), SCALE)?)
    };
    let reward = Amount::new(reward);
    let mut total_fee = Amount::ZERO;
    let mut burned_fees = Amount::ZERO;
    for fee in fees {
        total_fee = total_fee.checked_add(Amount::new(*fee))?;
        burned_fees = burned_fees.checked_add(burned_part(Amount::new(*fee))?)?;
    }
    let mut donations = Vec::new();
    let mut donated = Amount::ZERO;
    for (address, basis_points) in list {
        let amount = reward.mul_div(u128::from(*basis_points), SCALE)?;
        donated = donated.checked_add(amount)?;
        donations.push((*address, amount.units()));
    }
    let from_reward = reward
        .checked_sub(donated)
        .ok_or(StateError::AmountOverflow)?;
    let from_fees = total_fee
        .checked_sub(burned_fees)
        .ok_or(StateError::AmountOverflow)?;
    let forger_payout = from_reward.checked_add(from_fees)?;
    Ok((
        total_fee.units(),
        EconomicResults {
            burned_fees: burned_fees.units(),
            donations,
            producer,
            forger_payout: forger_payout.units(),
        },
    ))
}

/// The forger's `economics` as it was.
fn reference_forger(
    fee_bp: u16,
    list: &Donations,
    producer: [u8; 32],
    reward: u128,
    fees: &[u128],
) -> Result<EconomicResults, ForgeError> {
    if list.len() > 255 || u128::from(fee_bp) > SCALE {
        return Err(ForgeError::Amount);
    }
    let mut total_fee = Amount::ZERO;
    let mut burned = Amount::ZERO;
    for fee in fees {
        let fee = Amount::new(*fee);
        total_fee = total_fee.checked_add(fee).map_err(|_| ForgeError::Amount)?;
        let part = fee
            .mul_div(u128::from(fee_bp), SCALE)
            .map_err(|_| ForgeError::Amount)?;
        burned = burned.checked_add(part).map_err(|_| ForgeError::Amount)?;
    }
    let mut donated = Amount::ZERO;
    let mut donations = Vec::with_capacity(list.len());
    for (address, basis_points) in list {
        let amount = Amount::new(reward)
            .mul_div(u128::from(*basis_points), SCALE)
            .map_err(|_| ForgeError::Amount)?;
        donated = donated
            .checked_add(amount)
            .map_err(|_| ForgeError::Amount)?;
        donations.push((*address, amount.units()));
    }
    let from_reward = Amount::new(reward)
        .checked_sub(donated)
        .ok_or(ForgeError::Amount)?;
    let from_fees = total_fee.checked_sub(burned).ok_or(ForgeError::Amount)?;
    let payout = from_reward
        .checked_add(from_fees)
        .map_err(|_| ForgeError::Amount)?;
    Ok(EconomicResults {
        burned_fees: burned.units(),
        donations,
        producer,
        forger_payout: payout.units(),
    })
}

/// The forger's and the state's `withhold` as they were (the two were the same arithmetic).
fn reference_withhold(results: &EconomicResults, reward: u128) -> Option<EconomicResults> {
    let donated = (results.donations.iter()).try_fold(0_u128, |sum, (_, a)| sum.checked_add(*a))?;
    let share = reward.checked_sub(donated)?;
    let forger_payout = results.forger_payout.checked_sub(share)?;
    Some(EconomicResults {
        forger_payout,
        donations: results.donations.clone(),
        ..*results
    })
}

// ---- the cases --------------------------------------------------------------------------------------

struct Case {
    fee_bp: u16,
    list: Donations,
    producer: [u8; 32],
    reward: u128,
    fees: Vec<u128>,
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// A `u128` biased to the boundaries that matter for the arithmetic.
    fn amount(&mut self) -> u128 {
        let edges = [
            0,
            1,
            2,
            3,
            9_999,
            10_000,
            10_001,
            1_000_001,
            1_900_000_000_000_000_000,
            u128::from(u64::MAX),
            u128::from(u64::MAX) + 1,
            u128::MAX / 10_000,
            u128::MAX / 10_000 + 1,
            u128::MAX / 2,
            u128::MAX - 1,
            u128::MAX,
        ];
        match self.below(4) {
            0 => edges[self.below(edges.len() as u64) as usize],
            1 => u128::from(self.below(100_000)),
            2 => u128::from(self.next()) * u128::from(self.below(1 << 20) + 1),
            _ => (u128::from(self.next()) << 64) | u128::from(self.next()),
        }
    }
}

fn corpus() -> Vec<Case> {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut cases = Vec::new();
    for round in 0..30_000_u32 {
        let fee_bp = match rng.below(8) {
            0 => 0,
            1 => 1,
            2 => 9_000,
            3 => 10_000,
            4 => 10_001,
            _ => u16::try_from(rng.below(10_001)).unwrap(),
        };
        // Strictly ascending addresses, as a loaded milestone gives them; round 0 mod 7 breaks
        // the order and the bound of the basis points (the forger and the shared function do not
        // judge them), and some lists are longer than the count byte.
        let count = match round % 53 {
            0 => 256,
            _ => usize::try_from(rng.below(7)).unwrap(),
        };
        let mut list: Donations = Vec::new();
        let mut left = if round % 7 == 0 { 40_000 } else { 10_000 };
        for i in 0..count {
            let basis_points = u16::try_from(rng.below(left.min(10_000) + 1)).unwrap();
            left -= u64::from(basis_points);
            let mut address = [0u8; 32];
            address[0] = u8::try_from(i % 256).unwrap();
            address[31] = u8::try_from(rng.below(256)).unwrap();
            list.push((address, basis_points));
        }
        if round % 7 == 3 {
            list.reverse();
        }
        let fees = (0..rng.below(5)).map(|_| rng.amount()).collect();
        cases.push(Case {
            fee_bp,
            list,
            producer: [u8::try_from(round % 251).unwrap(); 32],
            reward: rng.amount(),
            fees,
        });
    }
    cases
}

/// The cases of the I05 vectors, as `Case`s under the devnet fee burn of 9,000.
fn i05_cases() -> Vec<Case> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/id/I05.jsonl");
    let text = std::fs::read_to_string(path).expect("the I05 vectors");
    let u128_of = |v: &serde_json::Value| v.as_str().unwrap().parse::<u128>().unwrap();
    let hex32 = |s: &str| -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    };
    let mut cases = Vec::new();
    for line in text.lines() {
        let record: serde_json::Value = serde_json::from_str(line).unwrap();
        if record["op"] != "block_economics" {
            continue;
        }
        let input = &record["input"];
        cases.push(Case {
            fee_bp: 9_000,
            list: input["donation_bp"]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| {
                    (
                        hex32(d["address"].as_str().unwrap()),
                        u16::try_from(d["bp"].as_u64().unwrap()).unwrap(),
                    )
                })
                .collect(),
            producer: hex32(input["producer"].as_str().unwrap()),
            reward: u128_of(&input["reward"]),
            fees: input["fees"]
                .as_array()
                .unwrap()
                .iter()
                .map(u128_of)
                .collect(),
        });
    }
    assert_eq!(cases.len(), 37);
    cases
}

fn block_rules(case: &Case) -> BlockRules {
    BlockRules {
        fee_basis_points: case.fee_bp,
        donations: case.list.clone(),
        max_transactions: 150,
        max_payload: 4_194_304,
        rewards: vec![case.reward],
        transactions: heartwood_crypto::transactions::TxRules::default(),
    }
}

/// The state's answer through its public function, in the shape of the reference, or `None` when
/// the rule set is not one a loaded milestone gives (the constructor refuses it).
fn state_answer(case: &Case) -> Option<Result<(u128, EconomicResults, Amount), StateError>> {
    let rules = EconomicsRules::new(
        case.fee_bp,
        case.list
            .iter()
            .map(|(a, bp)| (Address::from_bytes(*a), *bp))
            .collect(),
    )
    .ok()?;
    let fees: Vec<Amount> = case.fees.iter().map(|f| Amount::new(*f)).collect();
    Some(
        block_economics(
            &rules,
            Address::from_bytes(case.producer),
            Amount::new(case.reward),
            &fees,
        )
        .map(|b| (b.total_fee.units(), b.results(), b.withheld)),
    )
}

fn check(case: &Case, digest_input: &mut String) {
    let forger = economics(&block_rules(case), case.producer, case.reward, &case.fees);
    let forger_ref = reference_forger(
        case.fee_bp,
        &case.list,
        case.producer,
        case.reward,
        &case.fees,
    );
    assert_eq!(forger, forger_ref, "forger, reward {}", case.reward);

    let shared = block_figures(
        case.fee_bp,
        case.list.iter().copied(),
        case.producer,
        case.reward,
        &case.fees,
    );
    // The forger judges the bounds of its rules before the arithmetic; where it does not refuse,
    // the shared figures are its figures.
    let within = case.list.len() <= 255 && case.fee_bp <= 10_000;
    if within {
        assert_eq!(
            forger.as_ref().ok(),
            shared.as_ref().ok().map(|f| &f.results),
            "shared against forger, reward {}",
            case.reward
        );
        assert_eq!(forger.is_ok(), shared.is_ok());
    } else {
        assert!(forger.is_err());
    }

    let reference = reference_state(
        case.fee_bp,
        &case.list,
        case.producer,
        case.reward,
        &case.fees,
    );
    if let Some(state) = state_answer(case) {
        let state_pair = state;
        match (&state_pair, &reference) {
            (Ok((t, r, w)), Ok((rt, rr))) => {
                assert_eq!((t, r), (rt, rr), "state, reward {}", case.reward);
                assert_eq!(*w, Amount::ZERO);
            }
            (Err(a), Err(b)) => assert_eq!(a, b, "state error, reward {}", case.reward),
            other => panic!("state and its reference disagree: {other:?}"),
        }
        match (&shared, &state_pair) {
            (Ok(f), Ok((t, r, _))) => assert_eq!((&f.total_fee, &f.results), (t, r)),
            // Over the bound of the fee burn the state names an invariant, not an overflow.
            (Err(_), Err(StateError::AmountOverflow)) => {}
            (_, Err(StateError::Invariant(_))) => assert!(case.fee_bp > 10_000),
            other => panic!("shared and state disagree: {other:?}"),
        }
        // The hash of the figures, and the withheld form.
        if let (Ok((_, results, _)), Ok(f)) = (&state_pair, &shared) {
            assert_eq!(
                economics_hash(results).ok(),
                economics_hash(&f.results).ok()
            );
            let withheld = withhold(results.clone(), case.reward);
            let by_reference = reference_withhold(results, case.reward);
            let split = withhold_split(
                results.donations.iter().map(|(_, a)| *a),
                case.reward,
                results.forger_payout,
            );
            assert_eq!(
                withheld.as_ref().ok(),
                by_reference.as_ref(),
                "withheld, reward {}",
                case.reward
            );
            assert_eq!(
                split.ok().map(|(payout, _)| payout),
                by_reference.as_ref().map(|r| r.forger_payout)
            );
            let rules = EconomicsRules::new(
                case.fee_bp,
                case.list
                    .iter()
                    .map(|(a, bp)| (Address::from_bytes(*a), *bp))
                    .collect(),
            )
            .unwrap();
            let fees: Vec<Amount> = case.fees.iter().map(|f| Amount::new(*f)).collect();
            let block = block_economics(
                &rules,
                Address::from_bytes(case.producer),
                Amount::new(case.reward),
                &fees,
            )
            .unwrap();
            match (block.withhold(), &by_reference) {
                (Ok(w), Some(r)) => {
                    assert_eq!(&w.results(), r);
                    assert_eq!(Some(w.withheld.units()), split.ok().map(|(_, s)| s));
                }
                (Err(StateError::AmountOverflow), None) => {}
                other => panic!("state withhold and reference disagree: {other:?}"),
            }
            digest_input.push_str(&format!("{withheld:?}\n"));
        }
        digest_input.push_str(&format!("{state_pair:?}\n"));
    }
    digest_input.push_str(&format!("{forger:?}\n"));
    digest_input.push_str(&format!("{shared:?}\n"));
}

#[test]
fn every_vector_and_corpus_case_gives_the_same_figures_as_the_two_old_implementations() {
    let mut digest_input = String::new();
    let (mut ok, mut refused) = (0_u32, 0_u32);
    for case in i05_cases().iter().chain(corpus().iter()) {
        check(case, &mut digest_input);
        if economics(&block_rules(case), case.producer, case.reward, &case.fees).is_ok() {
            ok += 1;
        } else {
            refused += 1;
        }
    }
    // The corpus reaches both the paid figures and every kind of refusal.
    assert!(ok > 5_000, "{ok} paid cases");
    assert!(refused > 5_000, "{refused} refused cases");
    let digest = heartwood_primitives::hex::encode(&sha256(digest_input.as_bytes()));
    assert_eq!(digest, DIGEST, "ok {ok}, refused {refused}");
}
